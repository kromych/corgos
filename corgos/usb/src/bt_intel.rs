//! Intel 8087:0a2b legacy USB bootloader. One state machine per physical
//! attachment. The caller must verify [Intel::matches] before starting,
//! enforce transfer and overall deadlines, and discard the session on
//! unplug, cancellation or transport failure. Never replay a transfer.
//!
//! Wire reference: Linux drivers/bluetooth/btintel.{c,h}, btusb.c. Only
//! SfP and WsP are supported. No filesystem input or public raw uploader.

#![forbid(unsafe_code)]

use crate::bt_firmware::{select, FirmwarePair, Revision};
use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use corgos_abi::crash::{crc32_finalize, crc32_update};

#[cfg(test)]
mod tests;

const VID: u16 = 0x8087;
const PID: u16 = 0x0a2b;
const VERSION: u16 = 0xfc05;
const BOOT_PARAMS: u16 = 0xfc0d;
const SECURE_SEND: u16 = 0xfc09;
const RESET: u16 = 0xfc01;
const WRITE_DDC: u16 = 0xfc8b;
const READ_ADDRESS: u16 = 0x1009;
const BOOTLOADER: u8 = 0x06;
const OPERATIONAL: u8 = 0x23;
const HEADER: usize = 644;
const MAX_FRAGMENT: usize = 252;

/// USB instructions. No H4 prefixes. Wait consumes one extra event, while
/// Delay (reserved for transports requiring it) would consume an empty input.
#[derive(Debug, Eq, PartialEq)]
pub enum Step {
    Command(Vec<u8>),
    Bulk(Vec<u8>),
    Wait,
    Delay(u32),
    Done,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Closed,
    UnexpectedEvent,
    NoCredits,
    Status(u8),
    Unsupported,
    UnknownRevision,
    NoImage,
    LimitedCce,
    InvalidAddress,
    InvalidImage,
    MinimumBuild,
    SecureResult,
    Boot,
    Verify,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Start,
    Version,
    Parameters,
    Send(usize),
    Final,
    FinalAck,
    FinalResult,
    Boot,
    BootEvent,
    Verify,
    Ddc(usize),
    Address,
    Done,
    Failed(Error),
}

#[derive(Clone, Copy)]
struct Version {
    platform: u8,
    variant: u8,
    revision: u8,
    mode: u8,
    firmware: u8,
    build: [u8; 3],
    patch: u8,
}

impl Version {
    fn parse(event: &[u8]) -> Result<Self, Error> {
        let b = complete(event, VERSION, 10)?;
        Ok(Self {
            platform: b[1],
            variant: b[2],
            revision: b[3],
            mode: b[4],
            firmware: b[5],
            build: [b[6], b[7], b[8]],
            patch: b[9],
        })
    }
}

struct Boot {
    revision: u16,
    secure: u8,
    minimum: [u8; 3],
    limited: u8,
    valid_address: bool,
    pair: Option<FirmwarePair>,
}

fn valid_address(bytes: &[u8]) -> bool {
    // Intel's factory placeholder must never be used to identify a peer.
    bytes != [0; 6] && bytes != [0xff; 6] && bytes != [0x00, 0x8b, 0x9e, 0x19, 0x03, 0x00]
}

impl Boot {
    fn parse(event: &[u8], version: Version) -> Result<Self, Error> {
        let b = complete(event, BOOT_PARAMS, 23)?;
        let revision = u16::from_le_bytes([b[4], b[5]]);
        let report = Revision::Intel {
            hw_platform: version.platform,
            hw_variant: version.variant,
            dev_revid: revision,
        };
        Ok(Self {
            revision,
            secure: b[6],
            minimum: [b[18], b[19], b[20]],
            limited: b[21],
            valid_address: valid_address(&b[12..18]),
            pair: select(VID, PID, &[report]),
        })
    }

    fn image(&self) -> Result<Image, Error> {
        let pair = self.pair.ok_or(Error::UnknownRevision)?;
        if self.limited != 0 {
            return Err(Error::LimitedCce);
        }
        if !self.valid_address {
            return Err(Error::InvalidAddress);
        }
        let image = bundled(pair)?;
        image.check(self.minimum)?;
        Ok(image)
    }
}

#[derive(Clone, Copy)]
struct Image {
    sfi: &'static [u8],
    ddc: &'static [u8],
    checksums: [u32; 2],
}

#[cfg(any(target_arch = "x86_64", test, target_os = "macos", target_os = "linux"))]
fn bundled(pair: FirmwarePair) -> Result<Image, Error> {
    // Pin exact lengths at compile time. The Live media builder verifies the
    // SHA-256 manifest. Runtime CRCs also detect corruption before USB output.
    macro_rules! file {
        ($name:literal, $length:literal) => {{
            let bytes: &'static [u8; $length] =
                include_bytes!(concat!("../../../vendor/firmware/intel/", $name));
            bytes
        }};
    }
    match (pair.image, pair.config) {
        ("intel/ibt-11-5.sfi", "intel/ibt-11-5.ddc") => Ok(Image {
            sfi: file!("ibt-11-5.sfi", 586916),
            ddc: file!("ibt-11-5.ddc", 18),
            checksums: [0x81e27918, 0xce16357b],
        }),
        ("intel/ibt-12-16.sfi", "intel/ibt-12-16.ddc") => Ok(Image {
            sfi: file!("ibt-12-16.sfi", 584092),
            ddc: file!("ibt-12-16.ddc", 14),
            checksums: [0xec498cc3, 0xc6f27504],
        }),
        _ => Err(Error::UnknownRevision),
    }
}

#[cfg(not(any(target_arch = "x86_64", test, target_os = "macos", target_os = "linux")))]
fn bundled(_: FirmwarePair) -> Result<Image, Error> {
    Err(Error::NoImage)
}

// Both pinned images group whole embedded HCI commands into naturally
// aligned, at most 252-byte payloads. Reject anything needing a new layout.
fn group(data: &[u8]) -> Result<usize, Error> {
    let mut n = 0;
    loop {
        let cmd = data.get(n..n + 3).ok_or(Error::InvalidImage)?;
        if !matches!(
            u16::from_le_bytes([cmd[0], cmd[1]]),
            0xfc8e | 0xfc02 | 0xfc0e
        ) {
            return Err(Error::InvalidImage);
        }
        n += 3 + usize::from(cmd[2]);
        if n > data.len() || n > MAX_FRAGMENT {
            return Err(Error::InvalidImage);
        }
        if n.is_multiple_of(4) {
            return Ok(n);
        }
    }
}

fn record(data: &[u8]) -> Result<&[u8], Error> {
    let len = *data.first().ok_or(Error::InvalidImage)?;
    // The command includes the length byte, a two-byte ID and its value.
    if !(2..=254).contains(&len) {
        return Err(Error::InvalidImage);
    }
    data.get(..1 + usize::from(len)).ok_or(Error::InvalidImage)
}

impl Image {
    fn check(self, minimum: [u8; 3]) -> Result<(), Error> {
        let crc = |bytes| crc32_finalize(crc32_update(u32::MAX, bytes));
        let sfi = self.sfi;
        if sfi.len() < HEADER + 16
            || self.ddc.is_empty()
            || [crc(sfi), crc(self.ddc)] != self.checksums
            || sfi[..12] != [6, 0, 0, 0, 161, 0, 0, 0, 0, 0, 1, 0]
            || sfi[24..28] != ((sfi.len() / 4) as u32).to_le_bytes()
        {
            return Err(Error::InvalidImage);
        }
        let mut data = &sfi[HEADER..];
        while !data.is_empty() {
            data = &data[group(data)?..];
        }
        let params = &sfi[sfi.len() - 16..];
        if params[..3] != [0x0e, 0xfc, 7] {
            return Err(Error::InvalidImage);
        }
        // Treat a minimum newer than the signed package's advertised
        // year/week/build as unsupported. Never override the boot ROM policy.
        if [minimum[2], minimum[1], minimum[0]] > [params[9], params[8], params[7]] {
            return Err(Error::MinimumBuild);
        }
        let mut data = self.ddc;
        while !data.is_empty() {
            data = &data[record(data)?.len()..];
        }
        Ok(())
    }

    fn fragment(self, pos: usize) -> Result<(usize, Step), Error> {
        // CSS header, public key, signature, aligned firmware payload.
        // The 4 bytes at offset 384 are not part of any fragment.
        let (kind, count) = match pos {
            0 => (0, 128),
            128 | 380 => (3, (384 - pos).min(MAX_FRAGMENT)),
            388 | 640 => (2, (HEADER - pos).min(MAX_FRAGMENT)),
            HEADER.. => (1, group(self.sfi.get(pos..).ok_or(Error::InvalidImage)?)?),
            _ => return Err(Error::InvalidImage),
        };
        let end = pos + count;
        let bytes = self.sfi.get(pos..end).ok_or(Error::InvalidImage)?;
        let mut frame = Vec::with_capacity(count + 4);
        frame.extend_from_slice(&[0x09, 0xfc, (count + 1) as u8, kind]);
        frame.extend_from_slice(bytes);
        Ok((if end == 384 { 388 } else { end }, Step::Bulk(frame)))
    }
}

// A full Command Complete event with exactly one typed return structure.
// Also accept a status-only error, but never issue a subsequent command.
fn complete(event: &[u8], opcode: u16, size: usize) -> Result<&[u8], Error> {
    let [0x0e, length, credits, lo, hi, status, ..] = event else {
        return Err(Error::UnexpectedEvent);
    };
    if usize::from(*length) + 2 != event.len() || u16::from_le_bytes([*lo, *hi]) != opcode {
        return Err(Error::UnexpectedEvent);
    }
    if *status != 0 {
        return Err(Error::Status(*status));
    }
    if event.len() != size + 5 {
        return Err(Error::UnexpectedEvent);
    }
    if *credits == 0 {
        return Err(Error::NoCredits);
    }
    Ok(&event[5..])
}

struct SendResult {
    result: u8,
    opcode: u16,
    status: u8,
}

/// A single Intel firmware inquiry or explicit program attempt. This type
/// deliberately retains neither the OTP address nor the operational address.
pub struct Intel {
    program: bool,
    phase: Phase,
    version: Option<Version>,
    boot: Option<Boot>,
    image: Option<Image>,
    send_result: Option<SendResult>,
}

impl Intel {
    pub const fn matches(vid: u16, pid: u16) -> bool {
        vid == VID && pid == PID
    }

    /// With program=false only version, boot parameters and address reads
    /// are possible. With program=true a running controller is still left alone.
    pub const fn new(program: bool) -> Self {
        Self {
            program,
            phase: Phase::Start,
            version: None,
            boot: None,
            image: None,
            send_result: None,
        }
    }

    /// Start with empty input, then supply exactly one complete HCI event at
    /// a time. Bootloader events may arrive over bulk IN as well as interrupt
    /// IN. A malformed or unexpected event permanently closes the exchange.
    pub fn next(&mut self, input: &[u8]) -> Result<Step, Error> {
        if matches!(self.phase, Phase::Done | Phase::Failed(_)) {
            return Err(Error::Closed);
        }
        let result = self.advance(input);
        if let Err(e) = result {
            self.phase = Phase::Failed(e);
        }
        result
    }

    fn advance(&mut self, event: &[u8]) -> Result<Step, Error> {
        match self.phase {
            Phase::Start => {
                if !event.is_empty() {
                    return Err(Error::UnexpectedEvent);
                }
                // Combined-format request. Legacy controllers ignore 0xff.
                self.phase = Phase::Version;
                Ok(Step::Command(vec![0x05, 0xfc, 1, 0xff]))
            }
            Phase::Version => {
                let version = Version::parse(event)?;
                self.version = Some(version);
                if version.platform != 0x37 || !matches!(version.variant, 0x0b | 0x0c) {
                    return Err(Error::Unsupported);
                }
                match version.mode {
                    BOOTLOADER => {
                        self.phase = Phase::Parameters;
                        Ok(Step::Command(vec![0x0d, 0xfc, 0]))
                    }
                    OPERATIONAL => Ok(self.read_address()),
                    _ => Err(Error::Unsupported),
                }
            }
            Phase::Parameters => {
                let version = self.version.ok_or(Error::UnexpectedEvent)?;
                self.boot = Some(Boot::parse(event, version)?);
                if !self.program {
                    return Ok(self.done());
                }
                let boot = self.boot.as_ref().ok_or(Error::UnexpectedEvent)?;
                self.image = Some(boot.image()?);
                self.send(0)
            }
            Phase::Send(pos) => {
                complete(event, SECURE_SEND, 1)?;
                self.send(pos)
            }
            // Interrupt and bulk completions can cross. Require *both* the
            // final fragment acknowledgment and the secure result, once each.
            Phase::Final => {
                if event.first() == Some(&0xff) {
                    self.secure_result(event)?;
                    self.phase = Phase::FinalAck;
                } else {
                    complete(event, SECURE_SEND, 1)?;
                    self.phase = Phase::FinalResult;
                }
                Ok(Step::Wait)
            }
            Phase::FinalAck => {
                complete(event, SECURE_SEND, 1)?;
                Ok(self.boot_command())
            }
            Phase::FinalResult => {
                self.secure_result(event)?;
                Ok(self.boot_command())
            }
            Phase::Boot | Phase::BootEvent => {
                // Intel Reset normally produces no Command Complete. If it
                // does, that is still not evidence of operational readiness.
                if self.phase == Phase::Boot && event.first() == Some(&0x0e) {
                    complete(event, RESET, 1)?;
                    self.phase = Phase::BootEvent;
                    return Ok(Step::Wait);
                }
                match event {
                    [0xff, 7, 0x02, 0, 1..=255, _, _, _, 0] => {}
                    _ => return Err(Error::Boot),
                }
                self.phase = Phase::Verify;
                Ok(Step::Command(vec![0x05, 0xfc, 0]))
            }
            Phase::Verify => {
                let running = Version::parse(event)?;
                let before = self.version.ok_or(Error::UnexpectedEvent)?;
                if running.mode != OPERATIONAL
                    || running.platform != before.platform
                    || running.variant != before.variant
                    || running.revision != before.revision
                {
                    return Err(Error::Verify);
                }
                // The build marker in legacy SFI files isn't a reliable
                // running build version for either SfP or WsP.
                self.version = Some(running);
                self.write_ddc(0)
            }
            Phase::Ddc(offset) => {
                complete(event, WRITE_DDC, 1)?;
                self.write_ddc(offset)
            }
            Phase::Address => {
                let result = complete(event, READ_ADDRESS, 7)?;
                if !valid_address(&result[1..]) {
                    return Err(Error::InvalidAddress);
                }
                Ok(self.done())
            }
            Phase::Done | Phase::Failed(_) => Err(Error::Closed),
        }
    }

    fn send(&mut self, pos: usize) -> Result<Step, Error> {
        let image = self.image.ok_or(Error::InvalidImage)?;
        let (end, packet) = image.fragment(pos)?;
        self.phase = if end == image.sfi.len() {
            Phase::Final
        } else {
            Phase::Send(end)
        };
        Ok(packet)
    }

    fn secure_result(&mut self, event: &[u8]) -> Result<(), Error> {
        // Linux btintel_secure_send_result checks the download result in
        // Intel subevent 0x06. BlueZ monitor/intel.c decodes its following
        // fields as command diagnostics. Only the separate Command Complete
        // must echo 0xfc09. Keep rejecting a nonzero status as well.
        let &[0xff, 5, 0x06, result, lo, hi, status] = event else {
            return Err(Error::SecureResult);
        };
        self.send_result = Some(SendResult {
            result,
            opcode: u16::from_le_bytes([lo, hi]),
            status,
        });
        if result != 0 || status != 0 {
            return Err(Error::SecureResult);
        }
        Ok(())
    }

    fn boot_command(&mut self) -> Step {
        // Legacy SfP/WsP use the zero boot parameter. Do not substitute a
        // boot address parsed for a different controller family.
        self.phase = Phase::Boot;
        Step::Command(vec![1, 0xfc, 8, 0, 1, 0, 1, 0, 0, 0, 0])
    }

    fn write_ddc(&mut self, pos: usize) -> Result<Step, Error> {
        let image = self.image.ok_or(Error::InvalidImage)?;
        if pos == image.ddc.len() {
            return Ok(self.read_address());
        }
        let data = record(image.ddc.get(pos..).ok_or(Error::InvalidImage)?)?;
        let mut frame = vec![0x8b, 0xfc, data.len() as u8];
        frame.extend_from_slice(data);
        self.phase = Phase::Ddc(pos + data.len());
        Ok(Step::Command(frame))
    }

    fn read_address(&mut self) -> Step {
        self.phase = Phase::Address;
        Step::Command(vec![9, 0x10, 0])
    }

    fn done(&mut self) -> Step {
        self.phase = Phase::Done;
        Step::Done
    }

    /// Human-readable status without storing or reporting a Bluetooth address.
    pub fn summary(&self) -> String {
        let mut text = format!("Intel 8087:0a2b {:?}", self.phase);
        if let Some(v) = self.version {
            let mode = match v.mode {
                BOOTLOADER => "bootloader",
                OPERATIONAL => "operational",
                _ => "unknown",
            };
            let [number, week, year] = v.build;
            let _ = write!(text,
                " {mode} platform={:02x} variant={} hw_rev={} fw={:02x} fw_rev={} build={number}-{week}.{year} patch={}",
                v.platform, v.variant, v.revision, v.mode, v.firmware, v.patch);
        }
        if let Some(b) = &self.boot {
            let [number, week, year] = b.minimum;
            let _ = write!(text,
                " dev_revid={} secure_boot={} limited_cce={} min={number}-{week}.{year} otp_valid={} candidate={}",
                b.revision, b.secure, b.limited, b.valid_address, b.pair.map_or("none", |p| p.image));
        }
        if let Some(s) = &self.send_result {
            let _ = write!(
                text,
                " send_result=0x{:02x} opcode=0x{:04x} status=0x{:02x}",
                s.result, s.opcode, s.status
            );
        }
        text
    }
}
