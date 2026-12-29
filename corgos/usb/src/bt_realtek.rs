//! TP-Link UB500 USB initialization for a leased 2357:0604. The caller
//! verifies the USB identity and owns scheduling, deadlines and hot-unplug.
//! Input is a complete HCI event. Output commands have no H4 prefix.
//! See Linux drivers/bluetooth/btrtl.c for the Realtek epatch v1 layout.

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;

pub const USB_ID: (u16, u16) = (0x2357, 0x0604);
const LOCAL_VERSION: u16 = 0x1001;
const READ_ROM: u16 = 0xfc6d;
const READ_REGISTER: u16 = 0xfc61;
const PROJECT_KEY: &[u8] = &[0x10, 0xa4, 0xad, 0x00, 0xb0];
const DOWNLOAD: u16 = 0xfc20;
const PROJECT: u8 = 14;
const FRAGMENT: usize = 252;
const LAST: u8 = 0x80;
const VERSION: u32 = 0xdfc6d922;
const FILE_BYTES: usize = 44_484;
const CONFIG: &[u8] = &[0x55, 0xab, 0x23, 0x87, 0, 0];

#[derive(Debug, Eq, PartialEq)]
pub enum Step {
    Command(Vec<u8>),
    /// Milliseconds. No settling delay is required by this firmware.
    Delay(u32),
    Done,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Sequence,
    MalformedEvent,
    WrongOpcode,
    Controller(u8),
    NoCredit,
    UnknownChip,
    UnknownRom,
    UnsupportedKey,
    MissingFirmware,
    InvalidFirmware,
    WrongFragment,
    Verification,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Local {
    hci: u8,
    revision: u16,
    lmp: u8,
    manufacturer: u16,
    subversion: u16,
}

const STOCK: Local = Local {
    hci: 0x0a,
    revision: 0x000b,
    lmp: 0x0a,
    manufacturer: 93,
    subversion: 0x8761,
};
const INSTALLED: Local = Local {
    revision: (VERSION >> 16) as u16,
    subversion: VERSION as u16,
    ..STOCK
};

fn complete(event: &[u8], opcode: u16, bytes: usize) -> Result<&[u8], Error> {
    let [0x0e, len, credits, lo, hi, status, data @ ..] = event else {
        return Err(Error::MalformedEvent);
    };
    if usize::from(*len) + 2 != event.len() {
        return Err(Error::MalformedEvent);
    }
    if u16::from_le_bytes([*lo, *hi]) != opcode {
        return Err(Error::WrongOpcode);
    }
    if *status != 0 {
        return Err(Error::Controller(*status));
    }
    if *credits == 0 {
        return Err(Error::NoCredit);
    }
    if data.len() != bytes {
        return Err(Error::MalformedEvent);
    }
    Ok(data)
}

fn local_version(event: &[u8]) -> Result<Local, Error> {
    let data = complete(event, LOCAL_VERSION, 8)?;
    Ok(Local {
        hci: data[0],
        revision: u16::from_le_bytes([data[1], data[2]]),
        lmp: data[3],
        manufacturer: u16::from_le_bytes([data[4], data[5]]),
        subversion: u16::from_le_bytes([data[6], data[7]]),
    })
}

fn read(opcode: u16, parameters: &[u8]) -> Step {
    let [lo, hi] = opcode.to_le_bytes();
    let mut packet = vec![lo, hi, parameters.len() as u8];
    packet.extend_from_slice(parameters);
    Step::Command(packet)
}

#[derive(Clone, Copy)]
struct Files<'a> {
    image: &'a [u8],
    config: &'a [u8],
}

// The image builder verifies the SHA-256 manifest before compiling.
// Desktop builds also run xHCI integration tests. ARM CorgOS images
// (aarch64-unknown-none) never contain the firmware.
#[cfg(any(target_arch = "x86_64", test, target_os = "macos", target_os = "linux"))]
const EMBEDDED: Option<Files<'static>> = Some(Files {
    image: include_bytes!("../../../vendor/firmware/rtl_bt/rtl8761bu_fw.bin"),
    config: include_bytes!("../../../vendor/firmware/rtl_bt/rtl8761bu_config.bin"),
});
#[cfg(not(any(target_arch = "x86_64", test, target_os = "macos", target_os = "linux")))]
const EMBEDDED: Option<Files<'static>> = None;

/// Validate both entries, not just the selected ROM. This pinned v1 file
/// contains two ECOs and one project instruction. A different table,
/// extension stream or config requires a reviewed firmware update.
fn patch(files: Files<'_>, rom: u8) -> Result<&[u8], Error> {
    let fw = files.image;
    if fw.len() != FILE_BYTES
        || &fw[..8] != b"Realtech"
        || fw[8..12] != VERSION.to_le_bytes()
        || fw[12..14] != 2u16.to_le_bytes()
        || !fw.ends_with(&[0xff, PROJECT, 1, 0, 0x51, 4, 0xfd, 0x77])
        || files.config != CONFIG
    {
        return Err(Error::InvalidFirmware);
    }
    // Chip IDs, lengths, then offsets. Each table has exactly two entries.
    let entries = [(1u16, 0x36e0u16, 0x30u32), (2, 0x75fc, 0x3780)];
    let mut selected = None;
    for (i, (id, length, offset)) in entries.into_iter().enumerate() {
        if fw[14 + i * 2..16 + i * 2] != id.to_le_bytes()
            || fw[18 + i * 2..20 + i * 2] != length.to_le_bytes()
            || fw[22 + i * 4..26 + i * 4] != offset.to_le_bytes()
        {
            return Err(Error::InvalidFirmware);
        }
        if id == u16::from(rom) + 1 {
            let start = offset as usize;
            selected = fw.get(start..start + usize::from(length));
        }
    }
    selected.ok_or(Error::UnknownRom)
}

/// Send a single fragment from the selected patch, substituting the header
/// version for the last word and appending the original config in transit.
/// The largest supported transfer is 30,210 bytes, below index rollover.
fn fragment(files: Files<'_>, rom: u8, index: u8) -> Result<(u8, Vec<u8>), Error> {
    let data = patch(files, rom)?;
    let start = usize::from(index) * FRAGMENT;
    let total = data.len() + files.config.len();
    let remaining = total.checked_sub(start).ok_or(Error::Sequence)?;
    let count = remaining.min(FRAGMENT);
    // An exact multiple of the fragment size needs an empty final packet.
    let tag = if remaining < FRAGMENT {
        index | LAST
    } else {
        index
    };
    let [lo, hi] = DOWNLOAD.to_le_bytes();
    let mut command = Vec::with_capacity(4 + count);
    command.extend_from_slice(&[lo, hi, (count + 1) as u8, tag]);
    let mut offset = 0;
    for part in [&data[..data.len() - 4], &files.image[8..12], files.config] {
        let from = start.saturating_sub(offset).min(part.len());
        let to = (start + count).saturating_sub(offset).min(part.len());
        command.extend_from_slice(&part[from..to]);
        offset += part.len();
    }
    Ok((tag, command))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Start,
    Identify,
    ReadRom,
    ReadKey,
    Ack(u8),
    Verify,
    Probed,
    AlreadyLoaded,
    Loaded,
    Failed(Error),
}

pub struct Realtek {
    program: bool,
    phase: Phase,
    version: Option<Local>,
    rom: Option<u8>,
    files: Option<Files<'static>>,
}

impl Realtek {
    /// Start a fresh transaction with a controller selected by USB_ID and
    /// its current enumeration ID. A probe never submits a download or reset.
    pub fn new(program: bool) -> Self {
        Self {
            program,
            phase: Phase::Start,
            version: None,
            rom: None,
            files: EMBEDDED,
        }
    }

    /// Pass an empty slice once, then one complete Command Complete event
    /// for the previous command. Any failure terminates this transaction.
    pub fn next(&mut self, input: &[u8]) -> Result<Step, Error> {
        match self.phase {
            Phase::Failed(err) => return Err(err),
            Phase::Probed | Phase::AlreadyLoaded | Phase::Loaded => return Err(Error::Sequence),
            _ => {}
        }
        let result = self.advance(input);
        if let Err(err) = result {
            self.phase = Phase::Failed(err);
        }
        result
    }

    fn advance(&mut self, input: &[u8]) -> Result<Step, Error> {
        match self.phase {
            Phase::Start if input.is_empty() => {
                self.phase = Phase::Identify;
                Ok(read(LOCAL_VERSION, &[]))
            }
            Phase::Identify => {
                let version = local_version(input)?;
                self.version = Some(version);
                match version {
                    INSTALLED => {
                        self.phase = Phase::AlreadyLoaded;
                        Ok(Step::Done)
                    }
                    STOCK => {
                        self.phase = Phase::ReadRom;
                        Ok(read(READ_ROM, &[]))
                    }
                    _ => Err(Error::UnknownChip),
                }
            }
            Phase::ReadRom => {
                let rom = complete(input, READ_ROM, 1)?[0];
                self.rom = Some(rom);
                if rom > 1 {
                    return Err(Error::UnknownRom);
                }
                self.phase = Phase::ReadKey;
                Ok(read(READ_REGISTER, PROJECT_KEY))
            }
            Phase::ReadKey => {
                // Secure projects have a nonzero key ID. This is a v1
                // patch and has no signed subsections for those controllers.
                if complete(input, READ_REGISTER, 2)?[0] != 0 {
                    return Err(Error::UnsupportedKey);
                }
                if self.program {
                    self.send(0)
                } else {
                    self.phase = Phase::Probed;
                    Ok(Step::Done)
                }
            }
            Phase::Ack(expected) => {
                if complete(input, DOWNLOAD, 1)?[0] != expected {
                    return Err(Error::WrongFragment);
                }
                if expected & LAST != 0 {
                    self.phase = Phase::Verify;
                    Ok(read(LOCAL_VERSION, &[]))
                } else {
                    self.send(expected + 1)
                }
            }
            Phase::Verify => {
                let version = local_version(input)?;
                self.version = Some(version);
                if version != INSTALLED {
                    return Err(Error::Verification);
                }
                self.phase = Phase::Loaded;
                Ok(Step::Done)
            }
            _ => Err(Error::Sequence),
        }
    }

    fn send(&mut self, index: u8) -> Result<Step, Error> {
        let files = self.files.ok_or(Error::MissingFirmware)?;
        let rom = self.rom.ok_or(Error::Sequence)?;
        let (tag, command) = fragment(files, rom, index)?;
        self.phase = Phase::Ack(tag);
        Ok(Step::Command(command))
    }

    pub fn summary(&self) -> String {
        let mut text = format!("UB500 {:?}", self.phase);
        if let Some(v) = self.version {
            let _ = write!(
                text,
                " HCI {:02x}/{:04x} LMP {:02x}/{:04x} manufacturer {:04x}",
                v.hci, v.revision, v.lmp, v.subversion, v.manufacturer
            );
        }
        if let Some(rom) = self.rom {
            let _ = write!(text, " ROM {rom}");
        }
        if matches!(
            self.phase,
            Phase::Probed | Phase::AlreadyLoaded | Phase::Loaded
        ) {
            let kind = if self.phase == Phase::Probed {
                "target"
            } else {
                "firmware"
            };
            let _ = write!(text, " RTL8761BU project {PROJECT} {kind} {VERSION:08x}");
        }
        text
    }
}

#[cfg(test)]
mod tests;
