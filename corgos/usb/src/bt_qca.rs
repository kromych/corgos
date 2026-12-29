//! Qualcomm Rome USB firmware protocol for 0489:e0a2. The USB owner must check
//! that identity and reserve bulk OUT 0x02 exclusively before programming.
//! No HCI reset, USB submission, polling or sleeps happen in this module.

#![forbid(unsafe_code)]

use crate::bt_firmware::rome;
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;

const PATCH: u8 = 0x80;
const NVM: u8 = 0x40;
const PATCH_HEADER: usize = 28;
const NVM_HEADER: usize = 4;
const VERSION_LEN: usize = 20;

#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// EP0 vendor IN (0xc0), wValue = wIndex = 0.
    Read {
        request: u8,
        length: u16,
    },
    /// EP0 vendor OUT (0x40), request 1, wValue = wIndex = 0.
    Header(Vec<u8>),
    /// Raw firmware bytes on bulk OUT 0x02.
    Bulk(Vec<u8>),
    /// Minimum time in milliseconds before the next step.
    Delay(u32),
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    ReplyLength,
    UnsupportedRom,
    MultiNvm,
    FirmwareUnavailable,
    InvalidFirmware,
    RomMismatch,
    PatchMismatch,
    StatusMismatch,
}

#[derive(Clone, Copy)]
struct Version {
    rom: u32,
    patch: u32,
    ram: u32,
    chip: u8,
    platform: u8,
    flags: u16,
}

impl Version {
    fn parse(input: &[u8]) -> Result<Self, Error> {
        let b: &[u8; VERSION_LEN] = input.try_into().map_err(|_| Error::ReplyLength)?;
        let word = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        Ok(Self {
            rom: word(0),
            patch: word(4),
            ram: word(8),
            chip: b[12],
            platform: b[13],
            flags: u16::from_le_bytes([b[14], b[15]]),
        })
    }
}

// Rome 2.x/3.x has a one-byte type and a 24-bit little-endian body length.
// Validate both files before emitting even the first header.
fn patch_revision(rom: u32, patch: &[u8], nvm: &[u8]) -> Result<u32, Error> {
    let valid = |data: &[u8], tag, header| {
        data.len() > header
            && data[0] == tag
            && u32::from_le_bytes([data[1], data[2], data[3], 0]) as usize == data.len() - 4
    };
    if !valid(patch, 1, PATCH_HEADER) || !valid(nvm, 2, NVM_HEADER) {
        return Err(Error::InvalidFirmware);
    }
    if u32::from(u16::from_le_bytes([patch[18], patch[19]])) != rom {
        return Err(Error::RomMismatch);
    }
    Ok(u32::from(u16::from_le_bytes([patch[20], patch[21]])))
}

#[derive(Clone, Copy)]
enum Pending {
    Start,
    Version,
    Status,
    Header(&'static [u8]),
    Body(&'static [u8]),
    Done,
    Failed(Error),
}

pub struct Qca {
    program: bool,
    pending: Pending,
    version: Option<Version>,
    status: Option<u8>,
    // Require both the last download and all previously installed components.
    required: u8,
}

impl Qca {
    /// A probe (program = false) only reads the target version and status.
    pub const fn new(program: bool) -> Self {
        Self {
            program,
            pending: Pending::Start,
            version: None,
            status: None,
            required: 0,
        }
    }

    pub fn summary(&self) -> String {
        let Some(v) = self.version else {
            return String::from("qca version unknown");
        };
        let mut text = format!(
            "qca rom={:#010x} patch={:#010x} ram={:#010x} chip={:#04x} platform={:#04x} flags={:#06x}",
            v.rom, v.patch, v.ram, v.chip, v.platform, v.flags
        );
        if let Some(status) = self.status {
            let _ = write!(text, " status={status:#04x}");
        }
        text
    }

    /// Pass an empty slice initially, after a delay or after a full successful
    /// OUT transfer. Pass the exact bytes received for a read. Discard this
    /// loader on any transport error, short write or loss of the device.
    pub fn next(&mut self, input: &[u8]) -> Result<Step, Error> {
        self.advance(input).inspect_err(|&error| {
            self.pending = Pending::Failed(error);
        })
    }

    fn advance(&mut self, input: &[u8]) -> Result<Step, Error> {
        match self.pending {
            Pending::Failed(error) => Err(error),
            Pending::Version => {
                let version = Version::parse(input)?;
                self.status = None;
                if self
                    .version
                    .replace(version)
                    .is_some_and(|v| v.rom != version.rom)
                {
                    return Err(Error::RomMismatch);
                }
                self.pending = Pending::Status;
                Ok(Step::Read {
                    request: 5,
                    length: 1,
                })
            }
            Pending::Status => {
                let &[status] = input else {
                    return Err(Error::ReplyLength);
                };
                self.status = Some(status);
                self.select(self.version.ok_or(Error::ReplyLength)?, status)
            }
            _ if !input.is_empty() => Err(Error::ReplyLength),
            Pending::Start | Pending::Body([]) => {
                self.pending = Pending::Version;
                Ok(Step::Read {
                    request: 9,
                    length: VERSION_LEN as u16,
                })
            }
            Pending::Header(body) => {
                self.pending = Pending::Body(body);
                // Give endpoint 2 time to switch from ACL to firmware mode.
                Ok(Step::Delay(20))
            }
            Pending::Body(body) => {
                let (block, rest) = body.split_at(body.len().min(1024));
                self.pending = Pending::Body(rest);
                Ok(Step::Bulk(block.to_vec()))
            }
            Pending::Done => Ok(Step::Done),
        }
    }

    fn select(&mut self, version: Version, status: u8) -> Result<Step, Error> {
        if version.flags & 0x8000 != 0 {
            return Err(Error::MultiNvm);
        }
        let firmware = rome(version.rom).ok_or(Error::UnsupportedRom)?;
        let (patch, nvm) = firmware.bytes.ok_or(Error::FirmwareUnavailable)?;
        let revision = patch_revision(version.rom, patch, nvm)?;
        if status & self.required != self.required {
            return Err(Error::StatusMismatch);
        }
        // A partial download may have updated the revision before the status
        // bit. Allow an equal revision in that case, never a downgrade.
        if version.patch > revision || (status & PATCH != 0 && version.patch != revision) {
            return Err(Error::PatchMismatch);
        }
        let installed = status & (PATCH | NVM);
        if !self.program || installed == (PATCH | NVM) {
            self.pending = Pending::Done;
            return Ok(Step::Done);
        }
        let (component, bytes, split) = if installed & PATCH == 0 {
            (PATCH, patch, PATCH_HEADER)
        } else {
            (NVM, nvm, NVM_HEADER)
        };
        self.required = installed | component;
        let (header, body) = bytes.split_at(split);
        self.pending = Pending::Header(body);
        Ok(Step::Header(header.to_vec()))
    }
}

#[cfg(test)]
mod tests;
