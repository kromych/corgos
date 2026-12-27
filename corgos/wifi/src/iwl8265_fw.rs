//! Intel Wireless-AC 8265/8275 discovery and offline API 36 image inspection.
//!
//! See Intel's Linux iwlwifi cfg/8000.c, fw/file.h and fw/paging.c for the wire
//! format. The two processors have separate load sequences. Runtime paging CSS
//! and data are for host memory and must stay out of both upload lists.
//! Parsing checks structure only. It neither authenticates nor loads firmware.

use super::iwl7265_fw::{
    CPU1_CPU2_SEPARATOR_SECTION, IWL_TLV_HEADER_LEN, IWL_TLV_UCODE_MAGIC,
    IWL_UCODE_TLV_API_CHANGES_SET, IWL_UCODE_TLV_SEC_INIT, IWL_UCODE_TLV_SEC_RT,
    PAGING_SEPARATOR_SECTION,
};
use alloc::vec::Vec;

mod upload;
pub use upload::{FhOperation, FhTransport, FH_CHUNK_BYTES};

pub const PCI_VENDOR_ID: u16 = 0x8086;
pub const PCI_DEVICE_ID: u16 = 0x24fd;
pub const FIRMWARE_PATH: &str = "/lib/firmware/iwlwifi-8265-36.ucode";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    pub name: &'static str,
    pub vendor_id: u16,
    pub device_id: u16,
    pub firmware_path: &'static str,
    pub api: u8,
}

pub const PROFILE: Profile = Profile {
    name: "Intel Wireless-AC 8265/8275",
    vendor_id: PCI_VENDOR_ID,
    device_id: PCI_DEVICE_ID,
    firmware_path: FIRMWARE_PATH,
    api: 36,
};

impl Profile {
    /// Identify the family for diagnostics. PCI identity alone does not enable the radio.
    pub const fn matches(self, vendor_id: u16, device_id: u16) -> bool {
        vendor_id == self.vendor_id && device_id == self.device_id
    }
}

const SECURE_SEC_RT: u32 = 24;
const SECURE_SEC_INIT: u32 = 25;
const NUM_OF_CPU: u32 = 27;
const PAGING: u32 = 32;
const API_NEW_VERSION: u32 = 1 << 20; // API changes word zero
const PAGE_BYTES: usize = 4096;
const MAX_PAGING_BYTES: usize = 1024 * 1024;
// Reserve the all-ones value in each CPU's 16-bit load status for completion.
const MAX_CPU_SECTIONS: usize = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareError {
    Header,
    Api,
    TruncatedTlv,
    InvalidTlv,
    CpuCount,
    CpuLayout,
    SectionSize,
    PagingLayout,
    PagingSize,
}

#[derive(Debug, Clone, Copy)]
pub struct Section<'a> {
    pub dst_addr: u32,
    pub data: &'a [u8],
}

#[derive(Debug)]
pub struct Paging<'a> {
    pub css: Section<'a>,
    pub pages: Section<'a>,
}

#[derive(Debug)]
pub struct Image<'a> {
    cpu1: Vec<Section<'a>>,
    cpu2: Vec<Section<'a>>,
    /// Only the runtime image can have a paging area.
    pub paging: Option<Paging<'a>>,
}

impl<'a> Image<'a> {
    pub fn cpu1(&self) -> &[Section<'a>] {
        &self.cpu1
    }

    pub fn cpu2(&self) -> &[Section<'a>] {
        &self.cpu2
    }
}

#[derive(Debug)]
pub struct ParsedFirmware<'a> {
    pub build: u32,
    pub init: Image<'a>,
    pub runtime: Image<'a>,
}

#[derive(Default)]
struct Sections<'a> {
    list: Vec<Section<'a>>,
    cpu2_start: Option<usize>,
    paging_start: Option<usize>,
}

impl<'a> Sections<'a> {
    fn push(&mut self, body: &'a [u8]) -> Result<(), FirmwareError> {
        let (addr, data) = body.split_at_checked(4).ok_or(FirmwareError::SectionSize)?;
        let dst_addr = word(addr);
        let count = self.list.len();
        match dst_addr {
            CPU1_CPU2_SEPARATOR_SECTION => {
                if !data.is_empty() || count == 0 || self.cpu2_start.is_some() {
                    return Err(FirmwareError::CpuLayout);
                }
                self.cpu2_start = Some(count);
            }
            PAGING_SEPARATOR_SECTION => {
                if !data.is_empty()
                    || self.paging_start.is_some()
                    || self.cpu2_start.is_none_or(|start| start >= count)
                {
                    return Err(FirmwareError::PagingLayout);
                }
                self.paging_start = Some(count);
            }
            _ => {
                if data.is_empty() || dst_addr.checked_add(data.len() as u32).is_none() {
                    return Err(FirmwareError::SectionSize);
                }
                if let Some(start) = self.paging_start {
                    if count - start >= 2 {
                        return Err(FirmwareError::PagingLayout);
                    }
                } else if count - self.cpu2_start.unwrap_or(0) >= MAX_CPU_SECTIONS {
                    return Err(FirmwareError::CpuLayout);
                }
                self.list.push(Section { dst_addr, data });
            }
        }
        Ok(())
    }

    fn finish(mut self, paging_bytes: Option<usize>) -> Result<Image<'a>, FirmwareError> {
        let split = self.cpu2_start.ok_or(FirmwareError::CpuLayout)?;
        let paging = match (self.paging_start, paging_bytes) {
            (None, None) => None,
            (Some(start), Some(size)) => {
                let &[css, pages] = &self.list[start..] else {
                    return Err(FirmwareError::PagingLayout);
                };
                if css.data.len() > PAGE_BYTES || pages.data.len() != size {
                    return Err(FirmwareError::PagingSize);
                }
                self.list.truncate(start);
                Some(Paging { css, pages })
            }
            _ => return Err(FirmwareError::PagingLayout),
        };
        if split == self.list.len() {
            return Err(FirmwareError::CpuLayout);
        }
        let cpu2 = self.list.split_off(split);
        Ok(Image {
            cpu1: self.list,
            cpu2,
            paging,
        })
    }
}

// Callers have split off a fixed-width field or checked the complete record.
fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Check one complete Intel TLV file. INIT and runtime records may be interleaved.
/// Skip unrelated record types only after validating the payload and its padding.
pub fn parse_tlv_firmware(bytes: &[u8]) -> Result<ParsedFirmware<'_>, FirmwareError> {
    let (header, mut rest) = bytes
        .split_at_checked(IWL_TLV_HEADER_LEN)
        .ok_or(FirmwareError::Header)?;
    if word(header) != 0 || word(&header[4..]) != IWL_TLV_UCODE_MAGIC {
        return Err(FirmwareError::Header);
    }
    let mut init = Sections::default();
    let mut runtime = Sections::default();
    let mut dual_cpu = false;
    let mut paging_bytes = None;
    let mut new_version = false;
    while !rest.is_empty() {
        let (tlv, tail) = rest
            .split_at_checked(8)
            .ok_or(FirmwareError::TruncatedTlv)?;
        let len = word(&tlv[4..]) as usize;
        let (body, tail) = tail
            .split_at_checked(len)
            .ok_or(FirmwareError::TruncatedTlv)?;
        let padding = (4 - len % 4) % 4;
        rest = tail.get(padding..).ok_or(FirmwareError::TruncatedTlv)?;
        match word(tlv) {
            IWL_UCODE_TLV_SEC_INIT | SECURE_SEC_INIT => init.push(body)?,
            IWL_UCODE_TLV_SEC_RT | SECURE_SEC_RT => runtime.push(body)?,
            NUM_OF_CPU => {
                if dual_cpu || len != 4 || word(body) != 2 {
                    return Err(FirmwareError::CpuCount);
                }
                dual_cpu = true;
            }
            PAGING => {
                if paging_bytes.is_some() || len != 4 {
                    return Err(FirmwareError::PagingSize);
                }
                let size = word(body) as usize;
                if size == 0 || size > MAX_PAGING_BYTES || !size.is_multiple_of(PAGE_BYTES) {
                    return Err(FirmwareError::PagingSize);
                }
                paging_bytes = Some(size);
            }
            IWL_UCODE_TLV_API_CHANGES_SET => {
                if len != 8 {
                    return Err(FirmwareError::InvalidTlv);
                }
                if word(body) == 0 {
                    new_version |= word(&body[4..]) & API_NEW_VERSION != 0;
                }
            }
            _ => {}
        }
    }
    // The old header packs major/minor/API/serial. New headers store just the API.
    let version = word(&header[72..]);
    let api = if new_version {
        version
    } else {
        (version >> 8) & 0xff
    };
    if api != u32::from(PROFILE.api) {
        return Err(FirmwareError::Api);
    }
    if !dual_cpu {
        return Err(FirmwareError::CpuCount);
    }
    Ok(ParsedFirmware {
        build: word(&header[76..]),
        init: init.finish(None)?,
        runtime: runtime.finish(paging_bytes)?,
    })
}

#[cfg(test)]
mod tests;
