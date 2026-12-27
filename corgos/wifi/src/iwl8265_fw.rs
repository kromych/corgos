//! Intel Wireless-AC 8265/8275 API 36 firmware validation and bootstrap.
//!
//! See Intel's Linux iwlwifi cfg/8000.c, fw/file.h and fw/paging.c for the wire
//! format. The two processors have separate load sequences. Paging CSS
//! and data are for host memory and must stay out of both upload lists.
//! Only the digest-pinned image can reach the hardware transport.

use super::iwl7265_fw::{
    DefCalib, CPU1_CPU2_SEPARATOR_SECTION, IWL_TLV_HEADER_LEN, IWL_TLV_UCODE_MAGIC,
    IWL_UCODE_TLV_API_CHANGES_SET, IWL_UCODE_TLV_DEF_CALIB, IWL_UCODE_TLV_PHY_SKU,
    IWL_UCODE_TLV_SEC_INIT, IWL_UCODE_TLV_SEC_RT, MVM_ALIVE, MVM_ALIVE_STATUS_OK,
    PAGING_SEPARATOR_SECTION,
};
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

mod paging;
mod upload;
pub use paging::{PagingBlock, FW_PAGING_BLOCK_CMD, PAGING_GROUP};
pub use upload::{FhOperation, FhTransport, FH_CHUNK_BYTES};

pub const PCI_VENDOR_ID: u16 = 0x8086;
pub const PCI_DEVICE_ID: u16 = 0x24fd;
pub const FIRMWARE_PATH: &str = "/lib/firmware/iwlwifi-8265-36.ucode";

// linux-firmware 20251021, intel/iwlwifi/iwlwifi-8265-36.ucode, 36.c8e8e144.0.
// The firmware file is supplied separately by the operator.
pub const APPROVED_FIRMWARE_SIZE: usize = 2_432_528;
const APPROVED_SHA256: [u8; 32] = [
    0x13, 0x36, 0xaf, 0xcd, 0x02, 0x8e, 0xd0, 0x94, 0xd1, 0xfe, 0x33, 0x89, 0x3c, 0x84, 0xc2, 0x73,
    0xbb, 0x57, 0x11, 0xbe, 0x52, 0x97, 0x00, 0x40, 0x34, 0x4a, 0x75, 0xa1, 0x2f, 0x27, 0x6d, 0x56,
];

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
const FW_VERSION: u32 = 36;
const CMD_VERSIONS: u32 = 48;
const API_NEW_VERSION: u32 = 1 << 20; // API changes word zero
const PAGE_BYTES: usize = 4096;
const MAX_PAGING_BYTES: usize = 1024 * 1024;
// Reserve the all-ones value in each CPU's 16-bit load status for completion.
const MAX_CPU_SECTIONS: usize = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareError {
    UnapprovedImage,
    AliveLayout,
    AliveStatus,
    Header,
    Api,
    TruncatedTlv,
    InvalidTlv,
    CpuCount,
    CpuLayout,
    SectionSize,
    PagingLayout,
    PagingAddress,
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
    /// Both INIT and runtime in 36.c8e8e144.0 include host paging data.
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
    pub phy_sku: u32,
    pub init_calib: DefCalib,
    pub runtime_calib: DefCalib,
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
                // Intel separates CPUs by destination address. The API 36
                // file has 32 opaque bytes here and 4 on its paging marker.
                // Never submit either marker or its payload to the FH.
                if !matches!(data.len(), 0 | 32) || count == 0 || self.cpu2_start.is_some() {
                    return Err(FirmwareError::CpuLayout);
                }
                self.cpu2_start = Some(count);
            }
            PAGING_SEPARATOR_SECTION => {
                if !matches!(data.len(), 0 | 4)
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

/// Verify the complete file, including unrelated sections and trailing bytes,
/// before decoding any image-supplied transfer address. Structural parsing
/// remains private so callers cannot upload an unapproved API-compatible file.
pub fn parse_approved_firmware(bytes: &[u8]) -> Result<ParsedFirmware<'_>, FirmwareError> {
    if bytes.len() != APPROVED_FIRMWARE_SIZE || Sha256::digest(bytes).as_slice() != APPROVED_SHA256
    {
        return Err(FirmwareError::UnapprovedImage);
    }
    parse_tlv_firmware(bytes)
}

/// Check one complete Intel TLV file. INIT and runtime records may be interleaved.
/// Skip unrelated record types only after validating the payload and its padding.
fn parse_tlv_firmware(bytes: &[u8]) -> Result<ParsedFirmware<'_>, FirmwareError> {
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
    let mut new_version = None;
    let mut phy_sku = None;
    let mut calibration = [None; 3]; // regular, INIT, WoWLAN
    let mut version_seen = false;
    let mut commands_seen = false;
    let build = word(&header[76..]);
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
            IWL_UCODE_TLV_DEF_CALIB => {
                if len != 12 {
                    return Err(FirmwareError::InvalidTlv);
                }
                let slot = calibration
                    .get_mut(word(body) as usize)
                    .ok_or(FirmwareError::InvalidTlv)?;
                if slot.is_some() {
                    return Err(FirmwareError::InvalidTlv);
                }
                *slot = Some(DefCalib {
                    flow_trigger: word(&body[4..]),
                    event_trigger: word(&body[8..]),
                });
            }
            IWL_UCODE_TLV_PHY_SKU => {
                if len != 4 || phy_sku.is_some() || word(body) == 0 {
                    return Err(FirmwareError::InvalidTlv);
                }
                phy_sku = Some(word(body));
            }
            FW_VERSION => {
                if len != 12 || version_seen {
                    return Err(FirmwareError::InvalidTlv);
                }
                if word(body) != u32::from(PROFILE.api) || word(&body[4..]) != build {
                    return Err(FirmwareError::Api);
                }
                version_seen = true;
            }
            CMD_VERSIONS => {
                let (commands, remainder) = body.as_chunks::<4>();
                if commands_seen || !remainder.is_empty() {
                    return Err(FirmwareError::InvalidTlv);
                }
                // Legacy group API 36 lists ALIVE v3 in the command field.
                let mut alive = commands.iter().filter(|e| e[0] == MVM_ALIVE && e[1] == 0);
                if alive.next() != Some(&[MVM_ALIVE, 0, 3, 0]) || alive.next().is_some() {
                    return Err(FirmwareError::Api);
                }
                commands_seen = true;
            }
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
                    if new_version.is_some() {
                        return Err(FirmwareError::InvalidTlv);
                    }
                    new_version = Some(word(&body[4..]) & API_NEW_VERSION != 0);
                }
            }
            _ => {}
        }
    }
    // The old header packs major/minor/API/serial. New headers store just the API.
    let version = word(&header[72..]);
    let api = if new_version.unwrap_or(false) {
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
    if !version_seen || !commands_seen {
        return Err(FirmwareError::InvalidTlv);
    }
    let init_paging = if init.paging_start.is_some() {
        paging_bytes
    } else {
        None
    };
    Ok(ParsedFirmware {
        build,
        phy_sku: phy_sku.ok_or(FirmwareError::InvalidTlv)?,
        init_calib: calibration[1].ok_or(FirmwareError::InvalidTlv)?,
        runtime_calib: calibration[0].ok_or(FirmwareError::InvalidTlv)?,
        init: init.finish(init_paging)?,
        runtime: runtime.finish(paging_bytes)?,
    })
}

/// ALIVE v3 fields from Intel's fw/api/alive.h. The returned device pointers
/// are diagnostic values only and confer no authority to access memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alive {
    pub major: u32,
    pub minor: u32,
    pub rfkill: bool,
    pub scd_base: u32,
    pub error_event_table: u32,
}

/// Input starts at the response status, after the receive and command headers.
pub fn parse_alive_v3(payload: &[u8]) -> Result<Alive, FirmwareError> {
    // Status + flags (4), one LMAC (48), one UMAC (16).
    if payload.len() != 68 {
        return Err(FirmwareError::AliveLayout);
    }
    if u16::from_le_bytes([payload[0], payload[1]]) != MVM_ALIVE_STATUS_OK {
        return Err(FirmwareError::AliveStatus);
    }
    let scd_base = word(&payload[40..]);
    let error_event_table = word(&payload[20..]);
    if scd_base == 0 || (scd_base | error_event_table) & 3 != 0 {
        return Err(FirmwareError::AliveLayout);
    }
    Ok(Alive {
        major: word(&payload[4..]),
        minor: word(&payload[8..]),
        rfkill: payload[2] & 1 != 0,
        scd_base,
        error_event_table,
    })
}

#[cfg(test)]
mod tests;
