//! `ath10k` firmware (`firmware-6.bin`), board data (`board-2.bin`), segmented `"SGMT"`
//! image parser, and Bootloader Messaging Interface (BMI) command builders.

use alloc::string::String;
use alloc::vec::Vec;

pub const ATH10K_FIRMWARE_MAGIC: &[u8] = b"QCA-ATH10K\0";
pub const ATH10K_BOARD_MAGIC: &[u8] = b"QCA-ATH10K-BOARD\0";

pub const FW_IE_FW_VERSION: u32 = 0;
pub const FW_IE_TIMESTAMP: u32 = 1;
pub const FW_IE_FEATURES: u32 = 2;
pub const FW_IE_FW_IMAGE: u32 = 3;
pub const FW_IE_OTP_IMAGE: u32 = 4;
pub const FW_IE_WMI_OP_VERSION: u32 = 5;
pub const FW_IE_HTT_OP_VERSION: u32 = 6;
pub const FW_IE_FW_CODE_SWAP_IMAGE: u32 = 7;

pub const WMI_OP_VERSION_TLV: u32 = 4;
pub const HTT_OP_VERSION_TLV: u32 = 3;

pub const BD_IE_BOARD: u32 = 0;
pub const BD_IE_BOARD_EXT: u32 = 1;
pub const BD_IE_BOARD_NAME: u32 = 0;
pub const BD_IE_BOARD_DATA: u32 = 1;

// Firmware feature bit indices inside `FW_IE_FEATURES`
pub const FW_FEATURE_HAS_WMI_MGMT_TX: usize = 2;
pub const FW_FEATURE_IGNORE_OTP_RESULT: usize = 7;
pub const FW_FEATURE_SUPPORTS_SKIP_CLOCK_INIT: usize = 9;

// `"SGMT"` segmented firmware constants
pub const BMI_SGMTFILE_MAGIC_NUM: u32 = 0x544D_4753;
pub const BMI_SGMTFILE_DONE: u32 = 0xFFFF_FFFF;
pub const BMI_SGMTFILE_BDDATA: u32 = 0xFFFF_FFFE;
pub const BMI_SGMTFILE_BEGINADDR: u32 = 0xFFFF_FFFD;
pub const BMI_SGMTFILE_EXEC: u32 = 0xFFFF_FFFC;

// BMI command identifiers
pub const BMI_DONE: u32 = 1;
pub const BMI_READ_MEMORY: u32 = 2;
pub const BMI_WRITE_MEMORY: u32 = 3;
pub const BMI_EXECUTE: u32 = 4;
pub const BMI_SET_APP_START: u32 = 5;
pub const BMI_READ_SOC_REGISTER: u32 = 6;
pub const BMI_WRITE_SOC_REGISTER: u32 = 7;
pub const BMI_GET_TARGET_INFO: u32 = 8;
pub const BMI_LZ_STREAM_START: u32 = 13;
pub const BMI_LZ_DATA: u32 = 14;

pub const BMI_MAX_DATA_SIZE: usize = 256;
pub const BMI_CE_NUM_TO_TARG: usize = 0;
pub const BMI_CE_NUM_TO_HOST: usize = 1;

/// Parsed `ath10k` API-6 firmware container (`firmware-6.bin`).
#[derive(Debug)]
pub struct ParsedAth10kFirmware<'a> {
    pub version: String,
    pub features: u64,
    pub fw_image: &'a [u8],
    pub otp_image: Option<&'a [u8]>,
    pub wmi_op_version: u32,
    pub htt_op_version: u32,
}

impl ParsedAth10kFirmware<'_> {
    #[inline]
    pub fn has_feature(&self, bit: usize) -> bool {
        bit < 64 && ((self.features >> bit) & 1) != 0
    }
}

#[inline]
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Parse an `ath10k` `QCA-ATH10K` firmware blob (`firmware-6.bin`).
pub fn parse_firmware_blob(raw: &[u8]) -> Option<ParsedAth10kFirmware<'_>> {
    let magic_aligned = align4(ATH10K_FIRMWARE_MAGIC.len());
    if raw.len() < magic_aligned || &raw[..ATH10K_FIRMWARE_MAGIC.len()] != ATH10K_FIRMWARE_MAGIC {
        return None;
    }

    let mut version = String::new();
    let mut features = 0u64;
    let mut fw_image: Option<&[u8]> = None;
    let mut otp_image: Option<&[u8]> = None;
    let mut wmi_op_version = 0u32;
    let mut htt_op_version = 0u32;

    let mut off = magic_aligned;
    while off + 8 <= raw.len() {
        let id = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        let len = u32::from_le_bytes([raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7]])
            as usize;
        off += 8;
        let padded = align4(len);
        if off + padded > raw.len() {
            return None;
        }
        let body = &raw[off..off + len];
        match id {
            FW_IE_FW_VERSION => {
                let trimmed = body.split(|&b| b == 0).next().unwrap_or(body);
                if let Ok(s) = core::str::from_utf8(trimmed) {
                    version = String::from(s);
                }
            }
            FW_IE_FEATURES => {
                for (i, &b) in body.iter().take(8).enumerate() {
                    features |= (b as u64) << (i * 8);
                }
            }
            FW_IE_FW_IMAGE => fw_image = Some(body),
            FW_IE_OTP_IMAGE => otp_image = Some(body),
            FW_IE_WMI_OP_VERSION if len >= 4 => {
                wmi_op_version = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
            }
            FW_IE_HTT_OP_VERSION if len >= 4 => {
                htt_op_version = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
            }
            _ => {}
        }
        off += padded;
    }

    Some(ParsedAth10kFirmware {
        version,
        features,
        fw_image: fw_image?,
        otp_image,
        wmi_op_version,
        htt_op_version,
    })
}

/// One record from an uncompressed `"SGMT"` firmware image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SgmtRecord<'a> {
    Data { addr: u32, bytes: &'a [u8] },
    BeginAddr(u32),
    Done,
}

/// Parse an uncompressed `"SGMT"` firmware image into ordered target load records.
pub fn parse_sgmt_image(img: &[u8]) -> Option<Vec<SgmtRecord<'_>>> {
    if img.len() < 8 {
        return None;
    }
    let magic = u32::from_le_bytes([img[0], img[1], img[2], img[3]]);
    let flags = u32::from_le_bytes([img[4], img[5], img[6], img[7]]);
    if magic != BMI_SGMTFILE_MAGIC_NUM || flags != 0 {
        return None;
    }

    let mut out = Vec::new();
    let mut off = 8usize;
    while off + 8 <= img.len() {
        let addr = u32::from_le_bytes([img[off], img[off + 1], img[off + 2], img[off + 3]]);
        let len = u32::from_le_bytes([img[off + 4], img[off + 5], img[off + 6], img[off + 7]]);
        off += 8;
        match len {
            BMI_SGMTFILE_BEGINADDR => out.push(SgmtRecord::BeginAddr(addr)),
            BMI_SGMTFILE_DONE => {
                out.push(SgmtRecord::Done);
                break;
            }
            BMI_SGMTFILE_BDDATA | BMI_SGMTFILE_EXEC => return None,
            n => {
                let n = n as usize;
                if off + n > img.len() {
                    return None;
                }
                out.push(SgmtRecord::Data {
                    addr,
                    bytes: &img[off..off + n],
                });
                off += n;
            }
        }
    }
    Some(out)
}

/// Search an `ath10k` `board-2.bin` archive for the exact board name string (for example
/// `"bus=pci,vendor=168c,device=003e,subsystem-vendor=1a56,subsystem-device=143a"`).
pub fn find_board_in_board2<'a>(raw: &'a [u8], board_name: &str) -> Option<&'a [u8]> {
    let magic_aligned = align4(ATH10K_BOARD_MAGIC.len());
    if raw.len() < magic_aligned || &raw[..ATH10K_BOARD_MAGIC.len()] != ATH10K_BOARD_MAGIC {
        return None;
    }
    let want = board_name.as_bytes();
    let mut off = magic_aligned;
    while off + 8 <= raw.len() {
        let ie_id = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        let ie_len = u32::from_le_bytes([raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7]])
            as usize;
        off += 8;
        let padded = align4(ie_len);
        if off + padded > raw.len() {
            return None;
        }
        if ie_id == BD_IE_BOARD {
            let sub = &raw[off..off + ie_len];
            let mut soff = 0usize;
            let mut matched = false;
            while soff + 8 <= sub.len() {
                let sid = u32::from_le_bytes([sub[soff], sub[soff + 1], sub[soff + 2], sub[soff + 3]]);
                let slen = u32::from_le_bytes([
                    sub[soff + 4],
                    sub[soff + 5],
                    sub[soff + 6],
                    sub[soff + 7],
                ]) as usize;
                soff += 8;
                let spadded = align4(slen);
                if soff + spadded > sub.len() {
                    break;
                }
                let sbody = &sub[soff..soff + slen];
                match sid {
                    BD_IE_BOARD_NAME => matched = sbody == want,
                    BD_IE_BOARD_DATA if matched => return Some(sbody),
                    _ => {}
                }
                soff += spadded;
            }
        }
        off += padded;
    }
    None
}

// --- BMI wire-format builders and response parsers ---

pub fn build_bmi_done() -> [u8; 4] {
    BMI_DONE.to_le_bytes()
}

pub fn build_bmi_get_target_info() -> [u8; 4] {
    BMI_GET_TARGET_INFO.to_le_bytes()
}

pub fn parse_bmi_target_info(resp: &[u8]) -> Option<(u32, u32)> {
    if resp.len() < 12 {
        return None;
    }
    let version = u32::from_le_bytes([resp[4], resp[5], resp[6], resp[7]]);
    let target_type = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
    Some((version, target_type))
}

pub fn build_bmi_read_memory(addr: u32, len: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&BMI_READ_MEMORY.to_le_bytes());
    out[4..8].copy_from_slice(&addr.to_le_bytes());
    out[8..12].copy_from_slice(&len.to_le_bytes());
    out
}

pub fn build_bmi_write_memory(addr: u32, data: &[u8]) -> Vec<u8> {
    let padded = align4(data.len());
    let mut out = Vec::with_capacity(12 + padded);
    out.extend_from_slice(&BMI_WRITE_MEMORY.to_le_bytes());
    out.extend_from_slice(&addr.to_le_bytes());
    out.extend_from_slice(&(padded as u32).to_le_bytes());
    out.extend_from_slice(data);
    out.resize(12 + padded, 0);
    out
}

pub fn build_bmi_execute(addr: u32, param: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&BMI_EXECUTE.to_le_bytes());
    out[4..8].copy_from_slice(&addr.to_le_bytes());
    out[8..12].copy_from_slice(&param.to_le_bytes());
    out
}

pub fn build_bmi_set_app_start(addr: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&BMI_SET_APP_START.to_le_bytes());
    out[4..8].copy_from_slice(&addr.to_le_bytes());
    out
}

pub fn build_bmi_read_soc_reg(addr: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&BMI_READ_SOC_REGISTER.to_le_bytes());
    out[4..8].copy_from_slice(&addr.to_le_bytes());
    out
}

pub fn build_bmi_write_soc_reg(addr: u32, val: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&BMI_WRITE_SOC_REGISTER.to_le_bytes());
    out[4..8].copy_from_slice(&addr.to_le_bytes());
    out[8..12].copy_from_slice(&val.to_le_bytes());
    out
}

pub fn build_bmi_lz_stream_start(addr: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&BMI_LZ_STREAM_START.to_le_bytes());
    out[4..8].copy_from_slice(&addr.to_le_bytes());
    out
}

pub fn build_bmi_lz_data(chunk_aligned: &[u8]) -> Vec<u8> {
    let padded = align4(chunk_aligned.len());
    let mut out = Vec::with_capacity(8 + padded);
    out.extend_from_slice(&BMI_LZ_DATA.to_le_bytes());
    out.extend_from_slice(&(padded as u32).to_le_bytes());
    out.extend_from_slice(chunk_aligned);
    out.resize(8 + padded, 0);
    out
}
