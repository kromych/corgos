//! UEFI Runtime Services NVRAM variable ABI, GUID parsing, and `EFI_LOAD_OPTION` decoder
//! (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

pub const EFI_VAR_OP_GET: u64 = 0;
pub const EFI_VAR_OP_NEXT: u64 = 1;
pub const EFI_VAR_OP_SET: u64 = 2;
pub const EFI_VAR_OP_QUERY_INFO: u64 = 3;

/// Maximum UTF-8 variable name length accepted by `SYS_EFI_VAR` (255 UTF-16 code units).
pub const EFI_VAR_MAX_NAME_BYTES: usize = 255;
/// Maximum raw variable payload accepted by `SYS_EFI_VAR` (fits inside 8 KiB `<4 GiB` scratch).
pub const EFI_VAR_MAX_DATA_BYTES: usize = 7168;

/// UEFI variable attribute bitflags (UEFI 2.10 §8.2).
pub const EFI_VARIABLE_NON_VOLATILE: u32 = 0x0000_0001;
pub const EFI_VARIABLE_BOOTSERVICE_ACCESS: u32 = 0x0000_0002;
pub const EFI_VARIABLE_RUNTIME_ACCESS: u32 = 0x0000_0004;
pub const EFI_VARIABLE_HARDWARE_ERROR_RECORD: u32 = 0x0000_0008;
pub const EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS: u32 = 0x0000_0010;
pub const EFI_VARIABLE_TIME_BASED_AUTH_WRITE: u32 = 0x0000_0020;
pub const EFI_VARIABLE_APPEND_WRITE: u32 = 0x0000_0040;
pub const EFI_VARIABLE_DEFAULT_NV_BS_RT: u32 =
    EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;

/// Standard 64-bit `EFI_STATUS` error values (high bit set on error).
pub const EFI_SUCCESS: u64 = 0;
pub const EFI_ERR_BIT: u64 = 1u64 << 63;
pub const EFI_INVALID_PARAMETER: u64 = EFI_ERR_BIT | 2;
pub const EFI_UNSUPPORTED: u64 = EFI_ERR_BIT | 3;
pub const EFI_BUFFER_TOO_SMALL: u64 = EFI_ERR_BIT | 5;
pub const EFI_DEVICE_ERROR: u64 = EFI_ERR_BIT | 7;
pub const EFI_WRITE_PROTECTED: u64 = EFI_ERR_BIT | 8;
pub const EFI_OUT_OF_RESOURCES: u64 = EFI_ERR_BIT | 9;
pub const EFI_NOT_FOUND: u64 = EFI_ERR_BIT | 14;
pub const EFI_ACCESS_DENIED: u64 = EFI_ERR_BIT | 15;
pub const EFI_SECURITY_VIOLATION: u64 = EFI_ERR_BIT | 26;

/// Well-known UEFI mixed-endian vendor GUIDs.
/// `EFI_GLOBAL_VARIABLE`: `8be4df61-93ca-11d2-aa0d-00e098032b8c`.
pub const EFI_GLOBAL_VARIABLE_GUID: [u8; 16] = [
    0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C,
];
/// `CORGOS_VENDOR_GUID`: `7d4a6c21-91f8-4e0c-b23e-5a8d1f4c9031`.
pub const CORGOS_VENDOR_GUID: [u8; 16] = [
    0x21, 0x6C, 0x4A, 0x7D, 0xF8, 0x91, 0x0C, 0x4E, 0xB2, 0x3E, 0x5A, 0x8D, 0x1F, 0x4C, 0x90, 0x31,
];
/// `EFI_IMAGE_SECURITY_DATABASE_GUID`: `d719b2cb-3d3a-4596-a3bc-dad00e67656f`.
pub const EFI_IMAGE_SECURITY_DB_GUID: [u8; 16] = [
    0xCB, 0xB2, 0x19, 0xD7, 0x3A, 0x3D, 0x96, 0x45, 0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F,
];
/// `MICROSOFT_VENDOR_GUID`: `77fa9abd-0359-4d32-bd60-28f4e78f784b`.
pub const MICROSOFT_VENDOR_GUID: [u8; 16] = [
    0xBD, 0x9A, 0xFA, 0x77, 0x59, 0x03, 0x32, 0x4D, 0xBD, 0x60, 0x28, 0xF4, 0xE7, 0x8F, 0x78, 0x4B,
];
/// `SHIM_LOCK_GUID`: `605dab50-e046-4300-abb6-3dd810dd8b23`.
pub const SHIM_LOCK_GUID: [u8; 16] = [
    0x50, 0xAB, 0x5D, 0x60, 0x46, 0xE0, 0x00, 0x43, 0xAB, 0xB6, 0x3D, 0xD8, 0x10, 0xDD, 0x8B, 0x23,
];
/// `SYSTEMD_BOOT_GUID`: `4a67b082-0a4c-41cf-b6c7-440b29bb8c4f`.
pub const SYSTEMD_BOOT_GUID: [u8; 16] = [
    0x82, 0xB0, 0x67, 0x4A, 0x4C, 0x0A, 0xCF, 0x41, 0xB6, 0xC7, 0x44, 0x0B, 0x29, 0xBB, 0x8C, 0x4F,
];

/// In-out request descriptor passed to `SYS_EFI_VAR` (`GET`, `NEXT`, `SET`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct EfiVarReq {
    pub guid: [u8; 16],
    pub name_va: u64,
    pub name_len: u32,
    pub name_cap: u32,
    pub data_va: u64,
    pub data_len: u32,
    pub data_cap: u32,
    pub attributes: u32,
    pub _pad: u32,
    pub efi_status: u64,
}

/// Output structure filled by `SYS_EFI_VAR(..., EFI_VAR_OP_QUERY_INFO, ...)`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct EfiVarStorageInfo {
    pub attributes: u32,
    pub supported: u32,
    pub max_storage_bytes: u64,
    pub remaining_storage_bytes: u64,
    pub max_variable_bytes: u64,
    pub efi_status: u64,
}

/// Human-readable label for a 64-bit `EFI_STATUS` code.
pub const fn efi_status_name(status: u64) -> &'static str {
    match status {
        EFI_SUCCESS => "EFI_SUCCESS",
        EFI_INVALID_PARAMETER => "EFI_INVALID_PARAMETER",
        EFI_UNSUPPORTED => "EFI_UNSUPPORTED",
        EFI_BUFFER_TOO_SMALL => "EFI_BUFFER_TOO_SMALL",
        EFI_DEVICE_ERROR => "EFI_DEVICE_ERROR",
        EFI_WRITE_PROTECTED => "EFI_WRITE_PROTECTED",
        EFI_OUT_OF_RESOURCES => "EFI_OUT_OF_RESOURCES",
        EFI_NOT_FOUND => "EFI_NOT_FOUND",
        EFI_ACCESS_DENIED => "EFI_ACCESS_DENIED",
        EFI_SECURITY_VIOLATION => "EFI_SECURITY_VIOLATION",
        _ => "EFI_ERROR",
    }
}

/// Resolve a symbolic alias (`global`, `corgos`, `sec`, `ms`, `shim`, `systemd`) or
/// canonical `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` UUID string into a UEFI mixed-endian GUID.
pub fn parse_guid(s: &str) -> Option<[u8; 16]> {
    let trimmed = s.trim();
    if trimmed.eq_ignore_ascii_case("global") || trimmed.eq_ignore_ascii_case("efi") {
        return Some(EFI_GLOBAL_VARIABLE_GUID);
    }
    if trimmed.eq_ignore_ascii_case("corgos") {
        return Some(CORGOS_VENDOR_GUID);
    }
    if trimmed.eq_ignore_ascii_case("sec") || trimmed.eq_ignore_ascii_case("security") {
        return Some(EFI_IMAGE_SECURITY_DB_GUID);
    }
    if trimmed.eq_ignore_ascii_case("ms") || trimmed.eq_ignore_ascii_case("microsoft") {
        return Some(MICROSOFT_VENDOR_GUID);
    }
    if trimmed.eq_ignore_ascii_case("shim") {
        return Some(SHIM_LOCK_GUID);
    }
    if trimmed.eq_ignore_ascii_case("systemd") {
        return Some(SYSTEMD_BOOT_GUID);
    }
    let b = trimmed.as_bytes();
    if b.len() != 36 || b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
        return None;
    }
    let hex_byte = |hi: u8, lo: u8| -> Option<u8> {
        let h = match hi {
            b'0'..=b'9' => hi - b'0',
            b'a'..=b'f' => hi - b'a' + 10,
            b'A'..=b'F' => hi - b'A' + 10,
            _ => return None,
        };
        let l = match lo {
            b'0'..=b'9' => lo - b'0',
            b'a'..=b'f' => lo - b'a' + 10,
            b'A'..=b'F' => lo - b'A' + 10,
            _ => return None,
        };
        Some((h << 4) | l)
    };
    let mut raw = [0u8; 16];
    // Data1 (4 bytes little-endian)
    raw[3] = hex_byte(b[0], b[1])?;
    raw[2] = hex_byte(b[2], b[3])?;
    raw[1] = hex_byte(b[4], b[5])?;
    raw[0] = hex_byte(b[6], b[7])?;
    // Data2 (2 bytes little-endian)
    raw[5] = hex_byte(b[9], b[10])?;
    raw[4] = hex_byte(b[11], b[12])?;
    // Data3 (2 bytes little-endian)
    raw[7] = hex_byte(b[14], b[15])?;
    raw[6] = hex_byte(b[16], b[17])?;
    // Data4[0..2] (big-endian)
    raw[8] = hex_byte(b[19], b[20])?;
    raw[9] = hex_byte(b[21], b[22])?;
    // Data4[2..8] (big-endian)
    for i in 0..6 {
        raw[10 + i] = hex_byte(b[24 + i * 2], b[25 + i * 2])?;
    }
    Some(raw)
}

/// Format a 16-byte UEFI mixed-endian GUID into canonical lowercase ASCII `36`-byte UUID form.
pub fn format_guid(g: &[u8; 16]) -> [u8; 36] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [b'-'; 36];
    let put = |buf: &mut [u8; 36], pos: usize, val: u8| {
        buf[pos] = HEX[(val >> 4) as usize];
        buf[pos + 1] = HEX[(val & 0xF) as usize];
    };
    put(&mut out, 0, g[3]);
    put(&mut out, 2, g[2]);
    put(&mut out, 4, g[1]);
    put(&mut out, 6, g[0]);
    put(&mut out, 9, g[5]);
    put(&mut out, 11, g[4]);
    put(&mut out, 14, g[7]);
    put(&mut out, 16, g[6]);
    put(&mut out, 19, g[8]);
    put(&mut out, 21, g[9]);
    for i in 0..6 {
        put(&mut out, 24 + i * 2, g[10 + i]);
    }
    out
}

/// Return a short vendor label for known UEFI GUIDs, if recognized.
pub fn known_guid_label(g: &[u8; 16]) -> Option<&'static str> {
    if *g == EFI_GLOBAL_VARIABLE_GUID {
        Some("EFI_GLOBAL")
    } else if *g == CORGOS_VENDOR_GUID {
        Some("CORGOS")
    } else if *g == EFI_IMAGE_SECURITY_DB_GUID {
        Some("EFI_SEC_DB")
    } else if *g == MICROSOFT_VENDOR_GUID {
        Some("MICROSOFT")
    } else if *g == SHIM_LOCK_GUID {
        Some("SHIM")
    } else if *g == SYSTEMD_BOOT_GUID {
        Some("SYSTEMD")
    } else {
        None
    }
}

/// Decoded header of a UEFI `EFI_LOAD_OPTION` (`BootXXXX` variable payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EfiLoadOptionHeader<'a> {
    pub attributes: u32,
    pub active: bool,
    pub desc_utf16_bytes: &'a [u8],
    pub device_path: &'a [u8],
    pub optional_data: &'a [u8],
}

/// Parse an `EFI_LOAD_OPTION` (`Boot0000..BootFFFF`) variable payload.
pub fn parse_load_option(data: &[u8]) -> Option<EfiLoadOptionHeader<'_>> {
    if data.len() < 8 {
        return None;
    }
    let attributes = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let dp_len = u16::from_le_bytes([data[4], data[5]]) as usize;
    let mut pos = 6usize;
    let desc_start = pos;
    let mut found_nul = false;
    while pos + 2 <= data.len() {
        let ch = u16::from_le_bytes([data[pos], data[pos + 1]]);
        if ch == 0 {
            found_nul = true;
            break;
        }
        pos += 2;
    }
    if !found_nul {
        return None;
    }
    let desc_utf16_bytes = &data[desc_start..pos];
    pos += 2; // Skip UTF-16 NUL terminator
    if pos + dp_len > data.len() {
        return None;
    }
    let device_path = &data[pos..pos + dp_len];
    let optional_data = &data[pos + dp_len..];
    Some(EfiLoadOptionHeader {
        attributes,
        active: (attributes & 0x1) != 0,
        desc_utf16_bytes,
        device_path,
        optional_data,
    })
}

/// Extract the first UEFI Media File Path node (`type=4, subtype=4`) UTF-16LE bytes from a Device Path.
pub fn find_device_path_file_utf16(dp: &[u8]) -> Option<&[u8]> {
    let mut off = 0usize;
    while off + 4 <= dp.len() {
        let ty = dp[off];
        let sub = dp[off + 1];
        let len = u16::from_le_bytes([dp[off + 2], dp[off + 3]]) as usize;
        if len < 4 || off + len > dp.len() {
            break;
        }
        if ty == 0x7F && sub == 0xFF {
            break;
        }
        if ty == 0x04 && sub == 0x04 && len > 4 {
            return Some(&dp[off + 4..off + len]);
        }
        off += len;
    }
    None
}

/// Extract the first GPT Hard Drive partition `(part_num, part_guid)` from a Device Path (`type=4, subtype=1`).
pub fn find_device_path_gpt(dp: &[u8]) -> Option<(u32, [u8; 16])> {
    let mut off = 0usize;
    while off + 4 <= dp.len() {
        let ty = dp[off];
        let sub = dp[off + 1];
        let len = u16::from_le_bytes([dp[off + 2], dp[off + 3]]) as usize;
        if len < 4 || off + len > dp.len() {
            break;
        }
        if ty == 0x7F && sub == 0xFF {
            break;
        }
        if ty == 0x04 && sub == 0x01 && len >= 42 && dp[off + 40] == 0x02 && dp[off + 41] == 0x02 {
            let part_num =
                u32::from_le_bytes([dp[off + 4], dp[off + 5], dp[off + 6], dp[off + 7]]);
            let mut guid = [0u8; 16];
            guid.copy_from_slice(&dp[off + 24..off + 40]);
            return Some((part_num, guid));
        }
        off += len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_guid_roundtrip_and_aliases() {
        let g = parse_guid("8be4df61-93ca-11d2-aa0d-00e098032b8c").unwrap();
        assert_eq!(g, EFI_GLOBAL_VARIABLE_GUID);
        let fmt = format_guid(&g);
        assert_eq!(core::str::from_utf8(&fmt).unwrap(), "8be4df61-93ca-11d2-aa0d-00e098032b8c");
        assert_eq!(parse_guid("global"), Some(EFI_GLOBAL_VARIABLE_GUID));
        assert_eq!(parse_guid("corgos"), Some(CORGOS_VENDOR_GUID));
        assert_eq!(
            core::str::from_utf8(&format_guid(&CORGOS_VENDOR_GUID)).unwrap(),
            "7d4a6c21-91f8-4e0c-b23e-5a8d1f4c9031"
        );
        assert_eq!(known_guid_label(&EFI_GLOBAL_VARIABLE_GUID), Some("EFI_GLOBAL"));
        assert!(parse_guid("bad-guid").is_none());
    }

    #[test]
    fn test_parse_load_option_and_file_path() {
        // Attributes=1 (ACTIVE), FilePathListLength=22, Desc="CorgOS\0", FilePath node="\EFI\C" + End node
        let mut raw = [0u8; 64];
        raw[0..4].copy_from_slice(&1u32.to_le_bytes());
        let dp_len: u16 = 18 + 4;
        raw[4..6].copy_from_slice(&dp_len.to_le_bytes());
        let desc = [b'C' as u16, b'o' as u16, b'r' as u16, b'g' as u16, 0];
        let mut p = 6;
        for &c in &desc {
            raw[p..p + 2].copy_from_slice(&c.to_le_bytes());
            p += 2;
        }
        // Media File Path node (type=4, subtype=4, len=18: 4 hdr + 7 u16)
        raw[p] = 4;
        raw[p + 1] = 4;
        raw[p + 2..p + 4].copy_from_slice(&18u16.to_le_bytes());
        let fpath = [b'\\' as u16, b'E' as u16, b'F' as u16, b'I' as u16, b'\\' as u16, b'C' as u16, 0];
        for (i, &c) in fpath.iter().enumerate() {
            raw[p + 4 + i * 2..p + 6 + i * 2].copy_from_slice(&c.to_le_bytes());
        }
        p += 18;
        // End of Device Path node
        raw[p] = 0x7F;
        raw[p + 1] = 0xFF;
        raw[p + 2..p + 4].copy_from_slice(&4u16.to_le_bytes());
        p += 4;

        let parsed = parse_load_option(&raw[..p]).expect("parse load option");
        assert!(parsed.active);
        assert_eq!(parsed.desc_utf16_bytes.len(), 8);
        let fp = find_device_path_file_utf16(parsed.device_path).expect("file path node");
        assert_eq!(fp.len(), 14);
    }
}
