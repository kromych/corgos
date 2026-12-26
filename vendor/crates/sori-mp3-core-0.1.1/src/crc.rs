//! MPEG audio frame CRC-16 (ISO/IEC 11172-3 §2.4.3.1, Annex A "CRC"; DECISIONS D-0016,
//! D-0053 ⑦): generator `x^16 + x^15 + x^2 + 1` (`0x8005`), initial value `0xFFFF`, bits
//! MSB first, no reflection, no final XOR (the "CRC-16/CMS" parameter set).
//!
//! For Layer III the protected bits are the last 16 bits of the header (bytes 2, 3) and the
//! whole side info; the 16-bit check word follows the header (bytes 4, 5). Shared by the
//! decoder (checking, `crc_ok`) and the encoder (writing).

use crate::header::FrameHeader;

/// Generator polynomial without the `x^16` term.
pub const CRC16_MPEG_POLY: u16 = 0x8005;
/// Initial register value.
pub const CRC16_MPEG_INIT: u16 = 0xFFFF;

/// Continue a CRC-16 (`0x8005`, MSB first) over `data`, starting from register `crc`.
#[must_use]
pub const fn crc16_mpeg_update(mut crc: u16, data: &[u8]) -> u16 {
    let mut i = 0;
    while i < data.len() {
        crc ^= (data[i] as u16) << 8;
        let mut b = 0;
        while b < 8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ CRC16_MPEG_POLY
            } else {
                crc << 1
            };
            b += 1;
        }
        i += 1;
    }
    crc
}

/// CRC-16 of `data` from the initial value `0xFFFF`.
#[must_use]
pub const fn crc16_mpeg(data: &[u8]) -> u16 {
    crc16_mpeg_update(CRC16_MPEG_INIT, data)
}

/// CRC a Layer III frame should carry: header bytes 2, 3 followed by the side info.
/// `None` if `frame` is too short to hold its header, check word and side info.
#[must_use]
pub fn layer3_frame_crc(header: &FrameHeader, frame: &[u8]) -> Option<u16> {
    let si_start = header.side_info_offset();
    let si = frame.get(si_start..si_start + header.side_info_len())?;
    let h = frame.get(2..4)?;
    Some(crc16_mpeg_update(crc16_mpeg(h), si))
}

/// Check the CRC of a Layer III frame (D-0016). `None` when the frame is not CRC
/// protected or too short to check; otherwise whether the stored word matches.
#[must_use]
pub fn layer3_crc_ok(header: &FrameHeader, frame: &[u8]) -> Option<bool> {
    if !header.crc_protected {
        return None;
    }
    let stored = frame.get(4..6)?;
    let stored = u16::from_be_bytes([stored[0], stored[1]]);
    Some(layer3_frame_crc(header, frame)? == stored)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_value_of_the_parameter_set() {
        // CRC-16/CMS (poly 0x8005, init 0xFFFF, no reflection, no xorout): check = 0xAEE7.
        assert_eq!(crc16_mpeg(b"123456789"), 0xAEE7);
        assert_eq!(crc16_mpeg(&[]), 0xFFFF);
        // Splitting the input does not change the result.
        assert_eq!(crc16_mpeg_update(crc16_mpeg(b"1234"), b"56789"), 0xAEE7);
    }

    #[test]
    fn hand_built_protected_frame() {
        // MPEG-1 Layer III 128 kbps 44.1 kHz mono with CRC (protection bit 0): 417 bytes,
        // side info 17 bytes at offset 6.
        let word: u32 = 0xFFFA_90C4;
        let h = FrameHeader::parse(word).unwrap();
        assert!(h.crc_protected);
        let mut f = [0u8; 417];
        f[..4].copy_from_slice(&word.to_be_bytes());
        for (i, b) in f[6..23].iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap().wrapping_mul(37);
        }
        // Bit-serial reference (shift register of Annex A) over the same 16 + 136 bits.
        let mut bits = alloc::vec::Vec::new();
        for byte in f[2..4].iter().chain(&f[6..23]) {
            for k in (0..8).rev() {
                bits.push((byte >> k) & 1);
            }
        }
        let mut reg: u16 = 0xFFFF;
        for bit in bits {
            let fb = u16::from(bit) ^ (reg >> 15);
            reg <<= 1;
            if fb == 1 {
                reg ^= 0x8005;
            }
        }
        assert_eq!(layer3_frame_crc(&h, &f), Some(reg));
        f[4..6].copy_from_slice(&reg.to_be_bytes());
        assert_eq!(layer3_crc_ok(&h, &f), Some(true));
        f[10] ^= 0x10; // one side-info bit flipped
        assert_eq!(layer3_crc_ok(&h, &f), Some(false));
        f[10] ^= 0x10;
        f[100] ^= 0xFF; // main data is not protected
        assert_eq!(layer3_crc_ok(&h, &f), Some(true));
        assert_eq!(layer3_crc_ok(&h, &f[..10]), None);
        // An unprotected header has nothing to check.
        let u = FrameHeader::parse(0xFFFB_90C4).unwrap();
        assert_eq!(layer3_crc_ok(&u, &f), None);
    }
}
