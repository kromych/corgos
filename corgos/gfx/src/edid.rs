//! EDID 1.3/1.4 binary parser and display timing mode selector (`#![forbid(unsafe_code)]`).
//!
//! Extracts Detailed Timing Descriptors (DTDs), standard/established timings, and
//! monitor name strings from 128-byte EDID base blocks (and optional CEA-861
//! extension blocks) read over HDMI GMBUS I2C or DisplayPort I2C-over-AUX.

#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec::Vec;

pub const EDID_BLOCK_LEN: usize = 128;
pub const EDID_HEADER: [u8; 8] = [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];

/// Video timing mode used to program Intel Gen9/Gen9LP transcoders and PLLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayMode {
    pub width: u32,
    pub height: u32,
    pub pixel_clock_khz: u32,
    pub hsync_start: u32,
    pub hsync_end: u32,
    pub htotal: u32,
    pub vsync_start: u32,
    pub vsync_end: u32,
    pub vtotal: u32,
    pub hsync_pos: bool,
    pub vsync_pos: bool,
    pub refresh_hz: u32,
    pub preferred: bool,
}

impl DisplayMode {
/// Standard CTA 3840x2160@30 Hz (297.0 MHz) timing.
    pub const MODE_3840X2160_30: Self = Self {
        width: 3840,
        height: 2160,
        pixel_clock_khz: 297_000,
        hsync_start: 4016,
        hsync_end: 4104,
        htotal: 4400,
        vsync_start: 2168,
        vsync_end: 2178,
        vtotal: 2250,
        hsync_pos: true,
        vsync_pos: true,
        refresh_hz: 30,
        preferred: false,
    };

    /// Standard VESA/CTA 1920x1080@60 Hz (148.5 MHz) timing.
    pub const MODE_1920X1080_60: Self = Self {
        width: 1920,
        height: 1080,
        pixel_clock_khz: 148_500,
        hsync_start: 2008,
        hsync_end: 2052,
        htotal: 2200,
        vsync_start: 1084,
        vsync_end: 1089,
        vtotal: 1125,
        hsync_pos: true,
        vsync_pos: true,
        refresh_hz: 60,
        preferred: false,
    };

    /// Standard CTA 1280x720@60 Hz (74.25 MHz) timing.
    pub const MODE_1280X720_60: Self = Self {
        width: 1280,
        height: 720,
        pixel_clock_khz: 74_250,
        hsync_start: 1390,
        hsync_end: 1430,
        htotal: 1650,
        vsync_start: 725,
        vsync_end: 730,
        vtotal: 750,
        hsync_pos: true,
        vsync_pos: true,
        refresh_hz: 60,
        preferred: false,
    };

    /// Standard VESA 1024x768@60 Hz (65.0 MHz) timing.
    pub const MODE_1024X768_60: Self = Self {
        width: 1024,
        height: 768,
        pixel_clock_khz: 65_000,
        hsync_start: 1048,
        hsync_end: 1184,
        htotal: 1344,
        vsync_start: 771,
        vsync_end: 777,
        vtotal: 806,
        hsync_pos: false,
        vsync_pos: false,
        refresh_hz: 60,
        preferred: false,
    };

    /// Standard VESA 640x480@60 Hz (25.175 MHz) safe fallback timing.
    pub const MODE_640X480_60: Self = Self {
        width: 640,
        height: 480,
        pixel_clock_khz: 25_175,
        hsync_start: 656,
        hsync_end: 752,
        htotal: 800,
        vsync_start: 490,
        vsync_end: 492,
        vtotal: 525,
        hsync_pos: false,
        vsync_pos: false,
        refresh_hz: 60,
        preferred: false,
    };

    /// 64-byte-aligned linear framebuffer stride in pixels (32 bpp XRGB8888).
    #[inline]
    pub const fn aligned_stride_pixels(&self) -> u32 {
        (self.width + 15) & !15
    }

    /// Required linear framebuffer size in bytes (32 bpp, 64-byte row alignment).
    #[inline]
    pub const fn fb_bytes(&self) -> u64 {
        (self.aligned_stride_pixels() as u64) * (self.height as u64) * 4
    }

    /// Basic geometric sanity checks so malformed EDID timings cannot hang a transcoder.
    pub const fn is_valid(&self) -> bool {
        self.width >= 640
            && self.width <= 4096
            && self.height >= 480
            && self.height <= 2160
            && self.pixel_clock_khz >= 25_000
            && self.pixel_clock_khz <= 600_000
            && self.hsync_start > self.width
            && self.hsync_end > self.hsync_start
            && self.htotal > self.hsync_end
            && self.vsync_start > self.height
            && self.vsync_end > self.vsync_start
            && self.vtotal > self.vsync_end
    }
}

/// Parsed EDID monitor descriptor and extracted progressive display modes.
#[derive(Debug, Clone)]
pub struct ParsedEdid {
    pub manufacturer: [u8; 3],
    pub product_code: u16,
    pub name: String,
    pub digital: bool,
    pub modes: Vec<DisplayMode>,
}

/// Verify the 8-byte EDID magic header and modulo-256 checksum.
pub fn validate_edid_block(block: &[u8]) -> bool {
    if block.len() < EDID_BLOCK_LEN || block[..8] != EDID_HEADER {
        return false;
    }
    let sum = block[..EDID_BLOCK_LEN]
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    sum == 0
}

/// Decode one 18-byte EDID Detailed Timing Descriptor (DTD) into a progressive `DisplayMode`.
pub fn parse_dtd(d: &[u8], preferred: bool) -> Option<DisplayMode> {
    if d.len() < 18 {
        return None;
    }
    let clk_10khz = u16::from_le_bytes([d[0], d[1]]) as u32;
    if clk_10khz == 0 {
        return None;
    }
    // Reject interlaced modes (byte 17 bit 7).
    if (d[17] & 0x80) != 0 {
        return None;
    }
    let hactive = (d[2] as u32) | (((d[4] as u32) & 0xF0) << 4);
    let hblank = (d[3] as u32) | (((d[4] as u32) & 0x0F) << 8);
    let vactive = (d[5] as u32) | (((d[7] as u32) & 0xF0) << 4);
    let vblank = (d[6] as u32) | (((d[7] as u32) & 0x0F) << 8);
    let hsync_off = (d[8] as u32) | (((d[11] as u32) & 0xC0) << 2);
    let hsync_w = (d[9] as u32) | (((d[11] as u32) & 0x30) << 4);
    let vsync_off = (((d[10] as u32) >> 4) & 0x0F) | (((d[11] as u32) & 0x0C) << 2);
    let vsync_w = ((d[10] as u32) & 0x0F) | (((d[11] as u32) & 0x03) << 4);

    let pixel_clock_khz = clk_10khz * 10;
    let htotal = hactive + hblank;
    let vtotal = vactive + vblank;
    let hsync_start = hactive + hsync_off;
    let hsync_end = hsync_start + hsync_w;
    let vsync_start = vactive + vsync_off;
    let vsync_end = vsync_start + vsync_w;
    let hsync_pos = (d[17] & 0x02) != 0;
    let vsync_pos = (d[17] & 0x04) != 0;

    let denom = (htotal as u64).saturating_mul(vtotal as u64);
    let refresh_hz = (pixel_clock_khz as u64 * 1000 + denom / 2)
        .checked_div(denom)
        .unwrap_or(60) as u32;

    let mode = DisplayMode {
        width: hactive,
        height: vactive,
        pixel_clock_khz,
        hsync_start,
        hsync_end,
        htotal,
        vsync_start,
        vsync_end,
        vtotal,
        hsync_pos,
        vsync_pos,
        refresh_hz,
        preferred,
    };
    if mode.is_valid() {
        Some(mode)
    } else {
        None
    }
}

/// Parse a 128-byte EDID 1.3/1.4 base block.
pub fn parse_edid(block: &[u8]) -> Option<ParsedEdid> {
    if !validate_edid_block(block) {
        return None;
    }
    let mfg_raw = u16::from_be_bytes([block[8], block[9]]);
    let c0 = (((mfg_raw >> 10) & 0x1F) as u8).saturating_add(b'@');
    let c1 = (((mfg_raw >> 5) & 0x1F) as u8).saturating_add(b'@');
    let c2 = ((mfg_raw & 0x1F) as u8).saturating_add(b'@');
    let product_code = u16::from_le_bytes([block[10], block[11]]);
    let digital = (block[20] & 0x80) != 0;

    let mut name = String::new();
    let mut modes = Vec::new();
    for slot in 0..4usize {
        let off = 54 + slot * 18;
        let desc = &block[off..off + 18];
        if desc[0] == 0 && desc[1] == 0 {
            // Monitor Display Name descriptor (tag 0xFC).
            if desc[2] == 0 && desc[3] == 0xFC {
                for &b in &desc[5..18] {
                    if b == 0x0A || b == 0x00 {
                        break;
                    }
                    if (0x20..=0x7E).contains(&b) {
                        name.push(b as char);
                    }
                }
                while name.ends_with(' ') {
                    name.pop();
                }
            }
        } else if let Some(m) = parse_dtd(desc, slot == 0) {
            modes.push(m);
        }
    }

    // Add established fallback timings if present in EDID bytes 35..36.
    if (block[36] & 0x08) != 0 && !modes.iter().any(|m| m.width == 1024 && m.height == 768) {
        modes.push(DisplayMode::MODE_1024X768_60);
    }
    if (block[35] & 0x20) != 0 && !modes.iter().any(|m| m.width == 640 && m.height == 480) {
        modes.push(DisplayMode::MODE_640X480_60);
    }

    // Also inspect standard timings (bytes 38..54) for 1080p / 720p fallbacks.
    for i in 0..8usize {
        let b0 = block[38 + i * 2];
        let b1 = block[39 + i * 2];
        if (b0 == 0x01 && b1 == 0x01) || b0 == 0 {
            continue;
        }
        let w = ((b0 as u32) + 31) * 8;
        let aspect = (b1 >> 6) & 0x03;
        let h = match aspect {
            0 => w * 10 / 16,
            1 => w * 3 / 4,
            2 => w * 4 / 5,
            _ => w * 9 / 16,
        };
        if w == 1920 && h == 1080 && !modes.iter().any(|m| m.width == 1920 && m.height == 1080) {
            modes.push(DisplayMode::MODE_1920X1080_60);
        } else if w == 1280 && h == 720 && !modes.iter().any(|m| m.width == 1280 && m.height == 720) {
            modes.push(DisplayMode::MODE_1280X720_60);
        }
    }

    if name.is_empty() {
        for c in [c0, c1, c2] {
            if c.is_ascii_uppercase() {
                name.push(c as char);
            }
        }
    }

    Some(ParsedEdid {
        manufacturer: [c0, c1, c2],
        product_code,
        name,
        digital,
        modes,
    })
}

/// Append progressive Detailed Timing Descriptors and common CTA VIC modes from a
/// 128-byte CEA-861 extension block (`tag == 0x02`) into `modes`.
pub fn parse_cea_extension(ext: &[u8], modes: &mut Vec<DisplayMode>) {
    if ext.len() < EDID_BLOCK_LEN || ext[0] != 0x02 {
        return;
    }
    let sum = ext[..EDID_BLOCK_LEN]
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    if sum != 0 {
        return;
    }
    let dtd_start = ext[2] as usize;
    // Parse CEA-861 Data Block Collection (Video Data Block VICs) in `ext[4..dtd_start]`.
    if (4..=127).contains(&dtd_start) {
        let mut pos = 4usize;
        while pos < dtd_start {
            let hdr = ext[pos];
            let tag = (hdr >> 5) & 0x07;
            let len = (hdr & 0x1F) as usize;
            pos += 1;
            if pos + len > dtd_start {
                break;
            }
            if tag == 2 {
                // Video Data Block: each byte encodes 7-bit VIC.
                for &b in &ext[pos..pos + len] {
                    let vic = b & 0x7F;
                    let candidate = match vic {
                        16 => Some(DisplayMode::MODE_1920X1080_60),
                        4 => Some(DisplayMode::MODE_1280X720_60),
                        95 => Some(DisplayMode::MODE_3840X2160_30),
                        _ => None,
                    };
                    if let Some(m) = candidate {
                        if !modes
                            .iter()
                            .any(|e| e.width == m.width && e.height == m.height && e.refresh_hz == m.refresh_hz)
                        {
                            modes.push(m);
                        }
                    }
                }
            }
            pos += len;
        }
        // Parse CEA-861 Detailed Timing Descriptors starting at `dtd_start`.
        let mut off = dtd_start;
        while off + 18 <= 127 {
            let desc = &ext[off..off + 18];
            if desc[0] == 0 && desc[1] == 0 {
                break;
            }
            if let Some(m) = parse_dtd(desc, false) {
                if !modes
                    .iter()
                    .any(|e| e.width == m.width && e.height == m.height && e.refresh_hz == m.refresh_hz)
                {
                    modes.push(m);
                }
            }
            off += 18;
        }
    }
}

/// Select the best progressive display mode within `max_pixel_clock_khz` and `max_fb_bytes`.
/// Prefers `>= 50 Hz` modes matching the monitor's native orientation (preventing Picture-by-Picture
/// split-screen portrait DTDs like `1920x2160` from overriding `1920x1080` on landscape 4K monitors)
/// over 30 Hz fallbacks so interactive desktop usage stays smooth.
pub fn select_best_mode(
    modes: &[DisplayMode],
    max_pixel_clock_khz: u32,
    max_fb_bytes: u64,
) -> DisplayMode {
    let fits = |m: &DisplayMode| -> bool {
        m.is_valid()
            && m.pixel_clock_khz <= max_pixel_clock_khz
            && m.fb_bytes() <= max_fb_bytes
            && (24..=120).contains(&m.refresh_hz)
    };
    let prefer_landscape = modes
        .iter()
        .find(|m| m.preferred)
        .is_none_or(|m| m.width >= m.height);
    let orient_ok = |m: &DisplayMode| -> bool {
        if prefer_landscape {
            m.width >= m.height
        } else {
            true
        }
    };
    if let Some(pref) = modes
        .iter()
        .find(|m| m.preferred && m.refresh_hz >= 50 && fits(m))
    {
        return *pref;
    }
    if let Some(best_smooth_orient) = modes
        .iter()
        .filter(|m| m.refresh_hz >= 50 && orient_ok(m) && fits(m))
        .max_by_key(|m| ((m.width as u64) * (m.height as u64), m.refresh_hz))
    {
        return *best_smooth_orient;
    }
    if let Some(best_orient) = modes
        .iter()
        .filter(|m| orient_ok(m) && fits(m))
        .max_by_key(|m| ((m.width as u64) * (m.height as u64), m.refresh_hz))
    {
        return *best_orient;
    }
    if let Some(best_smooth) = modes
        .iter()
        .filter(|m| m.refresh_hz >= 50 && fits(m))
        .max_by_key(|m| ((m.width as u64) * (m.height as u64), m.refresh_hz))
    {
        return *best_smooth;
    }
    if let Some(best_any) = modes
        .iter()
        .filter(|m| fits(m))
        .max_by_key(|m| ((m.width as u64) * (m.height as u64), m.refresh_hz))
    {
        return *best_any;
    }
    for fallback in [
        DisplayMode::MODE_1920X1080_60,
        DisplayMode::MODE_1280X720_60,
        DisplayMode::MODE_1024X768_60,
        DisplayMode::MODE_640X480_60,
    ] {
        if fits(&fallback) {
            return fallback;
        }
    }
    DisplayMode::MODE_640X480_60
}

/// Build a synthetic valid 128-byte EDID block for a given `DisplayMode` and monitor name.
/// Useful for host verification tests and virtual sinks.
pub fn build_test_edid(mode: &DisplayMode, monitor_name: &str) -> [u8; EDID_BLOCK_LEN] {
    let mut b = [0u8; EDID_BLOCK_LEN];
    b[..8].copy_from_slice(&EDID_HEADER);
    // Manufacturer "CRG" (C=3, R=18, G=7).
    let mfg: u16 = (3 << 10) | (18 << 5) | 7;
    b[8..10].copy_from_slice(&mfg.to_be_bytes());
    b[10..12].copy_from_slice(&0x1080u16.to_le_bytes());
    b[18] = 1;
    b[19] = 4;
    b[20] = 0x80; // Digital input
    b[35] = 0x20; // 640x480@60
    b[36] = 0x08; // 1024x768@60
    for i in 0..8 {
        b[38 + i * 2] = 0x01;
        b[39 + i * 2] = 0x01;
    }

    // Slot 0: preferred DTD.
    let clk_10khz = (mode.pixel_clock_khz / 10) as u16;
    b[54..56].copy_from_slice(&clk_10khz.to_le_bytes());
    let hblank = mode.htotal - mode.width;
    let vblank = mode.vtotal - mode.height;
    let hso = mode.hsync_start - mode.width;
    let hsw = mode.hsync_end - mode.hsync_start;
    let vso = mode.vsync_start - mode.height;
    let vsw = mode.vsync_end - mode.vsync_start;
    b[56] = (mode.width & 0xFF) as u8;
    b[57] = (hblank & 0xFF) as u8;
    b[58] = (((mode.width >> 8) & 0x0F) << 4) as u8 | ((hblank >> 8) & 0x0F) as u8;
    b[59] = (mode.height & 0xFF) as u8;
    b[60] = (vblank & 0xFF) as u8;
    b[61] = (((mode.height >> 8) & 0x0F) << 4) as u8 | ((vblank >> 8) & 0x0F) as u8;
    b[62] = (hso & 0xFF) as u8;
    b[63] = (hsw & 0xFF) as u8;
    b[64] = (((vso & 0x0F) << 4) | (vsw & 0x0F)) as u8;
    b[65] = (((hso >> 8) & 0x03) << 6) as u8
        | (((hsw >> 8) & 0x03) << 4) as u8
        | (((vso >> 4) & 0x03) << 2) as u8
        | ((vsw >> 4) & 0x03) as u8;
    b[71] = 0x18
        | if mode.vsync_pos { 0x04 } else { 0 }
        | if mode.hsync_pos { 0x02 } else { 0 };

    // Slot 1: monitor name descriptor (tag 0xFC).
    b[72..77].copy_from_slice(&[0x00, 0x00, 0x00, 0xFC, 0x00]);
    let bytes = monitor_name.as_bytes();
    for i in 0..13 {
        b[77 + i] = if i < bytes.len() {
            bytes[i]
        } else if i == bytes.len() {
            0x0A
        } else {
            0x20
        };
    }

    let sum = b[..127].iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
    b[127] = 0u8.wrapping_sub(sum);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_edid_1080p_and_4k_roundtrip_and_selection() {
        let raw_1080p = build_test_edid(&DisplayMode::MODE_1920X1080_60, "DELL U2720Q");
        assert!(validate_edid_block(&raw_1080p));
        let parsed = parse_edid(&raw_1080p).expect("parse 1080p EDID");
        assert_eq!(parsed.manufacturer, *b"CRG");
        assert_eq!(parsed.name, "DELL U2720Q");
        assert!(parsed.digital);
        assert_eq!(parsed.modes[0].width, 1920);
        assert_eq!(parsed.modes[0].height, 1080);
        assert_eq!(parsed.modes[0].pixel_clock_khz, 148_500);
        assert_eq!(parsed.modes[0].refresh_hz, 60);
        assert!(parsed.modes[0].preferred);

        // 4K@60 mode fits on XPS 9370 (540 MHz CDCLK, 32 MiB budget) but falls back on GLK (316 MHz).
        let mode_4k = DisplayMode {
            width: 3840,
            height: 2160,
            pixel_clock_khz: 533_250,
            hsync_start: 3888,
            hsync_end: 3920,
            htotal: 4000,
            vsync_start: 2163,
            vsync_end: 2168,
            vtotal: 2222,
            hsync_pos: true,
            vsync_pos: false,
            refresh_hz: 60,
            preferred: true,
        };
        let raw_4k = build_test_edid(&mode_4k, "USB-C 4K");
        let parsed_4k = parse_edid(&raw_4k).expect("parse 4K EDID");
        let sel_xps = select_best_mode(&parsed_4k.modes, 540_000, 32 * 1024 * 1024);
        assert_eq!((sel_xps.width, sel_xps.height), (3840, 2160));
        let sel_glk = select_best_mode(&parsed_4k.modes, 316_800, 16 * 1024 * 1024);
        assert!(sel_glk.pixel_clock_khz <= 316_800);

        // Corrupted checksum is rejected.
        let mut bad = raw_1080p;
        bad[127] ^= 0x01;
        assert!(parse_edid(&bad).is_none());
    }

    #[test]
    fn test_landscape_4k_rejects_portrait_pbp_1920x2160() {
        let mode_4k_60 = DisplayMode {
            width: 3840,
            height: 2160,
            pixel_clock_khz: 533_250,
            hsync_start: 3888,
            hsync_end: 3920,
            htotal: 4000,
            vsync_start: 2163,
            vsync_end: 2168,
            vtotal: 2222,
            hsync_pos: true,
            vsync_pos: false,
            refresh_hz: 60,
            preferred: true,
        };
        let mode_pbp_portrait = DisplayMode {
            width: 1920,
            height: 2160,
            pixel_clock_khz: 277_250,
            hsync_start: 1968,
            hsync_end: 2000,
            htotal: 2080,
            vsync_start: 2163,
            vsync_end: 2168,
            vtotal: 2222,
            hsync_pos: true,
            vsync_pos: false,
            refresh_hz: 60,
            preferred: false,
        };
        let modes = [
            mode_4k_60,
            mode_pbp_portrait,
            DisplayMode::MODE_3840X2160_30,
            DisplayMode::MODE_1920X1080_60,
        ];
        // Under 2-lane HBR2 (~352 MHz pixel clock cap), skip 1920x2160 portrait PBP and pick 1080p60.
        let sel = select_best_mode(&modes, 352_941, 32 * 1024 * 1024);
        assert_eq!((sel.width, sel.height, sel.refresh_hz), (1920, 1080, 60));
    }
}
