//! Packed framebuffer character cells (`FbCell`), xterm-256 / RGB color mapping,
//! Unicode box-drawing / block / arrow glyph bitmaps, and procedural 2x4 Braille
//! (`U+2800..=U+28FF`) rasterization (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use crate::fbcon::{FB_BG_RGB, FB_FG_RGB, FB_PANIC_RGB, FONT_8X8};

pub type Rgb = (u8, u8, u8);

pub const GLYPH_EXTRA_BASE: u16 = 96;
pub const GLYPH_BRAILLE_BASE: u16 = 256;

const CELL_GLYPH_MASK: u32 = 0x1FF;
const CELL_FG_SHIFT: u32 = 9;
const CELL_FG_SET_BIT: u32 = 1 << 17;
const CELL_BG_SHIFT: u32 = 18;
const CELL_BG_SET_BIT: u32 = 1 << 26;
const CELL_BOLD_BIT: u32 = 1 << 27;
const CELL_DIM_BIT: u32 = 1 << 28;
const CELL_REV_BIT: u32 = 1 << 29;
const CELL_PANIC_BIT: u32 = 1 << 30;

/// 32-bit packed framebuffer terminal cell:
/// - bits `0..9`: glyph index (`0..95` ASCII, `96..144` box/block/symbols, `256..512` Braille)
/// - bits `9..17` + bit `17`: optional xterm-256 foreground color
/// - bits `18..26` + bit `26`: optional xterm-256 background color (when unset, watermark shows through)
/// - bits `27..31`: `bold`, `dim`, `reverse`, `panic` flags
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FbCell(pub u32);

impl FbCell {
    pub const BLANK: Self = Self(0);

    #[inline]
    pub const fn new(
        glyph: u16,
        fg: Option<u8>,
        bg: Option<u8>,
        bold: bool,
        dim: bool,
        reverse: bool,
        panic: bool,
    ) -> Self {
        let mut bits = (glyph as u32) & CELL_GLYPH_MASK;
        if let Some(c) = fg {
            bits |= ((c as u32) << CELL_FG_SHIFT) | CELL_FG_SET_BIT;
        }
        if let Some(c) = bg {
            bits |= ((c as u32) << CELL_BG_SHIFT) | CELL_BG_SET_BIT;
        }
        if bold {
            bits |= CELL_BOLD_BIT;
        }
        if dim {
            bits |= CELL_DIM_BIT;
        }
        if reverse {
            bits |= CELL_REV_BIT;
        }
        if panic {
            bits |= CELL_PANIC_BIT;
        }
        Self(bits)
    }

    #[inline]
    pub const fn glyph(self) -> u16 {
        (self.0 & CELL_GLYPH_MASK) as u16
    }

    #[inline]
    pub const fn ascii_fallback(self) -> u8 {
        let g = self.glyph();
        if g < 95 {
            (g as u8) + 0x20
        } else {
            b'?'
        }
    }

    #[inline]
    pub const fn is_panic(self) -> bool {
        (self.0 & CELL_PANIC_BIT) != 0
    }

    #[inline]
    pub const fn is_blank_transparent(self) -> bool {
        self.glyph() == 0 && (self.0 & CELL_BG_SET_BIT) == 0 && (self.0 & CELL_REV_BIT) == 0
    }

    /// Resolve effective `(fg_rgb, bg_rgb_opt)` for painting this cell.
    /// `bg_rgb_opt == None` preserves the underlying background/watermark pixel.
    #[inline]
    pub const fn resolve_colors(self) -> (Rgb, Option<Rgb>) {
        if self.is_panic() {
            return (FB_PANIC_RGB, None);
        }
        let bold = (self.0 & CELL_BOLD_BIT) != 0;
        let dim = (self.0 & CELL_DIM_BIT) != 0;
        let rev = (self.0 & CELL_REV_BIT) != 0;

        let mut fg = if (self.0 & CELL_FG_SET_BIT) != 0 {
            let mut idx = ((self.0 >> CELL_FG_SHIFT) & 0xFF) as u8;
            if bold && idx < 8 {
                idx += 8;
            }
            xterm256_rgb(idx)
        } else {
            FB_FG_RGB
        };
        if dim {
            fg = ((fg.0 as u16 * 165 / 256) as u8, (fg.1 as u16 * 165 / 256) as u8, (fg.2 as u16 * 165 / 256) as u8);
        }

        let bg = if (self.0 & CELL_BG_SET_BIT) != 0 {
            Some(xterm256_rgb(((self.0 >> CELL_BG_SHIFT) & 0xFF) as u8))
        } else {
            None
        };

        if rev {
            let eff_bg = match bg {
                Some(c) => c,
                None => FB_BG_RGB,
            };
            (eff_bg, Some(fg))
        } else {
            (fg, bg)
        }
    }
}

/// Standard ANSI 16-color palette tuned for contrast over the `#10151C` framebuffer background.
const ANSI_16_RGB: [(u8, u8, u8); 16] = [
    (0x16, 0x1B, 0x22), // 0: black
    (0xE0, 0x5A, 0x62), // 1: red
    (0x4E, 0xC9, 0x7A), // 2: green
    (0xE5, 0xC0, 0x5B), // 3: yellow
    (0x52, 0x94, 0xE2), // 4: blue
    (0xB8, 0x77, 0xDB), // 5: magenta
    (0x46, 0xC8, 0xD2), // 6: cyan
    (0xC8, 0xD1, 0xD9), // 7: white
    (0x6E, 0x76, 0x81), // 8: bright black (gray)
    (0xFF, 0x72, 0x76), // 9: bright red
    (0x6C, 0xE5, 0x98), // 10: bright green
    (0xFF, 0xDA, 0x75), // 11: bright yellow
    (0x79, 0xB8, 0xFF), // 12: bright blue
    (0xD2, 0x9B, 0xF5), // 13: bright magenta
    (0x64, 0xE2, 0xEC), // 14: bright cyan
    (0xF0, 0xF6, 0xFC), // 15: bright white
];

const CUBE_LEVELS: [u8; 6] = [0x00, 0x5F, 0x87, 0xAF, 0xD7, 0xFF];

/// Convert an xterm-256 color index (`0..=255`) into an `(r, g, b)` triple.
#[inline]
pub const fn xterm256_rgb(idx: u8) -> (u8, u8, u8) {
    if idx < 16 {
        return ANSI_16_RGB[idx as usize];
    }
    if idx >= 232 {
        let v = 8 + (idx - 232) * 10;
        return (v, v, v);
    }
    let c = idx - 16;
    let r = c / 36;
    let g = (c % 36) / 6;
    let b = c % 6;
    (CUBE_LEVELS[r as usize], CUBE_LEVELS[g as usize], CUBE_LEVELS[b as usize])
}

#[inline]
const fn nearest_cube_idx(v: u8) -> u8 {
    if v < 48 {
        0
    } else if v < 115 {
        1
    } else {
        let idx = ((v as u16 - 35) / 40) as u8;
        if idx > 5 { 5 } else { idx }
    }
}

/// Map a 24-bit RGB color to the closest entry in the xterm-256 cube or 24-step gray ramp.
#[inline]
pub const fn rgb_to_xterm256(r: u8, g: u8, b: u8) -> u8 {
    let ri = nearest_cube_idx(r);
    let gi = nearest_cube_idx(g);
    let bi = nearest_cube_idx(b);
    let cube_idx = 16 + 36 * ri + 6 * gi + bi;
    let (cr, cg, cb) = (
        CUBE_LEVELS[ri as usize],
        CUBE_LEVELS[gi as usize],
        CUBE_LEVELS[bi as usize],
    );
    let dr = (r as i32) - (cr as i32);
    let dg = (g as i32) - (cg as i32);
    let db = (b as i32) - (cb as i32);
    let cube_dist = dr * dr + dg * dg + db * db;

    // Also evaluate the 24-step grayscale ramp (232..=255) for neutral tones.
    let avg = ((r as u32 + g as u32 + b as u32) / 3) as u8;
    let gray_step = if avg < 8 {
        0
    } else if avg > 238 {
        23
    } else {
        (avg - 8 + 5) / 10
    };
    let gray_step = if gray_step > 23 { 23 } else { gray_step };
    let gv = 8 + gray_step * 10;
    let gdr = (r as i32) - (gv as i32);
    let gdg = (g as i32) - (gv as i32);
    let gdb = (b as i32) - (gv as i32);
    let gray_dist = gdr * gdr + gdg * gdg + gdb * gdb;

    if gray_dist < cube_dist {
        232 + gray_step
    } else {
        cube_idx
    }
}

/// Extra 8x8 glyph entries (`(rows, extend_right_col, extend_bottom_row)`).
/// Extending the right kerning column and bottom leading row produces continuous
/// unbroken box-drawing borders and solid half-block pixel art across the 9x9 cell pitch.
const EXTRA_GLYPHS: [([u8; 8], bool, bool); 80] = [
    // 0: ─ U+2500
    ([0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00], true, false),
    // 1: │ U+2502
    ([0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18], false, true),
    // 2: ┌ U+250C
    ([0x00, 0x00, 0x00, 0x1F, 0x1F, 0x18, 0x18, 0x18], true, true),
    // 3: ┐ U+2510
    ([0x00, 0x00, 0x00, 0xF8, 0xF8, 0x18, 0x18, 0x18], false, true),
    // 4: └ U+2514
    ([0x18, 0x18, 0x18, 0x1F, 0x1F, 0x00, 0x00, 0x00], true, false),
    // 5: ┘ U+2518
    ([0x18, 0x18, 0x18, 0xF8, 0xF8, 0x00, 0x00, 0x00], false, false),
    // 6: ├ U+251C
    ([0x18, 0x18, 0x18, 0x1F, 0x1F, 0x18, 0x18, 0x18], true, true),
    // 7: ┤ U+2524
    ([0x18, 0x18, 0x18, 0xF8, 0xF8, 0x18, 0x18, 0x18], false, true),
    // 8: ┬ U+252C
    ([0x00, 0x00, 0x00, 0xFF, 0xFF, 0x18, 0x18, 0x18], true, true),
    // 9: ┴ U+2534
    ([0x18, 0x18, 0x18, 0xFF, 0xFF, 0x00, 0x00, 0x00], true, false),
    // 10: ┼ U+253C
    ([0x18, 0x18, 0x18, 0xFF, 0xFF, 0x18, 0x18, 0x18], true, true),
    // 11: ╭ U+256D
    ([0x00, 0x00, 0x00, 0x0F, 0x1F, 0x18, 0x18, 0x18], true, true),
    // 12: ╮ U+256E
    ([0x00, 0x00, 0x00, 0xF0, 0xF8, 0x18, 0x18, 0x18], false, true),
    // 13: ╯ U+256F
    ([0x18, 0x18, 0x18, 0xF8, 0xF0, 0x00, 0x00, 0x00], false, false),
    // 14: ╰ U+2570
    ([0x18, 0x18, 0x18, 0x1F, 0x0F, 0x00, 0x00, 0x00], true, false),
    // 15: ═ U+2550
    ([0x00, 0x00, 0xFF, 0x00, 0x00, 0xFF, 0x00, 0x00], true, false),
    // 16: ║ U+2551
    ([0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36, 0x36], false, true),
    // 17: ╔ U+2554
    ([0x00, 0x00, 0x3F, 0x30, 0x30, 0x37, 0x36, 0x36], true, true),
    // 18: ╗ U+2557
    ([0x00, 0x00, 0xFC, 0x0C, 0x0C, 0xEC, 0x6C, 0x6C], false, true),
    // 19: ╚ U+255A
    ([0x36, 0x36, 0x37, 0x30, 0x30, 0x3F, 0x00, 0x00], true, false),
    // 20: ╝ U+255D
    ([0x6C, 0x6C, 0xEC, 0x0C, 0x0C, 0xFC, 0x00, 0x00], false, false),
    // 21: ━ U+2501 (heavy horizontal)
    ([0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00], true, false),
    // 22: ▁ U+2581
    ([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF], true, true),
    // 23: ▂ U+2582
    ([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF], true, true),
    // 24: ▃ U+2583
    ([0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF], true, true),
    // 25: ▄ U+2584 (lower half block, continuous right & bottom)
    ([0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF], true, true),
    // 26: ▅ U+2585
    ([0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], true, true),
    // 27: ▆ U+2586
    ([0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], true, true),
    // 28: ▇ U+2587
    ([0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], true, true),
    // 29: █ U+2588
    ([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], true, true),
    // 30: ▉ U+2589 (7/8 left)
    ([0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE], false, false),
    // 31: ▊ U+258A (3/4 left)
    ([0xFC, 0xFC, 0xFC, 0xFC, 0xFC, 0xFC, 0xFC, 0xFC], false, false),
    // 32: ▋ U+258B (5/8 left)
    ([0xF8, 0xF8, 0xF8, 0xF8, 0xF8, 0xF8, 0xF8, 0xF8], false, false),
    // 33: ▌ U+258C (1/2 left)
    ([0xF0, 0xF0, 0xF0, 0xF0, 0xF0, 0xF0, 0xF0, 0xF0], false, false),
    // 34: ▍ U+258D (3/8 left)
    ([0xE0, 0xE0, 0xE0, 0xE0, 0xE0, 0xE0, 0xE0, 0xE0], false, false),
    // 35: ▎ U+258E (1/4 left)
    ([0xC0, 0xC0, 0xC0, 0xC0, 0xC0, 0xC0, 0xC0, 0xC0], false, false),
    // 36: ▏ U+258F (1/8 left)
    ([0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80], false, false),
    // 37: ░ U+2591 (light shade)
    ([0x88, 0x00, 0x22, 0x00, 0x88, 0x00, 0x22, 0x00], false, false),
    // 38: ▒ U+2592 (medium shade)
    ([0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55], false, false),
    // 39: ▓ U+2593 (dark shade)
    ([0xEE, 0xBB, 0xEE, 0xBB, 0xEE, 0xBB, 0xEE, 0xBB], false, false),
    // 40: ▲ U+25B2
    ([0x00, 0x18, 0x3C, 0x7E, 0xFF, 0xFF, 0x00, 0x00], false, false),
    // 41: ▼ U+25BC
    ([0x00, 0xFF, 0xFF, 0x7E, 0x3C, 0x18, 0x00, 0x00], false, false),
    // 42: ■ U+25A0
    ([0x00, 0x7E, 0x7E, 0x7E, 0x7E, 0x7E, 0x7E, 0x00], false, false),
    // 43: ● U+25CF / • U+2022
    ([0x00, 0x3C, 0x7E, 0x7E, 0x7E, 0x7E, 0x3C, 0x00], false, false),
    // 44: ° U+00B0
    ([0x38, 0x6C, 0x6C, 0x38, 0x00, 0x00, 0x00, 0x00], false, false),
    // 45: · U+00B7 (middle dot)
    ([0x00, 0x00, 0x00, 0x18, 0x18, 0x00, 0x00, 0x00], false, false),
    // 46: ▀ U+2580 (upper half block, continuous right)
    ([0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00], true, false),
    // 47..78: 32 half-width Katakana glyphs (ｱ..ﾝ) for Matrix digital rain
    // 47: ｱ U+FF71 / ア
    ([0xFE, 0x06, 0x1C, 0x18, 0x18, 0x30, 0x60, 0x00], false, false),
    // 48: ｲ U+FF72 / イ
    ([0x06, 0x0C, 0x18, 0x38, 0x58, 0x98, 0x18, 0x00], false, false),
    // 49: ｳ U+FF73 / ウ
    ([0x18, 0x7E, 0x66, 0x66, 0x06, 0x0C, 0x38, 0x00], false, false),
    // 50: ｴ U+FF74 / エ
    ([0x00, 0x7E, 0x18, 0x18, 0x18, 0x18, 0xFF, 0x00], false, false),
    // 51: ｵ U+FF75 / オ
    ([0x18, 0xFF, 0x38, 0x58, 0x98, 0x18, 0x38, 0x00], false, false),
    // 52: ｶ U+FF76 / カ
    ([0x18, 0xFE, 0x1A, 0x1A, 0x32, 0x62, 0xCC, 0x00], false, false),
    // 53: ｷ U+FF77 / キ
    ([0x30, 0x7C, 0x18, 0xFE, 0x18, 0x0C, 0x0C, 0x00], false, false),
    // 54: ｸ U+FF78 / ク
    ([0x30, 0x7E, 0x66, 0x0C, 0x18, 0x30, 0x60, 0x00], false, false),
    // 55: ｹ U+FF79 / ケ
    ([0x60, 0x7E, 0xD8, 0x18, 0x18, 0x30, 0x60, 0x00], false, false),
    // 56: ｺ U+FF7A / コ
    ([0x00, 0xFE, 0x06, 0x06, 0x06, 0x06, 0xFE, 0x00], false, false),
    // 57: ｻ U+FF7B / サ
    ([0x24, 0xFF, 0x24, 0x24, 0x04, 0x0C, 0x38, 0x00], false, false),
    // 58: ｼ U+FF7C / シ
    ([0x60, 0x30, 0x62, 0x36, 0x0C, 0x18, 0x70, 0x00], false, false),
    // 59: ｽ U+FF7D / ス
    ([0xFE, 0x06, 0x0C, 0x18, 0x3C, 0x66, 0xC2, 0x00], false, false),
    // 60: ｾ U+FF7E / セ
    ([0x30, 0xFE, 0x36, 0x3C, 0x30, 0x30, 0x3E, 0x00], false, false),
    // 61: ｿ U+FF7F / ソ
    ([0xC6, 0x66, 0x66, 0x0C, 0x18, 0x30, 0x60, 0x00], false, false),
    // 62: ﾀ U+FF80 / タ
    ([0x30, 0x7E, 0x66, 0xDC, 0x38, 0x30, 0x60, 0x00], false, false),
    // 63: ﾁ U+FF81 / チ
    ([0x1E, 0x18, 0xFF, 0x18, 0x18, 0x30, 0x60, 0x00], false, false),
    // 64: ﾂ U+FF82 / ツ
    ([0x92, 0x92, 0x92, 0x04, 0x0C, 0x18, 0x70, 0x00], false, false),
    // 65: ﾃ U+FF83 / テ
    ([0x7E, 0x00, 0xFF, 0x18, 0x18, 0x30, 0x60, 0x00], false, false),
    // 66: ﾄ U+FF84 / ト
    ([0x30, 0x30, 0x38, 0x3C, 0x36, 0x30, 0x30, 0x00], false, false),
    // 67: ﾅ U+FF85 / ナ
    ([0x18, 0xFF, 0x18, 0x18, 0x30, 0x60, 0xC0, 0x00], false, false),
    // 68: ﾆ U+FF86 / ニ
    ([0x00, 0x7E, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00], false, false),
    // 69: ﾇ U+FF87 / ヌ
    ([0xFE, 0x06, 0x6C, 0x38, 0x3C, 0x66, 0xC0, 0x00], false, false),
    // 70: ﾈ U+FF88 / ネ
    ([0x18, 0xFE, 0x0C, 0x38, 0xDC, 0x1A, 0x18, 0x00], false, false),
    // 71: ﾉ U+FF89 / ノ
    ([0x06, 0x06, 0x0C, 0x18, 0x30, 0x60, 0xC0, 0x00], false, false),
    // 72: ﾊ U+FF8A / ハ
    ([0x00, 0x24, 0x24, 0x42, 0x42, 0x81, 0x81, 0x00], false, false),
    // 73: ﾋ U+FF8B / ヒ
    ([0x60, 0x66, 0x7C, 0x60, 0x60, 0x62, 0x3E, 0x00], false, false),
    // 74: ﾌ U+FF8C / フ
    ([0xFE, 0x06, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x00], false, false),
    // 75: ﾎ U+FF8E / ホ
    ([0x18, 0xFF, 0x18, 0x5A, 0x99, 0x18, 0x38, 0x00], false, false),
    // 76: ﾏ U+FF8F / マ
    ([0xFE, 0x06, 0x0C, 0x58, 0x30, 0x18, 0x0C, 0x00], false, false),
    // 77: ﾐ U+FF90 / ミ
    ([0x7C, 0x06, 0x7C, 0x06, 0x00, 0x7C, 0x06, 0x00], false, false),
    // 78: ﾗ U+FF97 / ラ
    ([0x7E, 0x00, 0xFE, 0x06, 0x0C, 0x18, 0x70, 0x00], false, false),
    // 79 (index 78): ﾝ U+FF9D / ン
    ([0x60, 0x30, 0x02, 0x06, 0x0C, 0x38, 0xE0, 0x00], false, false),
];

/// Map a Unicode scalar value to a compact 9-bit framebuffer glyph index.
#[inline]
pub const fn unicode_to_glyph(cp: u32) -> u16 {
    if cp >= 0x20 && cp <= 0x7E {
        return (cp - 0x20) as u16;
    }
    if cp >= 0x2800 && cp <= 0x28FF {
        return GLYPH_BRAILLE_BASE + (cp - 0x2800) as u16;
    }
    let extra = match cp {
        0x2500 | 0x2014 | 0x2013 => 0,  // ─ / — / –
        0x2502 | 0x2503 => 1,           // │ / ┃
        0x250C | 0x250F => 2,           // ┌
        0x2510 | 0x2513 => 3,           // ┐
        0x2514 | 0x2517 => 4,           // └
        0x2518 | 0x251B => 5,           // ┘
        0x251C | 0x2523 => 6,           // ├
        0x2524 | 0x252B => 7,           // ┤
        0x252C | 0x2533 => 8,           // ┬
        0x2534 | 0x253B => 9,           // ┴
        0x253C | 0x254B => 10,          // ┼
        0x256D => 11,                   // ╭
        0x256E => 12,                   // ╮
        0x256F => 13,                   // ╯
        0x2570 => 14,                   // ╰
        0x2550 => 15,                   // ═
        0x2551 => 16,                   // ║
        0x2554 => 17,                   // ╔
        0x2557 => 18,                   // ╗
        0x255A => 19,                   // ╚
        0x255D => 20,                   // ╝
        0x2501 => 21,                   // ━
        0x2581 => 22,                   // ▁
        0x2582 => 23,                   // ▂
        0x2583 => 24,                   // ▃
        0x2584 => 25,                   // ▄
        0x2585 => 26,                   // ▅
        0x2586 => 27,                   // ▆
        0x2587 => 28,                   // ▇
        0x2588 => 29,                   // █
        0x2589 => 30,                   // ▉
        0x258A => 31,                   // ▊
        0x258B => 32,                   // ▋
        0x258C => 33,                   // ▌
        0x258D => 34,                   // ▍
        0x258E => 35,                   // ▎
        0x258F => 36,                   // ▏
        0x2591 => 37,                   // ░
        0x2592 => 38,                   // ▒
        0x2593 => 39,                   // ▓
        0x25B2 | 0x25B4 | 0x2191 => 40, // ▲ / ↑
        0x25BC | 0x25BE | 0x2193 => 41, // ▼ / ↓
        0x25A0 | 0x25AA => 42,          // ■
        0x25CF | 0x2022 => 43,          // ● / •
        0x00B0 => 44,                   // °
        0x00B7 => 45,                   // ·
        0x2580 => 46,                   // ▀
        0xFF71 | 0x30A2 => 47,          // ｱ / ア
        0xFF72 | 0x30A4 => 48,          // ｲ / イ
        0xFF73 | 0x30A6 => 49,          // ｳ / ウ
        0xFF74 | 0x30A8 => 50,          // ｴ / エ
        0xFF75 | 0x30AA => 51,          // ｵ / オ
        0xFF76 | 0x30AB => 52,          // ｶ / カ
        0xFF77 | 0x30AD => 53,          // ｷ / キ
        0xFF78 | 0x30AF => 54,          // ｸ / ク
        0xFF79 | 0x30B1 => 55,          // ｹ / ケ
        0xFF7A | 0x30B3 => 56,          // ｺ / コ
        0xFF7B | 0x30B5 => 57,          // ｻ / サ
        0xFF7C | 0x30B7 => 58,          // ｼ / シ
        0xFF7D | 0x30B9 => 59,          // ｽ / ス
        0xFF7E | 0x30BB => 60,          // ｾ / セ
        0xFF7F | 0x30BD => 61,          // ｿ / ソ
        0xFF80 | 0x30BF => 62,          // ﾀ / タ
        0xFF81 | 0x30C1 => 63,          // ﾁ / チ
        0xFF82 | 0x30C4 => 64,          // ﾂ / ツ
        0xFF83 | 0x30C6 => 65,          // ﾃ / テ
        0xFF84 | 0x30C8 => 66,          // ﾄ / ト
        0xFF85 | 0x30CA => 67,          // ﾅ / ナ
        0xFF86 | 0x30CB => 68,          // ﾆ / ニ
        0xFF87 | 0x30CC => 69,          // ﾇ / ヌ
        0xFF88 | 0x30CD => 70,          // ﾈ / ネ
        0xFF89 | 0x30CE => 71,          // ﾉ / ノ
        0xFF8A | 0x30CF => 72,          // ﾊ / ハ
        0xFF8B | 0x30D2 => 73,          // ﾋ / ヒ
        0xFF8C | 0x30D5 => 74,          // ﾌ / フ
        0xFF8E | 0x30DB => 75,          // ﾎ / ホ
        0xFF8F | 0x30DE => 76,          // ﾏ / マ
        0xFF90 | 0x30DF => 77,          // ﾐ / ミ
        0xFF97 | 0x30E9 => 78,          // ﾗ / ラ
        0xFF9D | 0x30F3 => 79,          // ﾝ / ン
        0x00B9 => return (b'1' - 0x20) as u16, // ¹
        0x00B2 => return (b'2' - 0x20) as u16, // ²
        0x00B3 => return (b'3' - 0x20) as u16, // ³
        0x2074 => return (b'4' - 0x20) as u16, // ⁴
        _ => return (b'?' - 0x20) as u16,
    };
    GLYPH_EXTRA_BASE + extra
}

/// Produce an 8x8 bitmap plus `(extend_right_col, extend_bottom_row)` for `glyph_id`.
#[inline]
pub const fn glyph_bitmap(glyph_id: u16) -> ([u8; 8], bool, bool) {
    if glyph_id < 95 {
        return (FONT_8X8[glyph_id as usize], false, false);
    }
    if glyph_id >= GLYPH_BRAILLE_BASE && glyph_id < GLYPH_BRAILLE_BASE + 256 {
        let mask = (glyph_id - GLYPH_BRAILLE_BASE) as u8;
        let mut rows = [0u8; 8];
        // Unicode Braille 2x4 dot matrix:
        // Left col (bits 0,1,2,6) -> x = 1..=3 (`0x70`)
        // Right col (bits 3,4,5,7) -> x = 5..=7 (`0x07`)
        let r0 = if (mask & 0x01) != 0 { 0x70 } else { 0 } | if (mask & 0x08) != 0 { 0x07 } else { 0 };
        let r1 = if (mask & 0x02) != 0 { 0x70 } else { 0 } | if (mask & 0x10) != 0 { 0x07 } else { 0 };
        let r2 = if (mask & 0x04) != 0 { 0x70 } else { 0 } | if (mask & 0x20) != 0 { 0x07 } else { 0 };
        let r3 = if (mask & 0x40) != 0 { 0x70 } else { 0 } | if (mask & 0x80) != 0 { 0x07 } else { 0 };
        rows[0] = r0;
        rows[2] = r1;
        rows[4] = r2;
        rows[6] = r3;
        return (rows, false, false);
    }
    let eidx = (glyph_id.saturating_sub(GLYPH_EXTRA_BASE)) as usize;
    if eidx < EXTRA_GLYPHS.len() {
        EXTRA_GLYPHS[eidx]
    } else {
        (FONT_8X8[(b'?' - 0x20) as usize], false, false)
    }
}
