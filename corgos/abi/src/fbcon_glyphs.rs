//! Packed framebuffer character cells (`FbCell`), xterm-256 / RGB color mapping,
//! Unicode box-drawing / block / arrow glyph bitmaps, and procedural 2x4 Braille
//! (`U+2800..=U+28FF`) rasterization (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use crate::fbcon::{FB_BG_RGB, FB_FG_RGB, FB_PANIC_RGB, FONT_8X8};
use crate::fbcon_unicode::{CYRILLIC_GLYPHS, GREEK_GLYPHS, LATIN1_GLYPHS, SYM_GLYPHS};

pub type Rgb = (u8, u8, u8);

pub const GLYPH_EXTRA_BASE: u16 = 96;
pub const GLYPH_SYM_BASE: u16 = 176;
pub const GLYPH_BRAILLE_BASE: u16 = 256;
pub const GLYPH_LATIN1_BASE: u16 = 512;
pub const GLYPH_CYRILLIC_BASE: u16 = 608;
pub const GLYPH_GREEK_BASE: u16 = 682;
pub const GLYPH_REPLACEMENT: u16 = GLYPH_SYM_BASE;

const CELL_GLYPH_LO_MASK: u32 = 0x1FF;
const CELL_GLYPH_HI_BIT: u32 = 1 << 31;
const CELL_FG_SHIFT: u32 = 9;
const CELL_FG_SET_BIT: u32 = 1 << 17;
const CELL_BG_SHIFT: u32 = 18;
const CELL_BG_SET_BIT: u32 = 1 << 26;
const CELL_BOLD_BIT: u32 = 1 << 27;
const CELL_DIM_BIT: u32 = 1 << 28;
const CELL_REV_BIT: u32 = 1 << 29;
const CELL_PANIC_BIT: u32 = 1 << 30;

/// 32-bit packed framebuffer terminal cell:
/// - bits `0..9` + bit `31`: 10-bit glyph index (`0..95` ASCII, `96..176` box/block/Katakana,
///   `176..224` symbols/arrows/math/U+FFFD, `256..512` Braille, `512..608` Latin-1 Supplement,
///   `608..682` Cyrillic, `682..731` Greek)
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
        let mut bits = (glyph as u32) & CELL_GLYPH_LO_MASK;
        if (glyph & 0x200) != 0 {
            bits |= CELL_GLYPH_HI_BIT;
        }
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
        let lo = (self.0 & CELL_GLYPH_LO_MASK) as u16;
        if (self.0 & CELL_GLYPH_HI_BIT) != 0 {
            lo | 0x200
        } else {
            lo
        }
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

    /// Original SGR foreground, background, bold, dim and reverse attributes.
    /// An unset color uses the terminal default, distinct from palette index 0.
    #[inline]
    pub const fn ansi_style(self) -> (Option<u8>, Option<u8>, bool, bool, bool) {
        let fg = if self.0 & CELL_FG_SET_BIT != 0 {
            Some((self.0 >> CELL_FG_SHIFT) as u8)
        } else {
            None
        };
        let bg = if self.0 & CELL_BG_SET_BIT != 0 {
            Some((self.0 >> CELL_BG_SHIFT) as u8)
        } else {
            None
        };
        (
            fg,
            bg,
            self.0 & CELL_BOLD_BIT != 0,
            self.0 & CELL_DIM_BIT != 0,
            self.0 & CELL_REV_BIT != 0,
        )
    }

    /// Resolve effective `(fg_rgb, bg_rgb_opt)` for painting this cell.
    /// `bg_rgb_opt == None` preserves the underlying background/watermark pixel.
    #[inline]
    pub const fn resolve_colors(self) -> (Rgb, Option<Rgb>) {
        if self.is_panic() {
            return (FB_PANIC_RGB, None);
        }
        let (fg, bg, bold, dim, rev) = self.ansi_style();

        let mut fg = if let Some(mut idx) = fg {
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

        let bg = if let Some(idx) = bg {
            Some(xterm256_rgb(idx))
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

/// Map a Unicode scalar value to a compact 10-bit framebuffer glyph index.
#[inline]
pub const fn unicode_to_glyph(cp: u32) -> u16 {
    if cp >= 0x20 && cp <= 0x7E {
        return (cp - 0x20) as u16;
    }
    if cp >= 0x00A0 && cp <= 0x00FF {
        return GLYPH_LATIN1_BASE + (cp - 0x00A0) as u16;
    }
    if cp >= 0x2800 && cp <= 0x28FF {
        return GLYPH_BRAILLE_BASE + (cp - 0x2800) as u16;
    }
    // Cyrillic А..Я, а..я, plus Ёё and Ukrainian letters
    if cp >= 0x0410 && cp <= 0x044F {
        return GLYPH_CYRILLIC_BASE + (cp - 0x0410) as u16;
    }
    match cp {
        0x0401 => return GLYPH_CYRILLIC_BASE + 64, // Ё
        0x0451 => return GLYPH_CYRILLIC_BASE + 65, // ё
        0x0406 => return GLYPH_CYRILLIC_BASE + 66, // І
        0x0456 => return GLYPH_CYRILLIC_BASE + 67, // і
        0x0407 => return GLYPH_CYRILLIC_BASE + 68, // Ї
        0x0457 => return GLYPH_CYRILLIC_BASE + 69, // ї
        0x0404 => return GLYPH_CYRILLIC_BASE + 70, // Є
        0x0454 => return GLYPH_CYRILLIC_BASE + 71, // є
        0x0490 => return GLYPH_CYRILLIC_BASE + 72, // Ґ
        0x0491 => return GLYPH_CYRILLIC_BASE + 73, // ґ
        _ => {}
    }
    // Greek Α..Ω and α..ω
    if cp >= 0x0391 && cp <= 0x03A1 {
        return GLYPH_GREEK_BASE + (cp - 0x0391) as u16;
    }
    if cp >= 0x03A3 && cp <= 0x03A9 {
        return GLYPH_GREEK_BASE + 17 + (cp - 0x03A3) as u16;
    }
    if cp >= 0x03B1 && cp <= 0x03C9 {
        return GLYPH_GREEK_BASE + 24 + (cp - 0x03B1) as u16;
    }
    // Extended UI/math/currency/arrow symbols
    let sym = match cp {
        0xFFFD => Some(0),
        0x2190 => Some(1),  // ←
        0x2192 => Some(2),  // →
        0x2194 => Some(3),  // ↔
        0x21D0 => Some(4),  // ⇐
        0x21D2 => Some(5),  // ⇒
        0x2713 | 0x2714 => Some(6),  // ✓ / ✔
        0x2717 | 0x2718 => Some(7),  // ✗ / ✘
        0x2605 => Some(8),  // ★
        0x2606 => Some(9),  // ☆
        0x266A => Some(10), // ♪
        0x266B => Some(11), // ♫
        0x26A1 => Some(12), // ⚡
        0x2665 => Some(13), // ♥
        0x2666 => Some(14), // ♦
        0x2663 => Some(15), // ♣
        0x2660 => Some(16), // ♠
        0x20AC => Some(17), // €
        0x2026 => Some(18), // …
        0x2018 => Some(19), // ‘
        0x2019 => Some(20), // ’
        0x201C => Some(21), // “
        0x201D => Some(22), // ”
        0x2248 => Some(23), // ≈
        0x2260 => Some(24), // ≠
        0x2264 => Some(25), // ≤
        0x2265 => Some(26), // ≥
        0x221E => Some(27), // ∞
        0x221A => Some(28), // √
        0x2211 => Some(29), // ∑
        0x222B => Some(30), // ∫
        0x2560 => Some(31), // ╠
        0x2563 => Some(32), // ╣
        0x2566 => Some(33), // ╦
        0x2569 => Some(34), // ╩
        0x256C => Some(35), // ╬
        0x25C0 | 0x25C4 => Some(36), // ◀ / ◄
        0x25B6 | 0x25BA => Some(37), // ▶ / ►
        0x25CB | 0x25E6 => Some(38), // ○ / ◦
        0x25A1 => Some(39), // □
        0x2318 => Some(40), // ⌘
        0x2020 => Some(41), // †
        0x2021 => Some(42), // ‡
        0x2122 => Some(43), // ™
        0x0152 => Some(44), // Œ
        0x0153 => Some(45), // œ
        0x0141 => Some(46), // Ł
        0x0142 => Some(47), // ł
        0x2126 => return GLYPH_GREEK_BASE + 23, // Ω (ohm sign -> Ω)
        _ => None,
    };
    if let Some(s) = sym {
        return GLYPH_SYM_BASE + s;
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
        0x2074 => return (b'4' - 0x20) as u16, // ⁴
        // Common Latin Extended-A ASCII/Latin-1 fallbacks for clean legibility
        0x0104 | 0x0100 | 0x0102 => return (b'A' - 0x20) as u16,
        0x0105 | 0x0101 | 0x0103 => return (b'a' - 0x20) as u16,
        0x0106 | 0x010C => return (b'C' - 0x20) as u16,
        0x0107 | 0x010D => return (b'c' - 0x20) as u16,
        0x010E | 0x0110 => return (b'D' - 0x20) as u16,
        0x010F | 0x0111 => return (b'd' - 0x20) as u16,
        0x0118 | 0x011A | 0x0112 => return (b'E' - 0x20) as u16,
        0x0119 | 0x011B | 0x0113 => return (b'e' - 0x20) as u16,
        0x011E => return (b'G' - 0x20) as u16,
        0x011F => return (b'g' - 0x20) as u16,
        0x0130 => return (b'I' - 0x20) as u16,
        0x0131 => return (b'i' - 0x20) as u16,
        0x0143 | 0x0147 => return (b'N' - 0x20) as u16,
        0x0144 | 0x0148 => return (b'n' - 0x20) as u16,
        0x0150 | 0x014C => return (b'O' - 0x20) as u16,
        0x0151 | 0x014D => return (b'o' - 0x20) as u16,
        0x0158 => return (b'R' - 0x20) as u16,
        0x0159 => return (b'r' - 0x20) as u16,
        0x015A | 0x015E | 0x0160 => return (b'S' - 0x20) as u16,
        0x015B | 0x015F | 0x0161 => return (b's' - 0x20) as u16,
        0x0164 | 0x0162 => return (b'T' - 0x20) as u16,
        0x0165 | 0x0163 => return (b't' - 0x20) as u16,
        0x016E | 0x0170 | 0x016A => return (b'U' - 0x20) as u16,
        0x016F | 0x0171 | 0x016B => return (b'u' - 0x20) as u16,
        0x0179 | 0x017B | 0x017D => return (b'Z' - 0x20) as u16,
        0x017A | 0x017C | 0x017E => return (b'z' - 0x20) as u16,
        0x0178 => return (b'Y' - 0x20) as u16,
        _ => return GLYPH_REPLACEMENT,
    };
    GLYPH_EXTRA_BASE + extra
}

// Invert the terminal's supported ranges once at compile time. Prefer the
// first spelling of each glyph: printable ASCII before Latin fallbacks,
// box drawing before punctuation, and half-width Katakana for one cell.
const GLYPH_COUNT: usize = GLYPH_GREEK_BASE as usize + GREEK_GLYPHS.len();
static GLYPH_CHARS: [char; GLYPH_COUNT] = {
    let mut chars = [char::REPLACEMENT_CHARACTER; GLYPH_COUNT];
    let ranges = [
        (0x20, 0x7E),
        (0xA0, 0x017F),
        (0x0391, 0x0491),
        (0x2500, 0x28FF),
        (0x2000, 0x24FF),
        (0xFF71, 0xFF9D),
    ];
    let mut i = 0;
    while i < ranges.len() {
        let (mut cp, end) = ranges[i];
        while cp <= end {
            let glyph = unicode_to_glyph(cp);
            if glyph != GLYPH_REPLACEMENT && chars[glyph as usize] == char::REPLACEMENT_CHARACTER {
                chars[glyph as usize] = char::from_u32(cp).unwrap();
            }
            cp += 1;
        }
        i += 1;
    }
    chars
};

/// Printable representative for a terminal cell. Unassigned glyphs never
/// produce control bytes, even when replaying untrusted terminal output.
#[inline]
pub const fn glyph_to_unicode(glyph: u16) -> char {
    if (glyph as usize) < GLYPH_COUNT {
        GLYPH_CHARS[glyph as usize]
    } else {
        char::REPLACEMENT_CHARACTER
    }
}

/// Produce an 8x8 bitmap plus `(extend_right_col, extend_bottom_row)` for `glyph_id`.
#[inline]
pub const fn glyph_bitmap(glyph_id: u16) -> ([u8; 8], bool, bool) {
    if glyph_id < 95 {
        return (FONT_8X8[glyph_id as usize], false, false);
    }
    if glyph_id >= GLYPH_EXTRA_BASE && glyph_id < GLYPH_EXTRA_BASE + EXTRA_GLYPHS.len() as u16 {
        return EXTRA_GLYPHS[(glyph_id - GLYPH_EXTRA_BASE) as usize];
    }
    if glyph_id >= GLYPH_SYM_BASE && glyph_id < GLYPH_SYM_BASE + SYM_GLYPHS.len() as u16 {
        return SYM_GLYPHS[(glyph_id - GLYPH_SYM_BASE) as usize];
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
    if glyph_id >= GLYPH_LATIN1_BASE && glyph_id < GLYPH_LATIN1_BASE + LATIN1_GLYPHS.len() as u16 {
        return (LATIN1_GLYPHS[(glyph_id - GLYPH_LATIN1_BASE) as usize], false, false);
    }
    if glyph_id >= GLYPH_CYRILLIC_BASE
        && glyph_id < GLYPH_CYRILLIC_BASE + CYRILLIC_GLYPHS.len() as u16
    {
        return (
            CYRILLIC_GLYPHS[(glyph_id - GLYPH_CYRILLIC_BASE) as usize],
            false,
            false,
        );
    }
    if glyph_id >= GLYPH_GREEK_BASE && glyph_id < GLYPH_GREEK_BASE + GREEK_GLYPHS.len() as u16 {
        return (GREEK_GLYPHS[(glyph_id - GLYPH_GREEK_BASE) as usize], false, false);
    }
    SYM_GLYPHS[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_style_preserves_palette_indices_and_independent_flags() {
        assert_eq!(FbCell::BLANK.ansi_style(), (None, None, false, false, false));
        for flags in 0..8 {
            let (bold, dim, reverse) = (flags & 1 != 0, flags & 2 != 0, flags & 4 != 0);
            for (fg, bg) in [(Some(0), None), (None, Some(0)), (Some(3), Some(255))] {
                let cell = FbCell::new(0x3FF, fg, bg, bold, dim, reverse, true);
                assert_eq!(cell.ansi_style(), (fg, bg, bold, dim, reverse));
            }
        }
    }

    #[test]
    fn terminal_replay_round_trips_all_mapped_glyphs_without_controls() {
        for cp in 0..=0xFFFF {
            let glyph = unicode_to_glyph(cp);
            let ch = glyph_to_unicode(glyph);
            assert_eq!(unicode_to_glyph(ch as u32), glyph, "U+{cp:04X}");
        }
        for glyph in 0..=u16::MAX {
            assert!(!glyph_to_unicode(glyph).is_control());
        }
        assert_eq!(glyph_to_unicode(95), char::REPLACEMENT_CHARACTER);
        assert_eq!(glyph_to_unicode(u16::MAX), char::REPLACEMENT_CHARACTER);
    }

    #[test]
    fn terminal_replay_prefers_single_cell_spellings() {
        for ch in " Aa4~┌─┐│╭╮╬▀▄█░⣿⠹éЁїҐΩπ✓".chars() {
            assert_eq!(glyph_to_unicode(unicode_to_glyph(ch as u32)), ch);
        }
        assert_eq!(glyph_to_unicode(unicode_to_glyph('ア' as u32)), 'ｱ');
    }
}
