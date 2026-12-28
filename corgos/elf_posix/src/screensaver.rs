//! Falling Matrix digital rain + jumping Blue Merle Cardigan Welsh Corgi
//! screensaver engine (`#![forbid(unsafe_code)]`).
//!
//! Renders animated 4-frame `24x16` jumping corgi sprites using the exact
//! `CORGI_PALETTE` colors from `corgos_abi::fbcon` via square `1:1` half-block
//! pixels (`▀`/`▄`) composited over multi-speed falling Matrix Katakana rain,
//! emitting minimal differential ANSI updates.

#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use corgos_abi::fbcon::CORGI_PALETTE;
use corgos_abi::fbcon_glyphs::Rgb;

pub const SPRITE_W: usize = 24;
pub const SPRITE_H: usize = 16;
pub const SPRITE_CELL_H: usize = SPRITE_H / 2; // 8 terminal rows in half-block mode

const FP: i32 = 16; // Fixed-point 1/16 cell units
const GRAVITY_FP: i32 = 3;

/// The automatic console saver previews at most five frames per second.
/// A known battery-only supply skips the preview before allocating canvases.
pub struct IdlePreview {
    deadline_ns: u64,
}

impl IdlePreview {
    pub fn start(now_ns: u64, battery: &str) -> Option<Self> {
        if battery.lines().any(|line| line == "present: 1")
            && battery.lines().any(|line| line == "ac_online: 0")
        {
            return None;
        }
        Some(Self { deadline_ns: now_ns.saturating_add(5_000_000_000) })
    }

    /// Zero ends the preview. Include rendering time in the five-second limit.
    pub fn wait_ms(&self, now_ns: u64) -> i32 {
        self.deadline_ns.saturating_sub(now_ns).div_ceil(1_000_000).min(200) as i32
    }
}

const MATRIX_BG: Rgb = (0x00, 0x00, 0x00);
const MATRIX_HEAD_RGB: Rgb = (0xD7, 0xFF, 0xE1);
const MATRIX_BRIGHT_RGB: Rgb = (0x28, 0xFF, 0x5A);
const MATRIX_MID_RGB: Rgb = (0x14, 0xC3, 0x41);
const MATRIX_DIM_RGB: Rgb = (0x0A, 0x6E, 0x26);
const MATRIX_TAIL_RGB: Rgb = (0x05, 0x3C, 0x14);

/// Matrix digital rain symbol set (33 half-width Katakana + digits + Matrix punctuation).
pub const MATRIX_SYMBOLS: &[char] = &[
    'ｱ', 'ｲ', 'ｳ', 'ｴ', 'ｵ', 'ｶ', 'ｷ', 'ｸ', 'ｹ', 'ｺ', 'ｻ', 'ｼ', 'ｽ', 'ｾ', 'ｿ', 'ﾀ', 'ﾁ', 'ﾂ',
    'ﾃ', 'ﾄ', 'ﾅ', 'ﾆ', 'ﾇ', 'ﾈ', 'ﾉ', 'ﾊ', 'ﾋ', 'ﾌ', 'ﾎ', 'ﾏ', 'ﾐ', 'ﾗ', 'ﾝ', '0', '1', '2',
    '3', '4', '5', '6', '7', '8', '9', ':', '=', '+', '*', '<', '>', '|',
];

const MATRIX_ASCII_SYMBOLS: &[char] = &[
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F', 'K', 'M',
    'N', 'R', 'S', 'T', 'V', 'W', 'X', 'Z', ':', '=', '+', '*', '<', '>', '|', '/', '\\',
];

/// Four 24x16 animation frames of a jumping Blue Merle Cardigan Welsh Corgi facing right.
/// Palette digits match `corgos_abi::fbcon::CORGI_PALETTE` directly:
/// - `.` = 0 transparent
/// - `1` = silvery blue-merle coat
/// - `2` = charcoal merle patches and nose
/// - `3` = white ruff, blaze, belly, paws, tail tip
/// - `4` = warm tan/copper Cardigan points
/// - `5` = bright blue merle eye
/// - `6` = rosy inner ear and tongue
const CORGI_FRAMES_RAW: [[&[u8; SPRITE_W]; SPRITE_H]; 4] = [
    // Frame 0: Crouch / spring-load on ground (big round Cardigan ears, fluffy white ruff, stubby legs)
    [
        b"..............11...11...",
        b".............1661.1661..",
        b".............166211662..",
        b".............211211211..",
        b"............11241335121.",
        b"............121433333322",
        b"..33........1113333362..",
        b".3311..1221112133333....",
        b"..121111122111133333....",
        b"...1122111122113333.....",
        b"....111211111213333.....",
        b".....4411221114433......",
        b".....44..333..44........",
        b".....333......333.......",
        b"........................",
        b"........................",
    ],
    // Frame 1: Rising leap / upward launch (ears tall, front stubby paws reaching up-forward, tongue out)
    [
        b"...............11...11..",
        b"..............1661.1661.",
        b"..............166211662.",
        b"..............211211211.",
        b".............11241335121",
        b".............12143333332",
        b".............111333366..",
        b"..........11211333333...",
        b"........12211121333443..",
        b"......1111221111333.4433",
        b"..33.1221111221133....33",
        b".331111112111144........",
        b"..121...4412..44........",
        b".......333..............",
        b"......33................",
        b"........................",
    ],
    // Frame 2: Mid-air apex / full joyous corgi superman stretch!
    [
        b"........................",
        b"...............11...11..",
        b"..............1661.1661.",
        b"..............166211662.",
        b"..............211211211.",
        b".............11241335121",
        b"..33.........12143333332",
        b".331111122111211333366..",
        b"..1211111221111133333...",
        b"....112211112211333443..",
        b".....4411221111333..4433",
        b"...444..33333333......33",
        b"..333...................",
        b"........................",
        b"........................",
        b"........................",
    ],
    // Frame 3: Descending / landing reach (stubby front paws reaching down, fox tail high!)
    [
        b"........................",
        b"..............11...11...",
        b".............1661.1661..",
        b".............166211662..",
        b"..33.........211211211..",
        b".3311.......11241335121.",
        b"..1211122111212143333322",
        b"....111122111111333336..",
        b".....1221112211133333...",
        b"......11211112113344....",
        b"......4411113333..44....",
        b".....44..333......44....",
        b"....333...........333...",
        b"........................",
        b"........................",
        b"........................",
    ],
];

#[inline]
pub fn sprite_pixel(frame: usize, x: usize, y: usize, facing_left: bool) -> u8 {
    if frame >= CORGI_FRAMES_RAW.len() || x >= SPRITE_W || y >= SPRITE_H {
        return 0;
    }
    let sx = if facing_left { SPRITE_W - 1 - x } else { x };
    let b = CORGI_FRAMES_RAW[frame][y][sx];
    if (b'1'..=b'6').contains(&b) {
        b - b'0'
    } else {
        0
    }
}

/// Fast deterministic `xorshift64` PRNG (zero global state).
#[derive(Debug, Clone)]
pub struct Rng64(u64);

impl Rng64 {
    pub const fn new(seed: u64) -> Self {
        let s = if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed };
        Self(s)
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    #[inline]
    pub fn range(&mut self, lo: usize, hi: usize) -> usize {
        if hi <= lo {
            return lo;
        }
        lo + (self.next_u64() as usize) % (hi - lo)
    }
}

#[derive(Debug, Clone)]
struct RainDrop {
    head_fp: i32,
    speed_fp: i32,
    trail_len: i32,
}

#[derive(Debug, Clone)]
struct MatrixColumn {
    drops: Vec<RainDrop>,
    glyphs: Vec<char>,
}

#[derive(Debug, Clone)]
pub struct CorgiActor {
    pub x_fp: i32,
    pub y_fp: i32,
    pub vx_fp: i32,
    pub vy_fp: i32,
    pub floor_y_fp: i32,
    pub crouch_ticks: u8,
    pub jump_count: u32,
}

impl CorgiActor {
    pub fn facing_left(&self) -> bool {
        self.vx_fp < 0
    }

    pub fn animation_frame(&self) -> usize {
        if self.crouch_ticks > 0 {
            0
        } else if self.vy_fp < -7 {
            1
        } else if self.vy_fp <= 7 {
            2
        } else {
            3
        }
    }

    pub fn cell_pos(&self) -> (usize, usize) {
        ((self.x_fp.max(0) / FP) as usize, (self.y_fp.max(0) / FP) as usize)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaverStyle {
    pub fg: Rgb,
    pub bg: Rgb,
    pub bold: bool,
    pub dim: bool,
}

impl Default for SaverStyle {
    fn default() -> Self {
        Self {
            fg: MATRIX_MID_RGB,
            bg: MATRIX_BG,
            bold: false,
            dim: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaverCell {
    pub ch: char,
    pub style: SaverStyle,
}

impl Default for SaverCell {
    fn default() -> Self {
        Self {
            ch: ' ',
            style: SaverStyle::default(),
        }
    }
}

/// Off-screen truecolor cell grid supporting minimal-diff ANSI updates.
#[derive(Debug, Clone)]
pub struct SaverCanvas {
    pub cols: usize,
    pub rows: usize,
    pub cells: Vec<SaverCell>,
}

impl SaverCanvas {
    pub fn new(cols: usize, rows: usize) -> Self {
        let c = cols.clamp(1, 240);
        let r = rows.clamp(1, 72);
        Self {
            cols: c,
            rows: r,
            cells: vec![SaverCell::default(); c * r],
        }
    }

    pub fn clear_black(&mut self) {
        self.cells.fill(SaverCell::default());
    }

    #[inline]
    pub fn set(&mut self, x: usize, y: usize, ch: char, style: SaverStyle) {
        if x < self.cols && y < self.rows {
            self.cells[y * self.cols + x] = SaverCell { ch, style };
        }
    }

    #[inline]
    pub fn get(&self, x: usize, y: usize) -> SaverCell {
        if x < self.cols && y < self.rows {
            self.cells[y * self.cols + x]
        } else {
            SaverCell::default()
        }
    }
}

/// Complete animated screensaver simulation combining Matrix rain and jumping corgis.
pub struct Screensaver {
    pub cols: usize,
    pub rows: usize,
    pub ascii_only: bool,
    pub rng: Rng64,
    pub corgis: Vec<CorgiActor>,
    columns: Vec<MatrixColumn>,
    tick: u64,
}

impl Screensaver {
    pub fn new(cols: usize, rows: usize, corgi_count: Option<usize>, ascii_only: bool, seed: u64) -> Self {
        let cols = cols.clamp(1, 240);
        let rows = rows.clamp(1, 72);
        let mut rng = Rng64::new(seed);
        let sym_tbl = if ascii_only { MATRIX_ASCII_SYMBOLS } else { MATRIX_SYMBOLS };
        let drops_per_col = if rows >= 36 { 2 } else { 1 };

        let mut columns = Vec::with_capacity(cols);
        for _ in 0..cols {
            let mut glyphs = Vec::with_capacity(rows);
            for _ in 0..rows {
                glyphs.push(sym_tbl[rng.range(0, sym_tbl.len())]);
            }
            let mut drops = Vec::with_capacity(drops_per_col);
            for d in 0..drops_per_col {
                let trail_min = (rows / 4).max(5);
                let trail_max = ((rows * 2) / 3).max(trail_min + 2);
                let trail_len = rng.range(trail_min, trail_max) as i32;
                let span = (rows as i32 + trail_len).max(16);
                let phase = (rng.range(0, span as usize) as i32) - trail_len / 2
                    + (d as i32) * (span / 2);
                let head_fp = (phase % span) * FP;
                let speed_fp = rng.range(7, 19) as i32;
                drops.push(RainDrop {
                    head_fp,
                    speed_fp,
                    trail_len,
                });
            }
            columns.push(MatrixColumn { drops, glyphs });
        }

        let default_corgis = if cols >= 160 && rows >= 44 {
            4
        } else if cols >= 105 && rows >= 28 {
            2
        } else {
            1
        };
        let n_corgis = corgi_count.unwrap_or(default_corgis).clamp(1, 6);
        let max_x_cells = cols.saturating_sub(SPRITE_W).max(1);
        let max_floor_y = rows.saturating_sub(SPRITE_CELL_H + 1).max(1);

        let mut corgis = Vec::with_capacity(n_corgis);
        for i in 0..n_corgis {
            let x_cell = (i * max_x_cells / n_corgis.max(1) + rng.range(0, 6)) % max_x_cells;
            // Distribute corgis across lower and mid-screen jump lanes on tall displays.
            let lane_floor = if n_corgis == 1 || rows < 28 {
                max_floor_y
            } else {
                let top_lane = (rows / 3).min(max_floor_y);
                let band = max_floor_y.saturating_sub(top_lane);
                top_lane + (i * band) / (n_corgis - 1).max(1)
            };
            let dir = if (i & 1) == 0 { 1 } else { -1 };
            let speed_x = rng.range(14, 23) as i32 * dir;
            let init_vy = -(rng.range(20, 32) as i32);
            let start_y_offset = rng.range(0, 4) as i32;
            corgis.push(CorgiActor {
                x_fp: (x_cell as i32) * FP,
                y_fp: ((lane_floor as i32) - start_y_offset).max(0) * FP,
                vx_fp: speed_x,
                vy_fp: init_vy,
                floor_y_fp: (lane_floor as i32) * FP,
                crouch_ticks: 0,
                jump_count: 0,
            });
        }

        Self {
            cols,
            rows,
            ascii_only,
            rng,
            corgis,
            columns,
            tick: 0,
        }
    }

    /// Advance falling Matrix rain and jumping corgi physics by one animation frame.
    pub fn step(&mut self) {
        self.tick = self.tick.saturating_add(1);
        let sym_tbl = if self.ascii_only { MATRIX_ASCII_SYMBOLS } else { MATRIX_SYMBOLS };
        let rows_i = self.rows as i32;

        // 1. Advance every Matrix column's raindrops and shimmer random glyphs in place.
        for col in &mut self.columns {
            for drop in &mut col.drops {
                let prev_row = drop.head_fp / FP;
                drop.head_fp += drop.speed_fp;
                let cur_row = drop.head_fp / FP;
                if cur_row != prev_row && cur_row >= 0 && (cur_row as usize) < self.rows {
                    col.glyphs[cur_row as usize] = sym_tbl[self.rng.range(0, sym_tbl.len())];
                }
                if cur_row - drop.trail_len > rows_i {
                    let trail_min = (self.rows / 4).max(5);
                    let trail_max = ((self.rows * 2) / 3).max(trail_min + 2);
                    drop.trail_len = self.rng.range(trail_min, trail_max) as i32;
                    drop.head_fp = -(self.rng.range(1, 10) as i32) * FP;
                    drop.speed_fp = self.rng.range(7, 19) as i32;
                }
            }
            // Shimmer ~1-2 glyphs per column per frame for the classic Matrix flicker.
            let mut_count = (self.rows / 24).max(1);
            for _ in 0..mut_count {
                let ry = self.rng.range(0, self.rows);
                if (self.rng.next_u64() & 3) == 0 {
                    col.glyphs[ry] = sym_tbl[self.rng.range(0, sym_tbl.len())];
                }
            }
        }

        // 2. Advance parabolic jumping corgi physics.
        let max_x_fp = (self.cols.saturating_sub(SPRITE_W) as i32) * FP;
        let max_jump_h_cells = (self.rows / 3).clamp(5, 16) as i32;
        for c in &mut self.corgis {
            if c.crouch_ticks > 0 {
                c.crouch_ticks -= 1;
                if c.crouch_ticks == 0 {
                    // Spring upward into a new playful jump (varied height & horizontal hop).
                    let min_vy = (max_jump_h_cells * 2 + 12).min(24);
                    let max_vy = (max_jump_h_cells * 3 + 18).clamp(min_vy + 4, 46);
                    c.vy_fp = -(self.rng.range(min_vy as usize, max_vy as usize) as i32);
                    let dir = if c.vx_fp < 0 { -1 } else { 1 };
                    let mag = self.rng.range(13, 24) as i32;
                    c.vx_fp = dir * mag;
                    c.jump_count = c.jump_count.saturating_add(1);
                }
                continue;
            }

            c.x_fp += c.vx_fp;
            if c.x_fp <= 0 {
                c.x_fp = 0;
                c.vx_fp = c.vx_fp.abs().max(12);
            } else if c.x_fp >= max_x_fp {
                c.x_fp = max_x_fp;
                c.vx_fp = -(c.vx_fp.abs().max(12));
            }

            c.y_fp += c.vy_fp;
            c.vy_fp += GRAVITY_FP;
            if c.y_fp < 0 {
                c.y_fp = 0;
                if c.vy_fp < 0 {
                    c.vy_fp = 0;
                }
            }
            if c.y_fp >= c.floor_y_fp {
                c.y_fp = c.floor_y_fp;
                c.vy_fp = 0;
                c.crouch_ticks = 2;
            }
        }
    }

    /// Composite Matrix digital rain and all jumping corgi sprites onto `canvas`.
    pub fn render(&self, canvas: &mut SaverCanvas) {
        canvas.clear_black();

        // Layer 1: Falling Matrix digital rain across the entire screen.
        for (x, col) in self.columns.iter().enumerate() {
            if x >= canvas.cols {
                break;
            }
            for y in 0..canvas.rows.min(self.rows) {
                let yi = y as i32;
                let mut best_dist: Option<(i32, i32)> = None;
                for d in &col.drops {
                    let head_y = d.head_fp / FP;
                    let dist = head_y - yi;
                    if dist >= 0 && dist <= d.trail_len {
                        match best_dist {
                            None => best_dist = Some((dist, d.trail_len)),
                            Some((bd, _)) if dist < bd => best_dist = Some((dist, d.trail_len)),
                            _ => {}
                        }
                    }
                }
                if let Some((dist, trail_len)) = best_dist {
                    let (fg, bold, dim) = if dist == 0 {
                        (MATRIX_HEAD_RGB, true, false)
                    } else if dist <= 2 {
                        (MATRIX_BRIGHT_RGB, true, false)
                    } else if dist * 2 <= trail_len {
                        (MATRIX_MID_RGB, false, false)
                    } else if dist + 2 < trail_len {
                        (MATRIX_DIM_RGB, false, true)
                    } else {
                        (MATRIX_TAIL_RGB, false, true)
                    };
                    let ch = col.glyphs[y];
                    canvas.set(
                        x,
                        y,
                        ch,
                        SaverStyle {
                            fg,
                            bg: MATRIX_BG,
                            bold,
                            dim,
                        },
                    );
                }
            }
        }

        // Layer 2: Jumping Blue Merle Cardigan Welsh Corgis composited via square half-blocks.
        for corgi in &self.corgis {
            let (cx, cy) = corgi.cell_pos();
            let frame = corgi.animation_frame();
            let flip = corgi.facing_left();

            for row_pair in 0..SPRITE_CELL_H {
                let sy_top = row_pair * 2;
                let sy_bot = sy_top + 1;
                let ty = cy + row_pair;
                if ty >= canvas.rows {
                    break;
                }
                for sx in 0..SPRITE_W {
                    let tx = cx + sx;
                    if tx >= canvas.cols {
                        break;
                    }
                    let top_idx = sprite_pixel(frame, sx, sy_top, flip);
                    let bot_idx = sprite_pixel(frame, sx, sy_bot, flip);
                    if top_idx == 0 && bot_idx == 0 {
                        continue; // Transparent: Matrix rain stays visible behind corgi!
                    }
                    if self.ascii_only {
                        let px = if top_idx != 0 { top_idx } else { bot_idx };
                        let ch = match px {
                            1 => '#',
                            2 => '@',
                            3 => '*',
                            4 => '+',
                            5 => 'O',
                            6 => 'v',
                            _ => '#',
                        };
                        canvas.set(
                            tx,
                            ty,
                            ch,
                            SaverStyle {
                                fg: CORGI_PALETTE[px as usize],
                                bg: MATRIX_BG,
                                bold: px == 3 || px == 5,
                                dim: false,
                            },
                        );
                        continue;
                    }
                    let (ch, fg, bg) = match (top_idx, bot_idx) {
                        (t, b) if t != 0 && b != 0 => (
                            '▀',
                            CORGI_PALETTE[t as usize],
                            CORGI_PALETTE[b as usize],
                        ),
                        (t, 0) => ('▀', CORGI_PALETTE[t as usize], MATRIX_BG),
                        (0, b) => ('▄', CORGI_PALETTE[b as usize], MATRIX_BG),
                        _ => continue,
                    };
                    canvas.set(
                        tx,
                        ty,
                        ch,
                        SaverStyle {
                            fg,
                            bg,
                            bold: false,
                            dim: false,
                        },
                    );
                }
            }
        }
    }
}

fn emit_rgb_sgr(out: &mut String, prev: Option<SaverStyle>, next: SaverStyle) {
    if prev == Some(next) {
        return;
    }
    // Most rain cells only change foreground. SGR 22 resets intensity
    // without losing the background we already selected.
    let same_bg = prev.is_some_and(|style| style.bg == next.bg);
    out.push_str(if same_bg { "\x1b[22" } else { "\x1b[0" });
    if next.bold {
        out.push_str(";1");
    }
    if next.dim {
        out.push_str(";2");
    }
    let (fr, fg, fb) = next.fg;
    let _ = write!(out, ";38;2;{fr};{fg};{fb}");
    if !same_bg {
        let (br, bg, bb) = next.bg;
        let _ = write!(out, ";48;2;{br};{bg};{bb}");
    }
    out.push('m');
}

/// Emit minimal differential ANSI sequence transforming `prev` into `curr`.
pub fn diff_canvas_to_ansi(prev: Option<&SaverCanvas>, curr: &SaverCanvas) -> String {
    let mut out = String::new();
    diff_canvas_into_ansi(prev, curr, &mut out);
    out
}

/// Reuse the caller's buffer across frames so mapped pages stay resident.
pub fn diff_canvas_into_ansi(prev: Option<&SaverCanvas>, curr: &SaverCanvas, out: &mut String) {
    out.clear();
    let full = prev.is_none_or(|p| p.cols != curr.cols || p.rows != curr.rows);
    out.reserve(if full { curr.cols * curr.rows * 4 } else { 4096 });
    let mut cur_style: Option<SaverStyle> = None;
    let mut cur_pos: Option<(usize, usize)> = None;

    for y in 0..curr.rows {
        for x in 0..curr.cols {
            // Skip bottom-right corner to prevent auto-scroll on wrapping terminals.
            if y + 1 == curr.rows && x + 1 == curr.cols {
                continue;
            }
            let c = curr.get(x, y);
            if !full && prev.is_some_and(|p| p.get(x, y) == c) {
                continue;
            }
            if cur_pos != Some((x, y)) {
                let _ = write!(out, "\x1b[{};{}H", y + 1, x + 1);
            }
            emit_rgb_sgr(out, cur_style, c.style);
            cur_style = Some(c.style);
            out.push(c.ch);
            cur_pos = Some((x + 1, y));
        }
    }
    if !out.is_empty() {
        out.push_str("\x1b[0m");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_preview_obeys_power_source_and_wall_clock() {
        let start = 7_000_000_000;
        assert!(IdlePreview::start(start, "present: 1\nac_online: 0\npercent: 47\n").is_none());
        for sample in ["", "present: 0\n", "present: 1\n", "present: 1\nac_online: 1\n"] {
            let preview = IdlePreview::start(start, sample).unwrap();
            assert_eq!(preview.wait_ms(start), 200);
            assert_eq!(preview.wait_ms(start + 4_901_500_000), 99);
            assert_eq!(preview.wait_ms(start + 5_000_000_000), 0);
            assert_eq!(preview.wait_ms(start + 6_000_000_000), 0);
        }
    }

    #[test]
    fn narrow_terminal_stays_in_bounds_and_reuses_the_background() {
        let mut saver = Screensaver::new(20, 6, None, true, 1);
        let mut canvas = SaverCanvas::new(20, 6);
        assert_eq!((canvas.cols, canvas.rows), (20, 6));
        for _ in 0..40 {
            saver.step();
            saver.render(&mut canvas);
            let frame = diff_canvas_to_ansi(None, &canvas);
            let mut lines = frame.split("\x1b[").filter(|part| part.contains(";1H"));
            for row in 1..=6 {
                assert!(lines.next().unwrap().starts_with(&format!("{row};1H")));
            }
            assert!(lines.next().is_none());
            let text = frame.split("\x1b[").map(|p| p.split_once(['H', 'm']).unwrap_or_default().1);
            assert!(frame.matches(";48;2;").count() < 20 * 6);
            assert_eq!(text.map(str::len).sum::<usize>(), 20 * 6 - 1);
        }
    }

    #[test]
    fn sprite_frames_use_valid_corgi_palette_and_mirror_cleanly() {
        for f in 0..4 {
            let mut non_zero = 0usize;
            let mut saw_eye = false;
            let mut saw_merle = false;
            let mut saw_tan = false;
            let mut saw_white = false;
            let mut saw_pink = false;
            for y in 0..SPRITE_H {
                for x in 0..SPRITE_W {
                    let p = sprite_pixel(f, x, y, false);
                    assert!(p <= 6);
                    if p != 0 {
                        non_zero += 1;
                    }
                    match p {
                        1 => saw_merle = true,
                        3 => saw_white = true,
                        4 => saw_tan = true,
                        5 => saw_eye = true,
                        6 => saw_pink = true,
                        _ => {}
                    }
                    // Mirroring is symmetric.
                    assert_eq!(sprite_pixel(f, x, y, true), sprite_pixel(f, SPRITE_W - 1 - x, y, false));
                }
            }
            assert!(non_zero >= 80, "frame {f} too sparse ({non_zero})");
            assert!(saw_merle && saw_white && saw_tan && saw_eye && saw_pink);
        }
    }

    #[test]
    fn jumping_corgi_physics_completes_parabolic_arcs_and_bounces_in_bounds() {
        let mut saver = Screensaver::new(80, 24, Some(2), false, 0x1234_5678);
        let mut seen_frames = [false; 4];
        let mut saw_left = false;
        let mut saw_right = false;
        for _ in 0..240 {
            saver.step();
            for c in &saver.corgis {
                let (cx, cy) = c.cell_pos();
                assert!(cx + SPRITE_W <= saver.cols);
                assert!(cy + SPRITE_CELL_H <= saver.rows);
                seen_frames[c.animation_frame()] = true;
                if c.facing_left() {
                    saw_left = true;
                } else {
                    saw_right = true;
                }
            }
        }
        assert!(seen_frames.iter().all(|&s| s), "all 4 jump frames should occur: {seen_frames:?}");
        assert!(saw_left && saw_right, "corgis should bounce in both directions");
        assert!(saver.corgis[0].jump_count >= 2);
    }

    #[test]
    fn screensaver_renders_matrix_rain_and_corgi_palette_with_minimal_diff() {
        for (cols, rows) in [(80, 24), (213, 60)] {
            let mut saver = Screensaver::new(cols, rows, None, false, 0xCAFE_BABE);
            let mut c1 = SaverCanvas::new(cols, rows);
            let mut c2 = SaverCanvas::new(cols, rows);
            saver.render(&mut c1);
            let full = diff_canvas_to_ansi(None, &c1);

            // Verify both Matrix symbols and Corgi half-block pixels with exact CORGI_PALETTE colors exist.
            let has_corgi_merle = c1
                .cells
                .iter()
                .any(|c| (c.ch == '▀' || c.ch == '▄') && (c.style.fg == CORGI_PALETTE[1] || c.style.bg == CORGI_PALETTE[1]));
            let has_corgi_eye = c1
                .cells
                .iter()
                .any(|c| (c.ch == '▀' || c.ch == '▄') && (c.style.fg == CORGI_PALETTE[5] || c.style.bg == CORGI_PALETTE[5]));
            let has_matrix_rain = c1
                .cells
                .iter()
                .any(|c| MATRIX_SYMBOLS.contains(&c.ch) && c.style.fg.1 >= 0x3C);
            assert!(has_corgi_merle, "missing merle coat pixels at {cols}x{rows}");
            assert!(has_corgi_eye, "missing blue merle eye pixels at {cols}x{rows}");
            assert!(has_matrix_rain, "missing falling Matrix glyphs at {cols}x{rows}");

            assert!(diff_canvas_to_ansi(Some(&c1), &c1).is_empty());

            // Stepped frame produces valid smaller differential update.
            saver.step();
            saver.render(&mut c2);
            let delta = diff_canvas_to_ansi(Some(&c1), &c2);
            let mut reused = String::from("previous output");
            diff_canvas_into_ansi(Some(&c1), &c2, &mut reused);
            assert_eq!(reused, delta);
            let capacity = reused.capacity();
            diff_canvas_into_ansi(Some(&c2), &c2, &mut reused);
            assert!(reused.is_empty());
            assert_eq!(reused.capacity(), capacity);
            assert!(!delta.is_empty() && delta.len() < full.len());
        }

        // ASCII fallback emits no non-ASCII characters.
        let mut ascii_saver = Screensaver::new(80, 24, Some(1), true, 42);
        let mut ac = SaverCanvas::new(80, 24);
        ascii_saver.step();
        ascii_saver.render(&mut ac);
        assert!(ac.cells.iter().all(|c| c.ch.is_ascii()));
    }

    #[test]
    fn screensaver_fbcon_pipeline_renders_corgis_and_katakana() {
        use corgos_abi::fbcon::{FbVtSet, FB_BG_RGB};
        use corgos_abi::fbcon_glyphs::{glyph_bitmap, GLYPH_EXTRA_BASE};

        let (cols, rows) = (128, 40);
        let mut saver = Screensaver::new(cols, rows, Some(3), false, 0x2026_C061);
        let mut canvas = SaverCanvas::new(cols, rows);
        for _ in 0..18 {
            saver.step();
        }
        saver.render(&mut canvas);
        let ansi = diff_canvas_to_ansi(None, &canvas);

        static TEST_VTS: std::sync::Mutex<FbVtSet> =
            std::sync::Mutex::new(FbVtSet::const_empty());
        let mut vts = TEST_VTS.lock().unwrap();
        vts.reset(cols, rows);
        assert!(vts.write_vt(0, b"\x1b[?25l", false));
        assert!(vts.write_vt(0, ansi.as_bytes(), false));
        assert!(!vts.cursor_visible());

        let mut half_blocks = 0usize;
        let mut katakana = 0usize;
        for r in 0..rows {
            for c in 0..cols {
                let g = vts.cell_at(c, r).glyph();
                if g == GLYPH_EXTRA_BASE + 46 || g == GLYPH_EXTRA_BASE + 25 {
                    half_blocks += 1;
                } else if (GLYPH_EXTRA_BASE + 47..=GLYPH_EXTRA_BASE + 79).contains(&g) {
                    katakana += 1;
                }
            }
        }
        assert!(half_blocks >= 150, "expected >=150 corgi half-block cells, got {half_blocks}");
        assert!(katakana >= 80, "expected >=80 Matrix Katakana cells, got {katakana}");

        if let Ok(path) = std::env::var("CORGOS_PREVIEW_PPM") {
            let (sx, sy) = (1usize, 2usize);
            let (cw, ch) = (9 * sx, 9 * sy);
            let (w, h) = (cols * cw, rows * ch);
            let mut rgb = vec![0u8; w * h * 3];
            for r in 0..rows {
                for c in 0..cols {
                    let cell = vts.cell_at(c, r);
                    let (fg, bg_opt) = cell.resolve_colors();
                    let bg = bg_opt.unwrap_or(FB_BG_RGB);
                    let (bmp, ext_r, ext_b) = glyph_bitmap(cell.glyph());
                    for gy in 0..9usize {
                        let bits = if gy < 8 { bmp[gy] } else if ext_b { bmp[7] } else { 0 };
                        let rlit = ext_r && (bits & 0x01) != 0;
                        for dy in 0..sy {
                            let py = r * ch + gy * sy + dy;
                            for gx in 0..9usize {
                                let lit = if gx < 8 { (bits & (0x80 >> gx)) != 0 } else { rlit };
                                let col_rgb = if lit { fg } else { bg };
                                for dx in 0..sx {
                                    let px = c * cw + gx * sx + dx;
                                    let off = (py * w + px) * 3;
                                    rgb[off] = col_rgb.0;
                                    rgb[off + 1] = col_rgb.1;
                                    rgb[off + 2] = col_rgb.2;
                                }
                            }
                        }
                    }
                }
            }
            let mut hdr = alloc::format!("P6\n{w} {h}\n255\n").into_bytes();
            hdr.extend_from_slice(&rgb);
            let _ = std::fs::write(path, hdr);
        }
    }
}
