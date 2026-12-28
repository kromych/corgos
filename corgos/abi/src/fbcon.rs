//! Shared 8x8 bitmap font, 1:2 aspect-ratio GOP scaling, and alpha-blended Blue Merle
//! Cardigan Welsh Corgi watermark for early UEFI and kernel framebuffer consoles.

#![forbid(unsafe_code)]

use crate::fbcon_glyphs::{rgb_to_xterm256, unicode_to_glyph, FbCell};

pub const FB_BG_RGB: (u8, u8, u8) = (0x10, 0x15, 0x1C);
pub const FB_FG_RGB: (u8, u8, u8) = (0xE6, 0xED, 0xF3);
pub const FB_PANIC_RGB: (u8, u8, u8) = (0xFF, 0x55, 0x55);

pub const MAX_FB_COLS: usize = 320;
pub const MAX_FB_ROWS: usize = 120;
/// The tenth grid belongs to the lock prompt. Alt+1..9 only select user VTs.
pub const FB_LOCK_VT: usize = 9;
pub const MAX_FB_VTS: usize = FB_LOCK_VT + 1;

/// Formatting and combining characters that occupy no framebuffer cell.
pub const fn is_zero_width(cp: u32) -> bool {
    matches!(cp, 0x0300..=0x036F | 0x200B..=0x200D | 0xFE00..=0xFE0F | 0xFEFF)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscMode {
    Normal,
    Esc,
    Csi,
}

/// Per-virtual-console character cell buffer with vertical scrolling, UTF-8 box/Braille
/// decoding, ANSI CSI/SGR 256-color/truecolor attributes, and cursor visibility.
#[derive(Debug)]
struct FbVtBuf {
    col: usize,
    row: usize,
    esc_mode: EscMode,
    csi_private: bool,
    csi_params: [u16; 16],
    csi_count: usize,
    csi_cur: u16,
    csi_has_digit: bool,
    fg: Option<u8>,
    bg: Option<u8>,
    bold: bool,
    dim: bool,
    reverse: bool,
    cursor_visible: bool,
    utf8_code: u32,
    utf8_min: u32,
    utf8_rem: u8,
    row_len: [u16; MAX_FB_ROWS],
    cells: [FbCell; MAX_FB_COLS * MAX_FB_ROWS],
}

impl FbVtBuf {
    const fn const_empty() -> Self {
        Self {
            col: 0,
            row: 0,
            esc_mode: EscMode::Normal,
            csi_private: false,
            csi_params: [0; 16],
            csi_count: 0,
            csi_cur: 0,
            csi_has_digit: false,
            fg: None,
            bg: None,
            bold: false,
            dim: false,
            reverse: false,
            cursor_visible: true,
            utf8_code: 0,
            utf8_min: 0,
            utf8_rem: 0,
            row_len: [0; MAX_FB_ROWS],
            cells: [FbCell::BLANK; MAX_FB_COLS * MAX_FB_ROWS],
        }
    }

    fn reset(&mut self) {
        self.col = 0;
        self.row = 0;
        self.esc_mode = EscMode::Normal;
        self.csi_private = false;
        self.csi_params = [0; 16];
        self.csi_count = 0;
        self.csi_cur = 0;
        self.csi_has_digit = false;
        self.fg = None;
        self.bg = None;
        self.bold = false;
        self.dim = false;
        self.reverse = false;
        self.cursor_visible = true;
        self.utf8_code = 0;
        self.utf8_min = 0;
        self.utf8_rem = 0;
        self.row_len.fill(0);
        self.cells.fill(FbCell::BLANK);
    }

    #[inline]
    fn cursor(&self, cols: usize, rows: usize) -> (usize, usize) {
        (
            self.col.min(cols.saturating_sub(1)),
            self.row.min(rows.saturating_sub(1)),
        )
    }

    #[inline]
    fn cell_at(&self, cols: usize, rows: usize, col: usize, row: usize) -> FbCell {
        if col < cols && row < rows {
            self.cells[row * MAX_FB_COLS + col]
        } else {
            FbCell::BLANK
        }
    }

    fn clear_row_range(&mut self, cols: usize, rows: usize, row: usize, start_col: usize, end_col: usize) {
        if row >= rows {
            return;
        }
        let s = start_col.min(cols);
        let e = end_col.min(cols);
        if s >= e {
            return;
        }
        let base = row * MAX_FB_COLS;
        self.cells[base + s..base + e].fill(FbCell::BLANK);
        if e >= self.row_len[row] as usize {
            self.row_len[row] = (self.row_len[row] as usize).min(s) as u16;
        }
    }

    fn clear_all_cells(&mut self, cols: usize, rows: usize) {
        for r in 0..rows {
            let clear_len = (self.row_len[r] as usize).min(cols);
            if clear_len > 0 {
                let base = r * MAX_FB_COLS;
                self.cells[base..base + clear_len].fill(FbCell::BLANK);
                self.row_len[r] = 0;
            }
        }
    }

    fn scroll_up(&mut self, cols: usize, rows: usize) {
        if rows <= 1 {
            self.cells[..cols].fill(FbCell::BLANK);
            self.row_len[0] = 0;
            self.row = 0;
            return;
        }
        let stride = MAX_FB_COLS;
        for r in 0..(rows - 1) {
            let dst_off = r * stride;
            let src_off = (r + 1) * stride;
            let copy_len = (self.row_len[r] as usize)
                .max(self.row_len[r + 1] as usize)
                .min(cols);
            if copy_len > 0 {
                self.cells.copy_within(src_off..src_off + copy_len, dst_off);
            }
            self.row_len[r] = self.row_len[r + 1];
        }
        let last = rows - 1;
        let last_off = last * stride;
        let clear_len = (self.row_len[last] as usize).min(cols);
        if clear_len > 0 {
            self.cells[last_off..last_off + clear_len].fill(FbCell::BLANK);
        }
        self.row_len[last] = 0;
        self.row = last;
    }

    fn newline(&mut self, cols: usize, rows: usize) {
        self.col = 0;
        if self.row + 1 < rows {
            self.row += 1;
        } else {
            self.scroll_up(cols, rows);
        }
    }

    fn put_glyph(&mut self, cols: usize, rows: usize, col: usize, row: usize, glyph: u16, panic_color: bool) {
        if col >= cols || row >= rows {
            return;
        }
        let cell = FbCell::new(glyph, self.fg, self.bg, self.bold, self.dim, self.reverse, panic_color);
        self.cells[row * MAX_FB_COLS + col] = cell;
        let next_len = (col + 1) as u16;
        if next_len > self.row_len[row] {
            self.row_len[row] = next_len;
        }
    }

    fn put_codepoint(&mut self, cols: usize, rows: usize, cp: u32, panic_color: bool) {
        if is_zero_width(cp) {
            return;
        }
        if self.col >= cols {
            self.newline(cols, rows);
        }
        let glyph = unicode_to_glyph(cp);
        self.put_glyph(cols, rows, self.col, self.row, glyph, panic_color);
        self.col += 1;
    }

    fn csi_param(&self, idx: usize, default: usize) -> usize {
        if idx < self.csi_count {
            let v = self.csi_params[idx] as usize;
            if v == 0 { default } else { v }
        } else {
            default
        }
    }

    fn exec_sgr(&mut self) {
        if self.csi_count == 0 {
            self.fg = None;
            self.bg = None;
            self.bold = false;
            self.dim = false;
            self.reverse = false;
            return;
        }
        let mut i = 0usize;
        while i < self.csi_count {
            match self.csi_params[i] {
                0 => {
                    self.fg = None;
                    self.bg = None;
                    self.bold = false;
                    self.dim = false;
                    self.reverse = false;
                }
                1 => self.bold = true,
                2 => self.dim = true,
                7 => self.reverse = true,
                22 => {
                    self.bold = false;
                    self.dim = false;
                }
                27 => self.reverse = false,
                30..=37 => self.fg = Some((self.csi_params[i] - 30) as u8),
                39 => self.fg = None,
                40..=47 => self.bg = Some((self.csi_params[i] - 40) as u8),
                49 => self.bg = None,
                90..=97 => self.fg = Some((self.csi_params[i] - 90 + 8) as u8),
                100..=107 => self.bg = Some((self.csi_params[i] - 100 + 8) as u8),
                38 | 48 => {
                    let is_fg = self.csi_params[i] == 38;
                    if i + 2 < self.csi_count && self.csi_params[i + 1] == 5 {
                        let c = (self.csi_params[i + 2] & 0xFF) as u8;
                        if is_fg { self.fg = Some(c); } else { self.bg = Some(c); }
                        i += 2;
                    } else if i + 4 < self.csi_count && self.csi_params[i + 1] == 2 {
                        let r = (self.csi_params[i + 2].min(255)) as u8;
                        let g = (self.csi_params[i + 3].min(255)) as u8;
                        let b = (self.csi_params[i + 4].min(255)) as u8;
                        let c = rgb_to_xterm256(r, g, b);
                        if is_fg { self.fg = Some(c); } else { self.bg = Some(c); }
                        i += 4;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    fn exec_csi(&mut self, cols: usize, rows: usize, final_byte: u8) {
        if (self.csi_has_digit || self.csi_count > 0) && self.csi_count < self.csi_params.len() {
            self.csi_params[self.csi_count] = self.csi_cur;
            self.csi_count += 1;
        }
        if self.csi_private {
            if self.csi_count > 0 && self.csi_params[0] == 25 {
                match final_byte {
                    b'l' => self.cursor_visible = false,
                    b'h' => self.cursor_visible = true,
                    _ => {}
                }
            }
            return;
        }
        match final_byte {
            b'm' => self.exec_sgr(),
            b'J' => {
                let mode = if self.csi_count > 0 { self.csi_params[0] } else { 0 };
                match mode {
                    0 => {
                        self.clear_row_range(cols, rows, self.row, self.col, cols);
                        for r in (self.row + 1)..rows {
                            self.clear_row_range(cols, rows, r, 0, cols);
                        }
                    }
                    1 => {
                        for r in 0..self.row {
                            self.clear_row_range(cols, rows, r, 0, cols);
                        }
                        self.clear_row_range(cols, rows, self.row, 0, self.col.saturating_add(1));
                    }
                    2 | 3 => self.clear_all_cells(cols, rows),
                    _ => {}
                }
            }
            b'K' => {
                let mode = if self.csi_count > 0 { self.csi_params[0] } else { 0 };
                match mode {
                    0 => self.clear_row_range(cols, rows, self.row, self.col, cols),
                    1 => self.clear_row_range(cols, rows, self.row, 0, self.col.saturating_add(1)),
                    2 => self.clear_row_range(cols, rows, self.row, 0, cols),
                    _ => {}
                }
            }
            b'H' | b'f' => {
                let r = self.csi_param(0, 1).saturating_sub(1);
                let c = self.csi_param(1, 1).saturating_sub(1);
                self.row = r.min(rows.saturating_sub(1));
                self.col = c.min(cols.saturating_sub(1));
            }
            b'A' => {
                let n = self.csi_param(0, 1);
                self.row = self.row.saturating_sub(n);
            }
            b'B' => {
                let n = self.csi_param(0, 1);
                self.row = (self.row + n).min(rows.saturating_sub(1));
            }
            b'C' => {
                let n = self.csi_param(0, 1);
                self.col = (self.col + n).min(cols.saturating_sub(1));
            }
            b'D' => {
                let n = self.csi_param(0, 1);
                self.col = self.col.saturating_sub(n);
            }
            b'G' => {
                let c = self.csi_param(0, 1).saturating_sub(1);
                self.col = c.min(cols.saturating_sub(1));
            }
            _ => {}
        }
    }

    fn write_bytes(&mut self, cols: usize, rows: usize, bytes: &[u8], panic_color: bool) {
        for &b in bytes {
            match self.esc_mode {
                EscMode::Esc => {
                    if b == b'[' {
                        self.esc_mode = EscMode::Csi;
                        self.csi_private = false;
                        self.csi_params = [0; 16];
                        self.csi_count = 0;
                        self.csi_cur = 0;
                        self.csi_has_digit = false;
                    } else {
                        self.esc_mode = EscMode::Normal;
                    }
                    continue;
                }
                EscMode::Csi => {
                    if b == b'?' && self.csi_count == 0 && !self.csi_has_digit {
                        self.csi_private = true;
                    } else if b.is_ascii_digit() {
                        self.csi_cur = self
                            .csi_cur
                            .saturating_mul(10)
                            .saturating_add((b - b'0') as u16);
                        self.csi_has_digit = true;
                    } else if b == b';' {
                        if self.csi_count < self.csi_params.len() {
                            self.csi_params[self.csi_count] = self.csi_cur;
                            self.csi_count += 1;
                        }
                        self.csi_cur = 0;
                        self.csi_has_digit = false;
                    } else if (0x40..=0x7E).contains(&b) {
                        self.exec_csi(cols, rows, b);
                        self.esc_mode = EscMode::Normal;
                    } else if !(0x20..=0x3F).contains(&b) {
                        self.esc_mode = EscMode::Normal;
                    }
                    continue;
                }
                EscMode::Normal => {}
            }
            if self.utf8_rem > 0 {
                if (b & 0xC0) == 0x80 {
                    self.utf8_code = (self.utf8_code << 6) | ((b & 0x3F) as u32);
                    self.utf8_rem -= 1;
                    if self.utf8_rem == 0 {
                        let cp = self.utf8_code;
                        let valid = cp >= self.utf8_min
                            && cp <= 0x10_FFFF
                            && !(0xD800..=0xDFFF).contains(&cp);
                        self.put_codepoint(
                            cols,
                            rows,
                            if valid { cp } else { 0xFFFD },
                            panic_color,
                        );
                    }
                    continue;
                } else {
                    // Truncated multi-byte sequence: emit U+FFFD and re-process `b`.
                    self.utf8_rem = 0;
                    self.put_codepoint(cols, rows, 0xFFFD, panic_color);
                }
            }
            match b {
                0x1B => self.esc_mode = EscMode::Esc,
                b'\n' => self.newline(cols, rows),
                b'\r' => self.col = 0,
                0x08 => {
                    self.col = self.col.saturating_sub(1);
                }
                b'\t' => {
                    let next = ((self.col + 4) & !3).min(cols);
                    while self.col < next {
                        self.put_glyph(cols, rows, self.col, self.row, 0, panic_color);
                        self.col += 1;
                    }
                }
                0x20..=0x7E => {
                    self.put_codepoint(cols, rows, b as u32, panic_color);
                }
                0xC2..=0xDF => {
                    self.utf8_code = (b & 0x1F) as u32;
                    self.utf8_min = 0x80;
                    self.utf8_rem = 1;
                }
                0xE0..=0xEF => {
                    self.utf8_code = (b & 0x0F) as u32;
                    self.utf8_min = 0x800;
                    self.utf8_rem = 2;
                }
                0xF0..=0xF4 => {
                    self.utf8_code = (b & 0x07) as u32;
                    self.utf8_min = 0x10000;
                    self.utf8_rem = 3;
                }
                0x80..=0xC1 | 0xF5..=0xFF => {
                    self.put_codepoint(cols, rows, 0xFFFD, panic_color);
                }
                _ => {}
            }
        }
    }
}

fn flush_vt_diff(
    vt: &FbVtBuf,
    cols: usize,
    rows: usize,
    screen: &mut [FbCell; MAX_FB_COLS * MAX_FB_ROWS],
    screen_row_len: &mut [u16; MAX_FB_ROWS],
    mut draw_cell: impl FnMut(usize, usize, FbCell),
) {
    for r in 0..rows {
        let span = (vt.row_len[r] as usize)
            .max(screen_row_len[r] as usize)
            .min(cols);
        let base = r * MAX_FB_COLS;
        for c in 0..span {
            let idx = base + c;
            let v = vt.cells[idx];
            if v != screen[idx] {
                screen[idx] = v;
                draw_cell(c, r, v);
            }
        }
        screen_row_len[r] = vt.row_len[r];
    }
}

/// Single-console cached-RAM character cell grid (used by early UEFI `boot_logger`).
#[derive(Debug)]
pub struct FbTextGrid {
    cols: usize,
    rows: usize,
    vt: FbVtBuf,
    screen_row_len: [u16; MAX_FB_ROWS],
    screen: [FbCell; MAX_FB_COLS * MAX_FB_ROWS],
}

impl FbTextGrid {
    pub const fn const_empty() -> Self {
        Self {
            cols: 80,
            rows: 25,
            vt: FbVtBuf::const_empty(),
            screen_row_len: [0; MAX_FB_ROWS],
            screen: [FbCell::BLANK; MAX_FB_COLS * MAX_FB_ROWS],
        }
    }

    /// Re-initialize grid geometry in place without staging the backing buffer on the stack.
    pub fn reset(&mut self, cols: usize, rows: usize) {
        self.cols = cols.clamp(1, MAX_FB_COLS);
        self.rows = rows.clamp(1, MAX_FB_ROWS);
        self.vt.reset();
        self.screen_row_len.fill(0);
        self.screen.fill(FbCell::BLANK);
    }

    #[inline]
    pub fn cursor(&self) -> (usize, usize) {
        self.vt.cursor(self.cols, self.rows)
    }

    #[inline]
    pub fn cell_info(&self, col: usize, row: usize) -> (u8, bool) {
        let c = self.vt.cell_at(self.cols, self.rows, col, row);
        (c.ascii_fallback(), c.is_panic())
    }

    pub fn write_bytes(&mut self, bytes: &[u8], panic_color: bool) {
        self.vt.write_bytes(self.cols, self.rows, bytes, panic_color);
    }

    /// Emit `(col, row, ascii_byte, is_panic)` strictly for cells that changed since the last flush.
    pub fn flush_diff(&mut self, mut draw_cell: impl FnMut(usize, usize, u8, bool)) {
        flush_vt_diff(
            &self.vt,
            self.cols,
            self.rows,
            &mut self.screen,
            &mut self.screen_row_len,
            |c, r, cell| draw_cell(c, r, cell.ascii_fallback(), cell.is_panic()),
        );
    }

    pub fn cell_at(&self, col: usize, row: usize) -> u8 {
        self.cell_info(col, row).0
    }
}

/// Multi-VT framebuffer grid managing [`MAX_FB_VTS`] independent
/// virtual consoles over one shared physical VRAM shadow for minimal-diff VT switches.
#[derive(Debug)]
pub struct FbVtSet {
    cols: usize,
    rows: usize,
    active_vt: usize,
    vts: [FbVtBuf; MAX_FB_VTS],
    screen_row_len: [u16; MAX_FB_ROWS],
    screen: [FbCell; MAX_FB_COLS * MAX_FB_ROWS],
}

impl FbVtSet {
    /// Zero-initialized storage for a large static VT bank. Call reset()
    /// before use to establish the viewport and initial cursor visibility.
    pub const fn const_unconfigured() -> Self {
        let mut bank = Self::const_empty();
        bank.cols = 0;
        bank.rows = 0;
        let mut i = 0;
        while i < MAX_FB_VTS {
            bank.vts[i].cursor_visible = false;
            i += 1;
        }
        bank
    }

    pub const fn const_empty() -> Self {
        Self {
            cols: 80,
            rows: 25,
            active_vt: 0,
            vts: [const { FbVtBuf::const_empty() }; MAX_FB_VTS],
            screen_row_len: [0; MAX_FB_ROWS],
            screen: [FbCell::BLANK; MAX_FB_COLS * MAX_FB_ROWS],
        }
    }

    pub fn reset(&mut self, cols: usize, rows: usize) {
        self.cols = cols.clamp(1, MAX_FB_COLS);
        self.rows = rows.clamp(1, MAX_FB_ROWS);
        self.active_vt = 0;
        for vt in &mut self.vts {
            vt.reset();
        }
        self.screen_row_len.fill(0);
        self.screen.fill(FbCell::BLANK);
    }

    /// Start a fresh terminal in a reused slot, including its parser state.
    pub fn reset_vt(&mut self, vt: usize) {
        if let Some(buf) = self.vts.get_mut(vt) {
            buf.reset();
        }
    }

    /// Resize the visible text viewport while preserving existing VT buffers and clamping cursors.
    pub fn resize(&mut self, cols: usize, rows: usize) {
        self.cols = cols.clamp(1, MAX_FB_COLS);
        self.rows = rows.clamp(1, MAX_FB_ROWS);
        for vt in &mut self.vts {
            if vt.col >= self.cols {
                vt.col = self.cols.saturating_sub(1);
            }
            if vt.row >= self.rows {
                let shift = vt.row + 1 - self.rows;
                for _ in 0..shift {
                    vt.scroll_up(self.cols, self.rows);
                }
            }
        }
        self.screen_row_len.fill(0);
        self.screen.fill(FbCell::BLANK);
    }

    #[inline]
    pub fn cols(&self) -> usize {
        self.cols
    }

    #[inline]
    pub fn rows(&self) -> usize {
        self.rows
    }

    #[inline]
    pub fn active_vt(&self) -> usize {
        self.active_vt
    }

    #[inline]
    pub fn cursor(&self) -> (usize, usize) {
        self.vts[self.active_vt].cursor(self.cols, self.rows)
    }

    #[inline]
    pub fn cursor_visible(&self) -> bool {
        self.vts[self.active_vt].cursor_visible
    }

    #[inline]
    pub fn cell_at(&self, col: usize, row: usize) -> FbCell {
        self.vts[self.active_vt].cell_at(self.cols, self.rows, col, row)
    }

    #[inline]
    pub fn cell_info(&self, col: usize, row: usize) -> (u8, bool) {
        let c = self.cell_at(col, row);
        (c.ascii_fallback(), c.is_panic())
    }

    /// Write bytes into virtual console `vt` (`0..MAX_FB_VTS`), returning `true` if `vt`
    /// is currently active and should be flushed to the physical framebuffer.
    pub fn write_vt(&mut self, vt: usize, bytes: &[u8], panic_color: bool) -> bool {
        if vt >= MAX_FB_VTS {
            return false;
        }
        self.vts[vt].write_bytes(self.cols, self.rows, bytes, panic_color);
        vt == self.active_vt
    }

    /// Switch the displayed virtual console to `new_vt` (`0..MAX_FB_VTS`).
    /// Returns `true` if `new_vt` is in range and differs from the previous active VT.
    pub fn switch_vt(&mut self, new_vt: usize) -> bool {
        if new_vt >= MAX_FB_VTS || new_vt == self.active_vt {
            return false;
        }
        self.active_vt = new_vt;
        true
    }

    /// Flush only cells that differ between the active VT and the physical VRAM shadow.
    pub fn flush_diff(&mut self, draw_cell: impl FnMut(usize, usize, FbCell)) {
        flush_vt_diff(
            &self.vts[self.active_vt],
            self.cols,
            self.rows,
            &mut self.screen,
            &mut self.screen_row_len,
            draw_cell,
        );
    }
}

/// Compute rectangular `(scale_x, scale_y)` pixel multipliers for the 8x8 bitmap font so
/// glyphs maintain classic 1:2 monospace proportions (like 8x16 / 16x32 HiDPI terminal fonts)
/// rather than wide square blocks.
///
/// - `3840x2160` (4K UHD) -> `(2, 4)` (16x32 glyphs, 18x36 cells = 213 cols x 60 rows)
/// - `2560x1440` (QHD)    -> `(2, 3)` (16x24 glyphs, 18x28 cells = 142 cols x 51 rows)
/// - `1920x1080` (1080p)  -> `(1, 2)` (8x16 glyphs, 9x18 cells = 213 cols x 60 rows)
/// - `<= 1440px`          -> `(1, 2)` (8x16 glyphs, 9x18 cells)
pub const fn fb_scale_for_resolution(width: u32, height: u32) -> (usize, usize) {
    if width >= 3200 && height >= 1800 {
        (2, 4)
    } else if width >= 2200 && height >= 1300 {
        (2, 3)
    } else {
        (1, 2)
    }
}

/// Convert an explicit integer console scale factor (`1..=4`) into `(sx, sy)` preserving
/// narrow 1:2 terminal typography.
pub const fn fb_scale_from_factor(factor: usize) -> (usize, usize) {
    let f = if factor < 1 {
        1
    } else if factor > 4 {
        4
    } else {
        factor
    };
    (f, f * 2)
}

/// Cell pitch `(cell_w, cell_h)` including 1x horizontal kerning and 1x vertical leading.
pub const fn fb_cell_size(sx: usize, sy: usize) -> (usize, usize) {
    (9 * sx, 9 * sy)
}

/// Pack an `(r, g, b)` triple into a 32-bit BGRX or RGBX linear framebuffer pixel.
#[inline]
pub const fn pack_fb_pixel(r: u8, g: u8, b: u8, is_bgr: bool) -> u32 {
    if is_bgr {
        ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
    } else {
        ((b as u32) << 16) | ((g as u32) << 8) | (r as u32)
    }
}

/// 48x40 4-bit indexed sprite of a Blue Merle Cardigan Welsh Corgi (big rounded upright ears,
/// dappled blue-grey and charcoal merle coat, white ruff/blaze/paws, tan points, long fox tail).
pub const CORGI_W: usize = 48;
pub const CORGI_H: usize = 40;
/// Alpha weight out of 256 (~26% opacity) so console text over the watermark stays high-contrast.
pub const CORGI_ALPHA: u32 = 68;

pub const CORGI_PALETTE: [(u8, u8, u8); 7] = [
    (0x00, 0x00, 0x00), // 0: transparent
    (0x82, 0x98, 0xB0), // 1: silvery blue-merle coat
    (0x28, 0x30, 0x3C), // 2: charcoal merle patches and nose
    (0xEC, 0xF2, 0xF8), // 3: white chest ruff, blaze, paws, tail tip
    (0xCC, 0x8A, 0x4E), // 4: warm tan/copper Cardigan points
    (0x64, 0xC8, 0xF8), // 5: bright blue merle eye
    (0xCE, 0x7E, 0x8C), // 6: inner ear and tongue rose
];

const CORGI_PIXELS_PACKED: [u8; CORGI_W * CORGI_H / 2] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x11, 0x11, 0x10, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x22, 0x10, 0x00,
    0x01, 0x11, 0x22, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x12, 0x22, 0x11, 0x00, 0x01, 0x12, 0x22, 0x21, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0x26, 0x21, 0x00,
    0x01, 0x66, 0x62, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x22, 0x66, 0x21, 0x00, 0x01, 0x66, 0x62, 0x22, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0x66, 0x61, 0x00,
    0x01, 0x66, 0x62, 0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x12, 0x66, 0x61, 0x00, 0x01, 0x66, 0x62, 0x21, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x66, 0x61, 0x00,
    0x01, 0x66, 0x62, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x11, 0x66, 0x61, 0x00, 0x01, 0x66, 0x61, 0x11, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x16, 0x11, 0x11,
    0x11, 0x16, 0x11, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x22, 0x43, 0x31, 0x44, 0x22, 0x11, 0x10, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0x43, 0x32,
    0x44, 0x22, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x25, 0x23, 0x35, 0x52, 0x22, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x12, 0x23, 0x32,
    0x52, 0x22, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x22, 0x23, 0x33, 0x33, 0x31, 0x44, 0x41, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0x23, 0x33, 0x33, 0x31,
    0x44, 0x44, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x33, 0x30,
    0x00, 0x00, 0x00, 0x33, 0x33, 0x33, 0x33, 0x31, 0x44, 0x44, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x33, 0x30, 0x00, 0x00, 0x00, 0x03, 0x22, 0x22, 0x33, 0x31,
    0x44, 0x41, 0x33, 0x00, 0x01, 0x11, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x33, 0x30,
    0x00, 0x00, 0x00, 0x00, 0x06, 0x63, 0x33, 0x31, 0x11, 0x33, 0x33, 0x32, 0x22, 0x11, 0x11, 0x11,
    0x11, 0x00, 0x00, 0x00, 0x01, 0x13, 0x33, 0x30, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x33,
    0x33, 0x33, 0x33, 0x32, 0x12, 0x22, 0x22, 0x21, 0x11, 0x11, 0x00, 0x00, 0x11, 0x11, 0x11, 0x10,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x33, 0x33, 0x33, 0x33, 0x32, 0x22, 0x22, 0x12, 0x22,
    0x22, 0x22, 0x10, 0x01, 0x12, 0x21, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x22, 0x22, 0x22, 0x21, 0x22, 0x22, 0x22, 0x11, 0x21, 0x12, 0x21, 0x11, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x33, 0x33, 0x33, 0x33, 0x33, 0x21, 0x11, 0x12, 0x22, 0x21,
    0x21, 0x22, 0x11, 0x22, 0x11, 0x11, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x21, 0x22, 0x22, 0x11, 0x11, 0x22, 0x22, 0x11, 0x22, 0x11, 0x11, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x33, 0x33, 0x33, 0x33, 0x33, 0x11, 0x22, 0x12, 0x11, 0x22,
    0x21, 0x11, 0x11, 0x21, 0x11, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x11, 0x22, 0x22, 0x12, 0x21, 0x22, 0x11, 0x11, 0x11, 0x11, 0x10, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x22,
    0x22, 0x22, 0x21, 0x11, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x43,
    0x33, 0x44, 0x33, 0x33, 0x33, 0x33, 0x33, 0x31, 0x12, 0x22, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x44, 0x34, 0x44, 0x43, 0x33, 0x33, 0x33, 0x22, 0x21,
    0x11, 0x11, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x44,
    0x34, 0x44, 0x43, 0x33, 0x33, 0x33, 0x22, 0x21, 0x11, 0x11, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x44, 0x04, 0x44, 0x40, 0x00, 0x33, 0x33, 0x22, 0x21,
    0x44, 0x41, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x44,
    0x04, 0x44, 0x40, 0x00, 0x00, 0x00, 0x22, 0x21, 0x44, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x44, 0x04, 0x44, 0x40, 0x00, 0x00, 0x00, 0x22, 0x21,
    0x44, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x33, 0x30,
    0x03, 0x33, 0x00, 0x00, 0x00, 0x03, 0x33, 0x30, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x33, 0x33, 0x33, 0x33, 0x30, 0x00, 0x00, 0x03, 0x33, 0x33,
    0x33, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x33, 0x30,
    0x33, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x33, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x33, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Precomputed bounding box and pixel scale for the centered Cardigan Corgi watermark.
#[derive(Debug, Clone, Copy)]
pub struct CorgiWatermark {
    pub x0: usize,
    pub y0: usize,
    pub x1: usize,
    pub y1: usize,
    pub px_scale: usize,
    pub bg_packed: u32,
    pub blended: [u32; 7],
}

impl CorgiWatermark {
    pub const fn new(width: usize, height: usize, is_bgr: bool) -> Self {
        let (br, bg, bb) = FB_BG_RGB;
        let bg_packed = pack_fb_pixel(br, bg, bb, is_bgr);
        let mut blended = [bg_packed; 7];
        let mut i = 1usize;
        while i < 7 {
            let (sr, sg, sb) = CORGI_PALETTE[i];
            let a = CORGI_ALPHA;
            let inv = 256 - a;
            let r = ((br as u32 * inv + sr as u32 * a) >> 8) as u8;
            let g = ((bg as u32 * inv + sg as u32 * a) >> 8) as u8;
            let b = ((bb as u32 * inv + sb as u32 * a) >> 8) as u8;
            blended[i] = pack_fb_pixel(r, g, b, is_bgr);
            i += 1;
        }
        let max_by_h = (height * 46 / 100) / CORGI_H;
        let max_by_w = (width * 46 / 100) / CORGI_W;
        let px_scale = if max_by_h < max_by_w { max_by_h } else { max_by_w };
        let px_scale = if px_scale < 1 { 1 } else { px_scale };
        let draw_w = CORGI_W * px_scale;
        let draw_h = CORGI_H * px_scale;
        let x0 = width.saturating_sub(draw_w) / 2;
        let y0 = height.saturating_sub(draw_h) / 2;
        Self {
            x0,
            y0,
            x1: x0 + draw_w,
            y1: y0 + draw_h,
            px_scale,
            bg_packed,
            blended,
        }
    }

    #[inline]
    pub const fn row_intersects(&self, y0: usize, y1: usize) -> bool {
        y1 > self.y0 && y0 < self.y1
    }

    #[inline]
    pub fn bg_pixel(&self, x: usize, y: usize) -> u32 {
        if x < self.x0 || x >= self.x1 || y < self.y0 || y >= self.y1 {
            return self.bg_packed;
        }
        let sx = (x - self.x0) / self.px_scale;
        let sy = (y - self.y0) / self.px_scale;
        let byte = CORGI_PIXELS_PACKED[sy * (CORGI_W / 2) + (sx >> 1)];
        let idx = if (sx & 1) == 0 {
            (byte >> 4) as usize
        } else {
            (byte & 0x0F) as usize
        };
        if idx < 7 {
            self.blended[idx]
        } else {
            self.bg_packed
        }
    }
}

/// Compact 8x8 ASCII bitmap font for printable codes `0x20..=0x7E` (MSB = leftmost pixel).
pub const FONT_8X8: [[u8; 8]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // ' '
    [0x18, 0x3C, 0x3C, 0x18, 0x18, 0x00, 0x18, 0x00], // '!'
    [0x6C, 0x6C, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00], // '"'
    [0x6C, 0x6C, 0xFE, 0x6C, 0xFE, 0x6C, 0x6C, 0x00], // '#'
    [0x18, 0x3E, 0x60, 0x3C, 0x06, 0x7C, 0x18, 0x00], // '$'
    [0x00, 0xC6, 0xCC, 0x18, 0x30, 0x66, 0xC6, 0x00], // '%'
    [0x38, 0x6C, 0x38, 0x76, 0xDC, 0xCC, 0x76, 0x00], // '&'
    [0x18, 0x18, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00], // '\''
    [0x0C, 0x18, 0x30, 0x30, 0x30, 0x18, 0x0C, 0x00], // '('
    [0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x18, 0x30, 0x00], // ')'
    [0x00, 0x66, 0x3C, 0xFF, 0x3C, 0x66, 0x00, 0x00], // '*'
    [0x00, 0x18, 0x18, 0x7E, 0x18, 0x18, 0x00, 0x00], // '+'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x30], // ','
    [0x00, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x00, 0x00], // '-'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00], // '.'
    [0x06, 0x0C, 0x18, 0x30, 0x60, 0xC0, 0x80, 0x00], // '/'
    [0x7C, 0xC6, 0xCE, 0xD6, 0xE6, 0xC6, 0x7C, 0x00], // '0'
    [0x18, 0x38, 0x18, 0x18, 0x18, 0x18, 0x7E, 0x00], // '1'
    [0x7C, 0xC6, 0x06, 0x1C, 0x30, 0x66, 0xFE, 0x00], // '2'
    [0x7C, 0xC6, 0x06, 0x3C, 0x06, 0xC6, 0x7C, 0x00], // '3'
    [0x1C, 0x3C, 0x6C, 0xCC, 0xFE, 0x0C, 0x1E, 0x00], // '4'
    [0xFE, 0xC0, 0xFC, 0x06, 0x06, 0xC6, 0x7C, 0x00], // '5'
    [0x38, 0x60, 0xC0, 0xFC, 0xC6, 0xC6, 0x7C, 0x00], // '6'
    [0xFE, 0xC6, 0x0C, 0x18, 0x30, 0x30, 0x30, 0x00], // '7'
    [0x7C, 0xC6, 0xC6, 0x7C, 0xC6, 0xC6, 0x7C, 0x00], // '8'
    [0x7C, 0xC6, 0xC6, 0x7E, 0x06, 0x0C, 0x78, 0x00], // '9'
    [0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x00], // ':'
    [0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x30], // ';'
    [0x0C, 0x18, 0x30, 0x60, 0x30, 0x18, 0x0C, 0x00], // '<'
    [0x00, 0x00, 0x7E, 0x00, 0x00, 0x7E, 0x00, 0x00], // '='
    [0x60, 0x30, 0x18, 0x0C, 0x18, 0x30, 0x60, 0x00], // '>'
    [0x7C, 0xC6, 0x0C, 0x18, 0x18, 0x00, 0x18, 0x00], // '?'
    [0x7C, 0xC6, 0xDE, 0xDE, 0xDE, 0xC0, 0x78, 0x00], // '@'
    [0x38, 0x6C, 0xC6, 0xFE, 0xC6, 0xC6, 0xC6, 0x00], // 'A'
    [0xFC, 0x66, 0x66, 0x7C, 0x66, 0x66, 0xFC, 0x00], // 'B'
    [0x3C, 0x66, 0xC0, 0xC0, 0xC0, 0x66, 0x3C, 0x00], // 'C'
    [0xF8, 0x6C, 0x66, 0x66, 0x66, 0x6C, 0xF8, 0x00], // 'D'
    [0xFE, 0x62, 0x68, 0x78, 0x68, 0x62, 0xFE, 0x00], // 'E'
    [0xFE, 0x62, 0x68, 0x78, 0x68, 0x60, 0xF0, 0x00], // 'F'
    [0x3C, 0x66, 0xC0, 0xC0, 0xCE, 0x66, 0x3A, 0x00], // 'G'
    [0xC6, 0xC6, 0xC6, 0xFE, 0xC6, 0xC6, 0xC6, 0x00], // 'H'
    [0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'I'
    [0x1E, 0x0C, 0x0C, 0x0C, 0xCC, 0xCC, 0x78, 0x00], // 'J'
    [0xE6, 0x66, 0x6C, 0x78, 0x6C, 0x66, 0xE6, 0x00], // 'K'
    [0xF0, 0x60, 0x60, 0x60, 0x62, 0x66, 0xFE, 0x00], // 'L'
    [0xC6, 0xEE, 0xFE, 0xFE, 0xD6, 0xC6, 0xC6, 0x00], // 'M'
    [0xC6, 0xE6, 0xF6, 0xDE, 0xCE, 0xC6, 0xC6, 0x00], // 'N'
    [0x7C, 0xC6, 0xC6, 0xC6, 0xC6, 0xC6, 0x7C, 0x00], // 'O'
    [0xFC, 0x66, 0x66, 0x7C, 0x60, 0x60, 0xF0, 0x00], // 'P'
    [0x7C, 0xC6, 0xC6, 0xC6, 0xD6, 0x7C, 0x0E, 0x00], // 'Q'
    [0xFC, 0x66, 0x66, 0x7C, 0x6C, 0x66, 0xE6, 0x00], // 'R'
    [0x7C, 0xC6, 0x60, 0x38, 0x0C, 0xC6, 0x7C, 0x00], // 'S'
    [0x7E, 0x5A, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'T'
    [0xC6, 0xC6, 0xC6, 0xC6, 0xC6, 0xC6, 0x7C, 0x00], // 'U'
    [0xC6, 0xC6, 0xC6, 0xC6, 0x6C, 0x38, 0x10, 0x00], // 'V'
    [0xC6, 0xC6, 0xC6, 0xD6, 0xFE, 0xEE, 0xC6, 0x00], // 'W'
    [0xC6, 0x6C, 0x38, 0x38, 0x6C, 0xC6, 0xC6, 0x00], // 'X'
    [0x66, 0x66, 0x66, 0x3C, 0x18, 0x18, 0x3C, 0x00], // 'Y'
    [0xFE, 0xC6, 0x8C, 0x18, 0x32, 0x66, 0xFE, 0x00], // 'Z'
    [0x3C, 0x30, 0x30, 0x30, 0x30, 0x30, 0x3C, 0x00], // '['
    [0xC0, 0x60, 0x30, 0x18, 0x0C, 0x06, 0x02, 0x00], // '\\'
    [0x3C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x3C, 0x00], // ']'
    [0x10, 0x38, 0x6C, 0xC6, 0x00, 0x00, 0x00, 0x00], // '^'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF], // '_'
    [0x30, 0x18, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00], // '`'
    [0x00, 0x00, 0x78, 0x0C, 0x7C, 0xCC, 0x76, 0x00], // 'a'
    [0xE0, 0x60, 0x7C, 0x66, 0x66, 0x66, 0xDC, 0x00], // 'b'
    [0x00, 0x00, 0x7C, 0xC6, 0xC0, 0xC6, 0x7C, 0x00], // 'c'
    [0x1C, 0x0C, 0x7C, 0xCC, 0xCC, 0xCC, 0x76, 0x00], // 'd'
    [0x00, 0x00, 0x7C, 0xC6, 0xFE, 0xC0, 0x7C, 0x00], // 'e'
    [0x38, 0x6C, 0x60, 0xF8, 0x60, 0x60, 0xF0, 0x00], // 'f'
    [0x00, 0x00, 0x76, 0xCC, 0xCC, 0x7C, 0x0C, 0xF8], // 'g'
    [0xE0, 0x60, 0x6C, 0x76, 0x66, 0x66, 0xE6, 0x00], // 'h'
    [0x18, 0x00, 0x38, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'i'
    [0x06, 0x00, 0x0E, 0x06, 0x06, 0x66, 0x66, 0x3C], // 'j'
    [0xE0, 0x60, 0x66, 0x6C, 0x78, 0x6C, 0xE6, 0x00], // 'k'
    [0x38, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'l'
    [0x00, 0x00, 0xEC, 0xFE, 0xD6, 0xD6, 0xC6, 0x00], // 'm'
    [0x00, 0x00, 0xDC, 0x66, 0x66, 0x66, 0x66, 0x00], // 'n'
    [0x00, 0x00, 0x7C, 0xC6, 0xC6, 0xC6, 0x7C, 0x00], // 'o'
    [0x00, 0x00, 0xDC, 0x66, 0x66, 0x7C, 0x60, 0xF0], // 'p'
    [0x00, 0x00, 0x76, 0xCC, 0xCC, 0x7C, 0x0C, 0x1E], // 'q'
    [0x00, 0x00, 0xDC, 0x76, 0x60, 0x60, 0xF0, 0x00], // 'r'
    [0x00, 0x00, 0x7E, 0xC0, 0x7C, 0x06, 0xFC, 0x00], // 's'
    [0x30, 0x30, 0xFC, 0x30, 0x30, 0x36, 0x1C, 0x00], // 't'
    [0x00, 0x00, 0xCC, 0xCC, 0xCC, 0xCC, 0x76, 0x00], // 'u'
    [0x00, 0x00, 0xC6, 0xC6, 0x6C, 0x38, 0x10, 0x00], // 'v'
    [0x00, 0x00, 0xC6, 0xD6, 0xFE, 0xFE, 0x6C, 0x00], // 'w'
    [0x00, 0x00, 0xC6, 0x6C, 0x38, 0x6C, 0xC6, 0x00], // 'x'
    [0x00, 0x00, 0xC6, 0xC6, 0xC6, 0x7E, 0x06, 0x7C], // 'y'
    [0x00, 0x00, 0xFE, 0x0C, 0x38, 0x60, 0xFE, 0x00], // 'z'
    [0x0E, 0x18, 0x18, 0x70, 0x18, 0x18, 0x0E, 0x00], // '{'
    [0x18, 0x18, 0x18, 0x00, 0x18, 0x18, 0x18, 0x00], // '|'
    [0x70, 0x18, 0x18, 0x0E, 0x18, 0x18, 0x70, 0x00], // '}'
    [0x76, 0xDC, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // '~'
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_and_corgi_watermark_geometry() {
        assert_eq!(fb_scale_for_resolution(1280, 800), (1, 2));
        assert_eq!(fb_scale_for_resolution(1920, 1080), (1, 2));
        assert_eq!(fb_scale_for_resolution(2560, 1440), (2, 3));
        assert_eq!(fb_scale_for_resolution(3840, 2160), (2, 4));
        let wm = CorgiWatermark::new(3840, 2160, true);
        assert!(wm.px_scale >= 20);
        // Outside box returns flat background; center of torso returns blended merle color.
        assert_eq!(wm.bg_pixel(0, 0), wm.bg_packed);
        let cx = (wm.x0 + wm.x1) / 2;
        let cy = (wm.y0 + wm.y1) / 2;
        assert_ne!(wm.bg_pixel(cx, cy), wm.bg_packed);
    }

    #[test]
    fn text_grid_scrolls_vertically_and_diffs_minimally() {
        let mut g = FbTextGrid::const_empty();
        g.reset(10, 3);
        g.write_bytes(b"line0\nline1\nline2\n", false);
        assert_eq!(g.cell_at(4, 0), b'1');
        assert_eq!(g.cell_at(4, 1), b'2');
        assert_eq!(g.cell_at(0, 2), b' ');
        g.write_bytes(b"line3\nline4", true);
        assert_eq!(g.cell_at(4, 0), b'2');
        assert_eq!(g.cell_at(4, 1), b'3');
        assert_eq!(g.cell_at(4, 2), b'4');

        let mut drawn = 0usize;
        let mut saw_panic = false;
        g.flush_diff(|_, _, _, is_panic| {
            drawn += 1;
            if is_panic {
                saw_panic = true;
            }
        });
        assert_eq!(drawn, 15); // only 3 rows x 5 chars, trailing spaces skipped
        assert!(saw_panic);

        // Second flush with no writes draws zero cells.
        let mut second = 0usize;
        g.flush_diff(|_, _, _, _| second += 1);
        assert_eq!(second, 0);
    }

    #[test]
    fn text_grid_ansi_clear_erase_line_and_cursor_motion() {
        let mut g = FbTextGrid::const_empty();
        g.reset(20, 4);
        g.write_bytes(b"hello world\nsecond line", false);
        assert_eq!(g.cursor(), (11, 1));

        // Erase to end of line after moving left by 5 chars ("second" remains).
        g.write_bytes(b"\x1b[5D\x1b[K", false);
        assert_eq!(g.cursor(), (6, 1));
        assert_eq!(g.cell_at(5, 1), b'd');
        assert_eq!(g.cell_at(6, 1), b' ');
        assert_eq!(g.cell_at(10, 1), b' ');

        // Clear entire screen and home cursor (`clear` command sequence).
        g.write_bytes(b"\x1b[2J\x1b[H", false);
        assert_eq!(g.cursor(), (0, 0));
        assert_eq!(g.cell_at(0, 0), b' ');
        assert_eq!(g.cell_at(0, 1), b' ');

        // Write after clear and verify differential flush clears prior cells.
        g.write_bytes(b"prompt$ ", false);
        assert_eq!(g.cursor(), (8, 0));
        assert_eq!(g.cell_at(0, 0), b'p');
        assert_eq!(g.cell_at(7, 0), b' ');
    }

    static TEST_VTS: std::sync::Mutex<FbVtSet> = std::sync::Mutex::new(FbVtSet::const_empty());

    #[test]
    fn vt_set_preserves_independent_screens_and_diffs_on_switch() {
        let mut set = TEST_VTS.lock().unwrap();
        set.reset(20, 4);
        assert!(set.write_vt(0, b"vt1 hello", false));
        let mut drawn = 0usize;
        set.flush_diff(|_, _, _| drawn += 1);
        assert_eq!(drawn, 8); // "vt1" (3) + "hello" (5), space unchanged

        // Background write to VT 1 does not request VRAM flush while VT 0 is active.
        assert!(!set.write_vt(1, b"vt2 world", false));
        assert_eq!(set.cell_info(2, 0).0, b'1');

        // Switch to VT 1 (Alt+2) and flush differential screen repaint.
        assert!(set.switch_vt(1));
        assert_eq!(set.active_vt(), 1);
        assert_eq!(set.cell_info(2, 0).0, b'2');
        let mut sw_drawn = 0usize;
        set.flush_diff(|_, _, _| sw_drawn += 1);
        assert!(sw_drawn > 0);

        // Switch to VT 8 (Alt+9), write, then switch back to VT 0 (Alt+1) and verify content intact.
        assert!(set.switch_vt(8));
        assert!(set.write_vt(8, b"vt9", false));
        assert!(set.switch_vt(0));
        assert_eq!(set.cell_info(0, 0).0, b'v');
        assert_eq!(set.cell_info(2, 0).0, b'1');
        assert_eq!(set.cell_info(4, 0).0, b'h');

        // Resize preserves content and maps 1x..=4x scale factors.
        set.resize(280, 80);
        assert_eq!((set.cols(), set.rows()), (280, 80));
        assert_eq!(set.cell_info(0, 0).0, b'v');
        assert_eq!(fb_scale_from_factor(1), (1, 2));
        assert_eq!(fb_scale_from_factor(4), (4, 8));
    }

    #[test]
    fn vt_set_sgr_utf8_box_braille_and_cursor_visibility() {
        use crate::fbcon_glyphs::{glyph_bitmap, GLYPH_BRAILLE_BASE, GLYPH_EXTRA_BASE};

        let mut set = TEST_VTS.lock().unwrap();
        set.reset(40, 6);
        assert!(set.cursor_visible());
        assert!(set.write_vt(
            0,
            "\x1b[?25l\x1b[38;2;0;255;128m╭─\u{28FF}\x1b[0m\x1b[7mX\x1b[0m".as_bytes(),
            false
        ));
        assert!(!set.cursor_visible());

        let c0 = set.cell_at(0, 0);
        let c1 = set.cell_at(1, 0);
        let c2 = set.cell_at(2, 0);
        let c3 = set.cell_at(3, 0);
        assert_eq!(c0.glyph(), GLYPH_EXTRA_BASE + 11); // ╭
        assert_eq!(c1.glyph(), GLYPH_EXTRA_BASE); // ─
        assert_eq!(c2.glyph(), GLYPH_BRAILLE_BASE + 0xFF); // ⣿
        assert_eq!(c3.ascii_fallback(), b'X');

        let (fg0, bg0) = c0.resolve_colors();
        assert!(fg0.1 >= 0xD0 && bg0.is_none());
        let (_, bg3) = c3.resolve_colors();
        assert!(bg3.is_some()); // reverse video sets solid bg

        let (braille_rows, ext_r, ext_b) = glyph_bitmap(c2.glyph());
        assert_eq!(braille_rows[0], 0x77);
        assert_eq!(braille_rows[6], 0x77);
        assert!(!ext_r && !ext_b);

        let (_, ext_r_box, ext_b_box) = glyph_bitmap(c0.glyph());
        assert!(ext_r_box && ext_b_box);

        assert!(set.write_vt(0, b"\x1b[?25h", false));
        assert!(set.cursor_visible());
    }

    #[test]
    fn vt_set_full_utf8_latin1_cyrillic_greek_symbols_and_invalid_sequences() {
        use crate::fbcon_glyphs::{
            glyph_bitmap, unicode_to_glyph, GLYPH_CYRILLIC_BASE, GLYPH_GREEK_BASE,
            GLYPH_LATIN1_BASE, GLYPH_REPLACEMENT, GLYPH_SYM_BASE,
        };

        // 10-bit FbCell packing preserves high glyph bit (bit 31) alongside fg/bg/flags.
        let g_lat = unicode_to_glyph('é' as u32);
        let g_cyr = unicode_to_glyph('Я' as u32);
        let g_grk = unicode_to_glyph('Ω' as u32);
        assert_eq!(g_lat, GLYPH_LATIN1_BASE + (0xE9 - 0xA0));
        assert_eq!(g_cyr, GLYPH_CYRILLIC_BASE + (0x042F - 0x0410));
        assert_eq!(g_grk, GLYPH_GREEK_BASE + 23);

        let cell = FbCell::new(g_cyr, Some(10), Some(17), true, false, false, false);
        assert_eq!(cell.glyph(), g_cyr);
        assert!(!cell.is_panic());
        let (rows, _, _) = glyph_bitmap(g_cyr);
        assert!(rows.iter().any(|&r| r != 0));

        let mut set = TEST_VTS.lock().unwrap();
        set.reset(64, 4);
        // Write UTF-8 text: Latin-1 ("café"), Cyrillic ("Привет"), Greek ("πΩ"), symbols ("€✓→"), BOM ignored.
        assert!(set.write_vt(0, "\u{FEFF}café Привет πΩ €✓→".as_bytes(), false));
        assert_eq!(set.cell_at(0, 0).glyph(), (b'c' - 0x20) as u16);
        assert_eq!(set.cell_at(3, 0).glyph(), g_lat); // é
        assert_eq!(set.cell_at(5, 0).glyph(), unicode_to_glyph('П' as u32));
        assert_eq!(set.cell_at(12, 0).glyph(), unicode_to_glyph('π' as u32));
        assert_eq!(set.cell_at(13, 0).glyph(), g_grk);
        assert_eq!(set.cell_at(15, 0).glyph(), GLYPH_SYM_BASE + 17); // €
        assert_eq!(set.cell_at(16, 0).glyph(), GLYPH_SYM_BASE + 6); // ✓
        assert_eq!(set.cell_at(17, 0).glyph(), GLYPH_SYM_BASE + 2); // →

        // Overlong UTF-8 (0xC0 0xAF), UTF-16 surrogate (0xED 0xA0 0x80), and truncated lead before 'A'
        // must decode to U+FFFD without swallowing following ASCII.
        set.reset(40, 4);
        assert!(set.write_vt(0, &[0xC0, 0xAF, 0xED, 0xA0, 0x80, 0xC3, b'A'], false));
        assert_eq!(set.cell_at(0, 0).glyph(), GLYPH_REPLACEMENT);
        assert_eq!(set.cell_at(1, 0).glyph(), GLYPH_REPLACEMENT);
        assert_eq!(set.cell_at(2, 0).glyph(), GLYPH_REPLACEMENT);
        assert_eq!(set.cell_at(3, 0).glyph(), GLYPH_REPLACEMENT);
        assert_eq!(set.cell_at(4, 0).glyph(), (b'A' - 0x20) as u16);
    }

    #[test]
    fn half_block_and_katakana_glyphs_decode_and_rasterize() {
        use crate::fbcon_glyphs::{glyph_bitmap, unicode_to_glyph, GLYPH_EXTRA_BASE};

        let upper = unicode_to_glyph('▀' as u32);
        let lower = unicode_to_glyph('▄' as u32);
        assert_eq!(upper, GLYPH_EXTRA_BASE + 46);
        assert_eq!(lower, GLYPH_EXTRA_BASE + 25);
        let (u_rows, u_er, u_eb) = glyph_bitmap(upper);
        assert_eq!(&u_rows[..4], &[0xFF; 4]);
        assert_eq!(&u_rows[4..], &[0x00; 4]);
        assert!(u_er && !u_eb);
        let (l_rows, l_er, l_eb) = glyph_bitmap(lower);
        assert_eq!(&l_rows[..4], &[0x00; 4]);
        assert_eq!(&l_rows[4..], &[0xFF; 4]);
        assert!(l_er && l_eb);

        for ch in ['ｱ', 'ｶ', 'ｻ', 'ﾀ', 'ﾅ', 'ﾊ', 'ﾏ', 'ﾗ', 'ﾝ'] {
            let g = unicode_to_glyph(ch as u32);
            assert!((GLYPH_EXTRA_BASE + 47..=GLYPH_EXTRA_BASE + 79).contains(&g));
            let (rows, _, _) = glyph_bitmap(g);
            assert!(rows.iter().any(|&r| r != 0));
        }
    }
}
