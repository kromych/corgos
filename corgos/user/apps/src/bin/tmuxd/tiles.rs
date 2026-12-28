//! Composite virtual terminals into a 2×2 grid. Only cell data reaches
//! the client. A window's cursor motion, erase or color state stays local.
use super::session::WINDOWS;
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;
use corgos_abi::{
    fbcon::{FbVtSet, MAX_FB_COLS, MAX_FB_ROWS},
    fbcon_glyphs::{glyph_to_unicode, FbCell},
};

#[cfg(test)]
#[path = "tiles/tests.rs"]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
struct View {
    panes: [Option<usize>; 4],
    current: usize,
    notice: Option<&'static str>,
}

impl View {
    fn new(current: usize, live: [bool; WINDOWS], notice: Option<&'static str>) -> Self {
        // Compact the live windows into pages, each in number order.
        let page = live[..current].iter().filter(|&&v| v).count() / 4;
        let mut windows = (0..WINDOWS).filter(|&i| live[i]).skip(page * 4);
        Self {
            panes: core::array::from_fn(|_| windows.next()),
            current,
            notice,
        }
    }
}

pub struct Tiles<'a> {
    vt: &'a mut FbVtSet,
    size: Option<(u16, u16)>,
    previous: Vec<FbCell>,
    view: Option<View>,
    cursor: Option<(usize, usize)>,
    notice: Option<&'static str>,
    frame: String,
    pub dirty: bool,
}

impl<'a> Tiles<'a> {
    pub fn new(vt: &'a mut FbVtSet) -> Self {
        Self {
            vt,
            size: None,
            previous: Vec::new(),
            view: None,
            cursor: None,
            notice: None,
            frame: String::new(),
            dirty: false,
        }
    }

    pub fn size(&self) -> Option<(u16, u16)> {
        self.size
    }

    /// Return true when a new grid needs the windows' buffered history.
    pub fn configure(&mut self, enabled: bool, cols: u16, rows: u16) -> bool {
        // Reserve a gutter and leave the last column untouched to avoid
        // wrapping or scrolling even on terminals with immediate wrap.
        let size = (enabled && cols >= 66 && rows >= 16).then(|| {
            (
                (cols.min(MAX_FB_COLS as u16) - 2) / 2,
                rows.min(MAX_FB_ROWS as u16) / 2 - 1,
            )
        });
        if size == self.size {
            return false;
        }
        self.size = size;
        self.invalidate();
        let Some((w, h)) = size else { return false };
        self.vt.reset(w.into(), h.into());
        self.previous
            .resize(4 * self.vt.cols() * self.vt.rows(), FbCell::BLANK);
        true
    }

    pub fn invalidate(&mut self) {
        self.view = None;
        self.notice = None;
        self.dirty = self.size.is_some();
    }

    pub fn reset(&mut self, window: usize) {
        if self.size.is_some() {
            self.vt.reset_vt(window);
            self.dirty = true;
        }
    }

    pub fn notice(&mut self, text: Option<&'static str>) {
        if self.notice != text {
            self.notice = text;
            self.dirty = self.size.is_some();
        }
    }

    pub fn feed(&mut self, window: usize, bytes: &[u8]) {
        if self.size.is_some() {
            self.vt.write_vt(window, bytes, false);
            if self.view.is_none_or(|v| v.panes.contains(&Some(window))) {
                self.dirty = true;
            }
        }
    }

    pub fn render(&mut self, name: &str, current: usize, live: [bool; WINDOWS]) -> &str {
        self.dirty = false;
        let Some((w, h)) = self.size else { return "" };
        let (w, h) = (w as usize, h as usize);
        let view = View::new(current, live, self.notice);
        let out = &mut self.frame;
        out.clear();
        if self.view.is_none() {
            self.previous.fill(FbCell::BLANK);
            out.push_str("\x1b[0m\x1b[H\x1b[2J\x1b[38;5;24m");
            for row in 1..=2 * (h + 1) {
                let _ = write!(out, "\x1b[{row};{}H│", w + 1);
            }
            out.push_str("\x1b[0m");
        }
        let mut cursor = None;
        for (slot, window) in view.panes.iter().copied().enumerate() {
            let x = slot % 2 * (w + 1) + 1;
            let y = slot / 2 * (h + 1) + 1;
            if self.view != Some(view) {
                let active = window == Some(current);
                let label = match window {
                    Some(_) if active && view.notice.is_some() => {
                        format!("  {}", view.notice.unwrap_or_default())
                    }
                    Some(i) if active => format!("  tmux  [{name}:{i}]   active"),
                    Some(i) => format!("  tmux  [{name}:{i}]"),
                    None => String::from("  Ctrl-B c   new window"),
                };
                let color = if active {
                    "1;38;5;17;48;5;81"
                } else {
                    "38;5;252;48;5;24"
                };
                let _ = write!(out, "\x1b[{y};{x}H\x1b[{color}m{label:<w$.w$}\x1b[0m");
            }
            if let Some(i) = window {
                self.vt.switch_vt(i);
                if i == current && self.vt.cursor_visible() {
                    let (col, row) = self.vt.cursor();
                    cursor = Some((x + col, y + 1 + row));
                }
            }
            let mut style = FbCell::BLANK.ansi_style();
            for row in 0..h {
                let mut contiguous = false;
                for col in 0..w {
                    let cell = if window.is_some() {
                        self.vt.cell_at(col, row)
                    } else {
                        FbCell::BLANK
                    };
                    let old = &mut self.previous[(slot * h + row) * w + col];
                    if *old == cell {
                        contiguous = false;
                        continue;
                    }
                    *old = cell;
                    if !contiguous {
                        let _ = write!(out, "\x1b[{};{}H", y + 1 + row, x + col);
                    }
                    contiguous = true;
                    if style != cell.ansi_style() {
                        style = cell.ansi_style();
                        paint(out, cell);
                    }
                    out.push(match glyph_to_unicode(cell.glyph()) {
                        // Keep a single terminal column on SSH clients too.
                        '⚡' => '*',
                        '\u{ad}' => '-',
                        ch => ch,
                    });
                }
            }
            if style != FbCell::BLANK.ansi_style() {
                out.push_str("\x1b[0m");
            }
        }
        if !out.is_empty() || cursor != self.cursor {
            if let Some((x, y)) = cursor {
                let _ = write!(out, "\x1b[{y};{x}H");
                if self.view.is_none() || self.cursor.is_none() {
                    out.push_str("\x1b[?25h");
                }
            } else if self.view.is_none() || self.cursor.is_some() {
                out.push_str("\x1b[?25l");
            }
        }
        self.cursor = cursor;
        self.view = Some(view);
        out
    }
}

fn paint(out: &mut String, cell: FbCell) {
    let (fg, bg, bold, dim, reverse) = cell.ansi_style();
    out.push_str("\x1b[0");
    if bold {
        out.push_str(";1");
    }
    if dim {
        out.push_str(";2");
    }
    if reverse {
        out.push_str(";7");
    }
    if let Some(n) = fg {
        let _ = write!(out, ";38;5;{n}");
    }
    if let Some(n) = bg {
        let _ = write!(out, ";48;5;{n}");
    }
    out.push('m');
}
