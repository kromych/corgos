//! Interactive VT100/ANSI line editor and bounded command history (`no_std + alloc`).
//!
//! Designed for `/bin/sh` over raw TTY streams (UEFI GOP framebuffer + PS/2 keyboard,
//! VirtIO-Console, 16550A/PL011 UART, and SSH). Supports Up/Down history navigation with
//! unsent draft preservation, Left/Right/Home/End cursor motion, Backspace/Delete,
//! `Ctrl-A`/`E`/`K`/`U`/`W`/`L`/`P`/`N`/`C`/`D`, and `!!` / `!<n>` history expansion.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Bounded command history ring supporting deduplication, serialization, and `!` expansion.
#[derive(Debug, Clone)]
pub struct CommandHistory {
    entries: Vec<String>,
    max_entries: usize,
}

impl CommandHistory {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            max_entries: max_entries.max(1),
        }
    }

    pub fn entries(&self) -> &[String] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Record a non-empty command line, skipping consecutive duplicates.
    pub fn push(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        if self.entries.last().map(String::as_str) == Some(trimmed) {
            return;
        }
        if self.entries.len() >= self.max_entries {
            let excess = self.entries.len() + 1 - self.max_entries;
            self.entries.drain(..excess);
        }
        self.entries.push(String::from(trimmed));
    }

    pub fn load_from_text(&mut self, text: &str) {
        for line in text.lines() {
            self.push(line);
        }
    }

    pub fn serialize(&self) -> String {
        let mut out = String::new();
        for e in &self.entries {
            out.push_str(e);
            out.push('\n');
        }
        out
    }

    /// Expand `!!` (last command) or `!<1-based index>` (e.g. `!3`).
    pub fn expand(&self, line: &str) -> Option<String> {
        let t = line.trim();
        if t == "!!" {
            return self.entries.last().cloned();
        }
        if let Some(rest) = t.strip_prefix('!') {
            if let Ok(idx) = rest.parse::<usize>() {
                if idx >= 1 && idx <= self.entries.len() {
                    return Some(self.entries[idx - 1].clone());
                }
            }
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineEvent {
    Continue,
    Submit(String),
    Interrupt,
    Eof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscParse {
    Normal,
    Esc,
    Csi { param: u8, has_param: bool },
}

/// Stateful raw-mode VT100 line editor that emits minimal ANSI terminal updates.
pub struct LineEditor {
    buf: Vec<u8>,
    cursor: usize,
    hist_pos: Option<usize>,
    saved_draft: Vec<u8>,
    esc: EscParse,
    prev_cr: bool,
}

impl LineEditor {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(128),
            cursor: 0,
            hist_pos: None,
            saved_draft: Vec::new(),
            esc: EscParse::Normal,
            prev_cr: false,
        }
    }

    pub fn reset(&mut self) {
        self.buf.clear();
        self.cursor = 0;
        self.hist_pos = None;
        self.saved_draft.clear();
        self.esc = EscParse::Normal;
    }

    pub fn buffer_str(&self) -> &str {
        core::str::from_utf8(&self.buf).unwrap_or("")
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    fn redraw_line(&self, prompt: &str, out: &mut Vec<u8>) {
        out.push(b'\r');
        out.extend_from_slice(prompt.as_bytes());
        out.extend_from_slice(&self.buf);
        out.extend_from_slice(b"\x1b[K");
        let back = self.buf.len().saturating_sub(self.cursor);
        if back > 0 {
            let seq = format!("\x1b[{back}D");
            out.extend_from_slice(seq.as_bytes());
        }
    }

    fn move_cursor_to(&mut self, target: usize, out: &mut Vec<u8>) {
        let t = target.min(self.buf.len());
        if t < self.cursor {
            let d = self.cursor - t;
            let seq = if d == 1 {
                String::from("\x1b[D")
            } else {
                format!("\x1b[{d}D")
            };
            out.extend_from_slice(seq.as_bytes());
            self.cursor = t;
        } else if t > self.cursor {
            let d = t - self.cursor;
            let seq = if d == 1 {
                String::from("\x1b[C")
            } else {
                format!("\x1b[{d}C")
            };
            out.extend_from_slice(seq.as_bytes());
            self.cursor = t;
        }
    }

    fn history_prev(&mut self, prompt: &str, history: &CommandHistory, out: &mut Vec<u8>) {
        if history.is_empty() {
            return;
        }
        let next_idx = match self.hist_pos {
            None => {
                self.saved_draft.clear();
                self.saved_draft.extend_from_slice(&self.buf);
                history.len() - 1
            }
            Some(0) => 0,
            Some(i) => i - 1,
        };
        if self.hist_pos == Some(next_idx) {
            return;
        }
        self.hist_pos = Some(next_idx);
        self.buf.clear();
        self.buf
            .extend_from_slice(history.entries()[next_idx].as_bytes());
        self.cursor = self.buf.len();
        self.redraw_line(prompt, out);
    }

    fn history_next(&mut self, prompt: &str, history: &CommandHistory, out: &mut Vec<u8>) {
        let Some(cur) = self.hist_pos else {
            return;
        };
        if cur + 1 < history.len() {
            let next_idx = cur + 1;
            self.hist_pos = Some(next_idx);
            self.buf.clear();
            self.buf
                .extend_from_slice(history.entries()[next_idx].as_bytes());
        } else {
            self.hist_pos = None;
            self.buf.clear();
            self.buf.extend_from_slice(&self.saved_draft);
        }
        self.cursor = self.buf.len();
        self.redraw_line(prompt, out);
    }

    fn delete_char_before_cursor(&mut self, prompt: &str, out: &mut Vec<u8>) {
        if self.cursor == 0 {
            return;
        }
        if self.cursor == self.buf.len() {
            self.buf.pop();
            self.cursor -= 1;
            out.extend_from_slice(b"\x08 \x08");
        } else {
            self.cursor -= 1;
            self.buf.remove(self.cursor);
            self.redraw_line(prompt, out);
        }
    }

    fn delete_char_at_cursor(&mut self, prompt: &str, out: &mut Vec<u8>) {
        if self.cursor >= self.buf.len() {
            return;
        }
        self.buf.remove(self.cursor);
        self.redraw_line(prompt, out);
    }

    fn delete_prev_word(&mut self, prompt: &str, out: &mut Vec<u8>) {
        if self.cursor == 0 {
            return;
        }
        let mut start = self.cursor;
        while start > 0 && self.buf[start - 1] == b' ' {
            start -= 1;
        }
        while start > 0 && self.buf[start - 1] != b' ' {
            start -= 1;
        }
        self.buf.drain(start..self.cursor);
        self.cursor = start;
        self.redraw_line(prompt, out);
    }

    /// Process one raw input byte and append any terminal output bytes to `out`.
    pub fn feed_byte(
        &mut self,
        b: u8,
        prompt: &str,
        history: &CommandHistory,
        out: &mut Vec<u8>,
    ) -> LineEvent {
        if b == b'\n' && self.prev_cr {
            self.prev_cr = false;
            return LineEvent::Continue;
        }
        self.prev_cr = false;

        match self.esc {
            EscParse::Esc => {
                if b == b'[' {
                    self.esc = EscParse::Csi {
                        param: 0,
                        has_param: false,
                    };
                } else {
                    self.esc = EscParse::Normal;
                }
                return LineEvent::Continue;
            }
            EscParse::Csi { param, has_param } => {
                if b.is_ascii_digit() {
                    let next = param.saturating_mul(10).saturating_add(b - b'0');
                    self.esc = EscParse::Csi {
                        param: next,
                        has_param: true,
                    };
                    return LineEvent::Continue;
                }
                self.esc = EscParse::Normal;
                match b {
                    b'A' => self.history_prev(prompt, history, out),
                    b'B' => self.history_next(prompt, history, out),
                    b'C' => self.move_cursor_to(self.cursor.saturating_add(1), out),
                    b'D' => self.move_cursor_to(self.cursor.saturating_sub(1), out),
                    b'H' => self.move_cursor_to(0, out),
                    b'F' => self.move_cursor_to(self.buf.len(), out),
                    b'~' if has_param => match param {
                        1 | 7 => self.move_cursor_to(0, out),
                        3 => self.delete_char_at_cursor(prompt, out),
                        4 | 8 => self.move_cursor_to(self.buf.len(), out),
                        _ => {}
                    },
                    _ => {}
                }
                return LineEvent::Continue;
            }
            EscParse::Normal => {}
        }

        match b {
            0x1B => {
                self.esc = EscParse::Esc;
                LineEvent::Continue
            }
            b'\r' | b'\n' => {
                if b == b'\r' {
                    self.prev_cr = true;
                }
                out.push(b'\n');
                let line = String::from(core::str::from_utf8(&self.buf).unwrap_or(""));
                self.reset();
                LineEvent::Submit(line)
            }
            0x03 => {
                out.extend_from_slice(b"^C\n");
                self.reset();
                LineEvent::Interrupt
            }
            0x04 => {
                if self.buf.is_empty() {
                    LineEvent::Eof
                } else {
                    self.delete_char_at_cursor(prompt, out);
                    LineEvent::Continue
                }
            }
            0x08 | 0x7F => {
                self.delete_char_before_cursor(prompt, out);
                LineEvent::Continue
            }
            0x01 => {
                // Ctrl-A: beginning of line
                self.move_cursor_to(0, out);
                LineEvent::Continue
            }
            0x02 => {
                // Ctrl-B: cursor left
                self.move_cursor_to(self.cursor.saturating_sub(1), out);
                LineEvent::Continue
            }
            0x05 => {
                // Ctrl-E: end of line
                self.move_cursor_to(self.buf.len(), out);
                LineEvent::Continue
            }
            0x06 => {
                // Ctrl-F: cursor right
                self.move_cursor_to(self.cursor.saturating_add(1), out);
                LineEvent::Continue
            }
            0x0B => {
                // Ctrl-K: kill from cursor to end of line
                if self.cursor < self.buf.len() {
                    self.buf.truncate(self.cursor);
                    out.extend_from_slice(b"\x1b[K");
                }
                LineEvent::Continue
            }
            0x0C => {
                // Ctrl-L: clear screen and redraw prompt + current line
                out.extend_from_slice(b"\x1b[2J\x1b[H");
                self.redraw_line(prompt, out);
                LineEvent::Continue
            }
            0x0E => {
                // Ctrl-N: next history entry
                self.history_next(prompt, history, out);
                LineEvent::Continue
            }
            0x10 => {
                // Ctrl-P: previous history entry
                self.history_prev(prompt, history, out);
                LineEvent::Continue
            }
            0x15 => {
                // Ctrl-U: kill from start of line to cursor
                if self.cursor > 0 {
                    self.buf.drain(..self.cursor);
                    self.cursor = 0;
                    self.redraw_line(prompt, out);
                }
                LineEvent::Continue
            }
            0x17 => {
                // Ctrl-W: delete previous word
                self.delete_prev_word(prompt, out);
                LineEvent::Continue
            }
            0x20..=0x7E => {
                if self.cursor == self.buf.len() {
                    self.buf.push(b);
                    self.cursor += 1;
                    out.push(b);
                } else {
                    self.buf.insert(self.cursor, b);
                    self.cursor += 1;
                    self.redraw_line(prompt, out);
                }
                LineEvent::Continue
            }
            _ => LineEvent::Continue,
        }
    }
}

impl Default for LineEditor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed_slice(
        ed: &mut LineEditor,
        bytes: &[u8],
        prompt: &str,
        hist: &CommandHistory,
    ) -> (Vec<LineEvent>, Vec<u8>) {
        let mut events = Vec::new();
        let mut out = Vec::new();
        for &b in bytes {
            let ev = ed.feed_byte(b, prompt, hist, &mut out);
            if ev != LineEvent::Continue {
                events.push(ev);
            }
        }
        (events, out)
    }

    #[test]
    fn command_history_dedup_capacity_and_bang_expansion() {
        let mut h = CommandHistory::new(3);
        h.push("   ");
        h.push("ls");
        h.push("ls");
        h.push("lspci");
        h.push("lsusb");
        h.push("dmesg");
        assert_eq!(h.entries(), &["lspci", "lsusb", "dmesg"]);
        assert_eq!(h.expand("!!").as_deref(), Some("dmesg"));
        assert_eq!(h.expand("!1").as_deref(), Some("lspci"));
        assert_eq!(h.expand("!2").as_deref(), Some("lsusb"));
        assert_eq!(h.expand("!99"), None);

        let serialized = h.serialize();
        let mut h2 = CommandHistory::new(10);
        h2.load_from_text(&serialized);
        assert_eq!(h2.entries(), h.entries());
    }

    #[test]
    fn line_editor_history_navigation_draft_preserve_and_editing() {
        let mut h = CommandHistory::new(16);
        h.push("lspci -v");
        h.push("lsusb");
        let mut ed = LineEditor::new();
        let prompt = "corgos:/$ ";

        // Type draft "dm", press Up twice -> "lspci -v", Down -> "lsusb", Down -> restores "dm".
        let (_, _) = feed_slice(&mut ed, b"dm\x1b[A", prompt, &h);
        assert_eq!(ed.buffer_str(), "lsusb");
        let (_, _) = feed_slice(&mut ed, b"\x1b[A", prompt, &h);
        assert_eq!(ed.buffer_str(), "lspci -v");
        let (_, _) = feed_slice(&mut ed, b"\x1b[B", prompt, &h);
        assert_eq!(ed.buffer_str(), "lsusb");
        let (_, _) = feed_slice(&mut ed, b"\x1b[B", prompt, &h);
        assert_eq!(ed.buffer_str(), "dm");

        // Finish typing "esg", move left 3, insert "-n ", Ctrl-E, submit with CRLF.
        let (evs, _) = feed_slice(&mut ed, b"esg\x1b[D\x1b[D\x1b[D -n\x05\r\n", prompt, &h);
        assert_eq!(evs, alloc::vec![LineEvent::Submit(String::from("dm -nesg"))]);

        // Mid-line backspace, Delete, Ctrl-A, Ctrl-K, Ctrl-W, Ctrl-L, Ctrl-C, Ctrl-D.
        let (_, out_clr) = feed_slice(&mut ed, b"abcde\x1b[D\x1b[D\x7f\x1b[3~\x0c", prompt, &h);
        assert_eq!(ed.buffer_str(), "abe");
        assert!(out_clr.windows(7).any(|w| w == b"\x1b[2J\x1b[H"));

        let (evs_c, _) = feed_slice(&mut ed, b"\x03", prompt, &h);
        assert_eq!(evs_c, alloc::vec![LineEvent::Interrupt]);
        assert_eq!(ed.buffer_str(), "");

        let (evs_eof, _) = feed_slice(&mut ed, b"\x04", prompt, &h);
        assert_eq!(evs_eof, alloc::vec![LineEvent::Eof]);
    }
}
