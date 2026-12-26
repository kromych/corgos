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
    Complete,
    Interrupt,
    Eof,
}

/// Active shell token context at the cursor for Tab autocompletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionContext {
    pub token_start: usize,
    pub token_end: usize,
    pub token: String,
    pub is_command_pos: bool,
}

/// Result of matching a prefix against candidate names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletionOutcome {
    None,
    Unique(String),
    CommonPrefix {
        prefix: String,
        matches: Vec<String>,
    },
    Ambiguous(Vec<String>),
}

/// Match the unquoted prefix at the cursor, replacing the whole token (including its tail).
pub fn extract_completion_context(line: &str, cursor: usize) -> CompletionContext {
    let cursor = line.floor_char_boundary(cursor.min(line.len()));
    let mut start = 0;
    let mut end = line.len();
    let mut token = String::new();
    let mut quote = None;
    for (idx, ch) in line.char_indices() {
        match (quote, ch) {
            (None, '"' | '\'') => quote = Some(ch),
            (Some(q), c) if q == c => quote = None,
            (None, ' ' | '\t' | ';' | '|' | '&' | '<' | '>') => {
                if idx >= cursor {
                    end = idx;
                    break;
                }
                start = idx + ch.len_utf8();
                token.clear();
            }
            _ if idx < cursor => token.push(ch),
            _ => {}
        }
    }
    let before = line[..start].trim_end();
    let is_command_pos = !token.contains('/')
        && (before.is_empty() || before.ends_with([';', '|', '&']));
    CompletionContext { token_start: start, token_end: end, token, is_command_pos }
}

/// Quote a completed filename using the shell's single/double quote concatenation rules.
pub fn quote_completion(word: &str) -> String {
    // The parser recognizes standalone operator tokens even after stripping quotes.
    if matches!(word, "|" | ">" | ">>" | "<" | ";" | "&") {
        return format!("'./{word}'");
    }
    if word.contains([' ', '\t', '\'', '"', ';', '|', '&', '<', '>']) {
        format!("'{}'", word.replace('\'', "'\"'\"'"))
    } else {
        String::from(word)
    }
}

/// Compute Tab completion outcome from a list of candidate strings matching `prefix`.
pub fn compute_completion(prefix: &str, candidates: &[String]) -> CompletionOutcome {
    let mut matches: Vec<String> = candidates
        .iter()
        .filter(|c| c.starts_with(prefix))
        .cloned()
        .collect();
    matches.sort();
    matches.dedup();
    if matches.is_empty() {
        return CompletionOutcome::None;
    }
    if matches.len() == 1 {
        return CompletionOutcome::Unique(matches.remove(0));
    }
    // Compute UTF-8 char-boundary longest common prefix across sorted first & last entries.
    let first = &matches[0];
    let last = &matches[matches.len() - 1];
    let mut lcp_len = 0usize;
    for ((idx, ca), (_, cb)) in first.char_indices().zip(last.char_indices()) {
        if ca != cb {
            break;
        }
        lcp_len = idx + ca.len_utf8();
    }
    let lcp = String::from(&first[..lcp_len]);
    if lcp.len() > prefix.len() {
        CompletionOutcome::CommonPrefix {
            prefix: lcp,
            matches,
        }
    } else {
        CompletionOutcome::Ambiguous(matches)
    }
}

/// Format completion candidates into evenly spaced terminal columns.
pub fn format_completion_columns(matches: &[String], term_cols: usize) -> String {
    if matches.is_empty() {
        return String::new();
    }
    let max_w = matches
        .iter()
        .map(|s| display_cols(s.as_bytes()))
        .max()
        .unwrap_or(1);
    let col_w = (max_w + 2).max(4);
    let cols = (term_cols.max(col_w) / col_w).max(1);
    let mut out = String::new();
    for (idx, item) in matches.iter().enumerate() {
        out.push_str(item);
        let is_row_end = (idx + 1) % cols == 0 || idx + 1 == matches.len();
        if is_row_end {
            out.push('\n');
        } else {
            let pad = col_w.saturating_sub(display_cols(item.as_bytes()));
            for _ in 0..pad {
                out.push(' ');
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscParse {
    Normal,
    Esc,
    Csi { param: u8, has_param: bool },
}

/// Count terminal display columns for a valid UTF-8 byte slice.
#[inline]
fn display_cols(bytes: &[u8]) -> usize {
    core::str::from_utf8(bytes).map_or(bytes.len(), |s| {
        s.chars().filter(|&c| !corgos_abi::fbcon::is_zero_width(c as u32)).count()
    })
}

/// Stateful UTF-8 raw-mode VT100 line editor that emits minimal ANSI terminal updates.
pub struct LineEditor {
    buf: Vec<u8>,
    cursor: usize,
    hist_pos: Option<usize>,
    saved_draft: Vec<u8>,
    esc: EscParse,
    prev_cr: bool,
    utf8_buf: [u8; 4],
    utf8_len: u8,
    utf8_expected: u8,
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
            utf8_buf: [0; 4],
            utf8_len: 0,
            utf8_expected: 0,
        }
    }

    pub fn reset(&mut self) {
        self.buf.clear();
        self.cursor = 0;
        self.hist_pos = None;
        self.saved_draft.clear();
        self.esc = EscParse::Normal;
        self.utf8_len = 0;
        self.utf8_expected = 0;
    }

    pub fn buffer_str(&self) -> &str {
        core::str::from_utf8(&self.buf).unwrap_or("")
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// Number of display columns after the cursor to the end of the line.
    pub fn tail_display_cols(&self) -> usize {
        display_cols(&self.buf[self.cursor.min(self.buf.len())..])
    }

    /// Redraw `prompt + current buffer` and reposition cursor at its exact display column.
    pub fn redraw(&self, prompt: &str, out: &mut Vec<u8>) {
        self.redraw_line(prompt, out);
    }

    /// Replace byte range `[start..end]` with `replacement`, place cursor after replacement,
    /// and redraw the line.
    pub fn replace_range(
        &mut self,
        start: usize,
        end: usize,
        replacement: &str,
        prompt: &str,
        out: &mut Vec<u8>,
    ) {
        let s = start.min(self.buf.len());
        let e = end.min(self.buf.len()).max(s);
        self.buf.splice(s..e, replacement.as_bytes().iter().copied());
        self.cursor = s + replacement.len();
        self.redraw_line(prompt, out);
    }

    fn prev_char_boundary(&self, pos: usize) -> usize {
        let mut i = pos.min(self.buf.len());
        if i == 0 {
            return 0;
        }
        i -= 1;
        while i > 0 && (self.buf[i] & 0xC0) == 0x80 {
            i -= 1;
        }
        i
    }

    fn next_char_boundary(&self, pos: usize) -> usize {
        let mut i = pos.min(self.buf.len());
        if i >= self.buf.len() {
            return self.buf.len();
        }
        i += 1;
        while i < self.buf.len() && (self.buf[i] & 0xC0) == 0x80 {
            i += 1;
        }
        i
    }

    fn redraw_line(&self, prompt: &str, out: &mut Vec<u8>) {
        out.push(b'\r');
        out.extend_from_slice(prompt.as_bytes());
        out.extend_from_slice(&self.buf);
        out.extend_from_slice(b"\x1b[K");
        let back = display_cols(&self.buf[self.cursor..]);
        if back > 0 {
            let seq = format!("\x1b[{back}D");
            out.extend_from_slice(seq.as_bytes());
        }
    }

    fn move_cursor_to(&mut self, target: usize, out: &mut Vec<u8>) {
        let t = target.min(self.buf.len());
        if t < self.cursor {
            let d = display_cols(&self.buf[t..self.cursor]);
            if d > 0 {
                let seq = if d == 1 {
                    String::from("\x1b[D")
                } else {
                    format!("\x1b[{d}D")
                };
                out.extend_from_slice(seq.as_bytes());
            }
            self.cursor = t;
        } else if t > self.cursor {
            let d = display_cols(&self.buf[self.cursor..t]);
            if d > 0 {
                let seq = if d == 1 {
                    String::from("\x1b[C")
                } else {
                    format!("\x1b[{d}C")
                };
                out.extend_from_slice(seq.as_bytes());
            }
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
        let prev = self.prev_char_boundary(self.cursor);
        if self.cursor == self.buf.len() && display_cols(&self.buf[prev..]) != 0 {
            self.buf.truncate(prev);
            self.cursor = prev;
            out.extend_from_slice(b"\x08 \x08");
        } else {
            self.buf.drain(prev..self.cursor);
            self.cursor = prev;
            self.redraw_line(prompt, out);
        }
    }

    fn delete_char_at_cursor(&mut self, prompt: &str, out: &mut Vec<u8>) {
        if self.cursor >= self.buf.len() {
            return;
        }
        let next = self.next_char_boundary(self.cursor);
        self.buf.drain(self.cursor..next);
        self.redraw_line(prompt, out);
    }

    fn delete_prev_word(&mut self, prompt: &str, out: &mut Vec<u8>) {
        if self.cursor == 0 {
            return;
        }
        let mut start = self.cursor;
        while start > 0 {
            let prev = self.prev_char_boundary(start);
            let is_ws = core::str::from_utf8(&self.buf[prev..start])
                .ok()
                .and_then(|s| s.chars().next())
                .is_some_and(char::is_whitespace);
            if !is_ws {
                break;
            }
            start = prev;
        }
        while start > 0 {
            let prev = self.prev_char_boundary(start);
            let is_ws = core::str::from_utf8(&self.buf[prev..start])
                .ok()
                .and_then(|s| s.chars().next())
                .is_some_and(char::is_whitespace);
            if is_ws {
                break;
            }
            start = prev;
        }
        self.buf.drain(start..self.cursor);
        self.cursor = start;
        self.redraw_line(prompt, out);
    }

    fn insert_utf8_bytes(&mut self, bytes: &[u8], prompt: &str, out: &mut Vec<u8>) {
        if self.cursor == self.buf.len() {
            self.buf.extend_from_slice(bytes);
            self.cursor += bytes.len();
            out.extend_from_slice(bytes);
        } else {
            self.buf.splice(self.cursor..self.cursor, bytes.iter().copied());
            self.cursor += bytes.len();
            self.redraw_line(prompt, out);
        }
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

        if self.utf8_expected > 0 {
            if (b & 0xC0) == 0x80 {
                let idx = self.utf8_len as usize;
                self.utf8_buf[idx] = b;
                self.utf8_len += 1;
                if self.utf8_len == self.utf8_expected {
                    let seq_len = self.utf8_len as usize;
                    let seq = self.utf8_buf;
                    self.utf8_len = 0;
                    self.utf8_expected = 0;
                    if core::str::from_utf8(&seq[..seq_len]).is_ok() {
                        self.insert_utf8_bytes(&seq[..seq_len], prompt, out);
                    }
                }
                return LineEvent::Continue;
            }
            // Aborted multi-byte sequence: discard partial bytes and process `b`.
            self.utf8_len = 0;
            self.utf8_expected = 0;
        }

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
                    b'C' => {
                        let next = self.next_char_boundary(self.cursor);
                        self.move_cursor_to(next, out);
                    }
                    b'D' => {
                        let prev = self.prev_char_boundary(self.cursor);
                        self.move_cursor_to(prev, out);
                    }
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
            b'\t' => LineEvent::Complete,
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
                // Ctrl-B: cursor left one UTF-8 scalar value
                let prev = self.prev_char_boundary(self.cursor);
                self.move_cursor_to(prev, out);
                LineEvent::Continue
            }
            0x05 => {
                // Ctrl-E: end of line
                self.move_cursor_to(self.buf.len(), out);
                LineEvent::Continue
            }
            0x06 => {
                // Ctrl-F: cursor right one UTF-8 scalar value
                let next = self.next_char_boundary(self.cursor);
                self.move_cursor_to(next, out);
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
                self.insert_utf8_bytes(&[b], prompt, out);
                LineEvent::Continue
            }
            0xC2..=0xDF => {
                self.utf8_buf[0] = b;
                self.utf8_len = 1;
                self.utf8_expected = 2;
                LineEvent::Continue
            }
            0xE0..=0xEF => {
                self.utf8_buf[0] = b;
                self.utf8_len = 1;
                self.utf8_expected = 3;
                LineEvent::Continue
            }
            0xF0..=0xF4 => {
                self.utf8_buf[0] = b;
                self.utf8_len = 1;
                self.utf8_expected = 4;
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

    #[test]
    fn completion_respects_quoted_paths_and_suffixes() {
        use crate::job_control::tokenize_shell_line;
        let line = "cat '/tmp/a b.txt' next";
        let ctx = extract_completion_context(line, line.find(".txt").unwrap());
        assert_eq!(ctx.token, "/tmp/a b");
        assert_eq!(&line[ctx.token_start..ctx.token_end], "'/tmp/a b.txt'");
        assert!(!ctx.is_command_pos);
        for word in ["a b.txt", "it's mine", "café|a", "a\";b", "plain"] {
            let cmd = format!("cat {}", quote_completion(word));
            assert_eq!(tokenize_shell_line(&cmd), ["cat", word]);
            assert_eq!(extract_completion_context(&cmd, cmd.len()).token, word);
        }
        assert_eq!(tokenize_shell_line(&quote_completion(";")), ["./;"]);
    }

    #[test]
    fn zero_width_marks_do_not_erase_the_preceding_cell() {
        let mut ed = LineEditor::new();
        let h = CommandHistory::new(4);
        let _ = feed_slice(&mut ed, "e\u{301}".as_bytes(), "$ ", &h);
        let (_, out) = feed_slice(&mut ed, b"\x7f", "$ ", &h);
        assert_eq!(ed.buffer_str(), "e");
        assert_eq!(out, b"\r$ e\x1b[K");
        assert_eq!(display_cols("e\u{301}x\u{fe0f}".as_bytes()), 2);
    }

    #[test]
    fn line_editor_utf8_editing_and_tab_completion() {
        let h = CommandHistory::new(8);
        let mut ed = LineEditor::new();
        let prompt = "corgos:/# ";

        // Type UTF-8 string "echo café Я", move left 1 char ('Я'), delete ' ', insert "—", backspace 'é'.
        let (_, out) = feed_slice(&mut ed, "echo café Я".as_bytes(), prompt, &h);
        assert_eq!(ed.buffer_str(), "echo café Я");
        assert_eq!(out, "echo café Я".as_bytes());

        // Move left 1 char (skips 2-byte 'Я'), verify ANSI move is 1 column (`\x1b[D`).
        let (_, mv_out) = feed_slice(&mut ed, b"\x1b[D", prompt, &h);
        assert_eq!(mv_out, b"\x1b[D");
        assert_eq!(ed.tail_display_cols(), 1);

        // Backspace removes ' ', then backspace removes the 2-byte 'é' scalar value.
        let (_, _) = feed_slice(&mut ed, b"\x7f\x7f", prompt, &h);
        assert_eq!(ed.buffer_str(), "echo cafЯ");

        // Ctrl-W removes "caf" (up to cursor), leaving "echo Я".
        let (_, _) = feed_slice(&mut ed, b"\x17", prompt, &h);
        assert_eq!(ed.buffer_str(), "echo Я");

        // Tab emits LineEvent::Complete.
        ed.reset();
        let (evs, _) = feed_slice(&mut ed, b"ls /et\t", prompt, &h);
        assert_eq!(evs, alloc::vec![LineEvent::Complete]);
        let ctx = extract_completion_context(ed.buffer_str(), ed.cursor());
        assert_eq!(ctx.token, "/et");
        assert!(!ctx.is_command_pos);

        // Command-position extraction across pipes/semicolons.
        let ctx_cmd = extract_completion_context("dmesg | gr", 10);
        assert_eq!(ctx_cmd.token, "gr");
        assert!(ctx_cmd.is_command_pos);
        let ctx_path_cmd = extract_completion_context("/bin/ef", 7);
        assert!(!ctx_path_cmd.is_command_pos);

        // Completion outcomes: Unique, CommonPrefix, Ambiguous, and replace_range.
        let cands = alloc::vec![
            String::from("lsblk"),
            String::from("lspci"),
            String::from("lsusb"),
            String::from("less"),
        ];
        assert_eq!(
            compute_completion("le", &cands),
            CompletionOutcome::Unique(String::from("less"))
        );
        assert_eq!(
            compute_completion("l", &cands),
            CompletionOutcome::Ambiguous(alloc::vec![
                String::from("less"),
                String::from("lsblk"),
                String::from("lspci"),
                String::from("lsusb"),
            ])
        );
        let cands2 = alloc::vec![
            String::from("efivar"),
            String::from("efiboot"),
        ];
        assert_eq!(
            compute_completion("e", &cands2),
            CompletionOutcome::CommonPrefix {
                prefix: String::from("efi"),
                matches: alloc::vec![String::from("efiboot"), String::from("efivar")],
            }
        );

        let mut repl_out = Vec::new();
        ed.replace_range(ctx.token_start, ctx.token_end, "/etc/", prompt, &mut repl_out);
        assert_eq!(ed.buffer_str(), "ls /etc/");

        let cols = format_completion_columns(&cands, 40);
        assert!(cols.contains("lsblk") && cols.contains("lsusb") && cols.ends_with('\n'));
    }
}
