//! Terminal text pager engine shared by `/bin/more` and `/bin/less` (`#![forbid(unsafe_code)]`).
//!
//! Supports line wrapping, `-S` horizontal chopping/panning, `-N` line numbers,
//! forward (`/`) and backward (`?`) search with `n`/`N` navigation and match
//! highlighting, `more`-style EOF exit, `less`-style hold-at-EOF and back-scrolling,
//! dynamic terminal resize reflow, and inline help (`h`).

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagerMode {
    More,
    Less,
}

#[derive(Debug, Clone)]
pub struct PagerConfig {
    pub mode: PagerMode,
    pub show_line_numbers: bool,
    pub chop_long_lines: bool,
    pub ignore_case: bool,
    pub quit_if_one_screen: bool,
    pub quit_at_eof: bool,
    pub start_line: usize,
}

impl PagerConfig {
    pub const fn for_mode(mode: PagerMode) -> Self {
        let is_more = matches!(mode, PagerMode::More);
        Self {
            mode,
            show_line_numbers: false,
            chop_long_lines: false,
            ignore_case: false,
            quit_if_one_screen: is_more,
            quit_at_eof: is_more,
            start_line: 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagerKey {
    Char(u8),
    Enter,
    Backspace,
    Esc,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
    CtrlC,
    CtrlD,
    CtrlU,
    CtrlF,
    CtrlB,
    CtrlG,
}

/// Decode one key or ANSI/VT100 escape sequence from raw TTY bytes.
pub fn decode_key(buf: &[u8]) -> Option<PagerKey> {
    let &b0 = buf.first()?;
    match b0 {
        0x03 => Some(PagerKey::CtrlC),
        0x02 => Some(PagerKey::CtrlB),
        0x04 => Some(PagerKey::CtrlD),
        0x06 => Some(PagerKey::CtrlF),
        0x07 => Some(PagerKey::CtrlG),
        0x15 => Some(PagerKey::CtrlU),
        b'\r' | b'\n' => Some(PagerKey::Enter),
        0x08 | 0x7F => Some(PagerKey::Backspace),
        0x1B => {
            if buf.len() == 1 {
                return Some(PagerKey::Esc);
            }
            if buf.len() >= 3 && buf[1] == b'[' {
                return match buf[2] {
                    b'A' => Some(PagerKey::Up),
                    b'B' => Some(PagerKey::Down),
                    b'C' => Some(PagerKey::Right),
                    b'D' => Some(PagerKey::Left),
                    b'H' => Some(PagerKey::Home),
                    b'F' => Some(PagerKey::End),
                    b'5' if buf.get(3) == Some(&b'~') => Some(PagerKey::PageUp),
                    b'6' if buf.get(3) == Some(&b'~') => Some(PagerKey::PageDown),
                    b'1' | b'7' if buf.get(3) == Some(&b'~') => Some(PagerKey::Home),
                    b'4' | b'8' if buf.get(3) == Some(&b'~') => Some(PagerKey::End),
                    _ => Some(PagerKey::Esc),
                };
            }
            if buf.len() >= 3 && buf[1] == b'O' {
                return match buf[2] {
                    b'A' => Some(PagerKey::Up),
                    b'B' => Some(PagerKey::Down),
                    b'C' => Some(PagerKey::Right),
                    b'D' => Some(PagerKey::Left),
                    b'H' => Some(PagerKey::Home),
                    b'F' => Some(PagerKey::End),
                    _ => Some(PagerKey::Esc),
                };
            }
            Some(PagerKey::Esc)
        }
        other => Some(PagerKey::Char(other)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayRow {
    pub orig_line: usize,
    pub continuation: bool,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptMode {
    None,
    SearchForward,
    SearchBackward,
    ColonCmd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagerOutcome {
    Redraw,
    Quit,
    NextFile,
    PrevFile,
}

/// Interactive terminal pager state machine.
pub struct PagerState {
    pub config: PagerConfig,
    pub title: String,
    raw_lines: Vec<String>,
    pub rows: Vec<DisplayRow>,
    pub cols: usize,
    pub term_rows: usize,
    pub top: usize,
    pub horiz_off: usize,
    pub prompt_mode: PromptMode,
    pub prompt_buf: String,
    pub search_query: String,
    pub search_forward: bool,
    pub status_msg: String,
    pub show_help: bool,
    pub file_idx: usize,
    pub file_count: usize,
}

impl PagerState {
    pub fn new(
        title: String,
        content: &str,
        config: PagerConfig,
        cols: usize,
        term_rows: usize,
        file_idx: usize,
        file_count: usize,
    ) -> Self {
        let mut raw_lines: Vec<String> = content
            .split('\n')
            .map(|l| String::from(l.strip_suffix('\r').unwrap_or(l)))
            .collect();
        // Drop trailing empty line caused by final newline, keeping at least 1 row for empty files.
        if raw_lines.len() > 1 && raw_lines.last().is_some_and(|s| s.is_empty()) {
            raw_lines.pop();
        }
        let mut st = Self {
            config,
            title,
            raw_lines,
            rows: Vec::new(),
            cols: cols.max(20),
            term_rows: term_rows.max(4),
            top: 0,
            horiz_off: 0,
            prompt_mode: PromptMode::None,
            prompt_buf: String::new(),
            search_query: String::new(),
            search_forward: true,
            status_msg: String::new(),
            show_help: false,
            file_idx,
            file_count: file_count.max(1),
        };
        st.rebuild_rows();
        if st.config.start_line > 1 {
            let target = st.config.start_line;
            if let Some(pos) = st.rows.iter().position(|r| r.orig_line >= target) {
                st.top = pos.min(st.max_top());
            } else {
                st.top = st.max_top();
            }
        }
        st
    }

    pub fn page_height(&self) -> usize {
        self.term_rows.saturating_sub(1).max(1)
    }

    pub fn max_top(&self) -> usize {
        self.rows.len().saturating_sub(self.page_height())
    }

    pub fn fits_one_screen(&self) -> bool {
        self.rows.len() <= self.page_height()
    }

    pub fn resize(&mut self, cols: usize, term_rows: usize) -> bool {
        let nc = cols.max(20);
        let nr = term_rows.max(4);
        if nc == self.cols && nr == self.term_rows {
            return false;
        }
        let anchor_line = self.rows.get(self.top).map_or(1, |r| r.orig_line);
        self.cols = nc;
        self.term_rows = nr;
        self.rebuild_rows();
        self.top = self
            .rows
            .iter()
            .position(|r| r.orig_line >= anchor_line)
            .unwrap_or(0)
            .min(self.max_top());
        true
    }

    fn gutter_width(&self) -> usize {
        if self.config.show_line_numbers {
            let digits = format!("{}", self.raw_lines.len().max(1)).len().max(4);
            digits + 2
        } else {
            0
        }
    }

    fn expand_tabs(line: &str) -> String {
        let mut out = String::with_capacity(line.len());
        let mut col = 0usize;
        for ch in line.chars() {
            if ch == '\t' {
                let spaces = 8 - (col % 8);
                for _ in 0..spaces {
                    out.push(' ');
                }
                col += spaces;
            } else if ch.is_control() {
                out.push('^');
                out.push(((ch as u8) ^ 0x40) as char);
                col += 2;
            } else {
                out.push(ch);
                col += 1;
            }
        }
        out
    }

    fn rebuild_rows(&mut self) {
        self.rows.clear();
        let text_w = self.cols.saturating_sub(self.gutter_width()).max(8);
        for (idx, raw) in self.raw_lines.iter().enumerate() {
            let line_no = idx + 1;
            let expanded = Self::expand_tabs(raw);
            if self.config.chop_long_lines || expanded.len() <= text_w {
                self.rows.push(DisplayRow {
                    orig_line: line_no,
                    continuation: false,
                    text: expanded,
                });
            } else {
                let chars: Vec<char> = expanded.chars().collect();
                let mut pos = 0usize;
                let mut first = true;
                while pos < chars.len() {
                    let end = (pos + text_w).min(chars.len());
                    let seg: String = chars[pos..end].iter().collect();
                    self.rows.push(DisplayRow {
                        orig_line: line_no,
                        continuation: !first,
                        text: seg,
                    });
                    pos = end;
                    first = false;
                }
            }
        }
        if self.rows.is_empty() {
            self.rows.push(DisplayRow {
                orig_line: 1,
                continuation: false,
                text: String::new(),
            });
        }
    }

    /// Handle one decoded key press, returning the next action for the binary loop.
    pub fn handle_key(&mut self, key: PagerKey) -> PagerOutcome {
        if self.show_help {
            if matches!(key, PagerKey::Char(b'q' | b'Q' | b'h' | b' ') | PagerKey::Esc | PagerKey::CtrlC) {
                self.show_help = false;
            }
            return PagerOutcome::Redraw;
        }

        if self.prompt_mode != PromptMode::None {
            return self.handle_prompt_key(key);
        }

        self.status_msg.clear();
        let page = self.page_height();
        let half = (page / 2).max(1);
        let max_t = self.max_top();

        match key {
            PagerKey::Char(b'q' | b'Q') | PagerKey::Esc | PagerKey::CtrlC => PagerOutcome::Quit,
            PagerKey::Char(b'h' | b'H') => {
                self.show_help = true;
                PagerOutcome::Redraw
            }
            PagerKey::Char(b' ' | b'f') | PagerKey::PageDown | PagerKey::CtrlF => {
                if self.top >= max_t && self.config.quit_at_eof {
                    return PagerOutcome::Quit;
                }
                self.top = (self.top + page).min(max_t);
                PagerOutcome::Redraw
            }
            PagerKey::Char(b'd') | PagerKey::CtrlD => {
                if self.top >= max_t && self.config.quit_at_eof {
                    return PagerOutcome::Quit;
                }
                self.top = (self.top + half).min(max_t);
                PagerOutcome::Redraw
            }
            PagerKey::Enter | PagerKey::Char(b'j' | b'e') | PagerKey::Down => {
                if self.top >= max_t && self.config.quit_at_eof {
                    return PagerOutcome::Quit;
                }
                self.top = (self.top + 1).min(max_t);
                PagerOutcome::Redraw
            }
            PagerKey::Char(b'b') | PagerKey::PageUp | PagerKey::CtrlB => {
                self.top = self.top.saturating_sub(page);
                PagerOutcome::Redraw
            }
            PagerKey::Char(b'u') | PagerKey::CtrlU => {
                self.top = self.top.saturating_sub(half);
                PagerOutcome::Redraw
            }
            PagerKey::Char(b'k' | b'y') | PagerKey::Up => {
                self.top = self.top.saturating_sub(1);
                PagerOutcome::Redraw
            }
            PagerKey::Char(b'g' | b'<') | PagerKey::Home => {
                self.top = 0;
                PagerOutcome::Redraw
            }
            PagerKey::Char(b'G' | b'>') | PagerKey::End => {
                self.top = max_t;
                PagerOutcome::Redraw
            }
            PagerKey::Right => {
                if self.config.chop_long_lines {
                    self.horiz_off = self.horiz_off.saturating_add(8);
                }
                PagerOutcome::Redraw
            }
            PagerKey::Left => {
                if self.config.chop_long_lines {
                    self.horiz_off = self.horiz_off.saturating_sub(8);
                }
                PagerOutcome::Redraw
            }
            PagerKey::Char(b'/') => {
                self.prompt_mode = PromptMode::SearchForward;
                self.prompt_buf.clear();
                PagerOutcome::Redraw
            }
            PagerKey::Char(b'?') => {
                self.prompt_mode = PromptMode::SearchBackward;
                self.prompt_buf.clear();
                PagerOutcome::Redraw
            }
            PagerKey::Char(b':') => {
                self.prompt_mode = PromptMode::ColonCmd;
                self.prompt_buf.clear();
                PagerOutcome::Redraw
            }
            PagerKey::Char(b'n') => {
                self.jump_search(self.search_forward);
                PagerOutcome::Redraw
            }
            PagerKey::Char(b'N') => {
                self.jump_search(!self.search_forward);
                PagerOutcome::Redraw
            }
            PagerKey::Char(b'=') | PagerKey::CtrlG => {
                let end = (self.top + page).min(self.rows.len());
                let pct = (end * 100) / self.rows.len().max(1);
                self.status_msg = format!(
                    "{} lines {}-{}/{} ({pct}%)",
                    self.title,
                    self.top + 1,
                    end,
                    self.rows.len()
                );
                PagerOutcome::Redraw
            }
            _ => PagerOutcome::Redraw,
        }
    }

    fn handle_prompt_key(&mut self, key: PagerKey) -> PagerOutcome {
        match key {
            PagerKey::Esc | PagerKey::CtrlC => {
                self.prompt_mode = PromptMode::None;
                self.prompt_buf.clear();
                PagerOutcome::Redraw
            }
            PagerKey::Backspace => {
                self.prompt_buf.pop();
                PagerOutcome::Redraw
            }
            PagerKey::Enter => {
                let mode = self.prompt_mode;
                let input = self.prompt_buf.clone();
                self.prompt_mode = PromptMode::None;
                self.prompt_buf.clear();
                match mode {
                    PromptMode::SearchForward => {
                        if !input.is_empty() {
                            self.search_query = input;
                        }
                        self.search_forward = true;
                        self.jump_search(true);
                        PagerOutcome::Redraw
                    }
                    PromptMode::SearchBackward => {
                        if !input.is_empty() {
                            self.search_query = input;
                        }
                        self.search_forward = false;
                        self.jump_search(false);
                        PagerOutcome::Redraw
                    }
                    PromptMode::ColonCmd => match input.trim() {
                        "q" | "Q" => PagerOutcome::Quit,
                        "n" => PagerOutcome::NextFile,
                        "p" => PagerOutcome::PrevFile,
                        num_s => {
                            if let Ok(line_no) = num_s.parse::<usize>() {
                                let target = line_no.max(1);
                                self.top = self
                                    .rows
                                    .iter()
                                    .position(|r| r.orig_line >= target)
                                    .unwrap_or_else(|| self.max_top())
                                    .min(self.max_top());
                            } else {
                                self.status_msg = format!("Unknown command :{num_s}");
                            }
                            PagerOutcome::Redraw
                        }
                    },
                    PromptMode::None => PagerOutcome::Redraw,
                }
            }
            PagerKey::Char(b) if (0x20..=0x7E).contains(&b) => {
                if self.prompt_buf.len() < 128 {
                    self.prompt_buf.push(b as char);
                }
                PagerOutcome::Redraw
            }
            _ => PagerOutcome::Redraw,
        }
    }

    fn row_matches(&self, text: &str) -> bool {
        if self.search_query.is_empty() {
            return false;
        }
        if self.config.ignore_case {
            text.to_ascii_lowercase()
                .contains(&self.search_query.to_ascii_lowercase())
        } else {
            text.contains(&self.search_query)
        }
    }

    fn jump_search(&mut self, forward: bool) {
        if self.search_query.is_empty() {
            self.status_msg = String::from("No previous search pattern");
            return;
        }
        let n = self.rows.len();
        if n == 0 {
            return;
        }
        let found = if forward {
            ((self.top + 1)..n)
                .find(|&idx| self.row_matches(&self.rows[idx].text))
                .or_else(|| (0..=self.top.min(n - 1)).find(|&idx| self.row_matches(&self.rows[idx].text)))
        } else {
            (0..self.top)
                .rev()
                .find(|&idx| self.row_matches(&self.rows[idx].text))
                .or_else(|| (self.top..n).rev().find(|&idx| self.row_matches(&self.rows[idx].text)))
        };
        if let Some(pos) = found {
            self.top = pos.min(self.max_top());
            self.status_msg = format!("Match at line {}", self.rows[pos].orig_line);
        } else {
            self.status_msg = format!("Pattern not found: {}", self.search_query);
        }
    }

    fn highlight_text(&self, slice: &str) -> String {
        if self.search_query.is_empty() {
            return String::from(slice);
        }
        let q_len = self.search_query.len();
        let hay = if self.config.ignore_case {
            slice.to_ascii_lowercase()
        } else {
            String::from(slice)
        };
        let needle = if self.config.ignore_case {
            self.search_query.to_ascii_lowercase()
        } else {
            self.search_query.clone()
        };
        if needle.is_empty() || !hay.contains(&needle) {
            return String::from(slice);
        }
        let mut out = String::with_capacity(slice.len() + 16);
        let mut pos = 0usize;
        while pos < slice.len() {
            if let Some(rel) = hay[pos..].find(&needle) {
                let start = pos + rel;
                let end = (start + q_len).min(slice.len());
                if slice.is_char_boundary(start) && slice.is_char_boundary(end) {
                    out.push_str(&slice[pos..start]);
                    out.push_str("\x1b[7m");
                    out.push_str(&slice[start..end]);
                    out.push_str("\x1b[0m");
                    pos = end;
                    continue;
                }
            }
            out.push_str(&slice[pos..]);
            break;
        }
        out
    }

    /// Render the current pager screen into a single ANSI frame string.
    pub fn render_screen(&self) -> String {
        let mut out = String::with_capacity(self.cols * self.term_rows + 256);
        out.push_str("\x1b[2J\x1b[H");
        let page = self.page_height();

        if self.show_help {
            let help_lines = [
                "CorgOS Pager Help (press q, h, or Space to return)",
                "",
                "  Space, f, PgDn     Forward one page",
                "  b, PgUp            Backward one page",
                "  d / u              Forward / backward half page",
                "  Enter, j, Down     Forward one line",
                "  k, Up              Backward one line",
                "  g, Home / G, End   Jump to first / last line",
                "  Left / Right       Horizontal scroll (with -S)",
                "  /pat  /  ?pat      Search forward / backward",
                "  n / N              Next / previous match",
                "  :N                 Jump to line number N",
                "  :n / :p            Next / previous file",
                "  =                  Show current position",
                "  q, Esc, Ctrl+C     Quit",
            ];
            for r in 0..page {
                if let Some(line) = help_lines.get(r) {
                    out.push_str(line);
                }
                out.push_str("\r\n");
            }
            out.push_str("\x1b[7m HELP -- press q or h to return \x1b[0m");
            return out;
        }

        let gutter = self.gutter_width();
        let text_w = self.cols.saturating_sub(gutter).max(8);
        let end = (self.top + page).min(self.rows.len());

        for screen_row in 0..page {
            let idx = self.top + screen_row;
            if let Some(row) = self.rows.get(idx) {
                if self.config.show_line_numbers {
                    let digits = gutter.saturating_sub(2);
                    if row.continuation {
                        for _ in 0..gutter {
                            out.push(' ');
                        }
                    } else {
                        out.push_str(&format!("\x1b[2m{:>width$}  \x1b[0m", row.orig_line, width = digits));
                    }
                }
                let visible: String = if self.config.chop_long_lines {
                    row.text
                        .chars()
                        .skip(self.horiz_off)
                        .take(text_w)
                        .collect()
                } else {
                    row.text.chars().take(text_w).collect()
                };
                out.push_str(&self.highlight_text(&visible));
            } else {
                out.push_str("\x1b[2m~\x1b[0m");
            }
            out.push_str("\r\n");
        }

        // Bottom prompt / status line.
        let status = match self.prompt_mode {
            PromptMode::SearchForward => format!("/{}_", self.prompt_buf),
            PromptMode::SearchBackward => format!("?{}_", self.prompt_buf),
            PromptMode::ColonCmd => format!(":{}_", self.prompt_buf),
            PromptMode::None => {
                if !self.status_msg.is_empty() {
                    format!(" {} ", self.status_msg)
                } else {
                    let pct = (end * 100) / self.rows.len().max(1);
                    let eof_tag = if end >= self.rows.len() { " (END)" } else { "" };
                    let file_tag = if self.file_count > 1 {
                        format!(" ({}/{})", self.file_idx + 1, self.file_count)
                    } else {
                        String::new()
                    };
                    match self.config.mode {
                        PagerMode::More => format!(
                            "--More--({pct}%){eof_tag} {}{file_tag} [Space/b/j/k /search h help q quit]",
                            self.title
                        ),
                        PagerMode::Less => format!(
                            " {}{file_tag} lines {}-{}/{} ({pct}%){eof_tag} [h help, q quit] ",
                            self.title,
                            self.top + 1,
                            end,
                            self.rows.len()
                        ),
                    }
                }
            }
        };
        let clipped: String = status.chars().take(self.cols.saturating_sub(1)).collect();
        if self.prompt_mode == PromptMode::None {
            out.push_str("\x1b[7m");
            out.push_str(&clipped);
            out.push_str("\x1b[0m");
        } else {
            out.push_str(&clipped);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn test_more_pages_and_quits_at_eof() {
        let mut content = String::new();
        for i in 1..=25 {
            content.push_str(&format!("line {i}\n"));
        }
        let mut st = PagerState::new(
            String::from("test.txt"),
            &content,
            PagerConfig::for_mode(PagerMode::More),
            80,
            11, // page_height = 10
            0,
            1,
        );
        assert_eq!(st.rows.len(), 25);
        assert!(!st.fits_one_screen());
        assert_eq!(st.top, 0);

        assert_eq!(st.handle_key(PagerKey::Char(b' ')), PagerOutcome::Redraw);
        assert_eq!(st.top, 10);
        assert_eq!(st.handle_key(PagerKey::Char(b' ')), PagerOutcome::Redraw);
        assert_eq!(st.top, 15);
        // Next forward at EOF exits in `more` mode.
        assert_eq!(st.handle_key(PagerKey::Char(b' ')), PagerOutcome::Quit);
    }

    #[test]
    fn test_less_holds_at_eof_and_searches_forward_backward() {
        let content = "alpha\nbeta\ngamma delta\nepsilon\nbeta two\nzeta\n";
        let mut cfg = PagerConfig::for_mode(PagerMode::Less);
        cfg.show_line_numbers = true;
        cfg.ignore_case = true;
        let mut st = PagerState::new(String::from("notes.txt"), content, cfg, 60, 4, 0, 1);
        assert_eq!(st.page_height(), 3);
        assert_eq!(st.handle_key(PagerKey::Char(b'G')), PagerOutcome::Redraw);
        assert_eq!(st.top, 3);
        // Holding at EOF in `less` must NOT quit on Space.
        assert_eq!(st.handle_key(PagerKey::Char(b' ')), PagerOutcome::Redraw);
        assert_eq!(st.top, 3);

        // Jump to top, search `/BETA`.
        st.handle_key(PagerKey::Char(b'g'));
        st.handle_key(PagerKey::Char(b'/'));
        for b in b"BETA" {
            st.handle_key(PagerKey::Char(*b));
        }
        st.handle_key(PagerKey::Enter);
        assert_eq!(st.top, 1); // "beta"
        let screen = st.render_screen();
        assert!(screen.contains("\x1b[7mbeta\x1b[0m"));

        // Next match `n` moves to "beta two" (clamped to max_top=3).
        st.handle_key(PagerKey::Char(b'n'));
        assert_eq!(st.top, 3);
        // Previous match `N` returns to line index 1.
        st.handle_key(PagerKey::Char(b'N'));
        assert_eq!(st.top, 1);
        assert_eq!(st.handle_key(PagerKey::Char(b'q')), PagerOutcome::Quit);
    }

    #[test]
    fn test_wrap_chop_and_escape_key_decoding() {
        assert_eq!(decode_key(b"\x1b[A"), Some(PagerKey::Up));
        assert_eq!(decode_key(b"\x1b[B"), Some(PagerKey::Down));
        assert_eq!(decode_key(b"\x1b[5~"), Some(PagerKey::PageUp));
        assert_eq!(decode_key(b"\x1b[6~"), Some(PagerKey::PageDown));
        assert_eq!(decode_key(b"\x1b"), Some(PagerKey::Esc));

        let long = "0123456789abcdefghijklmnopqrstuvwxyz0123456789";
        let mut wrap_st = PagerState::new(
            String::from("w"),
            long,
            PagerConfig::for_mode(PagerMode::Less),
            20,
            6,
            0,
            1,
        );
        assert_eq!(wrap_st.rows.len(), 3);
        assert!(wrap_st.resize(40, 6));
        assert_eq!(wrap_st.rows.len(), 2);

        let mut chop_cfg = PagerConfig::for_mode(PagerMode::Less);
        chop_cfg.chop_long_lines = true;
        let mut chop_st = PagerState::new(String::from("c"), long, chop_cfg, 20, 6, 0, 1);
        assert_eq!(chop_st.rows.len(), 1);
        chop_st.handle_key(PagerKey::Right);
        assert_eq!(chop_st.horiz_off, 8);
        assert!(chop_st.render_screen().contains("89abcdefghijklmnopqr"));
        let _ = vec![0u8; 1];
    }
}
