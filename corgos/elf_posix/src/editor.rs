//! Terminal editor state and rendering for nano. File I/O lives in the client.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use corgos_abi::posix::{PosixStat, S_IFMT, S_IFREG};

pub const MAX_BYTES: usize = 1024 * 1024;
pub const MAX_PATH: usize = 4095;

/// Replacing a link would silently detach the edited name from its other users.
/// Special mode bits cannot safely be carried over to modified contents.
pub fn replaceable(st: &PosixStat) -> bool {
    st.st_mode & (S_IFMT | 0o7000) == S_IFREG && st.st_nlink == 1
}

/// Timestamps have second resolution on ext2. The client also compares the bytes.
pub fn same_file(a: &PosixStat, b: &PosixStat) -> bool {
    a.st_dev == b.st_dev
        && a.st_ino == b.st_ino
        && a.st_mode == b.st_mode
        && a.st_uid == b.st_uid
        && a.st_gid == b.st_gid
        && a.st_nlink == b.st_nlink
        && a.st_size == b.st_size
        && a.st_mtime == b.st_mtime
        && a.st_ctime == b.st_ctime
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Text(char),
    Ctrl(u8),
    Esc,
    Enter,
    Backspace,
    Delete,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
}

/// Both a UTF-8 character and a terminal key sequence can straddle reads.
#[derive(Default)]
pub struct Decoder {
    pending: [u8; 16],
    len: usize,
    cr: bool,
}

impl Decoder {
    pub fn waiting(&self) -> bool {
        self.len != 0 && self.pending[0] == 27
    }

    pub fn timeout(&mut self) -> Option<Key> {
        let escape = self.waiting() && self.len == 1;
        self.len = 0;
        self.cr = false;
        escape.then_some(Key::Esc)
    }

    pub fn feed(&mut self, b: u8) -> Option<Key> {
        use Key::*;
        let cr = core::mem::replace(&mut self.cr, b == b'\r');
        if self.len == 0 {
            match b {
                b'\n' if cr => return None,
                b'\n' | b'\r' => return Some(Enter),
                8 | 127 => return Some(Backspace),
                b'\t' => return Some(Text('\t')),
                1..=26 => return Some(Ctrl(b'a' - 1 + b)),
                0 | 28..=31 => return None,
                32..=126 => return Some(Text(b as char)),
                _ => {}
            }
        }
        self.pending[self.len] = b;
        self.len += 1;
        let data = &self.pending[..self.len];
        if data[0] == 27 {
            if self.len == 1 || self.len == 2 && matches!(b, b'[' | b'O') {
                return None;
            }
            if self.len < self.pending.len() && matches!(b, 0x20..=0x3f) {
                return None;
            }
            self.len = 0;
            return match &data[1..] {
                b"[A" | b"OA" => Some(Up),
                b"[B" | b"OB" => Some(Down),
                b"[C" | b"OC" => Some(Right),
                b"[D" | b"OD" => Some(Left),
                b"[H" | b"OH" | b"[1~" | b"[7~" => Some(Home),
                b"[F" | b"OF" | b"[4~" | b"[8~" => Some(End),
                b"[3~" => Some(Delete),
                b"[5~" => Some(PageUp),
                b"[6~" => Some(PageDown),
                _ => None,
            };
        }
        match core::str::from_utf8(data) {
            Err(e) if e.error_len().is_none() => None,
            result => {
                self.len = 0;
                let ch = result.ok()?.chars().next()?;
                (!ch.is_control()).then_some(Text(ch))
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Continue,
    Save { path: String, exit: bool },
    Quit,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Edit,
    Help,
    Write { exit: bool },
    Search,
    Confirm,
}

pub struct Editor {
    path: String,
    text: String,
    dirty: bool,
    newline: &'static str,
    // Byte offsets always fall on character boundaries and never split CRLF.
    cursor: usize,
    preferred_column: Option<usize>,
    clipboard: String,
    cutting: bool,
    mode: Mode,
    prompt: String,
    search: String,
    message: String,
    top: usize,
    left: usize,
    height: usize,
    previous: Vec<String>,
    width: usize,
}

fn previous(s: &str, at: usize) -> usize {
    if s[..at].ends_with("\r\n") {
        return at - 2;
    }
    s[..at].char_indices().next_back().map_or(0, |(i, _)| i)
}

fn next(s: &str, at: usize) -> usize {
    if s[at..].starts_with("\r\n") {
        return at + 2;
    }
    at + s[at..].chars().next().map_or(0, char::len_utf8)
}

fn line_start(s: &str, at: usize) -> usize {
    s[..at].rfind('\n').map_or(0, |i| i + 1)
}

fn line_end(s: &str, at: usize) -> usize {
    let Some(i) = s[at..].find('\n') else {
        return s.len();
    };
    let end = at + i;
    end - usize::from(s[..end].ends_with('\r'))
}

fn advance(col: usize, ch: char) -> usize {
    if ch == '\t' {
        col + 4 - col % 4
    } else {
        col + 1
    }
}

impl Editor {
    pub fn new(path: String, text: String) -> Self {
        let newline = if text
            .split_once('\n')
            .is_some_and(|(l, _)| l.ends_with('\r'))
        {
            "\r\n"
        } else {
            "\n"
        };
        Self {
            path,
            text,
            newline,
            cursor: 0,
            dirty: false,
            preferred_column: None,
            clipboard: String::new(),
            cutting: false,
            mode: Mode::Edit,
            prompt: String::new(),
            search: String::new(),
            message: String::new(),
            top: 0,
            left: 0,
            height: 1,
            previous: Vec::new(),
            width: 0,
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn message(&mut self, message: String) {
        self.message = message;
    }

    pub fn saved(&mut self, path: String) {
        self.path = path;
        self.dirty = false;
        self.message = format!("Wrote {} bytes", self.text.len());
    }

    fn move_vertical(&mut self, down: bool, count: usize) {
        let mut start = line_start(&self.text, self.cursor);
        let target = *self
            .preferred_column
            .get_or_insert_with(|| self.text[start..self.cursor].chars().fold(0, advance));
        for _ in 0..count {
            if down {
                let Some(i) = self.text[start..].find('\n') else {
                    break;
                };
                start += i + 1;
            } else if start > 0 {
                start = line_start(&self.text, start - 1);
            } else {
                break;
            }
        }
        self.cursor = start;
        let mut col = 0;
        for ch in self.text[start..line_end(&self.text, start)].chars() {
            col = advance(col, ch);
            if col > target {
                break;
            }
            self.cursor += ch.len_utf8();
        }
    }

    fn replace(&mut self, start: usize, end: usize, value: &str) {
        if self.text.len() - (end - start) + value.len() > MAX_BYTES {
            self.message = String::from("1 MiB buffer limit");
            return;
        }
        if start == end && value.is_empty() {
            return;
        }
        self.text.replace_range(start..end, value);
        self.cursor = start + value.len();
        if self.text[..self.cursor].ends_with('\r') && self.text[self.cursor..].starts_with('\n') {
            self.cursor += 1;
        }
        self.dirty = true;
    }

    fn write_prompt(&mut self, exit: bool) {
        self.prompt.clone_from(&self.path);
        self.mode = Mode::Write { exit };
    }

    fn prompt_key(&mut self, key: Key) -> Action {
        use Key::*;
        if matches!(key, Esc | Ctrl(b'c')) || self.mode == Mode::Help {
            self.mode = Mode::Edit;
            return Action::Continue;
        }
        if self.mode == Mode::Confirm {
            match key {
                Text('n' | 'N') => return Action::Quit,
                Text('y' | 'Y') => self.write_prompt(true),
                _ => {}
            }
            return Action::Continue;
        }
        match key {
            Backspace => {
                self.prompt.pop();
            }
            Ctrl(b'u' | b'k') => self.prompt.clear(),
            Text(ch) if !ch.is_control() && self.prompt.len() + ch.len_utf8() <= MAX_PATH => {
                self.prompt.push(ch);
            }
            Enter => {
                let mode = core::mem::replace(&mut self.mode, Mode::Edit);
                if let Mode::Write { exit } = mode {
                    if !self.prompt.is_empty() {
                        return Action::Save {
                            path: core::mem::take(&mut self.prompt),
                            exit,
                        };
                    }
                } else {
                    if !self.prompt.is_empty() {
                        self.search = core::mem::take(&mut self.prompt);
                    }
                    if !self.search.is_empty() {
                        let start = next(&self.text, self.cursor);
                        if let Some(i) = self.text[start..].find(&self.search) {
                            self.cursor = start + i;
                        } else if let Some(i) = self.text.find(&self.search) {
                            self.cursor = i;
                            self.message = String::from("Search wrapped");
                        } else {
                            self.message = String::from("Not found");
                        }
                    }
                }
            }
            _ => {}
        }
        Action::Continue
    }

    pub fn handle(&mut self, key: Key) -> Action {
        use Key::*;
        self.message.clear();
        if self.mode != Mode::Edit {
            return self.prompt_key(key);
        }
        let append = self.cutting;
        self.cutting = key == Ctrl(b'k');
        let at = self.cursor;
        match key {
            Up | Ctrl(b'p') => self.move_vertical(false, 1),
            Down | Ctrl(b'n') => self.move_vertical(true, 1),
            PageUp | Ctrl(b'y') => self.move_vertical(false, self.height),
            PageDown | Ctrl(b'v') => self.move_vertical(true, self.height),
            _ => self.preferred_column = None,
        }
        match key {
            Ctrl(b'x') if !self.dirty => return Action::Quit,
            Ctrl(b'x') => self.mode = Mode::Confirm,
            Ctrl(b'g') => self.mode = Mode::Help,
            Ctrl(b'l') => self.previous.clear(),
            Ctrl(b's') if !self.path.is_empty() => {
                return Action::Save {
                    path: self.path.clone(),
                    exit: false,
                };
            }
            Ctrl(b'o' | b's') => self.write_prompt(false),
            Ctrl(b'w') => {
                self.mode = Mode::Search;
                self.prompt.clear();
            }
            Ctrl(b'k') => {
                let start = line_start(&self.text, at);
                let end = next(&self.text, line_end(&self.text, at));
                if start != end {
                    if !append {
                        self.clipboard.clear();
                    }
                    self.clipboard.push_str(&self.text[start..end]);
                    self.replace(start, end, "");
                }
            }
            Ctrl(b'u') => {
                let clip = core::mem::take(&mut self.clipboard);
                self.replace(at, at, &clip);
                self.clipboard = clip;
            }
            Left | Ctrl(b'b') => self.cursor = previous(&self.text, at),
            Right | Ctrl(b'f') => self.cursor = next(&self.text, at),
            Home | Ctrl(b'a') => self.cursor = line_start(&self.text, at),
            End | Ctrl(b'e') => self.cursor = line_end(&self.text, at),
            Delete | Ctrl(b'd') => self.replace(at, next(&self.text, at), ""),
            Backspace => self.replace(previous(&self.text, at), at, ""),
            Enter => self.replace(at, at, self.newline),
            Text(ch) if !ch.is_control() || ch == '\t' => {
                self.replace(at, at, ch.encode_utf8(&mut [0; 4]));
            }
            _ => {}
        }
        Action::Continue
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Syntax {
    Plain,
    Config,
    C,
    Shell,
    Python,
    Lua,
}

impl Syntax {
    fn detect(path: &str, text: &str) -> Self {
        let name = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
        let suffix = name.rsplit_once('.').map_or("", |(_, ext)| ext);
        match suffix {
            "c" | "h" => Self::C,
            "sh" | "bash" | "bashrc" | "profile" => Self::Shell,
            "py" | "pyw" => Self::Python,
            "lua" => Self::Lua,
            "conf" | "config" | "cfg" | "ini" | "env" | "toml" | "yaml" | "yml" | "properties" => {
                Self::Config
            }
            _ => {
                if let Some(rest) = text.strip_prefix("#!") {
                    let line = rest.lines().next().unwrap_or("");
                    if line.contains("python") {
                        return Self::Python;
                    }
                    if line.contains("lua") {
                        return Self::Lua;
                    }
                    if line.contains("sh") {
                        return Self::Shell;
                    }
                }
                if path.starts_with("/etc/")
                    || matches!(name.as_str(), "hosts" | "fstab" | "hostname")
                {
                    Self::Config
                } else {
                    Self::Plain
                }
            }
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Plain => "Text",
            Self::Config => "Config",
            Self::C => "C",
            Self::Shell => "sh",
            Self::Python => "Python",
            Self::Lua => "Lua",
        }
    }

    fn keyword(self, word: &str) -> bool {
        let words = match self {
            Self::Plain => return false,
            Self::Config => "true false on off yes no null",
            Self::C => "auto bool break case char const continue default do double else enum extern false float for goto if inline int long NULL register restrict return short signed sizeof static struct switch true typedef union unsigned void volatile while",
            Self::Shell => "case do done elif else esac fi for function if in then until while break continue cd echo eval exec exit export false local printf read return set shift test true unset",
            Self::Python => "and as assert async await break class continue def del elif else except False finally for from global if import in is lambda None nonlocal not or pass raise return True try while with yield",
            Self::Lua => "and break do else elseif end false for function goto if in local nil not or repeat return then true until while",
        };
        words.split_ascii_whitespace().any(|w| w == word)
    }
}

const RESET: &str = "\x1b[0m";
const KEYWORD: &str = "\x1b[1;36m";
const STRING: &str = "\x1b[33m";
const NUMBER: &str = "\x1b[35m";
const COMMENT: &str = "\x1b[32m";
const BAR: &str = "\x1b[7m";

struct Lexer {
    syntax: Syntax,
    block: Option<(&'static str, &'static str)>,
}

impl Lexer {
    /// Return a nonempty token from the start of a nonempty line fragment.
    fn token(&mut self, s: &str, first: bool) -> (usize, &'static str) {
        let lang = self.syntax;
        if lang == Syntax::Plain {
            return (s.len(), RESET);
        }
        let trimmed = s.trim_start();
        if self.block.is_none() && trimmed.len() < s.len() {
            return (s.len() - trimmed.len(), RESET);
        }
        let mut skip = 0;
        if self.block.is_none() {
            let opening = match lang {
                Syntax::C if s.starts_with("/*") => Some((2, "*/", COMMENT)),
                Syntax::Lua if s.starts_with("--[[") => Some((4, "]]", COMMENT)),
                Syntax::Lua if s.starts_with("[[") => Some((2, "]]", STRING)),
                Syntax::Python if s.starts_with("\"\"\"") => Some((3, "\"\"\"", STRING)),
                Syntax::Python if s.starts_with("'''") => Some((3, "'''", STRING)),
                _ => None,
            };
            if let Some((len, close, color)) = opening {
                skip = len;
                self.block = Some((close, color));
            }
        }
        if let Some((close, color)) = self.block {
            if let Some(i) = s[skip..].find(close) {
                self.block = None;
                return (skip + i + close.len(), color);
            }
            return (s.len(), color);
        }
        if match lang {
            Syntax::C => s.starts_with("//"),
            Syntax::Lua => s.starts_with("--"),
            Syntax::Config => s.starts_with(['#', ';']),
            _ => s.starts_with('#'),
        } {
            return (s.len(), COMMENT);
        }
        if lang == Syntax::Config && first {
            if s.starts_with('[') {
                return (s.find(']').map_or(s.len(), |i| i + 1), KEYWORD);
            }
            if let Some(i) = s.find(['=', ':']) {
                if i > 0 {
                    return (i, KEYWORD);
                }
            }
        }
        let b = s.as_bytes()[0];
        if b == b'\'' || b == b'"' {
            let mut escape = false;
            for (i, &byte) in s.as_bytes().iter().enumerate().skip(1) {
                if !escape && byte == b {
                    return (i + 1, STRING);
                }
                escape = !escape && byte == b'\\';
            }
            return (s.len(), STRING);
        }
        if b == b'$' && lang == Syntax::Shell || b == b'#' && lang == Syntax::C {
            return (1 + ident_len(&s[1..]), KEYWORD);
        }
        let len = ident_len(s);
        if len == 0 {
            return (s.chars().next().unwrap().len_utf8(), RESET);
        }
        if b.is_ascii_digit() {
            return (len, NUMBER);
        }
        (
            len,
            if lang.keyword(&s[..len]) {
                KEYWORD
            } else {
                RESET
            },
        )
    }
}

fn ident_len(s: &str) -> usize {
    s.bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count()
}

// Only trusted formatting strings may send escape sequences to the terminal.
fn cells(out: &mut String, s: &str, mut col: usize, left: usize, width: usize) -> usize {
    for ch in s.chars() {
        if col >= left + width {
            break;
        }
        let end = advance(col, ch);
        if ch == '\t' {
            for _ in col.max(left)..end.min(left + width) {
                out.push(' ');
            }
        } else if col >= left {
            let unsafe_char =
                ch.is_control() || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
            out.push(if unsafe_char { '?' } else { ch });
        }
        col = end;
    }
    col
}

fn paint_line(lexer: &mut Lexer, mut line: &str, out: &mut String, left: usize, width: usize) {
    let mut col = 0;
    let mut color = RESET;
    let mut first = true;
    let mut checked_tail = false;
    while !line.is_empty() {
        // Offscreen text matters only if a later line could inherit a block.
        if col >= left + width && !checked_tail && lexer.block.is_none() {
            let may_open = match lexer.syntax {
                Syntax::C => line.contains("/*"),
                Syntax::Python => line.contains("'''") || line.contains("\"\"\""),
                Syntax::Lua => line.contains("[["),
                _ => false,
            };
            if !may_open {
                break;
            }
            checked_tail = true;
        }
        let (len, style) = lexer.token(line, first);
        let token = &line[..len];
        first &= token.trim().is_empty();
        if col + len * 4 <= left {
            col = token.chars().fold(col, advance);
        } else if col < left + width {
            if style != color {
                out.push_str(style);
                color = style;
            }
            col = cells(out, token, col, left, width);
        }
        line = &line[len..];
    }
    if color != RESET {
        out.push_str(RESET);
    }
}

const HELP: &[&str] = &[
    "Editing",
    "  Arrows or ^P ^N ^B ^F   Move up, down, left, right",
    "  Home / End or ^A ^E     Start / end of line",
    "  Page Up / Down or ^Y ^V Move one page",
    "  ^D Delete   ^K Cut line (repeat to add more)   ^U Paste",
    "  ^W Search   Enter repeats the last search and wraps at EOF",
    "",
    "Files",
    "  ^O Write out    ^S Save    ^X Exit",
    "  Enter accepts a name. ^U clears it. Esc or ^C cancels.",
    "  Choose a new name to save a copy. UTF-8, up to 1 MiB.",
    "",
    "Press any key to return. ^ means Ctrl.",
];

impl Editor {
    fn status(&self, line: usize, column: usize, syntax: Syntax) -> String {
        match self.mode {
            Mode::Write { .. } => format!("File Name to Write: {}", self.prompt),
            Mode::Search => {
                if self.search.is_empty() {
                    format!("Search: {}", self.prompt)
                } else {
                    format!("Search [{}]: {}", self.search, self.prompt)
                }
            }
            Mode::Confirm => String::from("Save modified buffer?  Y Yes   N No   ^C Cancel"),
            Mode::Help => String::from("Press any key to return"),
            Mode::Edit if !self.message.is_empty() => self.message.clone(),
            Mode::Edit => format!(
                "Ln {}, Col {}    {}    {} bytes",
                line + 1,
                column + 1,
                syntax.label(),
                self.text.len()
            ),
        }
    }

    /// Repaint changed rows only. Leave the last column empty to avoid autowrap.
    pub fn render(&mut self, cols: usize, rows: usize) -> String {
        let width = cols.clamp(2, 512) - 1;
        let rows = rows.clamp(1, 200);
        let redraw = self.width != width || self.previous.len() != rows;
        self.width = width;
        self.height = rows.saturating_sub(4).max(1);
        let mut frame = alloc::vec![String::new(); rows];
        let line = self.text[..self.cursor]
            .bytes()
            .filter(|b| *b == b'\n')
            .count();
        let column = self.text[line_start(&self.text, self.cursor)..self.cursor]
            .chars()
            .fold(0, advance);
        self.top = self.top.clamp((line + 1).saturating_sub(self.height), line);
        self.left = self.left.clamp((column + 1).saturating_sub(width), column);
        let syntax = Syntax::detect(&self.path, &self.text);
        let title = format!(
            " nano   {}{}",
            if self.path.is_empty() {
                "[New Buffer]"
            } else {
                &self.path
            },
            if self.dirty { "   Modified" } else { "" }
        );
        frame[0].push_str(BAR);
        cells(&mut frame[0], &title, 0, 0, width);
        let mut cy = line - self.top + 1;
        let mut cx = column - self.left;
        if rows >= 5 {
            if self.mode == Mode::Help {
                for (out, text) in frame[1..=self.height].iter_mut().zip(HELP) {
                    cells(out, text, 0, 0, width);
                }
            } else {
                let mut lexer = Lexer {
                    syntax,
                    block: None,
                };
                for (i, text) in self
                    .text
                    .split('\n')
                    .take(self.top + self.height)
                    .enumerate()
                {
                    let text = text.strip_suffix('\r').unwrap_or(text);
                    if i < self.top {
                        if matches!(syntax, Syntax::C | Syntax::Python | Syntax::Lua) {
                            paint_line(&mut lexer, text, &mut String::new(), 0, 0);
                        }
                        continue;
                    }
                    let offset = if i == line { self.left } else { 0 };
                    paint_line(
                        &mut lexer,
                        text,
                        &mut frame[1 + i - self.top],
                        offset,
                        width,
                    );
                }
            }
            let shortcuts = if matches!(self.mode, Mode::Write { .. } | Mode::Search) {
                ["Enter Accept     ^U Clear", "^C Cancel        Esc Cancel"]
            } else {
                [
                    "^G Help    ^O Write Out    ^W Search    ^K Cut     ^Y Prev Page",
                    "^X Exit    ^S Save         ^L Redraw    ^U Paste   ^V Next Page",
                ]
            };
            for (out, text) in frame[rows - 2..].iter_mut().zip(shortcuts) {
                cells(out, text, 0, 0, width);
            }
        }
        let status_row = if rows < 5 { rows - 1 } else { rows - 3 };
        let status = self.status(line, column, syntax);
        let mut skip = 0;
        if matches!(self.mode, Mode::Write { .. } | Mode::Search) {
            cy = status_row;
            let length = status.chars().fold(0, advance);
            skip = (length + 1).saturating_sub(width);
            cx = length - skip;
        }
        frame[status_row].push_str(BAR);
        cells(&mut frame[status_row], &status, 0, skip, width);
        let mut out = String::new();
        if redraw {
            out.push_str("\x1b[2J");
        }
        for (i, row) in frame.iter().enumerate() {
            if redraw || self.previous[i] != *row {
                let _ = write!(out, "\x1b[{};1H\x1b[2K{}{}", i + 1, row, RESET);
            }
        }
        self.previous = frame;
        let _ = write!(out, "\x1b[{};{}H", (cy + 1).min(rows), cx + 1);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::Key::*;
    use super::*;
    use corgos_abi::posix::{S_IFDIR, S_IFLNK};

    fn edit(s: &str) -> Editor {
        Editor::new(String::from("test.py"), String::from(s))
    }

    #[test]
    fn decode_fragmented_and_coalesced_input() {
        let mut decoder = Decoder::default();
        let keys: Vec<_> = "é\x1b[A\x1bOF\x1b[3~\t\r\n\x18"
            .bytes()
            .filter_map(|b| decoder.feed(b))
            .collect();
        assert_eq!(
            keys,
            [Text('é'), Up, End, Delete, Text('\t'), Enter, Ctrl(b'x')]
        );
        assert_eq!(decoder.feed(27), None);
        assert!(decoder.waiting());
        assert_eq!(decoder.timeout(), Some(Esc));
        assert_eq!(decoder.feed(0xff), None);
        assert_eq!(decoder.feed(b'z'), Some(Text('z')));
    }

    #[test]
    fn edits_utf8_and_crlf_as_units() {
        let mut e = edit("aé\r\nβ");
        for k in [End, Right, Backspace] {
            e.handle(k);
        }
        assert_eq!(e.text(), "aéβ");
        for k in [Left, Delete, Enter, Text('ø')] {
            e.handle(k);
        }
        assert_eq!(e.text(), "a\r\nøβ");
        for k in [Backspace, Left, Delete] {
            e.handle(k);
        }
        assert_eq!(e.text(), "aβ");
    }

    #[test]
    fn cut_paste_and_vertical_movement_preserve_tabs_and_last_line() {
        let mut e = edit("\tX\nY\n12345");
        for k in [Right, Down, Down, Text('!')] {
            e.handle(k);
        }
        assert_eq!(e.text(), "\tX\nY\n1234!5");
        for k in [Up, Up, Ctrl(b'k'), Ctrl(b'k')] {
            e.handle(k);
        }
        assert_eq!(e.text(), "1234!5");
        e.handle(Ctrl(b'u'));
        assert_eq!(e.text(), "\tX\nY\n1234!5");
    }

    #[test]
    fn search_repeats_and_wraps() {
        let mut e = edit("foo bar foo");
        for k in [Ctrl(b'w'), Text('f'), Text('o'), Text('o'), Enter] {
            e.handle(k);
        }
        assert_eq!(e.cursor, 8);
        e.handle(Ctrl(b'w'));
        e.handle(Enter);
        assert_eq!(e.cursor, 0);
        assert_eq!(e.message, "Search wrapped");
    }

    #[test]
    fn cancelled_or_failed_save_does_not_discard_changes() {
        let mut e = edit("");
        for k in [
            Text('x'),
            Ctrl(b'x'),
            Text('y'),
            Ctrl(b'c'),
            Ctrl(b'x'),
            Text('y'),
        ] {
            assert_eq!(e.handle(k), Action::Continue);
        }
        assert_eq!(
            e.handle(Enter),
            Action::Save {
                path: String::from("test.py"),
                exit: true
            }
        );
        e.message(String::from("Failed"));
        assert_eq!(e.handle(Ctrl(b'x')), Action::Continue);
        assert_eq!(e.handle(Esc), Action::Continue);
        for k in [Ctrl(b'o'), Ctrl(b'u'), Text('a')] {
            e.handle(k);
        }
        assert_eq!(
            e.handle(Enter),
            Action::Save {
                path: String::from("a"),
                exit: false
            }
        );
        e.saved(String::from("a"));
        assert_eq!(e.text(), "x");
        assert_eq!(e.handle(Ctrl(b'x')), Action::Quit);
    }

    #[test]
    fn limits_refuse_complete_edit_instead_of_partial_utf8() {
        let mut e = edit(&"x".repeat(MAX_BYTES - 1));
        e.handle(Text('β'));
        assert_eq!(e.text().len(), MAX_BYTES - 1);
        assert!(!e.dirty);
        e.handle(Text('y'));
        assert_eq!(e.text().len(), MAX_BYTES);
    }

    #[test]
    fn highlight_requested_languages_and_quoted_comment_markers() {
        for (file, line, word, comment) in [
            ("boot.conf", "mode=\"x#y\" # help", "mode", "# help"),
            ("a.c", "int x = \"//\"; // y", "int", "// y"),
            ("rc.sh", "echo '#' # z", "echo", "# z"),
            ("a.py", "return '#' # x", "return", "# x"),
            ("a.lua", "local x = '--' -- ok", "local", "-- ok"),
        ] {
            let mut e = Editor::new(String::from(file), String::from(line));
            let frame = e.render(80, 12);
            assert!(frame.contains(&format!("{KEYWORD}{word}")), "{frame:?}");
            assert!(frame.contains(STRING));
            assert!(frame.contains(&format!("{COMMENT}{comment}")));
        }
        assert_eq!(
            Syntax::detect("script", "#!/usr/bin/env python3\n"),
            Syntax::Python
        );
    }

    #[test]
    fn resize_scroll_and_untrusted_file_contents() {
        let mut e = Editor::new(
            String::from("x\x1b]title.c"),
            String::from("/* a\nb */\n\x1b[9J"),
        );
        e.handle(Down);
        let frame = e.render(20, 5);
        assert!(frame.contains(&format!("{COMMENT}b */")));
        assert!(!frame.contains("\x1b]title"));
        let next = e.render(20, 5);
        assert!(!next.contains("\x1b[2K"));
        e.handle(Down);
        assert!(!e.render(30, 7).contains("\x1b[9J"));
        e.handle(Ctrl(b'o'));
        for size in 0..=6 {
            e.render(size, size);
        }
    }

    #[test]
    fn save_guard_rejects_links_special_modes_and_metadata_changes() {
        let st = PosixStat {
            st_mode: S_IFREG | 0o755,
            st_nlink: 1,
            ..Default::default()
        };
        assert!(replaceable(&st));
        assert!(same_file(&st, &st));
        for mode in [S_IFDIR, S_IFLNK, S_IFREG | 0o4755, S_IFREG | 0o2755] {
            assert!(!replaceable(&PosixStat {
                st_mode: mode,
                ..st
            }));
        }
        assert!(!replaceable(&PosixStat { st_nlink: 2, ..st }));
        for changed in [
            PosixStat { st_uid: 1, ..st },
            PosixStat { st_ino: 3, ..st },
            PosixStat { st_dev: 1, ..st },
            PosixStat { st_mtime: 1, ..st },
            PosixStat {
                st_mode: S_IFREG | 0o700,
                ..st
            },
        ] {
            assert!(!same_file(&st, &changed));
        }
    }
}
