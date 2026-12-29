//! Keep the last column unused to avoid autowrap. Display text can never
//! supply terminal controls, including in a quoted draft or a suggested path.
use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use corgos_gfx::mail::{File, Mail, Page, Profile, BODY, COMPOSE, FIELDS};

pub(super) const MIN_COLS: usize = 48;
pub(super) const MIN_ROWS: usize = 14;
const RESET: &str = "\x1b[0m";
const BAR: &str = "\x1b[1;37;44m";
const SELECTED: &str = "\x1b[7m";
const ACCENT: &str = "\x1b[1;36m";

fn shown(c: char) -> char {
    if c == '\t' {
        ' '
    } else if c.is_control()
        || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' |
        '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    {
        '?'
    } else {
        c
    }
}

fn title(page: Page) -> &'static str {
    match page {
        Page::Login => "Sign in",
        Page::Inbox => "Inbox",
        Page::Read => "Read message",
        Page::Compose => "Compose",
        Page::Attach => "Attach file",
        Page::Save => "Save attachment",
        Page::Confirm => "Review message",
        Page::Discard => "Discard draft?",
    }
}

fn help(mail: &Mail) -> [&'static str; 2] {
    if mail.busy() {
        return ["Esc Cancel", "Waiting for the mail worker"];
    }
    match mail.page {
        Page::Login => [
            "^P Profile   Tab Next   ^U Clear   Esc Quit",
            "Enter on App password to sign in",
        ],
        Page::Inbox => [
            "Enter Read   c Compose   r Refresh   q Quit",
            "Up/Down Select   PgUp/PgDn Page   l Sign out",
        ],
        Page::Read => [
            "r Reply   c Compose   s Save file   q Back",
            "Tab Next file   PgUp/PgDn Scroll   l Sign out",
        ],
        Page::Compose => [
            "^A Attach   ^N Next file   ^R Remove   ^U Clear",
            "Tab Field   ^S Review   Esc Discard",
        ],
        Page::Attach | Page::Save => [
            "Enter Confirm path   ^U Clear   Esc Back",
            "Use a full path to a regular file",
        ],
        Page::Confirm => [
            "[y] Send   [n] Edit   Esc Back",
            "Check addresses and files. PgUp/PgDn Scroll",
        ],
        Page::Discard => ["[y] Discard   [n] Keep editing", "Esc Back"],
    }
}

fn height(text: &str, width: usize) -> usize {
    text.split('\n')
        .map(|s| s.chars().count().div_ceil(width).max(1))
        .sum()
}

fn position(text: &str, offset: usize, width: usize) -> (usize, usize) {
    let offset = text.floor_char_boundary(offset.min(text.len()));
    let before = &text[..offset];
    let line = before.rsplit_once('\n').map_or(before, |(_, tail)| tail);
    let col = line.chars().count();
    let mut row = height(before, width) - 1;
    if col > 0 && col.is_multiple_of(width) {
        if offset == text.len() || text[offset..].starts_with('\n') {
            return (row, width);
        }
        row += 1;
    }
    (row, col % width)
}

#[derive(Default)]
pub(super) struct Screen {
    rows: Vec<String>,
    width: usize,
    cursor: Option<(usize, usize)>,
}

impl Screen {
    pub fn visible(&self, page: Page) -> usize {
        let fixed = match page {
            Page::Read | Page::Inbox => 5,
            _ => 4,
        };
        self.rows.len().saturating_sub(fixed).max(1)
    }

    fn put(&mut self, row: usize, style: &str, text: &str) {
        let Some(line) = self.rows.get_mut(row) else {
            return;
        };
        line.clear();
        line.push_str(style);
        line.extend(text.chars().take(self.width).map(shown));
        if style == BAR || style == SELECTED {
            let len = text.chars().take(self.width).count();
            line.extend(core::iter::repeat_n(' ', self.width - len));
        }
    }

    fn field(&mut self, mail: &Mail, row: usize, index: usize, label: &str) {
        let active = index == mail.focus && !mail.busy();
        let mark = if active { '>' } else { ' ' };
        let mut line = format!("{mark} {label:<15} ");
        let prefix = line.len();
        let value = mail.field(index);
        let left = if active {
            let at = value.floor_char_boundary(mail.cursor.min(value.len()));
            let x = value[..at].chars().count();
            let shift = (prefix + x + 1).saturating_sub(self.width);
            self.cursor = Some((row, prefix + x - shift));
            shift
        } else {
            0
        };
        line.extend(value.chars().skip(left).take(self.width - prefix));
        self.put(row, if active { SELECTED } else { "" }, &line);
    }

    fn login(&mut self, mail: &Mail) {
        self.put(
            1,
            ACCENT,
            &format!("Profile   {}   [F2 or ^P]", mail.account.profile.name()),
        );
        for (i, label) in FIELDS.iter().enumerate() {
            self.field(mail, 2 + i, i, label);
        }
        let hint = match mail.account.profile {
            Profile::Manual => "IMAP uses TLS. SMTP uses TLS or STARTTLS.",
            Profile::Mailbox => "Use your main mailbox.org address.",
            Profile::Gmail => "Use an eligible Gmail app password.",
            Profile::ICloud => "Use an Apple app-specific password.",
        };
        self.put(9, "", hint);
        self.put(10, "", "Blank logins use the profile defaults.");
    }

    fn inbox(&mut self, mail: &Mail) {
        let height = self.visible(Page::Inbox);
        let start = mail.selected / height * height;
        let width = (self.width / 3).clamp(12, 40);
        self.put(
            1,
            ACCENT,
            &format!("  {:>10}  {:<width$}  Subject", "UID", "From"),
        );
        for (row, item) in mail.rows.iter().skip(start).take(height).enumerate() {
            let active = start + row == mail.selected;
            let mark = if active { '>' } else { ' ' };
            let from: String = item.from.chars().take(width).collect();
            let text = format!("{mark} {:>10}  {from:<width$}  {}", item.uid, item.subject);
            self.put(row + 2, if active { SELECTED } else { "" }, &text);
        }
    }

    fn file(&mut self, row: usize, files: &[File], index: usize) {
        let label = match files.get(index) {
            Some(f) => format!(
                "File {}/{}   {} bytes   {}",
                index + 1,
                files.len(),
                f.bytes,
                f.name
            ),
            None => "No attachments".into(),
        };
        self.put(row, ACCENT, &label);
    }

    // Draw only the visible portion. A long body never needs a second
    // full-size string or one heap allocation per line.
    fn wrapped(&mut self, text: &str, start: &mut usize, row: &mut usize, stop: usize) {
        for line in text.split('\n') {
            let mut chars = line.chars().peekable();
            loop {
                if *row >= stop {
                    return;
                }
                if *start > 0 {
                    *start -= 1;
                    let _ = chars.by_ref().nth(self.width - 1);
                } else {
                    self.rows[*row].extend(chars.by_ref().take(self.width).map(shown));
                    *row += 1;
                }
                if chars.peek().is_none() {
                    break;
                }
            }
        }
    }

    fn compose(&mut self, mail: &Mail) {
        self.field(mail, 1, 0, COMPOSE[0]);
        self.field(mail, 2, 1, COMPOSE[1]);
        self.file(3, &mail.draft.files, mail.part);
        self.put(4, ACCENT, COMPOSE[BODY]);
        let mut row = 5;
        let stop = self.rows.len() - 3;
        let mut skip = 0;
        if mail.focus == BODY && !mail.busy() {
            let (y, x) = position(&mail.draft.body, mail.cursor, self.width);
            skip = (y + 1).saturating_sub(stop - row);
            self.cursor = Some((row + y - skip, x));
        }
        self.wrapped(&mail.draft.body, &mut skip, &mut row, stop);
    }

    fn message(&mut self, mail: &mut Mail) {
        let (mut header, files, body, mut row) = if mail.page == Page::Read {
            self.file(1, &mail.letter.files, mail.part);
            let item = &mail.letter.row;
            (
                format!(
                    "From   {}\nDate   {}\nSubject   {}",
                    item.from, item.date, item.subject
                ),
                &mail.letter.files,
                &mail.letter.body,
                2,
            )
        } else {
            (
                format!(
                    "From   {}\nTo   {}\nSubject   {}",
                    mail.account.email, mail.draft.to, mail.draft.subject
                ),
                &mail.draft.files,
                &mail.draft.body,
                1,
            )
        };
        for (i, file) in files.iter().enumerate() {
            let mark = if mail.page == Page::Read && i == mail.part {
                '>'
            } else {
                ' '
            };
            let _ = write!(header, "\n{mark} {}   {} bytes", file.name, file.bytes);
            if mail.page == Page::Confirm {
                let _ = write!(header, "\n  {}", file.path);
            }
        }
        header.push('\n');
        let stop = self.rows.len() - 3;
        let total = height(&header, self.width) + height(body, self.width);
        mail.scroll = mail.scroll.min(total.saturating_sub(stop - row));
        let mut skip = mail.scroll;
        self.wrapped(&header, &mut skip, &mut row, stop);
        self.wrapped(body, &mut skip, &mut row, stop);
    }

    fn path(&mut self, mail: &Mail) {
        if mail.page == Page::Save {
            self.file(1, &mail.letter.files, mail.part);
        } else {
            self.put(1, ACCENT, "Choose a local file to send");
        }
        self.field(mail, 3, 0, "Path");
        let mut row = 5;
        let stop = self.rows.len() - 3;
        let mut skip = height(&mail.path, self.width).saturating_sub(stop - row);
        self.wrapped(&mail.path, &mut skip, &mut row, stop);
    }

    pub fn paint(&mut self, mail: &mut Mail, (cols, lines): (usize, usize)) -> String {
        let n = lines.clamp(1, 200);
        let width = cols.clamp(2, 512) - 1;
        let old = core::mem::replace(&mut self.rows, vec![String::new(); n]);
        let resize = old.len() != n || self.width != width;
        self.width = width;
        self.cursor = None;
        if lines < MIN_ROWS || cols < MIN_COLS {
            let prompt = if mail.page == Page::Discard && cols >= 13 {
                "Discard? y/n"
            } else {
                "Resize PawPost to 48 x 14 or larger"
            };
            self.put(0, "", prompt);
        } else {
            let who = if mail.page == Page::Login {
                ""
            } else {
                &mail.account.email
            };
            self.put(
                0,
                BAR,
                &format!(" CorgOS PawPost   {}   {who}", title(mail.page)),
            );
            match mail.page {
                Page::Login => self.login(mail),
                Page::Inbox => self.inbox(mail),
                Page::Read | Page::Confirm => self.message(mail),
                Page::Compose => self.compose(mail),
                Page::Attach | Page::Save => self.path(mail),
                Page::Discard => {
                    self.put(2, ACCENT, "Discard the unsent message and its file list?")
                }
            }
            self.put(n - 3, ACCENT, &mail.status);
            let keys = help(mail);
            self.put(n - 2, BAR, keys[0]);
            self.put(n - 1, "", keys[1]);
        }

        let mut output = String::from("\x1b[?25l");
        if resize {
            output.push_str("\x1b[2J");
        }
        for (i, row) in self.rows.iter().enumerate() {
            if resize || old[i] != *row {
                let _ = write!(output, "\x1b[{};1H\x1b[K{}{RESET}", i + 1, row);
            }
        }
        if let Some((y, x)) = self.cursor {
            let _ = write!(output, "\x1b[{};{}H\x1b[?25h", y + 1, x + 1);
        }
        output
    }
}
