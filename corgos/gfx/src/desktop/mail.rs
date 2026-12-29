//! Mail window. Layout and hit testing use the same logical-pixel rectangles.
//! The account, editors, file selection and submission policy live in Mail.
use super::{
    join_path, parent_path, DesktopAction, DesktopShell, FileEntry, ThemePalette, WindowKind,
    TITLE_BAR_H,
};
use crate::{
    blit::{Canvas, Rect},
    mail::{Action, Mail, Page, BODY, PASSWORD},
    wayland::CLIP_MIME_TEXT,
};
use alloc::{format, string::String, vec::Vec};
use corgos_abi::input::*;

mod render;
pub(super) use render::draw;
#[cfg(test)]
mod tests;

const LINE: i32 = 19;
const ROW: i32 = 45;
const FILE: i32 = 23;
const CELL: i32 = 8;

/// Only suspend Mail activations. The shell must still see button releases,
/// drags, focus changes and input for all other windows.
#[derive(Default, PartialEq, Eq)]
enum Input {
    #[default]
    Ready,
    AwaitFrame,
    Drain,
}

#[derive(Default)]
pub(super) struct Ui {
    input: Input,
    closing: bool,
    directory: String,
    entries: Vec<FileEntry>,
    first: usize,
}

#[derive(Clone, Copy)]
enum Click {
    Act(Action),
    NextFile,
    Up,
    Home,
}

fn controls(mail: &Mail) -> &'static [(&'static str, Click)] {
    use Action::*;
    use Click::*;
    if mail.busy() {
        return &[("Cancel", Act(Cancel))];
    }
    match mail.page {
        Page::Login => &[("Sign in", Act(Login)), ("Profile", Act(NextProfile))],
        Page::Inbox => &[
            ("New", Act(Compose)),
            ("Open", Act(Open)),
            ("Refresh", Act(Refresh)),
            ("Sign out", Act(SignOut)),
        ],
        Page::Read => &[
            ("Reply", Act(Reply)),
            ("Inbox", Act(Back)),
            ("Save as", Act(Save)),
            ("Next file", NextFile),
        ],
        Page::Compose => &[
            ("Review", Act(Review)),
            ("Attach", Act(Attach)),
            ("Remove", Act(Remove)),
            ("Next file", NextFile),
        ],
        Page::Attach => &[
            ("Attach", Act(SubmitPath)),
            ("Back", Act(Back)),
            ("Up", Up),
            ("Home", Home),
        ],
        Page::Save => &[
            ("Save as", Act(SubmitPath)),
            ("Back", Act(Back)),
            ("Up", Up),
            ("Home", Home),
        ],
        Page::Confirm => &[("Send", Act(Send)), ("Edit", Act(Back))],
        Page::Discard => &[("Keep editing", Act(Back)), ("Discard", Act(Discard))],
    }
}

struct Layout {
    bar: Rect,
    content: Rect,
    footer: Rect,
}

impl Layout {
    fn new(rect: Rect) -> Self {
        let x = rect.x + 12;
        let w = rect.w - 24;
        let bar = Rect::new(x, rect.y + TITLE_BAR_H + 7, w, 26);
        let footer = Rect::new(x, rect.y2() - 30, w, 24);
        let content = Rect::new(x, bar.y2() + 9, w, footer.y - bar.y2() - 15);
        Self {
            bar,
            content,
            footer,
        }
    }

    fn buttons(&self, mail: &Mail) -> impl Iterator<Item = (Rect, &'static str, Click)> {
        let mut x = self.bar.x;
        let y = self.bar.y;
        controls(mail).iter().map(move |&(label, action)| {
            let r = Rect::new(x, y, label.len() as i32 * CELL + 20, 26);
            x = r.x2() + 7;
            (r, label, action)
        })
    }

    fn panes(&self, page: Page) -> (Rect, Rect) {
        let r = self.content;
        if r.w >= 680 {
            let list = Rect::new(r.x, r.y, r.w / 3, r.h);
            (list, Rect::new(list.x2() + 12, r.y, r.w - list.w - 12, r.h))
        } else if page == Page::Read {
            (Rect::default(), r)
        } else {
            (r, Rect::default())
        }
    }

    fn field(&self, page: Page, i: usize) -> Rect {
        let mut r = self.content;
        let (label, step) = match page {
            Page::Login => {
                let w = r.w.min(610);
                r.x += (r.w - w) / 2;
                r.w = w;
                let step = (r.h / 7).min(41);
                r.y += (r.h - step * 7) / 2;
                (126, step)
            }
            Page::Compose if i == BODY => return Rect::new(r.x, r.y + 68, r.w, r.h - 98),
            Page::Compose => (72, 34),
            _ => (48, 34),
        };
        Rect::new(
            r.x + label,
            r.y + i as i32 * step,
            r.w - label,
            (step - 4).min(28),
        )
    }

    fn files(&self) -> Rect {
        let r = self.content;
        Rect::new(r.x, r.y + 60, r.w, r.h - 60)
    }

    fn attachment(&self) -> Rect {
        let r = self.content;
        Rect::new(r.x, r.y2() - 26, r.w, 26)
    }

    fn lines(&self, page: Page) -> usize {
        match page {
            Page::Inbox => (self.content.h / ROW).max(1) as usize,
            Page::Read => ((self.content.h - 30) / LINE).max(1) as usize,
            Page::Save | Page::Attach => (self.files().h / FILE).max(1) as usize,
            _ => (self.content.h / LINE).max(1) as usize,
        }
    }
}

// Byte offsets stay at UTF-8 boundaries. A trailing newline owns an empty row.
fn lines(text: &str, cols: usize) -> impl Iterator<Item = (usize, &str)> {
    let mut pos = 0;
    core::iter::from_fn(move || {
        if pos > text.len() {
            return None;
        }
        let start = pos;
        let rest = &text[pos..];
        for (col, (i, ch)) in rest.char_indices().enumerate() {
            if ch == '\n' || col == cols {
                pos += i + usize::from(ch == '\n');
                return Some((start, &rest[..i]));
            }
        }
        pos = text.len() + 1;
        Some((start, rest))
    })
}

fn columns(r: Rect) -> usize {
    ((r.w - 14) / CELL).max(1) as usize
}

fn visible_start(selected: usize, count: usize, rows: usize) -> usize {
    selected
        .saturating_sub(rows / 2)
        .min(count.saturating_sub(rows))
}

fn field_start(mail: &Mail, index: usize, r: Rect) -> usize {
    if mail.focus != index {
        return 0;
    }
    let text = mail.field(index);
    let cursor = text.floor_char_boundary(mail.cursor.min(text.len()));
    if mail.page == Page::Compose && index == BODY {
        let count = lines(text, columns(r))
            .take_while(|&(i, _)| i <= cursor)
            .count();
        count.saturating_sub(((r.h - 8) / LINE).max(1) as usize)
    } else {
        text[..cursor]
            .chars()
            .count()
            .saturating_sub(columns(r).saturating_sub(1))
    }
}

impl DesktopShell {
    fn mail_layout(&self) -> Layout {
        Layout::new(
            self.windows
                .iter()
                .find(|w| w.kind == WindowKind::Mail)
                .unwrap()
                .rect,
        )
    }

    pub(super) fn resize_mail(&mut self) {
        let layout = self.mail_layout();
        if let Some(mail) = &mut self.mail {
            render::clamp_scroll(mail, &layout);
        }
    }

    /// A completed operation has replaced Cancel with a different action.
    pub fn mail_completed(&mut self) {
        self.mail_ui.input = Input::AwaitFrame;
        self.mark_window_dirty(WindowKind::Mail);
    }

    /// The compositor can queue input while a new toolbar is being painted.
    /// Resume only after a successful commit and a fresh pass over that queue.
    pub fn mail_frame(&mut self, committed: bool) {
        if self.mail_ui.input == Input::AwaitFrame {
            if committed {
                self.mail_ui.input = Input::Drain;
            } else {
                self.mark_window_dirty(WindowKind::Mail);
            }
        }
    }

    pub fn mail_draining(&self) -> bool {
        self.mail_ui.input == Input::Drain
    }

    pub fn mail_events_drained(&mut self) {
        if self.mail_draining() {
            self.mail_ui.input = Input::Ready;
        }
    }

    pub(super) fn close_mail(&mut self) -> bool {
        if self.mail_ui.input != Input::Ready {
            return false;
        }
        if let Some(mail) = &mut self.mail {
            if !mail.closed {
                mail.close();
            }
            if !mail.closed {
                self.mail_ui.closing = mail.page == Page::Discard;
                self.mail_ui.input = Input::AwaitFrame;
                return false;
            }
        }
        self.mail = None;
        self.mail_ui = Ui::default();
        true
    }

    /// An exit request first gives an unsent draft or a running operation
    /// the same cancellation/discard guard as the window close button.
    pub fn allow_mail_exit(&mut self) -> bool {
        if self.mail.as_ref().is_some_and(|m| {
            m.busy()
                || matches!(
                    m.page,
                    Page::Attach | Page::Confirm | Page::Compose | Page::Discard
                )
        }) {
            self.focus_or_open(WindowKind::Mail);
            self.close_window(WindowKind::Mail);
            return false;
        }
        true
    }

    pub fn mail_directory(&mut self, path: String, entries: Option<Vec<FileEntry>>) {
        let Some(mail) = &mut self.mail else { return };
        if !matches!(mail.page, Page::Attach | Page::Save) || mail.busy() {
            return;
        }
        if let Some(mut entries) = entries {
            entries.retain(|e| !e.name.chars().any(char::is_control) && !e.name.contains('/'));
            entries.sort_unstable_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.name.cmp(&b.name)));
            if path != self.mail_ui.directory {
                let name = if mail.page == Page::Save {
                    mail.path.rsplit('/').next().unwrap_or("")
                } else {
                    ""
                };
                mail.path = join_path(&path, name);
                mail.focus_field(0);
            }
            self.mail_ui.directory = path;
            self.mail_ui.entries = entries;
            self.mail_ui.first = 0;
            mail.status.clear();
        } else {
            mail.status = "Cannot list this folder".into();
        }
        self.mark_window_dirty(WindowKind::Mail);
    }

    fn after_mail_input(&mut self, previous: Page, busy: bool, actions: &mut Vec<DesktopAction>) {
        let Some(mail) = &mut self.mail else { return };
        if self.mail_ui.closing && previous == Page::Discard && mail.page == Page::Inbox {
            mail.close();
        }
        if mail.closed {
            self.close_window(WindowKind::Mail);
            return;
        }
        if previous != mail.page {
            self.mail_ui = Ui::default();
            if matches!(mail.page, Page::Attach | Page::Save) {
                actions.push(DesktopAction::MailDirectory(mail.home.clone()));
            }
        }
        if (previous != mail.page && matches!(mail.page, Page::Confirm | Page::Discard))
            || busy != mail.busy()
        {
            self.mail_ui.input = Input::AwaitFrame;
        }
        self.mark_window_dirty(WindowKind::Mail);
    }

    pub(super) fn mail_key(&mut self, ev: InputEvent, actions: &mut Vec<DesktopAction>) {
        // Escape can cancel immediately. A second click on the button that
        // started the operation must wait for the new toolbar.
        if self.mail_ui.input != Input::Ready && !self.mail.as_ref().is_some_and(Mail::busy) {
            return;
        }
        let layout = self.mail_layout();
        let Some(mail) = &mut self.mail else {
            if ev.code == KEY_ESC {
                self.close_window(WindowKind::Mail);
            }
            return;
        };
        let page = mail.page;
        let ascii = ev.ascii();
        let key = match ev.code {
            KEY_KP_ENTER => KEY_ENTER,
            KEY_ESC
            | KEY_ENTER
            | KEY_BS
            | KEY_TAB
            | KEY_LEFT
            | KEY_RIGHT
            | KEY_DOWN
            | KEY_UP
            | KEY_HOME
            | KEY_END
            | KEY_DELETE
            | KEY_PGUP
            | KEY_PGDN
            | KEY_F2..=KEY_F5 => ev.code,
            _ if ev.ctrl() && ascii.eq_ignore_ascii_case(&b'v') => {
                if mail.field_count() > 0 && self.clipboard.mime == CLIP_MIME_TEXT {
                    if let Ok(text) = core::str::from_utf8(&self.clipboard.data) {
                        for ch in text.chars().take(4096) {
                            mail.type_char(ch);
                        }
                    }
                }
                self.mark_window_dirty(WindowKind::Mail);
                return;
            }
            _ if ev.ctrl() && ascii.is_ascii_alphabetic() => u16::from(ascii & 31),
            _ if ascii != 0 => u16::from(ascii),
            _ if ev.dx > 127 || matches!(ev.code, 0x80..=0xff | 0x140..=u16::MAX) => {
                let scalar = if ev.dx > 127 {
                    ev.dx as u32
                } else {
                    u32::from(ev.code)
                };
                if let Some(ch) = char::from_u32(scalar) {
                    mail.type_char(ch);
                }
                self.mark_window_dirty(WindowKind::Mail);
                return;
            }
            _ => return,
        };
        if matches!(page, Page::Attach | Page::Save) && matches!(key, KEY_PGUP | KEY_PGDN) {
            self.mail_wheel(if key == KEY_PGUP { 1 } else { -1 });
            return;
        }
        let busy = mail.busy();
        mail.key(key, layout.lines(page));
        render::clamp_scroll(mail, &layout);
        self.after_mail_input(page, busy, actions);
    }

    pub(super) fn mail_wheel(&mut self, dy: i16) {
        let layout = self.mail_layout();
        let Some(mail) = &mut self.mail else { return };
        if dy == 0 || mail.busy() || self.mail_ui.input != Input::Ready {
            return;
        }
        if matches!(mail.page, Page::Attach | Page::Save) {
            let n = layout.lines(mail.page);
            self.mail_ui.first = if dy > 0 {
                self.mail_ui.first.saturating_sub(n)
            } else {
                (self.mail_ui.first + n).min(self.mail_ui.entries.len().saturating_sub(n))
            };
        } else if matches!(mail.page, Page::Inbox | Page::Read | Page::Confirm) {
            for _ in 0..3 {
                mail.key(
                    if dy > 0 { KEY_UP } else { KEY_DOWN },
                    layout.lines(mail.page),
                );
            }
            render::clamp_scroll(mail, &layout);
        }
        self.mark_window_dirty(WindowKind::Mail);
    }

    pub(super) fn mail_click(
        &mut self,
        rect: Rect,
        x: i32,
        y: i32,
        actions: &mut Vec<DesktopAction>,
    ) {
        if self.mail_ui.input != Input::Ready {
            return;
        }
        let Some(mail) = &mut self.mail else { return };
        let page = mail.page;
        let busy = mail.busy();
        let layout = Layout::new(rect);
        if let Some((_, _, click)) = layout.buttons(mail).find(|(r, _, _)| r.contains(x, y)) {
            match click {
                Click::Act(action) => mail.act(action),
                Click::NextFile => mail.cycle_part(false),
                Click::Home => actions.push(DesktopAction::MailDirectory(mail.home.clone())),
                Click::Up => actions.push(DesktopAction::MailDirectory(parent_path(
                    &self.mail_ui.directory,
                ))),
            }
        } else if !mail.busy() {
            let (list, _) = layout.panes(page);
            if matches!(page, Page::Read | Page::Inbox) && list.contains(x, y) {
                let index = ((y - list.y) / ROW) as usize;
                let rows = layout.lines(Page::Inbox);
                let row = visible_start(mail.selected, mail.rows.len(), rows) + index;
                if index < rows && row < mail.rows.len() {
                    if page == Page::Read {
                        mail.act(Action::Back);
                    }
                    mail.selected = row;
                    mail.act(Action::Open);
                }
            } else if matches!(page, Page::Read | Page::Compose)
                && layout.attachment().contains(x, y)
            {
                mail.cycle_part(false);
            } else if matches!(page, Page::Attach | Page::Save) && layout.files().contains(x, y) {
                let index = ((y - layout.files().y) / FILE) as usize;
                if let Some(entry) = self
                    .mail_ui
                    .entries
                    .get(self.mail_ui.first + index)
                    .filter(|_| index < layout.lines(page))
                {
                    let path = join_path(&self.mail_ui.directory, &entry.name);
                    if entry.is_dir {
                        actions.push(DesktopAction::MailDirectory(path));
                    } else if page == Page::Attach {
                        mail.path = path;
                        mail.focus_field(0);
                    }
                }
            } else {
                for i in 0..mail.field_count() {
                    let field = layout.field(page, i);
                    if !field.contains(x, y) {
                        continue;
                    }
                    let first = field_start(mail, i, field);
                    let col = ((x - field.x - 5).max(0) / CELL) as usize;
                    if page == Page::Login && i == PASSWORD {
                        mail.focus_field(i);
                    } else {
                        let text = mail.field(i);
                        let (offset, row, col) = if page == Page::Compose && i == BODY {
                            let row = first + ((y - field.y - 4).max(0) / LINE) as usize;
                            let (start, line) = lines(text, columns(field))
                                .nth(row)
                                .unwrap_or((text.len(), ""));
                            (start, line, col)
                        } else {
                            (0, text, first + col)
                        };
                        let pos =
                            offset + row.char_indices().nth(col).map_or(row.len(), |(n, _)| n);
                        mail.focus_field(i);
                        mail.cursor = pos;
                    }
                    break;
                }
            }
        }
        self.after_mail_input(page, busy, actions);
    }
}
