//! Interaction shared by the desktop and terminal. Both frontends send
//! the same keys and actions. Only the runtime can complete an operation.

use alloc::{format, string::String, vec::Vec};
use corgos_abi::input::*;

mod keys;
#[cfg(test)]
mod tests;

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    #[default]
    Login,
    Inbox,
    Read,
    Compose,
    Attach,
    Save,
    Confirm,
    Discard,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Back,
    NextProfile,
    Login,
    Open,
    Refresh,
    Compose,
    Reply,
    Save,
    Attach,
    Remove,
    Review,
    Send,
    SubmitPath,
    Discard,
    Cancel,
    SignOut,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Request {
    List,
    Open,
    Attach,
    Save,
    Send,
}

impl Request {
    pub fn label(self) -> &'static str {
        match self {
            Self::List => "Checking inbox",
            Self::Open => "Opening message",
            Self::Attach => "Checking file",
            Self::Save => "Downloading file",
            Self::Send => "Submitting message",
        }
    }
}

pub const FIELDS: [&str; 7] = [
    "Email",
    "IMAP host:port",
    "SMTP host:port",
    "SMTP security",
    "IMAP login",
    "SMTP login",
    "App password",
];
pub const COMPOSE: [&str; 3] = ["To", "Subject", "Message"];
pub const PASSWORD: usize = FIELDS.len() - 1;
pub const BODY: usize = 2;
const SUBJECT_BYTES: usize = 180;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Profile {
    #[default]
    Manual,
    Mailbox,
    Gmail,
    ICloud,
}

impl Profile {
    pub fn name(self) -> &'static str {
        match self {
            Self::Manual => "Manual",
            Self::Mailbox => "mailbox.org",
            Self::Gmail => "Gmail",
            Self::ICloud => "iCloud",
        }
    }
}

#[derive(Default)]
pub struct Account {
    pub profile: Profile,
    pub email: String,
    pub imap: String,
    pub smtp: String,
    pub security: String,
    pub incoming: String,
    pub outgoing: String,
    // Keep the password out of render data and avoid reallocating on edit.
    secret: Vec<u8>,
}

impl Account {
    pub fn password(&self) -> &str {
        core::str::from_utf8(&self.secret).unwrap_or("")
    }

    pub fn imap_user(&self) -> &str {
        if !self.incoming.is_empty() {
            &self.incoming
        } else if self.profile == Profile::ICloud {
            self.email
                .split_once('@')
                .map_or(&self.email, |(name, _)| name)
        } else {
            &self.email
        }
    }

    pub fn smtp_user(&self) -> &str {
        if self.outgoing.is_empty() {
            &self.email
        } else {
            &self.outgoing
        }
    }

    fn forget(&mut self) {
        self.secret.fill(0);
        core::hint::black_box(&self.secret);
        self.secret.clear();
    }

    fn next_profile(&mut self) {
        use Profile::*;
        let (profile, imap, smtp, security) = match self.profile {
            Manual => (
                Mailbox,
                "imap.mailbox.org:993",
                "smtp.mailbox.org:465",
                "TLS",
            ),
            Mailbox => (Gmail, "imap.gmail.com:993", "smtp.gmail.com:465", "TLS"),
            Gmail => (
                ICloud,
                "imap.mail.me.com:993",
                "smtp.mail.me.com:587",
                "STARTTLS",
            ),
            ICloud => (Manual, "", "", "TLS"),
        };
        self.forget();
        self.profile = profile;
        self.imap = imap.into();
        self.smtp = smtp.into();
        self.security = security.into();
        self.incoming.clear();
        self.outgoing.clear();
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        self.forget();
    }
}

#[derive(Default)]
pub struct Row {
    pub uid: u32,
    pub from: String,
    pub subject: String,
    pub date: String,
}

/// Only metadata crosses the display boundary. Recheck content against
/// the digest before sending or saving. Incoming paths are always empty.
#[derive(Default)]
pub struct File {
    pub name: String,
    pub bytes: usize,
    pub digest: String,
    pub path: String,
}

#[derive(Default)]
pub struct Letter {
    pub row: Row,
    pub reply_to: String,
    pub body: String,
    pub files: Vec<File>,
}

#[derive(Default)]
pub struct Draft {
    pub to: String,
    pub subject: String,
    pub body: String,
    pub files: Vec<File>,
}

pub enum Reply {
    List(u32, Vec<Row>),
    Open(Letter),
    Attached(File),
    Saved,
    Sent,
}

#[derive(Default)]
pub struct Mail {
    pub page: Page,
    pub account: Account,
    pub rows: Vec<Row>,
    pub validity: u32,
    pub selected: usize,
    pub letter: Letter,
    pub part: usize,
    pub draft: Draft,
    pub path: String,
    pub home: String,
    pub focus: usize,
    /// UTF-8 byte offset in the active field.
    pub cursor: usize,
    pub scroll: usize,
    pub status: String,
    pub closed: bool,
    next: u64,
    pending: Option<(u64, Request)>,
}

impl Mail {
    pub fn new(home: &str) -> Self {
        let mut mail = Self {
            home: home.into(),
            ..Self::default()
        };
        mail.account.security = "TLS".into();
        mail
    }

    pub fn pending(&self) -> Option<(u64, Request)> {
        self.pending
    }

    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    fn start(&mut self, request: Request) {
        self.next = self.next.wrapping_add(1);
        self.pending = Some((self.next, request));
        self.status = format!("{}...", request.label());
    }

    fn show(&mut self, page: Page) {
        self.page = page;
        self.scroll = 0;
        self.focus_field(0);
    }

    fn inbox(&mut self) {
        self.letter = Letter::default();
        self.draft = Draft::default();
        self.part = 0;
        self.show(Page::Inbox);
    }

    pub fn complete(&mut self, id: u64, result: Result<Reply, String>) {
        if !matches!(self.pending, Some((n,_)) if n == id) {
            return;
        }
        self.pending = None;
        self.status.clear();
        match result {
            Err(reason) => {
                self.status = reason;
                if self.page == Page::Login {
                    self.account.forget();
                    self.focus_field(PASSWORD);
                }
                if self.page == Page::Confirm {
                    self.show(Page::Compose);
                }
            }
            Ok(Reply::List(validity, rows)) => {
                let index = self
                    .rows
                    .get(self.selected)
                    .filter(|_| self.validity == validity)
                    .and_then(|r| rows.iter().position(|other| r.uid == other.uid));
                self.selected = index.unwrap_or(0);
                self.validity = validity;
                self.rows = rows;
                self.inbox();
                self.status = if self.rows.is_empty() {
                    "Inbox is empty".into()
                } else {
                    format!("{} recent messages", self.rows.len())
                };
            }
            Ok(Reply::Open(letter)) => {
                self.letter = letter;
                self.part = 0;
                self.show(Page::Read);
            }
            Ok(Reply::Attached(file)) => {
                self.draft.files.push(file);
                self.part = self.draft.files.len() - 1;
                self.show(Page::Compose);
                self.focus_field(BODY);
                self.status = "File attached".into();
            }
            Ok(Reply::Saved) => {
                self.show(Page::Read);
                self.status = format!("Saved {}", self.path);
            }
            Ok(Reply::Sent) => {
                self.inbox();
                self.status = "Message accepted for delivery".into();
            }
        }
    }

    fn compose(&mut self, reply: bool) {
        self.draft = Draft::default();
        self.part = 0;
        self.show(Page::Compose);
        if reply {
            self.draft.to = self.letter.reply_to.clone();
            let subject = &self.letter.row.subject;
            self.draft.subject = if subject
                .get(..3)
                .is_some_and(|s| s.eq_ignore_ascii_case("re:"))
            {
                subject.clone()
            } else {
                format!("Re: {subject}")
            };
            let shortened = self.draft.subject.len() > SUBJECT_BYTES;
            if shortened {
                let end = self.draft.subject.floor_char_boundary(SUBJECT_BYTES);
                self.draft.subject.truncate(end);
            }
            let mut quoted = String::from("\n\n");
            for line in self.letter.body.lines() {
                if quoted.len() + line.len() + 3 > 192 * 1024 {
                    break;
                }
                quoted.push_str("> ");
                quoted.push_str(line);
                quoted.push('\n');
            }
            self.draft.body = quoted;
            if self.draft.to.is_empty() {
                self.status = "Enter a single reply address".into();
            } else {
                self.focus_field(BODY);
                self.cursor = 0;
                self.status = "Check the reply address before sending".into();
            }
            if shortened {
                self.status.insert_str(0, "Subject shortened. ");
            }
        }
    }

    /// Used by the window close button too. A pending submission can
    /// have reached the server even if its confirmation has not arrived.
    pub fn close(&mut self) {
        if self.busy() {
            self.act(Action::Cancel);
        } else if matches!(
            self.page,
            Page::Compose | Page::Confirm | Page::Attach | Page::Discard
        ) {
            self.show(Page::Discard);
        } else {
            self.reset(true);
        }
    }

    fn reset(&mut self, closed: bool) {
        let next = self.next;
        let home = core::mem::take(&mut self.home);
        *self = Self::new(&home);
        self.next = next;
        self.closed = closed;
    }

    pub fn act(&mut self, action: Action) {
        use Action::*;
        if self.closed {
            return;
        }
        if let Some((_, request)) = self.pending {
            if matches!(action, Cancel | Back) {
                self.pending = None;
                self.status = if request == Request::Send {
                    self.show(Page::Compose);
                    "Delivery unknown. Check before resending".into()
                } else {
                    "Cancelled".into()
                };
                if self.page == Page::Login {
                    self.account.forget();
                    self.focus_field(PASSWORD);
                }
            }
            return;
        }
        self.status.clear();
        match (self.page, action) {
            (Page::Login, NextProfile) => {
                self.account.next_profile();
                self.focus_field(0);
            }
            (Page::Login, Login) | (Page::Inbox, Refresh) => self.start(Request::List),
            (Page::Inbox, Open) if self.selected < self.rows.len() => self.start(Request::Open),
            (Page::Inbox | Page::Read, Compose) => self.compose(false),
            (Page::Read, Reply) => self.compose(true),
            (Page::Read, Save) => {
                if let Some(part) = self.letter.files.get(self.part) {
                    self.path = format!("{}/{}", self.home.trim_end_matches('/'), part.name);
                    self.show(Page::Save);
                } else {
                    self.status = "No file selected".into();
                }
            }
            (Page::Compose, Attach) if self.draft.files.len() < 8 => {
                self.path = format!("{}/", self.home.trim_end_matches('/'));
                self.show(Page::Attach);
            }
            (Page::Compose, Attach) => self.status = "Maximum of eight attachments".into(),
            (Page::Compose, Remove) if self.part < self.draft.files.len() => {
                self.draft.files.remove(self.part);
                self.part = self.part.min(self.draft.files.len().saturating_sub(1));
            }
            (Page::Attach, SubmitPath) => self.start(Request::Attach),
            (Page::Save, SubmitPath) => self.start(Request::Save),
            (Page::Compose, Review) if !self.draft.to.trim().is_empty() => self.show(Page::Confirm),
            (Page::Compose, Review) => self.status = "Enter a recipient".into(),
            (Page::Confirm, Send) => self.start(Request::Send),
            (Page::Discard, Discard) | (Page::Read, Back) => self.inbox(),
            (Page::Confirm | Page::Attach | Page::Discard, Back) => {
                self.show(Page::Compose);
                self.focus_field(BODY);
            }
            (Page::Compose, Back) => self.show(Page::Discard),
            (Page::Save, Back) => self.show(Page::Read),
            (Page::Inbox | Page::Read, SignOut) => self.reset(false),
            (Page::Login | Page::Inbox, Back) => self.close(),
            _ => (),
        }
    }
}
