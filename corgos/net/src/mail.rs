//! One operation per authenticated mail connection. The application owns
//! socket deadlines, account identity, password prompts and file access.
//! Only the credential-free STARTTLS prelude accepts a plain transport.

#![forbid(unsafe_code)]

use crate::http::{HttpStream, TlsHttpStream};
use alloc::{string::String, vec::Vec};
use core::fmt;
use corgos_abi::time::CivilTime;

mod compose;
mod headers;
mod imap;
mod mime;
mod smtp;
mod wire;

pub use compose::{compose, validate_draft};
pub use mime::parse_message;

pub const MAX_BODY: usize = 256 * 1024;
pub const MAX_ATTACHMENTS: usize = 8;
pub const MAX_FILES_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;
pub const MAX_SUBJECT: usize = 180;
pub const MAX_FILENAME: usize = 120;
pub const MAX_COUNT: u32 = 50;

#[derive(Clone, PartialEq, Eq)]
pub struct Attachment {
    pub name: String,
    pub data: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Summary {
    pub uid: u32,
    pub from: String,
    pub subject: String,
    pub date: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Inbox {
    pub uid_validity: u32,
    pub messages: Vec<Summary>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    pub summary: Summary,
    /// One validated address or an empty string when ambiguous.
    pub reply_to: String,
    pub body: String,
    pub attachments: Vec<Attachment>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Draft<'a> {
    pub from: &'a str,
    pub to: &'a str,
    pub subject: &'a str,
    pub body: &'a str,
    pub date: CivilTime,
    pub attachments: &'a [Attachment],
}

// Keep private content out of assertion failures and application diagnostics.
macro_rules! redacted {
    ($($t:ty),*) => {$(
        impl fmt::Debug for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($t), " (private)"))
            }
        }
    )*};
}

redacted!(Attachment, Summary, Inbox, Message, Draft<'_>);

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Io,
    Protocol,
    InvalidCredentials,
    UnsupportedAuth,
    Authentication,
    StartTls,
    InvalidRequest,
    MailboxChanged,
    NotFound,
    Rejected,
    TooLarge,
    BadMime,
    Encoding,
    InvalidAddress,
    InvalidDraft,
    UnsafeName,
    DeliveryUnknown,
}

impl Error {
    /// Static diagnostics only. Do not expose server lines or credentials.
    pub fn message(self) -> &'static str {
        match self {
            Self::Io => "Mail connection closed, timed out or failed",
            Self::Protocol => "Unexpected mail server response",
            Self::InvalidCredentials => "Expected 1-256 printable ASCII bytes per credential",
            Self::UnsupportedAuth => "Server does not offer a supported sign-in method",
            Self::Authentication => "Mail authentication failed",
            Self::StartTls => "SMTP STARTTLS unavailable or refused",
            Self::InvalidRequest => "Invalid message ID or inbox count",
            Self::MailboxChanged => "Mailbox identity changed. Refresh the inbox",
            Self::NotFound => "Message no longer available",
            Self::Rejected => "Server rejected the mail request",
            Self::TooLarge => "Message, attachment or server response exceeds the limit",
            Self::BadMime => "Malformed message or attachment",
            Self::Encoding => "Unsupported or malformed transfer encoding",
            Self::InvalidAddress => "Expected one sender and one recipient address",
            Self::InvalidDraft => "Invalid subject, body or date",
            Self::UnsafeName => "Unsafe attachment name",
            Self::DeliveryUnknown => "Delivery unknown. Check the mailbox before resending",
        }
    }
}

/// Conservative envelope subset. Never interpret display names as commands.
pub fn mailbox(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && address.len() <= 254
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        && domain.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// A suggested basename only. The user chooses a directory and the OS
/// must independently enforce exclusive creation and no symlink traversal.
pub fn safe_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_FILENAME
        && !name.starts_with(['.', '-'])
        && !name.ends_with('.')
        && name.trim() == name
        && !name.contains(['/', '\\', ':'])
        && !name.chars().any(headers::hidden)
}

/// List the newest 1..=50 messages without changing flags. Pass the
/// returned UIDVALIDITY together with the UID to [imap_read].
pub fn imap_list<S: HttpStream>(
    verified: TlsHttpStream<S>,
    user: &str,
    password: &str,
    count: u32,
) -> Result<Inbox> {
    imap::list(verified, user, password, count)
}

pub fn imap_read<S: HttpStream>(
    verified: TlsHttpStream<S>,
    user: &str,
    password: &str,
    uid_validity: u32,
    uid: u32,
) -> Result<Message> {
    imap::read(verified, user, password, uid_validity, uid)
}

/// The caller must upgrade the returned socket with
/// [TlsHttpStream::connect_strict] before passing it to [smtp_send].
pub fn smtp_starttls<S: HttpStream>(raw: S) -> Result<S> {
    smtp::starttls(raw)
}

/// Set upgraded only after smtp_starttls and the TLS handshake. Both
/// transports negotiate capabilities inside TLS before authentication.
pub fn smtp_send<S: HttpStream>(
    verified: TlsHttpStream<S>,
    upgraded: bool,
    user: &str,
    password: &str,
    draft: &Draft<'_>,
) -> Result<()> {
    smtp::send(verified, upgraded, user, password, draft)
}
