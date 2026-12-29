//! An operation owns one connection. Never pass sign-in data to plaintext
//! code. The STARTTLS prelude only advertises capabilities and upgrades.
use super::{files, Result};
use crate::net_client::{unix_seconds, Connector, TlsStream};
use alloc::vec::Vec;
use corgos_abi::time::CivilTime;
use corgos_gfx::mail::{Account, Letter, Mail, Reply, Request, Row};
use corgos_net::mail::{self as wire, Error, MAX_FILES_BYTES};
use libcorgo::sys;

fn endpoint(value: &str, default: u16) -> Result<(&str, u16)> {
    let (host, port) = match value.split_once(':') {
        Some((host, text)) => (host, text.parse::<u16>().map_err(|_| "Invalid mail port")?),
        None => (value, default),
    };
    if port == 0
        || host.len() > 253
        || host.split('.').any(|part| {
            part.is_empty()
                || part.len() > 63
                || part.starts_with('-')
                || part.ends_with('-')
                || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("Enter a mail host and a valid port");
    }
    Ok((host, port))
}

fn connect((host, port): (&str, u16), upgrade: bool) -> Result<TlsStream> {
    let now = unix_seconds().map_err(|_| "Set the system clock before signing in")?;
    let store = crate::load_system_trust_store();
    let tcp = Connector
        .connect_until(host, port, sys::clock_ns() / 1_000_000 + 20_000)
        .map_err(|_| "Mail server lookup or connection failed")?;
    let stream = if upgrade {
        wire::smtp_starttls(tcp).map_err(Error::message)?
    } else {
        tcp
    };
    TlsStream::connect_strict(stream, host, now, &store)
        .map_err(|_| "Mail TLS handshake or certificate verification failed")
}

fn check(account: &Account) -> Result<bool> {
    if !wire::mailbox(&account.email) {
        return Err("Enter one valid email address");
    }
    if ![account.imap_user(), account.smtp_user(), account.password()]
        .iter()
        .all(|s| (1..=256).contains(&s.len()) && s.bytes().all(|c| (32..=126).contains(&c)))
    {
        return Err(Error::InvalidCredentials.message());
    }
    let upgrade = if account.security.eq_ignore_ascii_case("STARTTLS") {
        true
    } else if account.security.eq_ignore_ascii_case("TLS") {
        false
    } else {
        return Err("Use TLS or STARTTLS for SMTP");
    };
    endpoint(&account.imap, 993)?;
    endpoint(&account.smtp, if upgrade { 587 } else { 465 })?;
    Ok(upgrade)
}

fn row(s: wire::Summary) -> Row {
    Row {
        uid: s.uid,
        from: s.from,
        subject: s.subject,
        date: s.date,
    }
}

fn read(mail: &Mail, uid: u32) -> Result<wire::Message> {
    let account = &mail.account;
    let stream = connect(endpoint(&account.imap, 993)?, false)?;
    wire::imap_read(
        stream,
        account.imap_user(),
        account.password(),
        mail.validity,
        uid,
    )
    .map_err(Error::message)
}

fn send(mail: &Mail, upgrade: bool) -> Result<Reply> {
    let account = &mail.account;
    let mut attachments = Vec::new();
    let mut remaining = MAX_FILES_BYTES;
    for file in &mail.draft.files {
        let part = files::read(&file.path, remaining)?;
        files::verify(&part, file)?;
        remaining -= part.data.len();
        attachments.push(part);
    }
    let draft = wire::Draft {
        from: &account.email,
        to: &mail.draft.to,
        subject: &mail.draft.subject,
        body: &mail.draft.body,
        date: CivilTime::from_unix(libposix::clock_snapshot().unix_sec, 0),
        attachments: &attachments,
    };
    wire::validate_draft(&draft).map_err(Error::message)?;
    let stream = connect(
        endpoint(&account.smtp, if upgrade { 587 } else { 465 })?,
        upgrade,
    )?;
    wire::smtp_send(
        stream,
        upgrade,
        account.smtp_user(),
        account.password(),
        &draft,
    )
    .map_err(Error::message)?;
    Ok(Reply::Sent)
}

pub(super) fn perform(
    mail: &Mail,
    request: Request,
    stage: Option<&files::Stage>,
) -> Result<Reply> {
    let account = &mail.account;
    let upgrade = check(account)?;
    match request {
        Request::List => {
            let stream = connect(endpoint(&account.imap, 993)?, false)?;
            let inbox = wire::imap_list(
                stream,
                account.imap_user(),
                account.password(),
                wire::MAX_COUNT,
            )
            .map_err(Error::message)?;
            Ok(Reply::List(
                inbox.uid_validity,
                inbox.messages.into_iter().map(row).collect(),
            ))
        }
        Request::Open => {
            let uid = mail.rows.get(mail.selected).ok_or("Select a message")?.uid;
            let message = read(mail, uid)?;
            Ok(Reply::Open(Letter {
                row: row(message.summary),
                body: message.body,
                reply_to: message.reply_to,
                files: message
                    .attachments
                    .iter()
                    .map(|part| files::describe(part, ""))
                    .collect(),
            }))
        }
        Request::Save => {
            let info = mail.letter.files.get(mail.part).ok_or("Select a file")?;
            let message = read(mail, mail.letter.row.uid)?;
            let file = message
                .attachments
                .get(mail.part)
                .ok_or("File no longer available")?;
            files::verify(file, info)?;
            stage
                .ok_or("Missing download destination")?
                .write(&file.data)?;
            Ok(Reply::Saved)
        }
        Request::Attach => {
            let used: usize = mail.draft.files.iter().map(|f| f.bytes).sum();
            let part = files::read(&mail.path, MAX_FILES_BYTES.saturating_sub(used))?;
            if mail.draft.files.iter().any(|file| file.name == part.name) {
                return Err("An attachment with this filename already exists");
            }
            Ok(Reply::Attached(files::describe(&part, &mail.path)))
        }
        Request::Send => send(mail, upgrade),
    }
}
