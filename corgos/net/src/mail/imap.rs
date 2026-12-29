use super::{
    headers::Headers,
    parse_message,
    wire::{credentials, plain, Secret, Wire},
    Error, Inbox, Message, Result, Summary, MAX_COUNT, MAX_MESSAGE,
};
use crate::http::HttpStream;
use alloc::{format, vec::Vec};

#[derive(Default)]
struct Capabilities {
    disabled: bool,
    plain: bool,
}

impl Capabilities {
    fn update(&mut self, line: &str) {
        for field in line.split_ascii_whitespace() {
            self.disabled |= field.eq_ignore_ascii_case("LOGINDISABLED");
            self.plain |= field.eq_ignore_ascii_case("AUTH=PLAIN");
        }
    }
}

fn number(s: &str) -> Result<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Protocol);
    }
    s.parse().map_err(|_| Error::Protocol)
}

// Tagged denial, untagged BYE and a syntactically invalid response all end
// the transaction. No challenge or error text can escape the wire layer.
fn done(line: &str, tag: &str) -> Result<bool> {
    let mut tokens = line.split_ascii_whitespace();
    let got = tokens.next().ok_or(Error::Protocol)?;
    let status = tokens.next().ok_or(Error::Protocol)?;
    if got == "*" {
        if status.eq_ignore_ascii_case("BYE") {
            return Err(Error::Io);
        }
        return Ok(false);
    }
    if got != tag {
        return Err(Error::Protocol);
    }
    if status.eq_ignore_ascii_case("OK") {
        return Ok(true);
    }
    if status.eq_ignore_ascii_case("NO") || status.eq_ignore_ascii_case("BAD") {
        return Err(Error::Rejected);
    }
    Err(Error::Protocol)
}

fn control(
    wire: &mut Wire<impl HttpStream>,
    tag: &str,
    mut observe: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    for _ in 0..256 {
        let line = wire.line()?;
        let finished = done(&line, tag)?;
        if line.ends_with('}') {
            return Err(Error::Protocol);
        }
        observe(&line)?;
        if finished {
            return Ok(());
        }
    }
    Err(Error::TooLarge)
}

fn login(wire: &mut Wire<impl HttpStream>, user: &str, pass: &str) -> Result<()> {
    credentials(user, pass)?;
    let greeting = wire.line()?;
    let mut parts = greeting.split_ascii_whitespace();
    if parts.next() != Some("*") || !parts.next().is_some_and(|s| s.eq_ignore_ascii_case("OK")) {
        return Err(Error::Rejected);
    }
    let mut caps = Capabilities::default();
    if let Some((code, _)) = greeting.split_once(']').filter(|(s, _)| {
        s.split_ascii_whitespace()
            .nth(2)
            .is_some_and(|t| t.eq_ignore_ascii_case("[CAPABILITY"))
    }) {
        caps.update(code);
    } else {
        wire.send(b"A0 CAPABILITY\r\n")?;
        let mut received = false;
        control(wire, "A0", |line| {
            if line
                .split_ascii_whitespace()
                .nth(1)
                .is_some_and(|t| t.eq_ignore_ascii_case("CAPABILITY"))
            {
                caps.update(line);
                received = true;
            }
            Ok(())
        })?;
        if !received {
            return Err(Error::Protocol);
        }
    }
    if caps.disabled {
        if !caps.plain {
            return Err(Error::UnsupportedAuth);
        }
        wire.send(b"A1 AUTHENTICATE PLAIN\r\n")?;
        let challenge = wire.line()?;
        if challenge != "+" && !challenge.starts_with("+ ") {
            return Err(Error::Authentication);
        }
        wire.send(&plain(user, pass).0)?;
        wire.send(b"\r\n")?;
    } else {
        let mut command = Secret(Vec::with_capacity(24 + 2 * (user.len() + pass.len())));
        command.0.extend_from_slice(b"A1 LOGIN");
        for value in [user, pass] {
            command.0.extend_from_slice(b" \"");
            for b in value.bytes() {
                if matches!(b, b'"' | b'\\') {
                    command.0.push(b'\\');
                }
                command.0.push(b);
            }
            command.0.push(b'"');
        }
        command.0.extend_from_slice(b"\r\n");
        wire.send(&command.0)?;
    }
    control(wire, "A1", |_| Ok(())).map_err(|e| match e {
        Error::Rejected => Error::Authentication,
        other => other,
    })
}

fn validity(line: &str) -> Result<Option<u32>> {
    let mut parts = line.split_ascii_whitespace().skip(1);
    if !parts.next().is_some_and(|s| s.eq_ignore_ascii_case("OK")) {
        return Ok(None);
    }
    match parts.next() {
        Some(t) if t.eq_ignore_ascii_case("[UIDNOTSTICKY]") => Err(Error::MailboxChanged),
        Some(t) if t.eq_ignore_ascii_case("[UIDVALIDITY") => {
            let token = parts
                .next()
                .and_then(|s| s.strip_suffix(']'))
                .ok_or(Error::Protocol)?;
            let value = number(token)?;
            if value == 0 {
                return Err(Error::Protocol);
            }
            Ok(Some(value))
        }
        _ => Ok(None),
    }
}

fn select(wire: &mut Wire<impl HttpStream>, user: &str, pass: &str) -> Result<(u32, u32)> {
    login(wire, user, pass)?;
    wire.send(b"A2 EXAMINE INBOX\r\n")?;
    let mut exists = None;
    let mut id = None;
    control(wire, "A2", |line| {
        if let Some(value) = validity(line)? {
            if id.replace(value).is_some_and(|old| old != value) {
                return Err(Error::MailboxChanged);
            }
        }
        if let Some(rest) = line.strip_prefix("* ") {
            if let Some((n, field)) = rest.split_once(' ') {
                if field.eq_ignore_ascii_case("EXISTS") {
                    exists = Some(number(n)?);
                }
            }
        }
        Ok(())
    })?;
    Ok((
        id.ok_or(Error::MailboxChanged)?,
        exists.ok_or(Error::Protocol)?,
    ))
}

#[derive(Default)]
struct Attributes {
    uid: Option<u32>,
    size: Option<u32>,
}

impl Attributes {
    // Read scalar attributes only at the FETCH list level. A flag named
    // UID and text within the literal do not identify the message.
    fn parse(&mut self, input: &str) -> Result<()> {
        let mut fields = input.split_ascii_whitespace();
        while let Some(key) = fields.next() {
            let value = fields.next().ok_or(Error::Protocol)?;
            if key.eq_ignore_ascii_case("FLAGS") || key.eq_ignore_ascii_case("MODSEQ") {
                if !value.starts_with('(') {
                    return Err(Error::Protocol);
                }
                let mut item = value;
                while !item.ends_with(')') {
                    item = fields.next().ok_or(Error::Protocol)?;
                }
            } else {
                let slot = if key.eq_ignore_ascii_case("UID") {
                    &mut self.uid
                } else if key.eq_ignore_ascii_case("RFC822.SIZE") {
                    &mut self.size
                } else {
                    return Err(Error::Protocol);
                };
                if slot.replace(number(value)?).is_some() {
                    return Err(Error::Protocol);
                }
            }
        }
        Ok(())
    }
}

fn header_section(section: &str) -> bool {
    let Some(fields) = section
        .strip_prefix("BODY[HEADER.FIELDS (")
        .and_then(|s| s.strip_suffix(")]"))
    else {
        return false;
    };
    let mut seen = 0;
    for item in fields.split_ascii_whitespace() {
        let name = item
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(item);
        let bit = match name {
            "FROM" => 1,
            "SUBJECT" => 2,
            "DATE" => 4,
            _ => return false,
        };
        if seen & bit != 0 {
            return false;
        }
        seen |= bit;
    }
    seen == 7
}

fn literal(
    wire: &mut Wire<impl HttpStream>,
    line: &str,
    wanted: Option<u32>,
) -> Result<(u32, Vec<u8>)> {
    let (head, count) = line
        .strip_suffix('}')
        .and_then(|s| s.rsplit_once('{'))
        .ok_or(Error::Protocol)?;
    let len = number(count)? as usize;
    if wanted.is_some() && len > MAX_MESSAGE {
        return Err(Error::TooLarge);
    }
    let mut parts = head.splitn(4, ' ');
    if parts.next() != Some("*")
        || number(parts.next().ok_or(Error::Protocol)?)? == 0
        || !parts
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("FETCH"))
    {
        return Err(Error::Protocol);
    }
    let attrs = parts
        .next()
        .and_then(|s| s.strip_prefix('('))
        .ok_or(Error::Protocol)?
        .to_ascii_uppercase();
    let start = attrs.find("BODY[").ok_or(Error::Protocol)?;
    let section = attrs[start..].trim_end();
    if wanted.is_some() {
        if !matches!(section, "BODY[]<0>" | "BODY[]") {
            return Err(Error::Protocol);
        }
    } else if !header_section(section) {
        return Err(Error::Protocol);
    }
    let mut meta = Attributes::default();
    meta.parse(&attrs[..start])?;
    // Drain oversized summary headers within the response budget. Their
    // trailing attributes, including UID, still need to be validated.
    let bytes = wire.literal(len, wanted.is_some() || len <= 64 * 1024)?;
    let tail = wire.line()?;
    meta.parse(tail.strip_suffix(')').ok_or(Error::Protocol)?)?;
    let uid = meta.uid.filter(|&n| n != 0).ok_or(Error::Protocol)?;
    if let Some(id) = wanted {
        let size = meta.size.ok_or(Error::Protocol)? as usize;
        if size > MAX_MESSAGE {
            return Err(Error::TooLarge);
        }
        if id != uid || size != len {
            return Err(Error::Protocol);
        }
    }
    Ok((uid, bytes))
}

fn fetch(
    wire: &mut Wire<impl HttpStream>,
    validity_id: u32,
    wanted: Option<u32>,
    count: u32,
) -> Result<Vec<(u32, Vec<u8>)>> {
    let mut messages = Vec::new();
    for _ in 0..512 {
        let line = wire.line()?;
        if validity(&line)?.is_some_and(|id| id != validity_id) {
            return Err(Error::MailboxChanged);
        }
        if done(&line, "A3")? {
            let _ = wire.send(b"A4 LOGOUT\r\n");
            return Ok(messages);
        }
        if line.ends_with('}') {
            if messages.len() >= count as usize {
                return Err(Error::Protocol);
            }
            let (uid, bytes) = literal(wire, &line, wanted)?;
            if messages.iter().any(|(id, _)| *id == uid) {
                return Err(Error::Protocol);
            }
            messages.push((uid, bytes));
        }
    }
    Err(Error::TooLarge)
}

pub(super) fn list(stream: impl HttpStream, user: &str, pass: &str, count: u32) -> Result<Inbox> {
    if !(1..=MAX_COUNT).contains(&count) {
        return Err(Error::InvalidRequest);
    }
    let mut wire = Wire::new(stream, 4 * 1024 * 1024);
    let (uid_validity, total) = select(&mut wire, user, pass)?;
    let mut messages = Vec::new();
    if total == 0 {
        let _ = wire.send(b"A4 LOGOUT\r\n");
    } else {
        let start = total.saturating_sub(count) + 1;
        wire.send(
            format!(
                "A3 FETCH {start}:{total} (UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])\r\n"
            )
            .as_bytes(),
        )?;
        for (uid, bytes) in fetch(&mut wire, uid_validity, None, count.min(total))? {
            messages.push(match Headers::split(&bytes) {
                Ok((headers, _)) => headers.summary(uid),
                Err(Error::BadMime | Error::TooLarge) => Summary {
                    uid,
                    from: Default::default(),
                    subject: "[Unreadable headers]".into(),
                    date: Default::default(),
                },
                Err(e) => return Err(e),
            });
        }
        messages.sort_unstable_by_key(|s| core::cmp::Reverse(s.uid));
    }
    Ok(Inbox {
        uid_validity,
        messages,
    })
}

pub(super) fn read(
    stream: impl HttpStream,
    user: &str,
    pass: &str,
    uid_validity: u32,
    uid: u32,
) -> Result<Message> {
    if uid_validity == 0 || uid == 0 {
        return Err(Error::InvalidRequest);
    }
    let mut wire = Wire::new(stream, MAX_MESSAGE + 2 * 1024 * 1024);
    let (selected, _) = select(&mut wire, user, pass)?;
    if selected != uid_validity {
        return Err(Error::MailboxChanged);
    }
    wire.send(
        format!(
            "A3 UID FETCH {uid} (UID RFC822.SIZE BODY.PEEK[]<0.{}>)\r\n",
            MAX_MESSAGE + 1
        )
        .as_bytes(),
    )?;
    let (_, bytes) = fetch(&mut wire, selected, Some(uid), 1)?
        .pop()
        .ok_or(Error::NotFound)?;
    parse_message(uid, &bytes)
}
