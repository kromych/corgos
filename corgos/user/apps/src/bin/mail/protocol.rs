//! Bounded IMAP4rev1 and SMTP exchanges on an already authenticated TLS transport.
//! Protocol errors are local constants. Never echo server challenges or credentials.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_net::http::HttpStream;
use corgos_net::pki::encode_base64;

pub type Result<T> = core::result::Result<T, &'static str>;
pub const MAX_MESSAGE: usize = 256 * 1024;
const IO: &str = "connection closed, timed out or failed";
const BAD: &str = "unexpected server response";
const AUTH: &str = "authentication failed";
const LARGE: &str = "response exceeds the mail size limit";

struct Secret(Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&self.0);
    }
}

pub struct Session<S> {
    stream: S,
    buffer: [u8; 4096],
    pos: usize,
    end: usize,
    budget: usize,
}

impl<S: HttpStream> Session<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            buffer: [0; 4096],
            pos: 0,
            end: 0,
            budget: 2 * 1024 * 1024,
        }
    }

    fn send(&mut self, bytes: &[u8]) -> Result<()> {
        self.stream.write_all(bytes).map_err(|_| IO)
    }

    fn byte(&mut self) -> Result<u8> {
        if self.pos == self.end {
            self.end = self.stream.read(&mut self.buffer).map_err(|_| IO)?;
            if self.end == 0 {
                return Err(IO);
            }
            self.budget = self.budget.checked_sub(self.end).ok_or(LARGE)?;
            self.pos = 0;
        }
        let b = self.buffer[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn line(&mut self) -> Result<String> {
        let mut bytes = Vec::new();
        while bytes.len() < 8192 {
            match self.byte()? {
                b'\r' if self.byte()? == b'\n' => return String::from_utf8(bytes).map_err(|_| BAD),
                b @ (b' '..=b'~' | b'\t' | 128..=255) => bytes.push(b),
                _ => return Err(BAD),
            }
        }
        Err(LARGE)
    }

    // SMTP multiline replies have one code throughout, '-' except on the final line.
    fn reply(&mut self, codes: &[&str]) -> Result<bool> {
        let mut code = None;
        let mut plain = false;
        for _ in 0..64 {
            let line = self.line()?;
            let prefix = line.get(..3).ok_or(BAD)?;
            let accepted = codes.iter().copied().find(|&c| c == prefix);
            if accepted.is_none() || (code.is_some() && code != accepted) {
                return Err("SMTP request rejected");
            }
            code = accepted;
            let mut caps = line.get(4..).unwrap_or("").split_ascii_whitespace();
            if caps.next().is_some_and(|c| c.eq_ignore_ascii_case("AUTH")) {
                plain |= caps.any(|c| c.eq_ignore_ascii_case("PLAIN"));
            }
            match line.as_bytes().get(3) {
                Some(b'-') => {}
                Some(b' ') | None => return Ok(plain),
                _ => return Err(BAD),
            }
        }
        Err(LARGE)
    }

    pub fn smtp_greeting(&mut self) -> Result<()> {
        self.reply(&["220"])?;
        self.send(b"EHLO corgos.local\r\n")?;
        if !self.reply(&["250"])? {
            return Err("server does not offer AUTH PLAIN");
        }
        Ok(())
    }

    pub fn smtp_login(&mut self, user: &str, password: &str) -> Result<()> {
        validate_credentials(user, password)?;
        let mut raw = Secret(Vec::with_capacity(user.len() + password.len() + 2));
        raw.0.push(0);
        raw.0.extend_from_slice(user.as_bytes());
        raw.0.push(0);
        raw.0.extend_from_slice(password.as_bytes());
        let encoded = Secret(encode_base64(&raw.0).into_bytes());
        drop(raw);
        // Keep the SMTP command within 512 octets. A long SASL response
        // follows a challenge instead of being appended to the command.
        if b"AUTH PLAIN \r\n".len() + encoded.0.len() > 512 {
            self.send(b"AUTH PLAIN\r\n")?;
            self.reply(&["334"]).map_err(|_| AUTH)?;
        } else {
            self.send(b"AUTH PLAIN ")?;
        }
        self.send(&encoded.0)?;
        drop(encoded);
        self.send(b"\r\n")?;
        self.reply(&["235"]).map_err(|_| AUTH)?;
        Ok(())
    }

    pub fn submit(&mut self, from: &str, to: &str, data: &str) -> Result<()> {
        if !mailbox(from) || !mailbox(to) {
            return Err("invalid sender or recipient");
        }
        self.send(format!("MAIL FROM:<{from}>\r\n").as_bytes())?;
        self.reply(&["250"])?;
        self.send(format!("RCPT TO:<{to}>\r\n").as_bytes())?;
        self.reply(&["250", "251"])?;
        self.send(b"DATA\r\n")?;
        self.reply(&["354"])?;
        // Canonical headers and Base64 text are produced by text::compose.
        self.send(data.as_bytes())?;
        self.send(b".\r\n")?;
        self.reply(&["250"])?;
        // A lost QUIT response cannot undo the server's acceptance.
        let _ = self.send(b"QUIT\r\n");
        Ok(())
    }

    pub fn imap_greeting(&mut self) -> Result<()> {
        let greeting = self.line()?;
        if !is_ok(&greeting, "*") {
            return Err("IMAP greeting rejected");
        }
        if let Some((caps, _)) = greeting.split_once(']') {
            let mut parts = caps.split_ascii_whitespace().skip(2);
            if parts
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("[CAPABILITY"))
                && parts.any(|s| s.eq_ignore_ascii_case("LOGINDISABLED"))
            {
                return Err("server does not permit IMAP LOGIN");
            }
        }
        Ok(())
    }

    pub fn imap_login(&mut self, user: &str, password: &str) -> Result<()> {
        validate_credentials(user, password)?;
        let mut request = Secret(Vec::with_capacity(24 + 2 * (user.len() + password.len())));
        request.0.extend_from_slice(b"A1 LOGIN");
        for field in [user, password] {
            request.0.extend_from_slice(b" \"");
            for b in field.bytes() {
                if matches!(b, b'\\' | b'"') {
                    request.0.push(b'\\');
                }
                request.0.push(b);
            }
            request.0.push(b'"');
        }
        request.0.extend_from_slice(b"\r\n");
        self.send(&request.0)?;
        drop(request);
        self.until_ok("A1", |_| {}).map_err(|_| AUTH)
    }

    fn until_ok(&mut self, tag: &str, mut on_line: impl FnMut(&str)) -> Result<()> {
        for _ in 0..256 {
            let line = self.line()?;
            if is_ok(&line, tag) {
                return Ok(());
            }
            if !untagged(&line) || line.ends_with('}') {
                return Err("IMAP request rejected");
            }
            on_line(&line);
        }
        Err(LARGE)
    }

    /// EXAMINE and BODY.PEEK leave flags (including \Seen) unchanged.
    pub fn inbox(&mut self, uid: Option<u32>, count: u32) -> Result<Vec<(u32, Vec<u8>)>> {
        if uid == Some(0) || !(1..=50).contains(&count) {
            return Err("invalid message UID or count");
        }
        self.send(b"A2 EXAMINE INBOX\r\n")?;
        let mut exists = None;
        self.until_ok("A2", |line| {
            let mut parts = line.split_ascii_whitespace().skip(1);
            let n = parts.next().and_then(|s| s.parse::<u32>().ok());
            if parts
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("EXISTS"))
            {
                exists = n;
            }
        })?;
        let total = exists.ok_or(BAD)?;
        let mut messages = Vec::new();
        if let Some(id) = uid {
            self.send(
                format!(
                    "A3 UID FETCH {id} (UID BODY.PEEK[]<0.{}>)\r\n",
                    MAX_MESSAGE + 1
                )
                .as_bytes(),
            )?;
        } else if total == 0 {
            let _ = self.send(b"A4 LOGOUT\r\n");
            return Ok(messages);
        } else {
            let start = total.saturating_sub(count) + 1;
            self.send(format!("A3 FETCH {start}:{total} (UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])\r\n").as_bytes())?;
        }
        for _ in 0..256 {
            let line = self.line()?;
            if is_ok(&line, "A3") {
                let _ = self.send(b"A4 LOGOUT\r\n");
                if uid.is_some() && messages.is_empty() {
                    return Err("message UID not found");
                }
                messages.sort_unstable_by_key(|(id, _)| core::cmp::Reverse(*id));
                return Ok(messages);
            }
            if !untagged(&line) {
                return Err("IMAP fetch rejected");
            }
            if !line.ends_with('}') {
                continue; // e.g. unsolicited EXISTS or FLAGS changes
            }
            let (attrs, len) = line.rsplit_once('{').ok_or(BAD)?;
            if !attrs
                .split_ascii_whitespace()
                .nth(2)
                .is_some_and(|s| s.eq_ignore_ascii_case("FETCH"))
            {
                return Err(BAD);
            }
            let len = len
                .strip_suffix('}')
                .ok_or(BAD)?
                .parse::<usize>()
                .map_err(|_| BAD)?;
            let limit = if uid.is_some() {
                MAX_MESSAGE
            } else {
                16 * 1024
            };
            if len > limit || messages.len() >= count as usize {
                return Err(LARGE);
            }
            let mut data = Vec::with_capacity(len);
            for _ in 0..len {
                data.push(self.byte()?);
            }
            let tail = self.line()?;
            if !tail.ends_with(')') {
                return Err(BAD);
            }
            // Servers may place UID before or after the body literal.
            let id = parse_uid(attrs).or_else(|| parse_uid(&tail)).ok_or(BAD)?;
            if id == 0 || uid.is_some_and(|wanted| wanted != id) {
                return Err(BAD);
            }
            messages.push((id, data));
        }
        Err(LARGE)
    }
}

fn parse_uid(attrs: &str) -> Option<u32> {
    let mut fields = attrs.split([' ', '(', ')']).filter(|f| !f.is_empty());
    fields.find(|f| f.eq_ignore_ascii_case("UID"))?;
    fields.next()?.parse().ok()
}

fn is_ok(line: &str, tag: &str) -> bool {
    let mut tokens = line.split_ascii_whitespace();
    tokens.next() == Some(tag) && tokens.next().is_some_and(|s| s.eq_ignore_ascii_case("OK"))
}

fn untagged(line: &str) -> bool {
    line.strip_prefix("* ")
        .and_then(|s| s.split_ascii_whitespace().next())
        .is_some_and(|token| !token.eq_ignore_ascii_case("BYE"))
}

fn validate_credentials(user: &str, password: &str) -> Result<()> {
    for field in [user, password] {
        if field.is_empty() || field.len() > 256 || !field.bytes().all(|b| (32..=126).contains(&b))
        {
            return Err("expected printable ASCII credentials");
        }
    }
    Ok(())
}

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
        && domain.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
