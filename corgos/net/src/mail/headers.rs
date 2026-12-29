//! Parse only the header region as text. A display field is never reused
//! as a command argument or as an authoritative reply address.
use super::{mailbox, mime::decode, Error, Result, Summary};
use alloc::{format, string::String, vec::Vec};

pub(super) fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' |
            '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

pub(super) struct Headers {
    fields: Vec<(String, String)>,
}

impl Headers {
    pub fn split(raw: &[u8]) -> Result<(Self, &[u8])> {
        let mut fields: Vec<(String, String)> = Vec::new();
        let mut used = 0;
        for line in raw.split_inclusive(|&b| b == b'\n') {
            used += line.len();
            if used > 64 * 1024 || line.len() > 8192 || fields.len() > 512 {
                return Err(Error::TooLarge);
            }
            let line = line.strip_suffix(b"\n").ok_or(Error::BadMime)?;
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                return Ok((Self { fields }, &raw[used..]));
            }
            let line = String::from_utf8_lossy(line);
            if line.starts_with([' ', '\t']) {
                let (_, value) = fields.last_mut().ok_or(Error::BadMime)?;
                value.push(' ');
                value.push_str(line.trim());
            } else {
                let (key, data) = line.split_once(':').ok_or(Error::BadMime)?;
                if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(Error::BadMime);
                }
                fields.push((key.to_ascii_lowercase(), data.trim().into()));
            }
        }
        Err(Error::BadMime)
    }

    pub fn unique(&self, name: &str) -> Result<&str> {
        let mut values = self.fields.iter().filter(|(k, _)| k == name);
        let value = values.next().map_or("", |(_, v)| v.as_str());
        if values.next().is_some() {
            return Err(Error::BadMime);
        }
        Ok(value)
    }

    pub fn summary(&self, uid: u32) -> Summary {
        let field = |name| display(self.unique(name).unwrap_or_default());
        Summary {
            uid,
            from: field("from"),
            subject: field("subject"),
            date: field("date"),
        }
    }

    pub fn reply_to(&self) -> String {
        let name = if self.fields.iter().any(|(k, _)| k == "reply-to") {
            "reply-to"
        } else {
            "from"
        };
        let address = self.unique(name).unwrap_or_default();
        if address.chars().any(hidden) {
            return String::new();
        }
        let value = match address.strip_suffix('>').and_then(|s| s.split_once('<')) {
            Some((label, addr)) if !label.contains(['>', ',', ';', '@', ':']) => addr.trim(),
            _ => address,
        };
        if mailbox(value) {
            value.into()
        } else {
            String::new()
        }
    }
}

fn text(charset: &str, bytes: Vec<u8>) -> Option<String> {
    if charset.eq_ignore_ascii_case("iso-8859-1") {
        Some(bytes.into_iter().map(char::from).collect())
    } else if charset.eq_ignore_ascii_case("utf-8") || charset.eq_ignore_ascii_case("us-ascii") {
        String::from_utf8(bytes).ok()
    } else {
        None
    }
}

fn word(value: &str) -> Option<String> {
    let mut parts = value.strip_prefix("=?")?.strip_suffix("?=")?.splitn(3, '?');
    let charset = parts.next()?;
    let encoding = parts.next()?;
    let payload = parts.next()?;
    let decoded = match encoding {
        "B" | "b" => decode(payload.as_bytes(), "base64", 8192).ok()?,
        "Q" | "q" => decode(
            payload.replace('_', " ").as_bytes(),
            "quoted-printable",
            8192,
        )
        .ok()?,
        _ => return None,
    };
    text(charset, decoded)
}

fn display(value: &str) -> String {
    let mut out = String::new();
    let mut encoded = false;
    for token in value.split_ascii_whitespace() {
        let decoded = word(token);
        if !out.is_empty() && !(encoded && decoded.is_some()) {
            out.push(' ');
        }
        out.push_str(decoded.as_deref().unwrap_or(token));
        encoded = decoded.is_some();
        if out.len() > 4096 {
            break;
        }
    }
    out.chars().filter(|&c| !hidden(c)).take(512).collect()
}

/// Content-Type and Content-Disposition share the same parameter grammar.
pub(super) struct Parameters {
    pub kind: String,
    items: Vec<(String, String)>,
}

impl Parameters {
    pub fn parse(header: &str) -> Result<Self> {
        let (kind, mut tail) = header.split_once(';').unwrap_or((header, ""));
        let mut items: Vec<(String, String)> = Vec::new();
        while !tail.trim().is_empty() {
            if items.len() >= 32 {
                return Err(Error::TooLarge);
            }
            let (name, data) = tail.split_once('=').ok_or(Error::BadMime)?;
            let key = name.trim().to_ascii_lowercase();
            if key.is_empty() || key.contains(';') || items.iter().any(|(k, _)| *k == key) {
                return Err(Error::BadMime);
            }
            let value = data.trim_start();
            if let Some(open) = value.strip_prefix('"') {
                let mut chars = open.chars();
                let mut quoted = String::new();
                loop {
                    match chars.next().ok_or(Error::BadMime)? {
                        '"' => break,
                        '\\' => quoted.push(chars.next().ok_or(Error::BadMime)?),
                        c => quoted.push(c),
                    }
                }
                let rest = chars.as_str().trim_start();
                tail = if rest.is_empty() {
                    ""
                } else {
                    rest.strip_prefix(';').ok_or(Error::BadMime)?
                };
                items.push((key, quoted));
            } else {
                let (v, rest) = value.split_once(';').unwrap_or((value, ""));
                items.push((key, v.trim().into()));
                tail = rest;
            }
        }
        Ok(Self {
            kind: kind.trim().to_ascii_lowercase(),
            items,
        })
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.items
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    // Preserve the fact that a filename was supplied even when it cannot be
    // decoded. The MIME reader assigns a safe generated basename in that case.
    pub fn filename(&self, name: &str) -> Option<String> {
        let starred = format!("{name}*");
        let count = self
            .items
            .iter()
            .filter(|(k, _)| k.starts_with(&starred))
            .count();
        if count == 0 {
            return self.get(name).map(|s| word(s).unwrap_or_else(|| s.into()));
        }
        Some(self.extended(&starred, count).unwrap_or_default())
    }

    fn extended(&self, key: &str, count: usize) -> Option<String> {
        let mut bytes = Vec::new();
        let mut charset = "utf-8";
        for i in 0..count {
            let segment = format!("{key}{i}");
            let (encoded, value) = if count == 1 && self.get(key).is_some() {
                (true, self.get(key)?)
            } else if let Some(v) = self.get(&format!("{segment}*")) {
                (true, v)
            } else {
                (false, self.get(&segment)?)
            };
            if !encoded {
                bytes.extend_from_slice(value.as_bytes());
                continue;
            }
            let mut data = value;
            if i == 0 {
                let (cs, tail) = value.split_once('\'')?;
                charset = cs;
                data = tail.split_once('\'')?.1;
            }
            let mut it = data.bytes();
            while let Some(b) = it.next() {
                bytes.push(if b == b'%' {
                    let hi = (it.next()? as char).to_digit(16)?;
                    let lo = (it.next()? as char).to_digit(16)?;
                    (hi * 16 + lo) as u8
                } else {
                    b
                });
            }
        }
        text(charset, bytes)
    }
}
