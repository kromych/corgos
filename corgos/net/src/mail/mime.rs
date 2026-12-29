//! Byte-oriented MIME reader. Only the selected plain-text body passes
//! through character conversion. Download candidates retain exact bytes.
use super::{
    headers::{hidden, Headers, Parameters},
    safe_filename, Attachment, Error, Message, Result, MAX_ATTACHMENTS, MAX_BODY, MAX_FILES_BYTES,
    MAX_MESSAGE,
};
use crate::pki::{decode_base64, encode_base64};
use alloc::{format, string::String, vec::Vec};

fn base64(raw: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut chunk = Vec::with_capacity(4096);
    let mut out = Vec::new();
    let symbols = raw.iter().filter(|b| !b.is_ascii_whitespace()).count();
    out.try_reserve_exact((symbols / 4 * 3).min(limit))
        .map_err(|_| Error::TooLarge)?;
    let mut padded = false;
    let flush = |chunk: &mut Vec<u8>, out: &mut Vec<u8>| -> Result<()> {
        let data = core::str::from_utf8(chunk).map_err(|_| Error::Encoding)?;
        let decoded = decode_base64(data).ok_or(Error::Encoding)?;
        if data.ends_with('=') {
            // The general PEM decoder tolerates noncanonical padding.
            // Enforce a unique, complete final Base64 quartet for MIME.
            let tail = decoded.len() % 3;
            if tail == 0
                || !data.ends_with(encode_base64(&decoded[decoded.len() - tail..]).as_str())
            {
                return Err(Error::Encoding);
            }
        }
        if out.len() + decoded.len() > limit {
            return Err(Error::TooLarge);
        }
        out.extend_from_slice(&decoded);
        chunk.clear();
        Ok(())
    };
    for &b in raw {
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            b'=' => padded = true,
            _ if padded => return Err(Error::Encoding),
            _ => {}
        }
        chunk.push(b);
        if chunk.len() == 4096 {
            flush(&mut chunk, &mut out)?;
        }
    }
    flush(&mut chunk, &mut out)?;
    Ok(out)
}

fn quoted(raw: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.try_reserve_exact(raw.len().min(limit))
        .map_err(|_| Error::TooLarge)?;
    let mut input = raw.iter().copied();
    while let Some(b) = input.next() {
        let value = if b == b'=' {
            let a = input.next().ok_or(Error::Encoding)?;
            if a == b'\n' {
                continue;
            }
            let b = input.next().ok_or(Error::Encoding)?;
            if a == b'\r' && b == b'\n' {
                continue;
            }
            let hex = |c: u8| (c as char).to_digit(16).ok_or(Error::Encoding);
            (hex(a)? * 16 + hex(b)?) as u8
        } else {
            b
        };
        if out.len() >= limit {
            return Err(Error::TooLarge);
        }
        out.push(value);
    }
    Ok(out)
}

pub(super) fn decode(raw: &[u8], encoding: &str, limit: usize) -> Result<Vec<u8>> {
    match encoding {
        "base64" => base64(raw, limit),
        "quoted-printable" => quoted(raw, limit),
        "" | "7bit" | "8bit" | "binary" => {
            if raw.len() > limit {
                return Err(Error::TooLarge);
            }
            Ok(raw.to_vec())
        }
        _ => Err(Error::Encoding),
    }
}

struct Reader {
    parts: usize,
    headers: usize,
    remaining: usize,
    text: Option<String>,
    files: Vec<Attachment>,
}

impl Reader {
    fn multipart(&mut self, raw: &[u8], boundary: &str, depth: usize) -> Result<()> {
        if boundary.is_empty()
            || boundary.len() > 70
            || !boundary.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return Err(Error::BadMime);
        }
        let marker = format!("--{boundary}");
        let mut start = None;
        let mut offset = 0;
        for line in raw.split_inclusive(|&b| b == b'\n') {
            let end = offset;
            offset += line.len();
            let Some(tail) = line.strip_prefix(marker.as_bytes()) else {
                continue;
            };
            let closing = tail.starts_with(b"--");
            let padding = tail.strip_prefix(b"--").unwrap_or(tail);
            if !padding
                .iter()
                .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            {
                continue;
            }
            if let Some(begin) = start {
                let part: &[u8] = &raw[begin..end];
                // The CRLF introducing a delimiter belongs to that delimiter.
                // Strip exactly one, never arbitrary trailing binary whitespace.
                let part = part
                    .strip_suffix(b"\r\n")
                    .or_else(|| part.strip_suffix(b"\n"))
                    .unwrap_or(part);
                let (fields, data) = Headers::split(part)?;
                self.headers += part.len() - data.len();
                self.part(&fields, data, depth + 1)?;
            }
            if closing {
                return start.ok_or(Error::BadMime).map(|_| ());
            }
            start = Some(offset);
        }
        Err(Error::BadMime)
    }

    fn part(&mut self, fields: &Headers, raw: &[u8], depth: usize) -> Result<()> {
        self.parts += 1;
        if depth > 8 || self.parts > 64 || self.headers > 256 * 1024 {
            return Err(Error::TooLarge);
        }
        let ty = Parameters::parse(fields.unique("content-type")?)?;
        let disp = Parameters::parse(fields.unique("content-disposition")?)?;
        let encoding = fields
            .unique("content-transfer-encoding")?
            .to_ascii_lowercase();
        let name = disp.filename("filename").or_else(|| ty.filename("name"));
        let file = name.is_some() || !matches!(disp.kind.as_str(), "" | "inline");
        if !file && ty.kind.starts_with("multipart/") {
            if !matches!(encoding.as_str(), "" | "7bit" | "8bit" | "binary") {
                return Err(Error::Encoding);
            }
            return self.multipart(raw, ty.get("boundary").ok_or(Error::BadMime)?, depth);
        }
        if !file && matches!(ty.kind.as_str(), "" | "text/plain") {
            if self.text.is_none() {
                let data = decode(raw, &encoding, MAX_BODY * 2)?;
                let text = if ty
                    .get("charset")
                    .is_some_and(|c| c.eq_ignore_ascii_case("iso-8859-1"))
                {
                    data.into_iter().map(char::from).collect()
                } else {
                    String::from_utf8_lossy(&data).into_owned()
                };
                let clean: String = text
                    .chars()
                    .filter(|&c| matches!(c, '\n' | '\t') || !hidden(c))
                    .collect();
                if clean.len() > MAX_BODY {
                    return Err(Error::TooLarge);
                }
                self.text = Some(clean);
            }
            return Ok(());
        }
        if !file && ty.kind.starts_with("text/") {
            return Ok(()); // An HTML alternative is never a preview or automatic download.
        }
        if self.files.len() >= MAX_ATTACHMENTS {
            return Err(Error::TooLarge);
        }
        let name = name
            .filter(|n| safe_filename(n))
            .unwrap_or_else(|| format!("attachment-{}.bin", self.files.len() + 1));
        let data = decode(raw, &encoding, self.remaining)?;
        self.remaining -= data.len();
        self.files.push(Attachment { name, data });
        Ok(())
    }
}

pub fn parse_message(uid: u32, raw: &[u8]) -> Result<Message> {
    if uid == 0 {
        return Err(Error::InvalidRequest);
    }
    if raw.len() > MAX_MESSAGE {
        return Err(Error::TooLarge);
    }
    let (fields, body) = Headers::split(raw)?;
    let mut reader = Reader {
        parts: 0,
        headers: raw.len() - body.len(),
        remaining: MAX_FILES_BYTES,
        text: None,
        files: Vec::new(),
    };
    reader.part(&fields, body, 0)?;
    Ok(Message {
        summary: fields.summary(uid),
        reply_to: fields.reply_to(),
        body: reader
            .text
            .unwrap_or_else(|| "[No supported plain-text body]".into()),
        attachments: reader.files,
    })
}
