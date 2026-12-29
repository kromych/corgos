//! Generate one checked MIME envelope. Only Base64 data can follow a
//! user-controlled line break, so no DATA line can begin with a dot.
use super::{
    headers::hidden, mailbox, safe_filename, Draft, Error, Result, MAX_ATTACHMENTS, MAX_BODY,
    MAX_FILES_BYTES, MAX_MESSAGE, MAX_SUBJECT,
};
use crate::{pki::encode_base64, tls::fill_random};
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;

pub fn validate_draft(draft: &Draft<'_>) -> Result<()> {
    if !mailbox(draft.from) || !mailbox(draft.to) {
        return Err(Error::InvalidAddress);
    }
    if draft.body.len() > MAX_BODY
        || draft.subject.len() > MAX_SUBJECT
        || draft.attachments.len() > MAX_ATTACHMENTS
    {
        return Err(Error::TooLarge);
    }
    let mut remaining = MAX_FILES_BYTES;
    for file in draft.attachments {
        if !safe_filename(&file.name) {
            return Err(Error::UnsafeName);
        }
        remaining = remaining
            .checked_sub(file.data.len())
            .ok_or(Error::TooLarge)?;
    }
    if draft.subject.chars().any(hidden)
        || draft
            .body
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        || !(1900..=9999).contains(&draft.date.year)
        || draft.date.to_unix_secs().is_none()
    {
        return Err(Error::InvalidDraft);
    }
    Ok(())
}

fn subject(mut value: &str) -> String {
    if value.is_ascii() && !value.contains("=?") {
        return value.into();
    }
    let mut out = String::new();
    while !value.is_empty() {
        let mut end = value.len().min(42);
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        let (word, rest) = value.split_at(end);
        if !out.is_empty() {
            out.push_str("\r\n ");
        }
        let _ = write!(out, "=?UTF-8?B?{}?=", encode_base64(word.as_bytes()));
        value = rest;
    }
    out
}

fn filename(name: &str) -> String {
    if name.is_ascii() && !name.contains(['"', '\\']) && !name.contains("=?") {
        return format!("filename=\"{name}\"");
    }
    let mut escaped = String::from("filename*=UTF-8''");
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"._-".contains(&b) {
            escaped.push(char::from(b));
        } else {
            let _ = write!(escaped, "%{b:02X}");
        }
    }
    escaped
}

fn encoded_size(n: usize) -> usize {
    n.div_ceil(3) * 4 + n.div_ceil(57) * 2
}

fn emit_data(bytes: &[u8], emit: &mut impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    let mut lines = Vec::with_capacity(78 * 96);
    for block in bytes.chunks(57 * 96) {
        lines.clear();
        for line in encode_base64(block).as_bytes().chunks(76) {
            lines.extend_from_slice(line);
            lines.extend_from_slice(b"\r\n");
        }
        emit(&lines)?;
    }
    Ok(())
}

pub(super) struct Prepared<'a> {
    prefix: String,
    body: String,
    parts: Vec<(String, &'a [u8])>,
    suffix: String,
    pub size: usize,
}

impl<'a> Prepared<'a> {
    pub fn new(draft: &Draft<'a>) -> Result<Self> {
        validate_draft(draft)?;
        let date = draft.date;
        let mut nonce = [0; 16];
        fill_random(&mut nonce);
        let id = u128::from_le_bytes(nonce);
        let (_, domain) = draft.from.split_once('@').ok_or(Error::InvalidAddress)?;
        let mut prefix = format!(
            "Date: {}, {:02} {} {} {:02}:{:02}:{:02} +0000\r\nFrom: {}\r\nTo: {}\r\nSubject: {}\r\n\
             Message-ID: <{id:032x}@{domain}>\r\nMIME-Version: 1.0\r\n",
            date.weekday_short(), date.day, date.month_short(), date.year,
            date.hour, date.minute, date.second, draft.from, draft.to, subject(draft.subject)
        );
        let boundary = format!("=_corgos_{id:032x}");
        let mut suffix = String::new();
        if !draft.attachments.is_empty() {
            let _ = write!(
                prefix,
                "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n"
            );
            suffix = format!("\r\n--{boundary}--\r\n");
        }
        prefix.push_str(
            "Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n",
        );
        let body = draft
            .body
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\n', "\r\n");
        let mut size = prefix.len() + encoded_size(body.len()) + suffix.len();
        let mut parts = Vec::new();
        for file in draft.attachments {
            let head = format!(
                "\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\
                 Content-Disposition: attachment;\r\n {}\r\nContent-Transfer-Encoding: base64\r\n\r\n",
                filename(&file.name)
            );
            size += head.len() + encoded_size(file.data.len());
            parts.push((head, file.data.as_slice()));
        }
        if size > MAX_MESSAGE {
            return Err(Error::TooLarge);
        }
        Ok(Self {
            prefix,
            body,
            parts,
            suffix,
            size,
        })
    }

    pub fn emit(&self, mut emit: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        emit(self.prefix.as_bytes())?;
        emit_data(self.body.as_bytes(), &mut emit)?;
        for (header, bytes) in &self.parts {
            emit(header.as_bytes())?;
            emit_data(bytes, &mut emit)?;
        }
        if !self.suffix.is_empty() {
            emit(self.suffix.as_bytes())?;
        }
        Ok(())
    }
}

/// Return the raw message for local use. SMTP writes directly to the stream.
pub fn compose(draft: &Draft<'_>) -> Result<Vec<u8>> {
    let prepared = Prepared::new(draft)?;
    let mut out = Vec::new();
    out.try_reserve_exact(prepared.size)
        .map_err(|_| Error::TooLarge)?;
    prepared.emit(|part| {
        out.extend_from_slice(part);
        Ok(())
    })?;
    Ok(out)
}
