//! Small, text-only MIME subset. Never open links or render HTML, attachments or terminal escapes.
use super::protocol::{mailbox, Result, MAX_MESSAGE};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::time::CivilTime;
use corgos_net::pki::{decode_base64, encode_base64};

pub fn compose(from: &str, to: &str, subject: &str, body: &str, date: CivilTime) -> Result<String> {
    if !mailbox(from) || !mailbox(to) {
        return Err("invalid sender or recipient");
    }
    if subject.len() > 180 || subject.chars().any(char::is_control) {
        return Err("subject must be one line, at most 180 bytes");
    }
    if body.len() > MAX_MESSAGE
        || body
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return Err("expected UTF-8 text up to 256 KiB");
    }
    let mut title = String::new();
    if subject.is_ascii() && !subject.contains("=?") {
        title.push_str(subject);
    } else {
        // Keep each encoded word under 75 characters, on a UTF-8 boundary.
        let mut remaining = subject;
        while !remaining.is_empty() {
            let mut end = remaining.len().min(42);
            while !remaining.is_char_boundary(end) {
                end -= 1;
            }
            let (chunk, rest) = remaining.split_at(end);
            if !title.is_empty() {
                title.push_str("\r\n ");
            }
            title.push_str(&format!("=?UTF-8?B?{}?=", encode_base64(chunk.as_bytes())));
            remaining = rest;
        }
    }
    let mut data = format!(
        "Date: {}, {:02} {} {} {:02}:{:02}:{:02} +0000\r\nFrom: {from}\r\nTo: {to}\r\nSubject: {title}\r\n\
         MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n",
        date.weekday_short(), date.day, date.month_short(), date.year, date.hour, date.minute, date.second
    );
    // Encoding the entire text also prevents a line starting with "." from
    // terminating DATA. Each 57-byte input group becomes one 76-byte line.
    let text = body
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n");
    for chunk in text.as_bytes().chunks(57) {
        data.push_str(&encode_base64(chunk));
        data.push_str("\r\n");
    }
    Ok(data)
}

fn clean(text: &str, multiline: bool) -> String {
    text.chars()
        .filter(|&c| {
            (multiline && matches!(c, '\n' | '\t'))
                || (!c.is_control()
                    && !matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' |
              '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
        })
        .collect()
}

fn field(headers: &str, name: &str) -> String {
    let mut value = String::new();
    let mut found = false;
    for line in headers.lines() {
        if line.starts_with([' ', '\t']) {
            if found {
                value.push(' ');
                value.push_str(line.trim());
            }
        } else if found {
            break;
        } else if let Some((key, data)) = line.split_once(':') {
            if key.eq_ignore_ascii_case(name) {
                found = true;
                value.push_str(data.trim());
            }
        }
        if value.len() >= 4096 {
            break;
        }
    }
    value
}

fn quoted_printable(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut iter = text.bytes();
    while let Some(b) = iter.next() {
        if b != b'=' {
            out.push(b);
            continue;
        }
        let hi = iter.next()?;
        if hi == b'\n' {
            continue;
        }
        let lo = iter.next()?;
        if (hi, lo) != (b'\r', b'\n') {
            out.push(((hi as char).to_digit(16)? * 16 + (lo as char).to_digit(16)?) as u8);
        }
    }
    Some(out)
}

fn encoded_word(word: &str) -> Option<String> {
    let mut parts = word.strip_prefix("=?")?.strip_suffix("?=")?.splitn(3, '?');
    let charset = parts.next()?;
    if !charset.eq_ignore_ascii_case("utf-8") && !charset.eq_ignore_ascii_case("us-ascii") {
        return None;
    }
    let encoding = parts.next()?;
    let payload = parts.next()?;
    let bytes = match encoding {
        "B" | "b" => decode_base64(payload)?,
        "Q" | "q" => quoted_printable(&payload.replace('_', " "))?,
        _ => return None,
    };
    String::from_utf8(bytes).ok()
}

fn display_field(headers: &str, name: &str) -> String {
    let mut out = String::new();
    let mut encoded = false;
    for word in field(headers, name).split_ascii_whitespace() {
        let decoded = encoded_word(word);
        if !out.is_empty() && !(encoded && decoded.is_some()) {
            out.push(' ');
        }
        out.push_str(decoded.as_deref().unwrap_or(word));
        encoded = decoded.is_some();
    }
    clean(&out, false).chars().take(240).collect()
}

fn split_message(text: &str) -> Option<(&str, &str)> {
    // An empty MIME header section consists of just one blank line. Check it
    // before looking for a double newline inside the plain-text body.
    if let Some(body) = text
        .strip_prefix("\r\n")
        .or_else(|| text.strip_prefix('\n'))
    {
        return Some(("", body));
    }
    text.split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
}

fn plain_body(headers: &str, body: &str, depth: usize) -> Option<String> {
    let kind = field(headers, "Content-Type");
    let disposition = field(headers, "Content-Disposition");
    if depth > 4
        || disposition
            .split(';')
            .next()?
            .trim()
            .eq_ignore_ascii_case("attachment")
    {
        return None;
    }
    let mut params = kind.split(';');
    let mime = params.next()?.trim().to_ascii_lowercase();
    if matches!(
        mime.as_str(),
        "multipart/alternative" | "multipart/mixed" | "multipart/related"
    ) {
        let boundary = params.find_map(|p| {
            let (key, value) = p.split_once('=')?;
            key.trim()
                .eq_ignore_ascii_case("boundary")
                .then(|| value.trim().trim_matches('"'))
        })?;
        if boundary.is_empty() || boundary.len() > 70 {
            return None;
        }
        let marker = format!("--{boundary}");
        let mut start = None;
        let mut offset = 0;
        for line in body.split_inclusive('\n') {
            if let Some(rest) = line.trim_end().strip_prefix(&marker) {
                if rest.is_empty() || rest == "--" {
                    if let Some(begin) = start {
                        if let Some((head, part)) = split_message(&body[begin..offset]) {
                            if let Some(text) = plain_body(head, part, depth + 1) {
                                return Some(text);
                            }
                        }
                    }
                    if rest == "--" {
                        break;
                    }
                    start = Some(offset + line.len());
                }
            }
            offset += line.len();
        }
        return None;
    }
    if !matches!(mime.as_str(), "" | "text/plain") {
        return None;
    }
    let transfer = field(headers, "Content-Transfer-Encoding").to_ascii_lowercase();
    let bytes = match transfer.as_str() {
        "" | "7bit" | "8bit" => return Some(clean(body, true)),
        "base64" => decode_base64(body)?,
        "quoted-printable" => quoted_printable(body)?,
        _ => return None,
    };
    Some(clean(&String::from_utf8_lossy(&bytes), true))
}

pub fn render(uid: u32, message: &[u8], full: bool) -> String {
    let raw = String::from_utf8_lossy(message);
    let (headers, body) = split_message(&raw).unwrap_or((&raw, ""));
    let from = display_field(headers, "From");
    let date = display_field(headers, "Date");
    let subject = display_field(headers, "Subject");
    if !full {
        return format!("{uid:>8}  {date}  {from}  {subject}");
    }
    let text = plain_body(headers, body, 0)
        .unwrap_or_else(|| String::from("[No supported plain-text body]"));
    format!("UID {uid}\nFrom: {from}\nDate: {date}\nSubject: {subject}\n\n{text}")
}
