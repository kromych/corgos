//! Matrix v3, plain text only. Never render HTML or automatically fetch media.
use crate::{json, text::clean};
use alloc::{format, string::String};
use core::fmt::Write;

pub fn room_path(room: &str) -> Result<String, &'static str> {
    if !room.starts_with('!')
        || !(2..=255).contains(&room.len())
        || !room.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err("expected room ID beginning with !");
    }
    Ok(format!("/_matrix/client/v3/rooms/{}", encode(room)))
}

pub fn encode(input: &str) -> String {
    let mut path = String::new();
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            path.push(b as char);
        } else {
            let _ = write!(path, "%{b:02X}");
        }
    }
    path
}

pub fn show(data: &str) -> Result<String, &'static str> {
    let doc = json::parse(data)?;
    let mut out = String::new();
    if let Some(rooms) = doc["joined_rooms"].as_array() {
        for room in rooms.iter().filter_map(|v| v.as_str()).take(256) {
            let _ = writeln!(out, "{}", clean(room, 255));
        }
    } else if let Some(rows) = doc["chunk"].as_array() {
        for row in rows.iter().take(20).rev() {
            let sender = row["sender"].as_str().unwrap_or("?");
            let text = match row["type"].as_str() {
                Some("m.room.encrypted") => "[encrypted]",
                Some("m.room.message") => row["content"]["body"].as_str().unwrap_or("[attachment]"),
                _ => continue,
            };
            let _ = writeln!(out, "<{}> {}", clean(sender, 255), clean(text, 1024));
        }
    } else {
        return Err("expected Matrix joined_rooms or messages response");
    }
    if out.is_empty() {
        out.push_str("(no entries)\n");
    }
    Ok(out)
}

pub fn check_state(data: &str, room: &str) -> Result<(), &'static str> {
    let doc = json::parse(data)?;
    let state = doc.as_array().ok_or("cannot verify room state")?;
    let mut created = false;
    for event in state {
        if event
            .get("room_id")
            .is_some_and(|id| id.as_str() != Some(room))
        {
            return Err("room state does not match destination");
        }
        match event["type"].as_str() {
            Some("m.room.encryption") => return Err("encrypted room, refusing to send plaintext"),
            Some("m.room.create") if !created && event["state_key"] == "" => created = true,
            Some("m.room.create") => return Err("invalid room creation event"),
            Some(_) => {}
            None => return Err("invalid room state"),
        }
    }
    if !created {
        return Err("incomplete room state");
    }
    Ok(())
}

pub fn message(line: &str) -> Result<String, &'static str> {
    if line.trim().is_empty() || line.len() > 4096 || line.chars().any(char::is_control) {
        return Err("expected a single non-empty message line");
    }
    serde_json::to_string(&serde_json::json!({"msgtype":"m.text","body":line}))
        .map_err(|_| "encoding failed")
}

pub fn put(authority: &str, room_path: &str, txn: u64, auth: &str, body: &str) -> String {
    format!("PUT {room_path}/send/m.room.message/{txn:016x} HTTP/1.1\r\nHost: {authority}\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len())
}

// Do not retry a PUT after an ambiguous response. Require the homeserver's
// event ID and a complete, bounded HTTP response before acknowledging delivery.
const UNKNOWN: &str = "unexpected response, delivery unknown";

struct Reply<'a, S> {
    stream: &'a mut S,
    data: alloc::vec::Vec<u8>,
    pos: usize,
    end: usize,
}

impl<S: corgos_net::http::HttpStream> Reply<'_, S> {
    fn more(&mut self) -> Result<bool, &'static str> {
        if self.end == self.data.len() {
            return Err(UNKNOWN);
        }
        let n = self
            .stream
            .read(&mut self.data[self.end..])
            .map_err(|_| UNKNOWN)?;
        self.end += n;
        Ok(n != 0)
    }

    fn take(&mut self, len: usize) -> Result<&[u8], &'static str> {
        while self.end - self.pos < len {
            if !self.more()? {
                return Err(UNKNOWN);
            }
        }
        let start = self.pos;
        self.pos += len;
        Ok(&self.data[start..self.pos])
    }

    fn line(&mut self) -> Result<&str, &'static str> {
        let mut from = self.pos;
        let end = loop {
            if let Some(offset) = self.data[from..self.end].iter().position(|&b| b == b'\n') {
                break from + offset + 1;
            }
            from = self.end;
            if !self.more()? {
                return Err(UNKNOWN);
            }
        };
        let bytes = self.take(end - self.pos)?;
        let line = bytes.strip_suffix(b"\r\n").ok_or(UNKNOWN)?;
        core::str::from_utf8(line).map_err(|_| UNKNOWN)
    }
}

impl<S> Drop for Reply<'_, S> {
    fn drop(&mut self) {
        self.data.fill(0);
        core::hint::black_box(&self.data);
    }
}

struct Chunks(alloc::vec::Vec<u8>);
impl Drop for Chunks {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&self.0);
    }
}

pub fn reply(
    stream: &mut impl corgos_net::http::HttpStream,
) -> Result<serde_json::Value, &'static str> {
    let mut reply = Reply {
        stream,
        data: alloc::vec![0; 16 * 1024],
        pos: 0,
        end: 0,
    };
    let mut status = reply.line()?.split_ascii_whitespace();
    if !matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
        return Err(UNKNOWN);
    }
    match status.next() {
        Some("200") => {}
        Some("401" | "403") => return Err("permission denied"),
        Some("429") => return Err("rate limited"),
        Some("301" | "302" | "303" | "307" | "308") => return Err("redirect refused"),
        _ => return Err(UNKNOWN),
    }
    let mut json = false;
    let mut length = None;
    let mut chunked = false;
    loop {
        let line = reply.line()?;
        if line.is_empty() {
            break;
        }
        let (key, value) = line.split_once(':').ok_or(UNKNOWN)?;
        if key.eq_ignore_ascii_case("content-type") {
            if json
                || !value
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/json")
            {
                return Err(UNKNOWN);
            }
            json = true;
        } else if key.eq_ignore_ascii_case("content-length") {
            if length.is_some() || chunked {
                return Err(UNKNOWN);
            }
            length = Some(value.trim().parse::<usize>().map_err(|_| UNKNOWN)?);
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            if length.is_some() || chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(UNKNOWN);
            }
            chunked = true;
        }
    }
    if !json {
        return Err(UNKNOWN);
    }
    let mut decoded = Chunks(alloc::vec::Vec::new());
    let data = if chunked {
        decoded.0.reserve_exact(reply.data.len());
        loop {
            let hex = reply.line()?.split(';').next().ok_or(UNKNOWN)?;
            let size = usize::from_str_radix(hex.trim(), 16).map_err(|_| UNKNOWN)?;
            if size == 0 {
                while !reply.line()?.is_empty() {}
                break;
            }
            decoded.0.extend_from_slice(reply.take(size)?);
            if reply.take(2)? != b"\r\n" {
                return Err(UNKNOWN);
            }
        }
        decoded.0.as_slice()
    } else if let Some(size) = length {
        reply.take(size)?
    } else {
        while reply.more()? {}
        &reply.data[reply.pos..reply.end]
    };
    let doc = json::parse(core::str::from_utf8(data).map_err(|_| UNKNOWN)?).map_err(|_| UNKNOWN)?;
    if !doc.is_object() || doc.get("errcode").is_some() {
        return Err(UNKNOWN);
    }
    Ok(doc)
}

pub fn receipt(stream: &mut impl corgos_net::http::HttpStream) -> Result<(), &'static str> {
    let doc = reply(stream)?;
    let id = doc["event_id"].as_str().ok_or(UNKNOWN)?;
    if id.starts_with('$')
        && (2..=255).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_graphic())
    {
        Ok(())
    } else {
        Err(UNKNOWN)
    }
}
