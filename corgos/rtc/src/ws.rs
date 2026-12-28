//! RFC 6455. One bounded binary message at a time. Neither redirects nor
//! extensions are accepted. Only the TLS caller sees the short-lived grant.
use crate::Result;
use alloc::{format, string::String, vec::Vec};
use base64ct::{Base64, Encoding};
const BAD: &str = "invalid LiveKit WebSocket";
const LIMIT: usize = 262144;

pub struct Endpoint<'a> {
    pub host: &'a str,
    pub port: u16,
    authority: &'a str,
    prefix: &'a str,
}
impl<'a> Endpoint<'a> {
    pub fn parse(url: &'a str) -> Result<Self> {
        let rest = url.strip_prefix("wss://").ok_or(BAD)?;
        let (authority, prefix) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let (host, port) = match authority.split_once(':') {
            Some((name, p)) => (name, p.parse().map_err(|_| BAD)?),
            None => (authority, 443),
        };
        if port == 0
            || host.is_empty()
            || host.len() > 253
            || url.len() > 2048
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
            || prefix.contains("..")
            || prefix.contains("//")
        {
            return Err(BAD);
        }
        Ok(Self {
            host,
            port,
            authority,
            prefix: prefix.trim_end_matches('/'),
        })
    }

    pub fn upgrade(&self, nonce: &[u8; 16], jwt: &str) -> Result<(Vec<u8>, WebSocket)> {
        if jwt.is_empty()
            || jwt.len() > 8192
            || !jwt
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        {
            return Err(BAD);
        }
        let key = Base64::encode_string(nonce);
        let mut h = corgos_sha1::Sha1::new();
        h.update(key.as_bytes());
        h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let expected = Base64::encode_string(&h.finalize());
        let head=format!("GET {}/rtc?protocol=13&auto_subscribe=0&sdk=rust HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\nAuthorization: Bearer ",self.prefix,self.authority);
        let mut wire = Vec::with_capacity(head.len() + jwt.len() + 4);
        wire.extend_from_slice(head.as_bytes());
        wire.extend_from_slice(jwt.as_bytes());
        wire.extend_from_slice(b"\r\n\r\n");
        Ok((
            wire,
            WebSocket {
                expected: Some(expected),
                ..Default::default()
            },
        ))
    }
}

#[derive(Default)]
pub struct WebSocket {
    expected: Option<String>,
    input: Vec<u8>,
    continuation: Option<Vec<u8>>,
}
pub enum Event {
    Data(Vec<u8>),
    Ping(Vec<u8>),
}

impl WebSocket {
    pub fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        if self.input.len() + bytes.len() > LIMIT + 16384 + 10 {
            return Err(BAD);
        }
        self.input.extend_from_slice(bytes);
        Ok(())
    }

    fn upgraded(&mut self) -> Result<bool> {
        let Some(key) = &self.expected else {
            return Ok(true);
        };
        let Some(n) = self.input.windows(4).position(|b| b == b"\r\n\r\n") else {
            if self.input.len() > 8192 {
                return Err(BAD);
            }
            return Ok(false);
        };
        if n > 8192 {
            return Err(BAD);
        }
        let mut lines = core::str::from_utf8(&self.input[..n])
            .map_err(|_| BAD)?
            .split("\r\n");
        if !lines.next().is_some_and(|s| s.starts_with("HTTP/1.1 101 ")) {
            return Err("LiveKit rejected WebSocket upgrade");
        }
        let (mut accept, mut upgrade, mut connection) = (false, false, false);
        for line in lines {
            let (k, v) = line.split_once(':').ok_or(BAD)?;
            let v = v.trim();
            if k.eq_ignore_ascii_case("sec-websocket-accept") {
                if accept || v != key {
                    return Err(BAD);
                }
                accept = true;
            } else if k.eq_ignore_ascii_case("upgrade") {
                upgrade = v.eq_ignore_ascii_case("websocket");
            } else if k.eq_ignore_ascii_case("connection") {
                connection = v
                    .split(',')
                    .any(|s| s.trim().eq_ignore_ascii_case("upgrade"));
            } else if k.eq_ignore_ascii_case("sec-websocket-extensions")
                || k.eq_ignore_ascii_case("sec-websocket-protocol")
            {
                return Err(BAD);
            }
        }
        if !accept || !upgrade || !connection {
            return Err(BAD);
        }
        self.expected = None;
        self.input.drain(..n + 4);
        Ok(true)
    }

    pub fn event(&mut self) -> Result<Option<Event>> {
        if !self.upgraded()? {
            return Ok(None);
        }
        loop {
            let b = &self.input;
            if b.len() < 2 {
                return Ok(None);
            }
            let last = b[0] & 128 != 0;
            let op = b[0] & 15;
            if b[0] & 112 != 0 || b[1] & 128 != 0 || op >= 8 && (!last || b[1] > 125) {
                return Err(BAD);
            }
            let (head, n) = match b[1] {
                126 if b.len() < 4 => return Ok(None),
                127 if b.len() < 10 => return Ok(None),
                126 => (4, u16::from_be_bytes([b[2], b[3]]) as usize),
                127 => (
                    10,
                    usize::try_from(u64::from_be_bytes(b[2..10].try_into().unwrap()))
                        .map_err(|_| BAD)?,
                ),
                n => (2, n as usize),
            };
            if n > LIMIT || head == 4 && n < 126 || head == 10 && n <= 65535 {
                return Err(BAD);
            }
            if b.len() < head + n {
                return Ok(None);
            }
            let part = &b[head..head + n];
            let event = match op {
                8 => return Err("LiveKit disconnected"),
                9 => Some(Event::Ping(part.to_vec())),
                10 => None,
                2 if self.continuation.is_none() => {
                    if last {
                        Some(Event::Data(part.to_vec()))
                    } else {
                        self.continuation = Some(part.to_vec());
                        None
                    }
                }
                0 => {
                    let mut whole = self.continuation.take().ok_or(BAD)?;
                    if whole.len() + n > LIMIT {
                        return Err(BAD);
                    }
                    whole.extend_from_slice(part);
                    if last {
                        Some(Event::Data(whole))
                    } else {
                        self.continuation = Some(whole);
                        None
                    }
                }
                _ => return Err(BAD),
            };
            self.input[..head + n].fill(0);
            self.input.drain(..head + n);
            if event.is_some() {
                return Ok(event);
            }
        }
    }
}

pub fn frame(op: u8, bytes: &[u8], mask: [u8; 4]) -> Result<Vec<u8>> {
    if bytes.len() > LIMIT || op >= 8 && bytes.len() > 125 {
        return Err(BAD);
    }
    let mut v = Vec::with_capacity(bytes.len() + 14);
    v.push(128 | op);
    match bytes.len() {
        n @ 0..=125 => v.push(128 | n as u8),
        n @ 126..=65535 => {
            v.push(254);
            v.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            v.push(255);
            v.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    v.extend_from_slice(&mask);
    v.extend(bytes.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incremental_upgrade_and_fragmented_data() {
        let endpoint = Endpoint::parse("wss://sfu.test:443/demo/").unwrap();
        let (wire, mut ws) = endpoint.upgrade(b"the sample nonce", "a.b.c").unwrap();
        assert!(wire.starts_with(b"GET /demo/rtc?"));
        let mut bytes=b"HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, upgrade\r\nUpgrade: WebSocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x02\x01a\x89\x01z\x80\x01b".to_vec();
        let mut events = 0;
        for b in bytes.drain(..) {
            ws.feed(&[b]).unwrap();
            match ws.event().unwrap() {
                Some(Event::Ping(v)) => {
                    assert_eq!(v, b"z");
                    events += 1;
                }
                Some(Event::Data(v)) => {
                    assert_eq!(v, b"ab");
                    events += 1;
                }
                None => {}
            }
        }
        assert_eq!(events, 2);
        ws.feed(&[0x82, 0x80]).unwrap();
        assert!(ws.event().is_err());
    }
    #[test]
    fn no_redirect_or_header_injection() {
        for url in [
            "ws://a",
            "wss://a/p?x",
            "wss://x@y",
            "wss://a/../x",
            "wss://a/\r\n",
        ] {
            assert!(Endpoint::parse(url).is_err());
        }
        let ep = Endpoint::parse("wss://a").unwrap();
        assert!(ep.upgrade(&[0; 16], "a\nb").is_err());
        let (_, mut ws) = ep.upgrade(&[0; 16], "a").unwrap();
        ws.feed(b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere\r\n\r\n")
            .unwrap();
        assert!(ws.event().is_err());
    }
}
