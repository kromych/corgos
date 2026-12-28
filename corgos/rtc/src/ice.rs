//! One controlling ICE agent for a co-located, ICE-lite SFU. Only send
//! connectivity checks to the authenticated signaling peer's IPv4 address.
use crate::Result;
use alloc::{format, string::String, vec::Vec};
use core::net::Ipv4Addr;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

pub fn candidate(line: &str, peer: u32) -> Option<u16> {
    let mut fields = line.strip_prefix("candidate:")?.split_ascii_whitespace();
    let _foundation = fields.next()?;
    if fields.next()? != "1" || !fields.next()?.eq_ignore_ascii_case("udp") {
        return None;
    }
    fields.next()?.parse::<u32>().ok()?;
    let addr = fields.next()?.parse::<Ipv4Addr>().ok()?;
    let port = fields.next()?.parse::<u16>().ok()?;
    if u32::from(addr) != peer || port < 1024 || fields.next()? != "typ" || fields.next()? != "host"
    {
        return None;
    }
    Some(port)
}

fn attr(v: &mut Vec<u8>, kind: u16, data: &[u8]) {
    v.extend_from_slice(&kind.to_be_bytes());
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
    v.resize(v.len().next_multiple_of(4), 0);
}
fn fingerprint(data: &[u8]) -> [u8; 4] {
    let mut crc = u32::MAX;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = crc >> 1 ^ (0xedb88320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    (!crc ^ 0x5354554e).to_be_bytes()
}

fn length(packet: &mut [u8], n: usize) {
    packet[2..4].copy_from_slice(&((n - 20) as u16).to_be_bytes());
}

fn sign(v: &mut Vec<u8>, password: &str) {
    let mut h = Hmac::<Sha1>::new_from_slice(password.as_bytes()).unwrap();
    let n = v.len();
    length(v, n + 24);
    h.update(v);
    attr(v, 8, &h.finalize().into_bytes());
    length(v, n + 32);
    let crc = fingerprint(v);
    attr(v, 0x8028, &crc);
}

fn authenticated(data: &[u8], id: &[u8; 12], password: &str, request: Option<&str>) -> bool {
    if data.len() < 44
        || data.len() > 2048
        || data[0..2] != [u8::from(request.is_none()), 1]
        || data[4..8] != COOKIE
        || data[8..20] != *id
        || u16::from_be_bytes([data[2], data[3]]) as usize + 20 != data.len()
    {
        return false;
    }
    let mut off = 20;
    let mut mapped = false;
    let mut named = false;
    while data.len() >= off + 4 {
        let kind = u16::from_be_bytes([data[off], data[off + 1]]);
        let n = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
        let end = off + 4 + n;
        if end > data.len() {
            return false;
        }
        if kind == 0x20 && n == 8 && data[off + 5] == 1 {
            mapped = true;
        }
        if let (6, Some(user)) = (kind, request) {
            if named || &data[off + 4..end] != user.as_bytes() {
                return false;
            }
            named = true;
        }
        if kind == 8 {
            if (if request.is_some() { !named } else { !mapped }) || n != 20 {
                return false;
            }
            let mut h = Hmac::<Sha1>::new_from_slice(password.as_bytes()).unwrap();
            h.update(&data[..2]);
            h.update(&((end - 20) as u16).to_be_bytes());
            h.update(&data[4..off]);
            if h.verify_slice(&data[off + 4..end]).is_err() {
                return false;
            }
            return data.len() == end
                || (data.len() == end + 8
                    && data[end..end + 4] == [0x80, 0x28, 0, 4]
                    && data[end + 4..] == fingerprint(&data[..end]));
        }
        off = end.next_multiple_of(4);
    }
    false
}

pub struct Ice {
    username: String,
    password: String,
    tie: [u8; 8],
    id: Option<[u8; 12]>,
    pub connected: bool,
    sent: u8,
    next: u64,
    since: u64,
}

impl Ice {
    pub fn new(remote: &str, local: &str, password: &str, tie: [u8; 8], now: u64) -> Self {
        Self {
            username: format!("{remote}:{local}"),
            password: password.into(),
            tie,
            id: None,
            connected: false,
            sent: 0,
            next: 0,
            since: now,
        }
    }

    pub fn check(&mut self, now: u64, random: fn(&mut [u8])) -> Result<Option<Vec<u8>>> {
        if now.saturating_sub(self.since) > if self.connected { 15000 } else { 6000 } {
            return Err("ICE connectivity or consent timed out");
        }
        if now < self.next {
            return Ok(None);
        }
        if self.id.is_none() || self.connected {
            let mut id = [0; 12];
            random(&mut id);
            self.id = Some(id);
        }
        let mut v = Vec::with_capacity(128);
        v.extend_from_slice(&[0, 1, 0, 0]);
        v.extend_from_slice(&COOKIE);
        v.extend_from_slice(&self.id.unwrap());
        attr(&mut v, 6, self.username.as_bytes());
        attr(&mut v, 0x24, &0x6effffffu32.to_be_bytes());
        attr(&mut v, 0x802a, &self.tie);
        if !self.connected {
            attr(&mut v, 0x25, &[]);
        }
        sign(&mut v, &self.password);
        self.next = now
            + if self.connected {
                4000
            } else {
                150 << self.sent.min(3)
            };
        self.sent = self.sent.saturating_add(1);
        Ok(Some(v))
    }
    /// LiveKit's publisher transport can use full ICE even if its
    /// subscriber uses ICE-lite. Only answer an authenticated binding check
    /// from the already selected address and port.
    pub fn response(&self, src: (u32, u16), data: &[u8], password: &str) -> Option<Vec<u8>> {
        let id: &[u8; 12] = data.get(8..20)?.try_into().ok()?;
        let (remote, local) = self.username.split_once(':')?;
        if !authenticated(data, id, password, Some(&format!("{local}:{remote}"))) {
            return None;
        }
        let mut out = data[..20].to_vec();
        out[0] = 1;
        let mut mapped = [0; 8];
        mapped[1] = 1;
        mapped[2..4].copy_from_slice(&(src.1 ^ 0x2112).to_be_bytes());
        mapped[4..8].copy_from_slice(&(src.0 ^ u32::from_be_bytes(COOKIE)).to_be_bytes());
        attr(&mut out, 0x20, &mapped);
        sign(&mut out, password);
        Some(out)
    }
    pub fn reply(&mut self, now: u64, data: &[u8]) -> bool {
        if self
            .id
            .is_some_and(|id| authenticated(data, &id, &self.password, None))
        {
            self.id = None;
            self.since = now;
            self.connected = true;
            self.next = now + 4000;
            return true;
        }
        false
    }
}
impl Drop for Ice {
    fn drop(&mut self) {
        let mut secret = core::mem::take(&mut self.password).into_bytes();
        secret.fill(0);
        core::hint::black_box(secret);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incoming_binding_requires_the_local_credential_and_exact_username() {
        let addr = (0x7f000001, 7000);
        let mut a = Ice::new("remote", "local", "right", [1; 8], 0);
        let b = Ice::new("local", "remote", "second", [2; 8], 0);
        let check = a.check(0, |id| id.fill(3)).unwrap().unwrap();
        assert!(a.response(addr, &check, "right").is_none());
        assert!(b.response(addr, &check, "wrong").is_none());
        let ok = b.response(addr, &check, "right").unwrap();
        assert!(a.reply(3, &ok));
    }
    #[test]
    fn bind_checks_to_endpoint_and_transaction() {
        let peer = 0x0a000202;
        let line = "candidate:1 1 udp 2130706431 10.0.2.2 7882 typ host";
        assert_eq!(candidate(line, peer), Some(7882));
        assert_eq!(candidate(line, peer + 1), None);
        let mut ice = Ice::new("peer", "local", "password", [1; 8], 0);
        let req = ice.check(0, |v| v.fill(3)).unwrap().unwrap();
        let mut response = req[..20].to_vec();
        response[0] = 1;
        attr(&mut response, 0x20, &[0, 1, 2, 3, 4, 5, 6, 7]);
        sign(&mut response, "password");
        for i in 0..response.len() {
            response[i] ^= 1;
            assert!(!ice.reply(1, &response));
            response[i] ^= 1;
        }
        assert!(ice.reply(2, &response));
        assert!(!ice.reply(3, &response));
        assert!(ice.check(16000, |_| {}).is_err());
    }
}
