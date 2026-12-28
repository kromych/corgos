//! DNS questions and bounded, terminal-safe answer rendering for nslookup.
use crate::mdns::{decode_dns_name, encode_dns_name};
use alloc::{format, string::String, vec::Vec};
use core::net::{Ipv4Addr, Ipv6Addr};

const TYPES: &[(&str, u16)] = &[
    ("A", 1),
    ("NS", 2),
    ("CNAME", 5),
    ("PTR", 12),
    ("MX", 15),
    ("TXT", 16),
    ("AAAA", 28),
];

pub fn question(id: u16, name: &str, kind: &str) -> Result<Vec<u8>, &'static str> {
    let &(_, qtype) = TYPES
        .iter()
        .find(|(s, _)| s.eq_ignore_ascii_case(kind))
        .ok_or("unsupported query type")?;
    if name.is_empty()
        || name.ends_with("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
    {
        return Err("invalid domain name");
    }
    let mut msg = Vec::from([0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    msg[..2].copy_from_slice(&id.to_be_bytes());
    encode_dns_name(name, &mut msg)?;
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    Ok(msg)
}

fn word(pkt: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes(pkt.get(i..i + 2)?.try_into().ok()?))
}

fn name(pkt: &[u8], i: usize) -> Option<(String, usize)> {
    let (mut s, end) = decode_dns_name(pkt, i)?;
    if s.len() > 253 || !s.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    // A null MX uses the DNS root as its exchange. Keep it visible.
    if s.is_empty() {
        s.push('.');
    }
    Some((s, end))
}

fn value(pkt: &[u8], kind: u16, start: usize, end: usize) -> Option<String> {
    let data = pkt.get(start..end)?;
    let domain = |at| {
        let (s, next) = name(pkt, at)?;
        (next == end).then_some(s)
    };
    Some(match kind {
        1 => format!("{}", Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?)),
        28 => format!("{}", Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?)),
        2 | 5 | 12 => domain(start)?,
        15 => format!("{} {}", word(pkt, start)?, domain(start + 2)?),
        16 if !data.is_empty() => {
            let mut s = String::new();
            let mut bytes = data;
            while let Some((&len, rest)) = bytes.split_first() {
                let (part, more) = rest.split_at_checked(len as usize)?;
                if !s.is_empty() {
                    s.push(' ');
                }
                s.push('"');
                for &ch in part {
                    s.extend(core::ascii::escape_default(ch).map(char::from));
                }
                s.push('"');
                bytes = more;
            }
            s
        }
        _ => return None,
    })
}

pub enum Reply {
    Ignore,
    Truncated,
    Answers(Vec<String>),
}

pub fn response(query: &[u8], pkt: &[u8]) -> Result<Reply, &'static str> {
    let bad = "malformed DNS response";
    if query.len() < 17
        || pkt.len() < query.len()
        || pkt[..2] != query[..2]
        || pkt[2] & 0xf8 != 0x80
        || word(pkt, 4) != Some(1)
        || !pkt[12..query.len()].eq_ignore_ascii_case(&query[12..])
    {
        return Ok(Reply::Ignore);
    }
    if pkt[2] & 2 != 0 {
        return Ok(Reply::Truncated);
    }
    if pkt[3] & 15 != 0 {
        return Err(crate::ddns::dns_rcode_name(pkt[3] & 15));
    }
    let mut records = Vec::new();
    let mut pos = query.len();
    for _ in 0..word(pkt, 6).ok_or(bad)? {
        let (owner, at) = name(pkt, pos).ok_or(bad)?;
        let kind = word(pkt, at).ok_or(bad)?;
        let start = at + 10;
        pos = start + word(pkt, at + 8).ok_or(bad)? as usize;
        if pos > pkt.len() {
            return Err(bad);
        }
        if word(pkt, at + 2) == Some(1) {
            if let Some(&(label, _)) = TYPES.iter().find(|(_, ty)| *ty == kind) {
                let text = value(pkt, kind, start, pos).ok_or(bad)?;
                records.push(format!("{owner}\t{label}\t{text}"));
            }
        }
    }
    if records.is_empty() {
        return Err("no matching records");
    }
    Ok(Reply::Answers(records))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_and_alias() {
        let q = question(31, "a.test.", "a").unwrap();
        let mut p = q.clone();
        p[2] = 0x81;
        p[7] = 2;
        p.extend_from_slice(b"\xc0\x0c\0\x05\0\x01\0\0\0\x60\0\x04\x01b\xc0\x0e");
        p.extend_from_slice(b"\xc0\x24\0\x01\0\x01\0\0\0\x60\0\x04\xc0\0\x02\x01");
        let Reply::Answers(rows) = response(&q, &p).unwrap() else {
            panic!()
        };
        assert_eq!(rows, ["a.test\tCNAME\tb.test", "b.test\tA\t192.0.2.1"]);
        for cut in 0..p.len() {
            assert!(!matches!(response(&q, &p[..cut]), Ok(Reply::Answers(_))));
        }
        p[1] ^= 1;
        assert!(matches!(response(&q, &p), Ok(Reply::Ignore)));
        p[1] ^= 1;
        p[13] = b'x';
        assert!(matches!(response(&q, &p), Ok(Reply::Ignore)));
    }

    #[test]
    fn errors_truncation_and_escaping() {
        let q = question(1, "a.test", "TXT").unwrap();
        let mut p = q.clone();
        p[2] = 0x83;
        assert!(matches!(response(&q, &p), Ok(Reply::Truncated)));
        p[2] = 0x81;
        p[3] = 3;
        assert_eq!(response(&q, &p).err(), Some("NXDOMAIN"));
        assert_eq!(value(b"\x02a\x1b", 16, 0, 3).unwrap(), r#""a\x1b""#);
        assert!(question(1, "bad..name", "A").is_err());
        assert!(value(b"\xc0\x00", 12, 0, 2).is_none());
    }

    #[test]
    fn record_payloads_consume_exactly_the_declared_data() {
        assert_eq!(value(b"\0\0\0", 15, 0, 3).unwrap(), "0 .");
        assert_eq!(value(b"\0", 16, 0, 1).unwrap(), "\"\"");
        assert_eq!(
            value(b"\x03one\x03two", 16, 0, 8).unwrap(),
            r#""one" "two""#
        );
        assert_eq!(
            value(&Ipv6Addr::LOCALHOST.octets(), 28, 0, 16).unwrap(),
            "::1"
        );
        assert!(value(b"\0\0\0", 15, 0, 2).is_none());
        assert!(value(b"\0\0\0", 12, 0, 2).is_none());
        assert!(value(b"", 16, 0, 0).is_none());
        assert!(value(b"\x02a", 16, 0, 2).is_none());
    }
}
