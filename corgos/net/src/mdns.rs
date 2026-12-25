//! RFC 6762 Multicast DNS (mDNS) wire codec for `.local` name announcement,
//! responder queries, and LAN peer resolution (`#![forbid(unsafe_code)]`).
//!
//! Operates over IPv4 multicast `224.0.0.251:5353` (Ethernet multicast
//! `01:00:5E:00:00:FB`). Encodes and decodes RFC 1035 DNS labels with pointer
//! decompression and bounds checks against malformed or cyclic pointers.
//!
//! Limitations: handles IPv4 `A` (type 1) and `ANY` (type 255) records only;
//! does not perform RFC 6762 §8.1 probe/conflict renaming or DNS-SD SRV/TXT.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const MDNS_MULTICAST_IPV4: [u8; 4] = [224, 0, 0, 251];
pub const MDNS_PORT: u16 = 5353;
pub const MDNS_DEFAULT_TTL: u32 = 120;

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_SOA: u16 = 6;
pub const DNS_TYPE_ANY: u16 = 255;
pub const DNS_CLASS_IN: u16 = 1;
pub const DNS_CLASS_ANY: u16 = 255;
pub const MDNS_CACHE_FLUSH_BIT: u16 = 0x8000;
pub const MDNS_QU_BIT: u16 = 0x8000;

/// Parsed mDNS question entry from an incoming query packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub unicast_response: bool,
}

/// Parsed IPv4 `A` resource record from an mDNS response packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsAnswerA {
    pub name: String,
    pub ip: [u8; 4],
    pub ttl: u32,
}

/// Normalize a host or domain name into its canonical `.local` FQDN (lowercase, no trailing dot).
pub fn canonical_mdns_fqdn(hostname: &str) -> String {
    let trimmed = hostname.trim().trim_end_matches('.');
    let mut lower = String::with_capacity(trimmed.len() + 6);
    for b in trimmed.bytes() {
        lower.push(b.to_ascii_lowercase() as char);
    }
    if lower.ends_with(".local") {
        lower
    } else if lower.is_empty() {
        String::from("corgos.local")
    } else {
        format!("{lower}.local")
    }
}

/// Return `true` if `name` targets the link-local `.local` mDNS namespace.
pub fn is_local_domain(name: &str) -> bool {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.len() <= 6 {
        return false;
    }
    trimmed[trimmed.len() - 6..].eq_ignore_ascii_case(".local")
}

/// Encode a dotted domain name into RFC 1035 wire labels terminated by a zero root label.
pub fn encode_dns_name(name: &str, out: &mut Vec<u8>) -> Result<(), &'static str> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return Ok(());
    }
    let mut total = 0usize;
    for label in trimmed.split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return Err("invalid DNS label length");
        }
        total += 1 + lb.len();
        if total >= 255 {
            return Err("DNS name exceeds 255 octets");
        }
        out.push(lb.len() as u8);
        out.extend_from_slice(lb);
    }
    out.push(0);
    Ok(())
}

/// Decode an RFC 1035 wire domain name starting at `offset`, following compression pointers
/// safely (bounded hop count to prevent pointer loops). Returns `(name, next_offset)`.
pub fn decode_dns_name(pkt: &[u8], offset: usize) -> Option<(String, usize)> {
    let mut cur = offset;
    let mut next_after_name = None;
    let mut out = String::new();
    let mut jumps = 0u8;

    loop {
        if cur >= pkt.len() {
            return None;
        }
        let len = pkt[cur];
        if len == 0 {
            let end = next_after_name.unwrap_or(cur + 1);
            return Some((out, end));
        }
        if (len & 0xC0) == 0xC0 {
            if cur + 1 >= pkt.len() || jumps >= 16 {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[cur + 1] as usize);
            if ptr >= pkt.len() {
                return None;
            }
            if next_after_name.is_none() {
                next_after_name = Some(cur + 2);
            }
            cur = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let llen = len as usize;
        cur += 1;
        if cur + llen > pkt.len() {
            return None;
        }
        let label = core::str::from_utf8(&pkt[cur..cur + llen]).ok()?;
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(label);
        if out.len() > 255 {
            return None;
        }
        cur += llen;
    }
}

/// Parse all questions from an incoming mDNS query packet (`QR == 0`, `OPCODE == 0`).
pub fn parse_mdns_queries(pkt: &[u8]) -> Vec<MdnsQuestion> {
    if pkt.len() < 12 {
        return Vec::new();
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // QR bit (0x8000) must be 0 (query) and OPCODE (bits 14..11) must be 0 (standard query).
    if (flags & 0xF800) != 0 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let mut off = 12usize;
    let mut out = Vec::new();
    for _ in 0..qdcount.min(32) {
        let Some((name, next)) = decode_dns_name(pkt, off) else {
            break;
        };
        if next + 4 > pkt.len() {
            break;
        }
        let qtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let raw_class = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        out.push(MdnsQuestion {
            name,
            qtype,
            qclass: raw_class & 0x7FFF,
            unicast_response: (raw_class & MDNS_QU_BIT) != 0,
        });
        off = next + 4;
    }
    out
}

/// Build an RFC 6762 mDNS query packet for an IPv4 `A` record of `fqdn`.
pub fn build_mdns_a_query(fqdn: &str, unicast_qu: bool) -> Result<Vec<u8>, &'static str> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ID = 0 per RFC 6762
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Flags = standard query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    encode_dns_name(fqdn, &mut pkt)?;
    pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
    let qclass = DNS_CLASS_IN | if unicast_qu { MDNS_QU_BIT } else { 0 };
    pkt.extend_from_slice(&qclass.to_be_bytes());
    Ok(pkt)
}

/// Build an RFC 6762 authoritative mDNS response containing IPv4 `A` records for `fqdn`.
pub fn build_mdns_a_response(
    fqdn: &str,
    ips: &[[u8; 4]],
    ttl: u32,
    cache_flush: bool,
) -> Result<Vec<u8>, &'static str> {
    if ips.is_empty() {
        return Err("no IPv4 addresses for mDNS response");
    }
    let mut pkt = Vec::with_capacity(64 + ips.len() * 16);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ID = 0
    pkt.extend_from_slice(&0x8400u16.to_be_bytes()); // QR=1, AA=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT = 0
    pkt.extend_from_slice(&(ips.len() as u16).to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    let rclass = DNS_CLASS_IN | if cache_flush { MDNS_CACHE_FLUSH_BIT } else { 0 };
    for (idx, ip) in ips.iter().enumerate() {
        if idx == 0 {
            encode_dns_name(fqdn, &mut pkt)?;
        } else {
            // Compression pointer back to offset 12 (first answer's encoded owner name).
            pkt.extend_from_slice(&0xC00Cu16.to_be_bytes());
        }
        pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&rclass.to_be_bytes());
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(ip);
    }
    Ok(pkt)
}

/// Parse IPv4 `A` records from the answer and additional sections of an mDNS response (`QR == 1`).
pub fn parse_mdns_a_answers(pkt: &[u8]) -> Vec<MdnsAnswerA> {
    if pkt.len() < 12 {
        return Vec::new();
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;

    let mut off = 12usize;
    for _ in 0..qdcount.min(32) {
        let Some((_, next)) = decode_dns_name(pkt, off) else {
            return Vec::new();
        };
        if next + 4 > pkt.len() {
            return Vec::new();
        }
        off = next + 4;
    }

    let mut out = Vec::new();
    let total_rr = ancount
        .saturating_add(nscount)
        .saturating_add(arcount)
        .min(64);
    for _ in 0..total_rr {
        let Some((name, next)) = decode_dns_name(pkt, off) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]) & 0x7FFF;
        let ttl = u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        if rdata_start + rdlen > pkt.len() {
            break;
        }
        if rtype == DNS_TYPE_A && rclass == DNS_CLASS_IN && rdlen == 4 {
            out.push(MdnsAnswerA {
                name,
                ip: [
                    pkt[rdata_start],
                    pkt[rdata_start + 1],
                    pkt[rdata_start + 2],
                    pkt[rdata_start + 3],
                ],
                ttl,
            });
        }
        off = rdata_start + rdlen;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mdns_query_and_response_roundtrip() {
        let q = build_mdns_a_query("corgos-9370.local", true).unwrap();
        let parsed_q = parse_mdns_queries(&q);
        assert_eq!(parsed_q.len(), 1);
        assert_eq!(parsed_q[0].name, "corgos-9370.local");
        assert_eq!(parsed_q[0].qtype, DNS_TYPE_A);
        assert_eq!(parsed_q[0].qclass, DNS_CLASS_IN);
        assert!(parsed_q[0].unicast_response);

        let resp = build_mdns_a_response(
            "corgos-9370.local",
            &[[192, 168, 1, 23], [192, 168, 1, 55]],
            120,
            true,
        )
        .unwrap();
        let answers = parse_mdns_a_answers(&resp);
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[0].name, "corgos-9370.local");
        assert_eq!(answers[0].ip, [192, 168, 1, 23]);
        assert_eq!(answers[0].ttl, 120);
        assert_eq!(answers[1].name, "corgos-9370.local");
        assert_eq!(answers[1].ip, [192, 168, 1, 55]);
    }

    #[test]
    fn mdns_domain_helpers_and_cycle_guard() {
        assert_eq!(canonical_mdns_fqdn("GPD-Micro"), "gpd-micro.local");
        assert_eq!(canonical_mdns_fqdn("box.local."), "box.local");
        assert!(is_local_domain("xps-8930.local"));
        assert!(is_local_domain("BOX.LOCAL."));
        assert!(!is_local_domain("example.com"));
        assert!(!is_local_domain(".local"));

        // Self-referential compression pointer at offset 12 must terminate and return None.
        let mut bad = alloc::vec![0u8; 16];
        bad[12] = 0xC0;
        bad[13] = 0x0C;
        assert!(decode_dns_name(&bad, 12).is_none());
    }
}
