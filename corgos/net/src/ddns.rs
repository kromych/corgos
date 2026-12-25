//! Dynamic DNS client protocols (`#![forbid(unsafe_code)]`):
//! - RFC 2136 DNS `UPDATE` (opcode 5) packet encoding and response parsing
//! - Optional RFC 2845 / RFC 4635 TSIG (`hmac-sha256`) record signing (under `tls` feature)
//! - DynDNS2 / HTTP(S) `/nic/update` request and response helpers
//! - `/etc/ddns.conf` key=value configuration parser
//!
//! Limitations: RFC 2136 supports IPv4 `A` RRset replacement/deletion over UDP/53;
//! TSIG supports `hmac-sha256` only.

#![forbid(unsafe_code)]

use crate::mdns::{encode_dns_name, DNS_CLASS_ANY, DNS_CLASS_IN, DNS_TYPE_A, DNS_TYPE_SOA};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const DNS_OPCODE_UPDATE: u16 = 5;
pub const DNS_TYPE_TSIG: u16 = 250;

/// Parsed `/etc/ddns.conf` configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DdnsConfig {
    pub protocol: String, // "mdns", "rfc2136", or "http"
    pub server: String,   // e.g. "192.168.1.1:53"
    pub zone: String,     // e.g. "lan"
    pub hostname: String, // e.g. "corgos.lan"
    pub ttl: u32,         // default 300
    pub url: String,      // HTTP(S) update URL (may contain `{ip}` and `{hostname}`)
    pub user: String,     // HTTP Basic auth username
    pub pass: String,     // HTTP Basic auth password
    pub tsig_name: String,
    pub tsig_secret_b64: String,
}

impl DdnsConfig {
    pub fn parse(text: &str) -> Self {
        let mut cfg = Self {
            ttl: 300,
            ..Self::default()
        };
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            match key {
                "protocol" => cfg.protocol = String::from(val),
                "server" => cfg.server = String::from(val),
                "zone" => cfg.zone = String::from(val),
                "hostname" => cfg.hostname = String::from(val),
                "ttl" => {
                    if let Ok(t) = val.parse::<u32>() {
                        cfg.ttl = t.clamp(10, 86400);
                    }
                }
                "url" => cfg.url = String::from(val),
                "user" => cfg.user = String::from(val),
                "pass" => cfg.pass = String::from(val),
                "tsig_name" => cfg.tsig_name = String::from(val),
                "tsig_key" | "tsig_secret" => cfg.tsig_secret_b64 = String::from(val),
                _ => {}
            }
        }
        cfg
    }
}

/// Build an RFC 2136 DNS `UPDATE` (opcode 5) packet replacing or deleting the `A` RRset
/// for `fqdn` inside `zone`. When `ip` is `Some(v4)`, deletes any prior `A` records and adds
/// the new `A` record with `ttl`; when `None`, deletes all `A` records for `fqdn`.
pub fn build_rfc2136_update(
    tx_id: u16,
    zone: &str,
    fqdn: &str,
    ip: Option<[u8; 4]>,
    ttl: u32,
) -> Result<Vec<u8>, &'static str> {
    let mut pkt = Vec::with_capacity(128);
    let flags: u16 = DNS_OPCODE_UPDATE << 11; // QR=0, OPCODE=5
    let upcount: u16 = if ip.is_some() { 2 } else { 1 };

    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&flags.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // ZOCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // PRCOUNT = 0
    pkt.extend_from_slice(&upcount.to_be_bytes()); // UPCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ADCOUNT = 0

    // Zone Section: ZNAME, ZTYPE=SOA(6), ZCLASS=IN(1)
    encode_dns_name(zone, &mut pkt)?;
    pkt.extend_from_slice(&DNS_TYPE_SOA.to_be_bytes());
    pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

    // Update RR 1: Delete existing A RRset for `fqdn` (RFC 2136 §2.5.2: CLASS=ANY, TTL=0, RDLEN=0).
    encode_dns_name(fqdn, &mut pkt)?;
    pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
    pkt.extend_from_slice(&DNS_CLASS_ANY.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    // Update RR 2: Add new A record (RFC 2136 §2.5.1: CLASS=IN, TTL=ttl, RDLEN=4, RDATA=ip).
    if let Some(addr) = ip {
        encode_dns_name(fqdn, &mut pkt)?;
        pkt.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&addr);
    }

    Ok(pkt)
}

/// Append an RFC 2845 / RFC 4635 TSIG (`hmac-sha256`) signature RR to an RFC 2136 packet.
#[cfg(feature = "tls")]
pub fn sign_rfc2136_tsig_sha256(
    pkt: &mut Vec<u8>,
    key_name: &str,
    secret: &[u8],
    unix_secs: u64,
    fudge_secs: u16,
) -> Result<(), &'static str> {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    if pkt.len() < 12 || secret.is_empty() {
        return Err("invalid packet or empty TSIG secret");
    }
    let orig_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let mut name_wire = Vec::new();
    encode_dns_name(&key_name.to_ascii_lowercase(), &mut name_wire)?;
    let mut alg_wire = Vec::new();
    encode_dns_name("hmac-sha256", &mut alg_wire)?;

    let t_hi = ((unix_secs >> 32) & 0xFFFF) as u16;
    let t_lo = (unix_secs & 0xFFFF_FFFF) as u32;

    // Build TSIG signing input: raw DNS message + TSIG variables (RFC 2845 §3.4.2).
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|_| "HMAC key init failed")?;
    mac.update(pkt);
    mac.update(&name_wire);
    mac.update(&DNS_CLASS_ANY.to_be_bytes());
    mac.update(&0u32.to_be_bytes()); // TTL = 0
    mac.update(&alg_wire);
    mac.update(&t_hi.to_be_bytes());
    mac.update(&t_lo.to_be_bytes());
    mac.update(&fudge_secs.to_be_bytes());
    mac.update(&0u16.to_be_bytes()); // Error = 0
    mac.update(&0u16.to_be_bytes()); // Other len = 0
    let tag = mac.finalize().into_bytes();

    // Increment ARCOUNT in the header.
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]).saturating_add(1);
    pkt[10..12].copy_from_slice(&arcount.to_be_bytes());

    // Append TSIG RR to the Additional section.
    let mut rdata = Vec::with_capacity(alg_wire.len() + 16 + tag.len());
    rdata.extend_from_slice(&alg_wire);
    rdata.extend_from_slice(&t_hi.to_be_bytes());
    rdata.extend_from_slice(&t_lo.to_be_bytes());
    rdata.extend_from_slice(&fudge_secs.to_be_bytes());
    rdata.extend_from_slice(&(tag.len() as u16).to_be_bytes());
    rdata.extend_from_slice(&tag);
    rdata.extend_from_slice(&orig_id.to_be_bytes());
    rdata.extend_from_slice(&0u16.to_be_bytes()); // Error
    rdata.extend_from_slice(&0u16.to_be_bytes()); // Other len

    pkt.extend_from_slice(&name_wire);
    pkt.extend_from_slice(&DNS_TYPE_TSIG.to_be_bytes());
    pkt.extend_from_slice(&DNS_CLASS_ANY.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes()); // TTL = 0
    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&rdata);
    Ok(())
}

/// Validate an RFC 2136 DNS `UPDATE` response header and return the 4-bit RCODE (`0` = NOERROR).
pub fn parse_rfc2136_response(pkt: &[u8], expected_tx_id: u16) -> Result<u8, &'static str> {
    if pkt.len() < 12 {
        return Err("truncated DNS response");
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if id != expected_tx_id {
        return Err("DNS transaction ID mismatch");
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return Err("DNS packet is not a response");
    }
    Ok((flags & 0x000F) as u8)
}

pub fn dns_rcode_name(rcode: u8) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        _ => "UNKNOWN",
    }
}

/// Encode bytes into standard RFC 4648 Base64 (used for HTTP Basic auth headers).
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Decode standard RFC 4648 Base64 (used for TSIG shared secrets in `/etc/ddns.conf`).
pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

/// Format an `Authorization: Basic ...` header value for DynDNS2 HTTP(S) updates.
pub fn format_basic_auth_header(user: &str, pass: &str) -> String {
    let creds = format!("{user}:{pass}");
    format!("Basic {}", encode_base64(creds.as_bytes()))
}

/// Expand `{hostname}` and `{ip}` template placeholders in a DDNS HTTP update URL.
pub fn expand_ddns_url(template: &str, hostname: &str, ip: [u8; 4]) -> String {
    let ip_str = format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
    template
        .replace("{hostname}", hostname)
        .replace("{ip}", &ip_str)
}

/// Classification of a DynDNS2 / DuckDNS HTTP response body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DdnsHttpOutcome {
    Good(String),
    NoChange(String),
    AuthError,
    NoHost,
    Failed(String),
}

pub fn parse_dyndns2_outcome(body: &str) -> DdnsHttpOutcome {
    let trimmed = body.trim();
    if trimmed.eq_ignore_ascii_case("OK") || trimmed.starts_with("good") {
        DdnsHttpOutcome::Good(String::from(trimmed))
    } else if trimmed.starts_with("nochg") {
        DdnsHttpOutcome::NoChange(String::from(trimmed))
    } else if trimmed.starts_with("badauth") || trimmed.eq_ignore_ascii_case("KO") {
        DdnsHttpOutcome::AuthError
    } else if trimmed.starts_with("nohost") || trimmed.starts_with("notfqdn") {
        DdnsHttpOutcome::NoHost
    } else {
        DdnsHttpOutcome::Failed(String::from(trimmed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2136_update_and_response() {
        let pkt = build_rfc2136_update(0x4242, "lan", "corgos.lan", Some([192, 168, 1, 23]), 300)
            .unwrap();
        assert_eq!(u16::from_be_bytes([pkt[0], pkt[1]]), 0x4242);
        assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]), 0x2800); // OPCODE 5
        assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), 1); // ZOCOUNT
        assert_eq!(u16::from_be_bytes([pkt[8], pkt[9]]), 2); // UPCOUNT
        assert_eq!(&pkt[pkt.len() - 4..], &[192, 168, 1, 23]);

        // Delete-only update has UPCOUNT = 1.
        let del = build_rfc2136_update(0x1111, "lan", "corgos.lan", None, 0).unwrap();
        assert_eq!(u16::from_be_bytes([del[8], del[9]]), 1);

        // Response parser checks TX ID, QR=1, and extracts RCODE.
        let mut resp = [0u8; 12];
        resp[0..2].copy_from_slice(&0x4242u16.to_be_bytes());
        resp[2..4].copy_from_slice(&0xA800u16.to_be_bytes()); // QR=1, OPCODE=5, RCODE=0
        assert_eq!(parse_rfc2136_response(&resp, 0x4242), Ok(0));
        assert_eq!(dns_rcode_name(0), "NOERROR");
        assert_eq!(dns_rcode_name(9), "NOTAUTH");
    }

    #[cfg(feature = "tls")]
    #[test]
    fn rfc2136_tsig_hmac_sha256_appends_additional_rr() {
        let mut pkt =
            build_rfc2136_update(0x1234, "lan", "node.lan", Some([10, 0, 2, 15]), 120).unwrap();
        let before_len = pkt.len();
        sign_rfc2136_tsig_sha256(&mut pkt, "ddns-key", b"super-secret-key", 1_700_000_000, 300)
            .unwrap();
        assert_eq!(u16::from_be_bytes([pkt[10], pkt[11]]), 1); // ARCOUNT incremented
        assert!(pkt.len() > before_len + 48);
    }

    #[test]
    fn base64_and_config_parsing() {
        let enc = encode_base64(b"admin:s3cr3t");
        assert_eq!(enc, "YWRtaW46czNjcjN0");
        assert_eq!(decode_base64(&enc).unwrap(), b"admin:s3cr3t");
        assert_eq!(
            format_basic_auth_header("admin", "s3cr3t"),
            "Basic YWRtaW46czNjcjN0"
        );
        let url = expand_ddns_url(
            "https://ddns.example/nic/update?hostname={hostname}&myip={ip}",
            "corgos.example",
            [192, 168, 1, 22],
        );
        assert_eq!(
            url,
            "https://ddns.example/nic/update?hostname=corgos.example&myip=192.168.1.22"
        );
        let cfg = DdnsConfig::parse(
            "# comment\nprotocol=rfc2136\nserver=192.168.1.1:53\nzone=lan\nhostname=corgos.lan\nttl=60\n",
        );
        assert_eq!(cfg.protocol, "rfc2136");
        assert_eq!(cfg.server, "192.168.1.1:53");
        assert_eq!(cfg.zone, "lan");
        assert_eq!(cfg.hostname, "corgos.lan");
        assert_eq!(cfg.ttl, 60);
        assert_eq!(
            parse_dyndns2_outcome("good 192.168.1.22"),
            DdnsHttpOutcome::Good(String::from("good 192.168.1.22"))
        );
        assert_eq!(parse_dyndns2_outcome("badauth"), DdnsHttpOutcome::AuthError);
    }
}
