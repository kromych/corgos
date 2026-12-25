//! libpcap 2.4 file format, fast BPF-style packet filtering, and Ethernet/ARP/IPv4/ICMP/TCP/UDP
//! packet decoder for `/bin/tcpdump` (`#![forbid(unsafe_code)]`, `no_std + alloc`).
//!
//! Used both by `netd` (zero-allocation [`CaptureFilter::matches`] check on the capture tap)
//! and by `/bin/tcpdump` (live decode, `-w` `.pcap` export, and `-r` offline `.pcap` playback).
//!
//! Limitations: decodes Ethernet II frames (`DLT_EN10MB = 1`), ARP, IPv4, ICMPv4, TCP, UDP
//! (with DNS/mDNS/DHCP/NTP annotations), and IPv6 header summary; does not reassemble IP
//! fragments or decode TLS application records.

#![forbid(unsafe_code)]

use crate::stack::parse_ipv4_literal;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const PCAP_MAGIC_LE: u32 = 0xA1B2_C3D4;
pub const PCAP_VERSION_MAJOR: u16 = 2;
pub const PCAP_VERSION_MINOR: u16 = 4;
pub const PCAP_LINKTYPE_ETHERNET: u32 = 1;
pub const PCAP_GLOBAL_HDR_LEN: usize = 24;
pub const PCAP_PKT_HDR_LEN: usize = 16;

pub const CAP_DIR_RX: u8 = 1;
pub const CAP_DIR_TX: u8 = 2;
pub const CAP_DIR_BOTH: u8 = CAP_DIR_RX | CAP_DIR_TX;

pub const CAP_PROTO_ANY: u8 = 0;
pub const CAP_PROTO_ICMP: u8 = 1;
pub const CAP_PROTO_TCP: u8 = 6;
pub const CAP_PROTO_UDP: u8 = 17;
pub const CAP_PROTO_ARP: u8 = 254;

pub const DEFAULT_SNAPLEN: u16 = 96;
pub const MAX_SNAPLEN: u16 = 1536;

/// Compact `#[repr(C)]` packet capture filter passed between `/bin/tcpdump` and `netd`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureFilter {
    /// Bitmask of interfaces (`0xFF` = any interface, `1 << idx` = specific NIC).
    pub nic_mask: u8,
    /// Protocol selector (`CAP_PROTO_ANY`, `CAP_PROTO_ICMP`, `CAP_PROTO_TCP`, `CAP_PROTO_UDP`, `CAP_PROTO_ARP`).
    pub proto: u8,
    /// Direction mask (`CAP_DIR_RX`, `CAP_DIR_TX`, or `CAP_DIR_BOTH`).
    pub dir_mask: u8,
    pub _pad: u8,
    /// Optional IPv4 host address filter in big-endian `u32` (`0` = any host).
    pub host_ip: u32,
    /// Optional TCP/UDP port filter (`0` = any port; matches source or destination).
    pub port: u16,
    /// Maximum captured bytes per packet (`64..=MAX_SNAPLEN`).
    pub snaplen: u16,
}

impl Default for CaptureFilter {
    fn default() -> Self {
        Self {
            nic_mask: 0xFF,
            proto: CAP_PROTO_ANY,
            dir_mask: CAP_DIR_BOTH,
            _pad: 0,
            host_ip: 0,
            port: 0,
            snaplen: DEFAULT_SNAPLEN,
        }
    }
}

impl CaptureFilter {
    /// Pack filter parameters into two IPC register words for `PosixOp::NetCapOpen`.
    pub fn to_ipc_words(&self) -> (u64, u64) {
        let w0 = (self.nic_mask as u64)
            | ((self.proto as u64) << 8)
            | ((self.dir_mask as u64) << 16)
            | ((self.snaplen as u64) << 32)
            | ((self.port as u64) << 48);
        let w1 = self.host_ip as u64;
        (w0, w1)
    }

    /// Decode filter parameters from two `PosixOp::NetCapOpen` IPC words.
    pub fn from_ipc_words(w0: u64, w1: u64) -> Self {
        let snap = ((w0 >> 32) & 0xFFFF) as u16;
        Self {
            nic_mask: (w0 & 0xFF) as u8,
            proto: ((w0 >> 8) & 0xFF) as u8,
            dir_mask: (((w0 >> 16) & 0xFF) as u8).clamp(1, CAP_DIR_BOTH),
            _pad: 0,
            host_ip: (w1 & 0xFFFF_FFFF) as u32,
            port: ((w0 >> 48) & 0xFFFF) as u16,
            snaplen: if snap == 0 {
                DEFAULT_SNAPLEN
            } else {
                snap.clamp(14, MAX_SNAPLEN)
            },
        }
    }

    /// Zero-allocation filter match executed on the `netd` packet tap hot path.
    #[inline]
    pub fn matches(&self, nic_idx: u8, dir: u8, frame: &[u8]) -> bool {
        if self.nic_mask != 0xFF && (self.nic_mask & (1u8 << nic_idx.min(7))) == 0 {
            return false;
        }
        if (self.dir_mask & dir) == 0 {
            return false;
        }
        if self.proto == CAP_PROTO_ANY && self.host_ip == 0 && self.port == 0 {
            return true;
        }
        if frame.len() < 14 {
            return false;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        if ethertype == 0x0806 {
            if self.port != 0 {
                return false;
            }
            if self.proto != CAP_PROTO_ANY && self.proto != CAP_PROTO_ARP {
                return false;
            }
            if self.host_ip != 0 {
                if frame.len() < 42 {
                    return false;
                }
                let spa = u32::from_be_bytes([frame[28], frame[29], frame[30], frame[31]]);
                let tpa = u32::from_be_bytes([frame[38], frame[39], frame[40], frame[41]]);
                return spa == self.host_ip || tpa == self.host_ip;
            }
            return true;
        }
        if ethertype != 0x0800 || frame.len() < 34 {
            return false;
        }
        let ihl = ((frame[14] & 0x0F) as usize) * 4;
        if ihl < 20 || 14 + ihl > frame.len() {
            return false;
        }
        let ip_proto = frame[23];
        if self.proto != CAP_PROTO_ANY && self.proto != ip_proto {
            return false;
        }
        if self.host_ip != 0 {
            let src = u32::from_be_bytes([frame[26], frame[27], frame[28], frame[29]]);
            let dst = u32::from_be_bytes([frame[30], frame[31], frame[32], frame[33]]);
            if src != self.host_ip && dst != self.host_ip {
                return false;
            }
        }
        if self.port != 0 {
            if (ip_proto != CAP_PROTO_TCP && ip_proto != CAP_PROTO_UDP) || 14 + ihl + 4 > frame.len()
            {
                return false;
            }
            let l4 = 14 + ihl;
            let sport = u16::from_be_bytes([frame[l4], frame[l4 + 1]]);
            let dport = u16::from_be_bytes([frame[l4 + 2], frame[l4 + 3]]);
            if sport != self.port && dport != self.port {
                return false;
            }
        }
        true
    }
}

/// Parse simple `tcpdump`-style filter expressions (`tcp`, `udp`, `icmp`, `arp`, `port N`,
/// `host A.B.C.D`, `in`, `out`, `and`).
pub fn parse_filter_tokens(tokens: &[&str], base: CaptureFilter) -> Result<CaptureFilter, &'static str> {
    let mut f = base;
    let mut i = 0usize;
    while i < tokens.len() {
        match tokens[i] {
            "and" | "&&" => i += 1,
            "tcp" => {
                f.proto = CAP_PROTO_TCP;
                i += 1;
            }
            "udp" => {
                f.proto = CAP_PROTO_UDP;
                i += 1;
            }
            "icmp" => {
                f.proto = CAP_PROTO_ICMP;
                i += 1;
            }
            "arp" => {
                f.proto = CAP_PROTO_ARP;
                i += 1;
            }
            "in" | "rx" => {
                f.dir_mask = CAP_DIR_RX;
                i += 1;
            }
            "out" | "tx" => {
                f.dir_mask = CAP_DIR_TX;
                i += 1;
            }
            "port" => {
                let val = tokens.get(i + 1).ok_or("missing port value")?;
                f.port = val.parse::<u16>().map_err(|_| "invalid port number")?;
                i += 2;
            }
            "host" => {
                let val = tokens.get(i + 1).ok_or("missing host IPv4")?;
                f.host_ip = parse_ipv4_literal(val).ok_or("invalid IPv4 host address")?;
                i += 2;
            }
            _ => return Err("unsupported filter token"),
        }
    }
    Ok(f)
}

/// Encode a 24-byte libpcap 2.4 global header (`DLT_EN10MB`).
pub fn encode_pcap_global_header(snaplen: u32) -> [u8; PCAP_GLOBAL_HDR_LEN] {
    let mut hdr = [0u8; PCAP_GLOBAL_HDR_LEN];
    hdr[0..4].copy_from_slice(&PCAP_MAGIC_LE.to_le_bytes());
    hdr[4..6].copy_from_slice(&PCAP_VERSION_MAJOR.to_le_bytes());
    hdr[6..8].copy_from_slice(&PCAP_VERSION_MINOR.to_le_bytes());
    hdr[16..20].copy_from_slice(&snaplen.to_le_bytes());
    hdr[20..24].copy_from_slice(&PCAP_LINKTYPE_ETHERNET.to_le_bytes());
    hdr
}

/// Encode a 16-byte libpcap 2.4 per-packet record header.
pub fn encode_pcap_pkt_header(
    ts_sec: u32,
    ts_usec: u32,
    incl_len: u32,
    orig_len: u32,
) -> [u8; PCAP_PKT_HDR_LEN] {
    let mut hdr = [0u8; PCAP_PKT_HDR_LEN];
    hdr[0..4].copy_from_slice(&ts_sec.to_le_bytes());
    hdr[4..8].copy_from_slice(&ts_usec.to_le_bytes());
    hdr[8..12].copy_from_slice(&incl_len.to_le_bytes());
    hdr[12..16].copy_from_slice(&orig_len.to_le_bytes());
    hdr
}

/// Parsed libpcap packet record slice from an offline `.pcap` file.
#[derive(Debug, Clone, Copy)]
pub struct PcapRecord<'a> {
    pub ts_sec: u32,
    pub ts_usec: u32,
    pub orig_len: u32,
    pub data: &'a [u8],
}

/// Parse a libpcap 2.4 byte slice into `(snaplen, records)`.
pub fn parse_pcap_bytes(raw: &[u8]) -> Result<(u32, Vec<PcapRecord<'_>>), &'static str> {
    if raw.len() < PCAP_GLOBAL_HDR_LEN {
        return Err("pcap file shorter than 24-byte header");
    }
    let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if magic != PCAP_MAGIC_LE {
        return Err("unsupported pcap magic (expected little-endian 0xa1b2c3d4)");
    }
    let snaplen = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let mut out = Vec::new();
    let mut off = PCAP_GLOBAL_HDR_LEN;
    while off + PCAP_PKT_HDR_LEN <= raw.len() {
        let ts_sec = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        let ts_usec = u32::from_le_bytes([raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7]]);
        let incl_len =
            u32::from_le_bytes([raw[off + 8], raw[off + 9], raw[off + 10], raw[off + 11]]) as usize;
        let orig_len =
            u32::from_le_bytes([raw[off + 12], raw[off + 13], raw[off + 14], raw[off + 15]]);
        off += PCAP_PKT_HDR_LEN;
        if off + incl_len > raw.len() {
            break;
        }
        out.push(PcapRecord {
            ts_sec,
            ts_usec,
            orig_len,
            data: &raw[off..off + incl_len],
        });
        off += incl_len;
    }
    Ok((snaplen, out))
}

fn format_tcp_flags(flags: u8) -> String {
    let mut s = String::new();
    if (flags & 0x02) != 0 {
        s.push('S');
    }
    if (flags & 0x01) != 0 {
        s.push('F');
    }
    if (flags & 0x04) != 0 {
        s.push('R');
    }
    if (flags & 0x08) != 0 {
        s.push('P');
    }
    if (flags & 0x20) != 0 {
        s.push('U');
    }
    if (flags & 0x10) != 0 {
        s.push('.');
    }
    if s.is_empty() {
        s.push_str("none");
    }
    s
}

fn well_known_udp_hint(sport: u16, dport: u16) -> &'static str {
    match (sport, dport) {
        (53, _) | (_, 53) => " DNS",
        (5353, _) | (_, 5353) => " mDNS",
        (67, _) | (68, _) | (_, 67) | (_, 68) => " BOOTP/DHCP",
        (123, _) | (_, 123) => " NTP",
        _ => "",
    }
}

/// Format a single captured Ethernet frame as a concise `tcpdump`-style summary line.
pub fn format_packet_line(
    ts_sec: u64,
    ts_usec: u32,
    nic_name: &str,
    dir: u8,
    orig_len: usize,
    data: &[u8],
    show_eth: bool,
) -> String {
    let dir_s = match dir {
        CAP_DIR_RX => "In ",
        CAP_DIR_TX => "Out",
        _ => "---",
    };
    let mut line = format!("{ts_sec:>5}.{ts_usec:06} {nic_name} {dir_s} ");
    if data.len() < 14 {
        line.push_str(&format!("truncated-eth len={orig_len}"));
        return line;
    }
    let ethertype = u16::from_be_bytes([data[12], data[13]]);
    if show_eth {
        line.push_str(&format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} > {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, ethertype {:#06x}, ",
            data[6], data[7], data[8], data[9], data[10], data[11],
            data[0], data[1], data[2], data[3], data[4], data[5],
            ethertype
        ));
    }

    match ethertype {
        0x0806 if data.len() >= 42 => {
            let op = u16::from_be_bytes([data[20], data[21]]);
            let spa = &data[28..32];
            let tpa = &data[38..42];
            match op {
                1 => line.push_str(&format!(
                    "ARP, Request who-has {}.{}.{}.{} tell {}.{}.{}.{}, length {}",
                    tpa[0], tpa[1], tpa[2], tpa[3], spa[0], spa[1], spa[2], spa[3], orig_len
                )),
                2 => line.push_str(&format!(
                    "ARP, Reply {}.{}.{}.{} is-at {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, length {}",
                    spa[0], spa[1], spa[2], spa[3],
                    data[22], data[23], data[24], data[25], data[26], data[27], orig_len
                )),
                _ => line.push_str(&format!("ARP, op={op}, length {orig_len}")),
            }
        }
        0x0800 if data.len() >= 34 => {
            let ihl = ((data[14] & 0x0F) as usize) * 4;
            let total_len = u16::from_be_bytes([data[16], data[17]]) as usize;
            let ttl = data[22];
            let proto = data[23];
            let src = &data[26..30];
            let dst = &data[30..34];
            let l4 = 14 + ihl;

            if proto == CAP_PROTO_TCP && l4 + 20 <= data.len() {
                let sport = u16::from_be_bytes([data[l4], data[l4 + 1]]);
                let dport = u16::from_be_bytes([data[l4 + 2], data[l4 + 3]]);
                let seq = u32::from_be_bytes([data[l4 + 4], data[l4 + 5], data[l4 + 6], data[l4 + 7]]);
                let ack = u32::from_be_bytes([data[l4 + 8], data[l4 + 9], data[l4 + 10], data[l4 + 11]]);
                let doff = ((data[l4 + 12] >> 4) as usize) * 4;
                let flags = data[l4 + 13];
                let win = u16::from_be_bytes([data[l4 + 14], data[l4 + 15]]);
                let pay_len = total_len.saturating_sub(ihl + doff);
                let fstr = format_tcp_flags(flags);
                line.push_str(&format!(
                    "IP {}.{}.{}.{}.{} > {}.{}.{}.{}.{}: Flags [{}], seq {}, ack {}, win {}, ttl {}, length {}",
                    src[0], src[1], src[2], src[3], sport,
                    dst[0], dst[1], dst[2], dst[3], dport,
                    fstr, seq, ack, win, ttl, pay_len
                ));
            } else if proto == CAP_PROTO_UDP && l4 + 8 <= data.len() {
                let sport = u16::from_be_bytes([data[l4], data[l4 + 1]]);
                let dport = u16::from_be_bytes([data[l4 + 2], data[l4 + 3]]);
                let ulen = u16::from_be_bytes([data[l4 + 4], data[l4 + 5]]).saturating_sub(8);
                let hint = well_known_udp_hint(sport, dport);
                line.push_str(&format!(
                    "IP {}.{}.{}.{}.{} > {}.{}.{}.{}.{}: UDP{hint}, ttl {}, length {}",
                    src[0], src[1], src[2], src[3], sport,
                    dst[0], dst[1], dst[2], dst[3], dport, ttl, ulen
                ));
            } else if proto == CAP_PROTO_ICMP && l4 + 8 <= data.len() {
                let icmp_type = data[l4];
                let icmp_code = data[l4 + 1];
                let desc = match (icmp_type, icmp_code) {
                    (8, 0) => format!(
                        "echo request, id {}, seq {}",
                        u16::from_be_bytes([data[l4 + 4], data[l4 + 5]]),
                        u16::from_be_bytes([data[l4 + 6], data[l4 + 7]])
                    ),
                    (0, 0) => format!(
                        "echo reply, id {}, seq {}",
                        u16::from_be_bytes([data[l4 + 4], data[l4 + 5]]),
                        u16::from_be_bytes([data[l4 + 6], data[l4 + 7]])
                    ),
                    (11, 0) => String::from("time exceeded in-transit"),
                    (3, c) => format!("dest unreachable (code {c})"),
                    _ => format!("type {icmp_type} code {icmp_code}"),
                };
                line.push_str(&format!(
                    "IP {}.{}.{}.{} > {}.{}.{}.{}: ICMP {}, ttl {}, length {}",
                    src[0], src[1], src[2], src[3],
                    dst[0], dst[1], dst[2], dst[3],
                    desc, ttl, total_len.saturating_sub(ihl)
                ));
            } else {
                line.push_str(&format!(
                    "IP {}.{}.{}.{} > {}.{}.{}.{}: proto {}, ttl {}, length {}",
                    src[0], src[1], src[2], src[3],
                    dst[0], dst[1], dst[2], dst[3],
                    proto, ttl, total_len
                ));
            }
        }
        0x86DD => line.push_str(&format!("IP6, length {orig_len}")),
        _ => line.push_str(&format!("ethertype {ethertype:#06x}, length {orig_len}")),
    }
    line
}

/// Format payload bytes as a `tcpdump -x` or `-X` hex (and optional ASCII) dump.
pub fn format_hex_dump(data: &[u8], with_ascii: bool) -> String {
    let mut out = String::new();
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + 16).min(data.len());
        out.push_str(&format!("    0x{off:04x}:  "));
        for i in 0..16usize {
            if off + i < end {
                out.push_str(&format!("{:02x}", data[off + i]));
            } else {
                out.push_str("  ");
            }
            if i % 2 == 1 {
                out.push(' ');
            }
        }
        if with_ascii {
            out.push(' ');
            for &b in &data[off..end] {
                let c = if (0x20..0x7F).contains(&b) { b as char } else { '.' };
                out.push(c);
            }
        }
        out.push('\n');
        off += 16;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_parsing_ipc_roundtrip_and_matching() {
        let f = parse_filter_tokens(
            &["udp", "and", "port", "5353", "and", "host", "10.0.1.5"],
            CaptureFilter::default(),
        )
        .unwrap();
        let (w0, w1) = f.to_ipc_words();
        assert_eq!(CaptureFilter::from_ipc_words(w0, w1), f);

        let mut frame = [0u8; 46];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&32u16.to_be_bytes());
        frame[22] = 64;
        frame[23] = CAP_PROTO_UDP;
        frame[26..30].copy_from_slice(&[10, 0, 1, 5]);
        frame[30..34].copy_from_slice(&[224, 0, 0, 251]);
        frame[34..36].copy_from_slice(&5353u16.to_be_bytes());
        frame[36..38].copy_from_slice(&5353u16.to_be_bytes());
        frame[38..40].copy_from_slice(&12u16.to_be_bytes());

        assert!(f.matches(0, CAP_DIR_RX, &frame));
        let line = format_packet_line(12, 345678, "eth0", CAP_DIR_RX, 46, &frame, false);
        assert!(line.contains("10.0.1.5.5353 > 224.0.0.251.5353: UDP mDNS"));

        // Non-matching host must fail filter.
        frame[26..30].copy_from_slice(&[10, 0, 1, 9]);
        assert!(!f.matches(0, CAP_DIR_RX, &frame));
    }

    #[test]
    fn pcap_file_encode_and_parse_roundtrip() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&encode_pcap_global_header(1536));
        let payload = [0xAAu8; 42];
        buf.extend_from_slice(&encode_pcap_pkt_header(1700000000, 123456, 42, 60));
        buf.extend_from_slice(&payload);

        let (snap, recs) = parse_pcap_bytes(&buf).unwrap();
        assert_eq!(snap, 1536);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].ts_sec, 1700000000);
        assert_eq!(recs[0].ts_usec, 123456);
        assert_eq!(recs[0].orig_len, 60);
        assert_eq!(recs[0].data, &payload);
    }
}
