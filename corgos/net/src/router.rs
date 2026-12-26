//! RFC 1812 IPv4 routing table, O(1) L2 neighbor cache, and zero-allocation fast-path
//! packet forwarding (`#![forbid(unsafe_code)]`, `no_std + alloc`).
//!
//! Designed to run directly on incoming Ethernet frames before handing local traffic to
//! `smoltcp`: forwarded IPv4 unicast packets undergo header validation, longest-prefix-match
//! lookup, TTL decrement, RFC 1624 incremental header checksum update, and L2 MAC rewrite
//! in place without heap allocation.
//!
//! Limitations: IPv4 only; up to 32 routes and 128 neighbor cache entries; does not fragment
//! packets exceeding egress MTU (1500 B).

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const ETH_HDR_LEN: usize = 14;
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const IPV4_MIN_HDR_LEN: usize = 20;
pub const MAX_ROUTES: usize = 32;
pub const NEIGH_CAP: usize = 128; // power of two
const NEIGH_TTL_NS: u64 = 300_000_000_000; // 5 minutes

#[inline]
pub fn prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix_len)
    }
}

/// Single IPv4 routing table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Route {
    pub network: u32,
    pub prefix_len: u8,
    pub mask: u32,
    pub gateway: Option<[u8; 4]>,
    pub nic_idx: u8,
    pub is_connected: bool,
    pub metric: u16,
}

/// Longest-prefix-match result for an IPv4 destination address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteMatch {
    pub nic_idx: usize,
    pub next_hop: [u8; 4],
    pub is_connected: bool,
}

/// Bounded IPv4 Longest-Prefix-Match (LPM) routing table kept sorted by
/// `(Reverse(prefix_len), metric)` for first-match lookup.
#[derive(Debug, Clone, Default)]
pub struct RouteTable {
    entries: Vec<Ipv4Route>,
}

impl RouteTable {
    pub fn new() -> Self {
        Self {
            entries: Vec::with_capacity(16),
        }
    }

    pub fn entries(&self) -> &[Ipv4Route] {
        &self.entries
    }

    /// Replace connected subnet and optional default gateway routes for `nic_idx`.
    pub fn sync_interface(
        &mut self,
        nic_idx: usize,
        ip: [u8; 4],
        prefix_len: u8,
        gateway: Option<[u8; 4]>,
        metric: u16,
    ) {
        let ni = nic_idx as u8;
        self.entries
            .retain(|r| !(r.nic_idx == ni && (r.is_connected || (r.prefix_len == 0 && r.metric >= 100))));
        if ip == [0, 0, 0, 0] || prefix_len == 0 {
            return;
        }
        let mask = prefix_mask(prefix_len);
        let net = u32::from_be_bytes(ip) & mask;
        if self.entries.len() < MAX_ROUTES {
            self.entries.push(Ipv4Route {
                network: net,
                prefix_len,
                mask,
                gateway: None,
                nic_idx: ni,
                is_connected: true,
                metric,
            });
        }
        if let Some(gw) = gateway {
            if gw != [0, 0, 0, 0] && self.entries.len() < MAX_ROUTES {
                self.entries.push(Ipv4Route {
                    network: 0,
                    prefix_len: 0,
                    mask: 0,
                    gateway: Some(gw),
                    nic_idx: ni,
                    is_connected: false,
                    metric: 100u16.saturating_add(metric),
                });
            }
        }
        self.entries
            .sort_unstable_by(|a, b| b.prefix_len.cmp(&a.prefix_len).then(a.metric.cmp(&b.metric)));
    }

    /// Insert or replace a static IPv4 route.
    pub fn add_static(
        &mut self,
        dst: [u8; 4],
        prefix_len: u8,
        gateway: Option<[u8; 4]>,
        nic_idx: usize,
        metric: u16,
    ) -> bool {
        if prefix_len > 32 {
            return false;
        }
        let mask = prefix_mask(prefix_len);
        let net = u32::from_be_bytes(dst) & mask;
        let ni = nic_idx as u8;
        self.entries
            .retain(|r| !(r.network == net && r.prefix_len == prefix_len && !r.is_connected));
        if self.entries.len() >= MAX_ROUTES {
            return false;
        }
        self.entries.push(Ipv4Route {
            network: net,
            prefix_len,
            mask,
            gateway,
            nic_idx: ni,
            is_connected: false,
            metric,
        });
        self.entries
            .sort_unstable_by(|a, b| b.prefix_len.cmp(&a.prefix_len).then(a.metric.cmp(&b.metric)));
        true
    }

    /// Remove a static route matching `(dst, prefix_len)`.
    pub fn del_static(&mut self, dst: [u8; 4], prefix_len: u8) -> bool {
        let mask = prefix_mask(prefix_len);
        let net = u32::from_be_bytes(dst) & mask;
        let before = self.entries.len();
        self.entries
            .retain(|r| !(r.network == net && r.prefix_len == prefix_len && !r.is_connected));
        self.entries.len() != before
    }

    /// Perform RFC 1812 Longest Prefix Match for `dst_ip`.
    #[inline]
    pub fn lookup(&self, dst_ip: [u8; 4]) -> Option<RouteMatch> {
        let dst = u32::from_be_bytes(dst_ip);
        for r in &self.entries {
            if (dst & r.mask) == r.network {
                return Some(RouteMatch {
                    nic_idx: r.nic_idx as usize,
                    next_hop: r.gateway.unwrap_or(dst_ip),
                    is_connected: r.is_connected,
                });
            }
        }
        None
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NeighborEntry {
    pub valid: bool,
    pub is_static: bool,
    pub nic_idx: u8,
    pub ip: u32,
    pub mac: [u8; 6],
    pub updated_ns: u64,
}

/// Fixed-size open-addressed `(nic_idx, ipv4)` -> `mac` neighbor cache with O(1) lookup.
#[derive(Clone)]
pub struct NeighborTable {
    slots: [NeighborEntry; NEIGH_CAP],
}

impl Default for NeighborTable {
    fn default() -> Self {
        Self::new()
    }
}

impl NeighborTable {
    pub const fn new() -> Self {
        Self {
            slots: [NeighborEntry {
                valid: false,
                is_static: false,
                nic_idx: 0,
                ip: 0,
                mac: [0; 6],
                updated_ns: 0,
            }; NEIGH_CAP],
        }
    }

    #[inline]
    fn hash(nic_idx: u8, ip: u32) -> usize {
        ((ip ^ ((nic_idx as u32).wrapping_mul(0x9E37_79B1))).wrapping_mul(0x85EB_CA6B)) as usize
            & (NEIGH_CAP - 1)
    }

    /// Insert or refresh a `(nic_idx, ip) -> mac` mapping.
    pub fn insert(&mut self, nic_idx: usize, ip: [u8; 4], mac: [u8; 6], now_ns: u64, is_static: bool) {
        if ip == [0, 0, 0, 0] || (mac[0] & 1) != 0 || mac == [0; 6] {
            return;
        }
        let ni = nic_idx as u8;
        let ip_be = u32::from_be_bytes(ip);
        let start = Self::hash(ni, ip_be);
        let mut victim = start;
        let mut oldest = u64::MAX;

        for step in 0..8usize {
            let idx = (start + step) & (NEIGH_CAP - 1);
            let e = &mut self.slots[idx];
            if !e.valid || (e.nic_idx == ni && e.ip == ip_be) {
                e.valid = true;
                e.is_static = is_static || (e.valid && e.is_static);
                e.nic_idx = ni;
                e.ip = ip_be;
                e.mac = mac;
                e.updated_ns = now_ns;
                return;
            }
            if !e.is_static && e.updated_ns < oldest {
                oldest = e.updated_ns;
                victim = idx;
            }
        }
        let e = &mut self.slots[victim];
        *e = NeighborEntry {
            valid: true,
            is_static,
            nic_idx: ni,
            ip: ip_be,
            mac,
            updated_ns: now_ns,
        };
    }

    /// Look up the Ethernet MAC for `(nic_idx, ip)`.
    #[inline]
    pub fn lookup(&self, nic_idx: usize, ip: [u8; 4], now_ns: u64) -> Option<[u8; 6]> {
        let ni = nic_idx as u8;
        let ip_be = u32::from_be_bytes(ip);
        let start = Self::hash(ni, ip_be);
        for step in 0..8usize {
            let e = &self.slots[(start + step) & (NEIGH_CAP - 1)];
            if !e.valid {
                return None;
            }
            if e.nic_idx == ni && e.ip == ip_be {
                if e.is_static || now_ns.saturating_sub(e.updated_ns) <= NEIGH_TTL_NS {
                    return Some(e.mac);
                }
                return None;
            }
        }
        None
    }

    /// Passively learn sender L2/L3 bindings from incoming ARP frames.
    pub fn learn_from_arp(&mut self, nic_idx: usize, frame: &[u8], now_ns: u64) {
        if frame.len() < 42 {
            return;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        if ethertype != ETHERTYPE_ARP {
            return;
        }
        // Hardware type Ethernet (1), protocol IPv4 (0x0800), HLEN=6, PLEN=4.
        if frame[14] != 0 || frame[15] != 1 || frame[16] != 0x08 || frame[17] != 0x00 {
            return;
        }
        if frame[18] != 6 || frame[19] != 4 {
            return;
        }
        let op = u16::from_be_bytes([frame[20], frame[21]]);
        if op != 1 && op != 2 {
            return;
        }
        let mut sha = [0u8; 6];
        sha.copy_from_slice(&frame[22..28]);
        let spa = [frame[28], frame[29], frame[30], frame[31]];
        self.insert(nic_idx, spa, sha, now_ns, false);
    }

    pub fn format_table(&self, nic_names: &[&str]) -> String {
        let mut out = String::new();
        for e in &self.slots {
            if !e.valid {
                continue;
            }
            let ip = e.ip.to_be_bytes();
            let dev = nic_names.get(e.nic_idx as usize).copied().unwrap_or("eth?");
            let state = if e.is_static { "PERMANENT" } else { "REACHABLE" };
            out.push_str(&format!(
                "{}.{}.{}.{} dev {} lladdr {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} {}\n",
                ip[0], ip[1], ip[2], ip[3], dev,
                e.mac[0], e.mac[1], e.mac[2], e.mac[3], e.mac[4], e.mac[5], state
            ));
        }
        out
    }
}

/// Decision produced by the IPv4 fast-path classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardDecision {
    /// Deliver to local `smoltcp` stack on the ingress interface.
    Local,
    /// Frame header has been rewritten in place; transmit directly on `egress_nic`.
    Forward { egress_nic: usize },
    /// Route exists, but L2 MAC for `next_hop` on `egress_nic` is not yet cached.
    NeedArp { egress_nic: usize, next_hop: [u8; 4] },
    /// IPv4 TTL was `<= 1`; drop and optionally send ICMP Time Exceeded.
    DropTtlExpired,
    /// No route matched destination IPv4 address.
    DropNoRoute,
    /// Malformed IPv4 header or checksum error.
    DropMalformed,
}

/// Verify RFC 1071 16-bit ones'-complement checksum over an IPv4 header slice.
#[inline]
pub fn ipv4_header_checksum_valid(hdr: &[u8]) -> bool {
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i + 1 < hdr.len() {
        sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum == 0xFFFF
}

/// Decrement IPv4 TTL by 1 and update header checksum in place via RFC 1624 incremental update.
///
/// Caller must guarantee `ipv4_hdr.len() >= 20` and `ipv4_hdr[8] > 1`.
#[inline]
pub fn decrement_ttl_incremental(ipv4_hdr: &mut [u8]) {
    let old_ttl = ipv4_hdr[8];
    let proto = ipv4_hdr[9];
    let old_word = u16::from_be_bytes([old_ttl, proto]) as u32;
    let new_ttl = old_ttl - 1;
    ipv4_hdr[8] = new_ttl;
    let new_word = u16::from_be_bytes([new_ttl, proto]) as u32;
    let old_csum = u16::from_be_bytes([ipv4_hdr[10], ipv4_hdr[11]]) as u32;
    // RFC 1624 Eq. 3: HC' = ~(~HC + ~m + m')
    let mut sum = (!old_csum & 0xFFFF) + (!old_word & 0xFFFF) + new_word;
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    let new_csum = (!sum & 0xFFFF) as u16;
    let bytes = new_csum.to_be_bytes();
    ipv4_hdr[10] = bytes[0];
    ipv4_hdr[11] = bytes[1];
}

/// Return `true` if `ip` is non-routable local/broadcast/multicast/loopback.
#[inline]
fn is_non_routable_dst(ip: [u8; 4], local_ips: &[([u8; 4], u8)]) -> bool {
    if ip[0] == 127 || ip[0] >= 224 || ip == [0, 0, 0, 0] || ip == [255, 255, 255, 255] {
        return true;
    }
    let dst_u32 = u32::from_be_bytes(ip);
    for &(lip, plen) in local_ips {
        if lip == [0, 0, 0, 0] {
            continue;
        }
        if ip == lip {
            return true;
        }
        if plen > 0 && plen < 31 {
            let mask = prefix_mask(plen);
            let bcast = (u32::from_be_bytes(lip) & mask) | !mask;
            if dst_u32 == bcast {
                return true;
            }
        }
    }
    false
}

/// Inspect an incoming Ethernet frame on `ingress_nic`. If `forwarding_enabled` and the packet
/// is a routable unicast IPv4 packet destined elsewhere, rewrite L2 MACs, decrement TTL, and
/// incrementally update the IPv4 header checksum directly in `frame`.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn try_forward_ipv4_in_place(
    ingress_nic: usize,
    ingress_mac: [u8; 6],
    frame: &mut [u8],
    forwarding_enabled: bool,
    local_ips: &[([u8; 4], u8)],
    egress_macs: &[[u8; 6]],
    routes: &RouteTable,
    neighbors: &NeighborTable,
    now_ns: u64,
) -> ForwardDecision {
    if !forwarding_enabled || frame.len() < ETH_HDR_LEN + IPV4_MIN_HDR_LEN {
        return ForwardDecision::Local;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV4 {
        return ForwardDecision::Local;
    }
    // Only forward frames addressed to this ingress NIC's unicast MAC.
    if frame[0..6] != ingress_mac {
        return ForwardDecision::Local;
    }
    let ver_ihl = frame[ETH_HDR_LEN];
    let version = ver_ihl >> 4;
    let ihl = ((ver_ihl & 0x0F) as usize) * 4;
    if version != 4 || ihl < IPV4_MIN_HDR_LEN || ETH_HDR_LEN + ihl > frame.len() {
        return ForwardDecision::DropMalformed;
    }
    let src_ip = [
        frame[ETH_HDR_LEN + 12],
        frame[ETH_HDR_LEN + 13],
        frame[ETH_HDR_LEN + 14],
        frame[ETH_HDR_LEN + 15],
    ];
    let dst_ip = [
        frame[ETH_HDR_LEN + 16],
        frame[ETH_HDR_LEN + 17],
        frame[ETH_HDR_LEN + 18],
        frame[ETH_HDR_LEN + 19],
    ];
    if is_non_routable_dst(dst_ip, local_ips) {
        return ForwardDecision::Local;
    }
    // RFC 1812 §5.3.7: drop packets with invalid/bogon source addresses (loopback, multicast, broadcast).
    if src_ip[0] == 127 || src_ip[0] >= 224 || src_ip == [255, 255, 255, 255] {
        return ForwardDecision::DropMalformed;
    }
    let total_len = u16::from_be_bytes([frame[ETH_HDR_LEN + 2], frame[ETH_HDR_LEN + 3]]) as usize;
    if total_len < ihl || ETH_HDR_LEN + total_len > frame.len() {
        return ForwardDecision::DropMalformed;
    }
    if !ipv4_header_checksum_valid(&frame[ETH_HDR_LEN..ETH_HDR_LEN + ihl]) {
        return ForwardDecision::DropMalformed;
    }
    let ttl = frame[ETH_HDR_LEN + 8];
    if ttl <= 1 {
        return ForwardDecision::DropTtlExpired;
    }
    let Some(rm) = routes.lookup(dst_ip) else {
        return ForwardDecision::DropNoRoute;
    };
    if rm.nic_idx >= egress_macs.len() {
        return ForwardDecision::DropNoRoute;
    }
    // Avoid hairpinning back onto the exact same NIC unless explicitly routed via gateway.
    if rm.nic_idx == ingress_nic && rm.is_connected {
        return ForwardDecision::DropNoRoute;
    }
    let Some(dst_mac) = neighbors.lookup(rm.nic_idx, rm.next_hop, now_ns) else {
        return ForwardDecision::NeedArp {
            egress_nic: rm.nic_idx,
            next_hop: rm.next_hop,
        };
    };
    decrement_ttl_incremental(&mut frame[ETH_HDR_LEN..ETH_HDR_LEN + ihl]);
    frame[0..6].copy_from_slice(&dst_mac);
    frame[6..12].copy_from_slice(&egress_macs[rm.nic_idx]);
    ForwardDecision::Forward {
        egress_nic: rm.nic_idx,
    }
}

/// Build a 42-byte Ethernet ARP Request frame asking for `target_ip`.
pub fn build_arp_request(src_mac: [u8; 6], src_ip: [u8; 4], target_ip: [u8; 4]) -> [u8; 42] {
    let mut f = [0u8; 42];
    f[0..6].fill(0xFF);
    f[6..12].copy_from_slice(&src_mac);
    f[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    f[14..16].copy_from_slice(&1u16.to_be_bytes()); // Ethernet
    f[16..18].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    f[18] = 6;
    f[19] = 4;
    f[20..22].copy_from_slice(&1u16.to_be_bytes()); // ARP Request
    f[22..28].copy_from_slice(&src_mac);
    f[28..32].copy_from_slice(&src_ip);
    f[38..42].copy_from_slice(&target_ip);
    f
}

/// Build an Ethernet + IPv4 + ICMP Time Exceeded (Type 11, Code 0) frame for a TTL-expired packet.
pub fn build_icmp_time_exceeded(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    orig_frame: &[u8],
) -> Option<Vec<u8>> {
    if orig_frame.len() < ETH_HDR_LEN + IPV4_MIN_HDR_LEN {
        return None;
    }
    let ihl = ((orig_frame[ETH_HDR_LEN] & 0x0F) as usize) * 4;
    if ihl < IPV4_MIN_HDR_LEN || ETH_HDR_LEN + ihl > orig_frame.len() {
        return None;
    }
    let orig_src = [
        orig_frame[ETH_HDR_LEN + 12],
        orig_frame[ETH_HDR_LEN + 13],
        orig_frame[ETH_HDR_LEN + 14],
        orig_frame[ETH_HDR_LEN + 15],
    ];
    let quote_len = (ihl + 8).min(orig_frame.len() - ETH_HDR_LEN);
    let icmp_len = 8 + quote_len;
    let ip_total = IPV4_MIN_HDR_LEN + icmp_len;
    let mut pkt = alloc::vec![0u8; ETH_HDR_LEN + ip_total];

    pkt[0..6].copy_from_slice(&dst_mac);
    pkt[6..12].copy_from_slice(&src_mac);
    pkt[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

    let ip = &mut pkt[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_MIN_HDR_LEN];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_total as u16).to_be_bytes());
    ip[6] = 0x40; // DF
    ip[8] = 64;
    ip[9] = 1; // ICMP
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&orig_src);
    let ip_csum = ones_complement_checksum(ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let icmp = &mut pkt[ETH_HDR_LEN + IPV4_MIN_HDR_LEN..];
    icmp[0] = 11; // Time Exceeded
    icmp[1] = 0; // TTL exceeded in transit
    icmp[8..8 + quote_len].copy_from_slice(&orig_frame[ETH_HDR_LEN..ETH_HDR_LEN + quote_len]);
    let icmp_csum = ones_complement_checksum(icmp);
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());
    Some(pkt)
}

#[inline]
pub fn ones_complement_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4_udp_frame(
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        ttl: u8,
    ) -> Vec<u8> {
        let mut f = alloc::vec![0u8; 60];
        f[0..6].copy_from_slice(&dst_mac);
        f[6..12].copy_from_slice(&src_mac);
        f[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        let ip = &mut f[14..34];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&46u16.to_be_bytes());
        ip[8] = ttl;
        ip[9] = 17; // UDP
        ip[12..16].copy_from_slice(&src_ip);
        ip[16..20].copy_from_slice(&dst_ip);
        let csum = ones_complement_checksum(ip);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());
        f
    }

    #[test]
    fn rfc1624_incremental_ttl_matches_full_recompute() {
        for ttl in 2..=255u8 {
            let mut f = make_ipv4_udp_frame(
                [0x02, 0, 0, 0, 0, 1],
                [0x02, 0, 0, 0, 0, 2],
                [10, 0, 1, 2],
                [10, 0, 2, 2],
                ttl,
            );
            assert!(ipv4_header_checksum_valid(&f[14..34]));
            decrement_ttl_incremental(&mut f[14..34]);
            assert_eq!(f[14 + 8], ttl - 1);
            assert!(
                ipv4_header_checksum_valid(&f[14..34]),
                "incremental checksum invalid for ttl={ttl}"
            );
            let inc_csum = [f[24], f[25]];
            f[24] = 0;
            f[25] = 0;
            let full = ones_complement_checksum(&f[14..34]).to_be_bytes();
            assert_eq!(inc_csum, full, "mismatch at ttl={ttl}");
        }
    }

    #[test]
    fn lpm_routing_and_in_place_forwarding() {
        let mut rt = RouteTable::new();
        rt.sync_interface(0, [10, 0, 0, 1], 24, Some([10, 0, 0, 254]), 0);
        rt.sync_interface(1, [10, 0, 1, 1], 24, None, 1);
        assert!(rt.add_static([10, 0, 1, 128], 25, Some([10, 0, 1, 200]), 1, 5));

        let m_spec = rt.lookup([10, 0, 1, 130]).unwrap();
        assert_eq!(m_spec.nic_idx, 1);
        assert_eq!(m_spec.next_hop, [10, 0, 1, 200]);

        let m_conn = rt.lookup([10, 0, 1, 50]).unwrap();
        assert_eq!(m_conn.nic_idx, 1);
        assert_eq!(m_conn.next_hop, [10, 0, 1, 50]);

        let mut neigh = NeighborTable::new();
        let peer_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02];
        neigh.insert(1, [10, 0, 1, 50], peer_mac, 1000, false);

        let local_ips = [([10, 0, 0, 1], 24), ([10, 0, 1, 1], 24)];
        let macs = [[0x52, 0x54, 0, 0, 0, 1], [0x52, 0x54, 0, 0, 0, 2]];

        let mut pkt = make_ipv4_udp_frame(macs[0], [0x11; 6], [10, 0, 0, 50], [10, 0, 1, 50], 64);
        let dec = try_forward_ipv4_in_place(
            0, macs[0], &mut pkt, true, &local_ips, &macs, &rt, &neigh, 2000,
        );
        assert_eq!(dec, ForwardDecision::Forward { egress_nic: 1 });
        assert_eq!(&pkt[0..6], &peer_mac);
        assert_eq!(&pkt[6..12], &macs[1]);
        assert_eq!(pkt[14 + 8], 63);
        assert!(ipv4_header_checksum_valid(&pkt[14..34]));

        // Local IP stays local; TTL=1 drops with DropTtlExpired and builds valid ICMP.
        let mut local_pkt =
            make_ipv4_udp_frame(macs[0], [0x11; 6], [10, 0, 0, 50], [10, 0, 1, 1], 64);
        assert_eq!(
            try_forward_ipv4_in_place(
                0, macs[0], &mut local_pkt, true, &local_ips, &macs, &rt, &neigh, 2000,
            ),
            ForwardDecision::Local
        );

        let mut ttl1 =
            make_ipv4_udp_frame(macs[0], [0x11; 6], [10, 0, 0, 50], [10, 0, 1, 50], 1);
        assert_eq!(
            try_forward_ipv4_in_place(
                0, macs[0], &mut ttl1, true, &local_ips, &macs, &rt, &neigh, 2000,
            ),
            ForwardDecision::DropTtlExpired
        );
        let icmp = build_icmp_time_exceeded(macs[0], [0x11; 6], [10, 0, 0, 1], &ttl1).unwrap();
        assert!(ipv4_header_checksum_valid(&icmp[14..34]));
        assert_eq!(icmp[34], 11);
    }
}
