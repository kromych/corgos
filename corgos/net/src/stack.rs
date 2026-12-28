//! `no_std + alloc` IPv4 TCP/UDP/ICMP/DNS/DHCPv4/ARP network stack built on `smoltcp 0.14.0`.
//!
//! Architecture:
//! - External NIC frames flow through [`VirtEthDevice`] (in-memory RX/TX Ethernet queues fed by
//!   VirtIO-Net interrupts or host tests)
//! - Local loopback (`127.0.0.1` / `0.0.0.0`) TCP and UDP sockets are routed in memory across
//!   POSIX processes without emitting Ethernet frames
//! - External IPv4 TCP, UDP, ICMPv4 Echo, DHCPv4, and DNS queries are driven by `smoltcp::iface::Interface`
//! - [`CorgosNetStack::poll_delay_ns`] exposes `smoltcp`'s next timer deadline for `SYS_EVENT_WAIT`
//!
//! Limitations: IPv4 only; fixed 512 KiB TCP buffers per direction (`TCP_BUF_SIZE`); DNS cache holds
//! up to 256 entries with a fixed 5-minute TTL and clears all entries when full.

use crate::mdns::{
    build_mdns_a_query, build_mdns_a_response, canonical_mdns_fqdn, is_local_domain,
    parse_mdns_a_answers, parse_mdns_queries, DNS_TYPE_A, DNS_TYPE_ANY, MDNS_DEFAULT_TTL,
    MDNS_MULTICAST_IPV4, MDNS_PORT,
};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{
    validate_hostname, EADDRINUSE, EAGAIN, EBADF, ECONNREFUSED, EINVAL, ENOENT, ENOTCONN, POLLHUP,
    EMSGSIZE, ENODEV, ETIMEDOUT, POLLERR, POLLIN, POLLNVAL, POLLOUT, SOCK_DGRAM, SOCK_STREAM, UDP_MAX_PAYLOAD,
};
use smoltcp::iface::{Config, Interface, PollIngressSingleResult, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, PacketMeta, RxToken, TxToken};
use smoltcp::socket::udp::UdpMetadata;
use smoltcp::socket::{dhcpv4, dns, icmp, tcp, udp};
pub use smoltcp::socket::dns::QueryHandle as DnsQueryHandle;
use smoltcp::time::Instant;
use smoltcp::wire::{
    DhcpOption, DnsQueryType, EthernetAddress, Icmpv4Packet, Icmpv4Repr, IpAddress, IpCidr,
    IpEndpoint, IpListenEndpoint, Ipv4Address,
};

pub const TCP_BUF_SIZE: usize = 524_288;
/// Outbound TCP handshake only. Established connections have no idle deadline.
pub const TCP_CONNECT_TIMEOUT_NS: u64 = 15_000_000_000;
/// Allow pending data and FINs to drain after the last descriptor closes.
pub const TCP_CLOSE_TIMEOUT_NS: u64 = 30_000_000_000;
/// Number of pre-armed `smoltcp` listening TCP sockets per bound listener port so
/// bursts of concurrent inbound connections never hit RST while keeping `Interface::poll` fast.
pub const TCP_LISTEN_BACKLOG: usize = 24;
/// Upper bound on a blocking name lookup, including retransmissions.
pub const DNS_TIMEOUT_NS: u64 = 30_000_000_000;
const DNS_CACHE_TTL_NS: u64 = 300_000_000_000; // 5-minute RFC 1035 resolver cache
const DNS_CACHE_MAX_ENTRIES: usize = 256;

pub const DEFAULT_LOCAL_IP: [u8; 4] = [10, 0, 2, 15];
pub const DEFAULT_GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];
pub const DEFAULT_DNS_IP: [u8; 4] = [10, 0, 2, 3];
pub const LOOPBACK_IP: [u8; 4] = [127, 0, 0, 1];

/// Fixed-capacity 2 KiB pooled Ethernet frame buffer (`Box<[u8; 2048]>` + active length).
/// Eliminates per-packet heap allocation, deallocation, and `memset` zeroing in `VirtEthDevice`.
pub struct FrameBuf {
    data: Box<[u8; 2048]>,
    len: usize,
}

impl FrameBuf {
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

impl core::ops::Deref for FrameBuf {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

impl AsRef<[u8]> for FrameBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

/// Pool of pre-allocated 2 KiB boxed frame buffers moved by pointer without 2 KiB copies.
#[allow(clippy::vec_box)]
type FramePool = Vec<Box<[u8; 2048]>>;

/// In-memory Ethernet device implementing `smoltcp::phy::Device` over RX/TX frame queues.
pub struct VirtEthDevice {
    pub rx_queue: VecDeque<FrameBuf>,
    pub tx_queue: VecDeque<FrameBuf>,
    free_rx_frames: FramePool,
    free_tx_frames: FramePool,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_csum_offload: bool,
    mtu: usize,
}

impl VirtEthDevice {
    pub fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(512),
            tx_queue: VecDeque::with_capacity(512),
            free_rx_frames: Vec::with_capacity(512),
            free_tx_frames: Vec::with_capacity(512),
            rx_packets: 0,
            tx_packets: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            rx_csum_offload: false,
            mtu,
        }
    }

    pub fn recycle_frame(&mut self, buf: FrameBuf) {
        if self.free_tx_frames.len() < 512 {
            self.free_tx_frames.push(buf.data);
        }
    }

    pub fn push_rx_slice(&mut self, frame: &[u8]) {
        let len = frame.len().min(2048);
        let mut data = self
            .free_rx_frames
            .pop()
            .unwrap_or_else(|| Box::new([0u8; 2048]));
        data[..len].copy_from_slice(&frame[..len]);
        self.rx_packets += 1;
        self.rx_bytes = self.rx_bytes.saturating_add(len as u64);
        self.rx_queue.push_back(FrameBuf { data, len });
    }

    pub fn push_rx_frame(&mut self, frame: impl AsRef<[u8]>) {
        self.push_rx_slice(frame.as_ref());
    }

    pub fn pop_tx_frame(&mut self) -> Option<FrameBuf> {
        self.tx_queue.pop_front()
    }
}

pub struct VirtRxToken<'a>(FrameBuf, &'a mut FramePool);
pub struct VirtTxToken<'a>(
    &'a mut VecDeque<FrameBuf>,
    &'a mut FramePool,
    &'a mut u64,
    &'a mut u64,
);

impl<'a> RxToken for VirtRxToken<'a> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let res = f(&self.0.data[..self.0.len]);
        if self.1.len() < 512 {
            self.1.push(self.0.data);
        }
        res
    }
}

impl<'a> TxToken for VirtTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let clamped = len.min(2048);
        let mut data = self.1.pop().unwrap_or_else(|| Box::new([0u8; 2048]));
        let res = f(&mut data[..clamped]);
        *self.2 += 1;
        *self.3 = (*self.3).saturating_add(clamped as u64);
        self.0.push_back(FrameBuf { data, len: clamped });
        res
    }
}

impl Device for VirtEthDevice {
    type RxToken<'a> = VirtRxToken<'a> where Self: 'a;
    type TxToken<'a> = VirtTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx_queue.pop_front()?;
        Some((
            VirtRxToken(frame, &mut self.free_rx_frames),
            VirtTxToken(
                &mut self.tx_queue,
                &mut self.free_tx_frames,
                &mut self.tx_packets,
                &mut self.tx_bytes,
            ),
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        // Always succeed inside `smoltcp::Interface::poll`: returning `None` triggers
        // `EgressError::Exhausted` after `smoltcp 0.14` has already cleared `Timer::FastRetransmit`
        // and `pending_fast_retransmit`, which can permanently stall a TCP socket. Lossless TX
        // backpressure is enforced in `netd` between `poll()` calls instead.
        Some(VirtTxToken(
            &mut self.tx_queue,
            &mut self.free_tx_frames,
            &mut self.tx_packets,
            &mut self.tx_bytes,
        ))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = Some(128);
        if self.rx_csum_offload {
            let mut cs = ChecksumCapabilities::default();
            cs.ipv4 = Checksum::Tx;
            cs.tcp = Checksum::Tx;
            cs.udp = Checksum::Tx;
            caps.checksum = cs;
        }
        caps
    }
}

#[derive(Clone)]
struct LoopDatagram {
    src_ip: u32,
    src_port: u16,
    data: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Receive {
    Consume,
    WholeDatagram,
    Peek,
}

enum SockBackend {
    LoopTcp {
        listening: bool,
        connected: bool,
        peer_sid: Option<u32>,
        accept_queue: VecDeque<u32>,
        rx_stream: VecDeque<u8>,
        /// Pool of external `smoltcp` TCP listeners when bound to `INADDR_ANY` (`0.0.0.0`).
        ext_listeners: Vec<SocketHandle>,
    },
    LoopUdp {
        rx_dgrams: VecDeque<LoopDatagram>,
    },
    SmolTcp(SocketHandle),
    /// Retain the descriptor and failure result without retaining TCP buffers.
    ConnectTimedOut,
    SmolUdp(SocketHandle),
}

/// Snapshot of one active TCP or UDP socket for `netstat` inspection.
#[derive(Debug, Clone, Copy, Default)]
pub struct SocketStatEntry {
    pub proto: u8, // 6=TCP, 17=UDP
    pub state: u8, // 1=CLOSED, 2=LISTEN, 3=SYN_SENT, 4=SYN_RECV, 5=ESTABLISHED, 6..11=FIN/CLOSE/TIME_WAIT
    pub local_ip: u32,
    pub local_port: u16,
    pub peer_ip: u32,
    pub peer_port: u16,
    pub rx_queued: u32,
    pub tx_queued: u32,
}

struct ManagedSocket {
    id: u32,
    sock_type: i32,
    local_ip: u32,
    local_port: u16,
    peer_ip: u32,
    peer_port: u16,
    backend: SockBackend,
}

struct Lookup {
    handle: dns::QueryHandle,
    // A single wire query can serve multiple independent blocking calls.
    deadlines: BTreeMap<u64, u64>,
}

struct Ping {
    owner: u64,
    dst: [u8; 4],
    seq: u16,
    deadline: u64,
    socket: Option<SocketHandle>, // released as soon as the echo arrives
}

pub const PING_TIMEOUT_NS: u64 = 2_000_000_000;

/// `smoltcp 0.14`-backed IPv4 network stack with DHCPv4, DNS cache, and BSD-style socket table.
pub struct CorgosNetStack {
    pub dev: VirtEthDevice,
    pub iface: Interface,
    pub sockets: SocketSet<'static>,
    tx_watermark: usize,
    tx_deferred: bool,
    dns_handle: SocketHandle,
    mdns_handle: SocketHandle,
    dhcp_handle: Option<SocketHandle>,
    hostname: String,
    dhcp_opt_hostname: String,
    mdns_responder_enabled: bool,
    local_ip: [u8; 4],
    gateway_ip: [u8; 4],
    fallback_ip: [u8; 4],
    fallback_gw: [u8; 4],
    dns_servers: Vec<[u8; 4]>,
    dhcp_configured: bool,
    dns_cache: BTreeMap<String, (u32, u64)>,
    lookups: BTreeMap<String, Lookup>,
    pub icmp_replies: u64,
    pings: Vec<Ping>,
    next_ping: u16,
    managed: Vec<Option<ManagedSocket>>,
    connecting: Vec<(u32, u64)>, // outbound socket ID and monotonic deadline
    closing_tcp: Vec<(SocketHandle, u64)>, // descriptor gone, bounded FIN drain
    next_ephemeral_port: u16,
}

/// Parse a literal dotted-quad IPv4 string (`"10.0.2.2"`) without any DNS query.
pub fn parse_ipv4_literal(host: &str) -> Option<u32> {
    let mut parts = [0u8; 4];
    let mut idx = 0usize;
    for seg in host.split('.') {
        if idx >= 4 {
            return None;
        }
        parts[idx] = seg.parse::<u8>().ok()?;
        idx += 1;
    }
    if idx == 4 {
        Some(u32::from_be_bytes(parts))
    } else {
        None
    }
}

impl CorgosNetStack {
    pub fn new(mac: [u8; 6], local_ip: [u8; 4], gateway_ip: [u8; 4]) -> Self {
        Self::new_with_dhcp(mac, local_ip, gateway_ip, false)
    }

    /// Create a `CorgosNetStack` with optional RFC 2131 DHCPv4 auto-configuration.
    ///
    /// When `enable_dhcp` is `true`, `smoltcp::socket::dhcpv4` immediately performs
    /// `DISCOVER -> OFFER -> REQUEST -> ACK` and updates IP, default gateway, and DNS servers
    /// dynamically (falling back to `local_ip`/`gateway_ip`/`DEFAULT_DNS_IP` until configured).
    pub fn new_with_dhcp(
        mac: [u8; 6],
        local_ip: [u8; 4],
        gateway_ip: [u8; 4],
        enable_dhcp: bool,
    ) -> Self {
        let mut dev = VirtEthDevice::new(1514);
        let config = Config::new(EthernetAddress(mac).into());
        let now = Instant::from_micros(0);
        let mut iface = Interface::new(config, &mut dev, now);
        if !enable_dhcp && local_ip != [0, 0, 0, 0] {
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(
                    IpAddress::Ipv4(Ipv4Address::from_octets(local_ip)),
                    24,
                ));
            });
            if gateway_ip != [0, 0, 0, 0] {
                let _ = iface
                    .routes_mut()
                    .add_default_ipv4_route(Ipv4Address::from_octets(gateway_ip));
            }
        }

        let mut sockets = SocketSet::new(vec![]);
        let dns_servers = [IpAddress::Ipv4(Ipv4Address::from_octets(DEFAULT_DNS_IP))];
        let dns_sock = dns::Socket::new(if enable_dhcp { &[] } else { &dns_servers }, vec![]);
        let dns_handle = sockets.add(dns_sock);

        let mdns_rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 8192]);
        let mdns_tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 8192]);
        let mut mdns_sock = udp::Socket::new(mdns_rx, mdns_tx);
        let _ = mdns_sock.bind(IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(Ipv4Address::from_octets(MDNS_MULTICAST_IPV4))),
            port: MDNS_PORT,
        });
        let mdns_handle = sockets.add(mdns_sock);
        let _ = iface.join_multicast_group(IpAddress::Ipv4(Ipv4Address::from_octets(
            MDNS_MULTICAST_IPV4,
        )));

        let dhcp_handle = if enable_dhcp {
            let mut ds = dhcpv4::Socket::new();
            const DEFAULT_OPT12: [DhcpOption<'static>; 1] = [DhcpOption {
                kind: 12,
                data: b"corgos",
            }];
            ds.set_outgoing_options(&DEFAULT_OPT12);
            Some(sockets.add(ds))
        } else {
            None
        };

        Self {
            dev,
            iface,
            sockets,
            tx_watermark: 0,
            tx_deferred: false,
            dns_handle,
            mdns_handle,
            dhcp_handle,
            hostname: String::from("corgos"),
            dhcp_opt_hostname: String::from("corgos"),
            mdns_responder_enabled: true,
            local_ip: if enable_dhcp { [0, 0, 0, 0] } else { local_ip },
            gateway_ip: if enable_dhcp { [0, 0, 0, 0] } else { gateway_ip },
            fallback_ip: local_ip,
            fallback_gw: gateway_ip,
            dns_servers: if enable_dhcp {
                Vec::new()
            } else {
                vec![DEFAULT_DNS_IP]
            },
            dhcp_configured: false,
            dns_cache: BTreeMap::new(),
            lookups: BTreeMap::new(),
            icmp_replies: 0,
            pings: Vec::new(),
            next_ping: 0,
            managed: Vec::new(),
            connecting: Vec::new(),
            closing_tcp: Vec::new(),
            next_ephemeral_port: 40000,
        }
    }

    pub fn local_ip(&self) -> [u8; 4] {
        self.local_ip
    }

    pub fn has_ipv4(&self) -> bool {
        self.local_ip != [0, 0, 0, 0] && !self.iface.ip_addrs().is_empty()
    }

    pub fn prefix_len(&self) -> u8 {
        self.iface
            .ip_addrs()
            .first()
            .map_or(0, |cidr| cidr.prefix_len())
    }

    /// Assign a static IPv4 CIDR address and optional default gateway, disabling DHCPv4 on
    /// this interface so static router configurations persist across polls.
    pub fn set_static_ipv4(&mut self, ip: [u8; 4], prefix_len: u8, gateway: Option<[u8; 4]>) {
        if let Some(dh) = self.dhcp_handle.take() {
            self.sockets.remove(dh);
        }
        let plen = prefix_len.clamp(1, 32);
        self.local_ip = ip;
        self.dhcp_configured = false;
        self.iface.update_ip_addrs(|addrs| {
            addrs.clear();
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::from_octets(ip)),
                plen,
            ));
        });
        if let Some(gw) = gateway {
            self.gateway_ip = gw;
            let _ = self
                .iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::from_octets(gw));
        } else {
            self.gateway_ip = [0, 0, 0, 0];
            self.iface.routes_mut().remove_default_ipv4_route();
        }
    }

    pub fn gateway_ip(&self) -> [u8; 4] {
        self.gateway_ip
    }

    pub fn primary_dns(&self) -> [u8; 4] {
        self.dns_servers.first().copied().unwrap_or([0, 0, 0, 0])
    }

    pub fn dns_servers(&self) -> &[[u8; 4]] {
        &self.dns_servers
    }

    pub fn dhcp_configured(&self) -> bool {
        self.dhcp_configured
    }

    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    /// Enable or disable authoritative mDNS query replies and announcements on this interface.
    ///
    /// When multiple NICs attach to the same broadcast subnet, only one NIC should answer
    /// `<hostname>.local` queries with `cache_flush=true` (RFC 6762 §10.2) to avoid flushing
    /// the preferred interface's IP out of LAN peers' caches. Passive `.local` answer caching
    /// remains active regardless of this flag.
    pub fn set_mdns_responder_enabled(&mut self, enabled: bool) {
        self.mdns_responder_enabled = enabled;
    }

    pub fn mdns_responder_enabled(&self) -> bool {
        self.mdns_responder_enabled
    }

    /// Apply RFC 2132 DHCPv4 Option 12 (Host Name) on the interface's DHCPv4 socket.
    fn apply_dhcp_hostname_option(&mut self) {
        let Some(dh) = self.dhcp_handle else {
            return;
        };
        if self.hostname == self.dhcp_opt_hostname {
            return;
        }
        let leaked_bytes: &'static [u8] =
            Box::leak(self.hostname.as_bytes().to_vec().into_boxed_slice());
        let opts: &'static [DhcpOption<'static>] = Box::leak(Box::new([DhcpOption {
            kind: 12,
            data: leaked_bytes,
        }]));
        self.sockets
            .get_mut::<dhcpv4::Socket>(dh)
            .set_outgoing_options(opts);
        self.dhcp_opt_hostname = self.hostname.clone();
    }

    /// Update this stack's hostname, DHCPv4 Option 12, and immediately emit an unsolicited
    /// mDNS announcement when an IPv4 address is configured.
    pub fn set_hostname(&mut self, name: &str, now_ns: u64) -> bool {
        if !validate_hostname(name) {
            return false;
        }
        if self.hostname == name {
            return true;
        }
        self.hostname = String::from(name);
        self.apply_dhcp_hostname_option();
        if self.mdns_responder_enabled && self.has_ipv4() {
            self.mdns_announce(now_ns);
        }
        true
    }

    /// Broadcast an unsolicited RFC 6762 mDNS `A` announcement for `<hostname>.local`.
    pub fn mdns_announce(&mut self, now_ns: u64) {
        if !self.has_ipv4() {
            return;
        }
        let ip = self.local_ip;
        self.mdns_announce_ips(&[ip], now_ns);
    }

    fn mdns_tx_meta(&self, endpoint: IpEndpoint) -> UdpMetadata {
        UdpMetadata {
            endpoint,
            local_address: Some(IpAddress::Ipv4(Ipv4Address::from_octets(self.local_ip))),
            meta: PacketMeta::default(),
        }
    }

    /// Broadcast an unsolicited RFC 6762 mDNS `A` announcement listing `ips` for `<hostname>.local`.
    pub fn mdns_announce_ips(&mut self, ips: &[[u8; 4]], now_ns: u64) {
        if !self.has_ipv4() || ips.is_empty() {
            return;
        }
        let fqdn = canonical_mdns_fqdn(&self.hostname);
        let Ok(pkt) = build_mdns_a_response(&fqdn, ips, MDNS_DEFAULT_TTL, true) else {
            return;
        };
        let ep = IpEndpoint::new(
            IpAddress::Ipv4(Ipv4Address::from_octets(MDNS_MULTICAST_IPV4)),
            MDNS_PORT,
        );
        let meta = self.mdns_tx_meta(ep);
        let sock = self.sockets.get_mut::<udp::Socket>(self.mdns_handle);
        if sock.can_send() {
            let _ = sock.send_slice(&pkt, meta);
        }
        self.poll(now_ns);
    }

    /// Send an RFC 6762 mDNS `A` query for `fqdn` (`*.local`) to `224.0.0.251:5353`.
    pub fn mdns_start_query(&mut self, fqdn: &str, now_ns: u64) -> Result<(), i32> {
        if !self.has_ipv4() {
            return Err(-ENOENT);
        }
        let pkt = build_mdns_a_query(fqdn, false).map_err(|_| -EINVAL)?;
        let ep = IpEndpoint::new(
            IpAddress::Ipv4(Ipv4Address::from_octets(MDNS_MULTICAST_IPV4)),
            MDNS_PORT,
        );
        let meta = self.mdns_tx_meta(ep);
        let sock = self.sockets.get_mut::<udp::Socket>(self.mdns_handle);
        sock.send_slice(&pkt, meta).map_err(|_| -EAGAIN)?;
        self.poll(now_ns);
        Ok(())
    }

    fn clear_lease(&mut self) {
        self.iface.update_ip_addrs(|addrs| addrs.clear());
        self.iface.routes_mut().remove_default_ipv4_route();
        self.local_ip = [0; 4];
        self.gateway_ip = [0; 4];
        self.set_dns_servers(&[]);
        self.dhcp_configured = false;
        self.retain_pings(|_| false);
        // A disconnected NIC stops receiving timer polls. A pending open
        // cannot finish on this address, but established sockets stay live.
        self.expire_connects(u64::MAX);
    }

    /// Bring up an external NIC (Wi-Fi, Ethernet, or USB NIC) with its hardware
    /// MAC address and start RFC 2131 DHCPv4 without discarding existing listening sockets
    /// (such as `sshd` bound to `0.0.0.0:22` before Wi-Fi association completes).
    pub fn activate_external_link(&mut self, mac: [u8; 6]) {
        self.iface.set_hardware_addr(EthernetAddress(mac).into());
        self.clear_lease();
        let _ = self.iface.join_multicast_group(IpAddress::Ipv4(
            Ipv4Address::from_octets(MDNS_MULTICAST_IPV4),
        ));
        self.dev.rx_queue.clear();
        self.dev.tx_queue.clear();
        self.tx_deferred = false;
        if let Some(h) = self.dhcp_handle {
            self.sockets.get_mut::<dhcpv4::Socket>(h).reset();
        } else {
            self.dhcp_handle = Some(self.sockets.add(dhcpv4::Socket::new()));
            self.dhcp_opt_hostname.clear();
        }
        self.apply_dhcp_hostname_option();
    }

    /// Clear interface IP configuration and pending frames when the active external NIC drops carrier.
    pub fn deactivate_external_link(&mut self) {
        // netd stops polling a disconnected NIC. These sockets no longer
        // have an owner and cannot finish the FIN exchange without a link.
        for (handle, _) in self.closing_tcp.drain(..) {
            self.sockets.remove(handle);
        }
        self.clear_lease();
        self.dev.rx_queue.clear();
        self.dev.tx_queue.clear();
        self.tx_deferred = false;
        if let Some(h) = self.dhcp_handle {
            self.sockets.get_mut::<dhcpv4::Socket>(h).reset();
        }
    }

    /// Configure upstream DNS servers explicitly (also called automatically upon DHCPv4 lease).
    pub fn set_dns_servers(&mut self, servers: &[[u8; 4]]) {
        if servers.is_empty() || self.dns_servers != servers {
            self.retain_lookups(|_, _| false);
        }
        self.dns_servers = servers.to_vec();
        let addrs: Vec<IpAddress> = servers
            .iter()
            .map(|&s| IpAddress::Ipv4(Ipv4Address::from_octets(s)))
            .collect();
        self.sockets
            .get_mut::<dns::Socket>(self.dns_handle)
            .update_servers(&addrs);
        self.dns_cache.clear();
    }

    /// Check the in-memory RFC 1035 / mDNS cache for an unexpired A-record entry (case-insensitive).
    pub fn dns_lookup_cached(&self, hostname: &str, now_ns: u64) -> Option<u32> {
        let key = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        self.dns_cache
            .get(&key)
            .and_then(|&(ip, exp)| if now_ns < exp { Some(ip) } else { None })
    }

    /// Insert a resolved IPv4 address into the DNS TTL cache with default TTL.
    pub fn dns_cache_insert(&mut self, hostname: &str, ipv4_be: u32, now_ns: u64) {
        self.dns_cache_insert_ttl(hostname, ipv4_be, now_ns, DNS_CACHE_TTL_NS);
    }

    /// Insert a resolved IPv4 address into the DNS cache with an explicit TTL in nanoseconds.
    pub fn dns_cache_insert_ttl(&mut self, hostname: &str, ipv4_be: u32, now_ns: u64, ttl_ns: u64) {
        if self.dns_cache.len() >= DNS_CACHE_MAX_ENTRIES {
            self.dns_cache.clear();
        }
        let key = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        self.dns_cache
            .insert(key, (ipv4_be, now_ns.saturating_add(ttl_ns)));
    }

    /// Ensure static fallback IP/route are applied if DHCP has not yet responded (QEMU VirtIO-Net).
    pub fn ensure_fallback_config(&mut self) {
        if !self.dhcp_configured && self.iface.ip_addrs().is_empty() {
            let ip = self.fallback_ip;
            let gw = self.fallback_gw;
            self.local_ip = ip;
            self.gateway_ip = gw;
            if self.dns_servers.is_empty() {
                self.set_dns_servers(&[DEFAULT_DNS_IP]);
            }
            self.iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(
                    IpAddress::Ipv4(Ipv4Address::from_octets(ip)),
                    24,
                ));
            });
            let _ = self
                .iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::from_octets(gw));
        }
    }

    /// Start an asynchronous RFC 1035 IPv4 A-record DNS query via `smoltcp::socket::dns`.
    pub fn dns_start(&mut self, hostname: &str, now_ns: u64) -> Result<dns::QueryHandle, i32> {
        let qh = self.start_query(hostname)?;
        self.poll(now_ns);
        Ok(qh)
    }

    fn start_query(&mut self, hostname: &str) -> Result<dns::QueryHandle, i32> {
        let cx = self.iface.context();
        let sock = self.sockets.get_mut::<dns::Socket>(self.dns_handle);
        sock.start_query(cx, hostname, DnsQueryType::A).map_err(|err| match err {
            dns::StartQueryError::NoFreeSlot => -corgos_abi::posix::ENOSPC,
            dns::StartQueryError::InvalidName | dns::StartQueryError::NameTooLong => -EINVAL,
        })
    }

    /// Release an outstanding query on timeout or cancellation. A completed
    /// dns_poll has already released its handle.
    pub fn dns_cancel(&mut self, qh: dns::QueryHandle) {
        self.sockets.get_mut::<dns::Socket>(self.dns_handle).cancel_query(qh);
    }

    /// Poll an in-flight `smoltcp` DNS query: `Ok(Some(ipv4_be))` when resolved, `Ok(None)` while
    /// still waiting for UDP reply, or `Err(-ENOENT)` on `NXDOMAIN` or failure.
    pub fn dns_poll(&mut self, qh: dns::QueryHandle, now_ns: u64) -> Result<Option<u32>, i32> {
        self.poll(now_ns);
        self.query_result(qh)
    }

    fn query_result(&mut self, qh: dns::QueryHandle) -> Result<Option<u32>, i32> {
        let sock = self.sockets.get_mut::<dns::Socket>(self.dns_handle);
        match sock.get_query_result(qh) {
            Ok(addrs) => {
                if let Some(addr) = addrs.iter().next() {
                    let IpAddress::Ipv4(v4) = addr;
                    return Ok(Some(u32::from_be_bytes(v4.octets())));
                }
                Err(-ENOENT)
            }
            Err(dns::GetQueryResultError::Pending) => Ok(None),
            Err(dns::GetQueryResultError::Failed) => Err(-ENOENT),
        }
    }

    pub fn has_lookups(&self) -> bool {
        !self.lookups.is_empty()
    }

    pub fn resolving(&self, host: &str) -> bool {
        self.lookups.contains_key(host)
    }

    fn retain_lookups(&mut self, keep: impl Fn(u64, u64) -> bool) -> bool {
        let mut changed = false;
        self.lookups.retain(|_, lookup| {
            let before = lookup.deadlines.len();
            lookup.deadlines.retain(|&owner, end| keep(owner, *end));
            changed |= before != lookup.deadlines.len();
            if lookup.deadlines.is_empty() {
                self.sockets.get_mut::<dns::Socket>(self.dns_handle).cancel_query(lookup.handle);
                return false;
            }
            true
        });
        changed
    }

    /// Cancellation is idempotent. A stale caller cannot cancel a newer
    /// query reusing the same smoltcp slot.
    pub fn cancel_lookup(&mut self, owner: u64) {
        self.retain_lookups(|id, _| id != owner);
    }

    /// A nonzero deadline starts or joins a lookup. A poll (zero deadline)
    /// never starts fresh work, even after failure, link loss or cancellation.
    pub fn resolve_dns(
        &mut self, host: &str, owner: u64, deadline: u64, now: u64,
    ) -> Result<Option<u32>, i32> {
        if deadline != 0 {
            if deadline <= now {
                return Err(-ETIMEDOUT);
            }
            if let Some(lookup) = self.lookups.get_mut(host) {
                lookup.deadlines.entry(owner).or_insert(deadline);
            } else {
                let handle = self.start_query(host)?;
                let deadlines = BTreeMap::from([(owner, deadline)]);
                self.lookups.insert(String::from(host), Lookup { handle, deadlines });
            }
        }
        // Poll can invalidate the lease or expire the last waiter. Fetch
        // the wire handle only after that, and never use it after completion.
        self.poll(now);
        let lookup = self.lookups.get(host).ok_or(-ENOENT)?;
        if !lookup.deadlines.contains_key(&owner) {
            return Err(-ENOENT);
        }
        let result = self.query_result(lookup.handle);
        if result != Ok(None) {
            self.lookups.remove(host);
            if let Ok(Some(ip)) = result {
                self.dns_cache_insert(host, ip, now);
            }
        }
        result
    }

    fn now_instant(now_ns: u64) -> Instant {
        Instant::from_micros((now_ns / 1000) as i64)
    }

    fn alloc_port(&mut self) -> u16 {
        let p = self.next_ephemeral_port;
        self.next_ephemeral_port = if p >= 60000 { 40000 } else { p + 1 };
        p
    }

    fn alloc_udp_port(&mut self) -> Result<u16, i32> {
        // At most one distinct port per managed socket can be occupied.
        for _ in 0..=self.managed.len().min(20_000) {
            let port = self.alloc_port();
            if !self.managed.iter().flatten().any(|s| s.sock_type == SOCK_DGRAM && s.local_port == port) {
                return Ok(port);
            }
        }
        Err(-EADDRINUSE)
    }

    fn is_loopback_ip(&self, ip: u32) -> bool {
        ip == 0 || ip == u32::from_be_bytes(LOOPBACK_IP)
    }

    pub fn set_rx_checksum_offload(&mut self, enabled: bool) {
        self.dev.rx_csum_offload = enabled;
    }

    pub fn ingest_rx_frame(&mut self, frame: impl AsRef<[u8]>) {
        self.dev.push_rx_frame(frame);
    }

    pub fn ingest_rx_slice(&mut self, frame: &[u8]) {
        self.dev.push_rx_slice(frame);
    }

    pub fn pop_tx_frame(&mut self) -> Option<FrameBuf> {
        self.dev.pop_tx_frame()
    }

    pub fn recycle_frame(&mut self, frame: FrameBuf) {
        self.dev.recycle_frame(frame);
    }

    /// For a shared NIC, queue about one hardware ring per turn. Zero
    /// retains the normal smoltcp poll for devices without this scheduler.
    pub fn set_tx_watermark(&mut self, frames: usize) {
        self.tx_watermark = frames;
        self.tx_deferred = false;
    }

    /// An empty queue after a bounded poll needs another turn even when
    /// the peer has no more RX interrupts. A full ring waits for the driver.
    pub fn tx_poll_ready(&self) -> bool {
        self.tx_deferred && self.dev.tx_queue.is_empty()
    }

    fn poll_wire(&mut self, ts: Instant) -> bool {
        if self.tx_watermark == 0 {
            return self.iface.poll(ts, &mut self.dev, &mut self.sockets) != PollResult::None;
        }
        self.iface.poll_maintenance(ts);
        let mut changed = false;
        loop {
            match self.iface.poll_ingress_single(ts, &mut self.dev, &mut self.sockets) {
                PollIngressSingleResult::None => break,
                PollIngressSingleResult::PacketProcessed => {}
                PollIngressSingleResult::SocketStateChanged => changed = true,
            }
        }
        // Pause only between complete socket sweeps. Each socket gets a
        // turn and transmit() can always accept a fast retransmit. Immediate
        // ingress replies and the last sweep may exceed the watermark.
        while self.dev.tx_queue.len() < self.tx_watermark {
            if self.iface.poll_egress(ts, &mut self.dev, &mut self.sockets) == PollResult::None {
                self.tx_deferred = false;
                return changed;
            }
            changed = true;
        }
        self.tx_deferred = true;
        changed
    }

    fn expire_connects(&mut self, now_ns: u64) -> bool {
        let before = self.connecting.len();
        self.connecting.retain(|&(sid, deadline)| {
            let Some(Some(entry)) = self.managed.get_mut((sid - 1) as usize) else {
                return false;
            };
            let SockBackend::SmolTcp(handle) = entry.backend else { return false };
            let sock = self.sockets.get_mut::<tcp::Socket>(handle);
            if !matches!(sock.state(), tcp::State::SynSent | tcp::State::SynReceived) {
                return false;
            }
            if now_ns < deadline {
                return true;
            }
            sock.abort();
            self.sockets.remove(handle);
            entry.backend = SockBackend::ConnectTimedOut;
            false
        });
        before != self.connecting.len()
    }

    /// Drive `smoltcp` state machines (ARP, IPv4, ICMP, UDP, RFC 793 TCP timers & retransmits).
    /// Returns `true` if any socket or ping state changed so callers can wake waiters.
    pub fn poll(&mut self, now_ns: u64) -> bool {
        let ts = Self::now_instant(now_ns);
        let mut activity = false;

        // Service the exact boundary after ingress. A delayed timer must
        // not permit a SYN-ACK first observed strictly beyond the deadline.
        if self.connecting.iter().any(|&(_, end)| end < now_ns) {
            activity |= self.expire_connects(now_ns - 1);
        }
        // A waiter can exit without collecting its result. Expire both lost
        // requests and uncollected replies even when no new packets arrive.
        activity |= self.retain_pings(|p| p.deadline > now_ns);
        activity |= self.retain_lookups(|_, end| end > now_ns);
        if self.poll_wire(ts) {
            activity = true;
        }

        // Process RFC 2131 DHCPv4 lease state transitions (IP, default gateway, DNS servers).
        let mut just_configured_dhcp = false;
        if let Some(dh) = self.dhcp_handle {
            if let Some(ev) = self.sockets.get_mut::<dhcpv4::Socket>(dh).poll() {
                match ev {
                    dhcpv4::Event::Configured(cfg) => {
                        self.local_ip = cfg.address.address().octets();
                        self.dhcp_configured = true;
                        self.iface.update_ip_addrs(|addrs| {
                            addrs.clear();
                            let _ = addrs.push(IpCidr::Ipv4(cfg.address));
                        });
                        if let Some(router) = cfg.router {
                            self.gateway_ip = router.octets();
                            let _ = self.iface.routes_mut().add_default_ipv4_route(router);
                        } else {
                            self.gateway_ip = [0; 4];
                            self.iface.routes_mut().remove_default_ipv4_route();
                        }
                        let dns_octets: Vec<[u8; 4]> =
                            cfg.dns_servers.iter().map(|ip| ip.octets()).collect();
                        self.set_dns_servers(&dns_octets);
                        let _ = self.iface.join_multicast_group(IpAddress::Ipv4(
                            Ipv4Address::from_octets(MDNS_MULTICAST_IPV4),
                        ));
                        just_configured_dhcp = true;
                        activity = true;
                    }
                    dhcpv4::Event::Deconfigured => {
                        self.clear_lease();
                        activity = true;
                    }
                }
            }
        }
        if just_configured_dhcp && self.mdns_responder_enabled {
            let fqdn = canonical_mdns_fqdn(&self.hostname);
            if let Ok(pkt) = build_mdns_a_response(&fqdn, &[self.local_ip], MDNS_DEFAULT_TTL, true)
            {
                let ep = IpEndpoint::new(
                    IpAddress::Ipv4(Ipv4Address::from_octets(MDNS_MULTICAST_IPV4)),
                    MDNS_PORT,
                );
                let meta = self.mdns_tx_meta(ep);
                let sock = self.sockets.get_mut::<udp::Socket>(self.mdns_handle);
                if sock.can_send() {
                    let _ = sock.send_slice(&pkt, meta);
                }
            }
        }

        // Only DHCP and mDNS can queue new work here. Avoid another scan of every socket
        // on ordinary TCP progress, but still emit replies on this turn.
        let mdns_activity = self.service_mdns(now_ns);
        if mdns_activity || just_configured_dhcp {
            self.poll_wire(ts);
            activity = true;
        }
        // A handshake completed exactly at the deadline wins over expiry.
        // Established streams have no idle deadline.
        activity |= self.expire_connects(now_ns);

        // A missing ACK or peer FIN must not keep orphaned buffers forever.
        self.closing_tcp.retain(|&(h, deadline)| {
            let st = self.sockets.get::<tcp::Socket>(h).state();
            if now_ns >= deadline || matches!(st, tcp::State::Closed | tcp::State::TimeWait) {
                self.sockets.remove(h);
                return false;
            }
            true
        });

        for p in &mut self.pings {
            let Some(handle) = p.socket else { continue };
            let sock = self.sockets.get_mut::<icmp::Socket>(handle);
            while let Ok((data, IpAddress::Ipv4(peer))) = sock.recv() {
                let Ok(pkt) = Icmpv4Packet::new_checked(data) else { continue };
                let Ok(Icmpv4Repr::EchoReply { seq_no, .. }) =
                    Icmpv4Repr::parse(&pkt, &self.dev.capabilities().checksum)
                else { continue };
                if p.seq == seq_no && p.dst == peer.octets() {
                    self.icmp_replies += 1;
                    self.sockets.remove(handle);
                    p.socket = None;
                    activity = true;
                    break;
                }
            }
        }

        activity
    }

    /// Drain incoming mDNS datagrams on UDP 5353, replying to `<hostname>.local` queries
    /// and caching `*.local` IPv4 `A` answers from LAN peers.
    fn service_mdns(&mut self, now_ns: u64) -> bool {
        const MAX_MDNS_PKTS_PER_POLL: usize = 32;
        let mut received: Vec<(Vec<u8>, IpEndpoint)> = Vec::new();
        {
            let sock = self.sockets.get_mut::<udp::Socket>(self.mdns_handle);
            while sock.can_recv() && received.len() < MAX_MDNS_PKTS_PER_POLL {
                if let Ok((data, meta)) = sock.recv() {
                    received.push((data.to_vec(), meta.endpoint));
                } else {
                    break;
                }
            }
            // Drop any excess burst packets beyond the per-poll cap so floods cannot starve TCP.
            while sock.can_recv() {
                if sock.recv().is_err() {
                    break;
                }
            }
        }
        if received.is_empty() {
            return false;
        }
        let my_fqdn = canonical_mdns_fqdn(&self.hostname);
        let my_ip = self.local_ip;
        let have_ip = self.has_ipv4();
        let mut changed = false;

        for (pkt, peer_ep) in received {
            if have_ip && self.mdns_responder_enabled {
                let mut reply_multicast = false;
                let mut reply_unicast = false;
                for q in parse_mdns_queries(&pkt) {
                    if (q.qtype == DNS_TYPE_A || q.qtype == DNS_TYPE_ANY)
                        && canonical_mdns_fqdn(&q.name) == my_fqdn
                    {
                        if q.unicast_response {
                            reply_unicast = true;
                        } else {
                            reply_multicast = true;
                        }
                    }
                }
                if reply_multicast || reply_unicast {
                    if let Ok(resp) =
                        build_mdns_a_response(&my_fqdn, &[my_ip], MDNS_DEFAULT_TTL, true)
                    {
                        let mcast = IpEndpoint::new(
                            IpAddress::Ipv4(Ipv4Address::from_octets(MDNS_MULTICAST_IPV4)),
                            MDNS_PORT,
                        );
                        let mcast_meta = self.mdns_tx_meta(mcast);
                        let ucast_meta = self.mdns_tx_meta(peer_ep);
                        let sock = self.sockets.get_mut::<udp::Socket>(self.mdns_handle);
                        if reply_multicast && sock.can_send() {
                            let _ = sock.send_slice(&resp, mcast_meta);
                            changed = true;
                        }
                        if reply_unicast && sock.can_send() {
                            let _ = sock.send_slice(&resp, ucast_meta);
                            changed = true;
                        }
                    }
                }
            }
            for ans in parse_mdns_a_answers(&pkt) {
                // Strictly confine mDNS caching to `.local` names (RFC 6762 §3) so LAN multicast
                // responses cannot poison public DNS entries in `self.dns_cache`.
                if ans.ttl > 0 && is_local_domain(&ans.name) {
                    let ttl_ns = (ans.ttl.clamp(10, 300) as u64) * 1_000_000_000;
                    let ip_be = u32::from_be_bytes(ans.ip);
                    self.dns_cache_insert_ttl(&ans.name, ip_be, now_ns, ttl_ns);
                    changed = true;
                }
            }
        }
        changed
    }

    /// Time until the next transport, handshake or FIN deadline.
    pub fn poll_delay_ns(&mut self, now_ns: u64) -> Option<u64> {
        let ts = Self::now_instant(now_ns);
        self.iface
            .poll_delay(ts, &self.sockets)
            .map(|d| d.total_micros().saturating_mul(1000))
            .into_iter()
            .chain(self.connecting.iter().map(|&(_, end)| end.saturating_sub(now_ns)))
            .chain(self.closing_tcp.iter().map(|&(_, end)| end.saturating_sub(now_ns)))
            .chain(self.pings.iter().map(|p| p.deadline.saturating_sub(now_ns)))
            .chain(self.lookups.values().flat_map(|q| q.deadlines.values()).map(|end| end.saturating_sub(now_ns)))
            .min()
    }

    pub fn send_icmp_ping(&mut self, dst_ip: [u8; 4], seq: u16, now_ns: u64) {
        self.begin_ping(0, dst_ip, seq, now_ns);
    }

    pub fn take_ping_reply(&mut self, seq: u16) -> bool {
        self.ping_result(0, seq) == Some(true)
    }

    fn retain_pings(&mut self, keep: impl Fn(&Ping) -> bool) -> bool {
        let before = self.pings.len();
        self.pings.retain(|p| {
            if keep(p) {
                return true;
            }
            if let Some(h) = p.socket {
                self.sockets.remove(h);
            }
            false
        });
        before != self.pings.len()
    }

    pub fn begin_ping(&mut self, owner: u64, dst: [u8; 4], seq: u16, now_ns: u64) {
        // smoltcp retains a datagram while waiting for ARP. Give each probe
        // its own queue so a lost echo cannot block a later destination.
        self.retain_pings(|p| (p.owner, p.seq) != (owner, seq));
        self.next_ping = self.next_ping.wrapping_add(1);
        let ident = self.next_ping;
        let buffer = || icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 1], vec![0; 128]);
        let mut socket = icmp::Socket::new(buffer(), buffer());
        if socket.bind(icmp::Endpoint::Ident(ident)).is_err() {
            return;
        }
        let repr = Icmpv4Repr::EchoRequest { ident, seq_no: seq, data: &[0; 56] };
        let addr = IpAddress::Ipv4(Ipv4Address::from_octets(dst));
        let Ok(buf) = socket.send(repr.buffer_len(), addr) else { return };
        repr.emit(&mut Icmpv4Packet::new_unchecked(buf), &self.dev.capabilities().checksum);
        self.pings.push(Ping {
            owner, dst, seq,
            deadline: now_ns.saturating_add(PING_TIMEOUT_NS),
            socket: Some(self.sockets.add(socket)),
        });
        self.poll(now_ns);
    }

    /// None while waiting, false on timeout or link loss, true once per reply.
    pub fn ping_result(&mut self, owner: u64, seq: u16) -> Option<bool> {
        let Some(i) = self.pings.iter().position(|p| (p.owner, p.seq) == (owner, seq)) else {
            return Some(false);
        };
        if self.pings[i].socket.is_some() {
            return None;
        }
        self.pings.swap_remove(i);
        Some(true)
    }

    pub fn create_socket(&mut self, sock_type: i32) -> Result<u32, i32> {
        if sock_type != SOCK_DGRAM && sock_type != SOCK_STREAM {
            return Err(-EINVAL);
        }
        // Reuse closed slots so memory and poll work track peak concurrency.
        let idx = self.managed.iter().position(Option::is_none).unwrap_or_else(|| {
            self.managed.push(None);
            self.managed.len() - 1
        });
        let id = idx as u32 + 1;
        let backend = if sock_type == SOCK_STREAM {
            SockBackend::LoopTcp {
                listening: false,
                connected: false,
                peer_sid: None,
                accept_queue: VecDeque::new(),
                rx_stream: VecDeque::new(),
                ext_listeners: Vec::new(),
            }
        } else {
            SockBackend::LoopUdp {
                rx_dgrams: VecDeque::new(),
            }
        };
        self.managed[idx] = Some(ManagedSocket {
            id,
            sock_type,
            local_ip: 0,
            local_port: 0,
            peer_ip: 0,
            peer_port: 0,
            backend,
        });
        Ok(id)
    }

    fn sock_mut(&mut self, sid: u32) -> Result<&mut ManagedSocket, i32> {
        if sid == 0 {
            return Err(-EBADF);
        }
        self.managed
            .get_mut((sid - 1) as usize)
            .and_then(|o| o.as_mut())
            .ok_or(-EBADF)
    }

    fn sock_ref(&self, sid: u32) -> Result<&ManagedSocket, i32> {
        if sid == 0 {
            return Err(-EBADF);
        }
        self.managed
            .get((sid - 1) as usize)
            .and_then(|o| o.as_ref())
            .ok_or(-EBADF)
    }

    pub fn bind(&mut self, sid: u32, ip: u32, port: u16) -> Result<(), i32> {
        if self.sock_ref(sid)?.local_port != 0 {
            return Err(-EINVAL);
        }
        let stype = self.sock_ref(sid)?.sock_type;
        let port = match (port, stype) {
            (0, SOCK_DGRAM) => self.alloc_udp_port()?,
            (0, _) => self.alloc_port(),
            _ => port,
        };
        for s in self.managed.iter().flatten() {
            if s.id != sid && s.local_port == port && s.sock_type == stype {
                return Err(-EADDRINUSE);
            }
        }
        let is_ext = !self.is_loopback_ip(ip);
        if is_ext && stype == SOCK_DGRAM {
            let sock = Self::udp_socket(port)?;
            let h = self.sockets.add(sock);
            let s = self.sock_mut(sid)?;
            s.local_ip = ip;
            s.local_port = port;
            s.backend = SockBackend::SmolUdp(h);
            return Ok(());
        }

        if is_ext && stype == SOCK_STREAM {
            let rx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
            let tx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
            let sock = tcp::Socket::new(rx, tx);
            let h = self.sockets.add(sock);
            let s = self.sock_mut(sid)?;
            s.local_ip = ip;
            s.local_port = port;
            s.backend = SockBackend::SmolTcp(h);
            return Ok(());
        }

        let s = self.sock_mut(sid)?;
        s.local_ip = ip;
        s.local_port = port;
        Ok(())
    }

    pub fn listen(&mut self, sid: u32) -> Result<(), i32> {
        let (stype, local_ip, port) = {
            let s = self.sock_ref(sid)?;
            (s.sock_type, s.local_ip, s.local_port)
        };
        if stype != SOCK_STREAM || matches!(self.sock_ref(sid)?.backend,
            SockBackend::LoopTcp { connected: true, .. }
        ) {
            return Err(-EINVAL);
        }
        let existing_cnt = match self.sock_ref(sid)?.backend {
            SockBackend::LoopTcp { ref ext_listeners, .. } if local_ip == 0 => ext_listeners.len(),
            _ => TCP_LISTEN_BACKLOG,
        };
        let mut new_exts = Vec::new();
        if existing_cnt < TCP_LISTEN_BACKLOG {
            for _ in existing_cnt..TCP_LISTEN_BACKLOG {
                let rx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
                let tx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
                let mut sock = tcp::Socket::new(rx, tx);
                if sock.listen(port).is_ok() {
                    new_exts.push(self.sockets.add(sock));
                } else {
                    break;
                }
            }
        }
        let s = self.sock_mut(sid)?;
        match s.backend {
            SockBackend::LoopTcp {
                ref mut listening,
                ref mut ext_listeners,
                ..
            } => {
                *listening = true;
                ext_listeners.extend(new_exts);
                Ok(())
            }
            SockBackend::SmolTcp(h) => {
                self.sockets
                    .get_mut::<tcp::Socket>(h)
                    .listen(port)
                    .map_err(|_| -EINVAL)?;
                Ok(())
            }
            _ => Err(-EINVAL),
        }
    }

    pub fn connect(&mut self, sid: u32, dst_ip: u32, dst_port: u16, now_ns: u64) -> Result<(), i32> {
        self.connect_until(sid, dst_ip, dst_port, now_ns, 0)
    }

    /// Limit an active open by both the protocol and caller's deadline.
    /// Zero means no additional caller limit.
    pub fn connect_until(&mut self, sid: u32, dst_ip: u32, dst_port: u16, now_ns: u64, until_ns: u64) -> Result<(), i32> {
        let mut deadline = now_ns.saturating_add(TCP_CONNECT_TIMEOUT_NS);
        if until_ns != 0 {
            if until_ns <= now_ns {
                return Err(-ETIMEDOUT);
            }
            deadline = deadline.min(until_ns);
        }
        let lp = {
            let s = self.sock_ref(sid)?;
            if s.sock_type != SOCK_STREAM || matches!(s.backend,
                SockBackend::LoopTcp { listening: true, .. } | SockBackend::LoopTcp { connected: true, .. }
            ) {
                return Err(-EINVAL);
            }
            s.local_port
        };
        let local_port = if lp == 0 {
            let p = self.alloc_port();
            self.sock_mut(sid)?.local_port = p;
            p
        } else {
            lp
        };

        // Fast loopback TCP path (127.0.0.1 or local IP if a local listener exists).
        if self.is_loopback_ip(dst_ip) || dst_ip == u32::from_be_bytes(self.local_ip) {
            let listener_id = self
                .managed
                .iter()
                .flatten()
                .find(|s| {
                    matches!(s.backend, SockBackend::LoopTcp { listening: true, .. })
                        && s.local_port == dst_port
                })
                .map(|s| s.id);
            if let Some(lid) = listener_id {
                if let SockBackend::SmolTcp(h) = self.sock_ref(sid)?.backend {
                    if self.sockets.get::<tcp::Socket>(h).is_open() {
                        return Err(-EINVAL);
                    }
                    self.sockets.remove(h);
                }
                let server_peer_id = self.create_socket(SOCK_STREAM)?;
                {
                    let sp = self.sock_mut(server_peer_id)?;
                    sp.local_ip = dst_ip;
                    sp.local_port = dst_port;
                    sp.peer_ip = u32::from_be_bytes(LOOPBACK_IP);
                    sp.peer_port = local_port;
                    sp.backend = SockBackend::LoopTcp {
                        listening: false,
                        connected: true,
                        peer_sid: Some(sid),
                        accept_queue: VecDeque::new(),
                        rx_stream: VecDeque::new(),
                        ext_listeners: Vec::new(),
                    };
                }
                {
                    let c = self.sock_mut(sid)?;
                    c.peer_ip = dst_ip;
                    c.peer_port = dst_port;
                    c.backend = SockBackend::LoopTcp {
                        listening: false,
                        connected: true,
                        peer_sid: Some(server_peer_id),
                        accept_queue: VecDeque::new(),
                        rx_stream: VecDeque::new(),
                        ext_listeners: Vec::new(),
                    };
                }
                if let SockBackend::LoopTcp { ref mut accept_queue, .. } =
                    self.sock_mut(lid)?.backend
                {
                    accept_queue.push_back(server_peer_id);
                }
                return Ok(());
            } else if self.is_loopback_ip(dst_ip) {
                return Err(-ECONNREFUSED);
            }
        }

        // External IPv4 RFC 793 TCP connection via `smoltcp`.
        let handle = match self.sock_ref(sid)?.backend {
            SockBackend::SmolTcp(h) => h,
            _ => {
                let rx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
                let tx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
                let h = self.sockets.add(tcp::Socket::new(rx, tx));
                self.sock_mut(sid)?.backend = SockBackend::SmolTcp(h);
                h
            }
        };
        let remote = IpEndpoint::new(
            IpAddress::Ipv4(Ipv4Address::from_octets(dst_ip.to_be_bytes())),
            dst_port,
        );
        let cx = self.iface.context();
        self.sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(cx, remote, local_port)
            .map_err(|_| -ECONNREFUSED)?;
        {
            let s = self.sock_mut(sid)?;
            s.peer_ip = dst_ip;
            s.peer_port = dst_port;
        }
        self.connecting.push((sid, deadline));
        self.poll(now_ns);
        Ok(())
    }

    /// Poll external TCP 3-way handshake progress: `Ok(true)` once Established/CloseWait,
    /// `Ok(false)` while still connecting (`SynSent`/`SynReceived`), `Err(-ECONNREFUSED)` on reset/close.
    pub fn connect_state(&self, sid: u32) -> Result<bool, i32> {
        let s = self.sock_ref(sid)?;
        match s.backend {
            SockBackend::LoopTcp { connected, .. } => Ok(connected),
            SockBackend::ConnectTimedOut => Err(-ETIMEDOUT),
            SockBackend::SmolTcp(h) => match self.sockets.get::<tcp::Socket>(h).state() {
                tcp::State::Established | tcp::State::CloseWait => Ok(true),
                tcp::State::SynSent | tcp::State::SynReceived => Ok(false),
                _ => Err(-ECONNREFUSED),
            },
            _ => Ok(true),
        }
    }

    pub fn is_tcp_established(&self, sid: u32) -> bool {
        let Ok(s) = self.sock_ref(sid) else { return false };
        match s.backend {
            SockBackend::LoopTcp { connected, .. } => connected,
            SockBackend::SmolTcp(h) => {
                let sock = self.sockets.get::<tcp::Socket>(h);
                sock.state() == tcp::State::Established
            }
            _ => false,
        }
    }

    fn accept_smol_handle(
        &mut self,
        lid: u32,
        h: SocketHandle,
        loop_ext_idx: Option<usize>,
    ) -> Result<Option<u32>, i32> {
        let active = self.sockets.get::<tcp::Socket>(h).may_recv();
        if !active {
            return Ok(None);
        }
        let (local_ip, local_port) = {
            let s = self.sock_ref(lid)?;
            (s.local_ip, s.local_port)
        };
        let (peer_ip, peer_port) = self
            .sockets
            .get::<tcp::Socket>(h)
            .remote_endpoint()
            .map_or((0, 0), |ep| {
                let IpAddress::Ipv4(v4) = ep.addr;
                (u32::from_be_bytes(v4.octets()), ep.port)
            });

        // Immediately re-arm the listening pool with a fresh `smoltcp::tcp::Socket`.
        let rx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
        let tx = tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
        let mut next_listen = tcp::Socket::new(rx, tx);
        let _ = next_listen.listen(local_port);
        let next_h = self.sockets.add(next_listen);

        if let Some(idx) = loop_ext_idx {
            if let SockBackend::LoopTcp { ref mut ext_listeners, .. } = self.sock_mut(lid)?.backend {
                if idx < ext_listeners.len() {
                    ext_listeners[idx] = next_h;
                } else {
                    ext_listeners.push(next_h);
                }
            }
        } else {
            self.sock_mut(lid)?.backend = SockBackend::SmolTcp(next_h);
        }

        let peer_sid = self.create_socket(SOCK_STREAM)?;
        let ps = self.sock_mut(peer_sid)?;
        ps.local_ip = local_ip;
        ps.local_port = local_port;
        ps.peer_ip = peer_ip;
        ps.peer_port = peer_port;
        ps.backend = SockBackend::SmolTcp(h);
        Ok(Some(peer_sid))
    }

    pub fn accept_try(&mut self, lid: u32) -> Result<Option<u32>, i32> {
        let (ready_ext, smol_only) = match self.sock_ref(lid)?.backend {
            SockBackend::LoopTcp {
                listening: true,
                ref ext_listeners,
                ..
            } => {
                let mut found = None;
                for (i, &h) in ext_listeners.iter().enumerate() {
                    if self.sockets.get::<tcp::Socket>(h).may_recv() {
                        found = Some((i, h));
                        break;
                    }
                }
                (found, None)
            }
            SockBackend::SmolTcp(h) => (None, Some(h)),
            _ => return Err(-EINVAL),
        };
        if let Some(h) = smol_only {
            return self.accept_smol_handle(lid, h, None);
        }
        if let SockBackend::LoopTcp { ref mut accept_queue, .. } = self.sock_mut(lid)?.backend {
            if let Some(peer) = accept_queue.pop_front() {
                return Ok(Some(peer));
            }
        }
        if let Some((idx, h)) = ready_ext {
            return self.accept_smol_handle(lid, h, Some(idx));
        }
        Ok(None)
    }

    /// Return `(peer_ip_be, peer_port)` for a connected/accepted managed socket.
    pub fn socket_peer(&self, sid: u32) -> (u32, u16) {
        self.sock_ref(sid).map_or((0, 0), |s| (s.peer_ip, s.peer_port))
    }

    fn udp_socket(port: u16) -> Result<udp::Socket<'static>, i32> {
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 8192]);
        let mut sock = udp::Socket::new(buffer(), buffer());
        sock.bind(IpListenEndpoint { addr: None, port }).map_err(|_| -EADDRINUSE)?;
        Ok(sock)
    }

    fn udp_send(sock: &mut udp::Socket<'_>, ip: u32, port: u16, data: &[u8]) -> Result<(), i32> {
        if data.len() > UDP_MAX_PAYLOAD {
            return Err(-EMSGSIZE);
        }
        let ep = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from_octets(ip.to_be_bytes())), port);
        sock.send_slice(data, ep).map_err(|err| match err {
            udp::SendError::BufferFull => -EAGAIN,
            udp::SendError::Unaddressable => -EINVAL,
        })
    }

    /// Only a socket explicitly bound to this NIC's current IP is eligible.
    /// Do not report a replacement DHCP address as the original binding.
    pub fn udp_local_addr(&self, sid: u32) -> Result<(u32, u16), i32> {
        let s = self.sock_ref(sid)?;
        if !matches!(s.backend, SockBackend::SmolUdp(_)) || s.local_port == 0 || s.local_ip == 0 {
            return Err(-EINVAL);
        }
        if s.local_ip != u32::from_be_bytes(self.local_ip) {
            return Err(-ENODEV);
        }
        Ok((s.local_ip, s.local_port))
    }

    pub fn send_data(
        &mut self,
        sid: u32,
        dst_ip: u32,
        dst_port: u16,
        data: &[u8],
        now_ns: u64,
    ) -> Result<(usize, Option<u32>), i32> {
        self.send_data_opt(sid, dst_ip, dst_port, data, now_ns, true)
    }

    pub fn send_data_opt(
        &mut self,
        sid: u32,
        dst_ip: u32,
        dst_port: u16,
        data: &[u8],
        now_ns: u64,
        poll_now: bool,
    ) -> Result<(usize, Option<u32>), i32> {
        let (stype, mut src_port, eff_ip, eff_port) = {
            let s = self.sock_ref(sid)?;
            (
                s.sock_type,
                s.local_port,
                if dst_ip != 0 { dst_ip } else { s.peer_ip },
                if dst_port != 0 { dst_port } else { s.peer_port },
            )
        };
        if src_port == 0 && stype == SOCK_DGRAM {
            src_port = self.alloc_udp_port()?;
        }

        match self.sock_ref(sid)?.backend {
            SockBackend::ConnectTimedOut => Err(-ETIMEDOUT),
            SockBackend::LoopTcp { peer_sid, .. } => {
                let Some(pid) = peer_sid else {
                    return Err(-ENOTCONN);
                };
                if let SockBackend::LoopTcp { ref mut rx_stream, .. } = self.sock_mut(pid)?.backend {
                    for &b in data {
                        rx_stream.push_back(b);
                    }
                    return Ok((data.len(), Some(pid)));
                }
                Err(-ENOTCONN)
            }
            SockBackend::SmolTcp(h) => {
                let sock = self.sockets.get_mut::<tcp::Socket>(h);
                if !sock.may_send() {
                    return Err(-ENOTCONN);
                }
                if !sock.can_send() {
                    return Err(-EAGAIN);
                }
                let sent = sock.send_slice(data).map_err(|_| -ENOTCONN)?;
                if poll_now {
                    self.poll(now_ns);
                }
                if sent == 0 && !data.is_empty() {
                    return Err(-EAGAIN);
                }
                Ok((sent, None))
            }
            SockBackend::LoopUdp { .. } => {
                if self.is_loopback_ip(eff_ip) || eff_ip == u32::from_be_bytes(self.local_ip) {
                    self.sock_mut(sid)?.local_port = src_port;
                    let target_id = self
                        .managed
                        .iter()
                        .flatten()
                        .find(|s| s.sock_type == SOCK_DGRAM && s.local_port == eff_port)
                        .map(|s| s.id);
                    if let Some(tid) = target_id {
                        if let SockBackend::LoopUdp { ref mut rx_dgrams } =
                            self.sock_mut(tid)?.backend
                        {
                            rx_dgrams.push_back(LoopDatagram {
                                src_ip: u32::from_be_bytes(LOOPBACK_IP),
                                src_port,
                                data: data.to_vec(),
                            });
                            return Ok((data.len(), Some(tid)));
                        }
                    }
                    return Ok((data.len(), None));
                }
                // Promote loopback UDP socket to an external `smoltcp` UDP socket on first external send.
                let mut sock = Self::udp_socket(src_port)?;
                Self::udp_send(&mut sock, eff_ip, eff_port, data)?;
                let h = self.sockets.add(sock);
                let s = self.sock_mut(sid)?;
                s.local_port = src_port;
                s.backend = SockBackend::SmolUdp(h);
                if poll_now {
                    self.poll(now_ns);
                }
                Ok((data.len(), None))
            }
            SockBackend::SmolUdp(h) => {
                Self::udp_send(self.sockets.get_mut::<udp::Socket>(h), eff_ip, eff_port, data)?;
                if poll_now {
                    self.poll(now_ns);
                }
                Ok((data.len(), None))
            }
        }
    }

    pub fn try_recv_now(
        &mut self,
        sid: u32,
        max_len: usize,
        now_ns: u64,
    ) -> Result<Option<(Vec<u8>, u32, u16)>, i32> {
        let mut buf = vec![0u8; max_len.min(TCP_BUF_SIZE)];
        match self.try_recv_into(sid, &mut buf, now_ns)? {
            Some((n, ip, port)) => {
                buf.truncate(n);
                Ok(Some((buf, ip, port)))
            }
            None => Ok(None),
        }
    }

    /// Receive up to `dst.len()` bytes directly into `dst` without allocating a fresh payload `Vec`.
    pub fn try_recv_into(
        &mut self,
        sid: u32,
        dst: &mut [u8],
        now_ns: u64,
    ) -> Result<Option<(usize, u32, u16)>, i32> {
        self.try_recv_into_opt(sid, dst, now_ns, true)
    }

    /// Receive up to `dst.len()` bytes into `dst`, optionally deferring `smoltcp::Interface::poll`
    /// to the end of an IPC batch.
    pub fn try_recv_into_opt(
        &mut self,
        sid: u32,
        dst: &mut [u8],
        now_ns: u64,
        poll_now: bool,
    ) -> Result<Option<(usize, u32, u16)>, i32> {
        self.recv_into(sid, dst, now_ns, poll_now, Receive::Consume)
    }

    /// MSG_PEEK copies a prefix and source address without consuming bytes or a datagram.
    pub fn try_peek_into(&mut self, sid: u32, dst: &mut [u8]) -> Result<Option<(usize, u32, u16)>, i32> {
        self.recv_into(sid, dst, 0, false, Receive::Peek)
    }

    /// A partial RTP or control packet must never be presented as a complete datagram.
    pub fn try_recv_datagram(&mut self, sid: u32, dst: &mut [u8]) -> Result<Option<(usize, u32, u16)>, i32> {
        self.udp_local_addr(sid)?;
        self.recv_into(sid, dst, 0, false, Receive::WholeDatagram)
    }

    fn recv_into(
        &mut self, sid: u32, dst: &mut [u8], now_ns: u64, poll_now: bool, mode: Receive,
    ) -> Result<Option<(usize, u32, u16)>, i32> {
        let max_len = dst.len();
        let (peer_ip, peer_port) = {
            let s = self.sock_ref(sid)?;
            (s.peer_ip, s.peer_port)
        };
        let smol_h = match self.sock_mut(sid)?.backend {
            SockBackend::LoopUdp { ref mut rx_dgrams } => {
                if let Some(dg) = rx_dgrams.front() {
                    let n = dg.data.len().min(max_len);
                    dst[..n].copy_from_slice(&dg.data[..n]);
                    let result = (n, dg.src_ip, dg.src_port);
                    if mode != Receive::Peek {
                        rx_dgrams.pop_front();
                    }
                    return Ok(Some(result));
                }
                return Ok(None);
            }
            SockBackend::LoopTcp { ref mut rx_stream, connected, peer_sid, .. } => {
                if !rx_stream.is_empty() {
                    let n = rx_stream.len().min(max_len);
                    for (slot, byte) in dst.iter_mut().zip(rx_stream.iter()) {
                        *slot = *byte;
                    }
                    if mode != Receive::Peek {
                        rx_stream.drain(..n);
                    }
                    return Ok(Some((n, peer_ip, peer_port)));
                }
                if connected && peer_sid.is_none() {
                    return Ok(Some((0, peer_ip, peer_port)));
                }
                return Ok(None);
            }
            SockBackend::SmolTcp(h) => (true, h),
            SockBackend::ConnectTimedOut => return Err(-ETIMEDOUT),
            SockBackend::SmolUdp(h) => (false, h),
        };

        if smol_h.0 {
            let sock = self.sockets.get_mut::<tcp::Socket>(smol_h.1);
            if sock.can_recv() {
                if mode == Receive::Peek {
                    return Ok(sock.peek_slice(dst).ok().map(|n| (n, peer_ip, peer_port)));
                }
                let prev_rx = sock.recv_queue();
                if let Ok(n) = sock.recv_slice(dst) {
                    let window_edge = prev_rx >= TCP_BUF_SIZE / 2 || !sock.may_recv();
                    if poll_now || window_edge {
                        self.poll(now_ns);
                    }
                    return Ok(Some((n, peer_ip, peer_port)));
                }
            } else if !sock.may_recv() && !matches!(sock.state(), tcp::State::SynSent | tcp::State::SynReceived) {
                // Peer closed (FIN received or connection closed) and RX buffer drained: report 0-byte EOF.
                return Ok(Some((0, peer_ip, peer_port)));
            }
            Ok(None)
        } else {
            let sock = self.sockets.get_mut::<udp::Socket>(smol_h.1);
            if sock.can_recv() {
                let packet = if mode == Receive::Peek {
                    sock.peek().map(|(data, meta)| (data, *meta))
                } else {
                    sock.recv()
                };
                if let Ok((data, meta)) = packet {
                    if mode == Receive::WholeDatagram && data.len() > max_len {
                        return Err(-EMSGSIZE);
                    }
                    let n = data.len().min(max_len);
                    dst[..n].copy_from_slice(&data[..n]);
                    let sip = match meta.endpoint.addr {
                        IpAddress::Ipv4(v4) => u32::from_be_bytes(v4.octets()),
                    };
                    return Ok(Some((n, sip, meta.endpoint.port)));
                }
            }
            Ok(None)
        }
    }

    pub fn close_socket(&mut self, sid: u32, now_ns: u64) {
        if sid == 0 {
            return;
        }
        if let Some(Some(s)) = self.managed.get_mut((sid - 1) as usize).map(|x| x.take()) {
            match s.backend {
                SockBackend::LoopTcp { peer_sid, accept_queue, ext_listeners, .. } => {
                    // Sever the reverse link before this slot can be reused. Keep
                    // buffered bytes readable and then report EOF to the peer.
                    if let Some(peer) = peer_sid.and_then(|id| self.sock_mut(id).ok()) {
                        if let SockBackend::LoopTcp { peer_sid, .. } = &mut peer.backend {
                            if *peer_sid == Some(sid) {
                                *peer_sid = None;
                            }
                        }
                    }
                    // The listener owns these sockets until accept hands them out.
                    for unaccepted in accept_queue {
                        self.close_socket(unaccepted, now_ns);
                    }
                    for h in ext_listeners {
                        self.sockets.get_mut::<tcp::Socket>(h).abort();
                        self.sockets.remove(h);
                    }
                }
                SockBackend::SmolTcp(h) => {
                    self.connecting.retain(|&(id, _)| id != sid);
                    let state = self.sockets.get::<tcp::Socket>(h).state();
                    if !self.has_ipv4() || matches!(state, tcp::State::SynSent | tcp::State::SynReceived) {
                        // In particular, close() on a simultaneous open would
                        // enter FIN-WAIT-1 without a completed handshake.
                        self.sockets.remove(h);
                    } else {
                        self.sockets.get_mut::<tcp::Socket>(h).close();
                        self.closing_tcp.push((h, now_ns.saturating_add(TCP_CLOSE_TIMEOUT_NS)));
                        self.poll(now_ns);
                    }
                }
                SockBackend::SmolUdp(h) => {
                    self.sockets.remove(h);
                }
                _ => {}
            }
        }
    }

    pub fn debug_tcp_info(&self, sid: u32) -> (u8, usize, usize) {
        let rxq = self.dev.rx_queue.len();
        let Ok(s) = self.sock_ref(sid) else {
            return (0, 0, rxq);
        };
        match s.backend {
            SockBackend::SmolTcp(h) => {
                let sock = self.sockets.get::<tcp::Socket>(h);
                let st = match sock.state() {
                    tcp::State::Closed => 1,
                    tcp::State::Listen => 2,
                    tcp::State::SynSent => 3,
                    tcp::State::SynReceived => 4,
                    tcp::State::Established => 5,
                    tcp::State::FinWait1 => 6,
                    tcp::State::FinWait2 => 7,
                    tcp::State::CloseWait => 8,
                    tcp::State::Closing => 9,
                    tcp::State::LastAck => 10,
                    tcp::State::TimeWait => 11,
                };
                (st, sock.recv_queue(), rxq)
            }
            _ => (0, 0, rxq),
        }
    }

    pub fn poll_revents(&self, sid: u32) -> i16 {
        let Ok(s) = self.sock_ref(sid) else {
            return POLLNVAL;
        };
        let mut ev = POLLOUT;
        match s.backend {
            SockBackend::ConnectTimedOut => return POLLERR | POLLHUP,
            SockBackend::LoopUdp { ref rx_dgrams } => {
                if !rx_dgrams.is_empty() {
                    ev |= POLLIN;
                }
            }
            SockBackend::LoopTcp {
                ref rx_stream,
                ref accept_queue,
                ref ext_listeners,
                connected,
                peer_sid,
                ..
            } => {
                if connected && peer_sid.is_none() {
                    ev = POLLIN | POLLHUP;
                }
                if !rx_stream.is_empty() || !accept_queue.is_empty() {
                    ev |= POLLIN;
                }
                for &h in ext_listeners {
                    if self.sockets.get::<tcp::Socket>(h).may_recv() {
                        ev |= POLLIN;
                        break;
                    }
                }
            }
            SockBackend::SmolTcp(h) => {
                let sock = self.sockets.get::<tcp::Socket>(h);
                if matches!(sock.state(), tcp::State::SynSent | tcp::State::SynReceived) {
                    return 0;
                }
                if sock.can_recv() {
                    ev |= POLLIN;
                } else if !sock.may_recv() {
                    ev |= POLLIN | POLLHUP;
                }
                if !sock.can_send() {
                    ev &= !POLLOUT;
                }
            }
            SockBackend::SmolUdp(h) => {
                let sock = self.sockets.get::<udp::Socket>(h);
                if sock.can_recv() {
                    ev |= POLLIN;
                }
                if !sock.can_send() || sock.send_queue() >= sock.payload_send_capacity() {
                    ev &= !POLLOUT;
                }
            }
        }
        ev
    }

    /// Snapshot all active TCP/UDP sockets for `netstat` reporting.
    pub fn list_sockets(&self) -> Vec<SocketStatEntry> {
        let mut out = Vec::new();
        for s in self.managed.iter().flatten() {
            match s.backend {
                SockBackend::ConnectTimedOut => continue,
                SockBackend::LoopTcp {
                    listening,
                    connected,
                    ref rx_stream,
                    ..
                } => {
                    let state = if listening {
                        2
                    } else if connected {
                        5
                    } else {
                        1
                    };
                    out.push(SocketStatEntry {
                        proto: 6,
                        state,
                        local_ip: s.local_ip,
                        local_port: s.local_port,
                        peer_ip: s.peer_ip,
                        peer_port: s.peer_port,
                        rx_queued: rx_stream.len() as u32,
                        tx_queued: 0,
                    });
                }
                SockBackend::SmolTcp(h) => {
                    let sock = self.sockets.get::<tcp::Socket>(h);
                    let state = match sock.state() {
                        tcp::State::Closed => 1,
                        tcp::State::Listen => 2,
                        tcp::State::SynSent => 3,
                        tcp::State::SynReceived => 4,
                        tcp::State::Established => 5,
                        tcp::State::FinWait1 => 6,
                        tcp::State::FinWait2 => 7,
                        tcp::State::CloseWait => 8,
                        tcp::State::Closing => 9,
                        tcp::State::LastAck => 10,
                        tcp::State::TimeWait => 11,
                    };
                    let lip = if s.local_ip != 0 {
                        s.local_ip
                    } else {
                        u32::from_be_bytes(self.local_ip)
                    };
                    out.push(SocketStatEntry {
                        proto: 6,
                        state,
                        local_ip: lip,
                        local_port: s.local_port,
                        peer_ip: s.peer_ip,
                        peer_port: s.peer_port,
                        rx_queued: sock.recv_queue() as u32,
                        tx_queued: sock.send_queue() as u32,
                    });
                }
                SockBackend::LoopUdp { ref rx_dgrams } => {
                    out.push(SocketStatEntry {
                        proto: 17,
                        state: 2,
                        local_ip: s.local_ip,
                        local_port: s.local_port,
                        peer_ip: s.peer_ip,
                        peer_port: s.peer_port,
                        rx_queued: rx_dgrams.len() as u32,
                        tx_queued: 0,
                    });
                }
                SockBackend::SmolUdp(h) => {
                    let sock = self.sockets.get::<udp::Socket>(h);
                    let lip = if s.local_ip != 0 {
                        s.local_ip
                    } else {
                        u32::from_be_bytes(self.local_ip)
                    };
                    out.push(SocketStatEntry {
                        proto: 17,
                        state: 2,
                        local_ip: lip,
                        local_port: s.local_port,
                        peer_ip: s.peer_ip,
                        peer_port: s.peer_port,
                        rx_queued: sock.recv_queue() as u32,
                        tx_queued: sock.send_queue() as u32,
                    });
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peeking_a_short_prefix_leaves_the_datagram_and_sender_intact() {
        let mut stack = CorgosNetStack::new([2; 6], DEFAULT_LOCAL_IP, DEFAULT_GATEWAY_IP);
        let ip = u32::from_be_bytes(LOOPBACK_IP);
        let rx = stack.create_socket(SOCK_DGRAM).unwrap();
        let tx = stack.create_socket(SOCK_DGRAM).unwrap();
        stack.bind(rx, ip, 7098).unwrap();
        stack.bind(tx, ip, 7099).unwrap();
        stack.send_data(tx, ip, 7098, b"payload", 0).unwrap();
        let mut buf = [0; 7];
        for _ in 0..2 {
            assert_eq!(stack.try_peek_into(rx, &mut buf[..1]), Ok(Some((1, ip, 7099))));
            assert_eq!(buf[0], b'p');
        }
        assert_eq!(stack.try_recv_into(rx, &mut buf, 0), Ok(Some((7, ip, 7099))));
        assert_eq!(&buf, b"payload");
        assert_eq!(stack.try_peek_into(rx, &mut buf), Ok(None));
    }

    #[test]
    fn loopback_drains_to_eof_and_never_reconnects_to_reused_slots() {
        let mut stack = CorgosNetStack::new([2; 6], DEFAULT_LOCAL_IP, DEFAULT_GATEWAY_IP);
        let ip = u32::from_be_bytes(LOOPBACK_IP);
        for accepted in [true, false] {
            for _ in 0..512 {
                let listener = stack.create_socket(SOCK_STREAM).unwrap();
                assert_eq!(stack.send_data(listener, 0, 0, b"x", 0), Err(-ENOTCONN));
                stack.bind(listener, ip, 1234).unwrap();
                stack.listen(listener).unwrap();
                let client = stack.create_socket(SOCK_STREAM).unwrap();
                assert_eq!(stack.bind(client, ip, 1234), Err(-EADDRINUSE));
                stack.connect(client, ip, 1234, 0).unwrap();
                if accepted {
                    let peer = stack.accept_try(listener).unwrap().unwrap();
                    stack.send_data(peer, 0, 0, b"x", 0).unwrap();
                    stack.close_socket(peer, 0);
                }
                stack.close_socket(listener, 0);
                let next = stack.create_socket(SOCK_STREAM).unwrap();
                assert_eq!(stack.send_data(client, 0, 0, b"y", 0), Err(-ENOTCONN));
                let mut buf = [0; 1];
                if accepted {
                    assert_eq!(stack.try_peek_into(client, &mut buf).unwrap().unwrap().0, 1);
                    assert_eq!(stack.try_recv_into(client, &mut buf, 0).unwrap().unwrap().0, 1);
                    assert_eq!(&buf, b"x");
                }
                assert_ne!(stack.poll_revents(client) & POLLHUP, 0);
                assert_eq!(stack.try_recv_into(client, &mut buf, 0).unwrap().unwrap().0, 0);
                stack.close_socket(next, 0);
                stack.close_socket(client, 0);
                assert!(stack.managed.iter().all(Option::is_none));
                assert_eq!(stack.managed.len(), 3);
            }
        }
    }

    #[test]
    fn canceled_dns_query_releases_the_slot() {
        let mut stack = CorgosNetStack::new([2; 6], DEFAULT_LOCAL_IP, DEFAULT_GATEWAY_IP);
        // The socket set takes 'static backing storage. A single fixed query
        // slot makes reuse observable without relying on opaque handle values.
        let slots = alloc::boxed::Box::leak(alloc::boxed::Box::new([None]));
        let dns = dns::Socket::new(&[IpAddress::Ipv4(Ipv4Address::from_octets(DEFAULT_DNS_IP))], &mut slots[..]);
        stack.dns_handle = stack.sockets.add(dns);
        let qh = stack.dns_start("corgos.example", 0).unwrap();
        assert!(stack.dns_start("other.example", 0).is_err());
        stack.dns_cancel(qh);
        let next = stack.dns_start("other.example", 1).unwrap();
        stack.dns_cancel(next);
    }

    #[test]
    fn dhcp_emits_option_12_hostname() {
        let mut stack = CorgosNetStack::new_with_dhcp(
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            DEFAULT_LOCAL_IP,
            DEFAULT_GATEWAY_IP,
            true,
        );
        assert!(stack.set_hostname("corgos-gpd", 0));
        stack.poll(1_000_000);
        let mut saw_opt12 = false;
        while let Some(frame) = stack.pop_tx_frame() {
            // Option 12 TLV: [12, 10, b"corgos-gpd"...]
            let needle = b"\x0c\x0acorgos-gpd";
            if frame.windows(needle.len()).any(|w| w == needle) {
                saw_opt12 = true;
                break;
            }
        }
        assert!(saw_opt12, "DHCPDISCOVER did not contain Option 12 hostname");
    }

    #[test]
    fn mdns_peer_query_and_resolution_over_virtual_lan() {
        let mut host_a = CorgosNetStack::new(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x01],
            [192, 168, 1, 22],
            [192, 168, 1, 1],
        );
        let mut host_b = CorgosNetStack::new(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x02],
            [192, 168, 1, 23],
            [192, 168, 1, 1],
        );
        assert!(host_a.set_hostname("gpd-micro", 1_000_000));
        assert!(host_b.set_hostname("xps-9370", 1_000_000));
        // Clear unsolicited announcements so we explicitly exercise query -> reply.
        while host_a.pop_tx_frame().is_some() {}
        while host_b.pop_tx_frame().is_some() {}

        host_a.mdns_start_query("xps-9370.local", 2_000_000).unwrap();

        for step in 0..8u64 {
            let now = 3_000_000 + step * 10_000_000;
            while let Some(f) = host_a.pop_tx_frame() {
                host_b.ingest_rx_frame(f);
            }
            host_b.poll(now);
            while let Some(f) = host_b.pop_tx_frame() {
                host_a.ingest_rx_frame(f);
            }
            host_a.poll(now);
        }

        let resolved = host_a.dns_lookup_cached("xps-9370.local", 50_000_000);
        assert_eq!(resolved, Some(u32::from_be_bytes([192, 168, 1, 23])));
    }
}
