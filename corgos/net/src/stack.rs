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
//! Limitations: IPv4 only; fixed 256 KiB per-socket TCP buffers (`TCP_BUF_SIZE`); DNS cache holds
//! up to 256 entries with a fixed 5-minute TTL and clears all entries when full.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{
    EADDRINUSE, EAGAIN, EBADF, ECONNREFUSED, EINVAL, ENOENT, ENOTCONN, POLLHUP, POLLIN, POLLNVAL,
    POLLOUT, SOCK_DGRAM, SOCK_STREAM,
};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{dhcpv4, dns, icmp, tcp, udp};
pub use smoltcp::socket::dns::QueryHandle as DnsQueryHandle;
use smoltcp::time::Instant;
use smoltcp::wire::{
    DnsQueryType, EthernetAddress, Icmpv4Packet, Icmpv4Repr, IpAddress, IpCidr, IpEndpoint,
    IpListenEndpoint, Ipv4Address,
};

pub const TCP_BUF_SIZE: usize = 524_288;
/// Number of pre-armed `smoltcp` listening TCP sockets per bound listener port so
/// bursts of concurrent inbound connections (e.g. 16x16 = 32 parallel `scp` streams) never hit RST.
pub const TCP_LISTEN_BACKLOG: usize = 40;
const DNS_CACHE_TTL_NS: u64 = 300_000_000_000; // 5-minute RFC 1035 resolver cache
const DNS_CACHE_MAX_ENTRIES: usize = 256;

pub const DEFAULT_LOCAL_IP: [u8; 4] = [10, 0, 2, 15];
pub const DEFAULT_GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];
pub const DEFAULT_DNS_IP: [u8; 4] = [10, 0, 2, 3];
pub const LOOPBACK_IP: [u8; 4] = [127, 0, 0, 1];

/// In-memory Ethernet device implementing `smoltcp::phy::Device` over RX/TX frame queues.
pub struct VirtEthDevice {
    pub rx_queue: VecDeque<Vec<u8>>,
    pub tx_queue: VecDeque<Vec<u8>>,
    pub free_frames: Vec<Vec<u8>>,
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
            free_frames: Vec::with_capacity(512),
            rx_packets: 0,
            tx_packets: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            rx_csum_offload: false,
            mtu,
        }
    }

    pub fn alloc_frame_buf(&mut self, len: usize) -> Vec<u8> {
        if let Some(mut v) = self.free_frames.pop() {
            v.clear();
            v.resize(len, 0);
            v
        } else {
            let mut v = Vec::with_capacity(len.max(1536));
            v.resize(len, 0);
            v
        }
    }

    pub fn recycle_frame(&mut self, mut buf: Vec<u8>) {
        if self.free_frames.len() < 512 && buf.capacity() >= 1536 && buf.capacity() <= 4096 {
            buf.clear();
            self.free_frames.push(buf);
        }
    }

    pub fn push_rx_slice(&mut self, frame: &[u8]) {
        let mut buf = if let Some(mut v) = self.free_frames.pop() {
            v.clear();
            v
        } else {
            Vec::with_capacity(frame.len().max(1536))
        };
        buf.extend_from_slice(frame);
        self.rx_packets += 1;
        self.rx_bytes = self.rx_bytes.saturating_add(frame.len() as u64);
        self.rx_queue.push_back(buf);
    }

    pub fn push_rx_frame(&mut self, frame: Vec<u8>) {
        self.rx_packets += 1;
        self.rx_bytes = self.rx_bytes.saturating_add(frame.len() as u64);
        self.rx_queue.push_back(frame);
    }

    pub fn pop_tx_frame(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }
}

pub struct VirtRxToken(Vec<u8>);
pub struct VirtTxToken<'a>(
    &'a mut VecDeque<Vec<u8>>,
    &'a mut Vec<Vec<u8>>,
    &'a mut u64,
    &'a mut u64,
);

impl RxToken for VirtRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl<'a> TxToken for VirtTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = if let Some(mut v) = self.1.pop() {
            v.clear();
            v.resize(len, 0);
            v
        } else {
            let mut v = Vec::with_capacity(len.max(1536));
            v.resize(len, 0);
            v
        };
        let res = f(&mut buf);
        *self.2 += 1;
        *self.3 = (*self.3).saturating_add(len as u64);
        self.0.push_back(buf);
        res
    }
}

impl Device for VirtEthDevice {
    type RxToken<'a> = VirtRxToken where Self: 'a;
    type TxToken<'a> = VirtTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx_queue.pop_front()?;
        Some((
            VirtRxToken(frame),
            VirtTxToken(
                &mut self.tx_queue,
                &mut self.free_frames,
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
            &mut self.free_frames,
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

/// `smoltcp 0.14`-backed IPv4 network stack with DHCPv4, DNS cache, and BSD-style socket table.
pub struct CorgosNetStack {
    pub dev: VirtEthDevice,
    pub iface: Interface,
    pub sockets: SocketSet<'static>,
    icmp_handle: SocketHandle,
    dns_handle: SocketHandle,
    dhcp_handle: Option<SocketHandle>,
    local_ip: [u8; 4],
    gateway_ip: [u8; 4],
    fallback_ip: [u8; 4],
    fallback_gw: [u8; 4],
    dns_servers: Vec<[u8; 4]>,
    dhcp_configured: bool,
    dns_cache: BTreeMap<String, (u32, u64)>,
    pub icmp_replies: u64,
    pub completed_pings: VecDeque<u16>,
    pending_pings: VecDeque<([u8; 4], u16)>,
    managed: Vec<Option<ManagedSocket>>,
    closing_tcp: Vec<SocketHandle>,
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
        if !enable_dhcp {
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(
                    IpAddress::Ipv4(Ipv4Address::from_octets(local_ip)),
                    24,
                ));
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::from_octets(gateway_ip));
        }

        let mut sockets = SocketSet::new(vec![]);
        let icmp_rx = icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 8], vec![0u8; 1024]);
        let icmp_tx = icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 8], vec![0u8; 1024]);
        let mut icmp_sock = icmp::Socket::new(icmp_rx, icmp_tx);
        let _ = icmp_sock.bind(icmp::Endpoint::Ident(0xC060));
        let icmp_handle = sockets.add(icmp_sock);

        let dns_servers = [IpAddress::Ipv4(Ipv4Address::from_octets(DEFAULT_DNS_IP))];
        let dns_sock = dns::Socket::new(&dns_servers, vec![]);
        let dns_handle = sockets.add(dns_sock);

        let dhcp_handle = if enable_dhcp {
            Some(sockets.add(dhcpv4::Socket::new()))
        } else {
            None
        };

        Self {
            dev,
            iface,
            sockets,
            icmp_handle,
            dns_handle,
            dhcp_handle,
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
            icmp_replies: 0,
            completed_pings: VecDeque::new(),
            pending_pings: VecDeque::new(),
            managed: Vec::new(),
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

    /// Bring up an external NIC (Wi-Fi, Ethernet, or USB NIC) with its hardware
    /// MAC address and start RFC 2131 DHCPv4 without discarding existing listening sockets
    /// (such as `sshd` bound to `0.0.0.0:22` before Wi-Fi association completes).
    pub fn activate_external_link(&mut self, mac: [u8; 6]) {
        self.iface.set_hardware_addr(EthernetAddress(mac).into());
        self.iface.update_ip_addrs(|addrs| addrs.clear());
        self.iface.routes_mut().remove_default_ipv4_route();
        self.local_ip = [0, 0, 0, 0];
        self.gateway_ip = [0, 0, 0, 0];
        self.dns_servers.clear();
        self.dhcp_configured = false;
        self.dev.rx_queue.clear();
        self.dev.tx_queue.clear();
        if let Some(h) = self.dhcp_handle {
            self.sockets.get_mut::<dhcpv4::Socket>(h).reset();
        } else {
            self.dhcp_handle = Some(self.sockets.add(dhcpv4::Socket::new()));
        }
    }

    /// Clear interface IP configuration and pending frames when the active external NIC drops carrier.
    pub fn deactivate_external_link(&mut self) {
        self.iface.update_ip_addrs(|addrs| addrs.clear());
        self.iface.routes_mut().remove_default_ipv4_route();
        self.local_ip = [0, 0, 0, 0];
        self.gateway_ip = [0, 0, 0, 0];
        self.dns_servers.clear();
        self.dhcp_configured = false;
        self.dev.rx_queue.clear();
        self.dev.tx_queue.clear();
        if let Some(h) = self.dhcp_handle {
            self.sockets.get_mut::<dhcpv4::Socket>(h).reset();
        }
    }

    /// Configure upstream DNS servers explicitly (also called automatically upon DHCPv4 lease).
    pub fn set_dns_servers(&mut self, servers: &[[u8; 4]]) {
        if servers.is_empty() {
            return;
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

    /// Check the in-memory RFC 1035 DNS cache for an unexpired A-record entry.
    pub fn dns_lookup_cached(&self, hostname: &str, now_ns: u64) -> Option<u32> {
        self.dns_cache
            .get(hostname)
            .and_then(|&(ip, exp)| if now_ns < exp { Some(ip) } else { None })
    }

    /// Insert a resolved IPv4 address into the DNS TTL cache.
    pub fn dns_cache_insert(&mut self, hostname: &str, ipv4_be: u32, now_ns: u64) {
        if self.dns_cache.len() >= DNS_CACHE_MAX_ENTRIES {
            self.dns_cache.clear();
        }
        self.dns_cache.insert(
            String::from(hostname),
            (ipv4_be, now_ns.saturating_add(DNS_CACHE_TTL_NS)),
        );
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
        let cx = self.iface.context();
        let sock = self.sockets.get_mut::<dns::Socket>(self.dns_handle);
        let qh = sock
            .start_query(cx, hostname, DnsQueryType::A)
            .map_err(|_| -EAGAIN)?;
        self.poll(now_ns);
        Ok(qh)
    }

    /// Poll an in-flight `smoltcp` DNS query: `Ok(Some(ipv4_be))` when resolved, `Ok(None)` while
    /// still waiting for UDP reply, or `Err(-ENOENT)` on `NXDOMAIN` or failure.
    pub fn dns_poll(&mut self, qh: dns::QueryHandle, now_ns: u64) -> Result<Option<u32>, i32> {
        self.poll(now_ns);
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

    fn now_instant(now_ns: u64) -> Instant {
        Instant::from_micros((now_ns / 1000) as i64)
    }

    fn alloc_port(&mut self) -> u16 {
        let p = self.next_ephemeral_port;
        self.next_ephemeral_port = if p >= 60000 { 40000 } else { p + 1 };
        p
    }

    fn is_loopback_ip(&self, ip: u32) -> bool {
        ip == 0 || ip == u32::from_be_bytes(LOOPBACK_IP)
    }

    pub fn set_rx_checksum_offload(&mut self, enabled: bool) {
        self.dev.rx_csum_offload = enabled;
    }

    pub fn ingest_rx_frame(&mut self, frame: Vec<u8>) {
        self.dev.push_rx_frame(frame);
    }

    pub fn ingest_rx_slice(&mut self, frame: &[u8]) {
        self.dev.push_rx_slice(frame);
    }

    pub fn pop_tx_frame(&mut self) -> Option<Vec<u8>> {
        self.dev.pop_tx_frame()
    }

    pub fn recycle_frame(&mut self, frame: Vec<u8>) {
        self.dev.recycle_frame(frame);
    }

    /// Drive `smoltcp` state machines (ARP, IPv4, ICMP, UDP, RFC 793 TCP timers & retransmits).
    /// Returns `true` if any socket or ping state changed so callers can wake waiters.
    pub fn poll(&mut self, now_ns: u64) -> bool {
        let ts = Self::now_instant(now_ns);
        let mut activity = false;

        // Flush any queued ICMP Echo Requests into the smoltcp ICMP socket.
        {
            let icmp_s = self.sockets.get_mut::<icmp::Socket>(self.icmp_handle);
            while let Some((dst, seq)) = self.pending_pings.front().copied() {
                if !icmp_s.can_send() {
                    break;
                }
                let payload = b"CorgOS-smoltcp-Ping!";
                let repr = Icmpv4Repr::EchoRequest {
                    ident: 0xC060,
                    seq_no: seq,
                    data: payload,
                };
                let dst_ip = IpAddress::Ipv4(Ipv4Address::from_octets(dst));
                if let Ok(buf) = icmp_s.send(repr.buffer_len(), dst_ip) {
                    let mut pkt = Icmpv4Packet::new_unchecked(buf);
                    repr.emit(&mut pkt, &self.dev.capabilities().checksum);
                    self.pending_pings.pop_front();
                    activity = true;
                } else {
                    break;
                }
            }
        }

        if self.iface.poll(ts, &mut self.dev, &mut self.sockets) != smoltcp::iface::PollResult::None {
            activity = true;
        }

        // Process RFC 2131 DHCPv4 lease state transitions (IP, default gateway, DNS servers).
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
                        }
                        if !cfg.dns_servers.is_empty() {
                            let dns_octets: Vec<[u8; 4]> =
                                cfg.dns_servers.iter().map(|ip| ip.octets()).collect();
                            self.set_dns_servers(&dns_octets);
                        }
                        activity = true;
                    }
                    dhcpv4::Event::Deconfigured => {
                        self.dhcp_configured = false;
                        self.local_ip = [0, 0, 0, 0];
                        self.gateway_ip = [0, 0, 0, 0];
                        self.dns_servers.clear();
                        self.iface.update_ip_addrs(|addrs| addrs.clear());
                        self.iface.routes_mut().remove_default_ipv4_route();
                        activity = true;
                    }
                }
            }
        }
        // Reclaim closed or time-wait TCP sockets so their 256 KiB buffers are released.
        if !self.closing_tcp.is_empty() {
            let mut still_closing = Vec::new();
            for h in core::mem::take(&mut self.closing_tcp) {
                let st = self.sockets.get::<tcp::Socket>(h).state();
                if matches!(st, tcp::State::Closed | tcp::State::TimeWait) {
                    self.sockets.remove(h);
                } else {
                    still_closing.push(h);
                }
            }
            self.closing_tcp = still_closing;
        }

        // Drain any received ICMPv4 Echo Replies.
        {
            let icmp_s = self.sockets.get_mut::<icmp::Socket>(self.icmp_handle);
            while icmp_s.can_recv() {
                if let Ok((data, _peer)) = icmp_s.recv() {
                    if let Ok(pkt) = Icmpv4Packet::new_checked(data) {
                        if let Ok(Icmpv4Repr::EchoReply { seq_no, .. }) =
                            Icmpv4Repr::parse(&pkt, &self.dev.capabilities().checksum)
                        {
                            self.icmp_replies += 1;
                            self.completed_pings.push_back(seq_no);
                            activity = true;
                        }
                    }
                }
            }
        }

        activity
    }

    /// Exact timeout in nanoseconds until `smoltcp` next needs a timer event (for `SYS_EVENT_WAIT`).
    pub fn poll_delay_ns(&mut self, now_ns: u64) -> Option<u64> {
        let ts = Self::now_instant(now_ns);
        self.iface
            .poll_delay(ts, &self.sockets)
            .map(|d| d.total_micros().saturating_mul(1000))
    }

    pub fn send_icmp_ping(&mut self, dst_ip: [u8; 4], seq: u16, now_ns: u64) {
        self.pending_pings.push_back((dst_ip, seq));
        self.poll(now_ns);
    }

    pub fn take_ping_reply(&mut self, seq: u16) -> bool {
        if let Some(pos) = self.completed_pings.iter().position(|&s| s == seq) {
            self.completed_pings.remove(pos);
            true
        } else {
            false
        }
    }

    pub fn create_socket(&mut self, sock_type: i32) -> Result<u32, i32> {
        if sock_type != SOCK_DGRAM && sock_type != SOCK_STREAM {
            return Err(-EINVAL);
        }
        let id = self.managed.len() as u32 + 1;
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
        self.managed.push(Some(ManagedSocket {
            id,
            sock_type,
            local_ip: 0,
            local_port: 0,
            peer_ip: 0,
            peer_port: 0,
            backend,
        }));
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
        let port = if port == 0 { self.alloc_port() } else { port };
        for s in self.managed.iter().flatten() {
            if s.id != sid && s.local_port == port && s.local_port != 0 && s.sock_type == self.sock_ref(sid)?.sock_type {
                return Err(-EADDRINUSE);
            }
        }
        let is_ext = !self.is_loopback_ip(ip);
        let stype = self.sock_ref(sid)?.sock_type;

        if is_ext && stype == SOCK_DGRAM {
            let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 8192]);
            let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 8192]);
            let mut sock = udp::Socket::new(rx, tx);
            sock.bind(IpListenEndpoint { addr: None, port })
                .map_err(|_| -EADDRINUSE)?;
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
        if stype != SOCK_STREAM {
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
        let lp = {
            let s = self.sock_ref(sid)?;
            if s.sock_type != SOCK_STREAM {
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
        self.poll(now_ns);
        Ok(())
    }

    /// Poll external TCP 3-way handshake progress: `Ok(true)` once Established/CloseWait,
    /// `Ok(false)` while still connecting (`SynSent`/`SynReceived`), `Err(-ECONNREFUSED)` on reset/close.
    pub fn connect_state(&self, sid: u32) -> Result<bool, i32> {
        let s = self.sock_ref(sid)?;
        match s.backend {
            SockBackend::LoopTcp { connected, .. } => Ok(connected),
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
        if src_port == 0 {
            src_port = self.alloc_port();
            self.sock_mut(sid)?.local_port = src_port;
        }

        match self.sock_ref(sid)?.backend {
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
                let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 8192]);
                let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 8192]);
                let mut sock = udp::Socket::new(rx, tx);
                let _ = sock.bind(IpListenEndpoint { addr: None, port: src_port });
                let ep = IpEndpoint::new(
                    IpAddress::Ipv4(Ipv4Address::from_octets(eff_ip.to_be_bytes())),
                    eff_port,
                );
                let _ = sock.send_slice(data, ep);
                let h = self.sockets.add(sock);
                self.sock_mut(sid)?.backend = SockBackend::SmolUdp(h);
                self.poll(now_ns);
                Ok((data.len(), None))
            }
            SockBackend::SmolUdp(h) => {
                let ep = IpEndpoint::new(
                    IpAddress::Ipv4(Ipv4Address::from_octets(eff_ip.to_be_bytes())),
                    eff_port,
                );
                self.sockets
                    .get_mut::<udp::Socket>(h)
                    .send_slice(data, ep)
                    .map_err(|_| -EAGAIN)?;
                self.poll(now_ns);
                let _ = stype;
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
        let max_len = dst.len();
        let (peer_ip, peer_port) = {
            let s = self.sock_ref(sid)?;
            (s.peer_ip, s.peer_port)
        };
        let smol_h = match self.sock_mut(sid)?.backend {
            SockBackend::LoopUdp { ref mut rx_dgrams } => {
                if let Some(dg) = rx_dgrams.pop_front() {
                    let n = dg.data.len().min(max_len);
                    dst[..n].copy_from_slice(&dg.data[..n]);
                    return Ok(Some((n, dg.src_ip, dg.src_port)));
                }
                return Ok(None);
            }
            SockBackend::LoopTcp { ref mut rx_stream, .. } => {
                if !rx_stream.is_empty() {
                    let n = rx_stream.len().min(max_len);
                    for slot in dst.iter_mut().take(n) {
                        *slot = rx_stream.pop_front().unwrap();
                    }
                    return Ok(Some((n, peer_ip, peer_port)));
                }
                return Ok(None);
            }
            SockBackend::SmolTcp(h) => (true, h),
            SockBackend::SmolUdp(h) => (false, h),
        };

        if smol_h.0 {
            let sock = self.sockets.get_mut::<tcp::Socket>(smol_h.1);
            if sock.can_recv() {
                let prev_rx = sock.recv_queue();
                if let Ok(n) = sock.recv_slice(dst) {
                    let window_edge = prev_rx >= TCP_BUF_SIZE / 2 || !sock.may_recv();
                    if poll_now || window_edge {
                        self.poll(now_ns);
                    }
                    return Ok(Some((n, peer_ip, peer_port)));
                }
            } else if !sock.may_recv() {
                // Peer closed (FIN received or connection closed) and RX buffer drained: report 0-byte EOF.
                return Ok(Some((0, peer_ip, peer_port)));
            }
            Ok(None)
        } else {
            let sock = self.sockets.get_mut::<udp::Socket>(smol_h.1);
            if sock.can_recv() {
                if let Ok((data, meta)) = sock.recv() {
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
                SockBackend::LoopTcp { ext_listeners, .. } => {
                    for h in ext_listeners {
                        self.sockets.get_mut::<tcp::Socket>(h).abort();
                        self.sockets.remove(h);
                    }
                }
                SockBackend::SmolTcp(h) => {
                    self.sockets.get_mut::<tcp::Socket>(h).close();
                    self.closing_tcp.push(h);
                    self.poll(now_ns);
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
            SockBackend::LoopUdp { ref rx_dgrams } => {
                if !rx_dgrams.is_empty() {
                    ev |= POLLIN;
                }
            }
            SockBackend::LoopTcp {
                ref rx_stream,
                ref accept_queue,
                ref ext_listeners,
                ..
            } => {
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
            }
        }
        ev
    }

    /// Snapshot all active TCP/UDP sockets for `netstat` reporting.
    pub fn list_sockets(&self) -> Vec<SocketStatEntry> {
        let mut out = Vec::new();
        for s in self.managed.iter().flatten() {
            match s.backend {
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
