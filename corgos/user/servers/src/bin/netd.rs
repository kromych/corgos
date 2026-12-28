//! Multi-interface userspace networking server (`netd`) over `smoltcp 0.14`.
//!
//! Drives VirtIO-Net PCI Modern (QEMU) or up to three concurrent shared-memory
//! hardware NICs (`rtl8168-eth0`, `usb0`, `wlan0`), giving each active interface
//! its own independent `CorgosNetStack` with RFC 2131 DHCPv4 (including Option 12
//! hostname), RFC 6762 mDNS responder/resolver (`224.0.0.251:5353`), RFC 1035 DNS,
//! ICMPv4, RFC 793 TCP, UDP, SNTP time discipline, and optional UDP netconsole.
//!
//! Wildcard `0.0.0.0:<port>` TCP listeners (e.g., `sshd` on port 22) bind across
//! all interfaces simultaneously so parallel connections arrive on wired Ethernet,
//! USB NIC, and Wi-Fi concurrently without standby failover delays.
//!
//! Limitations: single-threaded event loop; IPC socket payloads are capped at
//! 256 KiB (`NET_SHM_MAX`); and VirtIO-Net TX offload/TSO is not negotiated.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::{CapId, CapKind, CAP_PERF_READER, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{
    nic_binding_key, udp_request, validate_hostname, PosixOp, EAGAIN, EBADF, EINVAL, EIO, EMFILE,
    ENODEV, ENOENT, ENOSYS, POLLERR, POLLNVAL,
    SOCK_DGRAM, SOCK_STREAM,
};
use corgos_abi::vm::VmPerms;
use corgos_net::mdns::{canonical_mdns_fqdn, is_local_domain};
use corgos_net::pcap::{CaptureFilter, CAP_DIR_RX, CAP_DIR_TX};
use corgos_net::router::{
    build_arp_request, build_icmp_time_exceeded, try_forward_ipv4_in_place, ForwardDecision,
    NeighborTable, RouteTable,
};
use corgos_net::stack::{
    parse_ipv4_literal, CorgosNetStack, DnsQueryHandle, DEFAULT_GATEWAY_IP, DEFAULT_LOCAL_IP,
    LOOPBACK_IP,
};
use corgos_servers::net_capture::{parse_ipv4_cidr, parse_mac_addr, CaptureTap};
use corgos_servers::net_fwd::{VirtioRxQueue, VirtioTxQueue, PKT_STRIDE, VIRTIO_NET_HDR_LEN};
use corgos_servers::nic_ring::{NicShmRing, NIC_RING_PAGES, NIC_RING_SLOTS};
use corgos_servers::sntp_client::SntpClient;
use corgos_servers::{
    read_boot_config, signal_daemon_ready, SLOT_HW_IRQ, SLOT_HW_IRQ1, SLOT_HW_IRQ2, SLOT_HW_IRQ3,
    SLOT_HW_REG, SLOT_HW_REG1, SLOT_HW_REG2, SLOT_HW_REG3, SLOT_NIC0_RX_NOTIF, SLOT_NIC0_SHM,
    SLOT_NIC0_TX_NOTIF, SLOT_NIC1_RX_NOTIF, SLOT_NIC1_SHM, SLOT_NIC1_TX_NOTIF, SLOT_NIC2_RX_NOTIF,
    SLOT_NIC2_SHM, SLOT_NIC2_TX_NOTIF, SLOT_NIC3_RX_NOTIF, SLOT_NIC3_SHM, SLOT_NIC3_TX_NOTIF,
    SLOT_SVC_EP, SLOT_WAKE_NOTIF,
};
use libcorgo::virtio::{self, VirtQueue};
use libcorgo::{heap, sys, uprintln};

const NET_SHM_MAX: usize = 262_144;
const NET_SHM_PAGES: usize = NET_SHM_MAX / 4096;

struct SingleVirtio {
    rx: VirtioRxQueue,
    tx: VirtioTxQueue,
}

struct ShmNicPort {
    ring: NicShmRing,
    rx_notif: CapId,
    tx_notif: CapId,
    tx_pending: bool,
}

enum NicTransport {
    VirtIo(alloc::boxed::Box<SingleVirtio>),
    Shm(ShmNicPort),
    LoopOnly,
}

struct NicSlot {
    name: &'static str,
    transport: NicTransport,
    stack: CorgosNetStack,
    mac: [u8; 6],
    link_up: bool,
    dhcp_logged: bool,
    is_static_cfg: bool,
    fwd_rx_pkts: u64,
    fwd_tx_pkts: u64,
    fwd_rx_bytes: u64,
    fwd_bytes: u64,
    fwd_drops: u64,
}

impl NicSlot {
    fn is_virtio(&self) -> bool {
        matches!(self.transport, NicTransport::VirtIo(_))
    }

    fn has_hw_link(&self) -> bool {
        self.link_up && !matches!(self.transport, NicTransport::LoopOnly)
    }

    /// RX packets, TX packets, RX bytes, TX bytes, including forwarded frames.
    fn traffic(&self) -> [u64; 4] {
        let dev = &self.stack.dev;
        [
            dev.rx_packets.saturating_add(self.fwd_rx_pkts),
            dev.tx_packets.saturating_add(self.fwd_tx_pkts),
            dev.rx_bytes.saturating_add(self.fwd_rx_bytes),
            dev.tx_bytes.saturating_add(self.fwd_bytes),
        ]
    }

    #[inline]
    fn tx_raw_slice_no_kick(&mut self, frame: &[u8]) -> bool {
        if !self.link_up {
            return false;
        }
        match &mut self.transport {
            NicTransport::VirtIo(v) => v.tx.tx_raw_slice_no_kick(frame),
            NicTransport::Shm(port) => {
                let pushed = port.ring.push_tx(frame);
                port.tx_pending |= pushed;
                pushed
            }
            NicTransport::LoopOnly => false,
        }
    }

    #[inline]
    fn kick_tx(&mut self) {
        match &mut self.transport {
            NicTransport::VirtIo(v) => v.tx.kick_tx(),
            NicTransport::Shm(port) => {
                if port.tx_pending {
                    port.tx_pending = false;
                    let _ = sys::notify_signal(port.tx_notif, 1);
                }
            }
            NicTransport::LoopOnly => {}
        }
    }

    fn flush_tx_with_tap(&mut self, nic_idx: u8, tap: &mut CaptureTap, now: u64) {
        match &mut self.transport {
            NicTransport::VirtIo(v) => {
                v.tx.reclaim_tx_used();
                while let Some(frame) = self.stack.pop_tx_frame() {
                    if v.tx.tx_raw_slice_no_kick(&frame) {
                        if tap.is_active() {
                            tap.tap(now, nic_idx, CAP_DIR_TX, &frame);
                        }
                        self.stack.recycle_frame(frame);
                    } else {
                        self.stack.dev.tx_queue.push_front(frame);
                        break;
                    }
                }
                v.tx.kick_tx();
            }
            NicTransport::Shm(port) => {
                if !self.link_up {
                    while let Some(frame) = self.stack.pop_tx_frame() {
                        self.stack.recycle_frame(frame);
                    }
                    return;
                }
                let mut pushed = false;
                while let Some(frame) = self.stack.pop_tx_frame() {
                    if port.ring.push_tx(&frame) {
                        if tap.is_active() {
                            tap.tap(now, nic_idx, CAP_DIR_TX, &frame);
                        }
                        pushed = true;
                        self.stack.recycle_frame(frame);
                    } else {
                        self.stack.dev.tx_queue.push_front(frame);
                        break;
                    }
                }
                if pushed || port.tx_pending {
                    port.tx_pending = false;
                    let _ = sys::notify_signal(port.tx_notif, 1);
                }
            }
            NicTransport::LoopOnly => {
                while let Some(frame) = self.stack.pop_tx_frame() {
                    self.stack.recycle_frame(frame);
                }
            }
        }
    }
}

enum GlobalSock {
    Unbound {
        sock_type: i32,
    },
    Single {
        nic_idx: usize,
        inner_sid: u32,
    },
    Wildcard {
        inner_sids: Vec<(usize, u32)>,
        rr_cursor: usize,
    },
}

struct RoutingMeta {
    ips: [([u8; 4], u8); 8],
    macs: [[u8; 6]; 8],
    count: usize,
}

struct NetServer {
    nics: Vec<NicSlot>,
    socks: Vec<Option<GlobalSock>>,
    hostname: String,
    sent_pings: Vec<(u16, u64, usize)>,
    pending_dns: BTreeMap<String, (usize, DnsQueryHandle, u64)>,
    pending_mdns: BTreeMap<String, (u64, u64)>,
    sntp: SntpClient,
    sntp_nic: Option<usize>,
    netconsole: Option<NetConsoleStreamer>,
    routes: RouteTable,
    neighbors: NeighborTable,
    forwarding: bool,
    mdns_global_enabled: bool,
    pending_arp: VecDeque<(usize, [u8; 4], Vec<u8>)>,
    last_icmp_te_ns: u64,
    captures: CaptureTap,
    boot_ns: u64,
    scratch_va: u64,
}

impl NetServer {
    // DNS query handles and UDP socket IDs belong to one NIC's stack.
    // Finish or cancel the active request on its owner before switching.
    fn sntp_owner(&self) -> usize {
        self.sntp_nic.filter(|_| self.sntp.is_active()).unwrap_or_else(|| self.primary_nic_idx())
    }

    fn step_sntp(&mut self, now: u64) -> bool {
        let Some(p) = self.sntp_nic else { return false };
        if self.sntp.step(&mut self.nics[p].stack, now) {
            self.flush_nic_tx(p, now);
            return true;
        }
        false
    }

    fn primary_nic_idx(&self) -> usize {
        if let Some(i) = self
            .nics
            .iter()
            .position(|n| n.has_hw_link() && n.stack.dhcp_configured())
        {
            return i;
        }
        if let Some(i) = self
            .nics
            .iter()
            .position(|n| n.has_hw_link() && n.stack.has_ipv4())
        {
            return i;
        }
        if let Some(i) = self.nics.iter().position(|n| n.has_hw_link()) {
            return i;
        }
        0
    }

    fn any_hw_link(&self) -> bool {
        self.nics.iter().any(|n| n.has_hw_link())
    }

    fn nic_for_local_ip(&self, ip_be: u32) -> Option<usize> {
        if ip_be == 0 || ip_be == u32::from_be_bytes(LOOPBACK_IP) {
            return None;
        }
        self.nics
            .iter()
            .position(|n| n.has_hw_link() && u32::from_be_bytes(n.stack.local_ip()) == ip_be)
    }

    fn nic_for_dst_ip(&self, dst_ip_be: u32) -> usize {
        if dst_ip_be == 0 || dst_ip_be == u32::from_be_bytes(LOOPBACK_IP) {
            return 0;
        }
        if let Some(i) = self.nic_for_local_ip(dst_ip_be) {
            return i;
        }
        if let Some(rm) = self.routes.lookup(dst_ip_be.to_be_bytes()) {
            if rm.nic_idx < self.nics.len() && self.nics[rm.nic_idx].has_hw_link() {
                return rm.nic_idx;
            }
        }
        // Prefer an interface sharing the destination's /24 prefix (if uniquely matched),
        // otherwise fall back to the highest-priority configured NIC (`eth0` > `usb0` > `wlan0`).
        let dst_net = dst_ip_be & 0xFFFF_FF00;
        if let Some(i) = self.nics.iter().position(|n| {
            n.has_hw_link()
                && n.stack.has_ipv4()
                && (u32::from_be_bytes(n.stack.local_ip()) & 0xFFFF_FF00) == dst_net
        }) {
            return i;
        }
        self.primary_nic_idx()
    }

    fn alloc_global_sock(&mut self, gs: GlobalSock) -> Option<u32> {
        const MAX_GLOBAL_SOCKETS: usize = 512;
        for (idx, slot) in self.socks.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(gs);
                return Some((idx + 1) as u32);
            }
        }
        if self.socks.len() >= MAX_GLOBAL_SOCKETS {
            return None;
        }
        self.socks.push(Some(gs));
        Some(self.socks.len() as u32)
    }

    fn get_sock(&self, gsid: u32) -> Option<&GlobalSock> {
        if gsid == 0 {
            return None;
        }
        self.socks.get((gsid - 1) as usize)?.as_ref()
    }

    fn get_sock_mut(&mut self, gsid: u32) -> Option<&mut GlobalSock> {
        if gsid == 0 {
            return None;
        }
        self.socks.get_mut((gsid - 1) as usize)?.as_mut()
    }

    /// Materialize an `Unbound` socket onto `target_nic` on first `connect`/`sendto`/`bind`.
    fn materialize_single(&mut self, gsid: u32, target_nic: usize) -> Result<(usize, u32), i32> {
        let stype = match self.get_sock(gsid) {
            Some(GlobalSock::Single { nic_idx, inner_sid }) => return Ok((*nic_idx, *inner_sid)),
            Some(GlobalSock::Unbound { sock_type }) => *sock_type,
            Some(GlobalSock::Wildcard { .. }) => return Err(-EINVAL),
            None => return Err(-EBADF),
        };
        let nic_idx = target_nic.min(self.nics.len().saturating_sub(1));
        let inner_sid = self.nics[nic_idx].stack.create_socket(stype)?;
        if let Some(slot) = self.socks.get_mut((gsid - 1) as usize) {
            *slot = Some(GlobalSock::Single { nic_idx, inner_sid });
        }
        Ok((nic_idx, inner_sid))
    }

    /// Unlike a wildcard bind, an advertised UDP endpoint cannot silently
    /// move to another NIC after a link change, even on the same subnet.
    fn udp_endpoint(&mut self, msg: &IpcMsg) -> Result<(u32, u16), i32> {
        udp_request(msg, sys::clock_ns())?;
        let sid = msg.words[0] as u32;
        if msg.tag == PosixOp::UdpBind as u64 {
            if !matches!(self.get_sock(sid), Some(GlobalSock::Unbound { sock_type: SOCK_DGRAM })) {
                return Err(-EINVAL);
            }
            let [_, ip, port, lo, hi, _] = msg.words;
            let key = [lo, hi];
            let ip = ip as u32;
            let mut matches = self.nics.iter().enumerate().filter(|(_, n)| {
                n.has_hw_link() && n.stack.has_ipv4() && u32::from_be_bytes(n.stack.local_ip()) == ip
                    && (key == [0; 2] || nic_binding_key(n.name) == Some(key))
            });
            let (target, _) = matches.next().ok_or(-ENODEV)?;
            if matches.next().is_some() || ip == u32::from_be_bytes(LOOPBACK_IP) {
                return Err(-EINVAL);
            }
            let (ni, inner) = self.materialize_single(sid, target)?;
            self.nics[ni].stack.bind(inner, ip, port as u16)?;
        }
        let Some(GlobalSock::Single { nic_idx, inner_sid }) = self.get_sock(sid) else {
            return Err(-EBADF);
        };
        let nic = &self.nics[*nic_idx];
        if !nic.has_hw_link() || !nic.stack.has_ipv4() {
            return Err(-ENODEV);
        }
        nic.stack.udp_local_addr(*inner_sid)
    }

    fn bind_socket(&mut self, gsid: u32, ip: u32, port: u16, key: [u64; 2]) -> Result<(), i32> {
        if key != [0; 2] {
            // A source address alone can match multiple interfaces. Attach
            // only to the requested stack. Connect keeps a Single socket there.
            if !matches!(self.get_sock(gsid), Some(GlobalSock::Unbound { sock_type: SOCK_STREAM }))
                || ip == 0 || ip == u32::from_be_bytes(LOOPBACK_IP)
            {
                return Err(-EINVAL);
            }
            let target = self.nics.iter().position(|n| {
                nic_binding_key(n.name) == Some(key) && n.has_hw_link() && n.stack.has_ipv4()
                    && u32::from_be_bytes(n.stack.local_ip()) == ip
            }).ok_or(-ENODEV)?;
            let (ni, inner) = self.materialize_single(gsid, target)?;
            return self.nics[ni].stack.bind(inner, ip, port);
        }
        let stype = match self.get_sock(gsid) {
            Some(GlobalSock::Unbound { sock_type }) => *sock_type,
            Some(GlobalSock::Single { nic_idx, inner_sid }) => {
                let (ni, is) = (*nic_idx, *inner_sid);
                return self.nics[ni].stack.bind(is, ip, port);
            }
            Some(GlobalSock::Wildcard { .. }) => return Err(-EINVAL),
            None => return Err(-EBADF),
        };

        // Wildcard `0.0.0.0` TCP bind attaches to every NIC stack so inbound connections
        // are accepted across wired Ethernet, USB NIC, Wi-Fi, and loopback concurrently.
        if ip == 0 && stype == SOCK_STREAM {
            let mut inner_sids: Vec<(usize, u32)> = Vec::with_capacity(self.nics.len());
            for nic_idx in 0..self.nics.len() {
                let stack = &mut self.nics[nic_idx].stack;
                let result = stack.create_socket(SOCK_STREAM).and_then(|inner| {
                    inner_sids.push((nic_idx, inner));
                    stack.bind(inner, 0, port)
                });
                if let Err(e) = result {
                    for (prev_ni, prev_sid) in inner_sids {
                        self.nics[prev_ni].stack.close_socket(prev_sid, 0);
                    }
                    return Err(e);
                }
            }
            if let Some(slot) = self.socks.get_mut((gsid - 1) as usize) {
                *slot = Some(GlobalSock::Wildcard {
                    inner_sids,
                    rr_cursor: 0,
                });
            }
            return Ok(());
        }

        let target_nic = if let Some(ni) = self.nic_for_local_ip(ip) {
            ni
        } else if ip == u32::from_be_bytes(LOOPBACK_IP) {
            0
        } else {
            self.primary_nic_idx()
        };
        let (ni, inner) = self.materialize_single(gsid, target_nic)?;
        self.nics[ni].stack.bind(inner, ip, port)
    }

    fn listen_socket(&mut self, gsid: u32) -> Result<(), i32> {
        let info = match self.get_sock(gsid) {
            Some(GlobalSock::Single { nic_idx, inner_sid }) => {
                let (ni, is) = (*nic_idx, *inner_sid);
                return self.nics[ni].stack.listen(is);
            }
            Some(GlobalSock::Wildcard { inner_sids, .. }) => inner_sids.clone(),
            _ => return Err(-EINVAL),
        };
        for (ni, inner) in info {
            self.nics[ni].stack.listen(inner)?;
        }
        Ok(())
    }

    fn accept_socket(&mut self, gsid: u32) -> Result<Option<(u32, u32, u16)>, i32> {
        match self.get_sock(gsid) {
            Some(GlobalSock::Single { nic_idx, inner_sid }) => {
                let (ni, is) = (*nic_idx, *inner_sid);
                match self.nics[ni].stack.accept_try(is)? {
                    Some(peer_inner) => {
                        let (pip, pport) = self.nics[ni].stack.socket_peer(peer_inner);
                        let Some(new_gsid) = self.alloc_global_sock(GlobalSock::Single {
                            nic_idx: ni,
                            inner_sid: peer_inner,
                        }) else {
                            self.nics[ni].stack.close_socket(peer_inner, 0);
                            let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
                            return Err(-EMFILE);
                        };
                        Ok(Some((new_gsid, pip, pport)))
                    }
                    None => Ok(None),
                }
            }
            Some(GlobalSock::Wildcard {
                inner_sids,
                rr_cursor,
                ..
            }) => {
                let list = inner_sids.clone();
                let n = list.len();
                if n == 0 {
                    return Ok(None);
                }
                let start = *rr_cursor % n;
                for step in 0..n {
                    let idx = (start + step) % n;
                    let (ni, is) = list[idx];
                    if let Some(peer_inner) = self.nics[ni].stack.accept_try(is)? {
                        let (pip, pport) = self.nics[ni].stack.socket_peer(peer_inner);
                        if let Some(GlobalSock::Wildcard { rr_cursor: ref mut c, .. }) =
                            self.get_sock_mut(gsid)
                        {
                            *c = (idx + 1) % n;
                        }
                        let Some(new_gsid) = self.alloc_global_sock(GlobalSock::Single {
                            nic_idx: ni,
                            inner_sid: peer_inner,
                        }) else {
                            self.nics[ni].stack.close_socket(peer_inner, 0);
                            let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
                            return Err(-EMFILE);
                        };
                        return Ok(Some((new_gsid, pip, pport)));
                    }
                }
                Ok(None)
            }
            _ => Err(-EINVAL),
        }
    }

    fn poll_socket(&self, gsid: u32) -> i16 {
        match self.get_sock(gsid) {
            Some(GlobalSock::Single { nic_idx, inner_sid }) => {
                let nic = &self.nics[*nic_idx];
                match nic.stack.udp_local_addr(*inner_sid) {
                    Ok(_) if !nic.has_hw_link() || !nic.stack.has_ipv4() => POLLERR,
                    Err(e) if e == -ENODEV => POLLERR,
                    _ => nic.stack.poll_revents(*inner_sid),
                }
            }
            Some(GlobalSock::Wildcard { inner_sids, .. }) => {
                let mut rev = 0i16;
                for &(ni, is) in inner_sids {
                    rev |= self.nics[ni].stack.poll_revents(is);
                }
                rev
            }
            Some(GlobalSock::Unbound { .. }) => 0,
            None => POLLNVAL,
        }
    }

    fn close_socket(&mut self, gsid: u32, now: u64) {
        if gsid == 0 {
            return;
        }
        let Some(old) = self.socks.get_mut((gsid - 1) as usize).and_then(|s| s.take()) else {
            return;
        };
        match old {
            GlobalSock::Single { nic_idx, inner_sid } => {
                self.nics[nic_idx].stack.close_socket(inner_sid, now);
                self.flush_nic_tx(nic_idx, now);
            }
            GlobalSock::Wildcard { inner_sids, .. } => {
                for (ni, is) in inner_sids {
                    self.nics[ni].stack.close_socket(is, now);
                    self.flush_nic_tx(ni, now);
                }
            }
            GlobalSock::Unbound { .. } => {}
        }
    }

    fn format_net_stat(&self, mode: u64) -> String {
        let mut text = String::new();
        if mode == 2 {
            for (ni, nic) in self.nics.iter().enumerate() {
                if matches!(nic.transport, NicTransport::LoopOnly) {
                    continue;
                }
                text.push_str(&format!("{ni} {}\n", nic.name));
            }
            return text;
        }
        if mode == 1 {
            for nic in &self.nics {
                if matches!(nic.transport, NicTransport::LoopOnly) {
                    continue;
                }
                if nic.link_up {
                    let has_ip = nic.stack.has_ipv4();
                    let ip = if has_ip { nic.stack.local_ip() } else { [0, 0, 0, 0] };
                    let prefix = if has_ip { nic.stack.prefix_len() } else { 0 };
                    let gw = if has_ip { nic.stack.gateway_ip() } else { [0, 0, 0, 0] };
                    let dns = if has_ip { nic.stack.primary_dns() } else { [0, 0, 0, 0] };
                    let m = nic.mac;
                    let cfg_mode = if nic.stack.dhcp_configured() {
                        "dhcp"
                    } else if has_ip {
                        "static"
                    } else {
                        "dhcp-wait"
                    };
                    let [rx_packets, tx_packets, rx_bytes, tx_bytes] = nic.traffic();
                    text.push_str(&format!(
                        "IFACE {} UP {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} {}.{}.{}.{}/{} {}.{}.{}.{} {}.{}.{}.{} {} {} {} {} {} {}\n",
                        nic.name,
                        m[0], m[1], m[2], m[3], m[4], m[5],
                        ip[0], ip[1], ip[2], ip[3], prefix,
                        gw[0], gw[1], gw[2], gw[3],
                        dns[0], dns[1], dns[2], dns[3],
                        cfg_mode,
                        rx_packets,
                        tx_packets,
                        nic.stack.icmp_replies,
                        rx_bytes,
                        tx_bytes,
                    ));
                } else if let NicTransport::Shm(port) = &nic.transport {
                    if let Some(um) = port.ring.read_mac() {
                        text.push_str(&format!(
                            "IFACE {} DOWN {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} 0.0.0.0/0 0.0.0.0 0.0.0.0 no-carrier 0 0 0 0 0\n",
                            nic.name, um[0], um[1], um[2], um[3], um[4], um[5]
                        ));
                    }
                }
            }
            text.push_str("IFACE lo UP 00:00:00:00:00:00 127.0.0.1/8 0.0.0.0 0.0.0.0 static 0 0 0 0 0\n");
        } else {
            for nic in &self.nics {
                for s in nic.stack.list_sockets() {
                    let proto = if s.proto == 17 { "udp" } else { "tcp" };
                    let st = match s.state {
                        2 => "LISTEN",
                        3 => "SYN_SENT",
                        4 => "SYN_RECV",
                        5 => "ESTABLISHED",
                        6 => "FIN_WAIT1",
                        7 => "FIN_WAIT2",
                        8 => "CLOSE_WAIT",
                        9 => "CLOSING",
                        10 => "LAST_ACK",
                        11 => "TIME_WAIT",
                        _ => "CLOSED",
                    };
                    let lip = s.local_ip.to_be_bytes();
                    let pip = s.peer_ip.to_be_bytes();
                    text.push_str(&format!(
                        "{} {} {}.{}.{}.{}:{} {}.{}.{}.{}:{} {} {}\n",
                        proto,
                        st,
                        lip[0], lip[1], lip[2], lip[3], s.local_port,
                        pip[0], pip[1], pip[2], pip[3], s.peer_port,
                        s.rx_queued,
                        s.tx_queued,
                    ));
                }
            }
        }
        text
    }

    fn read_ipc_str(&self, shm_cap: CapId, len: usize) -> String {
        let n = len.min(255);
        let mut bytes = vec![0u8; n];
        if shm_cap != 0 {
            if n > 0 && sys::vm_map(CAP_SELF_ASPACE, shm_cap, self.scratch_va, VmPerms::READ, 1).is_ok() {
                // SAFETY: `self.scratch_va` maps `shm_cap` readable for 4096 bytes (`n <= 255`).
                unsafe {
                    core::ptr::copy_nonoverlapping(self.scratch_va as *const u8, bytes.as_mut_ptr(), n);
                }
                let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, 1);
            }
            let _ = sys::cap_delete(shm_cap);
        }
        String::from(core::str::from_utf8(&bytes).unwrap_or("").trim())
    }

    fn handle_dns_resolve(&mut self, host: &str, now: u64) -> i64 {
        if host == "localhost" {
            return u32::from_be_bytes(LOOPBACK_IP) as i64;
        }
        if let Some(ip) = parse_ipv4_literal(host) {
            return ip as i64;
        }
        for nic in &self.nics {
            if let Some(cached) = nic.stack.dns_lookup_cached(host, now) {
                self.pending_mdns.remove(&host.to_ascii_lowercase());
                return cached as i64;
            }
        }
        if !self.any_hw_link() || host.is_empty() {
            return -ENOENT as i64;
        }
        if is_local_domain(host) {
            let fqdn = canonical_mdns_fqdn(host);
            if fqdn == canonical_mdns_fqdn(&self.hostname) {
                let p = self.primary_nic_idx();
                if self.nics[p].stack.has_ipv4() {
                    return u32::from_be_bytes(self.nics[p].stack.local_ip()) as i64;
                }
            }
            let (should_send, timed_out) = match self.pending_mdns.get_mut(&fqdn) {
                None => {
                    self.pending_mdns.insert(fqdn.clone(), (now, now));
                    (true, false)
                }
                Some((started, last_tx)) => {
                    if now.saturating_sub(*started) >= 2_000_000_000 {
                        (false, true)
                    } else if now.saturating_sub(*last_tx) >= 400_000_000 {
                        *last_tx = now;
                        (true, false)
                    } else {
                        (false, false)
                    }
                }
            };
            if timed_out {
                self.pending_mdns.remove(&fqdn);
                return -ENOENT as i64;
            }
            if should_send {
                for ni in 0..self.nics.len() {
                    if self.nics[ni].has_hw_link() && self.nics[ni].stack.has_ipv4() {
                        let _ = self.nics[ni].stack.mdns_start_query(&fqdn, now);
                        self.flush_nic_tx(ni, now);
                    }
                }
            }
            return -EAGAIN as i64;
        }

        let p = self.primary_nic_idx();
        let qh_res = if let Some((ni, existing, last)) = self.pending_dns.get_mut(host) {
            *last = now;
            Ok((*ni, *existing))
        } else {
            match self.nics[p].stack.dns_start(host, now) {
                Ok(qh) => {
                    self.pending_dns.insert(String::from(host), (p, qh, now));
                    self.flush_nic_tx(p, now);
                    Ok((p, qh))
                }
                Err(e) => Err(e),
            }
        };
        match qh_res {
            Ok((ni, qh)) => match self.nics[ni].stack.dns_poll(qh, now) {
                Ok(Some(ip)) => {
                    self.pending_dns.remove(host);
                    self.nics[ni].stack.dns_cache_insert(host, ip, now);
                    ip as i64
                }
                Ok(None) => {
                    self.flush_nic_tx(ni, now);
                    -EAGAIN as i64
                }
                Err(e) => {
                    self.pending_dns.remove(host);
                    e as i64
                }
            },
            Err(e) => e as i64,
        }
    }

    fn handle_ipc(&mut self, msg: IpcMsg, now: u64, defer_tx_flush: bool, dirty_mask: &mut u8) -> IpcMsg {
        let mut reply = IpcMsg::default();
        let udp = msg.tag == PosixOp::UdpTrySend as u64 || msg.tag == PosixOp::UdpTryRecv as u64;
        if udp || msg.tag == PosixOp::UdpBind as u64 || msg.tag == PosixOp::UdpLocal as u64 {
            match self.udp_endpoint(&msg) {
                Ok((ip, port)) if !udp => {
                    reply.words[1] = ip as u64;
                    reply.words[2] = port as u64;
                    return reply;
                }
                Err(e) => {
                    for &cap in msg.caps.iter().take(msg.cap_count as usize) {
                        let _ = sys::cap_delete(cap);
                    }
                    reply.words[0] = e as u64;
                    return reply;
                }
                Ok(_) => {}
            }
        }
        match msg.tag {
            x if x == PosixOp::NetStat as u64 => {
                let text = self.format_net_stat(msg.words[0]);
                let bytes = text.as_bytes();
                let copy_len = bytes.len().min(NET_SHM_MAX);
                let shm_cap = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
                if shm_cap != 0 {
                    if copy_len > 0 {
                        let pages = copy_len.div_ceil(4096).clamp(1, NET_SHM_PAGES) as u64;
                        if sys::vm_map(
                            CAP_SELF_ASPACE,
                            shm_cap,
                            self.scratch_va,
                            VmPerms::READ | VmPerms::WRITE,
                            pages,
                        )
                        .is_ok()
                        {
                            // SAFETY: `self.scratch_va` maps `shm_cap` RW for `pages * 4096 >= copy_len`.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    bytes.as_ptr(),
                                    self.scratch_va as *mut u8,
                                    copy_len,
                                );
                            }
                            let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, pages);
                        }
                    }
                    let _ = sys::cap_delete(shm_cap);
                }
                reply.words[0] = copy_len as u64;
            }
            x if x == PosixOp::NetInfo as u64 => {
                let p = self.primary_nic_idx();
                let nic = &self.nics[p];
                let total_rx: u64 = self.nics.iter().map(|n| n.stack.dev.rx_packets).sum();
                let total_tx: u64 = self.nics.iter().map(|n| n.stack.dev.tx_packets).sum();
                let total_icmp: u64 = self.nics.iter().map(|n| n.stack.icmp_replies).sum();
                reply.words[0] = u32::from_be_bytes(nic.stack.local_ip()) as u64;
                reply.words[1] = total_rx;
                reply.words[2] = total_tx;
                reply.words[3] = total_icmp;
                reply.words[4] = (if self.any_hw_link() { 1 } else { 0 })
                    | if self.nics.iter().any(|n| n.stack.dhcp_configured()) { 2 } else { 0 };
                let gw = u32::from_be_bytes(nic.stack.gateway_ip()) as u64;
                let dns = u32::from_be_bytes(nic.stack.primary_dns()) as u64;
                reply.words[5] = gw | (dns << 32);
            }
            x if x == PosixOp::NetSetHostname as u64 => {
                let shm = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
                let host = self.read_ipc_str(shm, msg.words[0] as usize);
                if validate_hostname(&host) {
                    self.hostname = host.clone();
                    self.recompute_mdns_responders(now, false);
                    for ni in 0..self.nics.len() {
                        self.nics[ni].stack.set_hostname(&host, now);
                        self.flush_nic_tx(ni, now);
                    }
                    reply.words[0] = 0;
                } else {
                    reply.words[0] = (-EINVAL as i64) as u64;
                }
            }
            x if x == PosixOp::NetDdnsAnnounce as u64 => {
                self.recompute_mdns_responders(now, false);
                for ni in 0..self.nics.len() {
                    if self.nics[ni].has_hw_link()
                        && self.nics[ni].stack.has_ipv4()
                        && self.nics[ni].stack.mdns_responder_enabled()
                    {
                        self.nics[ni].stack.mdns_announce(now);
                        self.flush_nic_tx(ni, now);
                    }
                }
                reply.words[0] = 0;
            }
            x if x == PosixOp::NetPing as u64 => {
                let dst_be = msg.words[0] as u32;
                let dst = dst_be.to_be_bytes();
                let seq = msg.words[1] as u16;
                if !self.any_hw_link() {
                    reply.words[0] = 0;
                } else if self.nics.iter_mut().any(|n| n.stack.take_ping_reply(seq)) {
                    self.sent_pings.retain(|(s, _, _)| *s != seq);
                    reply.words[0] = 1;
                } else {
                    let ni = self.nic_for_dst_ip(dst_be);
                    let should_send = match self.sent_pings.iter_mut().find(|(s, _, _)| *s == seq) {
                        None => {
                            self.sent_pings.push((seq, now, ni));
                            true
                        }
                        Some((_, last_ns, _)) if now.saturating_sub(*last_ns) >= 200_000_000 => {
                            *last_ns = now;
                            true
                        }
                        Some(_) => false,
                    };
                    if should_send {
                        self.nics[ni].stack.send_icmp_ping(dst, seq, now);
                        self.flush_nic_tx(ni, now);
                    }
                    reply.words[0] = (-EAGAIN as i64) as u64;
                }
            }
            x if x == PosixOp::Socket as u64 => {
                let stype = msg.words[0] as i32;
                if stype != SOCK_STREAM && stype != SOCK_DGRAM {
                    reply.words[0] = (-EINVAL as i64) as u64;
                } else if let Some(gsid) = self.alloc_global_sock(GlobalSock::Unbound { sock_type: stype }) {
                    reply.words[0] = gsid as u64;
                } else {
                    reply.words[0] = (-EMFILE as i64) as u64;
                }
            }
            x if x == PosixOp::SocketIpv4 as u64 => {
                // Consult the actual connected socket, including the NIC that
                // accepted a wildcard listener. Routes may have changed since.
                reply.words[0] = (-ENODEV as i64) as u64;
                if let Some(GlobalSock::Single { nic_idx, inner_sid }) = self.get_sock(msg.words[0] as u32) {
                    let nic = &self.nics[*nic_idx];
                    let (peer, _) = nic.stack.socket_peer(*inner_sid);
                    if nic.has_hw_link() && nic.stack.has_ipv4() && peer != 0 {
                        reply.words[0] = 0;
                        reply.words[1] = u32::from_be_bytes(nic.stack.local_ip()) as u64;
                        reply.words[2] = nic.stack.prefix_len() as u64;
                        reply.words[3] = peer as u64;
                        if let Some(key) = nic_binding_key(nic.name) {
                            reply.words[4..6].copy_from_slice(&key);
                        }
                    }
                }
            }
            x if x == PosixOp::Bind as u64 => {
                reply.words[0] = match self.bind_socket(
                    msg.words[0] as u32,
                    msg.words[1] as u32,
                    msg.words[2] as u16,
                    [msg.words[3], msg.words[4]],
                ) {
                    Ok(()) => {
                        reply.words[1..3].copy_from_slice(&msg.words[3..5]);
                        0
                    }
                    Err(e) => (e as i64) as u64,
                };
            }
            x if x == PosixOp::Listen as u64 => {
                reply.words[0] = match self.listen_socket(msg.words[0] as u32) {
                    Ok(()) => 0,
                    Err(e) => (e as i64) as u64,
                };
            }
            x if x == PosixOp::Accept as u64 => match self.accept_socket(msg.words[0] as u32) {
                Ok(Some((peer_gsid, pip, pport))) => {
                    reply.words[0] = peer_gsid as u64;
                    reply.words[1] = pip as u64;
                    reply.words[2] = pport as u64;
                }
                Ok(None) => reply.words[0] = (-EAGAIN as i64) as u64,
                Err(e) => reply.words[0] = (e as i64) as u64,
            },
            x if x == PosixOp::DnsResolve as u64 => {
                let shm = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
                let host = self.read_ipc_str(shm, msg.words[0] as usize);
                reply.words[0] = self.handle_dns_resolve(&host, now) as u64;
            }
            x if x == PosixOp::NtpSync as u64 => {
                let shm = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
                let host = self.read_ipc_str(shm, msg.words[0] as usize);
                let req_gen = msg.words[1];
                if !self.any_hw_link() {
                    reply.words[0] = (-ENOENT as i64) as u64;
                } else if req_gen == 0 {
                    let p = self.sntp_owner();
                    self.sntp_nic = Some(p);
                    let gen = self.sntp.start_sync(&mut self.nics[p].stack, &host, now);
                    self.flush_nic_tx(p, now);
                    if let Some(rc) = self.sntp.poll_result(gen) {
                        reply.words[0] = (rc as i64) as u64;
                    } else {
                        reply.words[0] = (-EAGAIN as i64) as u64;
                        reply.words[1] = gen;
                    }
                } else if let Some(rc) = self.sntp.poll_result(req_gen) {
                    reply.words[0] = (rc as i64) as u64;
                } else {
                    reply.words[0] = (-EAGAIN as i64) as u64;
                    reply.words[1] = req_gen;
                }
            }
            x if x == PosixOp::Connect as u64 => {
                let gsid = msg.words[0] as u32;
                let dst_ip = msg.words[1] as u32;
                let dst_port = msg.words[2] as u16;
                let is_retry = msg.words[3] != 0;
                if is_retry {
                    reply.words[0] = match self.get_sock(gsid) {
                        Some(GlobalSock::Single { nic_idx, inner_sid }) => {
                            let (ni, is) = (*nic_idx, *inner_sid);
                            self.nics[ni].stack.poll(now);
                            self.flush_nic_tx(ni, now);
                            match self.nics[ni].stack.connect_state(is) {
                                Ok(true) => 0,
                                Ok(false) => (-EAGAIN as i64) as u64,
                                Err(e) => (e as i64) as u64,
                            }
                        }
                        _ => (-EBADF as i64) as u64,
                    };
                } else {
                    let target_nic = self.nic_for_dst_ip(dst_ip);
                    reply.words[0] = match self.materialize_single(gsid, target_nic) {
                        Ok((ni, is)) => match self.nics[ni].stack.connect(is, dst_ip, dst_port, now) {
                            Ok(()) => {
                                self.flush_nic_tx(ni, now);
                                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
                                match self.nics[ni].stack.connect_state(is) {
                                    Ok(true) => 0,
                                    Ok(false) => (-EAGAIN as i64) as u64,
                                    Err(e) => (e as i64) as u64,
                                }
                            }
                            Err(e) => (e as i64) as u64,
                        },
                        Err(e) => (e as i64) as u64,
                    };
                }
            }
            x if x == PosixOp::SendTo as u64 || x == PosixOp::UdpTrySend as u64 => {
                let gsid = msg.words[0] as u32;
                let len = (msg.words[1] as usize).min(NET_SHM_MAX);
                let dst_ip = msg.words[2] as u32;
                let dst_port = msg.words[3] as u16;
                let shm_cap = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
                let target_nic = self.nic_for_dst_ip(dst_ip);
                let send_res = match self.materialize_single(gsid, target_nic) {
                    Ok((ni, is)) => {
                        *dirty_mask |= 1u8 << (ni.min(7));
                        if shm_cap != 0 && len > 0 {
                            let pages = len.div_ceil(4096).clamp(1, NET_SHM_PAGES) as u64;
                            if sys::vm_map(
                                CAP_SELF_ASPACE,
                                shm_cap,
                                self.scratch_va,
                                VmPerms::READ,
                                pages,
                            )
                            .is_ok()
                            {
                                // SAFETY: `self.scratch_va` maps `shm_cap` readable for `pages * 4096 >= len`.
                                let slice = unsafe {
                                    core::slice::from_raw_parts(self.scratch_va as *const u8, len)
                                };
                                let r = self.nics[ni].stack.send_data_opt(
                                    is,
                                    dst_ip,
                                    dst_port,
                                    slice,
                                    now,
                                    !defer_tx_flush,
                                );
                                let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, pages);
                                r.map(|v| (ni, v))
                            } else {
                                Err(-corgos_abi::posix::EIO)
                            }
                        } else {
                            self.nics[ni]
                                .stack
                                .send_data_opt(is, dst_ip, dst_port, &[], now, !defer_tx_flush)
                                .map(|v| (ni, v))
                        }
                    }
                    Err(e) => Err(e),
                };
                if shm_cap != 0 {
                    let _ = sys::cap_delete(shm_cap);
                }
                reply.words[0] = match send_res {
                    Ok((ni, (sent, woke))) => {
                        if !defer_tx_flush && !self.nics[ni].stack.dev.tx_queue.is_empty() {
                            self.flush_nic_tx(ni, now);
                        }
                        if woke.is_some() {
                            let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
                        }
                        sent as u64
                    }
                    Err(e) => (e as i64) as u64,
                };
            }
            x if x == PosixOp::RecvFrom as u64 || x == PosixOp::UdpTryRecv as u64 => {
                let gsid = msg.words[0] as u32;
                let max_len = (msg.words[1] as usize).min(NET_SHM_MAX);
                let shm_cap = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
                let sock_info = match self.get_sock(gsid) {
                    Some(GlobalSock::Single { nic_idx, inner_sid }) => Ok((*nic_idx, *inner_sid)),
                    _ => Err(-EBADF),
                };
                let pages = if shm_cap != 0 && max_len > 0 {
                    max_len.div_ceil(4096).clamp(1, NET_SHM_PAGES) as u64
                } else {
                    0
                };
                let mapped = sock_info.is_ok()
                    && pages > 0
                    && sys::vm_map(
                        CAP_SELF_ASPACE,
                        shm_cap,
                        self.scratch_va,
                        VmPerms::READ | VmPerms::WRITE,
                        pages,
                    )
                    .is_ok();
                let recv_res = match sock_info {
                    Ok((ni, is)) => {
                        *dirty_mask |= 1u8 << (ni.min(7));
                        let r = if !mapped && max_len > 0 {
                            Err(-EIO)
                        } else {
                            let dst = if mapped {
                                // SAFETY: `self.scratch_va` maps `shm_cap` RW for `pages * 4096 >= max_len`.
                                unsafe { core::slice::from_raw_parts_mut(self.scratch_va as *mut u8, max_len) }
                            } else {
                                &mut []
                            };
                            if udp {
                                self.nics[ni].stack.try_recv_datagram(is, dst)
                            } else {
                                self.nics[ni].stack.try_recv_into_opt(is, dst, now, false)
                            }
                        };
                        r.map(|v| (ni, v))
                    }
                    Err(e) => Err(e),
                };
                if mapped {
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, pages);
                }
                if shm_cap != 0 {
                    let _ = sys::cap_delete(shm_cap);
                }
                match recv_res {
                    Ok((ni, Some((got_len, sip, sport)))) => {
                        if !defer_tx_flush && !self.nics[ni].stack.dev.tx_queue.is_empty() {
                            self.flush_nic_tx(ni, now);
                        }
                        reply.words[0] = got_len.min(max_len) as u64;
                        reply.words[1] = sip as u64;
                        reply.words[2] = sport as u64;
                    }
                    Ok((_, None)) => reply.words[0] = (-EAGAIN as i64) as u64,
                    Err(e) => reply.words[0] = (e as i64) as u64,
                }
            }
            x if x == PosixOp::Close as u64 => {
                self.close_socket(msg.words[0] as u32, now);
                // Closing one end of a loopback connection can unblock a read or poll.
                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
                reply.words[0] = 0;
            }
            x if x == PosixOp::Poll as u64 => {
                reply.words[0] = self.poll_socket(msg.words[0] as u32) as u64;
            }
            x if x == PosixOp::NetPollBatch as u64 => {
                for w in 0..6 {
                    let packed = msg.words[w];
                    if packed == 0 {
                        continue;
                    }
                    let mut out_word = 0u64;
                    for lane in 0..4 {
                        let gsid = ((packed >> (lane * 16)) & 0xFFFF) as u32;
                        if gsid != 0 {
                            let rev = (self.poll_socket(gsid) as u16) as u64;
                            out_word |= rev << (lane * 16);
                        }
                    }
                    reply.words[w] = out_word;
                }
            }
            x if x == PosixOp::NetCtl as u64 => {
                let shm = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
                let cmd_len = (msg.words[0] as usize).min(4096);
                let mut cmd_str = String::new();
                if shm != 0
                    && cmd_len > 0
                    && sys::vm_map(CAP_SELF_ASPACE, shm, self.scratch_va, VmPerms::READ, 1).is_ok()
                {
                    // SAFETY: `self.scratch_va` maps 4 KiB readable from `shm` (`cmd_len <= 4096`).
                    let s = unsafe {
                        core::slice::from_raw_parts(self.scratch_va as *const u8, cmd_len)
                    };
                    if let Ok(utf) = core::str::from_utf8(s) {
                        cmd_str.push_str(utf);
                    }
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, 1);
                }
                match self.handle_net_ctl(&cmd_str, now) {
                    Ok(out) => {
                        // Return final traffic after draining TX, including NICs that lost
                        // carrier. Word 5 distinguishes valid zero totals from no sample.
                        if cmd_str == "shutdown" {
                            for nic in &self.nics {
                                if !matches!(nic.transport, NicTransport::LoopOnly) {
                                    for (total, n) in reply.words[1..5].iter_mut().zip(nic.traffic()) {
                                        *total = total.saturating_add(n);
                                    }
                                }
                            }
                            reply.words[5] = 1;
                        }
                        let bytes = out.as_bytes();
                        let copy_len = bytes.len().min(NET_SHM_MAX);
                        if shm != 0 && copy_len > 0 {
                            let pages = copy_len.div_ceil(4096).clamp(1, NET_SHM_PAGES) as u64;
                            if sys::vm_map(
                                CAP_SELF_ASPACE,
                                shm,
                                self.scratch_va,
                                VmPerms::READ | VmPerms::WRITE,
                                pages,
                            )
                            .is_ok()
                            {
                                // SAFETY: `self.scratch_va` maps `pages * 4096 >= copy_len` RW.
                                unsafe {
                                    core::ptr::copy_nonoverlapping(
                                        bytes.as_ptr(),
                                        self.scratch_va as *mut u8,
                                        copy_len,
                                    );
                                }
                                let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, pages);
                            }
                        }
                        reply.words[0] = copy_len as u64;
                    }
                    Err(e) => reply.words[0] = (e as i64) as u64,
                }
                if shm != 0 {
                    let _ = sys::cap_delete(shm);
                }
            }
            x if x == PosixOp::NetCapOpen as u64 => {
                let ring_cap = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
                let notif_cap = if msg.cap_count > 1 { msg.caps[1] } else { 0 };
                if ring_cap == 0 || notif_cap == 0 {
                    if ring_cap != 0 {
                        let _ = sys::cap_delete(ring_cap);
                    }
                    if notif_cap != 0 {
                        let _ = sys::cap_delete(notif_cap);
                    }
                    reply.words[0] = (-EINVAL as i64) as u64;
                } else {
                    let filter = CaptureFilter::from_ipc_words(msg.words[0], msg.words[1]);
                    match self.captures.open(ring_cap, notif_cap, filter) {
                        Ok(id) => reply.words[0] = id as u64,
                        Err(e) => reply.words[0] = (e as i64) as u64,
                    }
                }
            }
            x if x == PosixOp::NetCapClose as u64 => {
                match self.captures.close(msg.words[0] as u32) {
                    Ok((cap, mat, drp)) => {
                        reply.words[0] = 0;
                        reply.words[1] = cap;
                        reply.words[2] = mat;
                        reply.words[3] = drp;
                    }
                    Err(e) => reply.words[0] = (e as i64) as u64,
                }
            }
            _ => reply.words[0] = (-ENOSYS as i64) as u64,
        }
        reply
    }

    fn flush_nic_tx(&mut self, ni: usize, now: u64) {
        if ni < self.nics.len() {
            self.nics[ni].flush_tx_with_tap(ni as u8, &mut self.captures, now);
            self.captures.flush_notifications();
        }
    }

    fn sync_nic_route(&mut self, ni: usize) {
        if ni >= self.nics.len() {
            return;
        }
        let ip = self.nics[ni].stack.local_ip();
        let plen = self.nics[ni].stack.prefix_len();
        let gw = self.nics[ni].stack.gateway_ip();
        let gw_opt = if gw == [0, 0, 0, 0] { None } else { Some(gw) };
        self.routes.sync_interface(ni, ip, plen, gw_opt, ni as u16);
    }

    /// Priority rank for mDNS responder election within a shared IPv4 broadcast subnet
    /// (lower wins: wired PCI Ethernet > USB Ethernet > VirtIO > Wi-Fi).
    fn nic_mdns_priority(name: &str) -> u8 {
        if name.starts_with("rtl8168") || name.starts_with("e1000") || name.starts_with("eth") {
            0
        } else if name.starts_with("usb") {
            1
        } else if name.starts_with("wlan") || name.starts_with("wifi") {
            3
        } else {
            2
        }
    }

    /// Elect exactly one authoritative mDNS responder per IPv4 subnet so multiple NICs on
    /// the same LAN never race with RFC 6762 §10.2 `cache_flush=true` replies.
    /// When `announce_changes` is `true`, newly elected responders immediately broadcast an
    /// unsolicited mDNS `A` announcement so LAN peers converge or fail over immediately.
    fn recompute_mdns_responders(&mut self, now: u64, announce_changes: bool) {
        let n = self.nics.len();
        let mut desired = vec![false; n];
        if self.mdns_global_enabled {
            for i in 0..n {
                if !self.nics[i].has_hw_link() || !self.nics[i].stack.has_ipv4() {
                    continue;
                }
                let ip_i = u32::from_be_bytes(self.nics[i].stack.local_ip());
                let plen_i = self.nics[i].stack.prefix_len();
                let mask_i = if plen_i == 0 {
                    0u32
                } else {
                    u32::MAX.checked_shl(32 - (plen_i.min(32) as u32)).unwrap_or(0)
                };
                let net_i = ip_i & mask_i;
                let prio_i = Self::nic_mdns_priority(self.nics[i].name);

                let mut beaten = false;
                for (j, nic_j) in self.nics.iter().enumerate().take(n) {
                    if i == j || !nic_j.has_hw_link() || !nic_j.stack.has_ipv4() {
                        continue;
                    }
                    let ip_j = u32::from_be_bytes(nic_j.stack.local_ip());
                    let plen_j = nic_j.stack.prefix_len();
                    let mask_j = if plen_j == 0 {
                        0u32
                    } else {
                        u32::MAX.checked_shl(32 - (plen_j.min(32) as u32)).unwrap_or(0)
                    };
                    if plen_i == plen_j && (ip_j & mask_j) == net_i {
                        let prio_j = Self::nic_mdns_priority(nic_j.name);
                        if prio_j < prio_i || (prio_j == prio_i && j < i) {
                            beaten = true;
                            break;
                        }
                    }
                }
                if !beaten {
                    desired[i] = true;
                }
            }
        }

        for (ni, want) in desired.into_iter().enumerate() {
            let was = self.nics[ni].stack.mdns_responder_enabled();
            self.nics[ni].stack.set_mdns_responder_enabled(want);
            if announce_changes && want && !was && self.nics[ni].stack.has_ipv4() {
                let ip = self.nics[ni].stack.local_ip();
                uprintln!(
                    "[netd] mDNS responder elected on {} ({}.{}.{}.{} -> {})",
                    self.nics[ni].name,
                    ip[0],
                    ip[1],
                    ip[2],
                    ip[3],
                    canonical_mdns_fqdn(&self.hostname)
                );
                self.nics[ni].stack.mdns_announce(now);
                self.flush_nic_tx(ni, now);
            }
        }
    }

    fn snapshot_routing_meta(&self) -> RoutingMeta {
        let mut meta = RoutingMeta {
            ips: [([0u8; 4], 0u8); 8],
            macs: [[0u8; 6]; 8],
            count: self.nics.len().min(8),
        };
        for i in 0..meta.count {
            meta.ips[i] = (self.nics[i].stack.local_ip(), self.nics[i].stack.prefix_len());
            meta.macs[i] = self.nics[i].mac;
        }
        meta
    }

    fn flush_pending_arp_for(&mut self, nic_idx: usize, now: u64, egress_kick_mask: &mut u8) {
        if self.pending_arp.is_empty() {
            return;
        }
        let mut remaining = VecDeque::new();
        while let Some((egress, next_hop, mut frame)) = self.pending_arp.pop_front() {
            if egress == nic_idx {
                if let Some(dst_mac) = self.neighbors.lookup(egress, next_hop, now) {
                    if frame.len() >= 34 {
                        let ihl = ((frame[14] & 0x0F) as usize) * 4;
                        if ihl >= 20 && 14 + ihl <= frame.len() && frame[22] > 1 {
                            corgos_net::router::decrement_ttl_incremental(
                                &mut frame[14..14 + ihl],
                            );
                            frame[0..6].copy_from_slice(&dst_mac);
                            frame[6..12].copy_from_slice(&self.nics[egress].mac);
                            if self.nics[egress].tx_raw_slice_no_kick(&frame) {
                                if self.captures.is_active() {
                                    self.captures.tap(now, egress as u8, CAP_DIR_TX, &frame);
                                }
                                self.nics[egress].fwd_tx_pkts += 1;
                                self.nics[egress].fwd_bytes += frame.len() as u64;
                                *egress_kick_mask |= 1u8 << egress.min(7);
                            }
                        }
                    }
                    continue;
                }
            }
            remaining.push_back((egress, next_hop, frame));
        }
        self.pending_arp = remaining;
    }

    #[allow(clippy::too_many_arguments)]
    fn process_rx_frame(
        &mut self,
        ingress_nic: usize,
        frame: &mut [u8],
        now: u64,
        local_ips: &[([u8; 4], u8)],
        egress_macs: &[[u8; 6]],
        egress_kick_mask: &mut u8,
    ) -> bool {
        if self.captures.is_active() {
            self.captures.tap(now, ingress_nic as u8, CAP_DIR_RX, frame);
        }
        if self.forwarding {
            match try_forward_ipv4_in_place(
                ingress_nic,
                egress_macs[ingress_nic],
                frame,
                true,
                local_ips,
                egress_macs,
                &self.routes,
                &self.neighbors,
                now,
            ) {
                ForwardDecision::Forward { egress_nic } => {
                    if self.nics[egress_nic].tx_raw_slice_no_kick(frame) {
                        if self.captures.is_active() {
                            self.captures.tap(now, egress_nic as u8, CAP_DIR_TX, frame);
                        }
                        self.nics[ingress_nic].fwd_rx_pkts += 1;
                        self.nics[ingress_nic].fwd_rx_bytes += frame.len() as u64;
                        self.nics[egress_nic].fwd_tx_pkts += 1;
                        self.nics[egress_nic].fwd_bytes += frame.len() as u64;
                        *egress_kick_mask |= 1u8 << egress_nic.min(7);
                    } else {
                        self.nics[egress_nic].fwd_drops += 1;
                    }
                    return false;
                }
                ForwardDecision::NeedArp {
                    egress_nic,
                    next_hop,
                } => {
                    if self.pending_arp.len() < 64 {
                        self.pending_arp
                            .push_back((egress_nic, next_hop, frame.to_vec()));
                    } else {
                        self.nics[egress_nic].fwd_drops += 1;
                    }
                    let src_ip = self.nics[egress_nic].stack.local_ip();
                    let arp = build_arp_request(self.nics[egress_nic].mac, src_ip, next_hop);
                    if self.nics[egress_nic].tx_raw_slice_no_kick(&arp) {
                        if self.captures.is_active() {
                            self.captures.tap(now, egress_nic as u8, CAP_DIR_TX, &arp);
                        }
                        *egress_kick_mask |= 1u8 << egress_nic.min(7);
                    }
                    return false;
                }
                ForwardDecision::DropTtlExpired => {
                    self.nics[ingress_nic].fwd_drops += 1;
                    if now.saturating_sub(self.last_icmp_te_ns) >= 10_000_000 && frame.len() >= 34 {
                        self.last_icmp_te_ns = now;
                        let mut src_mac = [0u8; 6];
                        src_mac.copy_from_slice(&frame[6..12]);
                        let lip = self.nics[ingress_nic].stack.local_ip();
                        if let Some(icmp) =
                            build_icmp_time_exceeded(self.nics[ingress_nic].mac, src_mac, lip, frame)
                        {
                            if self.nics[ingress_nic].tx_raw_slice_no_kick(&icmp) {
                                if self.captures.is_active() {
                                    self.captures.tap(now, ingress_nic as u8, CAP_DIR_TX, &icmp);
                                }
                                *egress_kick_mask |= 1u8 << ingress_nic.min(7);
                            }
                        }
                    }
                    return false;
                }
                ForwardDecision::DropNoRoute | ForwardDecision::DropMalformed => {
                    self.nics[ingress_nic].fwd_drops += 1;
                    return false;
                }
                ForwardDecision::Local => {}
            }
        }
        self.ingest_local_rx(ingress_nic, frame, now, egress_kick_mask);
        true
    }

    fn ingest_local_rx(
        &mut self,
        ingress_nic: usize,
        frame: &[u8],
        now: u64,
        egress_kick_mask: &mut u8,
    ) {
        if frame.len() >= 42 && frame[12] == 0x08 && frame[13] == 0x06 {
            self.neighbors.learn_from_arp(ingress_nic, frame, now);
            self.flush_pending_arp_for(ingress_nic, now, egress_kick_mask);
        }
        self.nics[ingress_nic].stack.ingest_rx_slice(frame);
    }

    /// Drain up to one 64-frame RX batch from VirtIO NIC `nic_idx`, returning `(any_rx, any_local)`.
    fn drain_virtio_nic_batch(
        &mut self,
        nic_idx: usize,
        meta: &RoutingMeta,
        now: u64,
        egress_kick_mask: &mut u8,
    ) -> (bool, bool) {
        let mut batch = [(0usize, 0usize); 64];
        let (cnt, rx_va) = match &mut self.nics[nic_idx].transport {
            NicTransport::VirtIo(v) => v.rx.pop_rx_batch(&mut batch),
            _ => return (false, false),
        };
        if cnt == 0 {
            return (false, false);
        }
        let mut any_local = false;
        for &(slot, total) in &batch[..cnt] {
            if total > VIRTIO_NET_HDR_LEN {
                let frame_len = total - VIRTIO_NET_HDR_LEN;
                let va = (rx_va + (slot * PKT_STRIDE) as u64) as *mut u8;
                // SAFETY: `slot` was popped from `nics[nic_idx].rx` and is exclusively owned until
                // `repost_rx_slots`; `VIRTIO_NET_HDR_LEN + frame_len <= PKT_STRIDE`.
                let frame = unsafe {
                    core::slice::from_raw_parts_mut(va.add(VIRTIO_NET_HDR_LEN), frame_len)
                };
                if self.process_rx_frame(
                    nic_idx,
                    frame,
                    now,
                    &meta.ips[..meta.count],
                    &meta.macs[..meta.count],
                    egress_kick_mask,
                ) {
                    any_local = true;
                }
            }
        }
        if let NicTransport::VirtIo(v) = &mut self.nics[nic_idx].transport {
            v.rx.repost_rx_slots(&batch[..cnt]);
        }
        (true, any_local)
    }

    /// Round-robin NAPI burst drain across all active VirtIO-Net NICs.
    fn drain_virtio_napi(&mut self, virtio_count: usize, start_now: u64, signal_wake: bool) -> bool {
        let meta = self.snapshot_routing_meta();
        let mut local_mask = 0u8;
        let mut now = start_now;
        let mut any_activity = false;

        for round in 0..32usize {
            let mut round_rx = false;
            let mut egress_kick_mask = 0u8;
            for ni in 0..virtio_count {
                let (got_rx, got_local) =
                    self.drain_virtio_nic_batch(ni, &meta, now, &mut egress_kick_mask);
                if got_rx {
                    round_rx = true;
                    any_activity = true;
                }
                if got_local {
                    local_mask |= 1u8 << ni.min(7);
                }
            }
            if egress_kick_mask != 0 {
                for (ei, nic) in self.nics.iter_mut().enumerate() {
                    if (egress_kick_mask & (1u8 << ei.min(7))) != 0 {
                        nic.kick_tx();
                    }
                }
            }
            if !round_rx {
                break;
            }
            if self.captures.is_active() && (round & 3) == 3 {
                self.captures.flush_notifications();
                now = sys::clock_ns();
            }
        }

        if local_mask != 0 {
            let poll_now = sys::clock_ns();
            for ni in 0..virtio_count {
                if (local_mask & (1u8 << ni.min(7))) != 0 {
                    self.nics[ni].stack.poll(poll_now);
                    self.flush_nic_tx(ni, poll_now);
                }
            }
            if signal_wake {
                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
            }
        } else if any_activity && self.captures.is_active() {
            self.captures.flush_notifications();
        }
        local_mask != 0
    }

    fn service_shm_nic(&mut self, nic_idx: usize, now: u64) -> bool {
        let ring = match &self.nics[nic_idx].transport {
            NicTransport::Shm(p) => p.ring,
            _ => return false,
        };
        let (is_up, mac_opt) = (ring.is_link_up(), ring.read_mac());
        let mut activity = false;
        if self.nics[nic_idx].link_up && !is_up {
            uprintln!("[netd] NIC {} link down", self.nics[nic_idx].name);
            self.nics[nic_idx].stack.set_mdns_responder_enabled(false);
            self.nics[nic_idx].stack.deactivate_external_link();
            self.nics[nic_idx].link_up = false;
            self.nics[nic_idx].dhcp_logged = false;
            self.sync_nic_route(nic_idx);
            self.recompute_mdns_responders(now, true);
            activity = true;
        } else if !self.nics[nic_idx].link_up && is_up {
            if let Some(mac) = mac_opt {
                uprintln!(
                    "[netd] Activating {} (MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, DHCPv4+mDNS+DNS active)",
                    self.nics[nic_idx].name,
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                );
                let host = self.hostname.clone();
                self.nics[nic_idx].mac = mac;
                self.nics[nic_idx].link_up = true;
                self.nics[nic_idx].dhcp_logged = false;
                // Keep mDNS responder suppressed until DHCP configures an IP and
                // `recompute_mdns_responders` elects the subnet's sole responder.
                self.nics[nic_idx].stack.set_mdns_responder_enabled(false);
                self.nics[nic_idx].stack.activate_external_link(mac);
                self.nics[nic_idx].stack.set_hostname(&host, now);
                self.nics[nic_idx].stack.poll(now);
                self.flush_nic_tx(nic_idx, now);
                activity = true;
            }
        }
        if !self.nics[nic_idx].link_up {
            ring.acknowledge_disconnect();
            return activity;
        }
        let tx_had_backlog = !self.nics[nic_idx].stack.dev.tx_queue.is_empty();
        if tx_had_backlog {
            self.flush_nic_tx(nic_idx, now);
        }
        let mut any_local = false;
        let mut any_fwd = false;
        let mut egress_kick_mask = 0u8;
        if !self.forwarding && !self.captures.is_active() {
            // Copy directly into the stack's pooled frame before returning
            // the slot to the driver. ARP still updates the neighbor table.
            ring.drain_rx_batch(|frame| {
                if frame.len() >= 14 {
                    self.ingest_local_rx(nic_idx, frame, now, &mut egress_kick_mask);
                    any_local = true;
                }
            });
        } else {
            // Forwarding rewrites headers. Keep captures on this path so
            // the tap observes the incoming frame before any rewrite.
            let meta = self.snapshot_routing_meta();
            let mut tmp = [0u8; 2048];
            for _ in 0..ring.rx_batch_len() {
                let Some(flen) = ring.pop_rx(&mut tmp) else {
                    break;
                };
                if flen < 14 {
                    continue;
                }
                if self.process_rx_frame(
                    nic_idx,
                    &mut tmp[..flen],
                    now,
                    &meta.ips[..meta.count],
                    &meta.macs[..meta.count],
                    &mut egress_kick_mask,
                ) {
                    any_local = true;
                } else {
                    any_fwd = true;
                }
            }
        }
        if egress_kick_mask != 0 {
            for (ei, nic) in self.nics.iter_mut().enumerate() {
                if (egress_kick_mask & (1u8 << ei.min(7))) != 0 {
                    nic.kick_tx();
                }
            }
        }
        let tx_backlog_cleared = tx_had_backlog && self.nics[nic_idx].stack.dev.tx_queue.len() < 64;
        if any_local || tx_backlog_cleared || self.nics[nic_idx].stack.tx_poll_ready() {
            let changed = self.nics[nic_idx].stack.poll(now);
            self.flush_nic_tx(nic_idx, now);
            if any_local || changed {
                activity = true;
            }
        } else if any_fwd {
            self.captures.flush_notifications();
        }
        activity
    }

    fn handle_net_ctl(&mut self, cmd: &str, now: u64) -> Result<String, i32> {
        let toks: Vec<&str> = cmd.split_whitespace().collect();
        let Some(&sub) = toks.first() else {
            return Err(-EINVAL);
        };
        match sub {
            "a" | "addr" | "address" => {
                // `addr add <dev> <ip>/<prefix> [gw <gw>]`
                if toks.get(1).copied() != Some("add") || toks.len() < 4 {
                    return Err(-EINVAL);
                }
                let dev = toks[2];
                let Some(ni) = self.nics.iter().position(|n| n.name == dev) else {
                    return Err(-ENOENT);
                };
                let (ip, plen) = parse_ipv4_cidr(toks[3]).ok_or(-EINVAL)?;
                let gw = if toks.get(4).copied() == Some("gw") {
                    let g = toks.get(5).and_then(|s| parse_ipv4_literal(s)).ok_or(-EINVAL)?;
                    Some(g.to_be_bytes())
                } else {
                    None
                };
                self.nics[ni].stack.set_static_ipv4(ip, plen, gw);
                self.nics[ni].is_static_cfg = true;
                self.nics[ni].link_up = true;
                self.sync_nic_route(ni);
                self.recompute_mdns_responders(now, true);
                self.nics[ni].stack.poll(now);
                self.flush_nic_tx(ni, now);
                Ok(format!(
                    "{}: inet {}.{}.{}.{}/{}\n",
                    dev, ip[0], ip[1], ip[2], ip[3], plen
                ))
            }
            "r" | "route" => {
                let act = toks.get(1).copied().unwrap_or("show");
                match act {
                    "show" => {
                        let mut out = String::new();
                        for r in self.routes.entries() {
                            let dev = self.nics.get(r.nic_idx as usize).map_or("eth?", |n| n.name);
                            let net = r.network.to_be_bytes();
                            let dst = if r.prefix_len == 0 {
                                String::from("default")
                            } else {
                                format!("{}.{}.{}.{}/{}", net[0], net[1], net[2], net[3], r.prefix_len)
                            };
                            if let Some(gw) = r.gateway {
                                out.push_str(&format!(
                                    "{dst} via {}.{}.{}.{} dev {dev} metric {}\n",
                                    gw[0], gw[1], gw[2], gw[3], r.metric
                                ));
                            } else {
                                out.push_str(&format!("{dst} dev {dev} scope link metric {}\n", r.metric));
                            }
                        }
                        Ok(out)
                    }
                    "add" => {
                        if toks.len() < 5 {
                            return Err(-EINVAL);
                        }
                        let (dst, plen) = if toks[2] == "default" {
                            ([0, 0, 0, 0], 0)
                        } else {
                            parse_ipv4_cidr(toks[2]).ok_or(-EINVAL)?
                        };
                        let mut gw: Option<[u8; 4]> = None;
                        let mut dev_idx: Option<usize> = None;
                        let mut i = 3usize;
                        while i + 1 < toks.len() {
                            match toks[i] {
                                "via" => {
                                    gw = Some(
                                        parse_ipv4_literal(toks[i + 1])
                                            .ok_or(-EINVAL)?
                                            .to_be_bytes(),
                                    );
                                    i += 2;
                                }
                                "dev" => {
                                    dev_idx = Some(
                                        self.nics
                                            .iter()
                                            .position(|n| n.name == toks[i + 1])
                                            .ok_or(-ENOENT)?,
                                    );
                                    i += 2;
                                }
                                _ => return Err(-EINVAL),
                            }
                        }
                        let ni = match dev_idx {
                            Some(n) => n,
                            None => {
                                if let Some(g) = gw {
                                    self.routes
                                        .lookup(g)
                                        .map_or_else(|| self.primary_nic_idx(), |m| m.nic_idx)
                                } else {
                                    return Err(-EINVAL);
                                }
                            }
                        };
                        if !self.routes.add_static(dst, plen, gw, ni, 10) {
                            return Err(-corgos_abi::posix::ENOSPC);
                        }
                        Ok(String::from("route added\n"))
                    }
                    "del" | "delete" => {
                        let target = toks.get(2).copied().ok_or(-EINVAL)?;
                        let (dst, plen) = if target == "default" {
                            ([0, 0, 0, 0], 0)
                        } else {
                            parse_ipv4_cidr(target).ok_or(-EINVAL)?
                        };
                        if self.routes.del_static(dst, plen) {
                            Ok(String::from("route deleted\n"))
                        } else {
                            Err(-ENOENT)
                        }
                    }
                    _ => Err(-EINVAL),
                }
            }
            "n" | "neigh" | "neighbor" | "arp" => {
                let act = toks.get(1).copied().unwrap_or("show");
                match act {
                    "show" => {
                        let names: Vec<&str> = self.nics.iter().map(|n| n.name).collect();
                        Ok(self.neighbors.format_table(&names))
                    }
                    "add" => {
                        if toks.len() < 5 {
                            return Err(-EINVAL);
                        }
                        let ni = self
                            .nics
                            .iter()
                            .position(|n| n.name == toks[2])
                            .ok_or(-ENOENT)?;
                        let ip = parse_ipv4_literal(toks[3]).ok_or(-EINVAL)?.to_be_bytes();
                        let mac = parse_mac_addr(toks[4]).ok_or(-EINVAL)?;
                        self.neighbors.insert(ni, ip, mac, now, true);
                        Ok(String::from("neighbor added\n"))
                    }
                    _ => Err(-EINVAL),
                }
            }
            "f" | "fwd" | "forward" => {
                let act = toks.get(1).copied().unwrap_or("status");
                match act {
                    "on" | "1" | "enable" => {
                        self.forwarding = true;
                        for ni in 0..self.nics.len() {
                            self.sync_nic_route(ni);
                        }
                        uprintln!("[netd] IPv4 forwarding enabled across {} interface(s)", self.nics.len());
                        Ok(String::from("ipv4_forwarding=1\n"))
                    }
                    "off" | "0" | "disable" => {
                        self.forwarding = false;
                        Ok(String::from("ipv4_forwarding=0\n"))
                    }
                    "reset" => {
                        for n in &mut self.nics {
                            n.fwd_rx_pkts = 0;
                            n.fwd_tx_pkts = 0;
                            n.fwd_rx_bytes = 0;
                            n.fwd_bytes = 0;
                            n.fwd_drops = 0;
                        }
                        Ok(String::from("forwarding counters reset\n"))
                    }
                    "status" => {
                        let mut out = format!(
                            "ipv4_forwarding={}\n",
                            if self.forwarding { 1 } else { 0 }
                        );
                        let mut tot_rx = 0u64;
                        let mut tot_tx = 0u64;
                        let mut tot_bytes = 0u64;
                        let mut tot_drops = 0u64;
                        for n in &self.nics {
                            tot_rx += n.fwd_rx_pkts;
                            tot_tx += n.fwd_tx_pkts;
                            tot_bytes += n.fwd_bytes;
                            tot_drops += n.fwd_drops;
                            out.push_str(&format!(
                                "  {}: fwd_rx={} fwd_tx={} fwd_bytes={} fwd_drops={}\n",
                                n.name, n.fwd_rx_pkts, n.fwd_tx_pkts, n.fwd_bytes, n.fwd_drops
                            ));
                        }
                        out.push_str(&format!(
                            "  total: fwd_rx={} fwd_tx={} fwd_bytes={} fwd_drops={}\n",
                            tot_rx, tot_tx, tot_bytes, tot_drops
                        ));
                        Ok(out)
                    }
                    _ => Err(-EINVAL),
                }
            }
            "mdns" => {
                let act = toks.get(1).copied().unwrap_or("status");
                match act {
                    "on" | "1" | "enable" => {
                        self.mdns_global_enabled = true;
                        self.recompute_mdns_responders(now, true);
                        Ok(String::from("mdns_enabled=1\n"))
                    }
                    "off" | "0" | "disable" => {
                        self.mdns_global_enabled = false;
                        self.recompute_mdns_responders(now, false);
                        Ok(String::from("mdns_enabled=0\n"))
                    }
                    "status" => Ok(format!(
                        "mdns_enabled={}\n",
                        if self.mdns_global_enabled { 1 } else { 0 }
                    )),
                    _ => Err(-EINVAL),
                }
            }
            "shutdown" => {
                // Close all remaining sockets so peers receive TCP FIN/RST and drain NIC TX
                // queues before platform reboot/poweroff.
                let total_socks = self.socks.len();
                for idx in 0..total_socks {
                    if self.socks[idx].is_some() {
                        self.close_socket((idx + 1) as u32, now);
                    }
                }
                for ni in 0..self.nics.len() {
                    self.nics[ni].stack.poll(now);
                    self.flush_nic_tx(ni, now);
                }
                let deadline = sys::clock_ns().saturating_add(150_000_000);
                while sys::clock_ns() < deadline {
                    let t = sys::clock_ns();
                    self.service_all_shm(t);
                    let mut pending_fin = false;
                    for ni in 0..self.nics.len() {
                        self.nics[ni].stack.poll(t);
                        self.flush_nic_tx(ni, t);
                        if !self.nics[ni].stack.dev.tx_queue.is_empty() {
                            pending_fin = true;
                        }
                        if self.nics[ni]
                            .stack
                            .list_sockets()
                            .iter()
                            .any(|s| s.proto == 6 && matches!(s.state, 5 | 6 | 8 | 9 | 10))
                        {
                            pending_fin = true;
                        }
                    }
                    if !pending_fin {
                        break;
                    }
                    sys::thread_sleep_ns(10_000_000);
                }
                Ok(String::from("netd shutdown complete\n"))
            }
            _ => Err(-EINVAL),
        }
    }

    fn service_all_shm(&mut self, now: u64) -> bool {
        let mut any = false;
        for ni in 0..self.nics.len() {
            if self.service_shm_nic(ni, now) {
                any = true;
            }
        }
        if any {
            let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
        }
        any
    }

    fn post_poll_housekeeping(&mut self, now: u64) {
        self.captures.reap_inactive();
        // A killed resolver no longer polls for its answer. Drop abandoned
        // queries so they cannot keep the 100 ms housekeeping timer armed.
        self.pending_dns.retain(|_, (ni, qh, last)| {
            if now.saturating_sub(*last) < 30_000_000_000 {
                return true;
            }
            self.nics[*ni].stack.dns_cancel(*qh);
            false
        });
        self.pending_mdns.retain(|_, (start, _)| now.saturating_sub(*start) < 30_000_000_000);
        let mut new_dhcp = false;
        let mut sync_mask = 0u8;
        for (ni, nic) in self.nics.iter_mut().enumerate() {
            if !nic.has_hw_link() {
                continue;
            }
            if nic.stack.dhcp_configured() && !nic.dhcp_logged {
                nic.dhcp_logged = true;
                new_dhcp = true;
                sync_mask |= 1u8 << ni.min(7);
                let ip = nic.stack.local_ip();
                let gw = nic.stack.gateway_ip();
                let dns = nic.stack.primary_dns();
                uprintln!(
                    "[netd] DHCPv4 lease acquired on {}: IP={}.{}.{}.{} gw={}.{}.{}.{} dns={}.{}.{}.{} (mDNS={})",
                    nic.name,
                    ip[0], ip[1], ip[2], ip[3],
                    gw[0], gw[1], gw[2], gw[3],
                    dns[0], dns[1], dns[2], dns[3],
                    canonical_mdns_fqdn(&self.hostname),
                );
            } else if nic.is_virtio()
                && ni == 0
                && !nic.is_static_cfg
                && !nic.stack.dhcp_configured()
                && now.saturating_sub(self.boot_ns) >= 1_500_000_000
            {
                let had = nic.stack.has_ipv4();
                nic.stack.ensure_fallback_config();
                if !had && nic.stack.has_ipv4() {
                    sync_mask |= 1u8 << ni.min(7);
                }
            }
        }
        for ni in 0..self.nics.len().min(8) {
            if (sync_mask & (1u8 << ni)) != 0 {
                self.sync_nic_route(ni);
            }
        }
        if sync_mask != 0 {
            self.recompute_mdns_responders(now, true);
        }
        if new_dhcp || self.sntp.is_active() {
            let p = self.sntp_owner();
            if p < self.nics.len() && self.nics[p].stack.dhcp_configured() {
                self.sntp_nic = Some(p);
                self.sntp.maybe_start_auto(&mut self.nics[p].stack, now);
                if self.sntp.step(&mut self.nics[p].stack, now) {
                    self.flush_nic_tx(p, now);
                    let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
                } else {
                    self.flush_nic_tx(p, now);
                }
            }
        }
        if let Some(nc) = self.netconsole.as_mut() {
            if new_dhcp || (nc.arp_ready_ns != 0 && now >= nc.arp_ready_ns) {
                // Socket IDs are local to the NIC that opened them, even after a route change.
                nc.flush(&mut self.nics[nc.nic_idx], nc.nic_idx as u8, &mut self.captures, now);
            }
        }
    }

    fn compute_timeout_ns(&mut self, now: u64) -> u64 {
        let mut timeout_ns = 0u64;
        for (ni, nic) in self.nics.iter_mut().enumerate() {
            if !nic.has_hw_link() {
                continue;
            }
            let mut delay_opt = nic.stack.poll_delay_ns(now);
            if let Some(0) = delay_opt {
                let changed = nic.stack.poll(now);
                nic.flush_tx_with_tap(ni as u8, &mut self.captures, now);
                if changed {
                    let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
                }
                delay_opt = nic.stack.poll_delay_ns(now);
            }
            if let Some(d) = delay_opt {
                let d_clamped = d.max(1_000_000);
                if timeout_ns == 0 || d_clamped < timeout_ns {
                    timeout_ns = d_clamped;
                }
            }
            if !nic.stack.dev.tx_queue.is_empty() && (timeout_ns == 0 || timeout_ns > 2_000_000) {
                timeout_ns = 2_000_000;
            }
        }
        self.captures.flush_notifications();
        if let Some(nc) = self.netconsole.as_ref() {
            if let Some(nc_to) = nc.pending_timeout_ns(now) {
                if timeout_ns == 0 || nc_to < timeout_ns {
                    timeout_ns = nc_to;
                }
            }
        }
        if (!self.sent_pings.is_empty()
            || !self.pending_dns.is_empty()
            || !self.pending_mdns.is_empty()
            || self.sntp.is_active())
            && (timeout_ns == 0 || timeout_ns > 100_000_000)
        {
            timeout_ns = 100_000_000;
        }
        timeout_ns
    }
}

/// UDP netconsole streamer backed by the kernel console ring buffer.
struct NetConsoleStreamer {
    dst_ip: u32,
    dst_port: u16,
    notif_cap: CapId,
    udp_sid: u32,
    nic_idx: usize,
    cursor: u64,
    arp_primed: bool,
    arp_ready_ns: u64,
}

impl NetConsoleStreamer {
    fn maybe_new(dst_ip: u32, dst_port: u16, nic_idx: usize, stack: &mut CorgosNetStack) -> Option<Self> {
        if dst_ip == 0 || dst_port == 0 {
            return None;
        }
        let notif_cap = sys::cap_create(CapKind::Notification, 0, 0, 0).ok()?;
        if sys::console_log_bind(CAP_PERF_READER, notif_cap).is_err() {
            let _ = sys::cap_delete(notif_cap);
            return None;
        }
        let udp_sid = stack.create_socket(SOCK_DGRAM).ok()?;
        let _ = stack.bind(udp_sid, 0, 6666);
        let ip = dst_ip.to_be_bytes();
        uprintln!(
            "[netd] UDP netconsole armed -> {}.{}.{}.{}:{}",
            ip[0], ip[1], ip[2], ip[3], dst_port
        );
        Some(Self {
            dst_ip,
            dst_port,
            notif_cap,
            udp_sid,
            nic_idx,
            cursor: 0,
            arp_primed: false,
            arp_ready_ns: 0,
        })
    }

    fn pending_timeout_ns(&self, now_ns: u64) -> Option<u64> {
        if self.arp_primed && self.arp_ready_ns != 0 && now_ns < self.arp_ready_ns {
            Some(self.arp_ready_ns.saturating_sub(now_ns).max(1_000_000))
        } else {
            None
        }
    }

    fn flush(&mut self, nic: &mut NicSlot, nic_idx: u8, tap: &mut CaptureTap, now_ns: u64) {
        if !nic.has_hw_link() || !nic.stack.dhcp_configured() {
            return;
        }
        if !self.arp_primed {
            self.arp_primed = true;
            self.arp_ready_ns = now_ns.saturating_add(60_000_000);
            let _ = nic.stack.send_data(
                self.udp_sid,
                self.dst_ip,
                self.dst_port,
                b"[netconsole] CorgOS UDP netconsole online\n",
                now_ns,
            );
            nic.stack.poll(now_ns);
            nic.flush_tx_with_tap(nic_idx, tap, now_ns);
            tap.flush_notifications();
            return;
        }
        if self.arp_ready_ns != 0 {
            if now_ns < self.arp_ready_ns {
                return;
            }
            self.arp_ready_ns = 0;
        }
        let mut buf = [0u8; 1024];
        let mut sent_any = false;
        for _ in 0..16 {
            let Ok(n) = sys::console_log_read(CAP_PERF_READER, &mut self.cursor, &mut buf) else {
                break;
            };
            if n == 0 {
                break;
            }
            if nic
                .stack
                .send_data(self.udp_sid, self.dst_ip, self.dst_port, &buf[..n], now_ns)
                .is_err()
            {
                break;
            }
            sent_any = true;
        }
        if sent_any {
            nic.stack.poll(now_ns);
            nic.flush_tx_with_tap(nic_idx, tap, now_ns);
            tap.flush_notifications();
        }
    }
}

fn map_shm_nic(shm_cap: CapId, rx_notif: CapId, tx_notif: CapId) -> ShmNicPort {
    let va = heap::reserve_va_range((NIC_RING_PAGES * 4096) as u64);
    sys::vm_map(
        CAP_SELF_ASPACE,
        shm_cap,
        va,
        VmPerms::READ | VmPerms::WRITE,
        NIC_RING_PAGES as u64,
    )
    .expect("netd: map shm nic ring");
    // SAFETY: `va` was just mapped RW to `NIC_RING_PAGES` shared memory pages for this NIC.
    let ring = unsafe { NicShmRing::from_mapped(va) };
    ShmNicPort {
        ring,
        rx_notif,
        tx_notif,
        tx_pending: false,
    }
}

fn new_shm_nic_slot(
    name: &'static str,
    shm_cap: CapId,
    rx_notif: CapId,
    tx_notif: CapId,
    default_mac: [u8; 6],
) -> NicSlot {
    let port = map_shm_nic(shm_cap, rx_notif, tx_notif);
    let mut stack = CorgosNetStack::new_with_dhcp(default_mac, DEFAULT_LOCAL_IP, DEFAULT_GATEWAY_IP, true);
    stack.set_tx_watermark(NIC_RING_SLOTS);
    NicSlot {
        name,
        transport: NicTransport::Shm(port),
        stack,
        mac: default_mac,
        link_up: false,
        dhcp_logged: false,
        is_static_cfg: false,
        fwd_rx_pkts: 0,
        fwd_tx_pkts: 0,
        fwd_rx_bytes: 0,
        fwd_bytes: 0,
        fwd_drops: 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn setup_virtio_queues(
    name: &'static str,
    reg_cap: CapId,
    irq_cap: CapId,
    bar_size: u64,
    common_off: u32,
    notify_off: u32,
    notify_mult: u32,
    isr_off: u32,
    device_cfg_off: u32,
    use_msix: bool,
    irq_num: u32,
    target_cpu: u32,
    enable_dhcp: bool,
) -> (VirtioRxQueue, VirtioTxQueue, [u8; 6], CorgosNetStack) {
    let bar_pages = bar_size.max(65536).div_ceil(4096);
    let bar_va = heap::reserve_va_range(bar_pages * 4096);
    sys::mmio_map(CAP_SELF_ASPACE, reg_cap, bar_va, bar_pages).expect("netd: map VirtIO BAR");

    let common_va = bar_va + common_off as u64;
    let notify_va = bar_va + notify_off as u64;
    let isr_va = bar_va + isr_off as u64;
    let dev_cfg_va = bar_va + device_cfg_off as u64;
    let mut mac = [0x52u8, 0x54, 0x00, 0x12, 0x34, 0x56];

    // Negotiate MAC + RX checksum offload only; leave `VIRTIO_RING_F_EVENT_IDX` disabled so
    // `VRING_AVAIL_F_NO_INTERRUPT` + `VRING_USED_F_NO_NOTIFY` control interrupt/kick suppression.
    // SAFETY: `bar_va..bar_va + bar_pages * 4096` was just mapped from `reg_cap` (VirtIO-Net BAR).
    let (rx_vq, tx_vq) = unsafe {
        let wanted = (1 << 5) | (1 << 1);
        assert!(
            virtio::init_modern_device(common_va, wanted),
            "netd: VirtIO-Net FEATURES_OK failed"
        );
        for (i, b) in mac.iter_mut().enumerate() {
            *b = virtio::mmio_r8(dev_cfg_va, i);
        }
        let msix_vec = if use_msix { 0 } else { 0xFFFF };
        let rx_vq = VirtQueue::setup(common_va, notify_va, notify_mult, 0, msix_vec)
            .expect("netd: RX VirtQueue 0 setup failed");
        let tx_vq = VirtQueue::setup(common_va, notify_va, notify_mult, 1, msix_vec)
            .expect("netd: TX VirtQueue 1 setup failed");
        tx_vq.set_no_interrupt(true);
        virtio::set_driver_ok(common_va);
        (rx_vq, tx_vq)
    };
    let rx = VirtioRxQueue::new(rx_vq, isr_va, irq_cap, use_msix);
    let tx = VirtioTxQueue::new(tx_vq);
    let mut stack = if enable_dhcp {
        CorgosNetStack::new_with_dhcp(mac, DEFAULT_LOCAL_IP, DEFAULT_GATEWAY_IP, true)
    } else {
        CorgosNetStack::new_with_dhcp(mac, [0, 0, 0, 0], [0, 0, 0, 0], false)
    };
    stack.set_rx_checksum_offload(true);
    uprintln!(
        "[netd] VirtIO-Net {} online on CPU {} (irq={}, q={}, MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, dhcp={})",
        name,
        target_cpu,
        irq_num,
        rx.rx_vq.size,
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
        enable_dhcp
    );
    (rx, tx, mac, stack)
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);

    let irq_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("netd notif");
    let scratch_va = heap::reserve_va_range(NET_SHM_MAX as u64);
    let virtio_present = (cfg.hw_present & 1) != 0;
    let nic0_present = (cfg.hw_present & 2) != 0;
    let nic1_present = (cfg.hw_present & 4) != 0;
    let nic2_present = (cfg.hw_present & 8) != 0;
    let nic3_present = (cfg.hw_present & 16) != 0;

    let mut nics: Vec<NicSlot> = Vec::new();
    let default_mac = [0x52u8, 0x54, 0x00, 0x12, 0x34, 0x56];
    let mut virtio_count = 0usize;

    if virtio_present {
        let (rx0, tx0, mac0, stack0) = setup_virtio_queues(
            "eth0",
            SLOT_HW_REG,
            SLOT_HW_IRQ,
            cfg.bar_size,
            cfg.common_off,
            cfg.notify_off,
            cfg.notify_mult,
            cfg.isr_off,
            cfg.device_cfg_off,
            cfg.use_msix != 0,
            cfg.irq_num,
            cfg.target_cpu,
            true,
        );
        sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1u64 << 0, cfg.target_cpu).expect("netd: irq_bind");
        rx0.rx_vq.kick();
        nics.push(NicSlot {
            name: "eth0",
            transport: NicTransport::VirtIo(alloc::boxed::Box::new(SingleVirtio {
                rx: rx0,
                tx: tx0,
            })),
            stack: stack0,
            mac: mac0,
            link_up: true,
            dhcp_logged: false,
            is_static_cfg: false,
            fwd_rx_pkts: 0,
            fwd_tx_pkts: 0,
            fwd_rx_bytes: 0,
            fwd_bytes: 0,
            fwd_drops: 0,
        });
        virtio_count = 1;

        const EXTRA_NAMES: [&str; 3] = ["eth1", "eth2", "eth3"];
        const EXTRA_REGS: [CapId; 3] = [SLOT_HW_REG1, SLOT_HW_REG2, SLOT_HW_REG3];
        const EXTRA_IRQS: [CapId; 3] = [SLOT_HW_IRQ1, SLOT_HW_IRQ2, SLOT_HW_IRQ3];
        let extra = (cfg.extra_virtio_nics as usize).min(3);
        for ex in 0..extra {
            let ec = cfg.extra_nics[ex];
            if ec.bar_phys == 0 {
                continue;
            }
            let ni = virtio_count;
            let (rx, tx, mac, stack) = setup_virtio_queues(
                EXTRA_NAMES[ex],
                EXTRA_REGS[ex],
                EXTRA_IRQS[ex],
                ec.bar_size,
                ec.common_off,
                ec.notify_off,
                ec.notify_mult,
                ec.isr_off,
                ec.device_cfg_off,
                ec.use_msix != 0,
                ec.irq_num,
                ec.target_cpu,
                false,
            );
            sys::irq_bind(EXTRA_IRQS[ex], irq_notif, 1u64 << ni, ec.target_cpu)
                .expect("netd: extra irq_bind");
            rx.rx_vq.kick();
            nics.push(NicSlot {
                name: EXTRA_NAMES[ex],
                transport: NicTransport::VirtIo(alloc::boxed::Box::new(SingleVirtio { rx, tx })),
                stack,
                mac,
                link_up: true,
                dhcp_logged: false,
                is_static_cfg: false,
                fwd_rx_pkts: 0,
                fwd_tx_pkts: 0,
                fwd_rx_bytes: 0,
                fwd_bytes: 0,
                fwd_drops: 0,
            });
            virtio_count += 1;
        }
    } else {
        // Order wired interfaces ahead of Wi-Fi so default routes prefer GbE/USB when all are active.
        if nic0_present {
            nics.push(new_shm_nic_slot(
                "rtl8168-eth0",
                SLOT_NIC0_SHM,
                SLOT_NIC0_RX_NOTIF,
                SLOT_NIC0_TX_NOTIF,
                default_mac,
            ));
        }
        if nic2_present {
            nics.push(new_shm_nic_slot(
                "usb0",
                SLOT_NIC2_SHM,
                SLOT_NIC2_RX_NOTIF,
                SLOT_NIC2_TX_NOTIF,
                default_mac,
            ));
        }
        if nic3_present {
            nics.push(new_shm_nic_slot(
                "usb1",
                SLOT_NIC3_SHM,
                SLOT_NIC3_RX_NOTIF,
                SLOT_NIC3_TX_NOTIF,
                default_mac,
            ));
        }
        if nic1_present {
            nics.push(new_shm_nic_slot(
                "wlan0",
                SLOT_NIC1_SHM,
                SLOT_NIC1_RX_NOTIF,
                SLOT_NIC1_TX_NOTIF,
                default_mac,
            ));
        }
        if nics.is_empty() {
            uprintln!("[netd] smoltcp 0.14 loopback networking active (no NIC device)");
            nics.push(NicSlot {
                name: "lo",
                transport: NicTransport::LoopOnly,
                stack: CorgosNetStack::new(default_mac, LOOPBACK_IP, LOOPBACK_IP),
                mac: [0; 6],
                link_up: false,
                dhcp_logged: false,
                is_static_cfg: false,
                fwd_rx_pkts: 0,
                fwd_tx_pkts: 0,
                fwd_rx_bytes: 0,
                fwd_bytes: 0,
                fwd_drops: 0,
            });
        } else {
            uprintln!(
                "[netd] Multi-NIC smoltcp 0.14 online on CPU {} (eth={}, usb0={}, usb1={}, wifi={})",
                cfg.target_cpu,
                nic0_present,
                nic2_present,
                nic3_present,
                nic1_present
            );
        }
    }

    let boot_ns = sys::clock_ns();
    let netconsole = NetConsoleStreamer::maybe_new(
        cfg.netconsole_ip,
        cfg.netconsole_port,
        0,
        &mut nics[0].stack,
    );

    let mut srv = NetServer {
        nics,
        socks: Vec::new(),
        hostname: String::from("corgos"),
        sent_pings: Vec::new(),
        pending_dns: BTreeMap::new(),
        pending_mdns: BTreeMap::new(),
        sntp: SntpClient::new(),
        sntp_nic: None,
        netconsole,
        routes: RouteTable::new(),
        neighbors: NeighborTable::new(),
        forwarding: false,
        mdns_global_enabled: true,
        pending_arp: VecDeque::new(),
        last_icmp_te_ns: 0,
        captures: CaptureTap::new(),
        boot_ns,
        scratch_va,
    };

    if virtio_count > 0 {
        srv.nics[0].stack.poll(boot_ns);
        srv.flush_nic_tx(0, boot_ns);
    } else {
        srv.service_all_shm(boot_ns);
    }

    let mut wait_items = [EventWaitItem::default(); 8];
    let mut wait_count = 2usize;
    wait_items[0] = EventWaitItem {
        cap: irq_notif,
        kind: 0,
        user_data: 1,
        triggered_badge: 0,
    };
    wait_items[1] = EventWaitItem {
        cap: SLOT_SVC_EP,
        kind: 1,
        user_data: 2,
        triggered_badge: 0,
    };
    for (idx, nic) in srv.nics.iter().enumerate() {
        if let NicTransport::Shm(port) = &nic.transport {
            if wait_count < wait_items.len() {
                wait_items[wait_count] = EventWaitItem {
                    cap: port.rx_notif,
                    kind: 0,
                    user_data: (10 + idx) as u64,
                    triggered_badge: 0,
                };
                wait_count += 1;
            }
        }
    }
    let nc_wait_idx = if let Some(nc) = srv.netconsole.as_ref() {
        let idx = wait_count;
        if idx < wait_items.len() {
            wait_items[idx] = EventWaitItem {
                cap: nc.notif_cap,
                kind: 0,
                user_data: 99,
                triggered_badge: 0,
            };
            wait_count += 1;
            Some(idx)
        } else {
            None
        }
    } else {
        None
    };

    signal_daemon_ready();

    let mut next_housekeeping_ns = 0u64;
    let mut cached_timeout_ns = 0u64;
    let mut cached_now = sys::clock_ns();
    let mut napi_iters = 0u64;

    loop {
        napi_iters = napi_iters.wrapping_add(1);
        let now = if virtio_count == 0
            || srv.captures.is_active()
            || (napi_iters & 0x3F) == 0
            || cached_now >= next_housekeeping_ns
        {
            cached_now = sys::clock_ns();
            cached_now
        } else {
            cached_now
        };
        if virtio_count == 0 {
            srv.service_all_shm(now);
        }
        if now >= next_housekeeping_ns {
            srv.post_poll_housekeeping(now);
            cached_timeout_ns = srv.compute_timeout_ns(now);
            next_housekeeping_ns = now.saturating_add(5_000_000);
        }
        let timeout_ns = cached_timeout_ns;

        // Resume a partial RX batch or a drained TX batch after giving
        // pending IPC a turn. A blocked TX queue waits for a driver wakeup.
        if virtio_count == 0 && srv.nics.iter().any(|nic| {
            nic.link_up && matches!(&nic.transport, NicTransport::Shm(port)
                if port.ring.rx_batch_len() != 0 || nic.stack.tx_poll_ready())
        }) {
            let _ = sys::notify_signal(irq_notif, 1);
        }

        // Lock-free NAPI re-arm barrier across all VirtIO-Net RX queues before sleeping.
        if virtio_count > 0 {
            let mut any_used = false;
            for nic in srv.nics.iter_mut().take(virtio_count) {
                if let NicTransport::VirtIo(v) = &mut nic.transport {
                    v.rx.rx_vq.set_no_interrupt(false);
                    if v.rx.rx_vq.has_used() {
                        any_used = true;
                    }
                }
            }
            if any_used {
                for nic in srv.nics.iter().take(virtio_count) {
                    if let NicTransport::VirtIo(v) = &nic.transport {
                        v.rx.rx_vq.set_no_interrupt(true);
                    }
                }
                if srv.drain_virtio_napi(virtio_count, now, true) {
                    next_housekeeping_ns = 0;
                }
                continue;
            }
        }

        for wi in wait_items.iter_mut().take(wait_count) {
            wi.triggered_badge = 0;
        }
        let wait_res = sys::event_wait(&mut wait_items[..wait_count], timeout_ns);
        cached_now = sys::clock_ns();
        let after_now = cached_now;

        if wait_res.is_err() {
            next_housekeeping_ns = 0;
            srv.service_all_shm(after_now);
            let mut changed = false;
            for ni in 0..srv.nics.len() {
                if srv.nics[ni].has_hw_link() {
                    if srv.nics[ni].stack.poll(after_now) {
                        changed = true;
                    }
                    srv.flush_nic_tx(ni, after_now);
                }
            }
            changed |= srv.step_sntp(after_now);
            if changed
                || !srv.sent_pings.is_empty()
                || !srv.pending_dns.is_empty()
                || !srv.pending_mdns.is_empty()
            {
                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
            }
            continue;
        }

        let irq_badge = wait_items[0].triggered_badge;
        if irq_badge != 0 && virtio_count > 0 {
            for (ni, nic) in srv.nics.iter().enumerate().take(virtio_count) {
                if let NicTransport::VirtIo(v) = &nic.transport {
                    v.rx.rx_vq.set_no_interrupt(true);
                    if !v.rx.use_msix {
                        // SAFETY: `v.rx.isr_va` lies inside the mapped VirtIO-Net MMIO BAR.
                        let _isr = unsafe { virtio::mmio_r8(v.rx.isr_va, 0) };
                        let _ = sys::irq_ack(v.rx.irq_cap);
                    } else {
                        #[cfg(not(target_arch = "x86_64"))]
                        if (irq_badge & (1u64 << ni)) != 0 {
                            let _ = sys::irq_ack(v.rx.irq_cap);
                        }
                        #[cfg(target_arch = "x86_64")]
                        let _ = ni;
                    }
                }
            }
            if srv.drain_virtio_napi(virtio_count, after_now, true) {
                next_housekeeping_ns = 0;
            }
            if srv.step_sntp(after_now) {
                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
            }
        }

        let shm_end = nc_wait_idx.unwrap_or(wait_count);
        let mut shm_activity = false;
        for wi in &wait_items[2..shm_end] {
            if wi.triggered_badge != 0 && wi.user_data >= 10 {
                let nic_idx = (wi.user_data - 10) as usize;
                if nic_idx < srv.nics.len() && srv.service_shm_nic(nic_idx, after_now) {
                    shm_activity = true;
                }
            }
        }
        if shm_activity {
            next_housekeeping_ns = 0;
            let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
            srv.step_sntp(after_now);
        }
        if nc_wait_idx.is_some_and(|i| wait_items[i].triggered_badge != 0) {
            if let Some(nc) = srv.netconsole.as_mut() {
                nc.flush(&mut srv.nics[nc.nic_idx], nc.nic_idx as u8, &mut srv.captures, after_now);
            }
        }

        if wait_items[1].triggered_badge != 0 {
            next_housekeeping_ns = 0;
            for nic in srv.nics.iter().take(virtio_count) {
                if let NicTransport::VirtIo(v) = &nic.transport {
                    v.rx.rx_vq.set_no_interrupt(true);
                }
            }
            // Drain up to 32 queued IPC requests before running a single `smoltcp::Interface::poll`
            // and `flush_nic_tx` per touched NIC, eliminating per-syscall redundant socket scans under load.
            let mut dirty_mask = 0u8;
            let mut need_batch_poll = false;
            for _ in 0..32 {
                let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) else {
                    break;
                };
                if msg.tag == PosixOp::SendTo as u64 || msg.tag == PosixOp::RecvFrom as u64
                    || msg.tag == PosixOp::UdpTrySend as u64 || msg.tag == PosixOp::UdpTryRecv as u64
                {
                    need_batch_poll = true;
                }
                let reply = srv.handle_ipc(msg, after_now, true, &mut dirty_mask);
                let _ = sys::ipc_reply(reply_cap, &reply);
            }
            if dirty_mask != 0 {
                for ni in 0..srv.nics.len() {
                    if (dirty_mask & (1u8 << ni.min(7))) != 0 {
                        if need_batch_poll {
                            srv.nics[ni].stack.poll(after_now);
                        }
                        if !srv.nics[ni].stack.dev.tx_queue.is_empty() {
                            srv.flush_nic_tx(ni, after_now);
                        }
                    }
                }
            }
            if virtio_count > 0 {
                let any_used = srv.nics.iter().take(virtio_count).any(|nic| {
                    matches!(&nic.transport, NicTransport::VirtIo(v) if v.rx.rx_vq.has_used())
                });
                if any_used {
                    srv.drain_virtio_napi(virtio_count, after_now, true);
                }
            }
        }
    }
}
