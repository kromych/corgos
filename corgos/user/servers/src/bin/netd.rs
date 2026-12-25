//! Userspace VirtIO-Net PCI Modern driver and `smoltcp` TCP/IP/UDP/ICMP/DNS/SNTP server (`netd`).
//!
//! - Pre-posts 128 RX DMA buffers (2 KiB stride) on VirtQueue 0 after `DRIVER_OK`
//!   (VirtIO 1.0 §3.1.1) and transmits Ethernet frames on VirtQueue 1 using a 64-slot TX ring.
//! - Runs DHCPv4, DNS, ICMP echo, TCP/UDP sockets, and an integrated SNTP client over
//!   `CorgosNetStack`, falling back to static QEMU user-net defaults if DHCP does not
//!   complete within 1.5 s (or loopback-only mode when no VirtIO-Net device is present).
//! - Waits in `SYS_EVENT_WAIT([irq_notif, svc_ep], timeout_ns)`, waking on PCI interrupts,
//!   IPC requests, or the next `smoltcp` / ping / DNS / SNTP timer deadline.
//!
//! Limitations: single-threaded event loop; IPC socket payloads are capped at 64 KiB
//! (`NET_SHM_MAX`); and VirtIO-Net offload features (checksum offload, segmentation offload,
//! and mergeable RX buffers) are not negotiated.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::{CapId, CapKind, CAP_PERF_READER, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{PosixOp, EAGAIN, ENOENT, ENOSYS, SOCK_DGRAM};
use corgos_abi::vm::VmPerms;
use corgos_net::stack::{
    parse_ipv4_literal, CorgosNetStack, DnsQueryHandle, DEFAULT_GATEWAY_IP, DEFAULT_LOCAL_IP,
};
use corgos_servers::nic_ring::{NicShmRing, NIC_RING_PAGES, NIC_SLOT_STRIDE};
use corgos_servers::sntp_client::SntpClient;
use corgos_servers::{
    read_boot_config, signal_daemon_ready, SLOT_HW_IRQ, SLOT_HW_REG, SLOT_NIC0_RX_NOTIF,
    SLOT_NIC0_SHM, SLOT_NIC0_TX_NOTIF, SLOT_NIC1_RX_NOTIF, SLOT_NIC1_SHM, SLOT_NIC1_TX_NOTIF,
    SLOT_NIC2_RX_NOTIF, SLOT_NIC2_SHM, SLOT_NIC2_TX_NOTIF, SLOT_SVC_EP, SLOT_WAKE_NOTIF,
};
use libcorgo::virtio::{self, VirtQueue};
use libcorgo::{heap, sys, uprintln};

const VIRTIO_NET_HDR_LEN: usize = 12; // VirtIO 1.0 modern virtio_net_hdr_v1
const RX_BUF_COUNT: usize = 256;
const TX_BUF_COUNT: usize = 256;
const PKT_STRIDE: usize = 2048;
const NET_SHM_MAX: usize = 262_144;
const NET_SHM_PAGES: usize = NET_SHM_MAX / 4096;

struct NetDma {
    rx_va: u64,
    rx_pa: u64,
    tx_va: u64,
    tx_pa: u64,
    tx_next: usize,
}

impl NetDma {
    fn new() -> Self {
        let rx_pages = (RX_BUF_COUNT * PKT_STRIDE).div_ceil(4096);
        let tx_pages = (TX_BUF_COUNT * PKT_STRIDE).div_ceil(4096);
        let (rx_cap, rx_pa) = sys::dma_alloc(rx_pages).expect("netd rx dma");
        let rx_va = heap::reserve_va_range((rx_pages * 4096) as u64);
        sys::vm_map(CAP_SELF_ASPACE, rx_cap, rx_va, VmPerms::READ | VmPerms::WRITE, rx_pages as u64)
            .expect("netd map rx");

        let (tx_cap, tx_pa) = sys::dma_alloc(tx_pages).expect("netd tx dma");
        let tx_va = heap::reserve_va_range((tx_pages * 4096) as u64);
        sys::vm_map(CAP_SELF_ASPACE, tx_cap, tx_va, VmPerms::READ | VmPerms::WRITE, tx_pages as u64)
            .expect("netd map tx");

        Self {
            rx_va,
            rx_pa,
            tx_va,
            tx_pa,
            tx_next: 0,
        }
    }
}

struct ShmNicPort {
    name: &'static str,
    ring: NicShmRing,
    rx_notif: CapId,
    tx_notif: CapId,
}

struct NetTxSink {
    tx_vq: Option<VirtQueue>,
    dma: NetDma,
    tx_in_flight: [bool; TX_BUF_COUNT],
    tx_slot_by_head: [usize; 256],
    shm_nics: [Option<ShmNicPort>; 3],
    active_shm: Option<usize>,
    active_mac: [u8; 6],
    active_since_ns: u64,
    dhcp_failed_mask: u8,
}

impl NetTxSink {
    fn has_hw_link(&self) -> bool {
        self.tx_vq.is_some() || self.active_shm.is_some()
    }

    fn active_iface_name(&self) -> &'static str {
        if self.tx_vq.is_some() {
            "eth0"
        } else if let Some(idx) = self.active_shm {
            self.shm_nics[idx].as_ref().map_or("nic0", |p| p.name)
        } else {
            "lo"
        }
    }

    fn reclaim_tx_used(
        vq: &mut VirtQueue,
        tx_in_flight: &mut [bool; TX_BUF_COUNT],
        tx_slot_by_head: &[usize; 256],
    ) {
        while let Some((head, _)) = vq.pop_used() {
            let slot = tx_slot_by_head[(head as usize) % 256];
            if slot < TX_BUF_COUNT {
                tx_in_flight[slot] = false;
            }
            vq.free_chain(head);
        }
    }

    fn flush_tx(&mut self, stack: &mut CorgosNetStack) {
        if let Some(vq) = self.tx_vq.as_mut() {
            Self::reclaim_tx_used(vq, &mut self.tx_in_flight, &self.tx_slot_by_head);
            let mut submitted = 0usize;
            while let Some(frame) = stack.pop_tx_frame() {
                let mut slot_opt = None;
                for offset in 0..TX_BUF_COUNT {
                    let cand = (self.dma.tx_next + offset) % TX_BUF_COUNT;
                    if !self.tx_in_flight[cand] {
                        slot_opt = Some(cand);
                        self.dma.tx_next = (cand + 1) % TX_BUF_COUNT;
                        break;
                    }
                }
                let Some(slot) = slot_opt else {
                    if submitted > 0 {
                        vq.kick();
                        submitted = 0;
                    }
                    Self::reclaim_tx_used(vq, &mut self.tx_in_flight, &self.tx_slot_by_head);
                    let Some(retry_slot) = self.tx_in_flight.iter().position(|&busy| !busy) else {
                        stack.dev.tx_queue.push_front(frame);
                        break;
                    };
                    let len = frame.len().min(PKT_STRIDE - VIRTIO_NET_HDR_LEN);
                    let va = (self.dma.tx_va + (retry_slot * PKT_STRIDE) as u64) as *mut u8;
                    let pa = self.dma.tx_pa + (retry_slot * PKT_STRIDE) as u64;
                    // SAFETY: `retry_slot < TX_BUF_COUNT` is free and lies within `self.dma.tx_va`.
                    unsafe {
                        core::ptr::write_bytes(va, 0, VIRTIO_NET_HDR_LEN);
                        core::ptr::copy_nonoverlapping(frame.as_ptr(), va.add(VIRTIO_NET_HDR_LEN), len);
                    }
                    let total = (VIRTIO_NET_HDR_LEN + len) as u32;
                    if let Some(head) = vq.submit_chain_no_kick(&[(pa, total, false)]) {
                        self.tx_in_flight[retry_slot] = true;
                        self.tx_slot_by_head[(head as usize) % 256] = retry_slot;
                        submitted += 1;
                        stack.recycle_frame(frame);
                    } else {
                        stack.dev.tx_queue.push_front(frame);
                        break;
                    }
                    continue;
                };
                let len = frame.len().min(PKT_STRIDE - VIRTIO_NET_HDR_LEN);
                let va = (self.dma.tx_va + (slot * PKT_STRIDE) as u64) as *mut u8;
                let pa = self.dma.tx_pa + (slot * PKT_STRIDE) as u64;
                // SAFETY: `slot < TX_BUF_COUNT` is not in flight and lies within `self.dma.tx_va`, and `VIRTIO_NET_HDR_LEN + len <= PKT_STRIDE`.
                unsafe {
                    core::ptr::write_bytes(va, 0, VIRTIO_NET_HDR_LEN);
                    core::ptr::copy_nonoverlapping(frame.as_ptr(), va.add(VIRTIO_NET_HDR_LEN), len);
                }
                let total = (VIRTIO_NET_HDR_LEN + len) as u32;
                if let Some(head) = vq.submit_chain_no_kick(&[(pa, total, false)]) {
                    self.tx_in_flight[slot] = true;
                    self.tx_slot_by_head[(head as usize) % 256] = slot;
                    submitted += 1;
                    stack.recycle_frame(frame);
                    if submitted >= 48 {
                        vq.kick();
                        submitted = 0;
                    }
                } else {
                    if submitted > 0 {
                        vq.kick();
                        submitted = 0;
                    }
                    stack.dev.tx_queue.push_front(frame);
                    break;
                }
            }
            if submitted > 0 {
                vq.kick();
            }
            return;
        }
        if let Some(idx) = self.active_shm {
            if let Some(port) = self.shm_nics[idx].as_ref() {
                let mut pushed = false;
                let mut hit_full = false;
                while let Some(frame) = stack.pop_tx_frame() {
                    if port.ring.push_tx(&frame) {
                        pushed = true;
                        stack.recycle_frame(frame);
                    } else {
                        // Preserve frame for backpressure instead of silently dropping TCP segments.
                        stack.dev.tx_queue.push_front(frame);
                        hit_full = true;
                        break;
                    }
                }
                port.ring.set_tx_blocked(hit_full);
                if pushed {
                    let _ = sys::notify_signal(port.tx_notif, 1);
                }
                return;
            }
        }
        while let Some(frame) = stack.pop_tx_frame() {
            stack.recycle_frame(frame);
        }
    }
}

fn drain_rx_into_queue(
    rx_vq: &mut VirtQueue,
    sink: &mut NetTxSink,
    rx_slot_by_head: &mut [usize; 256],
    stack: &mut CorgosNetStack,
) -> (bool, usize) {
    let mut got_any = false;
    let mut reposted = 0usize;
    while let Some((head, used_len)) = rx_vq.pop_used() {
        let slot = rx_slot_by_head[(head as usize) % 256];
        rx_vq.free_chain(head);

        let total = (used_len as usize).min(PKT_STRIDE);
        if total > VIRTIO_NET_HDR_LEN {
            let va = (sink.dma.rx_va + (slot * PKT_STRIDE) as u64) as *const u8;
            // SAFETY: `slot < RX_BUF_COUNT` lies within `sink.dma.rx_va` and `total <= PKT_STRIDE`.
            let frame = unsafe {
                core::slice::from_raw_parts(va.add(VIRTIO_NET_HDR_LEN), total - VIRTIO_NET_HDR_LEN)
            };
            stack.ingest_rx_slice(frame);
            got_any = true;
        }

        let pa = sink.dma.rx_pa + (slot * PKT_STRIDE) as u64;
        if let Some(new_head) = rx_vq.submit_chain_no_kick(&[(pa, PKT_STRIDE as u32, true)]) {
            rx_slot_by_head[(new_head as usize) % 256] = slot;
            reposted += 1;
        }
    }
    (got_any, reposted)
}

fn drain_rx_ring(
    rx_vq: &mut VirtQueue,
    sink: &mut NetTxSink,
    rx_slot_by_head: &mut [usize; 256],
    stack: &mut CorgosNetStack,
    now: u64,
    signal_wake: bool,
) -> bool {
    let (got_any, reposted) = drain_rx_into_queue(rx_vq, sink, rx_slot_by_head, stack);
    if reposted > 0 {
        rx_vq.kick();
    }

    if got_any {
        stack.poll(now);
        sink.flush_tx(stack);
        if signal_wake {
            let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
        }
    }
    got_any
}

/// Inspect external SHM NICs (`rtl8168d` / `iwlwifid` / `ath10kd` / `xhcid`), promote the
/// first link-up NIC as the active `smoltcp` interface with its MAC, and ingest frames.
fn service_shm_nics(
    sink: &mut NetTxSink,
    stack: &mut CorgosNetStack,
    dhcp_logged: &mut bool,
    now: u64,
) {
    if sink.tx_vq.is_some() {
        return;
    }
    // Clear `dhcp_failed_mask` for any NIC whose link went down so replugging re-enables it.
    for (idx, port_opt) in sink.shm_nics.iter().enumerate() {
        if !port_opt.as_ref().is_some_and(|p| p.ring.is_link_up()) {
            sink.dhcp_failed_mask &= !(1u8 << idx);
        }
    }
    // Check if currently active SHM NIC went link-down, timed out DHCP while another link-up NIC
    // is available, or if a higher-priority unfailed NIC (`eth0` < `wlan0` < `usb0`) came online.
    if let Some(cur) = sink.active_shm {
        let still_up = sink.shm_nics[cur]
            .as_ref()
            .is_some_and(|p| p.ring.is_link_up());
        let has_other_ready = (0..sink.shm_nics.len()).any(|idx| {
            idx != cur
                && (sink.dhcp_failed_mask & (1u8 << idx)) == 0
                && sink.shm_nics[idx]
                    .as_ref()
                    .is_some_and(|p| p.ring.is_link_up() && p.ring.read_mac().is_some())
        });
        let dhcp_timed_out = !stack.dhcp_configured()
            && has_other_ready
            && now.saturating_sub(sink.active_since_ns) >= 8_000_000_000;
        let higher_ready = !stack.dhcp_configured()
            && (0..cur).any(|idx| {
                (sink.dhcp_failed_mask & (1u8 << idx)) == 0
                    && sink.shm_nics[idx]
                        .as_ref()
                        .is_some_and(|p| p.ring.is_link_up() && p.ring.read_mac().is_some())
            });
        if !still_up || dhcp_timed_out || higher_ready {
            if let Some(p) = sink.shm_nics[cur].as_ref() {
                if !still_up {
                    uprintln!("[netd] NIC {} link down", p.name);
                } else if dhcp_timed_out {
                    sink.dhcp_failed_mask |= 1u8 << cur;
                    uprintln!(
                        "[netd] DHCP timeout on {} after 8s; failing over to next link-up NIC",
                        p.name
                    );
                } else {
                    uprintln!(
                        "[netd] Switching from unconfigured {} to higher-priority link-up NIC",
                        p.name
                    );
                }
            }
            stack.deactivate_external_link();
            sink.active_shm = None;
            *dhcp_logged = false;
        }
    }
    // Promote the highest-priority link-up NIC (preferring NICs not in `dhcp_failed_mask`).
    if sink.active_shm.is_none() {
        let mut chosen: Option<(usize, &str, [u8; 6])> = None;
        for pass in 0..2 {
            for idx in 0..sink.shm_nics.len() {
                if pass == 0 && (sink.dhcp_failed_mask & (1u8 << idx)) != 0 {
                    continue;
                }
                if let Some(port) = sink.shm_nics[idx].as_ref() {
                    if port.ring.is_link_up() {
                        if let Some(mac) = port.ring.read_mac() {
                            chosen = Some((idx, port.name, mac));
                            break;
                        }
                    }
                }
            }
            if chosen.is_some() {
                if pass == 1 {
                    sink.dhcp_failed_mask = 0;
                }
                break;
            }
        }
        if let Some((idx, name, mac)) = chosen {
            uprintln!(
                "[netd] Activating {} (MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, DHCPv4+DNS active)",
                name,
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            );
            stack.activate_external_link(mac);
            sink.active_shm = Some(idx);
            sink.active_mac = mac;
            sink.active_since_ns = now;
            *dhcp_logged = false;
            stack.poll(now);
            sink.flush_tx(stack);
        }
    }
    // Drain RX frames from the active SHM NIC into `smoltcp`, and flush any backpressured TX
    // frames whenever the driver has freed space in `NicShmRing`.
    if let Some(idx) = sink.active_shm {
        let mut buf = [0u8; NIC_SLOT_STRIDE];
        let mut got_any = false;
        let tx_had_backlog = !stack.dev.tx_queue.is_empty();
        if tx_had_backlog {
            sink.flush_tx(stack);
        }
        if let Some(port) = sink.shm_nics[idx].as_ref() {
            while let Some(n) = port.ring.pop_rx(&mut buf) {
                if n >= 14 {
                    stack.ingest_rx_slice(&buf[..n]);
                    got_any = true;
                }
            }
        }
        let tx_backlog_cleared = tx_had_backlog && stack.dev.tx_queue.len() < 64;
        if got_any || tx_backlog_cleared {
            let changed = stack.poll(now);
            sink.flush_tx(stack);
            if got_any || changed {
                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_net_ipc(
    msg: IpcMsg,
    stack: &mut CorgosNetStack,
    sent_pings: &mut Vec<(u16, u64)>,
    pending_dns: &mut BTreeMap<String, DnsQueryHandle>,
    sntp: &mut SntpClient,
    sink: &mut NetTxSink,
    scratch_va: u64,
    now: u64,
    defer_tx_flush: bool,
) -> IpcMsg {
    let hw_present = sink.has_hw_link();
    let mut reply = IpcMsg::default();
    match msg.tag {
        x if x == PosixOp::NetStat as u64 => {
            let mode = msg.words[0];
            let shm_cap = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
            let mut text = String::new();
            if mode == 1 {
                if hw_present {
                    let has_ip = stack.has_ipv4();
                    let ip = if has_ip { stack.local_ip() } else { [0, 0, 0, 0] };
                    let prefix = if has_ip { 24 } else { 0 };
                    let gw = if has_ip { stack.gateway_ip() } else { [0, 0, 0, 0] };
                    let dns = if has_ip { stack.primary_dns() } else { [0, 0, 0, 0] };
                    let m = sink.active_mac;
                    let cfg_mode = if stack.dhcp_configured() {
                        "dhcp"
                    } else if has_ip {
                        "static"
                    } else {
                        "dhcp-wait"
                    };
                    text.push_str(&format!(
                        "IFACE {} UP {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} {}.{}.{}.{}/{} {}.{}.{}.{} {}.{}.{}.{} {} {} {} {} {} {}\n",
                        sink.active_iface_name(),
                        m[0], m[1], m[2], m[3], m[4], m[5],
                        ip[0], ip[1], ip[2], ip[3], prefix,
                        gw[0], gw[1], gw[2], gw[3],
                        dns[0], dns[1], dns[2], dns[3],
                        cfg_mode,
                        stack.dev.rx_packets,
                        stack.dev.tx_packets,
                        stack.icmp_replies,
                        stack.dev.rx_bytes,
                        stack.dev.tx_bytes,
                    ));
                }
                for (idx, port_opt) in sink.shm_nics.iter().enumerate() {
                    if sink.active_shm == Some(idx) {
                        continue;
                    }
                    if let Some(port) = port_opt.as_ref() {
                        if let Some(um) = port.ring.read_mac() {
                            let up = port.ring.is_link_up();
                            let st = if up { "UP" } else { "DOWN" };
                            let mode_s = if up { "standby" } else { "no-carrier" };
                            text.push_str(&format!(
                                "IFACE {} {} {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} 0.0.0.0/0 0.0.0.0 0.0.0.0 {} 0 0 0 0 0\n",
                                port.name, st, um[0], um[1], um[2], um[3], um[4], um[5], mode_s
                            ));
                        }
                    }
                }
                text.push_str("IFACE lo UP 00:00:00:00:00:00 127.0.0.1/8 0.0.0.0 0.0.0.0 static 0 0 0 0 0\n");
            } else {
                for s in stack.list_sockets() {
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
            let bytes = text.as_bytes();
            let copy_len = bytes.len().min(NET_SHM_MAX);
            if shm_cap != 0 {
                if copy_len > 0 {
                    let pages = copy_len.div_ceil(4096).clamp(1, NET_SHM_PAGES) as u64;
                    if sys::vm_map(
                        CAP_SELF_ASPACE,
                        shm_cap,
                        scratch_va,
                        VmPerms::READ | VmPerms::WRITE,
                        pages,
                    )
                    .is_ok()
                    {
                        // SAFETY: `scratch_va` maps `shm_cap` RW for `pages * 4096 >= copy_len`.
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                bytes.as_ptr(),
                                scratch_va as *mut u8,
                                copy_len,
                            );
                        }
                        let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                    }
                }
                let _ = sys::cap_delete(shm_cap);
            }
            reply.words[0] = copy_len as u64;
        }
        x if x == PosixOp::NetInfo as u64 => {
            reply.words[0] = u32::from_be_bytes(stack.local_ip()) as u64;
            reply.words[1] = stack.dev.rx_packets;
            reply.words[2] = stack.dev.tx_packets;
            reply.words[3] = stack.icmp_replies;
            reply.words[4] = (if hw_present { 1 } else { 0 })
                | if stack.dhcp_configured() { 2 } else { 0 };
            let gw = u32::from_be_bytes(stack.gateway_ip()) as u64;
            let dns = u32::from_be_bytes(stack.primary_dns()) as u64;
            reply.words[5] = gw | (dns << 32);
        }
        x if x == PosixOp::NetPing as u64 => {
            let dst = (msg.words[0] as u32).to_be_bytes();
            let seq = msg.words[1] as u16;
            if !hw_present {
                reply.words[0] = 0;
            } else if stack.take_ping_reply(seq) {
                sent_pings.retain(|(s, _)| *s != seq);
                reply.words[0] = 1;
            } else {
                let should_send = match sent_pings.iter_mut().find(|(s, _)| *s == seq) {
                    None => {
                        sent_pings.push((seq, now));
                        true
                    }
                    Some((_, last_ns)) if now.saturating_sub(*last_ns) >= 200_000_000 => {
                        *last_ns = now;
                        true
                    }
                    Some(_) => false,
                };
                if should_send {
                    stack.send_icmp_ping(dst, seq, now);
                    sink.flush_tx(stack);
                }
                reply.words[0] = (-EAGAIN as i64) as u64;
            }
        }
        x if x == PosixOp::Socket as u64 => {
            reply.words[0] = match stack.create_socket(msg.words[0] as i32) {
                Ok(id) => id as u64,
                Err(e) => (e as i64) as u64,
            };
        }
        x if x == PosixOp::Bind as u64 => {
            reply.words[0] = match stack.bind(msg.words[0] as u32, msg.words[1] as u32, msg.words[2] as u16) {
                Ok(()) => 0,
                Err(e) => (e as i64) as u64,
            };
        }
        x if x == PosixOp::Listen as u64 => {
            reply.words[0] = match stack.listen(msg.words[0] as u32) {
                Ok(()) => 0,
                Err(e) => (e as i64) as u64,
            };
        }
        x if x == PosixOp::Accept as u64 => {
            match stack.accept_try(msg.words[0] as u32) {
                Ok(Some(peer)) => {
                    let (pip, pport) = stack.socket_peer(peer);
                    reply.words[0] = peer as u64;
                    reply.words[1] = pip as u64;
                    reply.words[2] = pport as u64;
                }
                Ok(None) => reply.words[0] = (-EAGAIN as i64) as u64,
                Err(e) => reply.words[0] = (e as i64) as u64,
            }
        }
        x if x == PosixOp::DnsResolve as u64 => {
            let len = (msg.words[0] as usize).min(255);
            let mut host_bytes = vec![0u8; len];
            if msg.cap_count > 0 && len > 0 {
                let shm = msg.caps[0];
                if sys::vm_map(CAP_SELF_ASPACE, shm, scratch_va, VmPerms::READ, 1).is_ok() {
                    // SAFETY: `scratch_va` maps `shm` readable for 4096 bytes (`len <= 255`).
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            scratch_va as *const u8,
                            host_bytes.as_mut_ptr(),
                            len,
                        );
                    }
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
                }
                let _ = sys::cap_delete(shm);
            }
            let host = core::str::from_utf8(&host_bytes).unwrap_or("").trim();
            if host == "localhost" {
                reply.words[0] = u32::from_be_bytes([127, 0, 0, 1]) as u64;
            } else if let Some(ip) = parse_ipv4_literal(host) {
                reply.words[0] = ip as u64;
            } else if let Some(cached_ip) = stack.dns_lookup_cached(host, now) {
                reply.words[0] = cached_ip as u64;
            } else if !hw_present || host.is_empty() {
                reply.words[0] = (-ENOENT as i64) as u64;
            } else {
                let qh_res = if let Some(&existing) = pending_dns.get(host) {
                    Ok(existing)
                } else {
                    match stack.dns_start(host, now) {
                        Ok(qh) => {
                            pending_dns.insert(String::from(host), qh);
                            sink.flush_tx(stack);
                            Ok(qh)
                        }
                        Err(e) => Err(e),
                    }
                };
                match qh_res {
                    Ok(qh) => match stack.dns_poll(qh, now) {
                        Ok(Some(ip)) => {
                            pending_dns.remove(host);
                            stack.dns_cache_insert(host, ip, now);
                            reply.words[0] = ip as u64;
                        }
                        Ok(None) => {
                            sink.flush_tx(stack);
                            reply.words[0] = (-EAGAIN as i64) as u64;
                        }
                        Err(e) => {
                            pending_dns.remove(host);
                            reply.words[0] = (e as i64) as u64;
                        }
                    },
                    Err(e) => reply.words[0] = (e as i64) as u64,
                }
            }
        }
        x if x == PosixOp::NtpSync as u64 => {
            let len = (msg.words[0] as usize).min(255);
            let req_gen = msg.words[1];
            let mut host_bytes = vec![0u8; len];
            if msg.cap_count > 0 && len > 0 {
                let shm = msg.caps[0];
                if sys::vm_map(CAP_SELF_ASPACE, shm, scratch_va, VmPerms::READ, 1).is_ok() {
                    // SAFETY: `scratch_va` maps `shm` readable for 4096 bytes (`len <= 255`).
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            scratch_va as *const u8,
                            host_bytes.as_mut_ptr(),
                            len,
                        );
                    }
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
                }
                let _ = sys::cap_delete(shm);
            } else if msg.cap_count > 0 {
                let _ = sys::cap_delete(msg.caps[0]);
            }
            if !hw_present {
                reply.words[0] = (-ENOENT as i64) as u64;
            } else if req_gen == 0 {
                let host = core::str::from_utf8(&host_bytes).unwrap_or("").trim();
                let gen = sntp.start_sync(stack, host, now);
                sink.flush_tx(stack);
                if let Some(rc) = sntp.poll_result(gen) {
                    reply.words[0] = (rc as i64) as u64;
                } else {
                    reply.words[0] = (-EAGAIN as i64) as u64;
                    reply.words[1] = gen;
                }
            } else if let Some(rc) = sntp.poll_result(req_gen) {
                reply.words[0] = (rc as i64) as u64;
            } else {
                reply.words[0] = (-EAGAIN as i64) as u64;
                reply.words[1] = req_gen;
            }
        }
        x if x == PosixOp::Connect as u64 => {
            let sid = msg.words[0] as u32;
            let is_retry = msg.words[3] != 0;
            if is_retry {
                stack.poll(now);
                sink.flush_tx(stack);
                reply.words[0] = match stack.connect_state(sid) {
                    Ok(true) => 0,
                    Ok(false) => (-EAGAIN as i64) as u64,
                    Err(e) => (e as i64) as u64,
                };
            } else {
                reply.words[0] = match stack.connect(
                    sid,
                    msg.words[1] as u32,
                    msg.words[2] as u16,
                    now,
                ) {
                    Ok(()) => {
                        sink.flush_tx(stack);
                        let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
                        match stack.connect_state(sid) {
                            Ok(true) => 0,
                            Ok(false) => (-EAGAIN as i64) as u64,
                            Err(e) => (e as i64) as u64,
                        }
                    }
                    Err(e) => (e as i64) as u64,
                };
            }
        }
        x if x == PosixOp::SendTo as u64 => {
            let sid = msg.words[0] as u32;
            let len = (msg.words[1] as usize).min(NET_SHM_MAX);
            let dst_ip = msg.words[2] as u32;
            let dst_port = msg.words[3] as u16;
            let shm_cap = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
            let send_res = if shm_cap != 0 && len > 0 {
                let pages = len.div_ceil(4096).clamp(1, NET_SHM_PAGES) as u64;
                if sys::vm_map(CAP_SELF_ASPACE, shm_cap, scratch_va, VmPerms::READ, pages).is_ok() {
                    // SAFETY: `scratch_va` maps `shm_cap` readable for `pages * 4096 >= len` bytes.
                    let slice = unsafe { core::slice::from_raw_parts(scratch_va as *const u8, len) };
                    let r = stack.send_data_opt(sid, dst_ip, dst_port, slice, now, !defer_tx_flush);
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                    r
                } else {
                    Err(-corgos_abi::posix::EIO)
                }
            } else {
                stack.send_data_opt(sid, dst_ip, dst_port, &[], now, !defer_tx_flush)
            };
            if shm_cap != 0 {
                let _ = sys::cap_delete(shm_cap);
            }
            reply.words[0] = match send_res {
                Ok((sent, woke)) => {
                    if !defer_tx_flush && !stack.dev.tx_queue.is_empty() {
                        sink.flush_tx(stack);
                    }
                    if woke.is_some() {
                        let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
                    }
                    sent as u64
                }
                Err(e) => (e as i64) as u64,
            };
        }
        x if x == PosixOp::RecvFrom as u64 => {
            let sid = msg.words[0] as u32;
            let max_len = (msg.words[1] as usize).min(NET_SHM_MAX);
            let shm_cap = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
            let pages = if shm_cap != 0 && max_len > 0 {
                max_len.div_ceil(4096).clamp(1, NET_SHM_PAGES) as u64
            } else {
                0
            };
            let mapped = pages > 0
                && sys::vm_map(
                    CAP_SELF_ASPACE,
                    shm_cap,
                    scratch_va,
                    VmPerms::READ | VmPerms::WRITE,
                    pages,
                )
                .is_ok();
            let recv_res = if mapped {
                // SAFETY: `scratch_va` maps `shm_cap` RW for `pages * 4096 >= max_len` bytes.
                let dst = unsafe { core::slice::from_raw_parts_mut(scratch_va as *mut u8, max_len) };
                stack.try_recv_into_opt(sid, dst, now, false)
            } else {
                stack.try_recv_into_opt(sid, &mut [], now, false)
            };
            if mapped {
                let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
            }
            if shm_cap != 0 {
                let _ = sys::cap_delete(shm_cap);
            }
            match recv_res {
                Ok(Some((got_len, sip, sport))) => {
                    if !defer_tx_flush && !stack.dev.tx_queue.is_empty() {
                        sink.flush_tx(stack);
                    }
                    reply.words[0] = got_len.min(max_len) as u64;
                    reply.words[1] = sip as u64;
                    reply.words[2] = sport as u64;
                }
                Ok(None) => {
                    reply.words[0] = (-EAGAIN as i64) as u64;
                }
                Err(e) => {
                    reply.words[0] = (e as i64) as u64;
                }
            }
        }
        x if x == PosixOp::Close as u64 => {
            stack.close_socket(msg.words[0] as u32, now);
            sink.flush_tx(stack);
            reply.words[0] = 0;
        }
        x if x == PosixOp::Poll as u64 => {
            reply.words[0] = stack.poll_revents(msg.words[0] as u32) as u64;
        }
        x if x == PosixOp::NetPollBatch as u64 => {
            // Up to 24 `u16` socket IDs packed 4 per `u64` in `words[0..6]`; reply packs
            // corresponding `i16`/`u16` revents in identical 16-bit slots.
            for w in 0..6 {
                let packed = msg.words[w];
                if packed == 0 {
                    continue;
                }
                let mut out_word = 0u64;
                for lane in 0..4 {
                    let sid = ((packed >> (lane * 16)) & 0xFFFF) as u32;
                    if sid != 0 {
                        let rev = (stack.poll_revents(sid) as u16) as u64;
                        out_word |= rev << (lane * 16);
                    }
                }
                reply.words[w] = out_word;
            }
        }
        _ => reply.words[0] = (-ENOSYS as i64) as u64,
    }
    reply
}

/// UDP netconsole streamer backed by the kernel console ring buffer.
struct NetConsoleStreamer {
    dst_ip: u32,
    dst_port: u16,
    notif_cap: CapId,
    udp_sid: u32,
    cursor: u64,
    arp_primed: bool,
    arp_ready_ns: u64,
}

impl NetConsoleStreamer {
    fn maybe_new(dst_ip: u32, dst_port: u16, stack: &mut CorgosNetStack) -> Option<Self> {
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

    fn flush(
        &mut self,
        stack: &mut CorgosNetStack,
        sink: &mut NetTxSink,
        now_ns: u64,
    ) {
        if !sink.has_hw_link() || !stack.dhcp_configured() {
            return;
        }
        if !self.arp_primed {
            // Prime ARP/neighbor cache with a short banner and defer full boot-log replay by 60 ms
            // so the initial ARP exchange completes before bulk log datagrams are sent.
            self.arp_primed = true;
            self.arp_ready_ns = now_ns.saturating_add(60_000_000);
            let _ = stack.send_data(
                self.udp_sid,
                self.dst_ip,
                self.dst_port,
                b"[netconsole] CorgOS UDP netconsole online\n",
                now_ns,
            );
            stack.poll(now_ns);
            sink.flush_tx(stack);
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
            if stack
                .send_data(self.udp_sid, self.dst_ip, self.dst_port, &buf[..n], now_ns)
                .is_err()
            {
                break;
            }
            sent_any = true;
        }
        if sent_any {
            stack.poll(now_ns);
            sink.flush_tx(stack);
        }
    }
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

    let dma = NetDma::new();
    let mut rx_slot_by_head = [0usize; 256];

    let mut rx_vq_opt: Option<VirtQueue> = None;
    let mut tx_vq_opt: Option<VirtQueue> = None;
    let mut isr_va = 0u64;
    let mut mac = [0x52u8, 0x54, 0x00, 0x12, 0x34, 0x56];

    if virtio_present {
        let bar_pages = cfg.bar_size.max(65536).div_ceil(4096);
        let bar_va = heap::reserve_va_range(bar_pages * 4096);
        sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG, bar_va, bar_pages)
            .expect("netd: map VirtIO BAR");

        let common_va = bar_va + cfg.common_off as u64;
        let notify_va = bar_va + cfg.notify_off as u64;
        isr_va = bar_va + cfg.isr_off as u64;
        let dev_cfg_va = bar_va + cfg.device_cfg_off as u64;

        // SAFETY: `bar_va..bar_va + bar_pages * 4096` was just mapped from `SLOT_HW_REG` (VirtIO-Net BAR).
        unsafe {
            // Negotiate `VIRTIO_NET_F_MAC` (bit 5) and `VIRTIO_NET_F_GUEST_CSUM` (bit 1).
            assert!(
                virtio::init_modern_device(common_va, (1 << 5) | (1 << 1)),
                "netd: VirtIO-Net FEATURES_OK failed"
            );
            for (i, b) in mac.iter_mut().enumerate() {
                *b = virtio::mmio_r8(dev_cfg_va, i);
            }
            let msix_vec = if cfg.use_msix != 0 { 0 } else { 0xFFFF };
            let mut rx_vq = VirtQueue::setup(common_va, notify_va, cfg.notify_mult, 0, msix_vec)
                .expect("netd: RX VirtQueue 0 setup failed");
            let tx_vq = VirtQueue::setup(common_va, notify_va, cfg.notify_mult, 1, msix_vec)
                .expect("netd: TX VirtQueue 1 setup failed");
            // TX descriptors are reclaimed in `flush_tx()`; suppress TX completion IRQs to halve
            // hardware interrupts under heavy TCP load.
            tx_vq.set_no_interrupt(true);

            sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1, cfg.target_cpu).expect("netd: irq_bind");
            virtio::set_driver_ok(common_va);
            let rx_post = RX_BUF_COUNT.min(rx_vq.size as usize);
            for slot in 0..rx_post {
                let pa = dma.rx_pa + (slot * PKT_STRIDE) as u64;
                if let Some(head) = rx_vq.submit_chain(&[(pa, PKT_STRIDE as u32, true)]) {
                    rx_slot_by_head[(head as usize) % 256] = slot;
                }
            }
            rx_vq_opt = Some(rx_vq);
            tx_vq_opt = Some(tx_vq);
        }
        uprintln!(
            "[netd] VirtIO-Net + smoltcp 0.14 online on CPU {} (irq={}, MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, DHCPv4+DNS active)",
            cfg.target_cpu,
            cfg.irq_num,
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
    }

    let map_shm_nic = |name: &'static str, shm_cap: CapId, rx_n: CapId, tx_n: CapId| -> ShmNicPort {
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
            name,
            ring,
            rx_notif: rx_n,
            tx_notif: tx_n,
        }
    };

    let shm_nic0 = if nic0_present {
        Some(map_shm_nic(
            "rtl8168-eth0",
            SLOT_NIC0_SHM,
            SLOT_NIC0_RX_NOTIF,
            SLOT_NIC0_TX_NOTIF,
        ))
    } else {
        None
    };
    let shm_nic1 = if nic1_present {
        Some(map_shm_nic(
            "wlan0",
            SLOT_NIC1_SHM,
            SLOT_NIC1_RX_NOTIF,
            SLOT_NIC1_TX_NOTIF,
        ))
    } else {
        None
    };
    let shm_nic2 = if nic2_present {
        Some(map_shm_nic(
            "usb0",
            SLOT_NIC2_SHM,
            SLOT_NIC2_RX_NOTIF,
            SLOT_NIC2_TX_NOTIF,
        ))
    } else {
        None
    };

    if !virtio_present {
        if shm_nic0.is_some() || shm_nic1.is_some() || shm_nic2.is_some() {
            uprintln!(
                "[netd] smoltcp 0.14 online on CPU {} awaiting NIC link-up (eth={}, wifi={}, usb={})",
                cfg.target_cpu,
                shm_nic0.is_some(),
                shm_nic1.is_some(),
                shm_nic2.is_some()
            );
        } else {
            uprintln!("[netd] smoltcp 0.14 loopback networking active (no NIC device)");
        }
    }

    let mut sink = NetTxSink {
        tx_vq: tx_vq_opt,
        dma,
        tx_in_flight: [false; TX_BUF_COUNT],
        tx_slot_by_head: [0; 256],
        shm_nics: [shm_nic0, shm_nic1, shm_nic2],
        active_shm: None,
        active_mac: mac,
        active_since_ns: 0,
        dhcp_failed_mask: 0,
    };

    let mut stack = CorgosNetStack::new_with_dhcp(
        mac,
        DEFAULT_LOCAL_IP,
        DEFAULT_GATEWAY_IP,
        true,
    );
    if virtio_present {
        // Host/hypervisor validates checksums under `VIRTIO_NET_F_GUEST_CSUM`; skip software RX checksum loops.
        stack.set_rx_checksum_offload(true);
    }
    let boot_ns = sys::clock_ns();
    let mut dhcp_logged = false;
    let mut sent_pings: Vec<(u16, u64)> = Vec::new();
    let mut pending_dns: BTreeMap<String, DnsQueryHandle> = BTreeMap::new();
    let mut sntp = SntpClient::new();
    let mut netconsole = NetConsoleStreamer::maybe_new(cfg.netconsole_ip, cfg.netconsole_port, &mut stack);
    if virtio_present {
        // Trigger the initial RFC 2131 `DHCPDISCOVER` frame over VirtIO-Net.
        stack.poll(boot_ns);
        sink.flush_tx(&mut stack);
    } else {
        service_shm_nics(&mut sink, &mut stack, &mut dhcp_logged, boot_ns);
    }

    let mut wait_items = [EventWaitItem::default(); 6];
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
    if let Some(p0) = sink.shm_nics[0].as_ref() {
        wait_items[wait_count] = EventWaitItem {
            cap: p0.rx_notif,
            kind: 0,
            user_data: 3,
            triggered_badge: 0,
        };
        wait_count += 1;
    }
    if let Some(p1) = sink.shm_nics[1].as_ref() {
        wait_items[wait_count] = EventWaitItem {
            cap: p1.rx_notif,
            kind: 0,
            user_data: 4,
            triggered_badge: 0,
        };
        wait_count += 1;
    }
    if let Some(p2) = sink.shm_nics[2].as_ref() {
        wait_items[wait_count] = EventWaitItem {
            cap: p2.rx_notif,
            kind: 0,
            user_data: 5,
            triggered_badge: 0,
        };
        wait_count += 1;
    }
    let nc_wait_idx = if let Some(nc) = netconsole.as_ref() {
        let idx = wait_count;
        wait_items[idx] = EventWaitItem {
            cap: nc.notif_cap,
            kind: 0,
            user_data: 6,
            triggered_badge: 0,
        };
        wait_count += 1;
        Some(idx)
    } else {
        None
    };

    signal_daemon_ready();

    loop {
        let now = sys::clock_ns();
        service_shm_nics(&mut sink, &mut stack, &mut dhcp_logged, now);

        if sink.has_hw_link() {
            if stack.dhcp_configured() && !dhcp_logged {
                dhcp_logged = true;
                let ip = stack.local_ip();
                let gw = stack.gateway_ip();
                let dns = stack.primary_dns();
                uprintln!(
                    "[netd] DHCPv4 lease acquired: IP={}.{}.{}.{} gw={}.{}.{}.{} dns={}.{}.{}.{}",
                    ip[0], ip[1], ip[2], ip[3],
                    gw[0], gw[1], gw[2], gw[3],
                    dns[0], dns[1], dns[2], dns[3],
                );
                sntp.maybe_start_auto(&mut stack, now);
                sink.flush_tx(&mut stack);
                if let Some(nc) = netconsole.as_mut() {
                    nc.flush(&mut stack, &mut sink, now);
                }
            } else if virtio_present
                && !stack.dhcp_configured()
                && now.saturating_sub(boot_ns) >= 1_500_000_000
            {
                stack.ensure_fallback_config();
            } else if stack.dhcp_configured() {
                sntp.maybe_start_auto(&mut stack, now);
                if sntp.step(&mut stack, now) {
                    sink.flush_tx(&mut stack);
                    let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
                }
                if let Some(nc) = netconsole.as_mut() {
                    if nc.arp_ready_ns != 0 && now >= nc.arp_ready_ns {
                        nc.flush(&mut stack, &mut sink, now);
                    }
                }
            }
        }
        let mut delay_opt = stack.poll_delay_ns(now);
        if let Some(0) = delay_opt {
            let changed = stack.poll(now);
            sink.flush_tx(&mut stack);
            if changed {
                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
            }
            delay_opt = stack.poll_delay_ns(now);
        }
        let mut timeout_ns = match delay_opt {
            None => 0,
            Some(d) => d.max(1_000_000),
        };
        if let Some(nc) = netconsole.as_ref() {
            if let Some(nc_to) = nc.pending_timeout_ns(now) {
                if timeout_ns == 0 || nc_to < timeout_ns {
                    timeout_ns = nc_to;
                }
            }
        }
        if (!sent_pings.is_empty() || !pending_dns.is_empty() || sntp.is_active())
            && (timeout_ns == 0 || timeout_ns > 100_000_000)
        {
            timeout_ns = 100_000_000;
        }
        if !stack.dev.tx_queue.is_empty() && (timeout_ns == 0 || timeout_ns > 2_000_000) {
            timeout_ns = 2_000_000;
        }

        // NAPI re-arm barrier: re-enable RX interrupts right before sleeping in `event_wait`,
        // and immediately drain any frame that raced in before interrupts were unmasked.
        if let Some(rx_vq) = rx_vq_opt.as_mut() {
            rx_vq.set_no_interrupt(false);
            if rx_vq.has_used() {
                rx_vq.set_no_interrupt(true);
                drain_rx_ring(rx_vq, &mut sink, &mut rx_slot_by_head, &mut stack, now, true);
                continue;
            }
        }

        for wi in wait_items.iter_mut().take(wait_count) {
            wi.triggered_badge = 0;
        }
        let wait_res = sys::event_wait(&mut wait_items[..wait_count], timeout_ns);
        let after_now = sys::clock_ns();

        if wait_res.is_err() {
            // Event wait timed out: advance `smoltcp` protocol timers and pending ARP/DNS/SNTP state.
            service_shm_nics(&mut sink, &mut stack, &mut dhcp_logged, after_now);
            let changed = stack.poll(after_now);
            let sntp_changed = sntp.step(&mut stack, after_now);
            sink.flush_tx(&mut stack);
            if changed || sntp_changed || !sent_pings.is_empty() || !pending_dns.is_empty() {
                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
            }
            continue;
        }

        if wait_items[0].triggered_badge != 0 {
            if let Some(rx_vq) = rx_vq_opt.as_mut() {
                // NAPI-style suppression while awake and draining RX + handling queued IPCs.
                rx_vq.set_no_interrupt(true);
                if cfg.use_msix == 0 {
                    // SAFETY: `isr_va` lies inside the mapped VirtIO-Net MMIO BAR (`virtio_present`).
                    let _isr = unsafe { virtio::mmio_r8(isr_va, 0) };
                }
                let (got1, rep1) =
                    drain_rx_into_queue(rx_vq, &mut sink, &mut rx_slot_by_head, &mut stack);
                let _ = sys::irq_ack(SLOT_HW_IRQ);
                let (got2, rep2) =
                    drain_rx_into_queue(rx_vq, &mut sink, &mut rx_slot_by_head, &mut stack);
                if rep1 + rep2 > 0 {
                    rx_vq.kick();
                }
                if got1 || got2 {
                    stack.poll(after_now);
                    sink.flush_tx(&mut stack);
                    let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
                }
            }
            if sntp.step(&mut stack, after_now) {
                sink.flush_tx(&mut stack);
                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
            }
        }

        if wait_items[2..wait_count].iter().any(|w| w.triggered_badge != 0) {
            let shm_end = nc_wait_idx.unwrap_or(wait_count);
            if wait_items[2..shm_end].iter().any(|w| w.triggered_badge != 0) {
                service_shm_nics(&mut sink, &mut stack, &mut dhcp_logged, after_now);
                if sntp.step(&mut stack, after_now) {
                    sink.flush_tx(&mut stack);
                    let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
                }
            }
            if nc_wait_idx.is_some_and(|i| wait_items[i].triggered_badge != 0) {
                if let Some(nc) = netconsole.as_mut() {
                    nc.flush(&mut stack, &mut sink, after_now);
                }
            }
        }

        if wait_items[1].triggered_badge != 0 {
            if let Some(rx_vq) = rx_vq_opt.as_ref() {
                rx_vq.set_no_interrupt(true);
            }
            let batch = (wait_items[1].triggered_badge as usize).clamp(1, 32);
            let defer_tx = batch > 1;
            let mut need_batch_poll = false;
            for _ in 0..batch {
                let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) else {
                    break;
                };
                if defer_tx
                    && (msg.tag == PosixOp::SendTo as u64 || msg.tag == PosixOp::RecvFrom as u64)
                {
                    need_batch_poll = true;
                }
                let reply = handle_net_ipc(
                    msg,
                    &mut stack,
                    &mut sent_pings,
                    &mut pending_dns,
                    &mut sntp,
                    &mut sink,
                    scratch_va,
                    after_now,
                    defer_tx,
                );
                let _ = sys::ipc_reply(reply_cap, &reply);
            }
            if need_batch_poll {
                stack.poll(after_now);
            }
            if (defer_tx || need_batch_poll) && !stack.dev.tx_queue.is_empty() {
                sink.flush_tx(&mut stack);
            }
            // Opportunistically drain any RX frames that arrived during the IPC batch.
            if let Some(rx_vq) = rx_vq_opt.as_mut() {
                if rx_vq.has_used() {
                    drain_rx_ring(rx_vq, &mut sink, &mut rx_slot_by_head, &mut stack, after_now, true);
                }
            }
        }
    }
}
