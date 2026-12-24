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
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::{CapId, CapKind, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{PosixOp, EAGAIN, ENOENT, ENOSYS};
use corgos_abi::vm::VmPerms;
use corgos_net::stack::{
    parse_ipv4_literal, CorgosNetStack, DnsQueryHandle, DEFAULT_GATEWAY_IP, DEFAULT_LOCAL_IP,
};
use corgos_servers::nic_ring::{NicShmRing, NIC_RING_PAGES, NIC_SLOT_STRIDE};
use corgos_servers::sntp_client::SntpClient;
use corgos_servers::{
    read_boot_config, SLOT_HW_IRQ, SLOT_HW_REG, SLOT_NIC0_RX_NOTIF, SLOT_NIC0_SHM,
    SLOT_NIC0_TX_NOTIF, SLOT_NIC1_RX_NOTIF, SLOT_NIC1_SHM, SLOT_NIC1_TX_NOTIF, SLOT_SVC_EP,
    SLOT_WAKE_NOTIF,
};
use libcorgo::virtio::{self, VirtQueue};
use libcorgo::{heap, sys, uprintln};

const VIRTIO_NET_HDR_LEN: usize = 12; // VirtIO 1.0 modern virtio_net_hdr_v1
const RX_BUF_COUNT: usize = 128;
const TX_BUF_COUNT: usize = 64;
const PKT_STRIDE: usize = 2048;
const NET_SHM_MAX: usize = 65536;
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
    shm_nics: [Option<ShmNicPort>; 2],
    active_shm: Option<usize>,
}

impl NetTxSink {
    fn has_hw_link(&self) -> bool {
        self.tx_vq.is_some() || self.active_shm.is_some()
    }

    fn flush_tx(&mut self, stack: &mut CorgosNetStack) {
        if let Some(vq) = self.tx_vq.as_mut() {
            while let Some((head, _)) = vq.pop_used() {
                vq.free_chain(head);
            }
            while let Some(frame) = stack.pop_tx_frame() {
                while let Some((head, _)) = vq.pop_used() {
                    vq.free_chain(head);
                }
                let len = frame.len().min(PKT_STRIDE - VIRTIO_NET_HDR_LEN);
                let slot = self.dma.tx_next % TX_BUF_COUNT;
                self.dma.tx_next = self.dma.tx_next.wrapping_add(1);
                let va = (self.dma.tx_va + (slot * PKT_STRIDE) as u64) as *mut u8;
                let pa = self.dma.tx_pa + (slot * PKT_STRIDE) as u64;
                // SAFETY: `slot < TX_BUF_COUNT` lies within `self.dma.tx_va`, and `VIRTIO_NET_HDR_LEN + len <= PKT_STRIDE`.
                unsafe {
                    core::ptr::write_bytes(va, 0, VIRTIO_NET_HDR_LEN);
                    core::ptr::copy_nonoverlapping(frame.as_ptr(), va.add(VIRTIO_NET_HDR_LEN), len);
                }
                let total = (VIRTIO_NET_HDR_LEN + len) as u32;
                let _ = vq.submit_chain(&[(pa, total, false)]);
            }
            return;
        }
        if let Some(idx) = self.active_shm {
            if let Some(port) = self.shm_nics[idx].as_ref() {
                let mut pushed = false;
                while let Some(frame) = stack.pop_tx_frame() {
                    if port.ring.push_tx(&frame) {
                        pushed = true;
                    }
                }
                if pushed {
                    let _ = sys::notify_signal(port.tx_notif, 1);
                }
                return;
            }
        }
        while stack.pop_tx_frame().is_some() {}
    }
}

fn drain_rx_ring(
    rx_vq: &mut VirtQueue,
    sink: &mut NetTxSink,
    rx_slot_by_head: &mut [usize; 256],
    stack: &mut CorgosNetStack,
) {
    let mut got_any = false;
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
            stack.ingest_rx_frame(frame.to_vec());
            got_any = true;
        }

        let pa = sink.dma.rx_pa + (slot * PKT_STRIDE) as u64;
        if let Some(new_head) = rx_vq.submit_chain(&[(pa, PKT_STRIDE as u32, true)]) {
            rx_slot_by_head[(new_head as usize) % 256] = slot;
        }
    }

    if got_any {
        let now = sys::clock_ns();
        stack.poll(now);
        sink.flush_tx(stack);
        let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
    }
}

/// Inspect demand-loaded SHM NICs (`rtl8168d` / `iwlwifid`), promote the first link-up NIC
/// as the active `smoltcp` interface with its real hardware MAC, and ingest received frames.
fn service_shm_nics(
    sink: &mut NetTxSink,
    stack: &mut CorgosNetStack,
    dhcp_logged: &mut bool,
    now: u64,
) {
    if sink.tx_vq.is_some() {
        return;
    }
    // Check if currently active SHM NIC went link-down.
    if let Some(cur) = sink.active_shm {
        let still_up = sink.shm_nics[cur]
            .as_ref()
            .is_some_and(|p| p.ring.is_link_up());
        if !still_up {
            if let Some(p) = sink.shm_nics[cur].as_ref() {
                uprintln!("[netd] Demand-loaded NIC {} link down", p.name);
            }
            sink.active_shm = None;
            *dhcp_logged = false;
        }
    }
    // Promote any link-up NIC with a valid MAC when no SHM NIC is active.
    if sink.active_shm.is_none() {
        for idx in 0..2 {
            if let Some(port) = sink.shm_nics[idx].as_ref() {
                if port.ring.is_link_up() {
                    if let Some(mac) = port.ring.read_mac() {
                        uprintln!(
                            "[netd] Activating demand-loaded {} (MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, DHCPv4+DNS active)",
                            port.name,
                            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                        );
                        *stack = CorgosNetStack::new_with_dhcp(
                            mac,
                            DEFAULT_LOCAL_IP,
                            DEFAULT_GATEWAY_IP,
                            true,
                        );
                        sink.active_shm = Some(idx);
                        *dhcp_logged = false;
                        stack.poll(now);
                        sink.flush_tx(stack);
                        break;
                    }
                }
            }
        }
    }
    // Drain RX frames from the active SHM NIC into `smoltcp`.
    if let Some(idx) = sink.active_shm {
        let mut buf = [0u8; NIC_SLOT_STRIDE];
        let mut got_any = false;
        if let Some(port) = sink.shm_nics[idx].as_ref() {
            while let Some(n) = port.ring.pop_rx(&mut buf) {
                if n >= 14 {
                    stack.ingest_rx_frame(buf[..n].to_vec());
                    got_any = true;
                }
            }
        }
        if got_any {
            stack.poll(now);
            sink.flush_tx(stack);
            let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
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
    io_buf: &mut [u8],
) -> IpcMsg {
    let hw_present = sink.has_hw_link();
    let now = sys::clock_ns();
    let mut reply = IpcMsg::default();
    match msg.tag {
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
            let len = (msg.words[1] as usize).min(NET_SHM_MAX).min(io_buf.len());
            let dst_ip = msg.words[2] as u32;
            let dst_port = msg.words[3] as u16;
            let pages = len.div_ceil(4096).clamp(1, NET_SHM_PAGES) as u64;
            if msg.cap_count > 0 && len > 0 {
                let shm = msg.caps[0];
                if sys::vm_map(CAP_SELF_ASPACE, shm, scratch_va, VmPerms::READ, pages).is_ok() {
                    // SAFETY: `scratch_va` maps `shm` readable for `pages * 4096 >= len` bytes.
                    unsafe {
                        core::ptr::copy_nonoverlapping(scratch_va as *const u8, io_buf.as_mut_ptr(), len);
                    }
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                }
                let _ = sys::cap_delete(shm);
            }
            reply.words[0] = match stack.send_data(sid, dst_ip, dst_port, &io_buf[..len], now) {
                Ok((sent, woke)) => {
                    sink.flush_tx(stack);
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
            let max_len = (msg.words[1] as usize).min(NET_SHM_MAX).min(io_buf.len());
            let shm_cap = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
            match stack.try_recv_into(sid, &mut io_buf[..max_len], now) {
                Ok(Some((got_len, sip, sport))) => {
                    // Flush any TCP ACK or window-update frames emitted by `try_recv_into`.
                    sink.flush_tx(stack);
                    if shm_cap != 0 {
                        let copy_len = got_len.min(max_len);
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
                                // SAFETY: `scratch_va` maps `shm_cap` RW for `pages * 4096 >= copy_len` bytes.
                                unsafe {
                                    core::ptr::copy_nonoverlapping(
                                        io_buf.as_ptr(),
                                        scratch_va as *mut u8,
                                        copy_len,
                                    );
                                }
                                let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                            }
                        }
                        let _ = sys::cap_delete(shm_cap);
                    }
                    reply.words[0] = got_len.min(max_len) as u64;
                    reply.words[1] = sip as u64;
                    reply.words[2] = sport as u64;
                }
                Ok(None) => {
                    if shm_cap != 0 {
                        let _ = sys::cap_delete(shm_cap);
                    }
                    reply.words[0] = (-EAGAIN as i64) as u64;
                }
                Err(e) => {
                    if shm_cap != 0 {
                        let _ = sys::cap_delete(shm_cap);
                    }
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
        _ => reply.words[0] = (-ENOSYS as i64) as u64,
    }
    reply
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);

    let irq_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("netd notif");
    let scratch_va = heap::reserve_va_range(NET_SHM_MAX as u64);
    let mut io_buf = vec![0u8; NET_SHM_MAX];
    let virtio_present = (cfg.hw_present & 1) != 0;
    let nic0_present = (cfg.hw_present & 2) != 0;
    let nic1_present = (cfg.hw_present & 4) != 0;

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
            assert!(
                virtio::init_modern_device(common_va, 1 << 5),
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

            sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1, cfg.target_cpu).expect("netd: irq_bind");
            virtio::set_driver_ok(common_va);
            for slot in 0..RX_BUF_COUNT {
                let pa = dma.rx_pa + (slot * PKT_STRIDE) as u64;
                if let Some(head) = rx_vq.submit_chain(&[(pa, PKT_STRIDE as u32, true)]) {
                    rx_slot_by_head[(head as usize) % 256] = slot;
                }
            }
            rx_vq_opt = Some(rx_vq);
            tx_vq_opt = Some(tx_vq);
        }
        uprintln!(
            "[netd] Event-driven VirtIO-Net + smoltcp 0.14 online on CPU {} (irq={}, MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, DHCPv4+DNS active)",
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
            "iwlwifi-wlan0",
            SLOT_NIC1_SHM,
            SLOT_NIC1_RX_NOTIF,
            SLOT_NIC1_TX_NOTIF,
        ))
    } else {
        None
    };

    if !virtio_present {
        if shm_nic0.is_some() || shm_nic1.is_some() {
            uprintln!(
                "[netd] smoltcp 0.14 online on CPU {} awaiting link-up from demand-loaded NIC drivers (eth={}, wifi={})",
                cfg.target_cpu,
                shm_nic0.is_some(),
                shm_nic1.is_some()
            );
        } else {
            uprintln!("[netd] smoltcp 0.14 loopback networking active (no NIC device)");
        }
    }

    let mut sink = NetTxSink {
        tx_vq: tx_vq_opt,
        dma,
        shm_nics: [shm_nic0, shm_nic1],
        active_shm: None,
    };

    let mut stack = CorgosNetStack::new_with_dhcp(
        mac,
        DEFAULT_LOCAL_IP,
        DEFAULT_GATEWAY_IP,
        virtio_present,
    );
    let boot_ns = sys::clock_ns();
    let mut dhcp_logged = false;
    let mut sent_pings: Vec<(u16, u64)> = Vec::new();
    let mut pending_dns: BTreeMap<String, DnsQueryHandle> = BTreeMap::new();
    let mut sntp = SntpClient::new();
    if virtio_present {
        // Trigger the initial RFC 2131 `DHCPDISCOVER` frame over VirtIO-Net.
        stack.poll(boot_ns);
        sink.flush_tx(&mut stack);
    } else {
        service_shm_nics(&mut sink, &mut stack, &mut dhcp_logged, boot_ns);
    }

    let mut wait_items = [EventWaitItem::default(); 4];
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
            }
        }
        if let Some(0) = stack.poll_delay_ns(now) {
            let changed = stack.poll(now);
            sink.flush_tx(&mut stack);
            if changed {
                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
            }
        }
        let mut timeout_ns = match stack.poll_delay_ns(sys::clock_ns()) {
            None => 0,
            Some(d) => d.max(1_000_000),
        };
        if (!sent_pings.is_empty() || !pending_dns.is_empty() || sntp.is_active())
            && (timeout_ns == 0 || timeout_ns > 100_000_000)
        {
            timeout_ns = 100_000_000;
        }
        for wi in wait_items.iter_mut().take(wait_count) {
            wi.triggered_badge = 0;
        }
        let wait_res = sys::event_wait(&mut wait_items[..wait_count], timeout_ns);

        if wait_res.is_err() {
            // Event wait timed out: advance `smoltcp` protocol timers and pending ARP/DNS/SNTP state.
            let now2 = sys::clock_ns();
            service_shm_nics(&mut sink, &mut stack, &mut dhcp_logged, now2);
            let changed = stack.poll(now2);
            let sntp_changed = sntp.step(&mut stack, now2);
            sink.flush_tx(&mut stack);
            if changed || sntp_changed || !sent_pings.is_empty() || !pending_dns.is_empty() {
                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
            }
            continue;
        }

        if wait_items[0].triggered_badge != 0 {
            if let Some(rx_vq) = rx_vq_opt.as_mut() {
                // SAFETY: `isr_va` lies inside the mapped VirtIO-Net MMIO BAR (`virtio_present`).
                let _isr = unsafe { virtio::mmio_r8(isr_va, 0) };
                drain_rx_ring(rx_vq, &mut sink, &mut rx_slot_by_head, &mut stack);
                let _ = sys::irq_ack(SLOT_HW_IRQ);
                drain_rx_ring(rx_vq, &mut sink, &mut rx_slot_by_head, &mut stack);
            }
            if sntp.step(&mut stack, sys::clock_ns()) {
                sink.flush_tx(&mut stack);
                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
            }
        }

        if wait_items[2..wait_count].iter().any(|w| w.triggered_badge != 0) {
            let now2 = sys::clock_ns();
            service_shm_nics(&mut sink, &mut stack, &mut dhcp_logged, now2);
            if sntp.step(&mut stack, now2) {
                sink.flush_tx(&mut stack);
                let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 2);
            }
        }

        if wait_items[1].triggered_badge != 0 {
            if let Ok((msg, reply_cap)) = sys::ipc_recv(SLOT_SVC_EP) {
                let reply = handle_net_ipc(
                    msg,
                    &mut stack,
                    &mut sent_pings,
                    &mut pending_dns,
                    &mut sntp,
                    &mut sink,
                    scratch_va,
                    &mut io_buf,
                );
                let _ = sys::ipc_reply(reply_cap, &reply);
            }
        }
    }
}
