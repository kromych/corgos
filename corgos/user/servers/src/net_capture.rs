//! Live packet capture tap management (`tcpdump`) and network CLI parsers for `netd`.
//!
//! Manages up to `MAX_CAP_SESSIONS` concurrent lock-free shared-memory capture rings
//! (`CapShmRing`) attached by `/bin/tcpdump` processes via `PosixOp::NetCapOpen` /
//! `PosixOp::NetCapClose`.

use alloc::vec::Vec;
use corgos_abi::cap::{CapId, CAP_SELF_ASPACE};
use corgos_abi::posix::{ENOENT, ENOSPC};
use corgos_abi::vm::VmPerms;
use corgos_net::pcap::CaptureFilter;
use corgos_net::stack::parse_ipv4_literal;
use libcorgo::cap_ring::{CapShmRing, CAP_RING_BYTES, CAP_RING_PAGES};
use libcorgo::{heap, sys};

pub const MAX_CAP_SESSIONS: usize = 4;

struct CaptureSession {
    id: u32,
    ring_cap: CapId,
    notif_cap: CapId,
    ring_va: u64,
    ring: CapShmRing,
    filter: CaptureFilter,
    pending_notify: bool,
}

/// Multi-session capture tap owned by `netd` (single branch when inactive).
pub struct CaptureTap {
    sessions: Vec<CaptureSession>,
    next_id: u32,
}

impl Default for CaptureTap {
    fn default() -> Self {
        Self::new()
    }
}

impl CaptureTap {
    pub fn new() -> Self {
        Self {
            sessions: Vec::new(),
            next_id: 1,
        }
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        !self.sessions.is_empty()
    }

    /// Attach a client-allocated `CAP_RING_PAGES` shared-memory ring + Notification cap.
    pub fn open(
        &mut self,
        ring_cap: CapId,
        notif_cap: CapId,
        filter: CaptureFilter,
    ) -> Result<u32, i32> {
        self.reap_inactive();
        if self.sessions.len() >= MAX_CAP_SESSIONS {
            let _ = sys::cap_delete(ring_cap);
            let _ = sys::cap_delete(notif_cap);
            return Err(-ENOSPC);
        }
        let ring_va = heap::reserve_va_range(CAP_RING_BYTES as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            ring_cap,
            ring_va,
            VmPerms::READ | VmPerms::WRITE,
            CAP_RING_PAGES as u64,
        )
        .is_err()
        {
            heap::release_va_range(ring_va, CAP_RING_BYTES as u64);
            let _ = sys::cap_delete(ring_cap);
            let _ = sys::cap_delete(notif_cap);
            return Err(-corgos_abi::posix::EIO);
        }
        // SAFETY: `ring_va` was just mapped RW to `CAP_RING_PAGES` pages of `ring_cap`.
        let ring = unsafe { CapShmRing::from_mapped(ring_va) };
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.sessions.push(CaptureSession {
            id,
            ring_cap,
            notif_cap,
            ring_va,
            ring,
            filter,
            pending_notify: false,
        });
        Ok(id)
    }

    /// Detach capture session `id`, unmapping its ring and returning `(captured, matched, dropped)`.
    pub fn close(&mut self, id: u32) -> Result<(u64, u64, u64), i32> {
        let Some(pos) = self.sessions.iter().position(|s| s.id == id) else {
            return Err(-ENOENT);
        };
        let sess = self.sessions.swap_remove(pos);
        let stats = sess.ring.stats();
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, sess.ring_va, CAP_RING_PAGES as u64);
        heap::release_va_range(sess.ring_va, CAP_RING_BYTES as u64);
        let _ = sys::cap_delete(sess.ring_cap);
        let _ = sys::cap_delete(sess.notif_cap);
        Ok(stats)
    }

    /// Reap any capture session whose consumer process exited (`active == 0`).
    pub fn reap_inactive(&mut self) {
        let mut i = 0;
        while i < self.sessions.len() {
            if !self.sessions[i].ring.is_valid_and_active() {
                let sess = self.sessions.swap_remove(i);
                let _ = sys::vm_unmap(CAP_SELF_ASPACE, sess.ring_va, CAP_RING_PAGES as u64);
                heap::release_va_range(sess.ring_va, CAP_RING_BYTES as u64);
                let _ = sys::cap_delete(sess.ring_cap);
                let _ = sys::cap_delete(sess.notif_cap);
            } else {
                i += 1;
            }
        }
    }

    /// Tap one frame across all matching active capture sessions (zero allocation).
    #[inline]
    pub fn tap(&mut self, ts_ns: u64, nic_idx: u8, dir: u8, frame: &[u8]) {
        if self.sessions.is_empty() {
            return;
        }
        for s in &mut self.sessions {
            if s.filter.matches(nic_idx, dir, frame)
                && s.ring
                    .push_packet(ts_ns, nic_idx, dir, frame, s.filter.snaplen as usize)
            {
                s.pending_notify = true;
            }
        }
    }

    /// Signal kernel Notifications once per batch for sessions that received new packets.
    #[inline]
    pub fn flush_notifications(&mut self) {
        if self.sessions.is_empty() {
            return;
        }
        for s in &mut self.sessions {
            if s.pending_notify {
                s.pending_notify = false;
                let _ = sys::notify_signal(s.notif_cap, 1);
            }
        }
    }
}

/// Parse `"10.0.1.1/24"` into `([10, 0, 1, 1], 24)`.
pub fn parse_ipv4_cidr(s: &str) -> Option<([u8; 4], u8)> {
    let (ip_str, plen_str) = s.split_once('/')?;
    let ip = parse_ipv4_literal(ip_str)?.to_be_bytes();
    let plen: u8 = plen_str.parse().ok()?;
    if plen == 0 || plen > 32 {
        return None;
    }
    Some((ip, plen))
}

/// Parse `"52:54:00:12:34:56"` into `[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]`.
pub fn parse_mac_addr(s: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut idx = 0usize;
    for part in s.split(':') {
        if idx >= 6 || part.len() != 2 {
            return None;
        }
        mac[idx] = u8::from_str_radix(part, 16).ok()?;
        idx += 1;
    }
    if idx == 6 {
        Some(mac)
    } else {
        None
    }
}
