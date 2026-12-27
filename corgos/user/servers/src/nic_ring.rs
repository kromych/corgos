//! Lock-free shared-memory Ethernet frame ring between NIC driver servers
//! (`rtl8168d`, `iwlwifid`, `ath10kd`, `xhcid`) and `netd` (`smoltcp`).
//!
//! Layout over 257 contiguous 4 KiB pages (1,028 KiB):
//! - Page 0 (`+0x0000`, 4 KiB): `NicRingHeader` (atomic MAC, link status, RX/TX indices, slot lengths)
//! - Pages 1..=128 (`+0x1000`, 512 KiB): 256 RX Ethernet frame slots (`2048` B each, driver -> `netd`)
//! - Pages 129..=256 (`+0x81000`, 512 KiB): 256 TX Ethernet frame slots (`2048` B each, `netd` -> driver)

use core::sync::atomic::{AtomicU32, Ordering};

pub const NIC_RING_PAGES: usize = 257;
pub const NIC_RING_BYTES: usize = NIC_RING_PAGES * 4096;
pub const NIC_RING_MAGIC: u32 = 0x4E49_4352; // "NICR"
pub const NIC_RING_SLOTS: usize = 256;
pub const NIC_SLOT_STRIDE: usize = 2048;
pub const NIC_RX_DATA_OFF: usize = 4096;
pub const NIC_TX_DATA_OFF: usize = 129 * 4096;

#[repr(C)]
pub struct NicRingHeader {
    pub magic: AtomicU32,
    pub link_up: AtomicU32,
    pub mac_ready: AtomicU32,
    pub mac_lo: AtomicU32, // bytes 0..4 LE
    pub mac_hi: AtomicU32, // bytes 4..6 LE in low 16 bits
    pub rx_head: AtomicU32,
    pub rx_tail: AtomicU32,
    pub tx_head: AtomicU32,
    pub tx_tail: AtomicU32,
    pub tx_blocked: AtomicU32,
    pub rx_len: [AtomicU32; NIC_RING_SLOTS],
    pub tx_len: [AtomicU32; NIC_RING_SLOTS],
    // Optional reconnect handshake in the unused end of the header page.
    // Legacy drivers keep this zero and all previous fields retain offsets.
    disconnect_pending: AtomicU32,
}
const _: () = assert!(core::mem::size_of::<NicRingHeader>() <= NIC_RX_DATA_OFF);

/// Safe handle over a mapped 257-page (`NIC_RING_BYTES`) shared-memory NIC ring.
#[derive(Clone, Copy)]
pub struct NicShmRing {
    base_va: u64,
}

impl NicShmRing {
    /// Wrap an already-mapped 257-page shared memory region at `base_va`.
    ///
    /// # Safety
    /// `base_va` must be 4 KiB-aligned and point to `NIC_RING_BYTES` (1,028 KiB) of valid,
    /// readable and writable shared RAM mapped for the lifetime of this process.
    pub unsafe fn from_mapped(base_va: u64) -> Self {
        Self { base_va }
    }

    #[inline]
    fn hdr(&self) -> &NicRingHeader {
        // SAFETY: `NicShmRing::from_mapped` guarantees page 0 at `base_va` is valid RW shared RAM
        // aligned to 4 KiB (`size_of::<NicRingHeader>() < 4096`).
        unsafe { &*(self.base_va as *const NicRingHeader) }
    }

    /// Initialize ring header fields (called once by `init` or the NIC driver before enabling).
    pub fn init_header(&self) {
        let h = self.hdr();
        h.disconnect_pending.store(0, Ordering::Relaxed);
        h.link_up.store(0, Ordering::Release);
        h.mac_ready.store(0, Ordering::Release);
        h.rx_head.store(0, Ordering::Release);
        h.rx_tail.store(0, Ordering::Release);
        h.tx_head.store(0, Ordering::Release);
        h.tx_tail.store(0, Ordering::Release);
        h.tx_blocked.store(0, Ordering::Release);
        for s in &h.rx_len {
            s.store(0, Ordering::Relaxed);
        }
        for s in &h.tx_len {
            s.store(0, Ordering::Relaxed);
        }
        h.magic.store(NIC_RING_MAGIC, Ordering::Release);
    }

    /// Publish hardware MAC address from the NIC driver.
    pub fn publish_mac(&self, mac: [u8; 6]) {
        let h = self.hdr();
        let lo = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        let hi = u32::from_le_bytes([mac[4], mac[5], 0, 0]);
        h.mac_lo.store(lo, Ordering::Release);
        h.mac_hi.store(hi, Ordering::Release);
        h.mac_ready.store(1, Ordering::Release);
    }

    /// Read published MAC address if ready.
    pub fn read_mac(&self) -> Option<[u8; 6]> {
        let h = self.hdr();
        if h.magic.load(Ordering::Acquire) != NIC_RING_MAGIC
            || h.mac_ready.load(Ordering::Acquire) == 0
        {
            return None;
        }
        let lo = h.mac_lo.load(Ordering::Acquire).to_le_bytes();
        let hi = h.mac_hi.load(Ordering::Acquire).to_le_bytes();
        Some([lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]])
    }

    pub fn set_link_up(&self, up: bool) {
        self.hdr()
            .link_up
            .store(if up { 1 } else { 0 }, Ordering::Release);
    }

    pub fn is_link_up(&self) -> bool {
        let h = self.hdr();
        h.magic.load(Ordering::Acquire) == NIC_RING_MAGIC && h.link_up.load(Ordering::Acquire) != 0
    }

    /// Driver has stopped producing RX and consuming TX. Keep link down
    /// until netd observes the transition and finishes its last TX write.
    pub fn begin_disconnect(&self) {
        self.set_link_up(false);
        self.hdr().disconnect_pending.store(1, Ordering::Release);
    }

    /// netd only, after deactivating the link. Discard any remaining RX
    /// from that connection without ever writing the driver's head index.
    pub fn acknowledge_disconnect(&self) {
        let h = self.hdr();
        if h.disconnect_pending.load(Ordering::Acquire) == 1 {
            h.rx_tail.store(h.rx_head.load(Ordering::Acquire), Ordering::Release);
            h.disconnect_pending.store(0, Ordering::Release);
        }
    }

    /// Driver only, before reconnecting. Fail closed if netd has not
    /// acknowledged, including when paired with a legacy consumer.
    pub fn finish_disconnect(&self) -> bool {
        let h = self.hdr();
        if h.disconnect_pending.load(Ordering::Acquire) != 0 || self.is_link_up() {
            return false;
        }
        h.tx_tail.store(h.tx_head.load(Ordering::Acquire), Ordering::Release);
        h.tx_blocked.store(0, Ordering::Release);
        true
    }

    /// netd takes a bounded snapshot before each turn so a producer
    /// replenishing a hot ring cannot monopolize the networking thread.
    pub fn rx_batch_len(&self) -> usize {
        let h = self.hdr();
        let head = h.rx_head.load(Ordering::Acquire);
        let tail = h.rx_tail.load(Ordering::Relaxed);
        (head.wrapping_sub(tail) as usize).min(64)
    }

    /// Driver producer: enqueue one received Ethernet frame for `netd`.
    pub fn push_rx(&self, frame: &[u8]) -> bool {
        if frame.is_empty() || frame.len() > NIC_SLOT_STRIDE {
            return false;
        }
        let h = self.hdr();
        let head = h.rx_head.load(Ordering::Relaxed);
        let tail = h.rx_tail.load(Ordering::Acquire);
        if head.wrapping_sub(tail) as usize >= NIC_RING_SLOTS {
            return false;
        }
        let slot = (head as usize) % NIC_RING_SLOTS;
        let dst = (self.base_va as usize + NIC_RX_DATA_OFF + slot * NIC_SLOT_STRIDE) as *mut u8;
        // SAFETY: `slot < NIC_RING_SLOTS` is exclusively owned by producer (`head - tail < SLOTS`),
        // and `NIC_RX_DATA_OFF + (slot + 1) * NIC_SLOT_STRIDE <= NIC_TX_DATA_OFF`.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), dst, frame.len());
        }
        h.rx_len[slot].store(frame.len() as u32, Ordering::Release);
        h.rx_head.store(head.wrapping_add(1), Ordering::Release);
        true
    }

    /// `netd` consumer: inspect one received Ethernet frame in-place without an intermediate copy.
    pub fn pop_rx_with<F: FnOnce(&[u8])>(&self, f: F) -> Option<usize> {
        let h = self.hdr();
        let tail = h.rx_tail.load(Ordering::Relaxed);
        let head = h.rx_head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let slot = (tail as usize) % NIC_RING_SLOTS;
        let len = (h.rx_len[slot].load(Ordering::Acquire) as usize).min(NIC_SLOT_STRIDE);
        let src = (self.base_va as usize + NIC_RX_DATA_OFF + slot * NIC_SLOT_STRIDE) as *const u8;
        // SAFETY: `slot < NIC_RING_SLOTS` was published by producer prior to `rx_head` release and
        // remains exclusively readable until `rx_tail` advances below.
        let slice = unsafe { core::slice::from_raw_parts(src, len) };
        f(slice);
        h.rx_tail.store(tail.wrapping_add(1), Ordering::Release);
        Some(len)
    }

    /// `netd` consumer: pop one received Ethernet frame into `dst`, returning byte length.
    pub fn pop_rx(&self, dst: &mut [u8]) -> Option<usize> {
        let h = self.hdr();
        let tail = h.rx_tail.load(Ordering::Relaxed);
        let head = h.rx_head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let slot = (tail as usize) % NIC_RING_SLOTS;
        let len = (h.rx_len[slot].load(Ordering::Acquire) as usize).min(NIC_SLOT_STRIDE);
        let copy_len = len.min(dst.len());
        let src = (self.base_va as usize + NIC_RX_DATA_OFF + slot * NIC_SLOT_STRIDE) as *const u8;
        // SAFETY: `slot < NIC_RING_SLOTS` was published by producer prior to `rx_head` release.
        unsafe {
            core::ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), copy_len);
        }
        h.rx_tail.store(tail.wrapping_add(1), Ordering::Release);
        Some(copy_len)
    }

    /// `netd` producer: enqueue one outgoing Ethernet frame for the NIC driver.
    pub fn push_tx(&self, frame: &[u8]) -> bool {
        if frame.is_empty() || frame.len() > NIC_SLOT_STRIDE {
            return false;
        }
        let h = self.hdr();
        let head = h.tx_head.load(Ordering::Relaxed);
        let tail = h.tx_tail.load(Ordering::Acquire);
        if head.wrapping_sub(tail) as usize >= NIC_RING_SLOTS {
            return false;
        }
        let slot = (head as usize) % NIC_RING_SLOTS;
        let dst = (self.base_va as usize + NIC_TX_DATA_OFF + slot * NIC_SLOT_STRIDE) as *mut u8;
        // SAFETY: `slot < NIC_RING_SLOTS` is exclusively owned by producer (`head - tail < SLOTS`),
        // and `NIC_TX_DATA_OFF + (slot + 1) * NIC_SLOT_STRIDE <= NIC_RING_BYTES`.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), dst, frame.len());
        }
        h.tx_len[slot].store(frame.len() as u32, Ordering::Release);
        h.tx_head.store(head.wrapping_add(1), Ordering::Release);
        true
    }

    /// Mark whether `netd` has queued TX frames waiting for free slots in this ring.
    pub fn set_tx_blocked(&self, blocked: bool) {
        self.hdr()
            .tx_blocked
            .store(if blocked { 1 } else { 0 }, Ordering::Release);
    }

    /// Atomically clear and return `true` if `netd` requested a wakeup once TX slots free up.
    pub fn take_tx_blocked(&self) -> bool {
        self.hdr().tx_blocked.swap(0, Ordering::AcqRel) != 0
    }

    /// Return number of TX frames currently queued in the shared ring (`0..=NIC_RING_SLOTS`).
    pub fn tx_used(&self) -> usize {
        let h = self.hdr();
        let head = h.tx_head.load(Ordering::Acquire);
        let tail = h.tx_tail.load(Ordering::Acquire);
        (head.wrapping_sub(tail) as usize).min(NIC_RING_SLOTS)
    }

    /// Return the byte length of the next queued TX frame without consuming it.
    pub fn peek_tx_len(&self) -> Option<usize> {
        let h = self.hdr();
        let tail = h.tx_tail.load(Ordering::Relaxed);
        let head = h.tx_head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let slot = (tail as usize) % NIC_RING_SLOTS;
        Some((h.tx_len[slot].load(Ordering::Acquire) as usize).min(NIC_SLOT_STRIDE))
    }

    /// Driver consumer: inspect and consume one outgoing Ethernet frame in-place without
    /// copying into an intermediate buffer.
    pub fn pop_tx_with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        let h = self.hdr();
        let tail = h.tx_tail.load(Ordering::Relaxed);
        let head = h.tx_head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let slot = (tail as usize) % NIC_RING_SLOTS;
        let len = (h.tx_len[slot].load(Ordering::Acquire) as usize).min(NIC_SLOT_STRIDE);
        let src = (self.base_va as usize + NIC_TX_DATA_OFF + slot * NIC_SLOT_STRIDE) as *const u8;
        // SAFETY: `slot < NIC_RING_SLOTS` was published by `netd` prior to `tx_head` release and
        // stays immutable until `tx_tail` advances after `f` returns.
        let slice = unsafe { core::slice::from_raw_parts(src, len) };
        let res = f(slice);
        h.tx_tail.store(tail.wrapping_add(1), Ordering::Release);
        Some(res)
    }

    /// Driver consumer: pop one outgoing Ethernet frame into `dst`, returning byte length.
    pub fn pop_tx(&self, dst: &mut [u8]) -> Option<usize> {
        self.pop_tx_with(|src| {
            let copy_len = src.len().min(dst.len());
            dst[..copy_len].copy_from_slice(&src[..copy_len]);
            copy_len
        })
    }
}
