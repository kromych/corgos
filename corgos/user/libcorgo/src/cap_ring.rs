//! Lock-free shared-memory packet capture ring (`netd` producer -> `/bin/tcpdump` consumer).
//!
//! Occupies 257 contiguous 4 KiB pages (`CAP_RING_PAGES`):
//! - Page 0: `CapRingHeader` with atomic monotonic byte offsets (`head`, `tail`) and
//!   packet counters (`captured`, `matched`, `dropped`).
//! - Pages 1..257: 1 MiB (`CAP_DATA_BYTES`, power-of-two) circular byte buffer storing
//!   8-byte-aligned `[CapRecHdr (16 B) | payload (cap_len B)]` records.
//!
//! Non-blocking producer semantics: if the ring cannot fit an incoming packet, `netd`
//! increments `dropped` and returns immediately without stalling packet forwarding.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const CAP_RING_PAGES: usize = 257;
pub const CAP_DATA_OFF: usize = 4096;
pub const CAP_DATA_BYTES: usize = 1024 * 1024;
pub const CAP_DATA_MASK: usize = CAP_DATA_BYTES - 1;
pub const CAP_RING_BYTES: usize = CAP_RING_PAGES * 4096;
pub const CAP_RING_MAGIC: u32 = 0x4341_5052; // "CAPR"
pub const CAP_REC_HDR_LEN: usize = 16;

#[repr(C, align(64))]
pub struct CapRingHeader {
    pub magic: AtomicU32,
    pub active: AtomicU32,
    pub head: AtomicU64,
    pub tail: AtomicU64,
    pub captured: AtomicU64,
    pub matched: AtomicU64,
    pub dropped: AtomicU64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CapRecHdr {
    pub ts_ns: u64,
    pub orig_len: u16,
    pub cap_len: u16,
    pub nic_idx: u8,
    pub dir: u8,
    pub flags: u16,
}

/// Safe handle over a mapped 257-page (`CAP_RING_BYTES`) capture shared-memory ring.
#[derive(Clone, Copy)]
pub struct CapShmRing {
    base_va: u64,
}

impl CapShmRing {
    /// Wrap a mapped `CAP_RING_BYTES` shared-memory region.
    ///
    /// # Safety
    /// `base_va` must be 4 KiB-aligned and point to `CAP_RING_BYTES` valid RW memory
    /// that stays mapped for the lifetime of this handle.
    pub unsafe fn from_mapped(base_va: u64) -> Self {
        Self { base_va }
    }

    #[inline]
    fn hdr(&self) -> &CapRingHeader {
        // SAFETY: `self.base_va` is 4 KiB-aligned and page 0 exclusively holds `CapRingHeader`.
        unsafe { &*(self.base_va as *const CapRingHeader) }
    }

    /// Initialize header fields (called by `/bin/tcpdump` before sending `NetCapOpen`).
    pub fn init(&self) {
        let h = self.hdr();
        h.head.store(0, Ordering::Relaxed);
        h.tail.store(0, Ordering::Relaxed);
        h.captured.store(0, Ordering::Relaxed);
        h.matched.store(0, Ordering::Relaxed);
        h.dropped.store(0, Ordering::Relaxed);
        h.active.store(1, Ordering::Relaxed);
        h.magic.store(CAP_RING_MAGIC, Ordering::Release);
    }

    pub fn is_valid_and_active(&self) -> bool {
        let h = self.hdr();
        h.magic.load(Ordering::Acquire) == CAP_RING_MAGIC && h.active.load(Ordering::Acquire) != 0
    }

    pub fn deactivate(&self) {
        self.hdr().active.store(0, Ordering::Release);
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        let h = self.hdr();
        (
            h.captured.load(Ordering::Acquire),
            h.matched.load(Ordering::Acquire),
            h.dropped.load(Ordering::Acquire),
        )
    }

    #[inline]
    fn write_ring_bytes(&self, ring_off: usize, src: &[u8]) {
        let pos = ring_off & CAP_DATA_MASK;
        let first = (CAP_DATA_BYTES - pos).min(src.len());
        let data_base = (self.base_va as usize + CAP_DATA_OFF) as *mut u8;
        // SAFETY: Producer owns `[head..head + rec_bytes)` inside `[CAP_DATA_OFF..CAP_RING_BYTES)`;
        // `pos + first <= CAP_DATA_BYTES` and `src.len() - first <= CAP_DATA_BYTES`.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), data_base.add(pos), first);
            if first < src.len() {
                core::ptr::copy_nonoverlapping(src.as_ptr().add(first), data_base, src.len() - first);
            }
        }
    }

    #[inline]
    fn read_ring_bytes(&self, ring_off: usize, dst: &mut [u8]) {
        let pos = ring_off & CAP_DATA_MASK;
        let first = (CAP_DATA_BYTES - pos).min(dst.len());
        let data_base = (self.base_va as usize + CAP_DATA_OFF) as *const u8;
        // SAFETY: Consumer owns `[tail..head)` inside `[CAP_DATA_OFF..CAP_RING_BYTES)`;
        // `pos + first <= CAP_DATA_BYTES` and `dst.len() - first <= CAP_DATA_BYTES`.
        unsafe {
            core::ptr::copy_nonoverlapping(data_base.add(pos), dst.as_mut_ptr(), first);
            if first < dst.len() {
                core::ptr::copy_nonoverlapping(data_base, dst.as_mut_ptr().add(first), dst.len() - first);
            }
        }
    }

    /// Producer (`netd`): append one captured frame up to `snaplen` bytes.
    /// Returns `true` if written, `false` if dropped due to ring full.
    pub fn push_packet(
        &self,
        ts_ns: u64,
        nic_idx: u8,
        dir: u8,
        frame: &[u8],
        snaplen: usize,
    ) -> bool {
        let h = self.hdr();
        h.matched.fetch_add(1, Ordering::Relaxed);
        let cap_len = frame.len().min(snaplen).min(1536);
        let rec_bytes = ((CAP_REC_HDR_LEN + cap_len) + 7) & !7;
        let head = h.head.load(Ordering::Relaxed);
        let tail = h.tail.load(Ordering::Acquire);
        let used = head.wrapping_sub(tail) as usize;
        if used + rec_bytes > CAP_DATA_BYTES {
            h.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let mut hdr_bytes = [0u8; CAP_REC_HDR_LEN];
        hdr_bytes[0..8].copy_from_slice(&ts_ns.to_le_bytes());
        hdr_bytes[8..10].copy_from_slice(&(frame.len().min(u16::MAX as usize) as u16).to_le_bytes());
        hdr_bytes[10..12].copy_from_slice(&(cap_len as u16).to_le_bytes());
        hdr_bytes[12] = nic_idx;
        hdr_bytes[13] = dir;
        let off = (head as usize) & CAP_DATA_MASK;
        self.write_ring_bytes(off, &hdr_bytes);
        self.write_ring_bytes(off + CAP_REC_HDR_LEN, &frame[..cap_len]);
        h.captured.fetch_add(1, Ordering::Relaxed);
        h.head.store(head.wrapping_add(rec_bytes as u64), Ordering::Release);
        true
    }

    /// Consumer (`/bin/tcpdump`): pop the next captured record into `payload_buf`.
    pub fn pop_packet(&self, payload_buf: &mut [u8]) -> Option<(CapRecHdr, usize)> {
        let h = self.hdr();
        let tail = h.tail.load(Ordering::Relaxed);
        let head = h.head.load(Ordering::Acquire);
        let avail = head.wrapping_sub(tail) as usize;
        if avail < CAP_REC_HDR_LEN {
            return None;
        }
        let mut hdr_bytes = [0u8; CAP_REC_HDR_LEN];
        let off = (tail as usize) & CAP_DATA_MASK;
        self.read_ring_bytes(off, &mut hdr_bytes);
        let rec = CapRecHdr {
            ts_ns: u64::from_le_bytes([
                hdr_bytes[0],
                hdr_bytes[1],
                hdr_bytes[2],
                hdr_bytes[3],
                hdr_bytes[4],
                hdr_bytes[5],
                hdr_bytes[6],
                hdr_bytes[7],
            ]),
            orig_len: u16::from_le_bytes([hdr_bytes[8], hdr_bytes[9]]),
            cap_len: u16::from_le_bytes([hdr_bytes[10], hdr_bytes[11]]),
            nic_idx: hdr_bytes[12],
            dir: hdr_bytes[13],
            flags: u16::from_le_bytes([hdr_bytes[14], hdr_bytes[15]]),
        };
        let cap_len = (rec.cap_len as usize).min(1536);
        let rec_bytes = ((CAP_REC_HDR_LEN + cap_len) + 7) & !7;
        if avail < rec_bytes {
            return None;
        }
        let take = cap_len.min(payload_buf.len());
        if take > 0 {
            self.read_ring_bytes(off + CAP_REC_HDR_LEN, &mut payload_buf[..take]);
        }
        h.tail.store(tail.wrapping_add(rec_bytes as u64), Ordering::Release);
        Some((rec, take))
    }
}
