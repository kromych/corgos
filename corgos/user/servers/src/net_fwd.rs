//! VirtIO-Net RX and TX descriptor ring queues for `netd`.
//!
//! Manages DMA packet buffers, O(1) TX free-slot tracking, pre-zeroed 12-byte
//! VirtIO-Net headers, and deferred `avail.idx` publishing + coalesced kicks.

use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::{CapId, CAP_SELF_ASPACE};
use corgos_abi::vm::VmPerms;
use libcorgo::virtio::VirtQueue;
use libcorgo::{heap, sys};

pub const VIRTIO_NET_HDR_LEN: usize = 12;
pub const MAX_RING_BUFS: usize = 1024;
pub const PKT_STRIDE: usize = 2048;

/// Exclusive TX half of one VirtIO-Net NIC.
pub struct VirtioTxQueue {
    pub tx_vq: VirtQueue,
    tx_va: u64,
    tx_pa: u64,
    tx_free_slots: Vec<u16>,
    tx_slot_by_head: Vec<u16>,
    tx_pending: usize,
}

impl VirtioTxQueue {
    pub fn new(tx_vq: VirtQueue) -> Self {
        let tx_count = (tx_vq.size as usize).clamp(16, MAX_RING_BUFS);
        let tx_pages = (tx_count * PKT_STRIDE).div_ceil(4096);
        let (tx_cap, tx_pa) = sys::dma_alloc(tx_pages).expect("netd tx dma");
        let tx_va = heap::reserve_va_range((tx_pages * 4096) as u64);
        sys::vm_map(
            CAP_SELF_ASPACE,
            tx_cap,
            tx_va,
            VmPerms::READ | VmPerms::WRITE,
            tx_pages as u64,
        )
        .expect("netd map tx");

        for slot in 0..tx_count {
            let va = (tx_va + (slot * PKT_STRIDE) as u64) as *mut u8;
            // SAFETY: `slot < tx_count` lies within `tx_va..tx_va + tx_pages * 4096`.
            unsafe {
                core::ptr::write_bytes(va, 0, VIRTIO_NET_HDR_LEN);
            }
        }

        let tx_slot_by_head = vec![0u16; tx_vq.size as usize];
        let mut tx_free_slots = Vec::with_capacity(tx_count);
        for s in (0..tx_count).rev() {
            tx_free_slots.push(s as u16);
        }

        Self {
            tx_vq,
            tx_va,
            tx_pa,
            tx_free_slots,
            tx_slot_by_head,
            tx_pending: 0,
        }
    }

    #[inline]
    pub fn reclaim_tx_used(&mut self) {
        let uidx = self.tx_vq.used_idx();
        let mask = self.tx_slot_by_head.len() - 1;
        while let Some((head, _)) = self.tx_vq.pop_used_known(uidx) {
            let slot = self.tx_slot_by_head[(head as usize) & mask];
            self.tx_free_slots.push(slot);
            self.tx_vq.free_one(head);
        }
    }

    #[inline]
    pub fn tx_raw_slice_no_kick(&mut self, frame: &[u8]) -> bool {
        if self.tx_free_slots.len() < 32 {
            self.reclaim_tx_used();
        }
        let slot = match self.tx_free_slots.pop() {
            Some(s) => s as usize,
            None => {
                if self.tx_pending > 0 {
                    self.tx_vq.publish_avail();
                    self.tx_vq.kick_if_needed();
                    self.tx_pending = 0;
                }
                self.reclaim_tx_used();
                match self.tx_free_slots.pop() {
                    Some(s) => s as usize,
                    None => return false,
                }
            }
        };
        let len = frame.len().min(PKT_STRIDE - VIRTIO_NET_HDR_LEN);
        let va = (self.tx_va + (slot * PKT_STRIDE) as u64) as *mut u8;
        let pa = self.tx_pa + (slot * PKT_STRIDE) as u64;
        // SAFETY: `slot` came off `tx_free_slots`, its 12-byte VirtIO header was pre-zeroed,
        // and `VIRTIO_NET_HDR_LEN + len <= PKT_STRIDE`.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), va.add(VIRTIO_NET_HDR_LEN), len);
        }
        let total = (VIRTIO_NET_HDR_LEN + len) as u32;
        if let Some(head) = self.tx_vq.submit_one_deferred(pa, total, false) {
            let mask = self.tx_slot_by_head.len() - 1;
            self.tx_slot_by_head[(head as usize) & mask] = slot as u16;
            self.tx_pending += 1;
            if self.tx_pending >= 64 {
                self.tx_vq.publish_avail();
                self.tx_vq.kick_if_needed();
                self.tx_pending = 0;
            }
            true
        } else {
            self.tx_free_slots.push(slot as u16);
            if self.tx_pending > 0 {
                self.tx_vq.publish_avail();
                self.tx_vq.kick_if_needed();
                self.tx_pending = 0;
            }
            false
        }
    }

    #[inline]
    pub fn kick_tx(&mut self) {
        if self.tx_pending > 0 {
            self.tx_vq.publish_avail();
            self.tx_vq.kick_if_needed();
            self.tx_pending = 0;
        }
    }
}

/// Exclusive RX half of one VirtIO-Net NIC.
pub struct VirtioRxQueue {
    pub rx_vq: VirtQueue,
    rx_va: u64,
    rx_pa: u64,
    rx_slot_by_head: Vec<u16>,
    pub isr_va: u64,
    pub irq_cap: CapId,
    pub use_msix: bool,
}

impl VirtioRxQueue {
    pub fn new(mut rx_vq: VirtQueue, isr_va: u64, irq_cap: CapId, use_msix: bool) -> Self {
        let rx_count = (rx_vq.size as usize).clamp(16, MAX_RING_BUFS);
        let rx_pages = (rx_count * PKT_STRIDE).div_ceil(4096);
        let (rx_cap, rx_pa) = sys::dma_alloc(rx_pages).expect("netd rx dma");
        let rx_va = heap::reserve_va_range((rx_pages * 4096) as u64);
        sys::vm_map(
            CAP_SELF_ASPACE,
            rx_cap,
            rx_va,
            VmPerms::READ | VmPerms::WRITE,
            rx_pages as u64,
        )
        .expect("netd map rx");

        let mut rx_slot_by_head = vec![0u16; rx_vq.size as usize];
        let mask = rx_slot_by_head.len() - 1;
        for slot in 0..rx_count {
            let pa = rx_pa + (slot * PKT_STRIDE) as u64;
            if let Some(head) = rx_vq.submit_one_deferred(pa, PKT_STRIDE as u32, true) {
                rx_slot_by_head[(head as usize) & mask] = slot as u16;
            }
        }
        rx_vq.publish_avail();

        Self {
            rx_vq,
            rx_va,
            rx_pa,
            rx_slot_by_head,
            isr_va,
            irq_cap,
            use_msix,
        }
    }

    #[inline]
    pub fn pop_rx_batch(&mut self, out: &mut [(usize, usize); 64]) -> (usize, u64) {
        let uidx = self.rx_vq.used_idx();
        let mask = self.rx_slot_by_head.len() - 1;
        let mut n = 0usize;
        while n < out.len() {
            let Some((head, used_len)) = self.rx_vq.pop_used_known(uidx) else {
                break;
            };
            let slot = self.rx_slot_by_head[(head as usize) & mask] as usize;
            self.rx_vq.free_one(head);
            out[n] = (slot, (used_len as usize).min(PKT_STRIDE));
            n += 1;
        }
        (n, self.rx_va)
    }

    #[inline]
    pub fn repost_rx_slots(&mut self, slots: &[(usize, usize)]) {
        let mask = self.rx_slot_by_head.len() - 1;
        let mut reposted = 0usize;
        for &(slot, _) in slots {
            let pa = self.rx_pa + (slot * PKT_STRIDE) as u64;
            if let Some(new_head) = self.rx_vq.submit_one_deferred(pa, PKT_STRIDE as u32, true) {
                self.rx_slot_by_head[(new_head as usize) & mask] = slot as u16;
                reposted += 1;
            }
        }
        if reposted > 0 {
            self.rx_vq.publish_avail();
            self.rx_vq.kick_if_needed();
        }
    }
}
