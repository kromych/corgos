//! VirtIO 1.0 PCI Modern split virtqueue transport for userspace drivers.
//!
//! Handles MMIO register access, device reset and feature negotiation (`VIRTIO_F_VERSION_1`),
//! DMA ring allocation, descriptor-chain submission, and used-ring completion draining.
//! Drivers wait for interrupts via `SYS_EVENT_WAIT` and call `VirtQueue::pop_used` on wakeup.
//!
//! Limitations: queue size is capped at 256 descriptors (3 contiguous DMA pages per queue),
//! descriptor chains are limited to 8 entries per `submit_chain` call, and indirect
//! descriptors and event-index suppression are not implemented.

use crate::heap;
use crate::sys;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};
use corgos_abi::cap::CAP_SELF_ASPACE;
use corgos_abi::vm::VmPerms;

pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;

pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct VringDesc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct VringUsedElem {
    pub id: u32,
    pub len: u32,
}

/// VirtIO 1.0 PCI Modern Common Configuration MMIO register offsets.
pub mod common_cfg {
    pub const DEVICE_FEATURE_SELECT: usize = 0x00;
    pub const DEVICE_FEATURE: usize = 0x04;
    pub const DRIVER_FEATURE_SELECT: usize = 0x08;
    pub const DRIVER_FEATURE: usize = 0x0C;
    pub const CONFIG_MSIX_VECTOR: usize = 0x10;
    pub const NUM_QUEUES: usize = 0x12;
    pub const DEVICE_STATUS: usize = 0x14;
    pub const QUEUE_SELECT: usize = 0x16;
    pub const QUEUE_SIZE: usize = 0x18;
    pub const QUEUE_MSIX_VECTOR: usize = 0x1A;
    pub const QUEUE_ENABLE: usize = 0x1C;
    pub const QUEUE_NOTIFY_OFF: usize = 0x1E;
    pub const QUEUE_DESC_LO: usize = 0x20;
    pub const QUEUE_DESC_HI: usize = 0x24;
    pub const QUEUE_AVAIL_LO: usize = 0x28;
    pub const QUEUE_AVAIL_HI: usize = 0x2C;
    pub const QUEUE_USED_LO: usize = 0x30;
    pub const QUEUE_USED_HI: usize = 0x34;
}

pub struct VirtQueue {
    pub queue_idx: u16,
    pub size: u16,
    pub notify_va: u64,
    desc_va: u64,
    avail_va: u64,
    used_va: u64,
    free_head: u16,
    num_free: u16,
    avail_idx: u16,
    last_used_idx: u16,
}

/// Volatile 8-bit MMIO read at `base + off`.
///
/// # Safety
/// `base + off` must be a valid mapped Device MMIO byte address.
#[inline]
pub unsafe fn mmio_r8(base: u64, off: usize) -> u8 {
    // SAFETY: Caller guarantees `base + off` is valid mapped Device MMIO.
    unsafe { read_volatile((base as usize + off) as *const u8) }
}
/// Volatile 16-bit MMIO read at `base + off`.
///
/// # Safety
/// `base + off` must be a valid 2-byte aligned mapped Device MMIO address.
#[inline]
pub unsafe fn mmio_r16(base: u64, off: usize) -> u16 {
    // SAFETY: Caller guarantees `base + off` is valid aligned mapped Device MMIO.
    unsafe { read_volatile((base as usize + off) as *const u16) }
}
/// Volatile 32-bit MMIO read at `base + off`.
///
/// # Safety
/// `base + off` must be a valid 4-byte aligned mapped Device MMIO address.
#[inline]
pub unsafe fn mmio_r32(base: u64, off: usize) -> u32 {
    // SAFETY: Caller guarantees `base + off` is valid aligned mapped Device MMIO.
    unsafe { read_volatile((base as usize + off) as *const u32) }
}
/// Volatile 8-bit MMIO write at `base + off`.
///
/// # Safety
/// `base + off` must be a valid mapped Device MMIO byte address.
#[inline]
pub unsafe fn mmio_w8(base: u64, off: usize, v: u8) {
    // SAFETY: Caller guarantees `base + off` is valid mapped Device MMIO.
    unsafe { write_volatile((base as usize + off) as *mut u8, v) }
}
/// Volatile 16-bit MMIO write at `base + off`.
///
/// # Safety
/// `base + off` must be a valid 2-byte aligned mapped Device MMIO address.
#[inline]
pub unsafe fn mmio_w16(base: u64, off: usize, v: u16) {
    // SAFETY: Caller guarantees `base + off` is valid aligned mapped Device MMIO.
    unsafe { write_volatile((base as usize + off) as *mut u16, v) }
}
/// Volatile 32-bit MMIO write at `base + off`.
///
/// # Safety
/// `base + off` must be a valid 4-byte aligned mapped Device MMIO address.
#[inline]
pub unsafe fn mmio_w32(base: u64, off: usize, v: u32) {
    // SAFETY: Caller guarantees `base + off` is valid aligned mapped Device MMIO.
    unsafe { write_volatile((base as usize + off) as *mut u32, v) }
}

/// Reset and negotiate VirtIO 1.0 modern device features (`VIRTIO_F_VERSION_1`).
///
/// # Safety
/// `common_va` must point to a mapped VirtIO 1.0 Common Configuration MMIO structure (>= 0x38 bytes).
pub unsafe fn init_modern_device(common_va: u64, wanted_features_lo: u32) -> bool {
    // SAFETY: Caller guarantees `common_va` maps the VirtIO Common Configuration MMIO registers.
    unsafe {
        mmio_w8(common_va, common_cfg::DEVICE_STATUS, 0);
        fence(Ordering::SeqCst);
        mmio_w8(common_va, common_cfg::DEVICE_STATUS, VIRTIO_STATUS_ACKNOWLEDGE);
        mmio_w8(
            common_va,
            common_cfg::DEVICE_STATUS,
            VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
        );

        mmio_w32(common_va, common_cfg::DEVICE_FEATURE_SELECT, 0);
        let dev_lo = mmio_r32(common_va, common_cfg::DEVICE_FEATURE);
        mmio_w32(common_va, common_cfg::DEVICE_FEATURE_SELECT, 1);
        let dev_hi = mmio_r32(common_va, common_cfg::DEVICE_FEATURE);

        mmio_w32(common_va, common_cfg::DRIVER_FEATURE_SELECT, 0);
        mmio_w32(common_va, common_cfg::DRIVER_FEATURE, dev_lo & wanted_features_lo);
        mmio_w32(common_va, common_cfg::DRIVER_FEATURE_SELECT, 1);
        mmio_w32(common_va, common_cfg::DRIVER_FEATURE, dev_hi & 1); // VIRTIO_F_VERSION_1 (bit 32)

        mmio_w8(
            common_va,
            common_cfg::DEVICE_STATUS,
            VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK,
        );
        fence(Ordering::SeqCst);
        (mmio_r8(common_va, common_cfg::DEVICE_STATUS) & VIRTIO_STATUS_FEATURES_OK) != 0
    }
}

/// Mark a negotiated VirtIO 1.0 modern device `DRIVER_OK`.
///
/// # Safety
/// `common_va` must point to a mapped VirtIO 1.0 Common Configuration MMIO structure.
pub unsafe fn set_driver_ok(common_va: u64) {
    // SAFETY: Caller guarantees `common_va` maps the VirtIO Common Configuration MMIO registers.
    unsafe {
        let cur = mmio_r8(common_va, common_cfg::DEVICE_STATUS);
        mmio_w8(
            common_va,
            common_cfg::DEVICE_STATUS,
            cur | VIRTIO_STATUS_DRIVER_OK,
        );
        fence(Ordering::SeqCst);
    }
}

impl VirtQueue {
    /// Allocate DMA pages for queue `queue_idx` and register it with the VirtIO Modern device.
    ///
    /// # Safety
    /// `common_va` and `notify_base_va` must be valid mapped VirtIO Common Config and Notify MMIO
    /// windows for the lifetime of the returned `VirtQueue`.
    pub unsafe fn setup(
        common_va: u64,
        notify_base_va: u64,
        notify_mult: u32,
        queue_idx: u16,
        msix_vector: u16,
    ) -> Option<Self> {
        // SAFETY: Caller guarantees `common_va` and `notify_base_va` are valid mapped VirtIO MMIO;
        // the 3 freshly mapped DMA pages are exclusively owned by the returned `VirtQueue`.
        unsafe {
            mmio_w16(common_va, common_cfg::QUEUE_SELECT, queue_idx);
            let max_sz = mmio_r16(common_va, common_cfg::QUEUE_SIZE);
            if max_sz == 0 {
                return None;
            }
            let size = max_sz.min(256);
            mmio_w16(common_va, common_cfg::QUEUE_SIZE, size);

            // Allocate 3 contiguous DMA pages:
            // Page 0: Descriptor table (size * 16 <= 4096 B)
            // Page 1: Available ring (6 + size * 2 <= 518 B)
            // Page 2: Used ring (6 + size * 8 <= 2054 B)
            let (dma_cap, dma_phys) = sys::dma_alloc(3).ok()?;
            let dma_va = heap::reserve_va_range(3 * 4096);
            sys::vm_map(
                CAP_SELF_ASPACE,
                dma_cap,
                dma_va,
                VmPerms::READ | VmPerms::WRITE,
                3,
            )
            .ok()?;

            let desc_pa = dma_phys;
            let avail_pa = dma_phys + 4096;
            let used_pa = dma_phys + 8192;

            let desc_va = dma_va;
            let avail_va = dma_va + 4096;
            let used_va = dma_va + 8192;

            // Link descriptor free list: 0 -> 1 -> 2 -> ... -> size-1
            let descs = desc_va as *mut VringDesc;
            for i in 0..size {
                write_volatile(
                    descs.add(i as usize),
                    VringDesc {
                        addr: 0,
                        len: 0,
                        flags: 0,
                        next: if i + 1 < size { i + 1 } else { 0xFFFF },
                    },
                );
            }

            mmio_w32(common_va, common_cfg::QUEUE_DESC_LO, desc_pa as u32);
            mmio_w32(common_va, common_cfg::QUEUE_DESC_HI, (desc_pa >> 32) as u32);
            mmio_w32(common_va, common_cfg::QUEUE_AVAIL_LO, avail_pa as u32);
            mmio_w32(common_va, common_cfg::QUEUE_AVAIL_HI, (avail_pa >> 32) as u32);
            mmio_w32(common_va, common_cfg::QUEUE_USED_LO, used_pa as u32);
            mmio_w32(common_va, common_cfg::QUEUE_USED_HI, (used_pa >> 32) as u32);
            mmio_w16(common_va, common_cfg::QUEUE_MSIX_VECTOR, msix_vector);
            if msix_vector != 0xFFFF {
                mmio_w16(common_va, common_cfg::CONFIG_MSIX_VECTOR, msix_vector);
            }
            let notify_off = mmio_r16(common_va, common_cfg::QUEUE_NOTIFY_OFF) as u64;
            mmio_w16(common_va, common_cfg::QUEUE_ENABLE, 1);
            fence(Ordering::SeqCst);

            Some(Self {
                queue_idx,
                size,
                notify_va: notify_base_va + notify_off * (notify_mult as u64),
                desc_va,
                avail_va,
                used_va,
                free_head: 0,
                num_free: size,
                avail_idx: 0,
                last_used_idx: 0,
            })
        }
    }

    fn alloc_desc(&mut self) -> Option<u16> {
        if self.num_free == 0 {
            return None;
        }
        let idx = self.free_head;
        // SAFETY: `self.desc_va` holds `self.size <= 256` valid `VringDesc` entries; `idx < self.size`.
        let next = unsafe { read_volatile((self.desc_va as *const VringDesc).add(idx as usize)).next };
        self.free_head = next;
        self.num_free -= 1;
        Some(idx)
    }

    pub fn free_chain(&mut self, mut head: u16) {
        let descs = self.desc_va as *mut VringDesc;
        loop {
            // SAFETY: `head` came from a previously allocated descriptor index `< self.size`,
            // and `self.desc_va` is exclusively owned by `&mut self`.
            let d = unsafe { read_volatile(descs.add(head as usize)) };
            let has_next = (d.flags & VRING_DESC_F_NEXT) != 0;
            let next = d.next;
            // SAFETY: Same bounds and exclusive-ownership invariant on `descs.add(head)`.
            unsafe {
                write_volatile(
                    descs.add(head as usize),
                    VringDesc {
                        addr: 0,
                        len: 0,
                        flags: 0,
                        next: self.free_head,
                    },
                );
            }
            self.free_head = head;
            self.num_free += 1;
            if has_next {
                head = next;
            } else {
                break;
            }
        }
    }

    /// Enqueue a descriptor chain `(phys_addr, len, device_writable)` without ringing the MMIO
    /// doorbell. Call [`Self::kick`] once after submitting a burst to coalesce KVM VM exits.
    pub fn submit_chain_no_kick(&mut self, bufs: &[(u64, u32, bool)]) -> Option<u16> {
        if bufs.is_empty() || bufs.len() > 8 || (bufs.len() as u16) > self.num_free {
            return None;
        }
        let mut indices = [0u16; 8];
        for slot in indices.iter_mut().take(bufs.len()) {
            *slot = self.alloc_desc()?;
        }
        let descs = self.desc_va as *mut VringDesc;
        for (i, &(addr, len, dev_write)) in bufs.iter().enumerate() {
            let mut flags = if dev_write { VRING_DESC_F_WRITE } else { 0 };
            let next = if i + 1 < bufs.len() {
                flags |= VRING_DESC_F_NEXT;
                indices[i + 1]
            } else {
                0
            };
            // SAFETY: `indices[i] < self.size <= 256` fits inside the 4 KiB `desc_va` DMA page.
            unsafe {
                write_volatile(
                    descs.add(indices[i] as usize),
                    VringDesc {
                        addr,
                        len,
                        flags,
                        next,
                    },
                );
            }
        }

        let head = indices[0];
        let ring_slot = (self.avail_idx % self.size) as usize;
        // SAFETY: `avail_va` is a 4 KiB DMA page (ring_slot < 256 => offset <= 516).
        unsafe {
            // avail ring layout: flags(u16) @0, idx(u16) @2, ring[size](u16) @4
            write_volatile((self.avail_va as usize + 4 + ring_slot * 2) as *mut u16, head);
            fence(Ordering::Release);
            self.avail_idx = self.avail_idx.wrapping_add(1);
            write_volatile((self.avail_va as usize + 2) as *mut u16, self.avail_idx);
        }
        Some(head)
    }

    /// Suppress or enable device-to-driver completion interrupts via `avail.flags`.
    #[inline]
    pub fn set_no_interrupt(&self, suppress: bool) {
        let flags = if suppress { VRING_AVAIL_F_NO_INTERRUPT } else { 0 };
        // SAFETY: `avail_va` is our 4 KiB DMA available ring page; offset 0 is `avail.flags` (`u16`).
        unsafe {
            write_volatile(self.avail_va as *mut u16, flags);
        }
        fence(Ordering::Release);
    }

    /// Ring the VirtIO MMIO queue doorbell once after one or more [`Self::submit_chain_no_kick`] calls.
    #[inline]
    pub fn kick(&self) {
        fence(Ordering::SeqCst);
        // SAFETY: `notify_va` is the mapped VirtIO notify register established in `VirtQueue::setup`.
        unsafe {
            write_volatile(self.notify_va as *mut u16, self.queue_idx);
        }
    }

    /// Enqueue a descriptor chain `(phys_addr, len, device_writable)` and ring MMIO doorbell.
    pub fn submit_chain(&mut self, bufs: &[(u64, u32, bool)]) -> Option<u16> {
        let head = self.submit_chain_no_kick(bufs)?;
        self.kick();
        Some(head)
    }

    /// Check whether the device has placed any unconsumed completion entries in the used ring.
    #[inline]
    pub fn has_used(&self) -> bool {
        fence(Ordering::Acquire);
        // SAFETY: `used_va` is a 4 KiB DMA page owned by `VirtQueue`; offset 2 is `used.idx`.
        let used_idx = unsafe { read_volatile((self.used_va as usize + 2) as *const u16) };
        self.last_used_idx != used_idx
    }

    /// Pop the next completed descriptor chain from the used ring.
    pub fn pop_used(&mut self) -> Option<(u16, u32)> {
        fence(Ordering::Acquire);
        // SAFETY: `used_va` is a 4 KiB DMA page owned by `VirtQueue`; offset 2 is `used.idx`.
        let used_idx = unsafe { read_volatile((self.used_va as usize + 2) as *const u16) };
        if self.last_used_idx == used_idx {
            return None;
        }
        let slot = (self.last_used_idx % self.size) as usize;
        // SAFETY: `slot < self.size <= 256`, so `4 + slot * 8 + 8 <= 2052 <= 4096` in `used_va`.
        let elem = unsafe {
            read_volatile((self.used_va as usize + 4 + slot * 8) as *const VringUsedElem)
        };
        self.last_used_idx = self.last_used_idx.wrapping_add(1);
        Some((elem.id as u16, elem.len))
    }
}
