//! VirtIO 1.0 PCI Modern split virtqueue transport for userspace drivers.
//!
//! Handles MMIO register access, device reset and feature negotiation (`VIRTIO_F_VERSION_1`),
//! DMA ring allocation, descriptor-chain submission, and used-ring completion draining.
//! Drivers wait for interrupts via `SYS_EVENT_WAIT` and call `VirtQueue::pop_used` on wakeup.
//!
//! Limitations: queue size is capped at 1024 descriptors, descriptor chains are limited to
//! 8 entries per `submit_chain` call, and indirect descriptors are not implemented.

use crate::heap;
use crate::sys;
use alloc::vec::Vec;
use core::cell::Cell;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};
use corgos_abi::cap::CAP_SELF_ASPACE;
use corgos_abi::vm::VmPerms;

pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;
pub const VRING_USED_F_NO_NOTIFY: u16 = 1;
pub const VIRTIO_RING_F_EVENT_IDX: u32 = 1 << 29;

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
    size_mask: u16,
    pub notify_va: u64,
    desc_va: u64,
    avail_va: u64,
    used_va: u64,
    free_stack: Vec<u16>,
    avail_idx: u16,
    last_used_idx: u16,
    event_idx: bool,
    last_kicked_avail: Cell<u16>,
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

/// Reset and negotiate VirtIO 1.0 modern device features (`VIRTIO_F_VERSION_1`),
/// returning the negotiated low 32 feature bits on success.
///
/// # Safety
/// `common_va` must point to a mapped VirtIO 1.0 Common Configuration MMIO structure (>= 0x38 bytes).
pub unsafe fn init_modern_device_features(common_va: u64, wanted_features_lo: u32) -> Option<u32> {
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

        let negotiated_lo = dev_lo & wanted_features_lo;
        mmio_w32(common_va, common_cfg::DRIVER_FEATURE_SELECT, 0);
        mmio_w32(common_va, common_cfg::DRIVER_FEATURE, negotiated_lo);
        mmio_w32(common_va, common_cfg::DRIVER_FEATURE_SELECT, 1);
        mmio_w32(common_va, common_cfg::DRIVER_FEATURE, dev_hi & 1); // VIRTIO_F_VERSION_1 (bit 32)

        mmio_w8(
            common_va,
            common_cfg::DEVICE_STATUS,
            VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK,
        );
        fence(Ordering::SeqCst);
        if (mmio_r8(common_va, common_cfg::DEVICE_STATUS) & VIRTIO_STATUS_FEATURES_OK) != 0 {
            Some(negotiated_lo)
        } else {
            None
        }
    }
}

/// Reset and negotiate VirtIO 1.0 modern device features (`VIRTIO_F_VERSION_1`).
///
/// # Safety
/// `common_va` must point to a mapped VirtIO 1.0 Common Configuration MMIO structure (>= 0x38 bytes).
pub unsafe fn init_modern_device(common_va: u64, wanted_features_lo: u32) -> bool {
    // SAFETY: Same precondition as `init_modern_device_features`.
    unsafe { init_modern_device_features(common_va, wanted_features_lo).is_some() }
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
            let size = max_sz.min(1024);
            if !size.is_power_of_two() {
                return None;
            }
            mmio_w16(common_va, common_cfg::QUEUE_SIZE, size);

            let desc_pages = ((size as usize) * 16).div_ceil(4096);
            let avail_pages = (6 + (size as usize) * 2).div_ceil(4096);
            let used_pages = (6 + (size as usize) * 8).div_ceil(4096);
            let total_pages = desc_pages + avail_pages + used_pages;

            let (dma_cap, dma_phys) = sys::dma_alloc(total_pages).ok()?;
            let dma_va = heap::reserve_va_range((total_pages * 4096) as u64);
            sys::vm_map(
                CAP_SELF_ASPACE,
                dma_cap,
                dma_va,
                VmPerms::READ | VmPerms::WRITE,
                total_pages as u64,
            )
            .ok()?;

            let desc_pa = dma_phys;
            let avail_pa = dma_phys + (desc_pages * 4096) as u64;
            let used_pa = avail_pa + (avail_pages * 4096) as u64;

            let desc_va = dma_va;
            let avail_va = dma_va + (desc_pages * 4096) as u64;
            let used_va = avail_va + (avail_pages * 4096) as u64;

            // Zero descriptor table, avail ring, and used ring pages.
            core::ptr::write_bytes(dma_va as *mut u8, 0, total_pages * 4096);

            let mut free_stack = Vec::with_capacity(size as usize);
            for i in (0..size).rev() {
                free_stack.push(i);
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
                size_mask: size - 1,
                notify_va: notify_base_va + notify_off * (notify_mult as u64),
                desc_va,
                avail_va,
                used_va,
                free_stack,
                avail_idx: 0,
                last_used_idx: 0,
                event_idx: false,
                last_kicked_avail: Cell::new(0),
            })
        }
    }

    /// Enable VirtIO 1.2 `VIRTIO_RING_F_EVENT_IDX` notification and interrupt suppression.
    pub fn set_event_idx(&mut self, enabled: bool) {
        self.event_idx = enabled;
    }

    #[inline]
    fn alloc_desc(&mut self) -> Option<u16> {
        self.free_stack.pop()
    }

    /// Return a single-descriptor entry `head` to the free stack without touching DMA memory.
    #[inline]
    pub fn free_one(&mut self, head: u16) {
        self.free_stack.push(head);
    }

    pub fn free_chain(&mut self, mut head: u16) {
        let descs = self.desc_va as *const VringDesc;
        loop {
            // SAFETY: `head < self.size` came from a previously allocated descriptor index,
            // and `self.desc_va` maps `size * 16` bytes owned by `&mut self`.
            let d = unsafe { read_volatile(descs.add(head as usize)) };
            let has_next = (d.flags & VRING_DESC_F_NEXT) != 0;
            let next = d.next;
            self.free_stack.push(head);
            if has_next {
                head = next;
            } else {
                break;
            }
        }
    }

    /// Enqueue a single descriptor without updating `avail.idx` or issuing a memory fence.
    /// Call [`Self::publish_avail`] once after a batch to make all queued descriptors visible.
    #[inline]
    pub fn submit_one_deferred(&mut self, addr: u64, len: u32, dev_write: bool) -> Option<u16> {
        let head = self.alloc_desc()?;
        let flags = if dev_write { VRING_DESC_F_WRITE } else { 0 };
        let descs = self.desc_va as *mut VringDesc;
        let ring_slot = (self.avail_idx & self.size_mask) as usize;
        // SAFETY: `head < self.size` fits in `desc_va` (`size * 16` B) and `ring_slot < self.size`
        // fits in `avail_va` (`6 + size * 2` B).
        unsafe {
            write_volatile(
                descs.add(head as usize),
                VringDesc {
                    addr,
                    len,
                    flags,
                    next: 0,
                },
            );
            write_volatile((self.avail_va as usize + 4 + ring_slot * 2) as *mut u16, head);
        }
        self.avail_idx = self.avail_idx.wrapping_add(1);
        Some(head)
    }

    /// Publish all pending [`Self::submit_one_deferred`] entries to the device with one Release barrier.
    #[inline]
    pub fn publish_avail(&self) {
        fence(Ordering::Release);
        // SAFETY: `avail_va + 2` is `avail.idx` (`u16`) inside the mapped avail ring page.
        unsafe {
            write_volatile((self.avail_va as usize + 2) as *mut u16, self.avail_idx);
        }
    }

    /// Enqueue a descriptor chain `(phys_addr, len, device_writable)` without ringing the MMIO
    /// doorbell. Call [`Self::kick`] once after submitting a burst to coalesce KVM VM exits.
    pub fn submit_chain_no_kick(&mut self, bufs: &[(u64, u32, bool)]) -> Option<u16> {
        if bufs.is_empty() || bufs.len() > 8 || bufs.len() > self.free_stack.len() {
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
            // SAFETY: `indices[i] < self.size` fits inside the mapped `desc_va` DMA region.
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
        let ring_slot = (self.avail_idx & self.size_mask) as usize;
        // SAFETY: `ring_slot < self.size` fits inside the mapped `avail_va` DMA page.
        unsafe {
            write_volatile((self.avail_va as usize + 4 + ring_slot * 2) as *mut u16, head);
        }
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.publish_avail();
        Some(head)
    }

    /// Suppress or enable device-to-driver completion interrupts (`used_event` when `EVENT_IDX`
    /// is negotiated, otherwise `avail.flags`), followed by a `SeqCst` barrier before re-checking `used.idx`.
    #[inline]
    pub fn set_no_interrupt(&self, suppress: bool) {
        if self.event_idx {
            let ev = if suppress {
                self.last_used_idx.wrapping_sub(1)
            } else {
                self.last_used_idx
            };
            let used_event_off = 4 + (self.size as usize) * 2;
            // SAFETY: `avail_va` maps `>= 6 + size * 2` bytes; `used_event` sits at `4 + size * 2`.
            unsafe {
                write_volatile((self.avail_va as usize + used_event_off) as *mut u16, ev);
            }
        } else {
            let flags = if suppress { VRING_AVAIL_F_NO_INTERRUPT } else { 0 };
            // SAFETY: `avail_va` maps the available ring page; offset 0 is `avail.flags` (`u16`).
            unsafe {
                write_volatile(self.avail_va as *mut u16, flags);
            }
        }
        fence(Ordering::SeqCst);
    }

    /// Unconditionally ring the VirtIO MMIO queue doorbell.
    #[inline]
    pub fn kick(&self) {
        fence(Ordering::SeqCst);
        self.last_kicked_avail.set(self.avail_idx);
        // SAFETY: `notify_va` is the mapped VirtIO notify register established in `VirtQueue::setup`.
        unsafe {
            write_volatile(self.notify_va as *mut u16, self.queue_idx);
        }
    }

    /// Ring the VirtIO MMIO doorbell only if the device requested notifications (checks
    /// `avail_event` under `VIRTIO_RING_F_EVENT_IDX`, otherwise `used.flags & VRING_USED_F_NO_NOTIFY`).
    #[inline]
    pub fn kick_if_needed(&self) {
        fence(Ordering::SeqCst);
        let new_idx = self.avail_idx;
        let old_idx = self.last_kicked_avail.get();
        if new_idx == old_idx {
            return;
        }
        let need = if self.event_idx {
            let avail_event_off = 4 + (self.size as usize) * 8;
            // SAFETY: `used_va` maps `>= 6 + size * 8` bytes; `avail_event` sits at `4 + size * 8`.
            let avail_event = unsafe { read_volatile((self.used_va as usize + avail_event_off) as *const u16) };
            // VirtIO 1.2 §2.7.7.2 `vring_need_event(avail_event, new_idx, old_idx)`
            new_idx.wrapping_sub(avail_event).wrapping_sub(1) < new_idx.wrapping_sub(old_idx)
        } else {
            // SAFETY: `used_va` offset 0 is `used.flags` (`u16`).
            let flags = unsafe { read_volatile(self.used_va as *const u16) };
            (flags & VRING_USED_F_NO_NOTIFY) == 0
        };
        self.last_kicked_avail.set(new_idx);
        if need {
            // SAFETY: `notify_va` is the mapped VirtIO notify register established in `VirtQueue::setup`.
            unsafe {
                write_volatile(self.notify_va as *mut u16, self.queue_idx);
            }
        }
    }

    /// Enqueue a descriptor chain `(phys_addr, len, device_writable)` and ring MMIO doorbell.
    pub fn submit_chain(&mut self, bufs: &[(u64, u32, bool)]) -> Option<u16> {
        let head = self.submit_chain_no_kick(bufs)?;
        self.kick();
        Some(head)
    }

    /// Read the device's current `used.idx` with a single `Acquire` fence.
    #[inline]
    pub fn used_idx(&self) -> u16 {
        fence(Ordering::Acquire);
        // SAFETY: `used_va` is a mapped DMA page owned by `VirtQueue`; offset 2 is `used.idx`.
        unsafe { read_volatile((self.used_va as usize + 2) as *const u16) }
    }

    /// Check whether the device has placed any unconsumed completion entries in the used ring.
    #[inline]
    pub fn has_used(&self) -> bool {
        self.last_used_idx != self.used_idx()
    }

    /// Pop the next completed descriptor chain using a pre-fetched `used_idx` (zero per-item fence).
    #[inline]
    pub fn pop_used_known(&mut self, used_idx: u16) -> Option<(u16, u32)> {
        if self.last_used_idx == used_idx {
            return None;
        }
        let slot = (self.last_used_idx & self.size_mask) as usize;
        // SAFETY: `slot < self.size` fits inside the mapped `used_va` DMA region (`4 + size * 8`).
        let elem = unsafe {
            read_volatile((self.used_va as usize + 4 + slot * 8) as *const VringUsedElem)
        };
        self.last_used_idx = self.last_used_idx.wrapping_add(1);
        Some((elem.id as u16, elem.len))
    }

    /// Pop the next completed descriptor chain from the used ring.
    pub fn pop_used(&mut self) -> Option<(u16, u32)> {
        let uidx = self.used_idx();
        self.pop_used_known(uidx)
    }
}
