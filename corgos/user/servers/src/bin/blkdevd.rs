//! Userspace VirtIO-Blk PCI Modern storage driver (`blkdevd`).
//!
//! Services `BlkInfo`, `BlkRead`, and `BlkWrite` IPC requests over `SLOT_SVC_EP` by
//! submitting 3-descriptor DMA chains (`header -> data -> status`) to VirtQueue 0,
//! saving each caller's one-shot reply capability, and waiting in
//! `SYS_EVENT_WAIT([irq_notif, svc_ep])` for hardware completion interrupts or new IPCs.
//!
//! Limitations: uses a fixed 8-slot DMA pool (up to 8 concurrent in-flight requests,
//! each capped at 512 sectors / 256 KiB per IPC call) and does not implement flush/barrier
//! or discard commands. Runs in stub mode (returning `-ENODEV`) if no VirtIO-Blk device
//! was discovered by `init`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use core::ptr::read_volatile;
use corgos_abi::cap::{CapId, CapKind, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{PosixOp, EIO, ENODEV, ENOSYS};
use corgos_abi::vm::VmPerms;
use corgos_servers::{
    read_boot_config, signal_daemon_ready, SLOT_HW_IRQ, SLOT_HW_REG, SLOT_SVC_EP,
};
use libcorgo::virtio::{self, VirtQueue};
use libcorgo::{heap, sys, uprintln};

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const SECTOR_SIZE: usize = 512;
const MAX_SECTORS_PER_REQ: usize = corgos_abi::posix::PRIMARY_BLK_MAX_SECTORS;
const MAX_TRANSFER_BYTES: usize = MAX_SECTORS_PER_REQ * SECTOR_SIZE;
const MAX_TRANSFER_PAGES: usize = MAX_TRANSFER_BYTES / 4096;
const DMA_SLOTS: usize = 8;
const SLOT_DMA_PAGES: usize = 1 + MAX_TRANSFER_PAGES; // 1 page hdr/status + 64 pages (256 KiB) data

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioBlkReqHdr {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

#[derive(Clone, Copy)]
struct InflightReq {
    active: bool,
    is_write: bool,
    bytes: usize,
    reply_cap: CapId,
    client_shm: CapId,
    slot_idx: usize,
}

impl InflightReq {
    const EMPTY: Self = Self {
        active: false,
        is_write: false,
        bytes: 0,
        reply_cap: 0,
        client_shm: 0,
        slot_idx: 0,
    };
}

/// Pre-allocated per-slot DMA buffers (header + status page + 256 KiB contiguous data buffer).
struct DmaSlotPool {
    slot_va: [u64; DMA_SLOTS],
    slot_pa: [u64; DMA_SLOTS],
    in_use: [bool; DMA_SLOTS],
}

impl DmaSlotPool {
    fn new() -> Self {
        let mut slot_va = [0u64; DMA_SLOTS];
        let mut slot_pa = [0u64; DMA_SLOTS];
        for i in 0..DMA_SLOTS {
            let (cap, pa) = sys::dma_alloc(SLOT_DMA_PAGES).expect("blkdevd dma_alloc slot");
            let va = heap::reserve_va_range((SLOT_DMA_PAGES * 4096) as u64);
            sys::vm_map(
                CAP_SELF_ASPACE,
                cap,
                va,
                VmPerms::READ | VmPerms::WRITE,
                SLOT_DMA_PAGES as u64,
            )
            .expect("blkdevd map dma slot");
            slot_va[i] = va;
            slot_pa[i] = pa;
        }
        Self {
            slot_va,
            slot_pa,
            in_use: [false; DMA_SLOTS],
        }
    }

    fn alloc(&mut self) -> Option<usize> {
        let idx = self.in_use.iter().position(|&u| !u)?;
        self.in_use[idx] = true;
        Some(idx)
    }

    fn free(&mut self, idx: usize) {
        if idx < self.in_use.len() {
            self.in_use[idx] = false;
        }
    }

    fn hdr_va(&self, idx: usize) -> *mut VirtioBlkReqHdr {
        self.slot_va[idx] as *mut VirtioBlkReqHdr
    }
    fn hdr_pa(&self, idx: usize) -> u64 {
        self.slot_pa[idx]
    }
    fn status_va(&self, idx: usize) -> *mut u8 {
        (self.slot_va[idx] + 64) as *mut u8
    }
    fn status_pa(&self, idx: usize) -> u64 {
        self.slot_pa[idx] + 64
    }
    fn data_va(&self, idx: usize) -> *mut u8 {
        (self.slot_va[idx] + 4096) as *mut u8
    }
    fn data_pa(&self, idx: usize) -> u64 {
        self.slot_pa[idx] + 4096
    }
}

struct BlkStats {
    read_ops: u64,
    write_ops: u64,
    sectors_read: u64,
    sectors_written: u64,
}

fn drain_completions(
    vq: &mut VirtQueue,
    inflight: &mut [InflightReq],
    pool: &mut DmaSlotPool,
    scratch_va: u64,
    stats: &mut BlkStats,
) {
    while let Some((head, used_len)) = vq.pop_used() {
        let Some(entry) = inflight.get_mut(head as usize).filter(|e| e.active) else {
            continue;
        };
        let req = core::mem::replace(entry, InflightReq::EMPTY);
        vq.free_chain(head);
        // SAFETY: `req.slot_idx < DMA_SLOTS` points into our mapped DMA pool; volatile read observes device status byte.
        let status = unsafe { read_volatile(pool.status_va(req.slot_idx)) };
        let mut reply = IpcMsg::default();
        // The used length includes the status byte and only device-written data.
        let expected_len = if req.is_write { 1 } else { req.bytes + 1 };
        if status == 0 && used_len as usize == expected_len {
            let secs = (req.bytes / SECTOR_SIZE) as u64;
            if !req.is_write {
                let pages = req.bytes.div_ceil(4096).clamp(1, MAX_TRANSFER_PAGES) as u64;
                if sys::vm_map(
                    CAP_SELF_ASPACE,
                    req.client_shm,
                    scratch_va,
                    VmPerms::READ | VmPerms::WRITE,
                    pages,
                )
                .is_ok()
                {
                    let n = req.bytes.min(MAX_TRANSFER_BYTES);
                    // SAFETY: `pool.data_va(slot_idx)` (256 KiB DMA) and `scratch_va` (`pages * 4096 >= n`) are distinct mapped buffers.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            pool.data_va(req.slot_idx),
                            scratch_va as *mut u8,
                            n,
                        );
                    }
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                    stats.read_ops += 1;
                    stats.sectors_read += secs;
                    reply.words[0] = req.bytes as u64;
                } else {
                    reply.words[0] = (-EIO as i64) as u64;
                }
            } else {
                stats.write_ops += 1;
                stats.sectors_written += secs;
                reply.words[0] = req.bytes as u64;
            }
        } else {
            reply.words[0] = (-EIO as i64) as u64;
        }
        if req.client_shm != 0 {
            let _ = sys::cap_delete(req.client_shm);
        }
        pool.free(req.slot_idx);
        let _ = sys::ipc_reply(req.reply_cap, &reply);
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);

    let irq_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("blkdevd notif");
    let scratch_va = heap::reserve_va_range(MAX_TRANSFER_BYTES as u64);

    let mut vq_opt: Option<VirtQueue> = None;
    let mut isr_va = 0u64;
    let mut capacity_sectors = 0u64;
    let mut ramdisk_va = 0u64;
    let mut ramdisk_bytes = 0usize;

    if cfg.hw_present == 1 {
        let bar_pages = cfg.bar_size.max(65536).div_ceil(4096);
        let bar_va = heap::reserve_va_range(bar_pages * 4096);
        sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG, bar_va, bar_pages)
            .expect("blkdevd: map VirtIO BAR");

        let common_va = bar_va + cfg.common_off as u64;
        let notify_va = bar_va + cfg.notify_off as u64;
        isr_va = bar_va + cfg.isr_off as u64;
        let dev_cfg_va = bar_va + cfg.device_cfg_off as u64;

        // SAFETY: `bar_va..bar_va + bar_pages * 4096` was just mapped from `SLOT_HW_REG` (VirtIO-Blk BAR).
        unsafe {
            assert!(
                virtio::init_modern_device(common_va, 0),
                "blkdevd: VirtIO-Blk FEATURES_OK failed"
            );
            let cap_lo = virtio::mmio_r32(dev_cfg_va, 0) as u64;
            let cap_hi = virtio::mmio_r32(dev_cfg_va, 4) as u64;
            capacity_sectors = cap_lo | (cap_hi << 32);

            let msix_vec = if cfg.use_msix != 0 { 0 } else { 0xFFFF };
            let vq = VirtQueue::setup(common_va, notify_va, cfg.notify_mult, 0, msix_vec)
                .expect("blkdevd: VirtQueue 0 setup failed");
            sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1, cfg.target_cpu).expect("blkdevd: irq_bind");
            virtio::set_driver_ok(common_va);
            vq_opt = Some(vq);
        }
        uprintln!(
            "[blkdevd] VirtIO-Blk online on CPU {} (irq={}, capacity={} sectors / {} KiB)",
            cfg.target_cpu,
            cfg.irq_num,
            capacity_sectors,
            (capacity_sectors * 512) / 1024
        );
    } else if cfg.hw_present == 2 && cfg.bar_phys != 0 && cfg.bar_size >= 4096 {
        // `init` pre-mapped the Live ISO ext2 RAM disk RW at `cfg.bar_phys`.
        ramdisk_va = cfg.bar_phys;
        ramdisk_bytes = cfg.bar_size as usize;
        capacity_sectors = (ramdisk_bytes / SECTOR_SIZE) as u64;
        uprintln!(
            "[blkdevd] Live ISO RAM disk online on CPU {} ({} sectors / {} KiB)",
            cfg.target_cpu,
            capacity_sectors,
            ramdisk_bytes / 1024
        );
    } else {
        uprintln!("[blkdevd] No VirtIO-Blk PCI device present; running in stub mode");
    }

    let mut device = vq_opt.map(|vq| {
        let inflight = alloc::vec![InflightReq::EMPTY; vq.size as usize];
        (vq, DmaSlotPool::new(), inflight)
    });
    let mut stats = BlkStats {
        read_ops: 0,
        write_ops: 0,
        sectors_read: 0,
        sectors_written: 0,
    };

    let mut wait_items = [
        EventWaitItem {
            cap: irq_notif,
            kind: 0,
            user_data: 1,
            triggered_badge: 0,
        },
        EventWaitItem {
            cap: SLOT_SVC_EP,
            kind: 1,
            user_data: 2,
            triggered_badge: 0,
        },
    ];

    signal_daemon_ready();

    loop {
        if sys::event_wait(&mut wait_items, 0).is_err() {
            continue;
        }

        // 1. Hardware PCI IRQ wakeup: clear legacy INTx ISR only when MSI-X is inactive, drain used ring, ACK IRQ, and re-drain.
        if wait_items[0].triggered_badge != 0 {
            if let Some((vq, pool, inflight)) = device.as_mut() {
                if cfg.use_msix == 0 {
                    // SAFETY: `isr_va` lies inside the mapped VirtIO-Blk MMIO BAR (`cfg.hw_present != 0`).
                    let _isr = unsafe { virtio::mmio_r8(isr_va, 0) };
                }
                drain_completions(vq, inflight, pool, scratch_va, &mut stats);
                let _ = sys::irq_ack(SLOT_HW_IRQ);
                drain_completions(vq, inflight, pool, scratch_va, &mut stats);
            }
        }

        // 2. Storage IPC requests (`BlkInfo`, `BlkRead`, `BlkWrite`):
        if wait_items[1].triggered_badge != 0 {
            if let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) {
                let op = msg.tag;
                if op == PosixOp::BlkInfo as u64 {
                    let mut reply = IpcMsg::default();
                    let backend: u64 = if ramdisk_va != 0 { 4 } else { 1 };
                    reply.words[0] = capacity_sectors;
                    reply.words[1] = (SECTOR_SIZE as u64) | (backend << 32);
                    reply.words[2] = stats.read_ops;
                    reply.words[3] = stats.write_ops;
                    reply.words[4] = stats.sectors_read;
                    reply.words[5] = stats.sectors_written;
                    let _ = sys::ipc_reply(reply_cap, &reply);
                } else if op == PosixOp::BlkRead as u64 || op == PosixOp::BlkWrite as u64 {
                    let is_write = op == PosixOp::BlkWrite as u64;
                    let lba = msg.words[0];
                    let sector_count = msg.words[1] as usize;
                    let client_shm = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
                    if client_shm == 0 || !(1..=MAX_SECTORS_PER_REQ).contains(&sector_count)
                        || (capacity_sectors != 0 && msg.words[1] > capacity_sectors.saturating_sub(lba))
                    {
                        if client_shm != 0 {
                            let _ = sys::cap_delete(client_shm);
                        }
                        let mut reply = IpcMsg::default();
                        reply.words[0] = (-EIO as i64) as u64;
                        let _ = sys::ipc_reply(reply_cap, &reply);
                        continue;
                    }

                    let bytes = sector_count * SECTOR_SIZE;
                    if ramdisk_va != 0 {
                        let byte_off = (lba as usize).saturating_mul(SECTOR_SIZE);
                        let mut reply = IpcMsg::default();
                        if byte_off.saturating_add(bytes) <= ramdisk_bytes {
                            let pages = bytes.div_ceil(4096).clamp(1, MAX_TRANSFER_PAGES) as u64;
                            let perms = if is_write {
                                VmPerms::READ
                            } else {
                                VmPerms::READ | VmPerms::WRITE
                            };
                            if sys::vm_map(CAP_SELF_ASPACE, client_shm, scratch_va, perms, pages)
                                .is_ok()
                            {
                                // SAFETY: `ramdisk_va + byte_off..+bytes` lies inside the mapped RW ramdisk
                                // and `scratch_va..+bytes` maps the distinct `client_shm` frame buffer.
                                unsafe {
                                    let ram_ptr = (ramdisk_va as *mut u8).add(byte_off);
                                    if is_write {
                                        core::ptr::copy_nonoverlapping(
                                            scratch_va as *const u8,
                                            ram_ptr,
                                            bytes,
                                        );
                                        stats.write_ops += 1;
                                        stats.sectors_written += sector_count as u64;
                                    } else {
                                        core::ptr::copy_nonoverlapping(
                                            ram_ptr as *const u8,
                                            scratch_va as *mut u8,
                                            bytes,
                                        );
                                        stats.read_ops += 1;
                                        stats.sectors_read += sector_count as u64;
                                    }
                                }
                                let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                                reply.words[0] = bytes as u64;
                            } else {
                                reply.words[0] = (-EIO as i64) as u64;
                            }
                        } else {
                            reply.words[0] = (-EIO as i64) as u64;
                        }
                        let _ = sys::cap_delete(client_shm);
                        let _ = sys::ipc_reply(reply_cap, &reply);
                        continue;
                    }

                    let Some((vq, pool, inflight)) = device.as_mut() else {
                        let _ = sys::cap_delete(client_shm);
                        let mut reply = IpcMsg::default();
                        reply.words[0] = (-ENODEV as i64) as u64;
                        let _ = sys::ipc_reply(reply_cap, &reply);
                        continue;
                    };

                    let Some(slot_idx) = pool.alloc() else {
                        let _ = sys::cap_delete(client_shm);
                        let mut reply = IpcMsg::default();
                        reply.words[0] = (-EIO as i64) as u64;
                        let _ = sys::ipc_reply(reply_cap, &reply);
                        continue;
                    };

                    if is_write {
                        let pages = bytes.div_ceil(4096).clamp(1, MAX_TRANSFER_PAGES) as u64;
                        if sys::vm_map(CAP_SELF_ASPACE, client_shm, scratch_va, VmPerms::READ, pages)
                            .is_ok()
                        {
                            // SAFETY: `scratch_va` maps `client_shm` readable for `pages * 4096 >= bytes` and `pool.data_va(slot_idx)` is a distinct 256 KiB DMA buffer.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    scratch_va as *const u8,
                                    pool.data_va(slot_idx),
                                    bytes,
                                );
                            }
                            let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                        } else {
                            pool.free(slot_idx);
                            let _ = sys::cap_delete(client_shm);
                            let mut reply = IpcMsg::default();
                            reply.words[0] = (-EIO as i64) as u64;
                            let _ = sys::ipc_reply(reply_cap, &reply);
                            continue;
                        }
                    }

                    // SAFETY: `slot_idx < DMA_SLOTS` points into our mapped `DmaSlotPool` owned exclusively by `blkdevd`.
                    unsafe {
                        core::ptr::write_volatile(
                            pool.hdr_va(slot_idx),
                            VirtioBlkReqHdr {
                                req_type: if is_write { VIRTIO_BLK_T_OUT } else { VIRTIO_BLK_T_IN },
                                reserved: 0,
                                sector: lba,
                            },
                        );
                        core::ptr::write_volatile(pool.status_va(slot_idx), 0xFF);
                    }

                    let chain = [
                        (pool.hdr_pa(slot_idx), 16, false),
                        (pool.data_pa(slot_idx), bytes as u32, !is_write),
                        (pool.status_pa(slot_idx), 1, true),
                    ];
                    if let Some(head) = vq.submit_chain(&chain) {
                        inflight[head as usize] = InflightReq {
                            active: true,
                            is_write,
                            bytes,
                            reply_cap,
                            client_shm,
                            slot_idx,
                        };
                    } else {
                        pool.free(slot_idx);
                        let _ = sys::cap_delete(client_shm);
                        let mut reply = IpcMsg::default();
                        reply.words[0] = (-EIO as i64) as u64;
                        let _ = sys::ipc_reply(reply_cap, &reply);
                    }
                } else {
                    // The first BlkWriteBatch probe passes a frame even on backends
                    // that only implement single-run I/O.
                    for &cap in msg.caps.iter().take(msg.cap_count as usize) {
                        let _ = sys::cap_delete(cap);
                    }
                    let mut reply = IpcMsg::default();
                    reply.words[0] = (-ENOSYS as i64) as u64;
                    let _ = sys::ipc_reply(reply_cap, &reply);
                }
            }
        }
    }
}
