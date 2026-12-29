//! Userspace NVMe 1.4 PCIe storage driver (`nvmed`).
//!
//! Brings up an NVMe controller over mapped BAR0 MMIO + MSI-X/MSI interrupts, executes
//! `Identify Controller` (CNS=1), `Identify Namespace 1` (CNS=0), `Get Log Page` (SMART /
//! Health LID=0x02) and creates I/O queues. Reads and writes use partition-relative
//! LBAs when a validated root is selected. Otherwise the namespace is available
//! for bounded read-only inspection. Only Live boots support an additional
//! descriptor scoped to a validated installation target.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};
use corgos_abi::cap::{CapId, CapKind, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{BlkBatchRun, PosixOp, BLK_INFO_BATCH32, BLK_INFO_PARTITION, EIO, ENODEV, ENOSYS, EROFS};
use corgos_abi::vm::VmPerms;
use corgos_fs::{gpt::{read_disk_table, GptPartInfo, GptPartitionBounds, InternalDrive}, MAX_BATCH_RUNS};
use corgos_fs::install_window::{InstallWindow, PREVIEW};
use corgos_nvme::{
    build_prp_contig, COMMANDS_PER_SQ,
    IdentifyControllerInfo, IdentifyNamespaceInfo, NvmeCaps, NvmeCqe, NvmeSqe, SmartHealthLog,
    CC_ENABLE_DEFAULT, CSTS_CFS, CSTS_RDY, REG_ACQ, REG_AQA, REG_ASQ, REG_CAP, REG_CC, REG_CSTS,
    REG_INTMC, REG_INTMS, REG_VS,
};
use corgos_servers::{read_boot_config, signal_daemon_ready, SLOT_HW_IRQ, SLOT_HW_REG, SLOT_SVC_EP};
use libcorgo::{heap, sys, uprintln};

const QUEUE_ENTRIES: usize = 32;
const MAX_TRANSFER_BYTES: usize = 524_288;
const MAX_TRANSFER_PAGES: usize = MAX_TRANSFER_BYTES / 4096;
const _: () = assert!(MAX_BATCH_RUNS == COMMANDS_PER_SQ * 2 && COMMANDS_PER_SQ < QUEUE_ENTRIES);
const SCRATCH_SHM_PAGES: usize = MAX_TRANSFER_PAGES + 1; // 1 header page + payload pages
const MAX_DISPLAY_PARTS: usize = 16;

struct DmaBuf {
    va: u64,
    pa: u64,
    cap: CapId,
    pages: usize,
}

impl DmaBuf {
    fn alloc(pages: usize) -> Self {
        Self::try_alloc(pages).expect("nvmed dma_alloc")
    }

    fn try_alloc(pages: usize) -> Option<Self> {
        let (cap, pa) = sys::dma_alloc(pages).ok()?;
        let va = heap::reserve_va_range((pages * 4096) as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            cap,
            va,
            VmPerms::READ | VmPerms::WRITE,
            pages as u64,
        ).is_err() {
            heap::release_va_range(va, (pages * 4096) as u64);
            let _ = sys::cap_delete(cap);
            return None;
        }
        Some(Self { va, pa, cap, pages })
    }

    // Only a completed, rejected Create Queue command gives ownership
    // back to us. Never recycle pages on timeout or a malformed completion.
    fn release_rejected(self) {
        if sys::vm_unmap(CAP_SELF_ASPACE, self.va, self.pages as u64).is_ok() {
            let _ = sys::cap_delete(self.cap);
            heap::release_va_range(self.va, (self.pages * 4096) as u64);
        }
    }
}

struct NvmeQueuePair {
    qid: u16,
    sq: DmaBuf,
    cq: DmaBuf,
    sq_tail: usize,
    cq_head: usize,
    cq_entries: usize,
    cq_phase: bool,
    next_cid: u16,
}

impl NvmeQueuePair {
    fn new(qid: u16) -> Self {
        Self {
            qid,
            sq: DmaBuf::alloc(1),
            cq: DmaBuf::alloc(1),
            sq_tail: 0,
            cq_head: 0,
            cq_entries: QUEUE_ENTRIES,
            cq_phase: true,
            next_cid: 1,
        }
    }

    fn alloc_cid(&mut self) -> u16 {
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1).max(1);
        cid
    }
}

/// SQ2 shares CQ1, vector zero and the controller's single DMA payload.
/// Page zero holds its SQ and the following pages hold private PRP lists.
struct ExtraQueue {
    dma: DmaBuf,
    tail: usize,
}

struct NvmeController {
    bar_va: u64,
    vs_raw: u32,
    caps: NvmeCaps,
    admin: NvmeQueuePair,
    io: NvmeQueuePair,
    second: Option<ExtraQueue>,
    io_waves: u64,
    dual_waves: u64,
    peak_commands: usize,
    prp_list: DmaBuf,
    data_buf: DmaBuf,
    irq_notif: CapId,
    lba_size: u32,
    max_cmd_bytes: usize,
    offline: bool,
}

impl NvmeController {
    fn wave_limit(&self) -> usize {
        if self.second.is_some() { MAX_BATCH_RUNS } else { COMMANDS_PER_SQ }
    }

    fn r32(&self, off: usize) -> u32 {
        // SAFETY: `self.bar_va` maps at least 16 KiB of NVMe BAR0 Device MMIO exclusively owned by `nvmed`.
        unsafe { read_volatile((self.bar_va as usize + off) as *const u32) }
    }

    fn r64(&self, off: usize) -> u64 {
        let lo = self.r32(off) as u64;
        let hi = self.r32(off + 4) as u64;
        lo | (hi << 32)
    }

    fn w32(&self, off: usize, val: u32) {
        // SAFETY: `self.bar_va` maps at least 16 KiB of NVMe BAR0 Device MMIO exclusively owned by `nvmed`.
        unsafe { write_volatile((self.bar_va as usize + off) as *mut u32, val) }
    }

    fn w64(&self, off: usize, val: u64) {
        self.w32(off, val as u32);
        self.w32(off + 4, (val >> 32) as u32);
    }

    fn wait_ready(&self, want_ready: bool, timeout_ms: u32) -> bool {
        let deadline = sys::clock_ns().saturating_add((timeout_ms as u64) * 1_000_000);
        loop {
            let csts = self.r32(REG_CSTS);
            if (csts & CSTS_CFS) != 0 {
                return false;
            }
            if ((csts & CSTS_RDY) != 0) == want_ready {
                return true;
            }
            if sys::clock_ns() >= deadline {
                return false;
            }
            sys::thread_sleep_ns(1_000_000);
        }
    }

    /// A timeout or unexpected completion leaves DMA ownership uncertain.
    /// Retain the mappings and never lend the controller another buffer.
    fn take_offline(&mut self, reason: &str) {
        self.offline = true;
        uprintln!("[nvmed] Controller offline: {reason}");
    }

    fn submit_and_wait(&mut self, use_io: bool, mut sqe: NvmeSqe) -> Option<NvmeCqe> {
        if self.offline {
            return None;
        }
        let q = if use_io { &mut self.io } else { &mut self.admin };
        let cid = q.alloc_cid();
        sqe.cdw0 = (sqe.cdw0 & 0xFFFF) | ((cid as u32) << 16);
        let sq_idx = q.sq_tail;
        let sq_ptr = (q.sq.va as *mut NvmeSqe).wrapping_add(sq_idx);
        // SAFETY: `sq_idx < QUEUE_ENTRIES (32)` fits inside the 1-page (64-entry) DMA SQ.
        unsafe { write_volatile(sq_ptr, sqe) };
        q.sq_tail = (sq_idx + 1) % QUEUE_ENTRIES;
        self.ring_and_wait(use_io, &mut [cid], 2_000_000_000)
    }

    /// Submit one command or a wave of I/O commands. Drain the whole wave
    /// even on command errors so no DMA can outlive a successful wait.
    fn ring_and_wait(&mut self, use_io: bool, pending: &mut [u16], timeout_ns: u64) -> Option<NvmeCqe> {
        if self.offline || pending.is_empty() || pending.len() > self.wave_limit() {
            return None;
        }
        if use_io {
            self.io_waves += 1;
            self.peak_commands = self.peak_commands.max(pending.len());
        }
        let q = if use_io { &self.io } else { &self.admin };
        let qid = q.qid;
        let cq_db = self.caps.cq_head_doorbell(qid);
        let second_tail = if pending.len() > COMMANDS_PER_SQ {
            Some(self.second.as_ref()?.tail as u32)
        } else {
            None
        };
        fence(Ordering::SeqCst);
        self.w32(self.caps.sq_tail_doorbell(qid), q.sq_tail as u32);
        if let Some(tail) = second_tail {
            self.w32(self.caps.sq_tail_doorbell(2), tail);
            self.dual_waves += 1;
        }

        let deadline = sys::clock_ns().saturating_add(timeout_ns);
        let mut wi = [EventWaitItem {
            cap: self.irq_notif,
            kind: 0,
            user_data: 1,
            triggered_badge: 0,
        }];
        let mut remaining = pending.len();
        let mut first_error = None;
        loop {
            let q = if use_io { &mut self.io } else { &mut self.admin };
            let mut last = None;
            while remaining > 0 {
                fence(Ordering::SeqCst);
                let ptr = (q.cq.va as *const NvmeCqe).wrapping_add(q.cq_head);
                // SAFETY: the completion head wraps within the allocated DMA queue page.
                let cqe = unsafe { read_volatile(ptr) };
                if cqe.phase() != q.cq_phase {
                    break;
                }
                let retired = if use_io { cqe.retire_io(pending) } else { cqe.retire(qid, pending) };
                if !retired {
                    self.take_offline("unexpected command completion");
                    return None;
                }
                q.cq_head = (q.cq_head + 1) % q.cq_entries;
                if q.cq_head == 0 {
                    q.cq_phase = !q.cq_phase;
                }
                remaining -= 1;
                if !cqe.is_ok() && first_error.is_none() {
                    first_error = Some(cqe);
                }
                last = Some(cqe);
            }
            if last.is_some() {
                let head = q.cq_head as u32;
                self.w32(cq_db, head);
                let _ = sys::irq_ack(SLOT_HW_IRQ);
                if remaining == 0 {
                    return first_error.or(last);
                }
                continue;
            }
            let now = sys::clock_ns();
            if now >= deadline {
                self.take_offline("command timeout");
                return None;
            }
            wi[0].triggered_badge = 0;
            let _ = sys::event_wait(&mut wi, (deadline - now).min(10_000_000));
            let _ = sys::irq_ack(SLOT_HW_IRQ);
        }
    }

    fn init(
        bar_va: u64,
        bar_bytes: usize,
        irq_notif: CapId,
        target_cpu: u32,
        use_msix: bool,
    ) -> Option<(Self, IdentifyControllerInfo, IdentifyNamespaceInfo)> {
        let mut ctrl = Self {
            bar_va,
            vs_raw: 0,
            caps: NvmeCaps::decode(0),
            admin: NvmeQueuePair::new(0),
            io: NvmeQueuePair::new(1),
            second: None,
            io_waves: 0,
            dual_waves: 0,
            peak_commands: 0,
            prp_list: DmaBuf::alloc(COMMANDS_PER_SQ),
            data_buf: DmaBuf::alloc(MAX_TRANSFER_PAGES),
            irq_notif,
            lba_size: 512,
            max_cmd_bytes: MAX_TRANSFER_BYTES,
            offline: false,
        };
        let cap_raw = ctrl.r64(REG_CAP);
        let vs_raw = ctrl.r32(REG_VS);
        if cap_raw == 0 || cap_raw == u64::MAX {
            uprintln!("[nvmed] Invalid BAR0 CAP={cap_raw:#x}");
            return None;
        }
        ctrl.vs_raw = vs_raw;
        ctrl.caps = NvmeCaps::decode(cap_raw);
        if ctrl.caps.max_queue_entries < QUEUE_ENTRIES as u16 || ctrl.caps.mpsmin != 0
            || ctrl.caps.cq_head_doorbell(1) + 4 > bar_bytes
        {
            uprintln!("[nvmed] Unsupported queue size, page size or doorbell stride");
            return None;
        }
        uprintln!(
            "[nvmed] NVMe v{}.{} CAP: mqes={} dstrd={} to={}ms",
            (vs_raw >> 16) & 0xFFFF,
            (vs_raw >> 8) & 0xFF,
            ctrl.caps.max_queue_entries,
            ctrl.caps.dstrd,
            ctrl.caps.timeout_ms
        );

        ctrl.w32(REG_CC, 0);
        if !ctrl.wait_ready(false, ctrl.caps.timeout_ms.min(5000)) {
            uprintln!("[nvmed] Controller failed to clear CSTS.RDY");
            return None;
        }
        if !use_msix {
            ctrl.w32(REG_INTMS, 0xFFFF_FFFF);
            ctrl.w32(REG_INTMC, 1);
        }

        let qm1 = (QUEUE_ENTRIES - 1) as u32;
        ctrl.w32(REG_AQA, (qm1 << 16) | qm1);
        ctrl.w64(REG_ASQ, ctrl.admin.sq.pa);
        ctrl.w64(REG_ACQ, ctrl.admin.cq.pa);
        fence(Ordering::SeqCst);

        let _ = sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1, target_cpu);
        ctrl.w32(REG_CC, CC_ENABLE_DEFAULT);
        if !ctrl.wait_ready(true, ctrl.caps.timeout_ms.min(5000)) {
            uprintln!(
                "[nvmed] Controller failed to set CSTS.RDY (CSTS={:#x})",
                ctrl.r32(REG_CSTS)
            );
            return None;
        }

        let id_cqe = ctrl.submit_and_wait(false, NvmeSqe::identify_controller(1, ctrl.data_buf.pa))?;
        if !id_cqe.is_ok() {
            uprintln!("[nvmed] Identify Controller failed (status={:#x})", id_cqe.status_code());
            return None;
        }
        let mut id_raw = [0u8; 4096];
        // SAFETY: `ctrl.data_buf.va` maps 64 KiB DMA RAM populated by Identify Controller.
        unsafe {
            core::ptr::copy_nonoverlapping(ctrl.data_buf.va as *const u8, id_raw.as_mut_ptr(), 4096);
        }
        let ctrl_info = IdentifyControllerInfo::parse(&id_raw);
        ctrl.max_cmd_bytes = if ctrl_info.mdts == 0 {
            MAX_TRANSFER_BYTES
        } else {
            let min_page = 4096usize << (ctrl.caps.mpsmin.min(8) as usize);
            min_page
                .saturating_mul(1usize << ctrl_info.mdts.min(12))
                .clamp(4096, MAX_TRANSFER_BYTES)
        };

        let ns_cqe = ctrl.submit_and_wait(false, NvmeSqe::identify_namespace(2, 1, ctrl.data_buf.pa))?;
        if !ns_cqe.is_ok() {
            uprintln!("[nvmed] Identify Namespace 1 failed (status={:#x})", ns_cqe.status_code());
            return None;
        }
        // SAFETY: `ctrl.data_buf.va` maps 64 KiB DMA RAM populated by Identify Namespace 1.
        unsafe {
            core::ptr::copy_nonoverlapping(ctrl.data_buf.va as *const u8, id_raw.as_mut_ptr(), 4096);
        }
        let ns_info = IdentifyNamespaceInfo::parse(&id_raw)?;
        ctrl.lba_size = ns_info.lba_size;

        // Set Features must precede creation of any I/O queue. A rejected
        // request, a one-SQ grant or scarce DMA memory keeps the old path.
        // A timeout aborts initialization because DMA ownership is uncertain.
        if ctrl.caps.supports_second_sq(bar_bytes)
            && ctrl.submit_and_wait(false, NvmeSqe::request_two_sqs(0))?.granted_second_sq()
        {
            ctrl.io.cq_entries = 2 * QUEUE_ENTRIES;
        }
        let mut cq_cqe = ctrl.submit_and_wait(
            false,
            NvmeSqe::create_io_cq(3, 1, ctrl.io.cq_entries as u16, ctrl.io.cq.pa, 0),
        )?;
        if !cq_cqe.is_ok() && ctrl.io.cq_entries > QUEUE_ENTRIES {
            // SAFETY: a rejected Create CQ never enabled the ring. Zero
            // the still-private, one-page mapping before retrying CQ1.
            unsafe { core::ptr::write_bytes(ctrl.io.cq.va as *mut u8, 0, 4096) };
            ctrl.io.cq_entries = QUEUE_ENTRIES;
            cq_cqe = ctrl.submit_and_wait(
                false,
                NvmeSqe::create_io_cq(3, 1, QUEUE_ENTRIES as u16, ctrl.io.cq.pa, 0),
            )?;
        }
        if !cq_cqe.is_ok() {
            uprintln!("[nvmed] Create I/O CQ failed (status={:#x})", cq_cqe.status_code());
            return None;
        }
        let sq_cqe = ctrl.submit_and_wait(
            false,
            NvmeSqe::create_io_sq(4, 1, QUEUE_ENTRIES as u16, ctrl.io.sq.pa, 1),
        )?;
        if !sq_cqe.is_ok() {
            uprintln!("[nvmed] Create I/O SQ failed (status={:#x})", sq_cqe.status_code());
            return None;
        }
        // Reserve the extra SQ and PRP pages only once CQ1 and SQ1 exist.
        let second_dma = if ctrl.io.cq_entries > QUEUE_ENTRIES {
            DmaBuf::try_alloc(1 + COMMANDS_PER_SQ)
        } else {
            None
        };
        if let Some(dma) = second_dma {
            let sq = NvmeSqe::create_io_sq(5, 2, QUEUE_ENTRIES as u16, dma.pa, 1);
            let status = ctrl.submit_and_wait(false, sq)?;
            if status.is_ok() {
                ctrl.second = Some(ExtraQueue { dma, tail: 0 });
            } else {
                dma.release_rejected();
                uprintln!("[nvmed] SQ2 rejected (status={:#x}), using SQ1", status.status_code());
            }
        }
        uprintln!("[nvmed] I/O queues: sq={} cq=1 wave_limit={}", 1 + ctrl.second.is_some() as usize, ctrl.wave_limit());

        Some((ctrl, ctrl_info, ns_info))
    }

    fn read_smart_log(&mut self) -> Option<SmartHealthLog> {
        let cqe = self.submit_and_wait(false, NvmeSqe::get_smart_log(0, self.data_buf.pa))?;
        if !cqe.is_ok() {
            return None;
        }
        let mut raw = [0u8; 512];
        // SAFETY: `self.data_buf.va` maps 64 KiB DMA RAM populated with the 512-byte SMART log.
        unsafe {
            core::ptr::copy_nonoverlapping(self.data_buf.va as *const u8, raw.as_mut_ptr(), 512);
        }
        Some(SmartHealthLog::parse(&raw))
    }

    fn read_gpt(&mut self, sectors: u64, lba: u64, dst: &mut [u8]) -> bool {
        let count = dst.len() / 512;
        if !dst.len().is_multiple_of(512) || dst.len() > MAX_TRANSFER_BYTES
            || lba.checked_add(count as u64).is_none_or(|end| end > sectors)
            || !self.read_lbas(lba, count as u16)
        {
            return false;
        }
        // SAFETY: a completed read filled exactly dst.len() bytes of the
        // separate controller-owned DMA buffer.
        unsafe {
            core::ptr::copy_nonoverlapping(self.data_buf.va as *const u8, dst.as_mut_ptr(), dst.len());
        }
        true
    }

    fn read_lbas(&mut self, slba: u64, count: u16) -> bool {
        let lba_sz = self.lba_size as usize;
        let total_bytes = (count as usize).saturating_mul(lba_sz);
        if self.offline || total_bytes == 0 || total_bytes > MAX_TRANSFER_BYTES {
            return false;
        }
        let max_lbas = (self.max_cmd_bytes / lba_sz).max(1);
        if (count as usize) <= max_lbas {
            // Fast single-command path.
            // SAFETY: `self.prp_list.va` maps 16 DMA pages (512 u64 entries in page 0) exclusively owned by `self`.
            let prp_slice =
                unsafe { core::slice::from_raw_parts_mut(self.prp_list.va as *mut u64, 512) };
            let (prp1, prp2) = build_prp_contig(self.data_buf.pa, total_bytes, self.prp_list.pa, prp_slice);
            let sqe = NvmeSqe::nvm_read(0, 1, prp1, prp2, slba, count);
            return self.submit_and_wait(true, sqe).is_some_and(|c| c.is_ok());
        }
        // Multi-chunk read exceeding controller `MDTS`: submit all chunks in one doorbell wave.
        self.io_lbas_batch(false, &[(slba, count, 0)])
    }

    fn write_lbas(&mut self, slba: u64, count: u16) -> bool {
        let lba_sz = self.lba_size as usize;
        let total_bytes = (count as usize).saturating_mul(lba_sz);
        if self.offline || total_bytes == 0 || total_bytes > MAX_TRANSFER_BYTES {
            return false;
        }
        let max_lbas = (self.max_cmd_bytes / lba_sz).max(1);
        if (count as usize) <= max_lbas {
            // SAFETY: `self.prp_list.va` maps 16 DMA pages (512 u64 entries in page 0) exclusively owned by `self`.
            let prp_slice =
                unsafe { core::slice::from_raw_parts_mut(self.prp_list.va as *mut u64, 512) };
            let (prp1, prp2) = build_prp_contig(self.data_buf.pa, total_bytes, self.prp_list.pa, prp_slice);
            let sqe = NvmeSqe::nvm_write(0, 1, prp1, prp2, slba, count);
            return self.submit_and_wait(true, sqe).is_some_and(|c| c.is_ok());
        }
        self.io_lbas_batch(true, &[(slba, count, 0)])
    }

    /// The first sixteen commands share a doorbell. Only a larger wave
    /// rings SQ2. Drain the common completion ring before reusing any PRP.
    fn write_lbas_batch(&mut self, runs: &[(u64, u16, usize)]) -> bool {
        self.io_lbas_batch(true, runs)
    }

    fn io_lbas_batch(&mut self, is_write: bool, runs: &[(u64, u16, usize)]) -> bool {
        if runs.is_empty() {
            return true;
        }
        let lba_sz = self.lba_size as usize;
        let max_lbas = (self.max_cmd_bytes / lba_sz).max(1);
        let limit = self.wave_limit();
        let mut wave_cids = [0u16; MAX_BATCH_RUNS];
        let mut wave_len = 0usize;
        let flush_wave = |ctrl: &mut Self, cids: &mut [u16]| {
            ctrl.ring_and_wait(true, cids, 4_000_000_000).is_some_and(|c| c.is_ok())
        };

        for &(slba, total_lbas, base_off) in runs {
            let total_bytes = (total_lbas as usize).saturating_mul(lba_sz);
            if total_bytes == 0 || base_off.saturating_add(total_bytes) > MAX_TRANSFER_BYTES {
                return false;
            }
            let mut done = 0usize;
            while done < total_lbas as usize {
                if wave_len == limit {
                    if !flush_wave(self, &mut wave_cids[..wave_len]) {
                        return false;
                    }
                    wave_len = 0;
                }
                let step_lbas = (total_lbas as usize - done).min(max_lbas);
                let step_bytes = step_lbas * lba_sz;
                let buf_pa = self.data_buf.pa + (base_off + done * lba_sz) as u64;
                let cid = self.io.alloc_cid();
                let (sq, tail, lists, page) = if wave_len < COMMANDS_PER_SQ {
                    (self.io.sq.va, &mut self.io.sq_tail, &self.prp_list, wave_len)
                } else {
                    let Some(second) = self.second.as_mut() else { return false };
                    (second.dma.va, &mut second.tail, &second.dma, 1 + wave_len - COMMANDS_PER_SQ)
                };
                let prp_va = lists.va + (page * 4096) as u64;
                let prp_pa = lists.pa + (page * 4096) as u64;
                // SAFETY: each command owns page 0..15 in SQ1's PRP allocation
                // or page 1..16 in SQ2's allocation until the whole wave completes.
                let prp_slice = unsafe { core::slice::from_raw_parts_mut(prp_va as *mut u64, 512) };
                let (prp1, prp2) = build_prp_contig(buf_pa, step_bytes, prp_pa, prp_slice);
                let sqe = if is_write {
                    NvmeSqe::nvm_write(cid, 1, prp1, prp2, slba + done as u64, step_lbas as u16)
                } else {
                    NvmeSqe::nvm_read(cid, 1, prp1, prp2, slba + done as u64, step_lbas as u16)
                };
                let sq_idx = *tail;
                let sq_ptr = (sq as *mut NvmeSqe).wrapping_add(sq_idx);
                // SAFETY: `sq_idx < QUEUE_ENTRIES (32)` fits inside the 1-page DMA SQ.
                unsafe { write_volatile(sq_ptr, sqe) };
                *tail = (sq_idx + 1) % QUEUE_ENTRIES;
                wave_cids[wave_len] = cid;
                wave_len += 1;
                done += step_lbas;
            }
        }
        flush_wave(self, &mut wave_cids[..wave_len])
    }

    fn flush_media(&mut self) -> bool {
        self.submit_and_wait(true, NvmeSqe::nvm_flush(0, 1))
            .is_some_and(|c| c.is_ok())
    }
}

struct NvmeCounters {
    r_ops: u64,
    w_ops: u64,
    f_ops: u64,
    r_sec: u64,
    w_sec: u64,
    peak_batch_runs: usize,
}

fn format_proc_nvme(
    ctrl: &mut NvmeController,
    ci: &IdentifyControllerInfo,
    ni: &IdentifyNamespaceInfo,
    parts: &[GptPartInfo],
    bounds_opt: Option<GptPartitionBounds>,
    cnt: &NvmeCounters,
) -> String {
    let size_gib = ni.nsze.saturating_mul(ni.lba_size as u64) >> 30;
    let mut s = format!(
        "model: {}\nserial: {}\nfirmware: {}\nnvme_version: {}.{}\nns1_lbas: {}\nlba_bytes: {}\nsize_gib: {}\n",
        ci.model_str(),
        ci.serial_str(),
        ci.firmware_str(),
        (ctrl.vs_raw >> 16) & 0xFFFF,
        (ctrl.vs_raw >> 8) & 0xFF,
        ni.nsze,
        ni.lba_size,
        size_gib,
    );
    if let Some(smart) = ctrl.read_smart_log() {
        s.push_str(&format!(
            "smart_temp_c: {}\nsmart_avail_spare_pct: {}\nsmart_percent_used: {}\nsmart_data_read_gib: {}\nsmart_data_written_gib: {}\nsmart_power_cycles: {}\nsmart_power_on_hours: {}\nsmart_unsafe_shutdowns: {}\nsmart_media_errors: {}\n",
            smart.temp_celsius(),
            smart.avail_spare_pct,
            smart.percent_used,
            SmartHealthLog::data_units_gib(smart.data_units_read),
            SmartHealthLog::data_units_gib(smart.data_units_written),
            smart.power_cycles,
            smart.power_on_hours,
            smart.unsafe_shutdowns,
            smart.media_errors,
        ));
    }
    s.push_str(&format!(
        "io_submission_queues: {}\nio_waves: {}\nio_dual_waves: {}\nio_peak_commands: {}\nio_peak_batch_runs: {}\n",
        1 + ctrl.second.is_some() as usize, ctrl.io_waves, ctrl.dual_waves, ctrl.peak_commands,
        cnt.peak_batch_runs,
    ));
    s.push_str(&format!(
        "io_read_ops: {}\nio_write_ops: {}\nio_flush_ops: {}\nio_read_sectors: {}\nio_write_sectors: {}\ngpt_partitions: {}\n",
        cnt.r_ops,
        cnt.w_ops,
        cnt.f_ops,
        cnt.r_sec,
        cnt.w_sec,
        parts.len(),
    ));
    for (index, p) in parts.iter().enumerate() {
        let selected = Some(p.bounds()) == bounds_opt;
        if index >= MAX_DISPLAY_PARTS && !selected {
            continue;
        }
        let mib = p.size_bytes() >> 20;
        let mode = if selected { "rw" } else if bounds_opt.is_some() { "unavailable" } else { "ro" };
        s.push_str(&format!(
            "nvme0n1p{}: lba={}..={} size_mib={} mode={} label={:?}\n",
            p.part_num,
            p.first_lba,
            p.last_lba,
            mib,
            mode,
            p.name
        ));
    }
    if let Some(b) = bounds_opt {
        s.push_str(&format!(
            "root_partition: lba={}..={} ({} MiB, read/write)\n",
            b.first_lba,
            b.last_lba,
            b.sector_count.saturating_mul(ni.lba_size as u64) >> 20
        ));
    } else {
        s.push_str("root_partition: none (namespace read-only)\n");
    }
    s
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);

    let irq_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("nvmed notif");
    let scratch_va = heap::reserve_va_range((SCRATCH_SHM_PAGES * 4096) as u64);

    let mut ctrl_opt: Option<NvmeController> = None;
    let mut ctrl_info_opt: Option<IdentifyControllerInfo> = None;
    let mut ns_info_opt: Option<IdentifyNamespaceInfo> = None;
    let mut bounds_opt: Option<GptPartitionBounds> = None;
    let mut gpt_parts = Vec::new();

    if cfg.hw_present != 0 && cfg.bar_phys != 0 {
        let bar_pages = cfg.bar_size.max(16384).div_ceil(4096);
        let bar_va = heap::reserve_va_range(bar_pages * 4096);
        sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG, bar_va, bar_pages).expect("nvmed: map BAR0");

        if let Some((mut ctrl, ci, ni)) =
            NvmeController::init(bar_va, (bar_pages * 4096) as usize, irq_notif, cfg.target_cpu, cfg.use_msix != 0)
        {
            let size_gib = ni.nsze.saturating_mul(ni.lba_size as u64) >> 30;
            uprintln!(
                "[nvmed] Online on CPU {} (irq={}): model=\"{}\" serial=\"{}\" fw=\"{}\" ns1={} LBAs x {}B ({} GiB)",
                cfg.target_cpu,
                cfg.irq_num,
                ci.model_str(),
                ci.serial_str(),
                ci.firmware_str(),
                ni.nsze,
                ni.lba_size,
                size_gib
            );
            if let Some(smart) = ctrl.read_smart_log() {
                uprintln!(
                    "[nvmed] SMART/Health: temp={}C spare={}% wear={}% hours={} media_errors={}",
                    smart.temp_celsius(),
                    smart.avail_spare_pct,
                    smart.percent_used,
                    smart.power_on_hours,
                    smart.media_errors
                );
            }

            if !ctrl.offline && ni.lba_size == 512 {
                let mut read = |lba, dst: &mut [u8]| ctrl.read_gpt(ni.nsze, lba, dst);
                if let Ok(table) = read_disk_table(ni.nsze, &mut read) {
                    if let Ok(guid) = sys::root_partition_guid() {
                        bounds_opt = table.internal_root_partition(InternalDrive::Nvme, guid, read);
                    }
                    gpt_parts = table.partitions;
                }
            }
            if let Some(b) = bounds_opt {
                uprintln!(
                    "[nvmed] Root partition (LBA {}..={}, {} MiB, read/write)",
                    b.first_lba,
                    b.last_lba,
                    (b.sector_count * 512) >> 20
                );
            } else if !ctrl.offline {
                uprintln!(
                    "[nvmed] No matching root partition, namespace read-only"
                );
            }
            ctrl_opt = Some(ctrl);
            ctrl_info_opt = Some(ci);
            ns_info_opt = Some(ni);
        }
    }

    let ns_sectors = ns_info_opt.map_or(0, |n| n.nsze);
    let capacity_sectors = bounds_opt.map_or(ns_sectors, |b| b.sector_count);
    let lba_bytes = ns_info_opt.map_or(512, |n| n.lba_size) as u64;
    let writable_flag = if bounds_opt.is_some() { (1u64 << 40) | BLK_INFO_PARTITION } else { 0 };
    let live = cfg.hw_present & corgos_servers::STORAGE_LIVE != 0 && lba_bytes == 512;
    let mut installer = InstallWindow::default();
    let mut cnt = NvmeCounters {
        r_ops: 0,
        w_ops: 0,
        f_ops: 0,
        r_sec: 0,
        w_sec: 0,
        peak_batch_runs: 0,
    };

    signal_daemon_ready();

    loop {
        let Ok((msg, reply_cap)) = sys::ipc_recv(SLOT_SVC_EP) else {
            continue;
        };
        let mut reply = IpcMsg::default();
        let op = msg.tag;
        let client_shm = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
        let online = ctrl_opt.as_ref().is_some_and(|ctrl| !ctrl.offline);
        if op == PosixOp::BlkInfo as u64 && msg.words[0] & PREVIEW != 0 {
            if let Some(ctrl) = ctrl_opt.as_mut().filter(|_| online && live) {
                if let Some(id) = installer.open(msg.words[0], sys::clock_ns(), ns_sectors,
                    |lba, dst| ctrl.read_gpt(ns_sectors, lba, dst))
                {
                    reply.tag = id;
                    reply.words[0] = ns_sectors;
                    reply.words[1] = lba_bytes | (3u64 << 32);
                }
            }
        } else if op == PosixOp::BlkInfo as u64 {
            reply.words[0] = if online { capacity_sectors } else { 0 };
            reply.words[1] = lba_bytes | (3u64 << 32) | if online { writable_flag } else { 0 };
            // vfsd caches this across driver restarts. The IPC limit is
            // independent of how many commands this controller can issue.
            if online {
                reply.words[1] |= BLK_INFO_BATCH32;
            }
            reply.words[2] = cnt.r_ops;
            reply.words[3] = cnt.w_ops;
            reply.words[4] = cnt.r_sec;
            reply.words[5] = cnt.w_sec;
        } else if !online {
            // Reject before mapping or copying client data into controller DMA.
            reply.words[0] = (-ENODEV as i64) as u64;
        } else if op == PosixOp::BlkFlush as u64 {
            let id = msg.words[0];
            let install = id & PREVIEW != 0;
            if install && (!live || !installer.active(id)) {
                reply.words[0] = (-ENODEV as i64) as u64;
            } else if let Some(ctrl) = ctrl_opt.as_mut().filter(|_| install || bounds_opt.is_some()) {
                if ctrl.flush_media() {
                    cnt.f_ops += 1;
                    reply.words[0] = 0;
                } else {
                    reply.words[0] = (-EIO as i64) as u64;
                }
            } else {
                reply.words[0] = 0;
            }
        } else if op == PosixOp::BlkProcInfo as u64 {
            if let (Some(ctrl), Some(ci), Some(ni)) =
                (ctrl_opt.as_mut(), ctrl_info_opt.as_ref(), ns_info_opt.as_ref())
            {
                let text = format_proc_nvme(
                    ctrl,
                    ci,
                    ni,
                    &gpt_parts,
                    bounds_opt,
                    &cnt,
                );
                let n = text.len().min(MAX_TRANSFER_BYTES);
                if client_shm != 0 && n > 0 {
                    let pages = n.div_ceil(4096).clamp(1, MAX_TRANSFER_PAGES) as u64;
                    if sys::vm_map(
                        CAP_SELF_ASPACE,
                        client_shm,
                        scratch_va,
                        VmPerms::READ | VmPerms::WRITE,
                        pages,
                    )
                    .is_ok()
                    {
                        // SAFETY: `scratch_va` maps `client_shm` RW for `pages * 4096 >= n` bytes.
                        unsafe {
                            core::ptr::copy_nonoverlapping(text.as_ptr(), scratch_va as *mut u8, n);
                        }
                        let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                        reply.words[0] = n as u64;
                    } else {
                        reply.words[0] = (-EIO as i64) as u64;
                    }
                } else {
                    reply.words[0] = 0;
                }
            } else {
                reply.words[0] = (-ENODEV as i64) as u64;
            }
        } else if op == PosixOp::BlkRead as u64 || op == PosixOp::BlkWrite as u64 {
            let is_write = op == PosixOp::BlkWrite as u64;
            let rel_lba = msg.words[0];
            let sec_cnt = msg.words[1] as usize;
            let abs_lba_opt = if sec_cnt == 0 || sec_cnt > MAX_TRANSFER_BYTES / lba_bytes as usize {
                None
            } else if msg.words[2] & PREVIEW != 0 {
                (live && installer.permits(msg.words[2], is_write, rel_lba, sec_cnt as u64)
                    && rel_lba.checked_add(sec_cnt as u64).is_some_and(|end| end <= ns_sectors))
                    .then_some(rel_lba)
            } else if let Some(bounds) = bounds_opt {
                bounds.checked_phys_lba(rel_lba, sec_cnt as u64)
            } else if !is_write {
                rel_lba
                    .checked_add(sec_cnt as u64)
                    .filter(|&end| end <= ns_sectors)
                    .map(|_| rel_lba)
            } else {
                None
            };
            if let (Some(ctrl), Some(abs_lba)) = (ctrl_opt.as_mut(), abs_lba_opt) {
                if client_shm != 0 {
                    let bytes = sec_cnt * lba_bytes as usize;
                    let pages = bytes.div_ceil(4096).clamp(1, MAX_TRANSFER_PAGES) as u64;
                    let perms = if is_write {
                        VmPerms::READ
                    } else {
                        VmPerms::READ | VmPerms::WRITE
                    };
                    if sys::vm_map(CAP_SELF_ASPACE, client_shm, scratch_va, perms, pages).is_ok() {
                        let ok = if is_write {
                            // SAFETY: `scratch_va` maps `client_shm` readable and `ctrl.data_buf.va` is distinct DMA RAM.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    scratch_va as *const u8,
                                    ctrl.data_buf.va as *mut u8,
                                    bytes,
                                );
                            }
                            let w = ctrl.write_lbas(abs_lba, sec_cnt as u16);
                            if w {
                                cnt.w_ops += 1;
                                cnt.w_sec += sec_cnt as u64;
                            }
                            w
                        } else {
                            let r = ctrl.read_lbas(abs_lba, sec_cnt as u16);
                            if r {
                                // SAFETY: `ctrl.data_buf.va` holds `bytes` read by NVMe DMA into distinct `scratch_va`.
                                unsafe {
                                    core::ptr::copy_nonoverlapping(
                                        ctrl.data_buf.va as *const u8,
                                        scratch_va as *mut u8,
                                        bytes,
                                    );
                                }
                                cnt.r_ops += 1;
                                cnt.r_sec += sec_cnt as u64;
                            }
                            r
                        };
                        let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                        reply.words[0] = if ok { bytes as u64 } else { (-EIO as i64) as u64 };
                    } else {
                        reply.words[0] = (-EIO as i64) as u64;
                    }
                } else {
                    reply.words[0] = (-EIO as i64) as u64;
                }
            } else {
                reply.words[0] = if is_write || bounds_opt.is_some() {
                    (-EROFS as i64) as u64
                } else {
                    (-ENODEV as i64) as u64
                };
            }
        } else if op == PosixOp::BlkWriteBatch as u64 {
            let run_cnt = msg.words[0] as usize;
            let data_bytes = msg.words[1] as usize;
            if let (Some(ctrl), Some(bounds)) = (ctrl_opt.as_mut(), bounds_opt) {
                if client_shm != 0 && (1..=MAX_BATCH_RUNS).contains(&run_cnt) && (1..=MAX_TRANSFER_BYTES).contains(&data_bytes) {
                    let pages = (1 + data_bytes.div_ceil(4096)).min(SCRATCH_SHM_PAGES) as u64;
                    if sys::vm_map(CAP_SELF_ASPACE, client_shm, scratch_va, VmPerms::READ, pages)
                        .is_ok()
                    {
                        let mut confined = [(0u64, 0u16, 0usize); MAX_BATCH_RUNS];
                        let mut valid_all = true;
                        let mut tot_secs = 0u64;
                        let mut next_lba = 0u64;
                        for (i, dst) in confined.iter_mut().take(run_cnt).enumerate() {
                            // SAFETY: page zero holds at most 32 readable `BlkBatchRun` entries.
                            let r = unsafe {
                                core::ptr::read_unaligned(
                                    (scratch_va as *const BlkBatchRun).add(i),
                                )
                            };
                            let sc = r.sector_count as usize;
                            let bo = r.byte_offset as usize;
                            let rbytes = sc.saturating_mul(lba_bytes as usize);
                            if sc == 0
                                || sc > (u16::MAX as usize)
                                || r.rel_lba < next_lba
                                || !bo.is_multiple_of(4096)
                                || bo != (tot_secs * lba_bytes) as usize
                                || bo.saturating_add(rbytes) > data_bytes
                            {
                                valid_all = false;
                                break;
                            }
                            if let Some(abs_lba) = bounds.checked_phys_lba(r.rel_lba, sc as u64) {
                                *dst = (abs_lba, sc as u16, bo);
                                tot_secs += sc as u64;
                                next_lba = r.rel_lba + sc as u64;
                            } else {
                                valid_all = false;
                                break;
                            }
                        }
                        valid_all &= tot_secs * lba_bytes == data_bytes as u64;
                        let ok = if valid_all {
                            // SAFETY: `scratch_va + 4096` maps `data_bytes <= MAX_TRANSFER_BYTES` readable, distinct from `ctrl.data_buf.va`.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    (scratch_va + 4096) as *const u8,
                                    ctrl.data_buf.va as *mut u8,
                                    data_bytes,
                                );
                            }
                            let w = ctrl.write_lbas_batch(&confined[..run_cnt]);
                            if w {
                                cnt.w_ops += run_cnt as u64;
                                cnt.w_sec += tot_secs;
                                cnt.peak_batch_runs = cnt.peak_batch_runs.max(run_cnt);
                            }
                            w
                        } else {
                            false
                        };
                        let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                        reply.words[0] = if !valid_all {
                            (-EROFS as i64) as u64
                        } else if ok {
                            data_bytes as u64
                        } else {
                            (-EIO as i64) as u64
                        };
                    } else {
                        reply.words[0] = (-EIO as i64) as u64;
                    }
                } else {
                    reply.words[0] = (-EIO as i64) as u64;
                }
            } else {
                reply.words[0] = (-EROFS as i64) as u64;
            }
        } else {
            reply.words[0] = (-ENOSYS as i64) as u64;
        }
        for &cap in msg.caps.iter().take(msg.cap_count as usize) {
            let _ = sys::cap_delete(cap);
        }
        let _ = sys::ipc_reply(reply_cap, &reply);
    }
}
