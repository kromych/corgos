//! Userspace NVMe 1.4 PCIe storage driver (`nvmed`).
//!
//! Brings up an NVMe controller over mapped BAR0 MMIO + MSI-X/MSI interrupts, executes
//! `Identify Controller` (CNS=1), `Identify Namespace 1` (CNS=0), `Get Log Page` (SMART /
//! Health LID=0x02) and creates I/O queues. Reads and writes use partition-relative
//! LBAs when a validated root is selected. Otherwise the namespace is available
//! for bounded read-only inspection and all writes fail with `-EROFS`.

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
use corgos_abi::posix::{BlkBatchRun, PosixOp, BLK_INFO_PARTITION, EIO, ENODEV, ENOSYS, EROFS};
use corgos_abi::vm::VmPerms;
use corgos_fs::gpt::{read_disk_table, GptPartInfo, GptPartitionBounds, InternalDrive};
use corgos_nvme::{
    build_prp_contig,
    IdentifyControllerInfo, IdentifyNamespaceInfo, NvmeCaps, NvmeCqe, NvmeSqe, SmartHealthLog,
    CC_ENABLE_DEFAULT, CSTS_CFS, CSTS_RDY, REG_ACQ, REG_AQA, REG_ASQ, REG_CAP, REG_CC, REG_CSTS,
    REG_INTMC, REG_INTMS, REG_VS,
};
use corgos_servers::{read_boot_config, signal_daemon_ready, SLOT_HW_IRQ, SLOT_HW_REG, SLOT_SVC_EP};
use libcorgo::{heap, sys, uprintln};

const QUEUE_ENTRIES: usize = 32;
const MAX_TRANSFER_BYTES: usize = 524_288;
const MAX_TRANSFER_PAGES: usize = MAX_TRANSFER_BYTES / 4096;
const MAX_BATCH_RUNS: usize = 16;
const SCRATCH_SHM_PAGES: usize = MAX_TRANSFER_PAGES + 1; // 1 header page + payload pages
const MAX_DISPLAY_PARTS: usize = 16;

struct DmaBuf {
    va: u64,
    pa: u64,
    #[allow(dead_code)]
    cap: CapId,
}

impl DmaBuf {
    fn alloc(pages: usize) -> Self {
        let (cap, pa) = sys::dma_alloc(pages).expect("nvmed dma_alloc");
        let va = heap::reserve_va_range((pages * 4096) as u64);
        sys::vm_map(
            CAP_SELF_ASPACE,
            cap,
            va,
            VmPerms::READ | VmPerms::WRITE,
            pages as u64,
        )
        .expect("nvmed map dma");
        Self { va, pa, cap }
    }
}

struct NvmeQueuePair {
    qid: u16,
    sq: DmaBuf,
    cq: DmaBuf,
    sq_tail: usize,
    cq_head: usize,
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

struct NvmeController {
    bar_va: u64,
    vs_raw: u32,
    caps: NvmeCaps,
    admin: NvmeQueuePair,
    io: NvmeQueuePair,
    prp_list: DmaBuf,
    data_buf: DmaBuf,
    irq_notif: CapId,
    lba_size: u32,
    max_cmd_bytes: usize,
}

impl NvmeController {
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

    fn submit_and_wait(&mut self, use_io: bool, mut sqe: NvmeSqe) -> Option<NvmeCqe> {
        let q = if use_io { &mut self.io } else { &mut self.admin };
        let cid = q.alloc_cid();
        sqe.cdw0 = (sqe.cdw0 & 0xFFFF) | ((cid as u32) << 16);
        let sq_idx = q.sq_tail;
        let sq_ptr = (q.sq.va as *mut NvmeSqe).wrapping_add(sq_idx);
        // SAFETY: `sq_idx < QUEUE_ENTRIES (32)` fits inside the 1-page (64-entry) DMA SQ.
        unsafe { write_volatile(sq_ptr, sqe) };
        fence(Ordering::SeqCst);
        q.sq_tail = (sq_idx + 1) % QUEUE_ENTRIES;
        let tail_val = q.sq_tail as u32;
        let sq_db = self.caps.sq_tail_doorbell(q.qid);
        let cq_db = self.caps.cq_head_doorbell(q.qid);
        let cq_va = q.cq.va;
        let mut cq_head = q.cq_head;
        let mut cq_phase = q.cq_phase;

        self.w32(sq_db, tail_val);

        let deadline = sys::clock_ns().saturating_add(2_000_000_000);
        let mut wi = [EventWaitItem {
            cap: self.irq_notif,
            kind: 0,
            user_data: 1,
            triggered_badge: 0,
        }];
        loop {
            fence(Ordering::SeqCst);
            let cqe_ptr = (cq_va as *const NvmeCqe).wrapping_add(cq_head);
            // SAFETY: `cq_head < QUEUE_ENTRIES (32)` fits inside the 1-page DMA CQ.
            let cqe = unsafe { read_volatile(cqe_ptr) };
            if cqe.phase() == cq_phase {
                cq_head = (cq_head + 1) % QUEUE_ENTRIES;
                if cq_head == 0 {
                    cq_phase = !cq_phase;
                }
                self.w32(cq_db, cq_head as u32);
                let _ = sys::irq_ack(SLOT_HW_IRQ);
                let q = if use_io { &mut self.io } else { &mut self.admin };
                q.cq_head = cq_head;
                q.cq_phase = cq_phase;
                if cqe.cid == cid {
                    return Some(cqe);
                }
                continue;
            }
            let now = sys::clock_ns();
            if now >= deadline {
                return None;
            }
            wi[0].triggered_badge = 0;
            let _ = sys::event_wait(&mut wi, (deadline - now).min(10_000_000));
            let _ = sys::irq_ack(SLOT_HW_IRQ);
        }
    }

    fn init(
        bar_va: u64,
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
            prp_list: DmaBuf::alloc(MAX_BATCH_RUNS),
            data_buf: DmaBuf::alloc(MAX_TRANSFER_PAGES),
            irq_notif,
            lba_size: 512,
            max_cmd_bytes: MAX_TRANSFER_BYTES,
        };
        let cap_raw = ctrl.r64(REG_CAP);
        let vs_raw = ctrl.r32(REG_VS);
        if cap_raw == 0 || cap_raw == u64::MAX {
            uprintln!("[nvmed] Invalid BAR0 CAP={cap_raw:#x}");
            return None;
        }
        ctrl.vs_raw = vs_raw;
        ctrl.caps = NvmeCaps::decode(cap_raw);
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

        let cq_cqe = ctrl.submit_and_wait(
            false,
            NvmeSqe::create_io_cq(3, 1, QUEUE_ENTRIES as u16, ctrl.io.cq.pa, 0),
        )?;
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

    fn read_lbas(&mut self, slba: u64, count: u16) -> bool {
        let lba_sz = self.lba_size as usize;
        let total_bytes = (count as usize).saturating_mul(lba_sz);
        if total_bytes == 0 || total_bytes > MAX_TRANSFER_BYTES {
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
        if total_bytes == 0 || total_bytes > MAX_TRANSFER_BYTES {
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

    /// Submit up to `MAX_BATCH_RUNS` NVMe write commands (`(abs_lba, sector_count, buf_byte_off)`)
    /// into the I/O SQ with a single doorbell write and wait on IRQ notification for all CQEs.
    fn write_lbas_batch(&mut self, runs: &[(u64, u16, usize)]) -> bool {
        self.io_lbas_batch(true, runs)
    }

    fn io_lbas_batch(&mut self, is_write: bool, runs: &[(u64, u16, usize)]) -> bool {
        if runs.is_empty() {
            return true;
        }
        let lba_sz = self.lba_size as usize;
        let max_lbas = (self.max_cmd_bytes / lba_sz).max(1);
        // Flatten into NVMe commands respecting `max_cmd_bytes`, submitting waves of up to `MAX_BATCH_RUNS`.
        let mut wave_cids = [0u16; MAX_BATCH_RUNS];
        let mut wave_seen = [false; MAX_BATCH_RUNS];
        let mut wave_len = 0usize;

        let flush_wave = |ctrl: &mut Self,
                          cids: &[u16; MAX_BATCH_RUNS],
                          seen: &mut [bool; MAX_BATCH_RUNS],
                          count: usize|
         -> bool {
            if count == 0 {
                return true;
            }
            fence(Ordering::SeqCst);
            let sq_db = ctrl.caps.sq_tail_doorbell(ctrl.io.qid);
            let cq_db = ctrl.caps.cq_head_doorbell(ctrl.io.qid);
            ctrl.w32(sq_db, ctrl.io.sq_tail as u32);

            let deadline = sys::clock_ns().saturating_add(4_000_000_000);
            let mut wi = [EventWaitItem {
                cap: ctrl.irq_notif,
                kind: 0,
                user_data: 1,
                triggered_badge: 0,
            }];
            let mut remaining = count;
            let mut all_ok = true;
            while remaining > 0 {
                fence(Ordering::SeqCst);
                let mut drained = 0usize;
                loop {
                    let cqe_ptr = (ctrl.io.cq.va as *const NvmeCqe).wrapping_add(ctrl.io.cq_head);
                    // SAFETY: `ctrl.io.cq_head < QUEUE_ENTRIES (32)` fits inside the 1-page DMA CQ.
                    let cqe = unsafe { read_volatile(cqe_ptr) };
                    if cqe.phase() != ctrl.io.cq_phase {
                        break;
                    }
                    ctrl.io.cq_head = (ctrl.io.cq_head + 1) % QUEUE_ENTRIES;
                    if ctrl.io.cq_head == 0 {
                        ctrl.io.cq_phase = !ctrl.io.cq_phase;
                    }
                    drained += 1;
                    for i in 0..count {
                        if !seen[i] && cids[i] == cqe.cid {
                            seen[i] = true;
                            remaining -= 1;
                            if !cqe.is_ok() {
                                all_ok = false;
                            }
                            break;
                        }
                    }
                }
                if drained > 0 {
                    ctrl.w32(cq_db, ctrl.io.cq_head as u32);
                    let _ = sys::irq_ack(SLOT_HW_IRQ);
                    continue;
                }
                let now = sys::clock_ns();
                if now >= deadline {
                    return false;
                }
                wi[0].triggered_badge = 0;
                let _ = sys::event_wait(&mut wi, (deadline - now).min(10_000_000));
                let _ = sys::irq_ack(SLOT_HW_IRQ);
            }
            all_ok
        };

        for &(slba, total_lbas, base_off) in runs {
            let total_bytes = (total_lbas as usize).saturating_mul(lba_sz);
            if total_bytes == 0 || base_off.saturating_add(total_bytes) > MAX_TRANSFER_BYTES {
                return false;
            }
            let mut done = 0usize;
            while done < total_lbas as usize {
                if wave_len == MAX_BATCH_RUNS {
                    if !flush_wave(self, &wave_cids, &mut wave_seen, wave_len) {
                        return false;
                    }
                    wave_len = 0;
                    wave_seen = [false; MAX_BATCH_RUNS];
                }
                let step_lbas = (total_lbas as usize - done).min(max_lbas);
                let step_bytes = step_lbas * lba_sz;
                let buf_pa = self.data_buf.pa + (base_off + done * lba_sz) as u64;
                let prp_va = self.prp_list.va + (wave_len * 4096) as u64;
                let prp_pa = self.prp_list.pa + (wave_len * 4096) as u64;
                // SAFETY: `wave_len < MAX_BATCH_RUNS` indexes a dedicated 4 KiB page in `self.prp_list`.
                let prp_slice = unsafe { core::slice::from_raw_parts_mut(prp_va as *mut u64, 512) };
                let (prp1, prp2) = build_prp_contig(buf_pa, step_bytes, prp_pa, prp_slice);
                let cid = self.io.alloc_cid();
                let sqe = if is_write {
                    NvmeSqe::nvm_write(cid, 1, prp1, prp2, slba + done as u64, step_lbas as u16)
                } else {
                    NvmeSqe::nvm_read(cid, 1, prp1, prp2, slba + done as u64, step_lbas as u16)
                };
                let sq_idx = self.io.sq_tail;
                let sq_ptr = (self.io.sq.va as *mut NvmeSqe).wrapping_add(sq_idx);
                // SAFETY: `sq_idx < QUEUE_ENTRIES (32)` fits inside the 1-page DMA SQ.
                unsafe { write_volatile(sq_ptr, sqe) };
                self.io.sq_tail = (sq_idx + 1) % QUEUE_ENTRIES;
                wave_cids[wave_len] = cid;
                wave_len += 1;
                done += step_lbas;
            }
        }
        flush_wave(self, &wave_cids, &mut wave_seen, wave_len)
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
            NvmeController::init(bar_va, irq_notif, cfg.target_cpu, cfg.use_msix != 0)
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

            if ni.lba_size == 512 {
                let mut read = |lba: u64, dst: &mut [u8]| {
                    let count = dst.len() / 512;
                    if !dst.len().is_multiple_of(512) || dst.len() > MAX_TRANSFER_BYTES
                        || lba.checked_add(count as u64).is_none_or(|end| end > ni.nsze)
                        || !ctrl.read_lbas(lba, count as u16)
                    {
                        return false;
                    }
                    // SAFETY: a completed read filled exactly dst.len() bytes
                    // of the separate controller-owned DMA buffer.
                    unsafe {
                        core::ptr::copy_nonoverlapping(ctrl.data_buf.va as *const u8, dst.as_mut_ptr(), dst.len());
                    }
                    true
                };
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
            } else {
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
    let mut cnt = NvmeCounters {
        r_ops: 0,
        w_ops: 0,
        f_ops: 0,
        r_sec: 0,
        w_sec: 0,
    };

    signal_daemon_ready();

    let mut wait_items = [EventWaitItem {
        cap: SLOT_SVC_EP,
        kind: 1,
        user_data: 1,
        triggered_badge: 0,
    }];

    loop {
        wait_items[0].triggered_badge = 0;
        let res = sys::event_wait(&mut wait_items, 0);
        if res.is_err() || wait_items[0].triggered_badge == 0 {
            continue;
        }
        let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) else {
            continue;
        };
        let mut reply = IpcMsg::default();
        let op = msg.tag;
        let client_shm = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
        if op == PosixOp::BlkInfo as u64 {
            reply.words[0] = capacity_sectors;
            reply.words[1] = lba_bytes | (3u64 << 32) | writable_flag;
            reply.words[2] = cnt.r_ops;
            reply.words[3] = cnt.w_ops;
            reply.words[4] = cnt.r_sec;
            reply.words[5] = cnt.w_sec;
        } else if op == PosixOp::BlkFlush as u64 {
            if let (Some(ctrl), Some(_)) = (ctrl_opt.as_mut(), bounds_opt) {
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
                        for (i, dst) in confined.iter_mut().take(run_cnt).enumerate() {
                            // SAFETY: `scratch_va` maps page 0 readable containing `run_cnt <= 16` `BlkBatchRun` entries.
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
                                || bo.saturating_add(rbytes) > data_bytes
                            {
                                valid_all = false;
                                break;
                            }
                            if let Some(abs_lba) = bounds.checked_phys_lba(r.rel_lba, sc as u64) {
                                *dst = (abs_lba, sc as u16, bo);
                                tot_secs += sc as u64;
                            } else {
                                valid_all = false;
                                break;
                            }
                        }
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
        if client_shm != 0 {
            let _ = sys::cap_delete(client_shm);
        }
        let _ = sys::ipc_reply(reply_cap, &reply);
    }
}
