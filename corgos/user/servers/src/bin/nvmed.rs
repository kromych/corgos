//! Event-driven userspace NVMe 1.4 PCIe storage driver (`nvmed`).
//!
//! Brings up an NVMe controller over mapped BAR0 MMIO + MSI-X/MSI interrupts, executes
//! `Identify Controller` (CNS=1), `Identify Namespace 1` (CNS=0), creates I/O queues,
//! reads GPT headers read-only, and strictly confines any write/block service to a GPT
//! partition labeled `"CorgOS-Scratch"`. If no `"CorgOS-Scratch"` partition exists, runs
//! in safe read-only diagnostic mode and publishes controller metadata to `/proc/nvme`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};
use corgos_abi::cap::{CapId, CapKind, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{PosixOp, EIO, ENODEV, ENOSYS, EROFS};
use corgos_abi::vm::VmPerms;
use corgos_nvme::{
    build_prp_contig, find_gpt_scratch_partition, GptPartitionBounds, IdentifyControllerInfo,
    IdentifyNamespaceInfo, NvmeCaps, NvmeCqe, NvmeSqe, CC_ENABLE_DEFAULT, CSTS_CFS, CSTS_RDY,
    REG_ACQ, REG_AQA, REG_ASQ, REG_CAP, REG_CC, REG_CSTS, REG_INTMC, REG_INTMS, REG_VS,
};
use corgos_servers::{
    ipc_call_resilient, read_boot_config, signal_daemon_ready, SLOT_HW_IRQ, SLOT_HW_REG,
    SLOT_SVC_EP, SLOT_VFS_EP,
};
use libcorgo::{heap, sys, uprintln};

const QUEUE_ENTRIES: usize = 32;
const MAX_TRANSFER_BYTES: usize = 65536;
const MAX_TRANSFER_PAGES: usize = MAX_TRANSFER_BYTES / 4096;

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
    caps: NvmeCaps,
    admin: NvmeQueuePair,
    io: NvmeQueuePair,
    prp_list: DmaBuf,
    data_buf: DmaBuf,
    irq_notif: CapId,
    lba_size: u32,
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
            caps: NvmeCaps::decode(0),
            admin: NvmeQueuePair::new(0),
            io: NvmeQueuePair::new(1),
            prp_list: DmaBuf::alloc(1),
            data_buf: DmaBuf::alloc(MAX_TRANSFER_PAGES),
            irq_notif,
            lba_size: 512,
        };
        let cap_raw = ctrl.r64(REG_CAP);
        let vs_raw = ctrl.r32(REG_VS);
        if cap_raw == 0 || cap_raw == u64::MAX {
            uprintln!("[nvmed] Invalid BAR0 CAP={cap_raw:#x}");
            return None;
        }
        ctrl.caps = NvmeCaps::decode(cap_raw);
        uprintln!(
            "[nvmed] NVMe v{}.{} CAP: mqes={} dstrd={} to={}ms",
            (vs_raw >> 16) & 0xFFFF,
            (vs_raw >> 8) & 0xFF,
            ctrl.caps.max_queue_entries,
            ctrl.caps.dstrd,
            ctrl.caps.timeout_ms
        );

        // Disable controller and wait for CSTS.RDY == 0 before configuring Admin Queues.
        ctrl.w32(REG_CC, 0);
        if !ctrl.wait_ready(false, ctrl.caps.timeout_ms.min(5000)) {
            uprintln!("[nvmed] Controller failed to clear CSTS.RDY");
            return None;
        }
        // Only touch legacy INTx/MSI mask registers when MSI-X is not active (NVMe 1.4 section 3.1.3).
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
            uprintln!("[nvmed] Controller failed to set CSTS.RDY (CSTS={:#x})", ctrl.r32(REG_CSTS));
            return None;
        }

        // Identify Controller (CNS=1).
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

        // Identify Namespace 1 (CNS=0).
        let ns_cqe = ctrl.submit_and_wait(false, NvmeSqe::identify_namespace(2, 1, ctrl.data_buf.pa))?;
        if !ns_cqe.is_ok() {
            uprintln!("[nvmed] Identify Namespace 1 failed (status={:#x})", ns_cqe.status_code());
            return None;
        }
        // SAFETY: `ctrl.data_buf.va` maps 64 KiB DMA RAM populated by Identify Namespace 1.
        unsafe {
            core::ptr::copy_nonoverlapping(ctrl.data_buf.va as *const u8, id_raw.as_mut_ptr(), 4096);
        }
        let ns_info = IdentifyNamespaceInfo::parse(&id_raw);
        ctrl.lba_size = ns_info.lba_size;

        // Create I/O CQ 1 and I/O SQ 1 (using interrupt vector 0).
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

    fn read_lbas(&mut self, slba: u64, count: u16) -> bool {
        let bytes = (count as usize).saturating_mul(self.lba_size as usize);
        if bytes == 0 || bytes > MAX_TRANSFER_BYTES {
            return false;
        }
        // SAFETY: `self.prp_list.va` maps 1 DMA page (512 u64 entries) exclusively owned by `self`.
        let prp_slice = unsafe { core::slice::from_raw_parts_mut(self.prp_list.va as *mut u64, 512) };
        let (prp1, prp2) = build_prp_contig(self.data_buf.pa, bytes, self.prp_list.pa, prp_slice);
        let sqe = NvmeSqe::nvm_read(0, 1, prp1, prp2, slba, count);
        self.submit_and_wait(true, sqe).is_some_and(|c| c.is_ok())
    }

    fn write_lbas(&mut self, slba: u64, count: u16) -> bool {
        let bytes = (count as usize).saturating_mul(self.lba_size as usize);
        if bytes == 0 || bytes > MAX_TRANSFER_BYTES {
            return false;
        }
        // SAFETY: `self.prp_list.va` maps 1 DMA page (512 u64 entries) exclusively owned by `self`.
        let prp_slice = unsafe { core::slice::from_raw_parts_mut(self.prp_list.va as *mut u64, 512) };
        let (prp1, prp2) = build_prp_contig(self.data_buf.pa, bytes, self.prp_list.pa, prp_slice);
        let sqe = NvmeSqe::nvm_write(0, 1, prp1, prp2, slba, count);
        self.submit_and_wait(true, sqe).is_some_and(|c| c.is_ok())
    }
}

fn publish_proc_nvme(text: &[u8]) {
    let Ok((kcap, _)) = sys::frame_alloc(1) else {
        return;
    };
    let kva = heap::reserve_va_range(4096);
    if sys::vm_map(CAP_SELF_ASPACE, kcap, kva, VmPerms::READ | VmPerms::WRITE, 1).is_err() {
        let _ = sys::cap_delete(kcap);
        return;
    }
    let key = b"nvme";
    // SAFETY: `kva` maps 4 KiB RW exclusively here.
    unsafe { core::ptr::copy_nonoverlapping(key.as_ptr(), kva as *mut u8, key.len()) };
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, kva, 1);

    let Ok((dcap, _)) = sys::frame_alloc(1) else {
        let _ = sys::cap_delete(kcap);
        return;
    };
    let dva = heap::reserve_va_range(4096);
    let n = text.len().min(4096);
    if sys::vm_map(CAP_SELF_ASPACE, dcap, dva, VmPerms::READ | VmPerms::WRITE, 1).is_ok() {
        // SAFETY: `dva` maps 4 KiB RW exclusively here (`n <= 4096`).
        unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), dva as *mut u8, n) };
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, dva, 1);
        let mut msg = IpcMsg {
            tag: PosixOp::ProcPublish as u64,
            ..IpcMsg::default()
        };
        msg.words[0] = key.len() as u64;
        msg.words[1] = n as u64;
        msg.caps[0] = kcap;
        msg.caps[1] = dcap;
        msg.cap_count = 2;
        let _ = ipc_call_resilient(SLOT_VFS_EP, &msg);
    }
    let _ = sys::cap_delete(kcap);
    let _ = sys::cap_delete(dcap);
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);

    let irq_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("nvmed notif");
    let scratch_va = heap::reserve_va_range(MAX_TRANSFER_BYTES as u64);

    let mut ctrl_opt: Option<NvmeController> = None;
    let mut bounds_opt: Option<GptPartitionBounds> = None;
    let mut proc_info = String::new();

    if cfg.hw_present != 0 && cfg.bar_phys != 0 {
        let bar_pages = cfg.bar_size.max(16384).div_ceil(4096);
        let bar_va = heap::reserve_va_range(bar_pages * 4096);
        sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG, bar_va, bar_pages)
            .expect("nvmed: map BAR0");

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

            // Read GPT header (LBA 1) and partition entries (LBA 2..10) read-only.
            let mut gpt_parts = 0usize;
            if ni.lba_size == 512 && ctrl.read_lbas(1, 1) {
                let mut hdr = [0u8; 512];
                // SAFETY: `ctrl.data_buf.va` holds the 512-byte LBA 1 GPT header.
                unsafe {
                    core::ptr::copy_nonoverlapping(ctrl.data_buf.va as *const u8, hdr.as_mut_ptr(), 512);
                }
                if &hdr[0..8] == b"EFI PART" && ctrl.read_lbas(2, 16) {
                    let mut ents = [0u8; 8192];
                    // SAFETY: `ctrl.data_buf.va` holds 16 sectors (8192 bytes) of GPT entries.
                    unsafe {
                        core::ptr::copy_nonoverlapping(ctrl.data_buf.va as *const u8, ents.as_mut_ptr(), 8192);
                    }
                    let (b, cnt) = find_gpt_scratch_partition(&hdr, &ents, ni.nsze);
                    gpt_parts = cnt;
                    bounds_opt = b;
                }
            }
            if let Some(b) = bounds_opt {
                uprintln!(
                    "[nvmed] Confined read/write access to GPT CorgOS-Scratch (LBA {}..={}, {} MiB)",
                    b.first_lba,
                    b.last_lba,
                    (b.sector_count * 512) >> 20
                );
            } else {
                uprintln!(
                    "[nvmed] Found {gpt_parts} GPT partitions (no CorgOS-Scratch); operating in read-only probe mode (writes refused)"
                );
            }
            proc_info = format!(
                "model: {}\nserial: {}\nfirmware: {}\nns1_lbas: {}\nlba_bytes: {}\nsize_gib: {}\ngpt_partitions: {}\nscratch_partition: {}\n",
                ci.model_str(),
                ci.serial_str(),
                ci.firmware_str(),
                ni.nsze,
                ni.lba_size,
                size_gib,
                gpt_parts,
                if bounds_opt.is_some() { "present" } else { "absent (writes refused)" }
            );
            ctrl_opt = Some(ctrl);
        }
    }

    if !proc_info.is_empty() {
        publish_proc_nvme(proc_info.as_bytes());
    }

    let capacity_sectors = bounds_opt.map_or(0, |b| b.sector_count);
    let mut r_ops = 0u64;
    let mut w_ops = 0u64;
    let mut r_sec = 0u64;
    let mut w_sec = 0u64;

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
        if op == PosixOp::BlkInfo as u64 {
            reply.words[0] = capacity_sectors;
            reply.words[1] = 512 | (3u64 << 32); // backend 3 = NVMe
            reply.words[2] = r_ops;
            reply.words[3] = w_ops;
            reply.words[4] = r_sec;
            reply.words[5] = w_sec;
        } else if op == PosixOp::BlkRead as u64 || op == PosixOp::BlkWrite as u64 {
            let is_write = op == PosixOp::BlkWrite as u64;
            let rel_lba = msg.words[0];
            let sec_cnt = (msg.words[1] as usize).clamp(1, MAX_TRANSFER_BYTES / 512);
            let bytes = sec_cnt * 512;
            let client_shm = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
            if let (Some(ctrl), Some(bounds)) = (ctrl_opt.as_mut(), bounds_opt) {
                if let Some(abs_lba) = bounds.confine(rel_lba, sec_cnt as u64) {
                    if client_shm != 0 {
                        let pages = bytes.div_ceil(4096).clamp(1, MAX_TRANSFER_PAGES) as u64;
                        let perms = if is_write {
                            VmPerms::READ
                        } else {
                            VmPerms::READ | VmPerms::WRITE
                        };
                        if sys::vm_map(CAP_SELF_ASPACE, client_shm, scratch_va, perms, pages).is_ok()
                        {
                            let ok = if is_write {
                                // SAFETY: `scratch_va` maps `client_shm` readable and `ctrl.data_buf.va` is distinct 64 KiB DMA RAM.
                                unsafe {
                                    core::ptr::copy_nonoverlapping(
                                        scratch_va as *const u8,
                                        ctrl.data_buf.va as *mut u8,
                                        bytes,
                                    );
                                }
                                let w = ctrl.write_lbas(abs_lba, sec_cnt as u16);
                                if w {
                                    w_ops += 1;
                                    w_sec += sec_cnt as u64;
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
                                    r_ops += 1;
                                    r_sec += sec_cnt as u64;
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
                    reply.words[0] = (-EROFS as i64) as u64;
                }
            } else {
                reply.words[0] = if is_write {
                    (-EROFS as i64) as u64
                } else {
                    (-ENODEV as i64) as u64
                };
            }
            if client_shm != 0 {
                let _ = sys::cap_delete(client_shm);
            }
        } else {
            reply.words[0] = (-ENOSYS as i64) as u64;
        }
        let _ = sys::ipc_reply(reply_cap, &reply);
    }
}
