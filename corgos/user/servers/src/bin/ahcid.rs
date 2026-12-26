//! Userspace SATA AHCI 1.3 storage driver (`ahcid`).
//!
//! Spawned by `init` only when a PCIe SATA AHCI controller is discovered and no
//! VirtIO-Blk device is present. Speaks the identical `BlkInfo`/`BlkRead`/`BlkWrite`
//! IPC protocol on `SLOT_SVC_EP` so `vfsd` mounts Ext2/3/4 without driver-specific paths.
//!
//! Startup checks drive geometry, the complete primary GPT and the configured root
//! partition. Every service request uses checked partition-relative LBAs. Without
//! a unique root selection the driver refuses disk I/O with `-ENODEV`.
//!
//! Limitations: issues one active AHCI command slot at a time (queuing additional IPC
//! requests in a FIFO until completion IRQ) and caps transfers at 512 sectors (256 KiB) per
//! IPC message.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::collections::VecDeque;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};
use corgos_abi::cap::{CapId, CapKind, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{PosixOp, BLK_INFO_PARTITION, EIO, ENODEV, ENOSYS};
use corgos_abi::vm::VmPerms;
use corgos_fs::gpt::{read_disk_table, GptPartitionBounds, InternalDrive};
use corgos_servers::{
    read_boot_config, signal_daemon_ready, SLOT_HW_IRQ, SLOT_HW_REG, SLOT_SVC_EP,
};
use libcorgo::{heap, sys, uprintln};

const SECTOR_SIZE: usize = 512;
const MAX_SECTORS_PER_REQ: usize = 512; // 256 KiB (64 x 4 KiB filesystem blocks)
const MAX_TRANSFER_BYTES: usize = MAX_SECTORS_PER_REQ * SECTOR_SIZE;
const MAX_TRANSFER_PAGES: usize = MAX_TRANSFER_BYTES / 4096;
const AHCI_DMA_PAGES: usize = 1 + MAX_TRANSFER_PAGES; // 1 page cmd/FIS + 64 pages (256 KiB) data

// HBA Generic Host Control registers (BAR5)
const HBA_CAP: u64 = 0x00;
const HBA_GHC: u64 = 0x04;
const HBA_IS: u64 = 0x08;
const HBA_PI: u64 = 0x0C;
const HBA_VS: u64 = 0x10;
const HBA_CAP2: u64 = 0x24;
const HBA_BOHC: u64 = 0x28;

const GHC_IE: u32 = 1 << 1;
const GHC_AE: u32 = 1 << 31;

// Port register offsets relative to `BAR5 + 0x100 + port * 0x80`
const PX_CLB: u64 = 0x00;
const PX_CLBU: u64 = 0x04;
const PX_FB: u64 = 0x08;
const PX_FBU: u64 = 0x0C;
const PX_IS: u64 = 0x10;
const PX_IE: u64 = 0x14;
const PX_CMD: u64 = 0x18;
const PX_TFD: u64 = 0x20;
const PX_SIG: u64 = 0x24;
const PX_SSTS: u64 = 0x28;
const PX_SERR: u64 = 0x30;
const PX_CI: u64 = 0x38;

const PX_CMD_ST: u32 = 1 << 0;
const PX_CMD_SUD: u32 = 1 << 1;
const PX_CMD_POD: u32 = 1 << 2;
const PX_CMD_FRE: u32 = 1 << 4;
const PX_CMD_FR: u32 = 1 << 14;
const PX_CMD_CR: u32 = 1 << 15;

// Enable D2H Reg, PIO Setup, DMA Setup, Set Device Bits, and Task File Error interrupts.
const PX_IE_MASK: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 30);

const SATA_SIG_ATA: u32 = 0x0000_0101;
const ATA_CMD_IDENTIFY: u8 = 0xEC;
const ATA_CMD_READ_DMA_EXT: u8 = 0x25;
const ATA_CMD_WRITE_DMA_EXT: u8 = 0x35;

// DMA memory layout inside a single 65-page (260 KiB) physically contiguous DMA allocation:
// - `+0x0000` (1024 B): Command List (32 slots x 32 B; slot 0 used)
// - `+0x0400` (256 B):  Received FIS buffer (256-byte aligned)
// - `+0x0800` (256 B):  Command Table for slot 0 (128-byte aligned; CFIS + PRDT[0])
// - `+0x1000` (256 KiB): 512-sector contiguous DMA transfer buffer
const OFF_CMD_LIST: u64 = 0x0000;
const OFF_RX_FIS: u64 = 0x0400;
const OFF_CMD_TBL: u64 = 0x0800;
const OFF_DATA_BUF: u64 = 0x1000;

#[repr(C)]
#[derive(Clone, Copy)]
struct AhciCmdHeader {
    dw0: u32,   // CFL[4:0] | W[6] | PRDTL[31:16]
    prdbc: u32, // Physical Region Descriptor Byte Count
    ctba: u32,
    ctbau: u32,
    _res: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AhciPrdtEntry {
    dba: u32,
    dbau: u32,
    _res: u32,
    dbc_i: u32, // Byte count minus 1 [21:0] | Interrupt on completion [31]
}

struct PendingIpcReq {
    is_write: bool,
    phys_lba: u64,
    sector_count: usize,
    bytes: usize,
    reply_cap: CapId,
    client_shm: CapId,
}

struct AhciPort {
    hba_va: u64,
    port: u32,
    port_va: u64,
    dma_va: u64,
    dma_pa: u64,
    dma_cap: CapId,
}

impl Drop for AhciPort {
    fn drop(&mut self) {
        self.port_w32(PX_IE, 0);
        self.stop_engine();
        // Never recycle DMA pages while an unresponsive HBA may still own them.
        if self.port_r32(PX_CMD) & (PX_CMD_CR | PX_CMD_FR) == 0
            && sys::vm_unmap(CAP_SELF_ASPACE, self.dma_va, AHCI_DMA_PAGES as u64).is_ok()
        {
            let _ = sys::cap_delete(self.dma_cap);
            heap::release_va_range(self.dma_va, (AHCI_DMA_PAGES * 4096) as u64);
        }
    }
}

impl AhciPort {
    #[inline]
    fn hba_r32(&self, off: u64) -> u32 {
        // SAFETY: `self.hba_va` maps the 4 KiB AHCI BAR5 MMIO window owned exclusively by `ahcid`.
        unsafe { read_volatile((self.hba_va + off) as *const u32) }
    }

    #[inline]
    fn hba_w32(&self, off: u64, val: u32) {
        // SAFETY: `self.hba_va` maps the 4 KiB AHCI BAR5 MMIO window owned exclusively by `ahcid`.
        unsafe { write_volatile((self.hba_va + off) as *mut u32, val) }
    }

    #[inline]
    fn port_r32(&self, off: u64) -> u32 {
        // SAFETY: `self.port_va` points to port `self.port` registers within the mapped 4 KiB BAR5.
        unsafe { read_volatile((self.port_va + off) as *const u32) }
    }

    #[inline]
    fn port_w32(&self, off: u64, val: u32) {
        // SAFETY: `self.port_va` points to port `self.port` registers within the mapped 4 KiB BAR5.
        unsafe { write_volatile((self.port_va + off) as *mut u32, val) }
    }

    fn data_va(&self) -> *mut u8 {
        (self.dma_va + OFF_DATA_BUF) as *mut u8
    }

    fn stop_engine(&self) {
        let mut cmd = self.port_r32(PX_CMD);
        cmd &= !(PX_CMD_ST | PX_CMD_FRE);
        self.port_w32(PX_CMD, cmd);
        // Bounded one-time init wait for `CR` and `FR` to clear per AHCI 1.3.1 §10.1.2.
        for _ in 0..500_000u32 {
            if (self.port_r32(PX_CMD) & (PX_CMD_CR | PX_CMD_FR)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }

    fn start_engine(&self) {
        for _ in 0..500_000u32 {
            if (self.port_r32(PX_CMD) & PX_CMD_CR) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        let mut cmd = self.port_r32(PX_CMD);
        cmd |= PX_CMD_SUD | PX_CMD_POD | PX_CMD_FRE;
        self.port_w32(PX_CMD, cmd);
        let _ = self.port_r32(PX_CMD);
        self.port_w32(PX_CMD, cmd | PX_CMD_ST);
    }

    fn init_port(hba_va: u64, port: u32, irq_notif: CapId, target_cpu: u32) -> Option<Self> {
        let pva = hba_va + 0x100 + (port as u64) * 0x80;
        if 0x100 + (port as u64) * 0x80 + 0x40 > 4096 {
            return None;
        }
        // SAFETY: `hba_va` maps the 4 KiB AHCI BAR5 MMIO register page; `pva` lies within BAR5.
        let (cap, vs, pi, ssts, sig) = unsafe {
            let cap = read_volatile((hba_va + HBA_CAP) as *const u32);
            let vs = read_volatile((hba_va + HBA_VS) as *const u32);
            let cap2 = read_volatile((hba_va + HBA_CAP2) as *const u32);
            // Perform BIOS/OS handoff if advertised (`CAP2.BOH`, bit 0).
            if (cap2 & 1) != 0 {
                let bohc = read_volatile((hba_va + HBA_BOHC) as *const u32);
                if (bohc & 1) != 0 {
                    write_volatile((hba_va + HBA_BOHC) as *mut u32, bohc | (1 << 1));
                    for _ in 0..500_000u32 {
                        if (read_volatile((hba_va + HBA_BOHC) as *const u32) & 1) == 0 {
                            break;
                        }
                        core::hint::spin_loop();
                    }
                }
            }
            let ghc = read_volatile((hba_va + HBA_GHC) as *const u32);
            write_volatile((hba_va + HBA_GHC) as *mut u32, (ghc | GHC_AE) & !GHC_IE);
            let pi = read_volatile((hba_va + HBA_PI) as *const u32);
            let ssts = read_volatile((pva + PX_SSTS) as *const u32);
            let sig = read_volatile((pva + PX_SIG) as *const u32);
            (cap, vs, pi, ssts, sig)
        };
        if (pi & (1 << port)) == 0 {
            return None;
        }
        let det = ssts & 0xF;
        let ipm = (ssts >> 8) & 0xF;
        if det != 3 || ipm != 1 || (sig != SATA_SIG_ATA && sig != 0) {
            return None;
        }

        let (dma_cap, dma_pa) = sys::dma_alloc(AHCI_DMA_PAGES).ok()?;
        let dma_va = heap::reserve_va_range((AHCI_DMA_PAGES * 4096) as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            dma_cap,
            dma_va,
            VmPerms::READ | VmPerms::WRITE,
            AHCI_DMA_PAGES as u64,
        ).is_err() {
            let _ = sys::cap_delete(dma_cap);
            heap::release_va_range(dma_va, (AHCI_DMA_PAGES * 4096) as u64);
            return None;
        }
        // SAFETY: `dma_va` maps our freshly allocated DMA buffer RW.
        unsafe { core::ptr::write_bytes(dma_va as *mut u8, 0, AHCI_DMA_PAGES * 4096) };

        let dev = Self {
            hba_va,
            port,
            port_va: pva,
            dma_va,
            dma_pa,
            dma_cap,
        };

        dev.stop_engine();

        let clb_pa = dma_pa + OFF_CMD_LIST;
        let fb_pa = dma_pa + OFF_RX_FIS;
        dev.port_w32(PX_CLB, clb_pa as u32);
        dev.port_w32(PX_CLBU, (clb_pa >> 32) as u32);
        dev.port_w32(PX_FB, fb_pa as u32);
        dev.port_w32(PX_FBU, (fb_pa >> 32) as u32);

        // Clear pending errors and interrupt latches before enabling port + HBA IRQs.
        dev.port_w32(PX_SERR, 0xFFFF_FFFF);
        dev.port_w32(PX_IS, 0xFFFF_FFFF);
        dev.hba_w32(HBA_IS, 0xFFFF_FFFF);

        sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1, target_cpu).ok()?;

        dev.port_w32(PX_IE, PX_IE_MASK);
        let ghc = dev.hba_r32(HBA_GHC);
        dev.hba_w32(HBA_GHC, ghc | GHC_AE | GHC_IE);
        dev.start_engine();

        uprintln!(
            "[ahcid] Probing AHCI v{}.{} port {} (CAP={:#x}, S64A={}, PI={:#x}, DMA={:#x})",
            (vs >> 16) & 0xFFFF,
            vs & 0xFFFF,
            port,
            cap,
            (cap >> 31) & 1,
            pi,
            dma_pa
        );
        Some(dev)
    }

    /// Submit IDENTIFY DEVICE or one 48-bit LBA DMA transfer on command slot 0.
    fn submit_slot0(&self, opcode: u8, phys_lba: u64, sector_count: usize) -> bool {
        if sector_count == 0 || sector_count > MAX_SECTORS_PER_REQ
            || phys_lba.checked_add(sector_count as u64).is_none_or(|end| end > 1u64 << 48)
        {
            return false;
        }
        // Bounded check that ATA drive is idle (`BSY=0`, `DRQ=0`) before issuing slot 0.
        for _ in 0..200_000u32 {
            if (self.port_r32(PX_TFD) & 0x88) == 0 && (self.port_r32(PX_CI) & 1) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        if (self.port_r32(PX_CI) & 1) != 0 || (self.port_r32(PX_TFD) & 0x88) != 0 {
            return false;
        }

        let bytes = (sector_count * SECTOR_SIZE) as u32;
        let cmd_tbl_pa = self.dma_pa + OFF_CMD_TBL;
        let data_pa = self.dma_pa + OFF_DATA_BUF;

        // SAFETY: `self.dma_va` maps our exclusive DMA buffer with slot-0 header at
        // `+OFF_CMD_LIST`, command table at `+OFF_CMD_TBL`, and PRDT[0] at `+OFF_CMD_TBL + 0x80`.
        unsafe {
            let hdr = (self.dma_va + OFF_CMD_LIST) as *mut AhciCmdHeader;
            let dw0 = 5u32 // 5 dwords = 20-byte Register H2D FIS
                | if opcode == ATA_CMD_WRITE_DMA_EXT { 1 << 6 } else { 0 }
                | (1u32 << 16); // PRDTL = 1
            write_volatile(
                hdr,
                AhciCmdHeader {
                    dw0,
                    prdbc: 0,
                    ctba: cmd_tbl_pa as u32,
                    ctbau: (cmd_tbl_pa >> 32) as u32,
                    _res: [0; 4],
                },
            );

            let cfis = (self.dma_va + OFF_CMD_TBL) as *mut u8;
            core::ptr::write_bytes(cfis, 0, 0x80);
            *cfis.add(0) = 0x27; // FIS Type: Register Host-to-Device
            *cfis.add(1) = 0x80; // Command flag (`C=1`)
            *cfis.add(2) = opcode;
            if opcode != ATA_CMD_IDENTIFY {
                *cfis.add(4) = (phys_lba & 0xFF) as u8;
                *cfis.add(5) = ((phys_lba >> 8) & 0xFF) as u8;
                *cfis.add(6) = ((phys_lba >> 16) & 0xFF) as u8;
                *cfis.add(7) = 0x40; // Device register: LBA mode (bit 6)
                *cfis.add(8) = ((phys_lba >> 24) & 0xFF) as u8;
                *cfis.add(9) = ((phys_lba >> 32) & 0xFF) as u8;
                *cfis.add(10) = ((phys_lba >> 40) & 0xFF) as u8;
                *cfis.add(12) = (sector_count & 0xFF) as u8;
                *cfis.add(13) = ((sector_count >> 8) & 0xFF) as u8;
            }

            let prdt = (self.dma_va + OFF_CMD_TBL + 0x80) as *mut AhciPrdtEntry;
            write_volatile(
                prdt,
                AhciPrdtEntry {
                    dba: data_pa as u32,
                    dbau: (data_pa >> 32) as u32,
                    _res: 0,
                    dbc_i: (bytes - 1) | (1 << 31), // Interrupt on completion
                },
            );
        }

        fence(Ordering::SeqCst);
        self.port_w32(PX_IS, 0xFFFF_FFFF);
        self.hba_w32(HBA_IS, 1u32 << self.port);
        self.port_w32(PX_CI, 1);
        true
    }

    /// Acknowledge port and HBA interrupt status latches and check whether slot 0 finished.
    fn check_completion(&self, expected_bytes: usize) -> Option<bool> {
        let pis = self.port_r32(PX_IS);
        if pis != 0 {
            self.port_w32(PX_IS, pis);
        }
        let his = self.hba_r32(HBA_IS);
        if (his & (1u32 << self.port)) != 0 {
            self.hba_w32(HBA_IS, 1u32 << self.port);
        }
        let ci = self.port_r32(PX_CI);
        if (ci & 1) != 0 {
            return None; // Still in flight
        }
        fence(Ordering::SeqCst);
        let tfd = self.port_r32(PX_TFD);
        let err = (pis & (1 << 30)) != 0 || (tfd & 0x01) != 0;
        // SAFETY: Slot 0 has completed. The command header contains the
        // controller-written byte count for this non-NCQ DMA command.
        let transferred = unsafe {
            let hdr = (self.dma_va + OFF_CMD_LIST) as *const AhciCmdHeader;
            read_volatile(core::ptr::addr_of!((*hdr).prdbc))
        };
        Some(!err && transferred as usize == expected_bytes)
    }

    /// Synchronous discovery read. IDENTIFY DEVICE returns a single 512-byte page.
    fn boot_read(&self, irq_notif: CapId, lba: Option<u64>, dst: &mut [u8]) -> bool {
        let sectors = dst.len() / SECTOR_SIZE;
        let opcode = if lba.is_some() { ATA_CMD_READ_DMA_EXT } else { ATA_CMD_IDENTIFY };
        if !dst.len().is_multiple_of(SECTOR_SIZE) || (lba.is_none() && sectors != 1)
            || !self.submit_slot0(opcode, lba.unwrap_or(0), sectors)
        {
            return false;
        }
        let deadline = sys::clock_ns().saturating_add(2_000_000_000);
        loop {
            if let Some(ok) = self.check_completion(sectors * SECTOR_SIZE) {
                let _ = sys::irq_ack(SLOT_HW_IRQ);
                if ok {
                    // SAFETY: the completed transfer filled dst.len() DMA bytes.
                    unsafe {
                        core::ptr::copy_nonoverlapping(self.data_va(), dst.as_mut_ptr(), dst.len());
                    }
                }
                return ok;
            }
            let now = sys::clock_ns();
            if now >= deadline {
                return false;
            }
            let mut item = [EventWaitItem {
                cap: irq_notif,
                kind: 0,
                user_data: 1,
                triggered_badge: 0,
            }];
            let _ = sys::event_wait(&mut item, (deadline - now).min(500_000_000));
            let _ = sys::irq_ack(SLOT_HW_IRQ);
        }
    }
}

fn discover_root(port: &AhciPort, irq_notif: CapId, guid: [u8; 16]) -> Option<GptPartitionBounds> {
    let mut id = [0u8; SECTOR_SIZE];
    if !port.boot_read(irq_notif, None, &mut id) {
        uprintln!("[ahcid] IDENTIFY DEVICE failed on port {}", port.port);
        return None;
    }
    // ATA IDENTIFY words 83 and 100..103 report 48-bit address support and
    // user addressable sectors. Word 106 bit 12 signals larger logical sectors.
    let word = |i: usize| u16::from_le_bytes([id[i * 2], id[i * 2 + 1]]);
    let sectors = u64::from_le_bytes(id[200..208].try_into().unwrap());
    if word(83) & (1 << 10) == 0 || word(106) & 0xd000 == 0x5000
        || sectors == 0 || sectors > 1u64 << 48
    {
        uprintln!("[ahcid] Unsupported geometry on port {}", port.port);
        return None;
    }
    let read = |lba: u64, dst: &mut [u8]| {
        lba.checked_add((dst.len() / SECTOR_SIZE) as u64).is_some_and(|end| end <= sectors)
            && port.boot_read(irq_notif, Some(lba), dst)
    };
    let table = read_disk_table(sectors, read).ok()?;
    table.internal_root_partition(InternalDrive::Ahci, guid, read)
}

fn start_next_request(
    port: &AhciPort,
    queue: &mut VecDeque<PendingIpcReq>,
    active: &mut Option<PendingIpcReq>,
    scratch_va: u64,
) {
    while active.is_none() {
        let Some(req) = queue.pop_front() else {
            return;
        };
        if req.is_write {
            let pages = req.bytes.div_ceil(4096).clamp(1, MAX_TRANSFER_PAGES) as u64;
            if req.client_shm != 0
                && sys::vm_map(CAP_SELF_ASPACE, req.client_shm, scratch_va, VmPerms::READ, pages)
                    .is_ok()
            {
                let n = req.bytes.min(MAX_TRANSFER_BYTES);
                // SAFETY: `scratch_va` maps `client_shm` RO for `pages * 4096 >= n` bytes and `port.data_va()` is our 256 KiB DMA buffer.
                unsafe {
                    core::ptr::copy_nonoverlapping(scratch_va as *const u8, port.data_va(), n);
                }
                let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
            } else {
                finish_req_err(req, -EIO);
                continue;
            }
        }
        let opcode = if req.is_write { ATA_CMD_WRITE_DMA_EXT } else { ATA_CMD_READ_DMA_EXT };
        if port.submit_slot0(opcode, req.phys_lba, req.sector_count) {
            *active = Some(req);
            return;
        }
        finish_req_err(req, -EIO);
    }
}

fn finish_req_err(req: PendingIpcReq, err: i32) {
    if req.client_shm != 0 {
        let _ = sys::cap_delete(req.client_shm);
    }
    let mut reply = IpcMsg::default();
    reply.words[0] = (err as i64) as u64;
    let _ = sys::ipc_reply(req.reply_cap, &reply);
}

struct BlkStats {
    read_ops: u64,
    write_ops: u64,
    sectors_read: u64,
    sectors_written: u64,
}

fn complete_active_req(
    port: &AhciPort,
    req: PendingIpcReq,
    ok: bool,
    scratch_va: u64,
    stats: &mut BlkStats,
) {
    let mut reply = IpcMsg::default();
    if ok {
        if req.is_write {
            stats.write_ops += 1;
            stats.sectors_written += req.sector_count as u64;
        } else {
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
                // SAFETY: `port.data_va()` (256 KiB DMA) and `scratch_va` (`pages * 4096 >= n`) are disjoint mapped buffers.
                unsafe {
                    core::ptr::copy_nonoverlapping(port.data_va(), scratch_va as *mut u8, n);
                }
                let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                stats.read_ops += 1;
                stats.sectors_read += req.sector_count as u64;
            } else {
                finish_req_err(req, -EIO);
                return;
            }
        }
        reply.words[0] = req.bytes as u64;
    } else {
        reply.words[0] = (-EIO as i64) as u64;
    }
    if req.client_shm != 0 {
        let _ = sys::cap_delete(req.client_shm);
    }
    let _ = sys::ipc_reply(req.reply_cap, &reply);
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);

    let irq_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("ahcid notif");
    let scratch_va = heap::reserve_va_range(MAX_TRANSFER_BYTES as u64);

    let mut port_opt: Option<AhciPort> = None;
    let mut bounds_opt: Option<GptPartitionBounds> = None;

    if cfg.hw_present != 0 {
        let bar_pages = cfg.bar_size.max(4096).div_ceil(4096);
        let hba_va = heap::reserve_va_range(bar_pages * 4096);
        sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG, hba_va, bar_pages)
            .expect("ahcid: map AHCI BAR5");

        if let Ok(guid) = sys::root_partition_guid() {
            for port_idx in 0..8u32 {
                let Some(p) = AhciPort::init_port(hba_va, port_idx, irq_notif, cfg.target_cpu) else {
                    continue;
                };
                let Some(b) = discover_root(&p, irq_notif, guid) else { continue };
                if bounds_opt.is_some() {
                    uprintln!("[ahcid] Ambiguous root selection across SATA ports");
                    bounds_opt = None;
                    port_opt = None;
                    break;
                }
                bounds_opt = Some(b);
                port_opt = Some(p);
            }
        }
        if let (Some(port), Some(b)) = (&port_opt, bounds_opt) {
            // Probing later ports temporarily masks HBA-wide interrupts.
            port.hba_w32(HBA_GHC, port.hba_r32(HBA_GHC) | GHC_AE | GHC_IE);
            let _ = sys::irq_ack(SLOT_HW_IRQ);
            uprintln!(
                "[ahcid] SATA port {} root partition on CPU {} (irq={}, LBA {}..={}, {} MiB, read/write)",
                port.port,
                cfg.target_cpu,
                cfg.irq_num,
                b.first_lba,
                b.last_lba,
                (b.sector_count * 512) >> 20
            );
        } else {
            uprintln!("[ahcid] No unique root partition, refusing disk I/O");
        }
    }

    let capacity_sectors = bounds_opt.map_or(0, |b| b.sector_count);
    let mut active: Option<PendingIpcReq> = None;
    let mut queue: VecDeque<PendingIpcReq> = VecDeque::with_capacity(16);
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

        // 1. AHCI MSI completion wakeup.
        if wait_items[0].triggered_badge != 0 {
            if let Some(port) = port_opt.as_ref() {
                let expected = active.as_ref().map_or(0, |req| req.bytes);
                if let Some(ok) = port.check_completion(expected) {
                    if let Some(req) = active.take() {
                        complete_active_req(port, req, ok, scratch_va, &mut stats);
                    }
                    start_next_request(port, &mut queue, &mut active, scratch_va);
                }
                let _ = sys::irq_ack(SLOT_HW_IRQ);
            }
        }

        // 2. Storage IPC requests (`BlkInfo`, `BlkRead`, `BlkWrite`).
        if wait_items[1].triggered_badge != 0 {
            if let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) {
                let op = msg.tag;
                if op == PosixOp::BlkInfo as u64 {
                    let mut reply = IpcMsg::default();
                    reply.words[0] = capacity_sectors;
                    reply.words[1] = (SECTOR_SIZE as u64) | (2u64 << 32)
                        | if bounds_opt.is_some() { BLK_INFO_PARTITION } else { 0 };
                    reply.words[2] = stats.read_ops;
                    reply.words[3] = stats.write_ops;
                    reply.words[4] = stats.sectors_read;
                    reply.words[5] = stats.sectors_written;
                    let _ = sys::ipc_reply(reply_cap, &reply);
                } else if op == PosixOp::BlkRead as u64 || op == PosixOp::BlkWrite as u64 {
                    let is_write = op == PosixOp::BlkWrite as u64;
                    let rel_lba = msg.words[0];
                    let sector_count = msg.words[1] as usize;
                    let client_shm = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
                    if client_shm == 0 || sector_count > MAX_SECTORS_PER_REQ {
                        if client_shm != 0 {
                            let _ = sys::cap_delete(client_shm);
                        }
                        let mut reply = IpcMsg::default();
                        reply.words[0] = (-EIO as i64) as u64;
                        let _ = sys::ipc_reply(reply_cap, &reply);
                        continue;
                    }

                    let (Some(port), Some(bounds)) = (port_opt.as_ref(), bounds_opt) else {
                        let _ = sys::cap_delete(client_shm);
                        let mut reply = IpcMsg::default();
                        reply.words[0] = (-ENODEV as i64) as u64;
                        let _ = sys::ipc_reply(reply_cap, &reply);
                        continue;
                    };

                    // Validate the complete transfer before translating the first LBA.
                    let Some(phys_lba) = bounds.checked_phys_lba(rel_lba, sector_count as u64) else {
                        let _ = sys::cap_delete(client_shm);
                        let mut reply = IpcMsg::default();
                        reply.words[0] = (-EIO as i64) as u64;
                        let _ = sys::ipc_reply(reply_cap, &reply);
                        continue;
                    };

                    queue.push_back(PendingIpcReq {
                        is_write,
                        phys_lba,
                        sector_count,
                        bytes: sector_count * SECTOR_SIZE,
                        reply_cap,
                        client_shm,
                    });
                    start_next_request(port, &mut queue, &mut active, scratch_va);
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
