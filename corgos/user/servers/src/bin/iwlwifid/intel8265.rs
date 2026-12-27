//! One-shot, polled 8086:24fd INIT bring-up. No command queues, calibration,
//! paging, association, or netd access. See Intel iwlwifi cfg/8000.c,
//! pcie/{trans,rx}.c, iwl-fh.h and iwl-prph.h for the gen1 transport.

use super::probe::{self, Bus, Result8265, Upload, MS, RX_COUNT, RX_PUBLISHED};
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};
use corgos_abi::cap::{CapId, CAP_SELF_ASPACE};
use corgos_abi::vm::VmPerms;
use corgos_servers::wifi_files::vfs_read_all;
use corgos_servers::{ServerBootConfig, SLOT_HW_REG, SLOT_HW_REG1, SLOT_VFS_EP};
use corgos_wifi::iwl7265_fw as fw;
use corgos_wifi::iwl8265_fw::{self as image, Alive, ParsedFirmware, FH_CHUNK_BYTES};
use libcorgo::{heap, pci, sys, uprintln};

// One zeroed allocation. The first page holds 256 RBDs, the next two hold
// the RX completion index and keep-warm buffer. All offsets are page aligned.
const PAGE: usize = 4096;
const STATUS: usize = PAGE;
const KW: usize = 2 * PAGE;
const RX: usize = 3 * PAGE;
const STAGE: usize = RX + RX_COUNT * PAGE;
const PAGES: usize = (STAGE + FH_CHUNK_BYTES) / PAGE;
const _: () = assert!(RX_COUNT * 4 <= PAGE && FH_CHUNK_BYTES.is_multiple_of(PAGE));
const WFMP_MAC_ADDR_0: u32 = 0x00a0_3080;
const WFMP_MAC_ADDR_1: u32 = 0x00a0_3084;

// The register mappings are needed only while probing, including on paths
// that intentionally retain the DMA allocation until reboot.
struct Registers {
    va: u64,
    pages: u64,
}

impl Registers {
    fn map(slot: CapId, pages: u64, error: &'static str) -> Result8265<Self> {
        let va = heap::reserve_va_range(pages * PAGE as u64);
        if sys::mmio_map(CAP_SELF_ASPACE, slot, va, pages).is_err() {
            heap::release_va_range(va, pages * PAGE as u64);
            return Err(error);
        }
        Ok(Self { va, pages })
    }
}

impl Drop for Registers {
    fn drop(&mut self) {
        if sys::vm_unmap(CAP_SELF_ASPACE, self.va, self.pages).is_ok() {
            heap::release_va_range(self.va, self.pages * PAGE as u64);
        } else {
            uprintln!(
                "[iwlwifid] 8265 register unmap failed ({} pages)",
                self.pages
            );
        }
    }
}

struct Device {
    bar: Registers,
    ecam: Registers,
    cap: CapId,
    va: u64,
    pa: u64,
    dma_armed: bool,
}

impl Bus for Device {
    fn read(&self, reg: u32) -> Result8265<u32> {
        if reg >= 8192 || reg & 3 != 0 {
            return Err("invalid CSR");
        }
        // SAFETY: aligned u32 within the two mapped BAR0 pages.
        let val = unsafe { read_volatile((self.bar.va + reg as u64) as *const u32) };
        if val == u32::MAX || val & 0xffff_fff0 == 0xa5a5_a5a0 {
            return Err("device inaccessible");
        }
        Ok(val)
    }

    fn write(&self, reg: u32, value: u32) {
        assert!(reg < 8192 && reg & 3 == 0);
        // SAFETY: Only fixed, dword-aligned CSR/FH offsets below 8192
        // reach here. Firmware-provided addresses are values, never offsets.
        unsafe { write_volatile((self.bar.va + reg as u64) as *mut u32, value) };
    }

    fn now(&self) -> u64 {
        sys::clock_ns()
    }

    fn sleep(&self, ns: u64) {
        sys::thread_sleep_ns(ns);
    }

    fn stage(&self, data: &[u8]) -> u64 {
        assert!(data.len() <= FH_CHUNK_BYTES);
        // SAFETY: the uploader bounds data to FH_CHUNK_BYTES and never
        // replaces the staging buffer before the preceding FH_TX completion.
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr(),
                (self.va as *mut u8).add(STAGE),
                data.len(),
            );
        }
        fence(Ordering::SeqCst);
        self.pa + STAGE as u64
    }
}

fn bus_master(ecam: u64, enable: bool) -> bool {
    // SAFETY: init grants only this function's mapped ECAM page. Recheck
    // PCI identity, polled interrupt state and the command bit on every use.
    unsafe { pci::set_polled_dma(ecam, image::PCI_VENDOR_ID, image::PCI_DEVICE_ID, enable) }
}

impl Device {
    fn allocate(cfg: &ServerBootConfig) -> Result8265<Self> {
        if cfg.hw_present != 1 || cfg.bar_size != 8192 || cfg.bar1_size != 4096 {
            return Err("invalid PCI resource description");
        }
        let ecam = Registers::map(SLOT_HW_REG1, 1, "map ECAM")?;
        if !bus_master(ecam.va, false) {
            return Err("PCI identity or command mismatch");
        }
        let bar = Registers::map(SLOT_HW_REG, 2, "map BAR0")?;
        let (cap, pa) = sys::dma_alloc(PAGES).map_err(|_| "allocate DMA")?;
        if !probe::dma_range(pa, PAGES) {
            let _ = sys::cap_delete(cap);
            return Err("DMA outside 36-bit aperture");
        }
        let va = heap::reserve_va_range((PAGES * PAGE) as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            cap,
            va,
            VmPerms::READ | VmPerms::WRITE,
            PAGES as u64,
        )
        .is_err()
        {
            let _ = sys::cap_delete(cap);
            heap::release_va_range(va, (PAGES * PAGE) as u64);
            return Err("map DMA");
        }
        for index in 0..RX_COUNT {
            let buffer = pa + (RX + index * PAGE) as u64;
            // SAFETY: the descriptor array fits page zero. DMA is disabled.
            unsafe { write_volatile((va as *mut u32).add(index), (buffer >> 8) as u32) };
        }
        fence(Ordering::SeqCst);
        Ok(Self {
            bar,
            ecam,
            cap,
            va,
            pa,
            dma_armed: false,
        })
    }

    // Deliberately no Drop for DMA. Only recycle storage before enabling it or
    // after the device and PCI command register both confirm a clean stop.
    fn release(self) {
        if sys::vm_unmap(CAP_SELF_ASPACE, self.va, PAGES as u64).is_ok() {
            heap::release_va_range(self.va, (PAGES * PAGE) as u64);
            if sys::cap_delete(self.cap).is_err() {
                uprintln!("[iwlwifid] 8265 DMA capability release failed");
            }
        } else {
            uprintln!("[iwlwifid] 8265 DMA unmap failed, pages pinned");
        }
    }

    fn set(&self, reg: u32, bits: u32) -> Result8265<()> {
        self.write(reg, self.read(reg)? | bits);
        Ok(())
    }

    fn poll(&self, reg: u32, mask: u32, want: u32, stage: &'static str) -> Result8265<()> {
        let end = self.now().saturating_add(50 * MS);
        while self.read(reg)? & mask != want {
            if self.now() >= end {
                return Err(stage);
            }
            self.sleep(MS);
        }
        Ok(())
    }

    fn claim(&self) -> Result8265<u32> {
        let rev = self.read(fw::CSR_HW_REV)?;
        if !probe::is_8265(rev) {
            uprintln!("[iwlwifid] 8265 unsupported HW_REV={rev:#x}");
            return Err("unexpected MAC revision");
        }
        if self.read(fw::CSR_GP_CNTRL)? & fw::CSR_GP_CNTRL_REG_FLAG_HW_RF_KILL_SW == 0 {
            return Err("hardware RF kill");
        }
        // Leave the device alone if the management engine owns it.
        let ready = fw::CSR_HW_IF_CONFIG_REG_BIT_NIC_READY;
        self.set(fw::CSR_HW_IF_CONFIG_REG, ready)?;
        self.poll(
            fw::CSR_HW_IF_CONFIG_REG,
            ready,
            ready,
            "NIC ownership timeout",
        )?;
        self.set(fw::CSR_MBOX_SET_REG, fw::CSR_MBOX_SET_REG_OS_ALIVE)?;
        Ok(rev)
    }

    fn prepare(&mut self, rev: u32, phy: u32) -> Result8265<()> {
        self.write(fw::CSR_INT_MASK, 0);
        self.write(fw::CSR_RESET, fw::CSR_RESET_REG_FLAG_SW_RESET);
        self.sleep(5 * MS);
        if self.read(fw::CSR_HW_REV)? != rev {
            return Err("hardware changed on reset");
        }
        self.write(fw::CSR_UCODE_DRV_GP1_CLR, fw::CSR_UCODE_SW_BIT_RFKILL);
        self.write(
            fw::CSR_UCODE_DRV_GP1_CLR,
            fw::CSR_UCODE_DRV_GP1_BIT_CMD_BLOCKED,
        );
        self.write(fw::CSR_INT, u32::MAX);
        self.write(fw::CSR_FH_INT_STATUS, u32::MAX);

        // 8000 has no APMG. In this family GIO bit 1 disables L0s.
        self.set(
            fw::CSR_GIO_CHICKEN_BITS,
            fw::CSR_GIO_CHICKEN_BITS_L1A_NO_L0S_RX,
        )?;
        self.set(fw::CSR_DBG_HPET_MEM_REG, fw::CSR_DBG_HPET_MEM_REG_VAL)?;
        self.set(
            fw::CSR_HW_IF_CONFIG_REG,
            fw::CSR_HW_IF_CONFIG_REG_BIT_HAP_WAKE_L1A,
        )?;
        self.set(fw::CSR_GIO_REG, 1 << 1)?;
        self.set(fw::CSR_GP_CNTRL, fw::CSR_GP_CNTRL_REG_FLAG_INIT_DONE)?;
        let clock = fw::CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY;
        self.poll(fw::CSR_GP_CNTRL, clock, clock, "MAC clock timeout")?;
        self.set(fw::CSR_GP_CNTRL, fw::CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ)?;
        self.sleep(2_000); // iwl_trans_pcie_grab_nic_access: 8000 needs at least 2 us.
        self.poll(
            fw::CSR_GP_CNTRL,
            clock | fw::CSR_GP_CNTRL_REG_FLAG_GOING_TO_SLEEP,
            clock,
            "MAC access timeout",
        )?;
        self.interrupts()?;
        self.write(
            fw::CSR_HW_IF_CONFIG_REG,
            probe::radio_config(self.read(fw::CSR_HW_IF_CONFIG_REG)?, rev, phy),
        );

        // Program the legacy 256 x 4K receive ring, without posting it yet.
        // iwl-fh.h: RCSR channel 0 write pointer is CONFIG + 8.
        self.write(fw::FH_MEM_RCSR_CHNL0_CONFIG_REG, 0);
        self.write(fw::FH_MEM_RCSR_CHNL0_CONFIG_REG + 8, 0);
        self.write(fw::FH_MEM_RCSR_CHNL0_FLUSH_RB_REQ, 0);
        self.write(fw::FH_RSCSR_CHNL0_RDPTR_REG, 0);
        self.write(fw::FH_RSCSR_CHNL0_RBDCB_WPTR_REG, 0);
        self.write(fw::FH_RSCSR_CHNL0_RBDCB_BASE_REG, (self.pa >> 8) as u32);
        self.write(
            fw::FH_RSCSR_CHNL0_STTS_WPTR_REG,
            ((self.pa + STATUS as u64) >> 4) as u32,
        );
        self.write_peripheral(fw::SCD_TXFACT, 0);
        self.write(fw::FH_KW_MEM_ADDR_REG, ((self.pa + KW as u64) >> 4) as u32);
        self.set(fw::CSR_MAC_SHADOW_REG_CTRL, 0x800f_ffff)?;
        self.interrupts()?;
        // A failed readback does not prove that the enable write failed.
        self.dma_armed = true;
        if !bus_master(self.ecam.va, true) {
            return Err("enable PCI DMA");
        }
        self.write(
            fw::FH_MEM_RCSR_CHNL0_CONFIG_REG,
            fw::FH_RCSR_RX_CONFIG_CHNL_EN
                | fw::FH_RCSR_CHNL0_RX_IGNORE_RXF_EMPTY
                | fw::FH_RCSR_CHNL0_RX_CONFIG_IRQ_DEST_INT_HOST
                | (fw::FH_RX_RB_TIMEOUT << 4)
                | (RX_COUNT.ilog2() << 20),
        );
        // SAFETY: the byte-wide coalescing register is within BAR0.
        unsafe {
            write_volatile(
                (self.bar.va + fw::CSR_INT_COALESCING as u64) as *mut u8,
                fw::CSR_HOST_INT_TIMEOUT_DEF,
            )
        };
        self.write(fw::FH_RSCSR_CHNL0_RBDCB_WPTR_REG, RX_PUBLISHED as u32);
        // PCI INTx/MSI delivery is disabled; poll the internal cause bits.
        self.write(fw::CSR_INT_MASK, fw::CSR_INT_BIT_FH_TX);
        self.write(fw::CSR_UCODE_DRV_GP1_CLR, fw::CSR_UCODE_SW_BIT_RFKILL);
        self.write(fw::CSR_UCODE_DRV_GP1_CLR, fw::CSR_UCODE_SW_BIT_RFKILL);
        Ok(())
    }

    fn wait_alive(&self) -> Result8265<Alive> {
        let end = self.now().saturating_add(2_000 * MS);
        let mut consumed = 0;
        while self.now() < end {
            self.interrupts()?;
            // SAFETY: status occupies a dedicated, mapped DMA page.
            let closed = unsafe { read_volatile((self.va + STATUS as u64) as *const u16) };
            let index = probe::closed_index(closed, consumed)?;
            fence(Ordering::Acquire);
            while consumed < index {
                let va = self.va + (RX + consumed * PAGE) as u64;
                // SAFETY: the checked device index handed this complete page
                // back to the CPU. No buffer is published a second time.
                let bytes = unsafe { core::slice::from_raw_parts(va as *const u8, PAGE) };
                if let Some(alive) = probe::alive_packet(bytes)? {
                    return Ok(alive);
                }
                consumed += 1;
            }
            if consumed == RX_PUBLISHED {
                return Err("RX exhausted before ALIVE");
            }
            self.sleep(MS);
        }
        Err("INIT ALIVE timeout")
    }

    fn boot(&mut self, rev: u32, parsed: &ParsedFirmware<'_>) -> Result8265<()> {
        self.prepare(rev, parsed.phy_sku)?;
        let mut upload = Upload {
            bus: self,
            deadline: self.now().saturating_add(5_000 * MS),
            chunks: 0,
        };
        let result = parsed.init.upload(&mut upload);
        uprintln!("[iwlwifid] 8265 INIT completed FH chunks={}", upload.chunks);
        result?;
        let alive = self.wait_alive()?;
        let wfmp = self.peripheral(WFMP_MAC_ADDR_0).and_then(|first| {
            self.peripheral(WFMP_MAC_ADDR_1)
                .map(|last| probe::wfmp_address_valid(first, last))
        });
        uprintln!(
            "[iwlwifid] 8265 INIT ALIVE {}.{:08x} rfkill={} WFMP MAC={}",
            alive.major,
            alive.minor,
            alive.rfkill,
            match wfmp {
                Ok(true) => "valid",
                Ok(false) => "invalid",
                Err(_) => "unavailable",
            }
        );
        Ok(())
    }

    fn stop(&self, rev: u32) -> Result8265<()> {
        if self.read(fw::CSR_HW_REV)? != rev {
            return Err("hardware changed before stop");
        }
        self.write(fw::CSR_INT_MASK, 0);
        let gp = self.read(fw::CSR_GP_CNTRL)?;
        let access =
            fw::CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY | fw::CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ;
        let rx_stopped = if !self.dma_armed {
            Ok(())
        } else if gp & (access | fw::CSR_GP_CNTRL_REG_FLAG_GOING_TO_SLEEP) == access {
            self.write(probe::SERVICE_CFG, 0);
            self.write(fw::FH_MEM_RCSR_CHNL0_CONFIG_REG, 0);
            let idle = fw::FH_RSSR_CHNL0_RX_STATUS_CHNL_IDLE;
            self.poll(fw::FH_MEM_RSSR_RX_STATUS_REG, idle, idle, "RX stop timeout")
        } else {
            Err("MAC access lost before RX stop")
        };
        self.set(fw::CSR_RESET, fw::CSR_RESET_REG_FLAG_STOP_MASTER)?;
        let disabled = fw::CSR_RESET_REG_FLAG_MASTER_DISABLED;
        self.poll(fw::CSR_RESET, disabled, disabled, "stop master timeout")?;
        self.write(
            fw::CSR_GP_CNTRL,
            self.read(fw::CSR_GP_CNTRL)?
                & !(fw::CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ | fw::CSR_GP_CNTRL_REG_FLAG_INIT_DONE),
        );
        self.write(fw::CSR_RESET, fw::CSR_RESET_REG_FLAG_SW_RESET);
        self.sleep(5 * MS);
        if self.read(fw::CSR_HW_REV)? != rev {
            return Err("hardware changed on stop");
        }
        self.write(fw::CSR_INT_MASK, 0);
        rx_stopped
    }
}

pub(super) fn run(cfg: &ServerBootConfig) {
    if let Err(stage) = attempt(cfg) {
        uprintln!("[iwlwifid] 8265 INIT probe failed: {stage}");
    }
    // No further register access or filesystem requests from this process.
    for slot in [SLOT_HW_REG, SLOT_HW_REG1, SLOT_VFS_EP] {
        if sys::cap_delete(slot).is_err() {
            uprintln!("[iwlwifid] 8265 failed to drop probe capability {slot}");
        }
    }
}

fn attempt(cfg: &ServerBootConfig) -> Result8265<()> {
    let bytes = vfs_read_all(image::FIRMWARE_PATH, image::APPROVED_FIRMWARE_SIZE)
        .ok_or("firmware missing, unreadable or oversized")?;
    let parsed =
        image::parse_approved_firmware(&bytes).map_err(|_| "unapproved or invalid firmware")?;
    let mut device = Device::allocate(cfg)?;
    let rev = match device.claim() {
        Ok(rev) => rev,
        Err(e) => {
            device.release();
            return Err(e);
        }
    };
    uprintln!(
        "[iwlwifid] 8265 INIT probe HW_REV={rev:#x} API 36 CPU1={} CPU2={}",
        parsed.init.cpu1().len(),
        parsed.init.cpu2().len()
    );
    let result = device.boot(rev, &parsed);
    let stopped = device.stop(rev);
    let disabled = bus_master(device.ecam.va, false);
    if stopped.is_ok() && disabled {
        device.release();
        uprintln!("[iwlwifid] 8265 stopped, PCI DMA disabled");
    } else {
        uprintln!("[iwlwifid] 8265 stop={stopped:?} PCI DMA disabled={disabled}, DMA pages pinned");
    }
    result.and(stopped)?;
    disabled.then_some(()).ok_or("unconfirmed PCI DMA disable")
}
