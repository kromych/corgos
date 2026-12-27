//! 8086:24fd bring-up. The one-shot probe remains polled and passive.
//! Station mode requires a separate MSI and netd grant. See Intel iwlwifi cfg/8000.c, mvm/fw.c,
//! pcie/{trans,rx}.c, iwl-fh.h and iwl-prph.h for the gen1 transport.

use super::probe::command::{self, live, Ring, Session};
use super::probe::{self, Bus, Result8265, Upload, MS, RX_COUNT, RX_PUBLISHED};
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};
use corgos_abi::cap::{CapId, CAP_SELF_ASPACE};
use corgos_abi::vm::VmPerms;
use corgos_servers::wifi_files::vfs_read_all;
use corgos_servers::{ServerBootConfig, SLOT_HW_REG, SLOT_HW_REG1, SLOT_VFS_EP};
use corgos_wifi::iwl7265_fw as fw;
use corgos_wifi::iwl8265_fw::{self as image, Alive, FH_CHUNK_BYTES};
use libcorgo::{heap, pci, sys, uprintln};
#[path = "network.rs"]
mod network;

// One zeroed allocation. The first page holds 256 RBDs, the next two hold
// the RX completion index and keep-warm buffer. All offsets are page aligned.
const PAGE: usize = 4096;
const STATUS: usize = PAGE;
const KW: usize = 2 * PAGE;
const RX: usize = 3 * PAGE;
const STAGE: usize = RX + RX_COUNT * PAGE;
const TFD: usize = STAGE + FH_CHUNK_BYTES;
const BC: usize = TFD + 2 * 256 * command::TFD_BYTES;
const CMD: usize = BC + 5 * PAGE; // 31 x (256+64) x u16 byte counts
const PAGING: usize = CMD + command::COMMANDS * PAGE;
const PAGES: usize = PAGING / PAGE + 1 + 5 * 8; // API 36 CSS + five 32 KiB blocks
const STA_TFD: usize = PAGES * PAGE;
const STA_PAYLOAD: usize = STA_TFD + 2 * 256 * command::TFD_BYTES;
const STATION_PAGES: usize = (STA_PAYLOAD + 2 * live::SLOTS * live::FRAME_BYTES) / PAGE;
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
    pages: usize,
    irq: u8,
    dma_armed: bool,
    tx_armed: bool,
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

impl Ring for Device {
    fn closed(&self) -> u16 {
        // SAFETY: status occupies a dedicated, mapped DMA page.
        unsafe { read_volatile((self.va + STATUS as u64) as *const u16) }
    }

    fn page(&self, index: usize) -> &[u8] {
        assert!(index < RX_COUNT);
        let va = self.va + (RX + index * PAGE) as u64;
        // SAFETY: only called on a closed RBD after an acquire fence. The
        // caller finishes processing the page before clearing and reposting it.
        unsafe { core::slice::from_raw_parts(va as *const u8, PAGE) }
    }

    fn clear_rx(&self, index: usize) {
        assert!(index < RX_COUNT);
        // SAFETY: a closed page is exclusively CPU-owned after parsing.
        // Clear stale packet boundaries before returning it to hardware.
        unsafe {
            core::ptr::write_bytes((self.va as *mut u8).add(RX + index * PAGE), 0, PAGE);
        }
    }

    fn tx_buffer(&self, q: u8, index: u8) -> Result8265<u64> {
        if self.pages != STATION_PAGES {
            return Err("station DMA unavailable");
        }
        let slot = live::queue_slot(q)? * live::SLOTS + usize::from(index) % live::SLOTS;
        Ok(self.pa + (STA_PAYLOAD + slot * live::FRAME_BYTES) as u64)
    }

    fn submit(&self, pkt: live::TxPacket<'_>) -> Result8265<()> {
        let index = usize::from(pkt.index);
        let offset = (self.tx_buffer(pkt.queue, pkt.index)? - self.pa) as usize;
        let tfd = STA_TFD + (live::queue_slot(pkt.queue)? * 256 + index) * command::TFD_BYTES;
        let count = usize::from(pkt.queue) * 320 + index;
        if pkt.header.len() + pkt.frame.len() > live::FRAME_BYTES {
            return Err("oversized TX frame");
        }
        // SAFETY: two 256-entry TFD rings, SLOTS distinct payloads per
        // queue and 31 byte-count rows. The queue bounds pending frames
        // to SLOTS and the device sees the writes only after the fence.
        unsafe {
            let base = self.va as *mut u8;
            core::ptr::copy_nonoverlapping(pkt.header.as_ptr(), base.add(offset), pkt.header.len());
            core::ptr::copy_nonoverlapping(
                pkt.frame.as_ptr(),
                base.add(offset + pkt.header.len()),
                pkt.frame.len(),
            );
            core::ptr::copy_nonoverlapping(pkt.tfd.as_ptr(), base.add(tfd), pkt.tfd.len());
            let bc = base.add(BC) as *mut u16;
            write_volatile(bc.add(count), pkt.count);
            if index < 64 {
                write_volatile(bc.add(count + 256), pkt.count);
            }
        }
        fence(Ordering::SeqCst);
        self.write(
            fw::HBUS_TARG_WRPTR,
            (u32::from(pkt.queue) << 8) | u32::from(pkt.index.wrapping_add(1)),
        );
        Ok(())
    }

    fn publish(&self, index: usize, header: [u8; 8], data: &[u8]) -> Result8265<()> {
        if index >= 256 || data.len() > PAGE - header.len() {
            return Err("invalid command slot");
        }
        let offset = CMD + (index % command::COMMANDS) * PAGE;
        let tfd = command::descriptor(self.pa + offset as u64, data.len() + header.len())?;
        // SAFETY: all commands are synchronous. A page and TFD cannot be
        // reused before successful completion. Both indices are bounded.
        unsafe {
            let base = self.va as *mut u8;
            core::ptr::copy_nonoverlapping(header.as_ptr(), base.add(offset), header.len());
            core::ptr::copy_nonoverlapping(
                data.as_ptr(),
                base.add(offset + header.len()),
                data.len(),
            );
            core::ptr::copy_nonoverlapping(
                tfd.as_ptr(),
                base.add(TFD + index * tfd.len()),
                tfd.len(),
            );
        }
        fence(Ordering::SeqCst);
        self.write(fw::HBUS_TARG_WRPTR, ((index + 1) & 255) as u32);
        Ok(())
    }
}

fn bus_master(ecam: u64, irq: u8, enable: bool) -> bool {
    // SAFETY: init grants only this function's mapped ECAM page. Recheck
    // PCI identity, interrupt state and the command bit on every use.
    unsafe {
        if irq == 0 {
            pci::set_polled_dma(ecam, image::PCI_VENDOR_ID, image::PCI_DEVICE_ID, enable)
        } else {
            pci::set_msi_dma(
                ecam,
                image::PCI_VENDOR_ID,
                image::PCI_DEVICE_ID,
                irq,
                enable,
            )
        }
    }
}

impl Device {
    fn allocate(cfg: &ServerBootConfig) -> Result8265<Self> {
        if cfg.hw_present != 1 || cfg.bar_size != 8192 || cfg.bar1_size != 4096 {
            return Err("invalid PCI resource description");
        }
        let irq = u8::try_from(cfg.irq_num).map_err(|_| "invalid MSI number")?;
        let pages = if irq == 0 { PAGES } else { STATION_PAGES };
        let ecam = Registers::map(SLOT_HW_REG1, 1, "map ECAM")?;
        if !bus_master(ecam.va, irq, false) {
            return Err("PCI identity or command mismatch");
        }
        let bar = Registers::map(SLOT_HW_REG, 2, "map BAR0")?;
        let (cap, pa) = sys::dma_alloc(pages).map_err(|_| "allocate DMA")?;
        if !probe::dma_range(pa, pages) {
            let _ = sys::cap_delete(cap);
            return Err("DMA outside 36-bit aperture");
        }
        let va = heap::reserve_va_range((pages * PAGE) as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            cap,
            va,
            VmPerms::READ | VmPerms::WRITE,
            pages as u64,
        )
        .is_err()
        {
            let _ = sys::cap_delete(cap);
            heap::release_va_range(va, (pages * PAGE) as u64);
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
            irq,
            pages,
            dma_armed: false,
            tx_armed: false,
        })
    }

    // Deliberately no Drop for DMA. Only recycle storage before enabling it or
    // after the device and PCI command register both confirm a clean stop.
    fn release(self) -> Result8265<()> {
        sys::vm_unmap(CAP_SELF_ASPACE, self.va, self.pages as u64)
            .map_err(|_| "DMA unmap failed, pages pinned")?;
        heap::release_va_range(self.va, (self.pages * PAGE) as u64);
        sys::cap_delete(self.cap).map_err(|_| "DMA capability release failed")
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

    fn coalescing(&self, timeout: u8) {
        // SAFETY: byte-wide CSR within BAR0. The adjacent byte controls RX periodic IRQs.
        unsafe {
            write_volatile(
                (self.bar.va + fw::CSR_INT_COALESCING as u64) as *mut u8,
                timeout,
            );
        }
    }

    fn periodic_rx(&self, value: u8) {
        // SAFETY: byte-wide CSR within BAR0. Leave interrupt coalescing unchanged.
        unsafe {
            write_volatile(
                (self.bar.va + fw::CSR_INT_PERIODIC_REG as u64) as *mut u8,
                value,
            );
        }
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
        command::configure(self, self.pa + TFD as u64)?;
        if self.irq != 0 {
            for q in [live::DATA, live::MGMT] {
                let addr =
                    self.pa + (STA_TFD + live::queue_slot(q)? * 256 * command::TFD_BYTES) as u64;
                self.write(fw::fh_mem_cbbc_queue(u32::from(q)), (addr >> 8) as u32);
            }
        }
        self.set(fw::CSR_MAC_SHADOW_REG_CTRL, 0x800f_ffff)?;
        self.interrupts()?;
        // A failed readback does not prove that the enable write failed.
        self.dma_armed = true;
        if !bus_master(self.ecam.va, self.irq, true) {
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
        self.coalescing(fw::CSR_HOST_INT_TIMEOUT_DEF);
        self.write(fw::FH_RSCSR_CHNL0_RBDCB_WPTR_REG, RX_PUBLISHED as u32);
        // Bootstrap polls causes directly before starting the MSI event loop.
        self.write(fw::CSR_INT_MASK, fw::CSR_INT_BIT_FH_TX);
        self.write(fw::CSR_UCODE_DRV_GP1_CLR, fw::CSR_UCODE_SW_BIT_RFKILL);
        self.write(fw::CSR_UCODE_DRV_GP1_CLR, fw::CSR_UCODE_SW_BIT_RFKILL);
        Ok(())
    }

    fn wait_alive(&self, session: &mut Session) -> Result8265<Alive> {
        let end = self.now().saturating_add(2_000 * MS);
        while self.now() < end {
            self.interrupts()?;
            let index = probe::closed_index(self.closed(), session.consumed)?;
            fence(Ordering::Acquire);
            while session.consumed < index {
                let bytes = self.page(session.consumed);
                session.consumed += 1;
                if let Some(alive) = probe::alive_packet(bytes)? {
                    return Ok(alive);
                }
            }
            if session.consumed == RX_PUBLISHED {
                return Err("RX exhausted before ALIVE");
            }
            self.sleep(MS);
        }
        Err("ALIVE timeout")
    }

    fn boot(
        &mut self,
        label: &str,
        image: &image::Image<'_>,
        session: &mut Session,
    ) -> Result8265<Option<[u8; 6]>> {
        let mut upload = Upload {
            bus: self,
            deadline: self.now().saturating_add(5_000 * MS),
            chunks: 0,
        };
        let result = image.upload(&mut upload);
        uprintln!(
            "[iwlwifid] 8265 {label} completed FH chunks={}",
            upload.chunks
        );
        result?;
        let alive = self.wait_alive(session)?;
        let wfmp = self.peripheral(WFMP_MAC_ADDR_0).and_then(|first| {
            self.peripheral(WFMP_MAC_ADDR_1)
                .map(|last| probe::wfmp_address(first, last))
        });
        uprintln!(
            "[iwlwifid] 8265 {label} ALIVE {}.{:08x} rfkill={} WFMP MAC={}",
            alive.major,
            alive.minor,
            alive.rfkill,
            match wfmp {
                Ok(Some(_)) => "valid",
                Ok(None) => "invalid",
                Err(_) => "unavailable",
            }
        );
        if alive.rfkill {
            return Err("ALIVE RF kill");
        }
        self.tx_armed = true;
        command::start(self, alive.scd_base, self.pa + BC as u64)?;
        Ok(wfmp.ok().flatten())
    }

    fn paging(&self, session: &mut Session, paging: &image::Paging<'_>) -> Result8265<()> {
        let mut addresses = [0; 6];
        let blocks = paging.blocks().map_err(|_| "invalid paging blocks")?;
        if blocks.len() != addresses.len() {
            return Err("unexpected paging allocation");
        }
        let mut offset = PAGING;
        for (addr, block) in addresses.iter_mut().zip(blocks) {
            let len = block.allocation_bytes();
            if len > PAGES * PAGE - offset {
                return Err("paging allocation exhausted");
            }
            *addr = self.pa + offset as u64;
            // SAFETY: distinct, checked subrange of the pinned allocation.
            // Paging is still disabled until the command below.
            let dst =
                unsafe { core::slice::from_raw_parts_mut((self.va as *mut u8).add(offset), len) };
            block.copy_into(dst).map_err(|_| "paging copy failed")?;
            offset += len;
        }
        let body = paging
            .command(&addresses)
            .map_err(|_| "invalid paging DMA")?;
        session.send(self, image::FW_PAGING_BLOCK_CMD, &body)?;
        Ok(())
    }
}

pub(super) fn run(cfg: &ServerBootConfig) {
    if let Err(stage) = attempt(cfg) {
        let mode = if cfg.irq_num == 0 { "probe" } else { "station" };
        uprintln!("[iwlwifid] 8265 {mode} failed: {stage}");
    }
    // No further register access or filesystem requests from this process.
    for slot in [SLOT_HW_REG, SLOT_HW_REG1, SLOT_VFS_EP] {
        if sys::cap_delete(slot).is_err() {
            uprintln!("[iwlwifid] 8265 failed to drop capability {slot}");
        }
    }
}

fn attempt(cfg: &ServerBootConfig) -> Result8265<()> {
    if cfg.irq_num == 0 {
        return connect(cfg, None);
    }
    let mut network = network::Network::wait(cfg)?;
    let mut retries = 0;
    while let Err(reason) = connect(cfg, Some(&network)) {
        let delay = command::station::reconnect_delay(reason, retries).ok_or(reason)?;
        retries += 1;
        uprintln!(
            "[iwlwifid] 8265 {reason}, retry={retries} delay_ms={}",
            delay / MS
        );
        sys::thread_sleep_ns(delay);
        network.refresh()?;
    }
    Ok(())
}

fn connect(cfg: &ServerBootConfig, network: Option<&network::Network>) -> Result8265<()> {
    let bytes = vfs_read_all(image::FIRMWARE_PATH, image::APPROVED_FIRMWARE_SIZE)
        .ok_or("firmware missing, unreadable or oversized")?;
    let parsed =
        image::parse_approved_firmware(&bytes).map_err(|_| "unapproved or invalid firmware")?;
    let (radio, calibration) = epoch(
        cfg,
        "INIT",
        &parsed.init,
        parsed.phy_sku,
        |dev, session, wfmp| {
            let radio = session.radio(dev, parsed.phy_sku, wfmp)?;
            uprintln!(
                "[iwlwifid] 8265 NVM version={:#x} antennas={:#x} channels={} MAC override={}",
                radio.version,
                (radio.phy >> 16) & 0xff,
                radio.channels,
                radio.mac_override
            );
            session.send(
                dev,
                fw::MVM_TX_ANT_CONFIGURATION_CMD,
                &fw::build_tx_ant_cfg_cmd((radio.phy >> 16) & 15),
            )?;
            uprintln!("[iwlwifid] 8265 INIT antennas configured, starting calibration");
            let start = dev.now();
            session.calibrate(dev, &fw::build_phy_cfg_cmd(radio.phy, parsed.init_calib))?;
            uprintln!(
                "[iwlwifid] 8265 INIT complete PHY_DB blocks={} elapsed_ms={}",
                session.calibration.commands().len(),
                dev.now().saturating_sub(start) / MS
            );
            Ok((radio, core::mem::take(&mut session.calibration)))
        },
    )?;
    // No runtime reset or upload until INIT has stopped and PCI bus
    // mastering is confirmed disabled. Runtime gets fresh, zeroed rings.
    epoch(
        cfg,
        "RUNTIME",
        &parsed.runtime,
        parsed.phy_sku,
        |dev, session, _| {
            dev.paging(
                session,
                parsed
                    .runtime
                    .paging
                    .as_ref()
                    .ok_or("missing runtime paging")?,
            )?;
            uprintln!("[iwlwifid] 8265 RUNTIME paging enabled");
            session.send(
                dev,
                fw::MVM_TX_ANT_CONFIGURATION_CMD,
                &fw::build_tx_ant_cfg_cmd((radio.phy >> 16) & 15),
            )?;
            for data in calibration.commands() {
                session.send(dev, fw::MVM_PHY_DB_CMD, data)?;
            }
            uprintln!(
                "[iwlwifid] 8265 RUNTIME replayed PHY_DB blocks={}",
                calibration.commands().len()
            );
            session.send(
                dev,
                fw::MVM_PHY_CONFIGURATION_CMD,
                &fw::build_phy_cfg_cmd(radio.phy, parsed.runtime_calib),
            )?;
            uprintln!("[iwlwifid] 8265 RUNTIME PHY configured");
            if let Some(net) = network {
                session.start_live(dev, &net.config.ssid, &radio)?;
                uprintln!(
                    "[iwlwifid] 8265 NVM station channels={:?}",
                    radio.station_channels
                );
            }
            let scan = session.listen(dev, &radio);
            if network.is_some() {
                let active = session.active()?;
                if active.profile_updates != 0 {
                    uprintln!(
                        "[iwlwifid] 8265 MCC refreshes={} source={:?}",
                        active.profile_updates,
                        active.profile_source
                    );
                }
                uprintln!(
                    "[iwlwifid] 8265 eligible channels={:?} SSID match={} WPA2 candidate={}",
                    active.channels,
                    active.matched_ssid,
                    active.candidate.is_some()
                );
            }
            match scan? {
                Some((channels, beacons)) => uprintln!(
                    "[iwlwifid] 8265 passive scan complete channels={channels} beacons={beacons}"
                ),
                None => uprintln!("[iwlwifid] 8265 passive scan skipped, no eligible channels"),
            }
            if let Some(net) = network {
                let peer = session.configure(dev, &radio)?;
                uprintln!(
                    "[iwlwifid] 8265 WPA2 station configured channel={}",
                    peer.channel
                );
                let mut station = command::station::Station::new(
                    &net.config,
                    &peer,
                    session.active()?.local,
                    net.nonce,
                )?;
                let result = session.associate(dev, &peer);
                uprintln!(
                    "[iwlwifid] 8265 TE reply[status,id,uid,mac] notice[uid,mac,action,ok] {:?}",
                    session.active()?.time_event
                );
                result?;
                uprintln!("[iwlwifid] 8265 associated, awaiting WPA2 authorization");
                station.authorize(session, dev, &peer)?;
                return net.serve(dev, session, &mut station);
            }
            Ok(())
        },
    )
}

fn epoch<T>(
    cfg: &ServerBootConfig,
    label: &str,
    firmware: &image::Image<'_>,
    phy: u32,
    action: impl FnOnce(&Device, &mut Session, Option<[u8; 6]>) -> Result8265<T>,
) -> Result8265<T> {
    let mut device = Device::allocate(cfg)?;
    let rev = match device.claim() {
        Ok(rev) => rev,
        Err(e) => {
            device.release()?;
            return Err(e);
        }
    };
    uprintln!(
        "[iwlwifid] 8265 {label} probe HW_REV={rev:#x} API 36 CPU1={} CPU2={}",
        firmware.cpu1().len(),
        firmware.cpu2().len()
    );
    let mut session = Session::default();
    let start = device.now();
    let result = device
        .prepare(rev, phy)
        .and_then(|()| device.boot(label, firmware, &mut session))
        .and_then(|wfmp| action(&device, &mut session, wfmp));
    if result.is_err() {
        if let Ok(active) = session.active() {
            for q in [live::MGMT, live::DATA] {
                if let Ok(queue) = active.queue(q) {
                    uprintln!(
                        "[iwlwifid] 8265 queue={q} ack={} failed={} pending={} RX dropped={}",
                        queue.acked,
                        queue.failed,
                        queue.pending(),
                        active.dropped
                    );
                }
            }
        }
        uprintln!(
            "[iwlwifid] 8265 {label} op={:#x} section={} commands={} rx={} last(group,op,len)={:?} PHY_DB={}",
            session.last_op,
            session.section,
            session.issued,
            session.consumed,
            session.last_rx,
            session.calibration.commands().len()
        );
        if let Some(header) = &session.nvm_header {
            uprintln!("[iwlwifid] 8265 {header:?}");
        }
    }
    let (stopped, disabled) =
        probe::quiesce(&device, rev, device.dma_armed, device.tx_armed, || {
            bus_master(device.ecam.va, device.irq, false)
        });
    if stopped.is_ok() && disabled {
        device.release()?;
        uprintln!(
            "[iwlwifid] 8265 {label} stopped, PCI DMA disabled commands={} rx={} elapsed_ms={}",
            session.issued,
            session.consumed,
            sys::clock_ns().saturating_sub(start) / MS
        );
    } else {
        uprintln!("[iwlwifid] 8265 stop={stopped:?} PCI DMA disabled={disabled}, DMA pages pinned");
    }
    probe::finish(result, stopped, disabled)
}
