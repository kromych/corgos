//! Demand-loaded, event-driven Intel Wireless-AC 7265 (`8086:095a`) Wi-Fi driver (`iwlwifid`).
//!
//! Spawned by `init` only when PCIe discovery finds an Intel 7265 network controller.
//! Reads `/lib/firmware/iwlwifi-7265D-29.ucode` and `/etc/wifi.conf` over `SLOT_VFS_EP`,
//! initializes BAR0 PCIe CSR/PRPH/FH/SCD DMA rings, boots INIT firmware to read the
//! factory NVM MAC and run RF calibrations (`PHY_DB`), boots RUNTIME firmware and replays
//! `PHY_DB`, configures DQA queues and MAC/PHY/Binding/STA contexts, scans 2.4/5 GHz
//! channels for the configured SSID, performs 802.11 Open Auth + Assoc + WPA2-PSK 4-way
//! handshake (AES-CCMP), and bridges 802.3 Ethernet frames with `netd` over `NicShmRing`.
//!
//! Limitations: operates in 20 MHz STA infrastructure mode with software AES-CCMP over
//! `corgos_wifi::crypto` (`DIS_DECRYPT | DIS_GRP_DECRYPT`) and non-aggregated TX frames.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};
use corgos_abi::cap::{CapId, CapKind, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::PosixOp;
use corgos_abi::vm::VmPerms;
use corgos_servers::nic_ring::{NicShmRing, NIC_RING_PAGES, NIC_SLOT_STRIDE};
use corgos_servers::{
    read_boot_config, SLOT_HW_IRQ, SLOT_HW_REG, SLOT_NIC0_RX_NOTIF, SLOT_NIC0_SHM,
    SLOT_NIC0_TX_NOTIF, SLOT_VFS_EP,
};
use corgos_wifi::ieee80211::{
    build_assoc_req, build_auth_req, data_80211_to_eth, eth_to_80211_data_with_key,
    frame_type_subtype, header_len_80211, parse_assoc_resp, parse_auth_resp,
    parse_beacon_or_probe_resp, ScannedBss, Wpa2Handshake, Wpa2State, ETH_TYPE_EAPOL, LLC_SNAP_HDR,
};
use corgos_wifi::iwl7265_fw::{
    self as fw, build_add_sta_cmd, build_beacon_filter_disable_cmd, build_binding_cmd,
    build_bt_coex_cmd, build_dqa_enable_cmd, build_lmac_scan_cmd, build_lq_cmd,
    build_mac_context_cmd, build_mac_power_cmd, build_mcast_filter_pass_all_cmd,
    build_mcc_update_cmd, build_mvm_tx_cmd_hdr, build_nvm_read_cmd, build_phy_cfg_cmd,
    build_phy_context_cmd, build_phy_db_cmd, build_power_table_cmd, build_scd_txq_cfg_cmd,
    build_sf_cfg_cmd, build_time_event_cmd, build_time_event_remove_cmd, build_time_quota_cmd,
    build_tx_ant_cfg_cmd, parse_alive_resp, parse_nvm_hw_mac, parse_tlv_firmware, FwSection,
    MacContextCfg, ParsedIwlFirmware,
};
use corgos_wifi::{parse_wifi_conf, WifiConfig};
use libcorgo::{heap, sys, uprintln};

const RX_RING_COUNT: usize = 256;
const RX_BUF_SIZE: usize = 4096;
const TX_TFD_COUNT: usize = 256;
const TX_TFD_SIZE: usize = 128;
const TX_TB0_SIZE: usize = 16;
const SCD_BC_ENTRIES_PER_Q: usize = 256 + 64;
const SCD_BC_QUEUES: usize = 31;
const SCD_BC_PAGES: usize = (SCD_BC_QUEUES * SCD_BC_ENTRIES_PER_Q * 2).div_ceil(4096);
const FW_STAGE_PAGES: usize = 32; // 128 KiB DMA staging buffer for FH ucode load
const VFS_CHUNK: usize = 65536;

// We keep 3 active TX ring allocations mapped to concrete hardware queue IDs:
// slot 0 = command queue (`DQA_CMD_QUEUE = 0` or `LEGACY_CMD_QUEUE = 9`),
// slot 1 = aux queue (`DQA_AUX_QUEUE = 1` or `LEGACY_AUX_QUEUE = 15`),
// slot 2 = BE data/mgmt queue (`DQA_DATA_BE_QUEUE = 5` or `LEGACY_DATA_BE_QUEUE = 0`).
const SLOT_CMD: usize = 0;
const SLOT_AUX: usize = 1;
const SLOT_DATA: usize = 2;

fn vfs_read_all(path: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let pb = path.as_bytes();
    if pb.is_empty() || pb.len() > 4096 {
        return None;
    }
    let (p_shm, _) = sys::frame_alloc(1).ok()?;
    let p_va = heap::reserve_va_range(4096);
    sys::vm_map(CAP_SELF_ASPACE, p_shm, p_va, VmPerms::READ | VmPerms::WRITE, 1).ok()?;
    // SAFETY: `p_va` maps freshly allocated `p_shm` RW (`pb.len() <= 4096`).
    unsafe { core::ptr::copy_nonoverlapping(pb.as_ptr(), p_va as *mut u8, pb.len()) };
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, p_va, 1);

    let pages = VFS_CHUNK / 4096;
    let (buf_shm, _) = sys::frame_alloc(pages).ok()?;
    let buf_va = heap::reserve_va_range(VFS_CHUNK as u64);
    sys::vm_map(
        CAP_SELF_ASPACE,
        buf_shm,
        buf_va,
        VmPerms::READ | VmPerms::WRITE,
        pages as u64,
    )
    .ok()?;

    let mut out = Vec::new();
    let mut offset = 0u64;
    let mut ok_any = false;
    while out.len() < max_bytes {
        let mut rreq = IpcMsg {
            tag: PosixOp::Read as u64,
            ..IpcMsg::default()
        };
        rreq.words[0] = pb.len() as u64;
        rreq.words[1] = offset;
        rreq.words[2] = VFS_CHUNK as u64;
        rreq.caps[0] = p_shm;
        rreq.caps[1] = buf_shm;
        rreq.cap_count = 2;
        let Ok(rrep) = sys::ipc_call(SLOT_VFS_EP, &rreq) else {
            break;
        };
        let n = rrep.words[0] as i64;
        if n < 0 {
            break;
        }
        ok_any = true;
        if n == 0 {
            break;
        }
        let take = (n as usize).min(VFS_CHUNK).min(max_bytes - out.len());
        // SAFETY: `buf_va` maps `buf_shm` RW (`take <= VFS_CHUNK`).
        let slice = unsafe { core::slice::from_raw_parts(buf_va as *const u8, take) };
        out.extend_from_slice(slice);
        offset += take as u64;
        if take < VFS_CHUNK {
            break;
        }
    }

    let _ = sys::vm_unmap(CAP_SELF_ASPACE, buf_va, pages as u64);
    let _ = sys::cap_delete(buf_shm);
    let _ = sys::cap_delete(p_shm);
    if ok_any && !out.is_empty() {
        Some(out)
    } else {
        None
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IwlTfdTb {
    lo: u32,
    hi_n_len: u16,
}

#[repr(C, packed)]
struct IwlTfd {
    _res0: [u8; 3],
    num_tbs: u8,
    tbs: [IwlTfdTb; 20],
    _res1: u32,
}

struct Iwl7265Hw {
    bar0_va: u64,
    irq_notif: CapId,
    hw_rev: u32,
    dw_bc_table: bool,
    qids: [u32; 3],
    // RX ring: 256 x 4 KiB buffers, RBDCB, RX status write-back page
    rx_buf_vas: [u64; RX_RING_COUNT],
    rx_buf_pas: [u64; RX_RING_COUNT],
    rbdcb_va: u64,
    rbdcb_pa: u64,
    rx_stts_va: u64,
    rx_stts_pa: u64,
    rx_read_idx: usize,
    // 3 TX rings (CMD, AUX, DATA): 256 TFDs (32 KiB) + payload DMA pool (64 KiB) each
    tx_tfd_va: [u64; 3],
    tx_tfd_pa: [u64; 3],
    tx_buf_va: [u64; 3],
    tx_buf_pa: [u64; 3],
    tx_wptr: [usize; 3],
    // Keep-warm page (4 KiB), TX scratch page (4 KiB), SCD byte-count table (20 KiB), FW staging (128 KiB)
    kw_pa: u64,
    tx_scratch_pa: u64,
    scd_bc_va: u64,
    scd_bc_pa: u64,
    fw_stage_va: u64,
    fw_stage_pa: u64,
    // Live MVM state updated inside `service_irq`
    int_mask: u32,
    lq_ready: bool,
    tx_in_flight: usize,
    tx_fail_logs: u32,
    fw_chunk_done: bool,
    alive_ok: bool,
    sched_base: u32,
    err_tbl_base: u32,
    init_complete: bool,
    scan_complete: bool,
    te_started: bool,
    phy_db_blobs: Vec<(u16, Vec<u8>)>,
    mac: [u8; 6],
    mac_known: bool,
    last_rx_channel: u8,
    // Pending synchronous host-command tracking
    wait_cmd_idx: Option<(u32, u8)>,
    wait_cmd_done: bool,
    wait_cmd_failed: bool,
    wait_cmd_resp: Vec<u8>,
}

impl Iwl7265Hw {
    #[inline]
    fn r32(&self, off: u32) -> u32 {
        // SAFETY: `self.bar0_va` maps the 8 KiB Intel 7265 BAR0 MMIO window (`off < 8192`).
        unsafe { read_volatile((self.bar0_va + off as u64) as *const u32) }
    }

    #[inline]
    fn w32(&self, off: u32, val: u32) {
        // SAFETY: `self.bar0_va` maps the 8 KiB Intel 7265 BAR0 MMIO window (`off < 8192`).
        unsafe { write_volatile((self.bar0_va + off as u64) as *mut u32, val) }
    }

    #[inline]
    fn w8(&self, off: u32, val: u8) {
        // SAFETY: `self.bar0_va` maps the 8 KiB Intel 7265 BAR0 MMIO window (`off < 8192`).
        unsafe { write_volatile((self.bar0_va + off as u64) as *mut u8, val) }
    }

    fn set_bits(&self, off: u32, mask: u32) {
        self.w32(off, self.r32(off) | mask);
    }

    fn clear_bits(&self, off: u32, mask: u32) {
        self.w32(off, self.r32(off) & !mask);
    }

    fn grab_nic_access(&self) -> bool {
        self.set_bits(fw::CSR_GP_CNTRL, fw::CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ);
        let want = fw::CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY;
        let mask = want | fw::CSR_GP_CNTRL_REG_FLAG_GOING_TO_SLEEP;
        for _ in 0..200_000u32 {
            if (self.r32(fw::CSR_GP_CNTRL) & mask) == want {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    fn release_nic_access(&self) {
        self.clear_bits(fw::CSR_GP_CNTRL, fw::CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ);
    }

    fn prph_r32(&self, addr: u32) -> u32 {
        self.w32(fw::HBUS_TARG_PRPH_RADDR, (addr & 0x000F_FFFF) | (3 << 24));
        self.r32(fw::HBUS_TARG_PRPH_RDAT)
    }

    fn prph_w32(&self, addr: u32, val: u32) {
        self.w32(fw::HBUS_TARG_PRPH_WADDR, (addr & 0x000F_FFFF) | (3 << 24));
        self.w32(fw::HBUS_TARG_PRPH_WDAT, val);
    }

    fn write_sram_zeros(&self, addr: u32, dwords: usize) {
        if !self.grab_nic_access() {
            return;
        }
        self.w32(fw::HBUS_TARG_MEM_WADDR, addr);
        for _ in 0..dwords {
            self.w32(fw::HBUS_TARG_MEM_WDAT, 0);
        }
        self.release_nic_access();
    }

    fn write_sram_u32(&self, addr: u32, val: u32) {
        self.w32(fw::HBUS_TARG_MEM_WADDR, addr);
        self.w32(fw::HBUS_TARG_MEM_WDAT, val);
    }

    fn alloc_dma_zeroed(pages: usize) -> (u64, u64) {
        let (cap, pa) = sys::dma_alloc(pages).expect("iwlwifid dma_alloc");
        let va = heap::reserve_va_range((pages * 4096) as u64);
        sys::vm_map(
            CAP_SELF_ASPACE,
            cap,
            va,
            VmPerms::READ | VmPerms::WRITE,
            pages as u64,
        )
        .expect("iwlwifid vm_map dma");
        // SAFETY: `va` maps freshly allocated `pages * 4096` DMA RAM exclusively RW.
        unsafe { core::ptr::write_bytes(va as *mut u8, 0, pages * 4096) };
        (va, pa)
    }

    fn new(bar0_va: u64, irq_notif: CapId) -> Self {
        let mut rx_buf_vas = [0u64; RX_RING_COUNT];
        let mut rx_buf_pas = [0u64; RX_RING_COUNT];
        for chunk in 0..8usize {
            let (va, pa) = Self::alloc_dma_zeroed(32);
            for j in 0..32usize {
                rx_buf_vas[chunk * 32 + j] = va + (j * RX_BUF_SIZE) as u64;
                rx_buf_pas[chunk * 32 + j] = pa + (j * RX_BUF_SIZE) as u64;
            }
        }
        let (rbdcb_va, rbdcb_pa) = Self::alloc_dma_zeroed(1);
        let (rx_stts_va, rx_stts_pa) = Self::alloc_dma_zeroed(1);
        let mut tx_tfd_va = [0u64; 3];
        let mut tx_tfd_pa = [0u64; 3];
        let mut tx_buf_va = [0u64; 3];
        let mut tx_buf_pa = [0u64; 3];
        for s in 0..3 {
            let (tv, tp) = Self::alloc_dma_zeroed((TX_TFD_COUNT * TX_TFD_SIZE) / 4096);
            // Data TX queue gets 64 pages (128 x 2 KiB slots) so sustained TCP ACK bursts
            // never overwrite an in-flight DMA buffer before hardware completes it.
            let buf_pages = if s == SLOT_DATA { 64 } else { 16 };
            let (bv, bp) = Self::alloc_dma_zeroed(buf_pages);
            tx_tfd_va[s] = tv;
            tx_tfd_pa[s] = tp;
            tx_buf_va[s] = bv;
            tx_buf_pa[s] = bp;
        }
        let (_kw_va, kw_pa) = Self::alloc_dma_zeroed(1);
        let (_scr_va, tx_scratch_pa) = Self::alloc_dma_zeroed(1);
        let (scd_bc_va, scd_bc_pa) = Self::alloc_dma_zeroed(SCD_BC_PAGES);
        let (fw_stage_va, fw_stage_pa) = Self::alloc_dma_zeroed(FW_STAGE_PAGES);

        let mut hw = Self {
            bar0_va,
            irq_notif,
            hw_rev: 0,
            dw_bc_table: false,
            qids: [fw::DQA_CMD_QUEUE, fw::DQA_AUX_QUEUE, fw::DQA_DATA_BE_QUEUE],
            rx_buf_vas,
            rx_buf_pas,
            rbdcb_va,
            rbdcb_pa,
            rx_stts_va,
            rx_stts_pa,
            rx_read_idx: 0,
            tx_tfd_va,
            tx_tfd_pa,
            tx_buf_va,
            tx_buf_pa,
            tx_wptr: [0; 3],
            kw_pa,
            tx_scratch_pa,
            scd_bc_va,
            scd_bc_pa,
            fw_stage_va,
            fw_stage_pa,
            int_mask: 0,
            lq_ready: false,
            tx_in_flight: 0,
            tx_fail_logs: 0,
            fw_chunk_done: false,
            alive_ok: false,
            sched_base: 0,
            err_tbl_base: 0,
            init_complete: false,
            scan_complete: false,
            te_started: false,
            phy_db_blobs: Vec::new(),
            mac: [0; 6],
            mac_known: false,
            last_rx_channel: 7,
            wait_cmd_idx: None,
            wait_cmd_done: false,
            wait_cmd_failed: false,
            wait_cmd_resp: Vec::new(),
        };
        hw.hw_rev = hw.r32(fw::CSR_HW_REV);
        hw
    }

    fn set_hw_ready(&self) -> bool {
        self.set_bits(
            fw::CSR_HW_IF_CONFIG_REG,
            fw::CSR_HW_IF_CONFIG_REG_BIT_NIC_READY,
        );
        for _ in 0..50_000u32 {
            if (self.r32(fw::CSR_HW_IF_CONFIG_REG) & fw::CSR_HW_IF_CONFIG_REG_BIT_NIC_READY) != 0 {
                self.set_bits(fw::CSR_MBOX_SET_REG, fw::CSR_MBOX_SET_REG_OS_ALIVE);
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    fn prepare_card_hw(&self) -> bool {
        if self.set_hw_ready() {
            return true;
        }
        self.set_bits(
            fw::CSR_DBG_LINK_PWR_MGMT_REG,
            fw::CSR_RESET_LINK_PWR_MGMT_DISABLED,
        );
        sys::thread_sleep_ns(1_000_000);
        for _ in 0..10u32 {
            self.set_bits(fw::CSR_HW_IF_CONFIG_REG, fw::CSR_HW_IF_CONFIG_REG_PREPARE);
            for _ in 0..50u32 {
                if self.set_hw_ready() {
                    return true;
                }
                sys::thread_sleep_ns(1_000_000);
            }
            sys::thread_sleep_ns(10_000_000);
        }
        false
    }

    fn stop_device(&mut self) {
        self.int_mask = 0;
        self.w32(fw::CSR_INT_MASK, 0);
        self.w32(fw::CSR_INT, 0xFFFF_FFFF);
        self.w32(fw::CSR_FH_INT_STATUS, 0xFFFF_FFFF);

        if self.grab_nic_access() {
            self.prph_w32(fw::SCD_TXFACT, 0);
            for ch in 0..fw::FH_TCSR_CHNL_NUM {
                self.w32(fw::FH_TCSR_CHNL_TX_CONFIG_BASE + ch * 0x20, 0);
                let idle_bit = (1u32 << ch) << 16;
                for _ in 0..2000u32 {
                    if (self.r32(fw::FH_TSSR_TX_STATUS_REG) & idle_bit) != 0 {
                        break;
                    }
                    core::hint::spin_loop();
                }
            }
            self.w32(fw::FH_MEM_RCSR_CHNL0_CONFIG_REG, 0);
            for _ in 0..5000u32 {
                if (self.r32(fw::FH_MEM_RSSR_RX_STATUS_REG)
                    & fw::FH_RSSR_CHNL0_RX_STATUS_CHNL_IDLE)
                    != 0
                {
                    break;
                }
                core::hint::spin_loop();
            }
            self.prph_w32(fw::APMG_CLK_DIS_REG, fw::APMG_CLK_VAL_DMA_CLK_RQT);
            self.release_nic_access();
        }
        sys::thread_sleep_ns(1_000_000);
        self.set_bits(
            fw::CSR_DBG_LINK_PWR_MGMT_REG,
            fw::CSR_RESET_LINK_PWR_MGMT_DISABLED,
        );
        self.set_bits(
            fw::CSR_HW_IF_CONFIG_REG,
            fw::CSR_HW_IF_CONFIG_REG_PREPARE | fw::CSR_HW_IF_CONFIG_REG_ENABLE_PME,
        );
        sys::thread_sleep_ns(1_000_000);
        self.clear_bits(
            fw::CSR_DBG_LINK_PWR_MGMT_REG,
            fw::CSR_RESET_LINK_PWR_MGMT_DISABLED,
        );
        sys::thread_sleep_ns(5_000_000);
        self.set_bits(fw::CSR_RESET, fw::CSR_RESET_REG_FLAG_STOP_MASTER);
        for _ in 0..50_000u32 {
            if (self.r32(fw::CSR_RESET) & fw::CSR_RESET_REG_FLAG_MASTER_DISABLED) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        self.clear_bits(fw::CSR_GP_CNTRL, fw::CSR_GP_CNTRL_REG_FLAG_INIT_DONE);
        self.w32(fw::CSR_RESET, fw::CSR_RESET_REG_FLAG_SW_RESET);
        sys::thread_sleep_ns(5_000_000);
    }

    fn apm_and_nic_init(&mut self, phy_sku: u32) -> bool {
        if !self.prepare_card_hw() {
            return false;
        }
        self.w32(fw::CSR_RESET, fw::CSR_RESET_REG_FLAG_SW_RESET);
        sys::thread_sleep_ns(5_000_000);
        self.w32(fw::CSR_INT, 0xFFFF_FFFF);

        // APM init (7000 family).
        self.set_bits(
            fw::CSR_GIO_CHICKEN_BITS,
            fw::CSR_GIO_CHICKEN_BITS_DIS_L0S_EXIT_TIMER
                | fw::CSR_GIO_CHICKEN_BITS_L1A_NO_L0S_RX,
        );
        self.set_bits(fw::CSR_DBG_HPET_MEM_REG, fw::CSR_DBG_HPET_MEM_REG_VAL);
        self.set_bits(
            fw::CSR_HW_IF_CONFIG_REG,
            fw::CSR_HW_IF_CONFIG_REG_BIT_HAP_WAKE_L1A,
        );
        self.clear_bits(fw::CSR_GIO_REG, fw::CSR_GIO_REG_VAL_L0S_ENABLED);
        self.set_bits(fw::CSR_GP_CNTRL, fw::CSR_GP_CNTRL_REG_FLAG_INIT_DONE);

        let mut ready = false;
        for _ in 0..250_000u32 {
            if (self.r32(fw::CSR_GP_CNTRL) & fw::CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY) != 0 {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !ready || !self.grab_nic_access() {
            return false;
        }
        self.prph_w32(fw::APMG_CLK_EN_REG, fw::APMG_CLK_VAL_DMA_CLK_RQT);
        let pdev = self.prph_r32(fw::APMG_PCIDEV_STT_REG);
        self.prph_w32(
            fw::APMG_PCIDEV_STT_REG,
            pdev | fw::APMG_PCIDEV_STT_VAL_L1_ACT_DIS,
        );
        let ps = self.prph_r32(fw::APMG_PS_CTRL_REG);
        self.prph_w32(
            fw::APMG_PS_CTRL_REG,
            (ps & !fw::APMG_PS_CTRL_MSK_PWR_SRC) | fw::APMG_PS_CTRL_EARLY_PWR_OFF_RESET_DIS,
        );
        self.release_nic_access();

        // Program radio & MAC revision bits into `CSR_HW_IF_CONFIG_REG` (`iwm_nic_config`).
        let radio_type = phy_sku & 0x3;
        let radio_step = (phy_sku >> 2) & 0x3;
        let radio_dash = (phy_sku >> 4) & 0x3;
        let mac_dash = self.hw_rev & 0x3;
        let mac_step = (self.hw_rev >> 2) & 0x3;
        let cfg_bits = mac_dash
            | (mac_step << 2)
            | (radio_type << 10)
            | (radio_dash << 12)
            | (radio_step << 14);
        let cfg_mask = fw::CSR_HW_IF_CONFIG_REG_MSK_MAC_DASH
            | fw::CSR_HW_IF_CONFIG_REG_MSK_MAC_STEP
            | fw::CSR_HW_IF_CONFIG_REG_MSK_PHY_TYPE
            | fw::CSR_HW_IF_CONFIG_REG_MSK_PHY_DASH
            | fw::CSR_HW_IF_CONFIG_REG_MSK_PHY_STEP
            | fw::CSR_HW_IF_CONFIG_REG_BIT_MAC_SI
            | fw::CSR_HW_IF_CONFIG_REG_BIT_RADIO_SI;
        let cur = self.r32(fw::CSR_HW_IF_CONFIG_REG);
        self.w32(fw::CSR_HW_IF_CONFIG_REG, (cur & !cfg_mask) | cfg_bits);

        self.setup_rx_and_tx_rings();
        self.set_bits(fw::CSR_MAC_SHADOW_REG_CTRL, 0x800F_FFFF);
        true
    }

    fn setup_rx_and_tx_rings(&mut self) {
        self.rx_read_idx = 0;
        self.tx_wptr = [0; 3];
        // SAFETY: DMA ring buffers are exclusively owned by `self` and mapped RW.
        unsafe {
            let rbdcb = self.rbdcb_va as *mut u32;
            for (i, &pa) in self.rx_buf_pas.iter().enumerate().take(RX_RING_COUNT) {
                write_volatile(rbdcb.add(i), (pa >> 8) as u32);
            }
            core::ptr::write_bytes(self.rx_stts_va as *mut u8, 0, 4096);
            core::ptr::write_bytes(self.scd_bc_va as *mut u8, 0, SCD_BC_PAGES * 4096);
            for &va in &self.tx_tfd_va {
                core::ptr::write_bytes(va as *mut u8, 0, TX_TFD_COUNT * TX_TFD_SIZE);
            }
        }
        fence(Ordering::SeqCst);

        if !self.grab_nic_access() {
            return;
        }
        // Program FH RX Channel 0 (exact legacy 7000-series register offsets).
        self.w32(fw::FH_MEM_RCSR_CHNL0_CONFIG_REG, 0);
        self.w32(fw::FH_MEM_RCSR_CHNL0_RBDCB_WPTR, 0);
        self.w32(fw::FH_MEM_RCSR_CHNL0_FLUSH_RB_REQ, 0);
        self.w32(fw::FH_RSCSR_CHNL0_RDPTR_REG, 0);
        self.w32(fw::FH_RSCSR_CHNL0_RBDCB_WPTR_REG, 0);
        self.w32(fw::FH_RSCSR_CHNL0_RBDCB_BASE_REG, (self.rbdcb_pa >> 8) as u32);
        self.w32(fw::FH_RSCSR_CHNL0_STTS_WPTR_REG, (self.rx_stts_pa >> 4) as u32);

        let rx_cfg = fw::FH_RCSR_RX_CONFIG_CHNL_EN
            | fw::FH_RCSR_CHNL0_RX_IGNORE_RXF_EMPTY
            | fw::FH_RCSR_CHNL0_RX_CONFIG_IRQ_DEST_INT_HOST
            | (fw::FH_RX_RB_TIMEOUT << 4)
            | (8u32 << 20); // RB_SIZE = 4K (0), RBDCB_SIZE = 2^8 = 256
        self.w32(fw::FH_MEM_RCSR_CHNL0_CONFIG_REG, rx_cfg);
        self.w8(fw::CSR_INT_COALESCING, fw::CSR_HOST_INT_TIMEOUT_LOW);
        self.w32(fw::FH_MEM_RSSR_RX_ENABLE_ERR_IRQ2DRV, 0xFFFF_FFFF);

        // Program Keep-Warm page and TX TFD ring bases (`FH_MEM_CBBC_QUEUE`).
        self.prph_w32(fw::SCD_TXFACT, 0);
        self.w32(fw::FH_KW_MEM_ADDR_REG, (self.kw_pa >> 4) as u32);
        for s in 0..3 {
            self.w32(fw::fh_mem_cbbc_queue(self.qids[s]), (self.tx_tfd_pa[s] >> 8) as u32);
        }
        let gp = self.prph_r32(fw::SCD_GP_CTRL);
        self.prph_w32(
            fw::SCD_GP_CTRL,
            gp | fw::SCD_GP_CTRL_AUTO_ACTIVE_MODE | fw::SCD_GP_CTRL_ENABLE_31_QUEUES,
        );
        self.release_nic_access();

        // Advance RX write pointer to publish all 256 free buffers (aligned to 8).
        self.w32(fw::FH_RSCSR_CHNL0_RBDCB_WPTR_REG, (RX_RING_COUNT - 8) as u32);
    }

    fn load_section_dma(&mut self, sec: &FwSection<'_>) -> bool {
        let max_chunk = FW_STAGE_PAGES * 4096;
        let mut off = 0usize;
        while off < sec.data.len() {
            let len = (sec.data.len() - off).min(max_chunk);
            let dst = sec.dst_addr.wrapping_add(off as u32);
            // SAFETY: `self.fw_stage_va` maps our 128 KiB DMA staging buffer (`len <= max_chunk`).
            unsafe {
                core::ptr::copy_nonoverlapping(
                    sec.data.as_ptr().add(off),
                    self.fw_stage_va as *mut u8,
                    len,
                );
            }
            fence(Ordering::SeqCst);

            let extended = (fw::FW_MEM_EXTENDED_START..=fw::FW_MEM_EXTENDED_END).contains(&dst);
            if !self.grab_nic_access() {
                return false;
            }
            if extended {
                let c = self.prph_r32(fw::LMPM_CHICK);
                self.prph_w32(fw::LMPM_CHICK, c | fw::LMPM_CHICK_EXTENDED_ADDR_SPACE);
            }
            self.fw_chunk_done = false;
            let ch = fw::FH_SRVC_CHNL;
            let cfg_reg = fw::FH_TCSR_CHNL_TX_CONFIG_BASE + ch * 0x20;
            let sts_reg = fw::FH_TCSR_CHNL_TX_BUF_STS_BASE + ch * 0x20;
            self.w32(cfg_reg, 0);
            self.w32(fw::FH_SRVC_CHNL_SRAM_ADDR_REG, dst);
            self.w32(fw::FH_TFDIB_CTRL0_BASE + ch * 8, self.fw_stage_pa as u32);
            let ctrl1 = ((len as u32) & 0x0FFF_FFFF)
                | ((((self.fw_stage_pa >> 32) as u32) & 0xF) << 28);
            self.w32(fw::FH_TFDIB_CTRL1_BASE + ch * 8, ctrl1);
            self.w32(sts_reg, fw::FH_TCSR_TX_BUF_STS_VALID);
            self.w32(
                cfg_reg,
                fw::FH_TCSR_TX_CONFIG_DMA_ENABLE | fw::FH_TCSR_TX_CONFIG_CIRQ_HOST_ENDTFD,
            );
            self.release_nic_access();

            let deadline = sys::clock_ns().saturating_add(1_000_000_000);
            while sys::clock_ns() < deadline && !self.fw_chunk_done {
                self.service_irq(|_, _| {});
                if self.fw_chunk_done {
                    break;
                }
                let mut item = [EventWaitItem {
                    cap: self.irq_notif,
                    kind: 0,
                    user_data: 1,
                    triggered_badge: 0,
                }];
                let _ = sys::event_wait(&mut item, 20_000_000);
            }
            if extended && self.grab_nic_access() {
                let c = self.prph_r32(fw::LMPM_CHICK);
                self.prph_w32(fw::LMPM_CHICK, c & !fw::LMPM_CHICK_EXTENDED_ADDR_SPACE);
                self.release_nic_access();
            }
            if !self.fw_chunk_done {
                return false;
            }
            off += len;
        }
        true
    }

    fn post_alive(&mut self) -> bool {
        if self.sched_base == 0 && self.grab_nic_access() {
            self.sched_base = self.prph_r32(fw::SCD_SRAM_BASE_ADDR);
            self.release_nic_access();
        }
        let nwords =
            ((fw::SCD_TRANS_TBL_MEM_UPPER_BOUND - fw::SCD_CONTEXT_MEM_LOWER_BOUND) / 4) as usize;
        self.write_sram_zeros(self.sched_base + fw::SCD_CONTEXT_MEM_LOWER_BOUND, nwords);

        if !self.grab_nic_access() {
            return false;
        }
        self.prph_w32(fw::SCD_DRAM_BASE_ADDR, (self.scd_bc_pa >> 10) as u32);
        self.prph_w32(fw::SCD_CHAINEXT_EN, 0);

        // Activate command TX queue in the hardware TX scheduler (SCD).
        let cmd_q = self.qids[SLOT_CMD];
        self.enable_ac_txq_locked(cmd_q, fw::TX_FIFO_CMD);
        self.prph_w32(fw::SCD_TXFACT, 0xFF);

        // Enable all 8 FH TX DMA channels.
        for ch in 0..fw::FH_TCSR_CHNL_NUM {
            self.w32(
                fw::FH_TCSR_CHNL_TX_CONFIG_BASE + ch * 0x20,
                fw::FH_TCSR_TX_CONFIG_DMA_ENABLE | fw::FH_TCSR_TX_CONFIG_DMA_CREDIT_ENABLE,
            );
        }
        self.set_bits(
            fw::FH_TX_CHICKEN_BITS_REG,
            fw::FH_TX_CHICKEN_BITS_SCD_AUTO_RETRY_EN,
        );
        // Keep `APMG_PCIDEV_STT_VAL_L1_ACT_DIS` set so the 7265 does not attempt
        // PCIe L1-Active transitions on hosts with ASPM disabled (prevents 0xffffffff reads).
        self.release_nic_access();
        true
    }

    fn enable_ac_txq_locked(&self, qid: u32, fifo: u8) {
        self.w32(fw::HBUS_TARG_WRPTR, qid << 8);
        self.prph_w32(fw::scd_queue_status_bits(qid), 1 << 19);
        let aggr = self.prph_r32(fw::SCD_AGGR_SEL);
        self.prph_w32(fw::SCD_AGGR_SEL, aggr & !(1 << qid));
        self.prph_w32(fw::scd_queue_rdptr(qid), 0);

        let ctx = self.sched_base + fw::SCD_CONTEXT_MEM_LOWER_BOUND + qid * 8;
        self.write_sram_u32(ctx, 0);
        self.write_sram_u32(ctx + 4, fw::SCD_FRAME_LIMIT | (fw::SCD_FRAME_LIMIT << 16));

        self.prph_w32(
            fw::scd_queue_status_bits(qid),
            (1 << 3) | (u32::from(fifo)) | (1 << 4) | fw::SCD_QUEUE_STTS_REG_MSK,
        );
        if qid == self.qids[SLOT_CMD] {
            let en = self.prph_r32(fw::SCD_EN_CTRL);
            self.prph_w32(fw::SCD_EN_CTRL, en | (1 << qid));
        }
    }

    fn dump_fw_error_table(&self) {
        if self.err_tbl_base < 0x80_0000 || !self.grab_nic_access() {
            return;
        }
        let mut w = [0u32; 28];
        self.w32(fw::HBUS_TARG_MEM_RADDR, self.err_tbl_base);
        for slot in &mut w {
            *slot = self.r32(fw::HBUS_TARG_MEM_RDAT);
        }
        self.release_nic_access();
        uprintln!(
            "[iwlwifid] FW errlog: valid={} id={:#x} pc={:#x} blink2={:#x} ilink1={:#x} data1={:#x} data2={:#x} hcmd={:#x} last_cmd={:#x}",
            w[0], w[1], w[2], w[5], w[6], w[8], w[9], w[20], w[26]
        );
    }

    fn boot_ucode(&mut self, sections: &[FwSection<'_>], phy_sku: u32, label: &str) -> bool {
        self.alive_ok = false;
        self.sched_base = 0;
        self.err_tbl_base = 0;
        if !self.apm_and_nic_init(phy_sku) {
            uprintln!("[iwlwifid] {label}: APM/NIC init failed");
            return false;
        }
        // Clear RFKILL/CMD_BLOCKED handshake bits and enable FH_TX interrupt for DMA upload.
        self.w32(fw::CSR_UCODE_DRV_GP1_CLR, fw::CSR_UCODE_SW_BIT_RFKILL);
        self.w32(fw::CSR_UCODE_DRV_GP1_CLR, fw::CSR_UCODE_DRV_GP1_BIT_CMD_BLOCKED);
        self.w32(fw::CSR_INT, 0xFFFF_FFFF);
        self.w32(fw::CSR_FH_INT_STATUS, 0xFFFF_FFFF);
        self.int_mask = fw::CSR_INT_BIT_FH_TX;
        self.w32(fw::CSR_INT_MASK, self.int_mask);
        self.w32(fw::CSR_UCODE_DRV_GP1_CLR, fw::CSR_UCODE_SW_BIT_RFKILL);

        for sec in sections.iter().filter(|s| !s.cpu2) {
            if !self.load_section_dma(sec) {
                uprintln!("[iwlwifid] {label}: failed loading section @{:#x}", sec.dst_addr);
                return false;
            }
        }

        // Enable runtime interrupts and release the 7265 embedded processor from reset.
        self.int_mask = fw::CSR_INI_SET_MASK;
        self.w32(fw::CSR_INT_MASK, self.int_mask);
        self.w32(fw::CSR_RESET, 0);

        let deadline = sys::clock_ns().saturating_add(1_500_000_000);
        while sys::clock_ns() < deadline && !self.alive_ok {
            self.service_irq(|_, _| {});
            if self.alive_ok {
                break;
            }
            let mut item = [EventWaitItem {
                cap: self.irq_notif,
                kind: 0,
                user_data: 1,
                triggered_badge: 0,
            }];
            let _ = sys::event_wait(&mut item, 50_000_000);
        }
        uprintln!(
            "[iwlwifid] {label} boot: alive_ok={} scd_base={:#x}",
            self.alive_ok,
            self.sched_base
        );
        if !self.alive_ok {
            return false;
        }
        self.post_alive()
    }

    fn update_sched(&self, qid: u32, idx: usize, sta_id: u8, frame_len: u16) {
        let mut len = frame_len + 8; // +4 CRC + 4 delimiter
        if self.dw_bc_table {
            len = len.div_ceil(4);
        }
        let val = ((u16::from(sta_id)) << 12) | (len & 0x0FFF);
        let q_off = (qid as usize) * SCD_BC_ENTRIES_PER_Q;
        // SAFETY: `self.scd_bc_va` maps `SCD_BC_PAGES * 4096` bytes (`qid < 31`, `idx < 256`).
        unsafe {
            let tbl = self.scd_bc_va as *mut u16;
            write_volatile(tbl.add(q_off + idx), val);
            if idx < 64 {
                write_volatile(tbl.add(q_off + TX_TFD_COUNT + idx), val);
            }
        }
        fence(Ordering::SeqCst);
    }

    /// Send an MVM host command on the command queue and wait for its completion response.
    fn send_cmd_sync(&mut self, group_id: u8, cmd_id: u8, payload: &[u8]) -> Option<Vec<u8>> {
        let hdr_len = if group_id != 0 { 8usize } else { 4usize };
        let total = hdr_len + payload.len();
        if total > 4096 {
            uprintln!("[iwlwifid] cmd {cmd_id:#x} too large ({total} bytes)");
            return None;
        }
        let qid = self.qids[SLOT_CMD];
        let idx = self.tx_wptr[SLOT_CMD] % TX_TFD_COUNT;
        let slot_off = ((idx % 16) * 4096) as u64;
        let buf_va = self.tx_buf_va[SLOT_CMD] + slot_off;
        let buf_pa = self.tx_buf_pa[SLOT_CMD] + slot_off;

        // SAFETY: `buf_va` lies within our 64 KiB DMA payload buffer (`total <= 4096`, 16 x 4 KiB slots)
        // and `tfd_ptr` lies within our 32 KiB TFD ring (`idx < 256`).
        unsafe {
            let p = buf_va as *mut u8;
            if group_id != 0 {
                *p.add(0) = cmd_id;
                *p.add(1) = group_id;
                *p.add(2) = idx as u8;
                *p.add(3) = qid as u8;
                let plen = (payload.len() as u16).to_le_bytes();
                *p.add(4) = plen[0];
                *p.add(5) = plen[1];
                *p.add(6) = 0; // reserved
                *p.add(7) = 0; // version
            } else {
                *p.add(0) = cmd_id;
                *p.add(1) = 0; // flags
                *p.add(2) = idx as u8;
                *p.add(3) = qid as u8;
            }
            core::ptr::copy_nonoverlapping(payload.as_ptr(), p.add(hdr_len), payload.len());

            let tfd_ptr = (self.tx_tfd_va[SLOT_CMD] + (idx * TX_TFD_SIZE) as u64) as *mut IwlTfd;
            core::ptr::write_bytes(tfd_ptr as *mut u8, 0, TX_TFD_SIZE);
            (*tfd_ptr).num_tbs = 1;
            (*tfd_ptr).tbs[0] = IwlTfdTb {
                lo: buf_pa as u32,
                hi_n_len: (((buf_pa >> 32) as u16) & 0xF) | ((total as u16) << 4),
            };
        }
        fence(Ordering::SeqCst);

        self.wait_cmd_idx = Some((qid, idx as u8));
        self.wait_cmd_done = false;
        self.wait_cmd_failed = false;
        self.wait_cmd_resp.clear();

        if !self.grab_nic_access() {
            uprintln!("[iwlwifid] cmd grp={group_id:#x} id={cmd_id:#x} grab_nic_access failed (gp={:#x})", self.r32(fw::CSR_GP_CNTRL));
            return None;
        }
        self.update_sched(qid, idx, 0, 0);
        self.tx_wptr[SLOT_CMD] = (idx + 1) % TX_TFD_COUNT;
        self.w32(fw::HBUS_TARG_WRPTR, (qid << 8) | (self.tx_wptr[SLOT_CMD] as u32));

        let deadline = sys::clock_ns().saturating_add(1_000_000_000);
        while sys::clock_ns() < deadline && !self.wait_cmd_done {
            self.service_irq(|_, _| {});
            if self.wait_cmd_done {
                break;
            }
            let mut item = [EventWaitItem {
                cap: self.irq_notif,
                kind: 0,
                user_data: 1,
                triggered_badge: 0,
            }];
            let _ = sys::event_wait(&mut item, 20_000_000);
        }
        self.release_nic_access();
        self.wait_cmd_idx = None;
        if self.wait_cmd_done && !self.wait_cmd_failed {
            Some(core::mem::take(&mut self.wait_cmd_resp))
        } else {
            uprintln!(
                "[iwlwifid] cmd grp={group_id:#x} id={cmd_id:#x} failed (done={}, err={})",
                self.wait_cmd_done,
                self.wait_cmd_failed
            );
            None
        }
    }

    /// Transmit an 802.11 management or data frame on the BE TX queue using the
    /// required 7000-series `TB0 = 16 B` + `TB1 = header+body` split TFD layout.
    fn send_80211_frame(&mut self, frame: &[u8], sta_id: u8, is_5ghz: bool, is_mgmt: bool) -> bool {
        let Some(hdr_len) = header_len_80211(frame) else {
            return false;
        };
        let pad = if (hdr_len & 3) != 0 {
            4 - (hdr_len & 3)
        } else {
            0
        };
        let body = &frame[hdr_len..];
        let total = 4 + 56 + hdr_len + pad + body.len();
        if total > 2048 {
            return false;
        }
        let is_bcast = frame.len() >= 10 && (frame[4] & 1) != 0;
        let tx_hdr = build_mvm_tx_cmd_hdr(
            frame.len(),
            hdr_len,
            is_bcast,
            sta_id,
            is_5ghz,
            is_mgmt,
            self.lq_ready,
            self.tx_scratch_pa,
        );

        let qid = self.qids[SLOT_DATA];
        let idx = self.tx_wptr[SLOT_DATA] % TX_TFD_COUNT;
        let slot_off = ((idx % 128) * 2048) as u64;
        let buf_va = self.tx_buf_va[SLOT_DATA] + slot_off;
        let buf_pa = self.tx_buf_pa[SLOT_DATA] + slot_off;

        // SAFETY: `buf_va` lies within our 256 KiB data DMA buffer (`128 x 2048 B`, `total <= 2048`)
        // and `tfd_ptr` lies within our 32 KiB TFD ring (`idx < 256`).
        unsafe {
            let p = buf_va as *mut u8;
            *p.add(0) = fw::MVM_TX_CMD;
            *p.add(1) = 0;
            *p.add(2) = idx as u8;
            *p.add(3) = qid as u8;
            core::ptr::copy_nonoverlapping(tx_hdr.as_ptr(), p.add(4), 56);
            core::ptr::copy_nonoverlapping(frame.as_ptr(), p.add(60), hdr_len);
            if pad > 0 {
                core::ptr::write_bytes(p.add(60 + hdr_len), 0, pad);
            }
            core::ptr::copy_nonoverlapping(body.as_ptr(), p.add(60 + hdr_len + pad), body.len());

            let tfd_ptr = (self.tx_tfd_va[SLOT_DATA] + (idx * TX_TFD_SIZE) as u64) as *mut IwlTfd;
            core::ptr::write_bytes(tfd_ptr as *mut u8, 0, TX_TFD_SIZE);
            let hdr_seg_len = 4 + 56 + hdr_len + pad - TX_TB0_SIZE;
            let tb1_pa = buf_pa + TX_TB0_SIZE as u64;
            (*tfd_ptr).tbs[0] = IwlTfdTb {
                lo: buf_pa as u32,
                hi_n_len: (((buf_pa >> 32) as u16) & 0xF) | ((TX_TB0_SIZE as u16) << 4),
            };
            (*tfd_ptr).tbs[1] = IwlTfdTb {
                lo: tb1_pa as u32,
                hi_n_len: (((tb1_pa >> 32) as u16) & 0xF) | ((hdr_seg_len as u16) << 4),
            };
            if !body.is_empty() {
                let tb2_pa = buf_pa + (60 + hdr_len + pad) as u64;
                (*tfd_ptr).tbs[2] = IwlTfdTb {
                    lo: tb2_pa as u32,
                    hi_n_len: (((tb2_pa >> 32) as u16) & 0xF) | ((body.len() as u16) << 4),
                };
                (*tfd_ptr).num_tbs = 3;
            } else {
                (*tfd_ptr).num_tbs = 2;
            }
        }
        fence(Ordering::SeqCst);

        self.update_sched(qid, idx, sta_id, frame.len() as u16);
        self.tx_wptr[SLOT_DATA] = (idx + 1) % TX_TFD_COUNT;
        if self.grab_nic_access() {
            self.w32(fw::HBUS_TARG_WRPTR, (qid << 8) | (self.tx_wptr[SLOT_DATA] as u32));
            self.release_nic_access();
            self.tx_in_flight = self.tx_in_flight.saturating_add(1);
            true
        } else {
            if self.tx_fail_logs < 8 {
                self.tx_fail_logs += 1;
                uprintln!(
                    "[iwlwifid] TX grab_nic_access failed (gp={:#x})",
                    self.r32(fw::CSR_GP_CNTRL)
                );
            }
            false
        }
    }

    #[inline]
    fn closed_rx_idx(&self) -> usize {
        fence(Ordering::Acquire);
        // SAFETY: `self.rx_stts_va` maps our 4 KiB RX status DMA page (`closed_rb_num` at offset 0).
        let closed = (unsafe { read_volatile(self.rx_stts_va as *const u16) } & 0x0FFF) as usize;
        closed % RX_RING_COUNT
    }

    /// Service pending PCIe MSI interrupts and drain coalesced MVM RX packets without
    /// leaving latched edge-MSI bits or unconsumed buffers before unmasking.
    fn service_irq<F: FnMut(u8, &[u8])>(&mut self, mut cb: F) {
        self.w32(fw::CSR_INT_MASK, 0);

        for _pass in 0..32usize {
            let inta = self.r32(fw::CSR_INT);
            let fh_int = self.r32(fw::CSR_FH_INT_STATUS);
            if inta == 0xFFFF_FFFF || (inta & 0xFFFF_FFF0) == 0xA5A5_A5A0 {
                let _ = sys::irq_ack(SLOT_HW_IRQ);
                return;
            }
            if inta != 0 {
                self.w32(fw::CSR_INT, inta | !self.int_mask);
            }
            if (inta & fw::CSR_INT_BIT_FH_TX) != 0 {
                self.w32(fw::CSR_FH_INT_STATUS, fw::CSR_FH_INT_TX_MASK);
                self.fw_chunk_done = true;
            }
            if (inta & (fw::CSR_INT_BIT_FH_RX | fw::CSR_INT_BIT_SW_RX)) != 0 {
                self.w32(fw::CSR_FH_INT_STATUS, fw::CSR_FH_INT_RX_MASK);
            } else if fh_int != 0 && fh_int != 0xFFFF_FFFF {
                self.w32(fw::CSR_FH_INT_STATUS, fh_int);
            }
            if (inta & fw::CSR_INT_BIT_RX_PERIODIC) != 0 {
                self.w32(fw::CSR_INT, fw::CSR_INT_BIT_RX_PERIODIC);
            }
            self.w8(fw::CSR_INT_PERIODIC_REG, 0x00);
            if (inta & (fw::CSR_INT_BIT_FH_RX | fw::CSR_INT_BIT_SW_RX)) != 0 {
                self.w8(fw::CSR_INT_PERIODIC_REG, 0xFF);
            }
            if (inta & (fw::CSR_INT_BIT_HW_ERR | fw::CSR_INT_BIT_SW_ERR)) != 0 {
                uprintln!("[iwlwifid] Firmware/HW error IRQ inta={inta:#x} fh={fh_int:#x}");
                self.dump_fw_error_table();
            }

            let hw_idx = self.closed_rx_idx();
            let mut advanced = false;

            while self.rx_read_idx != hw_idx {
                let idx = self.rx_read_idx;
                self.rx_read_idx = (idx + 1) % RX_RING_COUNT;
                advanced = true;
                let buf_va = self.rx_buf_vas[idx];
                // SAFETY: `buf_va` maps our 4 KiB RX DMA buffer populated by hardware.
                let raw = unsafe { core::slice::from_raw_parts(buf_va as *const u8, RX_BUF_SIZE) };
                let mut off = 0usize;
                while off + 8 < RX_BUF_SIZE {
                    let len_n_flags = u32::from_le_bytes([
                        raw[off],
                        raw[off + 1],
                        raw[off + 2],
                        raw[off + 3],
                    ]);
                    let cmd_id = raw[off + 4];
                    let flags = raw[off + 5];
                    let pkt_idx = raw[off + 6];
                    let pkt_qid = raw[off + 7];
                    if len_n_flags == fw::FH_RSCSR_FRAME_INVALID
                        || ((pkt_qid & 0x7F) == 0 && pkt_idx == 0 && cmd_id == 0 && flags == 0)
                    {
                        break;
                    }
                    let pkt_len = (len_n_flags & 0x3FFF) as usize;
                    let total_len = 4 + pkt_len;
                    if pkt_len < 4 || off + total_len > RX_BUF_SIZE {
                        break;
                    }
                    let payload = &raw[off + 8..off + total_len];

                    match cmd_id {
                        fw::MVM_ALIVE if flags == 0 => {
                            if let Some((ok, scd, err_tbl)) = parse_alive_resp(payload) {
                                self.alive_ok = ok;
                                self.sched_base = scd;
                                self.err_tbl_base = err_tbl;
                            }
                        }
                        fw::MVM_CALIB_RES_NOTIF_PHY_DB if flags == 0 && payload.len() >= 4 => {
                            let ptype = u16::from_le_bytes([payload[0], payload[1]]);
                            let plen = u16::from_le_bytes([payload[2], payload[3]]) as usize;
                            if 4 + plen <= payload.len() {
                                self.phy_db_blobs.push((ptype, payload[4..4 + plen].to_vec()));
                            }
                        }
                        fw::MVM_INIT_COMPLETE_NOTIF if flags == 0 => {
                            self.init_complete = true;
                        }
                        fw::MVM_SCAN_ITERATION_COMPLETE if flags == 0 => {
                            self.scan_complete = true;
                        }
                        fw::MVM_TIME_EVENT_NOTIFICATION if flags == 0 && payload.len() >= 24 => {
                            let act = u32::from_le_bytes([
                                payload[16], payload[17], payload[18], payload[19],
                            ]);
                            if (act & 1) != 0 {
                                self.te_started = true;
                            }
                        }
                        fw::MVM_REPLY_RX_PHY_CMD if flags == 0 && payload.len() >= 24 => {
                            self.last_rx_channel = u16::from_le_bytes([payload[22], payload[23]]) as u8;
                        }
                        fw::MVM_TX_CMD if u32::from(pkt_qid & 0x7F) == self.qids[SLOT_DATA] => {
                            self.tx_in_flight = self.tx_in_flight.saturating_sub(1);
                            if payload.len() >= 40 {
                                // `iwm_tx_resp.status.status` sits at offset 36 (low 8 bits = TX_STATUS_*).
                                let st = u16::from_le_bytes([payload[36], payload[37]]) & fw::TX_STATUS_MSK;
                                if st != fw::TX_STATUS_SUCCESS && st != fw::TX_STATUS_DIRECT_DONE && self.tx_fail_logs < 8 {
                                    self.tx_fail_logs += 1;
                                    uprintln!(
                                        "[iwlwifid] TX_RESP non-ok status={st:#x} fail_frame={} rate={:#x}",
                                        payload[3],
                                        u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]])
                                    );
                                }
                            }
                        }
                        fw::MVM_ERROR if flags == 0 && payload.len() >= 8 => {
                            let err_type = u32::from_le_bytes([
                                payload[0], payload[1], payload[2], payload[3],
                            ]);
                            uprintln!("[iwlwifid] FW REPLY_ERROR type={err_type:#x} cmd={:#x}", payload[4]);
                        }
                        _ => {}
                    }

                    // Match synchronous host command response (bit 7 of `pkt_qid` is clear).
                    if (pkt_qid & 0x80) == 0 {
                        if let Some((wq, wi)) = self.wait_cmd_idx {
                            if u32::from(pkt_qid) == wq && pkt_idx == wi {
                                self.wait_cmd_failed = (flags & 0x40) != 0;
                                self.wait_cmd_resp = payload.to_vec();
                                self.wait_cmd_done = true;
                            }
                        }
                    }

                    cb(cmd_id, payload);
                    off += total_len.div_ceil(fw::FH_RSCSR_FRAME_ALIGN) * fw::FH_RSCSR_FRAME_ALIGN;
                }
                // Clear all consumed bytes (preventing stale coalesced packets at nonzero 64-byte
                // offsets when this 4 KiB slot is reused) and poison offset 0 before returning to HW.
                let clear_len = off.saturating_add(64).clamp(8, RX_BUF_SIZE);
                // SAFETY: `buf_va` maps our exclusive 4 KiB RX DMA buffer (`clear_len <= RX_BUF_SIZE`).
                unsafe {
                    core::ptr::write_bytes(buf_va as *mut u8, 0, clear_len);
                    write_volatile(buf_va as *mut u32, fw::FH_RSCSR_FRAME_INVALID);
                }
            }

            if advanced {
                let new_wptr = if hw_idx == 0 {
                    RX_RING_COUNT - 1
                } else {
                    hw_idx - 1
                } & !7;
                self.w32(fw::FH_RSCSR_CHNL0_RBDCB_WPTR_REG, new_wptr as u32);
            }

            // Exit the masked drain loop once no new RX buffers or CSR_INT bits are pending.
            if self.closed_rx_idx() == self.rx_read_idx && (self.r32(fw::CSR_INT) & self.int_mask) == 0 {
                break;
            }
        }

        self.w32(fw::CSR_INT_MASK, self.int_mask);
        let _ = sys::irq_ack(SLOT_HW_IRQ);
        fence(Ordering::SeqCst);
        // Edge-MSI lost-wakeup barrier: if hardware posted a new RX buffer or CSR_INT bit
        // while `CSR_INT_MASK` was zero (or right at our 32-pass budget), self-signal our IRQ
        // notification so `event_wait` resumes immediately after flushing RX/TX rings.
        if self.closed_rx_idx() != self.rx_read_idx || (self.r32(fw::CSR_INT) & self.int_mask) != 0 {
            let _ = sys::notify_signal(self.irq_notif, 1);
        }
    }

    /// Run INIT firmware (NVM MAC + RF calibrations) followed by RUNTIME firmware + PHY_DB replay.
    fn bringup_firmware(&mut self, parsed: &ParsedIwlFirmware<'_>) -> bool {
        self.dw_bc_table = (parsed.tlv_flags & fw::IWL_UCODE_TLV_FLAGS_DW_BC_TABLE) != 0;
        self.qids = if parsed.dqa_support {
            [fw::DQA_CMD_QUEUE, fw::DQA_AUX_QUEUE, fw::DQA_DATA_BE_QUEUE]
        } else {
            [
                fw::LEGACY_CMD_QUEUE,
                fw::LEGACY_AUX_QUEUE,
                fw::LEGACY_DATA_BE_QUEUE,
            ]
        };
        let valid_tx_ant = ((parsed.phy_sku >> 16) & 0xF).max(1);

        // 1. Boot INIT firmware to read factory MAC and collect RF calibration PHY_DB sections.
        self.phy_db_blobs.clear();
        self.init_complete = false;
        if !self.boot_ucode(&parsed.init_sections, parsed.phy_sku, "INIT") {
            return false;
        }
        let _ = self.send_cmd_sync(0, fw::MVM_BT_CONFIG, &build_bt_coex_cmd());
        if let Some(resp) =
            self.send_cmd_sync(0, fw::MVM_NVM_ACCESS_CMD, &build_nvm_read_cmd(fw::NVM_SECTION_TYPE_HW, 0, 128))
        {
            if resp.len() >= 8 {
                let dlen = u16::from_le_bytes([resp[2], resp[3]]) as usize;
                if 8 + dlen <= resp.len() {
                    if let Some(mac) = parse_nvm_hw_mac(&resp[8..8 + dlen]) {
                        self.mac = mac;
                        self.mac_known = true;
                    }
                }
            }
        }
        let _ = self.send_cmd_sync(0, fw::MVM_REPLY_SF_CFG_CMD, &build_sf_cfg_cmd(3));
        let _ = self.send_cmd_sync(
            0,
            fw::MVM_TX_ANT_CONFIGURATION_CMD,
            &build_tx_ant_cfg_cmd(valid_tx_ant),
        );
        let _ = self.send_cmd_sync(
            0,
            fw::MVM_PHY_CONFIGURATION_CMD,
            &build_phy_cfg_cmd(parsed.phy_sku, parsed.init_calib),
        );

        let t_cal = sys::clock_ns().saturating_add(2_000_000_000);
        while sys::clock_ns() < t_cal && !self.init_complete {
            self.service_irq(|_, _| {});
            if self.init_complete {
                break;
            }
            let mut item = [EventWaitItem {
                cap: self.irq_notif,
                kind: 0,
                user_data: 1,
                triggered_badge: 0,
            }];
            let _ = sys::event_wait(&mut item, 50_000_000);
        }
        uprintln!(
            "[iwlwifid] INIT calibrations: complete={} phy_db_blobs={} mac_known={}",
            self.init_complete,
            self.phy_db_blobs.len(),
            self.mac_known
        );

        // 2. Clean stop, boot RUNTIME firmware, replay PHY_DB, and configure DQA + TX queues.
        self.stop_device();
        if !self.boot_ucode(&parsed.runtime_sections, parsed.phy_sku, "RUNTIME") {
            return false;
        }
        let _ = self.send_cmd_sync(
            0,
            fw::MVM_TX_ANT_CONFIGURATION_CMD,
            &build_tx_ant_cfg_cmd(valid_tx_ant),
        );
        let blobs = core::mem::take(&mut self.phy_db_blobs);
        let mut max_blob = 0usize;
        let mut replayed = 0usize;
        for (ptype, data) in &blobs {
            if *ptype == 0 || *ptype >= 6 {
                continue;
            }
            max_blob = max_blob.max(data.len());
            if self
                .send_cmd_sync(0, fw::MVM_PHY_DB_CMD, &build_phy_db_cmd(*ptype, data))
                .is_some()
            {
                replayed += 1;
            }
            sys::thread_sleep_ns(1_000_000);
        }
        uprintln!(
            "[iwlwifid] Replayed {replayed}/{} PHY_DB sections (max_len={max_blob})",
            blobs.len()
        );
        let phy_ok = self
            .send_cmd_sync(
                0,
                fw::MVM_PHY_CONFIGURATION_CMD,
                &build_phy_cfg_cmd(parsed.phy_sku, parsed.rt_calib),
            )
            .is_some();
        let bt_ok = self.send_cmd_sync(0, fw::MVM_BT_CONFIG, &build_bt_coex_cmd()).is_some();
        let dqa_ok = if parsed.dqa_support {
            let a = self
                .send_cmd_sync(
                    fw::MVM_DATA_PATH_GROUP,
                    fw::MVM_DQA_ENABLE_CMD,
                    &build_dqa_enable_cmd(fw::DQA_CMD_QUEUE),
                )
                .is_some();
            if self.grab_nic_access() {
                self.w32(fw::HBUS_TARG_WRPTR, self.qids[SLOT_AUX] << 8);
                self.release_nic_access();
            }
            let b = self
                .send_cmd_sync(
                    0,
                    fw::MVM_SCD_QUEUE_CFG,
                    &build_scd_txq_cfg_cmd(
                        fw::AUX_STA_ID,
                        fw::MAX_TID_COUNT,
                        self.qids[SLOT_AUX] as u8,
                        true,
                        fw::TX_FIFO_MCAST,
                    ),
                )
                .is_some();
            a && b
        } else {
            if self.grab_nic_access() {
                self.enable_ac_txq_locked(self.qids[SLOT_AUX], fw::TX_FIFO_MCAST);
                self.release_nic_access();
            }
            true
        };
        let aux_ok = self
            .send_cmd_sync(
                0,
                fw::MVM_ADD_STA,
                &build_add_sta_cmd(
                    fw::AUX_STA_ID,
                    fw::MAC_INDEX_AUX,
                    [0; 6],
                    1 << self.qids[SLOT_AUX],
                    false,
                ),
            )
            .is_some();
        let rx_chains = ((parsed.phy_sku >> 20) & 0xF).max(1);
        let phy_ctx_ok = self
            .send_cmd_sync(
                0,
                fw::MVM_PHY_CONTEXT_CMD,
                &build_phy_context_cmd(0, fw::FW_CTXT_ACTION_ADD, 7, valid_tx_ant, rx_chains),
            )
            .is_some();
        let pwr_ok = self
            .send_cmd_sync(0, fw::MVM_POWER_TABLE_CMD, &build_power_table_cmd(false))
            .is_some();
        let mcc_ok = if parsed.lar_support {
            self.send_cmd_sync(
                0,
                fw::MVM_MCC_UPDATE_CMD,
                &build_mcc_update_cmd(*b"ZZ", parsed.mcc_v2),
            )
            .is_some()
        } else {
            true
        };
        let txq_ok = if parsed.dqa_support {
            if self.grab_nic_access() {
                self.w32(fw::HBUS_TARG_WRPTR, self.qids[SLOT_DATA] << 8);
                self.release_nic_access();
            }
            self.send_cmd_sync(
                0,
                fw::MVM_SCD_QUEUE_CFG,
                &build_scd_txq_cfg_cmd(
                    fw::STATION_ID,
                    fw::TID_NON_QOS,
                    self.qids[SLOT_DATA] as u8,
                    true,
                    fw::TX_FIFO_BE,
                ),
            )
            .is_some()
        } else {
            if self.grab_nic_access() {
                self.enable_ac_txq_locked(self.qids[SLOT_DATA], fw::TX_FIFO_BE);
                self.release_nic_access();
            }
            true
        };
        let bf_ok = self
            .send_cmd_sync(
                0,
                fw::MVM_REPLY_BEACON_FILTERING_CMD,
                &build_beacon_filter_disable_cmd(),
            )
            .is_some();
        uprintln!(
            "[iwlwifid] RUNTIME init: phy={phy_ok} bt={bt_ok} dqa={dqa_ok} aux={aux_ok} phyctx={phy_ctx_ok} pwr={pwr_ok} mcc={mcc_ok} txq={txq_ok} bf={bf_ok}"
        );
        phy_ok && dqa_ok && txq_ok
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StaPhase {
    Scanning,
    Authenticating,
    Associating,
    Handshake,
    Connected,
}

fn extract_mpdu_80211(payload: &[u8]) -> Option<&[u8]> {
    if payload.len() < 32 {
        return None;
    }
    let byte_count = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    if byte_count < 24 || 4 + byte_count + 4 > payload.len() {
        return None;
    }
    let status = u32::from_le_bytes([
        payload[4 + byte_count],
        payload[4 + byte_count + 1],
        payload[4 + byte_count + 2],
        payload[4 + byte_count + 3],
    ]);
    let ok_mask = fw::RX_MPDU_RES_STATUS_CRC_OK | fw::RX_MPDU_RES_STATUS_OVERRUN_OK;
    if (status & ok_mask) != ok_mask {
        return None;
    }
    Some(&payload[4..4 + byte_count])
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);

    let ring_va = heap::reserve_va_range((NIC_RING_PAGES * 4096) as u64);
    sys::vm_map(
        CAP_SELF_ASPACE,
        SLOT_NIC0_SHM,
        ring_va,
        VmPerms::READ | VmPerms::WRITE,
        NIC_RING_PAGES as u64,
    )
    .expect("iwlwifid: map nic shm ring");
    // SAFETY: `ring_va` was just mapped RW to `NIC_RING_PAGES` shared memory pages.
    let ring = unsafe { NicShmRing::from_mapped(ring_va) };

    let bar0_va = heap::reserve_va_range(8192);
    sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG, bar0_va, 2).expect("iwlwifid: map BAR0");

    let irq_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("iwlwifid notif");
    sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1, cfg.target_cpu).expect("iwlwifid: irq_bind");

    let mut hw = Iwl7265Hw::new(bar0_va, irq_notif);
    let gp = hw.r32(fw::CSR_GP_CNTRL);
    let rfkill_ok = (gp & fw::CSR_GP_CNTRL_REG_FLAG_HW_RF_KILL_SW) != 0;
    uprintln!(
        "[iwlwifid] Demand-loaded Intel Wireless-AC 7265 on CPU {} (HW_REV={:#x}, rfkill_ok={}, irq={})",
        cfg.target_cpu,
        hw.hw_rev,
        rfkill_ok,
        cfg.irq_num
    );

    sys::thread_sleep_ns(250_000_000);
    let wifi_cfg: Option<WifiConfig> = vfs_read_all("/etc/wifi.conf", 4096)
        .and_then(|b| core::str::from_utf8(&b).ok().and_then(parse_wifi_conf));
    let fw_bytes = vfs_read_all("/lib/firmware/iwlwifi-7265D-29.ucode", 2 * 1024 * 1024);

    let (Some(wcfg), Some(fw_raw)) = (wifi_cfg, fw_bytes) else {
        uprintln!("[iwlwifid] Missing /etc/wifi.conf or /lib/firmware/iwlwifi-7265D-29.ucode; idling");
        loop {
            let _ = sys::notify_wait(irq_notif);
        }
    };
    let Some(parsed_fw) = parse_tlv_firmware(&fw_raw) else {
        uprintln!("[iwlwifid] Invalid Intel TLV firmware header ({} bytes)", fw_raw.len());
        loop {
            let _ = sys::notify_wait(irq_notif);
        }
    };
    uprintln!(
        "[iwlwifid] Parsed 7265D-29.ucode (api={}, init={}, rt={}, phy_sku={:#x}, dqa={}, lar={}, SSID={})",
        parsed_fw.api_ver,
        parsed_fw.init_sections.len(),
        parsed_fw.runtime_sections.len(),
        parsed_fw.phy_sku,
        parsed_fw.dqa_support,
        parsed_fw.lar_support,
        wcfg.ssid
    );

    if !hw.bringup_firmware(&parsed_fw) {
        uprintln!("[iwlwifid] Firmware bringup incomplete; remaining idle on IRQ wait");
        loop {
            let _ = sys::notify_wait(irq_notif);
        }
    }
    if hw.mac_known {
        uprintln!(
            "[iwlwifid] Factory MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            hw.mac[0], hw.mac[1], hw.mac[2], hw.mac[3], hw.mac[4], hw.mac[5]
        );
        ring.publish_mac(hw.mac);
    }

    run_sta_loop(&mut hw, &ring, &wcfg, &parsed_fw, irq_notif);
}

fn run_sta_loop(
    hw: &mut Iwl7265Hw,
    ring: &NicShmRing,
    wcfg: &WifiConfig,
    parsed_fw: &ParsedIwlFirmware<'_>,
    irq_notif: CapId,
) -> ! {
    let tx_chains = ((parsed_fw.phy_sku >> 16) & 0xF).max(1);
    let rx_chains = ((parsed_fw.phy_sku >> 20) & 0xF).max(1);
    let data_q_msk = 1u32 << hw.qids[SLOT_DATA];

    // Scan all 2.4 GHz (ch 7 first) and common 5 GHz channels via native LMAC scan offload.
    let scan_channels: [u8; 19] = [
        7, 1, 6, 11, 2, 3, 4, 5, 8, 9, 10, 36, 40, 44, 48, 149, 153, 157, 161,
    ];
    let mut phase = StaPhase::Scanning;
    let mut target_bss: Option<ScannedBss> = None;
    let mut wpa2: Option<Wpa2Handshake> = None;
    let mut mgmt_seq = 1u16;
    let mut data_seq = 1u16;
    let mut assoc_aid = 0u16;
    let mut auth_te_uid: Option<u32> = None;

    let mut next_step_ns = sys::clock_ns();
    let mut wait_items = [
        EventWaitItem {
            cap: irq_notif,
            kind: 0,
            user_data: 1,
            triggered_badge: 0,
        },
        EventWaitItem {
            cap: SLOT_NIC0_TX_NOTIF,
            kind: 0,
            user_data: 2,
            triggered_badge: 0,
        },
    ];
    let mut tx_frame_buf = [0u8; NIC_SLOT_STRIDE];

    loop {
        let now = sys::clock_ns();
        if phase != StaPhase::Connected && now >= next_step_ns {
            match phase {
                StaPhase::Scanning => {
                    hw.scan_complete = false;
                    let scan_cmd = build_lmac_scan_cmd(
                        hw.mac,
                        &wcfg.ssid,
                        &scan_channels,
                        parsed_fw.n_scan_channels,
                        rx_chains,
                    );
                    let ok = hw
                        .send_cmd_sync(0, fw::MVM_SCAN_OFFLOAD_REQUEST_CMD, &scan_cmd)
                        .is_some();
                    uprintln!("[iwlwifid] Started LMAC scan ({} chs, ok={ok})", scan_channels.len());
                    next_step_ns = now.saturating_add(3_500_000_000);
                }
                StaPhase::Authenticating => {
                    if let Some(ref bss) = target_bss {
                        let auth = build_auth_req(hw.mac, bss.bssid, mgmt_seq);
                        mgmt_seq = mgmt_seq.wrapping_add(1);
                        let _ = hw.send_80211_frame(&auth, fw::STATION_ID, bss.channel > 14, true);
                    }
                    next_step_ns = now.saturating_add(400_000_000);
                }
                StaPhase::Associating => {
                    if let Some(ref bss) = target_bss {
                        let assoc = build_assoc_req(
                            hw.mac,
                            bss.bssid,
                            &wcfg.ssid,
                            mgmt_seq,
                            bss.channel > 14,
                            bss.has_rsn_wpa2,
                        );
                        mgmt_seq = mgmt_seq.wrapping_add(1);
                        let _ = hw.send_80211_frame(&assoc, fw::STATION_ID, bss.channel > 14, true);
                    }
                    next_step_ns = now.saturating_add(400_000_000);
                }
                StaPhase::Handshake | StaPhase::Connected => {
                    next_step_ns = now.saturating_add(1_000_000_000);
                }
            }
        }

        let wait_timeout = if phase == StaPhase::Connected {
            0
        } else {
            next_step_ns.saturating_sub(sys::clock_ns()).max(10_000_000)
        };
        wait_items[0].triggered_badge = 0;
        wait_items[1].triggered_badge = 0;
        let _ = sys::event_wait(&mut wait_items, wait_timeout);

        if wait_items[0].triggered_badge != 0 {
            let mut rx_eth_pushed = false;
            let mut pending_tx_80211: Vec<Vec<u8>> = Vec::new();
            let mut entered_auth = false;
            let mut entered_assoc_done = false;
            let rx_ch = hw.last_rx_channel;
            let our_mac = hw.mac;

            hw.service_irq(|cmd_id, payload| {
                if cmd_id != fw::MVM_REPLY_RX_MPDU_CMD {
                    return;
                }
                let Some(frame) = extract_mpdu_80211(payload) else {
                    return;
                };
                let Some((ftype, _subtype)) = frame_type_subtype(frame) else {
                    return;
                };

                if ftype == 0 {
                    match phase {
                        StaPhase::Scanning => {
                            if let Some(bss) = parse_beacon_or_probe_resp(frame, rx_ch) {
                                if bss.ssid == wcfg.ssid {
                                    uprintln!(
                                        "[iwlwifid] Found SSID '{}' BSSID={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} ch={} wpa2={}",
                                        bss.ssid,
                                        bss.bssid[0], bss.bssid[1], bss.bssid[2],
                                        bss.bssid[3], bss.bssid[4], bss.bssid[5],
                                        bss.channel,
                                        bss.has_rsn_wpa2
                                    );
                                    target_bss = Some(bss);
                                    phase = StaPhase::Authenticating;
                                    entered_auth = true;
                                    next_step_ns = 0;
                                }
                            }
                        }
                        StaPhase::Authenticating => {
                            if let Some(ref bss) = target_bss {
                                if parse_auth_resp(frame, our_mac, bss.bssid) == Some(0) {
                                    uprintln!("[iwlwifid] 802.11 Open Auth accepted; sending AssocReq");
                                    phase = StaPhase::Associating;
                                    next_step_ns = 0;
                                }
                            }
                        }
                        StaPhase::Associating => {
                            if let Some(ref bss) = target_bss {
                                if let Some((0, aid)) = parse_assoc_resp(frame, our_mac, bss.bssid) {
                                    uprintln!("[iwlwifid] Associated to '{}' (AID={aid})", bss.ssid);
                                    assoc_aid = aid;
                                    entered_assoc_done = true;
                                    if bss.has_rsn_wpa2 {
                                        wpa2 = Some(Wpa2Handshake::new(
                                            &wcfg.psk,
                                            &wcfg.ssid,
                                            bss.bssid,
                                            our_mac,
                                            sys::clock_ns(),
                                        ));
                                        phase = StaPhase::Handshake;
                                    } else {
                                        phase = StaPhase::Connected;
                                        ring.set_link_up(true);
                                        rx_eth_pushed = true;
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                } else if ftype == 2 {
                    let Some(hlen) = header_len_80211(frame) else {
                        return;
                    };
                    let protected = (frame[1] & 0x40) != 0;
                    let body = &frame[hlen..];
                    let llc_owned: Vec<u8>;
                    let llc: &[u8] = if protected {
                        if let Some(ref hs) = wpa2 {
                            if let Some(dec) = hs.decrypt_rx_data(&frame[..hlen], body) {
                                llc_owned = dec;
                                &llc_owned
                            } else {
                                return;
                            }
                        } else {
                            return;
                        }
                    } else {
                        body
                    };
                    if llc.len() < 8 || llc[0..6] != LLC_SNAP_HDR {
                        return;
                    }
                    let etype = u16::from_be_bytes([llc[6], llc[7]]);
                    if etype == ETH_TYPE_EAPOL {
                        if let (Some(hs), Some(bss)) = (wpa2.as_mut(), target_bss.as_ref()) {
                            let prev = hs.state;
                            if let Some(eapol_reply) = hs.handle_eapol(&llc[8..]) {
                                let mut eth_eapol = vec![0u8; 14 + eapol_reply.len()];
                                eth_eapol[0..6].copy_from_slice(&bss.bssid);
                                eth_eapol[6..12].copy_from_slice(&our_mac);
                                eth_eapol[12..14].copy_from_slice(&ETH_TYPE_EAPOL.to_be_bytes());
                                eth_eapol[14..].copy_from_slice(&eapol_reply);
                                let enc_key = if prev == Wpa2State::Established {
                                    let pn = hs.next_tx_pn();
                                    Some((&hs.tk_sched, pn))
                                } else {
                                    None
                                };
                                if let Some(w80211) = eth_to_80211_data_with_key(
                                    &eth_eapol,
                                    bss.bssid,
                                    our_mac,
                                    data_seq,
                                    enc_key,
                                ) {
                                    data_seq = data_seq.wrapping_add(1);
                                    pending_tx_80211.push(w80211);
                                }
                                if hs.state == Wpa2State::Established && phase != StaPhase::Connected {
                                    uprintln!("[iwlwifid] WPA2-PSK 4-way handshake complete; link UP");
                                    phase = StaPhase::Connected;
                                    ring.set_link_up(true);
                                    rx_eth_pushed = true;
                                }
                            }
                        }
                    } else if phase == StaPhase::Connected {
                        if let Some(eth) = data_80211_to_eth(&frame[..hlen], llc) {
                            if ring.push_rx(&eth) {
                                rx_eth_pushed = true;
                            }
                        }
                    }
                }
            });

            if let Some(ref bss) = target_bss {
                if entered_auth {
                    // Abort active LMAC scan and wait for `SCAN_ITERATION_COMPLETE` before `iwm_auth`.
                    let _ = hw.send_cmd_sync(0, fw::MVM_SCAN_OFFLOAD_ABORT_CMD, &[]);
                    let t_abort = sys::clock_ns().saturating_add(500_000_000);
                    while sys::clock_ns() < t_abort && !hw.scan_complete {
                        hw.service_irq(|_, _| {});
                        if hw.scan_complete {
                            break;
                        }
                        let mut item = [EventWaitItem {
                            cap: irq_notif,
                            kind: 0,
                            user_data: 1,
                            triggered_badge: 0,
                        }];
                        let _ = sys::event_wait(&mut item, 20_000_000);
                    }
                    let p_ok = hw
                        .send_cmd_sync(
                            0,
                            fw::MVM_PHY_CONTEXT_CMD,
                            &build_phy_context_cmd(
                                0,
                                fw::FW_CTXT_ACTION_MODIFY,
                                bss.channel,
                                tx_chains,
                                rx_chains,
                            ),
                        )
                        .is_some();
                    let m_ok = hw
                        .send_cmd_sync(
                            0,
                            fw::MVM_MAC_CONTEXT_CMD,
                            &build_mac_context_cmd(MacContextCfg {
                                mac_id: 0,
                                action: fw::FW_CTXT_ACTION_ADD,
                                node_mac: hw.mac,
                                bssid: bss.bssid,
                                associated: false,
                                aid: 0,
                                beacon_interval: bss.beacon_interval,
                                scan_listen: false,
                            }),
                        )
                        .is_some();
                    let b_ok = hw
                        .send_cmd_sync(
                            0,
                            fw::MVM_BINDING_CONTEXT_CMD,
                            &build_binding_cmd(0, fw::FW_CTXT_ACTION_ADD, 0, 0),
                        )
                        .is_some();
                    let s_ok = hw
                        .send_cmd_sync(
                            0,
                            fw::MVM_ADD_STA,
                            &build_add_sta_cmd(fw::STATION_ID, 0, bss.bssid, data_q_msk, false),
                        )
                        .is_some();
                    hw.te_started = false;
                    let te_resp =
                        hw.send_cmd_sync(0, fw::MVM_TIME_EVENT_CMD, &build_time_event_cmd(0, 1500));
                    let t_ok = te_resp.is_some();
                    auth_te_uid = te_resp.and_then(|r| {
                        if r.len() >= 12 {
                            Some(u32::from_le_bytes([r[8], r[9], r[10], r[11]]))
                        } else {
                            None
                        }
                    });
                    let _ = hw.send_cmd_sync(0, fw::MVM_TIME_QUOTA_CMD, &build_time_quota_cmd(0, true));
                    // Wait briefly for `TIME_EVENT_NOTIFICATION` START so channel is active before Auth TX.
                    let t_te = sys::clock_ns().saturating_add(150_000_000);
                    while sys::clock_ns() < t_te && !hw.te_started {
                        hw.service_irq(|_, _| {});
                        if hw.te_started {
                            break;
                        }
                        let mut item = [EventWaitItem {
                            cap: irq_notif,
                            kind: 0,
                            user_data: 1,
                            triggered_badge: 0,
                        }];
                        let _ = sys::event_wait(&mut item, 10_000_000);
                    }
                    uprintln!(
                        "[iwlwifid] Auth ctx: scan_done={} phy={p_ok} mac={m_ok} bind={b_ok} sta={s_ok} te={t_ok} te_on={}",
                        hw.scan_complete,
                        hw.te_started
                    );
                }
                if entered_assoc_done {
                    if let Some(uid) = auth_te_uid.take() {
                        let _ = hw.send_cmd_sync(
                            0,
                            fw::MVM_TIME_EVENT_CMD,
                            &build_time_event_remove_cmd(0, uid),
                        );
                    }
                    let sta_ok = hw
                        .send_cmd_sync(
                            0,
                            fw::MVM_ADD_STA,
                            &build_add_sta_cmd(fw::STATION_ID, 0, bss.bssid, data_q_msk, true),
                        )
                        .is_some();
                    let mac_ok = hw
                        .send_cmd_sync(
                            0,
                            fw::MVM_MAC_CONTEXT_CMD,
                            &build_mac_context_cmd(MacContextCfg {
                                mac_id: 0,
                                action: fw::FW_CTXT_ACTION_MODIFY,
                                node_mac: hw.mac,
                                bssid: bss.bssid,
                                associated: true,
                                aid: assoc_aid,
                                beacon_interval: bss.beacon_interval,
                                scan_listen: false,
                            }),
                        )
                        .is_some();
                    // Keep Smart FIFO disabled (`SF_INIT_OFF`) so RX MPDUs DMA immediately without buffering.
                    let sf_ok = hw
                        .send_cmd_sync(0, fw::MVM_REPLY_SF_CFG_CMD, &build_sf_cfg_cmd(fw::SF_INIT_OFF))
                        .is_some();
                    let mcast_ok = hw
                        .send_cmd_sync(
                            0,
                            fw::MVM_MCAST_FILTER_CMD,
                            &build_mcast_filter_pass_all_cmd(bss.bssid),
                        )
                        .is_some();
                    let pm_ok = hw
                        .send_cmd_sync(0, fw::MVM_MAC_PM_POWER_TABLE, &build_mac_power_cmd(0, 10))
                        .is_some();
                    let lq_ok = hw
                        .send_cmd_sync(
                            0,
                            fw::MVM_LQ_CMD,
                            &build_lq_cmd(fw::STATION_ID, bss.channel > 14, tx_chains),
                        )
                        .is_some();
                    hw.lq_ready = lq_ok;
                    let q_ok = hw
                        .send_cmd_sync(0, fw::MVM_TIME_QUOTA_CMD, &build_time_quota_cmd(0, true))
                        .is_some();
                    uprintln!(
                        "[iwlwifid] Assoc ctx: sta={sta_ok} mac={mac_ok} sf_off={sf_ok} pm={pm_ok} lq={lq_ok} mcast={mcast_ok} quota={q_ok}"
                    );
                }
                for wframe in pending_tx_80211 {
                    let _ = hw.send_80211_frame(&wframe, fw::STATION_ID, bss.channel > 14, false);
                }
            }
            if rx_eth_pushed {
                let _ = sys::notify_signal(SLOT_NIC0_RX_NOTIF, 1);
            }
        }

        // Drain outgoing frames from `netd` whenever TX was signalled or TX completions freed slots.
        if phase == StaPhase::Connected && (wait_items[1].triggered_badge != 0 || hw.tx_in_flight < 48) {
            if let Some(ref bss) = target_bss {
                while hw.tx_in_flight < 48 {
                    let Some(len) = ring.pop_tx(&mut tx_frame_buf) else {
                        break;
                    };
                    let enc_key = wpa2.as_mut().map(|hs| {
                        let pn = hs.next_tx_pn();
                        (&hs.tk_sched, pn)
                    });
                    if let Some(w80211) = eth_to_80211_data_with_key(
                        &tx_frame_buf[..len],
                        bss.bssid,
                        hw.mac,
                        data_seq,
                        enc_key,
                    ) {
                        data_seq = data_seq.wrapping_add(1);
                        let _ = hw.send_80211_frame(&w80211, fw::STATION_ID, bss.channel > 14, false);
                    }
                }
            }
        }
    }
}
