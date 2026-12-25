//! Demand-loaded, event-driven Qualcomm Atheros QCA6174 hw3.2 (`168c:003e`) Wi-Fi driver (`ath10kd`).
//!
//! Spawned by `init` only when PCIe discovery finds a QCA6174 wireless controller.
//! Reads `/lib/firmware/ath10k/QCA6174/hw3.0/firmware-6.bin`, `board-2.bin` (falling back to
//! `board.bin`), and `/etc/wifi.conf` over `SLOT_VFS_EP`, executes the QCA6174 cold+warm reset
//! sequence, configures Copy Engines `CE0..CE7`, initializes the PLL clock and uploads board
//! calibration, OTP, and segmented firmware via BMI + CE7 diagnostic DMA, establishes HTC,
//! WMI-TLV, and HTT-TLV channels, scans 5 GHz and 2.4 GHz channels for the configured SSID,
//! completes 802.11 Open Auth, HT/VHT Assoc (up to 80 MHz VHT80 2x2 MIMO), and WPA2-PSK
//! 4-way handshake with hardware AES-CCMP, and bridges 802.3 Ethernet frames with `netd`
//! over `NicShmRing`.
//!
//! Limitations: operates in STA infrastructure mode (20/40/80 MHz HT/VHT, up to 2x2 MIMO)
//! with 32-bit DMA addresses; 160 MHz VHT and AP/P2P modes are not implemented.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};
use corgos_abi::cap::{CapId, CapKind, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::PosixOp;
use corgos_abi::vm::VmPerms;
use corgos_servers::nic_ring::{NicShmRing, NIC_RING_PAGES, NIC_SLOT_STRIDE};
use corgos_servers::{
    ipc_call_resilient, read_boot_config, signal_daemon_ready, SLOT_HW_IRQ, SLOT_HW_REG,
    SLOT_NIC0_RX_NOTIF, SLOT_NIC0_SHM, SLOT_NIC0_TX_NOTIF, SLOT_VFS_EP,
};
use corgos_wifi::ath10k as hw_reg;
use corgos_wifi::ath10k::fw::{
    build_bmi_done, build_bmi_execute, build_bmi_get_target_info, build_bmi_lz_data,
    build_bmi_lz_stream_start, build_bmi_read_memory, build_bmi_read_soc_reg,
    build_bmi_set_app_start, build_bmi_write_memory, build_bmi_write_soc_reg,
    find_board_in_board2, parse_bmi_target_info, parse_firmware_blob, parse_sgmt_image,
    ParsedAth10kFirmware, SgmtRecord, BMI_CE_NUM_TO_HOST, BMI_CE_NUM_TO_TARG, BMI_MAX_DATA_SIZE,
    FW_FEATURE_IGNORE_OTP_RESULT, FW_FEATURE_SUPPORTS_SKIP_CLOCK_INIT,
};
use corgos_wifi::ath10k::htc::{
    build_htc_connect_service, build_htc_setup_complete_ex, encode_htc_hdr, parse_htc_connect_resp,
    parse_htc_ready, parse_htc_rx, HtcConnectResp, HtcReadyInfo, HTC_FLAG_NEED_CREDIT_UPDATE,
    HTC_HDR_LEN, HTC_MSG_CONNECT_SERVICE_RESP_ID, HTC_MSG_READY_ID, HTC_SVC_ID_HTT_DATA_MSG,
    HTC_SVC_ID_WMI_CONTROL,
};
use corgos_wifi::ath10k::htt::{
    build_htt_aggr_cfg, build_htt_rx_ring_cfg_32, build_htt_txbuf_32, build_htt_ver_req,
    eth_to_nwifi_tx, eth_to_nwifi_tx_into, extract_rx_eth_frame_into, parse_htt_t2h, HttT2hMsg,
    ATH10K_HW_TXRX_MGMT, ATH10K_HW_TXRX_NATIVE_WIFI, HTT_RX_BUF_SIZE, HTT_TXBUF32_HTC_OFF,
    HTT_TXBUF32_SEND_LEN, HTT_TXBUF32_SIZE, HTT_TX_EXT_TID_MGMT, HTT_TX_EXT_TID_NON_QOS,
    HTT_TX_PREFETCH_LEN,
};
use corgos_wifi::ath10k::wmi_tlv::{
    build_echo_cmd, build_init_cmd, build_mgmt_tx_send_cmd, build_pdev_set_base_macaddr_cmd,
    build_pdev_set_param_cmd, build_peer_assoc_cmd_plan, build_peer_create_cmd,
    build_peer_set_param_cmd, build_scan_chan_list_cmd, build_sta_ps_mode_cmd,
    build_start_scan_cmd, build_vdev_create_cmd, build_vdev_delete_cmd, build_vdev_install_key_cmd,
    build_vdev_set_param_cmd, build_vdev_start_cmd_plan, build_vdev_up_cmd, channel_to_freq_mhz,
    freq_mhz_to_channel, parse_mgmt_rx_event, parse_mgmt_tx_compl, parse_ready_event,
    parse_scan_event, parse_service_ready_event, parse_vdev_start_resp, plan_bss_channel,
    split_wmi_event, ChannelPlan, HostMemChunk, ServiceReadyInfo, QCA6174_VHT_CAP_INFO_80MHZ,
    WMI_SCAN_EVENT_COMPLETED, WMI_TLV_ECHO_EVENTID, WMI_TLV_MGMT_RX_EVENTID,
    WMI_TLV_MGMT_TX_COMPLETION_EVENTID, WMI_TLV_PDEV_PARAM_DYNAMIC_BW,
    WMI_TLV_PDEV_PARAM_IDLE_PS_CONFIG, WMI_TLV_PDEV_PARAM_RX_CHAIN_MASK,
    WMI_TLV_PDEV_PARAM_TX_CHAIN_MASK, WMI_TLV_PEER_AUTHORIZE, WMI_TLV_PEER_CHAN_WIDTH,
    WMI_TLV_PEER_DUMMY_VAR, WMI_TLV_PEER_TYPE_BSS, WMI_TLV_READY_EVENTID, WMI_TLV_SCAN_EVENTID,
    WMI_TLV_SERVICE_READY_EVENTID, WMI_TLV_VDEV_INSTALL_KEY_COMPLETE_EVENTID,
    WMI_TLV_VDEV_PARAM_CHWIDTH, WMI_TLV_VDEV_PARAM_FEATURE_WMM, WMI_TLV_VDEV_PARAM_NSS,
    WMI_TLV_VDEV_PARAM_TX_ENCAP_TYPE, WMI_TLV_VDEV_START_RESP_EVENTID, WMI_TLV_VDEV_SUBTYPE_NONE,
    WMI_VDEV_TYPE_STA,
};
use corgos_wifi::ieee80211::{
    build_assoc_req_vht, build_auth_req, parse_assoc_resp, parse_auth_resp,
    parse_beacon_or_probe_resp, ScannedBss, Wpa2Handshake, Wpa2State, ETH_TYPE_EAPOL,
};
use corgos_wifi::{parse_wifi_conf, WifiConfig};
use libcorgo::{heap, sys, uprintln};

const BAR0_LEN: u32 = 2 * 1024 * 1024;
const VFS_CHUNK: usize = 65536;
const MAX_FW_BYTES: usize = 2 * 1024 * 1024;
const HTT_RX_RING_SIZE: usize = 1024;
const HTT_RX_RING_FILL_LEVEL: usize = 511;
const HTT_RX_CHUNKS: usize = 16; // 16 x 32 pages = 2 MiB = 1024 x 2 KiB RX buffers
const HTT_TX_SLOTS: usize = 256;
const HTT_TX_SLOT_STRIDE: usize = 2048;
const CE4_CTRL_SLOTS: usize = 16;
const CE4_CTRL_STRIDE: usize = 256;
const MGMT_TX_SLOTS: usize = 8;
const MGMT_TX_STRIDE: usize = 512;

/// Default 5 GHz + 2.4 GHz channel scan list (MHz), ordered so common 5 GHz channels scan first.
const SCAN_FREQS_MHZ: [u32; 22] = [
    5180, 5200, 5220, 5240, 5260, 5280, 5300, 5320, 5745, 5765, 5785, 5805, 5825, 5500, 5520, 5540,
    2412, 2437, 2462, 2417, 2442, 2467,
];

#[inline]
const fn hi_addr(off: u32) -> u32 {
    hw_reg::QCA6174_HOST_INTEREST_ADDRESS + off
}

/// Read an entire file from `vfsd` via `SLOT_VFS_EP`.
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
        let Ok(rrep) = ipc_call_resilient(SLOT_VFS_EP, &rreq) else {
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

/// 32-bit DMA allocation wrapper (QCA6174 PCIe DMA addresses must fit within 32 bits).
struct DmaRegion {
    va: u64,
    pa: u32,
    bytes: usize,
    #[allow(dead_code)]
    cap: CapId,
}

impl DmaRegion {
    fn alloc_zeroed(pages: usize) -> Self {
        let (cap, pa64) = sys::dma_alloc(pages).expect("ath10kd dma_alloc");
        let bytes = pages * 4096;
        assert!(
            pa64 + (bytes as u64) <= u32::MAX as u64,
            "ath10kd: 32-bit DMA address required"
        );
        let va = heap::reserve_va_range(bytes as u64);
        sys::vm_map(
            CAP_SELF_ASPACE,
            cap,
            va,
            VmPerms::READ | VmPerms::WRITE,
            pages as u64,
        )
        .expect("ath10kd vm_map dma");
        // SAFETY: `va` maps freshly allocated `bytes` of DMA RAM exclusively RW.
        unsafe { core::ptr::write_bytes(va as *mut u8, 0, bytes) };
        Self {
            va,
            pa: pa64 as u32,
            bytes,
            cap,
        }
    }
}

struct CeRing {
    nentries: usize,
    mask: usize,
    sw_index: usize,
    hw_index: usize,
    write_index: usize,
    descs: DmaRegion,
    buf_chunks: Vec<DmaRegion>,
    buf_stride: usize,
    bufs_per_chunk: usize,
}

impl CeRing {
    fn alloc(nentries: usize, buf_stride: usize) -> Self {
        let desc_pages = (nentries * 8).div_ceil(4096).max(1);
        let descs = DmaRegion::alloc_zeroed(desc_pages);
        let mut buf_chunks = Vec::new();
        let mut bufs_per_chunk = 0usize;
        if let Some(per) = (32 * 4096usize).checked_div(buf_stride) {
            bufs_per_chunk = per.max(1).min(nentries);
            let mut rem = nentries;
            while rem > 0 {
                let cnt = rem.min(bufs_per_chunk);
                let pages = (cnt * buf_stride).div_ceil(4096);
                buf_chunks.push(DmaRegion::alloc_zeroed(pages));
                rem -= cnt;
            }
        }
        Self {
            nentries,
            mask: nentries - 1,
            sw_index: 0,
            hw_index: 0,
            write_index: 0,
            descs,
            buf_chunks,
            buf_stride,
            bufs_per_chunk,
        }
    }

    fn slot_va_pa(&self, idx: usize) -> (u64, u32) {
        let chunk_i = idx / self.bufs_per_chunk;
        let inner = idx % self.bufs_per_chunk;
        let off = inner * self.buf_stride;
        let c = &self.buf_chunks[chunk_i];
        (c.va + off as u64, c.pa + off as u32)
    }

    fn desc_write(&self, idx: usize, addr: u32, nbytes: u16, meta: u16, gather: bool) {
        let raw = hw_reg::encode_ce_desc(addr, nbytes, meta, gather);
        let dst = (self.descs.va + (idx * 8) as u64) as *mut u8;
        // SAFETY: `idx < self.nentries` and `self.descs` maps at least `nentries * 8` bytes RW.
        unsafe {
            core::ptr::copy_nonoverlapping(raw.as_ptr(), dst, 8);
        }
    }

    fn desc_read_nbytes(&self, idx: usize) -> u16 {
        let ptr = (self.descs.va + (idx * 8 + 4) as u64) as *const u16;
        // SAFETY: `idx < self.nentries`; offset `idx * 8 + 4` is 2-byte aligned inside `self.descs`.
        u16::from_le(unsafe { read_volatile(ptr) })
    }

    fn desc_clear_nbytes(&self, idx: usize) {
        let ptr = (self.descs.va + (idx * 8 + 4) as u64) as *mut u16;
        // SAFETY: `idx < self.nentries`; offset `idx * 8 + 4` is 2-byte aligned inside `self.descs`.
        unsafe { write_volatile(ptr, 0) };
    }

    fn zero_descs(&self) {
        // SAFETY: `self.descs` maps `self.descs.bytes` exclusively RW.
        unsafe { core::ptr::write_bytes(self.descs.va as *mut u8, 0, self.nentries * 8) };
    }

    fn free_slots(&self) -> usize {
        self.sw_index
            .wrapping_sub(1)
            .wrapping_sub(self.write_index)
            & self.mask
    }
}

struct CePipe {
    ctrl_addr: u32,
    dis_intr: bool,
    poll: bool,
    src_sz_max: u32,
    src: Option<CeRing>,
    dst: Option<CeRing>,
}

/// Incoming asynchronous events queued while servicing Copy Engine interrupts.
struct RxEvents {
    htc_ready: Option<HtcReadyInfo>,
    htc_conn_resp: Option<HtcConnectResp>,
    service_ready: Option<ServiceReadyInfo>,
    wmi_ready: Option<([u8; 6], u32)>,
    echo_received: bool,
    vdev_start_resp: Option<(u32, u32)>,
    install_key_done: u32,
    scan_completed: bool,
    htt_ver: Option<(u8, u8)>,
    mgmt_frames: Vec<(u8, Vec<u8>)>,
    eapol_frames: Vec<Vec<u8>>,
    rx_pushed_to_ring: usize,
}

impl RxEvents {
    fn new() -> Self {
        Self {
            htc_ready: None,
            htc_conn_resp: None,
            service_ready: None,
            wmi_ready: None,
            echo_received: false,
            vdev_start_resp: None,
            install_key_done: 0,
            scan_completed: false,
            htt_ver: None,
            mgmt_frames: Vec::new(),
            eapol_frames: Vec::new(),
            rx_pushed_to_ring: 0,
        }
    }
}

struct Ath10kHw {
    bar0_va: u64,
    irq_notif: CapId,
    timer_notif: CapId,
    ring: NicShmRing,
    rx_data_enabled: bool,
    pipes: [CePipe; hw_reg::CE_COUNT],
    diag_buf: DmaRegion,
    txbufs: DmaRegion,
    msdu_pool: DmaRegion,
    msdu_in_use: [bool; HTT_TX_SLOTS],
    msdu_next: usize,
    tx_in_flight: usize,
    ce4_ctrl_pool: DmaRegion,
    ce4_ctrl_next: usize,
    mgmt_pool: DmaRegion,
    mgmt_in_use: [bool; MGMT_TX_SLOTS],
    htt_rx_paddrs: DmaRegion,
    htt_rx_alloc_idx_dma: DmaRegion,
    htt_rx_chunks: Vec<DmaRegion>,
    htt_rx_alloc_idx: usize,
    _fw_mem_chunks: Vec<DmaRegion>,
    htc_credit_size: u16,
    wmi_eid: u8,
    htt_eid: u8,
    wmi_credits: u16,
    wmi_seq_no: u8,
    htt_seq_no: u8,
    rx_full_reorder: bool,
    mgmt_tx_wmi: bool,
    num_rf_chains: u32,
    vht_cap_info: u32,
    fw_crashed_logged: bool,
    mac: [u8; 6],
    events: RxEvents,
}

impl Ath10kHw {
    fn new(bar0_va: u64, irq_notif: CapId, timer_notif: CapId, ring: NicShmRing) -> Self {
        let pipes = core::array::from_fn(|id| {
            let cfg = hw_reg::QCA6174_HOST_CE_CONFIG[id];
            let src = if cfg.src_nentries > 0 {
                let stride = if id == 4 || id == hw_reg::CE_DIAG_PIPE {
                    0
                } else {
                    cfg.src_sz_max
                };
                Some(CeRing::alloc(cfg.src_nentries, stride))
            } else {
                None
            };
            let dst = if cfg.dest_nentries > 0 {
                let stride = if id == hw_reg::CE_DIAG_PIPE {
                    0
                } else {
                    cfg.src_sz_max
                };
                Some(CeRing::alloc(cfg.dest_nentries, stride))
            } else {
                None
            };
            CePipe {
                ctrl_addr: hw_reg::ce_base_address(id),
                dis_intr: cfg.dis_intr,
                poll: cfg.poll,
                src_sz_max: cfg.src_sz_max as u32,
                src,
                dst,
            }
        });

        let mut htt_rx_chunks = Vec::with_capacity(HTT_RX_CHUNKS);
        for _ in 0..HTT_RX_CHUNKS {
            htt_rx_chunks.push(DmaRegion::alloc_zeroed(32));
        }

        Self {
            bar0_va,
            irq_notif,
            timer_notif,
            ring,
            rx_data_enabled: false,
            pipes,
            diag_buf: DmaRegion::alloc_zeroed(1),
            txbufs: DmaRegion::alloc_zeroed((HTT_TX_SLOTS * HTT_TXBUF32_SIZE).div_ceil(4096)),
            msdu_pool: DmaRegion::alloc_zeroed((HTT_TX_SLOTS * HTT_TX_SLOT_STRIDE).div_ceil(4096)),
            msdu_in_use: [false; HTT_TX_SLOTS],
            msdu_next: 0,
            tx_in_flight: 0,
            ce4_ctrl_pool: DmaRegion::alloc_zeroed(
                (CE4_CTRL_SLOTS * CE4_CTRL_STRIDE).div_ceil(4096),
            ),
            ce4_ctrl_next: 0,
            mgmt_pool: DmaRegion::alloc_zeroed((MGMT_TX_SLOTS * MGMT_TX_STRIDE).div_ceil(4096)),
            mgmt_in_use: [false; MGMT_TX_SLOTS],
            htt_rx_paddrs: DmaRegion::alloc_zeroed(1),
            htt_rx_alloc_idx_dma: DmaRegion::alloc_zeroed(1),
            htt_rx_chunks,
            htt_rx_alloc_idx: 0,
            _fw_mem_chunks: Vec::new(),
            htc_credit_size: 256,
            wmi_eid: 0,
            htt_eid: 0,
            wmi_credits: 0,
            wmi_seq_no: 0,
            htt_seq_no: 0,
            rx_full_reorder: true,
            mgmt_tx_wmi: false,
            num_rf_chains: 2,
            vht_cap_info: QCA6174_VHT_CAP_INFO_80MHZ,
            fw_crashed_logged: false,
            mac: [0; 6],
            events: RxEvents::new(),
        }
    }

    #[inline]
    fn r32(&self, off: u32) -> u32 {
        assert!(off + 4 <= BAR0_LEN);
        // SAFETY: `self.bar0_va` maps the 2 MiB QCA6174 BAR0 MMIO window (`off + 4 <= BAR0_LEN`).
        unsafe { read_volatile((self.bar0_va + off as u64) as *const u32) }
    }

    #[inline]
    fn w32(&self, off: u32, val: u32) {
        assert!(off + 4 <= BAR0_LEN);
        // SAFETY: `self.bar0_va` maps the 2 MiB QCA6174 BAR0 MMIO window (`off + 4 <= BAR0_LEN`).
        unsafe { write_volatile((self.bar0_va + off as u64) as *mut u32, val) }
    }

    #[inline]
    fn soc_r32(&self, off: u32) -> u32 {
        self.r32(hw_reg::RTC_SOC_BASE_ADDRESS + off)
    }

    #[inline]
    fn soc_w32(&self, off: u32, val: u32) {
        self.w32(hw_reg::RTC_SOC_BASE_ADDRESS + off, val);
    }

    #[inline]
    fn core_r32(&self, off: u32) -> u32 {
        self.r32(hw_reg::SOC_CORE_BASE_ADDRESS + off)
    }

    #[inline]
    fn core_w32(&self, off: u32, val: u32) {
        self.w32(hw_reg::SOC_CORE_BASE_ADDRESS + off, val);
    }

    #[inline]
    fn pcie_r32(&self, off: u32) -> u32 {
        self.r32(hw_reg::PCIE_LOCAL_BASE_ADDRESS + off)
    }

    #[inline]
    fn pcie_w32(&self, off: u32, val: u32) {
        self.w32(hw_reg::PCIE_LOCAL_BASE_ADDRESS + off, val);
    }

    fn sleep_ms(&self, ms: u64) {
        let mut item = [EventWaitItem {
            cap: self.timer_notif,
            kind: 0,
            user_data: 0,
            triggered_badge: 0,
        }];
        let _ = sys::event_wait(&mut item, ms.saturating_mul(1_000_000));
    }

    fn is_awake(&self) -> bool {
        let val = self.pcie_r32(hw_reg::RTC_STATE_ADDRESS);
        val != 0xFFFF_FFFF && (val & hw_reg::RTC_STATE_V_MASK) == hw_reg::RTC_STATE_V_ON
    }

    fn force_wake(&self) -> bool {
        self.pcie_w32(hw_reg::PCIE_SOC_WAKE_ADDRESS, hw_reg::PCIE_SOC_WAKE_V_MASK);
        let deadline = sys::clock_ns().saturating_add(100_000_000);
        while sys::clock_ns() < deadline {
            if self.is_awake() {
                return true;
            }
            self.sleep_ms(1);
        }
        self.is_awake()
    }

    fn disable_and_clear_intx(&self) {
        self.core_w32(hw_reg::PCIE_INTR_ENABLE_ADDRESS, 0);
        self.core_w32(
            hw_reg::PCIE_INTR_CLR_ADDRESS,
            hw_reg::PCIE_INTR_FIRMWARE_MASK | hw_reg::PCIE_INTR_CE_MASK_ALL,
        );
        let _ = self.core_r32(hw_reg::PCIE_INTR_ENABLE_ADDRESS);
    }

    fn enable_intx(&self) {
        self.core_w32(
            hw_reg::PCIE_INTR_ENABLE_ADDRESS,
            hw_reg::PCIE_INTR_FIRMWARE_MASK | hw_reg::PCIE_INTR_CE_MASK_ALL,
        );
        let _ = self.core_r32(hw_reg::PCIE_INTR_ENABLE_ADDRESS);
    }

    fn mask_msi_fw(&self) {
        let v = self.core_r32(hw_reg::CORE_CTRL_ADDRESS);
        self.core_w32(
            hw_reg::CORE_CTRL_ADDRESS,
            v & !hw_reg::CORE_CTRL_PCIE_REG_31_MASK,
        );
    }

    fn unmask_msi_fw(&self) {
        let v = self.core_r32(hw_reg::CORE_CTRL_ADDRESS);
        self.core_w32(
            hw_reg::CORE_CTRL_ADDRESS,
            v | hw_reg::CORE_CTRL_PCIE_REG_31_MASK,
        );
    }

    fn disable_all_irqs(&self) {
        for id in 0..hw_reg::CE_COUNT {
            if self.pipes[id].poll {
                continue;
            }
            let base = self.pipes[id].ctrl_addr;
            let ie = self.r32(base + hw_reg::CE_HOST_IE_ADDRESS);
            self.w32(
                base + hw_reg::CE_HOST_IE_ADDRESS,
                ie & !(hw_reg::CE_HOST_IE_COPY_COMPLETE_MASK | hw_reg::CE_HOST_IS_WM_MASK),
            );
            let mie = self.r32(base + hw_reg::CE_MISC_IE_ADDRESS);
            self.w32(
                base + hw_reg::CE_MISC_IE_ADDRESS,
                mie & !hw_reg::CE_MISC_ERR_MASK,
            );
        }
        self.disable_and_clear_intx();
        self.mask_msi_fw();
    }

    fn enable_all_irqs(&self) {
        for id in 0..hw_reg::CE_COUNT {
            let p = &self.pipes[id];
            if p.poll {
                continue;
            }
            let base = p.ctrl_addr;
            let mut ie = self.r32(base + hw_reg::CE_HOST_IE_ADDRESS);
            ie &= !hw_reg::CE_HOST_IS_WM_MASK;
            let active = p.src.is_some() || p.dst.is_some();
            if !p.dis_intr && active {
                ie |= hw_reg::CE_HOST_IE_COPY_COMPLETE_MASK;
            } else {
                ie &= !hw_reg::CE_HOST_IE_COPY_COMPLETE_MASK;
            }
            self.w32(base + hw_reg::CE_HOST_IE_ADDRESS, ie);
        }
        self.enable_intx();
        self.unmask_msi_fw();
    }

    fn ce_interrupt_summary(&self) -> u32 {
        let raw =
            self.r32(hw_reg::CE_WRAPPER_BASE_ADDRESS + hw_reg::CE_WRAPPER_INTERRUPT_SUMMARY_ADDRESS);
        (raw & hw_reg::CE_WRAPPER_INTR_SUM_HOST_MSI_MASK) >> hw_reg::CE_WRAPPER_INTR_SUM_HOST_MSI_LSB
    }

    fn init_pipes(&mut self) {
        for id in 0..hw_reg::CE_COUNT {
            let base = self.pipes[id].ctrl_addr;
            let src_sz_max = self.pipes[id].src_sz_max;
            if self.pipes[id].src.is_some() {
                let srri = self.r32(base + hw_reg::CE_CURRENT_SRRI_ADDRESS) as usize;
                let srwi = self.r32(base + hw_reg::CE_SR_WR_INDEX_ADDRESS) as usize;
                let (pa, nentries) = {
                    let sr = self.pipes[id].src.as_mut().expect("src ring");
                    sr.zero_descs();
                    sr.sw_index = srri & sr.mask;
                    sr.hw_index = sr.sw_index;
                    sr.write_index = srwi & sr.mask;
                    (sr.descs.pa, sr.nentries as u32)
                };
                self.w32(base + hw_reg::CE_SR_BA_ADDRESS, pa);
                self.w32(base + hw_reg::CE_SR_SIZE_ADDRESS, nentries);
                let mut ctrl1 = self.r32(base + hw_reg::CE_CTRL1_ADDRESS);
                ctrl1 &= !(hw_reg::CE_CTRL1_DMAX_MASK | hw_reg::CE_CTRL1_SRC_RING_BYTE_SWAP_MASK);
                ctrl1 |= src_sz_max & hw_reg::CE_CTRL1_DMAX_MASK;
                self.w32(base + hw_reg::CE_CTRL1_ADDRESS, ctrl1);
                let mut wm = self.r32(base + hw_reg::CE_SRC_WM_ADDRESS);
                wm &= !(hw_reg::CE_WM_LOW_MASK | hw_reg::CE_WM_HIGH_MASK);
                wm |= nentries & hw_reg::CE_WM_HIGH_MASK;
                self.w32(base + hw_reg::CE_SRC_WM_ADDRESS, wm);
            }
            if self.pipes[id].dst.is_some() {
                let drri = self.r32(base + hw_reg::CE_CURRENT_DRRI_ADDRESS) as usize;
                let drwi = self.r32(base + hw_reg::CE_DST_WR_INDEX_ADDRESS) as usize;
                let (pa, nentries) = {
                    let dr = self.pipes[id].dst.as_mut().expect("dst ring");
                    dr.zero_descs();
                    dr.sw_index = drri & dr.mask;
                    dr.hw_index = dr.sw_index;
                    dr.write_index = drwi & dr.mask;
                    (dr.descs.pa, dr.nentries as u32)
                };
                self.w32(base + hw_reg::CE_DR_BA_ADDRESS, pa);
                self.w32(base + hw_reg::CE_DR_SIZE_ADDRESS, nentries);
                let mut ctrl1 = self.r32(base + hw_reg::CE_CTRL1_ADDRESS);
                ctrl1 &= !hw_reg::CE_CTRL1_DST_RING_BYTE_SWAP_MASK;
                self.w32(base + hw_reg::CE_CTRL1_ADDRESS, ctrl1);
                let mut wm = self.r32(base + hw_reg::CE_DST_WM_ADDRESS);
                wm &= !(hw_reg::CE_WM_LOW_MASK | hw_reg::CE_WM_HIGH_MASK);
                wm |= nentries & hw_reg::CE_WM_HIGH_MASK;
                self.w32(base + hw_reg::CE_DST_WM_ADDRESS, wm);
            }
        }
    }

    fn wait_for_target_init(&self) -> bool {
        let deadline = sys::clock_ns().saturating_add(3_000_000_000);
        let mut val = 0u32;
        while sys::clock_ns() < deadline {
            val = self.r32(hw_reg::FW_INDICATOR_ADDRESS);
            if val == 0xFFFF_FFFF {
                self.sleep_ms(10);
                continue;
            }
            if (val & hw_reg::FW_IND_EVENT_PENDING) != 0 || (val & hw_reg::FW_IND_INITIALIZED) != 0
            {
                break;
            }
            self.sleep_ms(10);
        }
        self.disable_and_clear_intx();
        self.mask_msi_fw();
        val != 0xFFFF_FFFF
            && (val & hw_reg::FW_IND_EVENT_PENDING) == 0
            && (val & hw_reg::FW_IND_INITIALIZED) != 0
    }

    /// QCA6174 cold + warm reset sequence matching `ath10k_pci_qca6174_chip_reset`.
    fn chip_reset(&mut self) -> bool {
        let v = self.pcie_r32(hw_reg::SOC_GLOBAL_RESET_ADDRESS);
        self.pcie_w32(hw_reg::SOC_GLOBAL_RESET_ADDRESS, v | 1);
        self.sleep_ms(20);
        self.pcie_w32(hw_reg::SOC_GLOBAL_RESET_ADDRESS, v & !1);
        self.sleep_ms(20);
        if !self.force_wake() {
            uprintln!("[ath10kd] force_wake failed after cold reset");
            return false;
        }
        if !self.wait_for_target_init() {
            uprintln!(
                "[ath10kd] wait_for_target_init failed after cold reset (fw_ind={:#x})",
                self.r32(hw_reg::FW_INDICATOR_ADDRESS)
            );
            return false;
        }

        // Warm reset pass 1.
        self.disable_all_irqs();
        self.w32(hw_reg::FW_INDICATOR_ADDRESS, 0);
        let r1 = self.soc_r32(hw_reg::SOC_RESET_CONTROL_ADDRESS);
        self.soc_w32(
            hw_reg::SOC_RESET_CONTROL_ADDRESS,
            r1 | hw_reg::SOC_RESET_CONTROL_CPU_WARM_RST_MASK,
        );
        self.init_pipes();
        if !self.wait_for_target_init() {
            uprintln!("[ath10kd] warm reset pass 1 timed out");
            return false;
        }

        // Clear LF timer, pulse CE reset, warm reset pass 2.
        let lf = self.soc_r32(hw_reg::SOC_LF_TIMER_CONTROL0_ADDRESS);
        self.soc_w32(
            hw_reg::SOC_LF_TIMER_CONTROL0_ADDRESS,
            lf & !hw_reg::SOC_LF_TIMER_CONTROL0_ENABLE_MASK,
        );
        let r2 = self.soc_r32(hw_reg::SOC_RESET_CONTROL_ADDRESS);
        self.soc_w32(
            hw_reg::SOC_RESET_CONTROL_ADDRESS,
            r2 | hw_reg::SOC_RESET_CONTROL_CE_RST_MASK,
        );
        self.sleep_ms(10);
        self.soc_w32(
            hw_reg::SOC_RESET_CONTROL_ADDRESS,
            r2 & !hw_reg::SOC_RESET_CONTROL_CE_RST_MASK,
        );
        self.w32(hw_reg::FW_INDICATOR_ADDRESS, 0);
        let r3 = self.soc_r32(hw_reg::SOC_RESET_CONTROL_ADDRESS);
        self.soc_w32(
            hw_reg::SOC_RESET_CONTROL_ADDRESS,
            r3 | hw_reg::SOC_RESET_CONTROL_CPU_WARM_RST_MASK,
        );
        self.init_pipes();
        self.wait_for_target_init()
    }

    // --- Copy Engine low-level ring operations ---

    fn ce_drain_src(&mut self, ce_id: usize) -> usize {
        let base = self.pipes[ce_id].ctrl_addr;
        let hw_ri = self.r32(base + hw_reg::CE_CURRENT_SRRI_ADDRESS);
        if hw_ri == 0xFFFF_FFFF {
            return 0;
        }
        let Some(sr) = self.pipes[ce_id].src.as_mut() else {
            return 0;
        };
        let ri = (hw_ri as usize) & sr.mask;
        sr.hw_index = ri;
        let mut n = 0usize;
        while sr.sw_index != sr.hw_index {
            sr.desc_clear_nbytes(sr.sw_index);
            sr.sw_index = (sr.sw_index + 1) & sr.mask;
            n += 1;
        }
        n
    }

    fn ce_send_raw_ext(
        &mut self,
        ce_id: usize,
        paddr: u32,
        nbytes: u16,
        meta: u16,
        gather: bool,
        kick: bool,
    ) -> bool {
        let base = self.pipes[ce_id].ctrl_addr;
        let Some(sr) = self.pipes[ce_id].src.as_mut() else {
            return false;
        };
        if sr.free_slots() == 0 {
            return false;
        }
        let wi = sr.write_index;
        sr.desc_write(wi, paddr, nbytes, meta, gather);
        let next_wi = (wi + 1) & sr.mask;
        sr.write_index = next_wi;
        if kick && !gather {
            fence(Ordering::Release);
            self.w32(base + hw_reg::CE_SR_WR_INDEX_ADDRESS, next_wi as u32);
        }
        true
    }

    fn ce_kick_src(&self, ce_id: usize) {
        if let Some(sr) = self.pipes[ce_id].src.as_ref() {
            let base = self.pipes[ce_id].ctrl_addr;
            let wi = sr.write_index as u32;
            fence(Ordering::Release);
            self.w32(base + hw_reg::CE_SR_WR_INDEX_ADDRESS, wi);
        }
    }

    fn ce_send_raw(
        &mut self,
        ce_id: usize,
        paddr: u32,
        nbytes: u16,
        meta: u16,
        gather: bool,
    ) -> bool {
        self.ce_send_raw_ext(ce_id, paddr, nbytes, meta, gather, !gather)
    }

    fn ce_send_copy(&mut self, ce_id: usize, data: &[u8], meta: u16) -> bool {
        self.ce_drain_src(ce_id);
        let (va, pa) = {
            let Some(sr) = self.pipes[ce_id].src.as_ref() else {
                return false;
            };
            if sr.free_slots() == 0 || data.len() > sr.buf_stride {
                return false;
            }
            sr.slot_va_pa(sr.write_index)
        };
        // SAFETY: `va` points to the unowned `write_index` slot of length `buf_stride >= data.len()`.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), va as *mut u8, data.len()) };
        self.ce_send_raw(ce_id, pa, data.len() as u16, meta, false)
    }

    fn ce_post_rx_raw(&mut self, ce_id: usize, paddr: u32) -> bool {
        let base = self.pipes[ce_id].ctrl_addr;
        let Some(dr) = self.pipes[ce_id].dst.as_mut() else {
            return false;
        };
        if dr.free_slots() == 0 {
            return false;
        }
        let wi = dr.write_index;
        dr.desc_write(wi, paddr, 0, 0, false);
        let next_wi = (wi + 1) & dr.mask;
        dr.write_index = next_wi;
        fence(Ordering::Release);
        self.w32(base + hw_reg::CE_DST_WR_INDEX_ADDRESS, next_wi as u32);
        true
    }

    fn ce_post_all_rx_slots(&mut self, ce_id: usize) {
        let base = self.pipes[ce_id].ctrl_addr;
        let Some(dr) = self.pipes[ce_id].dst.as_mut() else {
            return;
        };
        let mut posted = 0usize;
        while dr.free_slots() > 0 {
            let wi = dr.write_index;
            let (_, pa) = dr.slot_va_pa(wi);
            dr.desc_write(wi, pa, 0, 0, false);
            dr.write_index = (wi + 1) & dr.mask;
            posted += 1;
        }
        if posted > 0 {
            let wi = dr.write_index;
            fence(Ordering::Release);
            self.w32(base + hw_reg::CE_DST_WR_INDEX_ADDRESS, wi as u32);
        }
    }

    fn ce_pop_rx(&mut self, ce_id: usize) -> Option<(usize, usize)> {
        let dr = self.pipes[ce_id].dst.as_mut()?;
        let swi = dr.sw_index;
        let nbytes = dr.desc_read_nbytes(swi) as usize;
        if nbytes == 0 {
            return None;
        }
        fence(Ordering::Acquire);
        dr.desc_clear_nbytes(swi);
        dr.sw_index = (swi + 1) & dr.mask;
        Some((swi, nbytes))
    }

    // --- CE7 Diagnostic Window read/write ---

    fn targ_cpu_to_ce(&self, targ_addr: u32) -> u32 {
        let core_ctrl = self.core_r32(hw_reg::CORE_CTRL_ADDRESS);
        hw_reg::qca6174_targ_cpu_to_ce_addr(core_ctrl, targ_addr)
    }

    fn diag_wait_ce7(&mut self, expect_len: usize) -> bool {
        let deadline = sys::clock_ns().saturating_add(500_000_000);
        let mut tx_done = false;
        let mut rx_done = false;
        while sys::clock_ns() < deadline {
            if !tx_done && self.ce_drain_src(hw_reg::CE_DIAG_PIPE) > 0 {
                tx_done = true;
            }
            if !rx_done {
                if let Some((_, n)) = self.ce_pop_rx(hw_reg::CE_DIAG_PIPE) {
                    if n != expect_len {
                        return false;
                    }
                    rx_done = true;
                }
            }
            if tx_done && rx_done {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    fn diag_read_mem(&mut self, targ_addr: u32, out: &mut [u8]) -> bool {
        let mut ce_addr = self.targ_cpu_to_ce(targ_addr);
        let mut off = 0usize;
        while off < out.len() {
            let chunk = (out.len() - off).min(hw_reg::DIAG_TRANSFER_LIMIT);
            let bounce_pa = self.diag_buf.pa;
            if !self.ce_post_rx_raw(hw_reg::CE_DIAG_PIPE, bounce_pa) {
                return false;
            }
            if !self.ce_send_raw(hw_reg::CE_DIAG_PIPE, ce_addr, chunk as u16, 0, false) {
                return false;
            }
            if !self.diag_wait_ce7(chunk) {
                return false;
            }
            // SAFETY: `self.diag_buf.va` holds `chunk <= 2048` bytes DMA-written by CE7.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.diag_buf.va as *const u8,
                    out[off..].as_mut_ptr(),
                    chunk,
                );
            }
            ce_addr = ce_addr.wrapping_add(chunk as u32);
            off += chunk;
        }
        true
    }

    fn diag_read32(&mut self, targ_addr: u32) -> Option<u32> {
        let mut buf = [0u8; 4];
        if self.diag_read_mem(targ_addr, &mut buf) {
            Some(u32::from_le_bytes(buf))
        } else {
            None
        }
    }

    fn diag_write_mem(&mut self, targ_addr: u32, data: &[u8]) -> bool {
        let mut ce_addr = self.targ_cpu_to_ce(targ_addr);
        let mut off = 0usize;
        while off < data.len() {
            let chunk = (data.len() - off).min(hw_reg::DIAG_TRANSFER_LIMIT);
            // SAFETY: `self.diag_buf.va` maps 4 KiB exclusively RW (`chunk <= 2048`).
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data[off..].as_ptr(),
                    self.diag_buf.va as *mut u8,
                    chunk,
                );
            }
            if !self.ce_post_rx_raw(hw_reg::CE_DIAG_PIPE, ce_addr) {
                return false;
            }
            let bounce_pa = self.diag_buf.pa;
            if !self.ce_send_raw(hw_reg::CE_DIAG_PIPE, bounce_pa, chunk as u16, 0, false) {
                return false;
            }
            if !self.diag_wait_ce7(chunk) {
                return false;
            }
            ce_addr = ce_addr.wrapping_add(chunk as u32);
            off += chunk;
        }
        true
    }

    fn diag_write32(&mut self, targ_addr: u32, val: u32) -> bool {
        self.diag_write_mem(targ_addr, &val.to_le_bytes())
    }

    /// Write target CE configuration, service-to-pipe map, and early-alloc flags via CE7.
    fn init_config(&mut self, chip_id: u32) -> bool {
        let Some(pcie_state) = self.diag_read32(hi_addr(hw_reg::HI_INTERCONNECT_STATE)) else {
            return false;
        };
        if pcie_state == 0 {
            return false;
        }
        let Some(pipe_cfg_addr) =
            self.diag_read32(pcie_state + hw_reg::PCIE_STATE_PIPE_CFG_ADDR)
        else {
            return false;
        };
        let pipe_cfg = hw_reg::encode_qca6174_target_ce_config();
        if pipe_cfg_addr == 0 || !self.diag_write_mem(pipe_cfg_addr, &pipe_cfg) {
            return false;
        }
        let Some(svc_map_addr) =
            self.diag_read32(pcie_state + hw_reg::PCIE_STATE_SVC_TO_PIPE_MAP)
        else {
            return false;
        };
        let svc_map = hw_reg::encode_qca6174_service_to_pipe_map();
        if svc_map_addr == 0 || !self.diag_write_mem(svc_map_addr, &svc_map) {
            return false;
        }
        let Some(mut cfg_flags) =
            self.diag_read32(pcie_state + hw_reg::PCIE_STATE_CONFIG_FLAGS)
        else {
            return false;
        };
        cfg_flags &= !hw_reg::PCIE_CONFIG_FLAG_ENABLE_L1;
        if !self.diag_write32(pcie_state + hw_reg::PCIE_STATE_CONFIG_FLAGS, cfg_flags) {
            return false;
        }

        let banks = hw_reg::qca6174_num_banks(chip_id);
        let Some(mut ealloc) = self.diag_read32(hi_addr(hw_reg::HI_EARLY_ALLOC)) else {
            return false;
        };
        ealloc |= (hw_reg::HI_EARLY_ALLOC_MAGIC << hw_reg::HI_EARLY_ALLOC_MAGIC_SHIFT)
            | (banks & 0xFF);
        if !self.diag_write32(hi_addr(hw_reg::HI_EARLY_ALLOC), ealloc) {
            return false;
        }

        let Some(mut flag2) = self.diag_read32(hi_addr(hw_reg::HI_OPTION_FLAG2)) else {
            return false;
        };
        flag2 |= hw_reg::HI_OPTION_EARLY_CFG_DONE;
        if !self.diag_write32(hi_addr(hw_reg::HI_OPTION_FLAG2), flag2) {
            return false;
        }

        // Wake target CPU so ROM bootloader reads the updated host interest tables.
        let cc = self.core_r32(hw_reg::CORE_CTRL_ADDRESS);
        self.core_w32(hw_reg::CORE_CTRL_ADDRESS, cc | hw_reg::CORE_CTRL_CPU_INTR_MASK);
        true
    }

    // --- BMI protocol (polled over CE0 TX / CE1 RX during firmware bootstrap) ---

    fn bmi_exchange(&mut self, req: &[u8], resp_buf: Option<&mut [u8]>) -> Option<usize> {
        let want_resp = resp_buf.is_some();
        if want_resp {
            let pa = {
                let dr = self.pipes[BMI_CE_NUM_TO_HOST].dst.as_ref()?;
                dr.slot_va_pa(dr.write_index).1
            };
            if !self.ce_post_rx_raw(BMI_CE_NUM_TO_HOST, pa) {
                return None;
            }
        }

        if !self.ce_send_copy(BMI_CE_NUM_TO_TARG, req, 0xFFFF) {
            return None;
        }

        let deadline = sys::clock_ns().saturating_add(3_000_000_000);
        let mut tx_done = false;
        let mut rx_got: Option<(usize, usize)> = None;
        while sys::clock_ns() < deadline {
            if !tx_done && self.ce_drain_src(BMI_CE_NUM_TO_TARG) > 0 {
                tx_done = true;
            }
            if want_resp && rx_got.is_none() {
                if let Some((slot, nbytes)) = self.ce_pop_rx(BMI_CE_NUM_TO_HOST) {
                    rx_got = Some((slot, nbytes));
                }
            }
            if tx_done && (!want_resp || rx_got.is_some()) {
                break;
            }
            core::hint::spin_loop();
        }
        if !tx_done {
            return None;
        }
        if let Some(out) = resp_buf {
            let (slot, nbytes) = rx_got?;
            let (va, _) = self.pipes[BMI_CE_NUM_TO_HOST]
                .dst
                .as_ref()?
                .slot_va_pa(slot);
            let take = nbytes.min(out.len());
            // SAFETY: `va` points to the completed CE1 RX buffer (`take <= 2048`).
            unsafe { core::ptr::copy_nonoverlapping(va as *const u8, out.as_mut_ptr(), take) };
            Some(take)
        } else {
            Some(0)
        }
    }

    fn bmi_read_soc_reg(&mut self, addr: u32) -> Option<u32> {
        let req = build_bmi_read_soc_reg(addr);
        let mut resp = [0u8; 4];
        if self.bmi_exchange(&req, Some(&mut resp))? < 4 {
            return None;
        }
        Some(u32::from_le_bytes(resp))
    }

    fn bmi_write_soc_reg(&mut self, addr: u32, val: u32) -> bool {
        let req = build_bmi_write_soc_reg(addr, val);
        self.bmi_exchange(&req, None).is_some()
    }

    fn bmi_read32(&mut self, addr: u32) -> Option<u32> {
        let req = build_bmi_read_memory(addr, 4);
        let mut resp = [0u8; 4];
        if self.bmi_exchange(&req, Some(&mut resp))? < 4 {
            return None;
        }
        Some(u32::from_le_bytes(resp))
    }

    fn bmi_write_mem(&mut self, mut addr: u32, data: &[u8]) -> bool {
        let max_chunk = BMI_MAX_DATA_SIZE - 12;
        let mut off = 0usize;
        while off < data.len() {
            let chunk = (data.len() - off).min(max_chunk);
            let req = build_bmi_write_memory(addr, &data[off..off + chunk]);
            if self.bmi_exchange(&req, None).is_none() {
                return false;
            }
            addr = addr.wrapping_add(chunk as u32);
            off += chunk;
        }
        true
    }

    fn bmi_write32(&mut self, addr: u32, val: u32) -> bool {
        self.bmi_write_mem(addr, &val.to_le_bytes())
    }

    fn bmi_fast_download(&mut self, addr: u32, data: &[u8]) -> bool {
        let start_req = build_bmi_lz_stream_start(addr);
        if self.bmi_exchange(&start_req, None).is_none() {
            return false;
        }
        let max_chunk = BMI_MAX_DATA_SIZE - 8;
        let mut off = 0usize;
        while off < data.len() {
            let chunk = (data.len() - off).min(max_chunk);
            let req = build_bmi_lz_data(&data[off..off + chunk]);
            if self.bmi_exchange(&req, None).is_none() {
                return false;
            }
            off += chunk;
        }
        let end_req = build_bmi_lz_stream_start(0);
        self.bmi_exchange(&end_req, None).is_some()
    }

    /// QCA6174 PLL clock sequence matching `ath10k_hw_qca6174_enable_pll_clock`.
    fn enable_pll_clock(&mut self) -> bool {
        let efuse = match self.bmi_read_soc_reg(hw_reg::RTC_SOC_BASE_ADDRESS | hw_reg::EFUSE_OFFSET)
        {
            Some(v) => v,
            None => return false,
        };
        let xtal_idx = ((efuse & hw_reg::EFUSE_XTAL_SEL_MASK) >> hw_reg::EFUSE_XTAL_SEL_SHIFT)
            as usize;
        if xtal_idx >= hw_reg::QCA6174_CLK_TABLE.len() {
            return false;
        }
        let clk = hw_reg::QCA6174_CLK_TABLE[xtal_idx];

        let bb_addr = hw_reg::RTC_SOC_BASE_ADDRESS | hw_reg::BB_PLL_CONFIG_OFFSET;
        let Some(mut v) = self.bmi_read_soc_reg(bb_addr) else {
            return false;
        };
        v &= !(hw_reg::BB_PLL_CONFIG_FRAC_MASK | hw_reg::BB_PLL_CONFIG_OUTDIV_MASK);
        v |= (clk.rnfrac & hw_reg::BB_PLL_CONFIG_FRAC_MASK)
            | ((clk.outdiv << hw_reg::BB_PLL_CONFIG_OUTDIV_SHIFT)
                & hw_reg::BB_PLL_CONFIG_OUTDIV_MASK);
        if !self.bmi_write_soc_reg(bb_addr, v) {
            return false;
        }

        let settle_addr = hw_reg::RTC_WMAC_BASE_ADDRESS | hw_reg::WLAN_PLL_SETTLE_OFFSET;
        let Some(mut v) = self.bmi_read_soc_reg(settle_addr) else {
            return false;
        };
        v = (v & !hw_reg::WLAN_PLL_SETTLE_TIME_MASK)
            | (clk.settle_time & hw_reg::WLAN_PLL_SETTLE_TIME_MASK);
        if !self.bmi_write_soc_reg(settle_addr, v) {
            return false;
        }

        let cctrl_addr = hw_reg::RTC_SOC_BASE_ADDRESS | hw_reg::SOC_CORE_CLK_CTRL_OFFSET;
        let Some(mut v) = self.bmi_read_soc_reg(cctrl_addr) else {
            return false;
        };
        v = (v & !hw_reg::SOC_CORE_CLK_CTRL_DIV_MASK) | 1;
        if !self.bmi_write_soc_reg(cctrl_addr, v)
            || !self.bmi_write32(hw_reg::QCA6174_CORE_CLK_DIV_ADDR, 1)
        {
            return false;
        }

        let pll_addr = hw_reg::RTC_WMAC_BASE_ADDRESS | hw_reg::WLAN_PLL_CONTROL_OFFSET;
        let Some(mut v) = self.bmi_read_soc_reg(pll_addr) else {
            return false;
        };
        v |= ((clk.refdiv << hw_reg::WLAN_PLL_CONTROL_REFDIV_SHIFT)
            & hw_reg::WLAN_PLL_CONTROL_REFDIV_MASK)
            | (clk.div & hw_reg::WLAN_PLL_CONTROL_DIV_MASK)
            | hw_reg::WLAN_PLL_CONTROL_NOPWD_MASK;
        if !self.bmi_write_soc_reg(pll_addr, v) || !self.wait_pll_sync() {
            return false;
        }

        let Some(mut v) = self.bmi_read_soc_reg(pll_addr) else {
            return false;
        };
        v &= !hw_reg::WLAN_PLL_CONTROL_BYPASS_MASK;
        if !self.bmi_write_soc_reg(pll_addr, v) || !self.wait_pll_sync() {
            return false;
        }

        let cpu_addr = hw_reg::RTC_SOC_BASE_ADDRESS | hw_reg::SOC_CPU_CLOCK_OFFSET;
        let Some(mut v) = self.bmi_read_soc_reg(cpu_addr) else {
            return false;
        };
        v = (v & !hw_reg::SOC_CPU_CLOCK_STANDARD_MASK) | 1;
        if !self.bmi_write_soc_reg(cpu_addr, v) {
            return false;
        }

        let Some(mut v) = self.bmi_read_soc_reg(pll_addr) else {
            return false;
        };
        v &= !hw_reg::WLAN_PLL_CONTROL_NOPWD_MASK;
        self.bmi_write_soc_reg(pll_addr, v)
            && self.bmi_write32(hw_reg::QCA6174_CPU_PLL_INIT_ADDR, 1)
            && self.bmi_write32(
                hw_reg::QCA6174_CPU_SPEED_ADDR,
                hw_reg::QCA6174_TARGET_CPU_FREQ,
            )
    }

    fn wait_pll_sync(&mut self) -> bool {
        let sync_addr = hw_reg::RTC_WMAC_BASE_ADDRESS | hw_reg::RTC_SYNC_STATUS_OFFSET;
        let deadline = sys::clock_ns().saturating_add(1_000_000_000);
        while sys::clock_ns() < deadline {
            let Some(v) = self.bmi_read_soc_reg(sync_addr) else {
                return false;
            };
            if (v & hw_reg::RTC_SYNC_STATUS_PLL_CHANGING_MASK) == 0 {
                return true;
            }
            self.sleep_ms(1);
        }
        false
    }

    fn diag_fast_download_fw(&mut self, fw_image: &[u8]) -> bool {
        let Some(records) = parse_sgmt_image(fw_image) else {
            return false;
        };
        for rec in records {
            match rec {
                SgmtRecord::Data { addr, bytes } => {
                    if addr >= hw_reg::DRAM_BASE_ADDRESS + hw_reg::REGION_ACCESS_SIZE_LIMIT {
                        let region_off = addr & hw_reg::REGION_ACCESS_SIZE_MASK;
                        let msb = (addr >> 20) & 0xF;
                        self.core_w32(hw_reg::FW_RAM_CONFIG_ADDRESS, msb);
                        let ok = if region_off + (bytes.len() as u32)
                            > hw_reg::REGION_ACCESS_SIZE_LIMIT
                        {
                            let first = (hw_reg::REGION_ACCESS_SIZE_LIMIT - region_off) as usize;
                            let ok1 = self.diag_write_mem(addr, &bytes[..first]);
                            self.core_w32(hw_reg::FW_RAM_CONFIG_ADDRESS, msb + 1);
                            ok1 && self.diag_write_mem(
                                addr & !hw_reg::REGION_ACCESS_SIZE_MASK,
                                &bytes[first..],
                            )
                        } else {
                            self.diag_write_mem(addr, bytes)
                        };
                        self.core_w32(
                            hw_reg::FW_RAM_CONFIG_ADDRESS,
                            (hw_reg::DRAM_BASE_ADDRESS >> 20) & 0xF,
                        );
                        if !ok {
                            return false;
                        }
                    } else if !self.diag_write_mem(addr, bytes) {
                        return false;
                    }
                }
                SgmtRecord::BeginAddr(start_addr) => {
                    let req = build_bmi_set_app_start(start_addr);
                    if self.bmi_exchange(&req, None).is_none() {
                        return false;
                    }
                }
                SgmtRecord::Done => break,
            }
        }
        true
    }

    /// Execute the full BMI bootstrap phase: target info, PLL clock, board data, OTP, and FW load.
    fn bmi_boot_firmware(&mut self, fw: &ParsedAth10kFirmware<'_>, board_data: &[u8]) -> bool {
        let req = build_bmi_get_target_info();
        let mut resp = [0u8; 16];
        let Some(got) = self.bmi_exchange(&req, Some(&mut resp)) else {
            uprintln!("[ath10kd] BMI_GET_TARGET_INFO failed");
            return false;
        };
        let Some((targ_ver, targ_type)) = parse_bmi_target_info(&resp[..got]) else {
            uprintln!("[ath10kd] invalid BMI target info ({got} B)");
            return false;
        };
        uprintln!(
            "[ath10kd] BMI target ver={targ_ver:#010x} type={targ_type:#x} fw={}",
            fw.version
        );

        if !self.enable_pll_clock() {
            uprintln!("[ath10kd] PLL clock init failed");
            return false;
        }

        // Configure host interest parameters (`ath10k_init_configure_target`).
        if !self.bmi_write32(
            hi_addr(hw_reg::HI_APP_HOST_INTEREST),
            hw_reg::HTC_PROTOCOL_VERSION,
        ) {
            return false;
        }
        let Some(mut opt) = self.bmi_read32(hi_addr(hw_reg::HI_OPTION_FLAG)) else {
            return false;
        };
        opt |= (1 << hw_reg::HI_OPTION_NUM_DEV_SHIFT)
            | (hw_reg::HI_OPTION_FW_MODE_AP << hw_reg::HI_OPTION_FW_MODE_SHIFT)
            | (1 << hw_reg::HI_OPTION_MAC_ADDR_METHOD_SHIFT);
        if !self.bmi_write32(hi_addr(hw_reg::HI_OPTION_FLAG), opt)
            || !self.bmi_write32(hi_addr(hw_reg::HI_BE), 0)
            || !self.bmi_write32(hi_addr(hw_reg::HI_FW_SWAP), 0)
            || !self.bmi_write32(
                hi_addr(hw_reg::HI_HCI_UART_PWR_MGMT_PARAMS_EXT),
                hw_reg::QCA6174_PCI_DEV_ID,
            )
        {
            return false;
        }

        // Upload board calibration data.
        let Some(board_addr) = self.bmi_read32(hi_addr(hw_reg::HI_BOARD_DATA)) else {
            uprintln!("[ath10kd] failed to read hi_board_data");
            return false;
        };
        let bd_len = board_data.len().min(hw_reg::QCA6174_BOARD_DATA_SZ);
        if !self.bmi_write_mem(board_addr, &board_data[..bd_len])
            || !self.bmi_write32(hi_addr(hw_reg::HI_BOARD_DATA_INITIALIZED), 1)
        {
            uprintln!("[ath10kd] failed to upload board data");
            return false;
        }

        // Upload and execute OTP calibration stream if present.
        if let Some(otp) = fw.otp_image {
            if !self.bmi_fast_download(hw_reg::QCA6174_HW_3_0_PATCH_LOAD_ADDR, otp) {
                uprintln!("[ath10kd] OTP download failed");
                return false;
            }
            let exec_req = build_bmi_execute(hw_reg::QCA6174_HW_3_0_PATCH_LOAD_ADDR, 0);
            let mut exec_resp = [0u8; 4];
            if self.bmi_exchange(&exec_req, Some(&mut exec_resp)).is_none() {
                uprintln!("[ath10kd] OTP execute failed");
                return false;
            }
            let otp_res = u32::from_le_bytes(exec_resp);
            if otp_res != 0 && !fw.has_feature(FW_FEATURE_IGNORE_OTP_RESULT) {
                uprintln!("[ath10kd] OTP returned nonzero status {otp_res:#x}");
                return false;
            }
        }

        if fw.has_feature(FW_FEATURE_SUPPORTS_SKIP_CLOCK_INIT)
            && !self.bmi_write32(hi_addr(hw_reg::HI_SKIP_CLOCK_INIT), 1)
        {
            return false;
        }

        // Fast-download segmented firmware via CE7 diagnostic DMA.
        if !self.diag_fast_download_fw(fw.fw_image) {
            uprintln!("[ath10kd] CE7 firmware fast download failed");
            return false;
        }

        // Disable target UART print and finalize BMI.
        let _ = self.bmi_write32(hi_addr(hw_reg::HI_SERIAL_ENABLE), 0);
        let done_req = build_bmi_done();
        self.bmi_exchange(&done_req, None).is_some()
    }

    // --- Runtime HIF / HTC / WMI / HTT send and interrupt servicing ---

    fn hif_start(&mut self) {
        self.ce_post_all_rx_slots(1);
        self.ce_post_all_rx_slots(2);
        self.enable_all_irqs();
    }

    fn dump_fw_crash(&mut self) {
        if self.fw_crashed_logged {
            return;
        }
        self.fw_crashed_logged = true;
        let ptr = self.diag_read32(hi_addr(hw_reg::HI_FAILURE_STATE)).unwrap_or(0);
        uprintln!("[ath10kd] firmware crash indicator set (hi_failure_state={ptr:#010x})");
        if ptr != 0 {
            let mut dump = [0u8; 64];
            if self.diag_read_mem(ptr, &mut dump) {
                let mut w = [0u32; 16];
                for i in 0..16 {
                    w[i] = u32::from_le_bytes([
                        dump[i * 4],
                        dump[i * 4 + 1],
                        dump[i * 4 + 2],
                        dump[i * 4 + 3],
                    ]);
                }
                uprintln!(
                    "[ath10kd] fw regs[0..4]: {:#010x} {:#010x} {:#010x} {:#010x}",
                    w[0],
                    w[1],
                    w[2],
                    w[3]
                );
                uprintln!(
                    "[ath10kd] fw regs[4..8]: {:#010x} {:#010x} {:#010x} {:#010x}",
                    w[4],
                    w[5],
                    w[6],
                    w[7]
                );
            }
        }
    }

    fn service_irq(&mut self) {
        if self.r32(hw_reg::FW_INDICATOR_ADDRESS) == 0xFFFF_FFFF {
            return;
        }
        if !self.is_awake() {
            let _ = self.force_wake();
        }
        self.disable_and_clear_intx();
        self.mask_msi_fw();

        loop {
            let fw_ind = self.r32(hw_reg::FW_INDICATOR_ADDRESS);
            if (fw_ind & hw_reg::FW_IND_EVENT_PENDING) != 0 {
                self.w32(
                    hw_reg::FW_INDICATOR_ADDRESS,
                    fw_ind & !hw_reg::FW_IND_EVENT_PENDING,
                );
                self.dump_fw_crash();
            }

            let summary = self.ce_interrupt_summary();
            if summary == 0 {
                self.ce_drain_src(4);
                self.enable_intx();
                self.unmask_msi_fw();
                if self.ce_interrupt_summary() == 0 {
                    break;
                }
                self.disable_and_clear_intx();
                self.mask_msi_fw();
                continue;
            }
            for ce_id in 0..hw_reg::CE_COUNT {
                if (summary & (1 << ce_id)) == 0 {
                    continue;
                }
                let base = self.pipes[ce_id].ctrl_addr;
                self.w32(
                    base + hw_reg::CE_HOST_IS_ADDRESS,
                    hw_reg::CE_HOST_IS_COPY_COMPLETE_MASK | hw_reg::CE_HOST_IS_WM_MASK,
                );
                match ce_id {
                    0 | 3 | 4 => {
                        self.ce_drain_src(ce_id);
                    }
                    1 => {
                        // CE4 has `dis_intr`; reclaim CE4 descriptors whenever servicing CE1.
                        self.ce_drain_src(4);
                        self.service_rx_pipe(1);
                    }
                    2 => {
                        self.service_rx_pipe(2);
                    }
                    _ => {}
                }
            }
        }
        let _ = sys::irq_ack(SLOT_HW_IRQ);
    }

    fn service_rx_pipe(&mut self, ce_id: usize) {
        let mut scratch = [0u8; 2048];
        let mut count = 0usize;
        while let Some((slot, nbytes)) = self.ce_pop_rx(ce_id) {
            let take = if let Some(dr) = self.pipes[ce_id].dst.as_ref() {
                let (va, _) = dr.slot_va_pa(slot);
                let len = nbytes.min(dr.buf_stride).min(scratch.len());
                // SAFETY: `va` maps the completed CE RX slot (`len <= dr.buf_stride`).
                unsafe {
                    core::ptr::copy_nonoverlapping(va as *const u8, scratch.as_mut_ptr(), len);
                }
                len
            } else {
                0
            };
            if take > 0 {
                self.handle_htc_packet(&scratch[..take]);
                count += 1;
            }
            if count >= 64 {
                self.ce_post_all_rx_slots(ce_id);
                count = 0;
            }
        }
        if count > 0 {
            self.ce_post_all_rx_slots(ce_id);
        }
    }

    fn handle_htc_packet(&mut self, raw: &[u8]) {
        let Some(pkt) = parse_htc_rx(raw) else {
            return;
        };
        for &(eid, delta) in &pkt.credit_reports {
            if eid == self.wmi_eid && self.wmi_eid != 0 {
                self.wmi_credits = self.wmi_credits.saturating_add(delta as u16);
            }
        }
        if pkt.payload.is_empty() {
            return;
        }
        if pkt.eid == 0 {
            if pkt.payload.len() >= 2 {
                let msg_id = u16::from_le_bytes([pkt.payload[0], pkt.payload[1]]);
                if msg_id == HTC_MSG_READY_ID {
                    self.events.htc_ready = parse_htc_ready(pkt.payload);
                } else if msg_id == HTC_MSG_CONNECT_SERVICE_RESP_ID {
                    self.events.htc_conn_resp = parse_htc_connect_resp(pkt.payload);
                }
            }
        } else if pkt.eid == self.wmi_eid {
            self.handle_wmi_event(pkt.payload);
        } else if pkt.eid == self.htt_eid {
            self.handle_htt_t2h(pkt.payload);
        }
    }

    fn handle_wmi_event(&mut self, payload: &[u8]) {
        let Some((ev_id, tlvs)) = split_wmi_event(payload) else {
            return;
        };
        match ev_id {
            WMI_TLV_SERVICE_READY_EVENTID => {
                self.events.service_ready = parse_service_ready_event(tlvs);
            }
            WMI_TLV_READY_EVENTID => {
                if let Some(rdy) = parse_ready_event(tlvs) {
                    self.events.wmi_ready = Some((rdy.mac_addr, rdy.status));
                }
            }
            WMI_TLV_ECHO_EVENTID => {
                self.events.echo_received = true;
            }
            WMI_TLV_VDEV_START_RESP_EVENTID => {
                self.events.vdev_start_resp = parse_vdev_start_resp(tlvs);
            }
            WMI_TLV_VDEV_INSTALL_KEY_COMPLETE_EVENTID => {
                self.events.install_key_done = self.events.install_key_done.wrapping_add(1);
            }
            WMI_TLV_SCAN_EVENTID => {
                if let Some(ev) = parse_scan_event(tlvs) {
                    if ev.event_type == WMI_SCAN_EVENT_COMPLETED {
                        self.events.scan_completed = true;
                    }
                }
            }
            WMI_TLV_MGMT_RX_EVENTID => {
                if let Some(m) = parse_mgmt_rx_event(tlvs) {
                    let ch = freq_mhz_to_channel(m.channel);
                    if self.events.mgmt_frames.len() < 64 {
                        self.events.mgmt_frames.push((ch, m.frame.to_vec()));
                    }
                }
            }
            WMI_TLV_MGMT_TX_COMPLETION_EVENTID => {
                if let Some((desc_id, _status)) = parse_mgmt_tx_compl(tlvs) {
                    let idx = desc_id as usize;
                    if idx < MGMT_TX_SLOTS {
                        self.mgmt_in_use[idx] = false;
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_htt_t2h(&mut self, payload: &[u8]) {
        let Some(msg) = parse_htt_t2h(payload) else {
            return;
        };
        match msg {
            HttT2hMsg::VersionConf { major, minor } => {
                self.events.htt_ver = Some((major, minor));
            }
            HttT2hMsg::TxCompl { msdu_ids, .. } => {
                for id in msdu_ids {
                    let idx = id as usize;
                    if idx < HTT_TX_SLOTS && self.msdu_in_use[idx] {
                        self.msdu_in_use[idx] = false;
                        self.tx_in_flight = self.tx_in_flight.saturating_sub(1);
                    }
                }
            }
            HttT2hMsg::MgmtTxCompl { desc_id, .. } => {
                let idx = desc_id as usize;
                if idx < HTT_TX_SLOTS && self.msdu_in_use[idx] {
                    self.msdu_in_use[idx] = false;
                    self.tx_in_flight = self.tx_in_flight.saturating_sub(1);
                }
            }
            HttT2hMsg::RxInOrdPaddr { offload, msdus, .. } => {
                let mut replenished = false;
                let mut eth_buf = [0u8; NIC_SLOT_STRIDE];
                for (paddr, msdu_len) in msdus {
                    if let Some(buf_va) = self.htt_rx_va_for_paddr(paddr) {
                        fence(Ordering::Acquire);
                        // SAFETY: `buf_va` maps a valid `HTT_RX_BUF_SIZE`-byte DMA RX buffer.
                        let slice = unsafe {
                            core::slice::from_raw_parts(buf_va as *const u8, HTT_RX_BUF_SIZE)
                        };
                        if let Some(eth_len) =
                            extract_rx_eth_frame_into(slice, msdu_len as usize, offload, &mut eth_buf)
                        {
                            if eth_len >= 14 {
                                let etype = u16::from_be_bytes([eth_buf[12], eth_buf[13]]);
                                if etype == ETH_TYPE_EAPOL {
                                    if self.events.eapol_frames.len() < 32 {
                                        self.events.eapol_frames.push(eth_buf[14..eth_len].to_vec());
                                    }
                                } else if self.rx_data_enabled
                                    && self.ring.push_rx(&eth_buf[..eth_len])
                                {
                                    self.events.rx_pushed_to_ring += 1;
                                }
                            }
                        }
                        // Clear `rx_desc.attention` (`offset 4`) before returning buffer to target.
                        // SAFETY: Offset 4 is 4-byte aligned inside the `HTT_RX_BUF_SIZE`-byte buffer.
                        unsafe { write_volatile((buf_va + 4) as *mut u32, 0) };
                        self.htt_rx_push_paddr(paddr);
                        replenished = true;
                    }
                }
                if replenished {
                    self.htt_rx_commit_alloc_idx();
                }
            }
            _ => {}
        }
    }

    fn htt_rx_va_for_paddr(&self, paddr: u32) -> Option<u64> {
        for c in &self.htt_rx_chunks {
            let end = c.pa.saturating_add(c.bytes as u32);
            if paddr >= c.pa && paddr < end {
                let off = (paddr - c.pa) as u64;
                if off + (HTT_RX_BUF_SIZE as u64) <= c.bytes as u64 {
                    return Some(c.va + off);
                }
            }
        }
        None
    }

    fn htt_rx_push_paddr(&mut self, paddr: u32) {
        let idx = self.htt_rx_alloc_idx;
        let ptr = (self.htt_rx_paddrs.va + (idx * 4) as u64) as *mut u32;
        // SAFETY: `idx < HTT_RX_RING_SIZE` (`1024 * 4 <= 4096` inside `htt_rx_paddrs`).
        unsafe { write_volatile(ptr, paddr.to_le()) };
        self.htt_rx_alloc_idx = (idx + 1) & (HTT_RX_RING_SIZE - 1);
    }

    fn htt_rx_commit_alloc_idx(&self) {
        fence(Ordering::Release);
        let ptr = self.htt_rx_alloc_idx_dma.va as *mut u32;
        // SAFETY: `htt_rx_alloc_idx_dma` maps 1 page RW; offset 0 holds the 32-bit shadow index.
        unsafe { write_volatile(ptr, (self.htt_rx_alloc_idx as u32).to_le()) };
    }

    fn htt_rx_prefill(&mut self) {
        self.htt_rx_alloc_idx = 0;
        let mut posted = 0usize;
        for ci in 0..self.htt_rx_chunks.len() {
            let c_pa = self.htt_rx_chunks[ci].pa;
            let bufs_in_chunk = self.htt_rx_chunks[ci].bytes / HTT_RX_BUF_SIZE;
            for j in 0..bufs_in_chunk {
                if posted >= HTT_RX_RING_FILL_LEVEL {
                    break;
                }
                self.htt_rx_push_paddr(c_pa + (j * HTT_RX_BUF_SIZE) as u32);
                posted += 1;
            }
        }
        self.htt_rx_commit_alloc_idx();
    }

    fn wait_irq_or_timeout(&mut self, timeout_ms: u64) {
        let mut item = [EventWaitItem {
            cap: self.irq_notif,
            kind: 0,
            user_data: 1,
            triggered_badge: 0,
        }];
        let _ = sys::event_wait(&mut item, timeout_ms.saturating_mul(1_000_000));
        self.service_irq();
    }

    fn htc_send_ctrl(&mut self, payload: &[u8]) -> bool {
        let mut frame = Vec::with_capacity(HTC_HDR_LEN + payload.len());
        frame.extend_from_slice(&encode_htc_hdr(0, 0, payload.len() as u16, 0));
        frame.extend_from_slice(payload);
        self.ce_send_copy(0, &frame, 0)
    }

    fn htt_send_ctrl(&mut self, payload: &[u8]) -> bool {
        self.ce_drain_src(4);
        let slot = self.ce4_ctrl_next;
        self.ce4_ctrl_next = (slot + 1) % CE4_CTRL_SLOTS;
        let total = HTC_HDR_LEN + payload.len();
        if total > CE4_CTRL_STRIDE {
            return false;
        }
        let va = self.ce4_ctrl_pool.va + (slot * CE4_CTRL_STRIDE) as u64;
        let pa = self.ce4_ctrl_pool.pa + (slot * CE4_CTRL_STRIDE) as u32;
        let seq = self.htt_seq_no;
        self.htt_seq_no = self.htt_seq_no.wrapping_add(1);
        let hdr = encode_htc_hdr(self.htt_eid, 0, payload.len() as u16, seq);
        // SAFETY: `va` points to `slot < CE4_CTRL_SLOTS` inside `ce4_ctrl_pool` (`total <= 256`).
        unsafe {
            core::ptr::copy_nonoverlapping(hdr.as_ptr(), va as *mut u8, HTC_HDR_LEN);
            core::ptr::copy_nonoverlapping(
                payload.as_ptr(),
                (va as *mut u8).add(HTC_HDR_LEN),
                payload.len(),
            );
        }
        self.ce_send_raw(4, pa, total as u16, self.htt_eid as u16, false)
    }

    fn wmi_send(&mut self, cmd: &[u8]) -> bool {
        let total = HTC_HDR_LEN + cmd.len();
        let credit_sz = (self.htc_credit_size as usize).max(1);
        let needed = total.div_ceil(credit_sz) as u16;
        let deadline = sys::clock_ns().saturating_add(1_500_000_000);
        while self.wmi_credits < needed && sys::clock_ns() < deadline {
            self.wait_irq_or_timeout(15);
        }
        if self.wmi_credits < needed {
            uprintln!(
                "[ath10kd] WMI credit stall (have={} need={})",
                self.wmi_credits,
                needed
            );
            return false;
        }
        self.wmi_credits -= needed;
        let seq = self.wmi_seq_no;
        self.wmi_seq_no = self.wmi_seq_no.wrapping_add(1);
        let mut frame = Vec::with_capacity(total);
        frame.extend_from_slice(&encode_htc_hdr(
            self.wmi_eid,
            HTC_FLAG_NEED_CREDIT_UPDATE,
            cmd.len() as u16,
            seq,
        ));
        frame.extend_from_slice(cmd);
        self.ce_send_copy(3, &frame, self.wmi_eid as u16)
    }

    fn alloc_msdu_id(&mut self) -> Option<usize> {
        for off in 0..HTT_TX_SLOTS {
            let idx = (self.msdu_next + off) & (HTT_TX_SLOTS - 1);
            if !self.msdu_in_use[idx] {
                self.msdu_next = (idx + 1) & (HTT_TX_SLOTS - 1);
                return Some(idx);
            }
        }
        None
    }

    fn ce4_has_tx_capacity(&self) -> bool {
        self.tx_in_flight < HTT_TX_SLOTS - 2
            && self.pipes[4].src.as_ref().map_or(0, CeRing::free_slots) >= 2
    }

    /// Encode an Ethernet frame directly into an HTT TX DMA slot and queue its CE4 descriptors
    /// without kicking MMIO yet (caller kicks once per batch via `ce_kick_src(4)`).
    #[allow(clippy::too_many_arguments)]
    fn htt_tx_eth_deferred(
        &mut self,
        eth: &[u8],
        bssid: [u8; 6],
        seq: u16,
        tid: u8,
        hw_crypto: bool,
    ) -> bool {
        if !self.ce4_has_tx_capacity() {
            return false;
        }
        let Some(msdu_id) = self.alloc_msdu_id() else {
            return false;
        };
        let msdu_va = self.msdu_pool.va + (msdu_id * HTT_TX_SLOT_STRIDE) as u64;
        let msdu_pa = self.msdu_pool.pa + (msdu_id * HTT_TX_SLOT_STRIDE) as u32;
        // SAFETY: `msdu_id < HTT_TX_SLOTS` is idle and owns `HTT_TX_SLOT_STRIDE` bytes in `msdu_pool`.
        let slot_slice = unsafe {
            core::slice::from_raw_parts_mut(msdu_va as *mut u8, HTT_TX_SLOT_STRIDE - 4)
        };
        let Some(frame_len) = eth_to_nwifi_tx_into(eth, bssid, self.mac, seq, hw_crypto, slot_slice)
        else {
            return false;
        };
        let prefetch = (frame_len.min(HTT_TX_PREFETCH_LEN) + 3) & !3;
        if prefetch > frame_len {
            // SAFETY: `frame_len < prefetch <= HTT_TX_SLOT_STRIDE` inside idle `msdu_id` slot.
            unsafe {
                core::ptr::write_bytes(
                    (msdu_va as *mut u8).add(frame_len),
                    0,
                    prefetch - frame_len,
                );
            }
        }
        let txbuf_va = self.txbufs.va + (msdu_id * HTT_TXBUF32_SIZE) as u64;
        let txbuf_pa = self.txbufs.pa + (msdu_id * HTT_TXBUF32_SIZE) as u32;
        let encoded = build_htt_txbuf_32(
            self.htt_eid,
            ATH10K_HW_TXRX_NATIVE_WIFI,
            0,
            tid,
            !hw_crypto,
            msdu_id as u16,
            msdu_pa,
            frame_len as u16,
            txbuf_pa,
            prefetch,
        );
        // SAFETY: `txbuf_va` points to idle `msdu_id` slot (`HTT_TXBUF32_SIZE = 40` bytes).
        unsafe {
            core::ptr::copy_nonoverlapping(encoded.as_ptr(), txbuf_va as *mut u8, HTT_TXBUF32_SIZE);
        }

        self.msdu_in_use[msdu_id] = true;
        self.tx_in_flight += 1;
        let ok1 = self.ce_send_raw_ext(
            4,
            txbuf_pa + HTT_TXBUF32_HTC_OFF as u32,
            HTT_TXBUF32_SEND_LEN as u16,
            0,
            true,
            false,
        );
        let ok2 = ok1 && self.ce_send_raw_ext(4, msdu_pa, prefetch as u16, 0, false, false);
        if !ok2 {
            self.msdu_in_use[msdu_id] = false;
            self.tx_in_flight = self.tx_in_flight.saturating_sub(1);
        }
        ok2
    }

    /// Transmit an 802.11 Native Wi-Fi or Management frame over HTT (`CE4` scatter-gather).
    fn htt_tx_frame(&mut self, txmode: u8, tid: u8, no_encrypt: bool, frame: &[u8]) -> bool {
        self.ce_drain_src(4);
        if frame.len() + 4 > HTT_TX_SLOT_STRIDE || !self.ce4_has_tx_capacity() {
            return false;
        }
        let Some(msdu_id) = self.alloc_msdu_id() else {
            return false;
        };

        let msdu_va = self.msdu_pool.va + (msdu_id * HTT_TX_SLOT_STRIDE) as u64;
        let msdu_pa = self.msdu_pool.pa + (msdu_id * HTT_TX_SLOT_STRIDE) as u32;
        let prefetch = (frame.len().min(HTT_TX_PREFETCH_LEN) + 3) & !3;
        // SAFETY: `msdu_id < HTT_TX_SLOTS` is idle and `frame.len() + 4 <= HTT_TX_SLOT_STRIDE`.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), msdu_va as *mut u8, frame.len());
            if prefetch > frame.len() {
                core::ptr::write_bytes(
                    (msdu_va as *mut u8).add(frame.len()),
                    0,
                    prefetch - frame.len(),
                );
            }
        }

        let txbuf_va = self.txbufs.va + (msdu_id * HTT_TXBUF32_SIZE) as u64;
        let txbuf_pa = self.txbufs.pa + (msdu_id * HTT_TXBUF32_SIZE) as u32;
        let encoded = build_htt_txbuf_32(
            self.htt_eid,
            txmode,
            0,
            tid,
            no_encrypt,
            msdu_id as u16,
            msdu_pa,
            frame.len() as u16,
            txbuf_pa,
            prefetch,
        );
        // SAFETY: `txbuf_va` points to idle `msdu_id` slot (`HTT_TXBUF32_SIZE = 40` bytes).
        unsafe {
            core::ptr::copy_nonoverlapping(encoded.as_ptr(), txbuf_va as *mut u8, HTT_TXBUF32_SIZE);
        }

        self.msdu_in_use[msdu_id] = true;
        self.tx_in_flight += 1;
        // Two-descriptor CE4 scatter-gather transfer matching `ath10k_htt_tx_32`.
        let ok1 = self.ce_send_raw(
            4,
            txbuf_pa + HTT_TXBUF32_HTC_OFF as u32,
            HTT_TXBUF32_SEND_LEN as u16,
            0,
            true,
        );
        let ok2 = ok1 && self.ce_send_raw(4, msdu_pa, prefetch as u16, 0, false);
        if !ok2 {
            self.msdu_in_use[msdu_id] = false;
            self.tx_in_flight = self.tx_in_flight.saturating_sub(1);
        }
        ok2
    }

    fn send_mgmt_frame(&mut self, chan_freq_mhz: u32, frame: &[u8]) -> bool {
        if self.mgmt_tx_wmi {
            let Some(slot) = self.mgmt_in_use.iter().position(|&b| !b) else {
                return false;
            };
            if frame.len() > MGMT_TX_STRIDE {
                return false;
            }
            let va = self.mgmt_pool.va + (slot * MGMT_TX_STRIDE) as u64;
            let pa = self.mgmt_pool.pa + (slot * MGMT_TX_STRIDE) as u32;
            // SAFETY: `slot < MGMT_TX_SLOTS` is idle and `frame.len() <= MGMT_TX_STRIDE`.
            unsafe {
                core::ptr::copy_nonoverlapping(frame.as_ptr(), va as *mut u8, frame.len());
            }
            fence(Ordering::Release);
            self.mgmt_in_use[slot] = true;
            let cmd = build_mgmt_tx_send_cmd(0, slot as u32, chan_freq_mhz, pa as u64, frame);
            if !self.wmi_send(&cmd) {
                self.mgmt_in_use[slot] = false;
                return false;
            }
            true
        } else {
            self.htt_tx_frame(ATH10K_HW_TXRX_MGMT, HTT_TX_EXT_TID_MGMT, true, frame)
        }
    }

    // --- High-level HTC + WMI-TLV + HTT startup ---

    fn bring_up_protocols(&mut self) -> bool {
        // 1. Wait for `HTC_MSG_READY_ID` on CE1.
        let dl = sys::clock_ns().saturating_add(3_000_000_000);
        while self.events.htc_ready.is_none() && sys::clock_ns() < dl {
            self.wait_irq_or_timeout(20);
        }
        let Some(rdy) = self.events.htc_ready.take() else {
            uprintln!("[ath10kd] timed out waiting for HTC_READY");
            return false;
        };
        let total_credits = rdy.credit_count;
        self.htc_credit_size = rdy.credit_size.max(64);
        uprintln!(
            "[ath10kd] HTC ready (credits={}, credit_sz={}, max_ep={})",
            rdy.credit_count,
            rdy.credit_size,
            rdy.max_endpoints
        );

        // 2. Connect HTT_DATA_MSG (creditless) and WMI_CONTROL (credit flow enabled).
        self.events.htc_conn_resp = None;
        if !self.htc_send_ctrl(&build_htc_connect_service(HTC_SVC_ID_HTT_DATA_MSG, 0, true)) {
            return false;
        }
        let dl = sys::clock_ns().saturating_add(2_000_000_000);
        while self.events.htc_conn_resp.is_none() && sys::clock_ns() < dl {
            self.wait_irq_or_timeout(20);
        }
        let Some(resp) = self.events.htc_conn_resp.take() else {
            uprintln!("[ath10kd] HTT_DATA_MSG connect timeout");
            return false;
        };
        if resp.service_id != HTC_SVC_ID_HTT_DATA_MSG || resp.status != 0 {
            uprintln!("[ath10kd] HTT_DATA_MSG connect failed (status={})", resp.status);
            return false;
        }
        self.htt_eid = resp.eid;

        self.events.htc_conn_resp = None;
        if !self.htc_send_ctrl(&build_htc_connect_service(
            HTC_SVC_ID_WMI_CONTROL,
            total_credits.min(255) as u8,
            false,
        )) {
            return false;
        }
        let dl = sys::clock_ns().saturating_add(2_000_000_000);
        while self.events.htc_conn_resp.is_none() && sys::clock_ns() < dl {
            self.wait_irq_or_timeout(20);
        }
        let Some(resp) = self.events.htc_conn_resp.take() else {
            uprintln!("[ath10kd] WMI_CONTROL connect timeout");
            return false;
        };
        if resp.service_id != HTC_SVC_ID_WMI_CONTROL || resp.status != 0 {
            uprintln!("[ath10kd] WMI_CONTROL connect failed (status={})", resp.status);
            return false;
        }
        self.wmi_eid = resp.eid;
        self.wmi_credits = total_credits;

        // 3. Complete HTC setup and wait for `WMI_TLV_SERVICE_READY_EVENTID`.
        if !self.htc_send_ctrl(&build_htc_setup_complete_ex()) {
            return false;
        }
        let dl = sys::clock_ns().saturating_add(3_000_000_000);
        while self.events.service_ready.is_none() && sys::clock_ns() < dl {
            self.wait_irq_or_timeout(20);
        }
        let Some(sr) = self.events.service_ready.take() else {
            uprintln!("[ath10kd] WMI SERVICE_READY timeout");
            return false;
        };
        self.rx_full_reorder = sr.rx_full_reorder;
        self.mgmt_tx_wmi = sr.mgmt_tx_wmi;
        self.num_rf_chains = sr.num_rf_chains.clamp(1, 2);
        // Keep clean 80 MHz VHT capability bits (clearing 160/80+80 width bits `[3:2]`).
        self.vht_cap_info = (sr.vht_cap_info & !0x0000_000C) | QCA6174_VHT_CAP_INFO_80MHZ;
        uprintln!(
            "[ath10kd] WMI SERVICE_READY (rf_chains={}, vht_cap={:#010x}, reorder={}, mgmt_wmi={}, mem_reqs={})",
            self.num_rf_chains,
            self.vht_cap_info,
            self.rx_full_reorder,
            self.mgmt_tx_wmi,
            sr.mem_reqs.len()
        );

        // 4. Allocate requested firmware host memory chunks and send `WMI_TLV_INIT_CMDID`.
        let mut chunks = Vec::new();
        for req in &sr.mem_reqs {
            let total = (req.num_units as usize).saturating_mul(req.unit_size as usize);
            if total == 0 {
                continue;
            }
            let pages = total.div_ceil(4096);
            let reg = DmaRegion::alloc_zeroed(pages);
            chunks.push(HostMemChunk {
                req_id: req.req_id,
                paddr: reg.pa as u64,
                len: total as u32,
            });
            self._fw_mem_chunks.push(reg);
        }
        let init_cmd = build_init_cmd(
            &chunks,
            self.rx_full_reorder,
            ATH10K_HW_TXRX_NATIVE_WIFI as u32,
        );
        if !self.wmi_send(&init_cmd) {
            return false;
        }

        // 5. Wait for `WMI_TLV_READY_EVENTID` carrying the factory MAC address.
        let dl = sys::clock_ns().saturating_add(3_000_000_000);
        while self.events.wmi_ready.is_none() && sys::clock_ns() < dl {
            self.wait_irq_or_timeout(20);
        }
        let Some((mac, status)) = self.events.wmi_ready.take() else {
            uprintln!("[ath10kd] WMI READY timeout");
            return false;
        };
        if status != 0 {
            uprintln!("[ath10kd] WMI READY returned status {status}");
            return false;
        }
        self.mac = mac;
        uprintln!(
            "[ath10kd] WMI READY MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5]
        );

        // 6. Configure PDEV base MAC, RF chain masks, dynamic BW, and disable idle PS.
        let chain_mask = if self.num_rf_chains >= 2 { 3u32 } else { 1u32 };
        let _ = self.wmi_send(&build_pdev_set_base_macaddr_cmd(mac));
        let _ = self.wmi_send(&build_pdev_set_param_cmd(
            WMI_TLV_PDEV_PARAM_TX_CHAIN_MASK,
            chain_mask,
        ));
        let _ = self.wmi_send(&build_pdev_set_param_cmd(
            WMI_TLV_PDEV_PARAM_RX_CHAIN_MASK,
            chain_mask,
        ));
        let _ = self.wmi_send(&build_pdev_set_param_cmd(WMI_TLV_PDEV_PARAM_DYNAMIC_BW, 1));
        let _ = self.wmi_send(&build_pdev_set_param_cmd(
            WMI_TLV_PDEV_PARAM_IDLE_PS_CONFIG,
            0,
        ));

        // 7. Reset hardware RX filter (`ath10k_core_reset_rx_filter`) + WMI echo barrier.
        let _ = self.wmi_send(&build_vdev_create_cmd(
            0,
            WMI_VDEV_TYPE_STA,
            WMI_TLV_VDEV_SUBTYPE_NONE,
            mac,
        ));
        let _ = self.wmi_send(&build_vdev_delete_cmd(0));
        self.events.echo_received = false;
        let _ = self.wmi_send(&build_echo_cmd(0x1234_5678));
        let dl = sys::clock_ns().saturating_add(1_500_000_000);
        while !self.events.echo_received && sys::clock_ns() < dl {
            self.wait_irq_or_timeout(20);
        }

        // 8. Prefill HTT RX ring and complete HTT version + ring + aggregation setup.
        self.htt_rx_prefill();
        self.events.htt_ver = None;
        if !self.htt_send_ctrl(&build_htt_ver_req()) {
            return false;
        }
        let dl = sys::clock_ns().saturating_add(2_000_000_000);
        while self.events.htt_ver.is_none() && sys::clock_ns() < dl {
            self.wait_irq_or_timeout(20);
        }
        let Some((maj, min)) = self.events.htt_ver.take() else {
            uprintln!("[ath10kd] HTT version handshake timeout");
            return false;
        };
        let rx_cfg = build_htt_rx_ring_cfg_32(
            self.htt_rx_alloc_idx_dma.pa,
            self.htt_rx_paddrs.pa,
            HTT_RX_RING_SIZE as u16,
            HTT_RX_BUF_SIZE as u16,
            HTT_RX_RING_FILL_LEVEL as u16,
        );
        if !self.htt_send_ctrl(&rx_cfg) || !self.htt_send_ctrl(&build_htt_aggr_cfg(64, 3)) {
            return false;
        }
        uprintln!(
            "[ath10kd] HTT {maj}.{min} online (rx_ring={HTT_RX_RING_SIZE}, fill={HTT_RX_RING_FILL_LEVEL})"
        );
        true
    }
}

/// STA connection state machine executed over the event-driven loop.
enum StaPhase {
    Scanning {
        next_scan_ns: u64,
        scan_active: bool,
        attempts: u32,
    },
    AuthWait {
        bss: ScannedBss,
        plan: ChannelPlan,
        next_tx_ns: u64,
        tries: u8,
    },
    AssocWait {
        bss: ScannedBss,
        plan: ChannelPlan,
        next_tx_ns: u64,
        tries: u8,
    },
    HandshakeWait {
        bss: ScannedBss,
        hs: Wpa2Handshake,
        deadline_ns: u64,
    },
    Connected {
        bss: ScannedBss,
        hs: Option<Wpa2Handshake>,
        hw_crypto: bool,
    },
}

struct StaDriver {
    cfg: WifiConfig,
    ring: NicShmRing,
    phase: StaPhase,
    seq: u16,
    rx_pkts: u64,
    tx_pkts: u64,
    vdev_created: bool,
}

impl StaDriver {
    fn next_seq(&mut self) -> u16 {
        let s = self.seq;
        self.seq = (self.seq + 1) & 0x0FFF;
        s
    }

    fn ensure_sta_vdev(&mut self, hw: &mut Ath10kHw) {
        if self.vdev_created {
            return;
        }
        let _ = hw.wmi_send(&build_vdev_create_cmd(
            0,
            WMI_VDEV_TYPE_STA,
            WMI_TLV_VDEV_SUBTYPE_NONE,
            hw.mac,
        ));
        let _ = hw.wmi_send(&build_vdev_set_param_cmd(
            0,
            WMI_TLV_VDEV_PARAM_TX_ENCAP_TYPE,
            ATH10K_HW_TXRX_NATIVE_WIFI as u32,
        ));
        let _ = hw.wmi_send(&build_sta_ps_mode_cmd(0, 0));
        let _ = hw.wmi_send(&build_vdev_set_param_cmd(
            0,
            WMI_TLV_VDEV_PARAM_NSS,
            hw.num_rf_chains,
        ));
        let _ = hw.wmi_send(&build_vdev_set_param_cmd(
            0,
            WMI_TLV_VDEV_PARAM_FEATURE_WMM,
            1,
        ));
        let _ = hw.wmi_send(&build_scan_chan_list_cmd(&SCAN_FREQS_MHZ));
        self.vdev_created = true;
    }

    fn start_scan(&mut self, hw: &mut Ath10kHw, scan_id: u32) {
        self.ensure_sta_vdev(hw);
        hw.events.scan_completed = false;
        let cmd = build_start_scan_cmd(0, scan_id, &SCAN_FREQS_MHZ, self.cfg.ssid.as_str());
        let _ = hw.wmi_send(&cmd);
    }

    fn begin_auth(&mut self, hw: &mut Ath10kHw, bss: ScannedBss) {
        let freq_mhz = channel_to_freq_mhz(bss.channel);
        let plan = plan_bss_channel(
            freq_mhz,
            bss.has_ht,
            bss.ht_sec_chan_offset,
            bss.has_vht,
            bss.vht_chan_width,
            bss.vht_center_seg0,
        );
        uprintln!(
            "[ath10kd] Found SSID='{}' BSSID={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} ch={} ({} MHz, {} MHz center1={}, ht={}, vht={}, wpa2={})",
            bss.ssid,
            bss.bssid[0],
            bss.bssid[1],
            bss.bssid[2],
            bss.bssid[3],
            bss.bssid[4],
            bss.bssid[5],
            bss.channel,
            plan.freq_mhz,
            plan.bw_mhz,
            plan.center_freq1_mhz,
            plan.has_ht,
            plan.has_vht,
            bss.has_rsn_wpa2
        );

        hw.events.vdev_start_resp = None;
        let _ = hw.wmi_send(&build_vdev_start_cmd_plan(
            0,
            plan,
            bss.beacon_interval as u32,
            1,
            &bss.ssid,
        ));
        let dl = sys::clock_ns().saturating_add(1_500_000_000);
        while hw.events.vdev_start_resp.is_none() && sys::clock_ns() < dl {
            hw.wait_irq_or_timeout(15);
        }
        let _ = hw.wmi_send(&build_vdev_set_param_cmd(
            0,
            WMI_TLV_VDEV_PARAM_CHWIDTH,
            plan.chwidth_param,
        ));
        let _ = hw.wmi_send(&build_peer_create_cmd(0, bss.bssid, WMI_TLV_PEER_TYPE_BSS));

        let seq = self.next_seq();
        let auth = build_auth_req(hw.mac, bss.bssid, seq);
        let _ = hw.send_mgmt_frame(plan.freq_mhz, &auth);
        self.phase = StaPhase::AuthWait {
            bss,
            plan,
            next_tx_ns: sys::clock_ns().saturating_add(300_000_000),
            tries: 1,
        };
    }

    fn enter_assoc_complete(
        &mut self,
        hw: &mut Ath10kHw,
        bss: ScannedBss,
        plan: ChannelPlan,
        aid: u16,
    ) {
        let is_wpa2 = bss.has_rsn_wpa2 && !self.cfg.psk.is_empty();
        let caps: u16 = if is_wpa2 { 0x0431 } else { 0x0421 };
        let _ = hw.wmi_send(&build_peer_assoc_cmd_plan(
            0,
            bss.bssid,
            aid,
            caps,
            plan,
            is_wpa2,
            hw.num_rf_chains,
            bss.vht_caps,
            bss.vht_rx_mcs_map,
            bss.vht_tx_mcs_map,
        ));
        let _ = hw.wmi_send(&build_peer_set_param_cmd(
            0,
            bss.bssid,
            WMI_TLV_PEER_CHAN_WIDTH,
            plan.chwidth_param,
        ));
        let _ = hw.wmi_send(&build_vdev_up_cmd(0, aid as u32, bss.bssid));
        let _ = hw.wmi_send(&build_peer_set_param_cmd(
            0,
            bss.bssid,
            WMI_TLV_PEER_DUMMY_VAR,
            1,
        ));
        if is_wpa2 {
            uprintln!(
                "[ath10kd] Associated (AID={aid}, bw={} MHz, vht={}); awaiting WPA2-PSK 4-way handshake",
                plan.bw_mhz,
                plan.has_vht
            );
            let hs = Wpa2Handshake::new(
                &self.cfg.psk,
                &self.cfg.ssid,
                bss.bssid,
                hw.mac,
                sys::clock_ns(),
            );
            self.phase = StaPhase::HandshakeWait {
                bss,
                hs,
                deadline_ns: sys::clock_ns().saturating_add(10_000_000_000),
            };
        } else {
            let _ = hw.wmi_send(&build_peer_set_param_cmd(
                0,
                bss.bssid,
                WMI_TLV_PEER_AUTHORIZE,
                1,
            ));
            hw.rx_data_enabled = true;
            self.ring.set_link_up(true);
            let _ = sys::notify_signal(SLOT_NIC0_RX_NOTIF, 1);
            uprintln!("[ath10kd] Open link UP (AID={aid}, bw={} MHz)", plan.bw_mhz);
            self.phase = StaPhase::Connected {
                bss,
                hs: None,
                hw_crypto: false,
            };
        }
    }

    fn install_wpa2_keys(&self, hw: &mut Ath10kHw, bss: &ScannedBss, hs: &Wpa2Handshake) {
        let before = hw.events.install_key_done;
        let _ = hw.wmi_send(&build_vdev_install_key_cmd(0, bss.bssid, 0, false, &hs.tk));
        let dl = sys::clock_ns().saturating_add(1_000_000_000);
        while hw.events.install_key_done == before && sys::clock_ns() < dl {
            hw.wait_irq_or_timeout(10);
        }
        let before2 = hw.events.install_key_done;
        let _ = hw.wmi_send(&build_vdev_install_key_cmd(
            0,
            bss.bssid,
            hs.gtk_key_id as u32,
            true,
            &hs.gtk,
        ));
        let dl2 = sys::clock_ns().saturating_add(1_000_000_000);
        while hw.events.install_key_done == before2 && sys::clock_ns() < dl2 {
            hw.wait_irq_or_timeout(10);
        }
        let _ = hw.wmi_send(&build_peer_set_param_cmd(
            0,
            bss.bssid,
            WMI_TLV_PEER_AUTHORIZE,
            1,
        ));
    }

    fn send_eapol(&mut self, hw: &mut Ath10kHw, bssid: [u8; 6], eapol_body: &[u8]) {
        let mut eth = Vec::with_capacity(14 + eapol_body.len());
        eth.extend_from_slice(&bssid);
        eth.extend_from_slice(&hw.mac);
        eth.extend_from_slice(&ETH_TYPE_EAPOL.to_be_bytes());
        eth.extend_from_slice(eapol_body);
        let seq = self.next_seq();
        if let Some(nwifi) = eth_to_nwifi_tx(&eth, bssid, hw.mac, seq, false) {
            let _ = hw.htt_tx_frame(
                ATH10K_HW_TXRX_NATIVE_WIFI,
                HTT_TX_EXT_TID_NON_QOS,
                true,
                &nwifi,
            );
        }
    }

    fn handle_eapol_rx(&mut self, hw: &mut Ath10kHw, eapol_payload: &[u8]) {
        let action: Option<([u8; 6], Vec<u8>, bool)> = match &mut self.phase {
            StaPhase::HandshakeWait { bss, hs, .. } => hs
                .handle_eapol(eapol_payload)
                .map(|resp| (bss.bssid, resp, hs.state == Wpa2State::Established)),
            StaPhase::Connected {
                bss,
                hs: Some(hs),
                ..
            } => hs
                .handle_eapol(eapol_payload)
                .map(|resp| (bss.bssid, resp, false)),
            _ => None,
        };
        let Some((bssid, resp, newly_established)) = action else {
            return;
        };
        self.send_eapol(hw, bssid, &resp);
        if newly_established {
            // Wait briefly so unencrypted EAPOL M4 transmits before installing PTK.
            let wait_dl = sys::clock_ns().saturating_add(80_000_000);
            while hw.tx_in_flight > 0 && sys::clock_ns() < wait_dl {
                hw.wait_irq_or_timeout(5);
            }
            let prev = core::mem::replace(
                &mut self.phase,
                StaPhase::Scanning {
                    next_scan_ns: 0,
                    scan_active: false,
                    attempts: 0,
                },
            );
            if let StaPhase::HandshakeWait { bss, hs, .. } = prev {
                self.install_wpa2_keys(hw, &bss, &hs);
                self.phase = StaPhase::Connected {
                    bss,
                    hs: Some(hs),
                    hw_crypto: true,
                };
                hw.rx_data_enabled = true;
                self.ring.set_link_up(true);
                let _ = sys::notify_signal(SLOT_NIC0_RX_NOTIF, 1);
                uprintln!(
                    "[ath10kd] WPA2-PSK 4-way handshake established (hw AES-CCMP active, link UP)"
                );
            }
        }
    }

    fn process_events(&mut self, hw: &mut Ath10kHw, now: u64) {
        let mgmt_list = core::mem::take(&mut hw.events.mgmt_frames);
        for (ch_hint, frame) in mgmt_list {
            let mut next_auth_bss: Option<ScannedBss> = None;
            let mut next_assoc: Option<(ScannedBss, ChannelPlan)> = None;
            let mut assoc_done: Option<(ScannedBss, ChannelPlan, u16)> = None;

            match &self.phase {
                StaPhase::Scanning { .. } => {
                    if let Some(bss) = parse_beacon_or_probe_resp(&frame, ch_hint) {
                        if bss.ssid == self.cfg.ssid && channel_to_freq_mhz(bss.channel) != 0 {
                            next_auth_bss = Some(bss);
                        }
                    }
                }
                StaPhase::AuthWait { bss, plan, .. } => {
                    if let Some(status) = parse_auth_resp(&frame, hw.mac, bss.bssid) {
                        if status == 0 {
                            next_assoc = Some((bss.clone(), *plan));
                        } else {
                            uprintln!("[ath10kd] Auth rejected (status={status})");
                        }
                    }
                }
                StaPhase::AssocWait { bss, plan, .. } => {
                    if let Some((status, aid)) = parse_assoc_resp(&frame, hw.mac, bss.bssid) {
                        if status == 0 {
                            assoc_done = Some((bss.clone(), *plan, aid));
                        } else {
                            uprintln!("[ath10kd] Assoc rejected (status={status})");
                        }
                    }
                }
                _ => {}
            }

            if let Some(bss) = next_auth_bss {
                self.begin_auth(hw, bss);
                break;
            } else if let Some((bss_c, plan)) = next_assoc {
                let seq = self.next_seq();
                let req = build_assoc_req_vht(
                    hw.mac,
                    bss_c.bssid,
                    &bss_c.ssid,
                    seq,
                    bss_c.channel > 14,
                    bss_c.has_rsn_wpa2 && !self.cfg.psk.is_empty(),
                    plan.has_ht,
                    plan.bw_mhz >= 40,
                    plan.has_vht,
                    hw.num_rf_chains >= 2,
                    hw.vht_cap_info,
                );
                let _ = hw.send_mgmt_frame(plan.freq_mhz, &req);
                self.phase = StaPhase::AssocWait {
                    bss: bss_c,
                    plan,
                    next_tx_ns: now.saturating_add(300_000_000),
                    tries: 1,
                };
            } else if let Some((bss_c, plan, aid)) = assoc_done {
                self.enter_assoc_complete(hw, bss_c, plan, aid);
            }
        }

        let eapol_list = core::mem::take(&mut hw.events.eapol_frames);
        for body in eapol_list {
            self.handle_eapol_rx(hw, &body);
        }

        let pushed = hw.events.rx_pushed_to_ring;
        if pushed > 0 {
            hw.events.rx_pushed_to_ring = 0;
            self.rx_pkts += pushed as u64;
            let _ = sys::notify_signal(SLOT_NIC0_RX_NOTIF, 1);
        }
    }

    fn drain_tx_ring(&mut self, hw: &mut Ath10kHw) {
        let (bssid, has_ht, hw_crypto) = match &self.phase {
            StaPhase::Connected { bss, hw_crypto, .. } => (bss.bssid, bss.has_ht, *hw_crypto),
            _ => return,
        };
        hw.ce_drain_src(4);
        let tid = if has_ht { 0 } else { HTT_TX_EXT_TID_NON_QOS };
        let mut batch = 0usize;
        let mut drained = 0usize;
        while hw.ce4_has_tx_capacity() {
            let seq = self.seq;
            let Some(sent) = self.ring.pop_tx_with(|eth| {
                hw.htt_tx_eth_deferred(eth, bssid, seq, tid, hw_crypto)
            }) else {
                break;
            };
            if sent {
                self.seq = (seq + 1) & 0x0FFF;
                self.tx_pkts += 1;
                batch += 1;
                drained += 1;
                if batch >= 32 {
                    hw.ce_kick_src(4);
                    batch = 0;
                    hw.ce_drain_src(4);
                }
            }
        }
        if batch > 0 {
            hw.ce_kick_src(4);
        }
        if drained > 0 && self.ring.take_tx_blocked() {
            let _ = sys::notify_signal(SLOT_NIC0_RX_NOTIF, 1);
        }
    }

    fn step_timers(&mut self, hw: &mut Ath10kHw, now: u64) -> u64 {
        let mut start_scan_id: Option<u32> = None;
        let mut retry_auth: Option<([u8; 6], u32)> = None;
        let mut retry_assoc: Option<(ScannedBss, ChannelPlan)> = None;
        let mut reset_to_scan = false;

        let timeout = match &mut self.phase {
            StaPhase::Scanning {
                next_scan_ns,
                scan_active,
                attempts,
            } => {
                if *scan_active && hw.events.scan_completed {
                    *scan_active = false;
                    *next_scan_ns = now.saturating_add(1_500_000_000);
                }
                if !*scan_active && now >= *next_scan_ns {
                    *attempts = attempts.saturating_add(1);
                    start_scan_id = Some(*attempts);
                    *scan_active = true;
                    *next_scan_ns = now.saturating_add(6_000_000_000);
                } else if *scan_active && now >= *next_scan_ns {
                    *scan_active = false;
                    *next_scan_ns = now.saturating_add(500_000_000);
                }
                50_000_000
            }
            StaPhase::AuthWait {
                bss,
                plan,
                next_tx_ns,
                tries,
            } => {
                if now >= *next_tx_ns {
                    if *tries >= 5 {
                        uprintln!("[ath10kd] Auth timed out; restarting scan");
                        reset_to_scan = true;
                    } else {
                        *tries += 1;
                        *next_tx_ns = now.saturating_add(300_000_000);
                        retry_auth = Some((bss.bssid, plan.freq_mhz));
                    }
                }
                50_000_000
            }
            StaPhase::AssocWait {
                bss,
                plan,
                next_tx_ns,
                tries,
            } => {
                if now >= *next_tx_ns {
                    if *tries >= 5 {
                        uprintln!("[ath10kd] Assoc timed out; restarting scan");
                        reset_to_scan = true;
                    } else {
                        *tries += 1;
                        *next_tx_ns = now.saturating_add(300_000_000);
                        retry_assoc = Some((bss.clone(), *plan));
                    }
                }
                50_000_000
            }
            StaPhase::HandshakeWait { deadline_ns, .. } => {
                if now >= *deadline_ns {
                    uprintln!("[ath10kd] WPA2 handshake timed out; restarting scan");
                    reset_to_scan = true;
                }
                100_000_000
            }
            StaPhase::Connected { .. } => 1_000_000_000,
        };

        if let Some(id) = start_scan_id {
            uprintln!("[ath10kd] Scanning for '{}' (attempt {id})", self.cfg.ssid);
            self.start_scan(hw, id);
        } else if let Some((bssid, f)) = retry_auth {
            let seq = self.next_seq();
            let auth = build_auth_req(hw.mac, bssid, seq);
            let _ = hw.send_mgmt_frame(f, &auth);
        } else if let Some((bss_c, plan)) = retry_assoc {
            let seq = self.next_seq();
            let req = build_assoc_req_vht(
                hw.mac,
                bss_c.bssid,
                &bss_c.ssid,
                seq,
                bss_c.channel > 14,
                bss_c.has_rsn_wpa2 && !self.cfg.psk.is_empty(),
                plan.has_ht,
                plan.bw_mhz >= 40,
                plan.has_vht,
                hw.num_rf_chains >= 2,
                hw.vht_cap_info,
            );
            let _ = hw.send_mgmt_frame(plan.freq_mhz, &req);
        } else if reset_to_scan {
            hw.rx_data_enabled = false;
            self.phase = StaPhase::Scanning {
                next_scan_ns: now,
                scan_active: false,
                attempts: 0,
            };
        }

        timeout
    }
}

fn load_board_data() -> Option<Vec<u8>> {
    const BOARD_NAME: &str =
        "bus=pci,vendor=168c,device=003e,subsystem-vendor=1a56,subsystem-device=143a";
    if let Some(bd2) = vfs_read_all(
        "/lib/firmware/ath10k/QCA6174/hw3.0/board-2.bin",
        MAX_FW_BYTES,
    ) {
        if let Some(found) = find_board_in_board2(&bd2, BOARD_NAME) {
            return Some(found.to_vec());
        }
        if let Some(found) = find_board_in_board2(
            &bd2,
            "bus=pci,vendor=168c,device=003e,subsystem-vendor=168c,subsystem-device=334e",
        ) {
            return Some(found.to_vec());
        }
    }
    vfs_read_all("/lib/firmware/ath10k/QCA6174/hw3.0/board.bin", 65536)
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg: u64) -> ! {
    let cfg = read_boot_config(arg);
    let shm_va = heap::reserve_va_range((NIC_RING_PAGES * 4096) as u64);
    sys::vm_map(
        CAP_SELF_ASPACE,
        SLOT_NIC0_SHM,
        shm_va,
        VmPerms::READ | VmPerms::WRITE,
        NIC_RING_PAGES as u64,
    )
    .expect("ath10kd map nic shm");
    // SAFETY: `shm_va` maps the shared `NicShmRing` allocated by `init`.
    let ring = unsafe { NicShmRing::from_mapped(shm_va) };

    let bar_pages = (BAR0_LEN as u64).div_ceil(4096);
    let bar0_va = heap::reserve_va_range(bar_pages * 4096);
    sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG, bar0_va, bar_pages)
        .expect("ath10kd map QCA6174 BAR0");

    let irq_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("ath10kd irq notif");
    let timer_notif =
        sys::cap_create(CapKind::Notification, 0, 0, 0).expect("ath10kd timer notif");
    sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1, cfg.target_cpu).expect("ath10kd irq_bind");

    uprintln!(
        "[ath10kd] QCA6174 Wi-Fi driver online on CPU {} (BAR0={:#x}, irq={}, msi={})",
        cfg.target_cpu,
        cfg.bar_phys,
        cfg.irq_num,
        cfg.use_msix
    );

    let Some(fw_raw) = vfs_read_all(
        "/lib/firmware/ath10k/QCA6174/hw3.0/firmware-6.bin",
        MAX_FW_BYTES,
    ) else {
        uprintln!("[ath10kd] /lib/firmware/ath10k/QCA6174/hw3.0/firmware-6.bin not found; idle");
        signal_daemon_ready();
        idle_forever(timer_notif);
    };
    let Some(fw) = parse_firmware_blob(&fw_raw) else {
        uprintln!("[ath10kd] invalid firmware-6.bin container; idle");
        signal_daemon_ready();
        idle_forever(timer_notif);
    };
    let Some(board_data) = load_board_data() else {
        uprintln!("[ath10kd] board-2.bin / board.bin not found; idle");
        signal_daemon_ready();
        idle_forever(timer_notif);
    };

    let mut hw = Ath10kHw::new(bar0_va, irq_notif, timer_notif, ring);
    if !hw.force_wake() {
        uprintln!("[ath10kd] initial PCIe force_wake timed out; idle");
        signal_daemon_ready();
        idle_forever(timer_notif);
    }
    if !hw.chip_reset() {
        uprintln!("[ath10kd] chip reset failed; idle");
        signal_daemon_ready();
        idle_forever(timer_notif);
    }
    let chip_id = hw.soc_r32(hw_reg::SOC_CHIP_ID_ADDRESS);
    uprintln!(
        "[ath10kd] chip_id={chip_id:#010x} banks={} fw_blob={} B board={} B",
        hw_reg::qca6174_num_banks(chip_id),
        fw_raw.len(),
        board_data.len()
    );

    hw.init_pipes();
    if !hw.init_config(chip_id) {
        uprintln!("[ath10kd] init_config failed; idle");
        signal_daemon_ready();
        idle_forever(timer_notif);
    }
    if !hw.bmi_boot_firmware(&fw, &board_data) {
        uprintln!("[ath10kd] BMI firmware boot failed; idle");
        signal_daemon_ready();
        idle_forever(timer_notif);
    }
    drop(fw_raw);
    drop(board_data);

    hw.hif_start();
    if !hw.bring_up_protocols() {
        uprintln!("[ath10kd] HTC/WMI/HTT bringup failed; idle");
        signal_daemon_ready();
        idle_forever(timer_notif);
    }

    // Publish factory MAC and notify `init` so `netd` starts immediately.
    ring.publish_mac(hw.mac);
    signal_daemon_ready();

    let Some(conf_bytes) = vfs_read_all("/etc/wifi.conf", 4096) else {
        uprintln!("[ath10kd] /etc/wifi.conf not present; radio initialized and idle");
        idle_forever(timer_notif);
    };
    let conf_text = core::str::from_utf8(&conf_bytes).unwrap_or("");
    let Some(wifi_cfg) = parse_wifi_conf(conf_text) else {
        uprintln!("[ath10kd] /etc/wifi.conf has no ssid; idle");
        idle_forever(timer_notif);
    };

    let mut sta = StaDriver {
        cfg: wifi_cfg,
        ring,
        phase: StaPhase::Scanning {
            next_scan_ns: sys::clock_ns(),
            scan_active: false,
            attempts: 0,
        },
        seq: 1,
        rx_pkts: 0,
        tx_pkts: 0,
        vdev_created: false,
    };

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

    loop {
        let now = sys::clock_ns();
        let timeout_ns = sta.step_timers(&mut hw, now);
        hw.service_irq();
        sta.process_events(&mut hw, now);
        sta.drain_tx_ring(&mut hw);

        let _ = sys::event_wait(&mut wait_items, timeout_ns);
    }
}

fn idle_forever(timer_notif: CapId) -> ! {
    let mut item = [EventWaitItem {
        cap: timer_notif,
        kind: 0,
        user_data: 0,
        triggered_badge: 0,
    }];
    loop {
        let _ = sys::event_wait(&mut item, 60_000_000_000);
    }
}
