//! Qualcomm Atheros QCA6174 hw3.2 (`168c:003e`) hardware register map, Copy Engine
//! descriptor encoding, and PCIe target configuration tables.
//!
//! Covers the PCIe low-latency (`LL`) interface used by QCA6174 hw3.0/3.2 (including
//! Killer 1435 `1a56:143a`) with `firmware-6.bin` (WMI-TLV + HTT-TLV).

pub mod fw;
pub mod htc;
pub mod htt;
pub mod station;
pub mod wmi_tlv;

// --- QCA6174 BAR0 register base addresses (`qca6174_regs`) ---

pub const RTC_SOC_BASE_ADDRESS: u32 = 0x0000_0800;
pub const RTC_WMAC_BASE_ADDRESS: u32 = 0x0000_1000;
pub const WLAN_MAC_BASE_ADDRESS: u32 = 0x0001_0000;
pub const CE_WRAPPER_BASE_ADDRESS: u32 = 0x0003_4000;
pub const CE0_BASE_ADDRESS: u32 = 0x0003_4400;
pub const CE_STRIDE: u32 = 0x0000_0400;
pub const SOC_CORE_BASE_ADDRESS: u32 = 0x0003_A000;
pub const PCIE_LOCAL_BASE_ADDRESS: u32 = 0x0008_0000;

/// Compute BAR0 offset for Copy Engine `ce_id` (`0..8`).
#[inline]
pub const fn ce_base_address(ce_id: usize) -> u32 {
    CE0_BASE_ADDRESS + (ce_id as u32) * CE_STRIDE
}

// --- PCIe local registers (relative to `PCIE_LOCAL_BASE_ADDRESS`) ---

pub const RTC_STATE_ADDRESS: u32 = 0x0000;
pub const RTC_STATE_V_MASK: u32 = 0x0000_0007;
pub const RTC_STATE_V_ON: u32 = 3;
pub const PCIE_SOC_WAKE_ADDRESS: u32 = 0x0004;
pub const PCIE_SOC_WAKE_V_MASK: u32 = 0x0000_0001;
pub const PCIE_SOC_WAKE_RESET: u32 = 0x0000_0000;
pub const SOC_GLOBAL_RESET_ADDRESS: u32 = 0x0008;

// --- RTC SoC registers (relative to `RTC_SOC_BASE_ADDRESS`) ---

pub const SOC_RESET_CONTROL_ADDRESS: u32 = 0x0000;
pub const SOC_RESET_CONTROL_CE_RST_MASK: u32 = 0x0000_0001;
pub const SOC_RESET_CONTROL_CPU_WARM_RST_MASK: u32 = 0x0000_0040;
pub const SOC_CPU_CLOCK_OFFSET: u32 = 0x0020;
pub const SOC_CPU_CLOCK_STANDARD_MASK: u32 = 0x0000_0003;
pub const SOC_LF_TIMER_CONTROL0_ADDRESS: u32 = 0x0050;
pub const SOC_LF_TIMER_CONTROL0_ENABLE_MASK: u32 = 0x0000_0004;
pub const SOC_CHIP_ID_ADDRESS: u32 = 0x00F0;
pub const SOC_CHIP_ID_REV_SHIFT: u32 = 8;
pub const SOC_CHIP_ID_REV_MASK: u32 = 0x0000_0F00;
pub const SOC_CORE_CLK_CTRL_OFFSET: u32 = 0x0114;
pub const SOC_CORE_CLK_CTRL_DIV_MASK: u32 = 0x0000_0007;
pub const BB_PLL_CONFIG_OFFSET: u32 = 0x02F4;
pub const BB_PLL_CONFIG_FRAC_MASK: u32 = 0x0003_FFFF;
pub const BB_PLL_CONFIG_OUTDIV_SHIFT: u32 = 18;
pub const BB_PLL_CONFIG_OUTDIV_MASK: u32 = 0x001C_0000;
pub const EFUSE_OFFSET: u32 = 0x032C;
pub const EFUSE_XTAL_SEL_SHIFT: u32 = 8;
pub const EFUSE_XTAL_SEL_MASK: u32 = 0x0000_0700;

// --- RTC WMAC registers (relative to `RTC_WMAC_BASE_ADDRESS`) ---

pub const WLAN_PLL_CONTROL_OFFSET: u32 = 0x0014;
pub const WLAN_PLL_CONTROL_DIV_MASK: u32 = 0x0000_03FF;
pub const WLAN_PLL_CONTROL_REFDIV_SHIFT: u32 = 10;
pub const WLAN_PLL_CONTROL_REFDIV_MASK: u32 = 0x0000_3C00;
pub const WLAN_PLL_CONTROL_BYPASS_MASK: u32 = 0x0001_0000;
pub const WLAN_PLL_CONTROL_NOPWD_MASK: u32 = 0x0004_0000;
pub const WLAN_PLL_SETTLE_OFFSET: u32 = 0x0018;
pub const WLAN_PLL_SETTLE_TIME_MASK: u32 = 0x0000_07FF;
pub const RTC_SYNC_STATUS_OFFSET: u32 = 0x0244;
pub const RTC_SYNC_STATUS_PLL_CHANGING_MASK: u32 = 0x0000_0020;

// --- SoC Core registers (relative to `SOC_CORE_BASE_ADDRESS`) ---

pub const CORE_CTRL_ADDRESS: u32 = 0x0000;
pub const CORE_CTRL_PCIE_REG_31_MASK: u32 = 0x0000_0800;
pub const CORE_CTRL_CPU_INTR_MASK: u32 = 0x0000_2000;
pub const PCIE_INTR_ENABLE_ADDRESS: u32 = 0x0008;
pub const PCIE_INTR_CAUSE_ADDRESS: u32 = 0x000C;
pub const PCIE_INTR_CLR_ADDRESS: u32 = 0x0014;
pub const FW_RAM_CONFIG_ADDRESS: u32 = 0x0018;
pub const FW_INDICATOR_ADDRESS: u32 = 0x0003_A028;

pub const FW_IND_EVENT_PENDING: u32 = 1;
pub const FW_IND_INITIALIZED: u32 = 2;

pub const PCIE_INTR_FIRMWARE_MASK: u32 = 0x0000_0400;
pub const PCIE_INTR_CE_MASK_ALL: u32 = 0x0007_F800;

// --- Copy Engine wrapper and per-CE register offsets (`qcax_ce_regs`) ---

pub const CE_COUNT: usize = 8;
pub const CE_DIAG_PIPE: usize = 7;
pub const NUM_TARGET_CE_CONFIG_WLAN: usize = 7;

pub const CE_WRAPPER_INTERRUPT_SUMMARY_ADDRESS: u32 = 0x0000;
pub const CE_WRAPPER_INTR_SUM_HOST_MSI_LSB: u32 = 8;
pub const CE_WRAPPER_INTR_SUM_HOST_MSI_MASK: u32 = 0x0000_FF00;

pub const CE_SR_BA_ADDRESS: u32 = 0x0000;
pub const CE_SR_SIZE_ADDRESS: u32 = 0x0004;
pub const CE_DR_BA_ADDRESS: u32 = 0x0008;
pub const CE_DR_SIZE_ADDRESS: u32 = 0x000C;
pub const CE_CTRL1_ADDRESS: u32 = 0x0010;
pub const CE_CMD_ADDRESS: u32 = 0x0018;
pub const CE_HOST_IE_ADDRESS: u32 = 0x002C;
pub const CE_HOST_IS_ADDRESS: u32 = 0x0030;
pub const CE_MISC_IE_ADDRESS: u32 = 0x0034;
pub const CE_MISC_IS_ADDRESS: u32 = 0x0038;
pub const CE_SR_WR_INDEX_ADDRESS: u32 = 0x003C;
pub const CE_DST_WR_INDEX_ADDRESS: u32 = 0x0040;
pub const CE_CURRENT_SRRI_ADDRESS: u32 = 0x0044;
pub const CE_CURRENT_DRRI_ADDRESS: u32 = 0x0048;
pub const CE_SRC_WM_ADDRESS: u32 = 0x004C;
pub const CE_DST_WM_ADDRESS: u32 = 0x0050;

pub const CE_CTRL1_DMAX_MASK: u32 = 0x0000_FFFF;
pub const CE_CTRL1_SRC_RING_BYTE_SWAP_MASK: u32 = 1 << 16;
pub const CE_CTRL1_DST_RING_BYTE_SWAP_MASK: u32 = 1 << 17;
pub const CE_HOST_IE_COPY_COMPLETE_MASK: u32 = 0x0000_0001;
pub const CE_HOST_IS_COPY_COMPLETE_MASK: u32 = 0x0000_0001;
pub const CE_HOST_IS_WM_MASK: u32 = 0x0000_001E;
pub const CE_MISC_ERR_MASK: u32 = 0x0000_07E0;
pub const CE_WM_HIGH_MASK: u32 = 0x0000_FFFF;
pub const CE_WM_LOW_MASK: u32 = 0xFFFF_0000;
pub const DIAG_TRANSFER_LIMIT: usize = 2048;

// --- Copy Engine descriptor flags (`ce_desc`, 8 bytes) ---

pub const CE_DESC_FLAGS_GATHER: u16 = 1 << 0;
pub const CE_DESC_FLAGS_BYTE_SWAP: u16 = 1 << 1;
pub const CE_DESC_META_DATA_LSB: u16 = 2;
pub const CE_DESC_META_DATA_MASK: u16 = 0xFFFC;

/// Encode a 32-bit Copy Engine descriptor `(addr, nbytes, flags)`.
#[inline]
pub const fn encode_ce_desc(addr: u32, nbytes: u16, transfer_id: u16, gather: bool) -> [u8; 8] {
    let mut flags = (transfer_id << CE_DESC_META_DATA_LSB) & CE_DESC_META_DATA_MASK;
    if gather {
        flags |= CE_DESC_FLAGS_GATHER;
    }
    let a = addr.to_le_bytes();
    let n = nbytes.to_le_bytes();
    let f = flags.to_le_bytes();
    [a[0], a[1], a[2], a[3], n[0], n[1], f[0], f[1]]
}

// --- Target RAM, Host Interest, and PLL clock constants ---

pub const DRAM_BASE_ADDRESS: u32 = 0x0040_0000;
pub const REGION_ACCESS_SIZE_LIMIT: u32 = 0x0010_0000;
pub const REGION_ACCESS_SIZE_MASK: u32 = 0x000F_FFFF;

pub const QCA6174_HOST_INTEREST_ADDRESS: u32 = 0x0040_0800;
pub const QCA6174_HW_3_0_PATCH_LOAD_ADDR: u32 = 0x1234;
pub const QCA6174_BOARD_DATA_SZ: usize = 8192;
pub const QCA6174_TARGET_CPU_FREQ: u32 = 176_000_000;
pub const QCA6174_CPU_PLL_INIT_ADDR: u32 = 0x0040_4020;
pub const QCA6174_CPU_SPEED_ADDR: u32 = 0x0040_4024;
pub const QCA6174_CORE_CLK_DIV_ADDR: u32 = 0x0040_4028;
pub const QCA6174_HW_3_2_VERSION: u32 = 0x0503_0000;
pub const QCA6174_PCI_DEV_ID: u32 = 0x003E;

// Offsets inside `struct host_interest`
pub const HI_APP_HOST_INTEREST: u32 = 0x00;
pub const HI_FAILURE_STATE: u32 = 0x04;
pub const HI_OPTION_FLAG: u32 = 0x10;
pub const HI_SERIAL_ENABLE: u32 = 0x14;
pub const HI_SKIP_CLOCK_INIT: u32 = 0x20;
pub const HI_BE: u32 = 0x44;
pub const HI_BOARD_DATA: u32 = 0x54;
pub const HI_BOARD_DATA_INITIALIZED: u32 = 0x58;
pub const HI_BOARD_EXT_DATA: u32 = 0xAC;
pub const HI_HCI_UART_PWR_MGMT_PARAMS_EXT: u32 = 0xBC;
pub const HI_OPTION_FLAG2: u32 = 0xCC;
pub const HI_INTERCONNECT_STATE: u32 = 0xF8;
pub const HI_EARLY_ALLOC: u32 = 0x100;
pub const HI_FW_SWAP: u32 = 0x104;

pub const HTC_PROTOCOL_VERSION: u32 = 0x0002;
pub const HI_OPTION_MAC_ADDR_METHOD_SHIFT: u32 = 3;
pub const HI_OPTION_FW_BRIDGE_SHIFT: u32 = 4;
pub const HI_OPTION_NUM_DEV_SHIFT: u32 = 9;
pub const HI_OPTION_FW_MODE_AP: u32 = 2;
pub const HI_OPTION_FW_MODE_SHIFT: u32 = 12;
pub const HI_OPTION_FW_SUBMODE_SHIFT: u32 = 20;
pub const HI_OPTION_EARLY_CFG_DONE: u32 = 0x10;
pub const HI_EARLY_ALLOC_MAGIC: u32 = 0x6D8A;
pub const HI_EARLY_ALLOC_MAGIC_SHIFT: u32 = 16;

// Offsets inside `struct pcie_state`
pub const PCIE_STATE_PIPE_CFG_ADDR: u32 = 0x00;
pub const PCIE_STATE_SVC_TO_PIPE_MAP: u32 = 0x04;
pub const PCIE_STATE_CONFIG_FLAGS: u32 = 0x20;
pub const PCIE_CONFIG_FLAG_ENABLE_L1: u32 = 0x0000_0001;

/// QCA6174 target CPU address to Copy Engine address translation.
#[inline]
pub const fn qca6174_targ_cpu_to_ce_addr(core_ctrl: u32, addr: u32) -> u32 {
    let base = (core_ctrl & 0x7FF) << 21;
    let region_bit = if addr >= 0x0010_0000 { 0x0010_0000 } else { 0 };
    base | region_bit | (addr & 0x000F_FFFF)
}

/// Number of IRAM banks for `hi_early_alloc` based on `SOC_CHIP_ID` revision.
#[inline]
pub const fn qca6174_num_banks(chip_id: u32) -> u32 {
    let rev = (chip_id & SOC_CHIP_ID_REV_MASK) >> SOC_CHIP_ID_REV_SHIFT;
    match rev {
        0 | 1 | 4 | 5 => 3,
        2 => 2,
        8..=10 => 9,
        _ => 9,
    }
}

/// QCA6174 PLL configuration entry indexed by `EFUSE_XTAL_SEL`.
#[derive(Debug, Clone, Copy)]
pub struct Qca6174ClkParams {
    pub refclk: u32,
    pub div: u32,
    pub rnfrac: u32,
    pub settle_time: u32,
    pub refdiv: u32,
    pub outdiv: u32,
}

pub const QCA6174_CLK_TABLE: [Qca6174ClkParams; 8] = [
    Qca6174ClkParams { refclk: 48_000_000, div: 0x0E, rnfrac: 0x2AAA8, settle_time: 2400, refdiv: 0, outdiv: 1 },
    Qca6174ClkParams { refclk: 19_200_000, div: 0x24, rnfrac: 0x2AAA8, settle_time: 960, refdiv: 0, outdiv: 1 },
    Qca6174ClkParams { refclk: 24_000_000, div: 0x1D, rnfrac: 0x15551, settle_time: 1200, refdiv: 0, outdiv: 1 },
    Qca6174ClkParams { refclk: 26_000_000, div: 0x1B, rnfrac: 0x04EC4, settle_time: 1300, refdiv: 0, outdiv: 1 },
    Qca6174ClkParams { refclk: 37_400_000, div: 0x12, rnfrac: 0x34B49, settle_time: 1870, refdiv: 0, outdiv: 1 },
    Qca6174ClkParams { refclk: 38_400_000, div: 0x12, rnfrac: 0x15551, settle_time: 1920, refdiv: 0, outdiv: 1 },
    Qca6174ClkParams { refclk: 40_000_000, div: 0x12, rnfrac: 0x26665, settle_time: 2000, refdiv: 0, outdiv: 1 },
    Qca6174ClkParams { refclk: 52_000_000, div: 0x1B, rnfrac: 0x04EC4, settle_time: 2600, refdiv: 0, outdiv: 1 },
];

// --- Pipe direction and target CE / service tables (with QCA6174 CE5->CE1 override) ---

pub const PIPEDIR_NONE: u32 = 0;
pub const PIPEDIR_IN: u32 = 1; // Target -> Host
pub const PIPEDIR_OUT: u32 = 2; // Host -> Target
pub const PIPEDIR_INOUT: u32 = 3;

/// Host-side Copy Engine pipe geometry for QCA6174 (CE5 disabled; HTT DL shares CE1).
#[derive(Debug, Clone, Copy)]
pub struct HostCeAttr {
    pub src_nentries: usize,
    pub src_sz_max: usize,
    pub dest_nentries: usize,
    pub dis_intr: bool,
    pub poll: bool,
}

/// QCA6174 host CE ring layout (sized for low DMA footprint while preserving power-of-2 depth).
pub const QCA6174_HOST_CE_CONFIG: [HostCeAttr; CE_COUNT] = [
    // CE0: H->T HTC control + BMI TX
    HostCeAttr { src_nentries: 16, src_sz_max: 256, dest_nentries: 0, dis_intr: false, poll: false },
    // CE1: T->H HTC control + HTT T2H + BMI RX
    HostCeAttr { src_nentries: 0, src_sz_max: 2048, dest_nentries: 512, dis_intr: false, poll: false },
    // CE2: T->H WMI events
    HostCeAttr { src_nentries: 0, src_sz_max: 2048, dest_nentries: 128, dis_intr: false, poll: false },
    // CE3: H->T WMI commands
    HostCeAttr { src_nentries: 32, src_sz_max: 2048, dest_nentries: 0, dis_intr: false, poll: false },
    // CE4: H->T HTT data/mgmt TX (2 descriptors per frame: header + prefetch)
    HostCeAttr { src_nentries: 512, src_sz_max: 256, dest_nentries: 0, dis_intr: true, poll: false },
    // CE5: unused on host for QCA6174 (overridden for target internal use)
    HostCeAttr { src_nentries: 0, src_sz_max: 0, dest_nentries: 0, dis_intr: true, poll: false },
    // CE6: target autonomous memcpy
    HostCeAttr { src_nentries: 0, src_sz_max: 0, dest_nentries: 0, dis_intr: true, poll: false },
    // CE7: diagnostic window (polled)
    HostCeAttr { src_nentries: 2, src_sz_max: 2048, dest_nentries: 2, dis_intr: false, poll: true },
];

/// Serialize the 7 target `ce_pipe_config` records (168 bytes) with QCA6174 CE5 override.
pub fn encode_qca6174_target_ce_config() -> [u8; NUM_TARGET_CE_CONFIG_WLAN * 24] {
    let entries: [(u32, u32, u32, u32, u32); NUM_TARGET_CE_CONFIG_WLAN] = [
        (0, PIPEDIR_OUT, 32, 256, 0),
        (1, PIPEDIR_IN, 32, 2048, 0),
        (2, PIPEDIR_IN, 64, 2048, 0),
        (3, PIPEDIR_OUT, 32, 2048, 0),
        (4, PIPEDIR_OUT, 256, 256, 0),
        // QCA6174 override: CE5 is PIPEDIR_OUT with nbytes_max = 2048.
        (5, PIPEDIR_OUT, 32, 2048, 0),
        (6, PIPEDIR_INOUT, 32, 4096, 0),
    ];
    let mut out = [0u8; NUM_TARGET_CE_CONFIG_WLAN * 24];
    for (i, &(num, dir, nent, nmax, flags)) in entries.iter().enumerate() {
        let off = i * 24;
        out[off..off + 4].copy_from_slice(&num.to_le_bytes());
        out[off + 4..off + 8].copy_from_slice(&dir.to_le_bytes());
        out[off + 8..off + 12].copy_from_slice(&nent.to_le_bytes());
        out[off + 12..off + 16].copy_from_slice(&nmax.to_le_bytes());
        out[off + 16..off + 20].copy_from_slice(&flags.to_le_bytes());
        // reserved = 0
    }
    out
}

/// Serialize the 17 `ce_service_to_pipe` records (204 bytes) with QCA6174 HTT DL -> CE1 override.
pub fn encode_qca6174_service_to_pipe_map() -> [u8; 17 * 12] {
    use htc::*;
    let entries: [(u32, u32, u32); 17] = [
        (HTC_SVC_ID_WMI_DATA_VO as u32, PIPEDIR_OUT, 3),
        (HTC_SVC_ID_WMI_DATA_VO as u32, PIPEDIR_IN, 2),
        (HTC_SVC_ID_WMI_DATA_BK as u32, PIPEDIR_OUT, 3),
        (HTC_SVC_ID_WMI_DATA_BK as u32, PIPEDIR_IN, 2),
        (HTC_SVC_ID_WMI_DATA_BE as u32, PIPEDIR_OUT, 3),
        (HTC_SVC_ID_WMI_DATA_BE as u32, PIPEDIR_IN, 2),
        (HTC_SVC_ID_WMI_DATA_VI as u32, PIPEDIR_OUT, 3),
        (HTC_SVC_ID_WMI_DATA_VI as u32, PIPEDIR_IN, 2),
        (HTC_SVC_ID_WMI_CONTROL as u32, PIPEDIR_OUT, 3),
        (HTC_SVC_ID_WMI_CONTROL as u32, PIPEDIR_IN, 2),
        (HTC_SVC_ID_RSVD_CTRL as u32, PIPEDIR_OUT, 0),
        (HTC_SVC_ID_RSVD_CTRL as u32, PIPEDIR_IN, 1),
        (HTC_SVC_ID_TEST_RAW_STREAMS as u32, PIPEDIR_OUT, 0),
        (HTC_SVC_ID_TEST_RAW_STREAMS as u32, PIPEDIR_IN, 1),
        (HTC_SVC_ID_HTT_DATA_MSG as u32, PIPEDIR_OUT, 4),
        // QCA6174 override: HTT DL shares CE1 instead of CE5.
        (HTC_SVC_ID_HTT_DATA_MSG as u32, PIPEDIR_IN, 1),
        (0, 0, 0),
    ];
    let mut out = [0u8; 17 * 12];
    for (i, &(svc, dir, pipe)) in entries.iter().enumerate() {
        let off = i * 12;
        out[off..off + 4].copy_from_slice(&svc.to_le_bytes());
        out[off + 4..off + 8].copy_from_slice(&dir.to_le_bytes());
        out[off + 8..off + 12].copy_from_slice(&pipe.to_le_bytes());
    }
    out
}
