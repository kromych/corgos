//! Intel Wireless-AC 7265D (`iwlwifi-7265D-29.ucode`, MVM API 29) TLV firmware parser,
//! PCIe CSR/PRPH/FH/SCD register definitions, and MVM host command builders.

use alloc::vec;
use alloc::vec::Vec;

pub const IWL_TLV_UCODE_MAGIC: u32 = 0x0A4C_5749; // "IWL\n" little-endian
pub const IWL_TLV_HEADER_LEN: usize = 88; // zero(4)+magic(4)+human(64)+ver(4)+build(4)+ignore(8)

pub const IWL_UCODE_TLV_FLAGS: u32 = 18;
pub const IWL_UCODE_TLV_SEC_RT: u32 = 19;
pub const IWL_UCODE_TLV_SEC_INIT: u32 = 20;
pub const IWL_UCODE_TLV_DEF_CALIB: u32 = 22;
pub const IWL_UCODE_TLV_PHY_SKU: u32 = 23;
pub const IWL_UCODE_TLV_API_CHANGES_SET: u32 = 29;
pub const IWL_UCODE_TLV_ENABLED_CAPABILITIES: u32 = 30;
pub const IWL_UCODE_TLV_N_SCAN_CHANNELS: u32 = 31;
pub const CPU1_CPU2_SEPARATOR_SECTION: u32 = 0xFFFF_CCCC;
pub const PAGING_SEPARATOR_SECTION: u32 = 0xAAAA_AAAA;

pub const IWL_UCODE_TLV_FLAGS_DW_BC_TABLE: u32 = 1 << 4;
pub const IWL_UCODE_TLV_API_WIFI_MCC_UPDATE: u32 = 9;
pub const IWL_UCODE_TLV_CAPA_LAR_SUPPORT: u32 = 1;
pub const IWL_UCODE_TLV_CAPA_DQA_SUPPORT: u32 = 12;

// ---------------------------------------------------------------------------
// Intel 7265 PCIe BAR0 CSR, HBUS, PRPH, SCD, and FH DMA Register Map
// ---------------------------------------------------------------------------

pub const CSR_HW_IF_CONFIG_REG: u32 = 0x000;
pub const CSR_INT_COALESCING: u32 = 0x004;
pub const CSR_INT_PERIODIC_REG: u32 = 0x005;
pub const CSR_INT: u32 = 0x008;
pub const CSR_INT_MASK: u32 = 0x00C;
pub const CSR_FH_INT_STATUS: u32 = 0x010;
pub const CSR_RESET: u32 = 0x020;
pub const CSR_GP_CNTRL: u32 = 0x024;
pub const CSR_HW_REV: u32 = 0x028;
pub const CSR_GIO_REG: u32 = 0x03C;
pub const CSR_UCODE_DRV_GP1_SET: u32 = 0x058;
pub const CSR_UCODE_DRV_GP1_CLR: u32 = 0x05C;
pub const CSR_MBOX_SET_REG: u32 = 0x088;
pub const CSR_MAC_SHADOW_REG_CTRL: u32 = 0x0A8;
pub const CSR_GIO_CHICKEN_BITS: u32 = 0x100;
pub const CSR_DBG_HPET_MEM_REG: u32 = 0x240;
pub const CSR_DBG_LINK_PWR_MGMT_REG: u32 = 0x250;

pub const CSR_HW_IF_CONFIG_REG_BIT_HAP_WAKE_L1A: u32 = 0x0008_0000;
pub const CSR_HW_IF_CONFIG_REG_BIT_NIC_READY: u32 = 0x0040_0000;
pub const CSR_HW_IF_CONFIG_REG_PREPARE: u32 = 0x0800_0000;
pub const CSR_HW_IF_CONFIG_REG_ENABLE_PME: u32 = 0x1000_0000;
pub const CSR_HW_IF_CONFIG_REG_MSK_MAC_DASH: u32 = 0x0000_0003;
pub const CSR_HW_IF_CONFIG_REG_MSK_MAC_STEP: u32 = 0x0000_000C;
pub const CSR_HW_IF_CONFIG_REG_BIT_MAC_SI: u32 = 0x0000_0100;
pub const CSR_HW_IF_CONFIG_REG_BIT_RADIO_SI: u32 = 0x0000_0200;
pub const CSR_HW_IF_CONFIG_REG_MSK_PHY_TYPE: u32 = 0x0000_0C00;
pub const CSR_HW_IF_CONFIG_REG_MSK_PHY_DASH: u32 = 0x0000_3000;
pub const CSR_HW_IF_CONFIG_REG_MSK_PHY_STEP: u32 = 0x0000_C000;

pub const CSR_MBOX_SET_REG_OS_ALIVE: u32 = 0x20;
pub const CSR_RESET_LINK_PWR_MGMT_DISABLED: u32 = 0x8000_0000;
pub const CSR_UCODE_SW_BIT_RFKILL: u32 = 0x0000_0002;
pub const CSR_UCODE_DRV_GP1_BIT_CMD_BLOCKED: u32 = 0x0000_0004;
pub const CSR_GIO_REG_VAL_L0S_ENABLED: u32 = 0x0000_0002;
pub const CSR_GIO_CHICKEN_BITS_L1A_NO_L0S_RX: u32 = 0x0080_0000;
pub const CSR_GIO_CHICKEN_BITS_DIS_L0S_EXIT_TIMER: u32 = 0x2000_0000;
pub const CSR_DBG_HPET_MEM_REG_VAL: u32 = 0xFFFF_0000;
pub const CSR_HOST_INT_TIMEOUT_DEF: u8 = 0x40;
pub const CSR_HOST_INT_TIMEOUT_LOW: u8 = 0x08; // 8 * 32 us = 256 us low-latency coalescing

pub const CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY: u32 = 1 << 0;
pub const CSR_GP_CNTRL_REG_FLAG_INIT_DONE: u32 = 1 << 2;
pub const CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ: u32 = 1 << 3;
pub const CSR_GP_CNTRL_REG_FLAG_GOING_TO_SLEEP: u32 = 1 << 4;
pub const CSR_GP_CNTRL_REG_FLAG_HW_RF_KILL_SW: u32 = 1 << 27;

pub const CSR_RESET_REG_FLAG_SW_RESET: u32 = 1 << 7;
pub const CSR_RESET_REG_FLAG_MASTER_DISABLED: u32 = 1 << 8;
pub const CSR_RESET_REG_FLAG_STOP_MASTER: u32 = 1 << 9;

pub const CSR_INT_BIT_FH_RX: u32 = 1 << 31;
pub const CSR_INT_BIT_HW_ERR: u32 = 1 << 29;
pub const CSR_INT_BIT_RX_PERIODIC: u32 = 1 << 28;
pub const CSR_INT_BIT_FH_TX: u32 = 1 << 27;
pub const CSR_INT_BIT_SCD: u32 = 1 << 26;
pub const CSR_INT_BIT_SW_ERR: u32 = 1 << 25;
pub const CSR_INT_BIT_RF_KILL: u32 = 1 << 7;
pub const CSR_INT_BIT_SW_RX: u32 = 1 << 3;
pub const CSR_INT_BIT_WAKEUP: u32 = 1 << 1;
pub const CSR_INT_BIT_ALIVE: u32 = 1 << 0;

pub const CSR_INI_SET_MASK: u32 = CSR_INT_BIT_FH_RX
    | CSR_INT_BIT_HW_ERR
    | CSR_INT_BIT_FH_TX
    | CSR_INT_BIT_SW_ERR
    | CSR_INT_BIT_RF_KILL
    | CSR_INT_BIT_SW_RX
    | CSR_INT_BIT_WAKEUP
    | CSR_INT_BIT_ALIVE
    | CSR_INT_BIT_RX_PERIODIC;

pub const CSR_FH_INT_TX_MASK: u32 = 0x0000_0003;
pub const CSR_FH_INT_RX_MASK: u32 = (1 << 30) | (1 << 17) | (1 << 16);

pub const HBUS_TARG_MEM_RADDR: u32 = 0x40C;
pub const HBUS_TARG_MEM_WADDR: u32 = 0x410;
pub const HBUS_TARG_MEM_WDAT: u32 = 0x418;
pub const HBUS_TARG_MEM_RDAT: u32 = 0x41C;
pub const HBUS_TARG_PRPH_WADDR: u32 = 0x444;
pub const HBUS_TARG_PRPH_RADDR: u32 = 0x448;
pub const HBUS_TARG_PRPH_WDAT: u32 = 0x44C;
pub const HBUS_TARG_PRPH_RDAT: u32 = 0x450;
pub const HBUS_TARG_WRPTR: u32 = 0x460;

// Peripheral (PRPH) registers
pub const APMG_CLK_EN_REG: u32 = 0x003004;
pub const APMG_CLK_DIS_REG: u32 = 0x003008;
pub const APMG_PS_CTRL_REG: u32 = 0x00300C;
pub const APMG_PCIDEV_STT_REG: u32 = 0x003010;
pub const APMG_CLK_VAL_DMA_CLK_RQT: u32 = 0x0000_0200;
pub const APMG_PS_CTRL_EARLY_PWR_OFF_RESET_DIS: u32 = 0x0040_0000;
pub const APMG_PS_CTRL_MSK_PWR_SRC: u32 = 0x0300_0000;
pub const APMG_PCIDEV_STT_VAL_L1_ACT_DIS: u32 = 0x0000_0800;

pub const FW_MEM_EXTENDED_START: u32 = 0x04_0000;
pub const FW_MEM_EXTENDED_END: u32 = 0x05_7FFF;
pub const LMPM_CHICK: u32 = 0xA0_1FF8;
pub const LMPM_CHICK_EXTENDED_ADDR_SPACE: u32 = 0x01;

// SCD (TX Scheduler) PRPH registers and SRAM offsets
pub const SCD_BASE: u32 = 0xA0_2C00;
pub const SCD_SRAM_BASE_ADDR: u32 = SCD_BASE;
pub const SCD_DRAM_BASE_ADDR: u32 = SCD_BASE + 0x08;
pub const SCD_TXFACT: u32 = SCD_BASE + 0x10;
pub const SCD_GP_CTRL: u32 = SCD_BASE + 0x1A8;
pub const SCD_CHAINEXT_EN: u32 = SCD_BASE + 0x244;
pub const SCD_AGGR_SEL: u32 = SCD_BASE + 0x248;
pub const SCD_EN_CTRL: u32 = SCD_BASE + 0x254;
pub const SCD_GP_CTRL_ENABLE_31_QUEUES: u32 = 1 << 0;
pub const SCD_GP_CTRL_AUTO_ACTIVE_MODE: u32 = 1 << 18;
pub const SCD_CONTEXT_MEM_LOWER_BOUND: u32 = 0x600;
pub const SCD_TRANS_TBL_MEM_UPPER_BOUND: u32 = 0x808;
pub const SCD_QUEUE_STTS_REG_MSK: u32 = 0x017F_0000;
pub const SCD_FRAME_LIMIT: u32 = 64;

#[inline]
pub const fn scd_queue_rdptr(q: u32) -> u32 {
    if q < 20 {
        SCD_BASE + 0x68 + q * 4
    } else {
        SCD_BASE + 0x2B4 + q * 4
    }
}

#[inline]
pub const fn scd_queue_status_bits(q: u32) -> u32 {
    if q < 20 {
        SCD_BASE + 0x10C + q * 4
    } else {
        SCD_BASE + 0x334 + q * 4
    }
}

// FH (Flow Handler) DMA registers in BAR0
pub const FH_KW_MEM_ADDR_REG: u32 = 0x197C;
pub const FH_RSCSR_CHNL0_STTS_WPTR_REG: u32 = 0x1BC0;
pub const FH_RSCSR_CHNL0_RBDCB_BASE_REG: u32 = 0x1BC4;
pub const FH_RSCSR_CHNL0_RBDCB_WPTR_REG: u32 = 0x1BC8;
pub const FH_RSCSR_CHNL0_RDPTR_REG: u32 = 0x1BCC;
pub const FH_MEM_RCSR_CHNL0_CONFIG_REG: u32 = 0x1C00;
pub const FH_MEM_RCSR_CHNL0_FLUSH_RB_REQ: u32 = 0x1C10;
pub const FH_MEM_RCSR_CHNL0_RBDCB_WPTR: u32 = 0x1C80;
pub const FH_MEM_RSSR_RX_STATUS_REG: u32 = 0x1C44;
pub const FH_MEM_RSSR_RX_ENABLE_ERR_IRQ2DRV: u32 = 0x1C4C;
pub const FH_RSSR_CHNL0_RX_STATUS_CHNL_IDLE: u32 = 0x0100_0000;
pub const FH_RCSR_CHNL0_RX_IGNORE_RXF_EMPTY: u32 = 0x0000_0004;
pub const FH_RCSR_CHNL0_RX_CONFIG_IRQ_DEST_INT_HOST: u32 = 0x0000_1000;
pub const FH_RCSR_RX_CONFIG_CHNL_EN: u32 = 0x8000_0000;
pub const FH_RX_RB_TIMEOUT: u32 = 0x11;

pub const FH_TCSR_CHNL_NUM: u32 = 8;
pub const FH_TCSR_CHNL_TX_CONFIG_BASE: u32 = 0x1D00;
pub const FH_TCSR_CHNL_TX_BUF_STS_BASE: u32 = 0x1D08;
pub const FH_TCSR_TX_CONFIG_DMA_ENABLE: u32 = 0x8000_0000;
pub const FH_TCSR_TX_CONFIG_DMA_CREDIT_ENABLE: u32 = 0x0000_0008;
pub const FH_TCSR_TX_CONFIG_CIRQ_HOST_ENDTFD: u32 = 0x0010_0000;
pub const FH_TCSR_TX_BUF_STS_VALID: u32 = (1 << 20) | (1 << 12) | 0x3;
pub const FH_TX_CHICKEN_BITS_REG: u32 = 0x1E98;
pub const FH_TX_CHICKEN_BITS_SCD_AUTO_RETRY_EN: u32 = 0x0000_0002;
pub const FH_TSSR_TX_STATUS_REG: u32 = 0x1EA0;
pub const FH_TFDIB_CTRL0_BASE: u32 = 0x1900;
pub const FH_TFDIB_CTRL1_BASE: u32 = 0x1904;

pub const FH_SRVC_CHNL: u32 = 9;
pub const FH_SRVC_CHNL_SRAM_ADDR_REG: u32 = 0x19C8;
pub const FH_RSCSR_FRAME_INVALID: u32 = 0x5555_0000;
pub const FH_RSCSR_FRAME_ALIGN: usize = 64;

#[inline]
pub const fn fh_mem_cbbc_queue(q: u32) -> u32 {
    if q < 16 {
        0x19D0 + 4 * q
    } else if q < 20 {
        0x1BF0 + 4 * (q - 16)
    } else {
        0x1B20 + 4 * (q - 20)
    }
}

// Queue and FIFO constants (DQA vs Legacy MVM)
pub const DQA_CMD_QUEUE: u32 = 0;
pub const DQA_AUX_QUEUE: u32 = 1;
pub const DQA_DATA_BE_QUEUE: u32 = 5;
pub const DQA_AGG_TID0_QUEUE: u32 = 10; // IWM_DQA_MIN_DATA_QUEUE (TID 0 TX A-MPDU)
pub const LEGACY_CMD_QUEUE: u32 = 9;
pub const LEGACY_AUX_QUEUE: u32 = 15;
pub const LEGACY_DATA_BE_QUEUE: u32 = 0;

pub const TX_FIFO_BE: u8 = 1;
pub const TX_FIFO_MCAST: u8 = 5;
pub const TX_FIFO_CMD: u8 = 7;

pub const STATION_ID: u8 = 0;
pub const AUX_STA_ID: u8 = 1;
pub const MAC_INDEX_AUX: u32 = 4;
pub const TID_NON_QOS: u8 = 0;
pub const MAX_TID_COUNT: u8 = 8;

// MVM Host Command IDs (API 29)
pub const MVM_ALIVE: u8 = 0x01;
pub const MVM_ERROR: u8 = 0x02;
pub const MVM_INIT_COMPLETE_NOTIF: u8 = 0x04;
pub const MVM_PHY_CONTEXT_CMD: u8 = 0x08;
pub const MVM_ADD_STA_KEY: u8 = 0x17;
pub const MVM_ADD_STA: u8 = 0x18;
pub const MVM_REMOVE_STA: u8 = 0x19;
pub const MVM_TX_CMD: u8 = 0x1C;
pub const MVM_SCD_QUEUE_CFG: u8 = 0x1D;
pub const MVM_MAC_CONTEXT_CMD: u8 = 0x28;
pub const MVM_TIME_EVENT_CMD: u8 = 0x29;
pub const MVM_TIME_EVENT_NOTIFICATION: u8 = 0x2A;
pub const MVM_BINDING_CONTEXT_CMD: u8 = 0x2B;
pub const MVM_TIME_QUOTA_CMD: u8 = 0x2C;
pub const MVM_LQ_CMD: u8 = 0x4E;
pub const MVM_SCAN_OFFLOAD_REQUEST_CMD: u8 = 0x51;
pub const MVM_SCAN_OFFLOAD_ABORT_CMD: u8 = 0x52;
pub const MVM_PHY_CONFIGURATION_CMD: u8 = 0x6A;
pub const MVM_CALIB_RES_NOTIF_PHY_DB: u8 = 0x6B;
pub const MVM_PHY_DB_CMD: u8 = 0x6C;
pub const MVM_POWER_TABLE_CMD: u8 = 0x77;
pub const MVM_NVM_ACCESS_CMD: u8 = 0x88;
pub const MVM_TX_ANT_CONFIGURATION_CMD: u8 = 0x98;
pub const MVM_BT_CONFIG: u8 = 0x9B;
pub const MVM_MAC_PM_POWER_TABLE: u8 = 0xA9;
pub const MVM_REPLY_RX_PHY_CMD: u8 = 0xC0;
pub const MVM_REPLY_RX_MPDU_CMD: u8 = 0xC1;
pub const MVM_BA_NOTIF: u8 = 0xC5;
pub const MVM_MCC_UPDATE_CMD: u8 = 0xC8;
pub const MVM_MCAST_FILTER_CMD: u8 = 0xD0;
pub const MVM_REPLY_SF_CFG_CMD: u8 = 0xD1;
pub const MVM_REPLY_BEACON_FILTERING_CMD: u8 = 0xD2;
pub const MVM_SCAN_ITERATION_COMPLETE: u8 = 0xE7;

pub const MVM_DATA_PATH_GROUP: u8 = 0x05;
pub const MVM_DQA_ENABLE_CMD: u8 = 0x00;
pub const MVM_ALIVE_STATUS_OK: u16 = 0xCAFE;
pub const NVM_SECTION_TYPE_HW: u16 = 0;

pub const SF_FULL_ON: u32 = 1;
pub const SF_UNINIT: u32 = 2;
pub const SF_INIT_OFF: u32 = 3;

pub const TX_STATUS_MSK: u16 = 0x00FF;
pub const TX_STATUS_SUCCESS: u16 = 0x01;
pub const TX_STATUS_DIRECT_DONE: u16 = 0x02;

pub const FW_CTXT_ACTION_ADD: u32 = 1;
pub const FW_CTXT_ACTION_MODIFY: u32 = 2;
pub const FW_CTXT_ACTION_REMOVE: u32 = 3;

pub const MAC_FILTER_IN_CONTROL_AND_MGMT: u32 = 1 << 1;
pub const MAC_FILTER_ACCEPT_GRP: u32 = 1 << 2;
pub const MAC_FILTER_DIS_DECRYPT: u32 = 1 << 3;
pub const MAC_FILTER_DIS_GRP_DECRYPT: u32 = 1 << 4;
pub const MAC_FILTER_IN_BEACON: u32 = 1 << 6;

pub const RX_MPDU_RES_STATUS_CRC_OK: u32 = 1 << 0;
pub const RX_MPDU_RES_STATUS_OVERRUN_OK: u32 = 1 << 1;
pub const RX_MPDU_RES_STATUS_MIC_OK: u32 = 1 << 6;
pub const RX_MPDU_RES_STATUS_SEC_ENC_MSK: u32 = 7 << 8;
pub const RX_MPDU_RES_STATUS_SEC_CCM_ENC: u32 = 2 << 8;
pub const RX_MPDU_RES_STATUS_DEC_DONE: u32 = 1 << 11;

pub const TX_CMD_SEC_CCM: u8 = 0x02;
pub const IWM_UCODE_TLV_API_TKIP_MIC_KEYS: u32 = 29;

/// One loadable firmware section extracted from `iwlwifi-7265D-29.ucode`.
#[derive(Debug, Clone)]
pub struct FwSection<'a> {
    pub dst_addr: u32,
    pub data: &'a [u8],
    pub cpu2: bool,
}

/// Default calibration flow/event triggers extracted from `IWL_UCODE_TLV_DEF_CALIB` (TLV 22).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DefCalib {
    pub flow_trigger: u32,
    pub event_trigger: u32,
}

/// Parsed Intel TLV firmware image (`INIT` and `RUNTIME` section lists and capability flags).
#[derive(Debug, Clone)]
pub struct ParsedIwlFirmware<'a> {
    pub api_ver: u32,
    pub build: u32,
    pub phy_sku: u32,
    pub tlv_flags: u32,
    pub dqa_support: bool,
    pub lar_support: bool,
    pub mcc_v2: bool,
    pub tkip_mic_keys: bool,
    pub n_scan_channels: usize,
    pub init_calib: DefCalib,
    pub rt_calib: DefCalib,
    pub init_sections: Vec<FwSection<'a>>,
    pub runtime_sections: Vec<FwSection<'a>>,
}

fn r32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn bit_in_tlv_set(index: u32, flags: u32, bit: u32) -> bool {
    let word = bit / 32;
    let shift = bit % 32;
    index == word && (flags & (1u32 << shift)) != 0
}

/// Parse an Intel `iwlwifi` TLV `.ucode` firmware image into INIT/RUNTIME sections and flags.
pub fn parse_tlv_firmware(bytes: &[u8]) -> Option<ParsedIwlFirmware<'_>> {
    if bytes.len() < IWL_TLV_HEADER_LEN {
        return None;
    }
    if r32(bytes, 0) != 0 || r32(bytes, 4) != IWL_TLV_UCODE_MAGIC {
        return None;
    }
    let api_ver = r32(bytes, 72);
    let build = r32(bytes, 76);

    let mut init_sections = Vec::new();
    let mut runtime_sections = Vec::new();
    let mut phy_sku = 0u32;
    let mut tlv_flags = 0u32;
    let mut dqa_support = false;
    let mut lar_support = false;
    let mut mcc_v2 = false;
    let mut tkip_mic_keys = false;
    let mut n_scan_channels = 40usize;
    let mut init_calib = DefCalib::default();
    let mut rt_calib = DefCalib::default();
    let mut init_cpu2 = false;
    let mut rt_cpu2 = false;
    let mut init_paging = false;
    let mut rt_paging = false;

    let mut off = IWL_TLV_HEADER_LEN;
    while off + 8 <= bytes.len() {
        let tlv_type = r32(bytes, off);
        let tlv_len = r32(bytes, off + 4) as usize;
        off += 8;
        if off + tlv_len > bytes.len() {
            break;
        }
        let body = &bytes[off..off + tlv_len];
        match tlv_type {
            IWL_UCODE_TLV_FLAGS if tlv_len >= 4 => {
                tlv_flags = r32(body, 0);
            }
            IWL_UCODE_TLV_SEC_INIT if tlv_len >= 4 => {
                let dst = r32(body, 0);
                if dst == CPU1_CPU2_SEPARATOR_SECTION {
                    init_cpu2 = true;
                } else if dst == PAGING_SEPARATOR_SECTION {
                    init_paging = true;
                } else if !init_paging {
                    init_sections.push(FwSection {
                        dst_addr: dst,
                        data: &body[4..],
                        cpu2: init_cpu2,
                    });
                }
            }
            IWL_UCODE_TLV_SEC_RT if tlv_len >= 4 => {
                let dst = r32(body, 0);
                if dst == CPU1_CPU2_SEPARATOR_SECTION {
                    rt_cpu2 = true;
                } else if dst == PAGING_SEPARATOR_SECTION {
                    rt_paging = true;
                } else if !rt_paging {
                    runtime_sections.push(FwSection {
                        dst_addr: dst,
                        data: &body[4..],
                        cpu2: rt_cpu2,
                    });
                }
            }
            IWL_UCODE_TLV_DEF_CALIB if tlv_len >= 12 => {
                let ucode_type = r32(body, 0);
                let cal = DefCalib {
                    flow_trigger: r32(body, 4),
                    event_trigger: r32(body, 8),
                };
                if ucode_type == 0 {
                    rt_calib = cal;
                } else if ucode_type == 1 {
                    init_calib = cal;
                }
            }
            IWL_UCODE_TLV_PHY_SKU if tlv_len >= 4 => {
                phy_sku = r32(body, 0);
            }
            IWL_UCODE_TLV_API_CHANGES_SET if tlv_len >= 8 => {
                let idx = r32(body, 0);
                let flg = r32(body, 4);
                if bit_in_tlv_set(idx, flg, IWL_UCODE_TLV_API_WIFI_MCC_UPDATE) {
                    mcc_v2 = true;
                }
                if bit_in_tlv_set(idx, flg, IWM_UCODE_TLV_API_TKIP_MIC_KEYS) {
                    tkip_mic_keys = true;
                }
            }
            IWL_UCODE_TLV_ENABLED_CAPABILITIES if tlv_len >= 8 => {
                let idx = r32(body, 0);
                let flg = r32(body, 4);
                if bit_in_tlv_set(idx, flg, IWL_UCODE_TLV_CAPA_DQA_SUPPORT) {
                    dqa_support = true;
                }
                if bit_in_tlv_set(idx, flg, IWL_UCODE_TLV_CAPA_LAR_SUPPORT) {
                    lar_support = true;
                }
            }
            IWL_UCODE_TLV_N_SCAN_CHANNELS if tlv_len >= 4 => {
                let n = r32(body, 0) as usize;
                if n > 0 && n <= 64 {
                    n_scan_channels = n;
                }
            }
            _ => {}
        }
        off += (tlv_len + 3) & !3;
    }

    if init_sections.is_empty() || runtime_sections.is_empty() {
        return None;
    }
    Some(ParsedIwlFirmware {
        api_ver,
        build,
        phy_sku,
        tlv_flags,
        dqa_support,
        lar_support,
        mcc_v2,
        tkip_mic_keys,
        n_scan_channels,
        init_calib,
        rt_calib,
        init_sections,
        runtime_sections,
    })
}

/// Parse an `MVM_ALIVE` (`v1`/`v2`/`v3`) payload, returning `(ok, scd_base_ptr, err_tbl_ptr)`.
/// All three ALIVE layouts place `status: u16` at offset 0 (`0xCAFE` = OK),
/// `error_event_table_ptr: u32` at offset 20, and `scd_base_ptr: u32` at offset 40.
pub fn parse_alive_resp(payload: &[u8]) -> Option<(bool, u32, u32)> {
    if payload.len() < 44 {
        return None;
    }
    let status = u16::from_le_bytes([payload[0], payload[1]]);
    let err_tbl = r32(payload, 20);
    let scd_base = r32(payload, 40);
    Some((status == MVM_ALIVE_STATUS_OK, scd_base, err_tbl))
}

/// Build an MVM `NVM_ACCESS_CMD` (`0x88`, 8 bytes) reading `len` bytes from `sec_type`.
pub fn build_nvm_read_cmd(sec_type: u16, offset: u16, len: u16) -> Vec<u8> {
    let mut b = vec![0u8; 8];
    b[0] = 0; // op_code: READ = 0
    b[1] = 0; // target: CACHE = 0
    b[2..4].copy_from_slice(&sec_type.to_le_bytes());
    b[4..6].copy_from_slice(&offset.to_le_bytes());
    b[6..8].copy_from_slice(&len.to_le_bytes());
    b
}

/// Parse the 6-byte hardware MAC address from Intel 7265 `NVM_SECTION_TYPE_HW` (section 0)
/// at word offset `0x15..0x17` (byte offsets `0x2A..0x30`, big-endian byte order per 16-bit word).
pub fn parse_nvm_hw_mac(hw_section: &[u8]) -> Option<[u8; 6]> {
    if hw_section.len() < 0x30 {
        return None;
    }
    let mac = [
        hw_section[0x2B],
        hw_section[0x2A],
        hw_section[0x2D],
        hw_section[0x2C],
        hw_section[0x2F],
        hw_section[0x2E],
    ];
    if mac == [0; 6] || mac == [0xFF; 6] {
        return None;
    }
    Some(mac)
}

/// Build an MVM `PHY_CONFIGURATION_CMD` (`0x6A`, 12 bytes).
pub fn build_phy_cfg_cmd(phy_cfg: u32, calib: DefCalib) -> Vec<u8> {
    let mut b = vec![0u8; 12];
    b[0..4].copy_from_slice(&phy_cfg.to_le_bytes());
    b[4..8].copy_from_slice(&calib.flow_trigger.to_le_bytes());
    b[8..12].copy_from_slice(&calib.event_trigger.to_le_bytes());
    b
}

/// Build an MVM `BT_CONFIG` (`0x9B`, 8 bytes) enabling Wi-Fi priority mode (`IWM_BT_COEX_WIFI`).
pub fn build_bt_coex_cmd() -> Vec<u8> {
    let mut b = vec![0u8; 8];
    b[0..4].copy_from_slice(&3u32.to_le_bytes()); // BT_COEX_WIFI
    b[4..8].copy_from_slice(&(1u32 << 4).to_le_bytes()); // BT_COEX_HIGH_BAND_RET
    b
}

/// Build an MVM `REPLY_SF_CFG_CMD` (`0xD1`, 92 bytes; `SF_INIT_OFF = 3` disables Smart FIFO
/// RX buffering, `SF_FULL_ON = 1` enables it with valid watermarks and aging/idle timeouts).
pub fn build_sf_cfg_cmd(state: u32) -> Vec<u8> {
    let mut b = vec![0u8; 92];
    b[0..4].copy_from_slice(&state.to_le_bytes());
    // `watermark[2]`: LONG_DELAY_ON (4096 B), FULL_ON (4096 B)
    b[4..8].copy_from_slice(&4096u32.to_le_bytes());
    b[8..12].copy_from_slice(&4096u32.to_le_bytes());
    // `long_delay_timeouts[5][2]` at offsets 12..52: 1,000,000 us (1 s)
    for i in 0..10usize {
        let off = 12 + i * 4;
        b[off..off + 4].copy_from_slice(&1_000_000u32.to_le_bytes());
    }
    // `full_on_timeouts[5][2]` at offsets 52..92: (aging_us, idle_us) per scenario
    let full_on: [(u32, u32); 5] = [
        (2016, 320),   // single unicast
        (2016, 320),   // aggregated unicast
        (10016, 2016), // multicast
        (2016, 320),   // BA response
        (2016, 320),   // TX response
    ];
    for (s, &(aging, idle)) in full_on.iter().enumerate() {
        let off = 52 + s * 8;
        b[off..off + 4].copy_from_slice(&aging.to_le_bytes());
        b[off + 4..off + 8].copy_from_slice(&idle.to_le_bytes());
    }
    b
}

/// Build an MVM `MAC_PM_POWER_TABLE` (`0xA9`, 38 bytes) disabling MAC power save (always-awake
/// CAM mode) while configuring the required firmware keep-alive period in seconds.
pub fn build_mac_power_cmd(mac_id: u32, keep_alive_secs: u16) -> Vec<u8> {
    let mut b = vec![0u8; 38];
    b[0..4].copy_from_slice(&mac_id.to_le_bytes()); // id_and_color
    b[4..6].copy_from_slice(&0u16.to_le_bytes()); // flags = 0 (PM disabled, CAM awake)
    b[6..8].copy_from_slice(&keep_alive_secs.max(10).to_le_bytes());
    b
}

/// Ordered 802.11n HT20 TX rate-selection profiles for closed-loop MVM `LQ_CMD` adaptation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxRateProfile {
    Mimo15Sgi,
    Mimo14Sgi,
    Mimo13Sgi,
    Mimo12,
    Siso7Sgi,
    Siso6Sgi,
    Siso5,
}

impl TxRateProfile {
    pub fn step_down(self) -> Option<Self> {
        match self {
            Self::Mimo15Sgi => Some(Self::Mimo14Sgi),
            Self::Mimo14Sgi => Some(Self::Mimo13Sgi),
            Self::Mimo13Sgi => Some(Self::Mimo12),
            Self::Mimo12 => Some(Self::Siso7Sgi),
            Self::Siso7Sgi => Some(Self::Siso6Sgi),
            Self::Siso6Sgi => Some(Self::Siso5),
            Self::Siso5 => None,
        }
    }

    pub fn step_up(self, allow_mimo: bool) -> Option<Self> {
        match self {
            Self::Mimo15Sgi => None,
            Self::Mimo14Sgi => Some(Self::Mimo15Sgi),
            Self::Mimo13Sgi => Some(Self::Mimo14Sgi),
            Self::Mimo12 => Some(Self::Mimo13Sgi),
            Self::Siso7Sgi => if allow_mimo { Some(Self::Mimo12) } else { None },
            Self::Siso6Sgi => Some(Self::Siso7Sgi),
            Self::Siso5 => Some(Self::Siso6Sgi),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Mimo15Sgi => "MCS15-SGI",
            Self::Mimo14Sgi => "MCS14-SGI",
            Self::Mimo13Sgi => "MCS13-SGI",
            Self::Mimo12 => "MCS12",
            Self::Siso7Sgi => "MCS7-SGI",
            Self::Siso6Sgi => "MCS6-SGI",
            Self::Siso5 => "MCS5",
        }
    }
}

/// Build an MVM `LQ_CMD` (`0x4E`, 88 bytes) populating the firmware TX rate-scaling retry table
/// for `sta_id` starting from `profile`, with optional RTS/CTS protection (`use_rts`) and
/// HT LDPC coding (`use_ldpc`). Keeps MIMO and SISO HT entries strictly separated per Intel 7265
/// firmware rules and configures hardware TX A-MPDU aggregation (`agg_frame_cnt_limit = 63`).
#[allow(clippy::too_many_arguments)]
pub fn build_lq_cmd_profile(
    sta_id: u8,
    is_5ghz: bool,
    tx_chains: u32,
    use_ht: bool,
    profile: TxRateProfile,
    use_rts: bool,
    use_ldpc: bool,
) -> Vec<u8> {
    const HT_MSK: u32 = 1 << 8;
    const CCK_MSK: u32 = 1 << 9;
    const SGI_MSK: u32 = 1 << 13;
    const ANT_A_MSK: u32 = 1 << 14;
    const ANT_AB_MSK: u32 = 3 << 14;
    const LDPC_MSK: u32 = 1 << 27;
    const RTS_REQ_MSK: u32 = 1 << 30;
    // 802.11a/g OFDM PLCPs (54, 48, 36, 24, 18, 12, 9, 6 Mbps)
    const OFDM_PLCPS: [u32; 8] = [3, 1, 11, 9, 7, 5, 15, 13];
    // 802.11b CCK PLCPs (11, 5.5, 2, 1 Mbps)
    const CCK_PLCPS: [u32; 4] = [110, 55, 20, 10];

    let hw_mimo = (tx_chains & 0x3) == 0x3;
    let eff_profile = if !hw_mimo {
        match profile {
            TxRateProfile::Mimo15Sgi
            | TxRateProfile::Mimo14Sgi
            | TxRateProfile::Mimo13Sgi
            | TxRateProfile::Mimo12 => TxRateProfile::Siso7Sgi,
            other => other,
        }
    } else {
        profile
    };
    let is_mimo_profile = matches!(
        eff_profile,
        TxRateProfile::Mimo15Sgi
            | TxRateProfile::Mimo14Sgi
            | TxRateProfile::Mimo13Sgi
            | TxRateProfile::Mimo12
    );

    let mut b = vec![0u8; 88];
    b[0] = sta_id;
    if use_rts {
        b[4] = 1; // IWM_LQ_FLAG_USE_RTS_MSK
    }
    b[6] = 1; // single_stream_ant_msk = ANT_A
    b[7] = (tx_chains as u8 & 0x3).max(1); // dual_stream_ant_msk
    // `initial_rate_index[4]` at 8..12 = 0 (start at highest entry in `rs_table`)
    b[12..14].copy_from_slice(&4000u16.to_le_bytes()); // agg_time_limit (4 ms)
    b[14] = 6; // agg_disable_start_th (stay aggregated across top 6 retry entries)
    b[15] = if use_ht { 0x3F } else { 1 }; // agg_frame_cnt_limit (63 for HT A-MPDU)

    let ht_extra = (if use_ldpc { LDPC_MSK } else { 0 }) | (if use_rts { RTS_REQ_MSK } else { 0 });
    let mut rs = [0u32; 16];
    let mut idx = 0usize;
    let lowest_basic = if is_5ghz {
        13 | ANT_A_MSK // 6 Mbps OFDM
    } else {
        10 | CCK_MSK | ANT_A_MSK // 1 Mbps CCK
    };
    let mut mimo_delim = 0u8;

    if use_ht {
        let ht_entries: &[(u32, bool)] = match eff_profile {
            TxRateProfile::Mimo15Sgi => &[
                (15, true), (14, true), (15, false), (14, false), (13, false),
                (12, false), (11, false), (10, false), (8, false),
            ],
            TxRateProfile::Mimo14Sgi => &[
                (14, true), (13, true), (14, false), (13, false), (12, false),
                (11, false), (10, false), (9, false), (8, false),
            ],
            TxRateProfile::Mimo13Sgi => &[
                (13, true), (12, true), (13, false), (12, false), (11, false),
                (10, false), (9, false), (8, false),
            ],
            TxRateProfile::Mimo12 => &[
                (12, true), (12, false), (11, false), (10, false), (9, false), (8, false),
            ],
            TxRateProfile::Siso7Sgi => &[
                (7, true), (6, true), (7, false), (6, false), (5, false),
                (4, false), (3, false), (2, false), (1, false), (0, false),
            ],
            TxRateProfile::Siso6Sgi => &[
                (6, true), (5, true), (6, false), (5, false), (4, false),
                (3, false), (2, false), (1, false), (0, false),
            ],
            TxRateProfile::Siso5 => &[
                (5, true), (5, false), (4, false), (3, false), (2, false), (1, false), (0, false),
            ],
        };
        let ant_msk = if is_mimo_profile { ANT_AB_MSK } else { ANT_A_MSK };
        for &(mcs, sgi) in ht_entries {
            if idx >= 16 {
                break;
            }
            rs[idx] = mcs | HT_MSK | ant_msk | ht_extra | if sgi { SGI_MSK } else { 0 };
            idx += 1;
        }
        if is_mimo_profile {
            mimo_delim = idx as u8;
        }
        let legacy_tail: [u32; 5] = [
            9 | ANT_A_MSK,  // 24 Mbps OFDM
            7 | ANT_A_MSK,  // 18 Mbps OFDM
            5 | ANT_A_MSK,  // 12 Mbps OFDM
            15 | ANT_A_MSK, // 9 Mbps OFDM
            13 | ANT_A_MSK, // 6 Mbps OFDM
        ];
        for &leg in &legacy_tail {
            if idx >= 16 {
                break;
            }
            rs[idx] = leg;
            idx += 1;
        }
        while idx < 16 {
            rs[idx] = lowest_basic;
            idx += 1;
        }
    } else {
        for &p in &OFDM_PLCPS {
            rs[idx] = p | ANT_A_MSK;
            idx += 1;
        }
        if !is_5ghz {
            for &p in &CCK_PLCPS {
                rs[idx] = p | CCK_MSK | ANT_A_MSK;
                idx += 1;
            }
        }
        let lowest = rs[idx - 1];
        while idx < 16 {
            rs[idx] = lowest;
            idx += 1;
        }
    }
    b[5] = mimo_delim;
    for (i, &entry) in rs.iter().enumerate() {
        let off = 20 + i * 4;
        b[off..off + 4].copy_from_slice(&entry.to_le_bytes());
    }
    b
}

/// Build an MVM `LQ_CMD` (`0x4E`, 88 bytes) populating the firmware TX rate-scaling retry table
/// for `sta_id` starting at the highest supported HT/legacy rate.
pub fn build_lq_cmd_ex(
    sta_id: u8,
    is_5ghz: bool,
    tx_chains: u32,
    use_ht: bool,
    use_prot: bool,
) -> Vec<u8> {
    build_lq_cmd_profile(
        sta_id,
        is_5ghz,
        tx_chains,
        use_ht,
        TxRateProfile::Mimo15Sgi,
        use_prot,
        false,
    )
}

/// Build an MVM `LQ_CMD` (`0x4E`, 88 bytes) in legacy OFDM/CCK mode.
pub fn build_lq_cmd(sta_id: u8, is_5ghz: bool, tx_chains: u32) -> Vec<u8> {
    build_lq_cmd_ex(sta_id, is_5ghz, tx_chains, false, false)
}

/// Build an MVM `TX_ANT_CONFIGURATION_CMD` (`0x98`, 4 bytes).
pub fn build_tx_ant_cfg_cmd(valid_tx_ant: u32) -> Vec<u8> {
    valid_tx_ant.to_le_bytes().to_vec()
}

/// Build an MVM `PHY_DB_CMD` (`0x6C`, `4 + data.len()` bytes) to replay calibration results.
pub fn build_phy_db_cmd(section_type: u16, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(4 + data.len());
    b.extend_from_slice(&section_type.to_le_bytes());
    b.extend_from_slice(&(data.len() as u16).to_le_bytes());
    b.extend_from_slice(data);
    b
}

/// Build an MVM `DQA_ENABLE_CMD` (wide command: `group = 5`, `opcode = 0`, 4 bytes).
pub fn build_dqa_enable_cmd(cmd_queue: u32) -> Vec<u8> {
    cmd_queue.to_le_bytes().to_vec()
}

/// Build an MVM `SCD_QUEUE_CFG` (`0x1D`, 12 bytes) command enabling/disabling a DQA TX queue,
/// supporting both non-aggregated queues and TX A-MPDU aggregation queues (`aggregate = true`).
pub fn build_scd_txq_cfg_cmd_ex(
    sta_id: u8,
    tid: u8,
    scd_queue: u8,
    enable: bool,
    aggregate: bool,
    tx_fifo: u8,
    ssn: u16,
) -> Vec<u8> {
    let mut b = vec![0u8; 12];
    b[0] = 0; // token
    b[1] = sta_id;
    b[2] = tid;
    b[3] = scd_queue;
    b[4] = u8::from(enable);
    b[5] = u8::from(aggregate);
    b[6] = tx_fifo;
    b[7] = SCD_FRAME_LIMIT as u8;
    b[8..10].copy_from_slice(&(ssn & 0x0FFF).to_le_bytes());
    b
}

/// Build an MVM `SCD_QUEUE_CFG` (`0x1D`, 12 bytes) command for a non-aggregated DQA TX queue.
pub fn build_scd_txq_cfg_cmd(
    sta_id: u8,
    tid: u8,
    scd_queue: u8,
    enable: bool,
    tx_fifo: u8,
) -> Vec<u8> {
    build_scd_txq_cfg_cmd_ex(sta_id, tid, scd_queue, enable, false, tx_fifo, 0)
}

/// Build an MVM `POWER_TABLE_CMD` (`0x77`, 4 bytes) keeping radio awake (`flags = 0`).
pub fn build_power_table_cmd(enable_ps: bool) -> Vec<u8> {
    let mut b = vec![0u8; 4];
    if enable_ps {
        b[0..2].copy_from_slice(&1u16.to_le_bytes());
    }
    b
}

/// Build an MVM `REPLY_BEACON_FILTERING_CMD` (`0xD2`, 44 bytes, all zeros = disabled).
pub fn build_beacon_filter_disable_cmd() -> Vec<u8> {
    vec![0u8; 44]
}

/// Build an MVM `MCC_UPDATE_CMD` (`0xC8`, 28 bytes for v2 API or 4 bytes for v1) for LAR init.
pub fn build_mcc_update_cmd(mcc_ascii: [u8; 2], v2: bool) -> Vec<u8> {
    let mut b = vec![0u8; if v2 { 28 } else { 4 }];
    let mcc = ((mcc_ascii[0] as u16) << 8) | (mcc_ascii[1] as u16);
    b[0..2].copy_from_slice(&mcc.to_le_bytes());
    b[2] = if v2 { 0x10 } else { 0x00 }; // GET_CURRENT (v2) vs OLD_FW (v1)
    b
}

/// Build an MVM `MCAST_FILTER_CMD` (`0xD0`, 12 bytes) allowing multicast/broadcast from `bssid`.
pub fn build_mcast_filter_pass_all_cmd(bssid: [u8; 6]) -> Vec<u8> {
    let mut b = vec![0u8; 12];
    b[0] = 1; // filter_own
    b[1] = 0; // port_id
    b[2] = 0; // count
    b[3] = 1; // pass_all
    b[4..10].copy_from_slice(&bssid);
    b
}

/// Build an MVM `TIME_QUOTA_CMD` (`0x2C`, 48 bytes, v1) granting 100% airtime (`128`) to `binding_id`.
pub fn build_time_quota_cmd(binding_id: u32, active: bool) -> Vec<u8> {
    let mut b = vec![0u8; 48];
    for slot in 0..4usize {
        b[slot * 12..slot * 12 + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }
    b[0..4].copy_from_slice(&binding_id.to_le_bytes());
    let quota: u32 = if active { 128 } else { 0 };
    b[4..8].copy_from_slice(&quota.to_le_bytes());
    b
}

/// Build an MVM `PHY_CONTEXT_CMD` (`0x08`, 36 bytes, VER_1) for 20 MHz operation on `channel`.
pub fn build_phy_context_cmd(
    id: u32,
    action: u32,
    channel: u8,
    tx_chains: u32,
    rx_chains: u32,
) -> Vec<u8> {
    let mut b = vec![0u8; 36];
    b[0..4].copy_from_slice(&id.to_le_bytes());
    b[4..8].copy_from_slice(&action.to_le_bytes());
    b[8..12].copy_from_slice(&0u32.to_le_bytes()); // apply_time = immediate
    b[12..16].copy_from_slice(&0u32.to_le_bytes()); // tx_param_color
    // `iwm_fw_channel_info_v1` (4 bytes): band (0=5GHz, 1=2.4GHz), channel, width=0 (20MHz), ctrl_pos=0
    b[16] = if channel <= 14 { 1 } else { 0 };
    b[17] = channel;
    b[18] = 0; // 20 MHz
    b[19] = 0; // CTRL_POS_1_BELOW
    // `txchain_info`: valid TX antenna bitmask; `rxchain_info`: valid<<1 | idle<<10 | active<<12
    // Keep both RX chains active during idle (`idle == active == 2` on 2x2 MIMO), matching OpenBSD
    // `iwm_run()`, so incoming MIMO A-MPDU preambles never drop their leading subframes.
    let tx_val = tx_chains & 0x7;
    let rx_active = (rx_chains & 0x7).count_ones().clamp(1, 2);
    let rx_val = ((rx_chains & 0x7) << 1) | (rx_active << 10) | (rx_active << 12);
    b[20..24].copy_from_slice(&tx_val.to_le_bytes());
    b[24..28].copy_from_slice(&rx_val.to_le_bytes());
    b
}

/// Build an MVM `BINDING_CONTEXT_CMD` (`0x2B`, 24 bytes, v1 with `MAX_MACS_IN_BINDING = 3`)
/// linking `mac_id` to `phy_id`.
pub fn build_binding_cmd(binding_id: u32, action: u32, mac_id: u32, phy_id: u32) -> Vec<u8> {
    let mut b = vec![0u8; 24];
    b[0..4].copy_from_slice(&binding_id.to_le_bytes());
    b[4..8].copy_from_slice(&action.to_le_bytes());
    b[8..12].copy_from_slice(&mac_id.to_le_bytes());
    b[12..16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    b[16..20].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    b[20..24].copy_from_slice(&phy_id.to_le_bytes());
    b
}

/// Build an MVM `SCAN_OFFLOAD_REQUEST_CMD` (`0x51`) LMAC active/passive scan command
/// matching `iwm_lmac_scan` (`764 + n_scan_channels * 12 + 528` bytes).
pub fn build_lmac_scan_cmd(
    src_mac: [u8; 6],
    ssid: &str,
    channels: &[u8],
    n_scan_channels: usize,
    rx_chains: u32,
) -> Vec<u8> {
    const HDR_LEN: usize = 764;
    const CHAN_STRIDE: usize = 12;
    const PROBE_REQ_LEN: usize = 528; // 4 x 4B segment headers + 512B buffer
    let total = HDR_LEN + n_scan_channels * CHAN_STRIDE + PROBE_REQ_LEN;
    let mut b = vec![0u8; total];

    let n_ch = channels.len().min(n_scan_channels);
    b[4] = n_ch as u8;
    b[5] = 15; // active_dwell (TUs)
    b[6] = 110; // passive_dwell (TUs)
    b[7] = 44; // fragmented_dwell
    b[8] = 90; // extended_dwell

    let rx_ant = (rx_chains & 0x7).max(1) as u16;
    let rx_sel: u16 = 0x1 | (rx_ant << 1) | (rx_ant << 4) | (rx_ant << 7);
    b[10..12].copy_from_slice(&rx_sel.to_le_bytes());

    // PASS_ALL(1) | PRE_CONNECTION(4) | ITER_COMPLETE(8) | EXTENDED_DWELL(128)
    let mut scan_flags: u32 = (1 << 0) | (1 << 3) | (1 << 7);
    if !ssid.is_empty() {
        scan_flags |= 1 << 2; // PRE_CONNECTION
    } else {
        scan_flags |= 1 << 1; // PASSIVE
    }
    b[12..16].copy_from_slice(&scan_flags.to_le_bytes());
    b[24..28].copy_from_slice(&1u32.to_le_bytes()); // PHY_BAND_24 (1) | PHY_BAND_5 (0)
    b[28..32].copy_from_slice(&(MAC_FILTER_ACCEPT_GRP | MAC_FILTER_IN_BEACON).to_le_bytes());

    // `tx_cmd[0]` (2.4 GHz) at offset 32, `tx_cmd[1]` (5 GHz) at offset 44.
    let tx_flags: u32 = (1 << 12) | (1 << 13); // BT_DIS | SEQ_CTL
    let rate_2g: u32 = 0x0Du32 | (1 << 14); // 6 Mbps OFDM, Ant A (or 1M CCK)
    let rate_5g: u32 = 0x0Du32 | (1 << 14);
    b[32..36].copy_from_slice(&tx_flags.to_le_bytes());
    b[36..40].copy_from_slice(&rate_2g.to_le_bytes());
    b[40] = AUX_STA_ID;
    b[44..48].copy_from_slice(&tx_flags.to_le_bytes());
    b[48..52].copy_from_slice(&rate_5g.to_le_bytes());
    b[52] = AUX_STA_ID;

    // `direct_scan[0]` at offset 56 (id=0, len, ssid[32]).
    if !ssid.is_empty() {
        let sb = ssid.as_bytes();
        let slen = sb.len().min(32);
        b[56] = 0; // ELEMID_SSID
        b[57] = slen as u8;
        b[58..58 + slen].copy_from_slice(&sb[..slen]);
    }

    b[736..740].copy_from_slice(&2u32.to_le_bytes()); // SCAN_PRIORITY_HIGH
    b[740..744].copy_from_slice(&1u32.to_le_bytes()); // iter_num = 1
    // `schedule[0]` at 748: delay=0, iterations=1, full_scan_mul=1
    b[750] = 1;
    b[751] = 1;
    // `channel_opt[0..2]` at 756: non_ebs_ratio = 1
    b[758..760].copy_from_slice(&1u16.to_le_bytes());
    b[762..764].copy_from_slice(&1u16.to_le_bytes());

    // Channel list (`iwm_scan_channel_cfg_lmac[n_scan_channels]`) starting at offset 764.
    let ch_flags: u32 = (1 << 28) | if !ssid.is_empty() { 1 << 1 } else { 0 };
    for (i, &ch) in channels.iter().take(n_ch).enumerate() {
        let off = HDR_LEN + i * CHAN_STRIDE;
        b[off..off + 4].copy_from_slice(&ch_flags.to_le_bytes());
        b[off + 4..off + 6].copy_from_slice(&(ch as u16).to_le_bytes());
        b[off + 6..off + 8].copy_from_slice(&1u16.to_le_bytes()); // iter_count = 1
    }

    // `iwm_scan_probe_req_v1` at `HDR_LEN + n_scan_channels * CHAN_STRIDE`.
    let preq = HDR_LEN + n_scan_channels * CHAN_STRIDE;
    let pbuf = preq + 16;
    // 24-byte 802.11 Probe Request MAC header + 2-byte empty SSID IE (FW inserts SSID)
    b[pbuf] = 0x40; // Probe Request
    b[pbuf + 1] = 0x00;
    b[pbuf + 4..pbuf + 10].copy_from_slice(&[0xFF; 6]);
    b[pbuf + 10..pbuf + 16].copy_from_slice(&src_mac);
    b[pbuf + 16..pbuf + 22].copy_from_slice(&[0xFF; 6]);
    b[pbuf + 24] = 0; // SSID tag
    b[pbuf + 25] = 0; // len 0
    // `mac_header`: offset=0, len=26
    b[preq..preq + 2].copy_from_slice(&0u16.to_le_bytes());
    b[preq + 2..preq + 4].copy_from_slice(&26u16.to_le_bytes());

    // `band_data[0]` (2.4 GHz supported + extended rates) at offset 26
    let rates_2g: [u8; 16] = [
        1, 8, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24, 50, 4, 0x30, 0x48, 0x60, 0x6C,
    ];
    b[pbuf + 26..pbuf + 26 + rates_2g.len()].copy_from_slice(&rates_2g);
    b[preq + 4..preq + 6].copy_from_slice(&26u16.to_le_bytes());
    b[preq + 6..preq + 8].copy_from_slice(&(rates_2g.len() as u16).to_le_bytes());

    // `band_data[1]` (5 GHz supported rates) at offset 42
    let rates_5g: [u8; 10] = [1, 8, 0x8C, 0x12, 0x98, 0x24, 0xB0, 0x48, 0x60, 0x6C];
    let off5 = 26 + rates_2g.len();
    b[pbuf + off5..pbuf + off5 + rates_5g.len()].copy_from_slice(&rates_5g);
    b[preq + 8..preq + 10].copy_from_slice(&(off5 as u16).to_le_bytes());
    b[preq + 10..preq + 12].copy_from_slice(&(rates_5g.len() as u16).to_le_bytes());

    // `common_data`: empty
    let offc = off5 + rates_5g.len();
    b[preq + 12..preq + 14].copy_from_slice(&(offc as u16).to_le_bytes());
    b[preq + 14..preq + 16].copy_from_slice(&0u16.to_le_bytes());
    b
}

/// Configuration for an MVM `MAC_CONTEXT_CMD` (`0x28`, 148 bytes).
#[derive(Debug, Clone, Copy)]
pub struct MacContextCfg {
    pub mac_id: u32,
    pub action: u32,
    pub node_mac: [u8; 6],
    pub bssid: [u8; 6],
    pub associated: bool,
    pub has_ht: bool,
    pub erp_use_prot: bool,
    pub ht_prot_mode: u8,
    pub aid: u16,
    pub beacon_interval: u16,
    pub scan_listen: bool,
}

/// Build an MVM `MAC_CONTEXT_CMD` (`0x28`, 148 bytes) for a BSS Station (`FW_MAC_TYPE_BSS_STA = 5`).
pub fn build_mac_context_cmd(cfg: MacContextCfg) -> Vec<u8> {
    let mut b = vec![0u8; 148];
    b[0..4].copy_from_slice(&cfg.mac_id.to_le_bytes());
    b[4..8].copy_from_slice(&cfg.action.to_le_bytes());
    b[8..12].copy_from_slice(&5u32.to_le_bytes()); // FW_MAC_TYPE_BSS_STA = 5
    b[12..16].copy_from_slice(&0u32.to_le_bytes()); // TSF_ID_A = 0
    b[16..22].copy_from_slice(&cfg.node_mac);
    b[24..30].copy_from_slice(&cfg.bssid);
    b[32..36].copy_from_slice(&0x0Fu32.to_le_bytes()); // cck_rates
    b[36..40].copy_from_slice(&0xFFu32.to_le_bytes()); // ofdm_rates
    let mut prot_flags: u32 = 0;
    if cfg.erp_use_prot {
        prot_flags |= 1 << 3; // IWM_MAC_PROT_FLG_TGG_PROTECT
    }
    if cfg.has_ht && (cfg.ht_prot_mode == 1 || cfg.ht_prot_mode == 3) {
        prot_flags |= (1 << 23) | (1 << 30); // IWM_MAC_PROT_FLG_HT_PROT | IWM_MAC_PROT_FLG_SELF_CTS_EN
    }
    b[40..44].copy_from_slice(&prot_flags.to_le_bytes()); // protection_flags
    b[44..48].copy_from_slice(&0u32.to_le_bytes()); // cck_short_preamble
    b[48..52].copy_from_slice(&0x10u32.to_le_bytes()); // IWM_MAC_FLG_SHORT_SLOT (1 << 4)

    // Match OpenBSD `iwm_mac_ctxt_cmd`: accept group frames and beacons prior to association.
    // Without hardware keys installed via `ADD_STA_KEY`, protected frames pass through intact
    // for software AES-CCMP decryption.
    let mut filter_flags = MAC_FILTER_ACCEPT_GRP;
    if !cfg.associated {
        filter_flags |= MAC_FILTER_IN_BEACON;
    }
    if cfg.scan_listen {
        filter_flags |= MAC_FILTER_IN_CONTROL_AND_MGMT;
    }
    b[52..56].copy_from_slice(&filter_flags.to_le_bytes());

    // `qos_flags` at offset 56: enable WMM EDCA (`1 << 0`) and 802.11n HT (`1 << 1`, TGN) once associated.
    if cfg.associated {
        let qos_flags: u32 = 1 | if cfg.has_ht { 1 << 1 } else { 0 };
        b[56..60].copy_from_slice(&qos_flags.to_le_bytes());
    }

    // Populate default EDCA parameters for TX FIFOs 0..4 (BK=0, BE=1, VI=2, VO=3) at offset 60.
    let edca: [(u16, u16, u8, u16); 4] = [
        (15, 1023, 7, 0),    // FIFO 0: BK
        (15, 1023, 3, 0),    // FIFO 1: BE
        (7, 15, 2, 3008),    // FIFO 2: VI
        (3, 7, 2, 1504),     // FIFO 3: VO
    ];
    for (txf, &(cw_min, cw_max, aifsn, txop)) in edca.iter().enumerate() {
        let off = 60 + txf * 8;
        b[off..off + 2].copy_from_slice(&cw_min.to_le_bytes());
        b[off + 2..off + 4].copy_from_slice(&cw_max.to_le_bytes());
        b[off + 4] = aifsn;
        b[off + 5] = 1u8 << txf;
        b[off + 6..off + 8].copy_from_slice(&txop.to_le_bytes());
    }

    // `iwm_mac_data_sta` starts at byte offset 100 (right after `qos_flags(4) + ac[5](40)`).
    if cfg.associated {
        let bi = (cfg.beacon_interval.max(100)) as u32;
        let recip = 0xFFFF_FFFFu32 / bi;
        b[100..104].copy_from_slice(&1u32.to_le_bytes()); // is_assoc
        b[104..108].copy_from_slice(&0u32.to_le_bytes()); // dtim_time
        b[116..120].copy_from_slice(&bi.to_le_bytes()); // bi
        b[120..124].copy_from_slice(&recip.to_le_bytes()); // bi_reciprocal
        b[124..128].copy_from_slice(&bi.to_le_bytes()); // dtim_interval (dtim_period=1)
        b[128..132].copy_from_slice(&recip.to_le_bytes()); // dtim_reciprocal
        b[132..136].copy_from_slice(&1u32.to_le_bytes()); // listen_interval = 1 (always awake)
        b[136..140].copy_from_slice(&(cfg.aid as u32).to_le_bytes()); // assoc_id
    }
    b
}

/// Build an MVM `ADD_STA` (`0x18`, 44 bytes, v7 layout) command with explicit HT/MIMO flags,
/// `tid_disable_tx` bitmask (`0xFFFF` = no TX A-MPDU, `!(1<<tid)` = TX A-MPDU on `tid`), and `assoc_id`.
#[allow(clippy::too_many_arguments)]
pub fn build_add_sta_ht_cmd(
    sta_id: u8,
    mac_id: u32,
    addr: [u8; 6],
    tfd_queue_msk: u32,
    tid_disable_tx: u16,
    assoc_id: u16,
    use_ht: bool,
    mimo_2x2: bool,
    max_ampdu_exp: u8,
    mpdu_spacing: u8,
    update: bool,
) -> Vec<u8> {
    let mut b = vec![0u8; 44];
    b[0] = u8::from(update); // add_modify: 0=ADD, 1=MODIFY
    b[1] = 0; // awake_acs
    b[2..4].copy_from_slice(&tid_disable_tx.to_le_bytes());
    b[4..8].copy_from_slice(&mac_id.to_le_bytes());
    if !update {
        b[8..14].copy_from_slice(&addr);
    }
    b[16] = sta_id;
    let mut flags: u32 = 0;
    let mut mask: u32 = (0x3 << 26) | (0x3 << 28); // FAT_EN_MSK | MIMO_EN_MSK
    if update {
        // Exact `IWM_STA_MODIFY_*` bitmasks (`if_iwmreg.h`):
        // TID_DISABLE_TX (`1 << 1`) | QUEUES (`1 << 7`).
        b[17] = (1 << 1) | (1 << 7);
        if use_ht {
            // MAX_AGG_SIZE (`(exp & 3) << 19`) | AGG_MPDU_DENS (`(dens & 7) << 23`) | FAT_EN_20MHZ
            mask |= (0x7 << 19) | (0x7 << 23);
            flags |= (u32::from(max_ampdu_exp & 0x3) << 19) | (u32::from(mpdu_spacing & 0x7) << 23);
            if mimo_2x2 {
                flags |= 1 << 28; // IWM_STA_FLG_MIMO_EN_MIMO2
            }
        }
    }
    b[20..24].copy_from_slice(&flags.to_le_bytes());
    b[24..28].copy_from_slice(&mask.to_le_bytes());
    b[36..38].copy_from_slice(&(assoc_id & 0x07FF).to_le_bytes());
    b[40..44].copy_from_slice(&tfd_queue_msk.to_le_bytes());
    b
}

/// Build an MVM `ADD_STA` (`0x18`, 44 bytes, v7 layout) command.
pub fn build_add_sta_cmd(
    sta_id: u8,
    mac_id: u32,
    addr: [u8; 6],
    tfd_queue_msk: u32,
    update: bool,
) -> Vec<u8> {
    build_add_sta_ht_cmd(sta_id, mac_id, addr, tfd_queue_msk, 0xFFFF, 0, true, true, 3, 5, update)
}

/// Build an MVM `ADD_STA` MODIFY command registering (`add = true`) or removing (`add = false`)
/// an RX Immediate Block Ack (A-MPDU) session on `tid` starting at sequence number `ssn`.
pub fn build_add_sta_rx_ba_cmd(
    sta_id: u8,
    mac_id: u32,
    tid: u8,
    ssn: u16,
    add: bool,
) -> Vec<u8> {
    let mut b = vec![0u8; 44];
    b[0] = 1; // MODIFY
    b[4..8].copy_from_slice(&mac_id.to_le_bytes());
    b[16] = sta_id;
    if add {
        b[17] = 1 << 3; // STA_MODIFY_ADD_BA_TID
        b[28] = tid & 0x0F;
        b[30..32].copy_from_slice(&(ssn & 0x0FFF).to_le_bytes());
    } else {
        b[17] = 1 << 4; // STA_MODIFY_REMOVE_BA_TID
        b[29] = tid & 0x0F;
    }
    b
}

/// Build an MVM `ADD_STA_KEY` (`0x17`, 64 B v1 or 76 B v2) command installing a 16-byte
/// unicast AES-CCMP pairwise temporal key (`tk`) into Intel 7265 hardware crypto storage.
pub fn build_add_sta_key_ccmp_cmd(
    sta_id: u8,
    key_id: u8,
    tk: &[u8; 16],
    v2_layout: bool,
) -> Vec<u8> {
    // `struct iwm_add_sta_key_common` (52 bytes) + 12 bytes (v1) or 24 bytes (v2).
    let mut b = vec![0u8; if v2_layout { 76 } else { 64 }];
    b[0] = sta_id;
    b[1] = 0; // key_offset = 0 (unicast PTK slot)
    // IWM_STA_KEY_FLG_CCM (2) | IWM_STA_KEY_FLG_WEP_KEY_MAP (1<<3) | (key_id << 8)
    let key_flags: u16 = 2 | (1 << 3) | ((u16::from(key_id & 3)) << 8);
    b[2..4].copy_from_slice(&key_flags.to_le_bytes());
    b[4..20].copy_from_slice(tk);
    b
}

/// Build an MVM `REMOVE_STA` (`0x19`, 4 bytes) command.
pub fn build_rm_sta_cmd(sta_id: u8) -> Vec<u8> {
    vec![sta_id, 0, 0, 0]
}

/// Build an MVM `TIME_EVENT_CMD` (`0x29`, 36 bytes) protecting channel access for `duration_tu`.
pub fn build_time_event_cmd(mac_id: u32, duration_tu: u32) -> Vec<u8> {
    let mut b = vec![0u8; 36];
    b[0..4].copy_from_slice(&mac_id.to_le_bytes());
    b[4..8].copy_from_slice(&FW_CTXT_ACTION_ADD.to_le_bytes());
    b[8..12].copy_from_slice(&0u32.to_le_bytes()); // TE_BSS_STA_AGGRESSIVE_ASSOC = 0
    b[12..16].copy_from_slice(&0u32.to_le_bytes()); // apply_time = immediate
    b[16..20].copy_from_slice(&50u32.to_le_bytes()); // max_delay
    b[20..24].copy_from_slice(&0u32.to_le_bytes()); // depends_on
    b[24..28].copy_from_slice(&1u32.to_le_bytes()); // interval
    b[28..32].copy_from_slice(&duration_tu.to_le_bytes()); // duration (TUs)
    b[32] = 1; // repeat = 1
    b[33] = 0; // max_frags = NONE
    // Policy: NOTIF_HOST_EVENT_START(1) | NOTIF_HOST_EVENT_END(2) | START_IMMEDIATELY(1<<11)
    b[34..36].copy_from_slice(&0x0803u16.to_le_bytes());
    b
}

/// Build an MVM `TIME_EVENT_CMD` (`0x29`, 36 bytes) removing an active time event by `uid`.
pub fn build_time_event_remove_cmd(mac_id: u32, uid: u32) -> Vec<u8> {
    let mut b = vec![0u8; 36];
    b[0..4].copy_from_slice(&mac_id.to_le_bytes());
    b[4..8].copy_from_slice(&FW_CTXT_ACTION_REMOVE.to_le_bytes());
    b[8..12].copy_from_slice(&uid.to_le_bytes());
    b
}

/// Build an MVM `TX_CMD` (`0x1C`) 56-byte header (`struct iwm_tx_cmd`, VER_6) for an 802.11 frame.
/// When `hw_ccmp_tk` is `Some(tk)`, configures Intel 7265 hardware AES-CCMP encryption
/// (`sec_ctl = TX_CMD_SEC_CCM`, `key[0..16] = tk`); the caller places the 8-byte CCMP IV and
/// plaintext LLC/SNAP after the MAC header, and hardware encrypts and appends the 8-byte MIC.
#[allow(clippy::too_many_arguments)]
pub fn build_mvm_tx_cmd_hdr_ex(
    frame_len: usize,
    hdr_len: usize,
    is_bcast: bool,
    sta_id: u8,
    is_5ghz: bool,
    is_mgmt: bool,
    is_bar: bool,
    tid: u8,
    use_sta_rate: bool,
    use_prot: bool,
    hw_ccmp_tk: Option<&[u8; 16]>,
    scratch_pa: u64,
) -> [u8; 56] {
    let mut b = [0u8; 56];
    b[0..2].copy_from_slice(&(frame_len as u16).to_le_bytes());
    let is_qos = !is_mgmt && !is_bar && hdr_len >= 26;
    // Match OpenBSD `iwm_tx`: only let firmware overwrite sequence numbers (`TX_CMD_FLG_SEQ_CTL`)
    // on non-QoS frames; QoS Data frames carry driver-assigned per-TID sequence numbers.
    let mut tx_flags: u32 = 1 << 12; // TX_CMD_FLG_BT_DIS
    if !is_qos && !is_bar {
        tx_flags |= 1 << 13; // TX_CMD_FLG_SEQ_CTL
    }
    if !is_bcast {
        tx_flags |= 1 << 3; // TX_CMD_FLG_ACK
    }
    if is_bar {
        tx_flags |= 1 << 6; // TX_CMD_FLG_BAR
    }
    if use_sta_rate && !is_bcast && !is_mgmt && !is_bar {
        tx_flags |= 1 << 4; // TX_CMD_FLG_STA_RATE (use MVM_LQ_CMD retry table)
    }
    if use_prot && !is_bcast && !is_mgmt && !is_bar {
        tx_flags |= 1 << 0; // IWM_TX_CMD_FLG_PROT_REQUIRE
    }
    if (hdr_len & 3) != 0 {
        tx_flags |= 1 << 20; // IWM_TX_CMD_FLG_MH_PAD
        b[2..4].copy_from_slice(&(1u16 << 13).to_le_bytes()); // IWM_TX_CMD_OFFLD_PAD (bit 13)
    }
    b[4..8].copy_from_slice(&tx_flags.to_le_bytes());

    // `rate_n_flags` at offset 12: used when `TX_CMD_FLG_STA_RATE` is clear (mgmt/BAR/broadcast/pre-LQ).
    // 6 Mbps OFDM (0x0D) for 5 GHz/data, 1 Mbps CCK (0x0A | bit 9) for 2.4 GHz mgmt/BAR; Antenna A = `1 << 14`.
    let rate_n_flags: u32 = if is_5ghz || (!is_mgmt && !is_bar) {
        0x0Du32 | (1 << 14)
    } else {
        0x0Au32 | (1 << 9) | (1 << 14)
    };
    b[12..16].copy_from_slice(&rate_n_flags.to_le_bytes());
    b[16] = sta_id;
    if let Some(tk) = hw_ccmp_tk {
        b[17] = TX_CMD_SEC_CCM;
        b[20..36].copy_from_slice(tk);
    } else {
        b[17] = 0; // software CCMP or plaintext mgmt/EAPOL/BAR
    }
    b[40..44].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // life_time = INFINITE
    b[44..48].copy_from_slice(&(scratch_pa as u32).to_le_bytes());
    b[48] = ((scratch_pa >> 32) & 0xF) as u8;
    b[49] = 7; // rts_retry_limit
    b[50] = if is_bar { 7 } else { 15 }; // data_retry_limit
    b[51] = if is_mgmt { MAX_TID_COUNT } else { tid };
    if is_mgmt {
        b[52..54].copy_from_slice(&3u16.to_le_bytes()); // pm_frame_timeout
    }
    b
}

/// Build an MVM `TX_CMD` (`0x1C`) 56-byte header for a standard non-BAR management or data frame.
#[allow(clippy::too_many_arguments)]
pub fn build_mvm_tx_cmd_hdr(
    frame_len: usize,
    hdr_len: usize,
    is_bcast: bool,
    sta_id: u8,
    is_5ghz: bool,
    is_mgmt: bool,
    use_sta_rate: bool,
    scratch_pa: u64,
) -> [u8; 56] {
    build_mvm_tx_cmd_hdr_ex(
        frame_len,
        hdr_len,
        is_bcast,
        sta_id,
        is_5ghz,
        is_mgmt,
        false,
        TID_NON_QOS,
        use_sta_rate,
        false,
        None,
        scratch_pa,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tlv_firmware_parser_and_nvm_mac() {
        let mut fw = vec![0u8; IWL_TLV_HEADER_LEN];
        fw[4..8].copy_from_slice(&IWL_TLV_UCODE_MAGIC.to_le_bytes());
        fw[72..76].copy_from_slice(&29u32.to_le_bytes());
        fw[76..80].copy_from_slice(&2666559981u32.to_le_bytes());

        // TLV 18: FLAGS (DW_BC_TABLE set)
        fw.extend_from_slice(&IWL_UCODE_TLV_FLAGS.to_le_bytes());
        fw.extend_from_slice(&4u32.to_le_bytes());
        fw.extend_from_slice(&0x5BFB_4B7Fu32.to_le_bytes());

        // TLV 23: PHY_SKU (real 7265D-29 value)
        fw.extend_from_slice(&IWL_UCODE_TLV_PHY_SKU.to_le_bytes());
        fw.extend_from_slice(&4u32.to_le_bytes());
        fw.extend_from_slice(&0x0033_0018u32.to_le_bytes());

        // TLV 22: DEF_CALIB (RT and INIT)
        fw.extend_from_slice(&IWL_UCODE_TLV_DEF_CALIB.to_le_bytes());
        fw.extend_from_slice(&12u32.to_le_bytes());
        fw.extend_from_slice(&0u32.to_le_bytes());
        fw.extend_from_slice(&0x008C_15FBu32.to_le_bytes());
        fw.extend_from_slice(&0x0000_9133u32.to_le_bytes());

        fw.extend_from_slice(&IWL_UCODE_TLV_DEF_CALIB.to_le_bytes());
        fw.extend_from_slice(&12u32.to_le_bytes());
        fw.extend_from_slice(&1u32.to_le_bytes());
        fw.extend_from_slice(&0x008C_15FBu32.to_le_bytes());
        fw.extend_from_slice(&0x0000_0000u32.to_le_bytes());

        // TLV 29 & 30: API + CAPA (real 7265D-29 values)
        fw.extend_from_slice(&IWL_UCODE_TLV_API_CHANGES_SET.to_le_bytes());
        fw.extend_from_slice(&8u32.to_le_bytes());
        fw.extend_from_slice(&0u32.to_le_bytes());
        fw.extend_from_slice(&0x1D9B_FFFBu32.to_le_bytes());

        fw.extend_from_slice(&IWL_UCODE_TLV_ENABLED_CAPABILITIES.to_le_bytes());
        fw.extend_from_slice(&8u32.to_le_bytes());
        fw.extend_from_slice(&0u32.to_le_bytes());
        fw.extend_from_slice(&0x0305_305Au32.to_le_bytes());

        // INIT + RUNTIME sections
        fw.extend_from_slice(&IWL_UCODE_TLV_SEC_INIT.to_le_bytes());
        fw.extend_from_slice(&8u32.to_le_bytes());
        fw.extend_from_slice(&0x0000_0000u32.to_le_bytes());
        fw.extend_from_slice(&[1, 2, 3, 4]);

        fw.extend_from_slice(&IWL_UCODE_TLV_SEC_RT.to_le_bytes());
        fw.extend_from_slice(&8u32.to_le_bytes());
        fw.extend_from_slice(&0x0004_0000u32.to_le_bytes());
        fw.extend_from_slice(&[5, 6, 7, 8]);

        let parsed = parse_tlv_firmware(&fw).expect("parsed TLV firmware");
        assert_eq!(parsed.api_ver, 29);
        assert_eq!(parsed.phy_sku, 0x0033_0018);
        assert!(parsed.dqa_support);
        assert!(parsed.lar_support);
        assert!(parsed.mcc_v2);
        assert_eq!(parsed.init_calib.flow_trigger, 0x008C_15FB);
        assert_eq!(parsed.rt_calib.event_trigger, 0x0000_9133);
        assert_ne!(parsed.tlv_flags & IWL_UCODE_TLV_FLAGS_DW_BC_TABLE, 0);

        // Verify ALIVE parser and command struct sizes match 7265D-29 ABI.
        let mut alive = vec![0u8; 64];
        alive[0..2].copy_from_slice(&MVM_ALIVE_STATUS_OK.to_le_bytes());
        alive[20..24].copy_from_slice(&0x0080_1000u32.to_le_bytes());
        alive[40..44].copy_from_slice(&0x0080_2400u32.to_le_bytes());
        assert_eq!(parse_alive_resp(&alive), Some((true, 0x0080_2400, 0x0080_1000)));
        assert_eq!(build_phy_cfg_cmd(parsed.phy_sku, parsed.rt_calib).len(), 12);
        assert_eq!(build_phy_context_cmd(0, FW_CTXT_ACTION_ADD, 7, 3, 3).len(), 36);
        assert_eq!(build_binding_cmd(0, FW_CTXT_ACTION_ADD, 0, 0).len(), 24);
        assert_eq!(build_time_event_cmd(0, 300).len(), 36);
        assert_eq!(build_lmac_scan_cmd([0; 6], "TestAP", &[7, 1, 6, 11], 40, 3).len(), 1772);
        assert_eq!(build_add_sta_cmd(0, 0, [0; 6], 1 << 5, false).len(), 44);
        let sta_upd = build_add_sta_ht_cmd(0, 0, [0; 6], (1 << 5) | (1 << 10), !(1u16 << 0), 4, true, true, 3, 5, true);
        assert_eq!(sta_upd[17], (1 << 1) | (1 << 7)); // MODIFY_TID_DISABLE_TX | MODIFY_QUEUES
        assert_eq!(u16::from_le_bytes([sta_upd[2], sta_upd[3]]), 0xFFFE);
        assert_eq!(u16::from_le_bytes([sta_upd[36], sta_upd[37]]), 4);
        let mac_ht = build_mac_context_cmd(MacContextCfg {
            mac_id: 0,
            action: FW_CTXT_ACTION_MODIFY,
            node_mac: [0; 6],
            bssid: [0; 6],
            associated: true,
            has_ht: true,
            erp_use_prot: false,
            ht_prot_mode: 0,
            aid: 4,
            beacon_interval: 100,
            scan_listen: false,
        });
        assert_eq!(mac_ht.len(), 148);
        assert_eq!(u32::from_le_bytes([mac_ht[56], mac_ht[57], mac_ht[58], mac_ht[59]]), 3); // UPDATE_EDCA | TGN
        let scd_agg = build_scd_txq_cfg_cmd_ex(0, 0, 10, true, true, TX_FIFO_BE, 512);
        assert_eq!(scd_agg[5], 1);
        assert_eq!(u16::from_le_bytes([scd_agg[8], scd_agg[9]]), 512);
        assert_eq!(build_mvm_tx_cmd_hdr(64, 24, false, 0, false, false, true, 0x1000).len(), 56);
        let tx_sta = build_mvm_tx_cmd_hdr(64, 24, false, 0, false, false, true, 0x1000);
        assert_ne!(u32::from_le_bytes([tx_sta[4], tx_sta[5], tx_sta[6], tx_sta[7]]) & (1 << 4), 0);
        // QoS 26-byte data frame must set MH_PAD + OFFLD_PAD(1<<13) and clear SEQ_CTL(1<<13).
        let tx_qos = build_mvm_tx_cmd_hdr(64, 26, false, 0, false, false, true, 0x1000);
        let qos_flags = u32::from_le_bytes([tx_qos[4], tx_qos[5], tx_qos[6], tx_qos[7]]);
        assert_ne!(qos_flags & (1 << 20), 0);
        assert_eq!(qos_flags & (1 << 13), 0);
        assert_eq!(u16::from_le_bytes([tx_qos[2], tx_qos[3]]), 1 << 13);
        let key_cmd = build_add_sta_key_ccmp_cmd(0, 0, &[0x55; 16], false);
        assert_eq!(key_cmd.len(), 64);
        assert_eq!(u16::from_le_bytes([key_cmd[2], key_cmd[3]]), 0x000A);
        assert_eq!(&key_cmd[4..20], &[0x55; 16]);
        let tx_hw = build_mvm_tx_cmd_hdr_ex(100, 26, false, 0, false, false, false, 0, true, false, Some(&[0x33; 16]), 0x1000);
        assert_eq!(tx_hw[17], TX_CMD_SEC_CCM);
        assert_eq!(&tx_hw[20..36], &[0x33; 16]);
        assert!(!parsed.tkip_mic_keys); // 7265D-29 uses v1 64-byte ADD_STA_KEY layout
        assert_eq!(build_mac_power_cmd(0, 10).len(), 38);
        assert_eq!(build_lq_cmd(0, false, 3).len(), 88);
        let lq_ht = build_lq_cmd_ex(0, false, 3, true, false);
        assert_eq!(lq_ht.len(), 88);
        assert_eq!(lq_ht[5], 9); // mimo_delim
        assert_eq!(lq_ht[15], 0x3F); // agg_frame_cnt_limit
        let first_rate = u32::from_le_bytes([lq_ht[20], lq_ht[21], lq_ht[22], lq_ht[23]]);
        assert_eq!(first_rate, 15 | (1 << 8) | (1 << 13) | (3 << 14)); // MCS 15 SGI 2x2 MIMO
        let lq_rts_ldpc = build_lq_cmd_profile(0, false, 3, true, TxRateProfile::Siso7Sgi, true, true);
        assert_eq!(lq_rts_ldpc[4], 1); // IWM_LQ_FLAG_USE_RTS_MSK
        assert_eq!(lq_rts_ldpc[5], 0); // SISO profile -> mimo_delim = 0
        let siso_r0 = u32::from_le_bytes([lq_rts_ldpc[20], lq_rts_ldpc[21], lq_rts_ldpc[22], lq_rts_ldpc[23]]);
        assert_eq!(siso_r0, 7 | (1 << 8) | (1 << 13) | (1 << 14) | (1 << 27) | (1 << 30));

        // Verify NVM HW MAC parsing matches GPD MicroPC Intel 7265 MAC layout.
        let mut nvm = vec![0u8; 0x40];
        nvm[0x2A..0x30].copy_from_slice(&[0xe4, 0xf8, 0x51, 0xe3, 0xea, 0x2d]);
        assert_eq!(
            parse_nvm_hw_mac(&nvm),
            Some([0xf8, 0xe4, 0xe3, 0x51, 0x2d, 0xea])
        );
    }
}
