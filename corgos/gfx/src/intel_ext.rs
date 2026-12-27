//! Intel Gen9 (SKL/KBL-R) & Gen9LP (GLK/APL) external HDMI and USB-C DisplayPort Alt Mode
//! display driver (`#![forbid(unsafe_code)]`).
//!
//! Targets:
//! - GPD MicroPC (`8086:3185`, Gemini Lake UHD 600):
//!   - Physical HDMI port on DDI B (`HDMI-A-1`, GMBUS pin 1, `DPIO_PHY0`, `PORT_PLL_B`)
//!   - Secondary DisplayPort on DDI C (`DP-1`, `DP AUX C`, `DPIO_PHY2`, `PORT_PLL_C`)
//!   - Integrated MIPI-DSI panel on Pipe A (`BXT_BLC_PWM_CTL0` `0xC8250`)
//! - Dell XPS 13 9370 (`8086:5917`, Kaby Lake-R UHD 620):
//!   - USB-C DisplayPort Alt Mode sinks routed by EC/PD/Alpine Ridge to DDI B (`DP-1`,
//!     `DP AUX B`) and DDI C (`DP-2`, `DP AUX C`), clocked via `DPLL1` (`LCPLL2_CTL`)
//!   - Integrated 4K eDP panel on Pipe A (`SBLC_PWM_CTL1` `0xC8250`, `PP_CONTROL` `0xC7204`)
//!
//! External outputs run on Pipe B (`TRANS_B`) with linear XRGB8888 scanout mapped through
//! BAR0 GGTT. When an external display locks, Pipe A planes and the integrated panel
//! backlight are turned off; on hot-unplug, Pipe B/DDI/PLL tear down and the integrated panel
//! resumes immediately.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::edid::{
    parse_cea_extension, parse_edid, select_best_mode, DisplayMode, ParsedEdid, EDID_BLOCK_LEN,
};
use crate::intel_gen9::{
    encode_ddb, encode_ggtt_pte, pipe_offset, wait_for_frame, Gen9Mmio, IntelGen, CUR_BASE_BASE, CUR_BUF_CFG_BASE,
    CUR_CTL_BASE, CUR_MODE_DISABLE, GEN9_BAR0_SIZE, GEN9_GGTT_OFFSET, PLANE_BUF_CFG_1_BASE,
    PLANE_CTL_1_BASE, PLANE_CTL_ENABLE, PLANE_OFFSET_1_BASE, PLANE_POS_1_BASE, PLANE_SIZE_1_BASE,
    PLANE_STRIDE_1_BASE, PLANE_SURF_1_BASE, PLANE_WM_1_0_BASE, PIPE_CONF_BASE, PIPE_CONF_ENABLE,
    PIPE_CONF_STATE_ENABLE, PIPE_SRC_BASE,
};

// --- Display Engine Hotplug Interrupt & Control Registers ---

pub const GEN8_DE_PORT_IRQ: u32 = 1 << 20;
pub const GEN8_DE_PCH_IRQ: u32 = 1 << 23;

pub const GEN8_DE_PORT_ISR: usize = 0x44440;
pub const GEN8_DE_PORT_IMR: usize = 0x44444;
pub const GEN8_DE_PORT_IIR: usize = 0x44448;
pub const GEN8_DE_PORT_IER: usize = 0x4444C;
pub const BXT_DE_PORT_HP_DDIB: u32 = 1 << 4;
pub const BXT_DE_PORT_HP_DDIC: u32 = 1 << 5;

pub const SDEISR: usize = 0xC4000;
pub const SDEIMR: usize = 0xC4004;
pub const SDEIIR: usize = 0xC4008;
pub const SDEIER: usize = 0xC400C;
pub const SDE_PORTB_HP: u32 = 1 << 21;
pub const SDE_PORTC_HP: u32 = 1 << 22;
pub const SDE_PORTD_HP: u32 = 1 << 23;

pub const SHOTPLUG_CTL: usize = 0xC4030;
pub const PORTB_HPD_ENABLE: u32 = 1 << 4;
pub const PORTB_HPD_INVERT: u32 = 1 << 3;
pub const PORTB_HPD_STATUS_MASK: u32 = 0x3;
pub const PORTC_HPD_ENABLE: u32 = 1 << 12;
pub const PORTC_HPD_INVERT: u32 = 1 << 11;
pub const PORTC_HPD_STATUS_MASK: u32 = 0x3 << 8;
pub const PORTD_HPD_ENABLE: u32 = 1 << 20;
pub const PORTD_HPD_INVERT: u32 = 1 << 19;
pub const PORTD_HPD_STATUS_MASK: u32 = 0x3 << 16;

// --- Power Wells, CDCLK, Backlight, and Panel Power ---

pub const HSW_PWR_WELL_CTL2: usize = 0x45404;
pub const DC_STATE_EN: usize = 0x45504;
pub const CDCLK_CTL: usize = 0x46000;
pub const GEN9_CLKGATE_DIS_4: usize = 0x4653C;
pub const BXT_GMBUS_GATING_DIS: u32 = 1 << 14;
pub const SOUTH_DSPCLK_GATE_D: usize = 0xC2020;
pub const PCH_GMBUSUNIT_CLOCK_GATE_DISABLE: u32 = 1 << 31;

pub const PW_IDX_MISC_IO: u32 = 0;
pub const PW_IDX_DDI_B: u32 = 2;
pub const PW_IDX_DDI_C: u32 = 3;
pub const PW_IDX_DDI_D: u32 = 4;
pub const PW_IDX_GLK_AUX_B: u32 = 9;
pub const PW_IDX_GLK_AUX_C: u32 = 10;
pub const PW_IDX_PW_1: u32 = 14;
pub const PW_IDX_PW_2: u32 = 15;

pub const PP_CONTROL: usize = 0xC7204;
pub const EDP_BLC_ENABLE: u32 = 1 << 2;
pub const BLC_PWM_CTL1: usize = 0xC8250;
pub const BLC_PWM_DUTY1: usize = 0xC8258;
pub const BLC_PWM_ENABLE: u32 = 1 << 31;

// --- GMBUS I2C Controller (HDMI DDC / EDID) ---

pub const GMBUS0: usize = 0xC5100;
pub const GMBUS1: usize = 0xC5104;
pub const GMBUS2: usize = 0xC5108;
pub const GMBUS3: usize = 0xC510C;
pub const GMBUS4: usize = 0xC5110;

const GMBUS_SW_CLR_INT: u32 = 1 << 31;
const GMBUS_SW_RDY: u32 = 1 << 30;
const GMBUS_CYCLE_WAIT: u32 = 1 << 25;
const GMBUS_CYCLE_INDEX: u32 = 2 << 25;
const GMBUS_CYCLE_STOP: u32 = 4 << 25;
const GMBUS_HW_WAIT_PHASE: u32 = 1 << 14;
const GMBUS_HW_RDY: u32 = 1 << 11;
const GMBUS_SATOER: u32 = 1 << 10;
const GMBUS_ACTIVE: u32 = 1 << 9;

// --- DisplayPort AUX Channel, DDI Buffers, and Transport ---

pub const DPA_AUX_CH_CTL: usize = 0x64010;
const DP_AUX_SEND_BUSY: u32 = 1 << 31;
const DP_AUX_DONE: u32 = 1 << 30;
const DP_AUX_TIMEOUT_ERR: u32 = 1 << 28;
const DP_AUX_TIMEOUT_MAX: u32 = 3 << 26;
const DP_AUX_RECV_ERR: u32 = 1 << 25;
const DP_AUX_FW_SYNC_SKL: u32 = 17 << 5; // 18 pulses (c - 1)
const DP_AUX_SYNC_SKL: u32 = 31; // 32 pulses (c - 1)

pub const DDI_BUF_CTL_BASE: usize = 0x64000;
pub const DDI_BUF_CTL_ENABLE: u32 = 1 << 31;
pub const DDI_BUF_IS_IDLE: u32 = 1 << 7;
pub const DDI_BUF_TRANS_BASE: usize = 0x64E00;
pub const DISPIO_CR_TX_BMU_CR0: usize = 0x6C00C;

pub const DP_TP_CTL_BASE: usize = 0x64040;
pub const DP_TP_STATUS_BASE: usize = 0x64044;
const DP_TP_CTL_ENABLE: u32 = 1 << 31;
const DP_TP_CTL_ENHANCED_FRAME: u32 = 1 << 18;
const DP_TP_CTL_TRAIN_MASK: u32 = 7 << 8;
const DP_TP_CTL_TRAIN_PAT1: u32 = 0 << 8;
const DP_TP_CTL_TRAIN_PAT2: u32 = 1 << 8;
const DP_TP_CTL_TRAIN_IDLE: u32 = 2 << 8;
const DP_TP_CTL_TRAIN_NORMAL: u32 = 3 << 8;
const DP_TP_CTL_TRAIN_PAT3: u32 = 4 << 8;
const DP_TP_STATUS_IDLE_DONE: u32 = 1 << 25;

// --- SKL/KBL Shared DPLL1 ---

pub const LCPLL2_CTL: usize = 0x46014;
pub const LCPLL_PLL_ENABLE: u32 = 1 << 31;
pub const DPLL_CTRL1: usize = 0x6C058;
pub const DPLL_CTRL2: usize = 0x6C05C;
pub const DPLL_STATUS: usize = 0x6C060;

// --- GLK/BXT DPIO PHY & Per-Port PLL ---

pub const BXT_P_CR_GT_DISP_PWRON: usize = 0x138090;
pub const BXT_PORT_PLL_ENABLE_A: usize = 0x46074;
const PORT_PLL_ENABLE: u32 = 1 << 31;
const PORT_PLL_LOCK: u32 = 1 << 30;
const PORT_PLL_REF_SEL: u32 = 1 << 27;
const PORT_PLL_POWER_ENABLE: u32 = 1 << 26;
const PORT_PLL_POWER_STATE: u32 = 1 << 25;

const PHY_CTL_FAMILY_PHY0: usize = 0x64C90; // DDI B
const PHY_CTL_FAMILY_PHY1: usize = 0x64C80; // DDI A (Master RCOMP on GLK)
const PHY_CTL_FAMILY_PHY2: usize = 0x64CA0; // DDI C
const COMMON_RESET_DIS: u32 = 1 << 31;

const BXT_PHY0_BASE: usize = 0x6C000;
const BXT_PHY1_BASE: usize = 0x162000;
const BXT_PHY2_BASE: usize = 0x163000;

const PHY_POWER_GOOD: u32 = 1 << 16;
const PHY_RESERVED: u32 = 1 << 7;
const OCL1_POWER_DOWN_EN: u32 = 1 << 23;
const DW28_OLDO_DYN_PWR_DOWN_EN: u32 = 1 << 22;
const SUS_CLK_CONFIG: u32 = 0x3;
const GRC_DONE: u32 = 1 << 22;
const GRC_DIS: u32 = 1 << 15;
const GRC_RDY_OVRD: u32 = 1 << 1;

// --- Transcoder & Pipe Timing / Video DIP Registers (stride 0x1000 per pipe) ---

pub const TRANS_CLK_SEL_BASE: usize = 0x46140;
pub const TRANS_HTOTAL_BASE: usize = 0x60000;
pub const TRANS_HBLANK_BASE: usize = 0x60004;
pub const TRANS_HSYNC_BASE: usize = 0x60008;
pub const TRANS_VTOTAL_BASE: usize = 0x6000C;
pub const TRANS_VBLANK_BASE: usize = 0x60010;
pub const TRANS_VSYNC_BASE: usize = 0x60014;
pub const PIPE_DATA_M1_BASE: usize = 0x60030;
pub const PIPE_DATA_N1_BASE: usize = 0x60034;
pub const PIPE_LINK_M1_BASE: usize = 0x60040;
pub const PIPE_LINK_N1_BASE: usize = 0x60044;
pub const TRANS_DDI_FUNC_CTL_BASE: usize = 0x60400;
pub const TRANS_MSA_MISC_BASE: usize = 0x60410;
pub const HSW_VIDEO_DIP_CTL_BASE: usize = 0x60200;
pub const HSW_VIDEO_DIP_AVI_BASE: usize = 0x60220;

const TRANS_DDI_FUNC_ENABLE: u32 = 1 << 31;
const TRANS_DDI_MODE_HDMI: u32 = 0 << 24;
const TRANS_DDI_MODE_DP_SST: u32 = 2 << 24;
const TRANS_DDI_BPC_8: u32 = 0 << 20;
const TRANS_DDI_PVSYNC: u32 = 1 << 17;
const TRANS_DDI_PHSYNC: u32 = 1 << 16;
const VIDEO_DIP_ENABLE_AVI_HSW: u32 = 1 << 12;

/// Primary plane linear 32-bit XRGB8888 enable (`PLANE_CTL_ENABLE | FORMAT_XRGB_8888`).
pub const PLANE_CTL_XRGB8888_LINEAR: u32 = PLANE_CTL_ENABLE | (4 << 24);
/// Dedicated GGTT base offset (64 MiB) for Pipe B external scanout buffer.
pub const EXT_FB_GGTT_BASE: u32 = 0x0400_0000;
/// External displays always drive Pipe B (`pipe = 1`), leaving integrated Pipe A intact for restore.
pub const EXT_PIPE: u8 = 1;

/// Kaby Lake / Kaby Lake-R (`8086:5917`) DisplayPort DDI translation table (`_kbl_trans_dp`).
const KBL_TRANS_DP: [(u32, u32, u32); 9] = [
    (0x0000_2016, 0x0000_00A0, 0), // 0: vswing 0, pre 0
    (0x0000_5012, 0x0000_009B, 0), // 1: vswing 0, pre 1
    (0x0000_7011, 0x0000_0088, 0), // 2: vswing 0, pre 2
    (0x8000_9010, 0x0000_00C0, 1), // 3: vswing 0, pre 3
    (0x0000_2016, 0x0000_009B, 0), // 4: vswing 1, pre 0
    (0x0000_5012, 0x0000_0088, 0), // 5: vswing 1, pre 1
    (0x8000_7011, 0x0000_00C0, 1), // 6: vswing 1, pre 2
    (0x0000_2016, 0x0000_0097, 0), // 7: vswing 2, pre 0
    (0x8000_5012, 0x0000_00C0, 1), // 8: vswing 2, pre 1
];

/// Broxton / Gemini Lake DPIO TX vswing table for DisplayPort (`_bxt_trans_dp`).
/// Columns: `(margin, scale, enable_dcomp, deemphasis)`.
const BXT_TRANS_DP: [(u32, u32, bool, u32); 10] = [
    (52, 0x9A, false, 128),
    (78, 0x9A, false, 85),
    (104, 0x9A, false, 64),
    (154, 0x9A, false, 43),
    (77, 0x9A, false, 128),
    (116, 0x9A, false, 85),
    (154, 0x9A, false, 64),
    (102, 0x9A, false, 128),
    (154, 0x9A, false, 85),
    (154, 0x9A, true, 128),
];

/// Broxton / Gemini Lake default HDMI DPIO TX entry (entry 9: 1200 mV diff, 0 dB).
const BXT_HDMI_DEFAULT_TX: (u32, u32, bool, u32) = (154, 0x9A, true, 128);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DdiPort {
    B = 1,
    C = 2,
    D = 3,
}

impl DdiPort {
    #[inline]
    pub const fn idx(self) -> usize {
        self as usize
    }

    #[inline]
    pub const fn bit(self) -> u32 {
        1 << (self as u32)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::B => "DDI-B",
            Self::C => "DDI-C",
            Self::D => "DDI-D",
        }
    }

    #[inline]
    const fn glk_phy(self) -> u8 {
        match self {
            Self::B => 0, // DPIO_PHY0
            Self::C | Self::D => 2, // DPIO_PHY2 (GLK only exposes DDI B/C)
        }
    }

    #[inline]
    const fn glk_gmbus_pin(self) -> u32 {
        match self {
            Self::B => 1,
            Self::C | Self::D => 2,
        }
    }

    #[inline]
    const fn pw_ddi_idx(self) -> u32 {
        match self {
            Self::B => PW_IDX_DDI_B,
            Self::C => PW_IDX_DDI_C,
            Self::D => PW_IDX_DDI_D,
        }
    }

    #[inline]
    const fn glk_pw_aux_idx(self) -> u32 {
        match self {
            Self::B => PW_IDX_GLK_AUX_B,
            Self::C | Self::D => PW_IDX_GLK_AUX_C,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtProto {
    Hdmi,
    DisplayPort,
}

impl ExtProto {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Hdmi => "HDMI",
            Self::DisplayPort => "DP",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DpcdCaps {
    pub rev: u8,
    pub max_link_rate_code: u8,
    pub max_lane_count: u8,
    pub enhanced_frame: bool,
    pub tps3_supported: bool,
    pub is_branch_device: bool,
    pub training_aux_rd_interval_us: u32,
}

impl DpcdCaps {
    pub fn parse(raw: &[u8; 16]) -> Option<Self> {
        let rev = raw[0];
        let rate = raw[1];
        let lanes = raw[2] & 0x1F;
        if rev < 0x10 || !matches!(rate, 0x06 | 0x0A | 0x14 | 0x1E) || !matches!(lanes, 1 | 2 | 4) {
            return None;
        }
        let aux_rd_code = raw[0x0E] & 0x7F;
        let interval_us = match aux_rd_code {
            0 => 400,
            1 => 4_000,
            2 => 8_000,
            3 => 12_000,
            _ => 16_000,
        };
        Some(Self {
            rev,
            max_link_rate_code: rate,
            max_lane_count: lanes,
            enhanced_frame: (raw[2] & 0x80) != 0,
            tps3_supported: (raw[2] & 0x40) != 0,
            is_branch_device: (raw[5] & 0x01) != 0,
            training_aux_rd_interval_us: interval_us,
        })
    }

    pub const fn max_link_rate_khz(self) -> u32 {
        match self.max_link_rate_code {
            0x06 => 162_000,
            0x0A => 270_000,
            0x14 | 0x1E => 540_000, // Gen9 caps at HBR2 (5.4 Gbps)
            _ => 162_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbedSink {
    pub port: DdiPort,
    pub proto: ExtProto,
    pub monitor_name: String,
    pub mode: DisplayMode,
    pub all_modes: Vec<DisplayMode>,
    pub dpcd: Option<DpcdCaps>,
}

/// Saved Pipe A + internal backlight registers so disabling/restoring the integrated screen
/// does not lose eDP or MIPI-DSI panel timing state.
#[derive(Debug, Clone, Copy, Default)]
pub struct SavedInternalPanel {
    pub saved: bool,
    pub suspended: bool,
    /// Pipe B may still reference its framebuffer until stop is confirmed.
    pub external_scanout: bool,
    pub pipe: u8,
    pub plane_ctl: u32,
    pub plane_surf: u32,
    pub plane_ddb: u32,
    pub blc_ctl1: u32,
    pub blc_duty1: u32,
    pub pp_control: u32,
}

/// Active Pipe B external display state.
#[derive(Debug, Clone)]
pub struct ActiveExternal {
    pub port: DdiPort,
    pub proto: ExtProto,
    pub monitor_name: String,
    pub mode: DisplayMode,
    pub link_rate_khz: u32,
    pub lane_count: u8,
    pub ggtt_base: u32,
    pub stride_px: u32,
    pub plane_ddb: u32,
}

/// Solved Broxton/Gemini Lake `PORT_PLL` divider and analog tuning state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlkPllParams {
    pub p1: u32,
    pub p2: u32,
    pub n: u32,
    pub m2_int: u32,
    pub m2_frac: u32,
    pub vco_khz: u32,
    pub dot_khz: u32,
    pub prop_coef: u32,
    pub int_coef: u32,
    pub gain_ctl: u32,
    pub targ_cnt: u32,
    pub lane_stagger: u32,
}

/// Computed DisplayPort `DATA_M1/N1` and `LINK_M1/N1` transfer-unit ratios.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DpLinkMN {
    pub tu_size: u32,
    pub data_m: u32,
    pub data_n: u32,
    pub link_m: u32,
    pub link_n: u32,
}

/// Read current Display Engine max pixel clock in kHz from `CDCLK_CTL` without changing CDCLK.
pub fn max_pixel_clock_khz<M: Gen9Mmio>(mmio: &M, gen: IntelGen) -> u32 {
    let raw = mmio.read32(CDCLK_CTL) & 0x7FF;
    let cdclk_khz = if (100..=1600).contains(&raw) {
        (raw + 1) * 500
    } else if gen == IntelGen::Gen9Lp {
        158_400
    } else {
        337_500
    };
    if gen == IntelGen::Gen9Lp {
        // Gemini Lake processes 2 pixels per CDCLK, capped by HDMI 1.4b 340 MHz TMDS.
        (cdclk_khz * 2).min(340_000)
    } else {
        cdclk_khz.min(540_000)
    }
}

/// Enable hardware hotplug detection MSI interrupts for DDI B and DDI C.
pub fn enable_hpd_irq<M: Gen9Mmio>(mmio: &mut M, gen: IntelGen) {
    if gen == IntelGen::Gen9Lp {
        // GLK (GPD MicroPC VBT): active-low inverted HPD on DDI B & DDI C routed via DE_PORT.
        let ctl = mmio.read32(SHOTPLUG_CTL);
        let enable_bits = PORTB_HPD_ENABLE
            | PORTB_HPD_INVERT
            | PORTC_HPD_ENABLE
            | PORTC_HPD_INVERT;
        mmio.write32(
            SHOTPLUG_CTL,
            ctl | enable_bits | PORTB_HPD_STATUS_MASK | PORTC_HPD_STATUS_MASK,
        );
        let bits = BXT_DE_PORT_HP_DDIB | BXT_DE_PORT_HP_DDIC;
        mmio.write32(GEN8_DE_PORT_IIR, bits);
        let imr = mmio.read32(GEN8_DE_PORT_IMR);
        mmio.write32(GEN8_DE_PORT_IMR, imr & !bits);
        let ier = mmio.read32(GEN8_DE_PORT_IER);
        mmio.write32(GEN8_DE_PORT_IER, ier | bits);
    } else {
        // SKL/KBL-R (Dell XPS 13 9370): PCH SDE hotplug for USB-C DP Alt Mode on DDI B, C, and D.
        let ctl = mmio.read32(SHOTPLUG_CTL);
        mmio.write32(
            SHOTPLUG_CTL,
            ctl | PORTB_HPD_ENABLE
                | PORTC_HPD_ENABLE
                | PORTD_HPD_ENABLE
                | PORTB_HPD_STATUS_MASK
                | PORTC_HPD_STATUS_MASK
                | PORTD_HPD_STATUS_MASK,
        );
        let bits = SDE_PORTB_HP | SDE_PORTC_HP | SDE_PORTD_HP;
        mmio.write32(SDEIIR, bits);
        let imr = mmio.read32(SDEIMR);
        mmio.write32(SDEIMR, imr & !bits);
        let ier = mmio.read32(SDEIER);
        mmio.write32(SDEIER, ier | bits);
    }
}

/// Drain and acknowledge hotplug interrupt status inside the Display Engine MSI handler.
/// Returns bitmask of `DdiPort::bit()` ports that saw a hotplug edge.
pub fn handle_hpd_irq<M: Gen9Mmio>(mmio: &mut M, master: u32, gen: IntelGen) -> u32 {
    let mut ports = 0u32;
    if gen == IntelGen::Gen9Lp {
        if (master & GEN8_DE_PORT_IRQ) != 0 {
            let iir = mmio.read32(GEN8_DE_PORT_IIR);
            let hp_bits = iir & (BXT_DE_PORT_HP_DDIB | BXT_DE_PORT_HP_DDIC);
            if hp_bits != 0 {
                mmio.write32(GEN8_DE_PORT_IIR, hp_bits);
                let ctl = mmio.read32(SHOTPLUG_CTL);
                mmio.write32(SHOTPLUG_CTL, ctl | PORTB_HPD_STATUS_MASK | PORTC_HPD_STATUS_MASK);
                if (hp_bits & BXT_DE_PORT_HP_DDIB) != 0 {
                    ports |= DdiPort::B.bit();
                }
                if (hp_bits & BXT_DE_PORT_HP_DDIC) != 0 {
                    ports |= DdiPort::C.bit();
                }
            }
        }
    } else if (master & GEN8_DE_PCH_IRQ) != 0 {
        let iir = mmio.read32(SDEIIR);
        let hp_bits = iir & (SDE_PORTB_HP | SDE_PORTC_HP | SDE_PORTD_HP);
        if hp_bits != 0 {
            mmio.write32(SDEIIR, hp_bits);
            let ctl = mmio.read32(SHOTPLUG_CTL);
            mmio.write32(
                SHOTPLUG_CTL,
                ctl | PORTB_HPD_STATUS_MASK | PORTC_HPD_STATUS_MASK | PORTD_HPD_STATUS_MASK,
            );
            if (hp_bits & SDE_PORTB_HP) != 0 {
                ports |= DdiPort::B.bit();
            }
            if (hp_bits & SDE_PORTC_HP) != 0 {
                ports |= DdiPort::C.bit();
            }
            if (hp_bits & SDE_PORTD_HP) != 0 {
                ports |= DdiPort::D.bit();
            }
        }
    }
    ports
}

/// Read live hardware HPD pin assertion bitmask (`DdiPort::bit()`).
pub fn read_hpd_live_mask<M: Gen9Mmio>(mmio: &M, gen: IntelGen) -> u32 {
    let mut mask = 0u32;
    if gen == IntelGen::Gen9Lp {
        let isr = mmio.read32(GEN8_DE_PORT_ISR);
        if (isr & BXT_DE_PORT_HP_DDIB) != 0 {
            mask |= DdiPort::B.bit();
        }
        if (isr & BXT_DE_PORT_HP_DDIC) != 0 {
            mask |= DdiPort::C.bit();
        }
    } else {
        let isr = mmio.read32(SDEISR);
        if (isr & SDE_PORTB_HP) != 0 {
            mask |= DdiPort::B.bit();
        }
        if (isr & SDE_PORTC_HP) != 0 {
            mask |= DdiPort::C.bit();
        }
        if (isr & SDE_PORTD_HP) != 0 {
            mask |= DdiPort::D.bit();
        }
    }
    mask
}

/// Enable or disable a power well slot in `HSW_PWR_WELL_CTL2` (`0x45404`).
pub fn set_power_well<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    pw_idx: u32,
    enable: bool,
    delay_us: &mut D,
) -> bool {
    let req = 1u32 << (pw_idx * 2 + 1);
    let state = 1u32 << (pw_idx * 2);
    let mut val = mmio.read32(HSW_PWR_WELL_CTL2);
    if enable {
        // Disable DC states before enabling PW2/DDI/AUX wells.
        mmio.write32(DC_STATE_EN, 0);
        if (val & req) == 0 {
            val |= req;
            mmio.write32(HSW_PWR_WELL_CTL2, val);
            let _ = mmio.read32(HSW_PWR_WELL_CTL2);
        }
        for _ in 0..200 {
            if (mmio.read32(HSW_PWR_WELL_CTL2) & state) != 0 {
                return true;
            }
            delay_us(50);
        }
        false
    } else {
        val &= !req;
        mmio.write32(HSW_PWR_WELL_CTL2, val);
        let _ = mmio.read32(HSW_PWR_WELL_CTL2);
        true
    }
}

// --- GMBUS I2C EDID Reader (HDMI on GLK DDI B) ---

fn gmbus_wait_flag<M: Gen9Mmio, D: FnMut(u64)>(mmio: &M, flag: u32, delay_us: &mut D) -> bool {
    for _ in 0..400 {
        let st = mmio.read32(GMBUS2);
        if (st & GMBUS_SATOER) != 0 {
            return false;
        }
        if (st & flag) != 0 {
            return true;
        }
        delay_us(50);
    }
    false
}

fn gmbus_wait_idle<M: Gen9Mmio, D: FnMut(u64)>(mmio: &M, delay_us: &mut D) {
    for _ in 0..200 {
        if (mmio.read32(GMBUS2) & GMBUS_ACTIVE) == 0 {
            return;
        }
        delay_us(50);
    }
}

fn gmbus_reset<M: Gen9Mmio, D: FnMut(u64)>(mmio: &mut M, delay_us: &mut D) {
    gmbus_wait_idle(mmio, delay_us);
    mmio.write32(GMBUS1, GMBUS_SW_CLR_INT);
    mmio.write32(GMBUS1, 0);
    mmio.write32(GMBUS0, 0);
    delay_us(50);
}

fn set_gmbus_clock_gating<M: Gen9Mmio>(mmio: &mut M, gen: IntelGen, disable: bool) {
    if gen == IntelGen::Gen9Lp {
        let cur = mmio.read32(GEN9_CLKGATE_DIS_4);
        let next = if disable {
            cur | BXT_GMBUS_GATING_DIS
        } else {
            cur & !BXT_GMBUS_GATING_DIS
        };
        mmio.write32(GEN9_CLKGATE_DIS_4, next);
    } else {
        let cur = mmio.read32(SOUTH_DSPCLK_GATE_D);
        let next = if disable {
            cur | PCH_GMBUSUNIT_CLOCK_GATE_DISABLE
        } else {
            cur & !PCH_GMBUSUNIT_CLOCK_GATE_DISABLE
        };
        mmio.write32(SOUTH_DSPCLK_GATE_D, next);
    }
}

/// Read one 128-byte EDID block over Intel GMBUS I2C (`slave 0x50`, byte `offset`),
/// following Intel Display WA #0868 and using `GMBUS_CYCLE_INDEX | GMBUS_CYCLE_WAIT`
/// followed by an explicit `GMBUS_CYCLE_STOP | GMBUS_SW_RDY` cycle.
pub fn gmbus_read_edid_block<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    gen: IntelGen,
    pin: u32,
    offset: u8,
    delay_us: &mut D,
) -> Option<[u8; EDID_BLOCK_LEN]> {
    if !set_power_well(mmio, PW_IDX_PW_2, true, delay_us) {
        return None;
    }
    set_gmbus_clock_gating(mmio, gen, true);
    mmio.write32(GMBUS4, 0);

    let mut result = None;
    for _attempt in 0..2 {
        mmio.write32(GMBUS0, pin & 0x7);
        // Combined INDEX + WAIT read cycle (Intel GMBUS hardware requires a separate STOP cycle).
        let cmd = GMBUS_SW_RDY
            | GMBUS_CYCLE_INDEX
            | GMBUS_CYCLE_WAIT
            | ((EDID_BLOCK_LEN as u32) << 16)
            | ((offset as u32) << 8)
            | (0x50u32 << 1)
            | 1; // READ
        mmio.write32(GMBUS1, cmd);

        let mut edid = [0u8; EDID_BLOCK_LEN];
        let mut pos = 0usize;
        let mut ok = true;
        while pos < EDID_BLOCK_LEN {
            if !gmbus_wait_flag(mmio, GMBUS_HW_RDY, delay_us) {
                ok = false;
                break;
            }
            let word = mmio.read32(GMBUS3);
            let bytes = word.to_le_bytes();
            let take = (EDID_BLOCK_LEN - pos).min(4);
            edid[pos..pos + take].copy_from_slice(&bytes[..take]);
            pos += take;
        }

        if ok && gmbus_wait_flag(mmio, GMBUS_HW_WAIT_PHASE, delay_us) {
            mmio.write32(GMBUS1, GMBUS_CYCLE_STOP | GMBUS_SW_RDY);
            gmbus_wait_idle(mmio, delay_us);
            mmio.write32(GMBUS0, 0);
            result = Some(edid);
            break;
        }
        gmbus_reset(mmio, delay_us);
        delay_us(500);
    }

    set_gmbus_clock_gating(mmio, gen, false);
    result
}

/// Read the 128-byte EDID base block over Intel GMBUS I2C (`slave 0x50, offset 0x00`).
pub fn gmbus_read_edid<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    pin: u32,
    delay_us: &mut D,
) -> Option<[u8; EDID_BLOCK_LEN]> {
    gmbus_read_edid_block(mmio, IntelGen::Gen9Lp, pin, 0, delay_us)
}

// --- DisplayPort AUX Channel (DPCD & I2C-over-AUX EDID) ---

#[inline]
const fn dp_aux_ctl_reg(port: DdiPort) -> usize {
    DPA_AUX_CH_CTL + port.idx() * 0x100
}

/// Perform one raw DisplayPort AUX transaction (up to 20 bytes tx / 20 bytes rx).
/// Returns the number of reply bytes written to `rx_buf` (byte 0 is the AUX reply command).
pub fn dp_aux_xfer<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    port: DdiPort,
    tx: &[u8],
    rx_buf: &mut [u8; 20],
    delay_us: &mut D,
) -> Option<usize> {
    if tx.is_empty() || tx.len() > 20 {
        return None;
    }
    let ctl_reg = dp_aux_ctl_reg(port);
    let mut hw_errs = 0u32;
    // Allow up to 32 DEFER retries so DP-to-HDMI dock bridges translating I2C-over-AUX to
    // 50-100 kHz physical HDMI DDC finish clock-stretched reads (matching Linux drm_dp_i2c_do_msg),
    // while bounding hard AUX timeouts/receive errors to 7 retries on disconnected ports.
    for _retry in 0..32 {
        // Wait for channel idle.
        let mut idle = false;
        for _ in 0..100 {
            if (mmio.read32(ctl_reg) & DP_AUX_SEND_BUSY) == 0 {
                idle = true;
                break;
            }
            delay_us(100);
        }
        if !idle {
            return None;
        }

        // Pack big-endian TX message into AUX DATA1..5.
        for dw in 0..5usize {
            let base = dw * 4;
            if base >= tx.len() {
                break;
            }
            let b0 = *tx.get(base).unwrap_or(&0) as u32;
            let b1 = *tx.get(base + 1).unwrap_or(&0) as u32;
            let b2 = *tx.get(base + 2).unwrap_or(&0) as u32;
            let b3 = *tx.get(base + 3).unwrap_or(&0) as u32;
            mmio.write32(ctl_reg + 4 + dw * 4, (b0 << 24) | (b1 << 16) | (b2 << 8) | b3);
        }

        let send_ctl = DP_AUX_SEND_BUSY
            | DP_AUX_DONE
            | DP_AUX_TIMEOUT_ERR
            | DP_AUX_RECV_ERR
            | DP_AUX_TIMEOUT_MAX
            | ((tx.len() as u32) << 20)
            | DP_AUX_FW_SYNC_SKL
            | DP_AUX_SYNC_SKL;
        mmio.write32(ctl_reg, send_ctl);

        let mut status = 0u32;
        for _ in 0..200 {
            status = mmio.read32(ctl_reg);
            if (status & DP_AUX_SEND_BUSY) == 0 {
                break;
            }
            delay_us(50);
        }
        // Clear sticky done/error bits.
        mmio.write32(ctl_reg, status | DP_AUX_DONE | DP_AUX_TIMEOUT_ERR | DP_AUX_RECV_ERR);

        if (status & DP_AUX_SEND_BUSY) != 0
            || (status & DP_AUX_TIMEOUT_ERR) != 0
            || (status & DP_AUX_RECV_ERR) != 0
            || (status & DP_AUX_DONE) == 0
        {
            hw_errs += 1;
            if hw_errs >= 7 {
                return None;
            }
            delay_us(400);
            continue;
        }

        let rx_len = (((status >> 20) & 0x1F) as usize).min(20);
        if rx_len == 0 {
            hw_errs += 1;
            if hw_errs >= 7 {
                return None;
            }
            delay_us(400);
            continue;
        }
        for dw in 0..5usize {
            if dw * 4 >= rx_len {
                break;
            }
            let word = mmio.read32(ctl_reg + 4 + dw * 4);
            let bytes = word.to_be_bytes();
            let take = (rx_len - dw * 4).min(4);
            rx_buf[dw * 4..dw * 4 + take].copy_from_slice(&bytes[..take]);
        }
        let reply_cmd = (rx_buf[0] >> 4) & 0x0F;
        // Native ACK (0x0) or I2C ACK (0x0). Retry on Native DEFER (0x2) or I2C DEFER (0x8).
        if reply_cmd == 0x0 {
            return Some(rx_len);
        }
        if reply_cmd == 0x2 || reply_cmd == 0x8 {
            delay_us(500);
            continue;
        }
        return None;
    }
    None
}

/// Native DPCD read (`1..=16` bytes starting at 20-bit `addr`).
pub fn dp_read_dpcd<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    port: DdiPort,
    addr: u32,
    out: &mut [u8],
    delay_us: &mut D,
) -> bool {
    if out.is_empty() || out.len() > 16 {
        return false;
    }
    let tx = [
        0x90 | ((addr >> 16) & 0x0F) as u8, // AUX_NATIVE_READ (9 << 4)
        ((addr >> 8) & 0xFF) as u8,
        (addr & 0xFF) as u8,
        (out.len() - 1) as u8,
    ];
    let mut rx = [0u8; 20];
    let Some(n) = dp_aux_xfer(mmio, port, &tx, &mut rx, delay_us) else {
        return false;
    };
    if n < 1 + out.len() {
        return false;
    }
    out.copy_from_slice(&rx[1..1 + out.len()]);
    true
}

/// Native DPCD write (`1..=16` bytes starting at 20-bit `addr`).
pub fn dp_write_dpcd<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    port: DdiPort,
    addr: u32,
    data: &[u8],
    delay_us: &mut D,
) -> bool {
    if data.is_empty() || data.len() > 16 {
        return false;
    }
    let mut tx = [0u8; 20];
    tx[0] = 0x80 | ((addr >> 16) & 0x0F) as u8; // AUX_NATIVE_WRITE (8 << 4)
    tx[1] = ((addr >> 8) & 0xFF) as u8;
    tx[2] = (addr & 0xFF) as u8;
    tx[3] = (data.len() - 1) as u8;
    tx[4..4 + data.len()].copy_from_slice(data);
    let mut rx = [0u8; 20];
    dp_aux_xfer(mmio, port, &tx[..4 + data.len()], &mut rx, delay_us).is_some()
}

fn dp_read_edid_block_chunked<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    port: DdiPort,
    offset: u8,
    max_chunk: usize,
    delay_us: &mut D,
) -> Option<[u8; EDID_BLOCK_LEN]> {
    let mut rx = [0u8; 20];
    // Write starting byte offset to I2C slave 0x50 with MOT=1 (cmd 0x4 = I2C_WRITE | MOT).
    let wr_off = [0x40, 0x00, 0x50, 0x00, offset];
    dp_aux_xfer(mmio, port, &wr_off, &mut rx, delay_us)?;

    let mut edid = [0u8; EDID_BLOCK_LEN];
    let mut off = 0usize;
    let mut zero_progress = 0u32;
    while off < EDID_BLOCK_LEN {
        let chunk = (EDID_BLOCK_LEN - off).min(max_chunk);
        let mot = if off + chunk < EDID_BLOCK_LEN { 0x40 } else { 0x00 };
        let rd = [mot | 0x10, 0x00, 0x50, (chunk - 1) as u8]; // I2C_READ (0x1 << 4)
        let n = dp_aux_xfer(mmio, port, &rd, &mut rx, delay_us)?;
        let got = n.saturating_sub(1).min(EDID_BLOCK_LEN - off);
        if got == 0 {
            zero_progress += 1;
            if zero_progress >= 4 {
                let _ = dp_aux_xfer(mmio, port, &[0x00, 0x00, 0x50], &mut rx, delay_us);
                return None;
            }
            delay_us(500);
            continue;
        }
        zero_progress = 0;
        edid[off..off + got].copy_from_slice(&rx[1..1 + got]);
        off += got;
    }
    // Issue zero-length MOT=0 write to guarantee I2C STOP.
    let stop = [0x00, 0x00, 0x50];
    let _ = dp_aux_xfer(mmio, port, &stop, &mut rx, delay_us);
    Some(edid)
}

/// Read one 128-byte EDID block over DisplayPort I2C-over-AUX (`slave 0x50`, byte `offset`).
/// Tries 16-byte bursts first, then falls back to 8-byte bursts for USB-C dock DP-to-HDMI bridges.
pub fn dp_read_edid_block_over_aux<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    port: DdiPort,
    offset: u8,
    delay_us: &mut D,
) -> Option<[u8; EDID_BLOCK_LEN]> {
    if let Some(edid) = dp_read_edid_block_chunked(mmio, port, offset, 16, delay_us) {
        return Some(edid);
    }
    let mut rx = [0u8; 20];
    let _ = dp_aux_xfer(mmio, port, &[0x00, 0x00, 0x50], &mut rx, delay_us);
    delay_us(2_000);
    dp_read_edid_block_chunked(mmio, port, offset, 8, delay_us)
}

/// Read the 128-byte EDID base block over DisplayPort I2C-over-AUX (`slave 0x50`).
pub fn dp_read_edid_over_aux<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    port: DdiPort,
    delay_us: &mut D,
) -> Option<[u8; EDID_BLOCK_LEN]> {
    dp_read_edid_block_over_aux(mmio, port, 0, delay_us)
}

// --- GLK/BXT DPIO PHY & PORT_PLL Math and Programming ---

#[inline]
const fn bxt_phy_base(phy: u8) -> usize {
    match phy {
        0 => BXT_PHY0_BASE,
        1 => BXT_PHY1_BASE,
        _ => BXT_PHY2_BASE,
    }
}

#[inline]
const fn bxt_phy_family_reg(phy: u8) -> usize {
    match phy {
        0 => PHY_CTL_FAMILY_PHY0,
        1 => PHY_CTL_FAMILY_PHY1,
        _ => PHY_CTL_FAMILY_PHY2,
    }
}

#[inline]
const fn glk_phy_pwron_bit(phy: u8) -> u32 {
    match phy {
        0 => 1 << 0, // DDI B
        1 => 1 << 3, // DDI A (RCOMP master)
        _ => 1 << 1, // DDI C
    }
}

fn glk_phy_is_enabled<M: Gen9Mmio>(mmio: &M, phy: u8) -> bool {
    if (mmio.read32(BXT_P_CR_GT_DISP_PWRON) & glk_phy_pwron_bit(phy)) == 0 {
        return false;
    }
    let cl1_dw0 = mmio.read32(bxt_phy_base(phy));
    if (cl1_dw0 & (PHY_POWER_GOOD | PHY_RESERVED)) != PHY_POWER_GOOD {
        return false;
    }
    (mmio.read32(bxt_phy_family_reg(phy)) & COMMON_RESET_DIS) != 0
}

fn glk_init_single_phy<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    phy: u8,
    copy_rcomp_from_phy1: bool,
    delay_us: &mut D,
) -> bool {
    if glk_phy_is_enabled(mmio, phy) {
        return true;
    }
    let base = bxt_phy_base(phy);
    let pwron = mmio.read32(BXT_P_CR_GT_DISP_PWRON);
    mmio.write32(BXT_P_CR_GT_DISP_PWRON, pwron | glk_phy_pwron_bit(phy));

    let mut powered = false;
    for _ in 0..100 {
        let dw0 = mmio.read32(base);
        if (dw0 & (PHY_POWER_GOOD | PHY_RESERVED)) == PHY_POWER_GOOD {
            powered = true;
            break;
        }
        delay_us(20);
    }
    if !powered {
        return false;
    }

    // Program RCOMP code offsets (DW9, DW10) and dynamic power gating (DW28).
    let dw9 = (mmio.read32(base + 0x24) & !(0xFF << 8)) | (0xE4 << 8);
    mmio.write32(base + 0x24, dw9);
    let dw10 = (mmio.read32(base + 0x28) & !(0xFF << 8)) | (0xE4 << 8);
    mmio.write32(base + 0x28, dw10);
    let dw28 = mmio.read32(base + 0x70) | OCL1_POWER_DOWN_EN | DW28_OLDO_DYN_PWR_DOWN_EN | SUS_CLK_CONFIG;
    mmio.write32(base + 0x70, dw28);

    if copy_rcomp_from_phy1 {
        let ref_dw3_p1 = bxt_phy_base(1) + 0x18C;
        for _ in 0..200 {
            if (mmio.read32(ref_dw3_p1) & GRC_DONE) != 0 {
                break;
            }
            delay_us(50);
        }
        let grc = (mmio.read32(bxt_phy_base(1) + 0x198) >> 24) & 0xFF;
        let grc_code = (grc << 16) | (grc << 8) | grc;
        mmio.write32(base + 0x198, grc_code);
        let ref_dw8 = mmio.read32(base + 0x1A0) | GRC_DIS | GRC_RDY_OVRD;
        mmio.write32(base + 0x1A0, ref_dw8);
    }

    delay_us(20);
    let fam = mmio.read32(bxt_phy_family_reg(phy)) | COMMON_RESET_DIS;
    mmio.write32(bxt_phy_family_reg(phy), fam);
    true
}

/// Initialize a Gemini Lake DPIO PHY (`PHY0` for DDI B or `PHY2` for DDI C),
/// temporarily enabling master `PHY1` if needed to read its RCOMP GRC code.
pub fn glk_phy_init<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    port: DdiPort,
    delay_us: &mut D,
) -> bool {
    let phy = port.glk_phy();
    let phy1_was_on = glk_phy_is_enabled(mmio, 1);
    if !phy1_was_on && !glk_init_single_phy(mmio, 1, false, delay_us) {
        return false;
    }
    let ok = glk_init_single_phy(mmio, phy, true, delay_us);
    if !phy1_was_on {
        glk_phy_uninit(mmio, 1);
    }
    ok
}

pub fn glk_phy_uninit<M: Gen9Mmio>(mmio: &mut M, phy: u8) {
    let fam = mmio.read32(bxt_phy_family_reg(phy)) & !COMMON_RESET_DIS;
    mmio.write32(bxt_phy_family_reg(phy), fam);
    let pwron = mmio.read32(BXT_P_CR_GT_DISP_PWRON) & !glk_phy_pwron_bit(phy);
    mmio.write32(BXT_P_CR_GT_DISP_PWRON, pwron);
}

/// Solve exact Broxton/Gemini Lake `PORT_PLL` dividers (`chv_find_best_dpll`, 100 MHz refclk)
/// for any HDMI TMDS pixel clock between 25 MHz and 594 MHz.
pub fn glk_calc_hdmi_pll(target_khz: u32) -> Option<GlkPllParams> {
    if !(25_000..=594_000).contains(&target_khz) {
        return None;
    }
    const REFCLK_KHZ: u64 = 100_000;
    const M1: u64 = 2;
    const N: u64 = 1;
    const VCO_MIN: u64 = 4_800_000;
    const VCO_MAX: u64 = 6_700_000;
    const P2_CANDIDATES: &[u32] = &[20, 18, 16, 14, 12, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1];

    let mut best: Option<(u64, u32, u32, u64, u32, u32)> = None;
    for p1 in (2..=4u32).rev() {
        for &p2 in P2_CANDIDATES {
            let p = (p1 as u64) * (p2 as u64) * 5;
            let denom = REFCLK_KHZ * M1;
            let numer = ((target_khz as u64) * p * N) << 22;
            let m2 = (numer + denom / 2) / denom;
            let m2_int = (m2 >> 22) as u32;
            if !(2..=255).contains(&m2_int) {
                continue;
            }
            let vco = ((REFCLK_KHZ * M1 * m2) + (1 << 21)) >> 22;
            if !(VCO_MIN..=VCO_MAX).contains(&vco) {
                continue;
            }
            let dot = (vco + p / 2) / p;
            let err = dot.abs_diff(target_khz as u64);
            let better = match best {
                None => true,
                Some((best_err, _, _, _, _, _)) => err < best_err,
            };
            if better {
                best = Some((err, p1, p2, m2, vco as u32, dot as u32));
            }
        }
    }

    let (_, p1, p2, m2, vco_khz, dot_khz) = best?;
    glk_build_pll_params(p1, p2, 1, (m2 >> 22) as u32, (m2 & 0x3F_FFFF) as u32, vco_khz, dot_khz)
}

/// Fixed Gemini Lake `PORT_PLL` parameters for standard DisplayPort link rates.
pub fn glk_dp_pll_params(link_rate_khz: u32) -> Option<GlkPllParams> {
    let (p1, p2, m2_raw, vco_khz) = match link_rate_khz {
        162_000 => (4, 2, 0x0819_999Au32, 6_480_000),
        270_000 => (4, 1, 0x06C0_0000u32, 5_400_000),
        540_000 => (2, 1, 0x06C0_0000u32, 5_400_000),
        _ => return None,
    };
    glk_build_pll_params(
        p1,
        p2,
        1,
        m2_raw >> 22,
        m2_raw & 0x3F_FFFF,
        vco_khz,
        link_rate_khz,
    )
}

fn glk_build_pll_params(
    p1: u32,
    p2: u32,
    n: u32,
    m2_int: u32,
    m2_frac: u32,
    vco_khz: u32,
    dot_khz: u32,
) -> Option<GlkPllParams> {
    let (prop_coef, int_coef, gain_ctl, targ_cnt) = if (6_200_000..=6_700_000).contains(&vco_khz) {
        (4, 9, 3, 8)
    } else if vco_khz == 5_400_000 {
        (3, 8, 1, 9)
    } else if (4_800_000..6_200_000).contains(&vco_khz) {
        (5, 11, 3, 9)
    } else {
        return None;
    };
    let lane_stagger = if dot_khz > 270_000 {
        0x18
    } else if dot_khz > 135_000 {
        0x0D
    } else if dot_khz > 67_000 {
        0x07
    } else if dot_khz > 33_000 {
        0x04
    } else {
        0x02
    };
    Some(GlkPllParams {
        p1,
        p2,
        n,
        m2_int,
        m2_frac,
        vco_khz,
        dot_khz,
        prop_coef,
        int_coef,
        gain_ctl,
        targ_cnt,
        lane_stagger,
    })
}

/// Enable and lock Gemini Lake `PORT_PLL` for `port` (`DDI B` or `DDI C`).
pub fn glk_enable_port_pll<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    port: DdiPort,
    pll: &GlkPllParams,
    delay_us: &mut D,
) -> bool {
    let phy = port.glk_phy();
    let base = bxt_phy_base(phy);
    let en_reg = BXT_PORT_PLL_ENABLE_A + port.idx() * 4;

    // Select non-SSC 100 MHz reference clock, then power on GLK PORT_PLL.
    let v = mmio.read32(en_reg) | PORT_PLL_REF_SEL | PORT_PLL_POWER_ENABLE;
    mmio.write32(en_reg, v);
    let mut pw_ok = false;
    for _ in 0..40 {
        if (mmio.read32(en_reg) & PORT_PLL_POWER_STATE) != 0 {
            pw_ok = true;
            break;
        }
        delay_us(10);
    }
    if !pw_ok {
        return false;
    }

    // Disable 10-bit clock during programming.
    let ebb4_reg = base + 0x38;
    let ebb0_reg = base + 0x34;
    let pll0_reg = base + 0x100;
    mmio.write32(ebb4_reg, mmio.read32(ebb4_reg) & !(1 << 13));

    // P1 & P2 in EBB_0.
    let ebb0 = (mmio.read32(ebb0_reg) & !((0x7 << 13) | (0x1F << 8)))
        | ((pll.p1 & 0x7) << 13)
        | ((pll.p2 & 0x1F) << 8);
    mmio.write32(ebb0_reg, ebb0);

    // M2 int, N, M2 frac, frac enable.
    let p0 = (mmio.read32(pll0_reg) & !0xFF) | (pll.m2_int & 0xFF);
    mmio.write32(pll0_reg, p0);
    let p1r = (mmio.read32(pll0_reg + 4) & !(0xF << 8)) | ((pll.n & 0xF) << 8);
    mmio.write32(pll0_reg + 4, p1r);
    let p2r = (mmio.read32(pll0_reg + 8) & !0x3F_FFFF) | (pll.m2_frac & 0x3F_FFFF);
    mmio.write32(pll0_reg + 8, p2r);
    let p3r = (mmio.read32(pll0_reg + 12) & !(1 << 16))
        | if pll.m2_frac != 0 { 1 << 16 } else { 0 };
    mmio.write32(pll0_reg + 12, p3r);

    // Loop filter coefficients (PLL_6), target count (PLL_8), lock threshold (PLL_9), DCO amp (PLL_10).
    let p6 = (mmio.read32(pll0_reg + 24) & !((0x7 << 16) | (0x1F << 8) | 0xF))
        | ((pll.gain_ctl & 0x7) << 16)
        | ((pll.int_coef & 0x1F) << 8)
        | (pll.prop_coef & 0xF);
    mmio.write32(pll0_reg + 24, p6);
    let p8 = (mmio.read32(pll0_reg + 32) & !0x3FF) | (pll.targ_cnt & 0x3FF);
    mmio.write32(pll0_reg + 32, p8);
    let p9 = (mmio.read32(pll0_reg + 36) & !(0x7 << 1)) | (5 << 1);
    mmio.write32(pll0_reg + 36, p9);
    let p10 = (mmio.read32(pll0_reg + 40) & !((1 << 27) | (0xF << 10))) | (1 << 27) | (15 << 10);
    mmio.write32(pll0_reg + 40, p10);

    // Recalibrate and enable 10-bit clock in EBB_4.
    let e4 = mmio.read32(ebb4_reg) | (1 << 14);
    mmio.write32(ebb4_reg, e4);
    mmio.write32(ebb4_reg, e4 | (1 << 13));

    // Enable PORT_PLL and wait for PORT_PLL_LOCK.
    mmio.write32(en_reg, mmio.read32(en_reg) | PORT_PLL_ENABLE);
    let _ = mmio.read32(en_reg);
    let mut locked = false;
    for _ in 0..40 {
        if (mmio.read32(en_reg) & PORT_PLL_LOCK) != 0 {
            locked = true;
            break;
        }
        delay_us(10);
    }
    if !locked {
        return false;
    }

    // GLK TX DW5 DCC delay range 2 + PCS DW12 lane stagger.
    let dw5 = mmio.read32(base + 0x514) | (1 << 8);
    mmio.write32(base + 0xD14, dw5);
    let dw12 = (mmio.read32(base + 0x430) & !((1 << 6) | 0x1F)) | (1 << 6) | (pll.lane_stagger & 0x1F);
    mmio.write32(base + 0xC30, dw12);
    true
}

pub fn glk_disable_port_pll<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    port: DdiPort,
    delay_us: &mut D,
) {
    let en_reg = BXT_PORT_PLL_ENABLE_A + port.idx() * 4;
    mmio.write32(en_reg, mmio.read32(en_reg) & !PORT_PLL_ENABLE);
    let _ = mmio.read32(en_reg);
    mmio.write32(en_reg, mmio.read32(en_reg) & !PORT_PLL_POWER_ENABLE);
    for _ in 0..40 {
        if (mmio.read32(en_reg) & PORT_PLL_POWER_STATE) == 0 {
            break;
        }
        delay_us(10);
    }
}

fn glk_set_tx_signal_levels<M: Gen9Mmio>(
    mmio: &mut M,
    port: DdiPort,
    entry: (u32, u32, bool, u32),
) {
    let base = bxt_phy_base(port.glk_phy());
    let (margin, scale, enable_dcomp, deemph) = entry;
    let pcs10 = mmio.read32(base + 0x428) & !((1 << 31) | (1 << 30));
    mmio.write32(base + 0xC28, pcs10);

    let dw2 = (mmio.read32(base + 0x508) & !((0xFF << 16) | (0xFF << 8)))
        | ((margin & 0xFF) << 16)
        | ((scale & 0xFF) << 8);
    mmio.write32(base + 0xD08, dw2);

    let mut dw3 = mmio.read32(base + 0x50C) & !(1 << 26);
    if enable_dcomp {
        dw3 |= 1 << 26;
    }
    mmio.write32(base + 0xD0C, dw3);

    let dw4 = (mmio.read32(base + 0x510) & !(0xFF << 24)) | ((deemph & 0xFF) << 24);
    mmio.write32(base + 0xD10, dw4);

    let pcs10_en = mmio.read32(base + 0x428) | (1 << 31) | (1 << 30);
    mmio.write32(base + 0xC28, pcs10_en);
}

fn glk_set_lane_latency_optim<M: Gen9Mmio>(mmio: &mut M, port: DdiPort, lane_count: u8) {
    let base = bxt_phy_base(port.glk_phy());
    // Matches i915 `bxt_ddi_phy_calc_lane_lat_optim_mask`: BIT(3)|BIT(2)|BIT(0) for 4 lanes.
    let mask: u8 = match lane_count {
        1 => 0b0000,
        2 => 0b0101,
        _ => 0b1101,
    };
    for lane in 0..4usize {
        let lane_off = (lane >> 1) * 0x200 + (lane & 1) * 0x80;
        let reg = base + 0x538 + lane_off;
        let mut v = mmio.read32(reg) & !(1 << 30);
        if (mask & (1 << lane)) != 0 {
            v |= 1 << 30;
        }
        mmio.write32(reg, v);
    }
}

// --- SKL/KBL Shared DPLL1 for DisplayPort (USB-C Alt Mode on Dell XPS 13 9370) ---

pub fn skl_enable_dpll1_dp<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    port: DdiPort,
    link_rate_khz: u32,
    delay_us: &mut D,
) -> bool {
    let rate_code: u32 = match link_rate_khz {
        162_000 => 2, // DPLL_CTRL1_LINK_RATE_810
        270_000 => 1, // DPLL_CTRL1_LINK_RATE_1350
        540_000 => 0, // DPLL_CTRL1_LINK_RATE_2700
        _ => return false,
    };
    // Disable DPLL1 first if already running so link rate changes latch reliably.
    let lcpll = mmio.read32(LCPLL2_CTL);
    if (lcpll & LCPLL_PLL_ENABLE) != 0 {
        mmio.write32(LCPLL2_CTL, lcpll & !LCPLL_PLL_ENABLE);
        let _ = mmio.read32(LCPLL2_CTL);
        delay_us(50);
    }

    // Configure DPLL1 (slot id = 1, bits 6..11 of DPLL_CTRL1).
    let mut ctrl1 = mmio.read32(DPLL_CTRL1);
    ctrl1 &= !(0x3F << 6);
    ctrl1 |= (1 << 6) | (rate_code << 7); // OVERRIDE(1) | LINK_RATE(rate_code, 1)
    mmio.write32(DPLL_CTRL1, ctrl1);
    let _ = mmio.read32(DPLL_CTRL1);

    // Enable LCPLL2_CTL (DPLL1) and wait for DPLL_LOCK(1) = bit 8 of DPLL_STATUS.
    mmio.write32(LCPLL2_CTL, mmio.read32(LCPLL2_CTL) | LCPLL_PLL_ENABLE);
    let _ = mmio.read32(LCPLL2_CTL);
    let mut locked = false;
    for _ in 0..100 {
        if (mmio.read32(DPLL_STATUS) & (1 << 8)) != 0 {
            locked = true;
            break;
        }
        delay_us(50);
    }
    if !locked {
        return false;
    }

    // Route DPLL1 to `port` in DPLL_CTRL2 and ungate DDI clock.
    let p = port.idx() as u32;
    let mut ctrl2 = mmio.read32(DPLL_CTRL2);
    ctrl2 &= !(3 << (p * 3 + 1));
    ctrl2 &= !(1 << (p + 15)); // clear DDI_CLK_OFF(port)
    ctrl2 |= (1 << (p * 3)) | (1 << (p * 3 + 1)); // OVERRIDE(port) | CLK_SEL(DPLL1=1, port)
    mmio.write32(DPLL_CTRL2, ctrl2);
    let _ = mmio.read32(DPLL_CTRL2);
    true
}

pub fn skl_disable_dpll1<M: Gen9Mmio>(mmio: &mut M, port: DdiPort) {
    let p = port.idx() as u32;
    let ctrl2 = mmio.read32(DPLL_CTRL2) | (1 << (p + 15));
    mmio.write32(DPLL_CTRL2, ctrl2);
    mmio.write32(LCPLL2_CTL, mmio.read32(LCPLL2_CTL) & !LCPLL_PLL_ENABLE);
    let _ = mmio.read32(LCPLL2_CTL);
}

fn skl_set_iboost<M: Gen9Mmio>(mmio: &mut M, port: DdiPort, iboost: u32) {
    let p = port.idx() as u32;
    let mut bmu = mmio.read32(DISPIO_CR_TX_BMU_CR0);
    bmu &= !((7 << (8 + 3 * p)) | (1 << (23 + p)));
    if iboost != 0 {
        bmu |= (iboost & 7) << (8 + 3 * p);
    } else {
        bmu |= 1 << (23 + p); // BALANCE_LEG_DISABLE(port)
    }
    mmio.write32(DISPIO_CR_TX_BMU_CR0, bmu);
}

fn skl_program_dp_buf_trans<M: Gen9Mmio>(mmio: &mut M, port: DdiPort) {
    let base = DDI_BUF_TRANS_BASE + port.idx() * 0x60;
    for (i, &(lo, hi, _iboost)) in KBL_TRANS_DP.iter().enumerate() {
        mmio.write32(base + i * 8, lo);
        mmio.write32(base + i * 8 + 4, hi);
    }
    skl_set_iboost(mmio, port, KBL_TRANS_DP[0].2);
}

// --- DisplayPort Bandwidth Selection, M/N Ratio, and Link Training ---

/// Return all supported `(link_rate_khz, lane_count)` pairs that carry `mode` at 24 bpp,
/// ordered from lowest link rate / lane count upward so link training can fall back to
/// higher rates (e.g. HBR2 540 MHz) when a USB-C DP retimer prefers them.
pub fn choose_dp_link_candidates(mode: &DisplayMode, dpcd: &DpcdCaps) -> Vec<(u32, u8)> {
    // 24 bpp requires `pixel_clock_khz * 3` bytes/s; each DP lane carries `link_rate_khz` bytes/s
    // (10 bits/symbol -> 1 byte/symbol after 8b/10b encoding). Add 2% margin for framing.
    let need_kbps = (mode.pixel_clock_khz as u64) * 3 * 102 / 100;
    let max_rate = dpcd.max_link_rate_khz();
    let max_lanes = dpcd.max_lane_count;
    let mut out = Vec::new();
    for &rate in &[162_000u32, 270_000, 540_000] {
        if rate > max_rate {
            continue;
        }
        for &lanes in &[1u8, 2, 4] {
            if lanes > max_lanes {
                continue;
            }
            if (rate as u64) * (lanes as u64) >= need_kbps {
                out.push((rate, lanes));
                break;
            }
        }
    }
    out
}

/// Choose the minimum `(link_rate_khz, lane_count)` that carries `mode` at 24 bpp (8b/10b).
pub fn choose_dp_link_config(mode: &DisplayMode, dpcd: &DpcdCaps) -> Option<(u32, u8)> {
    choose_dp_link_candidates(mode, dpcd).into_iter().next()
}

/// Compute Intel Gen9 DisplayPort `DATA_M1/N1` and `LINK_M1/N1` register values.
pub fn compute_dp_m_n(pixel_clock_khz: u32, link_rate_khz: u32, lane_count: u8) -> DpLinkMN {
    const N_VAL: u64 = 0x0008_0000; // 524288
    let bpp = 24u64;
    let lanes = (lane_count.max(1)) as u64;
    let link_bw = (link_rate_khz as u64) * lanes * 8;
    let data_rate = (pixel_clock_khz as u64) * bpp;
    let data_m = ((data_rate * N_VAL) / link_bw.max(1)).clamp(1, N_VAL - 1) as u32;
    let link_m = (((pixel_clock_khz as u64) * N_VAL) / (link_rate_khz as u64).max(1))
        .clamp(1, N_VAL - 1) as u32;
    let tu_size = (((data_rate * 64) + link_bw - 1) / link_bw.max(1)).clamp(1, 64) as u32;
    DpLinkMN {
        tu_size,
        data_m,
        data_n: N_VAL as u32,
        link_m,
        link_n: N_VAL as u32,
    }
}

fn dp_vswing_entry_index(vswing: u8, preemph: u8) -> usize {
    match (vswing.min(3), preemph.min(3)) {
        (0, 0) => 0,
        (0, 1) => 1,
        (0, 2) => 2,
        (0, _) => 3,
        (1, 0) => 4,
        (1, 1) => 5,
        (1, _) => 6,
        (2, 0) => 7,
        (2, _) => 8,
        _ => 8,
    }
}

fn dp_apply_signal_level<M: Gen9Mmio>(
    mmio: &mut M,
    gen: IntelGen,
    port: DdiPort,
    lane_count: u8,
    vswing: u8,
    preemph: u8,
    enable_buf: bool,
) {
    let idx = dp_vswing_entry_index(vswing, preemph);
    let buf_reg = DDI_BUF_CTL_BASE + port.idx() * 0x100;
    let width_bits = ((lane_count.saturating_sub(1) as u32) & 0x7) << 1;
    let en = if enable_buf { DDI_BUF_CTL_ENABLE } else { 0 };
    if gen == IntelGen::Gen9Lp {
        glk_set_tx_signal_levels(mmio, port, BXT_TRANS_DP[idx.min(BXT_TRANS_DP.len() - 1)]);
        mmio.write32(buf_reg, en | width_bits);
    } else {
        let entry_idx = idx.min(KBL_TRANS_DP.len() - 1);
        skl_set_iboost(mmio, port, KBL_TRANS_DP[entry_idx].2);
        mmio.write32(buf_reg, en | ((entry_idx as u32) << 24) | width_bits);
    }
    let _ = mmio.read32(buf_reg);
}

fn dp_lane_train_byte(vswing: u8, preemph: u8) -> u8 {
    let max_vs = if vswing >= 2 { 0x04 } else { 0 };
    let max_pe = if preemph >= 3u8.saturating_sub(vswing) {
        0x20
    } else {
        0
    };
    (vswing & 0x3) | max_vs | ((preemph & 0x3) << 3) | max_pe
}

fn dp_max_requested_levels(status: &[u8; 6], lane_count: u8) -> (u8, u8) {
    let mut vs = 0u8;
    let mut pe = 0u8;
    for lane in 0..(lane_count as usize) {
        let adj = status[4 + lane / 2] >> ((lane & 1) * 4);
        vs = vs.max(adj & 0x3);
        pe = pe.max((adj >> 2) & 0x3);
    }
    if vs > 2 {
        vs = 2;
    }
    if vs + pe > 3 {
        pe = 3 - vs;
    }
    (vs, pe)
}

fn dp_cr_done(status: &[u8; 6], lane_count: u8) -> bool {
    for lane in 0..(lane_count as usize) {
        let st = (status[lane / 2] >> ((lane & 1) * 4)) & 0xF;
        if (st & 0x1) == 0 {
            return false;
        }
    }
    true
}

fn dp_eq_done(status: &[u8; 6], lane_count: u8) -> bool {
    if (status[2] & 0x1) == 0 {
        return false; // INTERLANE_ALIGN_DONE
    }
    for lane in 0..(lane_count as usize) {
        let st = (status[lane / 2] >> ((lane & 1) * 4)) & 0xF;
        if (st & 0x7) != 0x7 {
            return false; // CR_DONE | EQ_DONE | SYMBOL_LOCKED
        }
    }
    true
}

fn wait_ddi<M: Gen9Mmio>(
    mmio: &M,
    reg: usize,
    mask: u32,
    expected: u32,
    delay_us: &mut impl FnMut(u64),
) -> bool {
    for poll in 0..=40 {
        if poll != 0 {
            delay_us(50);
        }
        let value = mmio.read32(reg);
        if value != u32::MAX && value & mask == expected {
            return true;
        }
    }
    false
}

/// Run full DisplayPort 1.2 Clock Recovery (TPS1) + Channel Equalization (TPS3/TPS2)
/// link training on `port` and transition `DP_TP_CTL` to normal video mode.
pub fn dp_train_link<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    gen: IntelGen,
    port: DdiPort,
    link_rate_khz: u32,
    lane_count: u8,
    dpcd: &DpcdCaps,
    delay_us: &mut D,
) -> Result<(), String> {
    let bw_code: u8 = match link_rate_khz {
        162_000 => 0x06,
        270_000 => 0x0A,
        540_000 => 0x14,
        _ => return Err(format!("unsupported DP link rate {link_rate_khz}")),
    };
    let buf_reg = DDI_BUF_CTL_BASE + port.idx() * 0x100;
    let tp_ctl_reg = DP_TP_CTL_BASE + port.idx() * 0x100;
    let tp_st_reg = DP_TP_STATUS_BASE + port.idx() * 0x100;
    let enh_flag = if dpcd.enhanced_frame {
        DP_TP_CTL_ENHANCED_FRAME
    } else {
        0
    };

    // 1. Program DDI buffer translation table. Avoid writing DDI_BUF_CTL
    // before sampling the old enable bit for the retrain handshake below.
    if gen != IntelGen::Gen9Lp {
        skl_program_dp_buf_trans(mmio, port);
    } else {
        glk_set_lane_latency_optim(mmio, port, lane_count);
    }

    // 2. Wake sink to D0.
    let _ = dp_write_dpcd(mmio, port, 0x00600, &[0x01], delay_us);
    delay_us(1_000);

    // 3. Prepare link retrain (`intel_ddi_prepare_link_retrain`): disable active TP/DDI first,
    //    enable DP_TP_CTL (PAT1) and DDI_BUF_CTL, then wait > 518 us for DDI buffer active.
    let old_tp = mmio.read32(tp_ctl_reg);
    if (old_tp & DP_TP_CTL_ENABLE) != 0 {
        let old_buf = mmio.read32(buf_reg);
        let was_enabled = (old_buf & DDI_BUF_CTL_ENABLE) != 0;
        if was_enabled {
            mmio.write32(buf_reg, old_buf & !DDI_BUF_CTL_ENABLE);
        }
        mmio.write32(tp_ctl_reg, old_tp & !DP_TP_CTL_ENABLE);
        let _ = mmio.read32(tp_ctl_reg);
        if was_enabled && !wait_ddi(mmio, buf_reg, DDI_BUF_IS_IDLE, DDI_BUF_IS_IDLE, delay_us) {
            return Err("DP DDI failed to idle before retraining".to_string());
        }
    }

    dp_apply_signal_level(mmio, gen, port, lane_count, 0, 0, false);
    mmio.write32(tp_ctl_reg, DP_TP_CTL_ENABLE | enh_flag | DP_TP_CTL_TRAIN_PAT1);
    let _ = mmio.read32(tp_ctl_reg);
    dp_apply_signal_level(mmio, gen, port, lane_count, 0, 0, true);
    // Gen9 hardware requires > 518 us for DDI_BUF_CTL to leave idle (`intel_wait_ddi_buf_active`).
    delay_us(600);
    let mask = DDI_BUF_IS_IDLE | DDI_BUF_CTL_ENABLE;
    if !wait_ddi(mmio, buf_reg, mask, DDI_BUF_CTL_ENABLE, delay_us) {
        return Err("DP DDI activation timed out".to_string());
    }

    // 4. Configure sink 8b/10b coding, link rate, and lane count.
    let _ = dp_write_dpcd(mmio, port, 0x00107, &[0x00, 0x01], delay_us);
    let lane_reg = lane_count | if dpcd.enhanced_frame { 0x80 } else { 0 };
    if !dp_write_dpcd(mmio, port, 0x00100, &[bw_code, lane_reg], delay_us) {
        return Err(format!("AUX write 0x100 failed @{link_rate_khz}x{lane_count}"));
    }

    // 5. Phase 1: Clock Recovery (TPS1). Write 0x102 once, then only 0x103 on updates.
    let mut vs = 0u8;
    let mut pe = 0u8;
    let lane_b0 = dp_lane_train_byte(vs, pe);
    let init_cfg = [0x21u8, lane_b0, lane_b0, lane_b0, lane_b0];
    if !dp_write_dpcd(mmio, port, 0x00102, &init_cfg[..1 + lane_count as usize], delay_us) {
        return Err(format!("AUX write TPS1 failed @{link_rate_khz}x{lane_count}"));
    }

    let mut cr_ok = false;
    let mut same_req_tries = 1u8;
    let mut max_vswing_checked = false;
    let mut last_st = [0u8; 6];
    for _attempt in 0..20 {
        delay_us(400);
        let mut st = [0u8; 6];
        if !dp_read_dpcd(mmio, port, 0x00202, &mut st, delay_us) {
            return Err(format!("AUX read CR status failed @{link_rate_khz}x{lane_count}"));
        }
        last_st = st;
        if dp_cr_done(&st, lane_count) {
            cr_ok = true;
            break;
        }
        if same_req_tries >= 5 || max_vswing_checked {
            break;
        }
        let (nvs, npe) = dp_max_requested_levels(&st, lane_count);
        if nvs == vs && npe == pe {
            same_req_tries += 1;
        } else {
            same_req_tries = 1;
        }
        vs = nvs;
        pe = npe;
        if vs >= 2 && vs + pe >= 3 {
            max_vswing_checked = true;
        }
        dp_apply_signal_level(mmio, gen, port, lane_count, vs, pe, true);
        let lb = dp_lane_train_byte(vs, pe);
        let lane_cfg = [lb, lb, lb, lb];
        if !dp_write_dpcd(mmio, port, 0x00103, &lane_cfg[..lane_count as usize], delay_us) {
            return Err(format!("AUX write CR lanes failed @{link_rate_khz}x{lane_count}"));
        }
    }
    if !cr_ok {
        return Err(format!(
            "CR fail @{link_rate_khz}x{lane_count} vs={vs} pe={pe} st={:02x},{:02x},{:02x},{:02x},{:02x},{:02x}",
            last_st[0], last_st[1], last_st[2], last_st[3], last_st[4], last_st[5]
        ));
    }

    // 6. Phase 2: Channel Equalization (TPS3 when sink supports it, matching i915, else TPS2).
    let (tp_pat, dpcd_pat) = if dpcd.tps3_supported {
        (DP_TP_CTL_TRAIN_PAT3, 0x23u8)
    } else {
        (DP_TP_CTL_TRAIN_PAT2, 0x22u8)
    };
    let tp_eq = (mmio.read32(tp_ctl_reg) & !DP_TP_CTL_TRAIN_MASK) | tp_pat;
    mmio.write32(tp_ctl_reg, tp_eq);
    let _ = mmio.read32(tp_ctl_reg);

    let lb_eq = dp_lane_train_byte(vs, pe);
    let eq_init = [dpcd_pat, lb_eq, lb_eq, lb_eq, lb_eq];
    if !dp_write_dpcd(mmio, port, 0x00102, &eq_init[..1 + lane_count as usize], delay_us) {
        return Err(format!("AUX write TPS2/3 failed @{link_rate_khz}x{lane_count}"));
    }

    let mut eq_ok = false;
    let eq_delay = dpcd.training_aux_rd_interval_us.max(400) as u64;
    for _attempt in 0..5 {
        delay_us(eq_delay);
        let mut st = [0u8; 6];
        if !dp_read_dpcd(mmio, port, 0x00202, &mut st, delay_us) {
            return Err(format!("AUX read EQ status failed @{link_rate_khz}x{lane_count}"));
        }
        last_st = st;
        if !dp_cr_done(&st, lane_count) {
            return Err(format!(
                "EQ lost CR @{link_rate_khz}x{lane_count} vs={vs} pe={pe} st={:02x},{:02x},{:02x},{:02x},{:02x},{:02x}",
                st[0], st[1], st[2], st[3], st[4], st[5]
            ));
        }
        if dp_eq_done(&st, lane_count) {
            eq_ok = true;
            break;
        }
        let (nvs, npe) = dp_max_requested_levels(&st, lane_count);
        vs = nvs;
        pe = npe;
        dp_apply_signal_level(mmio, gen, port, lane_count, vs, pe, true);
        let lb = dp_lane_train_byte(vs, pe);
        let lane_cfg = [lb, lb, lb, lb];
        if !dp_write_dpcd(mmio, port, 0x00103, &lane_cfg[..lane_count as usize], delay_us) {
            return Err(format!("AUX write EQ lanes failed @{link_rate_khz}x{lane_count}"));
        }
    }
    if !eq_ok {
        return Err(format!(
            "EQ fail @{link_rate_khz}x{lane_count} vs={vs} pe={pe} st={:02x},{:02x},{:02x},{:02x},{:02x},{:02x}",
            last_st[0], last_st[1], last_st[2], last_st[3], last_st[4], last_st[5]
        ));
    }

    // 7. Phase 3: Send idle patterns, clear sink training pattern, enter normal video mode.
    let tp_idle = (mmio.read32(tp_ctl_reg) & !DP_TP_CTL_TRAIN_MASK) | DP_TP_CTL_TRAIN_IDLE;
    mmio.write32(tp_ctl_reg, tp_idle);
    if !wait_ddi(mmio, tp_st_reg, DP_TP_STATUS_IDLE_DONE, DP_TP_STATUS_IDLE_DONE, delay_us) {
        return Err("DP idle patterns timed out".to_string());
    }
    if !dp_write_dpcd(mmio, port, 0x00102, &[0x00], delay_us) {
        return Err("DP sink failed to exit training".to_string());
    }
    let tp_norm = (mmio.read32(tp_ctl_reg) & !DP_TP_CTL_TRAIN_MASK) | DP_TP_CTL_TRAIN_NORMAL;
    mmio.write32(tp_ctl_reg, tp_norm);
    let _ = mmio.read32(tp_ctl_reg);
    Ok(())
}

// --- Sink Probing (HDMI GMBUS on GLK DDI B; DP AUX on XPS DDI B/C & GLK DDI C) ---

/// Probe external ports on the current GPU, confirming live EDID/DPCD sinks.
/// Ports with HPD live asserted are probed first; when `probe_even_if_hpd_low` is true
/// (startup, manual `display auto`/`external`, or after an HPD IRQ), DDC/AUX is still
/// queried directly so monitors with delayed or inverted HPD pins are still detected.
pub fn probe_external_sink<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    gen: IntelGen,
    max_fb_bytes: u64,
    probe_even_if_hpd_low: bool,
    delay_us: &mut D,
) -> Option<ProbedSink> {
    let live = read_hpd_live_mask(mmio, gen);
    let max_pclk = max_pixel_clock_khz(mmio, gen);

    if gen == IntelGen::Gen9Lp {
        // GPD MicroPC: DDI B is HDMI-A-1 (GMBUS pin 1), DDI C is DP-1 (DP AUX C).
        if (live & DdiPort::B.bit()) != 0 || probe_even_if_hpd_low {
            if let Some(edid_raw) = gmbus_read_edid_block(mmio, gen, DdiPort::B.glk_gmbus_pin(), 0, delay_us) {
                if let Some(mut parsed) = parse_edid(&edid_raw) {
                    if edid_raw[126] > 0 {
                        if let Some(ext) =
                            gmbus_read_edid_block(mmio, gen, DdiPort::B.glk_gmbus_pin(), 128, delay_us)
                        {
                            parse_cea_extension(&ext, &mut parsed.modes);
                        }
                    }
                    return Some(sink_from_edid(
                        DdiPort::B,
                        ExtProto::Hdmi,
                        parsed,
                        None,
                        max_pclk,
                        max_fb_bytes,
                    ));
                }
            }
        }
        if (live & DdiPort::C.bit()) != 0 || probe_even_if_hpd_low {
            if let Some(sink) = probe_dp_port(mmio, gen, DdiPort::C, max_pclk, max_fb_bytes, delay_us) {
                return Some(sink);
            }
        }
        None
    } else {
        // Dell XPS 13 9370: USB-C DP Alt Mode routes to DDI B, DDI C, and DDI D.
        // Probe HPD-high ports first, then remaining ports when direct probing is requested.
        for pass_live_only in [true, false] {
            if !pass_live_only && !probe_even_if_hpd_low {
                break;
            }
            for port in [DdiPort::B, DdiPort::C, DdiPort::D] {
                let is_high = (live & port.bit()) != 0;
                if pass_live_only != is_high {
                    continue;
                }
                if let Some(sink) = probe_dp_port(mmio, gen, port, max_pclk, max_fb_bytes, delay_us) {
                    return Some(sink);
                }
            }
        }
        None
    }
}

fn probe_dp_port<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    gen: IntelGen,
    port: DdiPort,
    max_pclk: u32,
    max_fb_bytes: u64,
    delay_us: &mut D,
) -> Option<ProbedSink> {
    if !set_power_well(mmio, PW_IDX_PW_2, true, delay_us) {
        return None;
    }
    if gen == IntelGen::Gen9Lp {
        let _ = set_power_well(mmio, port.glk_pw_aux_idx(), true, delay_us);
    } else {
        let _ = set_power_well(mmio, PW_IDX_MISC_IO, true, delay_us);
    }
    let mut dpcd_raw = [0u8; 16];
    if !dp_read_dpcd(mmio, port, 0x00000, &mut dpcd_raw, delay_us) {
        return None;
    }
    let dpcd = DpcdCaps::parse(&dpcd_raw)?;
    // Wake sink or DP-to-HDMI dock bridge to D0 before inspecting downstream status / EDID.
    let _ = dp_write_dpcd(mmio, port, 0x00600, &[0x01], delay_us);
    delay_us(2_000);
    // DP 1.2 §5.3.1.2: branch devices (such as USB-C dock DP-to-HDMI bridges) respond to DPCD
    // even when no HDMI cable is plugged into the dock; verify `SINK_COUNT` (`DPCD 0x00200`).
    if dpcd.is_branch_device {
        let mut sink_cnt = [0u8; 1];
        if dp_read_dpcd(mmio, port, 0x00200, &mut sink_cnt, delay_us)
            && (sink_cnt[0] & 0x3F) == 0
        {
            return None;
        }
    }
    let read_parsed_edid = |m: &mut M, d: &mut D| -> Option<ParsedEdid> {
        let raw = dp_read_edid_block_over_aux(m, port, 0, d)?;
        let mut p = parse_edid(&raw)?;
        if raw[126] > 0 {
            if let Some(ext) = dp_read_edid_block_over_aux(m, port, 128, d) {
                parse_cea_extension(&ext, &mut p.modes);
            }
        }
        Some(p)
    };
    let parsed = read_parsed_edid(mmio, delay_us)
        .or_else(|| {
            if dpcd.is_branch_device {
                delay_us(10_000);
                read_parsed_edid(mmio, delay_us)
            } else {
                None
            }
        })
        .unwrap_or(ParsedEdid {
            manufacturer: *b"DP ",
            product_code: 0,
            name: String::from(if dpcd.is_branch_device {
                "USB-C Dock HDMI"
            } else {
                "USB-C DP"
            }),
            digital: true,
            modes: alloc::vec![DisplayMode::MODE_1920X1080_60, DisplayMode::MODE_1280X720_60],
        });
    Some(sink_from_edid(
        port,
        ExtProto::DisplayPort,
        parsed,
        Some(dpcd),
        max_pclk,
        max_fb_bytes,
    ))
}

fn sink_from_edid(
    port: DdiPort,
    proto: ExtProto,
    parsed: ParsedEdid,
    dpcd: Option<DpcdCaps>,
    max_pclk: u32,
    max_fb_bytes: u64,
) -> ProbedSink {
    // Cap candidate pixel clock to what the negotiated DP link (rate * lanes at 24 bpp) can carry.
    let eff_max_pclk = if let Some(d) = dpcd {
        let dp_cap = ((d.max_link_rate_khz() as u64) * (d.max_lane_count as u64) * 100 / 306) as u32;
        max_pclk.min(dp_cap)
    } else {
        max_pclk
    };
    let mode = select_best_mode(&parsed.modes, eff_max_pclk, max_fb_bytes);
    let mut all_modes = parsed.modes;
    if !all_modes
        .iter()
        .any(|m| m.width == DisplayMode::MODE_1920X1080_60.width && m.height == DisplayMode::MODE_1920X1080_60.height)
    {
        all_modes.push(DisplayMode::MODE_1920X1080_60);
    }
    if !all_modes
        .iter()
        .any(|m| m.width == DisplayMode::MODE_1280X720_60.width && m.height == DisplayMode::MODE_1280X720_60.height)
    {
        all_modes.push(DisplayMode::MODE_1280X720_60);
    }
    let monitor_name = if parsed.name.is_empty() {
        format!("{} {}", proto.label(), port.name())
    } else {
        parsed.name
    };
    ProbedSink {
        port,
        proto,
        monitor_name,
        mode,
        all_modes,
        dpcd,
    }
}

// --- Integrated Screen Stop / Restore & Pipe B Modeset ---

/// Stop the integrated panel (Pipe A planes + internal backlight PWM) while preserving
/// the underlying eDP / MIPI-DSI link state for instant restoration on external disconnect.
pub fn suspend_internal_panel<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    internal_pipe: u8,
    saved: &mut SavedInternalPanel,
    delay_us: &mut D,
) -> bool {
    let off = pipe_offset(internal_pipe);
    if !saved.saved {
        saved.pipe = internal_pipe;
        saved.plane_ctl = mmio.read32(PLANE_CTL_1_BASE + off);
        saved.plane_surf = mmio.read32(PLANE_SURF_1_BASE + off);
        saved.plane_ddb = mmio.read32(PLANE_BUF_CFG_1_BASE + off);
        saved.blc_ctl1 = mmio.read32(BLC_PWM_CTL1);
        saved.blc_duty1 = mmio.read32(BLC_PWM_DUTY1);
        saved.pp_control = mmio.read32(PP_CONTROL);
        saved.saved = true;
    }
    if saved.suspended {
        return true;
    }
    // 1. Turn off integrated panel backlight (both PCH/BXT PWM and eDP PP_CONTROL BLC bit).
    if (saved.blc_ctl1 & BLC_PWM_ENABLE) != 0 {
        mmio.write32(BLC_PWM_DUTY1, 0);
        mmio.write32(BLC_PWM_CTL1, saved.blc_ctl1 & !BLC_PWM_ENABLE);
    }
    if (saved.pp_control & EDP_BLC_ENABLE) != 0 {
        mmio.write32(PP_CONTROL, saved.pp_control & !EDP_BLC_ENABLE);
    }
    // 2. Disable Pipe A hardware cursor and primary plane and release their DDB blocks
    //    so Pipe B can allocate DDB without hardware overlap or FIFO underruns.
    mmio.write32(CUR_CTL_BASE + off, CUR_MODE_DISABLE);
    mmio.write32(CUR_BUF_CFG_BASE + off, 0);
    mmio.write32(CUR_BASE_BASE + off, 0);
    mmio.write32(PLANE_CTL_1_BASE + off, 0);
    mmio.write32(PLANE_BUF_CFG_1_BASE + off, 0);
    mmio.write32(PLANE_SURF_1_BASE + off, saved.plane_surf);
    saved.suspended = true;
    wait_for_frame(mmio, internal_pipe, delay_us)
}

/// Restore the integrated panel (Pipe A primary plane + saved backlight PWM/eDP BLC).
pub fn resume_internal_panel<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    saved: &mut SavedInternalPanel,
    delay_us: &mut D,
) -> bool {
    if !saved.saved || !saved.suspended {
        return true;
    }
    let off = pipe_offset(saved.pipe);
    mmio.write32(PLANE_BUF_CFG_1_BASE + off, saved.plane_ddb);
    mmio.write32(PLANE_CTL_1_BASE + off, saved.plane_ctl);
    mmio.write32(PLANE_SURF_1_BASE + off, saved.plane_surf);
    // Restore the backlight even if the frame counter stops during recovery.
    let latched = wait_for_frame(mmio, saved.pipe, delay_us);
    if (saved.blc_ctl1 & BLC_PWM_ENABLE) != 0 {
        mmio.write32(BLC_PWM_DUTY1, saved.blc_duty1);
        mmio.write32(BLC_PWM_CTL1, saved.blc_ctl1);
    }
    if (saved.pp_control & EDP_BLC_ENABLE) != 0 {
        mmio.write32(PP_CONTROL, saved.pp_control);
    }
    saved.suspended = false;
    latched
}

/// Program GGTT PTEs at `EXT_FB_GGTT_BASE` for a physically contiguous external framebuffer.
pub fn map_external_fb_ggtt<M: Gen9Mmio>(mmio: &mut M, fb_phys: u64, pages: usize) -> bool {
    let first_page = (EXT_FB_GGTT_BASE as usize) / 4096;
    if GEN9_GGTT_OFFSET + (first_page + pages) * 8 > GEN9_BAR0_SIZE {
        return false;
    }
    for i in 0..pages {
        let pte_off = GEN9_GGTT_OFFSET + (first_page + i) * 8;
        mmio.write64(pte_off, encode_ggtt_pte(fb_phys + (i as u64) * 4096));
    }
    let _ = mmio.read64(GEN9_GGTT_OFFSET + (first_page + pages.saturating_sub(1)) * 8);
    true
}

fn write_hdmi_avi_infoframe<M: Gen9Mmio>(mmio: &mut M, pipe: u8) {
    let off = pipe_offset(pipe);
    // Standard 17-byte HDMI AVI InfoFrame (Version 2, RGB full range, no scaling).
    // Header: type=0x82, version=0x02, length=0x0D; body bytes 1..13 = 0x00, checksum = 0x6F.
    let mut pkt = [0u8; 20];
    pkt[0] = 0x82;
    pkt[1] = 0x02;
    pkt[2] = 0x0D;
    let sum = pkt[..3].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    pkt[3] = 0u8.wrapping_sub(sum);
    mmio.write32(HSW_VIDEO_DIP_CTL_BASE + off, 0);
    for i in 0..5usize {
        let dw = u32::from_le_bytes([
            pkt[i * 4],
            pkt[i * 4 + 1],
            pkt[i * 4 + 2],
            pkt[i * 4 + 3],
        ]);
        mmio.write32(HSW_VIDEO_DIP_AVI_BASE + off + i * 4, dw);
    }
    mmio.write32(HSW_VIDEO_DIP_CTL_BASE + off, VIDEO_DIP_ENABLE_AVI_HSW);
}

fn program_pipe_b_timings_and_plane<M: Gen9Mmio>(
    mmio: &mut M,
    gen: IntelGen,
    mode: &DisplayMode,
    proto: ExtProto,
    port: DdiPort,
    dp_mn: Option<DpLinkMN>,
    lane_count: u8,
) -> (u32, u32) {
    let off = pipe_offset(EXT_PIPE);
    let stride_px = mode.aligned_stride_pixels();
    let stride_64b = (stride_px * 4) / 64;

    // 1. Transcoder timings (all values are 0-based: value - 1).
    mmio.write32(
        TRANS_HTOTAL_BASE + off,
        ((mode.htotal - 1) << 16) | (mode.width - 1),
    );
    mmio.write32(
        TRANS_HBLANK_BASE + off,
        ((mode.htotal - 1) << 16) | (mode.width - 1),
    );
    mmio.write32(
        TRANS_HSYNC_BASE + off,
        ((mode.hsync_end - 1) << 16) | (mode.hsync_start - 1),
    );
    mmio.write32(
        TRANS_VTOTAL_BASE + off,
        ((mode.vtotal - 1) << 16) | (mode.height - 1),
    );
    mmio.write32(
        TRANS_VBLANK_BASE + off,
        ((mode.vtotal - 1) << 16) | (mode.height - 1),
    );
    mmio.write32(
        TRANS_VSYNC_BASE + off,
        ((mode.vsync_end - 1) << 16) | (mode.vsync_start - 1),
    );
    mmio.write32(
        PIPE_SRC_BASE + off,
        ((mode.width - 1) << 16) | (mode.height - 1),
    );

    if let Some(mn) = dp_mn {
        mmio.write32(
            PIPE_DATA_M1_BASE + off,
            (((mn.tu_size - 1) & 0x3F) << 25) | (mn.data_m & 0x00FF_FFFF),
        );
        mmio.write32(PIPE_DATA_N1_BASE + off, mn.data_n & 0x00FF_FFFF);
        mmio.write32(PIPE_LINK_M1_BASE + off, mn.link_m & 0x00FF_FFFF);
        mmio.write32(PIPE_LINK_N1_BASE + off, mn.link_n & 0x00FF_FFFF);
        // 8 bpc RGB synchronous clock MSA MISC.
        mmio.write32(TRANS_MSA_MISC_BASE + off, (1 << 5) | 1);
    }

    // 2. Select DDI port clock for Transcoder B.
    mmio.write32(
        TRANS_CLK_SEL_BASE + (EXT_PIPE as usize) * 4,
        ((port.idx() as u32) + 1) << 29,
    );

    // 3. Configure TRANS_DDI_FUNC_CTL_B.
    let mut ddi_func = TRANS_DDI_FUNC_ENABLE
        | ((port.idx() as u32) << 28)
        | TRANS_DDI_BPC_8
        | if mode.hsync_pos { TRANS_DDI_PHSYNC } else { 0 }
        | if mode.vsync_pos { TRANS_DDI_PVSYNC } else { 0 };
    match proto {
        ExtProto::Hdmi => {
            ddi_func |= TRANS_DDI_MODE_HDMI;
            write_hdmi_avi_infoframe(mmio, EXT_PIPE);
        }
        ExtProto::DisplayPort => {
            ddi_func |= TRANS_DDI_MODE_DP_SST | (((lane_count.saturating_sub(1) as u32) & 7) << 1);
        }
    }
    mmio.write32(TRANS_DDI_FUNC_CTL_BASE + off, ddi_func);

    // 4. Allocate non-overlapping Pipe B DDB blocks (upper half of hardware DDB) and L0 watermark.
    let (ddb_start, ddb_end) = if gen == IntelGen::Gen9Lp {
        (512u32, 1007u32)
    } else {
        (448u32, 880u32)
    };
    let plane_ddb = encode_ddb(ddb_start, ddb_end);
    let line_blocks = (stride_px * 4).div_ceil(512).max(4);
    let wm0_blocks = (line_blocks * 2 + 4).min(ddb_end - ddb_start - 64);
    mmio.write32(PLANE_BUF_CFG_1_BASE + off, plane_ddb);
    mmio.write32(
        PLANE_WM_1_0_BASE + off,
        (1 << 31) | (2 << 14) | (wm0_blocks & 0x3FF),
    );
    for lvl in 1..8usize {
        mmio.write32(PLANE_WM_1_0_BASE + off + lvl * 4, 0);
    }

    // 5. Program Primary Plane 1B (linear XRGB8888 at EXT_FB_GGTT_BASE).
    mmio.write32(PLANE_POS_1_BASE + off, 0);
    mmio.write32(PLANE_OFFSET_1_BASE + off, 0);
    mmio.write32(
        PLANE_SIZE_1_BASE + off,
        ((mode.height - 1) << 16) | (mode.width - 1),
    );
    mmio.write32(PLANE_STRIDE_1_BASE + off, stride_64b & 0x3FF);
    mmio.write32(PLANE_CTL_1_BASE + off, PLANE_CTL_XRGB8888_LINEAR);
    mmio.write32(PLANE_SURF_1_BASE + off, EXT_FB_GGTT_BASE);

    // 6. Enable Pipe B transcoder.
    mmio.write32(PIPE_CONF_BASE + off, PIPE_CONF_ENABLE);
    let _ = mmio.read32(PIPE_CONF_BASE + off);
    (stride_px, plane_ddb)
}

/// Enable an external HDMI or DisplayPort sink on Pipe B, then turn off the integrated panel.
/// On any PLL lock or DP link training failure, rolls back without disturbing the integrated screen.
#[allow(clippy::too_many_arguments)]
pub fn enable_external_output<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    gen: IntelGen,
    internal_pipe: u8,
    sink: &ProbedSink,
    ext_fb_phys: u64,
    ext_fb_pages: usize,
    saved_internal: &mut SavedInternalPanel,
    delay_us: &mut D,
) -> Result<ActiveExternal, String> {
    if internal_pipe == EXT_PIPE || saved_internal.external_scanout {
        return Err("Pipe B is already in use".to_string());
    }
    if !map_external_fb_ggtt(mmio, ext_fb_phys, ext_fb_pages) {
        return Err("external GGTT mapping out of BAR0 range".to_string());
    }
    if !set_power_well(mmio, PW_IDX_PW_2, true, delay_us) {
        return Err("PW2 power well timeout".to_string());
    }

    let max_fb_bytes = (ext_fb_pages as u64).saturating_mul(4096);
    let (chosen_mode, link_rate_khz, lane_count, dp_mn) = match sink.proto {
        ExtProto::Hdmi => {
            if gen != IntelGen::Gen9Lp {
                return Err("HDMI path requires Gen9LP".to_string());
            }
            let pll = glk_calc_hdmi_pll(sink.mode.pixel_clock_khz)
                .ok_or_else(|| "GLK HDMI PLL divider out of range".to_string())?;
            if !glk_phy_init(mmio, sink.port, delay_us) {
                return Err("GLK DPIO PHY init timeout".to_string());
            }
            // Per Intel GLK BSpec / Linux `intel_ddi_pre_enable_hdmi`, PORT_PLL must lock
            // before requesting `DDI_IO` in `HSW_PWR_WELL_CTL2` (otherwise DDI_IO times out
            // whenever firmware did not pre-enable the port at boot).
            if !glk_enable_port_pll(mmio, sink.port, &pll, delay_us) {
                glk_phy_uninit(mmio, sink.port.glk_phy());
                return Err("GLK PORT_PLL lock timeout".to_string());
            }
            if !set_power_well(mmio, sink.port.pw_ddi_idx(), true, delay_us) {
                glk_disable_port_pll(mmio, sink.port, delay_us);
                glk_phy_uninit(mmio, sink.port.glk_phy());
                return Err("GLK DDI power well timeout".to_string());
            }
            glk_set_tx_signal_levels(mmio, sink.port, BXT_HDMI_DEFAULT_TX);
            glk_set_lane_latency_optim(mmio, sink.port, 4);
            (sink.mode, sink.mode.pixel_clock_khz, 4u8, None)
        }
        ExtProto::DisplayPort => {
            let dpcd = sink.dpcd.as_ref().ok_or_else(|| "missing DPCD caps".to_string())?;
            if gen == IntelGen::Gen9Lp {
                if !glk_phy_init(mmio, sink.port, delay_us) {
                    return Err("GLK DPIO PHY init timeout".to_string());
                }
            } else if !set_power_well(mmio, PW_IDX_MISC_IO, true, delay_us) {
                return Err("DP misc IO power well timeout".to_string());
            }
            // Build `(mode, rate, lanes)` attempts: first for `sink.mode`, then automatic
            // 2-lane and 1-lane mode downgrades so USB-C Pin Assignment D docks (2 DP lanes
            // + USB 3.0 whose bridge chip still advertises 4 lanes in DPCD) fall back to
            // 2-lane 4K@30/1440p@60/1080p@60 instead of aborting on 4-lane CR failure.
            let max_pclk = max_pixel_clock_khz(mmio, gen);
            let mut plan: Vec<(DisplayMode, u32, u8)> = Vec::new();
            for (rate, lanes) in choose_dp_link_candidates(&sink.mode, dpcd) {
                plan.push((sink.mode, rate, lanes));
            }
            for &cap_lanes in &[2u8, 1u8] {
                if cap_lanes >= dpcd.max_lane_count {
                    continue;
                }
                let mut capped = *dpcd;
                capped.max_lane_count = cap_lanes;
                let dp_cap = ((capped.max_link_rate_khz() as u64) * (cap_lanes as u64) * 100 / 306) as u32;
                let fb_mode = select_best_mode(&sink.all_modes, max_pclk.min(dp_cap), max_fb_bytes);
                for (rate, lanes) in choose_dp_link_candidates(&fb_mode, &capped) {
                    if !plan.iter().any(|&(_, r, l)| r == rate && l == lanes) {
                        plan.push((fb_mode, rate, lanes));
                    }
                }
            }
            if plan.is_empty() {
                return Err("mode exceeds DP link bandwidth".to_string());
            }

            let mut trained: Option<(DisplayMode, u32, u8)> = None;
            let mut errors: Vec<String> = Vec::new();
            for (cand_mode, rate, lanes) in plan {
                let pll_ok = if gen == IntelGen::Gen9Lp {
                    glk_dp_pll_params(rate)
                        .is_some_and(|pll| glk_enable_port_pll(mmio, sink.port, &pll, delay_us))
                } else {
                    skl_enable_dpll1_dp(mmio, sink.port, rate, delay_us)
                };
                if !pll_ok {
                    errors.push(format!("PLL lock timeout @{rate}"));
                    continue;
                }
                if !set_power_well(mmio, sink.port.pw_ddi_idx(), true, delay_us) {
                    if gen == IntelGen::Gen9Lp {
                        glk_disable_port_pll(mmio, sink.port, delay_us);
                    } else {
                        skl_disable_dpll1(mmio, sink.port);
                    }
                    errors.push(format!("DDI power well timeout @{rate}"));
                    continue;
                }
                match dp_train_link(mmio, gen, sink.port, rate, lanes, dpcd, delay_us) {
                    Ok(()) => {
                        trained = Some((cand_mode, rate, lanes));
                        break;
                    }
                    Err(err) => {
                        errors.push(err);
                        let buf_reg = DDI_BUF_CTL_BASE + sink.port.idx() * 0x100;
                        let tp_reg = DP_TP_CTL_BASE + sink.port.idx() * 0x100;
                        mmio.write32(buf_reg, 0);
                        mmio.write32(tp_reg, 0);
                        if !wait_ddi(mmio, buf_reg, DDI_BUF_IS_IDLE, DDI_BUF_IS_IDLE, delay_us) {
                            return Err("DP DDI failed to idle after training failure".to_string());
                        }
                        let _ = set_power_well(mmio, sink.port.pw_ddi_idx(), false, delay_us);
                        if gen == IntelGen::Gen9Lp {
                            glk_disable_port_pll(mmio, sink.port, delay_us);
                        } else {
                            skl_disable_dpll1(mmio, sink.port);
                        }
                    }
                }
            }
            let (mode_ok, rate, lanes) = match trained {
                Some(triple) => triple,
                None => {
                    if gen == IntelGen::Gen9Lp {
                        glk_phy_uninit(mmio, sink.port.glk_phy());
                    }
                    return Err(format!("DP LT failed: {}", errors.join("; ")));
                }
            };
            (mode_ok, rate, lanes, Some(compute_dp_m_n(mode_ok.pixel_clock_khz, rate, lanes)))
        }
    };

    let mut active = ActiveExternal {
        port: sink.port,
        proto: sink.proto,
        monitor_name: sink.monitor_name.clone(),
        mode: chosen_mode,
        link_rate_khz,
        lane_count,
        ggtt_base: EXT_FB_GGTT_BASE,
        stride_px: 0,
        plane_ddb: 0,
    };
    // Release the integrated plane's DDB blocks before Pipe B claims them.
    let failure = if !suspend_internal_panel(mmio, internal_pipe, saved_internal, delay_us) {
        "internal plane did not latch"
    } else {
        saved_internal.external_scanout = true;
        (active.stride_px, active.plane_ddb) = program_pipe_b_timings_and_plane(
            mmio, gen, &chosen_mode, sink.proto, sink.port, dp_mn, lane_count,
        );
        let buf_reg = DDI_BUF_CTL_BASE + sink.port.idx() * 0x100;
        if sink.proto == ExtProto::Hdmi {
            mmio.write32(buf_reg, DDI_BUF_CTL_ENABLE);
        }
        let mask = DDI_BUF_IS_IDLE | DDI_BUF_CTL_ENABLE;
        if !wait_ddi(mmio, buf_reg, mask, DDI_BUF_CTL_ENABLE, delay_us) {
            "external DDI activation timed out"
        } else if !wait_for_frame(mmio, EXT_PIPE, delay_us) {
            "external pipe did not advance"
        } else {
            return Ok(active);
        }
    };
    if !disable_external_output(mmio, gen, &active, saved_internal, delay_us) {
        return Err(format!("{failure}, display recovery unconfirmed"));
    }
    Err(failure.to_string())
}

/// Tear down Pipe B and resume the integrated panel. On timeout the caller
/// must retain the framebuffer while `external_scanout` is still set.
pub fn disable_external_output<M: Gen9Mmio, D: FnMut(u64)>(
    mmio: &mut M,
    gen: IntelGen,
    active: &ActiveExternal,
    saved_internal: &mut SavedInternalPanel,
    delay_us: &mut D,
) -> bool {
    let off = pipe_offset(EXT_PIPE);
    if saved_internal.external_scanout {
        // Give the plane disable a chance to latch before stopping its pipe.
        // On disconnect the counter may already be frozen. In either case
        // require confirmation from PIPE_CONF before releasing scanout DMA.
        mmio.write32(CUR_CTL_BASE + off, CUR_MODE_DISABLE);
        mmio.write32(CUR_BUF_CFG_BASE + off, 0);
        mmio.write32(CUR_BASE_BASE + off, 0);
        mmio.write32(PLANE_CTL_1_BASE + off, 0);
        mmio.write32(PLANE_BUF_CFG_1_BASE + off, 0);
        mmio.write32(PLANE_SURF_1_BASE + off, 0);
        let latched = wait_for_frame(mmio, EXT_PIPE, delay_us);
        mmio.write32(PIPE_CONF_BASE + off, 0);
        for poll in 0..=50 {
            if poll != 0 {
                delay_us(1_000);
            }
            if mmio.read32(PIPE_CONF_BASE + off) & (PIPE_CONF_ENABLE | PIPE_CONF_STATE_ENABLE) == 0 {
                saved_internal.external_scanout = false;
                break;
            }
        }
        if saved_internal.external_scanout {
            if latched {
                resume_internal_panel(mmio, saved_internal, delay_us);
            }
            return false;
        }
    }

    // 3. Disable Video DIP, TRANS_DDI_FUNC_CTL_B, TRANS_CLK_SEL_B, DP_TP_CTL, DDI_BUF_CTL.
    mmio.write32(HSW_VIDEO_DIP_CTL_BASE + off, 0);
    mmio.write32(TRANS_DDI_FUNC_CTL_BASE + off, 0);
    mmio.write32(TRANS_CLK_SEL_BASE + (EXT_PIPE as usize) * 4, 0);
    if active.proto == ExtProto::DisplayPort {
        mmio.write32(DP_TP_CTL_BASE + active.port.idx() * 0x100, 0);
    }
    let buf_reg = DDI_BUF_CTL_BASE + active.port.idx() * 0x100;
    mmio.write32(buf_reg, 0);
    if !wait_ddi(mmio, buf_reg, DDI_BUF_IS_IDLE, DDI_BUF_IS_IDLE, delay_us) {
        resume_internal_panel(mmio, saved_internal, delay_us);
        return false;
    }

    // 4. Disable DDI IO power well before stopping port PLL (reverse of `intel_ddi_pre_enable`).
    let _ = set_power_well(mmio, active.port.pw_ddi_idx(), false, delay_us);
    if gen == IntelGen::Gen9Lp {
        glk_disable_port_pll(mmio, active.port, delay_us);
        glk_phy_uninit(mmio, active.port.glk_phy());
    } else {
        skl_disable_dpll1(mmio, active.port);
    }

    // 5. Resume integrated panel immediately.
    resume_internal_panel(mmio, saved_internal, delay_us)
}

/// Debounce HPD and retry slow dock EDID negotiation without sleeping on the IPC thread.
#[derive(Default)]
pub struct HotplugRetry {
    next_ns: u64,
    remaining: u8,
}

impl HotplugRetry {
    pub fn arm(&mut self, now: u64) {
        // Coalesce duplicate interrupts without postponing the next probe indefinitely.
        if self.remaining == 0 {
            self.next_ns = now.saturating_add(300_000_000);
            self.remaining = 6;
        }
    }

    /// None means probe now. Otherwise return the event_wait timeout, where zero
    /// means wait indefinitely. Avoid a clock syscall when no hotplug is pending.
    /// A backed-up input ring gets the shortest finite wait. A due probe
    /// still runs first, even if the ring stays full across many batches.
    pub fn wait_timeout(&self, input_pending: bool, clock_ns: impl FnOnce() -> u64) -> Option<u64> {
        if self.remaining == 0 {
            return Some(u64::from(input_pending));
        }
        let remaining = self.next_ns.checked_sub(clock_ns()).filter(|&ns| ns != 0)?;
        Some(if input_pending { 1 } else { remaining })
    }

    pub fn after_probe(&mut self, now: u64, done: bool) {
        self.remaining = if done { 0 } else { self.remaining.saturating_sub(1) };
        self.next_ns = now.saturating_add(400_000_000);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edid::build_test_edid;
    use alloc::collections::BTreeMap;

    #[test]
    fn hotplug_debounce_and_retry_are_bounded() {
        let mut retry = HotplugRetry::default();
        assert_eq!(retry.wait_timeout(false, || panic!("idle clock read")), Some(0));
        retry.arm(0);
        retry.arm(200_000_000);
        assert_eq!(retry.wait_timeout(false, || 200_000_000), Some(100_000_000));
        for i in 0..6 {
            let now = 300_000_000 + i * 400_000_000;
            assert_eq!(retry.wait_timeout(false, || now - 1), Some(1));
            assert_eq!(retry.wait_timeout(false, || now), None);
            assert_eq!(retry.wait_timeout(false, || now + 1), None);
            retry.after_probe(now, false);
        }
        assert_eq!(retry.wait_timeout(false, || u64::MAX), Some(0));
        retry.arm(3_000_000_000);
        retry.after_probe(3_300_000_000, true);
        assert_eq!(retry.wait_timeout(false, || 3_300_000_000), Some(0));
    }

    #[test]
    fn input_backlog_yields_to_hotplug_even_with_repeated_irqs() {
        let mut retry = HotplugRetry::default();
        assert_eq!(retry.wait_timeout(true, || panic!("idle clock read")), Some(1));
        for tick in 0..=300 {
            let now = tick * 1_000_000;
            retry.arm(now);
            let wait = retry.wait_timeout(true, || now);
            assert_eq!(wait, (tick < 300).then_some(1));
        }
        retry.after_probe(300_000_000, true);
        assert_eq!(retry.wait_timeout(false, || panic!("idle clock read")), Some(0));
    }

    struct MockExtHw {
        regs32: BTreeMap<usize, u32>,
        regs64: BTreeMap<usize, u64>,
        edid: [u8; EDID_BLOCK_LEN],
        gmbus_pos: usize,
        dpcd: [u8; 16],
        sink_count: u8,
        i2c_defer_countdown: u8,
        i2c_defer_per_read: u8,
        i2c_max_chunk: usize,
        physical_max_lanes: u8,
        trained_lanes: u8,
        dp_i2c_pos: usize,
        dp_aux_port: DdiPort,
        require_glk_pll_for_ddi_b: bool,
        stuck: Option<(usize, u32)>,
    }

    impl MockExtHw {
        fn new(mode: &DisplayMode, name: &str, dp_aux_port: DdiPort) -> Self {
            let mut dpcd = [0u8; 16];
            dpcd[0] = 0x12; // DP 1.2
            dpcd[1] = 0x14; // HBR2 5.4 Gbps
            dpcd[2] = 0xC4; // 4 lanes | ENHANCED_FRAME | TPS3
            Self {
                regs32: BTreeMap::new(),
                regs64: BTreeMap::new(),
                edid: build_test_edid(mode, name),
                gmbus_pos: 0,
                dpcd,
                sink_count: 1,
                i2c_defer_countdown: 0,
                i2c_defer_per_read: 0,
                i2c_max_chunk: 16,
                physical_max_lanes: 4,
                trained_lanes: 4,
                dp_i2c_pos: 0,
                dp_aux_port,
                require_glk_pll_for_ddi_b: false,
                stuck: None,
            }
        }

        fn handle_dp_aux_write(&mut self, ctl_reg: usize, val: u32) {
            if (val & DP_AUX_SEND_BUSY) == 0 {
                return;
            }
            let len = ((val >> 20) & 0x1F) as usize;
            let mut tx = [0u8; 20];
            for dw in 0..5usize {
                let w = *self.regs32.get(&(ctl_reg + 4 + dw * 4)).unwrap_or(&0);
                tx[dw * 4..dw * 4 + 4].copy_from_slice(&w.to_be_bytes());
            }
            let cmd = tx[0] >> 4;
            let addr = (((tx[0] & 0xF) as u32) << 16) | ((tx[1] as u32) << 8) | (tx[2] as u32);
            let mut rx = [0u8; 20];
            let rx_len = match cmd {
                0x9 => {
                    // AUX_NATIVE_READ
                    let req = (tx[3] as usize) + 1;
                    rx[0] = 0x00; // ACK
                    if addr == 0x00000 {
                        let n = req.min(self.dpcd.len());
                        rx[1..1 + n].copy_from_slice(&self.dpcd[..n]);
                    } else if addr == 0x00200 {
                        rx[1] = self.sink_count;
                    } else if addr == 0x00202 {
                        // Report CR_DONE | EQ_DONE | SYMBOL_LOCKED only on physically wired lanes.
                        if self.trained_lanes <= self.physical_max_lanes {
                            rx[1] = 0x77;
                            rx[2] = if self.physical_max_lanes >= 4 { 0x77 } else { 0x00 };
                            rx[3] = 0x01;
                        } else {
                            // Lanes 0-1 lock CR, lanes 2-3 unconnected (Pin Assignment D quirk).
                            rx[1] = 0x11;
                            rx[2] = 0x00;
                            rx[3] = 0x00;
                        }
                    }
                    1 + req
                }
                0x8 => {
                    // AUX_NATIVE_WRITE
                    if addr == 0x00100 && len >= 6 {
                        self.trained_lanes = tx[5] & 0x1F;
                    }
                    rx[0] = 0x00;
                    1
                }
                0x4 | 0x0 => {
                    // I2C_WRITE (MOT or STOP)
                    if len >= 5 {
                        self.dp_i2c_pos = tx[4] as usize;
                    }
                    rx[0] = 0x00;
                    1
                }
                0x5 | 0x1 => {
                    // I2C_READ (MOT or STOP)
                    let req = (tx[3] as usize) + 1;
                    if req > self.i2c_max_chunk {
                        // Simulate dock bridge rejecting >8-byte I2C-over-AUX bursts with I2C_NACK.
                        rx[0] = 0x40;
                        1
                    } else if self.i2c_defer_countdown > 0 {
                        self.i2c_defer_countdown -= 1;
                        rx[0] = 0x80; // I2C_DEFER
                        1
                    } else {
                        self.i2c_defer_countdown = self.i2c_defer_per_read;
                        rx[0] = 0x00;
                        for i in 0..req {
                            rx[1 + i] = *self.edid.get(self.dp_i2c_pos + i).unwrap_or(&0);
                        }
                        self.dp_i2c_pos += req;
                        1 + req
                    }
                }
                _ => 1,
            };
            for dw in 0..5usize {
                let w = u32::from_be_bytes([
                    rx[dw * 4],
                    rx[dw * 4 + 1],
                    rx[dw * 4 + 2],
                    rx[dw * 4 + 3],
                ]);
                self.regs32.insert(ctl_reg + 4 + dw * 4, w);
            }
            self.regs32
                .insert(ctl_reg, DP_AUX_DONE | ((rx_len as u32) << 20));
        }
    }

    impl Gen9Mmio for MockExtHw {
        fn clock_ns(&self) -> u64 {
            0
        }

        fn read32(&self, offset: usize) -> u32 {
            if let Some((reg, value)) = self.stuck {
                if reg == offset {
                    return value;
                }
            }
            if offset == GMBUS2 {
                return GMBUS_HW_RDY | GMBUS_HW_WAIT_PHASE;
            }
            if offset == GMBUS3 {
                let p = self.gmbus_pos;
                let b0 = *self.edid.get(p).unwrap_or(&0);
                let b1 = *self.edid.get(p + 1).unwrap_or(&0);
                let b2 = *self.edid.get(p + 2).unwrap_or(&0);
                let b3 = *self.edid.get(p + 3).unwrap_or(&0);
                return u32::from_le_bytes([b0, b1, b2, b3]);
            }
            if offset == DPLL_STATUS {
                return 1 << 8; // DPLL1 locked
            }
            if offset == DP_TP_STATUS_BASE + self.dp_aux_port.idx() * 0x100 {
                return DP_TP_STATUS_IDLE_DONE;
            }
            // PHY power good + GRC done for GLK mock.
            if matches!(offset, BXT_PHY0_BASE | BXT_PHY1_BASE | BXT_PHY2_BASE) {
                return PHY_POWER_GOOD;
            }
            if offset == BXT_PHY1_BASE + 0x18C {
                return GRC_DONE;
            }
            if offset == BXT_PHY1_BASE + 0x198 {
                return 0x5A << 24;
            }
            *self.regs32.get(&offset).unwrap_or(&0)
        }

        fn write32(&mut self, offset: usize, val: u32) {
            if offset == HSW_PWR_WELL_CTL2 {
                // Mirror every requested power well bit into its state bit, enforcing real GLK
                // hardware ordering where `DDI_IO_B` requires `PORT_PLL_B` locked first.
                let pll_b_locked = (*self
                    .regs32
                    .get(&(BXT_PORT_PLL_ENABLE_A + DdiPort::B.idx() * 4))
                    .unwrap_or(&0)
                    & PORT_PLL_LOCK)
                    != 0;
                let mut st = val;
                for idx in 0..16u32 {
                    let req = 1u32 << (idx * 2 + 1);
                    let state = 1u32 << (idx * 2);
                    if (val & req) != 0 {
                        if idx == PW_IDX_DDI_B && self.require_glk_pll_for_ddi_b && !pll_b_locked {
                            st &= !state;
                        } else {
                            st |= state;
                        }
                    } else {
                        st &= !state;
                    }
                }
                self.regs32.insert(offset, st);
                return;
            }
            if offset == BXT_PORT_PLL_ENABLE_A + DdiPort::B.idx() * 4
                || offset == BXT_PORT_PLL_ENABLE_A + DdiPort::C.idx() * 4
            {
                let mut st = val;
                if (val & PORT_PLL_POWER_ENABLE) != 0 {
                    st |= PORT_PLL_POWER_STATE;
                } else {
                    st &= !PORT_PLL_POWER_STATE;
                }
                if (val & PORT_PLL_ENABLE) != 0 {
                    st |= PORT_PLL_LOCK;
                } else {
                    st &= !PORT_PLL_LOCK;
                }
                self.regs32.insert(offset, st);
                return;
            }
            if offset == GMBUS1 && (val & GMBUS_SW_RDY) != 0 {
                self.gmbus_pos = 0;
            }
            if offset == dp_aux_ctl_reg(self.dp_aux_port) {
                self.handle_dp_aux_write(offset, val);
                return;
            }
            if offset == DDI_BUF_CTL_BASE + DdiPort::B.idx() * 0x100
                || offset == DDI_BUF_CTL_BASE + DdiPort::C.idx() * 0x100
                || offset == DDI_BUF_CTL_BASE + DdiPort::D.idx() * 0x100
            {
                let st = if (val & DDI_BUF_CTL_ENABLE) != 0 {
                    val & !DDI_BUF_IS_IDLE
                } else {
                    DDI_BUF_IS_IDLE
                };
                self.regs32.insert(offset, st);
                return;
            }
            self.regs32.insert(offset, val);
        }

        fn read64(&self, offset: usize) -> u64 {
            *self.regs64.get(&offset).unwrap_or(&0)
        }

        fn write64(&mut self, offset: usize, val: u64) {
            self.regs64.insert(offset, val);
        }
    }

    // Wrap MockExtHw so GMBUS3 advances cursor on each read32.
    struct AdvancingMock {
        inner: core::cell::RefCell<MockExtHw>,
    }

    impl Gen9Mmio for AdvancingMock {
        fn clock_ns(&self) -> u64 {
            0
        }

        fn read32(&self, offset: usize) -> u32 {
            use crate::intel_gen9::PIPE_FRMCOUNT_BASE;
            let mut m = self.inner.borrow_mut();
            let v = m.read32(offset);
            if offset == GMBUS3 {
                m.gmbus_pos += 4;
            } else if offset == PIPE_FRMCOUNT_BASE || offset == PIPE_FRMCOUNT_BASE + pipe_offset(EXT_PIPE) {
                m.regs32.insert(offset, v.wrapping_add(1));
            }
            v
        }
        fn write32(&mut self, offset: usize, val: u32) {
            self.inner.borrow_mut().write32(offset, val);
        }
        fn read64(&self, offset: usize) -> u64 {
            self.inner.borrow().read64(offset)
        }
        fn write64(&mut self, offset: usize, val: u64) {
            self.inner.borrow_mut().write64(offset, val);
        }
    }

    #[test]
    fn test_glk_hdmi_pll_solver_accuracy() {
        for &(clk, label) in &[
            (148_500u32, "1080p60"),
            (74_250, "720p60"),
            (241_500, "1440p60"),
            (297_000, "4K30"),
            (65_000, "1024x768"),
        ] {
            let p = glk_calc_hdmi_pll(clk).expect(label);
            assert!((4_800_000..=6_700_000).contains(&p.vco_khz));
            assert!(p.dot_khz.abs_diff(clk) <= 5, "{label}: got {}", p.dot_khz);
        }
    }

    #[test]
    fn failed_display_latches_and_hdmi_activation_restore_the_panel() {
        use crate::intel_gen9::PIPE_FRMCOUNT_BASE;
        for stuck in [
            (PIPE_FRMCOUNT_BASE, 42),
            (PIPE_FRMCOUNT_BASE + pipe_offset(EXT_PIPE), 42),
            (DDI_BUF_CTL_BASE + DdiPort::B.idx() * 0x100, DDI_BUF_IS_IDLE),
        ] {
            let mut hw = AdvancingMock {
                inner: core::cell::RefCell::new(MockExtHw::new(
                    &DisplayMode::MODE_1920X1080_60, "HDMI", DdiPort::C,
                )),
            };
            hw.write32(PLANE_CTL_1_BASE, PLANE_CTL_XRGB8888_LINEAR);
            hw.write32(PLANE_BUF_CFG_1_BASE, 0x01FD_0000);
            hw.write32(BLC_PWM_CTL1, BLC_PWM_ENABLE);
            let mut nop = |_: u64| {};
            let sink = probe_external_sink(&mut hw, IntelGen::Gen9Lp, 16 * 1024 * 1024, true, &mut nop).unwrap();
            hw.inner.borrow_mut().stuck = Some(stuck);
            let mut saved = SavedInternalPanel::default();
            assert!(enable_external_output(
                &mut hw, IntelGen::Gen9Lp, 0, &sink, 0x2000_0000, 2025, &mut saved, &mut nop,
            ).is_err());
            assert!(!saved.external_scanout && !saved.suspended);
            assert_eq!(hw.read32(PLANE_CTL_1_BASE), PLANE_CTL_XRGB8888_LINEAR);
            assert_eq!(hw.read32(PLANE_BUF_CFG_1_BASE), 0x01FD_0000);
            assert_eq!(hw.read32(BLC_PWM_CTL1), BLC_PWM_ENABLE);
            assert_eq!(hw.read32(PIPE_CONF_BASE + pipe_offset(EXT_PIPE)), 0);
        }
    }

    #[test]
    fn test_gpd_glk_hdmi_hotplug_switch_and_restore() {
        let mut inner = MockExtHw::new(
            &DisplayMode::MODE_1920X1080_60,
            "LG HDMI 1080",
            DdiPort::C,
        );
        // Enforce real Gemini Lake silicon behavior: `DDI_IO_B` power well only asserts
        // `STATE=1` after `PORT_PLL_B` is locked.
        inner.require_glk_pll_for_ddi_b = true;
        let mut hw = AdvancingMock {
            inner: core::cell::RefCell::new(inner),
        };
        // Seed Pipe A MIPI-DSI + backlight + GLK CDCLK (158.4 MHz) + HPD on DDI B.
        hw.write32(CDCLK_CTL, 0x0080_013B);
        hw.write32(PLANE_CTL_1_BASE, PLANE_CTL_XRGB8888_LINEAR);
        hw.write32(PLANE_SURF_1_BASE, 0x0000_0000);
        hw.write32(PLANE_BUF_CFG_1_BASE, 0x01FD_0000);
        hw.write32(BLC_PWM_CTL1, BLC_PWM_ENABLE);
        hw.write32(BLC_PWM_DUTY1, 0x0126);
        hw.write32(GEN8_DE_PORT_ISR, BXT_DE_PORT_HP_DDIB);
        enable_hpd_irq(&mut hw, IntelGen::Gen9Lp);
        assert_eq!(read_hpd_live_mask(&hw, IntelGen::Gen9Lp), DdiPort::B.bit());

        let mut nop = |_: u64| {};
        let sink = probe_external_sink(&mut hw, IntelGen::Gen9Lp, 16 * 1024 * 1024, true, &mut nop)
            .expect("probe GPD HDMI sink");
        assert_eq!(sink.port, DdiPort::B);
        assert_eq!(sink.proto, ExtProto::Hdmi);
        assert_eq!(sink.monitor_name, "LG HDMI 1080");
        assert_eq!((sink.mode.width, sink.mode.height), (1920, 1080));

        let mut saved = SavedInternalPanel::default();
        let active = enable_external_output(
            &mut hw,
            IntelGen::Gen9Lp,
            0,
            &sink,
            0x2000_0000,
            2025,
            &mut saved,
            &mut nop,
        )
        .expect("enable GPD HDMI Pipe B");
        // Integrated panel stopped; Pipe B + HDMI DDI B active.
        assert!(saved.suspended);
        assert_eq!(hw.read32(PLANE_CTL_1_BASE), 0);
        assert_eq!(hw.read32(BLC_PWM_CTL1) & BLC_PWM_ENABLE, 0);
        assert_eq!(hw.read32(PLANE_CTL_1_BASE + 0x1000), PLANE_CTL_XRGB8888_LINEAR);
        assert_eq!(hw.read32(PLANE_SURF_1_BASE + 0x1000), EXT_FB_GGTT_BASE);
        assert_ne!(hw.read32(DDI_BUF_CTL_BASE + 0x100) & DDI_BUF_CTL_ENABLE, 0);

        // Even after a plane latch, keep DMA pinned if Pipe B refuses to stop.
        hw.inner.borrow_mut().stuck = Some((PIPE_CONF_BASE + pipe_offset(EXT_PIPE), PIPE_CONF_STATE_ENABLE));
        assert!(!disable_external_output(&mut hw, IntelGen::Gen9Lp, &active, &mut saved, &mut nop));
        assert!(saved.external_scanout);
        hw.inner.borrow_mut().stuck = None;
        // A confirmed stop permits release.
        assert!(disable_external_output(&mut hw, IntelGen::Gen9Lp, &active, &mut saved, &mut nop));
        assert!(!saved.external_scanout);
        assert!(!saved.suspended);
        assert_eq!(hw.read32(PLANE_CTL_1_BASE), PLANE_CTL_XRGB8888_LINEAR);
        assert_eq!(hw.read32(BLC_PWM_CTL1), BLC_PWM_ENABLE);
        assert_eq!(hw.read32(BLC_PWM_DUTY1), 0x0126);
        assert_eq!(hw.read32(PIPE_CONF_BASE + 0x1000), 0);
    }

    #[test]
    fn test_xps9370_kbl_usbc_dp_alt_mode_train_switch_and_restore() {
        let mode_4k = DisplayMode {
            width: 3840,
            height: 2160,
            pixel_clock_khz: 533_250,
            hsync_start: 3888,
            hsync_end: 3920,
            htotal: 4000,
            vsync_start: 2163,
            vsync_end: 2168,
            vtotal: 2222,
            hsync_pos: true,
            vsync_pos: false,
            refresh_hz: 60,
            preferred: true,
        };
        let mut hw = AdvancingMock {
            inner: core::cell::RefCell::new(MockExtHw::new(
                &mode_4k,
                "DELL U2720Q",
                DdiPort::B,
            )),
        };
        // Seed Pipe A eDP + 540 MHz CDCLK + PCH HPD on DDI B (USB-C DP Alt Mode).
        hw.write32(CDCLK_CTL, 0x0400_0437); // 540 MHz
        hw.write32(PLANE_CTL_1_BASE, PLANE_CTL_XRGB8888_LINEAR);
        hw.write32(PLANE_BUF_CFG_1_BASE, 0x01BD_0000);
        hw.write32(BLC_PWM_CTL1, BLC_PWM_ENABLE);
        hw.write32(PP_CONTROL, EDP_BLC_ENABLE | 1);
        hw.write32(SDEISR, SDE_PORTB_HP);
        enable_hpd_irq(&mut hw, IntelGen::Gen95);

        let mut nop = |_: u64| {};
        let sink = probe_external_sink(&mut hw, IntelGen::Gen95, 32 * 1024 * 1024, true, &mut nop)
            .expect("probe XPS USB-C DP sink");
        assert_eq!(sink.port, DdiPort::B);
        assert_eq!(sink.proto, ExtProto::DisplayPort);
        assert_eq!((sink.mode.width, sink.mode.height), (3840, 2160));

        let mut saved = SavedInternalPanel::default();
        // A link that fails to finish idle patterns must leave eDP untouched.
        hw.inner.borrow_mut().stuck = Some((DP_TP_STATUS_BASE + sink.port.idx() * 0x100, 0));
        let err = enable_external_output(
            &mut hw, IntelGen::Gen95, 0, &sink, 0x4000_0000, 8100, &mut saved, &mut nop,
        ).unwrap_err();
        assert!(err.contains("idle patterns"));
        assert!(!saved.saved && !saved.external_scanout);
        assert_eq!(hw.read32(PP_CONTROL), EDP_BLC_ENABLE | 1);
        hw.inner.borrow_mut().stuck = None;
        let active = enable_external_output(
            &mut hw,
            IntelGen::Gen95,
            0,
            &sink,
            0x4000_0000,
            8100,
            &mut saved,
            &mut nop,
        )
        .expect("enable XPS USB-C DP 4K Pipe B");
        assert_eq!(active.link_rate_khz, 540_000);
        assert_eq!(active.lane_count, 4);
        assert!(saved.suspended);
        assert_eq!(hw.read32(PP_CONTROL) & EDP_BLC_ENABLE, 0);
        assert_eq!(
            hw.read32(DP_TP_CTL_BASE + 0x100) & (7 << 8),
            DP_TP_CTL_TRAIN_NORMAL
        );
        assert_ne!(hw.read32(LCPLL2_CTL) & LCPLL_PLL_ENABLE, 0);

        assert!(disable_external_output(&mut hw, IntelGen::Gen95, &active, &mut saved, &mut nop));
        assert!(!saved.suspended);
        assert_eq!(hw.read32(PP_CONTROL), EDP_BLC_ENABLE | 1);
        assert_eq!(hw.read32(LCPLL2_CTL) & LCPLL_PLL_ENABLE, 0);
    }

    #[test]
    fn test_xps9370_two_lane_hbr2_4k60_edid_falls_back_to_1080p60() {
        // Real BenQ PD2705U USB-C Pin Assignment D: preferred DTD is 3840x2160@60 (533 MHz),
        // standard timing includes 1920x1080@60, and DPCD exposes 2 lanes HBR2 (`0xC2`).
        let mut edid = build_test_edid(
            &DisplayMode {
                width: 3840,
                height: 2160,
                pixel_clock_khz: 533_250,
                hsync_start: 3888,
                hsync_end: 3920,
                htotal: 4000,
                vsync_start: 2163,
                vsync_end: 2168,
                vtotal: 2222,
                hsync_pos: true,
                vsync_pos: false,
                refresh_hz: 60,
                preferred: true,
            },
            "BenQ PD2705U",
        );
        // Set standard timing slot 0 to 1920x1080@60 (`0xD1, 0xC0`) and recompute checksum.
        edid[38] = 0xD1;
        edid[39] = 0xC0;
        let sum: u8 = edid[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        edid[127] = 0u8.wrapping_sub(sum);

        let mut inner = MockExtHw::new(&DisplayMode::MODE_1920X1080_60, "BenQ PD2705U", DdiPort::B);
        inner.edid = edid;
        inner.dpcd[2] = 0xC2; // 2 lanes HBR2 (max ~352 MHz pixel clock at 24 bpp)
        let mut hw = AdvancingMock {
            inner: core::cell::RefCell::new(inner),
        };
        hw.write32(CDCLK_CTL, 0x0400_0437); // 540 MHz
        hw.write32(SDEISR, SDE_PORTB_HP);

        let mut nop = |_: u64| {};
        let sink = probe_external_sink(&mut hw, IntelGen::Gen95, 32 * 1024 * 1024, true, &mut nop)
            .expect("probe 2-lane USB-C BenQ sink");
        assert_eq!((sink.mode.width, sink.mode.height, sink.mode.refresh_hz), (1920, 1080, 60));

        let mut saved = SavedInternalPanel::default();
        let active = enable_external_output(
            &mut hw,
            IntelGen::Gen95,
            0,
            &sink,
            0x4000_0000,
            2025,
            &mut saved,
            &mut nop,
        )
        .expect("enable 2-lane USB-C 1080p60");
        assert_eq!(active.lane_count, 2);
        assert_eq!(active.link_rate_khz, 270_000);
    }

    #[test]
    fn test_xps9370_usbc_dock_hdmi_branch_sink_count_defer_and_2lane_fallback() {
        // Simulate a USB-C dock DP-to-HDMI bridge on DDI-D:
        // - DPCD reports branch device (`dpcd[5] = 0x01`) + 4 lanes HBR2 (`0xC4`).
        // - Physical USB-C Pin Assignment D wires only 2 DP lanes (lanes 2-3 used by USB 3.0).
        // - HDMI DDC bridge only supports 8-byte I2C-over-AUX reads and returns 12 I2C_DEFERs per read.
        let mut edid = build_test_edid(
            &DisplayMode {
                width: 3840,
                height: 2160,
                pixel_clock_khz: 533_250,
                hsync_start: 3888,
                hsync_end: 3920,
                htotal: 4000,
                vsync_start: 2163,
                vsync_end: 2168,
                vtotal: 2222,
                hsync_pos: true,
                vsync_pos: false,
                refresh_hz: 60,
                preferred: true,
            },
            "Dock HDMI TV",
        );
        // Add 1920x1080@60 in Standard Timings slot 0 and fix EDID checksum.
        edid[38] = 0xD1;
        edid[39] = 0xC0;
        let sum: u8 = edid[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        edid[127] = 0u8.wrapping_sub(sum);

        let mut inner = MockExtHw::new(&DisplayMode::MODE_1920X1080_60, "Dock HDMI TV", DdiPort::D);
        inner.edid = edid;
        inner.dpcd[5] = 0x01; // DWN_STRM_PORT_PRESENT (DP-to-HDMI branch bridge)
        inner.sink_count = 0; // Dock plugged into laptop, NO HDMI cable plugged into dock yet
        inner.i2c_defer_per_read = 12;
        inner.i2c_defer_countdown = 12;
        inner.i2c_max_chunk = 8;
        inner.physical_max_lanes = 2; // USB-C Pin Assignment D (2 DP lanes + USB 3.0)

        let mut hw = AdvancingMock {
            inner: core::cell::RefCell::new(inner),
        };
        hw.write32(CDCLK_CTL, 0x0400_0437); // 540 MHz
        hw.write32(SDEISR, SDE_PORTD_HP);
        enable_hpd_irq(&mut hw, IntelGen::Gen95);
        assert_eq!(read_hpd_live_mask(&hw, IntelGen::Gen95), DdiPort::D.bit());

        // 1. Empty dock (`SINK_COUNT == 0`) must NOT report a phantom monitor.
        let mut nop = |_: u64| {};
        assert!(
            probe_external_sink(&mut hw, IntelGen::Gen95, 32 * 1024 * 1024, true, &mut nop).is_none(),
            "empty USB-C dock with SINK_COUNT=0 must return None"
        );

        // 2. HDMI cable plugged into dock -> `SINK_COUNT` becomes 1, short HPD fires on DDI-D.
        hw.inner.borrow_mut().sink_count = 1;
        hw.write32(SDEIIR, SDE_PORTD_HP);
        assert_eq!(
            handle_hpd_irq(&mut hw, GEN8_DE_PCH_IRQ, IntelGen::Gen95),
            DdiPort::D.bit()
        );

        let sink = probe_external_sink(&mut hw, IntelGen::Gen95, 32 * 1024 * 1024, true, &mut nop)
            .expect("probe HDMI monitor behind USB-C dock");
        assert_eq!(sink.port, DdiPort::D);
        assert_eq!(sink.monitor_name, "Dock HDMI TV");
        assert_eq!((sink.mode.width, sink.mode.height), (3840, 2160));

        // 3. 4-lane link training fails CR on Pin Assignment D; driver automatically downgrades
        //    to 2-lane 1920x1080@60 and enables Pipe B without aborting.
        let mut saved = SavedInternalPanel::default();
        let active = enable_external_output(
            &mut hw,
            IntelGen::Gen95,
            0,
            &sink,
            0x4000_0000,
            8100,
            &mut saved,
            &mut nop,
        )
        .expect("USB-C dock 2-lane fallback must succeed");
        assert_eq!(active.port, DdiPort::D);
        assert_eq!(active.lane_count, 2);
        assert_eq!((active.mode.width, active.mode.height), (1920, 1080));
        assert!(saved.suspended);
    }
}
