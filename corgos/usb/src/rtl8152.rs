//! Realtek RTL8152 / RTL8153 / RTL8153B vendor-mode (Config 1) hardware driver (`no_std`).
//!
//! Configures the Realtek USB-to-Ethernet MAC, PHY, BMU, and RX/TX aggregation FIFOs over
//! OCP vendor control transfers (`bRequest = 0x05`) via the [`Rtl8152ControlIo`] trait so
//! the complete initialization and relink sequence can be tested on the host without hardware.
//!
//! Limitations: targets RTL8152 (`0x4c00`/`0x4c10`), RTL8153 (`0x5c00`..`0x5c30`), and
//! RTL8153B (`0x6000`/`0x6010`) with standard 1500-byte Ethernet MTU; hardware checksum
//! offload, TSO, VLAN hardware tagging, and 2.5G/5G/10G variants (RTL8156/8157/8159) are
//! not enabled.

#![forbid(unsafe_code)]

use crate::descriptors::UsbSetupPacket;
use crate::usb_net::{
    RTL8152_BYTE_EN_DWORD, RTL8152_LINK_STATUS, RTL8152_MCU_TYPE_PLA, RTL8152_MCU_TYPE_USB,
    RTL8152_PLA_IDR, RTL8152_PLA_PHYSTATUS, RTL8152_REQ_GET_REGS, RTL8152_REQ_SET_REGS,
    RTL8152_RX_HDR_LEN,
};

/// Default USB Bulk IN / Bulk OUT aggregation buffer size (16 KiB, matches Linux `r8152`).
pub const RTL8152_AGG_BUF_SIZE: usize = 16384;
/// Byte alignment between aggregated TX frames inside one Bulk OUT transfer.
pub const RTL8152_TX_BUF_ALIGN: usize = 4;
/// Byte alignment between aggregated RX frames inside one Bulk IN transfer.
pub const RTL8152_RX_BUF_ALIGN: usize = 8;
/// Interrupt IN (2-byte status) link-up bit (`INTR_LINK`).
pub const RTL8152_INTR_LINK: u16 = 0x0004;

// Byte-enable masks for OCP control writes.
const BYTE_EN_BYTE: u16 = 0x0011;
const BYTE_EN_WORD: u16 = 0x0033;
const BYTE_EN_SIX_BYTES: u16 = 0x003F;

// PLA register addresses (`MCU_TYPE_PLA = 0x0100`).
const PLA_RCR: u16 = 0xC010;
const PLA_RMS: u16 = 0xC016;
const PLA_RXFIFO_CTRL0: u16 = 0xC0A0;
const PLA_RXFIFO_CTRL1: u16 = 0xC0A4;
const PLA_RXFIFO_CTRL2: u16 = 0xC0A8;
const PLA_DMY_REG0: u16 = 0xC0B0;
const PLA_FMC: u16 = 0xC0B4;
const PLA_TEREDO_CFG: u16 = 0xC0BC;
const PLA_MAR: u16 = 0xCD00;
const PLA_BACKUP: u16 = 0xD000;
const PLA_TEREDO_TIMER: u16 = 0xD2CC;
const PLA_REALWOW_TIMER: u16 = 0xD2E8;
const PLA_SUSPEND_FLAG: u16 = 0xD38A;
const PLA_INDICATE_FLAG: u16 = 0xD38C;
const PLA_EXTRA_STATUS: u16 = 0xD398;
const PLA_LED_FEATURE: u16 = 0xDD92;
const PLA_BOOT_CTRL: u16 = 0xE004;
const PLA_LWAKE_CTRL_REG: u16 = 0xE007;
const PLA_MAC_PWR_CTRL: u16 = 0xE0C0;
const PLA_MAC_PWR_CTRL2: u16 = 0xE0CA;
const PLA_MAC_PWR_CTRL3: u16 = 0xE0CC;
const PLA_MAC_PWR_CTRL4: u16 = 0xE0CE;
const PLA_WDT6_CTRL: u16 = 0xE428;
const PLA_TCR0: u16 = 0xE610;
const PLA_TCR1: u16 = 0xE612;
const PLA_MTPS: u16 = 0xE615;
const PLA_TXFIFO_CTRL: u16 = 0xE618;
const PLA_RSTTALLY: u16 = 0xE800;
const PLA_CR: u16 = 0xE813;
const PLA_CRWECR: u16 = 0xE81C;
const PLA_CONFIG34: u16 = 0xE820;
const PLA_OOB_CTRL: u16 = 0xE84F;
const PLA_CPCR: u16 = 0xE854;
const PLA_MISC_1: u16 = 0xE85A;
const PLA_OCP_GPHY_BASE: u16 = 0xE86C;
const PLA_SFF_STS_7: u16 = 0xE8DE;
const PLA_CONFIG6: u16 = 0xE90A;

// USB register addresses (`MCU_TYPE_USB = 0x0000`).
const USB_USB2PHY: u16 = 0xB41E;
const USB_SSPHYLINK1: u16 = 0xB426;
const USB_SSPHYLINK2: u16 = 0xB428;
const USB_L1_CTRL: u16 = 0xB45E;
const USB_U2P3_CTRL: u16 = 0xB460;
const USB_CSR_DUMMY1: u16 = 0xB464;
const USB_CSR_DUMMY2: u16 = 0xB466;
const USB_CONNECT_TIMER: u16 = 0xCBF8;
const USB_MSC_TIMER: u16 = 0xCBFC;
const USB_BURST_SIZE: u16 = 0xCFC0;
const USB_LPM_CONFIG: u16 = 0xCFD8;
const USB_MISC_2: u16 = 0xCFFF;
const USB_USB_CTRL: u16 = 0xD406;
const USB_TX_AGG: u16 = 0xD40A;
const USB_RX_BUF_TH: u16 = 0xD40C;
const USB_LPM_CTRL: u16 = 0xD41A;
const USB_RX_EARLY_AGG: u16 = 0xD42C;
const USB_RX_EARLY_SIZE: u16 = 0xD42E;
const USB_PM_CTRL_STATUS: u16 = 0xD432;
const USB_TX_DMA: u16 = 0xD434;
const USB_UPT_RXDMA_OWN: u16 = 0xD437;
const USB_TOLERANCE: u16 = 0xD490;
const USB_BMU_RESET: u16 = 0xD4B0;
const USB_FW_TASK: u16 = 0xD4E8;
const USB_POWER_CUT: u16 = 0xD80A;
const USB_MISC_0: u16 = 0xD81A;
const USB_AFE_CTRL2: u16 = 0xD824;
const USB_WDT11_CTRL: u16 = 0xE43C;

// GPHY OCP registers accessed via `PLA_OCP_GPHY_BASE`.
const OCP_ALDPS_CONFIG: u16 = 0x2010;
const OCP_BASE_MII: u16 = 0xA400;
const OCP_PHY_STATUS: u16 = 0xA420;
const OCP_POWER_CFG: u16 = 0xA430;
const OCP_ADC_CFG: u16 = 0xBC06;

// Register bitfields.
const VERSION_MASK: u16 = 0x7CF0;
const AUTOLOAD_DONE: u16 = 0x0002;
const PHY_STAT_MASK: u16 = 0x0007;
const PHY_STAT_EXT_INIT: u16 = 2;
const PHY_STAT_LAN_ON: u16 = 3;
const PHY_STAT_PWRDN: u16 = 5;
const MII_BMCR_PDOWN: u16 = 0x0800;

const RCR_AAP: u32 = 0x0000_0001;
const RCR_APM: u32 = 0x0000_0002;
const RCR_AM: u32 = 0x0000_0004;
const RCR_AB: u32 = 0x0000_0008;
const RCR_ACPT_ALL: u32 = RCR_AAP | RCR_APM | RCR_AM | RCR_AB;

const CR_RST: u8 = 0x10;
const CR_RE: u8 = 0x08;
const CR_TE: u8 = 0x04;
const CRWECR_NORMAL: u8 = 0x00;
const CRWECR_CONFIG: u8 = 0xC0;

const TCR0_AUTO_FIFO: u16 = 0x0080;
const IFG_MASK: u16 = (1 << 3) | (1 << 8) | (1 << 9);
const IFG_96NS: u16 = (1 << 8) | (1 << 9);
const MTPS_JUMBO: u8 = 192;
const FRAMELEN_MTU1500: u16 = 1522; // 1500 + 14 Eth + 4 VLAN + 4 FCS

const OOB_LINK_LIST_READY: u8 = 0x02;
const OOB_NOW_IS_OOB: u8 = 0x80;
const SFF_MCU_BORW_EN: u16 = 0x4000;
const SFF_RE_INIT_LL: u16 = 0x8000;
const MISC1_RXDY_GATED_EN: u16 = 0x0008;
const CPCR_RX_VLAN: u16 = 0x0040;
const FMC_FCR_MCU_EN: u16 = 0x0001;
const BMU_RESET_EP_IN: u8 = 0x01;
const BMU_RESET_EP_OUT: u8 = 0x02;

const RXFIFO_THR1_NORMAL: u32 = 0x0008_0002;
const RXFIFO_THR2_FULL: u32 = 0x0000_0060;
const RXFIFO_THR2_HIGH: u32 = 0x0000_0038;
const RXFIFO_THR2_NORMAL: u16 = 0x00A0;
const RXFIFO_THR3_FULL: u32 = 0x0000_0078;
const RXFIFO_THR3_HIGH: u32 = 0x0000_0048;
const RXFIFO_THR3_NORMAL: u16 = 0x0110;
const TXFIFO_THR_NORMAL: u32 = 0x0040_0008;
const TXFIFO_THR_NORMAL2: u32 = 0x0100_0008;

const USB_RX_THR_HIGH: u32 = 0x7A12_0180;
const USB_RX_THR_B: u32 = 0x0001_0001;
const USB_TX_AGG_MAX_THRESHOLD: u8 = 0x03;
const USB_TX_DMA_INIT: u32 = 0x0000_0101; // TEST_MODE_DISABLE | TX_SIZE_ADJUST1

const DYNAMIC_BURST: u8 = 0x01;
const EP4_FULL_FC: u8 = 0x01;
const RX_AGG_DISABLE: u16 = 0x0010;
const RX_ZERO_EN: u16 = 0x0080;
const U2P3_ENABLE: u16 = 0x0001;
const LPM_U1U2_EN: u16 = 0x0001;
const OWN_UPDATE: u8 = 0x01;
const OWN_CLEAR: u8 = 0x02;
const COALESCE_SUPER_NS: u32 = 85_000;
const COALESCE_HIGH_NS: u32 = 250_000;
const COALESCE_SLOW_NS: u32 = 524_280;

/// Identified Realtek USB Ethernet silicon family and masked `PLA_TCR1` version code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtlChip {
    Rtl8152(u16),
    Rtl8153(u16),
    Rtl8153B(u16),
}

impl RtlChip {
    pub const fn from_tcr1(tcr1: u16) -> Self {
        let ver = tcr1 & VERSION_MASK;
        match ver {
            0x4C00 | 0x4C10 => Self::Rtl8152(ver),
            0x6000 | 0x6010 => Self::Rtl8153B(ver),
            _ => Self::Rtl8153(ver),
        }
    }

    pub const fn ver(&self) -> u16 {
        match *self {
            Self::Rtl8152(v) | Self::Rtl8153(v) | Self::Rtl8153B(v) => v,
        }
    }

    pub const fn name(&self) -> &'static str {
        match *self {
            Self::Rtl8152(_) => "RTL8152",
            Self::Rtl8153(_) => "RTL8153",
            Self::Rtl8153B(_) => "RTL8153B",
        }
    }
}

/// Summary returned by [`rtl8152_detect_and_init`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtl8152InitInfo {
    pub chip: RtlChip,
    pub mac: [u8; 6],
    pub link_up: bool,
    pub phy_status: u16,
}

/// USB EP0 control transfer and bounded sleep abstraction for Realtek OCP register I/O.
pub trait Rtl8152ControlIo {
    fn control_xfer(&mut self, setup: UsbSetupPacket, buf: &mut [u8]) -> Result<usize, i32>;
    fn delay_ms(&mut self, ms: u64);
}

/// Decode a 2-byte Realtek Interrupt IN notification (`EP 3 IN`, bit 2 = `INTR_LINK`).
pub fn parse_rtl8152_intr_link(buf: &[u8]) -> Option<bool> {
    if buf.len() < 2 {
        return None;
    }
    let st = u16::from_le_bytes([buf[0], buf[1]]);
    Some((st & RTL8152_INTR_LINK) != 0)
}

fn ocp_read_mem<T: Rtl8152ControlIo>(
    io: &mut T,
    addr: u16,
    mcu: u16,
    buf: &mut [u8],
) -> Result<(), i32> {
    let setup = UsbSetupPacket::vendor_read(
        RTL8152_REQ_GET_REGS,
        addr,
        mcu | RTL8152_BYTE_EN_DWORD,
        buf.len() as u16,
    );
    io.control_xfer(setup, buf).map(|_| ())
}

fn ocp_write_mem<T: Rtl8152ControlIo>(
    io: &mut T,
    addr: u16,
    mcu: u16,
    byen: u16,
    data: &[u8],
) -> Result<(), i32> {
    let mut tmp = [0u8; 8];
    let n = data.len().min(tmp.len());
    tmp[..n].copy_from_slice(&data[..n]);
    let setup = UsbSetupPacket::vendor_write(
        RTL8152_REQ_SET_REGS,
        addr,
        mcu | (byen & 0x00FF),
        n as u16,
    );
    io.control_xfer(setup, &mut tmp[..n]).map(|_| ())
}

fn ocp_read_1<T: Rtl8152ControlIo>(io: &mut T, reg: u16, mcu: u16) -> Result<u8, i32> {
    let shift = ((reg & 3) as u32) * 8;
    let mut tmp = [0u8; 4];
    ocp_read_mem(io, reg & !3, mcu, &mut tmp)?;
    Ok(((u32::from_le_bytes(tmp) >> shift) & 0xFF) as u8)
}

fn ocp_read_2<T: Rtl8152ControlIo>(io: &mut T, reg: u16, mcu: u16) -> Result<u16, i32> {
    let shift = ((reg & 2) as u32) * 8;
    let mut tmp = [0u8; 4];
    ocp_read_mem(io, reg & !3, mcu, &mut tmp)?;
    Ok(((u32::from_le_bytes(tmp) >> shift) & 0xFFFF) as u16)
}

fn ocp_read_4<T: Rtl8152ControlIo>(io: &mut T, reg: u16, mcu: u16) -> Result<u32, i32> {
    let mut tmp = [0u8; 4];
    ocp_read_mem(io, reg & !3, mcu, &mut tmp)?;
    Ok(u32::from_le_bytes(tmp))
}

fn ocp_write_1<T: Rtl8152ControlIo>(io: &mut T, reg: u16, mcu: u16, val: u8) -> Result<(), i32> {
    let shift = reg & 3;
    let byen = BYTE_EN_BYTE << shift;
    let dword = (val as u32) << ((shift as u32) * 8);
    ocp_write_mem(io, reg & !3, mcu, byen, &dword.to_le_bytes())
}

fn ocp_write_2<T: Rtl8152ControlIo>(io: &mut T, reg: u16, mcu: u16, val: u16) -> Result<(), i32> {
    let shift = reg & 2;
    let byen = BYTE_EN_WORD << shift;
    let dword = (val as u32) << ((shift as u32) * 8);
    ocp_write_mem(io, reg & !3, mcu, byen, &dword.to_le_bytes())
}

fn ocp_write_4<T: Rtl8152ControlIo>(io: &mut T, reg: u16, mcu: u16, val: u32) -> Result<(), i32> {
    ocp_write_mem(io, reg & !3, mcu, RTL8152_BYTE_EN_DWORD, &val.to_le_bytes())
}

fn set_bits_1<T: Rtl8152ControlIo>(io: &mut T, reg: u16, mcu: u16, bits: u8) -> Result<(), i32> {
    let v = ocp_read_1(io, reg, mcu)?;
    ocp_write_1(io, reg, mcu, v | bits)
}

fn clr_bits_1<T: Rtl8152ControlIo>(io: &mut T, reg: u16, mcu: u16, bits: u8) -> Result<(), i32> {
    let v = ocp_read_1(io, reg, mcu)?;
    ocp_write_1(io, reg, mcu, v & !bits)
}

fn set_bits_2<T: Rtl8152ControlIo>(io: &mut T, reg: u16, mcu: u16, bits: u16) -> Result<(), i32> {
    let v = ocp_read_2(io, reg, mcu)?;
    ocp_write_2(io, reg, mcu, v | bits)
}

fn clr_bits_2<T: Rtl8152ControlIo>(io: &mut T, reg: u16, mcu: u16, bits: u16) -> Result<(), i32> {
    let v = ocp_read_2(io, reg, mcu)?;
    ocp_write_2(io, reg, mcu, v & !bits)
}

fn clr_bits_4<T: Rtl8152ControlIo>(io: &mut T, reg: u16, mcu: u16, bits: u32) -> Result<(), i32> {
    let v = ocp_read_4(io, reg, mcu)?;
    ocp_write_4(io, reg, mcu, v & !bits)
}

fn phy_read<T: Rtl8152ControlIo>(io: &mut T, addr: u16) -> Result<u16, i32> {
    ocp_write_2(io, PLA_OCP_GPHY_BASE, RTL8152_MCU_TYPE_PLA, addr & 0xF000)?;
    ocp_read_2(io, (addr & 0x0FFF) | 0xB000, RTL8152_MCU_TYPE_PLA)
}

fn phy_write<T: Rtl8152ControlIo>(io: &mut T, addr: u16, data: u16) -> Result<(), i32> {
    ocp_write_2(io, PLA_OCP_GPHY_BASE, RTL8152_MCU_TYPE_PLA, addr & 0xF000)?;
    ocp_write_2(io, (addr & 0x0FFF) | 0xB000, RTL8152_MCU_TYPE_PLA, data)
}

fn wait_phy_status<T: Rtl8152ControlIo>(io: &mut T, desired: u16) {
    for _ in 0..100 {
        if let Ok(raw) = phy_read(io, OCP_PHY_STATUS) {
            let st = raw & PHY_STAT_MASK;
            if desired != 0 {
                if st == desired {
                    return;
                }
            } else if matches!(st, PHY_STAT_LAN_ON | PHY_STAT_PWRDN | PHY_STAT_EXT_INIT) {
                return;
            }
        }
        io.delay_ms(10);
    }
}

fn wait_oob_link_list_ready<T: Rtl8152ControlIo>(io: &mut T) {
    for _ in 0..100 {
        if ocp_read_1(io, PLA_OOB_CTRL, RTL8152_MCU_TYPE_PLA)
            .is_ok_and(|v| (v & OOB_LINK_LIST_READY) != 0)
        {
            return;
        }
        io.delay_ms(1);
    }
}

fn mac_reset<T: Rtl8152ControlIo>(io: &mut T) -> Result<(), i32> {
    ocp_write_1(io, PLA_CR, RTL8152_MCU_TYPE_PLA, CR_RST)?;
    for _ in 0..100 {
        if (ocp_read_1(io, PLA_CR, RTL8152_MCU_TYPE_PLA)? & CR_RST) == 0 {
            break;
        }
        io.delay_ms(1);
    }
    Ok(())
}

fn reset_bmu<T: Rtl8152ControlIo>(io: &mut T) -> Result<(), i32> {
    let mut reg = ocp_read_1(io, USB_BMU_RESET, RTL8152_MCU_TYPE_USB)?;
    reg &= !(BMU_RESET_EP_IN | BMU_RESET_EP_OUT);
    ocp_write_1(io, USB_BMU_RESET, RTL8152_MCU_TYPE_USB, reg)?;
    reg |= BMU_RESET_EP_IN | BMU_RESET_EP_OUT;
    ocp_write_1(io, USB_BMU_RESET, RTL8152_MCU_TYPE_USB, reg)
}

fn disable_teredo<T: Rtl8152ControlIo>(io: &mut T, chip: RtlChip) -> Result<(), i32> {
    if matches!(chip, RtlChip::Rtl8153B(_)) {
        ocp_write_1(io, PLA_TEREDO_CFG, RTL8152_MCU_TYPE_PLA, 0xFF)?;
    } else {
        clr_bits_2(io, PLA_TEREDO_CFG, RTL8152_MCU_TYPE_PLA, 0x80FF)?;
    }
    ocp_write_2(io, PLA_WDT6_CTRL, RTL8152_MCU_TYPE_PLA, 0x0010)?;
    ocp_write_2(io, PLA_REALWOW_TIMER, RTL8152_MCU_TYPE_PLA, 0)?;
    ocp_write_4(io, PLA_TEREDO_TIMER, RTL8152_MCU_TYPE_PLA, 0)
}

fn init_chip_rtl8153<T: Rtl8152ControlIo>(
    io: &mut T,
    ver: u16,
    usb_speed: u8,
) -> Result<(), i32> {
    // Keep USB 3.0 link in active U0 during init and high-rate transfers (no U1/U2 sleep).
    let zero_u1u2 = [0u8; 8];
    let _ = ocp_write_mem(
        io,
        USB_TOLERANCE,
        RTL8152_MCU_TYPE_USB,
        BYTE_EN_SIX_BYTES,
        &zero_u1u2,
    );

    for _ in 0..100 {
        if ocp_read_2(io, PLA_BOOT_CTRL, RTL8152_MCU_TYPE_PLA)
            .is_ok_and(|v| (v & AUTOLOAD_DONE) != 0)
        {
            break;
        }
        io.delay_ms(10);
    }

    wait_phy_status(io, 0);
    if matches!(ver, 0x5C00 | 0x5C10 | 0x5C20) {
        let _ = phy_write(io, OCP_ADC_CFG, 0x0100 | 0x0080 | 0x0040);
    }
    if let Ok(bmcr) = phy_read(io, OCP_BASE_MII) {
        if (bmcr & MII_BMCR_PDOWN) != 0 {
            let _ = phy_write(io, OCP_BASE_MII, bmcr & !MII_BMCR_PDOWN);
        }
    }
    wait_phy_status(io, PHY_STAT_LAN_ON);

    clr_bits_2(io, USB_U2P3_CTRL, RTL8152_MCU_TYPE_USB, U2P3_ENABLE)?;

    if ver == 0x5C10 {
        let mut reg = ocp_read_2(io, USB_SSPHYLINK2, RTL8152_MCU_TYPE_USB)?;
        reg = (reg & !0x3FFE) | (96 << 1);
        ocp_write_2(io, USB_SSPHYLINK2, RTL8152_MCU_TYPE_USB, reg)?;
        set_bits_1(io, USB_USB2PHY, RTL8152_MCU_TYPE_USB, 0x03)?;
    } else if ver == 0x5C20 {
        clr_bits_1(io, PLA_DMY_REG0, RTL8152_MCU_TYPE_PLA, 0x02)?;
    }

    if matches!(ver, 0x5C20 | 0x5C30) {
        if ocp_read_2(io, USB_BURST_SIZE, RTL8152_MCU_TYPE_USB)? != 0 {
            set_bits_1(io, USB_CSR_DUMMY1, RTL8152_MCU_TYPE_USB, DYNAMIC_BURST)?;
        } else {
            clr_bits_1(io, USB_CSR_DUMMY1, RTL8152_MCU_TYPE_USB, DYNAMIC_BURST)?;
        }
    }

    // Enable hardware Bulk OUT endpoint flow control when TX FIFO reaches full credit.
    set_bits_1(io, USB_CSR_DUMMY2, RTL8152_MCU_TYPE_USB, EP4_FULL_FC)?;
    clr_bits_2(io, USB_WDT11_CTRL, RTL8152_MCU_TYPE_USB, 0x0001)?;
    clr_bits_2(io, PLA_LED_FEATURE, RTL8152_MCU_TYPE_PLA, 0x0700)?;

    let lpm_timer: u8 = if ver == 0x5C10 && usb_speed < 4 {
        0x04 // 500 ms
    } else {
        0x0C // 500 us
    };
    ocp_write_1(io, USB_LPM_CTRL, RTL8152_MCU_TYPE_USB, 0x30 | 0x02 | lpm_timer)?;

    let mut afe = ocp_read_2(io, USB_AFE_CTRL2, RTL8152_MCU_TYPE_USB)?;
    afe = (afe & !0xF800) | 0xA000 | 0x0100;
    ocp_write_2(io, USB_AFE_CTRL2, RTL8152_MCU_TYPE_USB, afe)?;
    ocp_write_2(io, USB_CONNECT_TIMER, RTL8152_MCU_TYPE_USB, 0x0001)?;

    clr_bits_2(io, USB_POWER_CUT, RTL8152_MCU_TYPE_USB, 0x0009)?;
    clr_bits_2(io, USB_MISC_0, RTL8152_MCU_TYPE_USB, 0x0001)?;
    ocp_write_2(io, PLA_MAC_PWR_CTRL, RTL8152_MCU_TYPE_PLA, 0)?;
    ocp_write_2(io, PLA_MAC_PWR_CTRL2, RTL8152_MCU_TYPE_PLA, 0)?;
    ocp_write_2(io, PLA_MAC_PWR_CTRL3, RTL8152_MCU_TYPE_PLA, 0)?;
    ocp_write_2(io, PLA_MAC_PWR_CTRL4, RTL8152_MCU_TYPE_PLA, 0)?;

    clr_bits_2(
        io,
        USB_USB_CTRL,
        RTL8152_MCU_TYPE_USB,
        RX_AGG_DISABLE | RX_ZERO_EN,
    )?;
    set_bits_2(io, PLA_RSTTALLY, RTL8152_MCU_TYPE_PLA, 0x0001)
}

fn init_chip_rtl8153b<T: Rtl8152ControlIo>(io: &mut T) -> Result<(), i32> {
    clr_bits_2(io, USB_LPM_CONFIG, RTL8152_MCU_TYPE_USB, LPM_U1U2_EN)?;
    for _ in 0..100 {
        if ocp_read_2(io, PLA_BOOT_CTRL, RTL8152_MCU_TYPE_PLA)
            .is_ok_and(|v| (v & AUTOLOAD_DONE) != 0)
        {
            break;
        }
        io.delay_ms(10);
    }
    wait_phy_status(io, 0);
    if let Ok(bmcr) = phy_read(io, OCP_BASE_MII) {
        if (bmcr & MII_BMCR_PDOWN) != 0 {
            let _ = phy_write(io, OCP_BASE_MII, bmcr & !MII_BMCR_PDOWN);
        }
    }
    wait_phy_status(io, PHY_STAT_LAN_ON);

    clr_bits_2(io, USB_U2P3_CTRL, RTL8152_MCU_TYPE_USB, U2P3_ENABLE)?;
    ocp_write_2(io, USB_MSC_TIMER, RTL8152_MCU_TYPE_USB, 0x0FFF)?;
    clr_bits_2(io, USB_POWER_CUT, RTL8152_MCU_TYPE_USB, 0x0031)?;
    clr_bits_2(io, USB_MISC_0, RTL8152_MCU_TYPE_USB, 0x0001)?;
    clr_bits_1(io, USB_MISC_2, RTL8152_MCU_TYPE_USB, 0x81)?;
    clr_bits_1(io, PLA_INDICATE_FLAG, RTL8152_MCU_TYPE_PLA, 0x01)?;
    clr_bits_1(io, PLA_SUSPEND_FLAG, RTL8152_MCU_TYPE_PLA, 0x01)?;
    clr_bits_2(io, PLA_EXTRA_STATUS, RTL8152_MCU_TYPE_PLA, 0x0100)?;

    ocp_write_1(io, PLA_CRWECR, RTL8152_MCU_TYPE_PLA, CRWECR_CONFIG)?;
    clr_bits_2(io, PLA_CONFIG34, RTL8152_MCU_TYPE_PLA, 0x0008)?;
    ocp_write_1(io, PLA_CRWECR, RTL8152_MCU_TYPE_PLA, CRWECR_NORMAL)?;

    let mut ex = ocp_read_2(io, PLA_EXTRA_STATUS, RTL8152_MCU_TYPE_PLA)?;
    let link = (ocp_read_2(io, RTL8152_PLA_PHYSTATUS, RTL8152_MCU_TYPE_PLA)?
        & RTL8152_LINK_STATUS as u16)
        != 0;
    if link {
        ex |= 0x8000;
    } else {
        ex &= !0x8000;
    }
    ocp_write_2(io, PLA_EXTRA_STATUS, RTL8152_MCU_TYPE_PLA, ex | 0x0001)?;

    clr_bits_2(io, PLA_MAC_PWR_CTRL3, RTL8152_MCU_TYPE_PLA, 0x4000)?;
    clr_bits_2(
        io,
        USB_USB_CTRL,
        RTL8152_MCU_TYPE_USB,
        RX_AGG_DISABLE | RX_ZERO_EN,
    )?;
    set_bits_2(io, PLA_RSTTALLY, RTL8152_MCU_TYPE_PLA, 0x0001)
}

fn reset_nic_datapath<T: Rtl8152ControlIo>(
    io: &mut T,
    chip: RtlChip,
    usb_speed: u8,
) -> Result<(), i32> {
    match chip {
        RtlChip::Rtl8152(_) => {
            let _ = phy_write(io, OCP_ALDPS_CONFIG, 0x0200 | 0x0100 | 0x0010);
            io.delay_ms(20);
            clr_bits_4(io, PLA_RCR, RTL8152_MCU_TYPE_PLA, RCR_ACPT_ALL)?;
            set_bits_2(io, PLA_MISC_1, RTL8152_MCU_TYPE_PLA, MISC1_RXDY_GATED_EN)?;
            disable_teredo(io, chip)?;
            ocp_write_1(io, PLA_CRWECR, RTL8152_MCU_TYPE_PLA, CRWECR_NORMAL)?;
            ocp_write_1(io, PLA_CR, RTL8152_MCU_TYPE_PLA, 0)?;
            clr_bits_1(io, PLA_OOB_CTRL, RTL8152_MCU_TYPE_PLA, OOB_NOW_IS_OOB)?;
            clr_bits_2(io, PLA_SFF_STS_7, RTL8152_MCU_TYPE_PLA, SFF_MCU_BORW_EN)?;
            wait_oob_link_list_ready(io);
            set_bits_2(io, PLA_SFF_STS_7, RTL8152_MCU_TYPE_PLA, SFF_RE_INIT_LL)?;
            wait_oob_link_list_ready(io);
            mac_reset(io)?;
            ocp_write_4(io, PLA_RXFIFO_CTRL0, RTL8152_MCU_TYPE_PLA, RXFIFO_THR1_NORMAL)?;
            let (thr2, thr3) = if usb_speed == 1 {
                (RXFIFO_THR2_FULL, RXFIFO_THR3_FULL)
            } else {
                (RXFIFO_THR2_HIGH, RXFIFO_THR3_HIGH)
            };
            ocp_write_4(io, PLA_RXFIFO_CTRL1, RTL8152_MCU_TYPE_PLA, thr2)?;
            ocp_write_4(io, PLA_RXFIFO_CTRL2, RTL8152_MCU_TYPE_PLA, thr3)?;
            ocp_write_4(io, PLA_TXFIFO_CTRL, RTL8152_MCU_TYPE_PLA, TXFIFO_THR_NORMAL)?;
            ocp_write_1(io, USB_TX_AGG, RTL8152_MCU_TYPE_USB, USB_TX_AGG_MAX_THRESHOLD)?;
            ocp_write_4(io, USB_RX_BUF_TH, RTL8152_MCU_TYPE_USB, USB_RX_THR_HIGH)?;
            ocp_write_4(io, USB_TX_DMA, RTL8152_MCU_TYPE_USB, USB_TX_DMA_INIT)?;
            clr_bits_2(io, PLA_CPCR, RTL8152_MCU_TYPE_PLA, CPCR_RX_VLAN)?;
            ocp_write_2(io, PLA_RMS, RTL8152_MCU_TYPE_PLA, FRAMELEN_MTU1500)?;
            set_bits_2(io, PLA_TCR0, RTL8152_MCU_TYPE_PLA, TCR0_AUTO_FIFO)
        }
        RtlChip::Rtl8153(_) | RtlChip::Rtl8153B(_) => {
            if let Ok(pwr) = phy_read(io, OCP_POWER_CFG) {
                let _ = phy_write(io, OCP_POWER_CFG, pwr & !0x0004);
                for _ in 0..20 {
                    io.delay_ms(1);
                    if ocp_read_2(io, 0xE000, RTL8152_MCU_TYPE_PLA)
                        .is_ok_and(|v| (v & 0x0100) != 0)
                    {
                        break;
                    }
                }
            }
            set_bits_2(io, PLA_MISC_1, RTL8152_MCU_TYPE_PLA, MISC1_RXDY_GATED_EN)?;
            disable_teredo(io, chip)?;
            clr_bits_4(io, PLA_RCR, RTL8152_MCU_TYPE_PLA, RCR_ACPT_ALL)?;
            mac_reset(io)?;
            reset_bmu(io)?;

            clr_bits_1(io, PLA_OOB_CTRL, RTL8152_MCU_TYPE_PLA, OOB_NOW_IS_OOB)?;
            clr_bits_2(io, PLA_SFF_STS_7, RTL8152_MCU_TYPE_PLA, SFF_MCU_BORW_EN)?;
            wait_oob_link_list_ready(io);
            set_bits_2(io, PLA_SFF_STS_7, RTL8152_MCU_TYPE_PLA, SFF_RE_INIT_LL)?;
            wait_oob_link_list_ready(io);

            clr_bits_2(io, PLA_CPCR, RTL8152_MCU_TYPE_PLA, CPCR_RX_VLAN)?;
            ocp_write_2(io, PLA_RMS, RTL8152_MCU_TYPE_PLA, FRAMELEN_MTU1500)?;
            ocp_write_1(io, PLA_MTPS, RTL8152_MCU_TYPE_PLA, MTPS_JUMBO)?;

            set_bits_2(io, PLA_TCR0, RTL8152_MCU_TYPE_PLA, TCR0_AUTO_FIFO)?;
            mac_reset(io)?;

            ocp_write_4(io, PLA_RXFIFO_CTRL0, RTL8152_MCU_TYPE_PLA, RXFIFO_THR1_NORMAL)?;
            ocp_write_2(io, PLA_RXFIFO_CTRL1, RTL8152_MCU_TYPE_PLA, RXFIFO_THR2_NORMAL)?;
            ocp_write_2(io, PLA_RXFIFO_CTRL2, RTL8152_MCU_TYPE_PLA, RXFIFO_THR3_NORMAL)?;
            ocp_write_4(io, PLA_TXFIFO_CTRL, RTL8152_MCU_TYPE_PLA, TXFIFO_THR_NORMAL2)?;

            if matches!(chip, RtlChip::Rtl8153B(_)) {
                ocp_write_4(io, USB_RX_BUF_TH, RTL8152_MCU_TYPE_USB, USB_RX_THR_B)?;
                clr_bits_2(io, PLA_MAC_PWR_CTRL3, RTL8152_MCU_TYPE_PLA, 0x4000)?;
            } else {
                set_bits_1(io, PLA_CONFIG6, RTL8152_MCU_TYPE_PLA, 0x01)?;
                clr_bits_1(io, PLA_LWAKE_CTRL_REG, RTL8152_MCU_TYPE_PLA, 0x80)?;
                clr_bits_2(io, USB_SSPHYLINK1, RTL8152_MCU_TYPE_USB, 0x0002)?;
            }
            Ok(())
        }
    }
}

fn read_mac_address<T: Rtl8152ControlIo>(io: &mut T, chip: RtlChip) -> [u8; 6] {
    let valid_unicast = |m: &[u8; 6]| m.iter().any(|&b| b != 0) && (m[0] & 1) == 0;
    let mut buf = [0u8; 8];
    if chip.ver() != 0x4C00
        && ocp_read_mem(io, PLA_BACKUP, RTL8152_MCU_TYPE_PLA, &mut buf).is_ok()
    {
        let mut m = [0u8; 6];
        m.copy_from_slice(&buf[..6]);
        if valid_unicast(&m) {
            return m;
        }
    }
    buf.fill(0);
    if ocp_read_mem(io, RTL8152_PLA_IDR, RTL8152_MCU_TYPE_PLA, &mut buf).is_ok() {
        let mut m = [0u8; 6];
        m.copy_from_slice(&buf[..6]);
        if valid_unicast(&m) {
            return m;
        }
    }
    [0x02, 0xC0, 0x81, 0x53, 0x00, 0x01]
}

/// Enable the Realtek MAC TX/RX engines, RX aggregation thresholds, MAC address filter, and
/// broadcast/multicast receive filter. Also safe to call on PHY link-up transitions.
pub fn rtl8152_enable_datapath<T: Rtl8152ControlIo>(
    io: &mut T,
    chip: RtlChip,
    usb_speed: u8,
    rx_buf_sz: usize,
    mac: [u8; 6],
) -> Result<(), i32> {
    let mut mac8 = [0u8; 8];
    mac8[..6].copy_from_slice(&mac);
    ocp_write_1(io, PLA_CRWECR, RTL8152_MCU_TYPE_PLA, CRWECR_CONFIG)?;
    ocp_write_mem(
        io,
        RTL8152_PLA_IDR,
        RTL8152_MCU_TYPE_PLA,
        BYTE_EN_SIX_BYTES,
        &mac8,
    )?;
    ocp_write_1(io, PLA_CRWECR, RTL8152_MCU_TYPE_PLA, CRWECR_NORMAL)?;

    let reserved = (FRAMELEN_MTU1500 as usize) + RTL8152_RX_HDR_LEN + RTL8152_RX_BUF_ALIGN;
    let early_bytes = rx_buf_sz.saturating_sub(reserved);
    match chip {
        RtlChip::Rtl8152(_) => {}
        RtlChip::Rtl8153(_) => {
            ocp_write_2(
                io,
                USB_RX_EARLY_SIZE,
                RTL8152_MCU_TYPE_USB,
                (early_bytes / 4) as u16,
            )?;
            let coalesce_ns = match usb_speed {
                4 | 5 => COALESCE_SUPER_NS,
                3 => COALESCE_HIGH_NS,
                _ => COALESCE_SLOW_NS,
            };
            ocp_write_2(
                io,
                USB_RX_EARLY_AGG,
                RTL8152_MCU_TYPE_USB,
                (coalesce_ns / 8) as u16,
            )?;
        }
        RtlChip::Rtl8153B(ver) => {
            ocp_write_2(
                io,
                USB_RX_EARLY_SIZE,
                RTL8152_MCU_TYPE_USB,
                (early_bytes / 8) as u16,
            )?;
            ocp_write_2(io, USB_RX_EARLY_AGG, RTL8152_MCU_TYPE_USB, 158)?;
            ocp_write_2(io, USB_PM_CTRL_STATUS, RTL8152_MCU_TYPE_USB, 1875)?;
            if usb_speed == 3 {
                let mut l1 = ocp_read_2(io, USB_L1_CTRL, RTL8152_MCU_TYPE_USB)?;
                l1 = (l1 & !0x000F) | 0x0001;
                ocp_write_2(io, USB_L1_CTRL, RTL8152_MCU_TYPE_USB, l1)?;
            }
            if ver == 0x6010 {
                clr_bits_2(io, USB_FW_TASK, RTL8152_MCU_TYPE_USB, 0x0002)?;
                io.delay_ms(1);
                set_bits_2(io, USB_FW_TASK, RTL8152_MCU_TYPE_USB, 0x0002)?;
            }
        }
    }

    // Standard 96 ns inter-frame gap for 1000/100/10 full-duplex operation.
    let mut tcr1 = ocp_read_2(io, PLA_TCR1, RTL8152_MCU_TYPE_PLA)?;
    tcr1 = (tcr1 & !IFG_MASK) | IFG_96NS;
    ocp_write_2(io, PLA_TCR1, RTL8152_MCU_TYPE_PLA, tcr1)?;

    // Reset packet filter state machine, enable RX/TX engines, and open RX gate.
    clr_bits_2(io, PLA_FMC, RTL8152_MCU_TYPE_PLA, FMC_FCR_MCU_EN)?;
    set_bits_2(io, PLA_FMC, RTL8152_MCU_TYPE_PLA, FMC_FCR_MCU_EN)?;
    set_bits_1(io, PLA_CR, RTL8152_MCU_TYPE_PLA, CR_RE | CR_TE)?;
    if matches!(chip, RtlChip::Rtl8153B(_)) {
        ocp_write_1(
            io,
            USB_UPT_RXDMA_OWN,
            RTL8152_MCU_TYPE_USB,
            OWN_UPDATE | OWN_CLEAR,
        )?;
    }
    clr_bits_2(io, PLA_MISC_1, RTL8152_MCU_TYPE_PLA, MISC1_RXDY_GATED_EN)?;

    // Accept unicast to our MAC, broadcast (ARP/DHCP), and multicast (mDNS).
    let mar_all = [0xFFu8; 8];
    ocp_write_mem(
        io,
        PLA_MAR,
        RTL8152_MCU_TYPE_PLA,
        RTL8152_BYTE_EN_DWORD,
        &mar_all,
    )?;
    let mut rcr = ocp_read_4(io, PLA_RCR, RTL8152_MCU_TYPE_PLA)?;
    rcr = (rcr & !RCR_ACPT_ALL) | RCR_APM | RCR_AM | RCR_AB;
    ocp_write_4(io, PLA_RCR, RTL8152_MCU_TYPE_PLA, rcr)
}

/// Read current hardware PHY link status (`PLA_PHYSTATUS`).
pub fn rtl8152_read_phy_status<T: Rtl8152ControlIo>(io: &mut T) -> Result<(u16, bool), i32> {
    let st = ocp_read_2(io, RTL8152_PLA_PHYSTATUS, RTL8152_MCU_TYPE_PLA)?;
    Ok((st, (st & RTL8152_LINK_STATUS as u16) != 0))
}

/// Detect Realtek chip revision, initialize silicon and FIFOs, read MAC, and enable RX/TX.
pub fn rtl8152_detect_and_init<T: Rtl8152ControlIo>(
    io: &mut T,
    usb_speed: u8,
    rx_buf_sz: usize,
) -> Result<Rtl8152InitInfo, i32> {
    let tcr1 = ocp_read_2(io, PLA_TCR1, RTL8152_MCU_TYPE_PLA)?;
    let chip = RtlChip::from_tcr1(tcr1);

    match chip {
        RtlChip::Rtl8152(_) => {
            clr_bits_2(
                io,
                USB_USB_CTRL,
                RTL8152_MCU_TYPE_USB,
                RX_AGG_DISABLE | RX_ZERO_EN,
            )?;
        }
        RtlChip::Rtl8153(ver) => init_chip_rtl8153(io, ver, usb_speed)?,
        RtlChip::Rtl8153B(_) => init_chip_rtl8153b(io)?,
    }

    let mac = read_mac_address(io, chip);
    reset_nic_datapath(io, chip, usb_speed)?;
    rtl8152_enable_datapath(io, chip, usb_speed, rx_buf_sz, mac)?;
    let (phy_status, link_up) = rtl8152_read_phy_status(io).unwrap_or((0, false));

    Ok(Rtl8152InitInfo {
        chip,
        mac,
        link_up,
        phy_status,
    })
}
