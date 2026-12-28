//! Realtek RTL8168/RTL8111 Gigabit Ethernet driver (`rtl8168d`).
//!
//! Spawned by `init` only when PCIe discovery finds a Realtek `10ec:8168` controller.
//! Maps BAR2 MMIO (4 KiB), binds PCI MSI (`SLOT_HW_IRQ`), configures 64-bit RX and TX
//! descriptor rings, and exchanges raw 802.3 Ethernet frames with `netd` over a lock-free
//! shared-memory ring (`SLOT_NIC0_SHM`, `SLOT_NIC0_RX_NOTIF`, `SLOT_NIC0_TX_NOTIF`).
//!
//! Limitations: operates without hardware checksum/TSO/VLAN offload so `smoltcp` performs
//! uniform software framing; RX/TX ring depths are fixed at 256 descriptors each (2 KiB stride).

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};
use corgos_abi::cap::{CapKind, CAP_SELF_ASPACE};
use corgos_abi::ipc::EventWaitItem;
use corgos_abi::vm::VmPerms;
use corgos_servers::nic_ring::{NicShmRing, NIC_RING_PAGES};
use corgos_servers::{
    read_boot_config, signal_daemon_ready, SLOT_HW_IRQ, SLOT_HW_REG, SLOT_NIC0_RX_NOTIF,
    SLOT_NIC0_SHM, SLOT_NIC0_TX_NOTIF,
};
use libcorgo::{heap, sys, uprintln};

// Realtek RTL8168/8111 MMIO register offsets (BAR2).
const REG_MAC0: u64 = 0x00;
const REG_MAR0: u64 = 0x08;
const REG_TNPDS_LO: u64 = 0x20;
const REG_TNPDS_HI: u64 = 0x24;
const REG_CR: u64 = 0x37;
const REG_TPPOLL: u64 = 0x38;
const REG_IMR: u64 = 0x3C;
const REG_ISR: u64 = 0x3E;
const REG_TCR: u64 = 0x40;
const REG_RCR: u64 = 0x44;
const REG_9346CR: u64 = 0x50;
const REG_CONFIG2: u64 = 0x53;
const REG_CONFIG3: u64 = 0x54;
const REG_CONFIG5: u64 = 0x56;
const REG_PHYSTATUS: u64 = 0x6C;
const REG_ERIDR: u64 = 0x70;
const REG_ERIAR: u64 = 0x74;
const REG_EPHYAR: u64 = 0x80;
const REG_OCPDR: u64 = 0xB0;
const REG_DLLPR: u64 = 0xD0;
const REG_MCU: u64 = 0xD3;
const REG_RMS: u64 = 0xDA;
const REG_CPCR: u64 = 0xE0;
const REG_INTR_MITIGATE: u64 = 0xE2;
const REG_RDSAR_LO: u64 = 0xE4;
const REG_RDSAR_HI: u64 = 0xE8;
const REG_MTPS: u64 = 0xEC;
const REG_MISC: u64 = 0xF0;
const REG_MISC_1: u64 = 0xF2;

const ERIAR_WRITE: u32 = 1 << 31;
const ERIAR_MASK_0001: u32 = 0x1 << 12;
const ERIAR_MASK_0011: u32 = 0x3 << 12;
const ERIAR_MASK_1111: u32 = 0xF << 12;
const EPHYAR_WRITE: u32 = 1 << 31;
const OCPDR_WRITE: u32 = 1 << 31;
const CFG2_CLKREQ_EN: u8 = 1 << 7;
const CFG3_RDY_TO_L23: u8 = 1 << 1;
const CFG5_ASPM_EN: u8 = 1 << 0;

const CPCR_RX_CSUM: u16 = 1 << 5;
const CPCR_RX_VLAN: u16 = 1 << 6;
/// Standard Linux `r8169` RX buffer size mask (`SZ_16K - 1 = 0x3FFF`) programmed in RX descriptors
/// and `RxMaxSize = 0x4000`. Standard Ethernet frames are <= 1518 bytes so they fit within `BUF_STRIDE`.
const RX_DESC_BUF_SIZE: u32 = 0x3FFF;
const RX_MAX_SIZE_REG: u16 = 0x4000;
/// On RTL8168G/H/EP (e.g. XID 0x541), hardware asserts `RXDV_GATED_EN` after reset,
/// gating off the RX MAC FIFO until cleared by the driver.
const MISC_RXDV_GATED_EN: u32 = 1 << 19;
const MISC_TXPLA_RST: u32 = 1 << 29;
const DLLPR_PFM_EN: u8 = 1 << 6;
const DLLPR_TX_10M_PS_EN: u8 = 1 << 7;
const MCU_NOW_IS_OOB: u8 = 1 << 7;
const MCU_RXTX_EMPTY: u8 = (1 << 5) | (1 << 4);
const MCU_LINK_LIST_RDY: u8 = 1 << 1;
const MISC1_PFM_D3COLD_EN: u8 = 1 << 6;
/// Dynamic TX/RX FIFO threshold automation (required on RTL8168EVL/F/G/H).
const TCR_AUTO_FIFO: u32 = 1 << 7;
/// `RX128_INT_EN | RX_MULTI_EN | RX_EARLY_OFF | RX_DMA_BURST(7) | AB | AM | APM`.
const RCR_8168H_DEFAULT: u32 = (1 << 15) | (1 << 14) | (1 << 11) | (7 << 8) | 0x0E;
/// EarlySize (0x27 = 39 * 128B) used by RTL8168EVL/F/G/H.
const MTPS_EARLY_SIZE: u8 = 0x27;

const CR_TE: u8 = 1 << 2;
const CR_RE: u8 = 1 << 3;
const CR_RST: u8 = 1 << 4;

const TPPOLL_NPQ: u8 = 1 << 6;

const INT_ROK: u16 = 1 << 0;
const INT_RER: u16 = 1 << 1;
const INT_TOK: u16 = 1 << 2;
const INT_TER: u16 = 1 << 3;
const INT_RDU: u16 = 1 << 4;
const INT_LINK_CHG: u16 = 1 << 5;
const INT_FOVW: u16 = 1 << 6;
const IMR_ACTIVE: u16 = INT_ROK | INT_RER | INT_TOK | INT_TER | INT_RDU | INT_LINK_CHG | INT_FOVW;

const PHY_LINK_STS: u8 = 1 << 1;
const PHY_1000MF: u8 = 1 << 4;
const PHY_100M: u8 = 1 << 3;
const PHY_10M: u8 = 1 << 2;

const DESC_OWN: u32 = 1 << 31;
const DESC_EOR: u32 = 1 << 30;
const DESC_FS: u32 = 1 << 29;
const DESC_LS: u32 = 1 << 28;
const DESC_RES: u32 = 1 << 21; // Receive Error Summary

const RING_LEN: usize = 256;
const BUF_STRIDE: usize = 2048;
/// Hardware interrupt mitigation at 1000 Mbps (`CPlusCmd[1:0] = 00` => 5 us/unit):
/// TX/RX coalesce up to 25 us (`5`) or 8 frames (`2 * 4`), reducing MSI rate ~8x under load.
const INTR_MITIGATE_1G: u16 = 0x5252;

#[repr(C)]
#[derive(Clone, Copy)]
struct RtlDesc {
    opts1: u32,
    opts2: u32,
    addr_lo: u32,
    addr_hi: u32,
}

struct Rtl8168Hw {
    mmio_va: u64,
    rx_desc_va: u64,
    tx_desc_va: u64,
    rx_buf_va: u64,
    rx_buf_pa: u64,
    tx_buf_va: u64,
    tx_buf_pa: u64,
    rx_cur: usize,
    tx_cur: usize,
    mac: [u8; 6],
    link_up: bool,
}

impl Rtl8168Hw {
    #[inline]
    fn r8(&self, off: u64) -> u8 {
        // SAFETY: `self.mmio_va` maps the 4 KiB RTL8168 BAR2 MMIO register page.
        unsafe { read_volatile((self.mmio_va + off) as *const u8) }
    }
    #[inline]
    fn w8(&self, off: u64, val: u8) {
        // SAFETY: `self.mmio_va` maps the 4 KiB RTL8168 BAR2 MMIO register page.
        unsafe { write_volatile((self.mmio_va + off) as *mut u8, val) }
    }
    #[inline]
    fn r16(&self, off: u64) -> u16 {
        // SAFETY: `self.mmio_va` maps the 4 KiB RTL8168 BAR2 MMIO register page.
        unsafe { read_volatile((self.mmio_va + off) as *const u16) }
    }
    #[inline]
    fn w16(&self, off: u64, val: u16) {
        // SAFETY: `self.mmio_va` maps the 4 KiB RTL8168 BAR2 MMIO register page.
        unsafe { write_volatile((self.mmio_va + off) as *mut u16, val) }
    }
    #[inline]
    fn r32(&self, off: u64) -> u32 {
        // SAFETY: `self.mmio_va` maps the 4 KiB RTL8168 BAR2 MMIO register page.
        unsafe { read_volatile((self.mmio_va + off) as *const u32) }
    }
    #[inline]
    fn w32(&self, off: u64, val: u32) {
        // SAFETY: `self.mmio_va` maps the 4 KiB RTL8168 BAR2 MMIO register page.
        unsafe { write_volatile((self.mmio_va + off) as *mut u32, val) }
    }

    fn eri_read(&self, addr: u32) -> u32 {
        self.w32(REG_ERIAR, ERIAR_MASK_1111 | (addr & 0x0FFF));
        for _ in 0..100u32 {
            if (self.r32(REG_ERIAR) & ERIAR_WRITE) != 0 {
                return self.r32(REG_ERIDR);
            }
            sys::thread_sleep_ns(100_000);
        }
        0
    }

    fn eri_write(&self, addr: u32, mask: u32, val: u32) {
        self.w32(REG_ERIDR, val);
        self.w32(REG_ERIAR, ERIAR_WRITE | mask | (addr & 0x0FFF));
        for _ in 0..100u32 {
            if (self.r32(REG_ERIAR) & ERIAR_WRITE) == 0 {
                return;
            }
            sys::thread_sleep_ns(100_000);
        }
    }

    fn eri_modify(&self, addr: u32, clear: u32, set: u32) {
        let cur = self.eri_read(addr);
        self.eri_write(addr, ERIAR_MASK_1111, (cur & !clear) | set);
    }

    fn ephy_read(&self, reg: u32) -> u16 {
        self.w32(REG_EPHYAR, (reg & 0x1F) << 16);
        for _ in 0..100u32 {
            let v = self.r32(REG_EPHYAR);
            if (v & EPHYAR_WRITE) != 0 {
                return (v & 0xFFFF) as u16;
            }
            sys::thread_sleep_ns(10_000);
        }
        0xFFFF
    }

    fn ephy_write(&self, reg: u32, val: u16) {
        self.w32(REG_EPHYAR, EPHYAR_WRITE | ((reg & 0x1F) << 16) | (val as u32));
        for _ in 0..100u32 {
            if (self.r32(REG_EPHYAR) & EPHYAR_WRITE) == 0 {
                break;
            }
            sys::thread_sleep_ns(10_000);
        }
        sys::thread_sleep_ns(10_000);
    }

    fn mac_ocp_write(&self, reg: u32, data: u16) {
        self.w32(REG_OCPDR, OCPDR_WRITE | ((reg & 0xFFFF) << 15) | (data as u32));
    }

    fn mac_ocp_read(&self, reg: u32) -> u16 {
        self.w32(REG_OCPDR, (reg & 0xFFFF) << 15);
        (self.r32(REG_OCPDR) & 0xFFFF) as u16
    }

    fn mac_ocp_modify(&self, reg: u32, mask: u16, set: u16) {
        let cur = self.mac_ocp_read(reg);
        self.mac_ocp_write(reg, (cur & !mask) | set);
    }

    fn wait_ll_share_fifo_ready(&self) {
        for _ in 0..50u32 {
            if (self.r8(REG_MCU) & MCU_LINK_LIST_RDY) != 0 {
                return;
            }
            sys::thread_sleep_ns(200_000);
        }
    }

    /// RTL8168G/H OOB handoff and shared linked-list FIFO initialization (`rtl_hw_init_8168g`).
    /// Must run before soft reset so the MAC clears `NOW_IS_OOB` and switches the internal
    /// descriptor/packet shared FIFO into driver-managed linked-list mode.
    fn hw_init_8168g(&self) {
        self.w32(REG_MISC, self.r32(REG_MISC) | MISC_RXDV_GATED_EN);
        sys::thread_sleep_ns(2_000_000);
        for _ in 0..50u32 {
            if (self.r8(REG_MCU) & MCU_RXTX_EMPTY) == MCU_RXTX_EMPTY {
                break;
            }
            sys::thread_sleep_ns(200_000);
        }
        self.w8(REG_CR, self.r8(REG_CR) & !(CR_TE | CR_RE));
        sys::thread_sleep_ns(1_000_000);
        self.w8(REG_MCU, self.r8(REG_MCU) & !MCU_NOW_IS_OOB);

        self.mac_ocp_modify(0xE8DE, 1 << 14, 0);
        self.wait_ll_share_fifo_ready();

        self.mac_ocp_modify(0xE8DE, 0, 1 << 15);
        self.wait_ll_share_fifo_ready();
    }

    fn init(mmio_va: u64, irq_notif: corgos_abi::cap::CapId, target_cpu: u32) -> Self {
        // Allocate descriptor rings (2 contiguous pages = 8 KiB: 4 KiB RX ring @ +0, 4 KiB TX ring @ +4096)
        // and packet buffers (128 pages RX + 128 pages TX = 256 x 2 KiB each, matching `NIC_RING_SLOTS`).
        let (desc_cap, desc_pa) = sys::dma_alloc(2).expect("rtl8168 desc dma");
        let desc_va = heap::reserve_va_range(8192);
        sys::vm_map(CAP_SELF_ASPACE, desc_cap, desc_va, VmPerms::READ | VmPerms::WRITE, 2)
            .expect("rtl8168 map desc");

        let buf_pages = (RING_LEN * BUF_STRIDE).div_ceil(4096);
        let (rx_cap, rx_buf_pa) = sys::dma_alloc(buf_pages).expect("rtl8168 rx dma");
        let rx_buf_va = heap::reserve_va_range((buf_pages * 4096) as u64);
        sys::vm_map(
            CAP_SELF_ASPACE,
            rx_cap,
            rx_buf_va,
            VmPerms::READ | VmPerms::WRITE,
            buf_pages as u64,
        )
        .expect("rtl8168 map rx");

        let (tx_cap, tx_buf_pa) = sys::dma_alloc(buf_pages).expect("rtl8168 tx dma");
        let tx_buf_va = heap::reserve_va_range((buf_pages * 4096) as u64);
        sys::vm_map(
            CAP_SELF_ASPACE,
            tx_cap,
            tx_buf_va,
            VmPerms::READ | VmPerms::WRITE,
            buf_pages as u64,
        )
        .expect("rtl8168 map tx");

        let rx_desc_va = desc_va;
        let rx_desc_pa = desc_pa;
        let tx_desc_va = desc_va + 4096;
        let tx_desc_pa = desc_pa + 4096;

        // SAFETY: `desc_va` maps our freshly allocated 8 KiB descriptor pages exclusively RW.
        unsafe {
            core::ptr::write_bytes(desc_va as *mut u8, 0, 8192);
        }

        let mut hw = Self {
            mmio_va,
            rx_desc_va,
            tx_desc_va,
            rx_buf_va,
            rx_buf_pa,
            tx_buf_va,
            tx_buf_pa,
            rx_cur: 0,
            tx_cur: 0,
            mac: [0; 6],
            link_up: false,
        };

        // Mask interrupts, identify chip revision, run RTL8168G/H OOB + shared LL FIFO handoff,
        // then issue software reset (`CR.RST`) matching Linux `r8169` (`rtl_init_one` + `rtl_hw_start`).
        hw.w32(REG_RCR, RCR_8168H_DEFAULT & !0x0F);
        hw.w16(REG_IMR, 0);
        hw.w16(REG_ISR, 0xFFFF);

        let xid = (hw.r32(REG_TCR) >> 20) & 0x7CF;
        let is_8168g_plus = xid >= 0x4C0;
        if is_8168g_plus {
            hw.hw_init_8168g();
        }

        hw.w8(REG_CR, CR_RST);
        for _ in 0..50u32 {
            if (hw.r8(REG_CR) & CR_RST) == 0 {
                break;
            }
            sys::thread_sleep_ns(1_000_000);
        }

        // Re-populate RX/TX descriptor rings AFTER `CR_RST` (matching `rtl_reset_work`).
        // SAFETY: `rx_desc_va` / `tx_desc_va` map our freshly allocated 8 KiB descriptor pages.
        unsafe {
            let rxd = rx_desc_va as *mut RtlDesc;
            let txd = tx_desc_va as *mut RtlDesc;
            for i in 0..RING_LEN {
                let eor = if i + 1 == RING_LEN { DESC_EOR } else { 0 };
                let rpa = rx_buf_pa + (i * BUF_STRIDE) as u64;
                write_volatile(
                    rxd.add(i),
                    RtlDesc {
                        opts1: DESC_OWN | eor | RX_DESC_BUF_SIZE,
                        opts2: 0,
                        addr_lo: rpa as u32,
                        addr_hi: (rpa >> 32) as u32,
                    },
                );
                let tpa = tx_buf_pa + (i * BUF_STRIDE) as u64;
                write_volatile(
                    txd.add(i),
                    RtlDesc {
                        opts1: eor,
                        opts2: 0,
                        addr_lo: tpa as u32,
                        addr_hi: (tpa >> 32) as u32,
                    },
                );
            }
        }
        fence(Ordering::SeqCst);

        for i in 0..6 {
            hw.mac[i] = hw.r8(REG_MAC0 + i as u64);
        }

        // Unlock config registers (`9346CR = 0xC0`) to program C+, EPHY, FIFO, RMS, MTPS, and ring pointers.
        hw.w8(REG_9346CR, 0xC0);
        if is_8168g_plus {
            hw.mac_ocp_modify(0xE092, 0x00FF, 0x0000);
            hw.w8(REG_CONFIG2, hw.r8(REG_CONFIG2) & !CFG2_CLKREQ_EN);
            hw.w8(REG_CONFIG5, hw.r8(REG_CONFIG5) & !CFG5_ASPM_EN);
        }
        let cpcr = CPCR_RX_CSUM | CPCR_RX_VLAN;
        hw.w16(REG_CPCR, cpcr);
        if xid == 0x541 {
            hw.mac_ocp_write(0xE048, 1500 + 14 + 0x20);
        }
        hw.w8(REG_MTPS, if is_8168g_plus { MTPS_EARLY_SIZE } else { 0x3B });

        // RTL8168H (`XID 0x541`) exact `rtl_hw_start_8168h_1` sequence (no `TXPLA_RST`).
        let misc_before = hw.r32(REG_MISC);
        if is_8168g_plus {
            if xid == 0x541 {
                const EPHY_8168H: [(u32, u16, u16); 6] = [
                    (0x1E, 0x0800, 0x0001),
                    (0x1D, 0x0000, 0x0800),
                    (0x05, 0xFFFF, 0x2089),
                    (0x06, 0xFFFF, 0x5881),
                    (0x04, 0xFFFF, 0x854A),
                    (0x01, 0xFFFF, 0x068B),
                ];
                for &(reg, mask, bits) in &EPHY_8168H {
                    let w = (hw.ephy_read(reg) & !mask) | bits;
                    hw.ephy_write(reg, w);
                }
            }
            hw.eri_write(0xC8, ERIAR_MASK_1111, (0x08 << 16) | 0x02);
            hw.eri_write(0xE8, ERIAR_MASK_1111, (0x10 << 16) | 0x06);
            hw.eri_write(0xCC, ERIAR_MASK_0001, 0x38);
            hw.eri_write(0xD0, ERIAR_MASK_0001, 0x48);
            hw.eri_modify(0xDC, 1, 0);
            hw.eri_modify(0xDC, 0, 1 | 0x001C);
            hw.eri_write(0x5F0, ERIAR_MASK_0011, 0x4F87);
            hw.w32(REG_MISC, hw.r32(REG_MISC) & !MISC_RXDV_GATED_EN);
            hw.eri_write(0xC0, ERIAR_MASK_0011, 0x0000);
            hw.eri_write(0xB8, ERIAR_MASK_0011, 0x0000);
            hw.w8(REG_DLLPR, hw.r8(REG_DLLPR) & !(DLLPR_PFM_EN | DLLPR_TX_10M_PS_EN));
            hw.w8(REG_MISC_1, hw.r8(REG_MISC_1) & !MISC1_PFM_D3COLD_EN);
            hw.eri_modify(0x1B0, 1 << 12, 0);
            hw.w8(REG_CONFIG3, hw.r8(REG_CONFIG3) & !CFG3_RDY_TO_L23);
            hw.mac_ocp_modify(0xE056, 0x00F0, 0x0000);
            hw.mac_ocp_modify(0xE052, 0x6000, 0x8008);
            hw.mac_ocp_modify(0xE0D6, 0x01FF, 0x017F);
            hw.mac_ocp_modify(0xD420, 0x0FFF, 0x047F);
            hw.mac_ocp_write(0xE63E, 0x0001);
            hw.mac_ocp_write(0xE63E, 0x0000);
            hw.mac_ocp_write(0xC094, 0x0000);
            hw.mac_ocp_write(0xC09E, 0x0000);
            hw.w16(REG_INTR_MITIGATE, INTR_MITIGATE_1G);
            hw.mac_ocp_modify(0xC0AC, 0x0000, 0x1F80);
        } else {
            hw.w32(REG_MISC, (misc_before | MISC_TXPLA_RST) & !MISC_RXDV_GATED_EN);
            hw.w32(REG_MISC, misc_before & !(MISC_TXPLA_RST | MISC_RXDV_GATED_EN));
            hw.w16(REG_INTR_MITIGATE, INTR_MITIGATE_1G);
        }

        hw.w16(REG_RMS, RX_MAX_SIZE_REG);

        // Program 64-bit descriptor ring bases (High before Low per r8169).
        hw.w32(REG_TNPDS_HI, (tx_desc_pa >> 32) as u32);
        hw.w32(REG_TNPDS_LO, tx_desc_pa as u32);
        hw.w32(REG_RDSAR_HI, (rx_desc_pa >> 32) as u32);
        hw.w32(REG_RDSAR_LO, rx_desc_pa as u32);
        hw.w8(REG_9346CR, 0x00); // Re-lock config registers before enabling MAC engines
        let _ = hw.r8(REG_9346CR); // PCI write posting flush

        hw.w8(REG_CR, CR_TE | CR_RE);
        hw.w32(REG_RCR, RCR_8168H_DEFAULT & !0x0F);
        let tcr = 0x0300_0700 | if is_8168g_plus { TCR_AUTO_FIFO } else { 0 };
        hw.w32(REG_TCR, tcr);
        hw.w32(REG_MAR0 + 4, 0xFFFF_FFFF);
        hw.w32(REG_MAR0, 0xFFFF_FFFF);
        hw.w32(REG_RCR, RCR_8168H_DEFAULT);

        sys::irq_bind(SLOT_HW_IRQ, irq_notif, 1, target_cpu).expect("rtl8168d: irq_bind");
        hw.w16(REG_ISR, 0xFFFF);
        hw.w16(REG_IMR, IMR_ACTIVE);

        let physts = hw.r8(REG_PHYSTATUS);
        hw.link_up = (physts & PHY_LINK_STS) != 0;
        let speed = if !hw.link_up {
            "down"
        } else if (physts & PHY_1000MF) != 0 {
            "1000Mbps"
        } else if (physts & PHY_100M) != 0 {
            "100Mbps"
        } else if (physts & PHY_10M) != 0 {
            "10Mbps"
        } else {
            "up"
        };
        uprintln!(
            "[rtl8168d] Realtek RTL8168 GbE online on CPU {} (XID={:#05x}, MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, link={})",
            target_cpu,
            xid,
            hw.mac[0], hw.mac[1], hw.mac[2], hw.mac[3], hw.mac[4], hw.mac[5],
            speed
        );
        hw
    }

    fn poll_link(&mut self, ring: &NicShmRing) -> bool {
        let up = (self.r8(REG_PHYSTATUS) & PHY_LINK_STS) != 0;
        if up != self.link_up {
            self.link_up = up;
            ring.set_link_up(up);
            uprintln!("[rtl8168d] Link state changed: {}", if up { "UP" } else { "DOWN" });
            return true;
        }
        false
    }

    fn drain_rx(&mut self, ring: &NicShmRing) -> bool {
        let mut pushed_any = false;
        for _ in 0..RING_LEN {
            let idx = self.rx_cur % RING_LEN;
            let desc_ptr = (self.rx_desc_va as *mut RtlDesc).wrapping_add(idx);
            // SAFETY: `idx < RING_LEN` lies within our mapped RX descriptor ring.
            let desc = unsafe { read_volatile(desc_ptr) };
            if (desc.opts1 & DESC_OWN) != 0 {
                break;
            }
            fence(Ordering::Acquire);
            let raw_len = (desc.opts1 & 0x3FFF) as usize;
            let buf_ptr = (self.rx_buf_va + (idx * BUF_STRIDE) as u64) as *const u8;
            // Strip 4-byte trailing Ethernet FCS when frame is complete (FS | LS), error-free
            // (`RES == 0`), and within MTU bounds.
            if (desc.opts1 & (DESC_FS | DESC_LS | DESC_RES)) == (DESC_FS | DESC_LS)
                && raw_len > 18
                && raw_len <= BUF_STRIDE
            {
                let frame_len = raw_len - 4;
                // SAFETY: `idx < RING_LEN` and `frame_len < BUF_STRIDE` inside our RX DMA pool.
                let slice = unsafe { core::slice::from_raw_parts(buf_ptr, frame_len) };
                if ring.push_rx(slice) {
                    pushed_any = true;
                }
            }
            // Return descriptor back to NIC ownership (`opts1` with `DESC_OWN` written last).
            let eor = if idx + 1 == RING_LEN { DESC_EOR } else { 0 };
            let rpa = self.rx_buf_pa + (idx * BUF_STRIDE) as u64;
            // SAFETY: Re-arming our exclusively owned RX descriptor `idx < RING_LEN`.
            unsafe {
                write_volatile(&mut (*desc_ptr).addr_lo, rpa as u32);
                write_volatile(&mut (*desc_ptr).addr_hi, (rpa >> 32) as u32);
                write_volatile(&mut (*desc_ptr).opts2, 0);
                fence(Ordering::Release);
                write_volatile(&mut (*desc_ptr).opts1, DESC_OWN | eor | RX_DESC_BUF_SIZE);
            }
            self.rx_cur = (idx + 1) % RING_LEN;
        }
        pushed_any
    }

    fn pump_tx(&mut self, ring: &NicShmRing) -> bool {
        let mut kicked = false;
        let mut drained = false;
        loop {
            let idx = self.tx_cur % RING_LEN;
            let desc_ptr = (self.tx_desc_va as *mut RtlDesc).wrapping_add(idx);
            // SAFETY: `idx < RING_LEN` lies within our mapped TX descriptor ring.
            let cur = unsafe { read_volatile(desc_ptr) };
            if (cur.opts1 & DESC_OWN) != 0 {
                break; // TX ring full; leave queued frames in `ring` until TOK IRQ frees slots.
            }
            let buf_ptr = (self.tx_buf_va + (idx * BUF_STRIDE) as u64) as *mut u8;
            // SAFETY: `idx < RING_LEN` is driver-owned (`OWN == 0`) with `BUF_STRIDE` bytes mapped RW.
            let dma_dst = unsafe { core::slice::from_raw_parts_mut(buf_ptr, BUF_STRIDE) };
            let Some(len) = ring.pop_tx(dma_dst) else {
                break;
            };
            drained = true;
            if len == 0 || len > 1518 {
                continue;
            }
            let wire_len = len.max(60); // Minimum 60 bytes before hardware 4-byte FCS
            if wire_len > len {
                dma_dst[len..wire_len].fill(0);
            }
            let eor = if idx + 1 == RING_LEN { DESC_EOR } else { 0 };
            let tpa = self.tx_buf_pa + (idx * BUF_STRIDE) as u64;
            // SAFETY: Publishing TX descriptor `idx < RING_LEN` to NIC hardware (`opts1` last).
            unsafe {
                write_volatile(&mut (*desc_ptr).addr_lo, tpa as u32);
                write_volatile(&mut (*desc_ptr).addr_hi, (tpa >> 32) as u32);
                write_volatile(&mut (*desc_ptr).opts2, 0);
                fence(Ordering::Release);
                write_volatile(
                    &mut (*desc_ptr).opts1,
                    DESC_OWN | eor | DESC_FS | DESC_LS | (wire_len as u32),
                );
            }
            self.tx_cur = (idx + 1) % RING_LEN;
            kicked = true;
        }
        if kicked {
            fence(Ordering::SeqCst);
            self.w8(REG_TPPOLL, TPPOLL_NPQ);
        }
        // Rejected oversize frames free slots too.
        drained && ring.take_tx_blocked()
    }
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
    .expect("rtl8168d: map nic shm ring");
    // SAFETY: `ring_va` was just mapped RW to `NIC_RING_PAGES` shared memory pages.
    let ring = unsafe { NicShmRing::from_mapped(ring_va) };

    let mmio_va = heap::reserve_va_range(4096);
    sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG, mmio_va, 1).expect("rtl8168d: map BAR2");

    let irq_notif = sys::cap_create(CapKind::Notification, 0, 0, 0).expect("rtl8168d notif");
    let mut hw = Rtl8168Hw::init(mmio_va, irq_notif, cfg.target_cpu);
    ring.publish_mac(hw.mac);
    ring.set_link_up(hw.link_up);
    if hw.link_up {
        let _ = sys::notify_signal(SLOT_NIC0_RX_NOTIF, 1);
    }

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

    signal_daemon_ready();

    loop {
        wait_items[0].triggered_badge = 0;
        wait_items[1].triggered_badge = 0;
        if sys::event_wait(&mut wait_items, 0).is_err() {
            continue;
        }

        if wait_items[0].triggered_badge != 0 {
            // Mask NIC IRQs while draining so MSI edge transitions cannot be lost across `irq_ack`.
            hw.w16(REG_IMR, 0);
            let mut notify = false;
            for _ in 0..8 {
                let isr = hw.r16(REG_ISR);
                if isr != 0 {
                    hw.w16(REG_ISR, isr);
                }
                if (isr & INT_LINK_CHG) != 0 && hw.poll_link(&ring) {
                    notify = true;
                }
                let rx_got = hw.drain_rx(&ring);
                if rx_got {
                    notify = true;
                }
                if hw.pump_tx(&ring) {
                    notify = true;
                }
                if isr == 0 && !rx_got {
                    break;
                }
            }
            let _ = sys::irq_ack(SLOT_HW_IRQ);
            hw.w16(REG_IMR, IMR_ACTIVE);
            // Re-drain once after unmasking in case a frame arrived right before `IMR` was restored.
            if hw.drain_rx(&ring) {
                notify = true;
            }
            if hw.pump_tx(&ring) {
                notify = true;
            }
            if notify {
                let _ = sys::notify_signal(SLOT_NIC0_RX_NOTIF, 1);
            }
        }

        if wait_items[1].triggered_badge != 0 && hw.pump_tx(&ring) {
            let _ = sys::notify_signal(SLOT_NIC0_RX_NOTIF, 1);
        }
    }
}
