//! Demand-loaded, event-driven Realtek RTL8168/RTL8111 Gigabit Ethernet driver (`rtl8168d`).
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
const REG_PHYSTATUS: u64 = 0x6C;
const REG_RMS: u64 = 0xDA;
const REG_CPCR: u64 = 0xE0;
const REG_RDSAR_LO: u64 = 0xE4;
const REG_RDSAR_HI: u64 = 0xE8;
const REG_MTPS: u64 = 0xEC;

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
    fn w32(&self, off: u64, val: u32) {
        // SAFETY: `self.mmio_va` maps the 4 KiB RTL8168 BAR2 MMIO register page.
        unsafe { write_volatile((self.mmio_va + off) as *mut u32, val) }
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
            let rxd = rx_desc_va as *mut RtlDesc;
            let txd = tx_desc_va as *mut RtlDesc;
            for i in 0..RING_LEN {
                let eor = if i + 1 == RING_LEN { DESC_EOR } else { 0 };
                let rpa = rx_buf_pa + (i * BUF_STRIDE) as u64;
                write_volatile(
                    rxd.add(i),
                    RtlDesc {
                        opts1: DESC_OWN | eor | (BUF_STRIDE as u32),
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

        // Mask interrupts and issue software reset (`CR.RST`), waiting bounded via timer sleep.
        hw.w16(REG_IMR, 0);
        hw.w16(REG_ISR, 0xFFFF);
        hw.w8(REG_CR, CR_RST);
        for _ in 0..50u32 {
            if (hw.r8(REG_CR) & CR_RST) == 0 {
                break;
            }
            sys::thread_sleep_ns(1_000_000);
        }

        for i in 0..6 {
            hw.mac[i] = hw.r8(REG_MAC0 + i as u64);
        }

        // Unlock config registers (`9346CR = 0xC0`) to program rings, RMS, MTPS, TCR, RCR.
        hw.w8(REG_9346CR, 0xC0);
        hw.w16(REG_CPCR, 0x0000); // Disable HW checksum/VLAN offload for uniform raw 802.3 framing
        hw.w16(REG_RMS, BUF_STRIDE as u16);
        hw.w8(REG_MTPS, 0x3B);
        hw.w32(REG_MAR0, 0xFFFF_FFFF);
        hw.w32(REG_MAR0 + 4, 0xFFFF_FFFF);

        hw.w32(REG_TNPDS_LO, tx_desc_pa as u32);
        hw.w32(REG_TNPDS_HI, (tx_desc_pa >> 32) as u32);
        hw.w32(REG_RDSAR_LO, rx_desc_pa as u32);
        hw.w32(REG_RDSAR_HI, (rx_desc_pa >> 32) as u32);

        // Enable RX/TX engines before programming TCR/RCR per RTL8168 programming guide.
        hw.w8(REG_CR, CR_TE | CR_RE);
        hw.w32(REG_TCR, 0x0300_0700); // Standard IFG + unlimited DMA burst
        hw.w32(REG_RCR, 0x0000_E70E); // Accept physical/multicast/broadcast, no FIFO threshold
        hw.w8(REG_9346CR, 0x00); // Re-lock config registers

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
            "[rtl8168d] Event-driven Realtek RTL8168 GbE online on CPU {} (MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, link={})",
            target_cpu,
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
            // Strip 4-byte trailing Ethernet FCS when frame is complete (FS | LS), error-free
            // (`RES == 0`), and within MTU bounds.
            if (desc.opts1 & (DESC_FS | DESC_LS | DESC_RES)) == (DESC_FS | DESC_LS)
                && raw_len > 18
                && raw_len <= BUF_STRIDE
            {
                let frame_len = raw_len - 4;
                let buf_ptr = (self.rx_buf_va + (idx * BUF_STRIDE) as u64) as *const u8;
                // SAFETY: `idx < RING_LEN` and `frame_len < BUF_STRIDE` inside our RX DMA pool.
                let slice = unsafe { core::slice::from_raw_parts(buf_ptr, frame_len) };
                if ring.push_rx(slice) {
                    pushed_any = true;
                }
            }
            // Return descriptor back to NIC ownership.
            let eor = if idx + 1 == RING_LEN { DESC_EOR } else { 0 };
            let rpa = self.rx_buf_pa + (idx * BUF_STRIDE) as u64;
            fence(Ordering::Release);
            // SAFETY: Re-arming our exclusively owned RX descriptor `idx < RING_LEN`.
            unsafe {
                write_volatile(
                    desc_ptr,
                    RtlDesc {
                        opts1: DESC_OWN | eor | (BUF_STRIDE as u32),
                        opts2: 0,
                        addr_lo: rpa as u32,
                        addr_hi: (rpa >> 32) as u32,
                    },
                );
            }
            self.rx_cur = (idx + 1) % RING_LEN;
        }
        pushed_any
    }

    fn pump_tx(&mut self, ring: &NicShmRing) {
        let mut kicked = false;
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
            if len == 0 || len > 1518 {
                continue;
            }
            let wire_len = len.max(60); // Minimum 60 bytes before hardware 4-byte FCS
            if wire_len > len {
                dma_dst[len..wire_len].fill(0);
            }
            let eor = if idx + 1 == RING_LEN { DESC_EOR } else { 0 };
            let tpa = self.tx_buf_pa + (idx * BUF_STRIDE) as u64;
            fence(Ordering::Release);
            // SAFETY: Publishing TX descriptor `idx < RING_LEN` to NIC hardware.
            unsafe {
                write_volatile(
                    desc_ptr,
                    RtlDesc {
                        opts1: DESC_OWN | eor | DESC_FS | DESC_LS | (wire_len as u32),
                        opts2: 0,
                        addr_lo: tpa as u32,
                        addr_hi: (tpa >> 32) as u32,
                    },
                );
            }
            self.tx_cur = (idx + 1) % RING_LEN;
            kicked = true;
        }
        if kicked {
            fence(Ordering::SeqCst);
            self.w8(REG_TPPOLL, TPPOLL_NPQ);
        }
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
                hw.pump_tx(&ring);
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
            hw.pump_tx(&ring);
            if notify {
                let _ = sys::notify_signal(SLOT_NIC0_RX_NOTIF, 1);
            }
        }

        if wait_items[1].triggered_badge != 0 {
            hw.pump_tx(&ring);
        }
    }
}
