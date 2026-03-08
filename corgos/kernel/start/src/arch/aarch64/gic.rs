//! ARM GICv3 Distributor (GICD), per-CPU Redistributor (GICR), and `ICC_*_EL1` driver.
//!
//! Configures up to 256 Group 1 Non-Secure SPIs with affinity routing and falls back to
//! QEMU `virt` physical bases when ACPI MADT does not report GICD/GICR addresses.

use crate::arch::aarch64::{cpu, timer};
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};
use corgos_abi::acpi::AcpiPlatformInfo;
use corgos_abi::vm::KERNEL_MMIO_BASE;

pub const SGI_RESCHED: u32 = 0;
pub const SGI_TLB: u32 = 1;

const GICD_CTLR: usize = 0x0000;
const GICD_TYPER: usize = 0x0004;
const GICD_IGROUPR: usize = 0x0080;
const GICD_ISENABLER: usize = 0x0100;
const GICD_ICENABLER: usize = 0x0180;
const GICD_IPRIORITYR: usize = 0x0400;
const GICD_IROUTER: usize = 0x6000;

const GICR_TYPER: usize = 0x0008;
const GICR_WAKER: usize = 0x0014;
const GICR_SGI_OFFSET: usize = 0x10000;
const GICR_IGROUPR0: usize = GICR_SGI_OFFSET + 0x0080;
const GICR_ISENABLER0: usize = GICR_SGI_OFFSET + 0x0100;
const GICR_IPRIORITYR: usize = GICR_SGI_OFFSET + 0x0400;

static GICD_VA: AtomicU64 = AtomicU64::new(0);
static GICR_BASE_VA: AtomicU64 = AtomicU64::new(0);
static GICR_LEN: AtomicU64 = AtomicU64::new(0);

#[inline]
fn mmio_read32(base: u64, off: usize) -> u32 {
    // SAFETY: `base` is `KERNEL_MMIO_BASE + gicd/gicr_phys` mapped as Device_nGnRnE by bootloader;
    // `off` is a valid 4-byte aligned GICv3 register offset.
    unsafe { core::ptr::read_volatile((base as usize + off) as *const u32) }
}

#[inline]
fn mmio_write32(base: u64, off: usize, val: u32) {
    // SAFETY: `base` is mapped GICv3 Device_nGnRnE MMIO; `off` is a valid 4-byte aligned register offset.
    unsafe { core::ptr::write_volatile((base as usize + off) as *mut u32, val) }
}

#[inline]
fn mmio_read64(base: u64, off: usize) -> u64 {
    // SAFETY: `base` is mapped GICv3 Device_nGnRnE MMIO; `off` is a valid 8-byte aligned register offset.
    unsafe { core::ptr::read_volatile((base as usize + off) as *const u64) }
}

#[inline]
fn mmio_write64(base: u64, off: usize, val: u64) {
    // SAFETY: `base` is mapped GICv3 Device_nGnRnE MMIO; `off` is a valid 8-byte aligned register offset.
    unsafe { core::ptr::write_volatile((base as usize + off) as *mut u64, val) }
}

fn wait_gicd_rwp(gicd: u64) {
    for _ in 0..1_000_000 {
        if (mmio_read32(gicd, GICD_CTLR) & (1 << 31)) == 0 {
            return;
        }
        core::hint::spin_loop();
    }
    panic!("GICD_CTLR.RWP hardware stall timeout!");
}

pub fn init_bsp(platform: &AcpiPlatformInfo) {
    let gicd_phys = if platform.gicd_base != 0 {
        platform.gicd_base
    } else {
        0x0800_0000
    };
    let gicr_phys = if platform.gicr_base != 0 {
        platform.gicr_base
    } else {
        0x080A_0000
    };
    let gicr_len = if platform.gicr_len != 0 {
        platform.gicr_len
    } else {
        0x00F6_0000
    };

    let gicd = KERNEL_MMIO_BASE + gicd_phys;
    GICD_VA.store(gicd, Ordering::Release);
    GICR_BASE_VA.store(KERNEL_MMIO_BASE + gicr_phys, Ordering::Release);
    GICR_LEN.store(gicr_len, Ordering::Release);

    // Disable distributor, configure ARE_NS, place all SPIs in Group 1 NS, mask all SPIs.
    mmio_write32(gicd, GICD_CTLR, 0);
    wait_gicd_rwp(gicd);

    let it_lines = ((mmio_read32(gicd, GICD_TYPER) & 0x1F) + 1) * 32;
    let max_irq = it_lines.min(256) as usize;
    for i in (32..max_irq).step_by(32) {
        let idx = (i / 32) * 4;
        mmio_write32(gicd, GICD_IGROUPR + idx, 0xFFFF_FFFF);
        mmio_write32(gicd, GICD_ICENABLER + idx, 0xFFFF_FFFF);
    }
    for i in (32..max_irq).step_by(4) {
        mmio_write32(gicd, GICD_IPRIORITYR + i, 0xA0A0_A0A0);
    }

    // Enable Group 1 Non-Secure + Affinity Routing (ARE_NS = bit 4, EnableGrp1NS = bit 1).
    mmio_write32(gicd, GICD_CTLR, (1 << 4) | (1 << 1));
    wait_gicd_rwp(gicd);

    init_cpu_interface();
}

fn find_my_redistributor() -> Option<u64> {
    let mpidr = cpu::read_mpidr_affinity();
    let target_aff = ((mpidr >> 8) & 0xFF00_0000) | (mpidr & 0x00FF_FFFF);
    let base = GICR_BASE_VA.load(Ordering::Acquire);
    let len = GICR_LEN.load(Ordering::Acquire);
    let mut off = 0u64;
    while off + 0x20000 <= len {
        let frame = base + off;
        let typer = mmio_read64(frame, GICR_TYPER);
        let aff = typer >> 32;
        if aff == target_aff {
            return Some(frame);
        }
        if (typer & (1 << 4)) != 0 {
            break; // Last redistributor
        }
        let stride = if (typer & (1 << 1)) != 0 { 0x40000 } else { 0x20000 };
        off += stride;
    }
    None
}

pub fn init_cpu_interface() {
    if let Some(gicr) = find_my_redistributor() {
        // Wake redistributor: clear ProcessorSleep (bit 1), wait for ChildrenAsleep (bit 2) == 0.
        let waker = mmio_read32(gicr, GICR_WAKER) & !(1 << 1);
        mmio_write32(gicr, GICR_WAKER, waker);
        let mut woke = false;
        for _ in 0..1_000_000 {
            if (mmio_read32(gicr, GICR_WAKER) & (1 << 2)) == 0 {
                woke = true;
                break;
            }
            core::hint::spin_loop();
        }
        assert!(woke, "GICR_WAKER.ChildrenAsleep hardware stall timeout!");

        // All SGIs (0..15) and PPIs (16..31) in Group 1 NS.
        mmio_write32(gicr, GICR_IGROUPR0, 0xFFFF_FFFF);
        for i in (0..32).step_by(4) {
            mmio_write32(gicr, GICR_IPRIORITYR + i, 0x8080_8080);
        }
        // Enable SGIs (0, 1) and local timer PPI.
        let timer_ppi = timer::timer_ppi_intid();
        let enable_mask = (1u32 << SGI_RESCHED) | (1u32 << SGI_TLB) | (1u32 << timer_ppi);
        mmio_write32(gicr, GICR_ISENABLER0, enable_mask);
    }

    // Configure GICv3 system register CPU interface (ICC_*_EL1).
    // SAFETY: Executes at EL1 on a GICv3 CPU; configuring `ICC_SRE/PMR/BPR1/CTLR/IGRPEN1_EL1`
    // enables per-CPU interrupt delivery without touching memory.
    unsafe {
        let mut sre: u64;
        asm!("mrs {}, S3_0_C12_C12_5", out(reg) sre, options(nomem, nostack)); // ICC_SRE_EL1
        sre |= 1;
        asm!("msr S3_0_C12_C12_5, {}; isb", in(reg) sre, options(nostack));
        asm!("msr S3_0_C4_C6_0, {}", in(reg) 0xFFu64, options(nostack)); // ICC_PMR_EL1
        asm!("msr S3_0_C12_C12_3, {}", in(reg) 0u64, options(nostack)); // ICC_BPR1_EL1
        asm!("msr S3_0_C12_C12_4, {}", in(reg) 0u64, options(nostack)); // ICC_CTLR_EL1
        asm!("msr S3_0_C12_C12_7, {}; isb", in(reg) 1u64, options(nostack)); // ICC_IGRPEN1_EL1
    }
}

#[inline]
pub fn ack_irq() -> u32 {
    let val: u64;
    // SAFETY: Reading `ICC_IAR1_EL1` at EL1 acknowledges the highest-priority pending Group 1 IRQ.
    unsafe {
        asm!("mrs {}, S3_0_C12_C12_0", out(reg) val, options(nomem, nostack)); // ICC_IAR1_EL1
    }
    (val & 0x00FF_FFFF) as u32
}

#[inline]
pub fn eoi_irq(intid: u32) {
    // SAFETY: Writing `ICC_EOIR1_EL1` at EL1 signals completion of `intid` returned by `ack_irq`.
    unsafe {
        asm!("msr S3_0_C12_C12_1, {}; isb", in(reg) (intid as u64), options(nostack));
        // ICC_EOIR1_EL1
    }
}

pub fn send_sgi(target_mpidr: u64, sgi_id: u32) {
    let aff0 = target_mpidr & 0xFF;
    let aff1 = (target_mpidr >> 8) & 0xFF;
    let aff2 = (target_mpidr >> 16) & 0xFF;
    let aff3 = (target_mpidr >> 32) & 0xFF;
    let target_list = 1u64 << (aff0 & 0xF);
    let val = (aff3 << 48)
        | (aff2 << 32)
        | ((sgi_id as u64 & 0xF) << 24)
        | (aff1 << 16)
        | target_list;
    // SAFETY: Writing `ICC_SGI1R_EL1` at EL1 after `dsb ishst` sends an inter-processor SGI.
    unsafe {
        asm!(
            "dsb ishst",
            "msr S3_0_C12_C11_5, {}",
            "isb",
            in(reg) val,
            options(nostack),
        ); // ICC_SGI1R_EL1
    }
}

pub fn configure_spi(irq: u32, target_mpidr: u64) {
    if irq < 32 {
        return;
    }
    let gicd = GICD_VA.load(Ordering::Acquire);
    if gicd == 0 {
        return;
    }
    let route = target_mpidr & 0x0000_00FF_00FF_FFFF;
    mmio_write64(gicd, GICD_IROUTER + (irq as usize) * 8, route);
}

pub fn mask_irq(irq: u32) {
    if irq < 32 {
        return;
    }
    let gicd = GICD_VA.load(Ordering::Acquire);
    if gicd == 0 {
        return;
    }
    let reg = GICD_ICENABLER + ((irq as usize) / 32) * 4;
    mmio_write32(gicd, reg, 1u32 << (irq % 32));
}

pub fn unmask_irq(irq: u32) {
    if irq < 32 {
        return;
    }
    let gicd = GICD_VA.load(Ordering::Acquire);
    if gicd == 0 {
        return;
    }
    let reg = GICD_ISENABLER + ((irq as usize) / 32) * 4;
    mmio_write32(gicd, reg, 1u32 << (irq % 32));
}
