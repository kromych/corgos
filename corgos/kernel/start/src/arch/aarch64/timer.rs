//! ARMv8.4-A Generic Physical Timer (`CNTP_*_EL0`, default per-CPU PPI 30) using one-shot deadlines.

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use corgos_abi::acpi::AcpiPlatformInfo;

static CNT_FREQ: AtomicU64 = AtomicU64::new(62_500_000);
static BOOT_CNT: AtomicU64 = AtomicU64::new(0);
static TIMER_PPI: AtomicU32 = AtomicU32::new(30);

#[inline]
fn read_cntpct() -> u64 {
    let val: u64;
    // SAFETY: Reading the ARMv8 architectural physical counter `CNTPCT_EL0` at EL1 is side-effect free.
    unsafe {
        asm!("isb; mrs {}, CNTPCT_EL0", out(reg) val, options(nomem, nostack));
    }
    val
}

pub fn init_bsp(platform: &AcpiPlatformInfo) {
    let freq: u64;
    // SAFETY: Reading `CNTFRQ_EL0` at EL1 is side-effect free.
    unsafe {
        asm!("mrs {}, CNTFRQ_EL0", out(reg) freq, options(nomem, nostack));
    }
    CNT_FREQ.store(freq.max(1), Ordering::Release);
    BOOT_CNT.store(read_cntpct(), Ordering::Release);
    if platform.gtdt_el1_phys_gsiv >= 16 && platform.gtdt_el1_phys_gsiv < 32 {
        TIMER_PPI.store(platform.gtdt_el1_phys_gsiv, Ordering::Release);
    }
}

pub fn timer_ppi_intid() -> u32 {
    TIMER_PPI.load(Ordering::Acquire)
}

pub fn monotonic_ns() -> u64 {
    let boot = BOOT_CNT.load(Ordering::Relaxed);
    if boot == 0 {
        return 0;
    }
    let delta = read_cntpct().saturating_sub(boot);
    let freq = CNT_FREQ.load(Ordering::Relaxed).max(1);
    ((delta as u128 * 1_000_000_000u128) / freq as u128) as u64
}

pub fn program_deadline_ns(deadline_ns: u64) {
    let freq = CNT_FREQ.load(Ordering::Relaxed).max(1);
    let boot = BOOT_CNT.load(Ordering::Relaxed);
    let target_ticks = ((deadline_ns as u128 * freq as u128) / 1_000_000_000u128) as u64;
    let cval = boot.saturating_add(target_ticks);
    // SAFETY: Programs this CPU's private EL1 physical timer comparator (`CNTP_CVAL_EL0`/`CNTP_CTL_EL0`).
    unsafe {
        asm!(
            "msr CNTP_CVAL_EL0, {cval}",
            "msr CNTP_CTL_EL0, {ctl}",
            "isb",
            cval = in(reg) cval,
            ctl = in(reg) 1u64, // `ENABLE=1`, `IMASK=0`
            options(nostack),
        );
    }
}
