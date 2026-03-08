//! ARMv8.4-A Performance Monitors Extension (PMUv3) per-CPU hardware counter driver.

use crate::perf::HwPmuCounters;
use core::arch::asm;
use core::sync::atomic::{AtomicU8, Ordering};

const EV_L1D_CACHE_REFILL: u64 = 0x03;
const EV_INST_RETIRED: u64 = 0x08;
const EV_BR_MIS_PRED: u64 = 0x10;

static EVENT_COUNTER_COUNT: AtomicU8 = AtomicU8::new(0);

pub fn init_cpu() -> bool {
    let pmcr: u64;
    // SAFETY: Reading `PMCR_EL0` at EL1 queries implemented PMUv3 event counter count safely.
    unsafe {
        asm!("mrs {}, PMCR_EL0", out(reg) pmcr, options(nomem, nostack));
    }
    let num_ev = ((pmcr >> 11) & 0x1F) as u8;
    EVENT_COUNTER_COUNT.store(num_ev, Ordering::Release);

    // SAFETY: Configures per-CPU PMUv3 cycle & event counters at EL1 (bounded by `num_ev`) and
    // denies EL0 write access via `PMUSERENR_EL0 = 0`.
    unsafe {
        // Deny EL0 direct write access to PMU; reset & enable cycle + event counters.
        asm!("msr PMUSERENR_EL0, xzr", options(nostack));
        let new_pmcr = (pmcr & !0x3F) | 0x07; // E(0) | P(1) | C(2)
        asm!("msr PMCR_EL0, {}", in(reg) new_pmcr, options(nostack));

        let mut enable_mask: u64 = 1u64 << 31; // PMCCNTR_EL0 cycle counter
        if num_ev >= 1 {
            asm!("msr PMEVTYPER0_EL0, {}", in(reg) EV_INST_RETIRED, options(nostack));
            enable_mask |= 1 << 0;
        }
        if num_ev >= 2 {
            asm!("msr PMEVTYPER1_EL0, {}", in(reg) EV_L1D_CACHE_REFILL, options(nostack));
            enable_mask |= 1 << 1;
        }
        if num_ev >= 3 {
            asm!("msr PMEVTYPER2_EL0, {}", in(reg) EV_BR_MIS_PRED, options(nostack));
            enable_mask |= 1 << 2;
        }
        asm!(
            "msr PMCNTENSET_EL0, {}",
            "isb",
            in(reg) enable_mask,
            options(nostack),
        );
    }
    true
}

pub fn read_counters() -> HwPmuCounters {
    let num_ev = EVENT_COUNTER_COUNT.load(Ordering::Relaxed);
    let cycles: u64;
    let mut inst = 0u64;
    let mut cache_m = 0u64;
    let mut br_m = 0u64;

    // SAFETY: Reads per-CPU PMUv3 cycle and enabled event counter registers at EL1 (`< num_ev`).
    unsafe {
        asm!("mrs {}, PMCCNTR_EL0", out(reg) cycles, options(nomem, nostack));
        if num_ev >= 1 {
            asm!("mrs {}, PMEVCNTR0_EL0", out(reg) inst, options(nomem, nostack));
        }
        if num_ev >= 2 {
            asm!("mrs {}, PMEVCNTR1_EL0", out(reg) cache_m, options(nomem, nostack));
        }
        if num_ev >= 3 {
            asm!("mrs {}, PMEVCNTR2_EL0", out(reg) br_m, options(nomem, nostack));
        }
    }

    HwPmuCounters {
        hw_enabled: true,
        cycles,
        instructions: inst,
        cache_misses: cache_m,
        branch_misses: br_m,
    }
}
