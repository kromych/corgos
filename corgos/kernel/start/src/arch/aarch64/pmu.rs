//! ARMv8.4-A Performance Monitors Extension (PMUv3) per-CPU hardware counter driver.

use crate::perf::HwPmuCounters;
use crate::percpu::{current_cpu_id, MAX_CPUS};
use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

const EV_L1D_CACHE_REFILL: u64 = 0x03;
const EV_INST_RETIRED: u64 = 0x08;
const EV_BR_MIS_PRED: u64 = 0x10;

static EVENT_COUNTER_COUNT: AtomicU8 = AtomicU8::new(0);

/// Per-CPU 64-bit accumulators for ARMv8.4-A's 32-bit `PMEVCNTR0..2_EL0` event counters,
/// preventing silent wraparound at `2^32` during multi-billion-instruction workloads.
struct PmuAccum {
    prev: [AtomicU32; 3],
    total: [AtomicU64; 3],
}

impl PmuAccum {
    const fn new() -> Self {
        Self {
            prev: [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)],
            total: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
        }
    }

    fn reset(&self) {
        for i in 0..3 {
            self.prev[i].store(0, Ordering::Relaxed);
            self.total[i].store(0, Ordering::Relaxed);
        }
    }

    fn update(&self, idx: usize, raw32: u32) -> u64 {
        let prev = self.prev[idx].swap(raw32, Ordering::Relaxed);
        let delta = raw32.wrapping_sub(prev) as u64;
        self.total[idx].fetch_add(delta, Ordering::Relaxed) + delta
    }
}

static PMU_ACCUM: [PmuAccum; MAX_CPUS] = [const { PmuAccum::new() }; MAX_CPUS];

pub fn init_cpu() -> bool {
    let cpu = (current_cpu_id() as usize).min(MAX_CPUS - 1);
    PMU_ACCUM[cpu].reset();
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
        // Deny EL0 direct write access to PMU; reset & enable cycle + event counters (`E | P | C | LC`).
        asm!("msr PMUSERENR_EL0, xzr", options(nostack));
        let new_pmcr = (pmcr & !0x3F) | 0x47; // E(0) | P(1) | C(2) | LC(6)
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
    let cpu = (current_cpu_id() as usize).min(MAX_CPUS - 1);
    let acc = &PMU_ACCUM[cpu];
    let num_ev = EVENT_COUNTER_COUNT.load(Ordering::Relaxed);
    let cycles: u64;
    let mut inst_raw = 0u64;
    let mut cache_raw = 0u64;
    let mut br_raw = 0u64;

    // SAFETY: Reads per-CPU PMUv3 cycle and enabled event counter registers at EL1 (`< num_ev`).
    unsafe {
        asm!("mrs {}, PMCCNTR_EL0", out(reg) cycles, options(nomem, nostack));
        if num_ev >= 1 {
            asm!("mrs {}, PMEVCNTR0_EL0", out(reg) inst_raw, options(nomem, nostack));
        }
        if num_ev >= 2 {
            asm!("mrs {}, PMEVCNTR1_EL0", out(reg) cache_raw, options(nomem, nostack));
        }
        if num_ev >= 3 {
            asm!("mrs {}, PMEVCNTR2_EL0", out(reg) br_raw, options(nomem, nostack));
        }
    }

    let instructions = if num_ev >= 1 { acc.update(0, inst_raw as u32) } else { 0 };
    let cache_misses = if num_ev >= 2 { acc.update(1, cache_raw as u32) } else { 0 };
    let branch_misses = if num_ev >= 3 { acc.update(2, br_raw as u32) } else { 0 };

    HwPmuCounters {
        hw_enabled: true,
        cycles,
        instructions,
        cache_misses,
        branch_misses,
    }
}
