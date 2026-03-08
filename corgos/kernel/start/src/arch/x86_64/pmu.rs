//! x86-64-v3 Hardware Performance Monitoring Unit (architectural PMU with `rdtsc` fallback).

use crate::arch::x86_64::apic::rdtsc;
use crate::arch::x86_64::cpu::{rdmsr, wrmsr};
use crate::perf::HwPmuCounters;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

const MSR_IA32_FIXED_CTR0: u32 = 0x309; // Instructions retired
const MSR_IA32_FIXED_CTR1: u32 = 0x30A; // Unhalted core cycles
const MSR_IA32_FIXED_CTR_CTRL: u32 = 0x38D;
const MSR_IA32_PERF_GLOBAL_CTRL: u32 = 0x38F;

static HW_PMU_AVAILABLE: AtomicBool = AtomicBool::new(false);

fn cpuid_pmu() -> (u8, u8, u8) {
    let eax: u32;
    let edx: u32;
    // SAFETY: `cpuid` leaf `0x0A` is side-effect free; `rbx` is preserved around the instruction.
    unsafe {
        asm!(
            "push rbx",
            "mov eax, 0x0A",
            "xor ecx, ecx",
            "cpuid",
            "pop rbx",
            out("eax") eax,
            out("edx") edx,
            out("ecx") _,
        );
    }
    let version = (eax & 0xFF) as u8;
    let gp_ctrs = ((eax >> 8) & 0xFF) as u8;
    let fixed_ctrs = (edx & 0x1F) as u8;
    (version, gp_ctrs, fixed_ctrs)
}

pub fn init_cpu() -> bool {
    let (ver, _gp, fixed) = cpuid_pmu();
    if ver >= 2 && fixed >= 2 {
        // Enable Fixed Counter 0 (instructions retired) and Fixed Counter 1 (core cycles) for kernel and user modes.
        wrmsr(MSR_IA32_FIXED_CTR_CTRL, 0x33);
        let global = rdmsr(MSR_IA32_PERF_GLOBAL_CTRL) | (0b11u64 << 32);
        wrmsr(MSR_IA32_PERF_GLOBAL_CTRL, global);
        HW_PMU_AVAILABLE.store(true, Ordering::Release);
        true
    } else {
        false
    }
}

pub fn read_counters() -> HwPmuCounters {
    if HW_PMU_AVAILABLE.load(Ordering::Acquire) {
        HwPmuCounters {
            hw_enabled: true,
            cycles: rdmsr(MSR_IA32_FIXED_CTR1),
            instructions: rdmsr(MSR_IA32_FIXED_CTR0),
            cache_misses: 0,
            branch_misses: 0,
        }
    } else {
        // Fallback when emulator does not expose architectural PMU leaf 0x0A.
        HwPmuCounters {
            hw_enabled: false,
            cycles: rdtsc(),
            instructions: 0,
            cache_misses: 0,
            branch_misses: 0,
        }
    }
}
