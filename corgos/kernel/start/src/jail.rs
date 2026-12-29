//! Kernel jail CPU bandwidth and memory accounting (`#![forbid(unsafe_code)]`).
//!
//! Slot 0 represents the unconfined host; slots `1..MAX_JAILS` store per-jail
//! `CpuBandwidthWindow` and `ResourceBudget` state behind leaf `CheckedIrqMutex` locks
//! (acquired only outside `PER_CPU_SCHED`, `THREADS`, and `ASPACES`).
//!
//! Limitations: fixed `MAX_JAILS` slots; CPU usage is charged on context switches and
//! timer interrupts (at 10 ms granularity while a CPU-limited thread runs).

#![forbid(unsafe_code)]

use crate::sync::CheckedIrqMutex;
use core::sync::atomic::{AtomicBool, Ordering};
use corgos_abi::jail::{
    CpuBandwidthWindow, CpuDecision, JailKernelConfig, JailKernelUsage, ResourceBudget, MAX_JAILS,
};
use corgos_abi::syscall::SysError;

struct KernelJailState {
    cfg: JailKernelConfig,
    cpu: CpuBandwidthWindow,
    mem: ResourceBudget,
    peak_mem: u64,
}

impl KernelJailState {
    const fn new() -> Self {
        Self {
            cfg: JailKernelConfig {
                max_mem_bytes: 0,
                max_cpu_ns: 0,
                cpu_quota_ns: 0,
                cpu_period_ns: 0,
            },
            cpu: CpuBandwidthWindow {
                total_cpu_ns: 0,
                period_start_ns: 0,
                period_used_ns: 0,
                throttled_count: 0,
            },
            mem: ResourceBudget::new(0),
            peak_mem: 0,
        }
    }
}

static JAILS: [CheckedIrqMutex<KernelJailState>; MAX_JAILS] =
    [const { CheckedIrqMutex::new("KERNEL_JAIL", KernelJailState::new()) }; MAX_JAILS];

/// Lock-free fast-path flag checked inside `on_local_timer_irq` and `schedule_locked` to keep
/// a 10 ms preemptive hardware timer armed whenever a CPU-limited jailed thread is running.
static CPU_LIMITED: [AtomicBool; MAX_JAILS] = [const { AtomicBool::new(false) }; MAX_JAILS];

#[inline]
fn valid_slot(jail_id: u32) -> Option<usize> {
    let idx = jail_id as usize;
    if idx > 0 && idx < MAX_JAILS {
        Some(idx)
    } else {
        None
    }
}

pub fn set_config(jail_id: u32, cfg: JailKernelConfig) -> Result<(), SysError> {
    let idx = valid_slot(jail_id).ok_or(SysError::InvalidArg)?;
    let mut g = JAILS[idx].lock();
    g.cfg = cfg;
    // Reset window counters when reconfiguring limits.
    g.cpu.period_start_ns = 0;
    g.cpu.period_used_ns = 0;
    CPU_LIMITED[idx].store(cfg.max_cpu_ns > 0 || cfg.cpu_quota_ns > 0, Ordering::Release);
    Ok(())
}

pub fn get_usage(jail_id: u32) -> Result<JailKernelUsage, SysError> {
    let idx = valid_slot(jail_id).ok_or(SysError::InvalidArg)?;
    let g = JAILS[idx].lock();
    Ok(JailKernelUsage {
        mem_bytes: g.mem.used,
        cpu_ns: g.cpu.total_cpu_ns,
        cpu_throttled_count: g.cpu.throttled_count,
        mem_denied_count: g.mem.denied,
    })
}

#[inline]
pub fn has_cpu_limit(jail_id: u32) -> bool {
    let idx = jail_id as usize;
    idx > 0 && idx < MAX_JAILS && CPU_LIMITED[idx].load(Ordering::Relaxed)
}

pub fn try_charge_mem(jail_id: u32, bytes: u64) -> bool {
    let Some(idx) = valid_slot(jail_id) else {
        return true;
    };
    let mut g = JAILS[idx].lock();
    let lim = g.cfg.max_mem_bytes;
    let charged = g.mem.try_charge(bytes, lim);
    if charged {
        g.peak_mem = g.peak_mem.max(g.mem.used);
    }
    charged
}

pub fn peak_mem(jail_id: u32) -> Result<u64, SysError> {
    let idx = valid_slot(jail_id).ok_or(SysError::InvalidArg)?;
    Ok(JAILS[idx].lock().peak_mem)
}

pub fn release_mem(jail_id: u32, bytes: u64) {
    if let Some(idx) = valid_slot(jail_id) {
        JAILS[idx].lock().mem.release(bytes);
    }
}

pub fn account_cpu(jail_id: u32, delta_ns: u64, now_ns: u64) -> CpuDecision {
    let Some(idx) = valid_slot(jail_id) else {
        return CpuDecision::Allow;
    };
    let mut g = JAILS[idx].lock();
    let cfg = g.cfg;
    g.cpu.account(
        delta_ns,
        now_ns,
        cfg.max_cpu_ns,
        cfg.cpu_quota_ns,
        cfg.cpu_period_ns,
    )
}
