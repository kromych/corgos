//! Periodic per-CPU hardware PMU telemetry and lock-free sampling stack-backtrace profiler ABI
//! (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use crate::vm::{KERNEL_UPPER_MIN, USER_SPACE_MAX};

pub const PERF_HISTORY_LEN: usize = 32;
pub const PERF_DEFAULT_PERIOD_MS: u64 = 250;

/// Maximum stack frames captured per sampling interrupt (`frames[0] = PC`, `frames[1..] = callers`).
pub const PERF_MAX_STACK_DEPTH: usize = 16;

/// Power-of-2 per-CPU lock-free stack-sample ring capacity (64 samples/CPU = 256 across 4 CPUs).
pub const PERF_RING_CAP: usize = 64;

/// Default sampling rate when active (100 Hz = 10 ms period on busy CPUs; idle CPUs stay asleep).
pub const PERF_DEFAULT_PROFILE_HZ: u32 = 100;

/// Maximum single frame-pointer step (64 KiB) to forbid wild jumps / cycles / guard-page skips.
pub const PERF_MAX_FP_STRIDE: u64 = 64 * 1024;

/// Sample execution privilege/state flags.
pub const PERF_FLAG_USER: u32 = 1 << 0;
pub const PERF_FLAG_KERNEL: u32 = 1 << 1;
pub const PERF_FLAG_IDLE: u32 = 1 << 2;

/// `SYS_PERF_PROFILE` sub-operations.
pub const PERF_PROF_START: u64 = 0;
pub const PERF_PROF_STOP: u64 = 1;
pub const PERF_PROF_READ: u64 = 2;
pub const PERF_PROF_STATUS: u64 = 3;
pub const PERF_PROF_RESET: u64 = 4;
pub const PERF_PROF_SET_NAME: u64 = 5;

/// Single periodic performance sample collected independently by each CPU
/// on its local timer interrupt (zero cross-CPU locks on write path).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct PerfSample {
    pub cpu_id: u32,
    pub pmu_hw_enabled: u32,
    pub sample_seq: u64,
    pub timestamp_ns: u64,
    pub cycles: u64,
    pub instructions: u64,
    pub cache_misses: u64,
    pub branch_misses: u64,
    pub syscalls: u64,
    pub ipc_calls: u64,
    pub irqs: u64,
    pub ipis_sent: u64,
    pub ipis_recv: u64,
    pub ctx_switches: u64,
    pub page_faults: u64,
    pub busy_ns: u64,
    pub idle_ns: u64,
    pub local_free_pages: u64,
}

/// Reader response returned by `SYS_PERF_READ`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct PerfReadout {
    pub cpu_count: u32,
    pub sample_period_ms: u32,
    pub latest: PerfSample,
    pub prev: PerfSample,
}

/// Single interrupt-captured stack backtrace sample (`#[repr(C)]`, 176 bytes POD).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PerfStackSample {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub cpu_id: u32,
    pub tid: u32,
    pub aspace_id: u64,
    pub flags: u32,
    pub depth: u32,
    /// Process/executable basename (NUL-padded ASCII) captured lock-free at sample time.
    pub comm: [u8; 16],
    /// Stack backtrace PCs: `frames[0]` is interrupted instruction, `frames[1..depth]` are callers.
    pub frames: [u64; PERF_MAX_STACK_DEPTH],
}

/// Global sampling profiler status header returned by `SYS_PERF_PROFILE(PERF_PROF_STATUS)`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PerfProfileHeader {
    pub active: u32,
    pub sample_hz: u32,
    pub cpu_count: u32,
    pub ring_cap: u32,
    pub total_samples: u64,
    pub dropped_samples: u64,
}

/// Validate a candidate next frame pointer `next_fp` during stack unwinding.
///
/// Verified in `corgos_formal`:
/// - Guarantees strict upward monotonicity (`next_fp > prev_fp`, eliminating cycles).
/// - Enforces 8-byte alignment and bounded stride (`<= PERF_MAX_FP_STRIDE`).
/// - Confines user unwinding to the lower half (`<= USER_SPACE_MAX - 16`) and kernel unwinding
///   to the upper half (`>= KERNEL_UPPER_MIN`), preventing cross-privilege dereferences.
#[inline]
pub const fn validate_next_fp(prev_fp: u64, next_fp: u64, is_user: bool) -> bool {
    if next_fp == 0 || (next_fp & 7) != 0 || next_fp <= prev_fp {
        return false;
    }
    if next_fp - prev_fp > PERF_MAX_FP_STRIDE {
        return false;
    }
    if is_user {
        next_fp <= USER_SPACE_MAX - 16
    } else {
        next_fp >= KERNEL_UPPER_MIN && next_fp <= u64::MAX - 16
    }
}

/// Validate the initial frame pointer before reading its `[fp, fp + 8]` frame record.
#[inline]
pub const fn validate_initial_fp(fp: u64, is_user: bool) -> bool {
    if fp == 0 || (fp & 7) != 0 {
        return false;
    }
    if is_user {
        fp >= 0x1000 && fp <= USER_SPACE_MAX - 16
    } else {
        fp >= KERNEL_UPPER_MIN && fp <= u64::MAX - 16
    }
}

/// Power-of-2 ring slot index for per-CPU sequence number `seq` (always `< PERF_RING_CAP`).
#[inline]
pub const fn ring_slot_index(seq: u64) -> usize {
    (seq as usize) & (PERF_RING_CAP - 1)
}

/// Pack up to 16 ASCII bytes of a process/executable basename into two lock-free atomic words.
#[inline]
pub fn comm_to_u64s(path_or_name: &str) -> (u64, u64) {
    let base = path_or_name
        .rsplit('/')
        .find(|s| !s.is_empty())
        .unwrap_or(path_or_name);
    let mut buf = [0u8; 16];
    let b = base.as_bytes();
    let n = b.len().min(16);
    buf[..n].copy_from_slice(&b[..n]);
    let lo = u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    let hi = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    (lo, hi)
}

/// Unpack two atomic words back into a 16-byte NUL-padded process name.
#[inline]
pub const fn comm_from_u64s(lo: u64, hi: u64) -> [u8; 16] {
    let a = lo.to_le_bytes();
    let b = hi.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b[0], b[1], b[2], b[3], b[4], b[5], b[6],
        b[7],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_next_fp_bounds_and_privilege_confinement() {
        let u0 = 0x0000_7fff_f000_1000u64;
        assert!(validate_initial_fp(u0, true));
        assert!(validate_next_fp(u0, u0 + 64, true));
        assert!(!validate_next_fp(u0, u0, true)); // cycle rejected
        assert!(!validate_next_fp(u0, u0 - 16, true)); // downward rejected
        assert!(!validate_next_fp(u0, u0 + 3, true)); // unaligned rejected
        assert!(!validate_next_fp(u0, u0 + PERF_MAX_FP_STRIDE + 8, true)); // stride too large
        assert!(!validate_next_fp(u0, KERNEL_UPPER_MIN + 0x1000, true)); // kernel VA rejected for user

        let k0 = 0xffff_c000_0005_8000u64;
        assert!(validate_initial_fp(k0, false));
        assert!(validate_next_fp(k0, k0 + 48, false));
        assert!(!validate_next_fp(k0, u0, false)); // user VA rejected for kernel
        assert!(!validate_initial_fp(u0, false));
    }

    #[test]
    fn test_comm_pack_unpack_and_ring_index() {
        let (lo, hi) = comm_to_u64s("/linux/usr/bin/aarch64-linux-gnu-gcc");
        let raw = comm_from_u64s(lo, hi);
        assert_eq!(&raw[..16], b"aarch64-linux-gn");

        let (lo2, hi2) = comm_to_u64s("/bin/buildgit");
        let raw2 = comm_from_u64s(lo2, hi2);
        assert_eq!(&raw2[..8], b"buildgit");
        assert_eq!(raw2[8], 0);

        for seq in [0u64, 1, 63, 64, 65, u64::MAX] {
            assert!(ring_slot_index(seq) < PERF_RING_CAP);
        }
    }
}
