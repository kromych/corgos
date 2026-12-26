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
/// An on-demand snapshot found this CPU offline. No interrupt was sent.
pub const PERF_FLAG_OFFLINE: u32 = 1 << 3;

/// `SYS_PERF_PROFILE` sub-operations.
pub const PERF_PROF_START: u64 = 0;
pub const PERF_PROF_STOP: u64 = 1;
pub const PERF_PROF_READ: u64 = 2;
pub const PERF_PROF_STATUS: u64 = 3;
pub const PERF_PROF_RESET: u64 = 4;
pub const PERF_PROF_SET_NAME: u64 = 5;
/// Request a single stack per CPU, independently of the profiling rings.
pub const PERF_PROF_SNAPSHOT: u64 = 6;
pub const PERF_PROF_SNAPSHOT_READ: u64 = 7;
pub const PERF_PROF_SET_LAYOUT: u64 = 8;
pub const PERF_PROF_READ_RVA: u64 = 9;
/// Read the same generation as SNAPSHOT_READ, including the sampled ELF layout.
pub const PERF_PROF_SNAPSHOT_READ_WITH_IMAGES: u64 = 10;
/// Immutable identity for all kernel frames in this boot's snapshots and rings.
pub const PERF_PROF_KERNEL_ID: u64 = 11;
/// Coalesce rapid requests to bound cross-CPU interrupt traffic.
pub const PERF_SNAPSHOT_INTERVAL_NS: u64 = 100_000_000;

/// Tags in the noncanonical gap. Kernel frames are always tagged RVAs.
/// User frames are tagged only by PERF_PROF_READ_RVA.
pub const PERF_PC_KERNEL: u64 = 1 << 60;
pub const PERF_PC_INTERP: u64 = 1 << 61;
pub const PERF_PC_OTHER: u64 = 1 << 62;

/// The kernel text fits in the 32-bit PC-relative code model. Keep a
/// distinct non-address for a frame outside text, including a corrupt FP.
pub const fn kernel_frame(rva: Option<u64>) -> u64 {
    match rva {
        Some(v) if v <= u32::MAX as u64 => PERF_PC_KERNEL | v,
        _ => PERF_PC_KERNEL | (1 << 32),
    }
}

pub const fn kernel_rva(frame: u64) -> Option<u64> {
    let rva = frame ^ PERF_PC_KERNEL;
    if rva <= u32::MAX as u64 { Some(rva) } else { None }
}

/// CPU target (four ASCII bytes) and the linker's GNU build ID. No pointers
/// or implicit padding. Kept separate from the hot per-interrupt wire format.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelId {
    pub target: [u8; 4],
    pub build_id: [u8; 20],
}

impl KernelId {
    pub const BYTES: usize = 24;

    pub fn machine(&self) -> Option<u16> {
        if self.build_id == [0; 20] {
            return None;
        }
        match &self.target {
            b"x-v2" | b"x-v3" => Some(crate::elf64::EM_X86_64),
            b"av84" => Some(crate::elf64::EM_AARCH64),
            _ => None,
        }
    }
}

impl core::fmt::Display for KernelId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.machine().is_none() {
            return f.write_str("unknown");
        }
        write!(f, "{}-", core::str::from_utf8(&self.target).unwrap_or("unknown"))?;
        for byte in self.build_id {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Actual load bias and half-open virtual address range for an ELF object.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PerfImage {
    pub bias: u64,
    pub start: u64,
    pub end: u64,
}

impl PerfImage {
    pub fn rva(self, pc: u64) -> Option<u64> {
        if (self.start..self.end).contains(&pc) {
            pc.checked_sub(self.bias)
        } else {
            None
        }
    }

    fn valid(self) -> bool {
        self.bias <= self.start && self.start < self.end && self.end <= USER_SPACE_MAX
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PerfImages {
    pub image: PerfImage,
    pub interp: PerfImage,
}

impl PerfImages {
    pub fn main(bias: u64, start: u64, end: u64) -> Self {
        Self { image: PerfImage { bias, start, end }, interp: PerfImage::default() }
    }

    pub fn valid(self) -> bool {
        self.image.valid()
            && (self.interp == PerfImage::default()
                || (self.interp.valid()
                    && (self.image.end <= self.interp.start || self.interp.end <= self.image.start)))
    }

    /// Resolve user PCs before aggregation so two executions of a PIE at
    /// different addresses contribute to the same symbol and call chain.
    pub fn profile_pc(self, pc: u64) -> u64 {
        if let Some(rva) = self.image.rva(pc) {
            rva
        } else if let Some(rva) = self.interp.rva(pc) {
            PERF_PC_INTERP | rva
        } else {
            PERF_PC_OTHER | (pc & USER_SPACE_MAX)
        }
    }
}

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

/// Single interrupt-captured stack backtrace sample (`#[repr(C)]`, 184 bytes POD).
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

/// User PCs and the ELF layout captured together, before an address space
/// can be reused. Non-user samples and unavailable layouts have zero images.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PerfStackSnapshot {
    pub sample: PerfStackSample,
    pub images: PerfImages,
}

impl core::fmt::Display for PerfStackSample {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.write_trace(f, |_, _, _| Ok(()))
    }
}

impl PerfStackSample {
    /// Keep user PCs or kernel RVAs and annotations on the same bounded lines.
    pub fn write_trace<W: core::fmt::Write>(
        &self,
        f: &mut W,
        mut annotate: impl FnMut(&mut W, usize, u64) -> core::fmt::Result,
    ) -> core::fmt::Result {
        write!(f, "cpu={} ", self.cpu_id)?;
        if self.flags & PERF_FLAG_OFFLINE != 0 {
            return f.write_str("state=offline");
        }
        if self.flags & PERF_FLAG_IDLE != 0 {
            return f.write_str("state=idle");
        }
        let state = if self.flags & PERF_FLAG_USER != 0 { "user" } else { "kernel" };
        let depth = (self.depth as usize).min(self.frames.len());
        write!(
            f,
            "state={state} tid={} aspace={} sample_ns={} depth={depth} comm=",
            self.tid, self.aspace_id, self.timestamp_ns
        )?;
        for &b in self.comm.iter().take_while(|&&b| b != 0) {
            let c = if b.is_ascii_graphic() { b as char } else { '?' };
            write!(f, "{c}")?;
        }
        for (idx, pc) in self.frames[..depth].iter().enumerate() {
            write!(f, "\n  #{idx:02} ")?;
            if self.flags & PERF_FLAG_USER != 0 && *pc <= USER_SPACE_MAX {
                write!(f, "{pc:#018x}")?;
                annotate(f, idx, *pc)?;
            } else if let Some(rva) = kernel_rva(*pc).filter(|_| self.flags & PERF_FLAG_KERNEL != 0) {
                write!(f, "kernel_rva={rva:#x}")?;
                annotate(f, idx, rva)?;
            } else {
                f.write_str("out-of-image")?;
            }
        }
        Ok(())
    }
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
    fn kernel_frames_do_not_alias_user_pcs_or_expose_bad_frames() {
        let mut sample = PerfStackSample { flags: PERF_FLAG_KERNEL, depth: 4, ..Default::default() };
        sample.frames[..4].copy_from_slice(&[
            kernel_frame(Some(0)), kernel_frame(Some(0x1234)), kernel_frame(None), KERNEL_UPPER_MIN,
        ]);
        let text = format!("{sample}");
        assert!(text.contains("#00 kernel_rva=0x0\n  #01 kernel_rva=0x1234"));
        assert_eq!(text.matches("out-of-image").count(), 2);
        assert!(!text.contains("ffff"));
        assert_eq!(kernel_rva(kernel_frame(Some(u64::MAX))), None);
        assert_eq!(kernel_rva(PERF_PC_OTHER | 0x1234), None);
        assert_eq!(core::mem::size_of::<KernelId>(), KernelId::BYTES);
    }

    #[test]
    fn rva_aggregation_preserves_object_and_checks_image_bounds() {
        assert_eq!(core::mem::size_of::<PerfStackSample>(), 184);
        assert_eq!(core::mem::offset_of!(PerfStackSnapshot, sample), 0);
        assert_eq!(core::mem::offset_of!(PerfStackSnapshot, images), 184);
        assert_eq!(core::mem::size_of::<PerfStackSnapshot>(), 232);
        let mut images = PerfImages::main(0x400000, 0x401000, 0x403000);
        images.interp = PerfImage { bias: 0x800000, start: 0x801000, end: 0x805000 };
        assert!(images.valid());
        assert_eq!(images.profile_pc(0x401abc), 0x1abc);
        assert_eq!(images.profile_pc(0x801abc), PERF_PC_INTERP | 0x1abc);
        assert_eq!(images.profile_pc(0x403000), PERF_PC_OTHER | 0x403000);
        assert_eq!(images.profile_pc(0x400fff), PERF_PC_OTHER | 0x400fff);
        let relocated = PerfImages::main(0x10000000, 0x10001000, 0x10003000);
        assert_eq!(relocated.profile_pc(0x10001abc), images.profile_pc(0x401abc));
        images.interp = images.image;
        assert!(!images.valid());
        images.interp = PerfImage::default();
        images.image.bias = 0x402000;
        assert!(!images.valid());
        assert_eq!(images.image.rva(0x401fff), None);
    }

    #[test]
    fn snapshot_output_bounds_depth_and_sanitizes_task_names() {
        let mut sample = PerfStackSample {
            cpu_id: 3,
            flags: PERF_FLAG_USER,
            depth: u32::MAX,
            frames: [0x1234; PERF_MAX_STACK_DEPTH],
            ..PerfStackSample::default()
        };
        sample.comm[..8].copy_from_slice(b"x\n\x1b\xff \0yz");
        let output = format!("{sample}");
        assert!(output.starts_with("cpu=3 state=user "));
        assert!(output.contains("comm=x????\n  #00 0x0000000000001234"));
        assert_eq!(output.lines().count(), PERF_MAX_STACK_DEPTH + 1);
        sample.flags = PERF_FLAG_IDLE;
        assert_eq!(format!("{sample}"), "cpu=3 state=idle");
        sample.flags = PERF_FLAG_OFFLINE;
        assert_eq!(format!("{sample}"), "cpu=3 state=offline");
    }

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
