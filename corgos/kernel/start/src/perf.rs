//! Per-CPU hardware PMU telemetry and timer-driven frame-pointer stack profiler.
//!
//! Each CPU periodically samples hardware counters on its local timer interrupt into a
//! seqlock-protected buffer. When profiling is enabled via `SYS_PERF_PROFILE`, busy CPUs
//! also walk the interrupted frame-pointer chain using non-faulting page-table reads and
//! write stack samples into a per-CPU ring without waiting for readers.
//!
//! Limitations: stack unwinding relies on frame pointers (`rbp`/`x29`), skips idle CPUs,
//! and overwrites oldest ring entries when consumers fall behind `PERF_RING_CAP`.

use crate::arch::TrapFrame;
use crate::mm::{phys, virt};
use crate::percpu::{cpu_by_id, current_cpu, total_cpus, MAX_CPUS};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use corgos_abi::perf::{
    comm_from_u64s, kernel_frame, ring_slot_index, validate_initial_fp, validate_next_fp, KernelId,
    PerfImages, PerfProfileHeader,
    PerfReadout, PerfSample, PerfStackSample, PerfStackSnapshot, PERF_DEFAULT_PERIOD_MS, PERF_DEFAULT_PROFILE_HZ,
    PERF_FLAG_IDLE, PERF_FLAG_KERNEL, PERF_FLAG_OFFLINE, PERF_FLAG_USER, PERF_HISTORY_LEN,
    PERF_MAX_STACK_DEPTH, PERF_RING_CAP, PERF_SNAPSHOT_INTERVAL_NS,
};

// SAFETY: kernel.lds reserves this read-only section for the four-byte
// target consumed by the symbol packager, including when reusing an ELF.
// Keep a unique public symbol and KEEP in the linker script. #[used] would
// set SHF_GNU_RETAIN and change LLDB's interpretation of this bare-metal ELF.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".corgos.target")]
pub static CORGOS_KERNEL_TARGET: [u8; 4] = if cfg!(target_arch = "aarch64") {
    *b"av84"
} else if cfg!(feature = "x86_64_v2") {
    *b"x-v2"
} else {
    *b"x-v3"
};

pub fn kernel_id() -> KernelId {
    // SAFETY: the linker defines this symbol at the start of the GNU note
    // and asserts the exact size of the section at link time.
    unsafe extern "C" {
        static __kernel_build_id: [u8; 36];
    }
    // SAFETY: kernel.lds retains one read-only, 36-byte GNU build ID note.
    // Its ELF note header and padded owner name precede the 20-byte descriptor.
    let note = unsafe { &__kernel_build_id };
    let mut build_id = [0; 20];
    build_id.copy_from_slice(&note[16..]);
    KernelId { target: CORGOS_KERNEL_TARGET, build_id }
}

pub const PERF_PERIOD_NS: u64 = PERF_DEFAULT_PERIOD_MS * 1_000_000;
/// Reduced periodic perf sampling cadence (1 Hz) while a CPU is idle so deep hardware
/// C-states remain uninterrupted while still kicking CPU 0's hardware watchdog well within 30s.
pub const IDLE_PERF_PERIOD_NS: u64 = 1_000_000_000;

static PROFILE_ACTIVE: AtomicBool = AtomicBool::new(false);
static PROFILE_HZ: AtomicU32 = AtomicU32::new(PERF_DEFAULT_PROFILE_HZ);
static PROFILE_TOTAL_SAMPLES: AtomicU64 = AtomicU64::new(0);

static PROFILE_DROPPED: AtomicU64 = AtomicU64::new(0);

// Entries are set by the loader before launching a thread, copied on fork
// and cleared on ASID reuse. Sampling never waits for a writer.
static IMAGES: [spin::RwLock<Option<PerfImages>>; crate::sched::MAX_ASPACES] =
    [const { spin::RwLock::new(None) }; crate::sched::MAX_ASPACES];

pub fn set_images(id: u64, images: PerfImages) {
    if let Some(entry) = IMAGES.get(id as usize) {
        *entry.write() = images.valid().then_some(images);
    }
}

pub fn clone_images(src: u64, dst: u64) {
    let images = *IMAGES[src as usize].read();
    *IMAGES[dst as usize].write() = images;
}

// Timer and IPI handlers must never wait on the loader. Copy the layout now
// because the address space ID may be reused before the sample is read.
fn stack_snapshot(mut sample: PerfStackSample, seq: u64) -> PerfStackSnapshot {
    sample.seq = seq;
    let mut images = PerfImages::default();
    if sample.flags & PERF_FLAG_USER != 0 {
        if let Some(entry) = IMAGES.get(sample.aspace_id as usize).and_then(|s| s.try_read()) {
            images = entry.unwrap_or_default();
        }
    }
    PerfStackSnapshot { sample, images }
}

struct PerCpuProfileRing {
    write_seq: AtomicU64,
    reset_at: AtomicU64,
    slots: [spin::RwLock<Option<PerfStackSnapshot>>; PERF_RING_CAP],
}

impl PerCpuProfileRing {
    const fn new() -> Self {
        Self {
            write_seq: AtomicU64::new(0),
            reset_at: AtomicU64::new(0),
            slots: [const { spin::RwLock::new(None) }; PERF_RING_CAP],
        }
    }

    fn push(&self, sample: PerfStackSample) {
        // Only the owning CPU writes. Publish the sequence after the payload
        // is visible. Never spin on a reader in interrupt context.
        let seq = self.write_seq.load(Ordering::Relaxed).wrapping_add(1);
        let snapshot = stack_snapshot(sample, seq);
        let Some(mut slot) = self.slots[ring_slot_index(seq)].try_write() else {
            PROFILE_DROPPED.fetch_add(1, Ordering::Relaxed);
            return;
        };
        *slot = Some(snapshot);
        drop(slot);
        self.write_seq.store(seq, Ordering::Release);
        PROFILE_TOTAL_SAMPLES.fetch_add(1, Ordering::Relaxed);
    }

    fn reset(&self) {
        // Leave the single-writer sequence monotonic across resets.
        self.reset_at.fetch_max(self.write_seq.load(Ordering::Acquire), Ordering::Release);
    }

    /// Return (written_count, next_min_seq, dropped_count) without blocking the producer.
    fn read_since(&self, min_seq: u64, out: &mut [PerfStackSample], rva: bool) -> (usize, u64, u64) {
        let floor = self.reset_at.load(Ordering::Acquire).saturating_add(1);
        let latest = self.write_seq.load(Ordering::Acquire);
        let requested = min_seq.max(floor);
        if requested > latest {
            return (0, latest.saturating_add(1), 0);
        }
        let mut cursor = latest.saturating_sub(PERF_RING_CAP as u64 - 1).max(requested);
        let mut dropped = cursor - requested;
        let mut written = 0usize;
        while cursor <= latest && written < out.len() {
            let Some(slot) = self.slots[ring_slot_index(cursor)].try_read() else {
                break;
            };
            let entry = *slot;
            drop(slot);
            if let Some(PerfStackSnapshot { mut sample, images }) = entry.filter(|s| s.sample.seq == cursor) {
                if rva && sample.flags & PERF_FLAG_USER != 0 {
                    for pc in sample.frames.iter_mut().take(sample.depth as usize) {
                        *pc = images.profile_pc(*pc);
                    }
                }
                out[written] = sample;
                written += 1;
            } else {
                dropped += 1;
            }
            cursor += 1;
        }
        (written, cursor, dropped)
    }
}

static PROFILE_RINGS: [PerCpuProfileRing; MAX_CPUS] = [const { PerCpuProfileRing::new() }; MAX_CPUS];

/// The one-shot path never starts, resets or drains the periodic profiler.
/// No interrupt handler waits for a lock or another CPU. A missed sample is
/// reported as unavailable instead of falling back to an older generation.
#[repr(align(64))]
struct SnapshotSlot {
    pending: AtomicU64,
    snapshot: spin::Mutex<Option<PerfStackSnapshot>>,
}

static SNAPSHOTS: [SnapshotSlot; MAX_CPUS] = [const {
    SnapshotSlot {
        pending: AtomicU64::new(0),
        snapshot: spin::Mutex::new(None),
    }
}; MAX_CPUS];
static LAST_SNAPSHOT: spin::Mutex<u64> = spin::Mutex::new(0);

/// Use the monotonic request timestamp as a generation token. Only running
/// remote CPUs receive an IPI. The caller's user frame is saved on syscall entry.
pub fn request_snapshot() -> Option<u64> {
    let mut last = LAST_SNAPSHOT.try_lock()?;
    let now = crate::arch::monotonic_ns().max(1);
    if *last != 0 && now.saturating_sub(*last) < PERF_SNAPSHOT_INTERVAL_NS {
        return Some(*last);
    }
    *last = now;
    let caller = current_cpu().cpu_id;
    for (idx, slot) in SNAPSHOTS.iter().enumerate().take(total_cpus() as usize) {
        let cpu_id = idx as u32;
        let target = cpu_by_id(cpu_id);
        let online = target.online.load(Ordering::Acquire);
        let idle = target.is_idle.load(Ordering::Acquire);
        if cpu_id != caller && online && !idle {
            slot.pending.store(now, Ordering::Release);
            crate::arch::send_resched_ipi(cpu_id);
            continue;
        }
        slot.pending.store(0, Ordering::Release);
        let sample = if cpu_id == caller {
            capture_stack(now, &crate::sched::current_trap_frame(), true)
        } else {
            PerfStackSample {
                cpu_id,
                timestamp_ns: now,
                flags: if online { PERF_FLAG_IDLE } else { PERF_FLAG_OFFLINE },
                ..PerfStackSample::default()
            }
        };
        if let Some(mut dst) = slot.snapshot.try_lock() {
            *dst = Some(stack_snapshot(sample, now));
        }
    }
    Some(now)
}

/// Called before rescheduling on the existing IPI vector. The common path
/// only reads a CPU-local flag. An old request cannot clear a newer one.
#[inline]
pub fn snapshot_ipi(tf: &TrapFrame, from_user: bool) {
    let slot = &SNAPSHOTS[current_cpu().cpu_id as usize];
    let seq = slot.pending.load(Ordering::Acquire);
    if seq == 0 {
        return;
    }
    let Some(mut dst) = slot.snapshot.try_lock() else {
        return;
    };
    if slot.pending.compare_exchange(seq, 0, Ordering::AcqRel, Ordering::Relaxed).is_err() {
        return;
    }
    let now = crate::arch::monotonic_ns();
    if now.saturating_sub(seq) < PERF_SNAPSHOT_INTERVAL_NS {
        *dst = Some(stack_snapshot(capture_stack(now, tf, from_user), seq));
    }
}

pub fn read_snapshot(cpu_id: u32, seq: u64) -> Option<PerfStackSnapshot> {
    let slot = SNAPSHOTS.get(cpu_id as usize)?;
    if slot.pending.load(Ordering::Acquire) != 0 {
        return None;
    }
    let snapshot = (*slot.snapshot.try_lock()?)?;
    (snapshot.sample.seq == seq).then_some(snapshot)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct HwPmuCounters {
    pub hw_enabled: bool,
    pub cycles: u64,
    pub instructions: u64,
    pub cache_misses: u64,
    pub branch_misses: u64,
}

/// Start kernel stack-backtrace profiling across all online CPUs at `hz` (10..=1000 Hz).
/// Immediately re-arms hardware timers on all currently busy CPUs while leaving idle CPUs asleep.
pub fn profile_start(hz: u32) {
    let clamped = if hz == 0 {
        PERF_DEFAULT_PROFILE_HZ
    } else {
        hz.clamp(10, 1000)
    };
    PROFILE_HZ.store(clamped, Ordering::Release);
    let now = crate::arch::monotonic_ns();
    let period_ns = 1_000_000_000u64 / (clamped as u64);
    let n = (total_cpus() as usize).min(MAX_CPUS);
    for c in 0..n {
        cpu_by_id(c as u32)
            .perf
            .next_profile_ns
            .store(now, Ordering::Release);
    }
    PROFILE_ACTIVE.store(true, Ordering::Release);
    crate::sched::rearm_local_timer_for_profile(now, period_ns);
    let my_cpu = current_cpu().cpu_id;
    for c in 0..n as u32 {
        if c != my_cpu {
            let target = cpu_by_id(c);
            if target.online.load(Ordering::Acquire) && !target.is_idle.load(Ordering::Acquire) {
                let _ = target.inbox.push(crate::percpu::CrossCpuMsg::RearmProfileTimer);
                crate::arch::send_resched_ipi(c);
            }
        }
    }
}

/// Stop kernel stack-backtrace profiling.
pub fn profile_stop() {
    PROFILE_ACTIVE.store(false, Ordering::Release);
}

/// Clear all per-CPU stack sample rings and total counters.
pub fn profile_reset() {
    PROFILE_TOTAL_SAMPLES.store(0, Ordering::Release);
    PROFILE_DROPPED.store(0, Ordering::Release);
    let n = (total_cpus() as usize).min(MAX_CPUS);
    for ring in PROFILE_RINGS.iter().take(n) {
        ring.reset();
    }
}

/// Return the current profiling sampling period in nanoseconds, or `None` when inactive.
#[inline]
pub fn profile_period_ns() -> Option<u64> {
    if !PROFILE_ACTIVE.load(Ordering::Relaxed) {
        return None;
    }
    let hz = PROFILE_HZ.load(Ordering::Relaxed).clamp(10, 1000) as u64;
    Some(1_000_000_000 / hz)
}

pub fn profile_status() -> PerfProfileHeader {
    PerfProfileHeader {
        active: if PROFILE_ACTIVE.load(Ordering::Acquire) { 1 } else { 0 },
        sample_hz: PROFILE_HZ.load(Ordering::Acquire),
        cpu_count: total_cpus(),
        ring_cap: PERF_RING_CAP as u32,
        total_samples: PROFILE_TOTAL_SAMPLES.load(Ordering::Acquire),
        dropped_samples: PROFILE_DROPPED.load(Ordering::Acquire),
    }
}

pub fn profile_read_cpu(
    cpu_id: u32,
    min_seq: u64,
    out: &mut [PerfStackSample],
    rva: bool,
) -> Option<(usize, u64, u64)> {
    let n = (total_cpus() as usize).min(MAX_CPUS);
    let idx = cpu_id as usize;
    if idx >= n {
        return None;
    }
    Some(PROFILE_RINGS[idx].read_since(min_seq, out, rva))
}

/// Capture an interrupt-context stack backtrace sample on the current CPU if due.
/// Returns the next profile timer deadline (or `u64::MAX` when inactive).
pub fn profile_sample_if_due(now_ns: u64, tf: &TrapFrame, from_user: bool) -> u64 {
    let Some(period_ns) = profile_period_ns() else {
        return u64::MAX;
    };
    let cpu = current_cpu();
    let dl = cpu.perf.next_profile_ns.load(Ordering::Relaxed);
    if now_ns < dl {
        return dl;
    }
    let next_dl = now_ns.saturating_add(period_ns);
    cpu.perf.next_profile_ns.store(next_dl, Ordering::Relaxed);

    let sample = capture_stack(now_ns, tf, from_user);
    if let Some(ring) = PROFILE_RINGS.get(sample.cpu_id as usize) {
        ring.push(sample);
    }
    next_dl
}

/// Unwind only the current CPU's interrupted context, using the same bounded
/// non-faulting reads for periodic and one-shot samples.
fn capture_stack(now_ns: u64, tf: &TrapFrame, from_user: bool) -> PerfStackSample {
    let cpu = current_cpu();
    let cpu_id = cpu.cpu_id;
    let tid = cpu.current_tid.load(Ordering::Relaxed);
    let is_idle = cpu.is_idle.load(Ordering::Relaxed) || tid == cpu.idle_tid.load(Ordering::Relaxed);
    let aspace_id = cpu.current_aspace_id.load(Ordering::Relaxed);
    let comm_lo = cpu.current_comm_lo.load(Ordering::Relaxed);
    let comm_hi = cpu.current_comm_hi.load(Ordering::Relaxed);
    let root_phys = cpu.active_user_root_phys.load(Ordering::Relaxed);

    let mut sample = PerfStackSample {
        seq: 0,
        timestamp_ns: now_ns,
        cpu_id,
        tid,
        aspace_id,
        flags: if is_idle {
            PERF_FLAG_IDLE | PERF_FLAG_KERNEL
        } else if from_user {
            PERF_FLAG_USER
        } else {
            PERF_FLAG_KERNEL
        },
        depth: 0,
        comm: if is_idle {
            *b"idle\0\0\0\0\0\0\0\0\0\0\0\0"
        } else if comm_lo == 0 && comm_hi == 0 {
            *b"kernel\0\0\0\0\0\0\0\0\0\0"
        } else {
            comm_from_u64s(comm_lo, comm_hi)
        },
        frames: [0; PERF_MAX_STACK_DEPTH],
    };

    #[cfg(target_arch = "x86_64")]
    let (pc, mut fp, opt_lr) = (tf.rip, tf.rbp, 0u64);
    #[cfg(target_arch = "aarch64")]
    let (pc, mut fp, opt_lr) = (tf.elr_el1, tf.x[29], tf.x[30]);

    let mut depth = 0usize;
    if pc != 0 {
        sample.frames[depth] = pc;
        depth += 1;
    }

    // Non-faulting, lock-free frame-pointer walk bounded by `validate_initial_fp`/`validate_next_fp`.
    let read_u64 = |va: u64| -> Option<u64> {
        if from_user {
            virt::read_u64_user_no_fault(root_phys, va)
        } else {
            virt::read_u64_kernel_no_fault(va)
        }
    };

    if !is_idle && validate_initial_fp(fp, from_user) {
        // On AArch64, if interrupted inside a leaf function before pushing `(x29, x30)`,
        // `x30` (LR) holds the immediate return address while `[x29 + 8]` is the caller's LR.
        let first_saved_lr = read_u64(fp + 8).unwrap_or(0);
        if opt_lr != 0 && opt_lr != pc && opt_lr != first_saved_lr && depth < PERF_MAX_STACK_DEPTH {
            sample.frames[depth] = opt_lr;
            depth += 1;
        }
        while depth < PERF_MAX_STACK_DEPTH {
            let Some(next_fp) = read_u64(fp) else {
                break;
            };
            let Some(ret_pc) = read_u64(fp + 8) else {
                break;
            };
            if ret_pc == 0 {
                break;
            }
            sample.frames[depth] = ret_pc;
            depth += 1;
            if !validate_next_fp(fp, next_fp, from_user) {
                break;
            }
            fp = next_fp;
        }
    } else if !is_idle && opt_lr != 0 && opt_lr != pc && depth < PERF_MAX_STACK_DEPTH {
        sample.frames[depth] = opt_lr;
        depth += 1;
    }

    // Convert before publishing to either the rings or the snapshot slots.
    // Never infer privilege from a saved return address under user control.
    for frame in &mut sample.frames[..depth] {
        if sample.flags & PERF_FLAG_KERNEL != 0 {
            *frame = kernel_frame(crate::layout::image_rva(*frame));
        } else if *frame > corgos_abi::vm::USER_SPACE_MAX {
            *frame = 0;
        }
    }
    sample.depth = depth as u32;
    sample
}

/// Initialize the current CPU's hardware PMU and schedule its first periodic sample.
pub fn init_current_cpu() {
    let hw_ok = crate::arch::pmu_init_cpu();
    let cpu = current_cpu();
    cpu.perf
        .pmu_hw_enabled
        .store(if hw_ok { 1 } else { 0 }, Ordering::Release);
    let now = crate::arch::monotonic_ns();
    cpu.perf.last_account_ns.store(now, Ordering::Release);
    cpu.perf
        .next_sample_ns
        .store(now + PERF_PERIOD_NS, Ordering::Release);
    take_sample_now(now);
}

/// Account elapsed time since last transition to either `busy_ns` or `idle_ns`.
#[inline]
pub fn account_time(now_ns: u64, was_idle: bool) {
    let cpu = current_cpu();
    let prev = cpu.perf.last_account_ns.swap(now_ns, Ordering::AcqRel);
    let delta = now_ns.saturating_sub(prev);
    if was_idle {
        cpu.perf.idle_ns.fetch_add(delta, Ordering::Relaxed);
    } else {
        cpu.perf.busy_ns.fetch_add(delta, Ordering::Relaxed);
    }
}

/// Called from each CPU's local timer ISR; captures a new sample if the period elapsed.
pub fn sample_if_due(now_ns: u64) -> u64 {
    let cpu = current_cpu();
    let deadline = cpu.perf.next_sample_ns.load(Ordering::Acquire);
    if now_ns >= deadline {
        take_sample_now(now_ns);
        if cpu.cpu_id == 0 {
            crate::wdat::ping();
        }
        let period = if cpu.is_idle.load(Ordering::Relaxed) {
            IDLE_PERF_PERIOD_NS
        } else {
            PERF_PERIOD_NS
        };
        let next = now_ns + period;
        cpu.perf.next_sample_ns.store(next, Ordering::Release);
        next
    } else {
        deadline
    }
}

/// Immediately capture a hardware PMU + telemetry sample on the current CPU.
pub fn take_sample_now(now_ns: u64) {
    let cpu = current_cpu();
    account_time(now_ns, cpu.is_idle.load(Ordering::Relaxed));
    let hw = crate::arch::pmu_read_counters();
    let seq_num = cpu.perf.sample_count.fetch_add(1, Ordering::Relaxed) + 1;

    let sample = PerfSample {
        cpu_id: cpu.cpu_id,
        pmu_hw_enabled: if hw.hw_enabled { 1 } else { 0 },
        sample_seq: seq_num,
        timestamp_ns: now_ns,
        cycles: hw.cycles,
        instructions: hw.instructions,
        cache_misses: hw.cache_misses,
        branch_misses: hw.branch_misses,
        syscalls: cpu.perf.syscalls.load(Ordering::Relaxed),
        ipc_calls: cpu.perf.ipc_calls.load(Ordering::Relaxed),
        irqs: cpu.perf.irqs.load(Ordering::Relaxed),
        ipis_sent: cpu.perf.ipis_sent.load(Ordering::Relaxed),
        ipis_recv: cpu.perf.ipis_recv.load(Ordering::Relaxed),
        ctx_switches: cpu.perf.ctx_switches.load(Ordering::Relaxed),
        page_faults: cpu.perf.page_faults.load(Ordering::Relaxed),
        busy_ns: cpu.perf.busy_ns.load(Ordering::Relaxed),
        idle_ns: cpu.perf.idle_ns.load(Ordering::Relaxed),
        local_free_pages: phys::local_magazine_pages(),
    };

    // Wait-free writer seqlock update (odd = writing, even = published).
    cpu.perf.seqlock.fetch_add(1, Ordering::Release);
    core::sync::atomic::fence(Ordering::Release);
    // SAFETY: Only the owning CPU writes `cpu.perf.{latest,prev,history}` while `seqlock` is odd
    // (single writer); cross-CPU readers retry unless matching even seqlock values are observed.
    unsafe {
        let prev_val = *cpu.perf.latest.get();
        *cpu.perf.prev.get() = prev_val;
        *cpu.perf.latest.get() = sample;
        let slot = (seq_num as usize) % PERF_HISTORY_LEN;
        (*cpu.perf.history.get())[slot] = sample;
    }
    core::sync::atomic::fence(Ordering::Release);
    cpu.perf.seqlock.fetch_add(1, Ordering::Release);
}

/// Lock-free cross-CPU reader using seqlock validation (never stalls target CPU).
pub fn read_cpu_perf(cpu_id: u32) -> Option<PerfReadout> {
    let n_cpus = total_cpus();
    if cpu_id >= n_cpus {
        return None;
    }
    let cpu = cpu_by_id(cpu_id);
    for _ in 0..1024 {
        let s1 = cpu.perf.seqlock.load(Ordering::Acquire);
        if (s1 & 1) != 0 {
            core::hint::spin_loop();
            continue;
        }
        // SAFETY: `PerfSample` is `#[repr(C)]` plain-old-data (`Copy`), and we discard the
        // snapshot and retry if `seqlock` changed (`s1 != s2`), preventing torn reads.
        let latest = unsafe { *cpu.perf.latest.get() };
        // SAFETY: Same seqlock-validated POD copy invariant as `latest`.
        let prev = unsafe { *cpu.perf.prev.get() };
        core::sync::atomic::fence(Ordering::Acquire);
        let s2 = cpu.perf.seqlock.load(Ordering::Acquire);
        if s1 == s2 {
            return Some(PerfReadout {
                cpu_count: n_cpus,
                sample_period_ms: PERF_DEFAULT_PERIOD_MS as u32,
                latest,
                prev,
            });
        }
    }
    None
}
