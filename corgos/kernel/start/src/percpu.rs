//! Per-CPU kernel state (`CpuLocal`), indexed via `GS_BASE` (x86_64) or `TPIDR_EL1` (aarch64):
//! - Bounded Vyukov lock-free MPSC cross-CPU message inbox (`INBOX_CAP` entries)
//! - Per-CPU physical frame magazine (`PageMagazine`)
//! - Seqlock-protected PMU and kernel telemetry counters (`PerfCpuState`)
//! - Fixed-offset scratch fields used by assembly syscall and exception entry stubs

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use corgos_abi::perf::{PerfSample, PERF_HISTORY_LEN};

pub const MAX_CPUS: usize = 64;
pub const PAGE_MAGAZINE_CAP: usize = 128;
pub const PAGE_MAGAZINE_BATCH: usize = 32;
pub const INBOX_CAP: usize = 512;
pub const WAKE_BITMAP_WORDS: usize = 4; // 4 x 64 = 256 threads (wait-free, never overflows)

/// Cross-CPU control message pushed lock-free into a target CPU's MPSC inbox.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossCpuMsg {
    None,
    WakeThread(u32),
    TlbShootdown { asid: u16, va: u64 },
    TlbShootdownAll { asid: u16 },
    DropLazyAspace(u64),
    RearmProfileTimer,
    Halt,
}

#[repr(C, align(64))]
struct InboxSlot {
    seq: AtomicUsize,
    msg: UnsafeCell<CrossCpuMsg>,
}

/// Lock-free multi-producer, single-consumer bounded ring buffer (Vyukov algorithm).
pub struct MpscInbox {
    head: UnsafeCell<usize>,
    tail: AtomicUsize,
    slots: [InboxSlot; INBOX_CAP],
}

// SAFETY: `MpscInbox` uses Vyukov's atomic sequence-number protocol so producers and the single
// owning CPU consumer never access the same `InboxSlot::msg` concurrently.
unsafe impl Sync for MpscInbox {}

impl MpscInbox {
    pub const fn new() -> Self {
        Self {
            head: UnsafeCell::new(0),
            tail: AtomicUsize::new(0),
            slots: [const {
                InboxSlot {
                    seq: AtomicUsize::new(0),
                    msg: UnsafeCell::new(CrossCpuMsg::None),
                }
            }; INBOX_CAP],
        }
    }

    pub fn init_sequences(&self) {
        for (i, slot) in self.slots.iter().enumerate() {
            slot.seq.store(i, Ordering::Relaxed);
        }
    }

    /// Lock-free push from any CPU (safe from ISR or normal kernel context).
    pub fn push(&self, msg: CrossCpuMsg) -> bool {
        let mask = INBOX_CAP - 1;
        let mut pos = self.tail.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[pos & mask];
            let seq = slot.seq.load(Ordering::Acquire);
            let diff = seq as isize - pos as isize;
            if diff == 0 {
                match self.tail.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // SAFETY: CAS on `self.tail` claimed exclusive producer ownership of `slot`
                        // (`seq == pos`), so no other producer or consumer accesses `slot.msg`.
                        unsafe {
                            *slot.msg.get() = msg;
                        }
                        slot.seq.store(pos.wrapping_add(1), Ordering::Release);
                        return true;
                    }
                    Err(actual) => pos = actual,
                }
            } else if diff < 0 {
                return false; // Ring full
            } else {
                pos = self.tail.load(Ordering::Relaxed);
            }
        }
    }

    /// Single-consumer pop (called only by the owning CPU with IRQs masked).
    pub fn pop(&self) -> Option<CrossCpuMsg> {
        let mask = INBOX_CAP - 1;
        // SAFETY: `head` is mutated exclusively by this CPU with IRQs masked (single-consumer).
        let pos = unsafe { *self.head.get() };
        let slot = &self.slots[pos & mask];
        let seq = slot.seq.load(Ordering::Acquire);
        let diff = seq as isize - (pos.wrapping_add(1)) as isize;
        if diff == 0 {
            // SAFETY: Observing `seq == pos + 1` with `Acquire` guarantees the producer completed
            // writing `slot.msg` and will not touch it until we advance `seq` with `Release`.
            let msg = unsafe { *slot.msg.get() };
            // SAFETY: Single-consumer exclusive write to `self.head` with IRQs masked.
            unsafe {
                *self.head.get() = pos.wrapping_add(1);
            }
            slot.seq.store(pos.wrapping_add(INBOX_CAP), Ordering::Release);
            Some(msg)
        } else {
            None
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        let mask = INBOX_CAP - 1;
        // SAFETY: Called only by the single owning CPU with IRQs masked.
        let pos = unsafe { *self.head.get() };
        let seq = self.slots[pos & mask].seq.load(Ordering::Acquire);
        seq != pos.wrapping_add(1)
    }
}

/// Per-CPU physical page frame cache reducing contention on the global bitmap lock.
pub struct PageMagazine {
    pub frames: [u64; PAGE_MAGAZINE_CAP],
    pub count: usize,
}

impl PageMagazine {
    pub const fn new() -> Self {
        Self {
            frames: [0; PAGE_MAGAZINE_CAP],
            count: 0,
        }
    }
}

/// Seqlock-protected per-CPU performance state (writer never blocks, readers never lock CPU).
#[repr(C, align(64))]
pub struct PerfCpuState {
    pub seqlock: AtomicU64,
    pub sample_count: AtomicU64,
    pub pmu_hw_enabled: AtomicU32,
    pub syscalls: AtomicU64,
    pub ipc_calls: AtomicU64,
    pub irqs: AtomicU64,
    pub ipis_sent: AtomicU64,
    pub ipis_recv: AtomicU64,
    pub ctx_switches: AtomicU64,
    pub page_faults: AtomicU64,
    pub busy_ns: AtomicU64,
    pub idle_ns: AtomicU64,
    pub last_account_ns: AtomicU64,
    pub next_sample_ns: AtomicU64,
    pub next_profile_ns: AtomicU64,
    pub latest: UnsafeCell<PerfSample>,
    pub prev: UnsafeCell<PerfSample>,
    pub history: UnsafeCell<[PerfSample; PERF_HISTORY_LEN]>,
}

// SAFETY: `PerfCpuState` is written exclusively by its owning CPU inside an odd/even seqlock
// protocol (`seqlock`), and cross-CPU readers retry until observing matching even sequence numbers.
unsafe impl Sync for PerfCpuState {}

impl PerfCpuState {
    pub const fn new() -> Self {
        const ZERO_SAMPLE: PerfSample = PerfSample {
            cpu_id: 0,
            pmu_hw_enabled: 0,
            sample_seq: 0,
            timestamp_ns: 0,
            cycles: 0,
            instructions: 0,
            cache_misses: 0,
            branch_misses: 0,
            syscalls: 0,
            ipc_calls: 0,
            irqs: 0,
            ipis_sent: 0,
            ipis_recv: 0,
            ctx_switches: 0,
            page_faults: 0,
            busy_ns: 0,
            idle_ns: 0,
            local_free_pages: 0,
        };
        Self {
            seqlock: AtomicU64::new(0),
            sample_count: AtomicU64::new(0),
            pmu_hw_enabled: AtomicU32::new(0),
            syscalls: AtomicU64::new(0),
            ipc_calls: AtomicU64::new(0),
            irqs: AtomicU64::new(0),
            ipis_sent: AtomicU64::new(0),
            ipis_recv: AtomicU64::new(0),
            ctx_switches: AtomicU64::new(0),
            page_faults: AtomicU64::new(0),
            busy_ns: AtomicU64::new(0),
            idle_ns: AtomicU64::new(0),
            last_account_ns: AtomicU64::new(0),
            next_sample_ns: AtomicU64::new(0),
            next_profile_ns: AtomicU64::new(0),
            latest: UnsafeCell::new(ZERO_SAMPLE),
            prev: UnsafeCell::new(ZERO_SAMPLE),
            history: UnsafeCell::new([ZERO_SAMPLE; PERF_HISTORY_LEN]),
        }
    }
}

/// Core per-CPU structure pinned in `GS_BASE` (x86_64) or `TPIDR_EL1` (aarch64).
///
/// Offsets 0, 8, 16, 24, 32, 40 are ABI-fixed for assembly trap/syscall/fault stubs:
/// - offset 0:  `self_ptr`
/// - offset 8:  `kernel_rsp` (top of current thread's kernel stack)
/// - offset 16: `user_rsp_scratch` (temporary scratch across SYSCALL / fault entry)
/// - offset 24: `fault_stack_top` (dedicated per-CPU synchronous fault stack)
/// - offset 32: `serror_stack_top` (dedicated per-CPU SError/NMI/double-fault stack)
/// - offset 40: `fault_scratch_x1` (secondary scratch register for AArch64 fault stack switch)
#[repr(C, align(64))]
pub struct CpuLocal {
    pub self_ptr: usize,
    pub kernel_rsp: AtomicU64,
    pub user_rsp_scratch: AtomicU64,
    pub fault_stack_top: AtomicU64,
    pub serror_stack_top: AtomicU64,
    pub fault_scratch_x1: AtomicU64,
    pub cpu_id: u32,
    pub hw_id: AtomicU64,
    pub online: AtomicBool,
    pub is_idle: AtomicBool,
    pub need_resched: AtomicBool,
    pub current_tid: AtomicU32,
    pub idle_tid: AtomicU32,
    pub prev_switched_tid: AtomicU32,
    pub current_asid: AtomicU32,
    pub current_aspace_id: AtomicU64,
    pub current_comm_lo: AtomicU64,
    pub current_comm_hi: AtomicU64,
    pub current_has_personality: AtomicBool,
    pub lazy_aspace_id: AtomicU64,
    pub lazy_comm_lo: AtomicU64,
    pub lazy_comm_hi: AtomicU64,
    pub lazy_has_personality: AtomicBool,
    pub programmed_timer_deadline_ns: AtomicU64,
    pub active_user_root_phys: AtomicU64,
    pub tlb_ack_seq: AtomicU64,
    /// Wait-free 256-bit cross-CPU thread wakeup bitmap (one bit per TID, cannot overflow).
    pub wake_bitmap: [AtomicU64; WAKE_BITMAP_WORDS],
    /// Monitored word for x86_64 bare-metal `MONITOR`/`MWAIT` deep C-state sleep.
    pub mwait_wake: AtomicU64,
    /// Atomic mirror of `page_mag.count` for lock-free cross-CPU free-memory accounting.
    pub page_mag_count: AtomicU64,
    pub page_mag: UnsafeCell<PageMagazine>,
    pub inbox: MpscInbox,
    pub perf: PerfCpuState,
}

// SAFETY: Every field in `CpuLocal` is either atomic, immutable after boot (`cpu_id`, `self_ptr`),
// a lock-free `MpscInbox`, a seqlock-protected `PerfCpuState`, or `page_mag` accessed exclusively
// by the owning CPU with local IRQs disabled.
unsafe impl Sync for CpuLocal {}

impl CpuLocal {
    const fn new(cpu_id: u32) -> Self {
        Self {
            self_ptr: 0,
            kernel_rsp: AtomicU64::new(0),
            user_rsp_scratch: AtomicU64::new(0),
            fault_stack_top: AtomicU64::new(0),
            serror_stack_top: AtomicU64::new(0),
            fault_scratch_x1: AtomicU64::new(0),
            cpu_id,
            hw_id: AtomicU64::new(0),
            online: AtomicBool::new(false),
            is_idle: AtomicBool::new(false),
            need_resched: AtomicBool::new(false),
            current_tid: AtomicU32::new(0),
            idle_tid: AtomicU32::new(0),
            prev_switched_tid: AtomicU32::new(0),
            current_asid: AtomicU32::new(0),
            current_aspace_id: AtomicU64::new(0),
            current_comm_lo: AtomicU64::new(0),
            current_comm_hi: AtomicU64::new(0),
            current_has_personality: AtomicBool::new(false),
            lazy_aspace_id: AtomicU64::new(0),
            lazy_comm_lo: AtomicU64::new(0),
            lazy_comm_hi: AtomicU64::new(0),
            lazy_has_personality: AtomicBool::new(false),
            programmed_timer_deadline_ns: AtomicU64::new(0),
            active_user_root_phys: AtomicU64::new(0),
            tlb_ack_seq: AtomicU64::new(0),
            wake_bitmap: [const { AtomicU64::new(0) }; WAKE_BITMAP_WORDS],
            mwait_wake: AtomicU64::new(0),
            page_mag_count: AtomicU64::new(0),
            page_mag: UnsafeCell::new(PageMagazine::new()),
            inbox: MpscInbox::new(),
            perf: PerfCpuState::new(),
        }
    }

    #[inline]
    pub fn has_pending_wakes(&self) -> bool {
        (self.wake_bitmap[0].load(Ordering::Acquire)
            | self.wake_bitmap[1].load(Ordering::Acquire)
            | self.wake_bitmap[2].load(Ordering::Acquire)
            | self.wake_bitmap[3].load(Ordering::Acquire))
            != 0
    }
}

const fn init_cpus() -> [CpuLocal; MAX_CPUS] {
    let mut arr = [const { CpuLocal::new(0) }; MAX_CPUS];
    let mut i = 0;
    while i < MAX_CPUS {
        arr[i] = CpuLocal::new(i as u32);
        i += 1;
    }
    arr
}

static CPUS: [CpuLocal; MAX_CPUS] = init_cpus();
static TOTAL_CPUS: AtomicU32 = AtomicU32::new(1);
static ONLINE_CPUS: AtomicU32 = AtomicU32::new(0);

pub fn init_cpu_slot(cpu_id: u32, hw_id: u64) -> &'static CpuLocal {
    let idx = cpu_id as usize;
    assert!(idx < MAX_CPUS);
    let cpu = &CPUS[idx];
    let ptr = cpu as *const CpuLocal as usize;
    // SAFETY: Called once on BSP before secondary CPU `cpu_id` boots (and before `GS_BASE`/`TPIDR_EL1`
    // is loaded for `cpu_id`), so initializing `self_ptr` has no concurrent readers or writers.
    unsafe {
        let mut_ptr = cpu as *const CpuLocal as *mut CpuLocal;
        (*mut_ptr).self_ptr = ptr;
    }
    cpu.hw_id.store(hw_id, Ordering::Release);
    cpu.inbox.init_sequences();
    cpu
}

pub fn set_total_cpus(count: u32) {
    TOTAL_CPUS.store(count.clamp(1, MAX_CPUS as u32), Ordering::Release);
}

pub fn total_cpus() -> u32 {
    TOTAL_CPUS.load(Ordering::Acquire)
}

pub fn mark_cpu_online(cpu_id: u32) {
    let cpu = cpu_by_id(cpu_id);
    if !cpu.online.swap(true, Ordering::AcqRel) {
        ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);
    }
}

pub fn online_cpus() -> u32 {
    ONLINE_CPUS.load(Ordering::Acquire)
}

/// Sum of free 4 KiB frames cached in all configured CPUs' local page magazines.
pub fn total_magazine_pages() -> u64 {
    let n = total_cpus().min(MAX_CPUS as u32) as usize;
    let mut sum = 0u64;
    for cpu in &CPUS[..n] {
        sum = sum.saturating_add(cpu.page_mag_count.load(Ordering::Acquire));
    }
    sum
}

pub fn cpu_by_id(cpu_id: u32) -> &'static CpuLocal {
    &CPUS[(cpu_id as usize).min(MAX_CPUS - 1)]
}

#[inline]
pub fn current_cpu() -> &'static CpuLocal {
    let ptr = crate::arch::read_percpu_ptr();
    if ptr == 0 {
        &CPUS[0]
    } else {
        // SAFETY: `GS_BASE` / `TPIDR_EL1` is initialized strictly to `&CPUS[cpu_id]`, which has `'static` lifetime.
        unsafe { &*(ptr as *const CpuLocal) }
    }
}

#[inline]
pub fn current_cpu_id() -> u32 {
    current_cpu().cpu_id
}
