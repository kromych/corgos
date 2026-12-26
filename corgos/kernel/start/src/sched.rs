//! Per-CPU round-robin scheduler, thread/address-space tables, and deferred reclamation.
//!
//! Each CPU maintains its own ready queue, local timer list, and wakeup bitmap, idling
//! via `hlt` / `wfi` when no threads are runnable.
//!
//! Limitations: fixed capacity (`MAX_THREADS = 256`, `MAX_ASPACES = 256`, one timer per TID
//! per CPU), no priority classes or cross-CPU work stealing, and idle-time reclamation
//! runs only on CPU 0 (plus opportunistically on thread/aspace creation).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use crate::arch::{FpState, KernelContext, TrapFrame};
use crate::cap::{CSpace, CapEntry, Delivery};
use crate::debug_limit::DebugLimit;
use crate::ipc;
use crate::mm::virt::{self, AddressSpace};
use crate::perf;
use crate::percpu::{cpu_by_id, current_cpu, current_cpu_id, total_cpus, CrossCpuMsg, MAX_CPUS};
use crate::sync::CheckedIrqMutex;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, Ordering};
use corgos_abi::cap::{CapId, CapKind, CapRights, CAP_PERF_READER, CAP_SELF_ASPACE, CAP_SELF_THREAD};
use corgos_abi::crash::{CrashKind, FaultCoreSnapshot, FAULT_FLAG_HAS_REGS, FAULT_FLAG_OOM};
use corgos_abi::daemon::{DaemonId, SyscallRole, MAX_DAEMONS};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::syscall::SysError;
use spin::{Mutex, RwLock};

pub const MAX_THREADS: usize = 256;
pub const MAX_ASPACES: usize = 256;
pub const KERNEL_STACK_PAGES: usize = 8; // 32 KiB per-thread kernel stack + overflow & underflow guards
pub const TIME_SLICE_NS: u64 = 10_000_000; // 10 ms scheduling quantum

const STATE_FREE: u8 = 0;
const STATE_RUNNABLE: u8 = 1;
const STATE_RUNNING: u8 = 2;
const STATE_PREP_BLOCK: u8 = 3;
const STATE_BLOCKED: u8 = 4;
const STATE_DEAD: u8 = 5;

const NO_CPU: u32 = u32::MAX;

pub struct ProcessAspace {
    pub aspace: AddressSpace,
    pub cspace: RwLock<CSpace>,
    pub debug_limit: CheckedIrqMutex<DebugLimit>,
    pub personality_ep: AtomicU64,
    pub personality_badge: AtomicU64,
    /// Optional fault notification endpoint + badge (bound for both native and Linux processes).
    pub fault_ep: AtomicU64,
    pub fault_badge: AtomicU64,
    /// Captured register & fault snapshot for ELF64 core dump generation (`SYS_ASPACE_INSPECT`).
    pub fault_snapshot: Mutex<FaultCoreSnapshot>,
    pub user_tls: AtomicU64,
    /// Saved TrapFrame of the most recent reflected personality syscall (for userspace-driven fork).
    pub reflected_tf: Mutex<TrapFrame>,
    /// Number of live (unreaped) kernel threads executing in this `ProcessAspace`.
    pub active_threads: AtomicU32,
    /// Number of threads not yet transitioned to `STATE_DEAD` (triggers exit watch at `1 -> 0`).
    pub live_threads: AtomicU32,
    /// Set to `true` once `live_threads` drops from `1 -> 0`.
    pub exited: AtomicBool,
    /// Exit code or `128 + signal` recorded by the exiting thread or `kill_aspace`.
    pub last_exit_code: AtomicI32,
    /// Optional Notification object + badge signaled immediately when this `ProcessAspace` exits.
    pub exit_watch_notif: AtomicU64,
    pub exit_watch_badge: AtomicU64,
    /// Number of external `CapKind::AddressSpace` capabilities held by *other* address spaces.
    pub external_refs: AtomicU32,
    /// Kernel jail cgroup slot (`0` = unconfined host, `1..MAX_JAILS` = resource-limited jail).
    pub jail_id: AtomicU32,
    /// Cumulative mapped bytes charged to `jail_id` (released automatically on unmap/reap).
    pub jail_charged_bytes: AtomicU64,
    /// Compact 16-byte executable basename (packed as 2x u64) for lock-free profiler sampling.
    pub comm_lo: AtomicU64,
    pub comm_hi: AtomicU64,
}

// Internal slot encoding. Zero is the restricted default and the init tag
// is never accepted from a userspace address-space creation request.
const INIT_ROLE: u8 = u8::MAX;
const _: () = assert!(MAX_DAEMONS < INIT_ROLE as usize);

#[repr(align(64))]
struct AspaceSlot {
    process: CheckedIrqMutex<Option<Arc<ProcessAspace>>>,
    role: AtomicU8,
}

impl AspaceSlot {
    fn publish(&self, role: SyscallRole, process: ProcessAspace) {
        let tag = match role {
            SyscallRole::Client => 0,
            SyscallRole::Daemon(id) => id as u8 + 1,
            SyscallRole::Init => INIT_ROLE,
        };
        let process = Arc::new(process);
        self.role.store(tag, Ordering::Release);
        *self.process.lock() = Some(process);
    }
}

static ASPACES: [AspaceSlot; MAX_ASPACES] = [const {
    AspaceSlot {
        process: CheckedIrqMutex::new("ASPACE_SLOT", None),
        role: AtomicU8::new(0),
    }
}; MAX_ASPACES];
static ASPACE_RESERVED: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// Non-zero whenever at least one dead thread or unreferenced address space awaits reaping.
static DEAD_RESOURCES_PENDING: AtomicU32 = AtomicU32::new(0);

fn reserve_aspace_id() -> Option<u64> {
    for id in 1..MAX_ASPACES {
        let w = id / 64;
        let bit = 1u64 << (id % 64);
        if (ASPACE_RESERVED[w].fetch_or(bit, Ordering::AcqRel) & bit) == 0 {
            return Some(id as u64);
        }
    }
    None
}

fn release_aspace_id(id: u64) {
    let idx = id as usize;
    if idx > 0 && idx < MAX_ASPACES {
        let w = idx / 64;
        let bit = 1u64 << (idx % 64);
        ASPACES[idx].role.store(0, Ordering::Release);
        ASPACE_RESERVED[w].fetch_and(!bit, Ordering::Release);
    }
}

// The running thread pins its address space until after the context switch.
// The role is immutable over this lifetime, including migration and lazy reuse.
#[inline]
fn aspace_role(id: u64) -> SyscallRole {
    let Some(slot) = ASPACES.get(id as usize) else {
        return SyscallRole::Client;
    };
    match slot.role.load(Ordering::Acquire) {
        0 => SyscallRole::Client,
        INIT_ROLE => SyscallRole::Init,
        tag => DaemonId::from_index(usize::from(tag - 1))
            .map_or(SyscallRole::Client, SyscallRole::Daemon),
    }
}

#[inline]
pub fn current_syscall_role() -> SyscallRole {
    aspace_role(current_cpu().current_aspace_id.load(Ordering::Relaxed))
}

/// Bind a `Notification` object + badge to receive an asynchronous wakeup when `aspace_id` exits.
/// If `aspace_id` has already exited, signals immediately to eliminate watch-vs-exit races.
pub fn set_aspace_watch(aspace_id: u64, notif_id: u64, badge: u64) -> Result<(), SysError> {
    let already_exited = try_with_aspace(aspace_id, |pa| {
        pa.exit_watch_badge.store(badge, Ordering::Release);
        pa.exit_watch_notif.store(notif_id, Ordering::Release);
        core::sync::atomic::fence(Ordering::SeqCst);
        pa.exited.load(Ordering::Acquire)
    })
    .ok_or(SysError::InvalidCap)?;
    if already_exited && notif_id != 0 {
        ipc::notification_signal(notif_id, badge);
    }
    Ok(())
}

/// Return `(exited, last_exit_code)` for `aspace_id`.
pub fn get_aspace_exit_status(aspace_id: u64) -> Result<(bool, i32), SysError> {
    try_with_aspace(aspace_id, |pa| {
        (
            pa.exited.load(Ordering::Acquire),
            pa.last_exit_code.load(Ordering::Acquire),
        )
    })
    .ok_or(SysError::InvalidCap)
}

pub fn inc_aspace_external_ref(aspace_id: u64) {
    let _ = try_with_aspace(aspace_id, |pa| {
        pa.external_refs.fetch_add(1, Ordering::AcqRel);
    });
}

pub fn dec_aspace_external_ref(aspace_id: u64) {
    let hit_zero = try_with_aspace(aspace_id, |pa| {
        let mut now_zero = false;
        let _ = pa
            .external_refs
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                if v > 0 {
                    now_zero = v == 1;
                    Some(v - 1)
                } else {
                    None
                }
            });
        now_zero
    })
    .unwrap_or(false);
    if hit_zero {
        DEAD_RESOURCES_PENDING.fetch_add(1, Ordering::Release);
    }
}

/// Return `(active_aspaces, active_threads)` from the atomic slot-reservation bitmaps.
pub fn live_object_counts() -> (u64, u64) {
    let aspaces: u64 = ASPACE_RESERVED
        .iter()
        .map(|w| w.load(Ordering::Acquire).count_ones() as u64)
        .sum();
    let threads: u64 = TID_RESERVED
        .iter()
        .map(|w| w.load(Ordering::Acquire).count_ones() as u64)
        .sum();
    (aspaces, threads)
}

/// Helper: update kernel object reference counts whenever a capability is inserted into or
/// removed from `owner_aspace_id` (`AddressSpace` external refs and `Frame`/`DmaFrame` page refs).
pub fn on_cap_inserted(owner_aspace_id: u64, entry: &CapEntry) {
    if entry.kind == CapKind::AddressSpace && entry.object_id != owner_aspace_id {
        inc_aspace_external_ref(entry.object_id);
    } else if matches!(entry.kind, CapKind::Frame | CapKind::DmaFrame) {
        let pages = (entry.extra as usize) / corgos_abi::vm::PAGE_SIZE;
        crate::mm::phys::cow_share_inc_range(entry.object_id, pages);
    }
}

pub fn on_cap_removed(owner_aspace_id: u64, entry: &CapEntry) {
    if entry.kind == CapKind::AddressSpace && entry.object_id != owner_aspace_id {
        dec_aspace_external_ref(entry.object_id);
    } else if matches!(entry.kind, CapKind::Frame | CapKind::DmaFrame) {
        let pages = (entry.extra as usize) / corgos_abi::vm::PAGE_SIZE;
        crate::mm::phys::release_owned_range(entry.object_id, pages);
    } else if entry.kind == CapKind::Reply {
        ipc::abort_reply_token(entry.object_id);
    }
}

pub fn create_aspace(initial_external_refs: u32, role: SyscallRole) -> Result<u64, SysError> {
    reap_dead_resources();
    let Some(id) = reserve_aspace_id() else {
        return Err(SysError::OutOfMemory);
    };
    let aspace = match AddressSpace::create() {
        Ok(a) => a,
        Err(e) => {
            release_aspace_id(id);
            return Err(e);
        }
    };
    perf::set_images(id, Default::default());
    ASPACES[id as usize].publish(role, ProcessAspace {
        aspace,
        cspace: RwLock::new(CSpace::new()),
        debug_limit: CheckedIrqMutex::new("debug log budget", DebugLimit::default()),
        personality_ep: AtomicU64::new(0),
        personality_badge: AtomicU64::new(0),
        fault_ep: AtomicU64::new(0),
        fault_badge: AtomicU64::new(0),
        fault_snapshot: Mutex::new(FaultCoreSnapshot::default()),
        user_tls: AtomicU64::new(0),
        reflected_tf: Mutex::new(TrapFrame::default()),
        active_threads: AtomicU32::new(0),
        live_threads: AtomicU32::new(0),
        exited: AtomicBool::new(false),
        last_exit_code: AtomicI32::new(0),
        exit_watch_notif: AtomicU64::new(0),
        exit_watch_badge: AtomicU64::new(0),
        external_refs: AtomicU32::new(initial_external_refs),
        jail_id: AtomicU32::new(0),
        jail_charged_bytes: AtomicU64::new(0),
        comm_lo: AtomicU64::new(0),
        comm_hi: AtomicU64::new(0),
    });
    Ok(id)
}

pub fn clone_aspace_for_fork(src_id: u64, initial_external_refs: u32) -> Result<u64, SysError> {
    reap_dead_resources();
    let Some(new_id) = reserve_aspace_id() else {
        return Err(SysError::OutOfMemory);
    };
    let res = with_aspace(src_id, |pa| {
        let vm = pa.aspace.clone_for_fork()?;
        let mut ext_refs: Vec<u64> = Vec::new();
        let mut frame_refs: Vec<(u64, usize)> = Vec::new();
        let cs = pa.cspace.read().clone_for_fork(|slot, e| {
            // CAP_SELF_ASPACE is immediately replaced with the child's own id; track other AddressSpace, Frame, and DmaFrame caps.
            if slot != CAP_SELF_ASPACE as usize && e.kind == CapKind::AddressSpace {
                ext_refs.push(e.object_id);
            } else if matches!(e.kind, CapKind::Frame | CapKind::DmaFrame) {
                frame_refs.push((e.object_id, (e.extra as usize) / corgos_abi::vm::PAGE_SIZE));
            }
        });
        Ok((
            vm,
            cs,
            pa.personality_ep.load(Ordering::Acquire),
            pa.personality_badge.load(Ordering::Acquire),
            pa.user_tls.load(Ordering::Acquire),
            pa.jail_id.load(Ordering::Acquire),
            pa.comm_lo.load(Ordering::Acquire),
            pa.comm_hi.load(Ordering::Acquire),
            ext_refs,
            frame_refs,
        ))
    });
    let (
        cloned_vm,
        cloned_cs,
        p_ep,
        p_badge,
        tls,
        parent_jail_id,
        comm_lo,
        comm_hi,
        copied_ext_as,
        copied_frames,
    ) = match res {
        Ok(v) => v,
        Err(e) => {
            release_aspace_id(new_id);
            return Err(e);
        }
    };
    perf::clone_images(src_id, new_id);
    // Neither native fork nor VM_CLONE inherits the source's daemon authority.
    ASPACES[new_id as usize].publish(SyscallRole::Client, ProcessAspace {
        aspace: cloned_vm,
        cspace: RwLock::new(cloned_cs),
        debug_limit: CheckedIrqMutex::new("debug log budget", DebugLimit::default()),
        personality_ep: AtomicU64::new(p_ep),
        personality_badge: AtomicU64::new(p_badge),
        fault_ep: AtomicU64::new(0),
        fault_badge: AtomicU64::new(0),
        fault_snapshot: Mutex::new(FaultCoreSnapshot::default()),
        user_tls: AtomicU64::new(tls),
        reflected_tf: Mutex::new(TrapFrame::default()),
        active_threads: AtomicU32::new(0),
        live_threads: AtomicU32::new(0),
        exited: AtomicBool::new(false),
        last_exit_code: AtomicI32::new(0),
        exit_watch_notif: AtomicU64::new(0),
        exit_watch_badge: AtomicU64::new(0),
        external_refs: AtomicU32::new(initial_external_refs),
        jail_id: AtomicU32::new(parent_jail_id),
        jail_charged_bytes: AtomicU64::new(0),
        comm_lo: AtomicU64::new(comm_lo),
        comm_hi: AtomicU64::new(comm_hi),
    });
    for target_id in copied_ext_as {
        if target_id != new_id {
            inc_aspace_external_ref(target_id);
        }
    }
    for (pa, pages) in copied_frames {
        crate::mm::phys::cow_share_inc_range(pa, pages);
    }
    Ok(new_id)
}

pub fn with_aspace<R>(aspace_id: u64, f: impl FnOnce(&ProcessAspace) -> R) -> R {
    let pa = {
        let slot = ASPACES[aspace_id as usize].process.lock();
        Arc::clone(slot.as_ref().expect("invalid aspace_id"))
    };
    f(&pa)
}

pub fn try_with_aspace<R>(aspace_id: u64, f: impl FnOnce(&ProcessAspace) -> R) -> Option<R> {
    let idx = aspace_id as usize;
    if idx == 0 || idx >= MAX_ASPACES {
        return None;
    }
    let pa = {
        let slot = ASPACES[idx].process.lock();
        Arc::clone(slot.as_ref()?)
    };
    Some(f(&pa))
}

pub struct Thread {
    #[allow(dead_code)]
    pub tid: u32,
    pub state: AtomicU8,
    pub home_cpu: AtomicU32,
    /// CPU currently executing on this thread's kernel stack, or `NO_CPU` (`u32::MAX`) once switched off.
    /// Reclaiming `tid`'s kernel stack is strictly forbidden while `running_on_cpu != NO_CPU`.
    pub running_on_cpu: AtomicU32,
    pub aspace_id: u64,
    pub is_idle: bool,
    pub is_user: bool,
    pub kstack_top: u64,
    /// Only mutated by the single CPU currently running `tid` with IRQs disabled.
    pub kctx: UnsafeCell<KernelContext>,
    /// Only mutated by the single CPU currently running `tid` (syscall/trap entry).
    pub trap_frame: UnsafeCell<TrapFrame>,
    /// Per-thread userspace FP/SIMD state (NEON `q0..q31` or x86-64-v3 `XSAVE` x87/SSE/AVX2),
    /// exclusively mutated by the single CPU running `tid` with IRQs disabled.
    pub fp_state: UnsafeCell<FpState>,
    /// Per-thread userspace TLS base (`FS_BASE` / `TPIDR_EL0`) for multithreaded Linux `clone`.
    pub user_tls: AtomicU64,
    /// Saved TrapFrame of this thread's most recent reflected personality syscall.
    pub reflected_tf: Mutex<TrapFrame>,
    pub sleep_deadline_ns: AtomicU64,
    pub wake_pending: AtomicU8,
    pub killed: AtomicBool,
    pub stopped: AtomicBool,
    pub parked_stopped: AtomicBool,
    pub ipc_done: AtomicBool,
    pub ipc_aborted: AtomicBool,
    ipc_msg: Mutex<Delivery>,
    /// Cached copy of `ProcessAspace::jail_id` for lock-free IRQ-time CPU accounting.
    pub jail_id: AtomicU32,
    /// Monotonic timestamp (ns) when this thread last began/accounted execution on a CPU.
    pub last_run_ns: AtomicU64,
    /// Pending CPU rlimit action from timer ISR (`0` = none, `u64::MAX` = kill SIGXCPU, else throttle deadline ns).
    pub pending_cpu_action: AtomicU64,
}

// SAFETY: `kctx` and `trap_frame` are exclusively accessed by the single CPU that owns `tid`
// during its running quantum (or before first enqueue), serialized by `running_on_cpu` & scheduler transitions.
unsafe impl Sync for Thread {}

impl Thread {
    fn new_empty(tid: u32) -> Self {
        Self {
            tid,
            state: AtomicU8::new(STATE_FREE),
            home_cpu: AtomicU32::new(0),
            running_on_cpu: AtomicU32::new(NO_CPU),
            aspace_id: 0,
            is_idle: false,
            is_user: false,
            kstack_top: 0,
            kctx: UnsafeCell::new(KernelContext::default()),
            trap_frame: UnsafeCell::new(TrapFrame::default()),
            fp_state: UnsafeCell::new(FpState::new_clean()),
            user_tls: AtomicU64::new(0),
            reflected_tf: Mutex::new(TrapFrame::default()),
            sleep_deadline_ns: AtomicU64::new(0),
            wake_pending: AtomicU8::new(0),
            killed: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            parked_stopped: AtomicBool::new(false),
            ipc_done: AtomicBool::new(false),
            ipc_aborted: AtomicBool::new(false),
            ipc_msg: Mutex::new(Delivery::default()),
            jail_id: AtomicU32::new(0),
            last_run_ns: AtomicU64::new(0),
            pending_cpu_action: AtomicU64::new(0),
        }
    }
}

#[repr(align(64))]
struct ThreadSlot(CheckedIrqMutex<Option<Arc<Thread>>>);

static THREADS: [ThreadSlot; MAX_THREADS] =
    [const { ThreadSlot(CheckedIrqMutex::new("THREAD_SLOT", None)) }; MAX_THREADS];

/// Atomic reservation bitmap for `tid in 1..MAX_THREADS` so guarded kernel stacks are mapped
/// and unmapped outside `THREADS.lock()`, avoiding page-table mutations while holding the lock.
static TID_RESERVED: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

fn reserve_tid() -> Option<u32> {
    for tid in 1..MAX_THREADS {
        let w = tid / 64;
        let bit = 1u64 << (tid % 64);
        if (TID_RESERVED[w].fetch_or(bit, Ordering::AcqRel) & bit) == 0 {
            return Some(tid as u32);
        }
    }
    None
}

fn release_tid(tid: u32) {
    let idx = tid as usize;
    if idx > 0 && idx < MAX_THREADS {
        let w = idx / 64;
        let bit = 1u64 << (idx % 64);
        TID_RESERVED[w].fetch_and(!bit, Ordering::Release);
    }
}

pub(crate) fn get_thread(tid: u32) -> Option<Arc<Thread>> {
    let idx = tid as usize;
    if idx == 0 || idx >= MAX_THREADS {
        return None;
    }
    let slot = THREADS[idx].0.lock();
    slot.as_ref().map(Arc::clone)
}

pub(crate) fn require_thread(tid: u32) -> Arc<Thread> {
    get_thread(tid).expect("invalid tid")
}

// Reapers may run concurrently, with interrupts disabled. Never spin here
// waiting for another CPU. An epoch covers all the preceding PTE removals,
// even if the ordinary cross-CPU message queue is full.
static STACK_EPOCH: AtomicU64 = AtomicU64::new(0);
static STACK_ACK: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
struct RetiredStack {
    epoch: u64,
    pages: [u64; KERNEL_STACK_PAGES],
}
static RETIRED: CheckedIrqMutex<[Option<RetiredStack>; MAX_THREADS]> =
    CheckedIrqMutex::new("RETIRED", [const { None }; MAX_THREADS]);
static RETIRED_COUNT: AtomicU32 = AtomicU32::new(0);

fn acknowledge_stacks() {
    if cfg!(target_arch = "aarch64") {
        return;
    }
    let epoch = STACK_EPOCH.load(Ordering::Acquire);
    if STACK_ACK[current_cpu_id() as usize].load(Ordering::Relaxed) < epoch {
        let irq = crate::arch::irq_save_disable();
        crate::arch::flush_tlb_all();
        STACK_ACK[current_cpu_id() as usize].fetch_max(epoch, Ordering::Release);
        crate::arch::irq_restore(irq);
    }
}

fn free_detached(tid: u32, pages: [u64; KERNEL_STACK_PAGES]) {
    for pa in pages {
        crate::mm::phys::free_page_tagged(pa, crate::mm::phys::PageTag::KernelStack);
    }
    virt::release_stack_slot(tid);
    release_tid(tid);
}

fn retire_stacks(dead: &[(u32, u64)]) {
    // ARM kernel unmaps complete a hardware broadcast (TLBI VAAE1IS
    // followed by DSB ISH) before returning from detach_stack.
    if cfg!(target_arch = "aarch64") {
        for &(tid, _) in dead {
            free_detached(tid, virt::detach_stack(tid));
        }
        return;
    }
    // An epoch of zero denotes work still being detached by this reaper.
    for &(tid, _) in dead {
        let pages = virt::detach_stack(tid);
        RETIRED.lock()[tid as usize] = Some(RetiredStack { epoch: 0, pages });
    }
    let epoch = STACK_EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
    {
        let mut retired = RETIRED.lock();
        for &(tid, _) in dead {
            retired[tid as usize].as_mut().unwrap().epoch = epoch;
        }
        RETIRED_COUNT.fetch_add(dead.len() as u32, Ordering::Release);
    }
    acknowledge_stacks();
    for id in 0..total_cpus() {
        if id != current_cpu_id() && cpu_by_id(id).online.load(Ordering::Acquire) {
            crate::arch::send_tlb_ipi(id);
        }
    }
}

fn reclaim_stacks() {
    if cfg!(target_arch = "aarch64") || RETIRED_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    acknowledge_stacks();
    let mut completed = STACK_EPOCH.load(Ordering::Acquire);
    for id in 0..total_cpus() {
        if cpu_by_id(id).online.load(Ordering::Acquire) {
            completed = completed.min(STACK_ACK[id as usize].load(Ordering::Acquire));
        }
    }
    let mut cursor = 1;
    while cursor < MAX_THREADS {
        // Keep page allocator locks outside the retirement lock.
        let next = {
            let mut retired = RETIRED.lock();
            retired[cursor..].iter_mut().enumerate().find_map(|(i, entry)| {
                if entry.as_ref().is_some_and(|s| s.epoch > 0 && s.epoch <= completed) {
                    entry.take().map(|stack| (cursor + i, stack.pages))
                } else {
                    None
                }
            })
        };
        let Some((tid, pages)) = next else { break };
        RETIRED_COUNT.fetch_sub(1, Ordering::Release);
        free_detached(tid as u32, pages);
        cursor = tid + 1;
    }
}

/// Reclaim `STATE_DEAD` threads that have left every CPU stack (`running_on_cpu == NO_CPU`
/// and `Arc::strong_count == 1`), freeing their guarded kernel stacks, and reclaim any
/// `ProcessAspace` with no active threads, external caps, active CPUs, or live `Arc` references.
pub fn reap_dead_resources() {
    reclaim_stacks();
    let pending = DEAD_RESOURCES_PENDING.load(Ordering::Acquire);
    if pending == 0 {
        return;
    }

    let mut still_waiting = false;

    // 1. Collect and detach safely-reclaimable dead threads.
    let mut dead_threads: Vec<(u32, u64)> = Vec::new();
    for (tid, slot_lock) in THREADS.iter().enumerate().skip(1) {
        let w = tid / 64;
        if (TID_RESERVED[w].load(Ordering::Acquire) & (1u64 << (tid % 64))) == 0 {
            continue;
        }
        let mut slot = slot_lock.0.lock();
        let (is_dead, can_reap) = match slot.as_ref() {
            Some(t) if !t.is_idle && t.state.load(Ordering::Acquire) == STATE_DEAD => (
                true,
                t.running_on_cpu.load(Ordering::Acquire) == NO_CPU && Arc::strong_count(t) == 1,
            ),
            _ => (false, false),
        };
        if can_reap {
            if let Some(dead) = slot.take() {
                dead_threads.push((tid as u32, dead.aspace_id));
                drop(dead);
            }
        } else if is_dead {
            still_waiting = true;
        }
    }

    if !dead_threads.is_empty() {
        retire_stacks(&dead_threads);
        for &(_, aspace_id) in &dead_threads {
            if aspace_id != 0 {
                let _ = try_with_aspace(aspace_id, |pa| {
                    let _ = pa
                        .active_threads
                        .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                            if v > 0 { Some(v - 1) } else { None }
                        });
                });
            }
        }
        reclaim_stacks();
    }

    // 2. Collect and reclaim any unreferenced `ProcessAspace` (cascading any external refs it held).
    loop {
        let mut dead_aspaces: Vec<(u64, Arc<ProcessAspace>)> = Vec::new();
        for (id, aspace_slot) in ASPACES.iter().enumerate().skip(1) {
            let w = id / 64;
            if (ASPACE_RESERVED[w].load(Ordering::Acquire) & (1u64 << (id % 64))) == 0 {
                continue;
            }
            let mut slot = aspace_slot.process.lock();
            let (ready_no_refs, active_mask, can_reap) = match slot.as_ref() {
                Some(pa) => {
                    let no_refs = pa.active_threads.load(Ordering::Acquire) == 0
                        && pa.external_refs.load(Ordering::Acquire) == 0;
                    let ac = pa.aspace.active_cpus.load(Ordering::Acquire);
                    (no_refs, ac, no_refs && ac == 0 && Arc::strong_count(pa) == 1)
                }
                None => (false, 0, false),
            };
            if can_reap {
                if let Some(dead_pa) = slot.take() {
                    dead_aspaces.push((id as u64, dead_pa));
                }
            } else if ready_no_refs {
                still_waiting = true;
                drop(slot);
                if active_mask != 0 {
                    let my_cpu = current_cpu_id();
                    let n_cpus = total_cpus().min(MAX_CPUS as u32);
                    for c in 0..n_cpus {
                        if (active_mask & (1u64 << c)) != 0 {
                            if c == my_cpu {
                                let cpu = current_cpu();
                                if cpu.current_aspace_id.load(Ordering::Relaxed) != id as u64
                                    && cpu.lazy_aspace_id.load(Ordering::Relaxed) == id as u64
                                {
                                    let _ = try_with_aspace(id as u64, |pa| pa.aspace.deactivate());
                                    cpu.lazy_aspace_id.store(0, Ordering::Relaxed);
                                }
                            } else {
                                let dst = cpu_by_id(c);
                                let _ = dst.inbox.push(CrossCpuMsg::DropLazyAspace(id as u64));
                                crate::arch::send_resched_ipi(c);
                            }
                        }
                    }
                }
            }
        }
        if dead_aspaces.is_empty() {
            break;
        }
        for (dead_id, dead_pa) in dead_aspaces {
            let mut ext_to_dec: Vec<u64> = Vec::new();
            let mut frames_to_release: Vec<(u64, usize)> = Vec::new();
            let mut replies_to_abort: Vec<u64> = Vec::new();
            dead_pa.cspace.write().drain_all(|e| {
                if e.kind == CapKind::AddressSpace && e.object_id != dead_id {
                    ext_to_dec.push(e.object_id);
                } else if matches!(e.kind, CapKind::Frame | CapKind::DmaFrame) {
                    frames_to_release
                        .push((e.object_id, (e.extra as usize) / corgos_abi::vm::PAGE_SIZE));
                } else if e.kind == CapKind::Reply {
                    replies_to_abort.push(e.object_id);
                }
            });
            for rid in replies_to_abort {
                ipc::abort_reply_token(rid);
            }
            for target_id in ext_to_dec {
                dec_aspace_external_ref(target_id);
            }
            for (pa, pages) in frames_to_release {
                crate::mm::phys::release_owned_range(pa, pages);
            }
            let dead_jid = dead_pa.jail_id.load(Ordering::Acquire);
            let dead_bytes = dead_pa.jail_charged_bytes.swap(0, Ordering::AcqRel);
            if dead_jid != 0 && dead_bytes != 0 {
                crate::jail::release_mem(dead_jid, dead_bytes);
            }
            dead_pa.aspace.reclaim_exclusive_and_tables();
            drop(dead_pa);
            release_aspace_id(dead_id);
        }
    }

    if !still_waiting {
        let _ = DEAD_RESOURCES_PENDING.compare_exchange(
            pending,
            0,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

struct ReadyQueue {
    buf: [u32; MAX_THREADS],
    head: usize,
    tail: usize,
    len: usize,
}

impl ReadyQueue {
    const fn new() -> Self {
        Self {
            buf: [0; MAX_THREADS],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    fn push(&mut self, tid: u32) {
        if self.len >= MAX_THREADS {
            return;
        }
        for i in 0..self.len {
            if self.buf[(self.head + i) % MAX_THREADS] == tid {
                return;
            }
        }
        self.buf[self.tail] = tid;
        self.tail = (self.tail + 1) % MAX_THREADS;
        self.len += 1;
    }

    fn pop(&mut self) -> Option<u32> {
        if self.len == 0 {
            return None;
        }
        let tid = self.buf[self.head];
        self.head = (self.head + 1) % MAX_THREADS;
        self.len -= 1;
        Some(tid)
    }
}

#[derive(Clone, Copy)]
struct TimerEntry {
    tid: u32,
    deadline_ns: u64,
}

struct PerCpuSched {
    ready: ReadyQueue,
    timers: [TimerEntry; MAX_THREADS],
    timer_count: usize,
    slice_deadline_ns: u64,
}

impl PerCpuSched {
    const fn new() -> Self {
        Self {
            ready: ReadyQueue::new(),
            timers: [const {
                TimerEntry {
                    tid: 0,
                    deadline_ns: 0,
                }
            }; MAX_THREADS],
            timer_count: 0,
            slice_deadline_ns: 0,
        }
    }

    fn add_timer(&mut self, tid: u32, deadline_ns: u64) {
        for i in 0..self.timer_count {
            if self.timers[i].tid == tid {
                self.timers[i].deadline_ns = deadline_ns;
                return;
            }
        }
        // One entry per TID. Silently dropping a deadline strands the sleeper.
        self.timers[self.timer_count] = TimerEntry { tid, deadline_ns };
        self.timer_count += 1;
    }

    fn remove_timer(&mut self, tid: u32) {
        let mut i = 0;
        while i < self.timer_count {
            if self.timers[i].tid == tid {
                self.timer_count -= 1;
                self.timers[i] = self.timers[self.timer_count];
            } else {
                i += 1;
            }
        }
    }

    fn next_timer_deadline(&self) -> Option<u64> {
        let mut best: Option<u64> = None;
        for t in &self.timers[..self.timer_count] {
            let dl = t.deadline_ns;
            best = Some(best.map_or(dl, |b| b.min(dl)));
        }
        best
    }
}

/// Strictly per-CPU scheduler state (IRQ-safe & stall-checked against deadlocks).
static PER_CPU_SCHED: [CheckedIrqMutex<PerCpuSched>; MAX_CPUS] =
    [const { CheckedIrqMutex::new("PER_CPU_SCHED", PerCpuSched::new()) }; MAX_CPUS];

/// Initialize the calling CPU's idle thread (never leaves Ring 0 / EL1; halts when idle).
pub fn init_cpu_idle() {
    let cpu_id = current_cpu_id();
    let tid = reserve_tid().expect("No free tid for idle");
    let kstack_top = virt::map_guarded_kernel_stack(tid, KERNEL_STACK_PAGES)
        .expect("Failed to alloc guarded idle kernel stack");
    let mut t = Thread::new_empty(tid);
    t.state.store(STATE_RUNNING, Ordering::Release);
    t.home_cpu.store(cpu_id, Ordering::Release);
    t.running_on_cpu.store(cpu_id, Ordering::Release);
    t.is_idle = true;
    t.kstack_top = kstack_top;
    *THREADS[tid as usize].0.lock() = Some(Arc::new(t));

    let cpu = current_cpu();
    cpu.idle_tid.store(tid, Ordering::Release);
    cpu.current_tid.store(tid, Ordering::Release);
    cpu.kernel_rsp.store(kstack_top, Ordering::Release);
}

/// Spawn a new userspace thread in `aspace_id`, pinned initially to `target_cpu`.
pub fn spawn_user_thread(
    aspace_id: u64,
    entry_va: u64,
    user_sp: u64,
    arg0: u64,
    target_cpu: u32,
) -> Result<u32, SysError> {
    reap_dead_resources();
    let tid = reserve_tid().ok_or(SysError::OutOfMemory)?;
    let kstack_top = match virt::map_guarded_kernel_stack(tid, KERNEL_STACK_PAGES) {
        Ok(top) => top,
        Err(e) => {
            release_tid(tid);
            return Err(e);
        }
    };

    let mut t = Thread::new_empty(tid);
    t.state.store(STATE_RUNNABLE, Ordering::Release);
    t.home_cpu
        .store(crate::percpu::online_target(target_cpu), Ordering::Release);
    t.aspace_id = aspace_id;
    t.is_user = true;
    t.kstack_top = kstack_top;
    *t.trap_frame.get_mut() = TrapFrame::new_user(entry_va, user_sp, arg0);
    *t.kctx.get_mut() = KernelContext::new_for_thread(
        user_thread_trampoline as *const () as usize as u64,
        kstack_top,
    );

    let aspace_jail = with_aspace(aspace_id, |pa| pa.jail_id.load(Ordering::Acquire));
    t.jail_id.store(aspace_jail, Ordering::Release);
    *THREADS[tid as usize].0.lock() = Some(Arc::new(t));

    // Populate self capabilities and increment `active_threads`/`live_threads` before making runnable.
    with_aspace(aspace_id, |pa| {
        pa.active_threads.fetch_add(1, Ordering::AcqRel);
        pa.live_threads.fetch_add(1, Ordering::AcqRel);
        let mut cs = pa.cspace.write();
        if cs.get_any(CAP_SELF_ASPACE).is_err() {
            let _ = cs.insert_at(
                CAP_SELF_ASPACE,
                CapEntry {
                    kind: CapKind::AddressSpace,
                    rights: CapRights::all(),
                    object_id: aspace_id,
                    badge: 0,
                    extra: 0,
                    generation: 0,
                    parent_gen: 0,
                },
            );
        }
        let _ = cs.insert_at(
            CAP_SELF_THREAD,
            CapEntry {
                kind: CapKind::Thread,
                rights: CapRights::all(),
                object_id: tid as u64,
                badge: 0,
                extra: 0,
                generation: 0,
                parent_gen: 0,
            },
        );
        if cs.get_any(CAP_PERF_READER).is_err() {
            let _ = cs.insert_at(
                CAP_PERF_READER,
                CapEntry {
                    kind: CapKind::PerfReader,
                    rights: CapRights::READ,
                    object_id: 0,
                    badge: 0,
                    extra: 0,
                    generation: 0,
                    parent_gen: 0,
                },
            );
        }
    });

    wake_thread(tid);
    Ok(tid)
}

/// Spawn a sibling userspace thread sharing `aspace_id` (for Linux `clone(CLONE_VM | CLONE_THREAD)`),
/// cloning `parent_tf` with return register 0, custom `child_sp`, and private `child_tls`.
pub fn spawn_cloned_thread(
    aspace_id: u64,
    parent_tf: &TrapFrame,
    child_sp: u64,
    child_tls: u64,
    target_cpu: u32,
) -> Result<u32, SysError> {
    reap_dead_resources();
    let tid = reserve_tid().ok_or(SysError::OutOfMemory)?;
    let kstack_top = match virt::map_guarded_kernel_stack(tid, KERNEL_STACK_PAGES) {
        Ok(top) => top,
        Err(e) => {
            release_tid(tid);
            return Err(e);
        }
    };

    let mut child_tf = parent_tf.clone_for_fork_child();
    if child_sp != 0 {
        #[cfg(target_arch = "x86_64")]
        {
            child_tf.rsp = child_sp;
        }
        #[cfg(target_arch = "aarch64")]
        {
            child_tf.sp_el0 = child_sp;
        }
    }
    #[cfg(target_arch = "aarch64")]
    if child_tls != 0 {
        child_tf.tpidr_el0 = child_tls;
    }

    let mut t = Thread::new_empty(tid);
    t.state.store(STATE_RUNNABLE, Ordering::Release);
    t.home_cpu
        .store(crate::percpu::online_target(target_cpu), Ordering::Release);
    t.aspace_id = aspace_id;
    t.is_user = true;
    t.kstack_top = kstack_top;
    t.user_tls.store(child_tls, Ordering::Release);
    *t.trap_frame.get_mut() = child_tf;
    *t.kctx.get_mut() = KernelContext::new_for_thread(
        user_thread_trampoline as *const () as usize as u64,
        kstack_top,
    );

    let aspace_jail = with_aspace(aspace_id, |pa| pa.jail_id.load(Ordering::Acquire));
    t.jail_id.store(aspace_jail, Ordering::Release);
    *THREADS[tid as usize].0.lock() = Some(Arc::new(t));
    with_aspace(aspace_id, |pa| {
        pa.active_threads.fetch_add(1, Ordering::AcqRel);
        pa.live_threads.fetch_add(1, Ordering::AcqRel);
    });
    wake_thread(tid);
    Ok(tid)
}

pub fn try_resolve_user_cow_fault(fault_va: u64) -> virt::CowFaultResult {
    let tid = current_tid();
    let Some(t) = get_thread(tid) else {
        return virt::CowFaultResult::NotCow;
    };
    if !t.is_user || t.aspace_id == 0 {
        return virt::CowFaultResult::NotCow;
    }
    try_with_aspace(t.aspace_id, |pa| pa.aspace.resolve_cow_fault(fault_va))
        .unwrap_or(virt::CowFaultResult::NotCow)
}

/// Convert an architectural `TrapFrame` into a portable Linux `elf_gregset_t` snapshot.
pub fn build_fault_snapshot(
    tf: &TrapFrame,
    tid: u32,
    tls_base: u64,
    signal: i32,
    fault_addr: u64,
    is_oom: bool,
) -> FaultCoreSnapshot {
    let mut snap = FaultCoreSnapshot {
        arch: crate::boot_info_snapshot().arch,
        signal,
        tid,
        flags: FAULT_FLAG_HAS_REGS | if is_oom { FAULT_FLAG_OOM } else { 0 },
        fault_addr,
        fault_pc: 0,
        fault_sp: 0,
        tls_base,
        reg_count: 0,
        _pad: 0,
        gprs: [0; corgos_abi::crash::FAULT_GPRS_MAX],
    };
    #[cfg(target_arch = "x86_64")]
    {
        snap.fault_pc = tf.rip;
        snap.fault_sp = tf.rsp;
        snap.reg_count = 27;
        snap.gprs[0] = tf.r15;
        snap.gprs[1] = tf.r14;
        snap.gprs[2] = tf.r13;
        snap.gprs[3] = tf.r12;
        snap.gprs[4] = tf.rbp;
        snap.gprs[5] = tf.rbx;
        snap.gprs[6] = tf.r11;
        snap.gprs[7] = tf.r10;
        snap.gprs[8] = tf.r9;
        snap.gprs[9] = tf.r8;
        snap.gprs[10] = tf.rax;
        snap.gprs[11] = tf.rcx;
        snap.gprs[12] = tf.rdx;
        snap.gprs[13] = tf.rsi;
        snap.gprs[14] = tf.rdi;
        snap.gprs[15] = tf.rax; // orig_rax
        snap.gprs[16] = tf.rip;
        snap.gprs[17] = tf.cs;
        snap.gprs[18] = tf.rflags;
        snap.gprs[19] = tf.rsp;
        snap.gprs[20] = tf.ss;
        snap.gprs[21] = tls_base; // fs_base
        snap.gprs[22] = 0; // gs_base
        snap.gprs[23] = crate::arch::x86_64::USER_DS; // ds
        snap.gprs[24] = crate::arch::x86_64::USER_DS; // es
        snap.gprs[25] = 0; // fs
        snap.gprs[26] = 0; // gs
    }
    #[cfg(target_arch = "aarch64")]
    {
        snap.fault_pc = tf.elr_el1;
        snap.fault_sp = tf.sp_el0;
        snap.reg_count = 34;
        snap.gprs[..31].copy_from_slice(&tf.x);
        snap.gprs[31] = tf.sp_el0;
        snap.gprs[32] = tf.elr_el1;
        snap.gprs[33] = tf.spsr_el1;
        if snap.tls_base == 0 {
            snap.tls_base = tf.tpidr_el0;
        }
    }
    snap
}

/// Return the captured `FaultCoreSnapshot` for `aspace_id`, falling back to a live thread's
/// saved `TrapFrame` when dumping core on an external signal (`kill -ABRT`/`-QUIT`).
pub fn inspect_aspace_regs(aspace_id: u64) -> Result<FaultCoreSnapshot, SysError> {
    let (stored, default_tls) = try_with_aspace(aspace_id, |pa| {
        (
            *pa.fault_snapshot.lock(),
            pa.user_tls.load(Ordering::Acquire),
        )
    })
    .ok_or(SysError::InvalidCap)?;
    if (stored.flags & FAULT_FLAG_HAS_REGS) != 0 {
        return Ok(stored);
    }
    for (tid, slot_lock) in THREADS.iter().enumerate().skip(1) {
        let slot = slot_lock.0.lock();
        if let Some(t) = slot.as_ref() {
            if !t.is_idle
                && t.is_user
                && t.aspace_id == aspace_id
                && t.state.load(Ordering::Acquire) != STATE_DEAD
            {
                let t_tls = t.user_tls.load(Ordering::Acquire);
                let eff_tls = if t_tls != 0 { t_tls } else { default_tls };
                // SAFETY: Reading a best-effort copy of the target thread's `TrapFrame` while holding
                // its `THREADS` slot lock produces a snapshot of the thread's most recent trap/syscall state.
                let tf = unsafe { *t.trap_frame.get() };
                return Ok(build_fault_snapshot(&tf, tid as u32, eff_tls, 0, 0, false));
            }
        }
    }
    Ok(stored)
}

pub fn set_thread_tls(tid: u32, tls: u64) {
    if let Some(t) = get_thread(tid) {
        t.user_tls.store(tls, Ordering::Release);
    }
}

pub fn get_thread_tls(tid: u32) -> u64 {
    get_thread(tid).map_or(0, |t| t.user_tls.load(Ordering::Acquire))
}

pub fn save_thread_reflected_tf(tid: u32, tf: TrapFrame) {
    if let Some(t) = get_thread(tid) {
        *t.reflected_tf.lock() = tf;
    }
}

pub fn get_thread_reflected_tf(tid: u32) -> Option<TrapFrame> {
    get_thread(tid).map(|t| *t.reflected_tf.lock())
}

/// Spawn a forked userspace thread with an exact copy of the parent's `TrapFrame`
/// except return value register set to `0` (POSIX `fork()` child returns 0).
pub fn spawn_forked_thread(
    child_aspace_id: u64,
    parent_tf: &TrapFrame,
    target_cpu: u32,
) -> Result<u32, SysError> {
    reap_dead_resources();
    let tid = reserve_tid().ok_or(SysError::OutOfMemory)?;
    let kstack_top = match virt::map_guarded_kernel_stack(tid, KERNEL_STACK_PAGES) {
        Ok(top) => top,
        Err(e) => {
            release_tid(tid);
            return Err(e);
        }
    };

    let mut t = Thread::new_empty(tid);
    t.state.store(STATE_RUNNABLE, Ordering::Release);
    t.home_cpu
        .store(crate::percpu::online_target(target_cpu), Ordering::Release);
    t.aspace_id = child_aspace_id;
    t.is_user = true;
    t.kstack_top = kstack_top;
    *t.trap_frame.get_mut() = parent_tf.clone_for_fork_child();
    let fp_irq = crate::arch::irq_save_disable();
    // SAFETY: IRQs are disabled and `t` is freshly constructed and exclusively owned on this CPU.
    unsafe {
        crate::arch::save_fp_state(t.fp_state.get());
    }
    crate::arch::irq_restore(fp_irq);
    let (inherited_tls, inherited_jail) = with_aspace(child_aspace_id, |pa| {
        (
            pa.user_tls.load(Ordering::Acquire),
            pa.jail_id.load(Ordering::Acquire),
        )
    });
    t.user_tls.store(inherited_tls, Ordering::Release);
    t.jail_id.store(inherited_jail, Ordering::Release);
    *t.kctx.get_mut() = KernelContext::new_for_thread(
        user_thread_trampoline as *const () as usize as u64,
        kstack_top,
    );

    *THREADS[tid as usize].0.lock() = Some(Arc::new(t));

    with_aspace(child_aspace_id, |pa| {
        pa.active_threads.fetch_add(1, Ordering::AcqRel);
        pa.live_threads.fetch_add(1, Ordering::AcqRel);
        let mut cs = pa.cspace.write();
        let _ = cs.insert_at(
            CAP_SELF_ASPACE,
            CapEntry {
                kind: CapKind::AddressSpace,
                rights: CapRights::all(),
                object_id: child_aspace_id,
                badge: 0,
                extra: 0,
                generation: 0,
                parent_gen: 0,
            },
        );
        let _ = cs.insert_at(
            CAP_SELF_THREAD,
            CapEntry {
                kind: CapKind::Thread,
                rights: CapRights::all(),
                object_id: tid as u64,
                badge: 0,
                extra: 0,
                generation: 0,
                parent_gen: 0,
            },
        );
    });

    wake_thread(tid);
    Ok(tid)
}

/// Complete the handoff after `switch_context`: mark the previous thread as no longer running on
/// any CPU stack so `reap_dead_resources()` may safely unmap its kernel stack if it is `STATE_DEAD`.
fn finish_context_switch() {
    let prev_tid = current_cpu().prev_switched_tid.swap(0, Ordering::AcqRel);
    if prev_tid != 0 {
        if let Some(prev) = get_thread(prev_tid) {
            prev.running_on_cpu.store(NO_CPU, Ordering::Release);
        }
    }
}

extern "C" fn user_thread_trampoline() -> ! {
    finish_context_switch();
    let tid = current_tid();
    let t = require_thread(tid);
    if t.killed.load(Ordering::Acquire) {
        drop(t);
        exit_current_thread();
    }
    let cpu = current_cpu();
    let prev_lazy = cpu.lazy_aspace_id.load(Ordering::Relaxed);
    if prev_lazy != 0 && prev_lazy != t.aspace_id {
        let _ = try_with_aspace(prev_lazy, |pa| pa.aspace.deactivate());
    }
    let (tls, clo, chi, has_p) = with_aspace(t.aspace_id, |pa| {
        if prev_lazy != t.aspace_id {
            pa.aspace.activate();
        }
        let t_tls = t.user_tls.load(Ordering::Acquire);
        let eff_tls = if t_tls != 0 {
            t_tls
        } else {
            pa.user_tls.load(Ordering::Acquire)
        };
        (
            eff_tls,
            pa.comm_lo.load(Ordering::Relaxed),
            pa.comm_hi.load(Ordering::Relaxed),
            pa.personality_ep.load(Ordering::Acquire) != 0,
        )
    });
    cpu.lazy_aspace_id.store(t.aspace_id, Ordering::Relaxed);
    cpu.lazy_comm_lo.store(clo, Ordering::Relaxed);
    cpu.lazy_comm_hi.store(chi, Ordering::Relaxed);
    cpu.lazy_has_personality.store(has_p, Ordering::Relaxed);
    cpu.current_aspace_id.store(t.aspace_id, Ordering::Relaxed);
    cpu.current_comm_lo.store(clo, Ordering::Relaxed);
    cpu.current_comm_hi.store(chi, Ordering::Relaxed);
    cpu.current_has_personality.store(has_p, Ordering::Relaxed);
    if tls != 0 {
        crate::arch::set_user_tls(tls);
    }
    cpu.kernel_rsp.store(t.kstack_top, Ordering::Release);
    crate::arch::set_kernel_stack_for_cpu(t.kstack_top);
    t.last_run_ns
        .store(crate::arch::monotonic_ns(), Ordering::Release);
    // Copy TrapFrame onto this thread's stack, restore FP/SIMD state, and drop
    // `Arc<Thread>` before entering EL0/Ring3 so the thread holds no extra `Arc` references.
    // SAFETY: IRQs remain disabled until `enter_userspace`; this CPU exclusively owns `t.trap_frame` & `t.fp_state`.
    #[cfg_attr(not(target_arch = "aarch64"), allow(unused_mut))]
    let mut tf_copy = unsafe {
        crate::arch::restore_fp_state(t.fp_state.get() as *const FpState);
        *t.trap_frame.get()
    };
    #[cfg(target_arch = "aarch64")]
    if tls != 0 {
        tf_copy.tpidr_el0 = tls;
    }
    drop(t);
    // SAFETY: `tf_copy` is a valid userspace trap frame constructed by `TrapFrame::new_user`/`clone_for_fork_child`.
    unsafe { crate::arch::enter_userspace(&tf_copy) }
}

#[inline]
pub fn current_tid() -> u32 {
    current_cpu().current_tid.load(Ordering::Acquire)
}

#[inline]
pub fn current_aspace_id() -> u64 {
    let id = current_cpu().current_aspace_id.load(Ordering::Relaxed);
    if id != 0 {
        id
    } else {
        require_thread(current_tid()).aspace_id
    }
}

pub fn current_trap_frame() -> TrapFrame {
    let t = require_thread(current_tid());
    // SAFETY: Current CPU exclusively accesses its own running thread's `trap_frame`.
    unsafe { *t.trap_frame.get() }
}

pub fn save_current_trap_frame(tf: &TrapFrame) {
    let t = require_thread(current_tid());
    // SAFETY: Current CPU exclusively mutates its own running thread's `trap_frame`.
    unsafe {
        *t.trap_frame.get() = *tf;
    }
}

pub fn set_thread_affinity(tid: u32, cpu_id: u32) -> Result<(), SysError> {
    if cpu_id >= total_cpus() || !cpu_by_id(cpu_id).online.load(Ordering::Acquire) {
        return Err(SysError::InvalidArg);
    }
    let t = get_thread(tid).ok_or(SysError::NotFound)?;
    t.home_cpu.store(cpu_id, Ordering::Release);
    Ok(())
}

pub fn prepare_block(tid: u32) {
    let t = require_thread(tid);
    t.wake_pending.store(0, Ordering::Release);
    t.state.store(STATE_PREP_BLOCK, Ordering::Release);
}

pub fn cancel_block(tid: u32) {
    let t = require_thread(tid);
    t.state.store(STATE_RUNNING, Ordering::Release);
}

pub fn commit_block(deadline_ns: Option<u64>) {
    let irq = crate::arch::irq_save_disable();
    let tid = current_tid();
    let t = require_thread(tid);

    t.state.store(STATE_BLOCKED, Ordering::Release);
    core::sync::atomic::fence(Ordering::SeqCst);
    // Cancellation can race prepare_block clearing a previous wake.
    if t.killed.load(Ordering::Acquire)
        || t.wake_pending
            .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        t.state.store(STATE_RUNNING, Ordering::Release);
        drop(t);
        crate::arch::irq_restore(irq);
        return;
    }

    if let Some(dl) = deadline_ns {
        t.sleep_deadline_ns.store(dl, Ordering::Release);
        PER_CPU_SCHED[current_cpu_id() as usize]
            .lock()
            .add_timer(tid, dl);
    }
    drop(t);
    schedule_locked(true);
    crate::arch::irq_restore(irq);
}

/// Wake a thread on its home CPU (locally if same CPU, else lock-free MPSC inbox + targeted IPI).
pub fn wake_thread(tid: u32) {
    let Some(t) = get_thread(tid) else {
        return;
    };
    t.wake_pending.store(1, Ordering::Release);
    core::sync::atomic::fence(Ordering::SeqCst);
    let prev = t.state.swap(STATE_RUNNABLE, Ordering::AcqRel);
    if prev == STATE_DEAD || prev == STATE_FREE {
        t.state.store(prev, Ordering::Release);
        return;
    }
    let target_cpu = t.home_cpu.load(Ordering::Acquire);
    drop(t);
    let my_cpu = current_cpu_id();
    if target_cpu == my_cpu {
        let irq = crate::arch::irq_save_disable();
        let mut s = PER_CPU_SCHED[my_cpu as usize].lock();
        s.remove_timer(tid);
        if tid != current_tid() {
            s.ready.push(tid);
        }
        drop(s);
        current_cpu().need_resched.store(true, Ordering::Release);
        crate::arch::irq_restore(irq);
    } else {
        let dst = cpu_by_id(target_cpu);
        let word = (tid as usize) / 64;
        let bit = 1u64 << ((tid as usize) % 64);
        // Wait-free atomic wake_bitmap: one bit per TID so wakeups cannot overflow under IPI load.
        dst.wake_bitmap[word].fetch_or(bit, Ordering::AcqRel);
        // SeqCst fence pairs with the idle loop's `is_idle.store(true); fence(SeqCst); has_pending_wakes()`
        // check to avoid lost wakeups; `swap(false)` coalesces concurrent wakeups into a single IPI.
        core::sync::atomic::fence(Ordering::SeqCst);
        if dst.is_idle.swap(false, Ordering::AcqRel) {
            crate::arch::send_resched_ipi(target_cpu);
        }
    }
}

pub fn is_current_killed() -> bool {
    get_thread(current_tid()).is_some_and(|t| t.killed.load(Ordering::Acquire))
}

/// Block the current user thread while its address space is job-control stopped
/// (`SIGSTOP` / `SIGTSTP`), resuming immediately on `continue_aspace` (`SIGCONT`)
/// or exiting on `kill_aspace`.
pub fn block_while_stopped() {
    let tid = current_tid();
    if tid == current_cpu().idle_tid.load(Ordering::Acquire) {
        return;
    }
    loop {
        let (is_stopped, is_killed) = get_thread(tid).map_or((false, false), |t| {
            (
                t.stopped.load(Ordering::Acquire),
                t.killed.load(Ordering::Acquire),
            )
        });
        if is_killed {
            exit_current_thread();
        }
        if !is_stopped {
            return;
        }
        if let Some(t) = get_thread(tid) {
            t.parked_stopped.store(true, Ordering::Release);
        }
        prepare_block(tid);
        core::sync::atomic::fence(Ordering::SeqCst);
        let still = get_thread(tid).is_some_and(|t| {
            t.stopped.load(Ordering::Acquire) && !t.killed.load(Ordering::Acquire)
        });
        if !still {
            cancel_block(tid);
            if let Some(t) = get_thread(tid) {
                t.parked_stopped.store(false, Ordering::Release);
            }
            continue;
        }
        commit_block(None);
        if let Some(t) = get_thread(tid) {
            t.parked_stopped.store(false, Ordering::Release);
        }
    }
}

/// Suspend all live user threads belonging to `target_aspace_id` (`SIGSTOP`/`SIGTSTP`).
/// Threads running on any CPU receive a reschedule IPI and park inside `block_while_stopped()`.
pub fn stop_aspace(target_aspace_id: u64) -> u32 {
    if target_aspace_id == 0 {
        return 0;
    }
    let mut targets: Vec<(u32, u32)> = Vec::new();
    for (tid, slot_lock) in THREADS.iter().enumerate().skip(1) {
        let slot = slot_lock.0.lock();
        if let Some(t) = slot.as_ref() {
            if !t.is_idle
                && t.aspace_id == target_aspace_id
                && t.state.load(Ordering::Acquire) != STATE_DEAD
            {
                t.stopped.store(true, Ordering::Release);
                let run_cpu = t.running_on_cpu.load(Ordering::Acquire);
                targets.push((tid as u32, run_cpu));
            }
        }
    }
    let my_cpu = current_cpu_id();
    for &(_tid, run_cpu) in &targets {
        if run_cpu != NO_CPU && run_cpu < total_cpus() {
            if run_cpu == my_cpu {
                current_cpu().need_resched.store(true, Ordering::Release);
            } else {
                cpu_by_id(run_cpu).need_resched.store(true, Ordering::Release);
                crate::arch::send_resched_ipi(run_cpu);
            }
        }
    }
    targets.len() as u32
}

/// Resume all job-control stopped user threads belonging to `target_aspace_id` (`SIGCONT`).
pub fn continue_aspace(target_aspace_id: u64) -> u32 {
    if target_aspace_id == 0 {
        return 0;
    }
    let mut to_wake: Vec<u32> = Vec::new();
    let mut count = 0u32;
    for (tid, slot_lock) in THREADS.iter().enumerate().skip(1) {
        let slot = slot_lock.0.lock();
        if let Some(t) = slot.as_ref() {
            if !t.is_idle
                && t.aspace_id == target_aspace_id
                && t.state.load(Ordering::Acquire) != STATE_DEAD
            {
                t.stopped.store(false, Ordering::Release);
                core::sync::atomic::fence(Ordering::SeqCst);
                if t.parked_stopped.load(Ordering::Acquire) {
                    to_wake.push(tid as u32);
                }
                count += 1;
            }
        }
    }
    for tid in to_wake {
        wake_thread(tid);
    }
    count
}

/// Forcibly mark every live user thread belonging to `target_aspace_id` as killed, scrub any
/// blocked IPC/notification wait registrations, wake blocked threads so they unwind on
/// their own stacks, and send reschedule IPIs to any CPU actively executing them.
pub fn kill_aspace(target_aspace_id: u64) -> u32 {
    kill_aspace_except(target_aspace_id, None)
}

fn kill_aspace_except(target_aspace_id: u64, except: Option<u32>) -> u32 {
    if target_aspace_id == 0 {
        return 0;
    }
    let _ = try_with_aspace(target_aspace_id, |pa| {
        let _ = pa.last_exit_code.compare_exchange(
            0,
            128 + corgos_abi::posix::SIGKILL,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    });
    let mut victims = Vec::new();
    for (tid, slot_lock) in THREADS.iter().enumerate().skip(1) {
        if Some(tid as u32) == except {
            continue;
        }
        let slot = slot_lock.0.lock();
        if let Some(t) = slot.as_ref() {
            if !t.is_idle
                && t.aspace_id == target_aspace_id
                && t.state.load(Ordering::Acquire) != STATE_DEAD
            {
                t.stopped.store(false, Ordering::Release);
                t.killed.store(true, Ordering::Release);
                t.ipc_done.store(true, Ordering::Release);
                let run_cpu = t.running_on_cpu.load(Ordering::Acquire);
                victims.push((tid as u32, run_cpu, Arc::clone(t)));
            }
        }
    }
    let my_cpu = current_cpu_id();
    for &(tid, run_cpu, _) in &victims {
        ipc::cancel_thread_waiters(tid);
        wake_thread(tid);
        if run_cpu != NO_CPU && run_cpu < total_cpus() {
            if run_cpu == my_cpu {
                current_cpu().need_resched.store(true, Ordering::Release);
            } else {
                cpu_by_id(run_cpu).need_resched.store(true, Ordering::Release);
                crate::arch::send_resched_ipi(run_cpu);
            }
        }
    }
    victims.len() as u32
}

pub fn sleep_ns(duration_ns: u64) {
    let dl = crate::arch::monotonic_ns().saturating_add(duration_ns);
    let tid = current_tid();
    while crate::arch::monotonic_ns() < dl {
        if is_current_killed() {
            break;
        }
        prepare_block(tid);
        if crate::arch::monotonic_ns() >= dl || is_current_killed() {
            cancel_block(tid);
            break;
        }
        commit_block(Some(dl));
    }
}

pub fn yield_now() {
    let irq = crate::arch::irq_save_disable();
    let tid = current_tid();
    let is_idle = {
        let t = require_thread(tid);
        if !t.is_idle {
            t.state.store(STATE_RUNNABLE, Ordering::Release);
        }
        t.is_idle
    };
    if !is_idle {
        PER_CPU_SCHED[current_cpu_id() as usize]
            .lock()
            .ready
            .push(tid);
    }
    schedule_locked(false);
    crate::arch::irq_restore(irq);
}

/// Capture fault registers into `ProcessAspace::fault_snapshot` and notify any bound fault or
/// personality endpoint (`posixd`) when a userspace thread terminates due to a hardware fault
/// or physical CoW/demand-zero OOM, so `posixd` can log, write an ELF64 core dump, and wake `wait4`.
pub fn exit_faulted_user_thread(
    tf: &TrapFrame,
    signal: i32,
    fault_addr: u64,
    is_oom: bool,
) -> ! {
    let aspace_id = current_aspace_id();
    let tid = current_tid();
    if signal == corgos_abi::posix::SIGSYS
        && with_aspace(aspace_id, |pa| pa.live_threads.load(Ordering::Acquire) > 1)
    {
        // Leave this thread alive to publish the fault before its normal exit.
        kill_aspace_except(aspace_id, Some(tid));
    }
    let t_tls = get_thread_tls(tid);
    let (ep, badge) = with_aspace(aspace_id, |pa| {
        let eff_tls = if t_tls != 0 {
            t_tls
        } else {
            pa.user_tls.load(Ordering::Acquire)
        };
        let snap = build_fault_snapshot(tf, tid, eff_tls, signal, fault_addr, is_oom);
        *pa.fault_snapshot.lock() = snap;
        let f_ep = pa.fault_ep.load(Ordering::Acquire);
        if f_ep != 0 {
            (f_ep, pa.fault_badge.load(Ordering::Acquire))
        } else {
            (
                pa.personality_ep.load(Ordering::Acquire),
                pa.personality_badge.load(Ordering::Acquire),
            )
        }
    });
    let flags = FAULT_FLAG_HAS_REGS | if is_oom { FAULT_FLAG_OOM } else { 0 };
    if ep != 0 {
        let full_badge = (badge & 0xFFFF_FFFF) | ((tid as u64) << 32);
        crate::ipc::endpoint_notify_fault(ep, full_badge, 128 + signal, fault_addr, flags);
    }
    exit_current_thread_with_code(Some(128 + signal))
}

pub fn exit_current_thread() -> ! {
    exit_current_thread_with_code(None)
}

/// Terminate the current thread, recording an optional exit status. When the final live thread
/// of a `ProcessAspace` exits, immediately aborts all pending `CapKind::Reply` caps held by
/// that address space, triggers a kernel panic if root `/init` exited, and signals any
/// registered `exit_watch_notif` supervisor.
pub fn exit_current_thread_with_code(exit_code: Option<i32>) -> ! {
    let tid = current_tid();
    let aspace_id = get_thread(tid).map_or(0, |t| t.aspace_id);
    if aspace_id != 0 {
        let final_exit = try_with_aspace(aspace_id, |pa| {
            if let Some(code) = exit_code {
                pa.last_exit_code.store(code, Ordering::Release);
            }
            let prev_live = pa.live_threads.fetch_sub(1, Ordering::AcqRel);
            if prev_live == 1 {
                pa.exited.store(true, Ordering::Release);
                let mut replies = Vec::new();
                pa.cspace.write().drain_replies(|rid| replies.push(rid));
                core::sync::atomic::fence(Ordering::SeqCst);
                let notif = pa.exit_watch_notif.load(Ordering::Acquire);
                let badge = pa.exit_watch_badge.load(Ordering::Acquire);
                let code = pa.last_exit_code.load(Ordering::Acquire);
                Some((replies, notif, badge, code))
            } else {
                None
            }
        })
        .flatten();

        if let Some((replies, notif, badge, code)) = final_exit {
            for rid in replies {
                ipc::abort_reply_token(rid);
            }
            if aspace_role(aspace_id) == SyscallRole::Init {
                crate::crash::record_crash(
                    CrashKind::InitExited,
                    b"init",
                    code,
                    0,
                    b"root /init supervisor exited unexpectedly",
                );
                panic!("root /init supervisor exited unexpectedly (code={code})");
            }
            if notif != 0 {
                ipc::notification_signal(notif, badge);
            }
        }
    }

    let irq = crate::arch::irq_save_disable();
    {
        let t = require_thread(tid);
        t.state.store(STATE_DEAD, Ordering::Release);
        // Drop `Arc<Thread>` before switching off this dead stack so `strong_count` can reach 1.
    }
    DEAD_RESOURCES_PENDING.fetch_add(1, Ordering::Release);
    schedule_locked(false);
    crate::arch::irq_restore(irq);
    loop {
        crate::arch::cpu_idle_halt();
    }
}

/// Drain current CPU's wait-free wake bitmap and lock-free MPSC control inbox.
pub fn drain_local_inbox() {
    acknowledge_stacks();
    let cpu = current_cpu();
    let my_cpu = cpu.cpu_id as usize;
    let cur = current_tid();

    // 1. Drain wait-free cross-CPU wakeup bitmap.
    let mut cur_woken = false;
    for w in 0..crate::percpu::WAKE_BITMAP_WORDS {
        let mut bits = cpu.wake_bitmap[w].swap(0, Ordering::AcqRel);
        if bits != 0 {
            let mut s = PER_CPU_SCHED[my_cpu].lock();
            while bits != 0 {
                let b = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let tid = (w * 64 + b) as u32;
                s.remove_timer(tid);
                if tid != cur {
                    s.ready.push(tid);
                } else {
                    cur_woken = true;
                }
            }
            drop(s);
            cpu.need_resched.store(true, Ordering::Release);
        }
    }
    if cur_woken {
        if let Some(t) = get_thread(cur) {
            t.wake_pending.store(1, Ordering::Release);
        }
    }

    // 2. Drain lock-free MPSC control inbox (TLB shootdowns & legacy WakeThread).
    while let Some(msg) = cpu.inbox.pop() {
        match msg {
            CrossCpuMsg::None => {}
            CrossCpuMsg::WakeThread(tid) => {
                let mut s = PER_CPU_SCHED[my_cpu].lock();
                s.remove_timer(tid);
                if tid != cur {
                    s.ready.push(tid);
                } else if let Some(t) = get_thread(tid) {
                    t.wake_pending.store(1, Ordering::Release);
                }
                cpu.need_resched.store(true, Ordering::Release);
            }
            CrossCpuMsg::TlbShootdown { asid, va } => {
                crate::arch::flush_tlb_page(va, asid);
                cpu.tlb_ack_seq.fetch_add(1, Ordering::Release);
            }
            CrossCpuMsg::TlbShootdownAll { asid: _ } => {
                crate::arch::flush_tlb_all();
                cpu.tlb_ack_seq.fetch_add(1, Ordering::Release);
            }
            CrossCpuMsg::DropLazyAspace(target_id) => {
                if cpu.current_aspace_id.load(Ordering::Relaxed) != target_id
                    && cpu.lazy_aspace_id.load(Ordering::Relaxed) == target_id
                {
                    let _ = try_with_aspace(target_id, |pa| pa.aspace.deactivate());
                    cpu.lazy_aspace_id.store(0, Ordering::Relaxed);
                    cpu.lazy_comm_lo.store(0, Ordering::Relaxed);
                    cpu.lazy_comm_hi.store(0, Ordering::Relaxed);
                    cpu.lazy_has_personality.store(false, Ordering::Relaxed);
                }
            }
            CrossCpuMsg::RearmProfileTimer => {
                if !cpu.is_idle.load(Ordering::Relaxed) {
                    if let Some(p_ns) = perf::profile_period_ns() {
                        let now = crate::arch::monotonic_ns();
                        let next_perf = cpu.perf.next_sample_ns.load(Ordering::Acquire);
                        let next_dl = PER_CPU_SCHED[my_cpu]
                            .lock()
                            .next_timer_deadline()
                            .map_or(next_perf, |t| t.min(next_perf))
                            .min(now.saturating_add(p_ns));
                        program_timer_cached(cpu, now, next_dl);
                    }
                }
            }
            CrossCpuMsg::Halt => {
                crate::arch::irq_disable();
                loop {
                    crate::arch::cpu_idle_halt();
                }
            }
        }
    }
}

/// Program the local hardware one-shot timer only when `deadline_ns` actually differs from
/// the currently armed deadline, eliminating millions of redundant LAPIC MMIO writes/VM exits
/// on high-frequency context switches and idle entries.
#[inline]
fn program_timer_cached(cpu: &crate::percpu::CpuLocal, now_ns: u64, deadline_ns: u64) {
    let cur = cpu.programmed_timer_deadline_ns.load(Ordering::Relaxed);
    if cur == deadline_ns && cur > now_ns {
        return;
    }
    cpu.programmed_timer_deadline_ns
        .store(deadline_ns, Ordering::Relaxed);
    crate::arch::timer_program_deadline_ns(deadline_ns);
}

/// Immediately shorten the current CPU's hardware timer deadline to begin sampling within one period.
pub fn rearm_local_timer_for_profile(now_ns: u64, period_ns: u64) {
    let irq = crate::arch::irq_save_disable();
    let cpu = current_cpu();
    let my_cpu = cpu.cpu_id as usize;
    let next_perf = cpu.perf.next_sample_ns.load(Ordering::Acquire);
    let next_dl = PER_CPU_SCHED[my_cpu]
        .lock()
        .next_timer_deadline()
        .map_or(next_perf, |t| t.min(next_perf))
        .min(now_ns.saturating_add(period_ns));
    program_timer_cached(cpu, now_ns, next_dl);
    crate::arch::irq_restore(irq);
}

/// Label a `ProcessAspace` with a compact 16-byte executable basename for lock-free profiling.
pub fn set_aspace_name(aspace_id: u64, comm_lo: u64, comm_hi: u64) {
    let _ = try_with_aspace(aspace_id, |pa| {
        pa.comm_lo.store(comm_lo, Ordering::Release);
        pa.comm_hi.store(comm_hi, Ordering::Release);
    });
    let cpu = current_cpu();
    if cpu.current_aspace_id.load(Ordering::Relaxed) == aspace_id {
        cpu.current_comm_lo.store(comm_lo, Ordering::Relaxed);
        cpu.current_comm_hi.store(comm_hi, Ordering::Relaxed);
    }
    if cpu.lazy_aspace_id.load(Ordering::Relaxed) == aspace_id {
        cpu.lazy_comm_lo.store(comm_lo, Ordering::Relaxed);
        cpu.lazy_comm_hi.store(comm_hi, Ordering::Relaxed);
    }
}

/// Local timer ISR entry on each CPU: periodic perf sample + stack profiler + local timers + quantum check.
pub fn on_local_timer_irq(tf: &TrapFrame, from_user: bool) {
    let now = crate::arch::monotonic_ns();
    current_cpu()
        .programmed_timer_deadline_ns
        .store(0, Ordering::Relaxed);
    let next_perf = perf::sample_if_due(now);
    let next_prof = perf::profile_sample_if_due(now, tf, from_user);
    drain_local_inbox();

    let cpu_id = current_cpu_id() as usize;
    let mut expired = [0u32; MAX_THREADS];
    let mut exp_cnt = 0usize;
    {
        let mut s = PER_CPU_SCHED[cpu_id].lock();
        let mut i = 0;
        while i < s.timer_count {
            if s.timers[i].deadline_ns <= now {
                let tid = s.timers[i].tid;
                s.timer_count -= 1;
                s.timers[i] = s.timers[s.timer_count];
                expired[exp_cnt] = tid;
                exp_cnt += 1;
            } else {
                i += 1;
            }
        }
    }

    // Check and transition expired threads outside `PER_CPU_SCHED` lock to avoid lock nesting.
    // Compact in place to bound IRQ stack space.
    let mut run_cnt = 0usize;
    for i in 0..exp_cnt {
        let tid = expired[i];
        if let Some(t) = get_thread(tid) {
            if t.state.load(Ordering::Acquire) != STATE_DEAD {
                t.state.store(STATE_RUNNABLE, Ordering::Release);
                expired[run_cnt] = tid;
                run_cnt += 1;
            }
        }
    }

    let mut cur_jail_cpu_limited = false;
    let cur_tid_now = current_cpu().current_tid.load(Ordering::Acquire);
    if cur_tid_now != current_cpu().idle_tid.load(Ordering::Acquire) {
        if let Some(cur_t) = get_thread(cur_tid_now) {
            let jid = cur_t.jail_id.load(Ordering::Relaxed);
            if jid != 0 {
                cur_jail_cpu_limited = crate::jail::has_cpu_limit(jid);
                let prev_ns = cur_t.last_run_ns.swap(now, Ordering::AcqRel);
                let delta = if prev_ns > 0 { now.saturating_sub(prev_ns) } else { 0 };
                match crate::jail::account_cpu(jid, delta, now) {
                    corgos_abi::jail::CpuDecision::Allow => {}
                    corgos_abi::jail::CpuDecision::ThrottleUntil(until_ns) => {
                        let _ = cur_t.pending_cpu_action.compare_exchange(
                            0,
                            until_ns,
                            Ordering::AcqRel,
                            Ordering::Relaxed,
                        );
                        current_cpu().need_resched.store(true, Ordering::Release);
                    }
                    corgos_abi::jail::CpuDecision::KillCpuLimit => {
                        cur_t.pending_cpu_action.store(u64::MAX, Ordering::Release);
                        current_cpu().need_resched.store(true, Ordering::Release);
                    }
                }
            }
        }
    }

    let mut s = PER_CPU_SCHED[cpu_id].lock();
    for &tid in &expired[..run_cnt] {
        s.ready.push(tid);
        current_cpu().need_resched.store(true, Ordering::Release);
    }
    if now >= s.slice_deadline_ns && s.ready.len > 0 {
        current_cpu().need_resched.store(true, Ordering::Release);
    }
    let next_dl = match s.next_timer_deadline() {
        Some(t) => t.min(next_perf),
        None => next_perf,
    };
    let is_busy_now = cur_tid_now != current_cpu().idle_tid.load(Ordering::Acquire);
    let next_dl = if is_busy_now {
        next_dl.min(next_prof)
    } else {
        next_dl
    };
    let final_dl = if s.ready.len > 0 || cur_jail_cpu_limited {
        next_dl.min(now + TIME_SLICE_NS)
    } else {
        next_dl
    };
    drop(s);

    program_timer_cached(current_cpu(), now, final_dl);
}

/// Preemption point called before returning from IRQ to userspace if `need_resched` is set.
pub fn maybe_preempt() {
    let tid = current_tid();
    if tid != current_cpu().idle_tid.load(Ordering::Acquire) {
        if let Some(t) = get_thread(tid) {
            if t.killed.load(Ordering::Acquire) {
                drop(t);
                current_cpu().need_resched.store(false, Ordering::Release);
                exit_current_thread();
            }
            if t.stopped.load(Ordering::Acquire) {
                drop(t);
                current_cpu().need_resched.store(false, Ordering::Release);
                block_while_stopped();
                return;
            }
            let act = t.pending_cpu_action.swap(0, Ordering::AcqRel);
            if act == u64::MAX {
                let tf = current_trap_frame();
                let t_tls = t.user_tls.load(Ordering::Acquire);
                let (ep, badge, pc) = try_with_aspace(t.aspace_id, |pa| {
                    let eff_tls = if t_tls != 0 {
                        t_tls
                    } else {
                        pa.user_tls.load(Ordering::Acquire)
                    };
                    let snap = build_fault_snapshot(
                        &tf,
                        tid,
                        eff_tls,
                        corgos_abi::posix::SIGXCPU,
                        0,
                        false,
                    );
                    let pc = snap.fault_pc;
                    *pa.fault_snapshot.lock() = snap;
                    let f_ep = pa.fault_ep.load(Ordering::Acquire);
                    if f_ep != 0 {
                        (f_ep, pa.fault_badge.load(Ordering::Acquire), pc)
                    } else {
                        (
                            pa.personality_ep.load(Ordering::Acquire),
                            pa.personality_badge.load(Ordering::Acquire),
                            pc,
                        )
                    }
                })
                .unwrap_or((0, 0, 0));
                drop(t);
                if ep != 0 {
                    let full_badge = (badge & 0xFFFF_FFFF) | ((tid as u64) << 32);
                    ipc::endpoint_notify_fault(
                        ep,
                        full_badge,
                        128 + corgos_abi::posix::SIGXCPU,
                        pc,
                        FAULT_FLAG_HAS_REGS,
                    );
                }
                exit_current_thread_with_code(Some(128 + corgos_abi::posix::SIGXCPU));
            } else if act > 0 {
                drop(t);
                let now = crate::arch::monotonic_ns();
                let wait = act.saturating_sub(now);
                if wait > 0 {
                    sleep_ns(wait);
                }
                current_cpu().need_resched.store(false, Ordering::Release);
                return;
            }
        }
    }
    if current_cpu().need_resched.swap(false, Ordering::AcqRel) {
        yield_now();
    }
}

/// Bind an `AddressSpace` to a kernel jail slot (`0` = unconfined, `1..MAX_JAILS` = limited),
/// charging any already-mapped bytes against the jail's memory limit.
pub fn set_aspace_jail(aspace_id: u64, jail_id: u32) -> Result<(), SysError> {
    if jail_id as usize >= corgos_abi::jail::MAX_JAILS {
        return Err(SysError::InvalidArg);
    }
    let old_jail = with_aspace(aspace_id, |pa| {
        let prev = pa.jail_id.load(Ordering::Acquire);
        let mapped = pa.jail_charged_bytes.load(Ordering::Acquire);
        if prev != jail_id {
            if jail_id != 0 && mapped > 0 && !crate::jail::try_charge_mem(jail_id, mapped) {
                return Err(SysError::OutOfMemory);
            }
            if prev != 0 && mapped > 0 {
                crate::jail::release_mem(prev, mapped);
            }
            pa.jail_id.store(jail_id, Ordering::Release);
        }
        Ok(prev)
    })?;
    if old_jail != jail_id {
        for slot_lock in THREADS.iter().skip(1) {
            let slot = slot_lock.0.lock();
            if let Some(t) = slot.as_ref() {
                if t.aspace_id == aspace_id {
                    t.jail_id.store(jail_id, Ordering::Release);
                }
            }
        }
    }
    Ok(())
}

fn schedule_locked(blocking: bool) {
    drain_local_inbox();
    let cpu = current_cpu();
    let cpu_id = cpu.cpu_id as usize;
    let now = crate::arch::monotonic_ns();
    perf::account_time(now, cpu.is_idle.load(Ordering::Relaxed));

    let cur_tid = cpu.current_tid.load(Ordering::Acquire);
    let idle_tid = cpu.idle_tid.load(Ordering::Acquire);

    if blocking && cur_tid != idle_tid {
        let cur = require_thread(cur_tid);
        if cur
            .wake_pending
            .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            PER_CPU_SCHED[cpu_id].lock().remove_timer(cur_tid);
            cur.state.store(STATE_RUNNING, Ordering::Release);
            cpu.is_idle.store(false, Ordering::Release);
            return;
        }
    }

    // Pop candidate threads from `PER_CPU_SCHED` and inspect `THREADS` without nesting locks.
    let next_tid = loop {
        let cand = PER_CPU_SCHED[cpu_id].lock().ready.pop();
        match cand {
            Some(tid) => {
                if let Some(t) = get_thread(tid) {
                    let st = t.state.load(Ordering::Acquire);
                    if st == STATE_RUNNABLE || st == STATE_RUNNING {
                        break tid;
                    }
                }
            }
            None => break idle_tid,
        }
    };

    let next_cpu_limited = if next_tid != idle_tid {
        get_thread(next_tid).is_some_and(|t| crate::jail::has_cpu_limit(t.jail_id.load(Ordering::Relaxed)))
    } else {
        false
    };
    let mut s = PER_CPU_SCHED[cpu_id].lock();
    s.slice_deadline_ns = now + TIME_SLICE_NS;
    let next_perf = cpu.perf.next_sample_ns.load(Ordering::Acquire);
    let next_dl = match s.next_timer_deadline() {
        Some(t) => t.min(next_perf),
        None => next_perf,
    };
    let next_dl = if next_tid != idle_tid {
        if let Some(p_ns) = perf::profile_period_ns() {
            next_dl.min(now + p_ns)
        } else {
            next_dl
        }
    } else {
        next_dl
    };
    let final_dl = if next_tid != idle_tid && (s.ready.len > 0 || next_cpu_limited) {
        next_dl.min(now + TIME_SLICE_NS)
    } else {
        next_dl
    };
    drop(s);

    program_timer_cached(cpu, now, final_dl);

    if next_tid == cur_tid {
        let cur = require_thread(cur_tid);
        cur.state.store(STATE_RUNNING, Ordering::Release);
        cpu.is_idle.store(cur.is_idle, Ordering::Release);
        return;
    }

    // Obtain context pointers and drop both `Arc<Thread>` locals before `switch_context`,
    // because if `prev` is `STATE_DEAD`, this stack will never return from `switch_context`.
    // Both `prev` (`running_on_cpu == cpu_id`) and `next` (`STATE_RUNNING`) remain pinned
    // in `THREADS` across the switch until `finish_context_switch()` clears `prev.running_on_cpu`.
    let (prev_kctx, next_kctx) = {
        let prev = require_thread(cur_tid);
        let next = require_thread(next_tid);

        if prev.is_user {
            let pjid = prev.jail_id.load(Ordering::Relaxed);
            if pjid != 0 {
                let last = prev.last_run_ns.swap(0, Ordering::AcqRel);
                if last > 0 {
                    let _ = crate::jail::account_cpu(pjid, now.saturating_sub(last), now);
                }
            }
            // SAFETY: IRQs are disabled and `prev` exclusively ran on this CPU until now.
            unsafe {
                crate::arch::save_fp_state(prev.fp_state.get());
            }
        }
        let prev_dead = prev.state.load(Ordering::Acquire) == STATE_DEAD;
        let cur_lazy = cpu.lazy_aspace_id.load(Ordering::Relaxed);
        if next.is_user && next.aspace_id != 0 {
            let t_tls = next.user_tls.load(Ordering::Acquire);
            if cur_lazy == next.aspace_id {
                // Fast lazy-CR3 path: returning from idle (or sibling thread) into the exact same
                // address space requires zero `ASPACES` lock, zero `active_cpus` RMW, and zero TLB flush.
                if t_tls != 0 {
                    crate::arch::set_user_tls(t_tls);
                }
                cpu.current_aspace_id.store(next.aspace_id, Ordering::Relaxed);
                cpu.current_comm_lo
                    .store(cpu.lazy_comm_lo.load(Ordering::Relaxed), Ordering::Relaxed);
                cpu.current_comm_hi
                    .store(cpu.lazy_comm_hi.load(Ordering::Relaxed), Ordering::Relaxed);
                cpu.current_has_personality.store(
                    cpu.lazy_has_personality.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                );
            } else {
                if cur_lazy != 0 {
                    let _ = try_with_aspace(cur_lazy, |pa| pa.aspace.deactivate());
                }
                let (clo, chi, has_p) = with_aspace(next.aspace_id, |pa| {
                    pa.aspace.activate();
                    let tls = if t_tls != 0 {
                        t_tls
                    } else {
                        pa.user_tls.load(Ordering::Acquire)
                    };
                    if tls != 0 {
                        crate::arch::set_user_tls(tls);
                    }
                    (
                        pa.comm_lo.load(Ordering::Relaxed),
                        pa.comm_hi.load(Ordering::Relaxed),
                        pa.personality_ep.load(Ordering::Acquire) != 0,
                    )
                });
                cpu.lazy_aspace_id.store(next.aspace_id, Ordering::Relaxed);
                cpu.lazy_comm_lo.store(clo, Ordering::Relaxed);
                cpu.lazy_comm_hi.store(chi, Ordering::Relaxed);
                cpu.lazy_has_personality.store(has_p, Ordering::Relaxed);
                cpu.current_aspace_id.store(next.aspace_id, Ordering::Relaxed);
                cpu.current_comm_lo.store(clo, Ordering::Relaxed);
                cpu.current_comm_hi.store(chi, Ordering::Relaxed);
                cpu.current_has_personality.store(has_p, Ordering::Relaxed);
            }
        } else {
            if prev_dead && cur_lazy != 0 {
                let _ = try_with_aspace(cur_lazy, |pa| pa.aspace.deactivate());
                cpu.lazy_aspace_id.store(0, Ordering::Relaxed);
                cpu.lazy_comm_lo.store(0, Ordering::Relaxed);
                cpu.lazy_comm_hi.store(0, Ordering::Relaxed);
                cpu.lazy_has_personality.store(false, Ordering::Relaxed);
            }
            cpu.current_aspace_id.store(0, Ordering::Relaxed);
            cpu.current_comm_lo.store(0, Ordering::Relaxed);
            cpu.current_comm_hi.store(0, Ordering::Relaxed);
            cpu.current_has_personality.store(false, Ordering::Relaxed);
        }
        if next.is_user {
            // SAFETY: IRQs are disabled and `next` is pinned in `THREADS` and about to run on this CPU.
            unsafe {
                crate::arch::restore_fp_state(next.fp_state.get() as *const FpState);
            }
        }

        next.state.store(STATE_RUNNING, Ordering::Release);
        next.last_run_ns.store(now, Ordering::Release);
        next.running_on_cpu.store(cpu.cpu_id, Ordering::Release);
        cpu.prev_switched_tid.store(cur_tid, Ordering::Release);
        cpu.current_tid.store(next_tid, Ordering::Release);
        cpu.is_idle.store(next.is_idle, Ordering::Release);
        cpu.kernel_rsp.store(next.kstack_top, Ordering::Release);
        crate::arch::set_kernel_stack_for_cpu(next.kstack_top);
        cpu.perf.ctx_switches.fetch_add(1, Ordering::Relaxed);

        (prev.kctx.get(), next.kctx.get() as *const KernelContext)
    };

    // SAFETY: `prev_kctx` and `next_kctx` point to pinned `Thread` structs in `THREADS` whose
    // `running_on_cpu` prevents reclamation until after `finish_context_switch()` runs on `next`'s stack.
    unsafe {
        crate::arch::switch_context(prev_kctx, next_kctx);
    }
    finish_context_switch();
}

/// Per-CPU idle loop entered by BSP and each AP after initialization.
pub fn enter_idle_loop() -> ! {
    let cpu = current_cpu();
    loop {
        // Reap any finished dead threads/address spaces on CPU 0 while idle with IRQs enabled.
        if cpu.cpu_id == 0 {
            reap_dead_resources();
        }
        let irq = crate::arch::irq_save_disable();
        drain_local_inbox();
        let has_work = PER_CPU_SCHED[cpu.cpu_id as usize].lock().ready.len > 0;
        if has_work {
            schedule_locked(false);
            crate::arch::irq_restore(irq);
            continue;
        }
        // Dekker-style idle entry (modeled in `formal/src/models/per_cpu_sched.rs`):
        // 1. Publish `is_idle = true`
        // 2. Full SeqCst fence
        // 3. Re-check inbox before sleeping
        // 4. Atomically enable interrupts & halt (`sti; hlt` / `wfi`)
        cpu.is_idle.store(true, Ordering::Release);
        core::sync::atomic::fence(Ordering::SeqCst);
        if !cpu.inbox.is_empty() || cpu.has_pending_wakes() {
            cpu.is_idle.store(false, Ordering::Release);
            crate::arch::irq_restore(irq);
            continue;
        }
        let next_perf = cpu.perf.next_sample_ns.load(Ordering::Acquire);
        let next_dl = PER_CPU_SCHED[cpu.cpu_id as usize]
            .lock()
            .next_timer_deadline()
            .map_or(next_perf, |t| t.min(next_perf));
        let idle_enter_ns = crate::arch::monotonic_ns();
        perf::account_time(idle_enter_ns, false);
        program_timer_cached(cpu, idle_enter_ns, next_dl);
        crate::arch::cpu_enable_irqs_and_halt();
        perf::account_time(crate::arch::monotonic_ns(), true);
        cpu.is_idle.store(false, Ordering::Release);
    }
}

// --- IPC handoff helpers ---

pub fn install_received_caps(
    t: &Thread,
    msg: IpcMsg,
    caps: ipc::Transfer,
    reply_id: Option<u64>,
) -> Result<Delivery, SysError> {
    if t.killed.load(Ordering::Acquire) {
        return Err(SysError::Revoked);
    }
    if caps.entries().is_empty() && reply_id.is_none() {
        return Ok(Delivery { msg, ..Delivery::default() });
    }
    with_aspace(t.aspace_id, |pa| {
        let mut cs = pa.cspace.write();
        // Serialize with the final reply drain on process exit.
        if pa.exited.load(Ordering::Acquire) || t.killed.load(Ordering::Acquire) {
            return Err(SysError::Revoked);
        }
        let delivery = cs.install_ipc(msg, caps.entries(), reply_id.map(ipc::make_reply_cap))?;
        caps.commit(t.aspace_id);
        Ok(delivery)
    })
}

pub fn reset_ipc_done(tid: u32) {
    let t = require_thread(tid);
    t.ipc_aborted.store(false, Ordering::Release);
    t.ipc_done.store(false, Ordering::Release);
}

pub fn mark_ipc_done(tid: u32) {
    require_thread(tid).ipc_done.store(true, Ordering::Release);
}

pub fn is_ipc_done(tid: u32) -> bool {
    require_thread(tid).ipc_done.load(Ordering::Acquire)
}

pub fn deliver_ipc_abort(caller_tid: u32) {
    if let Some(t) = get_thread(caller_tid) {
        t.ipc_aborted.store(true, Ordering::Release);
        t.ipc_done.store(true, Ordering::Release);
    }
}

pub fn is_ipc_aborted(tid: u32) -> bool {
    get_thread(tid).is_some_and(|t| t.ipc_aborted.load(Ordering::Acquire))
}

/// Publish one complete message or an abort before the peer is woken.
pub fn deliver_ipc_to_thread(
    t: &Thread,
    msg: IpcMsg,
    caps: ipc::Transfer,
    reply_id: Option<u64>,
) -> Result<(), SysError> {
    let result = install_received_caps(t, msg, caps, reply_id);
    match result {
        Ok(delivery) => *t.ipc_msg.lock() = delivery,
        Err(_) => t.ipc_aborted.store(true, Ordering::Release),
    }
    t.ipc_done.store(true, Ordering::Release);
    result.map(|_| ())
}

pub fn take_thread_ipc(tid: u32) -> Delivery {
    *require_thread(tid).ipc_msg.lock()
}

pub fn get_current_cap(cap: CapId, kind: CapKind, rights: CapRights) -> Result<CapEntry, SysError> {
    with_aspace(current_aspace_id(), |pa| {
        pa.cspace.read().get(cap, kind, rights)
    })
}
