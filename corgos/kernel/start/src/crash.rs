//! Kernel durable crash-record persistence (`CrashStore` in UEFI-reserved RAM).
//!
//! Writes a CRC32-verified [`CrashRecord`] directly to `BootInfo::crash_store_phys` (mapped
//! via HHDM) with zero heap allocation and explicit cache clean-to-PoC so panics, kernel
//! exceptions, root `/init` exits, fatal daemon escalations, and hardware watchdog resets
//! survive reboot and are archived by `boot_loader` and `/init` on the next boot.

use crate::arch;
use crate::console;
use crate::layout::{image_rva, phys_to_hhdm};
use crate::mm::{phys, virt};
use crate::percpu;
use crate::sync::CheckedIrqMutex;
use crate::time;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use corgos_abi::boot::{BootInfo, BOOT_FLAG_PANIC_REBOOT};
use corgos_abi::crash::{
    CrashCounters, CrashKind, CrashRecord, CrashStore, CRASH_BACKTRACE_MAX, CRASH_MSG_CAP,
    CRASH_STORE_BYTES,
};
use corgos_abi::perf::kernel_frame;
use corgos_abi::vm::{is_canonical_48, is_kernel_va};

static CRASH_STORE_PHYS: AtomicU64 = AtomicU64::new(0);
static PREV_CRASH_PHYS: AtomicU64 = AtomicU64::new(0);
static CRASH_ARCH: AtomicU32 = AtomicU32::new(0);
static CRASH_BOOT_FLAGS: AtomicU32 = AtomicU32::new(0);
static BOOT_GENERATION: AtomicU32 = AtomicU32::new(0);
static CRASH_SEQ: AtomicU64 = AtomicU64::new(1);
static STORE_SEALED: AtomicBool = AtomicBool::new(false);
static TRANSIENT_WRITER: CheckedIrqMutex<()> = CheckedIrqMutex::new("crash writer", ());
static LAST_WATCHDOG_HB_NS: AtomicU64 = AtomicU64::new(0);

/// Initialize `CrashStore` physical pointers from `BootInfo`.
pub fn init(boot_info: &BootInfo) {
    CRASH_STORE_PHYS.store(boot_info.crash_store_phys, Ordering::Release);
    BOOT_GENERATION.store(u32::from(boot_info.boot_generation), Ordering::Release);
    PREV_CRASH_PHYS.store(boot_info.prev_crash_phys, Ordering::Release);
    CRASH_ARCH.store(boot_info.arch, Ordering::Release);
    CRASH_BOOT_FLAGS.store(boot_info.boot_flags, Ordering::Release);

    if boot_info.prev_crash_phys != 0 {
        let ptr = phys_to_hhdm(boot_info.prev_crash_phys) as *const CrashStore;
        // SAFETY: the loader copied all 16 KiB into page-aligned LOADER_DATA.
        // The HHDM mapping is immutable until the supervisor calls consume_prev.
        let store = unsafe { &*ptr };
        if let Some(prev) = store.previous_boot() {
            CRASH_SEQ.store(store.record.seq.saturating_add(1), Ordering::Release);
            crate::kprintln!("{prev}");
        }
    } else if boot_info.crash_store_phys != 0 {
        // The loader may have consumed a valid report even if it could
        // not reserve a firmware generation for this new boot.
        let ptr = phys_to_hhdm(boot_info.crash_store_phys) as *const CrashStore;
        // SAFETY: the loader zeroed and exclusively handed us the four-page
        // store. This runs before enabling any heartbeat or user writers.
        let store = unsafe { &*ptr };
        if let Some(prev) = corgos_abi::previous::BootStats::decode(&store.firmware) {
            crate::kprintln!("{prev:#}");
        }
    }
}

pub fn panic_reboot_enabled() -> bool {
    (CRASH_BOOT_FLAGS.load(Ordering::Acquire) & BOOT_FLAG_PANIC_REBOOT) != 0
}

/// Clean CPU data caches covering `[va, va + len)` to the Point of Coherency so physical
/// DRAM retains the `CrashRecord` across warm hardware resets (`0xCF9` / PSCI `SYSTEM_RESET`).
fn flush_to_poc(va: u64, len: usize) {
    let start = va & !63;
    let end = va.saturating_add(len as u64);
    let mut addr = start;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `va..va+len` is a valid HHDM-mapped RAM buffer (`CrashStore`); `clflush` + `mfence`
    // flushes dirty cache lines to DRAM without modifying memory contents.
    unsafe {
        while addr < end {
            core::arch::asm!("clflush [{}]", in(reg) addr, options(nostack, preserves_flags));
            addr = addr.saturating_add(64);
        }
        core::arch::asm!("mfence", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `va..va+len` is a valid HHDM-mapped Normal WB buffer (`CrashStore`); `dc cvac` +
    // `dsb sy` cleans dirty lines to Point of Coherency before PSCI reset.
    unsafe {
        while addr < end {
            core::arch::asm!("dc cvac, {}", in(reg) addr, options(nostack, preserves_flags));
            addr = addr.saturating_add(64);
        }
        core::arch::asm!("dsb sy", "isb", options(nostack, preserves_flags));
    }
}

fn capture_kernel_backtrace(out: &mut [u64; CRASH_BACKTRACE_MAX]) -> u32 {
    let mut fp: u64;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Reading the current frame pointer register `rbp` has no side effects.
    unsafe {
        core::arch::asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack));
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Reading the current frame pointer register `x29` has no side effects.
    unsafe {
        core::arch::asm!("mov {}, x29", out(reg) fp, options(nomem, nostack));
    }

    let mut depth = 0usize;
    while depth < CRASH_BACKTRACE_MAX
        && fp != 0
        && (fp & 7) == 0
        && is_canonical_48(fp)
        && is_kernel_va(fp)
    {
        let Some(next_fp) = virt::read_u64_kernel_no_fault(fp) else {
            break;
        };
        let Some(ret_pc) = virt::read_u64_kernel_no_fault(fp.saturating_add(8)) else {
            break;
        };
        if ret_pc == 0 {
            break;
        }
        let rva = image_rva(ret_pc);
        out[depth] = kernel_frame(rva);
        depth += 1;
        if rva.is_none() || next_fp <= fp || next_fp.saturating_sub(fp) > 65536 {
            break;
        }
        fp = next_fp;
    }
    depth as u32
}

struct CrashParams<'a> {
    kind: CrashKind,
    daemon_name: &'a [u8],
    exit_code: i32,
    fault_pc: u64,
    msg: &'a [u8],
    capture_bt: bool,
    transient: bool,
}

/// Read only atomic counters. A stopped CPU may be inside a PMU update, and
/// a panic or watchdog ISR must never wait for the scheduler or allocator.
fn sample_counters() -> CrashCounters {
    let (aspaces, threads) = crate::sched::live_object_counts();
    let (total_bytes, usable_bytes, free_bytes) = phys::crash_memory_bytes();
    let cpus = percpu::total_cpus();
    let mut s = CrashCounters {
        cpus: u64::from(cpus),
        aspaces,
        threads,
        total_bytes,
        usable_bytes,
        free_bytes,
        ..Default::default()
    };
    for id in 0..cpus {
        let cpu = percpu::cpu_by_id(id);
        if !cpu.online.load(Ordering::Acquire) {
            continue;
        }
        let p = &cpu.perf;
        s.online += 1;
        s.busy_ns = s.busy_ns.saturating_add(p.busy_ns.load(Ordering::Relaxed));
        s.idle_ns = s.idle_ns.saturating_add(p.idle_ns.load(Ordering::Relaxed));
        s.syscalls = s.syscalls.saturating_add(p.syscalls.load(Ordering::Relaxed));
        s.ipc_calls = s.ipc_calls.saturating_add(p.ipc_calls.load(Ordering::Relaxed));
        s.irqs = s.irqs.saturating_add(p.irqs.load(Ordering::Relaxed));
        s.ipis = s.ipis.saturating_add(p.ipis_recv.load(Ordering::Relaxed));
        s.ctx_switches = s.ctx_switches.saturating_add(p.ctx_switches.load(Ordering::Relaxed));
        s.page_faults = s.page_faults.saturating_add(p.page_faults.load(Ordering::Relaxed));
    }
    s
}

// One independent variable fits the system summary even when a complete
// crash-log archive cannot be saved. Never called for periodic heartbeats.
fn persist_summary(store: &CrashStore) {
    use corgos_abi::previous::{BootReason, BootStats, FIRMWARE_NAME};
    let generation = BOOT_GENERATION.load(Ordering::Relaxed);
    if generation == 0 || !crate::efi_rt::is_available() {
        return;
    }
    let Some(prev) = store.previous_boot() else { return };
    let Some(s) = prev.counters else { return };
    let reason = match CrashKind::from_u32(store.record.kind) {
        CrashKind::KernelPanic => BootReason::KernelPanic,
        CrashKind::KernelException => BootReason::KernelException,
        CrashKind::InitExited => BootReason::InitExited,
        CrashKind::FatalDaemonExit => BootReason::FatalDaemon,
        CrashKind::DaemonRestartStorm => BootReason::RestartStorm,
        CrashKind::BootLog if prev.reason == "auto_reboot" => BootReason::AutoReboot,
        CrashKind::BootLog if prev.reason == "reboot_save_log" => BootReason::SaveLog,
        CrashKind::BootLog if prev.reason == "shutdown_sync_failed" => BootReason::SyncFailed,
        _ => return,
    };
    let stats = BootStats {
        build: prev.build,
        reason: reason as u64,
        generation: u64::from(generation),
        uptime_ms: prev.uptime_ns / 1_000_000,
        unix_secs: prev.unix_secs,
        cpus: s.cpus, online: s.online, procs: s.aspaces,
        total_bytes: s.total_bytes, usable_bytes: s.usable_bytes, free_bytes: s.free_bytes,
        irqs: s.irqs, ipis: s.ipis, switches: s.ctx_switches,
        syscalls: s.syscalls, cpu_samples: s.online,
        ..BootStats::default()
    };
    let _ = crate::efi_rt::set_variable_panic_safe(
        FIRMWARE_NAME,
        &corgos_abi::efi::CORGOS_VENDOR_GUID,
        corgos_abi::efi::EFI_VARIABLE_DEFAULT_NV_BS_RT,
        &stats.encode(),
    );
}

static EFI_NVRAM_REPORT_BUF: spin::Mutex<[u8; 16384]> = spin::Mutex::new([0u8; 16384]);

/// Persist a formatted crash or boot log into UEFI non-volatile NVRAM (`CorgosLog0..3`
/// under vendor GUID `7d4a6c21-91f8-4e0c-b23e-5a8d1f4c9031`) via [`crate::efi_rt`].
///
/// Survives warm resets, cold PCH resets, DDR4 scrambling, and power loss, and is immediately
/// readable from Linux via `/sys/firmware/efi/efivars/CorgosLog*` or CorgOS `/bin/efivar`.
fn persist_report_to_efi_nvram(rec: &CrashRecord) {
    const CHUNK_BYTES: usize = 3800;
    const MAX_CHUNKS: usize = 4;

    if !crate::efi_rt::is_available() {
        return;
    }
    let Some(mut report_buf) = EFI_NVRAM_REPORT_BUF.try_lock() else {
        return;
    };
    let total_len = rec.format_report(&mut report_buf[..MAX_CHUNKS * CHUNK_BYTES]);
    if total_len == 0 {
        return;
    }

    for idx in 0..MAX_CHUNKS {
        let off = idx * CHUNK_BYTES;
        let len = total_len.saturating_sub(off).min(CHUNK_BYTES);
        let mut name = *b"CorgosLog0";
        name[9] = b'0' + idx as u8;
        let slice = if len > 0 {
            &report_buf[off..off + len]
        } else {
            &[]
        };
        let _ = crate::efi_rt::set_variable_panic_safe(
            &name,
            &corgos_abi::efi::CORGOS_VENDOR_GUID,
            corgos_abi::efi::EFI_VARIABLE_DEFAULT_NV_BS_RT,
            slice,
        );
    }
}

/// Close the store to new heartbeats and supervisor events, then drain a writer
/// that passed the check before us. Only the first terminal action may proceed.
/// A panic can interrupt the writer itself, so never wait indefinitely or panic
/// on recursive lock acquisition. A stalled writer costs us the final report.
fn try_seal_for_report() -> bool {
    if CRASH_STORE_PHYS.load(Ordering::Acquire) == 0 || STORE_SEALED.swap(true, Ordering::AcqRel) {
        return false;
    }
    for _ in 0..100_000 {
        if TRANSIENT_WRITER.try_lock().is_some() {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn write_record_to_store(p: CrashParams<'_>) {
    let pa = CRASH_STORE_PHYS.load(Ordering::Acquire);
    if pa == 0 {
        return;
    }
    let va = phys_to_hhdm(pa);
    // SAFETY: `CRASH_STORE_PHYS` is a dedicated 16 KiB UEFI-reserved RAM buffer mapped RW via HHDM.
    // The caller holds TRANSIENT_WRITER and checked STORE_SEALED or won try_seal_for_report().
    let store = unsafe { &mut *(va as *mut CrashStore) };
    let dst = &mut store.record;
    dst.clear_in_place();
    dst.kind = p.kind as u32;
    dst.seq = CRASH_SEQ.fetch_add(1, Ordering::AcqRel);
    dst.arch = CRASH_ARCH.load(Ordering::Relaxed);
    dst.cpu_id = percpu::current_cpu_id();
    dst.exit_code = p.exit_code;
    let snap = time::snapshot();
    dst.unix_secs = snap.unix_sec.max(0) as u64;
    dst.uptime_ns = arch::monotonic_ns();
    dst.set_kernel_id(crate::perf::kernel_id());
    if p.fault_pc != 0 || p.kind == CrashKind::KernelException {
        dst.fault_pc = kernel_frame(image_rva(p.fault_pc));
    }
    if p.capture_bt {
        dst.backtrace_len = capture_kernel_backtrace(&mut dst.backtrace);
    }
    dst.set_daemon_name(p.daemon_name);
    dst.set_msg(p.msg);
    if !p.transient {
        let n = console::read_tail_nonblocking(dst.log_tail_buffer());
        dst.log_tail_len = n as u32;
    }
    store.finalize(sample_counters(), p.transient);
    flush_to_poc(va, CRASH_STORE_BYTES);
    if !p.transient {
        persist_summary(store);
        persist_report_to_efi_nvram(&store.record);
    }
}

/// Record a fatal crash event into `CrashStore` (first fatal event wins to preserve root cause).
pub fn record_crash(
    kind: CrashKind,
    daemon_name: &[u8],
    exit_code: i32,
    fault_pc: u64,
    msg: &[u8],
) {
    if !try_seal_for_report() {
        return;
    }
    write_record_to_store(CrashParams {
        kind,
        daemon_name,
        exit_code,
        fault_pc,
        msg,
        capture_bt: true,
        transient: false,
    });
}

struct StackFmt<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Write for StackFmt<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        let take = bytes.len().min(avail);
        self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
        self.len += take;
        Ok(())
    }
}

/// Dynamic panic arguments can include pointers or invoke arbitrary formatters.
/// Use the same bounded information on the console and in the durable record.
pub fn write_panic_message(out: &mut impl Write, info: &core::panic::PanicInfo<'_>) {
    if let Some(location) = info.location() {
        let _ = write!(out, "{location} ");
    }
    let _ = out.write_str(info.message().as_str().unwrap_or("dynamic panic details omitted"));
}

/// Record a Rust kernel panic into `CrashStore` (no-op if a more specific fatal record was already stored).
pub fn record_panic(info: &core::panic::PanicInfo<'_>) {
    if STORE_SEALED.load(Ordering::Acquire) {
        return;
    }
    let mut msg_buf = [0u8; CRASH_MSG_CAP];
    let len = {
        let mut w = StackFmt {
            buf: &mut msg_buf,
            len: 0,
        };
        write_panic_message(&mut w, info);
        w.len
    };
    record_crash(
        CrashKind::KernelPanic,
        b"kernel",
        -1,
        0,
        &msg_buf[..len],
    );
}

/// Record a non-fatal supervisor crash event in `CrashStore` without locking out subsequent fatal crashes.
pub fn record_user_event(kind: CrashKind, daemon_name: &[u8], exit_code: i32, msg: &[u8]) {
    let _writer = TRANSIENT_WRITER.lock();
    if STORE_SEALED.load(Ordering::Acquire) {
        return;
    }
    write_record_to_store(CrashParams {
        kind,
        daemon_name,
        exit_code,
        fault_pc: 0,
        msg,
        capture_bt: false,
        transient: true,
    });
}

/// Periodically refresh a `WatchdogReset` sentinel in `CrashStore` when a hardware watchdog
/// is armed, so an unrecovered kernel hang/reset leaves a durable watchdog crash record.
pub fn heartbeat_watchdog(now_ns: u64) {
    let last = LAST_WATCHDOG_HB_NS.load(Ordering::Relaxed);
    if now_ns.saturating_sub(last) < 2_000_000_000 {
        return;
    }
    let Some(_writer) = TRANSIENT_WRITER.try_lock() else {
        return;
    };
    if STORE_SEALED.load(Ordering::Acquire) {
        return;
    }
    LAST_WATCHDOG_HB_NS.store(now_ns, Ordering::Relaxed);
    let pa = CRASH_STORE_PHYS.load(Ordering::Acquire);
    if pa == 0 {
        return;
    }
    let va = phys_to_hhdm(pa);
    // SAFETY: The dedicated 16 KiB HHDM buffer is exclusively ours until
    // TRANSIENT_WRITER is released. We checked STORE_SEALED under that lock.
    let store = unsafe { &mut *(va as *mut CrashStore) };
    let dst = &mut store.record;
    let seq = if dst.magic == corgos_abi::crash::CRASH_STORE_MAGIC
        && dst.kind == CrashKind::WatchdogReset as u32
    {
        dst.seq
    } else {
        CRASH_SEQ.fetch_add(1, Ordering::AcqRel)
    };
    dst.clear_in_place();
    dst.kind = CrashKind::WatchdogReset as u32;
    dst.seq = seq;
    dst.arch = CRASH_ARCH.load(Ordering::Relaxed);
    dst.cpu_id = 0;
    dst.exit_code = -1;
    let snap = time::snapshot();
    dst.unix_secs = snap.unix_sec.max(0) as u64;
    dst.uptime_ns = now_ns;
    dst.set_kernel_id(crate::perf::kernel_id());
    dst.set_daemon_name(b"watchdog");
    dst.set_msg(b"last watchdog heartbeat before a possible unclean reset");
    let n = console::read_tail_nonblocking(dst.log_tail_buffer());
    dst.log_tail_len = n as u32;
    store.finalize(sample_counters(), false);
    flush_to_poc(va, core::mem::size_of::<CrashStore>());
}

/// Persist the trailing 14 KiB of `CONSOLE_RING` into `CrashStore` as `CrashKind::BootLog`
/// before an intentional bare-metal auto-reboot so `boot_loader` can archive `\EFI\CORGOS\boot.log`.
pub fn record_boot_log(reason: &[u8]) {
    if !try_seal_for_report() {
        return;
    }
    write_record_to_store(CrashParams {
        kind: CrashKind::BootLog,
        daemon_name: b"boot_log",
        exit_code: 0,
        fault_pc: 0,
        msg: reason,
        capture_bt: false,
        transient: false,
    });
}

/// Clear any tentative non-fatal/watchdog sentinel during an intentional `SYS_SHUTDOWN` or reboot.
pub fn mark_clean_shutdown() {
    if STORE_SEALED.swap(true, Ordering::AcqRel) {
        return;
    }
    let pa = CRASH_STORE_PHYS.load(Ordering::Acquire);
    if pa == 0 {
        return;
    }
    let va = phys_to_hhdm(pa);
    // This syscall cannot interrupt a writer. Drain it before clearing the
    // sentinel and keep the store sealed through the serial flush and reset.
    let _writer = TRANSIENT_WRITER.lock();
    // SAFETY: We exclusively own the dedicated buffer until reset.
    unsafe {
        core::ptr::write_volatile(va as *mut u64, 0);
    }
    flush_to_poc(va, 64);
}

/// Format the previous boot's recovered `CrashRecord` (if valid and unconsumed) into `dst`.
pub fn read_prev_report(dst: &mut [u8]) -> usize {
    let pa = PREV_CRASH_PHYS.load(Ordering::Acquire);
    if pa == 0 {
        return 0;
    }
    let ptr = phys_to_hhdm(pa) as *const CrashRecord;
    // SAFETY: the loader's 16 KiB copy remains immutable even after consumption.
    let rec = unsafe { &*ptr };
    if !rec.is_valid_unconsumed() {
        return 0;
    }
    rec.format_report(dst)
}

/// The loader already marked the original durable record consumed. Withdraw
/// the copy without modifying memory concurrent readers may still be using.
pub fn consume_prev() {
    PREV_CRASH_PHYS.store(0, Ordering::Release);
}
