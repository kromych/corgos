//! Kernel durable crash-record persistence (`CrashStore` in UEFI-reserved RAM).
//!
//! Writes a CRC32-verified [`CrashRecord`] directly to `BootInfo::crash_store_phys` (mapped
//! via HHDM) with zero heap allocation and explicit cache clean-to-PoC so panics, kernel
//! exceptions, root `/init` exits, fatal daemon escalations, and hardware watchdog resets
//! survive reboot and are archived by `boot_loader` and `/init` on the next boot.

use crate::arch;
use crate::console;
use crate::mm::virt;
use crate::percpu;
use crate::time;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use corgos_abi::boot::{BootInfo, BOOT_FLAG_PANIC_REBOOT};
use corgos_abi::crash::{
    CrashKind, CrashRecord, CRASH_BACKTRACE_MAX, CRASH_MSG_CAP, CRASH_STORE_BYTES,
};
use corgos_abi::vm::{is_canonical_48, is_kernel_va, phys_to_hhdm};

static CRASH_STORE_PHYS: AtomicU64 = AtomicU64::new(0);
static PREV_CRASH_PHYS: AtomicU64 = AtomicU64::new(0);
static EFI_RT_SERVICES_PHYS: AtomicU64 = AtomicU64::new(0);
static EFI_RT_PT_PHYS: AtomicU64 = AtomicU64::new(0);
static EFI_SCRATCH_PHYS: AtomicU64 = AtomicU64::new(0);
static CRASH_ARCH: AtomicU32 = AtomicU32::new(0);
static CRASH_BOOT_FLAGS: AtomicU32 = AtomicU32::new(0);
static CRASH_SEQ: AtomicU64 = AtomicU64::new(1);
static CRASH_RECORDED: AtomicBool = AtomicBool::new(false);
static LAST_WATCHDOG_HB_NS: AtomicU64 = AtomicU64::new(0);

/// Initialize `CrashStore` physical pointers from `BootInfo`.
pub fn init(boot_info: &BootInfo) {
    CRASH_STORE_PHYS.store(boot_info.crash_store_phys, Ordering::Release);
    PREV_CRASH_PHYS.store(boot_info.prev_crash_phys, Ordering::Release);
    EFI_RT_SERVICES_PHYS.store(boot_info.efi_rt_services_phys, Ordering::Release);
    EFI_RT_PT_PHYS.store(boot_info.efi_rt_pt_phys, Ordering::Release);
    EFI_SCRATCH_PHYS.store(boot_info.efi_scratch_phys, Ordering::Release);
    CRASH_ARCH.store(boot_info.arch, Ordering::Release);
    CRASH_BOOT_FLAGS.store(boot_info.boot_flags, Ordering::Release);

    if boot_info.prev_crash_phys != 0 {
        let ptr = phys_to_hhdm(boot_info.prev_crash_phys) as *const CrashRecord;
        // SAFETY: `boot_loader` allocated and populated `prev_crash_phys` as a valid 16 KiB
        // `CrashRecord` buffer mapped via HHDM and immutable until `consume_prev`.
        let rec = unsafe { &*ptr };
        if rec.is_valid() {
            CRASH_SEQ.store(rec.seq.saturating_add(1), Ordering::Release);
            crate::kprintln!(
                "[crash] Previous boot crash recovered: seq={} kind={} daemon={} exit={}",
                rec.seq,
                CrashKind::from_u32(rec.kind).as_str(),
                rec.daemon_name_str(),
                rec.exit_code
            );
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
        if ret_pc == 0 || !is_canonical_48(ret_pc) || !is_kernel_va(ret_pc) {
            break;
        }
        out[depth] = ret_pc;
        depth += 1;
        if next_fp <= fp || next_fp.saturating_sub(fp) > 65536 {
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
    fault_addr: u64,
    fault_sp: u64,
    msg: &'a [u8],
    capture_bt: bool,
    capture_console: bool,
    persist_nvram: bool,
}

#[cfg(target_arch = "x86_64")]
static EFI_NVRAM_REPORT_BUF: spin::Mutex<[u8; 16384]> = spin::Mutex::new([0u8; 16384]);

/// Persist a formatted crash or boot log into UEFI non-volatile SPI flash NVRAM (`CorgosLog0..3`
/// under vendor GUID `7d4a6c21-91f8-4e0c-b23e-5a8d1f4c9031`) by switching temporarily to the
/// 1:1 physical-mode `EFI_RT_PT_PHYS` table and invoking `EFI_RUNTIME_SERVICES.SetVariable`.
///
/// Survives warm resets, cold PCH resets, DDR4 scrambling, and power loss, and is immediately
/// readable from Linux via `/sys/firmware/efi/efivars/CorgosLog*`.
#[cfg(target_arch = "x86_64")]
fn persist_report_to_efi_nvram(rec: &CrashRecord) {
    const EFI_RT_SIG: u64 = 0x5652_4553_544E_5552; // "RUNTSERV"
    const EFI_VAR_NV_BS_RT: u32 = 0x0000_0007;
    const CORGOS_GUID: [u8; 16] = [
        0x21, 0x6C, 0x4A, 0x7D, 0xF8, 0x91, 0x0C, 0x4E, 0xB2, 0x3E, 0x5A, 0x8D, 0x1F, 0x4C, 0x90,
        0x31,
    ];
    const CHUNK_BYTES: usize = 3800;
    const MAX_CHUNKS: usize = 4;

    let rt_phys = EFI_RT_SERVICES_PHYS.load(Ordering::Acquire);
    let rt_pt = EFI_RT_PT_PHYS.load(Ordering::Acquire);
    let scratch_phys = EFI_SCRATCH_PHYS.load(Ordering::Acquire);
    if rt_phys == 0
        || rt_pt == 0
        || scratch_phys == 0
        || rt_phys >= (4u64 << 30)
        || scratch_phys >= (4u64 << 30)
    {
        return;
    }

    let Some(mut report_buf) = EFI_NVRAM_REPORT_BUF.try_lock() else {
        return;
    };
    let total_len = rec.format_report(&mut report_buf[..]);
    if total_len == 0 {
        return;
    }

    let rt_hhdm = phys_to_hhdm(rt_phys) as *const u64;
    // SAFETY: `rt_phys` points to the UEFI `EFI_RUNTIME_SERVICES` table preserved in reserved RAM.
    let (sig, set_var_addr) = unsafe {
        (
            core::ptr::read_volatile(rt_hhdm),
            core::ptr::read_volatile(rt_hhdm.byte_add(0x58)),
        )
    };
    if sig != EFI_RT_SIG || set_var_addr == 0 || set_var_addr >= (4u64 << 30) {
        return;
    }

    let irq = arch::irq_save_disable();
    let old_cr3: u64;
    // SAFETY: Reading `cr3` in Ring 0 with interrupts disabled.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) old_cr3, options(nomem, nostack));
    }
    let cur_pml4_phys = old_cr3 & 0x000F_FFFF_FFFF_F000;

    // Sync live upper-half PML4 entries (heap, guarded stacks, per-CPU mappings) into `rt_pt`
    // while preserving `rt_pt[0]` (the 1:1 lower 4 GiB UEFI runtime identity mapping).
    // SAFETY: Both `cur_pml4_phys` and `rt_pt` are valid 4 KiB page tables mapped RW via HHDM;
    // interrupts are disabled and `CRASH_RECORDED` serializes callers.
    unsafe {
        let src = phys_to_hhdm(cur_pml4_phys) as *const u64;
        let dst = phys_to_hhdm(rt_pt) as *mut u64;
        core::ptr::copy_nonoverlapping(src.add(256), dst.add(256), 256);
    }

    type SetVariableFn =
        unsafe extern "efiapi" fn(*const u16, *const [u8; 16], u32, usize, *const u8) -> usize;
    // SAFETY: `set_var_addr` was validated from `EFI_RUNTIME_SERVICES` (`sig == "RUNTSERV"`,
    // offset `0x58`, below 4 GiB) and will be called while `rt_pt` identity-maps `0..4 GiB`.
    let set_var: SetVariableFn = unsafe { core::mem::transmute(set_var_addr as usize) };

    let scratch_hhdm = phys_to_hhdm(scratch_phys) as *mut u8;
    // SAFETY: Switching to `rt_pt` preserves all live upper-half kernel mappings (`256..512`)
    // and activates the 1:1 physical mapping of `0..4 GiB` needed by UEFI `SetVariable`.
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) rt_pt, options(nostack));
    }

    for idx in 0..MAX_CHUNKS {
        let off = idx * CHUNK_BYTES;
        let len = total_len.saturating_sub(off).min(CHUNK_BYTES);
        let mut name_u16 = [0u16; 12];
        let base = b"CorgosLog";
        for (i, &b) in base.iter().enumerate() {
            name_u16[i] = b as u16;
        }
        name_u16[base.len()] = (b'0' + idx as u8) as u16;
        name_u16[base.len() + 1] = 0;

        // SAFETY: `scratch_phys` owns 8 KiB (<4 GiB) identity-mapped RW; offsets `0..24`, `64..80`,
        // and `128..128+3800` are disjoint and fit inside 8192 bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(
                name_u16.as_ptr() as *const u8,
                scratch_hhdm,
                core::mem::size_of_val(&name_u16),
            );
            core::ptr::copy_nonoverlapping(CORGOS_GUID.as_ptr(), scratch_hhdm.add(64), 16);
            if len > 0 {
                core::ptr::copy_nonoverlapping(
                    report_buf.as_ptr().add(off),
                    scratch_hhdm.add(128),
                    len,
                );
            }
            let _status = set_var(
                scratch_phys as *const u16,
                (scratch_phys + 64) as *const [u8; 16],
                EFI_VAR_NV_BS_RT,
                len,
                if len > 0 {
                    (scratch_phys + 128) as *const u8
                } else {
                    core::ptr::null()
                },
            );
        }
    }

    // SAFETY: Restoring original kernel CR3 and interrupt state.
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) old_cr3, options(nostack));
    }
    arch::irq_restore(irq);
}

#[cfg(not(target_arch = "x86_64"))]
fn persist_report_to_efi_nvram(_rec: &CrashRecord) {}

fn write_record_to_store(p: CrashParams<'_>) {
    let pa = CRASH_STORE_PHYS.load(Ordering::Acquire);
    if pa == 0 {
        return;
    }
    let va = phys_to_hhdm(pa);
    // SAFETY: `CRASH_STORE_PHYS` is a dedicated 16 KiB UEFI-reserved RAM buffer mapped RW via HHDM.
    // All fatal callers either hold `CRASH_RECORDED` exclusively or run on CPU 0 timer tick.
    let dst = unsafe { &mut *(va as *mut CrashRecord) };
    dst.clear_in_place();
    dst.kind = p.kind as u32;
    dst.seq = CRASH_SEQ.fetch_add(1, Ordering::AcqRel);
    dst.arch = CRASH_ARCH.load(Ordering::Relaxed);
    dst.cpu_id = percpu::current_cpu_id();
    dst.exit_code = p.exit_code;
    let snap = time::snapshot();
    dst.unix_secs = snap.unix_sec.max(0) as u64;
    dst.uptime_ns = arch::monotonic_ns();
    dst.fault_pc = p.fault_pc;
    dst.fault_addr = p.fault_addr;
    dst.fault_sp = p.fault_sp;
    if p.capture_bt {
        dst.backtrace_len = capture_kernel_backtrace(&mut dst.backtrace);
    }
    dst.set_daemon_name(p.daemon_name);
    dst.set_msg(p.msg);
    if p.capture_console {
        let n = console::read_tail_nonblocking(&mut dst.log_tail);
        dst.log_tail_len = n as u32;
    }
    dst.finalize();
    flush_to_poc(va, CRASH_STORE_BYTES);
    if p.persist_nvram {
        persist_report_to_efi_nvram(dst);
    }
}

/// Record a fatal crash event into `CrashStore` (first fatal event wins to preserve root cause).
pub fn record_crash(
    kind: CrashKind,
    daemon_name: &[u8],
    exit_code: i32,
    fault_pc: u64,
    fault_addr: u64,
    fault_sp: u64,
    msg: &[u8],
) {
    if CRASH_RECORDED.swap(true, Ordering::AcqRel) {
        return;
    }
    write_record_to_store(CrashParams {
        kind,
        daemon_name,
        exit_code,
        fault_pc,
        fault_addr,
        fault_sp,
        msg,
        capture_bt: true,
        capture_console: true,
        persist_nvram: true,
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

/// Record a Rust kernel panic into `CrashStore` (no-op if a more specific fatal record was already stored).
pub fn record_panic(info: &core::panic::PanicInfo<'_>) {
    if CRASH_RECORDED.load(Ordering::Acquire) {
        return;
    }
    let mut msg_buf = [0u8; CRASH_MSG_CAP];
    let len = {
        let mut w = StackFmt {
            buf: &mut msg_buf,
            len: 0,
        };
        let _ = write!(w, "{info}");
        w.len
    };
    record_crash(
        CrashKind::KernelPanic,
        b"kernel",
        -1,
        0,
        0,
        0,
        &msg_buf[..len],
    );
}

/// Record a non-fatal supervisor crash event in `CrashStore` without locking out subsequent fatal crashes.
pub fn record_user_event(kind: CrashKind, daemon_name: &[u8], exit_code: i32, msg: &[u8]) {
    if CRASH_RECORDED.load(Ordering::Acquire) {
        return;
    }
    write_record_to_store(CrashParams {
        kind,
        daemon_name,
        exit_code,
        fault_pc: 0,
        fault_addr: 0,
        fault_sp: 0,
        msg,
        capture_bt: false,
        capture_console: false,
        persist_nvram: false,
    });
}

/// Periodically refresh a `WatchdogReset` sentinel in `CrashStore` when a hardware watchdog
/// is armed, so an unrecovered kernel hang/reset leaves a durable watchdog crash record.
pub fn heartbeat_watchdog(now_ns: u64) {
    if CRASH_RECORDED.load(Ordering::Acquire) {
        return;
    }
    let last = LAST_WATCHDOG_HB_NS.load(Ordering::Relaxed);
    if now_ns.saturating_sub(last) < 2_000_000_000 {
        return;
    }
    if LAST_WATCHDOG_HB_NS
        .compare_exchange(last, now_ns, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let pa = CRASH_STORE_PHYS.load(Ordering::Acquire);
    if pa == 0 {
        return;
    }
    let va = phys_to_hhdm(pa);
    // SAFETY: `CRASH_STORE_PHYS` is a dedicated 16 KiB HHDM RAM buffer; `heartbeat_watchdog`
    // executes only on CPU 0 timer tick when `!CRASH_RECORDED`.
    let dst = unsafe { &mut *(va as *mut CrashRecord) };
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
    dst.set_daemon_name(b"watchdog");
    dst.set_msg(b"hardware watchdog reset while kernel was unresponsive");
    let n = console::read_tail_nonblocking(&mut dst.log_tail);
    dst.log_tail_len = n as u32;
    dst.finalize();
    flush_to_poc(va, core::mem::size_of::<CrashRecord>());
}

/// Persist the trailing 14 KiB of `CONSOLE_RING` into `CrashStore` as `CrashKind::BootLog`
/// before an intentional bare-metal auto-reboot so `boot_loader` can archive `\EFI\CORGOS\boot.log`.
pub fn record_boot_log(reason: &[u8]) {
    if CRASH_RECORDED.swap(true, Ordering::AcqRel) {
        return;
    }
    write_record_to_store(CrashParams {
        kind: CrashKind::BootLog,
        daemon_name: b"boot_log",
        exit_code: 0,
        fault_pc: 0,
        fault_addr: 0,
        fault_sp: 0,
        msg: reason,
        capture_bt: false,
        capture_console: true,
        persist_nvram: true,
    });
}

/// Clear any tentative non-fatal/watchdog sentinel during an intentional `SYS_SHUTDOWN` or reboot.
pub fn mark_clean_shutdown() {
    if CRASH_RECORDED.load(Ordering::Acquire) {
        return;
    }
    let pa = CRASH_STORE_PHYS.load(Ordering::Acquire);
    if pa == 0 {
        return;
    }
    let va = phys_to_hhdm(pa);
    // SAFETY: Clearing `magic` in the dedicated 16 KiB `CrashStore` buffer during shutdown.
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
    // SAFETY: `prev_crash_phys` is a valid 16 KiB `LOADER_DATA` buffer allocated by `boot_loader`.
    let rec = unsafe { &*ptr };
    if !rec.is_valid_unconsumed() {
        return 0;
    }
    rec.format_report(dst)
}

/// Mark the previous boot's recovered `CrashRecord` consumed after userspace has archived it.
pub fn consume_prev() {
    let pa = PREV_CRASH_PHYS.load(Ordering::Acquire);
    if pa == 0 {
        return;
    }
    let ptr = phys_to_hhdm(pa) as *mut CrashRecord;
    // SAFETY: `prev_crash_phys` is a valid writable 16 KiB buffer mapped via HHDM.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*ptr).consumed), 1);
    }
}
