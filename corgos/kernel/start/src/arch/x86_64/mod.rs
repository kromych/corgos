//! x86-64-v3 architecture backend for the CorgOS upper-half microkernel.

pub mod apic;
pub mod cpu;
pub mod idt;
pub mod pmu;
pub mod smp;
pub mod xhci_dbc;

use crate::perf::HwPmuCounters;
use crate::percpu::{cpu_by_id, current_cpu, init_cpu_slot};
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use corgos_abi::acpi::AcpiPlatformInfo;
use corgos_abi::boot::BootInfo;

pub(crate) static GS_BASE_READY: AtomicBool = AtomicBool::new(false);
static XCR0_ACTIVE_MASK: AtomicU32 = AtomicU32::new(3);
/// Active x86-64 FPU/SIMD save engine: `0` = `FXSAVE64`, `1` = `XSAVE64`, `2` = `XSAVEOPT64`.
static FP_SAVE_MODE: AtomicU8 = AtomicU8::new(1);
static XSAVE_AREA_BYTES: AtomicU32 = AtomicU32::new(512);
static MWAIT_IDLE_ENABLED: AtomicBool = AtomicBool::new(false);
static MWAIT_IDLE_HINT: AtomicU32 = AtomicU32::new(0);
static HWP_INFO_PACKED: AtomicU32 = AtomicU32::new(0);

pub(crate) fn configure_mwait_idle(enabled: bool, hint: u32) {
    MWAIT_IDLE_HINT.store(hint, Ordering::Release);
    MWAIT_IDLE_ENABLED.store(enabled, Ordering::Release);
}

pub(crate) fn record_hwp_info(lowest: u8, highest: u8, epp: u8) {
    let packed = (1u32 << 24) | ((epp as u32) << 16) | ((highest as u32) << 8) | (lowest as u32);
    HWP_INFO_PACKED.store(packed, Ordering::Release);
}

pub const FP_MODE_FXSAVE: u8 = 0;
pub const FP_MODE_XSAVE: u8 = 1;
pub const FP_MODE_XSAVEOPT: u8 = 2;

pub(crate) fn configure_fp_engine(mode: u8, xcr0_mask: u32, area_bytes: u32) {
    FP_SAVE_MODE.store(mode, Ordering::Release);
    XCR0_ACTIVE_MASK.store(xcr0_mask, Ordering::Release);
    XSAVE_AREA_BYTES.store(area_bytes, Ordering::Release);
}

pub fn fp_engine_summary() -> (&'static str, u32, u32) {
    let name = match FP_SAVE_MODE.load(Ordering::Acquire) {
        FP_MODE_XSAVEOPT => "XSAVEOPT64",
        FP_MODE_XSAVE => "XSAVE64",
        _ => "FXSAVE64",
    };
    (
        name,
        XCR0_ACTIVE_MASK.load(Ordering::Acquire),
        XSAVE_AREA_BYTES.load(Ordering::Acquire),
    )
}

pub const KERNEL_CS: u64 = 0x08;
#[allow(dead_code)]
pub const KERNEL_DS: u64 = 0x10;
pub const USER_DS: u64 = 0x23;
pub const USER_CS: u64 = 0x2B;

/// Saved full user/exception register frame pushed by `trap.S` (`isr_common` / `syscall_entry`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub err_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

impl TrapFrame {
    pub fn new_user(entry: u64, user_sp: u64, arg0: u64) -> Self {
        Self {
            rdi: arg0,
            rip: entry,
            cs: USER_CS,
            rflags: 0x202, // `IF=1`, reserved bit 1=1
            rsp: user_sp,
            ss: USER_DS,
            ..Self::default()
        }
    }

    pub fn clone_for_fork_child(&self) -> Self {
        let mut c = *self;
        c.rax = 0;
        c
    }
}

/// Callee-saved kernel context switched by `switch_context`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelContext {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbx: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub rip: u64,
}

impl KernelContext {
    pub fn new_for_thread(entry: u64, kstack_top: u64) -> Self {
        // Place entry address on top of kernel stack so `ret` jumps into trampoline.
        let sp = (kstack_top - 8) & !0xF;
        // SAFETY: `kstack_top` is the top of a freshly mapped RW guarded kernel stack owned by
        // the new thread; `sp` is 8-byte aligned and inside the top mapped stack page.
        unsafe {
            *(sp as *mut u64) = entry;
        }
        Self {
            rsp: sp,
            rip: entry,
            ..Self::default()
        }
    }
}

/// Per-thread x86-64-v3 XSAVE/AVX2 state area (`XCR0 = x87 | SSE | AVX = 7`, 1024 bytes, align 64).
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct FpState {
    pub data: [u8; 1024],
}

impl FpState {
    pub const fn new_clean() -> Self {
        let mut data = [0u8; 1024];
        // Architectural reset defaults: `FCW = 0x037F` (@0), `MXCSR = 0x1F80` (@24), `XSTATE_BV = 0` (@512).
        data[0] = 0x7F;
        data[1] = 0x03;
        data[24] = 0x80;
        data[25] = 0x1F;
        Self { data }
    }
}

/// Save the running user thread's live x87/SSE (and AVX if enabled) state into `dst` using the
/// fastest CPU-supported instruction (`XSAVEOPT64` -> `XSAVE64` -> `FXSAVE64`).
///
/// # Safety
/// `dst` must point to a valid, exclusively owned, 64-byte-aligned `FpState` with interrupts disabled.
pub unsafe fn save_fp_state(dst: *mut FpState) {
    let mode = FP_SAVE_MODE.load(Ordering::Relaxed);
    let mask = XCR0_ACTIVE_MASK.load(Ordering::Relaxed);
    // SAFETY: `cpu::init_cpu` verified CPUID leaf `0x0D` area size <= 1024 B and enabled
    // `CR4.OSXSAVE` + `XCR0 = mask` whenever `mode != FP_MODE_FXSAVE`; `dst` is 64-byte aligned.
    unsafe {
        match mode {
            FP_MODE_XSAVEOPT => asm!(
                "xsaveopt64 [{p}]",
                p = in(reg) dst,
                in("eax") mask,
                in("edx") 0u32,
                options(nostack, preserves_flags),
            ),
            FP_MODE_XSAVE => asm!(
                "xsave64 [{p}]",
                p = in(reg) dst,
                in("eax") mask,
                in("edx") 0u32,
                options(nostack, preserves_flags),
            ),
            _ => asm!(
                "fxsave64 [{p}]",
                p = in(reg) dst,
                options(nostack, preserves_flags),
            ),
        }
    }
}

/// Restore a user thread's x87/SSE (and AVX if enabled) state from `src` via `XRSTOR64` or `FXRSTOR64`.
///
/// # Safety
/// `src` must point to a valid, 64-byte-aligned `FpState` with interrupts disabled.
pub unsafe fn restore_fp_state(src: *const FpState) {
    let mode = FP_SAVE_MODE.load(Ordering::Relaxed);
    let mask = XCR0_ACTIVE_MASK.load(Ordering::Relaxed);
    // SAFETY: `cpu::init_cpu` enabled `CR4.OSXSAVE` and `XCR0 = mask` whenever `mode != FP_MODE_FXSAVE`;
    // `src` is 64-byte aligned and 1024 B.
    unsafe {
        if mode == FP_MODE_FXSAVE {
            asm!(
                "fxrstor64 [{p}]",
                p = in(reg) src,
                options(nostack, preserves_flags),
            );
        } else {
            asm!(
                "xrstor64 [{p}]",
                p = in(reg) src,
                in("eax") mask,
                in("edx") 0u32,
                options(nostack, preserves_flags),
            );
        }
    }
}

extern "C" {
    pub fn x64_switch_context(prev: *mut KernelContext, next: *const KernelContext);
    pub fn x64_enter_userspace(tf: *const TrapFrame) -> !;
}

/// Switch callee-saved kernel registers and stack from `prev` to `next`.
///
/// # Safety
/// `prev` and `next` must be valid, non-overlapping `KernelContext` pointers whose stacks are
/// mapped and exclusively owned, called with interrupts disabled.
pub unsafe fn switch_context(prev: *mut KernelContext, next: *const KernelContext) {
    // SAFETY: Caller guarantees valid `prev`/`next` contexts and IRQ-disabled scheduler handoff.
    unsafe { x64_switch_context(prev, next) }
}

/// Transition from Ring 0 to Ring 3 using `tf` via `iretq`.
///
/// # Safety
/// `tf` must point to a valid Ring 3 `TrapFrame` (`USER_CS`/`USER_DS`) with the target user
/// address space active in `CR3`.
pub unsafe fn enter_userspace(tf: *const TrapFrame) -> ! {
    // SAFETY: Caller guarantees `tf` is a valid Ring 3 frame and user CR3 is active.
    unsafe { x64_enter_userspace(tf) }
}

pub fn init_bsp_early() {}

pub fn init_bsp(boot_info: &BootInfo, platform: &AcpiPlatformInfo) {
    let bsp_hw_id = apic::read_initial_lapic_id();
    let cpu0 = init_cpu_slot(0, bsp_hw_id as u64);
    cpu::init_cpu(0, cpu0, boot_info.kernel_stack_top);
    idt::init_global_idt();
    idt::load_idt();
    apic::init_bsp(platform);
    let (fp_name, fp_xcr0, fp_bytes) = fp_engine_summary();
    crate::kprintln!(
        "[cpu0] FPU/SIMD context switch: {} (XCR0={:#x}, area={} B)",
        fp_name,
        fp_xcr0,
        fp_bytes
    );
    let hwp = HWP_INFO_PACKED.load(Ordering::Acquire);
    let mwait_on = MWAIT_IDLE_ENABLED.load(Ordering::Acquire);
    if hwp != 0 || mwait_on {
        crate::kprintln!(
            "[cpu0] Power mgmt: mwait_cstate={} (hint={:#x}), hwp={} (min={}, max={}, epp={:#x})",
            mwait_on,
            MWAIT_IDLE_HINT.load(Ordering::Acquire),
            hwp != 0,
            hwp & 0xFF,
            (hwp >> 8) & 0xFF,
            (hwp >> 16) & 0xFF
        );
    }

    // On headless systems without a physical 16550A COM1 port (or when DbC is explicitly requested),
    // activate the xHCI USB3 Debug Capability console. When UEFI GOP framebuffer console is active
    // and DbC was not requested, keep the PCH xHCI controller free for userspace `xhcid`.
    let com_port = boot_info.serial_base as u16;
    let gop_console = boot_info.serial_kind == corgos_abi::boot::SERIAL_GOP_FB
        || (boot_info.fb_phys != 0 && boot_info.serial_kind != corgos_abi::boot::SERIAL_XHCI_DBC);
    let need_dbc = boot_info.serial_kind == corgos_abi::boot::SERIAL_XHCI_DBC
        || (!gop_console
            && (boot_info.serial_kind == corgos_abi::boot::SERIAL_NONE
                || !xhci_dbc::probe_com1_present(com_port)));
    if need_dbc {
        if let Some((bar_phys, dbc_off)) = xhci_dbc::try_init_from_acpi(platform) {
            crate::console::enable_xhci_dbc(bar_phys + dbc_off as u64);
            crate::kprintln!(
                "[console] Legacy COM absent; activated xHCI USB3 DbC @ {:#012x}+{:#x}",
                bar_phys,
                dbc_off
            );
        }
    } else if boot_info.fb_phys != 0 {
        crate::kprintln!(
            "[console] UEFI GOP framebuffer active: {}x{} (stride={}, fmt={}, PA={:#012x})",
            boot_info.fb_width,
            boot_info.fb_height,
            boot_info.fb_stride,
            boot_info.fb_pixel_format,
            boot_info.fb_phys
        );
    }
}

pub fn init_ap_cpu(cpu_id: u32) {
    let cpu = cpu_by_id(cpu_id);
    let kstack = cpu.kernel_rsp.load(Ordering::Acquire);
    cpu::init_cpu(cpu_id, cpu, kstack);
    idt::load_idt();
    apic::init_ap();
}

pub fn upgrade_fault_stacks_guarded(cpu_id: u32) {
    cpu::upgrade_fault_stacks_guarded(cpu_id);
}

pub fn start_secondary_cpus(platform: &AcpiPlatformInfo) {
    smp::boot_aps(platform);
}

#[inline]
pub fn read_percpu_ptr() -> usize {
    if !GS_BASE_READY.load(Ordering::Acquire) {
        return 0;
    }
    let ptr: usize;
    // SAFETY: `GS_BASE_READY` is set strictly after `wrmsr(MSR_GS_BASE, &CpuLocal)` in `cpu::init_cpu`.
    unsafe {
        asm!("mov {}, gs:[0]", out(reg) ptr, options(nomem, nostack, preserves_flags));
    }
    ptr
}

pub fn set_kernel_stack_for_cpu(kstack_top: u64) {
    cpu::set_tss_rsp0(current_cpu().cpu_id, kstack_top);
}

#[inline]
pub fn irq_disable() {
    // SAFETY: Kernel executes in Ring 0; `cli` masks local interrupts without affecting memory.
    unsafe { asm!("cli", options(nomem, nostack)) }
}

#[inline]
pub fn irq_save_disable() -> u64 {
    let flags: u64;
    // SAFETY: Kernel executes in Ring 0; pushes/pops RFLAGS to save `IF` and clears `IF` atomically.
    unsafe {
        asm!("pushfq; pop {}; cli", out(reg) flags, options(nomem));
    }
    flags
}

#[inline]
pub fn irq_restore(flags: u64) {
    if (flags & (1 << 9)) != 0 {
        // SAFETY: Restores the caller's previously saved `IF=1` interrupt-enabled state in Ring 0.
        unsafe { asm!("sti", options(nomem, nostack)) }
    }
}

#[inline]
pub fn cpu_idle_halt() {
    // SAFETY: Kernel executes in Ring 0; `hlt` idles the CPU until the next interrupt.
    unsafe { asm!("hlt", options(nomem, nostack)) }
}

/// Atomically enable interrupts and sleep in the deepest safe CPU idle state until the next
/// IRQ/IPI (`MONITOR`/`MWAIT` C-state on bare-metal ARAT CPUs, or `sti; hlt` on hypervisors).
#[inline]
pub fn cpu_enable_irqs_and_halt() {
    if MWAIT_IDLE_ENABLED.load(Ordering::Relaxed) {
        let cpu = current_cpu();
        let addr = &cpu.mwait_wake as *const core::sync::atomic::AtomicU64 as u64;
        let hint = MWAIT_IDLE_HINT.load(Ordering::Relaxed);
        // SAFETY: `cpu::init_cpu` verified `CPUID.01H:ECX[3]` (MONITOR/MWAIT),
        // `CPUID.05H:ECX[1:0] == 0b11` (break-on-interrupt even while `IF=0`), `ARAT`,
        // and `!hypervisor`. Arming `monitor` with `IF=0`, re-checking pending work, and
        // executing `mwait` (`ecx=1`) followed by `sti` eliminates any lost-wakeup window.
        unsafe {
            asm!(
                "monitor",
                in("rax") addr,
                in("ecx") 0u32,
                in("edx") 0u32,
                options(nostack, preserves_flags),
            );
        }
        if !cpu.inbox.is_empty() || cpu.has_pending_wakes() {
            // SAFETY: Re-enable interrupts before returning to idle loop to service pending work.
            unsafe { asm!("sti", options(nomem, nostack)) };
            return;
        }
        // SAFETY: `monitor` was just armed above with `IF=0`; `ecx=1` guarantees `mwait` breaks
        // on any masked pending interrupt, and `sti` immediately delivers it.
        unsafe {
            asm!(
                "mwait",
                "sti",
                in("eax") hint,
                in("ecx") 1u32,
                options(nostack, preserves_flags),
            );
        }
        return;
    }
    // SAFETY: `sti; hlt` executes in Ring 0; the `sti` interrupt shadow prevents a lost wakeup before `hlt`.
    unsafe { asm!("sti; hlt", options(nomem, nostack)) }
}

pub fn switch_user_address_space(root_phys: u64, asid: u16) {
    current_cpu()
        .current_asid
        .store(asid as u32, Ordering::Relaxed);
    // SAFETY: `root_phys` is a validated 4 KiB-aligned PML4 sharing the upper-half kernel mappings.
    unsafe {
        asm!("mov cr3, {}", in(reg) root_phys, options(nostack));
    }
}

pub fn flush_tlb_pages(vas: &[u64], _asid: u16, _remote_active: bool) {
    for &va in vas {
        // SAFETY: `invlpg` in Ring 0 invalidates the local TLB entry for `va` without accessing RAM.
        unsafe {
            asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
        }
    }
}

pub fn flush_tlb_page(va: u64, _asid: u16) {
    // SAFETY: `invlpg` in Ring 0 invalidates the local TLB entry for `va` without accessing RAM.
    unsafe {
        asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
    }
}

pub fn flush_tlb_all() {
    // SAFETY: Reloading CR3 with its own current value flushes non-global TLB entries safely in Ring 0.
    unsafe {
        let cr3: u64;
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack));
        asm!("mov cr3, {}", in(reg) cr3, options(nostack));
    }
}

pub fn send_resched_ipi(target_cpu: u32) {
    let hw_id = cpu_by_id(target_cpu).hw_id.load(Ordering::Acquire) as u32;
    current_cpu().perf.ipis_sent.fetch_add(1, Ordering::Relaxed);
    apic::send_ipi(hw_id, idt::VEC_IPI_RESCHED);
}

pub fn send_tlb_ipi(target_cpu: u32) {
    let hw_id = cpu_by_id(target_cpu).hw_id.load(Ordering::Acquire) as u32;
    current_cpu().perf.ipis_sent.fetch_add(1, Ordering::Relaxed);
    apic::send_ipi(hw_id, idt::VEC_IPI_TLB);
}

pub fn irq_configure_and_unmask(irq: u32, target_cpu: u32) {
    // IRQs >= 128 (`vectors 0xA0..0xDF`) are dedicated to direct Local APIC MSI/MSI-X
    // delivery and must never touch IOAPIC redirection entries (e.g., 120-pin Intel PCH IOAPICs).
    if irq < 128 {
        let hw_id = cpu_by_id(target_cpu).hw_id.load(Ordering::Acquire) as u8;
        apic::ioapic_route_irq(irq, (idt::VEC_IRQ_BASE as u32 + irq) as u8, hw_id, false);
    }
}

pub fn irq_mask(irq: u32) {
    if irq < 128 {
        apic::ioapic_set_mask(irq, true);
    }
}

pub fn irq_unmask(irq: u32) {
    if irq < 128 {
        apic::ioapic_set_mask(irq, false);
    }
}

pub fn monotonic_ns() -> u64 {
    apic::monotonic_ns()
}

pub fn timer_program_deadline_ns(deadline_ns: u64) {
    apic::program_lapic_deadline_ns(deadline_ns);
}

pub fn pmu_init_cpu() -> bool {
    pmu::init_cpu()
}

pub fn pmu_read_counters() -> HwPmuCounters {
    pmu::read_counters()
}

pub fn set_user_tls(fs_base: u64) {
    cpu::wrmsr(cpu::MSR_FS_BASE, fs_base);
}

pub fn ioport_in(port: u16, width: u8) -> u32 {
    // SAFETY: Invoked in Ring 0 only for capability-authorized I/O ports (`SYS_IOPORT_IN`).
    unsafe {
        match width {
            1 => {
                let v: u8;
                asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack));
                v as u32
            }
            2 => {
                let v: u16;
                asm!("in ax, dx", out("ax") v, in("dx") port, options(nomem, nostack));
                v as u32
            }
            4 => {
                let v: u32;
                asm!("in eax, dx", out("eax") v, in("dx") port, options(nomem, nostack));
                v
            }
            _ => 0,
        }
    }
}

pub fn ioport_out(port: u16, width: u8, val: u32) {
    // SAFETY: Invoked in Ring 0 only for capability-authorized I/O ports (`SYS_IOPORT_OUT`).
    unsafe {
        match width {
            1 => asm!("out dx, al", in("dx") port, in("al") (val as u8), options(nomem, nostack)),
            2 => asm!("out dx, ax", in("dx") port, in("ax") (val as u16), options(nomem, nostack)),
            4 => asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack)),
            _ => {}
        }
    }
}
