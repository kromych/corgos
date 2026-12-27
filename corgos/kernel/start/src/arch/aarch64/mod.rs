//! ARMv8.4-A architecture backend for the CorgOS upper-half microkernel.

pub mod cpu;
pub mod gic;
pub mod pmu;
pub mod smp;
pub mod timer;
pub mod trap;

use crate::perf::HwPmuCounters;
use crate::percpu::{cpu_by_id, current_cpu, init_cpu_slot};
use core::arch::asm;
use core::sync::atomic::Ordering;
use corgos_abi::acpi::AcpiPlatformInfo;
use corgos_abi::boot::BootInfo;

pub fn print_cpu_identity() {
    let midr: u64;
    // SAFETY: MIDR_EL1 is a read-only CPU identification register accessible at EL1.
    unsafe { asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack)) };
    crate::bootln!(
        "[cpu] ARMv8.4-A MIDR={:#010x} part={:#05x} r{}p{}",
        midr as u32, (midr >> 4) & 0xfff, (midr >> 20) & 0xf, midr & 0xf
    );
}

/// Saved EL0/EL1 register frame pushed by `vectors.S` (288 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TrapFrame {
    pub x: [u64; 31],
    pub sp_el0: u64,
    pub elr_el1: u64,
    pub spsr_el1: u64,
    pub tpidr_el0: u64,
    pub prev_sp_el1: u64,
}

impl TrapFrame {
    pub fn new_user(entry: u64, user_sp: u64, arg0: u64) -> Self {
        let mut tf = Self::default();
        tf.x[0] = arg0;
        tf.sp_el0 = user_sp;
        tf.elr_el1 = entry;
        tf.spsr_el1 = 0x0; // EL0t with DAIF unmasked
        tf
    }

    pub fn clone_for_fork_child(&self) -> Self {
        let mut c = *self;
        c.x[0] = 0;
        c
    }
}

/// Callee-saved EL1 kernel context switched by `arm64_switch_context`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelContext {
    pub x19: u64,
    pub x20: u64,
    pub x21: u64,
    pub x22: u64,
    pub x23: u64,
    pub x24: u64,
    pub x25: u64,
    pub x26: u64,
    pub x27: u64,
    pub x28: u64,
    pub x29: u64,
    pub x30: u64,
    pub sp: u64,
}

impl KernelContext {
    pub fn new_for_thread(entry: u64, kstack_top: u64) -> Self {
        Self {
            x30: entry,
            sp: kstack_top & !0xF,
            ..Self::default()
        }
    }
}

/// Per-thread ARMv8.4-A NEON/FP register state (`q0..q31` + `FPCR` + `FPSR`, 528 bytes, align 16).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct FpState {
    pub q: [[u64; 2]; 32],
    pub fpcr: u64,
    pub fpsr: u64,
}

impl FpState {
    pub const fn new_clean() -> Self {
        Self {
            q: [[0; 2]; 32],
            fpcr: 0,
            fpsr: 0,
        }
    }
}

extern "C" {
    pub fn arm64_switch_context(prev: *mut KernelContext, next: *const KernelContext);
    pub fn arm64_enter_userspace(tf: *const TrapFrame) -> !;
    pub fn arm64_save_fp(dst: *mut FpState);
    pub fn arm64_restore_fp(src: *const FpState);
}

/// Save the running user thread's live NEON/FP register file into `dst`.
///
/// # Safety
/// `dst` must point to a valid, exclusively owned, 16-byte-aligned `FpState` with IRQs masked.
pub unsafe fn save_fp_state(dst: *mut FpState) {
    // SAFETY: Caller guarantees valid, exclusively owned `dst` and IRQ-masked context switch.
    unsafe { arm64_save_fp(dst) }
}

/// Restore a user thread's NEON/FP register file from `src`.
///
/// # Safety
/// `src` must point to a valid, 16-byte-aligned `FpState` with IRQs masked.
pub unsafe fn restore_fp_state(src: *const FpState) {
    // SAFETY: Caller guarantees valid `src` and IRQ-masked context switch.
    unsafe { arm64_restore_fp(src) }
}

/// Switch callee-saved EL1 kernel registers and stack from `prev` to `next`.
///
/// # Safety
/// `prev` and `next` must be valid, non-overlapping `KernelContext` pointers whose stacks are
/// mapped and exclusively owned, called with DAIF.I masked.
pub unsafe fn switch_context(prev: *mut KernelContext, next: *const KernelContext) {
    // SAFETY: Caller guarantees valid `prev`/`next` contexts and IRQ-masked scheduler handoff.
    unsafe { arm64_switch_context(prev, next) }
}

/// Transition from EL1 to EL0 using `tf` via `eret`.
///
/// # Safety
/// `tf` must point to a valid EL0t `TrapFrame` with the target user address space in `TTBR0_EL1`.
pub unsafe fn enter_userspace(tf: *const TrapFrame) -> ! {
    // SAFETY: Caller guarantees `tf` is a valid EL0t frame and user `TTBR0_EL1` is active.
    unsafe { arm64_enter_userspace(tf) }
}

pub fn init_bsp_early() {
    cpu::init_bsp_early();
}

pub fn init_bsp(_boot_info: &BootInfo, platform: &AcpiPlatformInfo) {
    let mpidr = cpu::read_mpidr_affinity();
    let cpu0 = init_cpu_slot(0, mpidr);
    cpu::init_cpu(cpu0);
    timer::init_bsp(platform);
    gic::init_bsp(platform);
}

pub fn init_ap_cpu(cpu_id: u32) {
    clear_user_ttbr0();
    let cpu = cpu_by_id(cpu_id);
    cpu::init_cpu(cpu);
    gic::init_cpu_interface();
}

pub fn upgrade_fault_stacks_guarded(cpu_id: u32) {
    cpu::upgrade_fault_stacks_guarded(cpu_id);
}

pub fn start_secondary_cpus(platform: &AcpiPlatformInfo) {
    smp::boot_aps(platform);
}

#[inline]
pub fn read_percpu_ptr() -> usize {
    if !cpu::TPIDR_READY.load(Ordering::Acquire) {
        return 0;
    }
    let ptr: usize;
    // SAFETY: Reading `TPIDR_EL1` at EL1 is side-effect free; holds `&CpuLocal` once `TPIDR_READY` is true.
    unsafe {
        asm!("mrs {}, TPIDR_EL1", out(reg) ptr, options(nomem, nostack));
    }
    ptr
}

pub fn set_kernel_stack_for_cpu(_kstack_top: u64) {
    // On AArch64 EL1h uses SP_EL1 directly per thread via KernelContext.sp.
}

#[inline]
pub fn irq_disable() {
    // SAFETY: Executes at EL1; masking DAIF.I does not affect memory safety.
    unsafe { asm!("msr daifset, #2", options(nomem, nostack)) }
}

#[inline]
pub fn irq_save_disable() -> u64 {
    let daif: u64;
    // SAFETY: Executes at EL1; reads DAIF then masks DAIF.I without touching memory or stack.
    unsafe {
        asm!("mrs {}, daif; msr daifset, #2", out(reg) daif, options(nomem, nostack));
    }
    daif
}

#[inline]
pub fn irq_restore(daif: u64) {
    if (daif & (1 << 7)) == 0 {
        // SAFETY: Restores the caller's previously saved unmasked DAIF.I=0 state at EL1.
        unsafe { asm!("msr daifclr, #2", options(nomem, nostack)) }
    }
}

#[inline]
pub fn cpu_idle_halt() {
    // SAFETY: Executes at EL1; `wfi` waits in low power until the next interrupt.
    unsafe { asm!("wfi", options(nomem, nostack)) }
}

/// Atomically sleep in WFI while IRQs remain masked, then unmask IRQs to service the wakeup.
/// ARMv8 `wfi` wakes on any pending IRQ/SGI even with DAIF.I=1, preventing the lost-wakeup
/// window where an IRQ fires between `msr daifclr, #2` and `wfi` and returns straight into `wfi`.
#[inline]
pub fn cpu_enable_irqs_and_halt() {
    // SAFETY: Executing `wfi` with DAIF.I=1 then unmasking IRQs atomically handles pending wakeups.
    unsafe { asm!("dsb sy; wfi; msr daifclr, #2; isb", options(nomem, nostack)) }
}

pub fn clear_user_ttbr0() {
    // SAFETY: Kernel executes exclusively from `TTBR1_EL1` upper-half VAs; clearing `TTBR0_EL1`
    // and flushing EL1 TLB leaves all upper-half kernel mappings intact.
    unsafe {
        asm!(
            "msr TTBR0_EL1, xzr",
            "dsb ish",
            "isb",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            options(nostack),
        );
    }
}

pub fn switch_user_address_space(root_phys: u64, asid: u16) {
    current_cpu()
        .current_asid
        .store(asid as u32, Ordering::Relaxed);
    let ttbr0 = ((asid as u64) << 48) | (root_phys & 0x0000_FFFF_FFFF_F000);
    // SAFETY: `root_phys` is a validated 4 KiB-aligned EL0 L0 table with its allocated ASID;
    // upper-half kernel `TTBR1_EL1` mappings are unaffected.
    unsafe {
        asm!(
            "msr TTBR0_EL1, {}",
            "isb",
            in(reg) ttbr0,
            options(nostack),
        );
    }
}

pub fn flush_tlb_pages(vas: &[u64], asid: u16, remote_active: bool) {
    if vas.is_empty() {
        return;
    }
    if asid == 0 {
        // SAFETY: Batched `tlbi vaae1is` invalidates global upper-half VAs across all CPUs.
        unsafe {
            asm!("dsb ishst", options(nostack));
            for &va in vas {
                let arg = (va >> 12) & 0x0000_0FFF_FFFF_FFFF;
                asm!("tlbi vaae1is, {}", in(reg) arg, options(nostack));
            }
            asm!("dsb ish", "isb", options(nostack));
        }
    } else if remote_active {
        // SAFETY: Batched `tlbi vale1is` broadcasts hardware TLB invalidation for `asid` to all CPUs.
        unsafe {
            asm!("dsb ishst", options(nostack));
            for &va in vas {
                let arg = ((asid as u64) << 48) | ((va >> 12) & 0x0000_0FFF_FFFF_FFFF);
                asm!("tlbi vale1is, {}", in(reg) arg, options(nostack));
            }
            asm!("dsb ish", "isb", options(nostack));
        }
    } else {
        // SAFETY: `remote_active == false` means no other CPU holds `asid`; local `tlbi vale1` suffices.
        unsafe {
            asm!("dsb nshst", options(nostack));
            for &va in vas {
                let arg = ((asid as u64) << 48) | ((va >> 12) & 0x0000_0FFF_FFFF_FFFF);
                asm!("tlbi vale1, {}", in(reg) arg, options(nostack));
            }
            asm!("dsb nsh", "isb", options(nostack));
        }
    }
}

pub fn flush_tlb_page(va: u64, asid: u16) {
    flush_tlb_pages(&[va], asid, true);
}

pub fn flush_tlb_all() {
    // SAFETY: Inner-shareable `tlbi vmalle1is` invalidates EL1/EL0 TLBs across all CPUs safely at EL1.
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack),
        );
    }
}

pub fn send_resched_ipi(target_cpu: u32) {
    let mpidr = cpu_by_id(target_cpu).hw_id.load(Ordering::Acquire);
    current_cpu().perf.ipis_sent.fetch_add(1, Ordering::Relaxed);
    gic::send_sgi(mpidr, gic::SGI_RESCHED);
}

pub fn send_tlb_ipi(target_cpu: u32) {
    let mpidr = cpu_by_id(target_cpu).hw_id.load(Ordering::Acquire);
    current_cpu().perf.ipis_sent.fetch_add(1, Ordering::Relaxed);
    gic::send_sgi(mpidr, gic::SGI_TLB);
}

pub fn irq_configure_and_unmask(irq: u32, target_cpu: u32) {
    let mpidr = cpu_by_id(target_cpu).hw_id.load(Ordering::Acquire);
    gic::configure_spi(irq, mpidr);
    gic::unmask_irq(irq);
}

pub fn irq_mask(irq: u32) {
    gic::mask_irq(irq);
}

pub fn irq_unmask(irq: u32) {
    gic::unmask_irq(irq);
}

pub fn monotonic_ns() -> u64 {
    timer::monotonic_ns()
}

pub fn timer_program_deadline_ns(deadline_ns: u64) {
    timer::program_deadline_ns(deadline_ns);
}

pub fn pmu_init_cpu() -> bool {
    pmu::init_cpu()
}

pub fn pmu_read_counters() -> HwPmuCounters {
    pmu::read_counters()
}

pub fn set_user_tls(tpidr: u64) {
    // SAFETY: `TPIDR_EL0` is the unprivileged EL0 thread-local base register; writing it at EL1 is safe.
    unsafe { asm!("msr TPIDR_EL0, {}", in(reg) tpidr, options(nomem, nostack)) }
}

pub fn ioport_in(_port: u16, _width: u8) -> u32 {
    0
}

pub fn ioport_out(_port: u16, _width: u8, _val: u32) {}
