//! ARMv8.4-A CPU configuration: VBAR_EL1, TPIDR_EL1, dedicated per-CPU fault & SError stacks,
//! EL0 FP/NEON enable, and TCR_EL1 user half.

use crate::percpu::{CpuLocal, MAX_CPUS};
use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

pub static TPIDR_READY: AtomicBool = AtomicBool::new(false);

const ARM64_FAULT_STACK_SIZE: usize = 16384; // 16 KiB per dedicated fault stack

#[repr(C, align(16))]
struct PerCpuFaultStacks {
    sync_fault_stack: [u8; ARM64_FAULT_STACK_SIZE],
    serror_stack: [u8; ARM64_FAULT_STACK_SIZE],
}

impl PerCpuFaultStacks {
    const fn new() -> Self {
        Self {
            sync_fault_stack: [0; ARM64_FAULT_STACK_SIZE],
            serror_stack: [0; ARM64_FAULT_STACK_SIZE],
        }
    }
}

static mut ARM64_FAULT_STACKS: [PerCpuFaultStacks; MAX_CPUS] =
    [const { PerCpuFaultStacks::new() }; MAX_CPUS];

extern "C" {
    static arm64_exception_vectors: u8;
}

pub fn read_mpidr_affinity() -> u64 {
    let raw: u64;
    // SAFETY: Reading `MPIDR_EL1` at EL1 is side-effect free and identifies the current core affinity.
    unsafe {
        asm!("mrs {}, MPIDR_EL1", out(reg) raw, options(nomem, nostack));
    }
    raw & 0x0000_00FF_00FF_FFFF
}

/// Install upper-half `VBAR_EL1` and clear any firmware-provided `TPIDR_EL1` poison value
/// before the bootloader lower-half trampoline is unmapped.
pub fn init_bsp_early() {
    let vbar = core::ptr::addr_of!(arm64_exception_vectors) as u64;
    // SAFETY: Runs at EL1 on BSP entry before lower-half TTBR0 is cleared; installs CorgOS's
    // 2 KiB-aligned upper-half exception vectors and clears `TPIDR_EL1` to 0.
    unsafe {
        asm!(
            "msr TPIDR_EL1, xzr",
            "msr VBAR_EL1, {vbar}",
            "isb",
            vbar = in(reg) vbar,
            options(nostack),
        );
    }
}

pub fn init_cpu(cpu_local: &'static CpuLocal) {
    let idx = (cpu_local.cpu_id as usize).min(MAX_CPUS - 1);
    // SAFETY: Each CPU `idx` exclusively owns `ARM64_FAULT_STACKS[idx]`; computing the end-of-array
    // stack-top pointers stays within the static 16 KiB buffers without dereferencing.
    let (fault_top, serror_top) = unsafe {
        let s = &ARM64_FAULT_STACKS[idx];
        (
            s.sync_fault_stack.as_ptr().add(ARM64_FAULT_STACK_SIZE) as u64,
            s.serror_stack.as_ptr().add(ARM64_FAULT_STACK_SIZE) as u64,
        )
    };
    cpu_local.fault_stack_top.store(fault_top, Ordering::Release);
    cpu_local.serror_stack_top.store(serror_top, Ordering::Release);

    let ptr = cpu_local as *const CpuLocal as usize;
    let vbar = core::ptr::addr_of!(arm64_exception_vectors) as u64;
    // SAFETY: Runs at EL1 during CPU init; `ptr` is `&'static CpuLocal`, `vbar` is the 2 KiB-aligned
    // `arm64_exception_vectors` table, and `CPACR_EL1`/`TCR_EL1` configure EL0 FP/NEON and 48-bit TTBR0.
    unsafe {
        // Bind per-CPU pointer in TPIDR_EL1 and install EL1 exception vectors.
        asm!(
            "msr TPIDR_EL1, {ptr}",
            "msr VBAR_EL1, {vbar}",
            "isb",
            ptr = in(reg) ptr,
            vbar = in(reg) vbar,
            options(nostack),
        );
        TPIDR_READY.store(true, Ordering::Release);

        // Enable FP/NEON for EL0 and EL1 (`CPACR_EL1.FPEN = 0b11`, bits 21:20).
        let mut cpacr: u64;
        asm!("mrs {}, CPACR_EL1", out(reg) cpacr, options(nomem, nostack));
        cpacr |= 0b11 << 20;
        asm!("msr CPACR_EL1, {}; isb", in(reg) cpacr, options(nostack));

        // Ensure TCR_EL1 lower half (TTBR0) is configured for 48-bit 4 KiB user pages:
        // T0SZ=16, EPD0=0, IRGN0=WB(01), ORGN0=WB(01), SH0=Inner(11), TG0=4KB(00).
        let mut tcr: u64;
        asm!("mrs {}, TCR_EL1", out(reg) tcr, options(nomem, nostack));
        let lower_mask: u64 = 0xFFFF;
        // T0SZ = 16, EPD0 = 0, IRGN0 = WB WA (01), ORGN0 = WB WA (01), SH0 = Inner (11), TG0 = 4 KiB (00)
        let user_tcr: u64 = 16u64 | (0b01u64 << 8) | (0b01u64 << 10) | (0b11u64 << 12);
        let new_tcr = (tcr & !lower_mask) | user_tcr;
        asm!(
            "msr TCR_EL1, {}",
            "dsb ish",
            "isb",
            in(reg) new_tcr,
            options(nostack),
        );
    }
}

/// Upgrade this CPU's EL1 synchronous fault and SError stacks from static BSS fallback buffers
/// to dedicated upper-half virtual slots with unmapped overflow and underflow guard pages.
pub fn upgrade_fault_stacks_guarded(cpu_id: u32) {
    use crate::mm::virt;
    use crate::percpu::cpu_by_id;
    use corgos_abi::vm::FAULT_STACK_SLOT_BASE;

    const FAULT_PAGES: usize = 4; // 16 KiB per fault stack + 4 KiB overflow guard + 44 KiB underflow guard
    let base_slot = FAULT_STACK_SLOT_BASE + cpu_id * 4;
    let sync_top = virt::map_guarded_stack_slot(base_slot, FAULT_PAGES)
        .expect("OOM mapping guarded ARM64 sync fault stack");
    let serror_top = virt::map_guarded_stack_slot(base_slot + 1, FAULT_PAGES)
        .expect("OOM mapping guarded ARM64 SError stack");

    let cpu_local = cpu_by_id(cpu_id);
    cpu_local.fault_stack_top.store(sync_top, Ordering::Release);
    cpu_local
        .serror_stack_top
        .store(serror_top, Ordering::Release);
}
