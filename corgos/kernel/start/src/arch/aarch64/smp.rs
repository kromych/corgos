//! ARMv8.4-A SMP Application Processor bring-up via PSCI `CPU_ON`.
//!
//! Starts secondary cores serially with a temporary 0..64 GiB identity `TTBR0_EL1`
//! that `ap_kernel_main` clears once running in the upper half.

use crate::ap_kernel_main;
use crate::arch::aarch64::cpu;
use crate::arch::aarch64::timer;
use crate::boot_info_snapshot;
use crate::kprintln;
use crate::mm::phys;
use crate::mm::virt;
use crate::percpu::{cpu_by_id, init_cpu_slot, total_cpus, MAX_CPUS};
use core::arch::asm;
use core::sync::atomic::Ordering;
use corgos_abi::acpi::AcpiPlatformInfo;
use corgos_abi::vm::{phys_to_hhdm, AP_STACK_SLOT_BASE};

const PSCI_CPU_ON_64: u64 = 0xC400_0003;
const AP_STACK_PAGES: usize = 8;

extern "C" {
    fn arm64_ap_trampoline();
}

#[repr(C, align(64))]
struct ApBootParams {
    mair_el1: u64,
    tcr_el1: u64,
    ttbr0_identity_phys: u64,
    ttbr1_kernel_phys: u64,
    upper_stack_top_va: u64,
    upper_entry_va: u64,
    cpu_id: u64,
}

fn psci_cpu_on(use_hvc: bool, target_mpidr: u64, entry_phys: u64, ctx_phys: u64) -> i64 {
    let ret: i64;
    // SAFETY: Follows the ARM PSCI 1.0 `CPU_ON` (`smc`/`hvc`) calling convention; `entry_phys` and
    // `ctx_phys` point to the initialized AP trampoline and cache-cleaned `ApBootParams` page.
    unsafe {
        if use_hvc {
            asm!(
                "hvc #0",
                inout("x0") PSCI_CPU_ON_64 => ret,
                in("x1") target_mpidr,
                in("x2") entry_phys,
                in("x3") ctx_phys,
                options(nostack),
            );
        } else {
            asm!(
                "smc #0",
                inout("x0") PSCI_CPU_ON_64 => ret,
                in("x1") target_mpidr,
                in("x2") entry_phys,
                in("x3") ctx_phys,
                options(nostack),
            );
        }
    }
    ret
}

pub fn boot_aps(platform: &AcpiPlatformInfo) {
    let target_cpus = total_cpus().min(MAX_CPUS as u32);
    if target_cpus <= 1 {
        return;
    }
    let bi = boot_info_snapshot();
    let bsp_mpidr = cpu::read_mpidr_affinity();
    let tramp_va = arm64_ap_trampoline as *const () as usize as u64;
    let tramp_phys = bi.kernel_phys_base + (tramp_va - bi.kernel_virt_base);

    let Some(id_ttbr0) = virt::build_ap_identity_ttbr0(tramp_phys) else {
        kprintln!("[smp] OOM allocating ARM64 AP identity table");
        return;
    };

    let mair: u64;
    let tcr: u64;
    // SAFETY: Reading `MAIR_EL1` and `TCR_EL1` on the BSP at EL1 is side-effect free.
    unsafe {
        asm!("mrs {}, MAIR_EL1", out(reg) mair, options(nomem, nostack));
        asm!("mrs {}, TCR_EL1", out(reg) tcr, options(nomem, nostack));
    }

    let use_hvc = platform.psci_use_hvc || !platform.psci_compliant;
    let mut next_cpu_id = 1u32;

    for &acpi_cpu in &platform.cpus[..platform.cpu_count] {
        let mpidr = acpi_cpu.hw_id & 0x0000_00FF_00FF_FFFF;
        if !acpi_cpu.enabled || mpidr == bsp_mpidr {
            continue;
        }
        if next_cpu_id >= target_cpus {
            break;
        }
        let cpu_id = next_cpu_id;
        next_cpu_id += 1;

        let Ok(stack_top) = virt::map_guarded_stack_slot(AP_STACK_SLOT_BASE + cpu_id, AP_STACK_PAGES) else {
            break;
        };
        let Some(param_phys) = phys::alloc_page_zeroed_tagged(phys::PageTag::KernelOther) else {
            break;
        };
        let cpu_slot = init_cpu_slot(cpu_id, mpidr);
        cpu_slot.kernel_rsp.store(stack_top, Ordering::Release);

        let params = ApBootParams {
            mair_el1: mair,
            tcr_el1: tcr,
            ttbr0_identity_phys: id_ttbr0,
            ttbr1_kernel_phys: virt::kernel_root_pt_phys(),
            upper_stack_top_va: stack_top,
            upper_entry_va: ap_kernel_main as *const () as usize as u64,
            cpu_id: cpu_id as u64,
        };
        // SAFETY: `param_phys` is a freshly allocated, 4 KiB-aligned page mapped RW via HHDM,
        // and `dc cvac` cleans it to Point of Coherency before PSCI starts the AP.
        unsafe {
            core::ptr::write_volatile(phys_to_hhdm(param_phys) as *mut ApBootParams, params);
            // Clean data cache to Point of Coherency so AP sees params before enabling MMU.
            asm!(
                "dc cvac, {p}",
                "dsb sy",
                p = in(reg) phys_to_hhdm(param_phys),
                options(nostack),
            );
        }

        let rc = psci_cpu_on(use_hvc, mpidr, tramp_phys, param_phys);
        if rc != 0 {
            kprintln!("[smp] PSCI CPU_ON failed for cpu {cpu_id} (mpidr={mpidr:#x}): rc={rc}");
            continue;
        }

        let deadline = timer::monotonic_ns().saturating_add(150_000_000);
        while !cpu_by_id(cpu_id).online.load(Ordering::Acquire) && timer::monotonic_ns() < deadline
        {
            core::hint::spin_loop();
        }
    }
}
