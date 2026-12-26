//! x86_64 SMP Application Processor bring-up via `INIT`-`SIPI`-`SIPI` trampoline.
//!
//! Copies the 16-bit/32-bit/64-bit trampoline to physical `0x8000` and brings APs
//! online serially. Skips AP boot if the kernel PML4 resides at or above 4 GiB.

use crate::ap_kernel_main;
use crate::arch::x86_64::apic;
use crate::kprintln;
use crate::mm::virt;
use crate::percpu::{cpu_by_id, init_cpu_slot, total_cpus, MAX_CPUS};
use core::arch::global_asm;
use core::sync::atomic::Ordering;
use corgos_abi::acpi::AcpiPlatformInfo;
use crate::layout::phys_to_hhdm;
use corgos_abi::vm::{AP_STACK_SLOT_BASE, PAGE_SIZE};

global_asm!(include_str!("ap_trampoline.S"));

extern "C" {
    static x64_ap_tramp_start: u8;
    static x64_ap_tramp_end: u8;
}

const TRAMPOLINE_PHYS: u64 = 0x8000;
const TRAMPOLINE_PAGE: u8 = (TRAMPOLINE_PHYS >> 12) as u8;
const AP_STACK_PAGES: usize = 8;

fn delay_us(us: u64) {
    let target = apic::monotonic_ns().saturating_add(us * 1_000);
    while apic::monotonic_ns() < target {
        core::hint::spin_loop();
    }
}

pub fn boot_aps(platform: &AcpiPlatformInfo) {
    let target_cpus = total_cpus().min(MAX_CPUS as u32);
    if target_cpus <= 1 {
        return;
    }
    let bsp_lapic = apic::lapic_id() as u64;
    let cr3_phys = virt::kernel_root_pt_phys();
    if cr3_phys >= (1u64 << 32) {
        kprintln!("[smp] Skipping x86_64 AP boot: PML4 at or above 4 GiB");
        return;
    }

    let tramp_start = core::ptr::addr_of!(x64_ap_tramp_start) as usize;
    let tramp_len = (core::ptr::addr_of!(x64_ap_tramp_end) as usize) - tramp_start;
    assert!(tramp_len <= 0x100, "AP trampoline exceeds mailbox offset 0x100");

    // Temporarily identity-map physical 0..2 MiB for the real-mode -> 64-bit transition.
    virt::set_temp_identity_2m(0, true);

    let tramp_va = phys_to_hhdm(TRAMPOLINE_PHYS) as *mut u8;
    // SAFETY: Physical page `0x8000` is reserved below 1 MiB (never in `PageBitmap`) and mapped RW
    // via HHDM; `tramp_len <= 0x100` was asserted above, and GDT/`GDTR` sit at `+0x120..+0x150`.
    unsafe {
        core::ptr::write_bytes(tramp_va, 0, PAGE_SIZE);
        core::ptr::copy_nonoverlapping(tramp_start as *const u8, tramp_va, tramp_len);

        let gdt_va = phys_to_hhdm(TRAMPOLINE_PHYS + 0x130) as *mut u64;
        core::ptr::write_volatile(gdt_va.add(0), 0x0000_0000_0000_0000); // 0x00 null
        core::ptr::write_volatile(gdt_va.add(1), 0x00CF_9A00_0000_FFFF); // 0x08 32-bit code
        core::ptr::write_volatile(gdt_va.add(2), 0x00AF_9A00_0000_FFFF); // 0x10 64-bit code
        core::ptr::write_volatile(gdt_va.add(3), 0x00CF_9200_0000_FFFF); // 0x18 data

        let gdtr_va = phys_to_hhdm(TRAMPOLINE_PHYS + 0x120) as *mut u8;
        core::ptr::write_unaligned(gdtr_va as *mut u16, 31u16);
        core::ptr::write_unaligned(gdtr_va.add(2) as *mut u32, (TRAMPOLINE_PHYS + 0x130) as u32);
    }

    let mut next_cpu_id = 1u32;
    for &acpi_cpu in &platform.cpus[..platform.cpu_count] {
        if !acpi_cpu.enabled || acpi_cpu.hw_id == bsp_lapic {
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
        let cpu_slot = init_cpu_slot(cpu_id, acpi_cpu.hw_id);
        cpu_slot.kernel_rsp.store(stack_top, Ordering::Release);

        // SAFETY: Physical `0x8100..0x8120` is our AP boot mailbox page; APs are brought up serially
        // one at a time, waiting for `online` before reusing the mailbox.
        unsafe {
            let mbox = phys_to_hhdm(TRAMPOLINE_PHYS + 0x100) as *mut u64;
            core::ptr::write_volatile(mbox.add(0), cr3_phys);
            core::ptr::write_volatile(mbox.add(1), stack_top);
            core::ptr::write_volatile(mbox.add(2), ap_kernel_main as *const () as usize as u64);
            core::ptr::write_volatile(mbox.add(3), cpu_id as u64);
        }
        core::sync::atomic::fence(Ordering::SeqCst);

        let lapic_id = acpi_cpu.hw_id as u32;
        apic::send_init_ipi(lapic_id);
        delay_us(10_000);
        apic::send_startup_ipi(lapic_id, TRAMPOLINE_PAGE);
        delay_us(200);
        if !cpu_by_id(cpu_id).online.load(Ordering::Acquire) {
            apic::send_startup_ipi(lapic_id, TRAMPOLINE_PAGE);
        }

        let deadline = apic::monotonic_ns().saturating_add(1_000_000_000);
        while !cpu_by_id(cpu_id).online.load(Ordering::Acquire) && apic::monotonic_ns() < deadline {
            core::hint::spin_loop();
        }
        // A late AP can still be reading the shared trampoline mailbox.
        // Never recycle its stack and CPU number for a different processor.
        if !cpu_by_id(cpu_id).online.load(Ordering::Acquire) {
            kprintln!("[smp] CPU {cpu_id} startup timed out, stopping AP startup");
            break;
        }
    }

    // Remove temporary low-memory identity map once AP bring-up completes.
    virt::set_temp_identity_2m(0, false);
}
