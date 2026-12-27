#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

mod arch;
mod boot_user;
mod random;
mod cap;
mod console;
mod crash;
mod debug_limit;
mod efi_rt;
mod fbcon;
mod gdb;
mod ipc;
mod ipc_refs;
mod irq;
mod jail;
mod layout;
mod mm;
mod perf;
mod percpu;
mod sched;
mod sync;
mod syscall;
mod time;
mod wdat;

use core::sync::atomic::{AtomicBool, Ordering};
use corgos_abi::acpi::{self, AcpiPlatformInfo};
use corgos_abi::boot::{
    BootInfo, MemRegion, ARCH_X86_64_V2, BOOT_FLAG_TEST_PANIC, MAX_BOOT_MEM_REGIONS,
};
use crate::layout::phys_to_hhdm;
use spin::Mutex;

static BOOT_INFO_COPY: Mutex<Option<BootInfo>> = Mutex::new(None);
static PLATFORM_INFO: Mutex<Option<AcpiPlatformInfo>> = Mutex::new(None);
static KERNEL_READY_FOR_APS: AtomicBool = AtomicBool::new(false);

pub fn boot_info_snapshot() -> BootInfo {
    *BOOT_INFO_COPY.lock().as_ref().expect("BootInfo not initialized")
}

pub fn set_runtime_initrd(phys: u64, size: u64) {
    if let Some(bi) = BOOT_INFO_COPY.lock().as_mut() {
        bi.initrd_phys = phys;
        bi.initrd_size = size;
    }
}

pub fn platform_info() -> AcpiPlatformInfo {
    *PLATFORM_INFO.lock().as_ref().unwrap_or(&AcpiPlatformInfo::default())
}

#[panic_handler]
fn panic_handler(info: &core::panic::PanicInfo<'_>) -> ! {
    arch::irq_disable();
    let my_cpu = percpu::current_cpu_id();
    let n_cpus = percpu::total_cpus();
    for cpu_id in 0..n_cpus {
        if cpu_id != my_cpu && percpu::cpu_by_id(cpu_id).online.load(Ordering::Acquire) {
            let _ = percpu::cpu_by_id(cpu_id)
                .inbox
                .push(percpu::CrossCpuMsg::Halt);
            arch::send_resched_ipi(cpu_id);
        }
    }
    console::write_panic_str("\n[KERNEL PANIC] ");
    crash::write_panic_message(&mut PanicWriter, info);
    console::write_panic_str("\n");
    crash::record_panic(info);
    if !crash::panic_reboot_enabled() {
        semihosting::Semihosting.exit_host_failure();
    }
    console::write_panic_str("[KERNEL PANIC] Triggering hardware reset...\n");
    wdat::hardware_reset();
}

struct PanicWriter;
impl core::fmt::Write for PanicWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        console::write_panic_str(s);
        Ok(())
    }
}

/// Entry point for Application Processors (APs) once brought online in the upper half.
pub extern "C" fn ap_kernel_main(cpu_id: u32) -> ! {
    arch::init_ap_cpu(cpu_id);
    mm::pt_protect::activate_cpu_ro_root(cpu_id);
    arch::upgrade_fault_stacks_guarded(cpu_id);
    perf::init_current_cpu();
    sched::init_cpu_idle();
    percpu::mark_cpu_online(cpu_id);
    kprintln!(
        "[smp] CPU {cpu_id} online (hw_id={:#x}, independent scheduler + PMU active)",
        percpu::current_cpu().hw_id.load(Ordering::Relaxed)
    );
    sched::enter_idle_loop()
}

/// Upper-half microkernel entry point called by UEFI `boot_loader`.
/// Receives HHDM virtual pointer to `BootInfo` in `rdi` (x86_64) or `x0` (aarch64).
///
/// # Safety
/// Must be called exactly once by `boot_loader` on the BSP with `boot_info_ptr` pointing to a
/// valid, initialized `BootInfo` structure mapped via HHDM. A nonempty
/// loader_log describes initialized bytes immediately after the structure.
#[no_mangle]
#[link_section = ".text.entry"]
pub unsafe extern "C" fn kernel_start(boot_info_ptr: *const BootInfo) -> ! {
    assert!(!boot_info_ptr.is_null(), "Null BootInfo pointer");
    // SAFETY: Caller (`boot_loader`) guarantees `boot_info_ptr` points to a valid `BootInfo` in HHDM.
    let mut boot_info = unsafe { *boot_info_ptr };
    assert!(boot_info.validate(), "Invalid BootInfo magic/version");

    layout::init(&boot_info);
    random::init(core::mem::take(&mut boot_info.boot_seed));
    // SAFETY: Boot services have transferred this writable HHDM page to the BSP.
    // Remove the secret from the original handoff before starting other CPUs.
    unsafe {
        core::ptr::addr_of_mut!((*boot_info_ptr.cast_mut()).boot_seed).write_volatile([0; 32]);
    }
    arch::init_bsp_early();
    console::init(boot_info.serial_kind, boot_info.serial_base, boot_info.boot_flags);
    fbcon::init(&boot_info);
    let log_len = core::mem::take(&mut boot_info.loader_log).byte_len();
    if log_len != 0 {
        // SAFETY: the tagged length is bounded by LOADER_LOG_CAP. The loader
        // initialized these trailing bytes before transferring the allocation.
        let bytes = unsafe { core::slice::from_raw_parts(boot_info_ptr.add(1).cast::<u8>(), log_len) };
        console::import_loader_log(bytes);
    }
    bootln!(
        "\nCorgOS ({}) v{}, git {}",
        if cfg!(target_arch = "x86_64") {
            if boot_info.arch == ARCH_X86_64_V2 {
                "x86-64-v2"
            } else {
                "x86-64-v3"
            }
        } else {
            "ARMv8.4-A"
        },
        corgos_abi::build_info::VERSION,
        corgos_abi::build_info::GIT_REV,
    );
    let name = corgos_abi::boot::display_label(&boot_info.system_name);
    if !name.is_empty() {
        bootln!("[system] {name}");
    }
    bootln!(
        "[boot] Randomized kernel image ({} KiB), boot ABI v{}",
        boot_info.kernel_size / 1024,
        boot_info.version
    );

    *BOOT_INFO_COPY.lock() = Some(boot_info);
    efi_rt::init(&boot_info);
    crash::init(&boot_info);

    // 1. Initialize upper-half page tables & purge bootloader lower-half trampoline.
    mm::virt::init_kernel_root_pt(boot_info.root_pt_phys);
    mm::virt::unmap_boot_trampoline();
    mm::phys::init(&boot_info);
    mm::virt::init_guarded_kstack_root();
    layout::verify(&boot_info);

    // 2. Parse ACPI 2.0 platform tables via HHDM.
    let platform = if boot_info.rsdp_phys != 0 {
        // SAFETY: `boot_info.rsdp_phys` was validated by `boot_loader` and all ACPI physical
        // tables are mapped readable through upper-half HHDM.
        unsafe { acpi::parse_platform(boot_info.rsdp_phys, |p| phys_to_hhdm(p) as *const u8) }
            .unwrap_or_default()
    } else {
        AcpiPlatformInfo::default()
    };
    kprintln!(
        "[acpi] CPUs={}, IOAPICs={}, ECAMs={}, GICv{}",
        platform.cpu_count,
        platform.ioapic_count,
        platform.ecam_count,
        platform.gic_version,
    );
    *PLATFORM_INFO.lock() = Some(platform);
    wdat::init(&platform, boot_info.watchdog_sec, boot_info.auto_reboot_sec);
    if (boot_info.boot_flags & BOOT_FLAG_TEST_PANIC) != 0 {
        panic!("deliberate test_panic=true reboot verification");
    }

    // 3. Initialize BSP CPU, interrupt controller, local timer, and hardware PMU.
    let detected_cpus = (platform.cpu_count as u32).clamp(1, percpu::MAX_CPUS as u32);
    let cpu_total = if boot_info.max_cpus > 0 {
        detected_cpus.min(boot_info.max_cpus)
    } else {
        detected_cpus
    };
    if boot_info.max_cpus > 0 || boot_info.max_mem_mib > 0 {
        kprintln!(
            "[boot] Boot limits: max_cpus={} (detected={detected_cpus} -> active={cpu_total}), max_mem_mib={}",
            boot_info.max_cpus,
            boot_info.max_mem_mib
        );
    }
    percpu::init_windows(cpu_total);
    percpu::set_total_cpus(cpu_total);
    arch::init_bsp(&boot_info, &platform);
    arch::print_cpu_identity();
    time::init(&boot_info);
    mm::pt_protect::init_recursive_roots(boot_info.root_pt_phys);
    fbcon::remap_wc();
    arch::upgrade_fault_stacks_guarded(0);
    mm::pt_protect::verify_boot_self_test();
    perf::init_current_cpu();
    sched::init_cpu_idle();
    percpu::mark_cpu_online(0);

    // 4. Bring up Application Processors (SMP) when more than 1 CPU is configured.
    KERNEL_READY_FOR_APS.store(true, Ordering::Release);
    if cpu_total > 1 {
        arch::start_secondary_cpus(&platform);
    }

    bootln!(
        "[smp] Online CPUs: {}/{} (usable RAM: {} MiB, free: {} MiB)",
        percpu::online_cpus(),
        percpu::total_cpus(),
        boot_info.usable_ram_bytes >> 20,
        mm::phys::free_bytes_approx() >> 20
    );
    gdb::init(boot_info.boot_flags);

    // 5. Spawn root userspace server `/init` from initrd and enter the scheduler.
    boot_user::spawn_root_init(&boot_info);
    let _ = (MemRegion::ZERO, MAX_BOOT_MEM_REGIONS);
    sched::enter_idle_loop()
}
