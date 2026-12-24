//! UEFI bootloader for x86_64 and aarch64.
//!
//! Verifies CPU ISA requirements, locates ACPI and device-tree tables, loads the upper-half
//! kernel ELF64 image and `initrd.tar`, samples the UEFI RTC, exits boot services,
//! builds the physical page bitmap and 4-level upper-half page tables, and transfers
//! control to the kernel. Supports up to `MAX_PHYS_MEMORY` (64 GiB) and
//! `MAX_BOOT_MEM_REGIONS` memory map entries.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(target_arch = "aarch64")]
mod aarch64_regs;
mod cpu_check;
mod loader;
mod paging;

use boot_logger::{BootLoaderConfig, LogDevice};
use core::arch::asm;
use core::num::NonZero;
use corgos_abi::acpi;
use corgos_abi::boot::{
    parse_ipv4_port, BootInfo, MemRegion, MemRegionKind, ARCH_AARCH64_V8_4, ARCH_X86_64_V2,
    ARCH_X86_64_V3, BOOT_FLAG_GDB_WAIT, BOOT_FLAG_PANIC_REBOOT, BOOT_FLAG_TEST_HANG,
    BOOT_FLAG_TEST_PANIC, BOOT_FLAG_TEST_RESILIENCE, BOOT_INFO_MAGIC, BOOT_INFO_VERSION,
    MAX_BOOT_MEM_REGIONS, SERIAL_NONE, SERIAL_PL011_MMIO, SERIAL_UART16550_IO, SERIAL_XHCI_DBC,
};
use corgos_abi::crash::{
    CrashKind, CrashRecord, CRASH_STORE_BYTES, CRASH_STORE_PAGES,
};
use corgos_abi::time::{civil_to_unix_secs, ClockSource, FALLBACK_UNIX_SECS, MIN_VALID_RTC_SECS};
use corgos_abi::vm::{align_up, phys_to_hhdm, KERNEL_HHDM_BASE, MAX_PHYS_MEMORY, PAGE_SIZE};
use loader::{
    load_initrd, load_kernel_elf, open_boot_esp_root, CORGOS_BOOTINFO_MEMORY_TYPE,
    CORGOS_INITRD_MEMORY_TYPE, CORGOS_KERNEL_IMAGE_MEMORY_TYPE, CORGOS_MEMORY_MAP_MEMORY_TYPE,
    CORGOS_PAGETABLE_MEMORY_TYPE, CORGOS_PAGE_BITMAP_MEMORY_TYPE,
};
use log::LevelFilter;
use page_bitmap::{DefaultPageBitmap, PageFrameNumber, PageRange};
use paging::{build_upper_half_tables, jump_to_kernel, PtPool, BOOT_STACK_PAGES, BOOT_STACK_TOP_VA};
use uefi::boot::{self, AllocateType, MemoryType};
use uefi::mem::memory_map::{MemoryMap, MemoryMapMut};
use uefi::proto::media::file::{File, FileAttribute, FileMode, RegularFile};
use uefi::runtime::{self, VariableAttributes, VariableVendor};
use uefi::{CStr16, Status};

const CORGOS_MAX_MEMORY_BYTES: usize = MAX_PHYS_MEMORY as usize;
const PT_POOL_PAGES: usize = 512; // 2 MiB for upper-half page tables

#[cfg(target_arch = "x86_64")]
const CORGOS_INI_PATHS: &[&CStr16] = &[
    uefi::cstr16!("EFI\\CORGOS\\corgos-boot-x86_64.ini"),
    uefi::cstr16!("\\EFI\\CORGOS\\corgos-boot-x86_64.ini"),
    uefi::cstr16!("corgos-boot-x86_64.ini"),
];
#[cfg(target_arch = "aarch64")]
const CORGOS_INI_PATHS: &[&CStr16] = &[
    uefi::cstr16!("EFI\\CORGOS\\corgos-boot-aarch64.ini"),
    uefi::cstr16!("\\EFI\\CORGOS\\corgos-boot-aarch64.ini"),
    uefi::cstr16!("corgos-boot-aarch64.ini"),
];

const CORGOS_KERNEL_PATHS: &[&CStr16] = &[
    uefi::cstr16!("EFI\\CORGOS\\corgos"),
    uefi::cstr16!("\\EFI\\CORGOS\\corgos"),
    uefi::cstr16!("corgos"),
];
const CORGOS_INITRD_PATHS: &[&CStr16] = &[
    uefi::cstr16!("EFI\\CORGOS\\initrd.tar"),
    uefi::cstr16!("\\EFI\\CORGOS\\initrd.tar"),
    uefi::cstr16!("initrd.tar"),
];

const CORGOS_BARF: u64 = u64::from_le_bytes(*b"CORGBARF");

fn parse_config(bytes: &[u8]) -> Option<BootLoaderConfig> {
    let mut config = BootLoaderConfig::default();
    let mut parser = ini_file::Parser::new(bytes);
    while let Ok(Some(ini_file::KeyValue { key, value })) = parser.parse() {
        match key {
            b"log_device" => match value {
                b"null" => config.log_device = LogDevice::Null,
                b"com1" => config.log_device = LogDevice::Com1,
                b"com2" => config.log_device = LogDevice::Com2,
                b"dbc" => config.log_device = LogDevice::Dbc,
                b"stdout" => config.log_device = LogDevice::StdOut,
                _ => {
                    if let Some(rest) = value.strip_prefix(b"pl011@") {
                        if let Ok(addr) =
                            u64::from_str_radix(core::str::from_utf8(rest).unwrap_or_default(), 16)
                        {
                            config.log_device = LogDevice::Pl011(addr);
                        }
                    }
                }
            },
            b"log_level" => match value {
                b"info" => config.log_level = LevelFilter::Info,
                b"warn" => config.log_level = LevelFilter::Warn,
                b"error" => config.log_level = LevelFilter::Error,
                b"debug" => config.log_level = LevelFilter::Debug,
                b"trace" => config.log_level = LevelFilter::Trace,
                _ => {}
            },
            b"log_source_path" => {
                config.log_source_path =
                    matches!(value, b"yes" | b"on" | b"1" | b"true");
            }
            b"wait_for_start" => {
                config.wait_for_start =
                    matches!(value, b"yes" | b"on" | b"1" | b"true");
            }
            b"watchdog_sec" => {
                if let Ok(s) = core::str::from_utf8(value) {
                    if let Ok(sec) = s.trim().parse::<usize>() {
                        if sec > 0 {
                            config.watchdog_seconds = Some(sec);
                        }
                    }
                }
            }
            b"test_hang" => {
                config.test_hang = matches!(value, b"yes" | b"on" | b"1" | b"true");
            }
            b"test_panic" => {
                config.test_panic = matches!(value, b"yes" | b"on" | b"1" | b"true");
            }
            b"panic_reboot" => {
                config.panic_reboot = matches!(value, b"yes" | b"on" | b"1" | b"true");
            }
            b"test_resilience" => {
                config.test_resilience = matches!(value, b"yes" | b"on" | b"1" | b"true");
            }
            b"auto_reboot_sec" => {
                if let Ok(s) = core::str::from_utf8(value) {
                    if let Ok(sec) = s.trim().parse::<usize>() {
                        if sec > 0 {
                            config.auto_reboot_seconds = Some(sec);
                        }
                    }
                }
            }
            b"netconsole" => {
                if let Ok(s) = core::str::from_utf8(value) {
                    if let Some((ip_be, port)) = parse_ipv4_port(s, 6666) {
                        config.netconsole_ip = ip_be;
                        config.netconsole_port = port;
                    }
                }
            }
            b"revision" => {
                let len = value.len().min(config.revision.len());
                config.revision[..len].copy_from_slice(&value[..len]);
            }
            _ => {}
        }
    }
    Some(config)
}

fn get_config() -> BootLoaderConfig {
    let mut config = BootLoaderConfig::default();
    if let Some(mut root) = open_boot_esp_root() {
        for &ini_path in CORGOS_INI_PATHS {
            if let Ok(file) = root.open(ini_path, FileMode::Read, FileAttribute::empty()) {
                if let Some(mut regular) = file.into_regular_file() {
                    let mut buf = [0u8; 4096];
                    let n = regular.read(&mut buf).unwrap_or(0);
                    if let Some(parsed) = parse_config(&buf[..n]) {
                        config = parsed;
                        break;
                    }
                }
            }
        }
    }
    config
}

#[cfg(target_arch = "x86_64")]
fn wdat_exec_action(wdat: &acpi::AcpiWdatInfo, action: u8, countdown: u32) {
    use acpi::{
        ACPI_GAS_SYSTEM_IO, ACPI_GAS_SYSTEM_MEM, WDAT_INST_PRESERVE_REG, WDAT_INST_WRITE_COUNTDOWN,
        WDAT_INST_WRITE_VALUE,
    };
    for e in &wdat.entries[..wdat.entry_count] {
        if e.action != action {
            continue;
        }
        let op = e.instruction & 0x7F;
        let preserve = (e.instruction & WDAT_INST_PRESERVE_REG) != 0;
        let raw_val = match op {
            WDAT_INST_WRITE_VALUE => e.value,
            WDAT_INST_WRITE_COUNTDOWN => countdown,
            _ => continue,
        };
        let shift = (e.bit_offset & 31) as u32;
        let shifted_mask = e.mask.wrapping_shl(shift);
        let shifted_val = (raw_val & e.mask).wrapping_shl(shift);
        if e.gas_space == ACPI_GAS_SYSTEM_IO && e.addr <= 0xFFFF {
            let port = e.addr as u16;
            // SAFETY: Executing validated ACPI WDAT System I/O instructions in Ring 0 after ExitBootServices.
            unsafe {
                let mut cur = 0u32;
                if preserve {
                    match e.access_size {
                        1 => {
                            let v: u8;
                            asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack));
                            cur = v as u32;
                        }
                        2 => {
                            let v: u16;
                            asm!("in ax, dx", out("ax") v, in("dx") port, options(nomem, nostack));
                            cur = v as u32;
                        }
                        _ => {
                            asm!("in eax, dx", out("eax") cur, in("dx") port, options(nomem, nostack));
                        }
                    }
                }
                let next = (cur & !shifted_mask) | shifted_val;
                match e.access_size {
                    1 => asm!("out dx, al", in("dx") port, in("al") (next as u8), options(nomem, nostack)),
                    2 => asm!("out dx, ax", in("dx") port, in("ax") (next as u16), options(nomem, nostack)),
                    _ => asm!("out dx, eax", in("dx") port, in("eax") next, options(nomem, nostack)),
                }
            }
        } else if e.gas_space == ACPI_GAS_SYSTEM_MEM && e.addr != 0 {
            let ptr = e.addr as *mut u32;
            // SAFETY: Executing validated ACPI WDAT System Memory instructions under UEFI identity mapping.
            unsafe {
                let cur = if preserve { core::ptr::read_volatile(ptr) } else { 0 };
                let next = (cur & !shifted_mask) | shifted_val;
                core::ptr::write_volatile(ptr, next);
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn arm_boot_wdat(rsdp_phys: u64, timeout_sec: usize) {
    if rsdp_phys == 0 || timeout_sec == 0 {
        return;
    }
    // SAFETY: Under UEFI identity mapping, ACPI tables referenced by `rsdp_phys` remain readable.
    let Some(plat) = (unsafe { acpi::parse_platform(rsdp_phys, |p| p as *const u8) }) else {
        return;
    };
    let w = &plat.wdat;
    if !w.present || w.timer_period_ms == 0 {
        log::warn!("WDAT hardware watchdog table not present; skipping arm");
        return;
    }
    let want_ms = (timeout_sec as u64).saturating_mul(1000);
    let ticks = (want_ms / w.timer_period_ms as u64)
        .clamp(w.min_count.max(2) as u64, w.max_count.max(2) as u64) as u32;
    wdat_exec_action(w, acpi::WDAT_ACTION_SET_STOPPED, 0);
    wdat_exec_action(w, acpi::WDAT_ACTION_SET_STATUS, 0);
    wdat_exec_action(w, acpi::WDAT_ACTION_SET_COUNTDOWN, ticks);
    wdat_exec_action(w, acpi::WDAT_ACTION_RESET, 0);
    wdat_exec_action(w, acpi::WDAT_ACTION_SET_RUNNING, 0);
    wdat_exec_action(w, acpi::WDAT_ACTION_RESET, 0);
    log::info!(
        "Armed ACPI WDAT hardware watchdog: {}s ({ticks} ticks x {}ms)",
        (ticks as u64 * w.timer_period_ms as u64) / 1000,
        w.timer_period_ms
    );
}

#[cfg(target_arch = "x86_64")]
fn bare_metal_reset_x64() -> ! {
    // Allow UART TX FIFO to drain before pulsing Intel PCH reset port `0xCF9`.
    for _ in 0..20_000_000u32 {
        core::hint::spin_loop();
    }
    // SAFETY: Executing Ring 0 system reset sequence on x86_64 bare metal after fatal boot panic.
    unsafe {
        asm!("cli", options(nomem, nostack));
        asm!("out dx, al", in("dx") 0x0CF9u16, in("al") 0x02u8, options(nomem, nostack));
        asm!("out dx, al", in("dx") 0x0CF9u16, in("al") 0x06u8, options(nomem, nostack));
        asm!("out dx, al", in("dx") 0x0064u16, in("al") 0xFEu8, options(nomem, nostack));
        loop {
            asm!("hlt", options(nomem, nostack));
        }
    }
}

const CORGOS_VENDOR: VariableVendor =
    VariableVendor(uefi::guid!("7d4a6c21-91f8-4e0c-b23e-5a8d1f4c9031"));
const CRASH_BUF_VAR: &CStr16 = uefi::cstr16!("CorgosCrashBufPa");
const CRASH_LOG_ESP_PATHS: &[&CStr16] = &[
    uefi::cstr16!("EFI\\CORGOS\\crash.log"),
    uefi::cstr16!("crash.log"),
];

fn archive_crash_to_esp(rec: &CrashRecord) {
    let Some(mut root) = open_boot_esp_root() else {
        return;
    };
    let Ok(scratch_ptr) = boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, 4)
    else {
        return;
    };
    // SAFETY: `scratch_ptr` points to 4 freshly allocated 4 KiB pages owned exclusively here.
    let report_buf = unsafe { core::slice::from_raw_parts_mut(scratch_ptr.as_ptr(), 4 * PAGE_SIZE) };
    let n = rec.format_report(report_buf);
    if n > 0 {
        for &path in CRASH_LOG_ESP_PATHS {
            if let Ok(file) = root.open(path, FileMode::CreateReadWrite, FileAttribute::empty()) {
                if let Some(mut regular) = file.into_regular_file() {
                    let _ = regular.set_position(RegularFile::END_OF_FILE);
                    if regular.write(&report_buf[..n]).is_ok() {
                        let _ = regular.flush();
                        log::info!("Archived crash report ({n} bytes) to ESP");
                        break;
                    }
                }
            }
        }
    }
    // SAFETY: `scratch_ptr` was allocated above with `allocate_pages(..., 4)` and is no longer referenced.
    let _ = unsafe { boot::free_pages(scratch_ptr, 4) };
}

fn recover_and_alloc_crash_store() -> (u64, u64) {
    let mut prev_crash_phys = 0u64;
    let mut var_buf = [0u8; 16];
    if let Ok((bytes, _)) = runtime::get_variable(CRASH_BUF_VAR, &CORGOS_VENDOR, &mut var_buf) {
        if bytes.len() == 8 {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(bytes);
            let prev_pa = u64::from_le_bytes(raw);
            if prev_pa != 0 && (prev_pa & 0xFFF) == 0 && prev_pa < MAX_PHYS_MEMORY {
                // SAFETY: `prev_pa` was stored by our previous boot into UEFI NVRAM and points to
                // 16 KiB of identity-mapped RAM; inspect before large boot allocations.
                let rec = unsafe { core::ptr::read_volatile(prev_pa as *const CrashRecord) };
                if rec.is_valid_unconsumed() {
                    log::warn!(
                        "Recovered durable crash from previous boot: seq={} kind={} daemon={} exit={}",
                        rec.seq,
                        CrashKind::from_u32(rec.kind).as_str(),
                        rec.daemon_name_str(),
                        rec.exit_code
                    );
                    if let Ok(copy_ptr) = boot::allocate_pages(
                        AllocateType::AnyPages,
                        MemoryType::LOADER_DATA,
                        CRASH_STORE_PAGES,
                    ) {
                        prev_crash_phys = copy_ptr.as_ptr() as u64;
                        // SAFETY: `copy_ptr` owns `CRASH_STORE_PAGES` 4 KiB pages; copying `CrashRecord`.
                        unsafe {
                            core::ptr::write(copy_ptr.as_ptr() as *mut CrashRecord, rec);
                        }
                    }
                    archive_crash_to_esp(&rec);
                    // Mark old RAM buffer consumed so a secondary reset does not duplicate it.
                    // SAFETY: `prev_pa` holds the validated `CrashRecord` in identity-mapped RAM.
                    unsafe {
                        let ptr = prev_pa as *mut CrashRecord;
                        core::ptr::write_volatile(core::ptr::addr_of_mut!((*ptr).consumed), 1);
                    }
                }
            }
        }
    }

    // Reserve 16 KiB in a low-mid physical window untouched by EDK2 PEI/DXE on warm reboot.
    let target_max = if cfg!(target_arch = "x86_64") {
        0x0800_0000u64
    } else {
        0x4800_0000u64
    };
    let crash_ptr = boot::allocate_pages(
        AllocateType::MaxAddress(target_max),
        MemoryType::RESERVED,
        CRASH_STORE_PAGES,
    )
    .or_else(|_| {
        boot::allocate_pages(
            AllocateType::AnyPages,
            MemoryType::RESERVED,
            CRASH_STORE_PAGES,
        )
    })
    .expect("Failed to allocate CrashStore buffer");
    let crash_store_phys = crash_ptr.as_ptr() as u64;
    // SAFETY: `crash_ptr` owns `CRASH_STORE_BYTES` (16 KiB) of freshly allocated `RESERVED` RAM.
    unsafe {
        core::ptr::write_bytes(crash_ptr.as_ptr(), 0, CRASH_STORE_BYTES);
    }
    let attrs = VariableAttributes::NON_VOLATILE | VariableAttributes::BOOTSERVICE_ACCESS;
    if let Err(e) = runtime::set_variable(
        CRASH_BUF_VAR,
        &CORGOS_VENDOR,
        attrs,
        &crash_store_phys.to_le_bytes(),
    ) {
        log::warn!("Failed to persist CorgosCrashBufPa UEFI variable: {e:?}");
    } else {
        log::info!(
            "CrashStore reserved @ PA={crash_store_phys:#012x} ({CRASH_STORE_BYTES} bytes, prev={prev_crash_phys:#012x})"
        );
    }
    (crash_store_phys, prev_crash_phys)
}

fn find_acpi_and_dtb() -> (u64, u64) {
    let dtb_guid = uefi::guid!("b1b621d5-f19c-41a5-830b-d9152c69aae0");
    let mut rsdp_phys = 0u64;
    let mut dtb_phys = 0u64;

    uefi::system::with_config_table(|tables| {
        for t in tables {
            if t.guid == uefi_guids::EFI_ACPI20_TABLE_GUID {
                rsdp_phys = t.address as u64;
            } else if t.guid == dtb_guid {
                dtb_phys = t.address as u64;
            }
        }
    });

    if rsdp_phys != 0 {
        // SAFETY: Under UEFI identity mapping, `rsdp_phys` from the UEFI config table points to
        // readable firmware ACPI tables.
        let xsdt = unsafe { acpi::validate_rsdp(rsdp_phys, &|p| p as *const u8) }
            .expect("ACPI 2.0 RSDP failed validation");
        log::info!("Validated ACPI 2.0 RSDP @ {rsdp_phys:#012x}, XSDT @ {xsdt:#012x}");
    } else {
        log::warn!("No ACPI 2.0 RSDP found in UEFI config table");
    }
    if dtb_phys != 0 {
        log::info!("Found DTB @ {dtb_phys:#012x}");
    }
    (rsdp_phys, dtb_phys)
}

fn classify_uefi_mem(ty: MemoryType) -> MemRegionKind {
    match ty {
        MemoryType::CONVENTIONAL => MemRegionKind::Usable,
        MemoryType::ACPI_RECLAIM => MemRegionKind::AcpiReclaim,
        MemoryType::ACPI_NON_VOLATILE => MemRegionKind::AcpiNvs,
        MemoryType::MMIO | MemoryType::MMIO_PORT_SPACE => MemRegionKind::Mmio,
        t if t == MemoryType::custom(CORGOS_KERNEL_IMAGE_MEMORY_TYPE) => {
            MemRegionKind::KernelImage
        }
        t if t == MemoryType::custom(CORGOS_INITRD_MEMORY_TYPE) => MemRegionKind::Initrd,
        t if t == MemoryType::custom(CORGOS_PAGETABLE_MEMORY_TYPE) => MemRegionKind::PageTables,
        t if t == MemoryType::custom(CORGOS_BOOTINFO_MEMORY_TYPE)
            || t == MemoryType::custom(CORGOS_PAGE_BITMAP_MEMORY_TYPE)
            || t == MemoryType::custom(CORGOS_MEMORY_MAP_MEMORY_TYPE) =>
        {
            MemRegionKind::BootData
        }
        _ => MemRegionKind::Reserved,
    }
}

fn serial_descriptor(cfg: &BootLoaderConfig) -> (u32, u64, u32) {
    match cfg.log_device {
        LogDevice::Com1 => (SERIAL_UART16550_IO, 0x3F8, 4),
        LogDevice::Com2 => (SERIAL_UART16550_IO, 0x2F8, 3),
        LogDevice::Dbc => (SERIAL_XHCI_DBC, 0, 0),
        LogDevice::Null => (SERIAL_NONE, 0, 0),
        LogDevice::Pl011(addr) => (SERIAL_PL011_MMIO, addr, 33),
        _ => {
            #[cfg(target_arch = "x86_64")]
            {
                (SERIAL_UART16550_IO, 0x3F8, 4)
            }
            #[cfg(target_arch = "aarch64")]
            {
                (SERIAL_PL011_MMIO, 0x0900_0000, 33)
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                (SERIAL_NONE, 0, 0)
            }
        }
    }
}

#[cfg_attr(target_os = "uefi", panic_handler)]
#[cfg_attr(not(target_os = "uefi"), allow(dead_code))]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    log::error!("BOOT PANIC: {info}");
    semihosting::Semihosting.exit_host_failure();
    let _ = CORGOS_BARF;
    #[cfg(target_arch = "x86_64")]
    {
        log::error!("Resetting machine via 0xCF9...");
        bare_metal_reset_x64();
    }
    #[cfg(target_arch = "aarch64")]
    loop {
        // SAFETY: Bootloader panic handler executes at EL1; masking interrupts and waiting halts safely.
        unsafe { asm!("msr daifset, #0xf", "wfe", options(nomem, nostack)) }
    }
}

#[cfg(target_arch = "x86_64")]
#[no_mangle]
extern "efiapi" fn __chkstk() {}

#[uefi::entry]
fn main() -> Status {
    let config = get_config();
    boot_logger::setup_logger(&config);

    let arch_str = if cfg!(target_arch = "x86_64") {
        if cfg!(feature = "x86_64_v2") {
            "x86_64-v2"
        } else {
            "x86_64-v3"
        }
    } else {
        "aarch64-v8.4"
    };
    log::info!(
        "Booting CorgOS/{arch_str} (\"{}\")",
        config.revision_str()
    );

    let cpu_features = cpu_check::verify_boot_cpu();
    let (crash_store_phys, prev_crash_phys) = recover_and_alloc_crash_store();
    let (rsdp_phys, dtb_phys) = find_acpi_and_dtb();

    // Arm the hardware ACPI WDAT watchdog and UEFI watchdog BEFORE file I/O or ExitBootServices
    // so even a firmware hang inside `ExitBootServices` triggers a physical reset.
    if let Some(wd_sec) = config.watchdog_seconds {
        let _ = boot::set_watchdog_timer(wd_sec.max(15), 0x10000, None);
        #[cfg(target_arch = "x86_64")]
        arm_boot_wdat(rsdp_phys, wd_sec);
    }

    let kernel = load_kernel_elf(CORGOS_KERNEL_PATHS);
    let initrd = load_initrd(CORGOS_INITRD_PATHS);

    // Pre-allocate all boot structures using standard `LOADER_DATA` (avoids AMI UEFI issues
    // with custom memory types `>= 0x8000_0000` during `ExitBootServices`).
    let bitmap_size = DefaultPageBitmap::bitmap_storage_size(CORGOS_MAX_MEMORY_BYTES);
    let bitmap_pages = bitmap_size.div_ceil(PAGE_SIZE);
    let alloc_bitmap_phys = boot::allocate_pages(
        AllocateType::AnyPages,
        MemoryType::LOADER_DATA,
        bitmap_pages,
    )
    .expect("Failed to allocate alloc bitmap")
    .as_ptr() as u64;
    let reserved_bitmap_phys = boot::allocate_pages(
        AllocateType::AnyPages,
        MemoryType::LOADER_DATA,
        bitmap_pages,
    )
    .expect("Failed to allocate reserved bitmap")
    .as_ptr() as u64;
    let bitmap_struct_phys = boot::allocate_pages(
        AllocateType::AnyPages,
        MemoryType::LOADER_DATA,
        1,
    )
    .expect("Failed to allocate PageBitmap header")
    .as_ptr() as u64;

    let boot_info_pages =
        align_up(core::mem::size_of::<BootInfo>() as u64, PAGE_SIZE as u64) as usize / PAGE_SIZE;
    let boot_info_phys = boot::allocate_pages(
        AllocateType::AnyPages,
        MemoryType::LOADER_DATA,
        boot_info_pages,
    )
    .expect("Failed to allocate BootInfo")
    .as_ptr() as u64;

    let boot_stack_phys = boot::allocate_pages(
        AllocateType::AnyPages,
        MemoryType::LOADER_DATA,
        BOOT_STACK_PAGES,
    )
    .expect("Failed to allocate kernel boot stack")
    .as_ptr() as u64;

    let pt_alloc_type = if cfg!(target_arch = "x86_64") {
        // Keep root PML4 strictly below 4 GiB so the 32-bit x86_64 AP trampoline can load CR3.
        AllocateType::MaxAddress(0xFFFF_FFFF)
    } else {
        AllocateType::AnyPages
    };
    let pt_pool_phys = boot::allocate_pages(
        pt_alloc_type,
        MemoryType::LOADER_DATA,
        PT_POOL_PAGES,
    )
    .expect("Failed to allocate page table pool")
    .as_ptr() as u64;

    // Capture hardware RTC via UEFI Runtime Services before calling `ExitBootServices`.
    let (boot_unix_secs, boot_unix_nsec, boot_time_source) = match uefi::runtime::get_time() {
        Ok(t) => {
            let base = civil_to_unix_secs(
                t.year() as i32,
                t.month(),
                t.day(),
                t.hour(),
                t.minute(),
                t.second(),
            );
            // UEFI §8.3: `UTC = LocalTime + TimeZone * 60` when TimeZone is specified.
            let tz_offset_secs = t.time_zone().map_or(0i64, |m| (m as i64) * 60);
            match base.and_then(|s| s.checked_add(tz_offset_secs)) {
                Some(unix) if unix >= MIN_VALID_RTC_SECS as i64 => {
                    log::info!(
                        "UEFI RTC UTC: {:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z (unix={unix})",
                        t.year(),
                        t.month(),
                        t.day(),
                        t.hour(),
                        t.minute(),
                        t.second()
                    );
                    (unix as u64, t.nanosecond() % 1_000_000_000, ClockSource::UefiRtc as u32)
                }
                _ => (FALLBACK_UNIX_SECS, 0, ClockSource::FallbackEpoch as u32),
            }
        }
        Err(_) => (FALLBACK_UNIX_SECS, 0, ClockSource::FallbackEpoch as u32),
    };

    log::info!("Exiting UEFI Boot Services...");
    // SAFETY: All UEFI boot-time allocations and filesystem reads are complete; no UEFI boot
    // services will be invoked after this call.
    let mut memory_map = unsafe { boot::exit_boot_services(None) };
    boot_logger::reinit_serial_after_ebs(&config);
    log::info!("Exited UEFI Boot Services ({} map descriptors)", memory_map.len());
    memory_map.sort();

    let mut total_ram = 0u64;
    let mut usable_ram = 0u64;
    let mut max_phys_addr = 0u64;
    let mut regions = [MemRegion::ZERO; MAX_BOOT_MEM_REGIONS];
    let mut region_count = 0usize;

    for entry in memory_map.entries() {
        let end = entry.phys_start.saturating_add(entry.page_count * PAGE_SIZE as u64);
        let kind = classify_uefi_mem(entry.ty);
        if matches!(
            entry.ty,
            MemoryType::CONVENTIONAL
                | MemoryType::LOADER_CODE
                | MemoryType::LOADER_DATA
                | MemoryType::BOOT_SERVICES_CODE
                | MemoryType::BOOT_SERVICES_DATA
                | MemoryType::ACPI_RECLAIM
        ) {
            total_ram = total_ram.saturating_add(entry.page_count * PAGE_SIZE as u64);
            max_phys_addr = max_phys_addr.max(end);
        }
        if kind == MemRegionKind::Usable {
            usable_ram = usable_ram.saturating_add(entry.page_count * PAGE_SIZE as u64);
        }
        // Coalesce adjacent UEFI memory map entries of identical kind so large bare-metal
        // firmware maps stay within `MAX_BOOT_MEM_REGIONS`.
        if region_count > 0 {
            let prev = &mut regions[region_count - 1];
            let prev_end = prev.phys_start.saturating_add(prev.page_count * PAGE_SIZE as u64);
            if prev.kind == kind as u32 && prev_end == entry.phys_start {
                prev.page_count = prev.page_count.saturating_add(entry.page_count);
                continue;
            }
        }
        if region_count < MAX_BOOT_MEM_REGIONS {
            regions[region_count] = MemRegion {
                phys_start: entry.phys_start,
                page_count: entry.page_count,
                kind: kind as u32,
                _pad: 0,
            };
            region_count += 1;
        }
    }

    // Build `DefaultPageBitmap` over `CONVENTIONAL` usable RAM only (above 1 MiB on x86_64
    // so legacy low memory is preserved for SMP AP trampoline).
    let min_free_phys = if cfg!(target_arch = "x86_64") {
        0x0010_0000u64
    } else {
        0x0000_1000u64
    };
    let mut idx = 0usize;
    let page_bitmap = DefaultPageBitmap::new(
        CORGOS_MAX_MEMORY_BYTES,
        [alloc_bitmap_phys as *mut u64, reserved_bitmap_phys as *mut u64],
        || {
            while idx < region_count {
                let r = regions[idx];
                idx += 1;
                if r.kind != MemRegionKind::Usable as u32 || r.page_count == 0 {
                    continue;
                }
                let mut start = r.phys_start;
                let end = start.saturating_add(r.page_count * PAGE_SIZE as u64)
                    .min(MAX_PHYS_MEMORY);
                if start < min_free_phys {
                    start = min_free_phys;
                }
                if end <= start {
                    continue;
                }
                let pages = ((end - start) / PAGE_SIZE as u64) as usize;
                if let Some(nz) = NonZero::new(pages) {
                    return Some(PageRange::new(
                        PageFrameNumber::new((start / PAGE_SIZE as u64) as usize),
                        nz,
                    ));
                }
            }
            None
        },
    );
    log::info!(
        "PageBitmap initialized: {} free pages ({} MiB usable, {} MiB total)",
        page_bitmap.available_pages(),
        usable_ram >> 20,
        total_ram >> 20
    );

    // SAFETY: `bitmap_struct_phys` is a freshly allocated, 4 KiB-aligned page dedicated to `DefaultPageBitmap`.
    unsafe {
        core::ptr::write(bitmap_struct_phys as *mut DefaultPageBitmap, page_bitmap);
    }

    let max_phys_gib = align_up(max_phys_addr.max(4 << 30), 1 << 30) >> 30;
    let mut pt_pool = PtPool::new(pt_pool_phys, PT_POOL_PAGES);
    let root_pt_phys = build_upper_half_tables(
        &mut pt_pool,
        &kernel,
        boot_stack_phys,
        max_phys_gib,
        &cpu_features,
    );

    let (serial_kind, serial_base, serial_irq) = serial_descriptor(&config);
    let (initrd_phys, initrd_size) = initrd.map_or((0, 0), |b| (b.phys_addr, b.size));

    #[cfg(target_arch = "x86_64")]
    if let Some(wd_sec) = config.watchdog_seconds {
        // Re-arm/reload WDAT after ExitBootServices so the countdown starts fresh before kernel handoff.
        arm_boot_wdat(rsdp_phys, wd_sec);
        if config.test_hang {
            log::info!("test_hang=true: halting CPU with IRQs disabled to verify WDAT reboot");
            // SAFETY: Deliberate bare-metal watchdog recovery verification halt in Ring 0.
            unsafe {
                asm!("cli", options(nomem, nostack));
                loop {
                    asm!("hlt", options(nomem, nostack));
                }
            }
        }
    }

    let mut boot_flags = 0u32;
    if config.wait_for_start {
        boot_flags |= BOOT_FLAG_GDB_WAIT;
    }
    if config.test_hang {
        boot_flags |= BOOT_FLAG_TEST_HANG;
    }
    if config.test_panic {
        boot_flags |= BOOT_FLAG_TEST_PANIC;
    }
    if config.panic_reboot {
        boot_flags |= BOOT_FLAG_PANIC_REBOOT;
    }
    if config.test_resilience {
        boot_flags |= BOOT_FLAG_TEST_RESILIENCE;
    }

    let boot_info = BootInfo {
        magic: BOOT_INFO_MAGIC,
        version: BOOT_INFO_VERSION,
        arch: if cfg!(target_arch = "x86_64") {
            if cfg!(feature = "x86_64_v2") {
                ARCH_X86_64_V2
            } else {
                ARCH_X86_64_V3
            }
        } else {
            ARCH_AARCH64_V8_4
        },
        hhdm_offset: KERNEL_HHDM_BASE,
        rsdp_phys,
        dtb_phys,
        kernel_phys_base: kernel.phys_base,
        kernel_virt_base: kernel.virt_base,
        kernel_size: kernel.total_size,
        initrd_phys,
        initrd_size,
        page_bitmap_phys: bitmap_struct_phys,
        page_bitmap_alloc_phys: alloc_bitmap_phys,
        page_bitmap_reserved_phys: reserved_bitmap_phys,
        page_bitmap_max_mem: CORGOS_MAX_MEMORY_BYTES as u64,
        root_pt_phys,
        kernel_stack_top: BOOT_STACK_TOP_VA,
        serial_kind,
        serial_irq,
        serial_base,
        cpu_features_lo: cpu_features.lo,
        cpu_features_hi: cpu_features.hi,
        total_ram_bytes: total_ram,
        usable_ram_bytes: usable_ram,
        boot_unix_secs,
        boot_unix_nsec,
        boot_time_source,
        mem_region_count: region_count as u32,
        boot_flags,
        watchdog_sec: config.watchdog_seconds.unwrap_or(0) as u32,
        auto_reboot_sec: config.auto_reboot_seconds.unwrap_or(0) as u32,
        netconsole_ip: config.netconsole_ip,
        netconsole_port: config.netconsole_port,
        _netconsole_pad: 0,
        crash_store_phys,
        prev_crash_phys,
        mem_regions: regions,
    };
    // SAFETY: `boot_info_phys` is a freshly allocated, 4 KiB-aligned buffer sized for `BootInfo`.
    unsafe {
        core::ptr::write(boot_info_phys as *mut BootInfo, boot_info);
    }

    let boot_info_hhdm_va = phys_to_hhdm(boot_info_phys);
    log::info!(
        "Jumping to upper-half microkernel @ {:#018x} (root_pt={:#012x}, BootInfo={:#018x})",
        kernel.entry_va,
        root_pt_phys,
        boot_info_hhdm_va
    );

    // SAFETY: `root_pt_phys` maps the kernel ELF, boot stack, HHDM (`boot_info_hhdm_va`), and
    // identity trampoline after `ExitBootServices`.
    unsafe { jump_to_kernel(root_pt_phys, kernel.entry_va, boot_info_hhdm_va) }
}
