//! UEFI bootloader for x86_64 and aarch64.
//!
//! Verifies CPU ISA requirements, locates ACPI and device-tree tables, loads the upper-half
//! kernel ELF64 image and `initrd.tar`, samples the UEFI RTC, exits boot services,
//! builds the physical page bitmap and 4-level upper-half page tables, and transfers
//! control to the kernel. Supports up to `MAX_PHYS_MEMORY` (64 GiB) and
//! `MAX_BOOT_MEM_REGIONS` memory map entries.

#![no_std]
#![cfg_attr(not(test), no_main)]
#![deny(unsafe_op_in_unsafe_fn)]

mod cpu_check;
mod live;
mod loader;
mod paging;
mod smbios;

use boot_logger::{BootLoaderConfig, LogDevice};
use core::arch::asm;
use core::num::NonZero;
use corgos_abi::acpi;
use corgos_abi::boot::{
    parse_ipv4_port, resolve_fb_rotation, BootInfo, MemRegion, MemRegionKind, ARCH_AARCH64_V8_4,
    ARCH_X86_64_V2, ARCH_X86_64_V3, BOOT_FLAG_CONSOLE_LOG, BOOT_FLAG_GDB_WAIT,
    BOOT_FLAG_PANIC_REBOOT, BOOT_FLAG_QUIET, BOOT_FLAG_TEST_HANG, BOOT_FLAG_TEST_PANIC, BOOT_FLAG_TEST_RESILIENCE,
    BOOT_INFO_MAGIC, BOOT_INFO_VERSION, FB_FMT_BGRX, FB_FMT_NONE, FB_FMT_RGBX, FB_ROTATE_0,
    FB_ROTATE_180, FB_ROTATE_AUTO, FB_ROTATE_CW270, FB_ROTATE_CW90, MAX_BOOT_MEM_REGIONS,
    SERIAL_GOP_FB, SERIAL_NONE, SERIAL_PL011_MMIO, SERIAL_UART16550_IO, SERIAL_XHCI_DBC,
};
use corgos_abi::crash::{
    CrashKind, CrashRecord, CRASH_STORE_BYTES, CRASH_STORE_PAGES,
};
use corgos_abi::time::{civil_to_unix_secs, ClockSource, FALLBACK_UNIX_SECS, MIN_VALID_RTC_SECS};
use corgos_abi::vm::{align_up, MAX_PHYS_MEMORY, PAGE_SIZE};
use loader::{
    load_kernel_elf, open_boot_esp_root, read_esp_file, CORGOS_BOOTINFO_MEMORY_TYPE,
    CORGOS_INITRD_MEMORY_TYPE, CORGOS_KERNEL_IMAGE_MEMORY_TYPE, CORGOS_MEMORY_MAP_MEMORY_TYPE,
    CORGOS_PAGETABLE_MEMORY_TYPE, CORGOS_PAGE_BITMAP_MEMORY_TYPE,
};
use log::LevelFilter;
use page_bitmap::{DefaultPageBitmap, PageFrameNumber, PageRange};
use paging::{
    build_efi_runtime_tables, build_upper_half_tables, jump_to_kernel, PtPool, BOOT_STACK_PAGES,
};
use uefi::boot::{
    self, AllocateType, MemoryType, OpenProtocolAttributes, OpenProtocolParams,
};
use uefi::mem::memory_map::{MemoryMap, MemoryMapMut};
use uefi::proto::console::gop::{GraphicsOutput, PixelFormat};
use uefi::proto::media::file::{Directory, File, FileAttribute, FileMode, RegularFile};
use uefi::runtime::{self, ResetType, VariableAttributes, VariableVendor};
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
    uefi::cstr16!("EFI\\CORGOS\\initrd.tar.gz"),
    uefi::cstr16!("\\EFI\\CORGOS\\initrd.tar.gz"),
    uefi::cstr16!("initrd.tar.gz"),
    uefi::cstr16!("EFI\\CORGOS\\initrd.tar"),
    uefi::cstr16!("\\EFI\\CORGOS\\initrd.tar"),
    uefi::cstr16!("initrd.tar"),
];

const CORGOS_BARF: u64 = u64::from_le_bytes(*b"CORGBARF");

fn parse_config(bytes: &[u8]) -> Option<BootLoaderConfig> {
    // The INI parser treats NUL as EOF, which could hide a root selector.
    if bytes.contains(&0) {
        return None;
    }
    let mut config = BootLoaderConfig::default();
    let mut parser = ini_file::Parser::new(bytes);
    while let Some(ini_file::KeyValue { key, value }) = parser.parse().ok()? {
        match key {
            b"root_part_guid" => {
                if value.len() != 36 || config.root_part_guid != [0; 16] {
                    return None;
                }
                config.root_part_guid = corgos_abi::efi::parse_guid(core::str::from_utf8(value).ok()?)
                    .filter(|g| *g != [0; 16])?;
            }
            b"log_device" => match value {
                b"null" => config.log_device = LogDevice::Null,
                b"com1" => config.log_device = LogDevice::Com1,
                b"com2" => config.log_device = LogDevice::Com2,
                b"dbc" => config.log_device = LogDevice::Dbc,
                b"fb" => config.log_device = LogDevice::Fb,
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
            b"iwl8265_probe" | b"iwl8265_station" => {
                use corgos_abi::boot::Iwl8265Mode;
                let mode = if key == b"iwl8265_probe" {
                    Iwl8265Mode::Probe
                } else {
                    Iwl8265Mode::Station
                };
                Iwl8265Mode::select(&mut config.iwl8265, mode, value);
            }
            b"console_log" => {
                config.console_log = match value {
                    b"yes" | b"on" | b"1" | b"true" => Some(true),
                    b"no" | b"off" | b"0" | b"false" => Some(false),
                    _ => None,
                };
            }
            b"collect_boot_log" => {
                config.collect_boot_log = matches!(value, b"yes" | b"on" | b"1" | b"true");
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
            b"max_cpus" => {
                if let Ok(s) = core::str::from_utf8(value) {
                    if let Ok(n) = s.trim().parse::<usize>() {
                        if n > 0 {
                            config.max_cpus = Some(n);
                        }
                    }
                }
            }
            b"max_mem_mib" => {
                if let Ok(s) = core::str::from_utf8(value) {
                    if let Ok(mib) = s.trim().parse::<usize>() {
                        if mib > 0 {
                            config.max_mem_mib = Some(mib);
                        }
                    }
                }
            }
            b"display_rotate" => match value {
                b"auto" => config.display_rotate = FB_ROTATE_AUTO,
                b"0" => config.display_rotate = FB_ROTATE_0,
                b"90" | b"cw90" => config.display_rotate = FB_ROTATE_CW90,
                b"180" => config.display_rotate = FB_ROTATE_180,
                b"270" | b"cw270" => config.display_rotate = FB_ROTATE_CW270,
                _ => {}
            },
            b"revision" => {
                let len = value.len().min(config.revision.len());
                config.revision[..len].copy_from_slice(&value[..len]);
            }
            _ => {}
        }
    }
    Some(config)
}

fn read_ini(mut file: RegularFile, buf: &mut [u8; 4097]) -> Option<&[u8]> {
    let mut n = 0;
    while n < buf.len() {
        let got = file.read(&mut buf[n..]).ok()?;
        if got == 0 {
            return Some(&buf[..n]);
        }
        n += got;
    }
    None
}

fn get_config(root: &mut Directory) -> Result<(BootLoaderConfig, Option<live::Payload>), Status> {
    match root.open(uefi::cstr16!("LIVE.USB"), FileMode::Read, FileAttribute::empty()) {
        Ok(marker) => {
            drop(marker);
            let (config, files) = live::choose(root)?;
            return Ok((config, Some(files)));
        }
        Err(err) if err.status() == Status::NOT_FOUND => {}
        Err(err) => return Err(err.status()),
    }
    for &ini_path in CORGOS_INI_PATHS {
        let file = match root.open(ini_path, FileMode::Read, FileAttribute::empty()) {
            Ok(file) => file,
            Err(err) if err.status() == Status::NOT_FOUND => continue,
            Err(err) => return Err(err.status()),
        };
        let regular = file.into_regular_file().ok_or(Status::LOAD_ERROR)?;
        let mut buf = [0u8; 4097];
        let bytes = read_ini(regular, &mut buf).ok_or(Status::LOAD_ERROR)?;
        let config = parse_config(bytes).ok_or(Status::LOAD_ERROR)?;
        return Ok((config, None));
    }
    Ok((BootLoaderConfig::default(), None))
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
fn try_arm_intel_oc_wdt(pm1a_evt_blk: u32, timeout_sec: usize) -> bool {
    const INTEL_OC_WDT_TOV_MASK: u32 = 0x3FF;
    const INTEL_OC_WDT_CTL_LCK: u32 = 1 << 12;
    const INTEL_OC_WDT_EN: u32 = 1 << 14;
    const INTEL_OC_WDT_RLD: u32 = 1 << 31;

    if pm1a_evt_blk == 0 || pm1a_evt_blk + 0x54 > 0xFFFF || timeout_sec == 0 {
        return false;
    }
    let port = (pm1a_evt_blk + 0x54) as u16;
    let tov = (timeout_sec as u32).clamp(2, 1024) - 1;
    // SAFETY: Probing Intel PCH `OC_WDT_CTL` I/O port derived from ACPI FADT `PM1a_EVT_BLK + 0x54`
    // in Ring 0; floating I/O buses read `0xFFFF_FFFF` and are rejected without side effects.
    unsafe {
        let mut cur: u32;
        asm!("in eax, dx", out("eax") cur, in("dx") port, options(nomem, nostack));
        if cur == 0xFFFF_FFFF || (cur & INTEL_OC_WDT_CTL_LCK) != 0 {
            return false;
        }
        let next = (cur & !INTEL_OC_WDT_TOV_MASK) | tov;
        asm!("out dx, eax", in("dx") port, in("eax") next, options(nomem, nostack));
        let mut verify: u32;
        asm!("in eax, dx", out("eax") verify, in("dx") port, options(nomem, nostack));
        if (verify & INTEL_OC_WDT_TOV_MASK) != tov {
            return false;
        }
        let armed = (verify & !INTEL_OC_WDT_TOV_MASK) | tov | INTEL_OC_WDT_EN | INTEL_OC_WDT_RLD;
        asm!("out dx, eax", in("dx") port, in("eax") armed, options(nomem, nostack));
    }
    log::info!(target: boot_logger::PUBLIC,
        "Armed Intel OC hardware watchdog: {}s",
        tov + 1
    );
    true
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
        if !try_arm_intel_oc_wdt(plat.pm1a_evt_blk, timeout_sec) {
            log::warn!(target: boot_logger::PUBLIC, "No ACPI WDAT or unlocked Intel OC watchdog found; skipping arm");
        }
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
    log::info!(target: boot_logger::PUBLIC,
        "Armed ACPI WDAT hardware watchdog: {}s ({ticks} ticks x {}ms)",
        (ticks as u64 * w.timer_period_ms as u64) / 1000,
        w.timer_period_ms
    );
}

#[cfg(target_arch = "x86_64")]
fn flush_crash_store_poc(pa: u64, len: usize) {
    let mut addr = pa & !63;
    let end = pa.saturating_add(len as u64);
    // SAFETY: `pa..pa+len` is an identity-mapped UEFI `RESERVED` RAM buffer; `clflush` + `mfence`
    // writes dirty lines back to DRAM before a hardware watchdog reset.
    unsafe {
        while addr < end {
            asm!("clflush [{}]", in(reg) addr, options(nostack, preserves_flags));
            addr = addr.saturating_add(64);
        }
        asm!("mfence", options(nostack, preserves_flags));
    }
}

#[cfg(target_arch = "x86_64")]
fn write_boot_watchdog_record(crash_store_phys: u64, arch: u32, unix_secs: u64, msg: &[u8]) {
    if crash_store_phys == 0 {
        return;
    }
    // SAFETY: `crash_store_phys` points to the 16 KiB `RESERVED` `CrashStore` buffer allocated
    // exclusively by `recover_and_alloc_crash_store`.
    let dst = unsafe { &mut *(crash_store_phys as *mut CrashRecord) };
    dst.clear_in_place();
    dst.kind = CrashKind::WatchdogReset as u32;
    dst.seq = 1;
    dst.arch = arch;
    dst.exit_code = -1;
    dst.unix_secs = unix_secs;
    dst.set_daemon_name(b"boot_watchdog");
    dst.set_msg(msg);
    dst.finalize();
    flush_crash_store_poc(crash_store_phys, CRASH_STORE_BYTES);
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

const CORGOS_VENDOR: VariableVendor = VariableVendor(uefi_guids::CORGOS_VENDOR_GUID);
const CRASH_BUF_VAR: &CStr16 = uefi::cstr16!("CorgosCrashBufPa");
const COLLECT_ONCE_VAR: &CStr16 = uefi::cstr16!("CorgosCollectOnce");
const BOOT_CURRENT_VAR: &CStr16 = uefi::cstr16!("BootCurrent");
const BOOT_NEXT_VAR: &CStr16 = uefi::cstr16!("BootNext");
const BOOT_ORDER_VAR: &CStr16 = uefi::cstr16!("BootOrder");
const CRASH_LOG_ESP_PATHS: &[&CStr16] = &[
    uefi::cstr16!("EFI\\CORGOS\\crash.log"),
    uefi::cstr16!("crash.log"),
];
const BOOT_LOG_ESP_PATHS: &[&CStr16] = &[
    uefi::cstr16!("EFI\\CORGOS\\boot.log"),
    uefi::cstr16!("boot.log"),
];

fn write_report_to_esp(rec: &CrashRecord, paths: &[&CStr16], append: bool) -> bool {
    let Some(mut root) = open_boot_esp_root() else {
        return false;
    };
    const REPORT_SCRATCH_PAGES: usize = 5;
    let Ok(scratch_ptr) =
        boot::allocate_pages(AllocateType::MaxAddress(MAX_PHYS_MEMORY - 1), MemoryType::LOADER_DATA, REPORT_SCRATCH_PAGES)
    else {
        return false;
    };
    // SAFETY: `scratch_ptr` points to 5 freshly allocated 4 KiB pages owned exclusively here.
    let report_buf = unsafe {
        core::slice::from_raw_parts_mut(scratch_ptr.as_ptr(), REPORT_SCRATCH_PAGES * PAGE_SIZE)
    };
    let n = rec.format_report(report_buf);
    let mut saved = false;
    if n > 0 {
        for &path in paths {
            if !append {
                if let Ok(existing) = root.open(path, FileMode::ReadWrite, FileAttribute::empty()) {
                    if existing.delete().is_err() {
                        continue;
                    }
                }
            }
            if let Ok(file) = root.open(path, FileMode::CreateReadWrite, FileAttribute::empty()) {
                if let Some(mut regular) = file.into_regular_file() {
                    if append && regular.set_position(RegularFile::END_OF_FILE).is_err() {
                        continue;
                    }
                    if regular.write(&report_buf[..n]).is_ok() && regular.flush().is_ok() {
                        saved = true;
                        if append {
                            log::info!(target: boot_logger::PUBLIC, "Archived crash report ({n} bytes) to ESP");
                        } else {
                            log::info!(target: boot_logger::PUBLIC, "Archived boot log ({n} bytes) to ESP");
                        }
                        break;
                    }
                }
            }
        }
    }
    drop(root);
    // SAFETY: `scratch_ptr` was allocated above with `REPORT_SCRATCH_PAGES` and is no longer referenced.
    let _ = unsafe { boot::free_pages(scratch_ptr, REPORT_SCRATCH_PAGES) };
    saved
}

fn archive_crash_to_esp(rec: &CrashRecord) -> bool {
    if rec.kind == CrashKind::BootLog as u32 {
        write_report_to_esp(rec, BOOT_LOG_ESP_PATHS, false)
    } else {
        write_report_to_esp(rec, CRASH_LOG_ESP_PATHS, true)
    }
}

fn has_other_default_boot_entry() -> bool {
    let mut cur_buf = [0u8; 4];
    let mut ord_buf = [0u8; 64];
    let Ok((cbytes, _)) =
        runtime::get_variable(BOOT_CURRENT_VAR, &VariableVendor::GLOBAL_VARIABLE, &mut cur_buf)
    else {
        return false;
    };
    let Ok((obytes, _)) =
        runtime::get_variable(BOOT_ORDER_VAR, &VariableVendor::GLOBAL_VARIABLE, &mut ord_buf)
    else {
        return false;
    };
    if cbytes.len() == 2 && obytes.len() >= 2 {
        let cur = u16::from_le_bytes([cbytes[0], cbytes[1]]);
        let first = u16::from_le_bytes([obytes[0], obytes[1]]);
        return first != cur;
    }
    false
}

#[cfg(target_arch = "x86_64")]
fn check_and_clear_intel_oc_wdt_status() -> Option<(u16, u32)> {
    const INTEL_OC_WDT_STS_MASK: u32 = (1 << 22) | (1 << 23);
    let mut rsdp_phys = 0u64;
    uefi::system::with_config_table(|tables| {
        for t in tables {
            if t.guid == uefi_guids::EFI_ACPI20_TABLE_GUID {
                rsdp_phys = t.address as u64;
            }
        }
    });
    if rsdp_phys == 0 {
        return None;
    }
    // SAFETY: Under UEFI identity mapping, ACPI tables referenced by `rsdp_phys` are readable.
    let plat = unsafe { acpi::parse_platform(rsdp_phys, |p| p as *const u8) }?;
    if plat.pm1a_evt_blk == 0 || plat.pm1a_evt_blk + 0x54 > 0xFFFF {
        return None;
    }
    let port = (plat.pm1a_evt_blk + 0x54) as u16;
    // SAFETY: Reading and clearing sticky W1C watchdog timeout bits at `PM1a_EVT_BLK + 0x54`.
    unsafe {
        let mut v: u32;
        asm!("in eax, dx", out("eax") v, in("dx") port, options(nomem, nostack));
        if v != 0xFFFF_FFFF && (v & INTEL_OC_WDT_STS_MASK) != 0 {
            asm!("out dx, eax", in("dx") port, in("eax") v, options(nomem, nostack));
            Some((port, v))
        } else {
            None
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn check_and_clear_intel_oc_wdt_status() -> Option<(u16, u32)> {
    None
}

fn write_diagnostic_boot_log(oc_wdt_fired: Option<(u16, u32)>) -> bool {
    let Ok(rec_ptr) =
        boot::allocate_pages(AllocateType::MaxAddress(MAX_PHYS_MEMORY - 1), MemoryType::LOADER_DATA, CRASH_STORE_PAGES)
    else {
        return false;
    };
    // SAFETY: `rec_ptr` owns `CRASH_STORE_PAGES` 4 KiB pages exclusively here.
    let rec = unsafe { &mut *(rec_ptr.as_ptr() as *mut CrashRecord) };
    rec.clear_in_place();
    // These diagnostics describe missing RAM from an unidentified boot.
    // Do not attribute that event to the loader performing recovery.
    let saved = if let Some((port, ctl)) = oc_wdt_fired {
        rec.kind = CrashKind::WatchdogReset as u32;
        rec.exit_code = -1;
        rec.set_daemon_name(b"intel_oc_wdt");
        let mut msg = [0u8; 160];
        let n = format_oc_wdt_msg(&mut msg, port, ctl);
        rec.set_msg(&msg[..n]);
        rec.finalize_with_build(corgos_abi::previous::BootBuild::UNKNOWN);
        let crash = write_report_to_esp(rec, CRASH_LOG_ESP_PATHS, true);
        write_report_to_esp(rec, BOOT_LOG_ESP_PATHS, false) || crash
    } else {
        rec.kind = CrashKind::BootLog as u32;
        rec.exit_code = 0;
        rec.set_daemon_name(b"boot_loader");
        rec.set_msg(b"no valid unconsumed CrashRecord in RAM");
        rec.finalize_with_build(corgos_abi::previous::BootBuild::UNKNOWN);
        write_report_to_esp(rec, BOOT_LOG_ESP_PATHS, false)
    };
    // SAFETY: `rec_ptr` was allocated above with `CRASH_STORE_PAGES` and is no longer referenced.
    let _ = unsafe { boot::free_pages(rec_ptr, CRASH_STORE_PAGES) };
    saved
}

fn format_oc_wdt_msg(out: &mut [u8], port: u16, ctl: u32) -> usize {
    use core::fmt::Write;
    struct Buf<'a> {
        b: &'a mut [u8],
        n: usize,
    }
    impl Write for Buf<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let take = s.len().min(self.b.len().saturating_sub(self.n));
            self.b[self.n..self.n + take].copy_from_slice(&s.as_bytes()[..take]);
            self.n += take;
            Ok(())
        }
    }
    let mut w = Buf { b: out, n: 0 };
    let _ = write!(
        w,
        "Intel OC_WDT hardware reset detected (port={port:#06x} ctl={ctl:#010x}, no valid crash record)"
    );
    w.n
}

/// Firmware variables survive hardware and memory-map changes. Claim the
/// complete old buffer before dereferencing it or allocating archive data.
/// Refuse stale addresses in devices, firmware, or already-allocated memory.
struct PreviousStore(core::ptr::NonNull<u8>);

impl PreviousStore {
    fn claim(pa: u64) -> Option<Self> {
        if pa == 0 || !pa.is_multiple_of(PAGE_SIZE as u64)
            || pa > MAX_PHYS_MEMORY - CRASH_STORE_BYTES as u64 {
            return None;
        }
        boot::allocate_pages(AllocateType::Address(pa), MemoryType::LOADER_DATA, CRASH_STORE_PAGES)
            .ok().map(Self)
    }

    fn record(&self) -> &CrashRecord {
        // SAFETY: This claim owns the page-aligned, identity-mapped store.
        unsafe { self.0.cast::<CrashRecord>().as_ref() }
    }

    fn consume(&mut self) {
        // SAFETY: The claim still owns the store and no readers remain.
        unsafe {
            let ptr = self.0.cast::<CrashRecord>().as_ptr();
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*ptr).consumed), 1);
        }
    }
}

impl Drop for PreviousStore {
    fn drop(&mut self) {
        // SAFETY: claim acquired this exact extent and readers borrow self.
        let _ = unsafe { boot::free_pages(self.0, CRASH_STORE_PAGES) };
    }
}

/// Handle one-shot bare-metal boot-log collection (`collect_boot_log = true`).
///
/// On Boot #2 (after CorgOS finishes and resets), deletes `CorgosCollectOnce` and `BootNext`
/// before any I/O to prevent any boot loop, archives the RAM `CrashStore` buffer to
/// `\EFI\CORGOS\boot.log` (and `crash.log` on panic/watchdog), and either resets to the default
/// OS in `BootOrder` (when `BootOrder[0] != BootCurrent`) or returns `Status::LOAD_ERROR`.
fn handle_collect_boot_log(config: &BootLoaderConfig) -> Option<Status> {
    let mut flag_buf = [0u8; 8];
    if let Ok((bytes, _)) = runtime::get_variable(COLLECT_ONCE_VAR, &CORGOS_VENDOR, &mut flag_buf) {
        if !bytes.is_empty() && bytes[0] == 1 {
            // Delete one-shot variables before any I/O so firmware cannot enter a boot loop.
            let _ = runtime::delete_variable(COLLECT_ONCE_VAR, &CORGOS_VENDOR);
            let _ = runtime::delete_variable(BOOT_NEXT_VAR, &VariableVendor::GLOBAL_VARIABLE);
            let mut archived = None;
            let mut var_buf = [0u8; 16];
            if let Ok((pbytes, _)) =
                runtime::get_variable(CRASH_BUF_VAR, &CORGOS_VENDOR, &mut var_buf)
            {
                if matches!(pbytes.len(), 8 | 16) {
                    let mut raw = [0u8; 8];
                    raw.copy_from_slice(&pbytes[..8]);
                    let prev_pa = u64::from_le_bytes(raw);
                    if let Some(mut store) = PreviousStore::claim(prev_pa) {
                        let rec = store.record();
                        if rec.is_valid_unconsumed() {
                            let mut saved = write_report_to_esp(rec, BOOT_LOG_ESP_PATHS, false);
                            if rec.kind != CrashKind::BootLog as u32 {
                                saved |= write_report_to_esp(rec, CRASH_LOG_ESP_PATHS, true);
                            }
                            if saved {
                                store.consume();
                            }
                            archived = Some(saved);
                        }
                    }
                }
            }
            let saved = archived.unwrap_or_else(|| {
                write_diagnostic_boot_log(check_and_clear_intel_oc_wdt_status())
            });
            if !saved {
                log::warn!(target: boot_logger::PUBLIC, "Failed to archive boot report to ESP");
            }
            if has_other_default_boot_entry() {
                log::info!(target: boot_logger::PUBLIC, "Issuing UEFI warm reset to default BootOrder");
                runtime::reset(ResetType::WARM, Status::SUCCESS, None);
            }
            if saved {
                log::info!(target: boot_logger::PUBLIC, "ARCHIVED_BOOT_LOG_DONE");
            }
            return Some(Status::LOAD_ERROR);
        }
    }

    if config.collect_boot_log {
        let mut cur_buf = [0u8; 4];
        if let Ok((cbytes, _)) =
            runtime::get_variable(BOOT_CURRENT_VAR, &VariableVendor::GLOBAL_VARIABLE, &mut cur_buf)
        {
            if cbytes.len() == 2 {
                let mut boot_num = [0u8; 2];
                boot_num.copy_from_slice(cbytes);
                let nv_attrs = VariableAttributes::NON_VOLATILE
                    | VariableAttributes::BOOTSERVICE_ACCESS
                    | VariableAttributes::RUNTIME_ACCESS;
                if runtime::set_variable(COLLECT_ONCE_VAR, &CORGOS_VENDOR, nv_attrs, &[1u8]).is_ok() {
                    if runtime::set_variable(
                        BOOT_NEXT_VAR,
                        &VariableVendor::GLOBAL_VARIABLE,
                        nv_attrs,
                        &boot_num,
                    )
                    .is_ok()
                    {
                        log::info!(target: boot_logger::PUBLIC,
                            "Armed one-shot BootNext={:04X} for post-reset ESP boot.log archival",
                            u16::from_le_bytes(boot_num)
                        );
                    } else {
                        let _ = runtime::delete_variable(COLLECT_ONCE_VAR, &CORGOS_VENDOR);
                    }
                }
            }
        }
    }
    None
}

fn capture_gop_framebuffer() -> (u64, u32, u32, u32, u32) {
    let Ok(handle) = boot::get_handle_for_protocol::<GraphicsOutput>() else {
        return (0, 0, 0, 0, FB_FMT_NONE);
    };
    let agent = boot::image_handle();
    // SAFETY: Non-exclusive `GetProtocol` inspects the active UEFI GOP protocol before `ExitBootServices`.
    let Ok(mut gop) = (unsafe {
        boot::open_protocol::<GraphicsOutput>(
            OpenProtocolParams {
                handle,
                agent,
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }) else {
        return (0, 0, 0, 0, FB_FMT_NONE);
    };
    let info = gop.current_mode_info();
    let fmt = match info.pixel_format() {
        PixelFormat::Rgb => FB_FMT_RGBX,
        PixelFormat::Bgr => FB_FMT_BGRX,
        _ => FB_FMT_NONE,
    };
    if fmt == FB_FMT_NONE {
        return (0, 0, 0, 0, FB_FMT_NONE);
    }
    let (w, h) = info.resolution();
    let stride = info.stride();
    let mut fb = gop.frame_buffer();
    let pa = fb.as_mut_ptr() as u64;
    if pa == 0 || w == 0 || h == 0 || stride < w {
        return (0, 0, 0, 0, FB_FMT_NONE);
    }
    log::info!(target: boot_logger::PUBLIC, "UEFI GOP framebuffer: {w}x{h} stride={stride} fmt={fmt}");
    (pa, w as u32, h as u32, stride as u32, fmt)
}

fn recover_and_alloc_crash_store(archive: bool) -> (u64, u64, u16) {
    use corgos_abi::previous::{BootStats, BOOT_STATS_BYTES};
    let mut previous = 0u16;
    let mut prev_crash_phys = 0u64;
    let mut var_buf = [0u8; 16];
    if let Ok((bytes, _)) = runtime::get_variable(CRASH_BUF_VAR, &CORGOS_VENDOR, &mut var_buf) {
        // Legacy loaders wrote only the physical address.
        if matches!(bytes.len(), 8 | 16) {
            if bytes.len() == 16 {
                previous = u16::from_le_bytes([bytes[8], bytes[9]]);
            }
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[..8]);
            let prev_pa = u64::from_le_bytes(raw);
            if let Some(mut store) = PreviousStore::claim(prev_pa) {
                let rec = store.record();
                if rec.is_valid_unconsumed() {
                    log::warn!(target: boot_logger::PUBLIC,
                        "Recovered durable crash from previous boot: seq={} kind={} exit={}",
                        rec.seq,
                        CrashKind::from_u32(rec.kind).as_str(),
                        rec.exit_code
                    );
                    if let Ok(copy_ptr) = boot::allocate_pages(
                        AllocateType::MaxAddress(MAX_PHYS_MEMORY - 1),
                        MemoryType::LOADER_DATA,
                        CRASH_STORE_PAGES,
                    ) {
                        prev_crash_phys = copy_ptr.as_ptr() as u64;
                        // SAFETY: `copy_ptr` owns `CRASH_STORE_PAGES` 4 KiB pages distinct from `prev_pa`.
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                prev_pa as *const u8,
                                copy_ptr.as_ptr(),
                                CRASH_STORE_BYTES,
                            );
                        }
                    }
                    let archived = archive && archive_crash_to_esp(rec);
                    // Only suppress a duplicate after preserving a copy.
                    if archived || prev_crash_phys != 0 {
                        store.consume();
                    }
                }
            }
        }
    }

    // Reserve 16 KiB in a physical window untouched by UEFI PEI/DXE on warm reboot:
    // on x86_64 hosts with >4 GiB RAM, prefer above-4 GiB (`0x1_0000_0000..0x1_8000_0000`)
    // completely outside AMI/EDK2 32-bit DXE regions; otherwise use low-mid RAM (`<128 MiB`).
    let crash_ptr = {
        #[cfg(target_arch = "x86_64")]
        let above_4g = match boot::allocate_pages(
            AllocateType::MaxAddress(0x1_8000_0000),
            MemoryType::RESERVED,
            CRASH_STORE_PAGES,
        ) {
            Ok(p) if (p.as_ptr() as u64) >= 0x1_0000_0000 => Some(p),
            Ok(p) => {
                // SAFETY: `p` was just allocated with `CRASH_STORE_PAGES` and is not referenced.
                let _ = unsafe { boot::free_pages(p, CRASH_STORE_PAGES) };
                None
            }
            Err(_) => None,
        };
        #[cfg(not(target_arch = "x86_64"))]
        let above_4g: Option<core::ptr::NonNull<u8>> = None;

        if let Some(p) = above_4g {
            p
        } else {
            let target_max = if cfg!(target_arch = "x86_64") {
                0x0800_0000u64
            } else {
                0x4800_0000u64
            };
            boot::allocate_pages(
                AllocateType::MaxAddress(target_max),
                MemoryType::RESERVED,
                CRASH_STORE_PAGES,
            )
            .or_else(|_| {
                boot::allocate_pages(
                    AllocateType::MaxAddress(MAX_PHYS_MEMORY - 1),
                    MemoryType::RESERVED,
                    CRASH_STORE_PAGES,
                )
            })
            .expect("Failed to allocate CrashStore buffer")
        }
    };
    let crash_store_phys = crash_ptr.as_ptr() as u64;
    // SAFETY: `crash_ptr` owns `CRASH_STORE_BYTES` (16 KiB) of freshly allocated `RESERVED` RAM.
    unsafe {
        core::ptr::write_bytes(crash_ptr.as_ptr(), 0, CRASH_STORE_BYTES);
    }
    let attrs = VariableAttributes::NON_VOLATILE
        | VariableAttributes::BOOTSERVICE_ACCESS
        | VariableAttributes::RUNTIME_ACCESS;
    // Only the immediately preceding CorgOS boot can supply the one-shot
    // summary. Prefer the full RAM record and consume stale copies as well.
    let name = uefi::cstr16!("CorgosLastBoot");
    let mut raw = [0u8; BOOT_STATS_BYTES];
    if let Ok((bytes, _)) = runtime::get_variable(name, &CORGOS_VENDOR, &mut raw) {
        let summary = BootStats::from_firmware(bytes, previous);
        if runtime::delete_variable(name, &CORGOS_VENDOR).is_ok() && prev_crash_phys == 0 {
            if let Some(stats) = summary {
                // SAFETY: crash_ptr is the exclusive zeroed, aligned 16 KiB store allocated above.
                let store = unsafe { &mut *crash_ptr.as_ptr().cast::<corgos_abi::crash::CrashStore>() };
                store.firmware = stats.encode();
            }
        }
    }
    let mut generation = corgos_abi::previous::next_generation(previous);
    let mut pointer = [0u8; 16];
    pointer[..8].copy_from_slice(&crash_store_phys.to_le_bytes());
    pointer[8..10].copy_from_slice(&generation.to_le_bytes());
    // Delete any pre-existing variable first so attribute upgrades never hit EFI_INVALID_PARAMETER.
    let _ = runtime::delete_variable(CRASH_BUF_VAR, &CORGOS_VENDOR);
    if let Err(e) = runtime::set_variable(
        CRASH_BUF_VAR,
        &CORGOS_VENDOR,
        attrs,
        &pointer,
    ) {
        generation = 0;
        log::warn!(target: boot_logger::PUBLIC, "Failed to persist CorgosCrashBufPa UEFI variable: {e:?}");
    } else {
        log::info!(target: boot_logger::PUBLIC,
            "CrashStore reserved ({CRASH_STORE_BYTES} bytes)"
        );
    }
    (crash_store_phys, prev_crash_phys, generation)
}

fn find_acpi_and_dtb() -> (u64, u64) {
    let mut rsdp_phys = 0u64;
    let mut rsdp10_phys = 0u64;
    let mut dtb_phys = 0u64;

    log::info!(target: boot_logger::PUBLIC,
        "Scanning UEFI configuration tables ({} known GUIDs)",
        uefi_guids::get_uefi_known_guids_count()
    );
    uefi::system::with_config_table(|tables| {
        for t in tables {
            let name = uefi_guids::get_uefi_table_name(&t.guid);
            log::info!(target: boot_logger::PUBLIC, "  UEFI table {} ({})", name, t.guid);
            if t.guid == uefi_guids::EFI_ACPI20_TABLE_GUID {
                rsdp_phys = t.address as u64;
            } else if t.guid == uefi_guids::EFI_ACPI10_TABLE_GUID && rsdp10_phys == 0 {
                rsdp10_phys = t.address as u64;
            } else if t.guid == uefi_guids::EFI_DTB_TABLE_GUID {
                dtb_phys = t.address as u64;
            }
        }
    });
    if rsdp_phys == 0 && rsdp10_phys != 0 {
        rsdp_phys = rsdp10_phys;
    }

    if rsdp_phys != 0 {
        // SAFETY: Under UEFI identity mapping, `rsdp_phys` from the UEFI config table points to
        // readable firmware ACPI tables.
        let _xsdt = unsafe { acpi::validate_rsdp(rsdp_phys, &|p| p as *const u8) }
            .expect("ACPI 2.0 RSDP failed validation");
        log::info!(target: boot_logger::PUBLIC, "Validated ACPI 2.0 RSDP and XSDT");
    } else {
        log::warn!(target: boot_logger::PUBLIC, "No ACPI 2.0 RSDP found in UEFI config table");
    }
    if dtb_phys != 0 {
        log::info!(target: boot_logger::PUBLIC, "Found DTB");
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
        LogDevice::Fb => (SERIAL_GOP_FB, 0x60, 1),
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
    log::error!("BOOT PANIC at {:?}: {}", info.location(), info.message().as_str().unwrap_or("dynamic details omitted"));
    semihosting::Semihosting.exit_host_failure();
    let _ = CORGOS_BARF;
    #[cfg(target_arch = "x86_64")]
    {
        log::error!("Resetting machine...");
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
    let Some(mut root) = open_boot_esp_root() else {
        return Status::LOAD_ERROR;
    };
    let (config, files) = match get_config(&mut root) {
        Ok(boot) => boot,
        Err(status) => return status,
    };
    let live_slot = files.is_some();
    boot_logger::setup_logger(&config);
    if let Some(reason) = files.as_ref().and_then(|payload| payload.fallback) {
        log::warn!(target: boot_logger::PUBLIC, "{reason}");
    }

    // The RAM USB picker never consumes a pending collector or changes BootNext.
    if !live_slot {
        if let Some(exit_status) = handle_collect_boot_log(&config) {
            return exit_status;
        }
    }

    let arch_str = if cfg!(target_arch = "x86_64") {
        if cfg!(feature = "x86_64_v2") {
            "x86_64-v2"
        } else {
            "x86_64-v3"
        }
    } else {
        "aarch64-v8.4"
    };
    log::info!(target: boot_logger::PUBLIC,
        "Booting CorgOS/{arch_str} (\"{}\")",
        corgos_abi::boot::display_label(&config.revision)
    );

    let cpu_features = cpu_check::verify_boot_cpu();
    let system_name = smbios::system_name();
    let (crash_store_phys, prev_crash_phys, boot_generation) = recover_and_alloc_crash_store(!live_slot);
    let (fb_phys, fb_width, fb_height, fb_stride, fb_pixel_format) = capture_gop_framebuffer();
    let (rsdp_phys, dtb_phys) = find_acpi_and_dtb();

    // Arm the hardware watchdog (ACPI WDAT or Intel OC WDT) and UEFI watchdog before file I/O
    // or ExitBootServices so even a firmware hang inside `ExitBootServices` triggers a physical reset.
    if let Some(wd_sec) = config.watchdog_seconds {
        let _ = boot::set_watchdog_timer(wd_sec.max(15), 0x10000, None);
        #[cfg(target_arch = "x86_64")]
        arm_boot_wdat(rsdp_phys, wd_sec);
    }

    let layout_seed = boot_entropy();
    let layout = corgos_abi::layout::KernelLayout::from_entropy(layout_seed);
    assert!(layout.valid(), "invalid kernel layout");
    let (elf, initrd) = if let Some(slot) = files {
        (slot.kernel, Some(slot.initrd))
    } else {
        let elf = read_esp_file(&mut root, CORGOS_KERNEL_PATHS)
            .expect("Failed to read /corgos kernel ELF from ESP");
        // Never let a stale Live initrd override a persistent root.
        let initrd = if config.root_part_guid == [0; 16] {
            read_esp_file(&mut root, CORGOS_INITRD_PATHS)
        } else {
            None
        };
        (elf, initrd)
    };
    drop(root);
    let kernel = load_kernel_elf(elf, layout.image);
    let initrd = initrd.map(loader::EspFile::into_initrd);

    // Pre-allocate all boot structures using standard `LOADER_DATA` (avoids AMI UEFI issues
    // with custom memory types `>= 0x8000_0000` during `ExitBootServices`).
    let bitmap_size = DefaultPageBitmap::bitmap_storage_size(CORGOS_MAX_MEMORY_BYTES);
    let bitmap_pages = bitmap_size.div_ceil(PAGE_SIZE);
    let alloc_bitmap_phys = boot::allocate_pages(
        AllocateType::MaxAddress(MAX_PHYS_MEMORY - 1),
        MemoryType::LOADER_DATA,
        bitmap_pages,
    )
    .expect("Failed to allocate alloc bitmap")
    .as_ptr() as u64;
    let reserved_bitmap_phys = boot::allocate_pages(
        AllocateType::MaxAddress(MAX_PHYS_MEMORY - 1),
        MemoryType::LOADER_DATA,
        bitmap_pages,
    )
    .expect("Failed to allocate reserved bitmap")
    .as_ptr() as u64;
    let bitmap_struct_phys = boot::allocate_pages(
        AllocateType::MaxAddress(MAX_PHYS_MEMORY - 1),
        MemoryType::LOADER_DATA,
        1,
    )
    .expect("Failed to allocate PageBitmap header")
    .as_ptr() as u64;

    let boot_info_pages = (core::mem::size_of::<BootInfo>() + corgos_abi::boot::LOADER_LOG_CAP)
        .div_ceil(PAGE_SIZE);
    let boot_info_phys = boot::allocate_pages(
        AllocateType::MaxAddress(MAX_PHYS_MEMORY - 1),
        MemoryType::LOADER_DATA,
        boot_info_pages,
    )
    .expect("Failed to allocate BootInfo")
    .as_ptr() as u64;

    let boot_stack_phys = boot::allocate_pages(
        AllocateType::MaxAddress(MAX_PHYS_MEMORY - 1),
        MemoryType::LOADER_DATA,
        BOOT_STACK_PAGES,
    )
    .expect("Failed to allocate kernel boot stack")
    .as_ptr() as u64;

    let pt_alloc_type = if cfg!(target_arch = "x86_64") {
        // Keep root PML4 strictly below 4 GiB so the 32-bit x86_64 AP trampoline can load CR3.
        AllocateType::MaxAddress(0xFFFF_FFFF)
    } else {
        AllocateType::MaxAddress(MAX_PHYS_MEMORY - 1)
    };
    // One extra L3 per 2 MiB of image, above fixed boot/firmware overhead.
    let pool_pages = PT_POOL_PAGES + kernel.total_size.div_ceil(2 << 20) as usize;
    let pt_pool_phys = boot::allocate_pages(
        pt_alloc_type,
        MemoryType::LOADER_DATA,
        pool_pages,
    )
    .expect("Failed to allocate page table pool")
    .as_ptr() as u64;

    let efi_scratch_phys = boot::allocate_pages(
        AllocateType::MaxAddress(0xFFFF_FFFF),
        MemoryType::LOADER_DATA,
        2,
    )
    .map_or(0, |p| p.as_ptr() as u64);
    let efi_rt_services_phys = uefi::table::system_table_raw().map_or(0u64, |st| {
        // SAFETY: `system_table_raw` returns the valid UEFI System Table pointer before `ExitBootServices`.
        unsafe { (*st.as_ptr()).runtime_services as u64 }
    });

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
                    log::info!(target: boot_logger::PUBLIC,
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

    let boot_seed = boot_entropy();
    assert!(boot_seed != layout_seed, "boot entropy source repeated a sample");
    log::info!(target: boot_logger::PUBLIC, "Exiting UEFI Boot Services...");
    // SAFETY: All UEFI boot-time allocations and filesystem reads are complete; no UEFI boot
    // services will be invoked after this call.
    let mut memory_map = unsafe { boot::exit_boot_services(None) };
    boot_logger::reinit_serial_after_ebs(&config);
    log::info!(target: boot_logger::PUBLIC, "Exited UEFI Boot Services ({} map descriptors)", memory_map.len());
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
    // so legacy low memory is preserved for SMP AP trampoline). When `max_mem_mib` is set,
    // cap the pages handed to the kernel while keeping `max_phys_addr` intact so HHDM still
    // covers all UEFI-allocated kernel, ACPI, and bootloader structures.
    let min_free_phys = if cfg!(target_arch = "x86_64") {
        0x0010_0000u64
    } else {
        0x0000_1000u64
    };
    let max_usable_pages = config
        .max_mem_mib
        .map(|mib| (mib as u64).saturating_mul((1024 * 1024) / PAGE_SIZE as u64))
        .unwrap_or(u64::MAX);
    let mut added_pages = 0u64;
    let mut idx = 0usize;
    let page_bitmap = DefaultPageBitmap::new(
        CORGOS_MAX_MEMORY_BYTES,
        [alloc_bitmap_phys as *mut u64, reserved_bitmap_phys as *mut u64],
        || {
            if added_pages >= max_usable_pages {
                return None;
            }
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
                let mut pages = ((end - start) / PAGE_SIZE as u64) as usize;
                let rem = max_usable_pages.saturating_sub(added_pages);
                if (pages as u64) > rem {
                    pages = rem as usize;
                }
                if let Some(nz) = NonZero::new(pages) {
                    added_pages = added_pages.saturating_add(pages as u64);
                    return Some(PageRange::new(
                        PageFrameNumber::new((start / PAGE_SIZE as u64) as usize),
                        nz,
                    ));
                }
            }
            None
        },
    );
    usable_ram = (page_bitmap.available_pages() as u64).saturating_mul(PAGE_SIZE as u64);
    if let Some(cap_mib) = config.max_mem_mib {
        let cap_bytes = (cap_mib as u64).saturating_mul(1 << 20);
        total_ram = total_ram.min(cap_bytes).max(usable_ram);
        log::info!(target: boot_logger::PUBLIC,
            "PageBitmap initialized with max_mem_mib={cap_mib}: {} free pages ({} MiB usable, {} MiB total)",
            page_bitmap.available_pages(),
            usable_ram >> 20,
            total_ram >> 20
        );
    } else {
        log::info!(target: boot_logger::PUBLIC,
            "PageBitmap initialized: {} free pages ({} MiB usable, {} MiB total)",
            page_bitmap.available_pages(),
            usable_ram >> 20,
            total_ram >> 20
        );
    }

    // SAFETY: `bitmap_struct_phys` is a freshly allocated, 4 KiB-aligned page dedicated to `DefaultPageBitmap`.
    unsafe {
        core::ptr::write(bitmap_struct_phys as *mut DefaultPageBitmap, page_bitmap);
    }

    let max_phys_gib = align_up(max_phys_addr.max(4 << 30), 1 << 30) >> 30;
    let mut pt_pool = PtPool::new(pt_pool_phys, pool_pages);
    let root_pt_phys = build_upper_half_tables(
        &mut pt_pool,
        &kernel,
        &layout,
        boot_stack_phys,
        max_phys_gib,
        &cpu_features,
    );
    let efi_rt_pt_phys =
        build_efi_runtime_tables(&mut pt_pool, root_pt_phys, &regions[..region_count], &kernel);

    let (serial_kind, serial_base, serial_irq) = serial_descriptor(&config);
    let (initrd_phys, initrd_size) = initrd.map_or((0, 0), |b| (b.phys_addr, b.size));

    let arch_id = if cfg!(target_arch = "x86_64") {
        if cfg!(feature = "x86_64_v2") {
            ARCH_X86_64_V2
        } else {
            ARCH_X86_64_V3
        }
    } else {
        ARCH_AARCH64_V8_4
    };

    #[cfg(target_arch = "x86_64")]
    if let Some(wd_sec) = config.watchdog_seconds {
        // Re-arm/reload hardware watchdog after ExitBootServices so the countdown starts fresh
        // before kernel handoff.
        arm_boot_wdat(rsdp_phys, wd_sec);
        if config.test_hang {
            log::info!(target: boot_logger::PUBLIC, "test_hang=true: halting CPU with IRQs disabled to verify watchdog reboot");
            write_boot_watchdog_record(
                crash_store_phys,
                arch_id,
                boot_unix_secs,
                b"deliberate test_hang=true hardware watchdog recovery verification",
            );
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
    if live_slot {
        boot_flags |= corgos_abi::boot::BOOT_FLAG_RAM_ROOT;
    }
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
    boot_flags |= config.iwl8265.map_or(0, |mode| mode.flag());
    match config.console_log {
        Some(true) => boot_flags |= BOOT_FLAG_CONSOLE_LOG,
        Some(false) => boot_flags |= BOOT_FLAG_QUIET,
        None => {}
    }

    let mut boot_info = BootInfo {
        magic: BOOT_INFO_MAGIC,
        version: BOOT_INFO_VERSION,
        boot_seed,
        system_name,
        arch: arch_id,
        layout,
        rsdp_phys,
        dtb_phys,
        kernel_phys_base: kernel.phys_base,
        kernel_size: kernel.total_size,
        initrd_phys,
        initrd_size,
        page_bitmap_phys: bitmap_struct_phys,
        page_bitmap_alloc_phys: alloc_bitmap_phys,
        page_bitmap_reserved_phys: reserved_bitmap_phys,
        page_bitmap_max_mem: CORGOS_MAX_MEMORY_BYTES as u64,
        root_pt_phys,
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
        boot_generation,
        crash_store_phys,
        prev_crash_phys,
        fb_phys,
        fb_width,
        fb_height,
        fb_stride,
        fb_pixel_format,
        fb_rotation: resolve_fb_rotation(config.display_rotate, fb_width, fb_height),
        loader_log: Default::default(),
        efi_rt_services_phys,
        efi_rt_pt_phys,
        efi_scratch_phys,
        max_cpus: config.max_cpus.unwrap_or(0) as u32,
        max_mem_mib: config.max_mem_mib.unwrap_or(0) as u32,
        root_part_guid: config.root_part_guid,
        mem_regions: regions,
    };
    #[cfg(target_arch = "x86_64")]
    if config.collect_boot_log && !config.test_hang && crash_store_phys != 0 {
        // Seed a valid BootLog breadcrumb before kernel handoff so Boot #2 can distinguish
        // DRAM preservation across warm reset from early kernel faults or firmware DRAM scrub.
        // SAFETY: `crash_store_phys` is our exclusive 16 KiB identity-mapped `RESERVED` buffer.
        let dst = unsafe { &mut *(crash_store_phys as *mut CrashRecord) };
        dst.clear_in_place();
        dst.kind = CrashKind::BootLog as u32;
        dst.seq = 1;
        dst.arch = arch_id;
        dst.unix_secs = boot_unix_secs;
        dst.set_daemon_name(b"boot_loader");
        dst.set_msg(b"boot_loader handoff reached jump_to_kernel");
        dst.finalize();
        flush_crash_store_poc(crash_store_phys, CRASH_STORE_BYTES);
    }

    let boot_info_hhdm_va = layout.phys_to_hhdm(boot_info_phys);
    log::info!(target: boot_logger::PUBLIC, "Jumping to upper-half microkernel");
    let info = boot_info_phys as *mut BootInfo;
    boot_info.loader_log = boot_logger::copy_transcript(|bytes| {
        // SAFETY: boot_info_pages includes LOADER_LOG_CAP bytes immediately
        // after the header. The source is separate static logger storage.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), info.add(1).cast(), bytes.len()) };
    });
    // SAFETY: the loader exclusively owns the aligned BootInfo allocation.
    unsafe { info.write(boot_info) };

    // SAFETY: `root_pt_phys` maps the kernel ELF, boot stack, HHDM (`boot_info_hhdm_va`), and
    // identity trampoline after `ExitBootServices`.
    unsafe { jump_to_kernel(root_pt_phys, kernel.entry_va, boot_info_hhdm_va, layout.boot_stack_top()) }
}

/// A clock, a MAC address or a fixed seed cannot provide address randomization.
fn boot_entropy() -> [u8; 32] {
    use uefi::proto::rng::Rng;
    let mut seed = [0u8; 32];
    if let Ok(handle) = boot::get_handle_for_protocol::<Rng>() {
        if let Ok(mut rng) = boot::open_protocol_exclusive::<Rng>(handle) {
            if rng.get_rng(None, &mut seed).is_ok() && seed != [0; 32] {
                return seed;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if core::arch::x86_64::__cpuid(1).ecx & (1 << 30) != 0 {
        for chunk in seed.as_chunks_mut::<8>().0 {
            let mut word = 0;
            let ok = (0..10).any(|_| {
                // SAFETY: CPUID confirmed RDRAND support. Only successful draws are used.
                unsafe { core::arch::x86_64::_rdrand64_step(&mut word) == 1 }
            });
            assert!(ok, "Hardware RNG unavailable");
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        if seed != [0; 32] {
            return seed;
        }
    }
    panic!("No boot entropy available for userspace ASLR");
}
