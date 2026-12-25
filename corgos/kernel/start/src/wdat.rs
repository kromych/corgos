//! ACPI `WDAT` hardware watchdog driver and ACPI `FADT` / hardware reset controller.
//!
//! Arms and periodically kicks the platform hardware watchdog (`WDAT`) so a hung or
//! deadlocked kernel automatically triggers a physical reboot. On fatal panics or
//! explicit `reboot` requests, pulses the ACPI `FADT` reset register (for example
//! Intel PCH port `0xCF9` value `0x06`) with legacy 8042 and triple-fault fallbacks.

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU8, AtomicU64, Ordering};
use corgos_abi::acpi::{
    AcpiPlatformInfo, AcpiWdatInfo, WDAT_ACTION_RESET, WDAT_ACTION_SET_COUNTDOWN,
    WDAT_ACTION_SET_RUNNING, WDAT_ACTION_SET_STATUS, WDAT_ACTION_SET_STOPPED,
};
#[cfg(target_arch = "x86_64")]
use corgos_abi::acpi::{
    ACPI_GAS_SYSTEM_IO, ACPI_GAS_SYSTEM_MEM, WDAT_INST_PRESERVE_REG, WDAT_INST_WRITE_COUNTDOWN,
    WDAT_INST_WRITE_VALUE,
};
#[cfg(target_arch = "x86_64")]
use corgos_abi::vm::KERNEL_MMIO_BASE;
use spin::Mutex;

static WDAT_STATE: Mutex<AcpiWdatInfo> = Mutex::new(AcpiWdatInfo {
    present: false,
    timer_period_ms: 0,
    min_count: 0,
    max_count: 0,
    flags: 0,
    entry_count: 0,
    entries: [corgos_abi::acpi::AcpiWdatEntry {
        action: 0,
        instruction: 0,
        gas_space: 0,
        bit_width: 0,
        bit_offset: 0,
        access_size: 0,
        addr: 0,
        value: 0,
        mask: 0,
    }; corgos_abi::acpi::MAX_WDAT_ENTRIES],
});
static WDAT_ACTIVE: AtomicBool = AtomicBool::new(false);
static OC_WDT_PORT: AtomicU16 = AtomicU16::new(0);
static AUTO_REBOOT_NS: AtomicU64 = AtomicU64::new(0);
static FADT_RESET_SPACE: AtomicU8 = AtomicU8::new(0);
static FADT_RESET_VAL: AtomicU8 = AtomicU8::new(0);
static FADT_RESET_ADDR: AtomicU64 = AtomicU64::new(0);

#[cfg(target_arch = "x86_64")]
fn exec_action(wdat: &AcpiWdatInfo, action: u8, countdown: u32) {
    use core::arch::asm;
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
            // SAFETY: Executing validated ACPI WDAT System I/O instructions in Ring 0.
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
        } else if e.gas_space == ACPI_GAS_SYSTEM_MEM && e.addr != 0 && e.addr < (4u64 << 30) {
            let ptr = (KERNEL_MMIO_BASE + e.addr) as *mut u32;
            // SAFETY: `e.addr < 4 GiB` is mapped uncached under `KERNEL_MMIO_BASE`.
            unsafe {
                let cur = if preserve { core::ptr::read_volatile(ptr) } else { 0 };
                let next = (cur & !shifted_mask) | shifted_val;
                core::ptr::write_volatile(ptr, next);
            }
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn exec_action(_wdat: &AcpiWdatInfo, _action: u8, _countdown: u32) {}

#[cfg(target_arch = "x86_64")]
const INTEL_OC_WDT_TOV_MASK: u32 = 0x3FF;
#[cfg(target_arch = "x86_64")]
const INTEL_OC_WDT_CTL_LCK: u32 = 1 << 12;
#[cfg(target_arch = "x86_64")]
const INTEL_OC_WDT_EN: u32 = 1 << 14;
#[cfg(target_arch = "x86_64")]
const INTEL_OC_WDT_RLD: u32 = 1 << 31;

/// Probe and arm the Intel Overclocking Watchdog (`INT3F0D` at `PM1a_EVT_BLK + 0x54`) when
/// ACPI `WDAT` is absent (such as on Intel 100/200/300-series Z370 desktops like Dell XPS 8930).
#[cfg(target_arch = "x86_64")]
fn try_init_intel_oc_wdt(pm1a_evt_blk: u32, watchdog_sec: u32) -> bool {
    use core::arch::asm;
    if pm1a_evt_blk == 0 || pm1a_evt_blk + 0x54 > 0xFFFF {
        return false;
    }
    let port = (pm1a_evt_blk + 0x54) as u16;
    let tov = watchdog_sec.clamp(2, 1024) - 1;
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
    OC_WDT_PORT.store(port, Ordering::Release);
    crate::kprintln!(
        "[wdat] Intel OC hardware watchdog active @ port {port:#06x}: {}s",
        tov + 1
    );
    true
}

#[cfg(not(target_arch = "x86_64"))]
fn try_init_intel_oc_wdt(_pm1a_evt_blk: u32, _watchdog_sec: u32) -> bool {
    false
}

/// Record ACPI `WDAT` and `FADT` reset metadata; re-arm `WDAT` (or Intel OC WDT) if `watchdog_sec > 0`.
pub fn init(platform: &AcpiPlatformInfo, watchdog_sec: u32, auto_reboot_sec: u32) {
    FADT_RESET_SPACE.store(platform.fadt_reset_space, Ordering::Release);
    FADT_RESET_VAL.store(platform.fadt_reset_val, Ordering::Release);
    FADT_RESET_ADDR.store(platform.fadt_reset_addr, Ordering::Release);
    if auto_reboot_sec > 0 {
        AUTO_REBOOT_NS.store((auto_reboot_sec as u64).saturating_mul(1_000_000_000), Ordering::Release);
        crate::kprintln!("[wdat] Armed unattended auto-reboot safety timer: {auto_reboot_sec}s");
    }

    if !platform.wdat.present || platform.wdat.timer_period_ms == 0 {
        if watchdog_sec > 0 {
            let _ = try_init_intel_oc_wdt(platform.pm1a_evt_blk, watchdog_sec);
        }
        return;
    }
    *WDAT_STATE.lock() = platform.wdat;
    if watchdog_sec > 0 {
        let w = &platform.wdat;
        let want_ms = (watchdog_sec as u64).saturating_mul(1000);
        let ticks = (want_ms / w.timer_period_ms as u64)
            .clamp(w.min_count.max(2) as u64, w.max_count.max(2) as u64) as u32;
        exec_action(w, WDAT_ACTION_SET_STOPPED, 0);
        exec_action(w, WDAT_ACTION_SET_STATUS, 0);
        exec_action(w, WDAT_ACTION_SET_COUNTDOWN, ticks);
        exec_action(w, WDAT_ACTION_RESET, 0);
        exec_action(w, WDAT_ACTION_SET_RUNNING, 0);
        WDAT_ACTIVE.store(true, Ordering::Release);
        crate::kprintln!(
            "[wdat] Hardware watchdog active: {}s ({ticks} ticks x {}ms)",
            (ticks as u64 * w.timer_period_ms as u64) / 1000,
            w.timer_period_ms
        );
    }
}

/// Reload the hardware watchdog countdown from CPU 0's periodic timer tick.
/// Uses `try_lock` so an ISR never stalls on a contended lock.
pub fn ping() {
    let limit_ns = AUTO_REBOOT_NS.load(Ordering::Relaxed);
    if limit_ns != 0 && crate::arch::monotonic_ns() >= limit_ns {
        AUTO_REBOOT_NS.store(0, Ordering::Release);
        crate::kprintln!("\n[wdat] auto_reboot_sec limit reached; saving boot log and resetting...");
        crate::crash::record_boot_log(b"auto_reboot_sec limit reached");
        hardware_reset();
    }
    let oc_port = OC_WDT_PORT.load(Ordering::Relaxed);
    let wdat_on = WDAT_ACTIVE.load(Ordering::Relaxed);
    if oc_port != 0 || wdat_on {
        crate::crash::heartbeat_watchdog(crate::arch::monotonic_ns());
    }
    if oc_port != 0 {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: `oc_port` was validated and armed during `try_init_intel_oc_wdt`.
        unsafe {
            let mut v: u32;
            core::arch::asm!("in eax, dx", out("eax") v, in("dx") oc_port, options(nomem, nostack));
            core::arch::asm!(
                "out dx, eax",
                in("dx") oc_port,
                in("eax") (v | INTEL_OC_WDT_RLD),
                options(nomem, nostack)
            );
        }
    }
    if !wdat_on {
        return;
    }
    if let Some(w) = WDAT_STATE.try_lock() {
        if w.present {
            exec_action(&w, WDAT_ACTION_RESET, 0);
        }
    }
}

/// Trigger an immediate platform hardware reboot (ACPI FADT reset register with fallbacks).
pub fn hardware_reset() -> ! {
    // Allow serial TX FIFO to flush before pulsing hardware reset.
    for _ in 0..15_000_000u32 {
        core::hint::spin_loop();
    }

    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::asm;
        let space = FADT_RESET_SPACE.load(Ordering::Acquire);
        let addr = FADT_RESET_ADDR.load(Ordering::Acquire);
        let val = FADT_RESET_VAL.load(Ordering::Acquire);
        // SAFETY: Executing Ring 0 hardware reset via ACPI FADT, Intel PCH `0xCF9`, or 8042 KBC.
        unsafe {
            asm!("cli", options(nomem, nostack));
            if space == ACPI_GAS_SYSTEM_IO && addr != 0 && addr <= 0xFFFF {
                asm!("out dx, al", in("dx") (addr as u16), in("al") val, options(nomem, nostack));
            } else if space == ACPI_GAS_SYSTEM_MEM && addr != 0 && addr < (4u64 << 30) {
                core::ptr::write_volatile((KERNEL_MMIO_BASE + addr) as *mut u8, val);
            }
            // Fallback 1: Intel PCH full reset port `0xCF9` (0x02 then 0x06).
            asm!("out dx, al", in("dx") 0x0CF9u16, in("al") 0x02u8, options(nomem, nostack));
            asm!("out dx, al", in("dx") 0x0CF9u16, in("al") 0x06u8, options(nomem, nostack));
            // Fallback 2: 8042 keyboard controller reset pulse.
            asm!("out dx, al", in("dx") 0x0064u16, in("al") 0xFEu8, options(nomem, nostack));
            // Fallback 3: zero-limit IDT + software interrupt (triple fault reset).
            let null_idt: [u8; 10] = [0; 10];
            asm!("lidt [{}]", "int3", in(reg) null_idt.as_ptr(), options(noreturn));
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::asm;
        // SAFETY: PSCI `SYSTEM_RESET` (`0x8400_0009`) via HVC resets the AArch64 platform.
        unsafe {
            asm!(
                "movz x0, #0x0009",
                "movk x0, #0x8400, lsl #16",
                "hvc #0",
                options(noreturn)
            );
        }
    }
}
