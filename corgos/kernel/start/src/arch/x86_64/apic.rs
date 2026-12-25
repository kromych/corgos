//! x86_64 Local APIC (x2APIC MSR fast path with xAPIC MMIO fallback), I/O APIC,
//! legacy 8259 PIC disable, TSC/LAPIC timer calibration, and IPI delivery.
//!
//! Automatically enables hardware x2APIC mode (`IA32_APIC_BASE[10]`) whenever
//! `CPUID.01H:ECX[21]` is advertised (eliminating MMIO EPT VM exits for EOI,
//! timer reprogramming, and IPI delivery on KVM and modern Intel CPUs), falling
//! back to xAPIC MMIO on platforms without x2APIC.

use crate::arch::x86_64::cpu::{rdmsr, wrmsr};
use crate::arch::x86_64::idt::{VEC_LAPIC_SPURIOUS, VEC_LAPIC_TIMER};
use crate::sync::CheckedIrqMutex;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use corgos_abi::acpi::{AcpiIoApic, AcpiIrqOverride, AcpiPlatformInfo, MAX_ACPI_IOAPICS, MAX_ACPI_ISOS};
use corgos_abi::vm::KERNEL_MMIO_BASE;

const MSR_APIC_BASE: u32 = 0x1B;
const MSR_X2APIC_BASE: u32 = 0x800;
const MSR_X2APIC_ID: u32 = 0x802;
const MSR_X2APIC_EOI: u32 = 0x80B;
const MSR_X2APIC_ICR: u32 = 0x830;

const LAPIC_ID: u64 = 0x020;
const LAPIC_EOI: u64 = 0x0B0;
const LAPIC_SVR: u64 = 0x0F0;
const LAPIC_ICR_LO: u64 = 0x300;
const LAPIC_ICR_HI: u64 = 0x310;
const LAPIC_LVT_TIMER: u64 = 0x320;
const LAPIC_TIMER_INIT: u64 = 0x380;
const LAPIC_TIMER_CURR: u64 = 0x390;
const LAPIC_TIMER_DIV: u64 = 0x3E0;

static X2APIC_ENABLED: AtomicBool = AtomicBool::new(false);
static LAPIC_VA: AtomicU64 = AtomicU64::new(KERNEL_MMIO_BASE + 0xFEE0_0000);
static TSC_KHZ: AtomicU64 = AtomicU64::new(2_000_000); // fallback 2 GHz
static LAPIC_TICKS_PER_MS: AtomicU64 = AtomicU64::new(100_000);
static BOOT_TSC: AtomicU64 = AtomicU64::new(0);

struct IoApicState {
    ioapics: [AcpiIoApic; MAX_ACPI_IOAPICS],
    ioapic_count: usize,
    isos: [AcpiIrqOverride; MAX_ACPI_ISOS],
    iso_count: usize,
}

static IOAPIC_STATE: CheckedIrqMutex<IoApicState> = CheckedIrqMutex::new("IOAPIC_STATE", IoApicState {
    ioapics: [AcpiIoApic {
        id: 0,
        mmio_base: 0,
        gsi_base: 0,
    }; MAX_ACPI_IOAPICS],
    ioapic_count: 0,
    isos: [AcpiIrqOverride {
        irq_source: 0,
        gsi: 0,
        flags: 0,
    }; MAX_ACPI_ISOS],
    iso_count: 0,
});

#[inline]
pub fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: `rdtsc` reads the x86-64 time-stamp counter without touching memory or stack.
    unsafe {
        asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack));
    }
    ((hi as u64) << 32) | (lo as u64)
}

fn cpu_supports_x2apic() -> bool {
    let ecx: u32;
    // SAFETY: `cpuid` leaf 1 is architectural on all x86-64 CPUs; `rbx` is preserved around `cpuid`.
    unsafe {
        asm!(
            "push rbx",
            "mov eax, 1",
            "cpuid",
            "pop rbx",
            out("ecx") ecx,
            out("eax") _,
            out("edx") _,
        );
    }
    (ecx & (1 << 21)) != 0
}

#[inline]
fn lapic_read(reg: u64) -> u32 {
    if X2APIC_ENABLED.load(Ordering::Relaxed) {
        return rdmsr(MSR_X2APIC_BASE + (reg >> 4) as u32) as u32;
    }
    let base = LAPIC_VA.load(Ordering::Relaxed);
    // SAFETY: `LAPIC_VA` maps the 4 KiB xAPIC uncached MMIO register page via `KERNEL_MMIO_BASE`.
    unsafe { core::ptr::read_volatile((base + reg) as *const u32) }
}

#[inline]
fn lapic_write(reg: u64, val: u32) {
    if X2APIC_ENABLED.load(Ordering::Relaxed) {
        wrmsr(MSR_X2APIC_BASE + (reg >> 4) as u32, val as u64);
        return;
    }
    let base = LAPIC_VA.load(Ordering::Relaxed);
    // SAFETY: `LAPIC_VA` maps the 4 KiB xAPIC uncached MMIO register page via `KERNEL_MMIO_BASE`.
    unsafe { core::ptr::write_volatile((base + reg) as *mut u32, val) }
}

pub fn read_initial_lapic_id() -> u8 {
    let ebx: u32;
    // SAFETY: `cpuid` leaf 1 is architectural on all x86-64 CPUs; `rbx` is preserved around `cpuid`.
    unsafe {
        asm!(
            "push rbx",
            "mov eax, 1",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            ebx_out = out(reg) ebx,
            out("eax") _,
            out("ecx") _,
            out("edx") _,
        );
    }
    (ebx >> 24) as u8
}

fn disable_legacy_pic() {
    // SAFETY: Ring 0 boot initialization remapping and masking legacy 8259 PIC ports `0x20/0x21/0xA0/0xA1`.
    unsafe {
        // Mask all IRQs on master & slave 8259 PICs and remap to 0x20/0x28 so spurious never hits exceptions.
        let outb = |port: u16, val: u8| {
            asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack));
        };
        outb(0x20, 0x11);
        outb(0xA0, 0x11);
        outb(0x21, 0x20);
        outb(0xA1, 0x28);
        outb(0x21, 0x04);
        outb(0xA1, 0x02);
        outb(0x21, 0x01);
        outb(0xA1, 0x01);
        outb(0x21, 0xFF);
        outb(0xA1, 0xFF);
    }
}

fn enable_local_apic() {
    let use_x2 = X2APIC_ENABLED.load(Ordering::Acquire);
    let base_msr = rdmsr(MSR_APIC_BASE);
    if use_x2 {
        // Intel SDM Vol. 3A §10.12.5: transition xAPIC (bit 11) -> x2APIC (bits 11|10).
        if (base_msr & (1 << 11)) == 0 {
            wrmsr(MSR_APIC_BASE, (base_msr & !(1 << 10)) | (1 << 11));
        }
        if (base_msr & (1 << 10)) == 0 {
            wrmsr(MSR_APIC_BASE, base_msr | (1 << 11) | (1 << 10));
        }
    } else {
        if (base_msr & (1 << 10)) != 0 {
            wrmsr(MSR_APIC_BASE, base_msr & !((1 << 11) | (1 << 10)));
        }
        wrmsr(MSR_APIC_BASE, (base_msr & !(1 << 10)) | (1 << 11)); // Global xAPIC enable
    }
    lapic_write(LAPIC_SVR, (1 << 8) | (VEC_LAPIC_SPURIOUS as u32));
    lapic_write(LAPIC_TIMER_DIV, 0x3); // Divide by 16
    lapic_write(LAPIC_TIMER_INIT, 0);
    // Leave LVT timer unmasked in one-shot mode (init=0 does not fire) so `program_lapic_deadline_ns`
    // only writes `LAPIC_TIMER_INIT` without an extra LVT write on every context switch.
    lapic_write(LAPIC_LVT_TIMER, VEC_LAPIC_TIMER as u32);
}

/// One-time boot calibration of TSC and LAPIC timer.
///
/// Prefers the 3.579545 MHz ACPI PM Timer (FADT `pm_timer_port`), dividing by the
/// measured `pm_delta` to reduce sensitivity to hypervisor preemption jitter. Falls
/// back to the minimum of 3 PIT channel 2 samples when no ACPI PM timer is advertised.
fn calibrate_timers_once(pm_timer_port: u32) {
    // SAFETY: Called once during single-threaded BSP boot in Ring 0 to read ACPI PM timer or PIT ch2.
    unsafe {
        let inb = |port: u16| -> u8 {
            let v: u8;
            asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack));
            v
        };
        let inl = |port: u16| -> u32 {
            let v: u32;
            asm!("in eax, dx", out("eax") v, in("dx") port, options(nomem, nostack));
            v
        };
        let outb = |port: u16, val: u8| {
            asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack));
        };

        if pm_timer_port != 0 && pm_timer_port <= 0xFFFF {
            const PM_FREQ_HZ: u128 = 3_579_545;
            const TARGET_PM_TICKS: u32 = 35_795; // ~10 ms
            let port = pm_timer_port as u16;
            let raw0 = inl(port);
            if raw0 != 0xFFFF_FFFF {
                let pm0 = raw0 & 0x00FF_FFFF;
                lapic_write(LAPIC_TIMER_DIV, 0x3);
                lapic_write(LAPIC_TIMER_INIT, u32::MAX);
                let t0 = rdtsc();

                let mut pm_delta = 0u32;
                for _ in 0..50_000_000u32 {
                    let pm_now = inl(port) & 0x00FF_FFFF;
                    pm_delta = pm_now.wrapping_sub(pm0) & 0x00FF_FFFF;
                    if pm_delta >= TARGET_PM_TICKS {
                        break;
                    }
                    core::hint::spin_loop();
                }
                let t1 = rdtsc();
                let lapic_rem = lapic_read(LAPIC_TIMER_CURR);
                lapic_write(LAPIC_TIMER_INIT, 0);

                if pm_delta >= 1_000 {
                    let tsc_delta = t1.saturating_sub(t0).max(10_000) as u128;
                    let lapic_delta = (u32::MAX - lapic_rem).max(100) as u128;
                    let pm_d = pm_delta as u128;
                    // ticks_per_ms = (delta * PM_FREQ_HZ) / (pm_delta * 1000)
                    let tsc_khz = ((tsc_delta * PM_FREQ_HZ) / (pm_d * 1_000)) as u64;
                    let lapic_tpm = ((lapic_delta * PM_FREQ_HZ) / (pm_d * 1_000)) as u64;
                    TSC_KHZ.store(tsc_khz.clamp(100_000, 10_000_000), Ordering::Release);
                    LAPIC_TICKS_PER_MS.store(lapic_tpm.clamp(1_000, 500_000), Ordering::Release);
                    BOOT_TSC.store(t1, Ordering::Release);
                    crate::kprintln!(
                        "[apic] Calibrated via PM-Timer ({port:#x}): TSC={} kHz, LAPIC={} ticks/ms",
                        TSC_KHZ.load(Ordering::Relaxed),
                        LAPIC_TICKS_PER_MS.load(Ordering::Relaxed)
                    );
                    return;
                }
            }
        }

        // Fallback: min-of-3 PIT channel 2 samples (5 ms = 5,966 ticks) with gate low before load.
        let mut best_tsc_khz = u64::MAX;
        let mut best_lapic_tpm = u64::MAX;
        let mut last_t1 = rdtsc();
        for _ in 0..3 {
            let base_gate = inb(0x61) & 0xFC; // Gate low, speaker off
            outb(0x61, base_gate);
            outb(0x43, 0xB0); // Ch2, lobyte/hibyte, mode 0
            let count: u16 = 5_966; // 5 ms
            outb(0x42, (count & 0xFF) as u8);
            outb(0x42, (count >> 8) as u8);

            lapic_write(LAPIC_TIMER_DIV, 0x3);
            lapic_write(LAPIC_TIMER_INIT, u32::MAX);
            let t0 = rdtsc();
            outb(0x61, base_gate | 0x01); // Gate high starts one-shot countdown

            for _ in 0..50_000_000u32 {
                if (inb(0x61) & 0x20) != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            let t1 = rdtsc();
            let lapic_rem = lapic_read(LAPIC_TIMER_CURR);
            lapic_write(LAPIC_TIMER_INIT, 0);
            last_t1 = t1;

            let tsc_khz = (t1.saturating_sub(t0) / 5).max(100_000);
            let lapic_tpm = (((u32::MAX - lapic_rem) as u64) / 5).max(1_000);
            best_tsc_khz = best_tsc_khz.min(tsc_khz);
            best_lapic_tpm = best_lapic_tpm.min(lapic_tpm);
        }
        TSC_KHZ.store(best_tsc_khz.clamp(100_000, 10_000_000), Ordering::Release);
        LAPIC_TICKS_PER_MS.store(best_lapic_tpm.clamp(1_000, 500_000), Ordering::Release);
        BOOT_TSC.store(last_t1, Ordering::Release);
        crate::kprintln!(
            "[apic] Calibrated via PIT ch2 fallback: TSC={} kHz, LAPIC={} ticks/ms",
            TSC_KHZ.load(Ordering::Relaxed),
            LAPIC_TICKS_PER_MS.load(Ordering::Relaxed)
        );
    }
}

pub fn init_bsp(platform: &AcpiPlatformInfo) {
    disable_legacy_pic();
    let lapic_phys = if platform.lapic_base != 0 {
        platform.lapic_base
    } else {
        0xFEE0_0000
    };
    LAPIC_VA.store(KERNEL_MMIO_BASE + lapic_phys, Ordering::Release);

    {
        let mut st = IOAPIC_STATE.lock();
        st.ioapic_count = platform.ioapic_count;
        st.ioapics = platform.ioapics;
        st.iso_count = platform.iso_count;
        st.isos = platform.isos;
    }

    let use_x2 = cpu_supports_x2apic();
    X2APIC_ENABLED.store(use_x2, Ordering::Release);
    enable_local_apic();
    calibrate_timers_once(platform.pm_timer_port);
    // Re-arm unmasked one-shot LVT after calibration cleared `LAPIC_TIMER_INIT`.
    lapic_write(LAPIC_LVT_TIMER, VEC_LAPIC_TIMER as u32);
    mask_all_ioapic_entries();
}

pub fn init_ap() {
    enable_local_apic();
}

#[inline]
pub fn eoi() {
    if X2APIC_ENABLED.load(Ordering::Relaxed) {
        wrmsr(MSR_X2APIC_EOI, 0);
    } else {
        lapic_write(LAPIC_EOI, 0);
    }
}

#[inline]
pub fn lapic_id() -> u32 {
    if X2APIC_ENABLED.load(Ordering::Relaxed) {
        rdmsr(MSR_X2APIC_ID) as u32
    } else {
        lapic_read(LAPIC_ID) >> 24
    }
}

pub fn monotonic_ns() -> u64 {
    let boot = BOOT_TSC.load(Ordering::Relaxed);
    if boot == 0 {
        return 0;
    }
    let dt = rdtsc().saturating_sub(boot);
    let khz = TSC_KHZ.load(Ordering::Relaxed).max(1);
    ((dt as u128 * 1_000_000u128) / khz as u128) as u64
}

pub fn program_lapic_deadline_ns(deadline_ns: u64) {
    let now = monotonic_ns();
    let delta_ns = deadline_ns.saturating_sub(now).clamp(100_000, 1_000_000_000);
    let tpm = LAPIC_TICKS_PER_MS.load(Ordering::Relaxed);
    let ticks = ((delta_ns as u128 * tpm as u128) / 1_000_000u128)
        .clamp(100, u32::MAX as u128) as u32;
    lapic_write(LAPIC_TIMER_INIT, ticks);
}

#[inline]
pub fn send_ipi(dest_lapic_id: u32, vector: u8) {
    if X2APIC_ENABLED.load(Ordering::Relaxed) {
        // Single 64-bit x2APIC ICR MSR write (no delivery-status polling, no ICR_HI MMIO exit).
        let icr = ((dest_lapic_id as u64) << 32) | (vector as u64) | (1u64 << 14);
        wrmsr(MSR_X2APIC_ICR, icr);
        return;
    }
    // Wait for previous delivery to settle (hardware completes in a few cycles).
    for _ in 0..10_000 {
        if (lapic_read(LAPIC_ICR_LO) & (1 << 12)) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    lapic_write(LAPIC_ICR_HI, dest_lapic_id << 24);
    lapic_write(LAPIC_ICR_LO, (vector as u32) | (1 << 14)); // Fixed, Assert
}

pub fn send_init_ipi(dest_lapic_id: u32) {
    if X2APIC_ENABLED.load(Ordering::Relaxed) {
        wrmsr(MSR_X2APIC_ICR, ((dest_lapic_id as u64) << 32) | 0x0000_4500);
        return;
    }
    lapic_write(LAPIC_ICR_HI, dest_lapic_id << 24);
    lapic_write(LAPIC_ICR_LO, 0x0000_4500); // `INIT`, level assert
}

pub fn send_startup_ipi(dest_lapic_id: u32, start_page: u8) {
    if X2APIC_ENABLED.load(Ordering::Relaxed) {
        wrmsr(
            MSR_X2APIC_ICR,
            ((dest_lapic_id as u64) << 32) | 0x0000_4600 | (start_page as u64),
        );
        return;
    }
    lapic_write(LAPIC_ICR_HI, dest_lapic_id << 24);
    lapic_write(LAPIC_ICR_LO, 0x0000_4600 | (start_page as u32));
}

fn ioapic_read(mmio_base: u32, reg: u32) -> u32 {
    let va = (KERNEL_MMIO_BASE + mmio_base as u64) as *mut u32;
    // SAFETY: `mmio_base` is an ACPI MADT I/O APIC MMIO address mapped uncached under `KERNEL_MMIO_BASE`
    // and serialized by `IOAPIC_STATE`.
    unsafe {
        core::ptr::write_volatile(va, reg);
        core::ptr::read_volatile(va.byte_add(0x10))
    }
}

fn ioapic_write(mmio_base: u32, reg: u32, val: u32) {
    let va = (KERNEL_MMIO_BASE + mmio_base as u64) as *mut u32;
    // SAFETY: `mmio_base` is an ACPI MADT I/O APIC MMIO address mapped uncached under `KERNEL_MMIO_BASE`
    // and serialized by `IOAPIC_STATE`.
    unsafe {
        core::ptr::write_volatile(va, reg);
        core::ptr::write_volatile(va.byte_add(0x10), val);
    }
}

fn resolve_gsi(irq: u32, st: &IoApicState) -> (u32, u16) {
    for &iso in &st.isos[..st.iso_count] {
        if iso.irq_source as u32 == irq {
            return (iso.gsi, iso.flags);
        }
    }
    (irq, 0)
}

fn find_ioapic(gsi: u32, st: &IoApicState) -> Option<(u32, u32)> {
    for &io in &st.ioapics[..st.ioapic_count] {
        let max_redirs = ((ioapic_read(io.mmio_base, 0x01) >> 16) & 0xFF) + 1;
        if gsi >= io.gsi_base && gsi < io.gsi_base + max_redirs {
            return Some((io.mmio_base, gsi - io.gsi_base));
        }
    }
    if st.ioapic_count == 0 && gsi < 24 {
        return Some((0xFEC0_0000, gsi));
    }
    None
}

fn mask_all_ioapic_entries() {
    let st = IOAPIC_STATE.lock();
    for &io in &st.ioapics[..st.ioapic_count] {
        let max_redirs = ((ioapic_read(io.mmio_base, 0x01) >> 16) & 0xFF) + 1;
        for pin in 0..max_redirs {
            ioapic_write(io.mmio_base, 0x10 + pin * 2, 1 << 16);
            ioapic_write(io.mmio_base, 0x10 + pin * 2 + 1, 0);
        }
    }
}

pub fn ioapic_route_irq(irq: u32, vector: u8, dest_lapic: u8, masked: bool) {
    let st = IOAPIC_STATE.lock();
    let (gsi, flags) = resolve_gsi(irq, &st);
    let Some((mmio, pin)) = find_ioapic(gsi, &st) else {
        return;
    };
    let mut lo = vector as u32;
    if (flags & 0x3) == 0x3 {
        lo |= 1 << 13; // Active low
    }
    if ((flags >> 2) & 0x3) == 0x3 {
        lo |= 1 << 15; // Level triggered
    }
    if masked {
        lo |= 1 << 16;
    }
    let hi = (dest_lapic as u32) << 24;
    ioapic_write(mmio, 0x10 + pin * 2 + 1, hi);
    ioapic_write(mmio, 0x10 + pin * 2, lo);
}

pub fn ioapic_set_mask(irq: u32, masked: bool) {
    let st = IOAPIC_STATE.lock();
    let (gsi, _) = resolve_gsi(irq, &st);
    let Some((mmio, pin)) = find_ioapic(gsi, &st) else {
        return;
    };
    let mut lo = ioapic_read(mmio, 0x10 + pin * 2);
    if masked {
        lo |= 1 << 16;
    } else {
        lo &= !(1 << 16);
    }
    ioapic_write(mmio, 0x10 + pin * 2, lo);
}
