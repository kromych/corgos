//! SMP wall-clock timekeeper (`CLOCK_REALTIME`) with bounded frequency slewing.
//!
//! Uses an atomic seqlock (`#![forbid(unsafe_code)]`) so readers on any CPU can snapshot
//! the multi-word anchor without locking or masking IRQs, while writers serialize on
//! `WRITE_LOCK`. Seeded at boot from UEFI `GetTime()` (hardware RTC) or `FALLBACK_UNIX_SECS`,
//! and adjusted at runtime via `CapKind::ClockControl` (for example, by `netd` SNTP).

#![forbid(unsafe_code)]

use core::sync::atomic::{fence, AtomicU64, Ordering};
use corgos_abi::boot::BootInfo;
use corgos_abi::time::{
    CivilTime, ClockSource, RealtimeClockAnchor, RealtimeClockSnapshot, FALLBACK_UNIX_SECS,
    MIN_VALID_RTC_SECS,
};
use crate::sync::CheckedIrqMutex;

struct AtomicSeqClock {
    seq: AtomicU64,
    base_ns_lo: AtomicU64,
    base_ns_hi: AtomicU64,
    anchor_mono_ns: AtomicU64,
    freq_ppb: AtomicU64,
    source_stratum: AtomicU64,
    last_offset_ns: AtomicU64,
    last_rtt_ns: AtomicU64,
    last_sync_mono_ns: AtomicU64,
    sync_count: AtomicU64,
}

impl AtomicSeqClock {
    const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            base_ns_lo: AtomicU64::new(0),
            base_ns_hi: AtomicU64::new(0),
            anchor_mono_ns: AtomicU64::new(0),
            freq_ppb: AtomicU64::new(0),
            source_stratum: AtomicU64::new(0),
            last_offset_ns: AtomicU64::new(0),
            last_rtt_ns: AtomicU64::new(0),
            last_sync_mono_ns: AtomicU64::new(0),
            sync_count: AtomicU64::new(0),
        }
    }

    fn read_anchor(&self) -> RealtimeClockAnchor {
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            let lo = self.base_ns_lo.load(Ordering::Relaxed);
            let hi = self.base_ns_hi.load(Ordering::Relaxed);
            let anchor_mono_ns = self.anchor_mono_ns.load(Ordering::Relaxed);
            let freq_ppb = self.freq_ppb.load(Ordering::Relaxed) as i64 as i32;
            let src_str = self.source_stratum.load(Ordering::Relaxed);
            let last_offset_ns = self.last_offset_ns.load(Ordering::Relaxed) as i64;
            let last_rtt_ns = self.last_rtt_ns.load(Ordering::Relaxed);
            let last_sync_mono_ns = self.last_sync_mono_ns.load(Ordering::Relaxed);
            let sync_count = self.sync_count.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Relaxed);
            if s1 == s2 {
                let base_unix_ns = (((hi as u128) << 64) | (lo as u128)) as i128;
                return RealtimeClockAnchor {
                    base_unix_ns,
                    anchor_mono_ns,
                    freq_ppb,
                    source: src_str as u32,
                    stratum: (src_str >> 32) as u32,
                    last_offset_ns,
                    last_rtt_ns,
                    last_sync_mono_ns,
                    sync_count,
                };
            }
        }
    }

    fn write_anchor(&self, a: &RealtimeClockAnchor) {
        let cur = self.seq.load(Ordering::Relaxed);
        self.seq.store(cur.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);

        let bits = a.base_unix_ns as u128;
        self.base_ns_lo.store(bits as u64, Ordering::Relaxed);
        self.base_ns_hi.store((bits >> 64) as u64, Ordering::Relaxed);
        self.anchor_mono_ns.store(a.anchor_mono_ns, Ordering::Relaxed);
        self.freq_ppb.store(a.freq_ppb as i64 as u64, Ordering::Relaxed);
        let src_str = (a.source as u64) | ((a.stratum as u64) << 32);
        self.source_stratum.store(src_str, Ordering::Relaxed);
        self.last_offset_ns.store(a.last_offset_ns as u64, Ordering::Relaxed);
        self.last_rtt_ns.store(a.last_rtt_ns, Ordering::Relaxed);
        self.last_sync_mono_ns.store(a.last_sync_mono_ns, Ordering::Relaxed);
        self.sync_count.store(a.sync_count, Ordering::Relaxed);

        self.seq.store(cur.wrapping_add(2), Ordering::Release);
    }
}

static CLOCK: AtomicSeqClock = AtomicSeqClock::new();
static WRITE_LOCK: CheckedIrqMutex<()> = CheckedIrqMutex::new("kernel::time", ());

/// Seed the kernel realtime clock from `BootInfo` (UEFI RTC or fallback epoch).
pub fn init(boot_info: &BootInfo) {
    let mono = crate::arch::monotonic_ns();
    let (secs, nsec, source) = if boot_info.boot_unix_secs >= MIN_VALID_RTC_SECS {
        (
            boot_info.boot_unix_secs,
            boot_info.boot_unix_nsec % 1_000_000_000,
            ClockSource::from_u32(boot_info.boot_time_source),
        )
    } else {
        (FALLBACK_UNIX_SECS, 0, ClockSource::FallbackEpoch)
    };
    let anchor = RealtimeClockAnchor::new(secs, nsec, mono, source);
    {
        let _g = WRITE_LOCK.lock();
        CLOCK.write_anchor(&anchor);
    }
    let civil = CivilTime::from_unix(secs as i64, nsec);
    crate::kprintln!(
        "[time] Realtime clock seeded from {}: {civil} (unix={secs})",
        source.as_str()
    );
}

/// Lock-free read of full clock telemetry snapshot (`unix_sec`, `unix_nsec`, `source`, `stratum`, `freq_ppb`, etc.).
pub fn snapshot() -> RealtimeClockSnapshot {
    let mono = crate::arch::monotonic_ns();
    CLOCK.read_anchor().snapshot_at(mono)
}

/// Step the wall clock to an explicit UTC timestamp (authorized via `CapKind::ClockControl`).
pub fn step(unix_secs: u64, unix_nsec: u32, source: ClockSource, stratum: u32, rtt_ns: u64) {
    let _g = WRITE_LOCK.lock();
    let mono = crate::arch::monotonic_ns();
    let mut a = CLOCK.read_anchor();
    a.step(unix_secs, unix_nsec, mono, source, stratum, rtt_ns);
    CLOCK.write_anchor(&a);
}

/// Apply a signed offset (`server - local`) by slewing when `|offset| <= 128 ms` or
/// stepping when larger, authorized via `CapKind::ClockControl`.
pub fn adjust_offset(offset_ns: i64, source: ClockSource, stratum: u32, rtt_ns: u64) {
    let _g = WRITE_LOCK.lock();
    let mono = crate::arch::monotonic_ns();
    let mut a = CLOCK.read_anchor();
    a.adjust_offset(offset_ns, mono, source, stratum, rtt_ns);
    CLOCK.write_anchor(&a);
}
