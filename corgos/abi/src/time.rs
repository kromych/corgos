//! `no_std` calendar conversion and frequency-disciplined wall-clock arithmetic
//! shared across UEFI `boot_loader`, the upper-half microkernel, `netd`, `vfsd`,
//! `posixd`, userspace tools (`/bin/date`, `/bin/ntpdate`), and formal proofs.
//!
//! Uses proleptic Gregorian UTC dates; leap seconds (`second == 60`) are clamped
//! to `59` because Unix timestamps do not represent leap seconds.

#![forbid(unsafe_code)]

use core::fmt;

/// Nanoseconds per second.
pub const NS_PER_SEC: u64 = 1_000_000_000;

/// Maximum frequency adjustment magnitude in parts-per-billion (±500 ppm, RFC 5905).
pub const MAX_FREQ_PPB: i32 = 500_000;

/// Offsets within ±128 ms are smoothly slewed via frequency adjustment rather than stepped
/// (RFC 5905 §10), preserving strict wall-clock monotonicity during normal tracking.
pub const SLEW_THRESHOLD_NS: i64 = 128_000_000;

/// Target slew convergence window (~16 s at up to ±500 ppm => up to 8 ms/s slew rate).
pub const SLEW_DURATION_SECS: i64 = 256;

/// Fallback UTC epoch (`2026-12-23T00:00:00Z`) used only if firmware has no valid RTC.
pub const FALLBACK_UNIX_SECS: u64 = 1_798_000_000;

/// Minimum plausible hardware RTC Unix timestamp (`2020-01-01T00:00:00Z`).
pub const MIN_VALID_RTC_SECS: u64 = 1_577_836_800;

/// `SYS_CLOCK_SET` modes.
pub const CLOCK_OP_STEP: u64 = 0;
pub const CLOCK_OP_ADJ_OFFSET: u64 = 1;

/// Provenance of the current realtime clock anchor.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClockSource {
    #[default]
    FallbackEpoch = 0,
    UefiRtc = 1,
    NtpSntp = 2,
    Manual = 3,
}

impl ClockSource {
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::UefiRtc,
            2 => Self::NtpSntp,
            3 => Self::Manual,
            _ => Self::FallbackEpoch,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FallbackEpoch => "fallback-epoch",
            Self::UefiRtc => "uefi-rtc",
            Self::NtpSntp => "ntp-sntp",
            Self::Manual => "manual",
        }
    }
}

/// Snapshot returned by `SYS_CLOCK_REALTIME` (read-only telemetry for `date`, `ntpdate`, `/proc/time`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct RealtimeClockSnapshot {
    pub unix_sec: i64,
    pub unix_nsec: u32,
    pub source: u32,
    pub mono_ns: u64,
    pub freq_ppb: i32,
    pub stratum: u32,
    pub last_offset_ns: i64,
    pub last_rtt_ns: u64,
    pub last_sync_mono_ns: u64,
    pub sync_count: u64,
}

/// Internal linear frequency-disciplined wall-clock anchor stored behind the kernel seqlock.
#[derive(Debug, Clone, Copy)]
pub struct RealtimeClockAnchor {
    pub base_unix_ns: i128,
    pub anchor_mono_ns: u64,
    pub freq_ppb: i32,
    pub source: u32,
    pub stratum: u32,
    pub last_offset_ns: i64,
    pub last_rtt_ns: u64,
    pub last_sync_mono_ns: u64,
    pub sync_count: u64,
}

impl RealtimeClockAnchor {
    pub const fn new(unix_secs: u64, unix_nsec: u32, mono_ns: u64, source: ClockSource) -> Self {
        let base_unix_ns =
            (unix_secs as i128) * (NS_PER_SEC as i128) + ((unix_nsec % 1_000_000_000) as i128);
        Self {
            base_unix_ns,
            anchor_mono_ns: mono_ns,
            freq_ppb: 0,
            source: source as u32,
            stratum: 0,
            last_offset_ns: 0,
            last_rtt_ns: 0,
            last_sync_mono_ns: mono_ns,
            sync_count: 0,
        }
    }

    /// Evaluate current wall-clock Unix time in nanoseconds at `mono_ns`.
    ///
    /// Because `|freq_ppb| <= MAX_FREQ_PPB` (±500_000 ppb = ±0.05%), the scale factor
    /// `(1_000_000_000 + freq_ppb) >= 999_500_000 > 0` guarantees strict monotonicity
    /// with respect to `mono_ns` (formally proven in `corgos_formal`).
    #[inline]
    pub fn realtime_ns_at(&self, mono_ns: u64) -> u64 {
        let elapsed = mono_ns.saturating_sub(self.anchor_mono_ns) as i128;
        let clamped_ppb = self.freq_ppb.clamp(-MAX_FREQ_PPB, MAX_FREQ_PPB) as i128;
        let scaled = elapsed + (elapsed * clamped_ppb) / (NS_PER_SEC as i128);
        let total = self.base_unix_ns + scaled;
        if total <= 0 {
            0
        } else if total > u64::MAX as i128 {
            u64::MAX
        } else {
            total as u64
        }
    }

    /// Build a consistent `RealtimeClockSnapshot` at `mono_ns`.
    pub fn snapshot_at(&self, mono_ns: u64) -> RealtimeClockSnapshot {
        let rt_ns = self.realtime_ns_at(mono_ns);
        RealtimeClockSnapshot {
            unix_sec: (rt_ns / NS_PER_SEC) as i64,
            unix_nsec: (rt_ns % NS_PER_SEC) as u32,
            source: self.source,
            mono_ns,
            freq_ppb: self.freq_ppb,
            stratum: self.stratum,
            last_offset_ns: self.last_offset_ns,
            last_rtt_ns: self.last_rtt_ns,
            last_sync_mono_ns: self.last_sync_mono_ns,
            sync_count: self.sync_count,
        }
    }

    /// Unconditionally step the wall clock to `(unix_secs, unix_nsec)` at `mono_ns`.
    pub fn step(
        &mut self,
        unix_secs: u64,
        unix_nsec: u32,
        mono_ns: u64,
        source: ClockSource,
        stratum: u32,
        rtt_ns: u64,
    ) {
        let prev = self.realtime_ns_at(mono_ns) as i128;
        let next =
            (unix_secs as i128) * (NS_PER_SEC as i128) + ((unix_nsec % 1_000_000_000) as i128);
        let delta = (next - prev).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        self.base_unix_ns = next;
        self.anchor_mono_ns = mono_ns;
        self.freq_ppb = 0;
        self.source = source as u32;
        self.stratum = stratum;
        self.last_offset_ns = delta;
        self.last_rtt_ns = rtt_ns;
        self.last_sync_mono_ns = mono_ns;
        self.sync_count = self.sync_count.saturating_add(1);
    }

    /// Apply a signed offset measurement (`server_time - local_time`) at `mono_ns`.
    ///
    /// - If `|offset_ns| <= SLEW_THRESHOLD_NS` (128 ms): re-anchor at current realtime
    ///   without stepping backward and apply bounded frequency slew (`|freq_ppb| <= 500_000`).
    /// - If `|offset_ns| > SLEW_THRESHOLD_NS`: step to `current_realtime + offset_ns`.
    pub fn adjust_offset(
        &mut self,
        offset_ns: i64,
        mono_ns: u64,
        source: ClockSource,
        stratum: u32,
        rtt_ns: u64,
    ) {
        let cur = self.realtime_ns_at(mono_ns) as i128;
        self.anchor_mono_ns = mono_ns;
        if offset_ns.unsigned_abs() <= SLEW_THRESHOLD_NS as u64 {
            // Re-anchor without stepping and slew smoothly over `SLEW_DURATION_SECS`.
            self.base_unix_ns = cur;
            let ppb = (offset_ns / SLEW_DURATION_SECS)
                .clamp(-MAX_FREQ_PPB as i64, MAX_FREQ_PPB as i64) as i32;
            self.freq_ppb = ppb;
        } else {
            let next = (cur + offset_ns as i128).max(0);
            self.base_unix_ns = next;
            self.freq_ppb = 0;
        }
        self.source = source as u32;
        self.stratum = stratum;
        self.last_offset_ns = offset_ns;
        self.last_rtt_ns = rtt_ns;
        self.last_sync_mono_ns = mono_ns;
        self.sync_count = self.sync_count.saturating_add(1);
    }
}

/// Broken-down UTC civil timestamp (proleptic Gregorian calendar).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CivilTime {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanosecond: u32,
}

impl CivilTime {
    /// Convert a validated proleptic Gregorian UTC date-time to Unix seconds since `1970-01-01T00:00:00Z`.
    /// Uses Howard Hinnant's O(1) civil-from-days / days-from-civil algorithm.
    pub const fn to_unix_secs(&self) -> Option<i64> {
        if self.month < 1
            || self.month > 12
            || self.day < 1
            || self.day > 31
            || self.hour > 23
            || self.minute > 59
            || self.second > 60
        {
            return None;
        }
        let max_d = days_in_month(self.year, self.month);
        if self.day > max_d {
            return None;
        }
        let days = days_from_civil(self.year as i64, self.month as u32, self.day as u32);
        let sec = if self.second > 59 { 59 } else { self.second };
        let sec_of_day =
            (self.hour as i64) * 3600 + (self.minute as i64) * 60 + (sec as i64);
        Some(days * 86_400 + sec_of_day)
    }

    /// Convert Unix seconds + nanoseconds since `1970-01-01T00:00:00Z` to UTC `CivilTime`.
    pub const fn from_unix(unix_secs: i64, nanosecond: u32) -> Self {
        let days = unix_secs.div_euclid(86_400);
        let sod = unix_secs.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let hour = (sod / 3600) as u8;
        let minute = ((sod % 3600) / 60) as u8;
        let second = (sod % 60) as u8;
        Self {
            year: year as i32,
            month: month as u8,
            day: day as u8,
            hour,
            minute,
            second,
            nanosecond: nanosecond % 1_000_000_000,
        }
    }

    /// Day of week (`0 = Sun, 1 = Mon, ..., 6 = Sat`).
    pub const fn weekday(&self) -> u8 {
        let days = days_from_civil(self.year as i64, self.month as u32, self.day as u32);
        (days + 4).rem_euclid(7) as u8
    }

    pub const fn weekday_short(&self) -> &'static str {
        match self.weekday() {
            0 => "Sun",
            1 => "Mon",
            2 => "Tue",
            3 => "Wed",
            4 => "Thu",
            5 => "Fri",
            _ => "Sat",
        }
    }

    pub const fn month_short(&self) -> &'static str {
        match self.month {
            1 => "Jan",
            2 => "Feb",
            3 => "Mar",
            4 => "Apr",
            5 => "May",
            6 => "Jun",
            7 => "Jul",
            8 => "Aug",
            9 => "Sep",
            10 => "Oct",
            11 => "Nov",
            _ => "Dec",
        }
    }
}

impl fmt::Display for CivilTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

pub const fn is_leap_year(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

pub const fn days_in_month(y: i32, m: u8) -> u8 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant `days_from_civil`: days relative to `1970-01-01`.
pub const fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64; // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64; // [0, 11]
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + (doe as i64) - 719_468
}

/// Howard Hinnant `civil_from_days`: inverse of `days_from_civil`.
pub const fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

/// Convenience helper: convert `(year, month, day, hour, minute, second)` UTC to Unix seconds.
pub const fn civil_to_unix_secs(
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Option<i64> {
    CivilTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanosecond: 0,
    }
    .to_unix_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_civil_unix_known_epochs() {
        assert_eq!(civil_to_unix_secs(1970, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(civil_to_unix_secs(2000, 2, 29, 12, 30, 45), Some(951_827_445));
        assert_eq!(civil_to_unix_secs(1900, 2, 29, 0, 0, 0), None);
        assert_eq!(civil_to_unix_secs(2100, 2, 29, 0, 0, 0), None);
        assert_eq!(civil_to_unix_secs(2024, 2, 29, 0, 0, 0), Some(1_709_164_800));
        assert_eq!(civil_to_unix_secs(2026, 12, 24, 4, 14, 37), Some(1_798_085_677));

        let c = CivilTime::from_unix(1_798_085_677, 123_456_789);
        assert_eq!((c.year, c.month, c.day, c.hour, c.minute, c.second), (2026, 12, 24, 4, 14, 37));
        assert_eq!(c.weekday_short(), "Thu");
        assert_eq!(c.month_short(), "Dec");
    }

    #[test]
    fn test_civil_unix_bijection_500_years() {
        // Test every day from 1970-01-01 to 2470-01-01 (~182,621 days).
        for day in 0..182_621i64 {
            let secs = day * 86_400 + (day % 86_400);
            let ct = CivilTime::from_unix(secs, 0);
            assert_eq!(ct.to_unix_secs(), Some(secs), "mismatch on day {day}: {ct:?}");
        }
    }

    #[test]
    fn test_realtime_anchor_slew_vs_step() {
        let mut a = RealtimeClockAnchor::new(1_798_000_000, 0, 1_000_000_000, ClockSource::UefiRtc);
        // 50 ms offset -> smooth slew (never steps backward, freq_ppb bounded within ±500_000)
        let before = a.realtime_ns_at(2_000_000_000);
        a.adjust_offset(-50_000_000, 2_000_000_000, ClockSource::NtpSntp, 1, 12_000_000);
        let at_slew = a.realtime_ns_at(2_000_000_000);
        assert_eq!(before, at_slew, "slew must NOT step backward");
        assert!(a.freq_ppb < 0 && a.freq_ppb >= -MAX_FREQ_PPB);
        let later = a.realtime_ns_at(3_000_000_000);
        assert!(later > at_slew, "slewed clock must stay strictly monotonic");

        // 5 second offset -> clean step
        a.adjust_offset(5_000_000_000, 4_000_000_000, ClockSource::NtpSntp, 2, 8_000_000);
        assert_eq!(a.freq_ppb, 0);
        assert_eq!(a.sync_count, 2);
        assert_eq!(a.stratum, 2);
    }
}
