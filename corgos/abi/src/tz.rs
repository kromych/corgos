//! `#![no_std]` IANA time zone database, DST rules, POSIX offset parser, and TZif v1/v2/v3 reader.
//!
//! Computes local civil wall time and UTC offset for any Unix timestamp without allocation.
//! Supports `/etc/timezone` IANA names (e.g. `America/Los_Angeles`, `Europe/Berlin`,
//! `Asia/Tokyo`, `UTC`), explicit `UTC+HH[:MM]` / `Etc/GMT±N` specs, and binary TZif files.

#![forbid(unsafe_code)]

use crate::time::{civil_to_unix_secs, CivilTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DstRule {
    None,
    /// US/Canada: 2nd Sunday in March 02:00 local -> 1st Sunday in November 02:00 local.
    UsCanada,
    /// EU/UK: last Sunday in March 01:00 UTC -> last Sunday in October 01:00 UTC.
    EuropeUtc,
    /// Australia (SE): 1st Sunday in October 02:00 local -> 1st Sunday in April 03:00 local.
    AustraliaSe,
    /// New Zealand: last Sunday in September 02:00 local -> 1st Sunday in April 03:00 local.
    NewZealand,
}

#[derive(Debug, Clone, Copy)]
pub struct TimezoneDef {
    pub name: &'static str,
    pub std_abbr: &'static str,
    pub dst_abbr: &'static str,
    pub std_offset_secs: i32,
    pub dst_offset_secs: i32,
    pub dst_rule: DstRule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TzResolution {
    pub offset_secs: i32,
    pub is_dst: bool,
    pub abbr: &'static str,
}

pub const TIMEZONES: &[TimezoneDef] = &[
    TimezoneDef { name: "UTC", std_abbr: "UTC", dst_abbr: "UTC", std_offset_secs: 0, dst_offset_secs: 0, dst_rule: DstRule::None },
    TimezoneDef { name: "GMT", std_abbr: "GMT", dst_abbr: "GMT", std_offset_secs: 0, dst_offset_secs: 0, dst_rule: DstRule::None },
    TimezoneDef { name: "Etc/UTC", std_abbr: "UTC", dst_abbr: "UTC", std_offset_secs: 0, dst_offset_secs: 0, dst_rule: DstRule::None },
    TimezoneDef { name: "America/Los_Angeles", std_abbr: "PST", dst_abbr: "PDT", std_offset_secs: -8 * 3600, dst_offset_secs: -7 * 3600, dst_rule: DstRule::UsCanada },
    TimezoneDef { name: "America/Vancouver", std_abbr: "PST", dst_abbr: "PDT", std_offset_secs: -8 * 3600, dst_offset_secs: -7 * 3600, dst_rule: DstRule::UsCanada },
    TimezoneDef { name: "America/Denver", std_abbr: "MST", dst_abbr: "MDT", std_offset_secs: -7 * 3600, dst_offset_secs: -6 * 3600, dst_rule: DstRule::UsCanada },
    TimezoneDef { name: "America/Phoenix", std_abbr: "MST", dst_abbr: "MST", std_offset_secs: -7 * 3600, dst_offset_secs: -7 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "America/Chicago", std_abbr: "CST", dst_abbr: "CDT", std_offset_secs: -6 * 3600, dst_offset_secs: -5 * 3600, dst_rule: DstRule::UsCanada },
    TimezoneDef { name: "America/Mexico_City", std_abbr: "CST", dst_abbr: "CST", std_offset_secs: -6 * 3600, dst_offset_secs: -6 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "America/New_York", std_abbr: "EST", dst_abbr: "EDT", std_offset_secs: -5 * 3600, dst_offset_secs: -4 * 3600, dst_rule: DstRule::UsCanada },
    TimezoneDef { name: "America/Toronto", std_abbr: "EST", dst_abbr: "EDT", std_offset_secs: -5 * 3600, dst_offset_secs: -4 * 3600, dst_rule: DstRule::UsCanada },
    TimezoneDef { name: "America/Anchorage", std_abbr: "AKST", dst_abbr: "AKDT", std_offset_secs: -9 * 3600, dst_offset_secs: -8 * 3600, dst_rule: DstRule::UsCanada },
    TimezoneDef { name: "Pacific/Honolulu", std_abbr: "HST", dst_abbr: "HST", std_offset_secs: -10 * 3600, dst_offset_secs: -10 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "America/Sao_Paulo", std_abbr: "BRT", dst_abbr: "BRT", std_offset_secs: -3 * 3600, dst_offset_secs: -3 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "America/Argentina/Buenos_Aires", std_abbr: "ART", dst_abbr: "ART", std_offset_secs: -3 * 3600, dst_offset_secs: -3 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Europe/London", std_abbr: "GMT", dst_abbr: "BST", std_offset_secs: 0, dst_offset_secs: 3600, dst_rule: DstRule::EuropeUtc },
    TimezoneDef { name: "Europe/Dublin", std_abbr: "GMT", dst_abbr: "IST", std_offset_secs: 0, dst_offset_secs: 3600, dst_rule: DstRule::EuropeUtc },
    TimezoneDef { name: "Europe/Lisbon", std_abbr: "WET", dst_abbr: "WEST", std_offset_secs: 0, dst_offset_secs: 3600, dst_rule: DstRule::EuropeUtc },
    TimezoneDef { name: "Europe/Paris", std_abbr: "CET", dst_abbr: "CEST", std_offset_secs: 3600, dst_offset_secs: 2 * 3600, dst_rule: DstRule::EuropeUtc },
    TimezoneDef { name: "Europe/Berlin", std_abbr: "CET", dst_abbr: "CEST", std_offset_secs: 3600, dst_offset_secs: 2 * 3600, dst_rule: DstRule::EuropeUtc },
    TimezoneDef { name: "Europe/Madrid", std_abbr: "CET", dst_abbr: "CEST", std_offset_secs: 3600, dst_offset_secs: 2 * 3600, dst_rule: DstRule::EuropeUtc },
    TimezoneDef { name: "Europe/Rome", std_abbr: "CET", dst_abbr: "CEST", std_offset_secs: 3600, dst_offset_secs: 2 * 3600, dst_rule: DstRule::EuropeUtc },
    TimezoneDef { name: "Europe/Amsterdam", std_abbr: "CET", dst_abbr: "CEST", std_offset_secs: 3600, dst_offset_secs: 2 * 3600, dst_rule: DstRule::EuropeUtc },
    TimezoneDef { name: "Europe/Zurich", std_abbr: "CET", dst_abbr: "CEST", std_offset_secs: 3600, dst_offset_secs: 2 * 3600, dst_rule: DstRule::EuropeUtc },
    TimezoneDef { name: "Europe/Stockholm", std_abbr: "CET", dst_abbr: "CEST", std_offset_secs: 3600, dst_offset_secs: 2 * 3600, dst_rule: DstRule::EuropeUtc },
    TimezoneDef { name: "Europe/Warsaw", std_abbr: "CET", dst_abbr: "CEST", std_offset_secs: 3600, dst_offset_secs: 2 * 3600, dst_rule: DstRule::EuropeUtc },
    TimezoneDef { name: "Europe/Athens", std_abbr: "EET", dst_abbr: "EEST", std_offset_secs: 2 * 3600, dst_offset_secs: 3 * 3600, dst_rule: DstRule::EuropeUtc },
    TimezoneDef { name: "Europe/Kyiv", std_abbr: "EET", dst_abbr: "EEST", std_offset_secs: 2 * 3600, dst_offset_secs: 3 * 3600, dst_rule: DstRule::EuropeUtc },
    TimezoneDef { name: "Europe/Helsinki", std_abbr: "EET", dst_abbr: "EEST", std_offset_secs: 2 * 3600, dst_offset_secs: 3 * 3600, dst_rule: DstRule::EuropeUtc },
    TimezoneDef { name: "Europe/Istanbul", std_abbr: "TRT", dst_abbr: "TRT", std_offset_secs: 3 * 3600, dst_offset_secs: 3 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Europe/Moscow", std_abbr: "MSK", dst_abbr: "MSK", std_offset_secs: 3 * 3600, dst_offset_secs: 3 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Africa/Cairo", std_abbr: "EET", dst_abbr: "EET", std_offset_secs: 2 * 3600, dst_offset_secs: 2 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Africa/Johannesburg", std_abbr: "SAST", dst_abbr: "SAST", std_offset_secs: 2 * 3600, dst_offset_secs: 2 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Asia/Dubai", std_abbr: "GST", dst_abbr: "GST", std_offset_secs: 4 * 3600, dst_offset_secs: 4 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Asia/Kolkata", std_abbr: "IST", dst_abbr: "IST", std_offset_secs: 5 * 3600 + 1800, dst_offset_secs: 5 * 3600 + 1800, dst_rule: DstRule::None },
    TimezoneDef { name: "Asia/Bangkok", std_abbr: "ICT", dst_abbr: "ICT", std_offset_secs: 7 * 3600, dst_offset_secs: 7 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Asia/Singapore", std_abbr: "SGT", dst_abbr: "SGT", std_offset_secs: 8 * 3600, dst_offset_secs: 8 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Asia/Shanghai", std_abbr: "CST", dst_abbr: "CST", std_offset_secs: 8 * 3600, dst_offset_secs: 8 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Asia/Hong_Kong", std_abbr: "HKT", dst_abbr: "HKT", std_offset_secs: 8 * 3600, dst_offset_secs: 8 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Asia/Taipei", std_abbr: "CST", dst_abbr: "CST", std_offset_secs: 8 * 3600, dst_offset_secs: 8 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Asia/Seoul", std_abbr: "KST", dst_abbr: "KST", std_offset_secs: 9 * 3600, dst_offset_secs: 9 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Asia/Tokyo", std_abbr: "JST", dst_abbr: "JST", std_offset_secs: 9 * 3600, dst_offset_secs: 9 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Australia/Perth", std_abbr: "AWST", dst_abbr: "AWST", std_offset_secs: 8 * 3600, dst_offset_secs: 8 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Australia/Brisbane", std_abbr: "AEST", dst_abbr: "AEST", std_offset_secs: 10 * 3600, dst_offset_secs: 10 * 3600, dst_rule: DstRule::None },
    TimezoneDef { name: "Australia/Sydney", std_abbr: "AEST", dst_abbr: "AEDT", std_offset_secs: 10 * 3600, dst_offset_secs: 11 * 3600, dst_rule: DstRule::AustraliaSe },
    TimezoneDef { name: "Australia/Melbourne", std_abbr: "AEST", dst_abbr: "AEDT", std_offset_secs: 10 * 3600, dst_offset_secs: 11 * 3600, dst_rule: DstRule::AustraliaSe },
    TimezoneDef { name: "Pacific/Auckland", std_abbr: "NZST", dst_abbr: "NZDT", std_offset_secs: 12 * 3600, dst_offset_secs: 13 * 3600, dst_rule: DstRule::NewZealand },
];

/// Day-of-week for `(year, month, day)`: `0 = Sunday ..= 6 = Saturday`.
fn weekday_ymd(year: i32, month: u8, day: u8) -> u8 {
    let ts = civil_to_unix_secs(year, month, day, 0, 0, 0).unwrap_or(0);
    CivilTime::from_unix(ts, 0).weekday()
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

/// Day-of-month of the `nth` (1-indexed) Sunday of `(year, month)`.
fn nth_sunday(year: i32, month: u8, nth: u8) -> u8 {
    let wd1 = weekday_ymd(year, month, 1);
    let first_sun = 1 + ((7 - wd1) % 7);
    first_sun + 7 * (nth.saturating_sub(1))
}

/// Day-of-month of the last Sunday of `(year, month)`.
fn last_sunday(year: i32, month: u8) -> u8 {
    let last_day = days_in_month(year, month);
    let wd = weekday_ymd(year, month, last_day);
    last_day - wd
}

fn is_dst_active(rule: DstRule, unix_sec: i64, std_off: i32, dst_off: i32) -> bool {
    let utc = CivilTime::from_unix(unix_sec, 0);
    let y = utc.year;
    match rule {
        DstRule::None => false,
        DstRule::UsCanada => {
            let start = civil_to_unix_secs(y, 3, nth_sunday(y, 3, 2), 2, 0, 0).unwrap_or(0) - std_off as i64;
            let end = civil_to_unix_secs(y, 11, nth_sunday(y, 11, 1), 2, 0, 0).unwrap_or(0) - dst_off as i64;
            unix_sec >= start && unix_sec < end
        }
        DstRule::EuropeUtc => {
            let start = civil_to_unix_secs(y, 3, last_sunday(y, 3), 1, 0, 0).unwrap_or(0);
            let end = civil_to_unix_secs(y, 10, last_sunday(y, 10), 1, 0, 0).unwrap_or(0);
            unix_sec >= start && unix_sec < end
        }
        DstRule::AustraliaSe => {
            // Southern hemisphere: DST spans Oct..Apr across year boundary.
            let end = civil_to_unix_secs(y, 4, nth_sunday(y, 4, 1), 3, 0, 0).unwrap_or(0) - dst_off as i64;
            let start = civil_to_unix_secs(y, 10, nth_sunday(y, 10, 1), 2, 0, 0).unwrap_or(0) - std_off as i64;
            unix_sec < end || unix_sec >= start
        }
        DstRule::NewZealand => {
            let end = civil_to_unix_secs(y, 4, nth_sunday(y, 4, 1), 3, 0, 0).unwrap_or(0) - dst_off as i64;
            let start = civil_to_unix_secs(y, 9, last_sunday(y, 9), 2, 0, 0).unwrap_or(0) - std_off as i64;
            unix_sec < end || unix_sec >= start
        }
    }
}

/// Find a built-in IANA timezone by case-insensitive name (e.g. `America/Los_Angeles`).
pub fn lookup_timezone(name: &str) -> Option<&'static TimezoneDef> {
    let trimmed = name.trim();
    TIMEZONES
        .iter()
        .find(|tz| tz.name.eq_ignore_ascii_case(trimmed))
}

/// Parse an explicit fixed offset spec like `UTC+2`, `UTC-08:00`, `UTC+05:30`, or `Etc/GMT+8`
/// (note POSIX `Etc/GMT+8` is UTC-8).
pub fn parse_fixed_offset(spec: &str) -> Option<i32> {
    let s = spec.trim();
    if let Some(rest) = s.strip_prefix("Etc/GMT") {
        if rest.is_empty() {
            return Some(0);
        }
        let (sign, digits) = match rest.as_bytes()[0] {
            b'+' => (-1i32, &rest[1..]), // POSIX Etc/GMT+N has inverted sign
            b'-' => (1i32, &rest[1..]),
            _ => return None,
        };
        let hrs: i32 = digits.parse().ok()?;
        if (0..=14).contains(&hrs) {
            return Some(sign * hrs * 3600);
        }
        return None;
    }
    let rest = s
        .strip_prefix("UTC")
        .or_else(|| s.strip_prefix("GMT"))?;
    if rest.is_empty() {
        return Some(0);
    }
    let (sign, body) = match rest.as_bytes()[0] {
        b'+' => (1i32, &rest[1..]),
        b'-' => (-1i32, &rest[1..]),
        _ => return None,
    };
    let (h, m) = if let Some((hs, ms)) = body.split_once(':') {
        (hs.parse::<i32>().ok()?, ms.parse::<i32>().ok()?)
    } else {
        (body.parse::<i32>().ok()?, 0)
    };
    if !(0..=14).contains(&h) || !(0..=59).contains(&m) {
        return None;
    }
    Some(sign * (h * 3600 + m * 60))
}

/// Validate whether `spec` names a known IANA timezone or valid fixed UTC offset.
pub fn validate_timezone_name(spec: &str) -> bool {
    let t = spec.trim();
    if t.is_empty() || t.len() > 64 {
        return false;
    }
    lookup_timezone(t).is_some() || parse_fixed_offset(t).is_some()
}

/// Resolve a timezone name (IANA or fixed offset) at `unix_sec` into `(offset_secs, is_dst, abbr)`.
pub fn resolve_timezone(spec: &str, unix_sec: i64) -> Option<TzResolution> {
    if let Some(def) = lookup_timezone(spec) {
        let dst = is_dst_active(def.dst_rule, unix_sec, def.std_offset_secs, def.dst_offset_secs);
        return Some(TzResolution {
            offset_secs: if dst { def.dst_offset_secs } else { def.std_offset_secs },
            is_dst: dst,
            abbr: if dst { def.dst_abbr } else { def.std_abbr },
        });
    }
    if let Some(off) = parse_fixed_offset(spec) {
        return Some(TzResolution {
            offset_secs: off,
            is_dst: false,
            abbr: if off == 0 { "UTC" } else { "LOC" },
        });
    }
    None
}

/// Parse an RFC 8536 TZif v1/v2/v3 binary file and resolve `(utc_offset_secs, is_dst)` at `unix_sec`.
pub fn parse_tzif_offset(data: &[u8], unix_sec: i64) -> Option<(i32, bool)> {
    if data.len() < 44 || &data[0..4] != b"TZif" {
        return None;
    }
    let version = data[4];
    let r_u32 = |off: usize| -> Option<usize> {
        Some(u32::from_be_bytes(data.get(off..off + 4)?.try_into().ok()?) as usize)
    };
    let isutcnt = r_u32(20)?;
    let isstdcnt = r_u32(24)?;
    let leapcnt = r_u32(28)?;
    let timecnt = r_u32(32)?;
    let typecnt = r_u32(36)?;
    let charcnt = r_u32(40)?;
    if typecnt == 0 || typecnt > 256 || timecnt > 4096 {
        return None;
    }

    // For TZif v2/v3, jump past the 32-bit v1 block to the 64-bit v2 header.
    let (hdr_off, is_64) = if version == b'2' || version == b'3' {
        let v1_body = timecnt * 5 + typecnt * 6 + charcnt + leapcnt * 8 + isstdcnt + isutcnt;
        let off2 = 44usize.checked_add(v1_body)?;
        if data.get(off2..off2 + 4) == Some(b"TZif") && off2 + 44 <= data.len() {
            (off2, true)
        } else {
            (0, false)
        }
    } else {
        (0, false)
    };

    let t_cnt = r_u32(hdr_off + 32)?;
    let ty_cnt = r_u32(hdr_off + 36)?;
    if ty_cnt == 0 || ty_cnt > 256 || t_cnt > 4096 {
        return None;
    }
    let time_sz = if is_64 { 8 } else { 4 };
    let times_off = hdr_off + 44;
    let idx_off = times_off.checked_add(t_cnt.checked_mul(time_sz)?)?;
    let types_off = idx_off.checked_add(t_cnt)?;
    if types_off.checked_add(ty_cnt.checked_mul(6)?)? > data.len() {
        return None;
    }

    let mut chosen_type = 0usize;
    for i in 0..t_cnt {
        let pos = times_off + i * time_sz;
        let trans = if is_64 {
            i64::from_be_bytes(data[pos..pos + 8].try_into().ok()?)
        } else {
            i32::from_be_bytes(data[pos..pos + 4].try_into().ok()?) as i64
        };
        if unix_sec >= trans {
            chosen_type = data[idx_off + i] as usize;
        } else {
            break;
        }
    }
    if chosen_type >= ty_cnt {
        return None;
    }
    let tp = types_off + chosen_type * 6;
    let utoff = i32::from_be_bytes(data[tp..tp + 4].try_into().ok()?);
    let is_dst = data[tp + 4] != 0;
    Some((utoff, is_dst))
}

/// Convert `unix_sec` + `offset_secs` into local [`CivilTime`].
pub fn local_civil_time(unix_sec: i64, unix_nsec: u32, offset_secs: i32) -> CivilTime {
    CivilTime::from_unix(unix_sec.saturating_add(offset_secs as i64), unix_nsec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn us_and_eu_dst_transitions() {
        // 2026-12-25 18:00 UTC -> America/Los_Angeles is PST (-8h)
        let winter = civil_to_unix_secs(2026, 12, 25, 18, 0, 0).unwrap();
        let la_w = resolve_timezone("America/Los_Angeles", winter).unwrap();
        assert_eq!(la_w.offset_secs, -8 * 3600);
        assert_eq!(la_w.abbr, "PST");
        assert!(!la_w.is_dst);

        // 2026-07-04 18:00 UTC -> America/Los_Angeles is PDT (-7h), Europe/Berlin is CEST (+2h)
        let summer = civil_to_unix_secs(2026, 7, 4, 18, 0, 0).unwrap();
        let la_s = resolve_timezone("America/Los_Angeles", summer).unwrap();
        assert_eq!(la_s.offset_secs, -7 * 3600);
        assert_eq!(la_s.abbr, "PDT");
        assert!(la_s.is_dst);

        let ber_s = resolve_timezone("Europe/Berlin", summer).unwrap();
        assert_eq!(ber_s.offset_secs, 2 * 3600);
        assert_eq!(ber_s.abbr, "CEST");

        // Fixed offsets and Etc/GMT inversion
        assert_eq!(parse_fixed_offset("UTC+05:30"), Some(5 * 3600 + 1800));
        assert_eq!(parse_fixed_offset("UTC-08:00"), Some(-8 * 3600));
        assert_eq!(parse_fixed_offset("Etc/GMT+8"), Some(-8 * 3600));
        assert!(validate_timezone_name("Asia/Tokyo"));
        assert!(!validate_timezone_name("Mars/Olympus"));
    }

    #[test]
    fn tzif_v2_parser() {
        // Minimal valid TZif v1 + v2 blob with 1 transition @ 1_000_000 -> +7200 DST.
        let mut buf = [0u8; 44 + 6 + 44 + 8 + 1 + 12];
        // v1 header (0 transitions, 1 type)
        buf[0..5].copy_from_slice(b"TZif2");
        buf[36..40].copy_from_slice(&1u32.to_be_bytes());
        // v2 header at offset 50
        let h2 = 50;
        buf[h2..h2 + 5].copy_from_slice(b"TZif2");
        buf[h2 + 32..h2 + 36].copy_from_slice(&1u32.to_be_bytes()); // timecnt=1
        buf[h2 + 36..h2 + 40].copy_from_slice(&2u32.to_be_bytes()); // typecnt=2
        buf[h2 + 44..h2 + 52].copy_from_slice(&1_000_000i64.to_be_bytes());
        buf[h2 + 52] = 1; // transition selects type 1
        // type 0: +3600 std
        buf[h2 + 53..h2 + 57].copy_from_slice(&3600i32.to_be_bytes());
        buf[h2 + 57] = 0;
        // type 1: +7200 dst
        buf[h2 + 59..h2 + 63].copy_from_slice(&7200i32.to_be_bytes());
        buf[h2 + 63] = 1;
        assert_eq!(parse_tzif_offset(&buf, 500_000), Some((3600, false)));
        assert_eq!(parse_tzif_offset(&buf, 2_000_000), Some((7200, true)));
    }
}
