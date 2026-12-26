//! Wall-clock display and timezone configuration utility (`/bin/date`) backed by `CLOCK_REALTIME`.
//!
//! Usage:
//! - `date`                  : local time using `/etc/timezone` (or `/etc/localtime` TZif, default UTC)
//! - `date -u | --utc`       : UTC time
//! - `date -I | --iso`       : RFC 3339 timestamp with local UTC offset (or `Z`)
//! - `date +%s`              : Unix epoch seconds
//! - `date -v | --verbose`   : local + UTC time with clock source, stratum, offset, RTT, and slew
//! - `date --tz <IANA>`      : display time in specified IANA timezone or `UTC±HH[:MM]`
//! - `date --set-tz <IANA>`  : persist system timezone to `/etc/timezone` (root only)
//! - `date --list-tz`        : list built-in IANA timezones

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use corgos_abi::posix::{O_CREAT, O_TRUNC, O_WRONLY};
use corgos_abi::time::{CivilTime, ClockSource};
use corgos_abi::tz::{
    local_civil_time, parse_tzif_offset, resolve_timezone, validate_timezone_name, TIMEZONES,
};
use libposix::{self as posix, pprintln};

fn format_offset_rfc3339(off_secs: i32) -> String {
    if off_secs == 0 {
        return String::from("Z");
    }
    let sign = if off_secs < 0 { '-' } else { '+' };
    let abs = off_secs.unsigned_abs();
    let h = abs / 3600;
    let m = (abs % 3600) / 60;
    format!("{sign}{h:02}:{m:02}")
}

fn load_active_tz(unix_sec: i64, tz_override: Option<&str>, force_utc: bool) -> (String, i32, &'static str) {
    if force_utc {
        return (String::from("UTC"), 0, "UTC");
    }
    if let Some(ov) = tz_override {
        if let Some(res) = resolve_timezone(ov, unix_sec) {
            return (String::from(ov), res.offset_secs, res.abbr);
        }
    }
    if let Ok(text) = posix::read_file_to_string("/etc/timezone") {
        let name = text.trim();
        if !name.is_empty() {
            if let Some(res) = resolve_timezone(name, unix_sec) {
                return (String::from(name), res.offset_secs, res.abbr);
            }
        }
    }
    if let Ok(bytes) = posix::read_file_bytes("/etc/localtime") {
        if let Some((off, is_dst)) = parse_tzif_offset(&bytes, unix_sec) {
            return (
                String::from("/etc/localtime"),
                off,
                if is_dst { "DST" } else { "STD" },
            );
        }
    }
    (String::from("UTC"), 0, "UTC")
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut force_utc = false;
    let mut iso_mode = false;
    let mut epoch_mode = false;
    let mut verbose = false;
    let mut list_tz = false;
    let mut tz_override: Option<String> = None;
    let mut set_tz: Option<String> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-u" | "--utc" => {
                force_utc = true;
                i += 1;
            }
            "-I" | "--iso" | "--iso-8601" => {
                iso_mode = true;
                i += 1;
            }
            "+%s" => {
                epoch_mode = true;
                i += 1;
            }
            "-v" | "--verbose" => {
                verbose = true;
                i += 1;
            }
            "--list-tz" => {
                list_tz = true;
                i += 1;
            }
            "--tz" if i + 1 < args.len() => {
                tz_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--set-tz" if i + 1 < args.len() => {
                set_tz = Some(args[i + 1].clone());
                i += 2;
            }
            "-h" | "--help" => {
                pprintln!("usage: date [-u] [-I] [+%s] [-v] [--tz ZONE] [--set-tz ZONE] [--list-tz]");
                posix::exit(0);
            }
            _ => i += 1,
        }
    }

    if list_tz {
        for tz in TIMEZONES {
            let off = format_offset_rfc3339(tz.std_offset_secs);
            pprintln!("{:<32} {:<5} ({})", tz.name, tz.std_abbr, off);
        }
        posix::exit(0);
    }

    if let Some(ref new_tz) = set_tz {
        if !validate_timezone_name(new_tz) {
            pprintln!("date: unknown timezone '{new_tz}' (use 'date --list-tz' or UTC+/-HH:MM)");
            posix::exit(1);
        }
        let fd = posix::open("/etc/timezone", O_WRONLY | O_CREAT | O_TRUNC, 0o644);
        if fd < 0 {
            pprintln!("date: cannot write /etc/timezone (err={fd})");
            posix::exit(1);
        }
        let line = format!("{}\n", new_tz.trim());
        let _ = posix::write(fd, line.as_bytes());
        posix::close(fd);
        let _ = posix::chmod("/etc/timezone", 0o644);
        let _ = posix::sync();
        pprintln!("timezone set to {}", new_tz.trim());
    }

    let snap = posix::clock_snapshot();
    if epoch_mode {
        pprintln!("{}", snap.unix_sec);
        posix::exit(0);
    }

    let (tz_name, off_secs, abbr) = load_active_tz(snap.unix_sec, tz_override.as_deref(), force_utc);
    let local = local_civil_time(snap.unix_sec, snap.unix_nsec, off_secs);
    let off_str = format_offset_rfc3339(off_secs);

    if iso_mode {
        pprintln!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{off_str}",
            local.year,
            local.month,
            local.day,
            local.hour,
            local.minute,
            local.second
        );
    } else if verbose {
        let utc = CivilTime::from_unix(snap.unix_sec, snap.unix_nsec);
        let src = ClockSource::from_u32(snap.source).as_str();
        pprintln!(
            "{} {} {:2} {:02}:{:02}:{:02} {abbr} {:04} ({tz_name}, UTC{off_str})",
            local.weekday_short(),
            local.month_short(),
            local.day,
            local.hour,
            local.minute,
            local.second,
            local.year
        );
        pprintln!(
            "  utc={utc}  unix={}.{:09}s  uptime={}.{:03}s  source={src}  stratum={}",
            snap.unix_sec,
            snap.unix_nsec,
            snap.mono_ns / 1_000_000_000,
            (snap.mono_ns % 1_000_000_000) / 1_000_000,
            snap.stratum
        );
        pprintln!(
            "  freq_ppb={}  last_offset={}us  last_rtt={}us  syncs={}",
            snap.freq_ppb,
            snap.last_offset_ns / 1000,
            snap.last_rtt_ns / 1000,
            snap.sync_count
        );
    } else {
        pprintln!(
            "{} {} {:2} {:02}:{:02}:{:02} {abbr} {:04}",
            local.weekday_short(),
            local.month_short(),
            local.day,
            local.hour,
            local.minute,
            local.second,
            local.year
        );
    }
    posix::exit(0);
}
