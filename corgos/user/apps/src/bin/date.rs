//! Wall-clock display utility (`/bin/date`) backed by `CLOCK_REALTIME`.
//!
//! Usage:
//! - `date`          : default UTC format (`Thu Dec 24 05:00:00 UTC 2026`)
//! - `date -I|--iso` : RFC 3339 UTC timestamp (`2026-12-24T05:00:00Z`)
//! - `date +%s`      : Unix epoch seconds
//! - `date -v`       : verbose UTC with clock source, stratum, offset, round-trip time, and frequency slew
//!
//! Known limitation: output is always UTC, arbitrary `strftime` format strings
//! are not supported, and setting the clock is not implemented.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use corgos_abi::time::{CivilTime, ClockSource};
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let snap = posix::clock_snapshot();
    let c = CivilTime::from_unix(snap.unix_sec, snap.unix_nsec);

    let flag = args.get(1).map(|s| s.as_str()).unwrap_or("");
    match flag {
        "-I" | "--iso" | "--iso-8601" => {
            pprintln!("{c}");
        }
        "+%s" => {
            pprintln!("{}", snap.unix_sec);
        }
        "-v" | "--verbose" => {
            let src = ClockSource::from_u32(snap.source).as_str();
            pprintln!(
                "{} {} {:2} {:02}:{:02}:{:02} UTC {:04} ({c})",
                c.weekday_short(),
                c.month_short(),
                c.day,
                c.hour,
                c.minute,
                c.second,
                c.year
            );
            pprintln!(
                "  unix={}.{:09}s  uptime={}.{:03}s  source={src}  stratum={}",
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
        }
        _ => {
            pprintln!(
                "{} {} {:2} {:02}:{:02}:{:02} UTC {:04}",
                c.weekday_short(),
                c.month_short(),
                c.day,
                c.hour,
                c.minute,
                c.second,
                c.year
            );
        }
    }
    posix::exit(0);
}
