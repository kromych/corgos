//! Display one local calendar month or the full year.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use core::fmt::Write;
use corgos_abi::calendar::{month_grid, MONTH_NAMES};
use corgos_abi::time::CivilTime;
use corgos_abi::tz::{local_civil_time, parse_tzif_offset, resolve_timezone};
use libposix::{self as posix, pprintln};

fn today() -> CivilTime {
    let now = posix::clock_snapshot().unix_sec;
    let offset = posix::read_file_to_string("/etc/timezone")
        .ok()
        .and_then(|name| resolve_timezone(name.trim(), now).map(|tz| tz.offset_secs))
        .or_else(|| {
            let bytes = posix::read_file_bytes("/etc/localtime").ok()?;
            parse_tzif_offset(&bytes, now).map(|(offset, _)| offset)
        })
        .unwrap_or(0);
    local_civil_time(now, 0, offset)
}

fn display(year: i32, first: u8, columns: u8, highlight: Option<CivilTime>) {
    let mut lines: [String; 8] = core::array::from_fn(|_| String::new());
    for m in first..first + columns {
        let title = format!("{} {year}", MONTH_NAMES[m as usize - 1]);
        let _ = write!(lines[0], "{title:^20}  ");
        lines[1].push_str("Su Mo Tu We Th Fr Sa  ");
        for (line, week) in lines[2..].iter_mut().zip(month_grid(year, m).unwrap()) {
            for day in week {
                if day == 0 {
                    line.push_str("   ");
                } else if highlight.is_some_and(|d| (year, m, day) == (d.year, d.month, d.day)) {
                    let _ = write!(line, "\x1b[7m{day:2}\x1b[0m ");
                } else {
                    let _ = write!(line, "{day:2} ");
                }
            }
            line.push(' ');
        }
    }
    for line in &lines {
        if !line.trim().is_empty() {
            pprintln!("{}", line.trim_end());
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let now = today();
    let (year, month) = match args.get(1..).unwrap_or_default() {
        [] => (now.year, Some(now.month)),
        [year] => (year.parse().unwrap_or(0), None),
        [month, year] => (year.parse().unwrap_or(0), Some(month.parse().unwrap_or(0))),
        _ => (0, None),
    };
    if month_grid(year, month.unwrap_or(1)).is_none() {
        pprintln!("Usage: cal [[month] year]");
        posix::exit(
            if matches!(args.get(1).map(String::as_str), Some("-h" | "--help")) {
                0
            } else {
                1
            },
        );
    }
    let highlight = posix::isatty(1).then_some(now);
    if let Some(month) = month {
        display(year, month, 1, highlight);
    } else {
        for first in [1, 4, 7, 10] {
            if first > 1 {
                pprintln!();
            }
            display(year, first, 3, highlight);
        }
    }
    posix::exit(0)
}
