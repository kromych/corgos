//! Delay execution for a specified number of seconds (`/bin/sleep`).
//!
//! Accepts integer or fractional decimal seconds (e.g. `sleep 5`, `sleep 0.5`).

#![no_std]
#![no_main]

extern crate alloc;

use libposix::{self as posix, pprintln};

fn parse_duration_ns(spec: &str) -> Option<u64> {
    let trimmed = spec.trim().trim_end_matches('s');
    if trimmed.is_empty() {
        return None;
    }
    if let Some((whole, frac)) = trimmed.split_once('.') {
        let secs = if whole.is_empty() {
            0u64
        } else {
            whole.parse::<u64>().ok()?
        };
        let mut frac_ns = 0u64;
        let mut scale = 100_000_000u64;
        for b in frac.bytes().take(9) {
            if !b.is_ascii_digit() {
                return None;
            }
            frac_ns += ((b - b'0') as u64) * scale;
            scale /= 10;
        }
        Some(secs.saturating_mul(1_000_000_000).saturating_add(frac_ns))
    } else {
        let secs = trimmed.parse::<u64>().ok()?;
        Some(secs.saturating_mul(1_000_000_000))
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    if args.len() < 2 {
        pprintln!("usage: sleep <seconds>");
        posix::exit(1);
    }
    let Some(ns) = parse_duration_ns(&args[1]) else {
        pprintln!("sleep: invalid duration '{}'", args[1]);
        posix::exit(1);
    };
    if ns > 0 {
        posix::nanosleep(ns);
    }
    posix::exit(0);
}
