//! ICMPv4 echo utility (`/bin/ping`).
//!
//! Resolves the target hostname or IPv4 literal via `netd`, sends `count`
//! ICMP echo requests (default 4) spaced by `interval_ms` (default 500 ms),
//! and prints per-packet round-trip times and summary statistics.
//!
//! Limitations: IPv4 only; uses `netd` ICMP echo RPC with fixed 56-byte payload.

#![no_std]
#![no_main]

extern crate alloc;

use libcorgo::sys;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut count: u16 = 4;
    let mut interval_ms: u64 = 500;
    let mut target: Option<&str> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-c" if i + 1 < args.len() => {
                count = args[i + 1].parse::<u16>().unwrap_or(4).clamp(1, 1000);
                i += 2;
            }
            "-i" if i + 1 < args.len() => {
                interval_ms = args[i + 1].parse::<u64>().unwrap_or(500).clamp(10, 60_000);
                i += 2;
            }
            "-h" | "--help" => {
                pprintln!("Usage: ping [-c count] [-i interval_ms] <host>");
                posix::exit(0);
            }
            s if !s.starts_with('-') => {
                target = Some(s);
                i += 1;
            }
            _ => i += 1,
        }
    }

    let Some(host) = target else {
        pprintln!("Usage: ping [-c count] [-i interval_ms] <host>");
        posix::exit(1);
    };

    let ip_be = match posix::dns_resolve(host) {
        Ok(ip) => ip,
        Err(e) => {
            pprintln!("ping: cannot resolve '{host}' (err={e})");
            posix::exit(1);
        }
    };
    let oct = ip_be.to_be_bytes();
    pprintln!("PING {} ({}.{}.{}.{}) 56 bytes of data.", host, oct[0], oct[1], oct[2], oct[3]);

    let mut received: u16 = 0;
    let mut min_us = u64::MAX;
    let mut max_us = 0u64;
    let mut sum_us = 0u64;

    for seq in 1..=count {
        let t0 = sys::clock_ns();
        let ok = posix::net_ping(ip_be, seq);
        let dt_us = sys::clock_ns().saturating_sub(t0) / 1000;
        if ok {
            received += 1;
            min_us = min_us.min(dt_us);
            max_us = max_us.max(dt_us);
            sum_us += dt_us;
            pprintln!(
                "64 bytes from {}.{}.{}.{}: icmp_seq={} time={}.{:03} ms",
                oct[0],
                oct[1],
                oct[2],
                oct[3],
                seq,
                dt_us / 1000,
                dt_us % 1000
            );
        } else {
            pprintln!("Request timeout for icmp_seq={seq}");
        }
        if seq < count {
            posix::nanosleep(interval_ms * 1_000_000);
        }
    }

    let loss = ((count - received) as u32 * 100) / (count as u32);
    pprintln!("--- {host} ping statistics ---");
    pprintln!("{count} packets transmitted, {received} received, {loss}% packet loss");
    if received > 0 {
        let avg = sum_us / received as u64;
        pprintln!(
            "rtt min/avg/max = {}.{:03}/{}.{:03}/{}.{:03} ms",
            min_us / 1000,
            min_us % 1000,
            avg / 1000,
            avg % 1000,
            max_us / 1000,
            max_us % 1000
        );
        posix::exit(0);
    }
    posix::exit(1);
}
