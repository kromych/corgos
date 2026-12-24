//! CPU and block device I/O statistics utility (`/bin/iostat`).
//!
//! Reads per-CPU busy/idle nanoseconds from `SYS_PERF_READ` and cumulative block
//! device read/write counters from `/proc/iostat` (populated by `blkdevd`,
//! `ahcid`, and USB mass storage drivers).
//!
//! Limitations: reports cumulative statistics since boot rather than rolling
//! interval deltas.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use corgos_abi::cap::CAP_PERF_READER;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_arg0: u64) -> ! {
    if let Ok(info) = sys::sysinfo() {
        let mut total_busy = 0u64;
        let mut total_idle = 0u64;
        for cpu in 0..info.cpu_count {
            if let Ok(ro) = sys::perf_read(CAP_PERF_READER, cpu) {
                total_busy += ro.latest.busy_ns;
                total_idle += ro.latest.idle_ns;
            }
        }
        let sum = (total_busy + total_idle).max(1);
        let busy_pct = (total_busy * 1000) / sum;
        let idle_pct = (total_idle * 1000) / sum;
        pprintln!(
            "avg-cpu:  %busy={}.{}  %idle={}.{}  (cpus={})",
            busy_pct / 10,
            busy_pct % 10,
            idle_pct / 10,
            idle_pct % 10,
            info.online_cpus
        );
    }

    let uptime_sec = (sys::clock_ns() / 1_000_000_000).max(1);
    pprintln!(
        "\n{:<8} {:<12} {:>10} {:>10} {:>12} {:>12} {:>10}",
        "Device",
        "Driver",
        "r/ops",
        "w/ops",
        "KiB_read",
        "KiB_wrtn",
        "KiB/s"
    );
    match posix::read_file_to_string("/proc/iostat") {
        Ok(raw) => {
            for line in raw.lines() {
                let p: Vec<&str> = line.split_whitespace().collect();
                if p.len() >= 8 {
                    let sec_sz = p[3].parse::<u64>().unwrap_or(512);
                    let r_ops = p[4].parse::<u64>().unwrap_or(0);
                    let w_ops = p[5].parse::<u64>().unwrap_or(0);
                    let r_kib = p[6].parse::<u64>().unwrap_or(0).saturating_mul(sec_sz) / 1024;
                    let w_kib = p[7].parse::<u64>().unwrap_or(0).saturating_mul(sec_sz) / 1024;
                    let kbps = (r_kib + w_kib) / uptime_sec;
                    pprintln!(
                        "{:<8} {:<12} {:>10} {:>10} {:>12} {:>12} {:>10}",
                        p[0],
                        p[1],
                        r_ops,
                        w_ops,
                        r_kib,
                        w_kib,
                        kbps
                    );
                }
            }
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("iostat: cannot read /proc/iostat (err={e})");
            posix::exit(1);
        }
    }
}
