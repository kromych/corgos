//! Memory usage reporting utility (`/bin/free`).
//!
//! Reads physical RAM totals from `SYS_SYSINFO` and reports total, used, and
//! free memory in KiB (default), MiB (`-m`), bytes (`-b`), or human-readable
//! units (`-h`).
//!
//! Limitations: swap is not supported and is always reported as zero.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn fmt_human(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{}.{} GiB", bytes >> 30, ((bytes >> 20) & 1023) * 10 / 1024)
    } else if bytes >= 1024 * 1024 {
        format!("{}.{} MiB", bytes >> 20, ((bytes >> 10) & 1023) * 10 / 1024)
    } else if bytes >= 1024 {
        format!("{} KiB", bytes >> 10)
    } else {
        format!("{bytes} B")
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mode = args.get(1).map_or("-k", |s| s.as_str());
    let info = match sys::sysinfo() {
        Ok(i) => i,
        Err(_) => {
            pprintln!("free: SYS_SYSINFO failed");
            posix::exit(1);
        }
    };
    let total = info.total_ram_bytes;
    let free = info.free_ram_bytes;
    let used = total.saturating_sub(free);

    match mode {
        "-h" => {
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "", "total", "used", "free");
            pprintln!(
                "{:<8} {:>12} {:>12} {:>12}",
                "Mem:",
                fmt_human(total),
                fmt_human(used),
                fmt_human(free)
            );
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "Swap:", "0 B", "0 B", "0 B");
        }
        "-m" => {
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "", "total(MiB)", "used(MiB)", "free(MiB)");
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "Mem:", total >> 20, used >> 20, free >> 20);
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "Swap:", 0, 0, 0);
        }
        "-b" => {
            pprintln!("{:<8} {:>14} {:>14} {:>14}", "", "total(B)", "used(B)", "free(B)");
            pprintln!("{:<8} {:>14} {:>14} {:>14}", "Mem:", total, used, free);
            pprintln!("{:<8} {:>14} {:>14} {:>14}", "Swap:", 0, 0, 0);
        }
        _ => {
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "", "total(KiB)", "used(KiB)", "free(KiB)");
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "Mem:", total >> 10, used >> 10, free >> 10);
            pprintln!("{:<8} {:>12} {:>12} {:>12}", "Swap:", 0, 0, 0);
        }
    }
    posix::exit(0);
}
