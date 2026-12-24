//! System uptime and load summary utility (`/bin/uptime`).
//!
//! Displays the current UTC clock, monotonic uptime since kernel boot, online
//! CPU count, and live memory utilization from `SYS_SYSINFO` and `SYS_CLOCK_REALTIME`.

#![no_std]
#![no_main]

extern crate alloc;

use corgos_abi::time::CivilTime;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_arg0: u64) -> ! {
    let snap = sys::clock_realtime_snapshot();
    let civil = CivilTime::from_unix(snap.unix_sec, snap.unix_nsec);
    let secs = snap.mono_ns / 1_000_000_000;
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let mins = (secs % 3600) / 60;
    let rem = secs % 60;

    let info = sys::sysinfo().unwrap_or_default();
    let used_mib = info.total_ram_bytes.saturating_sub(info.free_ram_bytes) >> 20;
    let total_mib = info.total_ram_bytes >> 20;

    if days > 0 {
        pprintln!(
            " {civil} up {days}d {hours:02}:{mins:02}:{rem:02}, {} CPUs online, mem {used_mib}/{total_mib} MiB",
            info.online_cpus
        );
    } else {
        pprintln!(
            " {civil} up {hours:02}:{mins:02}:{rem:02}, {} CPUs online, mem {used_mib}/{total_mib} MiB",
            info.online_cpus
        );
    }
    posix::exit(0);
}
