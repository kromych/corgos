//! System reboot utility (`/bin/reboot`).
//!
//! Flushes all dirty ext2/3/4 blocks via `posix::sync()` and invokes
//! `SYS_SHUTDOWN(2)` to reset the platform.

#![no_std]
#![no_main]

extern crate alloc;

use libcorgo::sys;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let save_log = args.iter().any(|a| a == "--save-log");
    let mut delay_sec = 0u64;
    for i in 0..args.len() {
        if args[i] == "--delay" {
            if let Some(val) = args.get(i + 1) {
                delay_sec = val.parse::<u64>().unwrap_or(0).min(30);
            }
        }
    }
    pprintln!("Syncing filesystems and rebooting...");
    let _ = posix::sync();
    if delay_sec > 0 {
        sys::thread_sleep_ns(delay_sec.saturating_mul(1_000_000_000));
    }
    sys::shutdown(if save_log { 3 } else { 2 });
}
