//! System reboot utility (`/bin/reboot`).
//!
//! Flushes all dirty ext2/3/4 blocks via `posix::sync()` and invokes
//! `SYS_SHUTDOWN(2)` to reset the platform cleanly.

#![no_std]
#![no_main]

extern crate alloc;

use libcorgo::sys;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_arg0: u64) -> ! {
    pprintln!("Syncing filesystems and rebooting...");
    let _ = posix::sync();
    sys::shutdown(2);
}
