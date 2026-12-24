//! System power-off utility (`/bin/poweroff`).
//!
//! Flushes all dirty ext2/3/4 blocks via `posix::sync()` and invokes
//! `SYS_SHUTDOWN(0)` to power off the platform cleanly.

#![no_std]
#![no_main]

extern crate alloc;

use libcorgo::sys;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_arg0: u64) -> ! {
    pprintln!("Syncing filesystems and powering off...");
    let _ = posix::sync();
    sys::shutdown(0);
}
