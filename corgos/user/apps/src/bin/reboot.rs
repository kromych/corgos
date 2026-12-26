//! System reboot utility (`/bin/reboot`).
//!
//! Performs an orderly reboot by default (terminating user processes, allowing
//! active SSH sessions to close and flush TCP FINs, draining sockets, syncing
//! mounted filesystems and block-device write caches, and resetting the platform).
//! Pass `-f` (`--force`) to bypass orderly teardown and immediately reset.

#![no_std]
#![no_main]

extern crate alloc;

use corgos_abi::posix::{ENOSYS, SYS_SHUTDOWN_FORCE, SYS_SHUTDOWN_NOSYNC};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut force = false;
    let mut nosync = false;
    let mut save_log = false;
    let mut delay_sec = 0u64;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                pprintln!("Usage: reboot [-f|--force] [-n|--no-sync] [--save-log] [--delay SEC]");
                pprintln!("  Orderly reboot (closes sockets, terminates processes, syncs disks).");
                pprintln!("  -f, --force    Skip orderly process/network teardown and reset immediately.");
                pprintln!("  -n, --no-sync  Skip filesystem sync (only effective with -f).");
                posix::exit(0);
            }
            "-f" | "--force" => {
                force = true;
                i += 1;
            }
            "-n" | "--no-sync" => {
                nosync = true;
                i += 1;
            }
            "-fn" | "-nf" => {
                force = true;
                nosync = true;
                i += 1;
            }
            "--save-log" => {
                save_log = true;
                i += 1;
            }
            "--delay" => {
                if let Some(val) = args.get(i + 1) {
                    delay_sec = val.parse::<u64>().unwrap_or(0).min(600);
                }
                i += 2;
            }
            other => {
                pprintln!("reboot: unknown option '{other}'");
                posix::exit(2);
            }
        }
    }

    if posix::geteuid() != 0 {
        pprintln!("reboot: operation not permitted (root required)");
        posix::exit(1);
    }

    let mut flags = 0u64;
    if force {
        flags |= SYS_SHUTDOWN_FORCE;
        if nosync {
            flags |= SYS_SHUTDOWN_NOSYNC;
        }
        pprintln!("Forcing immediate reboot...");
    } else {
        pprintln!("System is going down for reboot...");
    }
    let mode = if save_log { 3 } else { 2 };
    let rc = posix::system_shutdown(mode, flags, delay_sec.saturating_mul(1000));
    if rc == -ENOSYS {
        if !nosync {
            let _ = posix::sync();
        }
        if delay_sec > 0 {
            posix::nanosleep(delay_sec.saturating_mul(1_000_000_000));
        }
        sys::shutdown(mode);
    }
    if rc < 0 {
        pprintln!("reboot: shutdown request failed (err={rc})");
        posix::exit(1);
    }
    // Wait for `posixd` Phase 1 `SIGTERM` so the parent shell does not emit a new prompt.
    loop {
        posix::nanosleep(50_000_000);
    }
}
