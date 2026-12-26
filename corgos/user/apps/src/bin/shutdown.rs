//! System shutdown utility (`/bin/shutdown`).
//!
//! Performs an orderly halt/poweroff (`-h`/`-P`, default) or reboot (`-r`),
//! terminating user processes, closing active SSH and TCP sockets, and syncing
//! all filesystems and block caches before resetting or powering off.
//! Pass `-f` (`--force`) to bypass orderly teardown and act immediately.

#![no_std]
#![no_main]

extern crate alloc;

use corgos_abi::posix::{ENOSYS, SYS_SHUTDOWN_FORCE, SYS_SHUTDOWN_NOSYNC};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn parse_delay_ms(spec: &str) -> Option<u64> {
    if spec == "now" {
        return Some(0);
    }
    if let Some(rest) = spec.strip_prefix('+') {
        let mins = rest.parse::<u64>().ok()?;
        return Some(mins.saturating_mul(60_000).min(600_000));
    }
    let secs = spec.parse::<u64>().ok()?;
    Some(secs.saturating_mul(1000).min(600_000))
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut reboot = false;
    let mut force = false;
    let mut nosync = false;
    let mut delay_ms = 0u64;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--help" => {
                pprintln!("Usage: shutdown [-h|-P|-r] [-f|--force] [-n|--no-sync] [now|+MIN|SEC]");
                pprintln!("  -h, -P         Power off the system (default).");
                pprintln!("  -r             Reboot the system.");
                pprintln!("  -f, --force    Skip orderly process/socket teardown and act immediately.");
                pprintln!("  -n, --no-sync  Skip filesystem sync (only effective with -f).");
                posix::exit(0);
            }
            "-h" | "-P" | "--poweroff" | "--halt" => {
                reboot = false;
                i += 1;
            }
            "-r" | "--reboot" => {
                reboot = true;
                i += 1;
            }
            "-f" | "--force" => {
                force = true;
                i += 1;
            }
            "-n" | "--no-sync" => {
                nosync = true;
                i += 1;
            }
            "-rf" | "-fr" => {
                reboot = true;
                force = true;
                i += 1;
            }
            "-hf" | "-fh" | "-Pf" | "-fP" => {
                reboot = false;
                force = true;
                i += 1;
            }
            tok => {
                if let Some(ms) = parse_delay_ms(tok) {
                    delay_ms = ms;
                    i += 1;
                } else {
                    pprintln!("shutdown: invalid argument '{tok}'");
                    posix::exit(2);
                }
            }
        }
    }

    if posix::geteuid() != 0 {
        pprintln!("shutdown: operation not permitted (root required)");
        posix::exit(1);
    }

    let mut flags = 0u64;
    if force {
        flags |= SYS_SHUTDOWN_FORCE;
        if nosync {
            flags |= SYS_SHUTDOWN_NOSYNC;
        }
    }
    let act = if reboot { "reboot" } else { "poweroff" };
    if force {
        pprintln!("Forcing immediate {act}...");
    } else if delay_ms > 0 {
        pprintln!("System is going down for {act} in {}s...", delay_ms / 1000);
    } else {
        pprintln!("System is going down for {act} now...");
    }
    let mode = if reboot { 2 } else { 0 };
    let rc = posix::system_shutdown(mode, flags, delay_ms);
    if rc == -ENOSYS {
        if !nosync {
            let _ = posix::sync();
        }
        if delay_ms > 0 {
            posix::nanosleep(delay_ms.saturating_mul(1_000_000));
        }
        sys::shutdown(mode);
    }
    if rc < 0 {
        pprintln!("shutdown: request failed (err={rc})");
        posix::exit(1);
    }
    loop {
        posix::nanosleep(50_000_000);
    }
}
