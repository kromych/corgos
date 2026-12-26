//! `/bin/sysctl` — inspect and configure non-security runtime system policies.
//!
//! Usage:
//!   `sysctl -a`                 list all runtime parameters
//!   `sysctl [-n] <key>`         read one key or subtree prefix (`-n` omits key name)
//!   `sysctl [-w] <key>=<value>` set a non-security tunable policy (immutable security keys reject)

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use corgos_abi::posix::{EINVAL, ENOENT, EPERM};
use libposix::{self as posix, pprint, pprintln};

fn err_str(code: i32) -> &'static str {
    match -code {
        EPERM => "permission denied (immutable or privileged)",
        ENOENT => "unknown key",
        EINVAL => "invalid value",
        _ => "I/O error",
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);

    let mut list_all = false;
    let mut values_only = false;
    let mut write_mode = false;
    let mut targets: Vec<&str> = Vec::new();

    for a in args.iter().skip(1) {
        match a.as_str() {
            "-a" | "--all" => list_all = true,
            "-n" | "--values" => values_only = true,
            "-w" | "--write" => write_mode = true,
            "-h" | "--help" => {
                pprintln!("usage: sysctl [-a] [-n] [-w] [key | key=value ...]");
                posix::exit(0);
            }
            other => targets.push(other),
        }
    }

    if list_all || (targets.is_empty() && !write_mode) {
        match posix::sysctl_list() {
            Ok(out) => {
                if values_only {
                    for line in out.lines() {
                        if let Some((_, v)) = line.split_once(" = ") {
                            pprintln!("{v}");
                        }
                    }
                } else {
                    pprint!("{out}");
                }
                posix::exit(0);
            }
            Err(e) => {
                pprintln!("sysctl: {}", err_str(e));
                posix::exit(1);
            }
        }
    }

    let mut status = 0i32;
    for t in targets {
        if let Some((k, v)) = t.split_once('=') {
            match posix::sysctl_set(k.trim(), v.trim()) {
                Ok(out) => {
                    if values_only {
                        if let Some((_, val)) = out.trim_end().split_once(" = ") {
                            pprintln!("{val}");
                        }
                    } else {
                        pprint!("{out}");
                    }
                }
                Err(e) => {
                    pprintln!("sysctl: setting '{}': {}", k.trim(), err_str(e));
                    status = 1;
                }
            }
        } else if write_mode {
            pprintln!("sysctl: -w requires key=value");
            status = 1;
        } else {
            match posix::sysctl_get(t) {
                Ok(out) => {
                    if values_only {
                        for line in out.lines() {
                            if let Some((_, v)) = line.split_once(" = ") {
                                pprintln!("{v}");
                            }
                        }
                    } else {
                        pprint!("{out}");
                    }
                }
                Err(e) => {
                    pprintln!("sysctl: {t}: {}", err_str(e));
                    status = 1;
                }
            }
        }
    }
    posix::exit(status);
}
