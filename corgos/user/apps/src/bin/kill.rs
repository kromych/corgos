//! Send POSIX signals to individual processes or all processes confined to a jail (`/bin/kill`).
//!
//! Usage:
//!   kill -l
//!   kill [-s SIG | -SIG] <pid>...
//!   kill [-s SIG | -SIG] --jail <name|id>
//!
//! Default signal is `SIGTERM` (15). Supports numeric signals (`0..=64`) and
//! standard names (`HUP`, `INT`, `QUIT`, `ABRT`, `KILL`, `TERM`, etc., with or
//! without the `SIG` prefix).

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{
    parse_signal, signal_name, EINVAL, ENOENT, EPERM, ESRCH, NAMED_SIGNALS, SIGTERM,
};
use libposix::{self as posix, pprintln};

fn usage() {
    pprintln!("usage: kill [-s SIG | -SIG] <pid>...");
    pprintln!("       kill [-s SIG | -SIG] --jail <name|id>");
    pprintln!("       kill -l");
}

fn errno_msg(err: i32) -> &'static str {
    match -err {
        ESRCH => "No such process",
        EPERM => "Operation not permitted",
        ENOENT => "No such jail",
        EINVAL => "Invalid argument",
        _ => "Signal delivery failed",
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    if args.len() < 2 {
        usage();
        posix::exit(1);
    }

    let mut sig = SIGTERM;
    let mut jail_targets: Vec<String> = Vec::new();
    let mut pid_targets: Vec<u32> = Vec::new();
    let mut end_of_opts = false;
    let mut i = 1usize;

    while i < args.len() {
        let a = args[i].as_str();
        if !end_of_opts {
            if a == "--" {
                end_of_opts = true;
                i += 1;
                continue;
            }
            if a == "-l" || a == "--list" {
                for &(num, name) in NAMED_SIGNALS {
                    pprintln!("{num:2}) SIG{name}");
                }
                posix::exit(0);
            }
            if a == "-h" || a == "--help" {
                usage();
                posix::exit(0);
            }
            if a == "-s" || a == "--signal" {
                let Some(spec) = args.get(i + 1) else {
                    pprintln!("kill: missing argument for {a}");
                    posix::exit(1);
                };
                let Some(parsed) = parse_signal(spec) else {
                    pprintln!("kill: unknown signal '{spec}'");
                    posix::exit(1);
                };
                sig = parsed;
                i += 2;
                continue;
            }
            if a == "--jail" || a == "-j" {
                let Some(jname) = args.get(i + 1) else {
                    pprintln!("kill: missing jail name or id for {a}");
                    posix::exit(1);
                };
                jail_targets.push(jname.clone());
                i += 2;
                continue;
            }
            if let Some(jname) = a.strip_prefix("--jail=") {
                if jname.is_empty() {
                    pprintln!("kill: empty jail target");
                    posix::exit(1);
                }
                jail_targets.push(String::from(jname));
                i += 1;
                continue;
            }
            if let Some(spec) = a.strip_prefix('-') {
                if let Some(parsed) = parse_signal(spec) {
                    sig = parsed;
                    i += 1;
                    continue;
                }
                pprintln!("kill: unknown option or signal '{a}'");
                posix::exit(1);
            }
        }
        match a.parse::<u32>() {
            Ok(pid) if pid > 0 => pid_targets.push(pid),
            _ => {
                pprintln!("kill: invalid pid '{a}'");
                posix::exit(1);
            }
        }
        i += 1;
    }

    if jail_targets.is_empty() && pid_targets.is_empty() {
        usage();
        posix::exit(1);
    }

    let mut exit_code = 0i32;
    let sig_label = signal_name(sig).unwrap_or("SIG");

    for jspec in &jail_targets {
        let rc = posix::jail_kill(jspec, sig);
        if rc < 0 {
            pprintln!("kill: jail '{jspec}': {} (errno={rc})", errno_msg(rc));
            exit_code = 1;
        } else {
            pprintln!("kill: signaled {rc} process(es) in jail '{jspec}' with {sig_label} ({sig})");
        }
    }

    for pid in pid_targets {
        let rc = posix::kill(pid, sig);
        if rc < 0 {
            pprintln!("kill: ({pid}) - {} (errno={rc})", errno_msg(rc));
            exit_code = 1;
        }
    }

    posix::exit(exit_code);
}
