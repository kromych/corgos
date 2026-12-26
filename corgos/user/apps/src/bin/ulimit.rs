//! Per-user resource limit inspection and configuration utility (`/bin/ulimit`).
//!
//! Displays or (as host root) updates `/etc/limits.conf` resource limits enforced by `posixd`
//! across all processes belonging to a UID (`-u <procs>`, `-n <fds>`, `-m <mem_mib>`,
//! `-f <file_mib>`, `-t <cpu_ms>`, `-U <user|uid>`).

#![no_std]
#![no_main]

extern crate alloc;

use corgos_elf_posix::auth::{find_user_by_name, parse_passwd};
use libposix::{self as posix, pprintln};

fn resolve_target_uid(spec: &str) -> Option<u32> {
    if let Ok(u) = spec.parse::<u32>() {
        return Some(u);
    }
    let pw = posix::read_file_to_string("/etc/passwd").ok()?;
    let users = parse_passwd(&pw);
    find_user_by_name(&users, spec).map(|u| u.uid)
}

fn fmt_limit(v: u64, unit: &str) -> alloc::string::String {
    if v == 0 {
        alloc::string::String::from("unlimited")
    } else {
        alloc::format!("{v} {unit}")
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut target_uid = posix::getuid();
    let mut set_procs: Option<u32> = None;
    let mut set_fds: Option<u32> = None;
    let mut set_mem_mib: Option<u64> = None;
    let mut set_file_mib: Option<u64> = None;
    let mut set_cpu_ms: Option<u64> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                pprintln!("usage: ulimit [-U user|uid] [-a] [-u max_procs] [-n max_fds] [-m mem_mib] [-f file_mib] [-t cpu_ms]");
                posix::exit(0);
            }
            "-a" => i += 1,
            "-U" if i + 1 < args.len() => {
                match resolve_target_uid(&args[i + 1]) {
                    Some(u) => target_uid = u,
                    None => {
                        pprintln!("ulimit: unknown user '{}'", args[i + 1]);
                        posix::exit(1);
                    }
                }
                i += 2;
            }
            "-u" if i + 1 < args.len() => {
                set_procs = args[i + 1].parse::<u32>().ok();
                i += 2;
            }
            "-n" if i + 1 < args.len() => {
                set_fds = args[i + 1].parse::<u32>().ok();
                i += 2;
            }
            "-m" if i + 1 < args.len() => {
                set_mem_mib = args[i + 1].parse::<u64>().ok();
                i += 2;
            }
            "-f" if i + 1 < args.len() => {
                set_file_mib = args[i + 1].parse::<u64>().ok();
                i += 2;
            }
            "-t" if i + 1 < args.len() => {
                set_cpu_ms = args[i + 1].parse::<u64>().ok();
                i += 2;
            }
            other => {
                pprintln!("ulimit: unknown option '{other}'");
                posix::exit(1);
            }
        }
    }

    let mut lim = match posix::get_user_limits(target_uid) {
        Ok(l) => l,
        Err(e) => {
            pprintln!("ulimit: failed to query limits for uid {target_uid} (err={e})");
            posix::exit(1);
        }
    };

    let mut modified = false;
    if let Some(v) = set_procs {
        lim.max_procs = v;
        modified = true;
    }
    if let Some(v) = set_fds {
        lim.max_open_files = v;
        modified = true;
    }
    if let Some(v) = set_mem_mib {
        lim.max_mem_bytes = v.saturating_mul(1024 * 1024);
        modified = true;
    }
    if let Some(v) = set_file_mib {
        lim.max_file_bytes = v.saturating_mul(1024 * 1024);
        modified = true;
    }
    if let Some(v) = set_cpu_ms {
        lim.max_cpu_ms = v;
        modified = true;
    }

    if modified {
        if let Err(e) = posix::set_user_limits(target_uid, &lim) {
            pprintln!("ulimit: failed to update limits for uid {target_uid} (err={e})");
            posix::exit(1);
        }
    }

    pprintln!("uid {target_uid} resource limits:");
    pprintln!("  max processes    (-u): {}", fmt_limit(lim.max_procs as u64, "procs"));
    pprintln!("  max open files   (-n): {}", fmt_limit(lim.max_open_files as u64, "fds"));
    pprintln!("  max memory       (-m): {}", fmt_limit(lim.max_mem_bytes / (1024 * 1024), "MiB"));
    pprintln!("  max file size    (-f): {}", fmt_limit(lim.max_file_bytes / (1024 * 1024), "MiB"));
    pprintln!("  max cpu time     (-t): {}", fmt_limit(lim.max_cpu_ms, "ms"));
    posix::exit(0);
}
