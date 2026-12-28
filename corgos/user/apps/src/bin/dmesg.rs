//! Kernel and userspace daemon ring-buffer log viewer (`/bin/dmesg`).
//!
//! Reads the in-memory kernel log ring (`SYS_CONSOLE_LOG` via `CAP_PERF_READER`).
//! Supports `-n <lines>` (show trailing lines), `-c` (read and clear ring),
//! and `-C` (clear ring without printing). Separate host-root histories
//! from posixd are available via `--logins`, `--exec` and `--limits`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::cap::CAP_PERF_READER;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn read_all_ring() -> Result<String, i32> {
    let mut cursor = 0u64;
    let mut raw: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    while raw.len() < 262_144 {
        match sys::console_log_read(CAP_PERF_READER, &mut cursor, &mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(_) => return Err(-1),
        }
    }
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

fn write_all_stdout(bytes: &[u8]) {
    let mut off = 0usize;
    while off < bytes.len() {
        let take = (bytes.len() - off).min(4096);
        let n = posix::write(1, &bytes[off..off + take]);
        if n <= 0 {
            posix::exit(1);
        }
        off += n as usize;
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    if let Some(flag) = args.iter().skip(1).find(|arg| matches!(arg.as_str(), "--logins" | "--exec" | "--limits")) {
        if args.len() != 2 {
            pprintln!("Usage: dmesg {flag}");
            posix::exit(1);
        }
        let (name, history) = match flag.as_str() {
            "--exec" => ("root execution", posix::exec_log()),
            "--limits" => ("user limit", posix::limit_log()),
            _ => ("login", posix::login_log()),
        };
        match history {
            Ok(log) => write_all_stdout(log.as_bytes()),
            Err(_) => {
                pprintln!("dmesg: cannot read {name} history");
                posix::exit(1);
            }
        }
        posix::exit(0);
    }
    let mut clear_only = false;
    let mut clear_after = false;
    let mut tail_lines: Option<usize> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-C" => clear_only = true,
            "-c" => clear_after = true,
            "-n" if i + 1 < args.len() => {
                tail_lines = args[i + 1].parse::<usize>().ok();
                i += 1;
            }
            "-h" | "--help" => {
                pprintln!("Usage: dmesg [-n LINES] [-c] [-C] | dmesg --logins | dmesg --exec | dmesg --limits");
                pprintln!("  --logins  show private per-boot login history and totals");
                pprintln!("  --exec    show root execution history without arguments");
                pprintln!("  --limits  show per-user limit denials grouped over 60 seconds");
                pprintln!("  -n LINES  print only the last LINES lines");
                pprintln!("  -c        print the ring buffer and clear it");
                pprintln!("  -C        clear the ring buffer without printing");
                posix::exit(0);
            }
            _ => {}
        }
        i += 1;
    }

    if clear_only {
        if sys::console_log_clear(CAP_PERF_READER).is_err() {
            pprintln!("dmesg: failed to clear kernel log ring");
            posix::exit(1);
        }
        posix::exit(0);
    }

    match read_all_ring() {
        Ok(text) => {
            if let Some(limit) = tail_lines {
                let lines: Vec<&str> = text.lines().collect();
                let start = lines.len().saturating_sub(limit);
                for line in &lines[start..] {
                    write_all_stdout(line.as_bytes());
                    write_all_stdout(b"\n");
                }
            } else if !text.is_empty() {
                write_all_stdout(text.as_bytes());
                if !text.ends_with('\n') {
                    write_all_stdout(b"\n");
                }
            }
            if clear_after && sys::console_log_clear(CAP_PERF_READER).is_err() {
                posix::exit(1);
            }
            posix::exit(0);
        }
        Err(_) => {
            pprintln!("dmesg: cannot read kernel log ring");
            posix::exit(1);
        }
    }
}
