//! Process listing utility (`/bin/ps`).
//!
//! Queries `posixd` via `PosixOp::ProcList` and prints active and zombie POSIX
//! processes with their PID, parent PID, state, jail ID, open FD count, working
//! directory, and executable path.
//!
//! Limitations: lists processes managed by `posixd` (excluding root microkernel
//! system servers spawned directly by `init`).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_arg0: u64) -> ! {
    match posix::proc_list() {
        Ok(raw) => {
            pprintln!("{:<6} {:<6} {:<6} {:<5} {:<5} {:<4} {:<18} COMMAND", "PID", "PPID", "UID", "STAT", "JAIL", "FDS", "CWD");
            for line in raw.lines() {
                let p: Vec<&str> = line.split_whitespace().collect();
                if p.len() >= 7 {
                    let uid = p.get(7).copied().unwrap_or("0");
                    pprintln!(
                        "{:<6} {:<6} {:<6} {:<5} {:<5} {:<4} {:<18} {}",
                        p[0],
                        p[1],
                        uid,
                        p[2],
                        p[3],
                        p[4],
                        p[5],
                        p[6]
                    );
                }
            }
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("ps: failed to read process table (err={e})");
            posix::exit(1);
        }
    }
}
