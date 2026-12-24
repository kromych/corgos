//! Active socket and connection table utility (`/bin/netstat`).
//!
//! Queries `netd` via `PosixOp::NetStat` and prints active TCP and UDP sockets
//! with state, local/peer endpoints, and queued RX/TX byte depths. Supports
//! `-t` (TCP only), `-u` (UDP only), `-l` (listening sockets only), and `-a`
//! (all sockets, default).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut only_tcp = false;
    let mut only_udp = false;
    let mut only_listen = false;
    for a in args.iter().skip(1) {
        if a.starts_with('-') {
            for ch in a.chars().skip(1) {
                match ch {
                    't' => only_tcp = true,
                    'u' => only_udp = true,
                    'l' => only_listen = true,
                    _ => {}
                }
            }
        }
    }
    if !only_tcp && !only_udp {
        only_tcp = true;
        only_udp = true;
    }

    match posix::net_stat(0) {
        Ok(raw) => {
            pprintln!(
                "{:<6} {:>7} {:>7} {:<22} {:<22} STATE",
                "Proto",
                "Recv-Q",
                "Send-Q",
                "Local Address",
                "Foreign Address"
            );
            for line in raw.lines() {
                let p: Vec<&str> = line.split_whitespace().collect();
                if p.len() < 6 {
                    continue;
                }
                let proto = p[0];
                let state = p[1];
                if proto == "tcp" && !only_tcp {
                    continue;
                }
                if proto == "udp" && !only_udp {
                    continue;
                }
                if only_listen && state != "LISTEN" {
                    continue;
                }
                pprintln!("{:<6} {:>7} {:>7} {:<22} {:<22} {}", proto, p[4], p[5], p[2], p[3], state);
            }
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("netstat: failed to query sockets (err={e})");
            posix::exit(1);
        }
    }
}
