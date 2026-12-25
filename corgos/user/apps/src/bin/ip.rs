//! Network interface, routing, neighbor, and IPv4 forwarding utility (`/bin/ip`).
//!
//! Queries live interface state from `netd` via `PosixOp::NetStat` and applies
//! static IPv4, route, neighbor, and forwarding changes via `PosixOp::NetCtl`:
//! - `ip addr [show]` / `ip addr add <dev> <ip>/<prefix> [gw <gw>]`
//! - `ip link`
//! - `ip route [show]` / `ip route add <dst>/<prefix> via <gw> [dev <dev>]`
//!   / `ip route add <dst>/<prefix> dev <dev>` / `ip route del <dst>/<prefix>`
//! - `ip neigh [show]` / `ip neigh add <dev> <ip> <mac>`
//! - `ip forward [status|on|off|reset]`

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use libposix::{self as posix, pprint, pprintln};

struct IfaceRow<'a> {
    name: &'a str,
    state: &'a str,
    mac: &'a str,
    cidr: &'a str,
    dns: &'a str,
    mode: &'a str,
    rx_pkts: &'a str,
    tx_pkts: &'a str,
    icmp: &'a str,
}

fn parse_rows(raw: &str) -> Vec<IfaceRow<'_>> {
    let mut rows = Vec::new();
    for line in raw.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() >= 11 && p[0] == "IFACE" {
            rows.push(IfaceRow {
                name: p[1],
                state: p[2],
                mac: p[3],
                cidr: p[4],
                dns: p[6],
                mode: p[7],
                rx_pkts: p[8],
                tx_pkts: p[9],
                icmp: p[10],
            });
        }
    }
    rows
}

fn join_args(args: &[String]) -> String {
    let mut out = String::new();
    for (i, a) in args.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(a);
    }
    out
}

fn run_ctl(cmd: &str) -> ! {
    match posix::net_ctl(cmd) {
        Ok(out) => {
            if !out.is_empty() {
                pprint!("{out}");
                if !out.ends_with('\n') {
                    pprintln!();
                }
            }
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("ip: command '{}' failed (err={e})", cmd);
            posix::exit(1);
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let sub = args.get(1).map_or("addr", |s| s.as_str());
    let act = args.get(2).map_or("show", |s| s.as_str());

    match sub {
        "a" | "addr" | "address" if act == "add" => {
            let cmd = join_args(&args[1..]);
            run_ctl(&cmd);
        }
        "r" | "route" if matches!(act, "add" | "del" | "delete" | "show") && args.len() >= 2 => {
            if act == "show" && args.len() <= 3 {
                run_ctl("route show");
            }
            let cmd = join_args(&args[1..]);
            run_ctl(&cmd);
        }
        "n" | "neigh" | "neighbor" | "arp" => {
            let cmd = if args.len() <= 2 {
                String::from("neigh show")
            } else {
                join_args(&args[1..])
            };
            run_ctl(&cmd);
        }
        "f" | "fwd" | "forward" => {
            let cmd = if args.len() <= 2 {
                String::from("forward status")
            } else {
                join_args(&args[1..])
            };
            run_ctl(&cmd);
        }
        _ => {}
    }

    let raw = match posix::net_stat(1) {
        Ok(s) => s,
        Err(e) => {
            pprintln!("ip: failed to query netd (err={e})");
            posix::exit(1);
        }
    };
    let rows = parse_rows(&raw);
    match sub {
        "a" | "addr" | "address" => {
            for (i, r) in rows.iter().enumerate() {
                pprintln!("{}: {}: <{}> mode {}", i + 1, r.name, r.state, r.mode);
                pprintln!("    link/ether {}", r.mac);
                if r.cidr != "0.0.0.0/0" {
                    pprintln!("    inet {} dns {}", r.cidr, r.dns);
                }
                pprintln!(
                    "    rx_pkts {} tx_pkts {} icmp_replies {}",
                    r.rx_pkts, r.tx_pkts, r.icmp
                );
            }
        }
        "l" | "link" => {
            for (i, r) in rows.iter().enumerate() {
                pprintln!(
                    "{}: {}: <{}> mtu 1500 link/ether {} rx {} tx {}",
                    i + 1,
                    r.name,
                    r.state,
                    r.mac,
                    r.rx_pkts,
                    r.tx_pkts
                );
            }
        }
        _ => {
            pprintln!("Usage: ip [addr [add <dev> <ip>/<len> [gw <ip>]] | link | route [show|add|del] | neigh [show|add] | forward [status|on|off|reset]]");
            posix::exit(1);
        }
    }
    posix::exit(0);
}
