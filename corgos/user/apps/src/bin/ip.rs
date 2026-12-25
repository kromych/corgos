//! Network interface and routing inspection utility (`/bin/ip`).
//!
//! Queries live interface state, MAC/IPv4 addresses, default gateway, DNS, and
//! packet counters from `netd` via `PosixOp::NetStat`. Supports `ip addr`,
//! `ip link`, and `ip route` (defaulting to `ip addr`).
//!
//! Limitations: read-only inspection; dynamic interface configuration is handled
//! by `netd` DHCPv4.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use libposix::{self as posix, pprintln};

struct IfaceRow<'a> {
    name: &'a str,
    state: &'a str,
    mac: &'a str,
    cidr: &'a str,
    gw: &'a str,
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
                gw: p[5],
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

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let sub = args.get(1).map_or("addr", |s| s.as_str());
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
                pprintln!("    rx_pkts {} tx_pkts {} icmp_replies {}", r.rx_pkts, r.tx_pkts, r.icmp);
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
        "r" | "route" => {
            for r in &rows {
                if r.gw != "0.0.0.0" && r.state == "UP" {
                    pprintln!("default via {} dev {} proto {}", r.gw, r.name, r.mode);
                }
                if r.cidr != "0.0.0.0/0" && r.state == "UP" {
                    pprintln!("{} dev {} scope link", r.cidr, r.name);
                }
            }
        }
        _ => {
            pprintln!("Usage: ip [addr|link|route]");
            posix::exit(1);
        }
    }
    posix::exit(0);
}
