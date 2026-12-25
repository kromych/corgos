//! Get or set the system hostname (`/bin/hostname`).
//!
//! Usage:
//! - `hostname`          : print current hostname
//! - `hostname -f|--fqdn`: print link-local mDNS FQDN (`<hostname>.local`)
//! - `hostname -i|-I`    : print configured non-loopback IPv4 addresses
//! - `hostname <name>`   : set hostname, persist `/etc/hostname`, and update DHCP/mDNS

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::validate_hostname;
use corgos_net::mdns::canonical_mdns_fqdn;
use libposix::{self as posix, pprintln};

fn collect_ipv4_addrs() -> Vec<String> {
    let raw = posix::net_stat(1).unwrap_or_default();
    let mut ips = Vec::new();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 && cols[0] == "IFACE" && cols[1] != "lo" && cols[2] == "UP" {
            let ip = cols[4].split('/').next().unwrap_or("");
            if !ip.is_empty() && ip != "0.0.0.0" {
                ips.push(String::from(ip));
            }
        }
    }
    ips
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    if args.len() <= 1 {
        pprintln!("{}", posix::gethostname());
        posix::exit(0);
    }

    match args[1].as_str() {
        "-h" | "--help" => {
            pprintln!("usage: hostname [-f|--fqdn] [-i|-I] [<new-hostname>]");
            posix::exit(0);
        }
        "-f" | "--fqdn" => {
            pprintln!("{}", canonical_mdns_fqdn(&posix::gethostname()));
            posix::exit(0);
        }
        "-i" | "-I" | "--ip-address" => {
            let ips = collect_ipv4_addrs();
            if ips.is_empty() {
                pprintln!("127.0.0.1");
            } else {
                pprintln!("{}", ips.join(" "));
            }
            posix::exit(0);
        }
        new_name => {
            if !validate_hostname(new_name) {
                pprintln!("hostname: invalid RFC 1123 hostname '{new_name}'");
                posix::exit(1);
            }
            let rc = posix::sethostname(new_name);
            if rc < 0 {
                pprintln!("hostname: failed to set '{new_name}' (errno={rc})");
                posix::exit(1);
            }
            pprintln!("hostname set to {new_name} (mDNS: {})", canonical_mdns_fqdn(new_name));
            posix::exit(0);
        }
    }
}
