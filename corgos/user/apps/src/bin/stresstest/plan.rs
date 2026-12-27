//! Select and verify a fixed set of active interfaces for one simultaneous run.
use alloc::{string::String, vec::Vec};
use core::net::Ipv4Addr;
use corgos_abi::posix::nic_binding_key;
use corgos_net::http::parse_url;

pub const PER_DIRECTION: usize = 8;
const MAX_INTERFACES: usize = 8;
const USAGE: &str =
    "usage: stresstest --https8 https://IPv4:PORT [KiB] --nic NAME[=KiB] [--nic NAME[=KiB] ...] | --nic all";

fn transfer_bytes(size: &str) -> Result<u64, &'static str> {
    size.parse::<u64>()
        .ok()
        .filter(|n| (1..=262144).contains(n))
        .map(|kib| kib * 1024)
        .ok_or(USAGE)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub ip: Ipv4Addr,
    pub bytes: u64,
    mac: String,
    rx: u64,
    tx: u64,
}

fn external(ip: Ipv4Addr) -> bool {
    !matches!(ip.octets()[0], 0 | 127 | 224..=255)
}

// NetStat mode 1 includes loopback and may include adapters awaiting DHCP.
fn inventory(text: &str, bytes: u64) -> Result<Vec<Interface>, &'static str> {
    let mut active = Vec::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let ["IFACE", name, state, mac, cidr, _, _, _, _, _, _, rx, tx] = fields.as_slice() else {
            return Err("malformed network inventory");
        };
        if *name == "lo" || *state == "DOWN" {
            continue;
        }
        let (address, _) = cidr.split_once('/').ok_or("missing interface address")?;
        let ip = address.parse().map_err(|_| "invalid interface address")?;
        if ip == Ipv4Addr::UNSPECIFIED {
            continue;
        }
        if *state != "UP"
            || !external(ip)
            || nic_binding_key(name).is_none()
            || active.len() == MAX_INTERFACES
            || active.iter().any(|n: &Interface| n.name == *name)
        {
            return Err("invalid or ambiguous interface");
        }
        active.push(Interface {
            name: String::from(*name),
            ip,
            bytes,
            mac: String::from(*mac),
            rx: rx.parse().map_err(|_| "invalid RX counter")?,
            tx: tx.parse().map_err(|_| "invalid TX counter")?,
        });
    }
    Ok(active)
}

pub struct Plan<'a> {
    pub url: &'a str,
    pub nics: Vec<Interface>,
}

impl<'a> Plan<'a> {
    pub fn parse(args: &'a [String], text: &str) -> Result<Self, &'static str> {
        let [flag, url, tail @ ..] = args else {
            return Err(USAGE);
        };
        let mut rest = tail;
        if flag != "--https8" {
            return Err(USAGE);
        }
        let url = url.trim_end_matches('/');
        let parsed = parse_url(url).map_err(|_| USAGE)?;
        let peer = parsed.host.parse().map_err(|_| USAGE)?;
        let mut bytes = 2048 * 1024;
        if let [size, tail @ ..] = rest {
            if size != "--nic" {
                bytes = transfer_bytes(size)?;
                rest = tail;
            }
        }
        let mut active = inventory(text, bytes)?;
        if !parsed.https
            || !external(peer)
            || parsed.path.contains(['?', '#'])
            || active.iter().any(|n| n.ip == peer)
        {
            return Err("expected an external IPv4 HTTPS peer");
        }
        if active.is_empty() {
            return Err("no active IPv4 interfaces");
        }
        let mut nics = Vec::new();
        if matches!(rest, [opt, value] if opt == "--nic" && value == "all") {
            nics = active;
        } else {
            while let [opt, name, tail @ ..] = rest {
                if opt != "--nic" {
                    return Err(USAGE);
                }
                let (name, size) = match name.split_once('=') {
                    Some((name, size)) => (name, transfer_bytes(size)?),
                    None => (name.as_str(), bytes),
                };
                let index = active
                    .iter()
                    .position(|n| n.name == name)
                    .ok_or("unknown, inactive or repeated interface")?;
                let mut nic = active.remove(index);
                nic.bytes = size;
                nics.push(nic);
                rest = tail;
            }
            if nics.is_empty() || !rest.is_empty() {
                return Err(USAGE);
            }
        }
        Ok(Self { url, nics })
    }

    pub fn verify(&self, text: &str) -> Result<(), &'static str> {
        let active = inventory(text, 0)?;
        for before in &self.nics {
            let payload = before.bytes * PER_DIRECTION as u64;
            let now = active
                .iter()
                .find(|n| n.name == before.name && n.ip == before.ip && n.mac == before.mac)
                .ok_or("interface lost or changed during run")?;
            if now.rx.saturating_sub(before.rx) < payload
                || now.tx.saturating_sub(before.tx) < payload
            {
                return Err("per-interface counters do not cover the transfers");
            }
        }
        Ok(())
    }
}
