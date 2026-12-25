//! PCIe device enumeration utility (`/bin/lspci`).
//!
//! Reads the PCIe ECAM inventory published by `init` at `/proc/pci` and resolves
//! vendor, device, subsystem, class, subclass, and programming interface names from
//! `/usr/share/hwdata/pci.ids` (or `/usr/share/hwdata/pci.ids.gz`) via streaming
//! decompression. Supports `-v` (verbose subsystem/prog-if/BAR/IRQ), `-n` (numeric
//! IDs only), and `-nn` (names plus numeric `[vid:did]`, enabled by default).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use corgos_pkg::pci_ids::{resolve_pci_ids_bytes, PciLookupQuery, PciResolved};
use libposix::{self as posix, pprintln};

struct PciEntry<'a> {
    bdf: &'a str,
    vid_did: &'a str,
    cls_hex: &'a str,
    irq: &'a str,
    bar0: &'a str,
    bar2: &'a str,
    bar5: &'a str,
    query: PciLookupQuery,
}

fn parse_vid_did(s: &str) -> (u16, u16) {
    let mut it = s.split(':');
    let v = it
        .next()
        .and_then(|x| u16::from_str_radix(x, 16).ok())
        .unwrap_or(0);
    let d = it
        .next()
        .and_then(|x| u16::from_str_radix(x, 16).ok())
        .unwrap_or(0);
    (v, d)
}

fn parse_class_hex(cls_hex: &str) -> (u8, u8, u8) {
    let v = u32::from_str_radix(cls_hex, 16).unwrap_or(0);
    (((v >> 16) & 0xFF) as u8, ((v >> 8) & 0xFF) as u8, (v & 0xFF) as u8)
}

fn load_pci_ids(queries: &[PciLookupQuery]) -> Vec<PciResolved> {
    let raw = posix::read_file_bytes("/usr/share/hwdata/pci.ids")
        .or_else(|_| posix::read_file_bytes("/usr/share/hwdata/pci.ids.gz"));
    if let Ok(bytes) = raw {
        if let Ok(resolved) = resolve_pci_ids_bytes(&bytes, queries) {
            return resolved;
        }
    }
    vec![PciResolved::default(); queries.len()]
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let verbose = args.iter().any(|a| a == "-v" || a == "-vv");
    let numeric = args.iter().any(|a| a == "-n");

    match posix::read_file_to_string("/proc/pci") {
        Ok(raw) => {
            if raw.trim().is_empty() {
                pprintln!("lspci: no PCIe devices enumerated (no ACPI MCFG ECAM)");
                posix::exit(0);
            }
            let mut entries: Vec<PciEntry<'_>> = Vec::new();
            for line in raw.lines() {
                let p: Vec<&str> = line.split_whitespace().collect();
                if p.len() < 7 {
                    continue;
                }
                let (vendor_id, device_id) = parse_vid_did(p[1]);
                let (class_code, subclass, prog_if) = parse_class_hex(p[2]);
                let (subsys_vendor_id, subsys_device_id) = if p.len() >= 8 {
                    parse_vid_did(p[7])
                } else {
                    (0, 0)
                };
                entries.push(PciEntry {
                    bdf: p[0],
                    vid_did: p[1],
                    cls_hex: p[2],
                    irq: p[3],
                    bar0: p[4],
                    bar2: p[5],
                    bar5: p[6],
                    query: PciLookupQuery {
                        vendor_id,
                        device_id,
                        subsys_vendor_id,
                        subsys_device_id,
                        class_code,
                        subclass,
                        prog_if,
                    },
                });
            }

            if numeric {
                for e in &entries {
                    pprintln!("{} {}: {}", e.bdf, e.cls_hex, e.vid_did);
                    if verbose {
                        pprintln!(
                            "    IRQ={} BAR0=0x{} BAR2=0x{} BAR5=0x{}",
                            e.irq,
                            e.bar0,
                            e.bar2,
                            e.bar5
                        );
                    }
                }
                posix::exit(0);
            }

            let queries: Vec<PciLookupQuery> = entries.iter().map(|e| e.query).collect();
            let resolved = load_pci_ids(&queries);

            for (e, r) in entries.iter().zip(resolved.iter()) {
                let q = e.query;
                let cls_str = r.display_class(q.class_code, q.subclass, q.prog_if);
                let prog_if_suffix = if verbose {
                    match r.prog_if_name.as_deref() {
                        Some(pi) => format!(" (prog-if {:02x} [{pi}])", q.prog_if),
                        None if q.prog_if != 0 => format!(" (prog-if {:02x})", q.prog_if),
                        None => alloc::string::String::new(),
                    }
                } else {
                    alloc::string::String::new()
                };
                let vendor_str = match r.vendor.as_deref() {
                    Some(v) => alloc::string::String::from(v),
                    None => format!("Vendor {:04x}", q.vendor_id),
                };
                let dev_str = match r.device.as_deref() {
                    Some(d) => format!(" {d}"),
                    None => format!(" Device {:04x}", q.device_id),
                };
                pprintln!(
                    "{} {}{}: {}{} [{}]",
                    e.bdf,
                    cls_str,
                    prog_if_suffix,
                    vendor_str,
                    dev_str,
                    e.vid_did
                );
                if verbose {
                    if q.subsys_vendor_id != 0 {
                        let sv = r
                            .subsys_vendor
                            .as_deref()
                            .unwrap_or("Unknown");
                        match r.subsys_name.as_deref() {
                            Some(sn) => pprintln!(
                                "    Subsystem: {sv} {sn} [{:04x}:{:04x}]",
                                q.subsys_vendor_id,
                                q.subsys_device_id
                            ),
                            None => pprintln!(
                                "    Subsystem: {sv} Device {:04x} [{:04x}:{:04x}]",
                                q.subsys_device_id,
                                q.subsys_vendor_id,
                                q.subsys_device_id
                            ),
                        }
                    }
                    pprintln!(
                        "    IRQ={} BAR0=0x{} BAR2=0x{} BAR5=0x{}",
                        e.irq,
                        e.bar0,
                        e.bar2,
                        e.bar5
                    );
                }
            }
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("lspci: cannot read /proc/pci (err={e})");
            posix::exit(1);
        }
    }
}
