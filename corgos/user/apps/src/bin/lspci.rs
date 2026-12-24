//! PCIe device enumeration utility (`/bin/lspci`).
//!
//! Reads the PCIe ECAM inventory published by `init` at `/proc/pci` and decodes
//! common PCI vendor IDs, class/subclass codes, IRQ lines, and BAR addresses.
//! Supports `-v` (verbose BAR/IRQ output) and `-n` (numeric IDs only).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use libposix::{self as posix, pprintln};

fn vendor_name(v: u16) -> &'static str {
    match v {
        0x1AF4 => "Red Hat / VirtIO",
        0x1B36 => "Red Hat / QEMU",
        0x1234 => "QEMU",
        0x8086 => "Intel Corporation",
        0x10EC => "Realtek Semiconductor",
        0x168C => "Qualcomm Atheros",
        0x144D => "Samsung Electronics",
        0x1022 => "AMD",
        0x10DE => "NVIDIA",
        _ => "Unknown Vendor",
    }
}

fn class_name(cls_hex: &str) -> &'static str {
    match cls_hex {
        "010000" => "SCSI storage controller",
        "010601" => "SATA controller (AHCI)",
        "010802" => "Non-Volatile memory controller (NVMe)",
        "020000" => "Ethernet controller",
        "028000" => "Wireless network controller",
        "030000" => "VGA compatible controller",
        "040300" => "Audio device",
        "060000" => "Host bridge",
        "060100" => "ISA bridge",
        "060400" => "PCI bridge",
        "078000" => "Communication controller",
        "0c0330" => "USB controller (xHCI)",
        "0c0500" => "SMBus controller",
        _ => {
            if cls_hex.starts_with("01") {
                "Mass storage controller"
            } else if cls_hex.starts_with("02") {
                "Network controller"
            } else if cls_hex.starts_with("0c03") {
                "USB controller"
            } else if cls_hex.starts_with("06") {
                "Bridge"
            } else {
                "PCIe device"
            }
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let verbose = args.iter().any(|a| a == "-v");
    let numeric = args.iter().any(|a| a == "-n");

    match posix::read_file_to_string("/proc/pci") {
        Ok(raw) => {
            if raw.trim().is_empty() {
                pprintln!("lspci: no PCIe devices enumerated (no ACPI MCFG ECAM)");
                posix::exit(0);
            }
            for line in raw.lines() {
                let p: Vec<&str> = line.split_whitespace().collect();
                if p.len() < 7 {
                    continue;
                }
                let bdf = p[0];
                let vid_did = p[1];
                let cls = p[2];
                if numeric {
                    pprintln!("{bdf} {cls}: {vid_did}");
                } else {
                    let vid = vid_did
                        .split(':')
                        .next()
                        .and_then(|s| u16::from_str_radix(s, 16).ok())
                        .unwrap_or(0);
                    pprintln!("{bdf} {}: {} [{vid_did}]", class_name(cls), vendor_name(vid));
                }
                if verbose {
                    pprintln!("    IRQ={} BAR0=0x{} BAR2=0x{} BAR5=0x{}", p[3], p[4], p[5], p[6]);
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
