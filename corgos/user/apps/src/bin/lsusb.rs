//! USB device listing utility (`/bin/lsusb`).
//!
//! Reads enumerated USB devices published by `xhcid` at `/proc/usb` and formats
//! bus, device address, vendor/product IDs, speed, class, and description.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_arg0: u64) -> ! {
    match posix::read_file_to_string("/proc/usb") {
        Ok(raw) => {
            let mut found = false;
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let p: Vec<&str> = trimmed.splitn(6, ' ').collect();
                if p.len() >= 6 {
                    pprintln!(
                        "Bus {:0>3} Device {:0>3}: ID {} [{}] {} ({})",
                        p[0],
                        p[1],
                        p[2],
                        p[3],
                        p[5],
                        p[4]
                    );
                    found = true;
                } else {
                    pprintln!("{trimmed}");
                    found = true;
                }
            }
            if !found {
                pprintln!("lsusb: no USB devices attached");
            }
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("lsusb: cannot read /proc/usb (err={e})");
            posix::exit(1);
        }
    }
}
