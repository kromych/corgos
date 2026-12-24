//! Block device listing utility (`/bin/lsblk`).
//!
//! Reads live block devices and loop-mounted images from `/proc/blk` and prints
//! name, type, transport, human-readable size, filesystem type, and mountpoint.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use libposix::{self as posix, pprintln};

fn fmt_bytes(b: u64) -> String {
    if b >= 1024 * 1024 * 1024 {
        format!("{}.{}G", b >> 30, ((b >> 20) & 1023) * 10 / 1024)
    } else if b >= 1024 * 1024 {
        format!("{}.{}M", b >> 20, ((b >> 10) & 1023) * 10 / 1024)
    } else if b >= 1024 {
        format!("{}K", b >> 10)
    } else {
        format!("{b}B")
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_arg0: u64) -> ! {
    match posix::read_file_to_string("/proc/blk") {
        Ok(raw) => {
            pprintln!(
                "{:<10} {:<6} {:<8} {:>9} {:<8} MOUNTPOINT",
                "NAME",
                "TYPE",
                "TRAN",
                "SIZE",
                "FSTYPE"
            );
            for line in raw.lines() {
                let p: Vec<&str> = line.split_whitespace().collect();
                if p.len() >= 6 {
                    let bytes = p[3].parse::<u64>().unwrap_or(0);
                    pprintln!(
                        "{:<10} {:<6} {:<8} {:>9} {:<8} {}",
                        p[0],
                        p[1],
                        p[2],
                        fmt_bytes(bytes),
                        p[4],
                        p[5]
                    );
                }
            }
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("lsblk: cannot read /proc/blk (err={e})");
            posix::exit(1);
        }
    }
}
