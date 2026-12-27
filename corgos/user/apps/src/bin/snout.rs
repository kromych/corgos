//! Inspect USB camera descriptors without opening a video stream.
#![no_std]
#![no_main]

extern crate alloc;

#[path = "snout/report.rs"]
mod report;

use alloc::vec;
use corgos_abi::posix::{BLK_PROC_MAX_BYTES, O_RDONLY};
use corgos_apps::terminal::write_frame;
use libposix::{self as posix, pprintln};

fn list() -> i32 {
    // One full IPC window keeps a hotplug event from mixing two snapshots.
    let mut buf = vec![0u8; BLK_PROC_MAX_BYTES];
    let fd = posix::open("/proc/cameras", O_RDONLY, 0);
    if fd < 0 {
        pprintln!(
            "snout: /proc/cameras unavailable (err={fd}). Camera discovery needs an updated xhcid."
        );
        return 1;
    }
    let n = posix::read(fd, &mut buf);
    posix::close(fd);
    if n < 0 {
        pprintln!("snout: cannot read /proc/cameras (err={n})");
        return 1;
    }
    let Some((text, complete)) = report::render(&buf[..n as usize]) else {
        pprintln!("snout: invalid or truncated /proc/cameras report");
        return 1;
    };
    if write_frame(text.as_bytes()) && complete {
        0
    } else {
        1
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let status = match args.get(1..).unwrap_or_default() {
        [] => list(),
        [opt] if matches!(opt.as_str(), "-l" | "--list") => list(),
        rest => {
            pprintln!("Usage: snout [-l | --list]");
            pprintln!("List USB cameras and advertised modes. Capture is unavailable.");
            if matches!(rest, [opt] if matches!(opt.as_str(), "-h" | "--help")) {
                0
            } else {
                2
            }
        }
    };
    posix::exit(status)
}
