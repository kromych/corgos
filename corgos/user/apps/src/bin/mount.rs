//! Filesystem mount utility (`/bin/mount`).
//!
//! With no arguments, displays active mounts from `/proc/mounts`. Accepts either a
//! block device (`/dev/usb0` or `/dev/nvme0n1`, read/write ext2/3/4) or an ISO 9660
//! image file (read-only streaming loop mount): `mount [-t fstype] <source> <target>`.
//! Also accepts `mount -u <target>` to unmount.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::ToString;
use alloc::vec::Vec;
use libposix::{self as posix, pprint, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    if args.len() <= 1 {
        match posix::read_file_to_string("/proc/mounts") {
            Ok(s) => {
                pprint!("{s}");
                posix::exit(0);
            }
            Err(e) => {
                pprintln!("mount: cannot read /proc/mounts (err={e})");
                posix::exit(1);
            }
        }
    }

    if args.len() == 3 && args[1] == "-u" {
        let rc = posix::umount(&args[2]);
        if rc < 0 {
            pprintln!("mount: umount '{}' failed (err={rc})", args[2]);
            posix::exit(1);
        }
        posix::exit(0);
    }

    let mut pos: Vec<&str> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-t" | "-o" if i + 1 < args.len() => i += 2,
            s if s.starts_with('-') => i += 1,
            s => {
                pos.push(s);
                i += 1;
            }
        }
    }
    if pos.len() < 2 {
        pprintln!("Usage: mount [-t ext2|iso9660] <source> <mountpoint> | mount -u <mountpoint>");
        posix::exit(1);
    }
    let rc = posix::mount(pos[0], pos[1]);
    if rc < 0 {
        pprintln!("mount: failed to mount '{}' on '{}' (err={rc})", pos[0], pos[1]);
        posix::exit(1);
    }
    let target_clean = pos[1].trim_end_matches('/');
    let mut fs_desc = None;
    if let Ok(mounts) = posix::read_file_to_string("/proc/mounts") {
        for line in mounts.lines() {
            let mut cols = line.split_whitespace();
            let src = cols.next().unwrap_or("");
            let mp = cols.next().unwrap_or("");
            let fstype = cols.next().unwrap_or("");
            let opts = cols.next().unwrap_or("ro");
            if src == pos[0] && mp == target_clean {
                fs_desc = Some((fstype.to_string(), opts.to_string()));
                break;
            }
        }
    }
    if let Some((fstype, opts)) = fs_desc {
        pprintln!("mounted {} on {} ({fstype}, {opts})", pos[0], pos[1]);
    } else if pos[0].starts_with("/dev/") {
        pprintln!("mounted {} on {} (rw)", pos[0], pos[1]);
    } else {
        pprintln!("mounted {} on {} (iso9660, ro)", pos[0], pos[1]);
    }
    posix::exit(0);
}
