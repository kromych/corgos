//! Ext2 filesystem formatter utility (`/bin/mkfs`).
//!
//! Formats a raw block device (such as `/dev/usb0`) with a rev-1 4 KiB-block ext2
//! filesystem supporting multi-block Group Descriptor Tables and > 4 GiB files.
//!
//! Usage: `mkfs <device> [label]`

#![no_std]
#![no_main]

#[path = "install/device.rs"]
mod device;

use corgos_abi::posix::{O_RDWR, SEEK_END};
use corgos_fs::mkfs::format_ext2;
use corgos_fs::BLOCK_SIZE;
use device::{FdBlockDev, SECTOR_SIZE};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    if args.len() < 2 || args[1] == "-h" || args[1] == "--help" {
        pprintln!("Usage: mkfs <block-device> [volume-label]");
        pprintln!("Example: mkfs /dev/usb0 CORGOS-USB");
        posix::exit(if args.len() < 2 { 1 } else { 0 });
    }
    let dev_path = &args[1];
    let label = args.get(2).map_or("CORGOS-USB", |s| s.as_str());

    let fd = posix::open(dev_path, O_RDWR, 0);
    if fd < 0 {
        pprintln!("mkfs: cannot open '{dev_path}' read/write (err={fd})");
        posix::exit(1);
    }

    // Size the exact attachment we will format. A USB slot can be reused.
    let size = posix::lseek(fd, 0, SEEK_END);
    if size < 0 {
        posix::close(fd);
        pprintln!("mkfs: cannot read size of '{dev_path}' (err={size})");
        posix::exit(1);
    }
    let total_bytes = size as u64;
    let total_blocks = total_bytes / BLOCK_SIZE as u64;
    if total_blocks < 128 {
        posix::close(fd);
        pprintln!("mkfs: '{dev_path}' is too small ({total_bytes} bytes)");
        posix::exit(1);
    }

    let now_unix = (sys::clock_realtime_snapshot().unix_sec as u32).max(1_798_000_000);
    pprintln!(
        "mkfs: formatting {} ({} MiB, {} 4KiB blocks) as ext2 (label='{}')...",
        dev_path,
        total_bytes >> 20,
        total_blocks,
        label
    );

    let mut blkdev = FdBlockDev::new(fd, 0, total_bytes / SECTOR_SIZE as u64);
    let start_ns = sys::clock_ns();
    match format_ext2(&mut blkdev, label, now_unix) {
        Ok(stats) => {
            posix::close(fd);
            let ms = (sys::clock_ns().saturating_sub(start_ns) / 1_000_000).max(1);
            pprintln!(
                "mkfs: done in {}.{:02}s ({} blocks, {} groups, {} GDT blocks, {} inodes, {} MiB free)",
                ms / 1000,
                (ms % 1000) / 10,
                stats.total_blocks,
                stats.num_groups,
                stats.gdt_blocks,
                stats.total_inodes,
                ((stats.free_blocks as u64) * 4096) >> 20
            );
            posix::exit(0);
        }
        Err(e) => {
            posix::close(fd);
            pprintln!("mkfs: format failed on '{dev_path}' (err={e})");
            posix::exit(1);
        }
    }
}
