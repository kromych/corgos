//! Ext2 filesystem formatter utility (`/bin/mkfs`).
//!
//! Formats a raw block device (such as `/dev/usb0`) with a rev-1 4 KiB-block ext2
//! filesystem supporting multi-block Group Descriptor Tables and > 4 GiB files.
//!
//! Usage: `mkfs <device> [label]`

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{EIO, O_RDWR, SEEK_SET};
use corgos_fs::mkfs::format_ext2;
use corgos_fs::{BlockDevice, BLOCK_SIZE};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

struct RawFdBlockDev {
    fd: i32,
    blocks: u64,
    scratch: Vec<u8>,
}

impl BlockDevice for RawFdBlockDev {
    fn block_count(&self) -> u64 {
        self.blocks
    }

    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        let off = (blk_num as i64) * (BLOCK_SIZE as i64);
        if posix::lseek(self.fd, off, SEEK_SET) != off {
            return Err(-EIO);
        }
        let n = posix::read(self.fd, dst);
        if n != BLOCK_SIZE as isize {
            return Err(-EIO);
        }
        Ok(())
    }

    fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        self.write_blocks(blk_num, core::slice::from_ref(src))
    }

    fn write_blocks(&mut self, start_blk: u32, blocks: &[[u8; BLOCK_SIZE]]) -> Result<(), i32> {
        let off = (start_blk as i64) * (BLOCK_SIZE as i64);
        if posix::lseek(self.fd, off, SEEK_SET) != off {
            return Err(-EIO);
        }
        let total = blocks.len() * BLOCK_SIZE;
        if self.scratch.len() < total {
            self.scratch.resize(total, 0);
        }
        for (i, b) in blocks.iter().enumerate() {
            self.scratch[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(b);
        }
        let mut written = 0usize;
        while written < total {
            let n = posix::write(self.fd, &self.scratch[written..total]);
            if n <= 0 {
                return Err(-EIO);
            }
            written += n as usize;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), i32> {
        let _ = posix::sync();
        Ok(())
    }
}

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

    let st = match posix::stat(dev_path) {
        Ok(s) => s,
        Err(e) => {
            pprintln!("mkfs: cannot stat '{dev_path}' (err={e})");
            posix::exit(1);
        }
    };
    let total_bytes = st.st_size.max(0) as u64;
    let total_blocks = total_bytes / (BLOCK_SIZE as u64);
    if total_blocks < 128 {
        pprintln!("mkfs: '{dev_path}' is too small ({total_bytes} bytes)");
        posix::exit(1);
    }

    let fd = posix::open(dev_path, O_RDWR, 0);
    if fd < 0 {
        pprintln!("mkfs: cannot open '{dev_path}' read/write (err={fd})");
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

    let mut blkdev = RawFdBlockDev {
        fd,
        blocks: total_blocks,
        scratch: vec![0u8; 65536],
    };
    let start_ns = sys::clock_ns();
    match format_ext2(&mut blkdev, label, now_unix) {
        Ok(stats) => {
            posix::close(fd);
            let _ = posix::sync();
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
