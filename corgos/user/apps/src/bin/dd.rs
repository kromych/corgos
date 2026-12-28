//! Block-level copy and conversion utility (`/bin/dd`).
//!
//! Supports `if=<path>`, `of=<path>`, `bs=<size>`, `count=<blocks>`,
//! `skip=<blocks>`, `seek=<blocks>`, and `status=none|progress`. Sizes accept
//! `b` (512), `K` (1024), `M` (1048576), and `G` (1073741824) suffixes.
//!
//! Limitations: does not support `conv=notrunc|sync` or separate `ibs`/`obs`.

#![no_std]
#![no_main]

extern crate alloc;

#[path = "dd/options.rs"]
mod options;

use alloc::{format, vec};
use corgos_abi::posix::{EIO, ESPIPE, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY, SEEK_SET};
use corgos_apps::blocking_io::{finish_output, read, write_all};
use libcorgo::sys;
use libposix as posix;
use options::Options;

fn fail(message: &str) -> ! {
    let _ = write_all(2, format!("dd: {message}\n").as_bytes());
    posix::exit(1)
}

fn skip_input(fd: i32, offset: i64, buf: &mut [u8]) -> Result<(), i32> {
    if offset == 0 {
        return Ok(());
    }
    let at = posix::lseek(fd, offset, SEEK_SET);
    if at == offset {
        return Ok(());
    }
    if at != -(ESPIPE as i64) {
        return Err(if at < 0 { at as i32 } else { -EIO });
    }
    let mut left = offset as usize;
    while left > 0 {
        let take = left.min(buf.len());
        let n = read(fd, &mut buf[..take])?;
        if n == 0 {
            break;
        }
        left -= n;
    }
    Ok(())
}

fn copy(ifd: i32, ofd: i32, opts: &Options, buf: &mut [u8]) -> Result<u64, i32> {
    if opts.seek != 0 && posix::lseek(ofd, opts.seek, SEEK_SET) != opts.seek {
        return Err(-EIO);
    }
    let mut bytes = 0;
    for _ in 0..opts.count {
        let mut got = 0;
        while got < buf.len() {
            let n = read(ifd, &mut buf[got..])?;
            if n == 0 {
                break;
            }
            got += n;
        }
        write_all(ofd, &buf[..got])?;
        bytes += got as u64;
        if got < buf.len() {
            break;
        }
    }
    Ok(bytes)
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let Some(opts) = options::parse(args.iter().skip(1).map(|a| a.as_str())) else {
        fail("invalid operand, block size (1..4M), or offset");
    };
    if let (Some(src), Some(dst)) = (opts.input, opts.output) {
        let same = matches!((posix::stat(src), posix::stat(dst)), (Ok(a), Ok(b))
            if a.st_ino != 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino);
        if src == dst || same {
            fail("input and output refer to the same file");
        }
    }
    let ifd = opts.input.map_or(0, |p| posix::open(p, O_RDONLY, 0));
    if ifd < 0 {
        fail(&format!("cannot open input ({ifd})"));
    }
    let mut buf = vec![0; opts.bs];
    if let Err(e) = skip_input(ifd, opts.skip, &mut buf) {
        fail(&format!("cannot skip input ({e})"));
    }
    let flags = O_WRONLY | O_CREAT | if opts.seek == 0 { O_TRUNC } else { 0 };
    let ofd = opts.output.map_or(1, |p| posix::open(p, flags, 0o644));
    if ofd < 0 {
        fail(&format!("cannot open output ({ofd})"));
    }
    let start = sys::clock_ns();
    let result = copy(ifd, ofd, &opts, &mut buf);
    let closed = if opts.output.is_some() {
        finish_output(ofd, result.map(|_| ()))
    } else {
        Ok(())
    };
    if opts.input.is_some() {
        posix::close(ifd);
    }
    let bytes = closed
        .and(result)
        .unwrap_or_else(|e| fail(&format!("copy failed ({e})")));
    if !opts.quiet {
        let ms = (sys::clock_ns().saturating_sub(start) / 1_000_000).max(1);
        let kbps = bytes.saturating_mul(1000) / ms / 1024;
        let full = bytes / opts.bs as u64;
        let part = u8::from(!bytes.is_multiple_of(opts.bs as u64));
        let _ = write_all(2, format!(
            "{full}+{part} records in\n{full}+{part} records out\n{bytes} bytes copied, {}.{:03} s, {kbps} KiB/s\n",
            ms / 1000, ms % 1000,
        ).as_bytes());
    }
    posix::exit(0);
}
