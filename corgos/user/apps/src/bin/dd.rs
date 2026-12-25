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

use alloc::vec;
use corgos_abi::posix::{O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY, SEEK_SET};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn parse_size(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let last = s.as_bytes()[s.len() - 1];
    let (num_str, mult) = match last {
        b'b' | b'B' => (&s[..s.len() - 1], 512u64),
        b'k' | b'K' => (&s[..s.len() - 1], 1024u64),
        b'm' | b'M' => (&s[..s.len() - 1], 1024 * 1024),
        b'g' | b'G' => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1u64),
    };
    num_str.parse::<u64>().ok()?.checked_mul(mult)
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut in_path: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut bs: usize = 512;
    let mut count: Option<u64> = None;
    let mut skip: u64 = 0;
    let mut seek: u64 = 0;
    let mut quiet = false;

    for a in args.iter().skip(1) {
        if let Some(v) = a.strip_prefix("if=") {
            in_path = Some(v);
        } else if let Some(v) = a.strip_prefix("of=") {
            out_path = Some(v);
        } else if let Some(v) = a.strip_prefix("bs=") {
            bs = parse_size(v).unwrap_or(512).clamp(1, 4 * 1024 * 1024) as usize;
        } else if let Some(v) = a.strip_prefix("count=") {
            count = parse_size(v);
        } else if let Some(v) = a.strip_prefix("skip=") {
            skip = parse_size(v).unwrap_or(0);
        } else if let Some(v) = a.strip_prefix("seek=") {
            seek = parse_size(v).unwrap_or(0);
        } else if a == "status=none" {
            quiet = true;
        }
    }

    let ifd = match in_path {
        Some(p) => {
            let fd = posix::open(p, O_RDONLY, 0);
            if fd < 0 {
                pprintln!("dd: failed to open '{p}' (err={fd})");
                posix::exit(1);
            }
            fd
        }
        None => 0,
    };
    let ofd = match out_path {
        Some(p) => {
            let flags = O_WRONLY | O_CREAT | if seek == 0 { O_TRUNC } else { 0 };
            let fd = posix::open(p, flags, 0o644);
            if fd < 0 {
                pprintln!("dd: failed to open '{p}' for write (err={fd})");
                if in_path.is_some() {
                    posix::close(ifd);
                }
                posix::exit(1);
            }
            fd
        }
        None => 1,
    };

    if skip > 0 {
        let skip_bytes = skip.saturating_mul(bs as u64);
        if posix::lseek(ifd, skip_bytes as i64, SEEK_SET) < 0 {
            let mut trash = vec![0u8; bs.min(65536)];
            let mut rem = skip_bytes;
            while rem > 0 {
                let take = (rem as usize).min(trash.len());
                let n = posix::read(ifd, &mut trash[..take]);
                if n <= 0 {
                    break;
                }
                rem -= n as u64;
            }
        }
    }
    if seek > 0 {
        let seek_bytes = seek.saturating_mul(bs as u64);
        let _ = posix::lseek(ofd, seek_bytes as i64, SEEK_SET);
    }

    let t0 = sys::clock_ns();
    let mut buf = vec![0u8; bs];
    let mut full_in = 0u64;
    let mut part_in = 0u64;
    let mut full_out = 0u64;
    let mut part_out = 0u64;
    let mut total_bytes = 0u64;
    let mut blocks_done = 0u64;

    loop {
        if let Some(lim) = count {
            if blocks_done >= lim {
                break;
            }
        }
        let mut got = 0usize;
        while got < bs {
            let chunk = (bs - got).min(262_144);
            let n = posix::read(ifd, &mut buf[got..got + chunk]);
            if n < 0 {
                pprintln!("dd: read error ({n})");
                posix::exit(1);
            }
            if n == 0 {
                break;
            }
            got += n as usize;
        }
        if got == 0 {
            break;
        }
        if got == bs {
            full_in += 1;
        } else {
            part_in += 1;
        }
        let w = posix::write(ofd, &buf[..got]);
        if w < 0 {
            pprintln!("dd: write error ({w})");
            posix::exit(1);
        }
        if w as usize == bs {
            full_out += 1;
        } else {
            part_out += 1;
        }
        total_bytes += w as u64;
        blocks_done += 1;
    }

    if in_path.is_some() {
        posix::close(ifd);
    }
    if out_path.is_some() {
        posix::close(ofd);
    }

    if !quiet {
        let elapsed_ms = (sys::clock_ns().saturating_sub(t0) / 1_000_000).max(1);
        let kbps = (total_bytes * 1000) / (elapsed_ms * 1024);
        pprintln!("{full_in}+{part_in} records in");
        pprintln!("{full_out}+{part_out} records out");
        pprintln!(
            "{total_bytes} bytes copied, {}.{:03} s, {kbps} KiB/s",
            elapsed_ms / 1000,
            elapsed_ms % 1000
        );
    }
    posix::exit(0);
}
