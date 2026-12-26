//! Hexadecimal dump and reverse binary encoder utility (`/bin/xxd`).
//!
//! Usage:
//!   `xxd [-c cols] [-g group] [-l len] [-s offset] [-p] [-r] [-u] [file]`

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::O_RDONLY;
use corgos_elf_posix::cli_tools::{format_xxd, reverse_xxd};
use libposix::{self as posix, pprintln};

fn parse_num(s: &str) -> Option<usize> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<usize>().ok()
    }
}

fn read_all_fd(fd: i32, limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = posix::read(fd, &mut buf);
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
        if out.len() >= limit {
            break;
        }
    }
    out
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut cols: usize = 16;
    let mut group: usize = 2;
    let mut max_len: Option<usize> = None;
    let mut seek_off: usize = 0;
    let mut plain = false;
    let mut reverse = false;
    let mut uppercase = false;
    let mut path: Option<String> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                pprintln!("usage: xxd [-c cols] [-g group] [-l len] [-s offset] [-p] [-r] [-u] [file]");
                posix::exit(0);
            }
            "-c" if i + 1 < args.len() => {
                cols = parse_num(&args[i + 1]).unwrap_or(16).clamp(1, 256);
                i += 2;
            }
            "-g" if i + 1 < args.len() => {
                group = parse_num(&args[i + 1]).unwrap_or(2).clamp(0, 64);
                i += 2;
            }
            "-l" if i + 1 < args.len() => {
                max_len = parse_num(&args[i + 1]);
                i += 2;
            }
            "-s" if i + 1 < args.len() => {
                seek_off = parse_num(&args[i + 1]).unwrap_or(0);
                i += 2;
            }
            "-p" | "-ps" | "-plain" => {
                plain = true;
                i += 1;
            }
            "-r" | "-revert" => {
                reverse = true;
                i += 1;
            }
            "-u" => {
                uppercase = true;
                i += 1;
            }
            other if !other.starts_with('-') => {
                path = Some(String::from(other));
                i += 1;
            }
            other => {
                pprintln!("xxd: unknown option '{other}'");
                posix::exit(1);
            }
        }
    }

    let raw = if let Some(ref p) = path {
        let fd = posix::open(p, O_RDONLY, 0);
        if fd < 0 {
            pprintln!("xxd: cannot open '{p}' (err={fd})");
            posix::exit(1);
        }
        let data = read_all_fd(fd, 8 * 1024 * 1024);
        posix::close(fd);
        data
    } else {
        read_all_fd(0, 8 * 1024 * 1024)
    };

    if reverse {
        let text = core::str::from_utf8(&raw).unwrap_or("");
        let decoded = reverse_xxd(text, plain);
        let mut off = 0usize;
        while off < decoded.len() {
            let take = (decoded.len() - off).min(65536);
            let n = posix::write(1, &decoded[off..off + take]);
            if n <= 0 {
                break;
            }
            off += n as usize;
        }
        posix::exit(0);
    }

    let start = seek_off.min(raw.len());
    let end = match max_len {
        Some(l) => start.saturating_add(l).min(raw.len()),
        None => raw.len(),
    };
    let rendered = format_xxd(&raw[start..end], start as u64, cols, group, plain, uppercase);
    let bytes = rendered.as_bytes();
    let mut off = 0usize;
    while off < bytes.len() {
        let take = (bytes.len() - off).min(65536);
        let n = posix::write(1, &bytes[off..off + take]);
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
    posix::exit(0);
}
