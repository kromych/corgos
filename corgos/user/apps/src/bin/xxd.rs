//! Hexadecimal dump and reverse binary encoder utility (`/bin/xxd`).
//!
//! Usage:
//!   `xxd [-c cols] [-g group] [-l len] [-s offset] [-p] [-r] [-u] [file]`

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;
use corgos_abi::posix::O_RDONLY;
use corgos_apps::blocking_io::{for_each_line, read, write_all};
use corgos_elf_posix::cli_tools::{format_xxd, reverse_xxd};
use libposix::{self as posix, pprintln};

fn parse_num(s: &str) -> Option<usize> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<usize>().ok()
    }
}

fn fail(reason: &str) -> ! {
    let _ = write_all(2, format!("xxd: {reason}\n").as_bytes());
    posix::exit(1)
}

fn reverse(fd: i32, plain: bool) -> Result<(), i32> {
    let mut out = Vec::with_capacity(8192);
    if plain {
        // Hex byte pairs can straddle both newlines and individual reads.
        let mut high = None;
        let mut buf = [0; 8192];
        loop {
            let n = read(fd, &mut buf)?;
            if n == 0 {
                return Ok(());
            }
            for &b in &buf[..n] {
                if let Some(digit) = (b as char).to_digit(16) {
                    if let Some(h) = high.take() {
                        out.push(h | digit as u8);
                    } else {
                        high = Some((digit as u8) << 4);
                    }
                }
            }
            write_all(1, &out)?;
            out.clear();
        }
    }
    for_each_line(fd, 8 * 1024 * 1024, |line| {
        out.extend_from_slice(&reverse_xxd(line, false));
        if out.len() >= 8192 {
            write_all(1, &out)?;
            out.clear();
        }
        Ok(true)
    })?;
    write_all(1, &out)
}

#[derive(Default)]
struct Dump {
    cols: usize,
    group: usize,
    plain: bool,
    uppercase: bool,
    skip: usize,
    limit: Option<usize>,
}

impl Dump {
    fn render(&self, fd: i32) -> Result<(), i32> {
        let mut buf = [0; 8192];
        let mut skip = self.skip;
        while skip > 0 {
            let take = skip.min(buf.len());
            let n = read(fd, &mut buf[..take])?;
            if n == 0 {
                return Ok(());
            }
            skip -= n;
        }
        let mut at = self.skip as u64;
        let mut left = self.limit.unwrap_or(usize::MAX);
        let row = if self.plain { 30 } else { self.cols };
        let mut kept = 0;
        loop {
            let end = kept + left.min(buf.len() - kept);
            let n = if left == 0 {
                0
            } else {
                read(fd, &mut buf[kept..end])?
            };
            left -= n;
            let total = kept + n;
            let take = if n == 0 { total } else { total - total % row };
            if take > 0 {
                let text = format_xxd(
                    &buf[..take],
                    at,
                    self.cols,
                    self.group,
                    self.plain,
                    self.uppercase,
                );
                write_all(1, text.as_bytes())?;
                at += take as u64;
            }
            if n == 0 {
                return Ok(());
            }
            buf.copy_within(take..total, 0);
            kept = total - take;
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut dump = Dump {
        cols: 16,
        group: 2,
        ..Default::default()
    };
    let mut revert = false;
    let mut path = None;
    let mut args = args.iter().skip(1).map(|a| a.as_str());
    while let Some(arg) = args.next() {
        match arg {
            "-h" | "--help" => {
                pprintln!(
                    "usage: xxd [-c cols] [-g group] [-l len] [-s offset] [-p] [-r] [-u] [file]"
                );
                posix::exit(0);
            }
            "-c" | "-g" | "-l" | "-s" => {
                let n = args
                    .next()
                    .and_then(parse_num)
                    .unwrap_or_else(|| fail("expected a number"));
                match arg {
                    "-c" if (1..=256).contains(&n) => dump.cols = n,
                    "-g" if n <= 64 => dump.group = n,
                    "-l" => dump.limit = Some(n),
                    "-s" => dump.skip = n,
                    _ => fail("column or group size out of range"),
                }
            }
            "-p" | "-ps" | "-plain" => dump.plain = true,
            "-r" | "-revert" => revert = true,
            "-u" => dump.uppercase = true,
            p if path.is_none() && (p == "-" || !p.starts_with('-')) => path = Some(p),
            _ => fail(&format!("unexpected argument '{arg}'")),
        }
    }
    let file = path.filter(|p| *p != "-");
    let fd = file.map_or(0, |p| posix::open(p, O_RDONLY, 0));
    if fd < 0 {
        fail(&format!("cannot open input ({fd})"));
    }
    let result = if revert {
        reverse(fd, dump.plain)
    } else {
        dump.render(fd)
    };
    if file.is_some() && posix::close(fd) < 0 {
        fail("close failed");
    }
    if let Err(e) = result {
        fail(&format!("conversion failed ({e})"));
    }
    posix::exit(0);
}
