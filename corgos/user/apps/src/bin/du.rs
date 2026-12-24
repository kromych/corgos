//! Disk usage reporting utility (`/bin/du`).
//!
//! Recursively walks files and directories using `lstat` and `getdents`,
//! reporting cumulative disk usage in KiB (default) or human-readable units
//! (`-h`). Supports `-s` (summary only) and `-a` (include individual files).
//!
//! Limitations: does not deduplicate multiply hard-linked inodes; recursion
//! depth is bounded at 64 levels.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{S_IFDIR, S_IFMT};
use libposix::{self as posix, pprintln};

fn fmt_size(bytes: u64, human: bool) -> String {
    if !human {
        return format!("{}", bytes.div_ceil(1024));
    }
    if bytes >= 1024 * 1024 * 1024 {
        format!("{}.{}G", bytes >> 30, ((bytes >> 20) & 1023) * 10 / 1024)
    } else if bytes >= 1024 * 1024 {
        format!("{}.{}M", bytes >> 20, ((bytes >> 10) & 1023) * 10 / 1024)
    } else if bytes >= 1024 {
        format!("{}K", bytes.div_ceil(1024))
    } else {
        format!("{bytes}B")
    }
}

fn walk_du(path: &str, summary: bool, all_files: bool, human: bool, depth: usize) -> u64 {
    if depth > 64 {
        return 0;
    }
    let Ok(st) = posix::lstat(path) else {
        pprintln!("du: cannot access '{path}'");
        return 0;
    };
    let is_dir = (st.st_mode & S_IFMT) == S_IFDIR;
    if !is_dir {
        let sz = st.st_size.max(0) as u64;
        if depth == 0 || (!summary && all_files) {
            pprintln!("{:<8} {path}", fmt_size(sz, human));
        }
        return sz;
    }

    let mut total = st.st_size.max(0) as u64;
    if let Ok(ents) = posix::getdents(path) {
        for e in ents {
            let name = core::str::from_utf8(&e.d_name[..e.d_namlen as usize]).unwrap_or("");
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            let child = if path == "/" {
                format!("/{name}")
            } else {
                format!("{path}/{name}")
            };
            total = total.saturating_add(walk_du(&child, summary, all_files, human, depth + 1));
        }
    }
    if !summary || depth == 0 {
        pprintln!("{:<8} {path}", fmt_size(total, human));
    }
    total
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut summary = false;
    let mut human = false;
    let mut all_files = false;
    let mut paths: Vec<&str> = Vec::new();

    for a in args.iter().skip(1) {
        if a == "-h" || a == "--human-readable" {
            human = true;
        } else if a == "-s" {
            summary = true;
        } else if a == "-a" {
            all_files = true;
        } else if a == "-sh" || a == "-hs" {
            summary = true;
            human = true;
        } else if !a.starts_with('-') {
            paths.push(a.as_str());
        }
    }
    if paths.is_empty() {
        paths.push(".");
    }
    for p in paths {
        walk_du(p, summary, all_files, human, 0);
    }
    posix::exit(0);
}
