//! Directory tree visualization utility (`/bin/tree`).
//!
//! Recursively lists a directory hierarchy with ASCII branch connectors and
//! prints total directory and file counts. Supports `-L <depth>` (max depth),
//! `-d` (directories only), and `-a` (include dot-files).
//!
//! Limitations: uses `lstat` so symlinks are not followed; maximum recursion
//! depth is capped at 32.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{S_IFDIR, S_IFMT};
use libposix::{self as posix, pprintln};

struct TreeOpts {
    max_depth: usize,
    dirs_only: bool,
    show_hidden: bool,
}

struct TreeCounts {
    dirs: usize,
    files: usize,
}

fn walk_tree(path: &str, prefix: &str, depth: usize, opts: &TreeOpts, counts: &mut TreeCounts) {
    if depth >= opts.max_depth {
        return;
    }
    let Ok(ents) = posix::getdents(path) else {
        return;
    };
    let mut items: Vec<(String, bool)> = Vec::new();
    for e in ents {
        let name = core::str::from_utf8(&e.d_name[..e.d_namlen as usize]).unwrap_or("");
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        if !opts.show_hidden && name.starts_with('.') {
            continue;
        }
        let child = if path == "/" {
            format!("/{name}")
        } else {
            format!("{path}/{name}")
        };
        let is_dir = e.d_type == 2
            || posix::lstat(&child).is_ok_and(|st| (st.st_mode & S_IFMT) == S_IFDIR);
        if opts.dirs_only && !is_dir {
            continue;
        }
        items.push((String::from(name), is_dir));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));

    let total = items.len();
    for (idx, (name, is_dir)) in items.into_iter().enumerate() {
        let is_last = idx + 1 == total;
        let conn = if is_last { "`-- " } else { "|-- " };
        let slash = if is_dir { "/" } else { "" };
        pprintln!("{prefix}{conn}{name}{slash}");
        if is_dir {
            counts.dirs += 1;
            let child = if path == "/" {
                format!("/{name}")
            } else {
                format!("{path}/{name}")
            };
            let next_prefix = format!("{prefix}{}", if is_last { "    " } else { "|   " });
            walk_tree(&child, &next_prefix, depth + 1, opts, counts);
        } else {
            counts.files += 1;
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut opts = TreeOpts {
        max_depth: 32,
        dirs_only: false,
        show_hidden: false,
    };
    let mut root = ".";
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-L" if i + 1 < args.len() => {
                opts.max_depth = args[i + 1].parse::<usize>().unwrap_or(32).min(32);
                i += 2;
            }
            "-d" => {
                opts.dirs_only = true;
                i += 1;
            }
            "-a" => {
                opts.show_hidden = true;
                i += 1;
            }
            s if !s.starts_with('-') => {
                root = s;
                i += 1;
            }
            _ => i += 1,
        }
    }

    pprintln!("{root}");
    let mut counts = TreeCounts { dirs: 0, files: 0 };
    walk_tree(root, "", 0, &opts, &mut counts);
    pprintln!("\n{} directories, {} files", counts.dirs, counts.files);
    posix::exit(0);
}
