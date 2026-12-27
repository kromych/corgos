//! File and directory removal utility (`/bin/rm [-f] [-d] [-r|-R] <path>...`).
//!
//! Unlinks regular files and symlinks, removes empty directories with `-d`, and
//! recursively removes directory trees with `-r` / `-R` (bounded to depth 64).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;
use corgos_abi::posix::{DIRENTS_LONG_MAX, ENOENT, S_IFDIR, S_IFMT};
use libposix::{self as posix, pprintln};

const MAX_DEPTH: usize = 64;

fn remove_path(path: &str, recursive: bool, dir_ok: bool, force: bool, depth: usize, prefix: usize) -> i32 {
    if prefix + path.len() > 4095 {
        pprintln!("rm: path too long '{path}'");
        return 1;
    }
    if depth > MAX_DEPTH {
        pprintln!("rm: maximum recursion depth exceeded at '{path}'");
        return 1;
    }
    match posix::lstat(path) {
        Err(e) => {
            if force && e == -ENOENT {
                return 0;
            }
            pprintln!("rm: cannot stat '{path}' (err={e})");
            1
        }
        Ok(st) if (st.st_mode & S_IFMT) == S_IFDIR => {
            if recursive {
                // Removing entries changes subsequent offsets. Consume the
                // first page repeatedly and stop on any failed deletion.
                let mut last_first = None;
                loop {
                    let entries = match posix::getdents_checked_from(path, 0) {
                        Ok(entries) => entries,
                        Err(e) => {
                            pprintln!("rm: cannot list '{path}' (err={e})");
                            return 1;
                        }
                    };
                    let mut rc = 0;
                    let mut first = true;
                    for entry in &entries {
                        let Ok(name) = entry.checked_name() else {
                            pprintln!("rm: invalid entry in '{path}'");
                            return 1;
                        };
                        if matches!(name, "." | "..") {
                            continue;
                        }
                        let child = format!("{}/{name}", path.trim_end_matches('/'));
                        if first {
                            if last_first.as_ref() == Some(&child) {
                                pprintln!("rm: no progress in '{path}'");
                                return 1;
                            }
                            last_first = Some(child.clone());
                            first = false;
                        }
                        rc |= remove_path(&child, true, true, force, depth + 1, prefix);
                    }
                    if rc != 0 {
                        return rc;
                    }
                    if entries.len() < DIRENTS_LONG_MAX || first {
                        break;
                    }
                }
            } else if !dir_ok {
                pprintln!("rm: cannot remove '{path}': is a directory");
                return 1;
            }
            let r = posix::rmdir(path);
            if r < 0 && !(force && r == -ENOENT) {
                pprintln!("rm: failed to remove directory '{path}' (err={r})");
                1
            } else {
                0
            }
        }
        Ok(_) => {
            let r = posix::unlink(path);
            if r < 0 && !(force && r == -ENOENT) {
                pprintln!("rm: failed '{path}' (err={r})");
                1
            } else {
                0
            }
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut recursive = false;
    let mut dir_ok = false;
    let mut force = false;
    let mut end_opts = false;
    let mut paths: Vec<&str> = Vec::new();
    for a in args.iter().skip(1) {
        if !end_opts && a == "--" {
            end_opts = true;
        } else if !end_opts && a.starts_with('-') && a.len() > 1 {
            for b in a.bytes().skip(1) {
                match b {
                    b'r' | b'R' => recursive = true,
                    b'd' => dir_ok = true,
                    b'f' => force = true,
                    _ => {
                        pprintln!("rm: unknown option '-{}'", b as char);
                        posix::exit(1);
                    }
                }
            }
        } else {
            paths.push(a.as_str());
        }
    }
    if paths.is_empty() {
        if !force {
            pprintln!("usage: rm [-f] [-d] [-r|-R] <path>...");
            posix::exit(1);
        }
        posix::exit(0);
    }
    let mut code = 0;
    let cwd = posix::getcwd().trim_end_matches('/').len() + 1;
    for p in paths {
        if matches!(p.trim_end_matches('/').rsplit('/').next(), Some("" | "." | "..")) {
            pprintln!("rm: refusing to remove '{p}'");
            code = 1;
            continue;
        }
        let prefix = if p.starts_with('/') { 0 } else { cwd };
        code |= remove_path(p, recursive, dir_ok, force, 0, prefix);
    }
    posix::exit(code);
}
