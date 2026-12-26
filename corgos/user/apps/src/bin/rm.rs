//! File and directory removal utility (`/bin/rm [-f] [-d] [-r|-R] <path>...`).
//!
//! Unlinks regular files and symlinks, removes empty directories with `-d`, and
//! recursively removes directory trees with `-r` / `-R` (bounded to depth 64).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{ENOENT, S_IFDIR, S_IFMT};
use libposix::{self as posix, pprintln};

const MAX_DEPTH: usize = 64;

fn remove_path(path: &str, recursive: bool, dir_ok: bool, force: bool, depth: usize) -> i32 {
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
                if let Ok(ents) = posix::getdents(path) {
                    let mut rc = 0;
                    for e in ents {
                        let name =
                            core::str::from_utf8(&e.d_name[..e.d_namlen as usize]).unwrap_or("");
                        if name.is_empty() || name == "." || name == ".." {
                            continue;
                        }
                        let child: String = if path == "/" {
                            format!("/{name}")
                        } else {
                            format!("{}/{name}", path.trim_end_matches('/'))
                        };
                        rc |= remove_path(&child, true, true, force, depth + 1);
                    }
                    if rc != 0 && !force {
                        return rc;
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
    for p in paths {
        if p == "/" || p == "." || p == ".." {
            pprintln!("rm: refusing to remove '{p}'");
            code = 1;
            continue;
        }
        code |= remove_path(p, recursive, dir_ok, force, 0);
    }
    posix::exit(code);
}
