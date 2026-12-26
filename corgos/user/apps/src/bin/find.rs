//! Recursive filesystem search utility (`/bin/find`).
//!
//! Usage:
//!   `find [path...] [-name glob] [-iname glob] [-type f|d|l] [-maxdepth N] [-mindepth N] [-size [+-]N[c|k|M]] [-user u] [-perm mode] [-print]`

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{PosixStat, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
use corgos_elf_posix::auth::{find_user_by_name, parse_passwd};
use corgos_elf_posix::cli_tools::glob_match;
use libposix::{self as posix, pprintln};

const MAX_TRAVERSE_DEPTH: usize = 64;

#[derive(Clone, Copy)]
enum SizeCmp {
    Exact(u64),
    Greater(u64),
    Less(u64),
}

struct FindFilter {
    name_glob: Option<(String, bool)>,
    file_type: Option<u32>,
    max_depth: usize,
    min_depth: usize,
    size_cmp: Option<SizeCmp>,
    uid: Option<u32>,
    perm_mask: Option<u32>,
}

fn parse_size_spec(s: &str) -> Option<SizeCmp> {
    let (cmp, rest) = if let Some(r) = s.strip_prefix('+') {
        (1i8, r)
    } else if let Some(r) = s.strip_prefix('-') {
        (-1i8, r)
    } else {
        (0i8, s)
    };
    if rest.is_empty() {
        return None;
    }
    let last = rest.as_bytes()[rest.len() - 1];
    let (num_s, mult) = match last {
        b'c' | b'b' => (&rest[..rest.len() - 1], 1u64),
        b'k' | b'K' => (&rest[..rest.len() - 1], 1024u64),
        b'm' | b'M' => (&rest[..rest.len() - 1], 1024 * 1024u64),
        _ => (rest, 512u64),
    };
    let n = num_s.parse::<u64>().ok()?.saturating_mul(mult);
    Some(match cmp {
        1 => SizeCmp::Greater(n),
        -1 => SizeCmp::Less(n),
        _ => SizeCmp::Exact(n),
    })
}

fn matches_filter(path: &str, st: &PosixStat, depth: usize, f: &FindFilter) -> bool {
    if depth < f.min_depth {
        return false;
    }
    if let Some(ft) = f.file_type {
        if (st.st_mode & S_IFMT) != ft {
            return false;
        }
    }
    if let Some((ref pat, ci)) = f.name_glob {
        let base = path.trim_end_matches('/').rsplit('/').next().unwrap_or(path);
        let eff_base = if base.is_empty() { "/" } else { base };
        if !glob_match(pat, eff_base, ci) {
            return false;
        }
    }
    if let Some(sc) = f.size_cmp {
        let sz = st.st_size.max(0) as u64;
        let ok = match sc {
            SizeCmp::Exact(n) => sz == n,
            SizeCmp::Greater(n) => sz > n,
            SizeCmp::Less(n) => sz < n,
        };
        if !ok {
            return false;
        }
    }
    if let Some(u) = f.uid {
        if st.st_uid != u {
            return false;
        }
    }
    if let Some(pm) = f.perm_mask {
        if (st.st_mode & 0o7777) != pm {
            return false;
        }
    }
    true
}

fn walk(path: &str, depth: usize, f: &FindFilter) {
    let Ok(st) = posix::lstat(path) else {
        pprintln!("find: cannot stat '{path}'");
        return;
    };
    if matches_filter(path, &st, depth, f) {
        pprintln!("{path}");
    }
    if (st.st_mode & S_IFMT) != S_IFDIR || depth >= f.max_depth || depth >= MAX_TRAVERSE_DEPTH {
        return;
    }
    let Ok(mut ents) = posix::getdents(path) else {
        return;
    };
    ents.sort_by(|a, b| {
        a.d_name[..a.d_namlen as usize].cmp(&b.d_name[..b.d_namlen as usize])
    });
    for e in ents {
        let name = core::str::from_utf8(&e.d_name[..e.d_namlen as usize]).unwrap_or("");
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let child = if path == "/" {
            format!("/{name}")
        } else {
            format!("{}/{name}", path.trim_end_matches('/'))
        };
        walk(&child, depth + 1, f);
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut roots: Vec<String> = Vec::new();
    let mut filter = FindFilter {
        name_glob: None,
        file_type: None,
        max_depth: MAX_TRAVERSE_DEPTH,
        min_depth: 0,
        size_cmp: None,
        uid: None,
        perm_mask: None,
    };

    let mut i = 1usize;
    let mut seen_expr = false;
    while i < args.len() {
        let a = args[i].as_str();
        if !seen_expr && !a.starts_with('-') {
            roots.push(String::from(a));
            i += 1;
            continue;
        }
        seen_expr = true;
        match a {
            "-h" | "--help" => {
                pprintln!("usage: find [path...] [-name glob] [-iname glob] [-type f|d|l] [-maxdepth N] [-mindepth N] [-size [+-]N[c|k|M]] [-user u] [-perm mode]");
                posix::exit(0);
            }
            "-name" if i + 1 < args.len() => {
                filter.name_glob = Some((args[i + 1].clone(), false));
                i += 2;
            }
            "-iname" if i + 1 < args.len() => {
                filter.name_glob = Some((args[i + 1].clone(), true));
                i += 2;
            }
            "-type" if i + 1 < args.len() => {
                filter.file_type = match args[i + 1].as_str() {
                    "f" => Some(S_IFREG),
                    "d" => Some(S_IFDIR),
                    "l" => Some(S_IFLNK),
                    other => {
                        pprintln!("find: unknown -type '{other}' (expected f, d, or l)");
                        posix::exit(1);
                    }
                };
                i += 2;
            }
            "-maxdepth" if i + 1 < args.len() => {
                filter.max_depth = args[i + 1].parse::<usize>().unwrap_or(MAX_TRAVERSE_DEPTH);
                i += 2;
            }
            "-mindepth" if i + 1 < args.len() => {
                filter.min_depth = args[i + 1].parse::<usize>().unwrap_or(0);
                i += 2;
            }
            "-size" if i + 1 < args.len() => {
                match parse_size_spec(&args[i + 1]) {
                    Some(sc) => filter.size_cmp = Some(sc),
                    None => {
                        pprintln!("find: invalid -size '{}'", args[i + 1]);
                        posix::exit(1);
                    }
                }
                i += 2;
            }
            "-user" if i + 1 < args.len() => {
                let spec = &args[i + 1];
                let uid = spec.parse::<u32>().ok().or_else(|| {
                    let pw = posix::read_file_to_string("/etc/passwd").ok()?;
                    let users = parse_passwd(&pw);
                    find_user_by_name(&users, spec).map(|u| u.uid)
                });
                match uid {
                    Some(u) => filter.uid = Some(u),
                    None => {
                        pprintln!("find: unknown user '{spec}'");
                        posix::exit(1);
                    }
                }
                i += 2;
            }
            "-perm" if i + 1 < args.len() => {
                match u32::from_str_radix(&args[i + 1], 8) {
                    Ok(m) => filter.perm_mask = Some(m & 0o7777),
                    Err(_) => {
                        pprintln!("find: invalid octal -perm '{}'", args[i + 1]);
                        posix::exit(1);
                    }
                }
                i += 2;
            }
            "-print" => i += 1,
            other => {
                pprintln!("find: unknown option '{other}'");
                posix::exit(1);
            }
        }
    }

    if roots.is_empty() {
        roots.push(String::from("."));
    }
    for root in &roots {
        walk(root, 0, &filter);
    }
    posix::exit(0);
}
