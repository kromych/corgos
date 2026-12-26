//! Directory listing utility (`/bin/ls [-l] [-a] [path...]`).
//!
//! Plain `ls` lists names (appending `/` to subdirectories); `ls -l` shows UNIX mode bits,
//! link count, owner, group, size, and name.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::perm::format_mode_string;
use corgos_abi::posix::{PosixStat, S_IFDIR, S_IFMT};
use corgos_elf_posix::auth::{
    find_group_by_gid, find_user_by_uid, parse_group, parse_passwd, GroupEntry, PasswdEntry,
};
use libposix::{self as posix, pprintln};

fn print_long_entry(
    name: &str,
    st: &PosixStat,
    users: &[PasswdEntry],
    groups: &[GroupEntry],
) {
    let mbytes = format_mode_string(st.st_mode);
    let mode_s = core::str::from_utf8(&mbytes).unwrap_or("----------");
    let uid_fallback = format!("{}", st.st_uid);
    let gid_fallback = format!("{}", st.st_gid);
    let uname = find_user_by_uid(users, st.st_uid)
        .map(|u| u.name.as_str())
        .unwrap_or(&uid_fallback);
    let gname = find_group_by_gid(groups, st.st_gid)
        .map(|g| g.name.as_str())
        .unwrap_or(&gid_fallback);
    let suffix = if (st.st_mode & S_IFMT) == S_IFDIR { "/" } else { "" };
    pprintln!(
        "{mode_s} {:>2} {:<8} {:<8} {:>9} {name}{suffix}",
        st.st_nlink,
        uname,
        gname,
        st.st_size
    );
}

fn join_path(base: &str, name: &str) -> String {
    if base == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", base.trim_end_matches('/'))
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut long_fmt = false;
    let mut show_all = false;
    let mut paths: Vec<&str> = Vec::new();
    for a in args.iter().skip(1) {
        if a.starts_with('-') && a.len() > 1 {
            for ch in a.bytes().skip(1) {
                match ch {
                    b'l' => long_fmt = true,
                    b'a' => show_all = true,
                    _ => {}
                }
            }
        } else {
            paths.push(a.as_str());
        }
    }
    if paths.is_empty() {
        paths.push(".");
    }

    let (users, groups) = if long_fmt {
        let u = posix::read_file_to_string("/etc/passwd")
            .map(|s| parse_passwd(&s))
            .unwrap_or_default();
        let g = posix::read_file_to_string("/etc/group")
            .map(|s| parse_group(&s))
            .unwrap_or_default();
        (u, g)
    } else {
        (Vec::new(), Vec::new())
    };

    let mut exit_code = 0;
    for path in paths {
        if let Ok(st) = posix::lstat(path) {
            if (st.st_mode & S_IFMT) != S_IFDIR {
                if long_fmt {
                    print_long_entry(path, &st, &users, &groups);
                } else {
                    pprintln!("{path}");
                }
                continue;
            }
        }
        match posix::getdents(path) {
            Ok(ents) => {
                for e in ents {
                    let name =
                        core::str::from_utf8(&e.d_name[..e.d_namlen as usize]).unwrap_or("?");
                    if !show_all && name.starts_with('.') && (long_fmt || (name != "." && name != "..")) {
                        continue;
                    }
                    if long_fmt {
                        let full = join_path(path, name);
                        let st = posix::lstat(&full).unwrap_or_default();
                        print_long_entry(name, &st, &users, &groups);
                    } else {
                        let tag = if e.d_type == 2 { "/" } else { "" };
                        pprintln!("{name}{tag}");
                    }
                }
            }
            Err(e) => {
                pprintln!("ls: cannot list '{path}' (err={e})");
                exit_code = 1;
            }
        }
    }
    posix::exit(exit_code);
}
