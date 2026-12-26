//! Print real and effective user and group identity (`/bin/id`).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use corgos_elf_posix::auth::{find_group_by_gid, find_user_by_uid, parse_group, parse_passwd};
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_arg0: u64) -> ! {
    let uid = posix::getuid();
    let gid = posix::getgid();
    let euid = posix::geteuid();
    let egid = posix::getegid();

    let users = posix::read_file_to_string("/etc/passwd")
        .map(|s| parse_passwd(&s))
        .unwrap_or_default();
    let groups = posix::read_file_to_string("/etc/group")
        .map(|s| parse_group(&s))
        .unwrap_or_default();

    let uname = find_user_by_uid(&users, uid)
        .map(|u| u.name.as_str())
        .unwrap_or("unknown");
    let gname = find_group_by_gid(&groups, gid)
        .map(|g| g.name.as_str())
        .unwrap_or("unknown");

    let mut line = format!("uid={uid}({uname}) gid={gid}({gname})");
    if euid != uid {
        let euname = find_user_by_uid(&users, euid)
            .map(|u| u.name.as_str())
            .unwrap_or("unknown");
        line.push_str(&format!(" euid={euid}({euname})"));
    }
    if egid != gid {
        let egname = find_group_by_gid(&groups, egid)
            .map(|g| g.name.as_str())
            .unwrap_or("unknown");
        line.push_str(&format!(" egid={egid}({egname})"));
    }
    pprintln!("{line}");
    posix::exit(0);
}
