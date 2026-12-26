//! Print effective username (`/bin/whoami`).

#![no_std]
#![no_main]

extern crate alloc;

use corgos_elf_posix::auth::{find_user_by_uid, parse_passwd};
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_arg0: u64) -> ! {
    let euid = posix::geteuid();
    let users = posix::read_file_to_string("/etc/passwd")
        .map(|s| parse_passwd(&s))
        .unwrap_or_default();
    if let Some(u) = find_user_by_uid(&users, euid) {
        pprintln!("{}", u.name);
    } else {
        pprintln!("{euid}");
    }
    posix::exit(0);
}
