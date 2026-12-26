//! Update a user's hashed password in `/etc/shadow` via `posixd` (`/bin/passwd`).
//!
//! Root may update any account; non-root users may update only their own account after
//! supplying their current password. Direct read/write access to `/etc/shadow` is never required.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use corgos_elf_posix::auth::{find_user_by_uid, parse_passwd};
use libposix::{self as posix, pprint, pprintln};

fn read_secret_line(prompt: &str) -> String {
    pprint!("{prompt}");
    let is_tty = posix::isatty(0);
    if is_tty {
        let _ = posix::set_tty_mode(0, false, false);
    }
    let mut out = String::new();
    let mut b = [0u8; 1];
    loop {
        let n = posix::read(0, &mut b);
        if n <= 0 {
            break;
        }
        if b[0] == b'\r' || b[0] == b'\n' {
            break;
        }
        if (b[0] == 0x7F || b[0] == 0x08) && !out.is_empty() {
            out.pop();
            continue;
        }
        if b[0] >= 0x20 && out.len() < 256 {
            out.push(b[0] as char);
        }
    }
    if is_tty {
        let _ = posix::set_tty_mode(0, true, true);
    }
    pprintln!("");
    out
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let euid = posix::geteuid();
    let users = posix::read_file_to_string("/etc/passwd")
        .map(|s| parse_passwd(&s))
        .unwrap_or_default();

    let target = if let Some(u) = args.get(1) {
        u.clone()
    } else if let Some(u) = find_user_by_uid(&users, euid) {
        u.name.clone()
    } else {
        pprintln!("passwd: unknown caller uid {euid}");
        posix::exit(1);
    };

    let (old_pw, new_pw) = if let Some(arg_pw) = args.get(2) {
        if let Some(arg_new) = args.get(3) {
            (arg_pw.clone(), arg_new.clone())
        } else {
            (String::new(), arg_pw.clone())
        }
    } else {
        let old = if euid != 0 {
            read_secret_line("Current password: ")
        } else {
            String::new()
        };
        let p1 = read_secret_line("New password: ");
        let p2 = read_secret_line("Retype new password: ");
        if p1 != p2 {
            pprintln!("passwd: passwords do not match");
            posix::exit(1);
        }
        (old, p1)
    };

    match posix::auth_passwd(&target, &old_pw, &new_pw) {
        Ok(_) => {
            pprintln!("passwd: password updated for '{target}'");
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("passwd: failed for '{target}' (err={e})");
            posix::exit(1);
        }
    }
}
