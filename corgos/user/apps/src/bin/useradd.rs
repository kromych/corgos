//! Create a new local user account, group, shadow entry, and `0700` home directory (`/bin/useradd`).
//!
//! Root-only; delegates atomic account creation to `posixd` (`AUTH_OP_USERADD`).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut home = String::new();
    let mut shell = String::from("/bin/sh");
    let mut password = String::new();
    let mut username = String::new();

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-u" if i + 1 < args.len() => {
                uid = args[i + 1].parse::<u32>().ok();
                i += 2;
            }
            "-g" if i + 1 < args.len() => {
                gid = args[i + 1].parse::<u32>().ok();
                i += 2;
            }
            "-d" if i + 1 < args.len() => {
                home = args[i + 1].clone();
                i += 2;
            }
            "-s" if i + 1 < args.len() => {
                shell = args[i + 1].clone();
                i += 2;
            }
            "-p" if i + 1 < args.len() => {
                password = args[i + 1].clone();
                i += 2;
            }
            "-h" | "--help" => {
                pprintln!("usage: useradd [-u uid] [-g gid] [-d home] [-s shell] [-p password] <username>");
                posix::exit(0);
            }
            other if !other.starts_with('-') => {
                username = String::from(other);
                i += 1;
            }
            other => {
                pprintln!("useradd: unknown option '{other}'");
                posix::exit(1);
            }
        }
    }

    if username.is_empty() {
        pprintln!("usage: useradd [-u uid] [-g gid] [-d home] [-s shell] [-p password] <username>");
        posix::exit(1);
    }

    match posix::auth_useradd(&username, uid, gid, &home, &shell, &password) {
        Ok((new_uid, new_gid)) => {
            pprintln!("created user '{username}' (uid={new_uid}, gid={new_gid})");
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("useradd: failed to create '{username}' (err={e})");
            posix::exit(1);
        }
    }
}
