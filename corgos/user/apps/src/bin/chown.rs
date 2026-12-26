//! Change file owner and group (`/bin/chown [-h] <user|uid>[:<group|gid>] <path>...`).

#![no_std]
#![no_main]

extern crate alloc;

use corgos_elf_posix::auth::{find_group_by_name, find_user_by_name, parse_group, parse_passwd};
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut idx = 1usize;
    let mut nofollow = false;
    if args.get(idx).map(|s| s.as_str()) == Some("-h") {
        nofollow = true;
        idx += 1;
    }
    if idx + 1 >= args.len() {
        pprintln!("usage: chown [-h] <user|uid>[:<group|gid>] <path>...");
        posix::exit(1);
    }
    let spec = &args[idx];
    let users = posix::read_file_to_string("/etc/passwd")
        .map(|s| parse_passwd(&s))
        .unwrap_or_default();
    let groups = posix::read_file_to_string("/etc/group")
        .map(|s| parse_group(&s))
        .unwrap_or_default();

    let (u_part, g_part) = match spec.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (spec.as_str(), None),
    };
    let uid = if u_part.is_empty() {
        None
    } else if let Ok(n) = u_part.parse::<u32>() {
        Some(n)
    } else if let Some(u) = find_user_by_name(&users, u_part) {
        Some(u.uid)
    } else {
        pprintln!("chown: unknown user '{u_part}'");
        posix::exit(1);
    };
    let gid = match g_part {
        None | Some("") => None,
        Some(gs) => {
            if let Ok(n) = gs.parse::<u32>() {
                Some(n)
            } else if let Some(g) = find_group_by_name(&groups, gs) {
                Some(g.gid)
            } else {
                pprintln!("chown: unknown group '{gs}'");
                posix::exit(1);
            }
        }
    };

    let mut exit_code = 0;
    for path in &args[idx + 1..] {
        let rc = if nofollow {
            posix::lchown(path, uid, gid)
        } else {
            posix::chown(path, uid, gid)
        };
        if rc < 0 {
            pprintln!("chown: cannot change owner of '{path}' (err={rc})");
            exit_code = 1;
        }
    }
    posix::exit(exit_code);
}
