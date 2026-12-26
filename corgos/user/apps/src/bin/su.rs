//! Switch user identity and spawn the target user's shell or command (`/bin/su`).
//!
//! Usage: `su [-] [username] [-c <command>]`
//! Root switches without a password; non-root callers authenticate via `posixd` (`AUTH_OP_LOGIN`).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use corgos_elf_posix::auth::{find_user_by_name, parse_passwd};
use libposix::{self as posix, pprint, pprintln};

fn read_password_prompt() -> String {
    pprint!("Password: ");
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
    let mut login_shell = false;
    let mut target_user = String::from("root");
    let mut cmd_arg: Option<String> = None;
    let mut user_set = false;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-" | "-l" => {
                login_shell = true;
                i += 1;
            }
            "-c" if i + 1 < args.len() => {
                cmd_arg = Some(args[i + 1].clone());
                i += 2;
            }
            other if !other.starts_with('-') && !user_set => {
                target_user = String::from(other);
                user_set = true;
                i += 1;
            }
            other => {
                pprintln!("su: invalid argument '{other}'");
                posix::exit(1);
            }
        }
    }

    let password = if posix::geteuid() == 0 {
        String::new()
    } else {
        read_password_prompt()
    };

    if let Err(e) = posix::auth_login(&target_user, &password) {
        pprintln!("su: authentication failure for '{target_user}' (err={e})");
        posix::exit(1);
    }

    let users = posix::read_file_to_string("/etc/passwd")
        .map(|s| parse_passwd(&s))
        .unwrap_or_default();
    let (home, shell) = find_user_by_name(&users, &target_user)
        .map(|u| (u.home.clone(), u.shell.clone()))
        .unwrap_or_else(|| (String::from("/"), String::from("/bin/sh")));

    if login_shell && posix::chdir(&home) < 0 {
        let _ = posix::chdir("/");
    }

    if let Some(ref cmd) = cmd_arg {
        posix::execve(&shell, &["sh", "-c", cmd]);
    } else {
        posix::execve(&shell, &["sh", "--no-rc"]);
    }
    pprintln!("su: failed to execute '{shell}'");
    posix::exit(127);
}
