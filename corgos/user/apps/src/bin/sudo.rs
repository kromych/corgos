//! Execute one command as root. posixd authorizes the real caller and loads
//! the command into a fresh address space without a reusable credential.

#![no_std]
#![no_main]

use corgos_abi::posix::{EACCES, EAGAIN, EINTR, ENOENT, ENOTTY, EPERM};
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let argv = posix::read_args(arg0);
    let separator = argv.get(1).is_some_and(|s| s == "--");
    let args = argv.get(if separator { 2 } else { 1 }..).unwrap_or_default();
    if args.first().is_none_or(|cmd| cmd.is_empty() || (!separator && cmd.starts_with('-'))) {
        pprintln!("usage: sudo [--] command [args...]");
        posix::exit(1);
    }
    let err = -posix::sudo_exec(args);
    let status = match err {
        EPERM | EACCES => {
            pprintln!("sudo: permission denied");
            1
        }
        ENOTTY => {
            pprintln!("sudo: a terminal is required for authentication");
            1
        }
        EAGAIN => {
            pprintln!("sudo: try again later");
            1
        }
        EINTR => 1,
        ENOENT => {
            pprintln!("sudo: command not found");
            127
        }
        _ => {
            pprintln!("sudo: cannot execute command (errno={err})");
            126
        }
    };
    posix::exit(status);
}
