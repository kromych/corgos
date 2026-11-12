//! Directory creation utility (`/bin/mkdir`).
//!
//! Creates each path argument as a directory with mode `0755`. Known
//! limitation: flags such as `-p` and `-m` are not supported.

#![no_std]
#![no_main]
extern crate alloc;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    for p in args.iter().skip(1) {
        let rc = posix::mkdir(p, 0o755);
        if rc < 0 {
            pprintln!("mkdir: failed '{p}' (err={rc})");
            posix::exit(1);
        }
    }
    posix::exit(0);
}
