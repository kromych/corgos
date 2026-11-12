//! File removal utility (`/bin/rm`).
//!
//! Unlinks each path passed on the command line. Known limitation: flags such
//! as `-r` and `-f` are not supported.

#![no_std]
#![no_main]
extern crate alloc;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    for p in args.iter().skip(1) {
        let rc = posix::unlink(p);
        if rc < 0 {
            pprintln!("rm: failed '{p}' (err={rc})");
            posix::exit(1);
        }
    }
    posix::exit(0);
}
