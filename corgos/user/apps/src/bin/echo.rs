//! Argument printing utility (`/bin/echo`).
//!
//! Writes command-line arguments separated by single spaces followed by a
//! newline to stdout. Known limitation: flags such as `-n` and escape sequences
//! are not interpreted.

#![no_std]
#![no_main]
extern crate alloc;
use libposix::{self as posix, pprint, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    for (i, a) in args.iter().skip(1).enumerate() {
        if i > 0 {
            pprint!(" ");
        }
        pprint!("{a}");
    }
    pprintln!();
    posix::exit(0);
}
