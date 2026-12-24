//! File concatenation utility (`/bin/cat`).
//!
//! Copies stdin (when invoked without arguments) or each file path argument in
//! order to stdout. Known limitation: option flags and `-` for stdin are not
//! implemented.

#![no_std]
#![no_main]
extern crate alloc;
use corgos_abi::posix::O_RDONLY;
use libposix::{self as posix, pprintln};

fn cat_fd(fd: i32) {
    let mut buf = alloc::vec![0u8; 32768];
    loop {
        let n = posix::read(fd, &mut buf);
        if n <= 0 {
            break;
        }
        let _ = posix::write(1, &buf[..n as usize]);
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    if args.len() <= 1 {
        cat_fd(0);
        posix::exit(0);
    }
    for path in &args[1..] {
        let fd = posix::open(path, O_RDONLY, 0);
        if fd < 0 {
            pprintln!("cat: cannot open '{path}'");
            posix::exit(1);
        }
        cat_fd(fd);
        posix::close(fd);
    }
    posix::exit(0);
}
