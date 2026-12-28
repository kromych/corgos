//! File concatenation utility (`/bin/cat`).
//!
//! Copies stdin (when invoked without arguments) or each file path argument in
//! order to stdout. Known limitation: option flags and `-` for stdin are not
//! implemented.

#![no_std]
#![no_main]
extern crate alloc;
use alloc::format;
use corgos_abi::posix::{EINTR, EPIPE, O_RDONLY, SIGPIPE};
use corgos_apps::blocking_io::{read, write_all};
use libposix as posix;

fn fail(message: &str) -> i32 {
    let _ = write_all(2, message.as_bytes());
    1
}

fn copy(fd: i32, name: &str, buf: &mut [u8]) -> i32 {
    loop {
        let n = match read(fd, buf) {
            Ok(0) => return 0,
            Ok(n) => n,
            Err(e) => return fail(&format!("cat: cannot read '{name}' (err={e})\n")),
        };
        if let Err(e) = write_all(1, &buf[..n]) {
            if e == -EPIPE {
                return 128 + SIGPIPE;
            }
            return fail(&format!("cat: write error (err={e})\n"));
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut buf = alloc::vec![0u8; 32768];
    if args.len() <= 1 {
        posix::exit(copy(0, "stdin", &mut buf));
    }
    for path in &args[1..] {
        let mut fd = posix::open(path, O_RDONLY, 0);
        while fd == -EINTR {
            fd = posix::open(path, O_RDONLY, 0);
        }
        if fd < 0 {
            posix::exit(fail(&format!("cat: cannot open '{path}'\n")));
        }
        let status = copy(fd, path, &mut buf);
        let rc = posix::close(fd);
        if status != 0 {
            posix::exit(status);
        }
        if rc < 0 {
            posix::exit(fail(&format!("cat: cannot close '{path}' (err={rc})\n")));
        }
    }
    posix::exit(0);
}
