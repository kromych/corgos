//! File concatenation utility (`/bin/cat`).
//!
//! Copies stdin (when invoked without arguments) or each file path argument in
//! order to stdout. Known limitation: option flags and `-` for stdin are not
//! implemented.

#![no_std]
#![no_main]
extern crate alloc;
use alloc::format;
use corgos_abi::posix::{
    PollFd, EAGAIN, EBADF, EINTR, EIO, EPIPE, O_RDONLY, POLLERR, POLLHUP, POLLIN, POLLNVAL,
    POLLOUT, SIGPIPE,
};
use libposix as posix;

// A full pipe returns EAGAIN even on a blocking descriptor. Retry the
// operation after a hangup too, to drain buffered input or observe EPIPE.
fn transfer(fd: i32, events: i16, mut operation: impl FnMut() -> isize) -> Result<usize, i32> {
    loop {
        let n = operation();
        if n >= 0 {
            return Ok(n as usize);
        }
        if n == -EINTR as isize {
            continue;
        }
        if n != -EAGAIN as isize {
            return Err(n as i32);
        }
        let mut poll = [PollFd {
            fd,
            events,
            revents: 0,
        }];
        let ready = posix::poll_timeout(&mut poll, -1);
        if ready == -EINTR {
            continue;
        }
        if ready < 0 {
            return Err(ready);
        }
        if poll[0].revents & POLLNVAL != 0 {
            return Err(-EBADF);
        }
        if poll[0].revents & (events | POLLHUP | POLLERR) == 0 {
            return Err(-EIO);
        }
    }
}

fn write_all(fd: i32, mut data: &[u8]) -> Result<(), i32> {
    while !data.is_empty() {
        let n = transfer(fd, POLLOUT, || posix::write(fd, data))?;
        if n == 0 || n > data.len() {
            return Err(-EIO);
        }
        data = &data[n..];
    }
    Ok(())
}

fn fail(message: &str) -> i32 {
    let _ = write_all(2, message.as_bytes());
    1
}

fn copy(fd: i32, name: &str, buf: &mut [u8]) -> i32 {
    loop {
        let n = match transfer(fd, POLLIN, || posix::read(fd, buf)) {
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
