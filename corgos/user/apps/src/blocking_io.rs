//! Blocking transfers with short-write and pipe backpressure handling.
//! Use in command-line filters or a worker, never on a compositor thread.
use corgos_abi::posix::{
    PollFd, EAGAIN, EBADF, EINTR, EIO, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT,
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

pub fn read(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    transfer(fd, POLLIN, || posix::read(fd, buf))
}

pub fn write_all(fd: i32, mut data: &[u8]) -> Result<(), i32> {
    while !data.is_empty() {
        let n = transfer(fd, POLLOUT, || posix::write(fd, data))?;
        if n == 0 || n > data.len() {
            return Err(-EIO);
        }
        data = &data[n..];
    }
    Ok(())
}
