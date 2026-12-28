//! Blocking transfers with short-write and pipe backpressure handling.
//! Use in command-line filters or a worker, never on a compositor thread.
use corgos_abi::posix::{
    PollFd, EAGAIN, EBADF, EINTR, EIO, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT,
};
use libposix as posix;

mod lines;

/// Stop early when the visitor returns false. Bound a single line, not
/// the total size of a file or a long-running pipeline.
pub fn for_each_line(
    fd: i32,
    limit: usize,
    visit: impl FnMut(&str) -> Result<bool, i32>,
) -> Result<(), i32> {
    lines::scan(|buf| read(fd, buf), limit, visit)
}

/// Visit complete names in a stable directory, including subsequent pages.
pub fn for_each_name(
    path: &str,
    mut visit: impl FnMut(&str) -> Result<bool, i32>,
) -> Result<(), i32> {
    let mut start = 0;
    loop {
        let page = posix::getdents_checked_from(path, start)?;
        for entry in &page {
            let name = entry.checked_name()?;
            if !matches!(name, "." | "..") && !visit(name)? {
                return Ok(());
            }
        }
        if page.len() < corgos_abi::posix::DIRENTS_LONG_MAX {
            return Ok(());
        }
        start += page.len();
    }
}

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

pub fn read_exact(fd: i32, mut buf: &mut [u8]) -> Result<(), i32> {
    while !buf.is_empty() {
        let n = read(fd, buf)?;
        if n == 0 || n > buf.len() {
            return Err(-EIO);
        }
        buf = &mut buf[n..];
    }
    Ok(())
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

/// Close even after a transfer failure and keep the earliest error.
pub fn finish_output(fd: i32, result: Result<(), i32>) -> Result<(), i32> {
    let flushed = result.and_then(|()| {
        let rc = posix::fsync(fd);
        if rc < 0 {
            Err(rc)
        } else {
            Ok(())
        }
    });
    let rc = posix::close(fd);
    flushed.and(if rc < 0 { Err(rc) } else { Ok(()) })
}

pub fn save_png(path: &str, png: &[u8]) -> Result<(), i32> {
    use corgos_abi::posix::{O_CREAT, O_TRUNC, O_WRONLY};
    if png.is_empty() {
        return Err(-EIO);
    }
    let fd = posix::open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
    if fd < 0 {
        return Err(fd);
    }
    finish_output(fd, write_all(fd, png))
}
