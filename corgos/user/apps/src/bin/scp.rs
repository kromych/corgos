//! Legacy OpenSSH `scp` protocol endpoint (`/bin/scp`).
//!
//! Implements the server-side sink (`scp -t <target>`) and source
//! (`scp -f <source>`) wire protocol used by `scp -O`, supporting `-r`
//! recursive directory transfer, `-d` directory target validation, and `-p`
//! timestamp headers over 64 KiB buffered I/O.
//!
//! Limitations: client-side remote invocation (`scp local user@host:dst`) is
//! not implemented; file mode updates honor permissions via `chmod`, while
//! `T` timestamp records are acknowledged without modifying mtime/atime.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{EAGAIN, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY, POLLOUT, PollFd, S_IFDIR, S_IFMT};
use libposix as posix;

const BUF_CAP: usize = 262_144;

fn write_all(fd: i32, data: &[u8]) -> bool {
    let mut off = 0usize;
    while off < data.len() {
        let n = posix::write(fd, &data[off..]);
        if n > 0 {
            off += n as usize;
        } else if n == -EAGAIN as isize {
            let mut pfd = [PollFd {
                fd,
                events: POLLOUT,
                revents: 0,
            }];
            let _ = posix::poll_timeout(&mut pfd, 50);
        } else {
            return false;
        }
    }
    true
}

fn send_ok() -> bool {
    write_all(1, &[0u8])
}

fn send_err(msg: &str) {
    let line = format!("\x01scp: {msg}\n");
    let _ = write_all(1, line.as_bytes());
}

struct StdinReader {
    buf: Vec<u8>,
    pos: usize,
    len: usize,
}

impl StdinReader {
    fn new() -> Self {
        Self {
            buf: vec![0u8; BUF_CAP],
            pos: 0,
            len: 0,
        }
    }

    fn fill(&mut self) -> bool {
        if self.pos < self.len {
            return true;
        }
        let n = posix::read(0, &mut self.buf);
        if n <= 0 {
            self.pos = 0;
            self.len = 0;
            return false;
        }
        self.pos = 0;
        self.len = n as usize;
        true
    }

    fn read_byte(&mut self) -> Option<u8> {
        if !self.fill() {
            return None;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Some(b)
    }

    fn read_line(&mut self) -> Option<String> {
        let mut out = Vec::new();
        loop {
            let b = self.read_byte()?;
            if b == b'\n' {
                break;
            }
            if b != b'\r' {
                out.push(b);
            }
            if out.len() > 8192 {
                return None;
            }
        }
        Some(String::from(core::str::from_utf8(&out).unwrap_or("")))
    }

    fn read_exact_to_fd(&mut self, dst_fd: i32, mut rem: u64) -> bool {
        let mut stage = vec![0u8; BUF_CAP];
        let mut staged = 0usize;
        while rem > 0 {
            if !self.fill() {
                return false;
            }
            let avail = self.len - self.pos;
            let take = (rem as usize).min(avail);
            if staged == 0 && (take >= BUF_CAP || take as u64 == rem) {
                if !write_all(dst_fd, &self.buf[self.pos..self.pos + take]) {
                    return false;
                }
                self.pos += take;
                rem -= take as u64;
                continue;
            }
            let space = BUF_CAP - staged;
            let copy = take.min(space);
            stage[staged..staged + copy].copy_from_slice(&self.buf[self.pos..self.pos + copy]);
            staged += copy;
            self.pos += copy;
            rem -= copy as u64;
            if staged == BUF_CAP || rem == 0 {
                if !write_all(dst_fd, &stage[..staged]) {
                    return false;
                }
                staged = 0;
            }
        }
        staged == 0 || write_all(dst_fd, &stage[..staged])
    }
}

fn read_ack(rd: &mut StdinReader) -> bool {
    let Some(code) = rd.read_byte() else {
        return false;
    };
    if code == 0 {
        return true;
    }
    if code == 1 || code == 2 {
        let _ = rd.read_line();
    }
    false
}

fn join_path(base: &str, name: &str) -> String {
    if base.ends_with('/') {
        format!("{base}{name}")
    } else {
        format!("{base}/{name}")
    }
}

fn is_dir_path(path: &str) -> bool {
    posix::stat(path)
        .map(|st| (st.st_mode & S_IFMT) == S_IFDIR)
        .unwrap_or(false)
}

fn run_sink(target: &str, must_be_dir: bool) -> i32 {
    let target_is_dir = is_dir_path(target);
    if must_be_dir && !target_is_dir {
        send_err("target is not a directory");
        return 1;
    }
    if !send_ok() {
        return 1;
    }

    let mut rd = StdinReader::new();
    let mut dir_stack: Vec<String> = vec![String::from(target)];
    let mut dir_is_dir_stack: Vec<bool> = vec![target_is_dir];

    while let Some(line) = rd.read_line() {
        let bytes = line.as_bytes();
        if bytes.is_empty() {
            continue;
        }
        match bytes[0] {
            b'T' => {
                if !send_ok() {
                    return 1;
                }
            }
            b'E' => {
                if dir_stack.len() > 1 {
                    dir_stack.pop();
                    dir_is_dir_stack.pop();
                }
                if !send_ok() {
                    return 1;
                }
            }
            b'D' => {
                let mut parts = line[1..].splitn(3, ' ');
                let mode_str = parts.next().unwrap_or("0755");
                let _size = parts.next().unwrap_or("0");
                let name = parts.next().unwrap_or("");
                if name.is_empty() || name.contains('/') || name == ".." {
                    send_err("invalid directory name");
                    return 1;
                }
                let mode = u32::from_str_radix(mode_str, 8).unwrap_or(0o755);
                let cur_base = dir_stack.last().map_or(target, String::as_str);
                let cur_is_dir = *dir_is_dir_stack.last().unwrap_or(&false);
                let new_dir = if cur_is_dir {
                    join_path(cur_base, name)
                } else {
                    String::from(cur_base)
                };
                if !is_dir_path(&new_dir) && posix::mkdir(&new_dir, mode) < 0 {
                    send_err("mkdir failed");
                    return 1;
                }
                dir_stack.push(new_dir);
                dir_is_dir_stack.push(true);
                if !send_ok() {
                    return 1;
                }
            }
            b'C' => {
                let mut parts = line[1..].splitn(3, ' ');
                let mode_str = parts.next().unwrap_or("0644");
                let size_str = parts.next().unwrap_or("0");
                let name = parts.next().unwrap_or("");
                if name.is_empty() || name.contains('/') || name == ".." {
                    send_err("invalid filename");
                    return 1;
                }
                let mode = u32::from_str_radix(mode_str, 8).unwrap_or(0o644);
                let Ok(size) = size_str.parse::<u64>() else {
                    send_err("invalid size");
                    return 1;
                };
                let cur_base = dir_stack.last().map_or(target, String::as_str);
                let cur_is_dir = *dir_is_dir_stack.last().unwrap_or(&false);
                let dst_path = if cur_is_dir {
                    join_path(cur_base, name)
                } else {
                    String::from(cur_base)
                };
                let fd = posix::open(&dst_path, O_WRONLY | O_CREAT | O_TRUNC, mode);
                if fd < 0 {
                    send_err("cannot open destination file");
                    return 1;
                }
                if !send_ok() {
                    posix::close(fd);
                    return 1;
                }
                let ok = rd.read_exact_to_fd(fd, size);
                posix::close(fd);
                if !ok {
                    send_err("write failed");
                    return 1;
                }
                // Consume client's trailing status byte for this file.
                let _ = read_ack(&mut rd);
                if !send_ok() {
                    return 1;
                }
            }
            0x01 | 0x02 => return 1,
            _ => {
                send_err("protocol error");
                return 1;
            }
        }
    }
    0
}

fn send_source_path(path: &str, recursive: bool, rd: &mut StdinReader, buf: &mut [u8]) -> i32 {
    let Ok(st) = posix::stat(path) else {
        send_err("no such file or directory");
        return 1;
    };
    let name = path.rsplit('/').find(|s| !s.is_empty()).unwrap_or("file");
    if (st.st_mode & S_IFMT) == S_IFDIR {
        if !recursive {
            send_err("not a regular file");
            return 1;
        }
        let mode = st.st_mode & 0o7777;
        let hdr = format!("D{:04o} 0 {name}\n", if mode == 0 { 0o755 } else { mode });
        if !write_all(1, hdr.as_bytes()) || !read_ack(rd) {
            return 1;
        }
        if let Ok(ents) = posix::getdents(path) {
            for e in ents {
                let ename = core::str::from_utf8(&e.d_name[..e.d_namlen as usize]).unwrap_or("");
                if ename.is_empty() || ename == "." || ename == ".." {
                    continue;
                }
                let child = join_path(path, ename);
                let rc = send_source_path(&child, true, rd, buf);
                if rc != 0 {
                    return rc;
                }
            }
        }
        if !write_all(1, b"E\n") || !read_ack(rd) {
            return 1;
        }
        return 0;
    }

    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        send_err("cannot open source file");
        return 1;
    }
    let mode = st.st_mode & 0o7777;
    let size = st.st_size.max(0) as u64;
    let hdr = format!("C{:04o} {size} {name}\n", if mode == 0 { 0o644 } else { mode });
    if !write_all(1, hdr.as_bytes()) || !read_ack(rd) {
        posix::close(fd);
        return 1;
    }
    let mut rem = size;
    while rem > 0 {
        let want = (rem as usize).min(buf.len());
        let n = posix::read(fd, &mut buf[..want]);
        if n <= 0 {
            // Pad with zeros if the file shrank concurrently so protocol framing stays intact.
            let zeros = vec![0u8; want];
            let _ = write_all(1, &zeros);
            rem -= want as u64;
            continue;
        }
        if !write_all(1, &buf[..n as usize]) {
            posix::close(fd);
            return 1;
        }
        rem -= n as u64;
    }
    posix::close(fd);
    if !send_ok() || !read_ack(rd) {
        return 1;
    }
    0
}

fn run_source(paths: &[String], recursive: bool) -> i32 {
    let mut rd = StdinReader::new();
    if !read_ack(&mut rd) {
        return 1;
    }
    let mut buf = vec![0u8; BUF_CAP];
    for p in paths {
        let rc = send_source_path(p, recursive, &mut rd, &mut buf);
        if rc != 0 {
            return rc;
        }
    }
    0
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut sink = false;
    let mut source = false;
    let mut recursive = false;
    let mut must_be_dir = false;
    let mut paths: Vec<String> = Vec::new();

    for a in args.iter().skip(1) {
        if a.starts_with('-') && a.len() > 1 && paths.is_empty() {
            for ch in a.bytes().skip(1) {
                match ch {
                    b't' => sink = true,
                    b'f' => source = true,
                    b'r' => recursive = true,
                    b'd' => must_be_dir = true,
                    b'p' | b'v' | b'q' => {}
                    _ => {}
                }
            }
        } else {
            paths.push(a.clone());
        }
    }

    let rc = if sink {
        let target = paths.first().map_or(".", String::as_str);
        run_sink(target, must_be_dir)
    } else if source {
        run_source(&paths, recursive)
    } else {
        send_err("usage: scp (-t | -f) [-r] [-d] [-p] path");
        1
    };
    let _ = posix::sync();
    posix::exit(rc);
}
