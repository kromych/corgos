//! Terminal session client. posixd hands us two private pipe ends.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use corgos_abi::posix::*;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

const RESIZE_NS: u64 = 250_000_000;

fn start(name: &str) -> Result<(), i32> {
    if !valid_tmux_name(name) {
        return Err(-EINVAL);
    }
    let (ready, notify) = posix::pipe()?;
    let pid = posix::fork();
    if pid == 0 {
        posix::close(ready);
        if posix::dup2(notify, 1) >= 0 {
            posix::close(notify);
            posix::execve("/bin/tmuxd", &["tmuxd", "--serve", name]);
        }
        posix::exit(1);
    }
    posix::close(notify);
    let mut reply = [0; 4];
    let n = if pid > 0 {
        posix::read(ready, &mut reply)
    } else {
        0
    };
    posix::close(ready);
    if pid < 0 {
        return Err(pid);
    }
    if n != 4 {
        return Err(-EIO);
    }
    match i32::from_le_bytes(reply) {
        0 => Ok(()),
        e => Err(e),
    }
}

fn relay(output: i32, input: i32) -> Result<(), i32> {
    let mut size = posix::tty_size(0);
    let (cols, rows) = size.unwrap_or((80, 24));
    // Share subsequent sizes through the pipe's PTY metadata. Keep the
    // entire byte stream raw, including any Ctrl-C or Ctrl-Z in the hello.
    if size.is_some()
        && (posix::pty_set_size(input, cols as u16, rows as u16) < 0
            || posix::set_tty_mode(input, false, false) < 0)
    {
        return Err(-EIO);
    }
    let hello = ((cols as u32) << 16 | rows as u32).to_le_bytes();
    if posix::write(input, &hello) != 4 {
        return Err(-EIO);
    }
    let mut poll = [0, output].map(|fd| PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    });
    let mut buf = [0; 8192];
    let mut next_resize = sys::clock_ns().saturating_add(RESIZE_NS);
    loop {
        let timeout = if let Some(previous) = size {
            let now = sys::clock_ns();
            if now >= next_resize {
                next_resize = now.saturating_add(RESIZE_NS);
                let current = posix::tty_size(0).unwrap_or(previous);
                if current != previous {
                    if posix::pty_set_size(input, current.0 as u16, current.1 as u16) < 0 {
                        return Err(-EIO);
                    }
                    size = Some(current);
                }
            }
            (next_resize - now).div_ceil(1_000_000) as i32
        } else {
            -1
        };
        if posix::poll_timeout(&mut poll, timeout) < 0 {
            return Err(-EIO);
        }
        for (i, p) in poll.iter().enumerate().rev() {
            if p.revents == 0 {
                continue;
            }
            let n = posix::read(p.fd, &mut buf);
            if n <= 0 {
                return if n == 0 { Ok(()) } else { Err(n as i32) };
            }
            let dest = if i == 0 { input } else { 1 };
            if posix::write(dest, &buf[..n as usize]) != n {
                return Err(-EIO);
            }
        }
    }
}

fn run(args: &[String]) -> Result<(), i32> {
    let mut it = args.iter().map(String::as_str).peekable();
    let action = match it.peek() {
        Some(s) if !s.starts_with('-') => it.next().unwrap_or("new"),
        _ => "new",
    };
    let mut name = "0";
    let mut detached = false;
    while let Some(flag) = it.next() {
        match flag {
            "-s" | "-t" => name = it.next().ok_or(-EINVAL)?,
            "-d" => detached = true,
            "-h" | "--help" => {
                usage();
                return Ok(());
            }
            _ => return Err(-EINVAL),
        }
    }
    match action {
        "ls" | "list-sessions" => {
            let (_, _, list) = posix::tmux(TMUX_LIST, "")?;
            if list.is_empty() {
                pprintln!("no sessions");
            } else {
                libposix::pprint!("{list}");
            }
            return Ok(());
        }
        "kill" | "kill-session" => return posix::tmux(TMUX_KILL, name).map(|_| ()),
        "new" | "new-session" => {
            start(name)?;
            if detached || !posix::isatty(0) {
                pprintln!("[detached from {name}]");
                return Ok(());
            }
        }
        "a" | "attach" | "attach-session" => {}
        _ => return Err(-EINVAL),
    }
    let (output, input, _) = posix::tmux(TMUX_ATTACH, name)?;
    let tty = posix::isatty(0);
    if tty && posix::set_tty_mode(0, false, false) < 0 {
        return Err(-ENOTTY);
    }
    let result = relay(output, input);
    if tty {
        posix::set_tty_mode(0, true, true);
    }
    posix::close(input);
    posix::close(output);
    pprintln!("\x1b[0m\x1b[?25h\n[detached from {name}]");
    result
}

fn usage() {
    pprintln!("Usage: tmux [new [-d] [-s NAME] | ls | attach [-t NAME] | kill-session [-t NAME]]");
    pprintln!(
        "Ctrl-B then d detach, c new, g 2x2 grid, G 3x2 grid, n/p next/previous, 0..7 select, & close, Ctrl-B literal"
    );
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    match run(args.get(1..).unwrap_or_default()) {
        Ok(()) => posix::exit(0),
        Err(e) => {
            match -e {
                EEXIST => pprintln!("tmux: session already exists"),
                EBUSY => pprintln!("tmux: session is attached"),
                EAGAIN => pprintln!("tmux: session is waiting for resources, try again"),
                ENOENT => pprintln!("tmux: no such session"),
                EINVAL => usage(),
                _ => pprintln!("tmux: error {e}"),
            }
            posix::exit(1)
        }
    }
}
