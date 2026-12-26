//! One unprivileged, on-demand terminal multiplexer per named session.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use corgos_abi::posix::*;
use libcorgo::sys;
use libposix as posix;

#[path = "tmuxd/session.rs"]
mod session;
use session::{Action, History, Keys, WINDOWS};

const RESIZE_NS: u64 = 250_000_000;

struct Window {
    pid: i32,
    input: i32,
    output: i32,
    history: History,
}

impl Window {
    fn spawn(cols: u16, rows: u16) -> Result<Self, i32> {
        let (r, input) = posix::pipe()?;
        let (output, w) = posix::pipe().inspect_err(|_| {
            posix::close(r);
            posix::close(input);
        })?;
        // The daemon's non-stdio descriptors close on shell exec. EOF on
        // this pipe acknowledges exec before the client sees a new window.
        let (status, failed) = posix::pipe().inspect_err(|_| {
            for fd in [r, input, output, w] {
                posix::close(fd);
            }
        })?;
        let pid = if posix::pty_set_size(input, cols, rows) < 0
            || posix::pty_set_size(output, cols, rows) < 0
            || posix::set_tty_mode(output, false, false) < 0
        {
            -EIO
        } else {
            posix::fork()
        };
        if pid == 0 {
            // posixd makes all other daemon descriptors close-on-exec.
            if posix::dup2(r, 0) >= 0
                && posix::dup2(w, 1) >= 0
                && posix::dup2(w, 2) >= 0
                && posix::set_controlling_pty(true) == 0
            {
                posix::execve("/bin/sh", &["sh", "--no-rc", "--pty"]);
            }
            posix::write(failed, &[1]);
            posix::exit(127);
        }
        posix::close(failed);
        posix::close(r);
        posix::close(w);
        let launched = pid > 0
            && posix::read(status, &mut [0]) == 0
            && matches!(posix::waitpid(pid, WNOHANG), Ok((0, _)));
        posix::close(status);
        if !launched {
            posix::close(input);
            posix::close(output);
            if pid > 0 {
                posix::kill(pid as u32, SIGKILL);
                let _ = posix::waitpid(pid, 0);
                return Err(-EIO);
            }
            return Err(pid);
        }
        Ok(Self {
            pid,
            input,
            output,
            history: History::default(),
        })
    }

    fn close(self) {
        // An EOF or read error does not guarantee that the leader exited.
        // SIGKILL on an already-exited child simply returns ESRCH.
        posix::kill(self.pid as u32, SIGKILL);
        posix::close(self.input);
        posix::close(self.output);
        let _ = posix::waitpid(self.pid, 0);
    }
}

struct Session<'a> {
    name: &'a str,
    windows: [Option<Window>; WINDOWS],
    current: usize,
    input: i32,
    output: i32,
    retry_ns: u64,
    attached: bool,
    keys: Keys,
    cols: u16,
    rows: u16,
}

impl<'a> Session<'a> {
    fn start(name: &'a str) -> Result<Self, i32> {
        let (input, output, _) = posix::tmux(TMUX_LISTEN, name)?;
        let mut windows = core::array::from_fn(|_| None);
        windows[0] = Some(Window::spawn(80, 24)?);
        Ok(Self {
            name,
            windows,
            current: 0,
            input,
            output,
            retry_ns: 0,
            attached: false,
            keys: Keys::default(),
            cols: 80,
            rows: 24,
        })
    }

    fn detach(&mut self) -> Result<(), i32> {
        // Advertise the replacement pipes before the old client sees EOF.
        let next = posix::tmux(TMUX_LISTEN, self.name);
        if self.input >= 0 {
            posix::close(self.input);
            posix::close(self.output);
        }
        (self.input, self.output) = match next {
            Ok((input, output, _)) => (input, output),
            // Quota pressure must not destroy a running session. Release the
            // old pipes and keep draining PTYs until a new pair is available.
            Err(e) if e == -EMFILE => {
                self.retry_ns = sys::clock_ns().saturating_add(1_000_000_000);
                (-1, -1)
            }
            Err(e) => return Err(e),
        };
        self.attached = false;
        self.keys = Keys::default();
        Ok(())
    }

    fn show(&self) -> bool {
        if !self.attached {
            return true;
        }
        let line = format!(
            "\x1b[0m\x1b[?25h\x1b[H\x1b[2J[{}:{} sh] Ctrl-B ? for keys\r\n",
            self.name, self.current
        );
        let Some(w) = &self.windows[self.current] else {
            return false;
        };
        let (a, b) = w.history.slices();
        [line.as_bytes(), a, b].iter().all(|data| {
            data.chunks(8192)
                .all(|chunk| posix::write(self.output, chunk) == chunk.len() as isize)
        })
    }

    fn cycle(&mut self, forward: bool) -> bool {
        let step = if forward { 1 } else { WINDOWS - 1 };
        for _ in 0..WINDOWS {
            self.current = (self.current + step) % WINDOWS;
            if self.windows[self.current].is_some() {
                return true;
            }
        }
        false
    }

    fn close(&mut self, index: usize) -> Result<(), i32> {
        if let Some(w) = self.windows[index].take() {
            w.close();
        }
        if index == self.current {
            if !self.cycle(true) {
                posix::exit(0);
            }
            if !self.show() {
                self.detach()?;
            }
        }
        Ok(())
    }

    fn commands(&mut self, mut bytes: &[u8]) -> Result<(), i32> {
        while let Some(cmd) = self.keys.next(&mut bytes) {
            match cmd {
                Action::Send(data) => {
                    if let Some(w) = &self.windows[self.current] {
                        if posix::write(w.input, data) != data.len() as isize {
                            return self.detach();
                        }
                    }
                    continue;
                }
                Action::Create => {
                    let id = self.windows.iter().position(Option::is_none);
                    if let Some((i, window)) =
                        id.and_then(|i| Window::spawn(self.cols, self.rows).ok().map(|w| (i, w)))
                    {
                        self.windows[i] = Some(window);
                        self.current = i;
                    } else {
                        posix::write(self.output, b"\r\n[tmux: cannot create another window]\r\n");
                        continue;
                    }
                }
                Action::Detach => return self.detach(),
                Action::Cycle(forward) => {
                    self.cycle(forward);
                }
                Action::Select(i) if self.windows[i].is_some() => self.current = i,
                Action::Select(_) => continue,
                Action::Close => {
                    self.close(self.current)?;
                    if !self.attached {
                        return Ok(());
                    }
                    continue;
                }
                Action::Help => {
                    posix::write(self.output, b"\r\nCtrl-B: d detach, c new, n/p next/prev, 0..7 select, & close, Ctrl-B literal\r\n");
                    continue;
                }
            }
            if !self.show() {
                return self.detach();
            }
        }
        Ok(())
    }

    fn resize(&mut self, cols: u16, rows: u16) {
        self.cols = cols;
        self.rows = rows;
        for w in self.windows.iter().flatten() {
            posix::pty_set_size(w.input, cols, rows);
            posix::pty_set_size(w.output, cols, rows);
        }
    }

    fn run(&mut self) -> Result<(), i32> {
        let mut buf = [0; 8192];
        let mut next_resize: Option<u64> = None;
        loop {
            if self.input < 0 && sys::clock_ns() >= self.retry_ns {
                self.detach()?;
            }
            let mut fds = [PollFd {
                fd: -1,
                events: POLLIN,
                revents: 0,
            }; WINDOWS + 1];
            for (fd, window) in fds.iter_mut().zip(&self.windows) {
                if let Some(w) = window {
                    fd.fd = w.output;
                }
            }
            fds[WINDOWS].fd = self.input;
            // An idle window can still resize. Check on a deadline even
            // under continuous output, without replaying window history.
            let timeout = if self.input < 0 {
                1000
            } else if let Some(deadline) = next_resize.as_mut().filter(|_| self.attached) {
                let now = sys::clock_ns();
                if now >= *deadline {
                    *deadline = now.saturating_add(RESIZE_NS);
                    if let Some((cols, rows)) = posix::tty_size(self.input) {
                        let size = (cols as u16, rows as u16);
                        if size != (self.cols, self.rows) {
                            self.resize(size.0, size.1);
                        }
                    }
                }
                (*deadline - now).div_ceil(1_000_000) as i32
            } else {
                -1
            };
            if posix::poll_timeout(&mut fds, timeout) < 0 {
                return Err(-EIO);
            }
            // Read one bounded chunk per ready window, including detached
            // and inactive windows. A slow client cannot stop shell progress.
            for (i, fd) in fds[..WINDOWS].iter().enumerate() {
                if fd.revents == 0 {
                    continue;
                }
                let n = posix::read(fd.fd, &mut buf);
                if n <= 0 {
                    self.close(i)?;
                    continue;
                }
                let bytes = &buf[..n as usize];
                if let Some(w) = &mut self.windows[i] {
                    w.history.record(bytes);
                }
                if self.attached && self.current == i && posix::write(self.output, bytes) != n {
                    self.detach()?;
                }
            }
            if self.input != fds[WINDOWS].fd || fds[WINDOWS].revents == 0 {
                continue;
            }
            if !self.attached {
                let mut hello = [0; 4];
                if posix::read(self.input, &mut hello) != 4 {
                    self.detach()?;
                    continue;
                }
                let size = u32::from_le_bytes(hello);
                self.resize((size >> 16) as u16, size as u16);
                // Clients with piped stdin or older clients send only the hello.
                next_resize =
                    posix::tty_size(self.input).map(|_| sys::clock_ns().saturating_add(RESIZE_NS));
                self.attached = true;
                if !self.show() {
                    self.detach()?;
                }
                continue;
            }
            let n = posix::read(self.input, &mut buf);
            if n <= 0 {
                self.detach()?;
            } else {
                self.commands(&buf[..n as usize])?;
            }
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    if args.len() != 3 || args[1] != "--serve" {
        libposix::pprintln!("Start a session with tmux new [-d] [-s NAME]");
        posix::exit(1);
    }
    let session = Session::start(&args[2]);
    let status = session.as_ref().err().copied().unwrap_or(0);
    let sent = posix::write(1, &status.to_le_bytes());
    if let Ok(mut session) = session {
        if sent == 4 && posix::dup2(0, 1) >= 0 {
            let _ = session.run();
        }
    }
    posix::exit(1);
}
