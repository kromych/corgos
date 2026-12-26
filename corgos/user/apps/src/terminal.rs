//! Raw terminal sessions shared by interactive ANSI applications.

use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{PollFd, POLLERR, POLLHUP, POLLIN, POLLNVAL};
use corgos_elf_posix::terminal::{keys, KeyEvent, Screen};

pub struct Terminal {
    screen: Screen,
    raw: bool,
    pending: Vec<u8>,
}

impl Terminal {
    pub fn open() -> Self {
        let raw = libposix::isatty(0) && libposix::set_tty_mode(0, false, false) == 0;
        let _ = libposix::write(1, b"\x1b[?25l");
        Self {
            screen: Screen::default(),
            raw,
            pending: Vec::new(),
        }
    }

    pub fn draw(&mut self, dirty: bool, render: impl FnOnce(usize) -> String) -> bool {
        let size = libposix::tty_size(1).unwrap_or((80, 24));
        if !dirty && size == self.screen.size() {
            return true;
        }
        let delta = self.screen.update(render(size.1), size);
        delta.is_empty() || libposix::write(1, delta.as_bytes()) == delta.len() as isize
    }

    /// A timeout still lets the caller advance timers and check for resize.
    pub fn read(&mut self, wait_ms: i32) -> Option<impl Iterator<Item = KeyEvent> + '_> {
        let wait_ms = if self.pending.is_empty() { wait_ms } else { 80 };
        let mut fds = [PollFd {
            fd: 0,
            events: POLLIN | POLLHUP,
            revents: 0,
        }];
        let ready = libposix::poll_timeout(&mut fds, wait_ms);
        if ready < 0 || fds[0].revents & (POLLHUP | POLLERR | POLLNVAL) != 0 {
            return None;
        }
        if ready > 0 && fds[0].revents & POLLIN != 0 {
            let mut buf = [0; 64];
            let n = libposix::read(0, &mut buf);
            if n <= 0 {
                return None;
            }
            let bytes = &buf[..n as usize];
            if bytes.contains(&0x0c) {
                self.screen.invalidate(); // Ctrl+L
            }
            self.pending.extend_from_slice(bytes);
        }
        Some(keys(&mut self.pending, ready == 0))
    }

    pub fn close(self) {
        let _ = libposix::write(1, self.screen.finish().as_bytes());
        if self.raw {
            let _ = libposix::set_tty_mode(0, true, true);
        }
    }
}
