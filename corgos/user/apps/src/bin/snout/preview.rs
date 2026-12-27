//! Local preview using the same authorized, finite captures as --capture.
use super::screen;
pub(super) use super::screen::View;
use super::{
    photo::{Format, Photo},
    posix, sys, write_frame,
};
use corgos_abi::posix::{PollFd, POLLERR, POLLHUP, POLLIN, POLLNVAL};

#[derive(Default)]
pub(super) struct Screen(screen::Screen);

impl Screen {
    pub(super) fn draw(&mut self, photo: &Photo, view: View) -> Result<(), &'static str> {
        let title = match photo.format() {
            Format::Mjpeg => "Snout   MJPEG",
            Format::Yuy2 => "Snout   YUY2",
        };
        let size = posix::tty_size(1).ok_or("cannot read console size")?;
        self.0.draw(
            &photo.picture,
            title,
            size,
            &sys::sysinfo().unwrap_or_default(),
            view,
            write_frame,
        )
    }
}

const PAUSE_NS: u64 = 500_000_000;
const LIMIT_NS: u64 = 60_000_000_000;
const RESET: &[u8] = b"\x1b[0m\x1b[2J\x1b[H\x1b[?25h";
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(super) enum Exit {
    Save,
    Quit,
    Timeout,
}

pub(super) fn key(ms: i32) -> Result<Option<u8>, &'static str> {
    let mut fds = [PollFd {
        fd: 0,
        events: POLLIN | POLLHUP,
        revents: 0,
    }];
    let n = posix::poll_timeout(&mut fds, ms);
    if n < 0 || fds[0].revents & (POLLERR | POLLHUP | POLLNVAL) != 0 {
        return Err("console disconnected");
    }
    if n == 0 || fds[0].revents & POLLIN == 0 {
        return Ok(None);
    }
    let mut keys = [0; 64];
    let n = posix::read(0, &mut keys);
    if n <= 0 {
        return Err("cannot read console");
    }
    let keys = &keys[..n as usize];
    Ok(Some(
        if keys == [27] || keys.iter().any(|b| matches!(b, 3 | 4 | b'q' | b'Q')) {
            b'q'
        } else if let [k] = keys {
            k.to_ascii_lowercase()
        } else {
            0
        },
    ))
}

fn input(ms: i32) -> Result<Option<Exit>, &'static str> {
    Ok(match key(ms)? {
        Some(b'q') => Some(Exit::Quit),
        Some(b's') => Some(Exit::Save),
        _ => None,
    })
}

fn show(camera: (u8, u8), photo: &mut Photo) -> Result<Exit, &'static str> {
    let deadline = sys::clock_ns().saturating_add(LIMIT_NS);
    let mut screen = Screen::default();
    loop {
        screen.draw(photo, View::Preview)?;
        // Wait *after* each completed capture. Slow hardware or rendering
        // must never cause a burst of catch-up requests.
        let next = sys::clock_ns().saturating_add(PAUSE_NS).min(deadline);
        while sys::clock_ns() < next {
            let ms = next.saturating_sub(sys::clock_ns()).div_ceil(1_000_000);
            if let Some(action) = input(ms as i32)? {
                return Ok(action);
            }
        }
        if sys::clock_ns() >= deadline {
            return Ok(Exit::Timeout);
        }
        let captured = Photo::take(camera, Some(photo.format()))?;
        // A key may have arrived during USB I/O. S always saves the frame
        // still on screen, including if the next request is slow.
        if let Some(action) = input(0)? {
            return Ok(action);
        }
        if sys::clock_ns() >= deadline {
            return Ok(Exit::Timeout);
        }
        *photo = captured;
    }
}

pub(super) fn run(camera: (u8, u8), photo: &mut Photo) -> Result<Exit, &'static str> {
    // No terminal state changes until the foreground camera check and first
    // decode have succeeded. Return through a single cleanup path on all exits.
    with_console(|| show(camera, photo))
}

pub(super) fn with_console<T>(
    f: impl FnOnce() -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    if posix::set_tty_mode(0, false, false) != 0 {
        return Err("cannot enter interactive mode");
    }
    let result = f();
    let cleared = write_frame(RESET);
    if posix::set_tty_mode(0, true, true) != 0 {
        return Err("cannot restore console input");
    }
    if !cleared {
        return Err("cannot restore console display");
    }
    result
}
