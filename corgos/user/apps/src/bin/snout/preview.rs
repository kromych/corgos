//! Local preview using the same authorized, finite captures as --capture.
use super::{
    photo::{Format, Photo},
    posix, sys, write_frame,
};
use alloc::vec::Vec;
use core::fmt::{self, Write};
use corgos_abi::{
    boot::{resolve_fb_rotation, FB_ROTATE_CW90},
    fbcon::{fb_cell_size, fb_scale_for_resolution},
    fbcon_glyphs::rgb_to_xterm256,
    posix::{PollFd, POLLERR, POLLHUP, POLLIN, POLLNVAL},
};
use corgos_gfx::picture::Picture;

const PAUSE_NS: u64 = 500_000_000;
const LIMIT_NS: u64 = 60_000_000_000;
const RESET: &[u8] = b"\x1b[0m\x1b[2J\x1b[H\x1b[?25h";
const CONTROLS: &str = "[S] Save and exit    [Q] Quit";
const DISPLAY_ERROR: &str = "cannot update preview";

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

// Most consoles use 1:2 cells, but e.g. QHD defaults to 2:3. An explicit
// scale overrides the default and always restores the 1:2 ratio.
fn fit(pic: &Picture, cols: usize, rows: usize, duplex: bool) -> (usize, usize) {
    let info = sys::sysinfo().unwrap_or_default();
    let (mut width, mut height) = (info.fb_width, info.fb_height);
    if resolve_fb_rotation(info.fb_rotation, width, height) == FB_ROTATE_CW90 {
        core::mem::swap(&mut width, &mut height);
    }
    let (sx, sy) = fb_scale_for_resolution(width, height);
    let (cw, ch) = fb_cell_size(sx, sy);
    // Bound the ANSI traffic for moving video without changing the native
    // console's pixel aspect ratio or the larger still-image preview.
    let w = (cols - 1).min(if duplex { 96 } else { 160 });
    let h = ((rows - 2) * 2).min(if duplex { 72 } else { 120 });
    if width as usize / cw == cols && height as usize / ch == rows && sy != 2 * sx {
        let (w, h) = pic.fit(w, h * sy / (2 * sx));
        (w, (h * 2 * sx).div_ceil(sy))
    } else {
        pic.fit(w, h)
    }
}

// Each half of a block has its own color. Average source pixels to reduce sampling noise.
fn color(pic: &Picture, x: usize, y: usize, w: usize, h: usize) -> u8 {
    let x0 = x * pic.width / w;
    let y0 = y * pic.height / h;
    let x1 = ((x + 1) * pic.width / w).max(x0 + 1);
    let y1 = ((y + 1) * pic.height / h).max(y0 + 1);
    let mut sums = [0u32; 3];
    for row in y0..y1 {
        let start = row * pic.width;
        for &pixel in &pic.pixels[start + x0..start + x1] {
            let [_, r, g, b] = pixel.to_be_bytes();
            sums[0] += u32::from(r);
            sums[1] += u32::from(g);
            sums[2] += u32::from(b);
        }
    }
    let count = ((x1 - x0) * (y1 - y0)) as u32;
    let [r, g, b] = sums.map(|v| ((v + count / 2) / count) as u8);
    rgb_to_xterm256(r, g, b)
}

#[derive(Clone, Copy)]
pub(super) enum View {
    Preview,
    Receive,
    Duplex(u32),
}

#[derive(Default)]
pub(super) struct Screen {
    rate: Option<u32>,
    size: (usize, usize, usize, usize),
    raster: (usize, usize),
    cells: Vec<[u8; 2]>,
    output: Vec<u8>,
}

impl Write for Screen {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.output.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        self.cells.fill([0; 2]);
        self.output.fill(0);
        core::hint::black_box((&self.cells, &self.output));
    }
}

impl Screen {
    fn flush(&mut self) -> Result<(), &'static str> {
        let ok = write_frame(&self.output);
        self.output.fill(0);
        core::hint::black_box(&self.output);
        self.output.clear();
        ok.then_some(()).ok_or(DISPLAY_ERROR)
    }

    pub(super) fn draw(&mut self, photo: &Photo, view: View) -> Result<(), &'static str> {
        let pic = &photo.picture;
        let (cols, rows) = posix::tty_size(1).ok_or("cannot read console size")?;
        if cols <= CONTROLS.len() || rows < 6 {
            return Err("console too small for preview");
        }
        let size = (cols, rows, pic.width, pic.height);
        if size != self.size {
            self.size = size;
            self.raster = fit(pic, cols, rows, matches!(view, View::Duplex(_)));
            self.rate = None;
            let (w, h) = self.raster;
            self.cells.fill([0; 2]);
            self.cells.resize(w * h.div_ceil(2), [0; 2]);
            let title = match photo.format() {
                Format::Mjpeg => "Snout   MJPEG",
                Format::Yuy2 => "Snout   YUY2",
            };
            let _ = write!(
                self,
                "\x1b[?25l\x1b[0m\x1b[H\x1b[2J\x1b[1;36m{title}   {}x{}\x1b[0m",
                pic.width, pic.height
            );
            if cols >= 48 && matches!(view, View::Preview) {
                let _ = write!(self, "   60 s preview");
            }
            if !matches!(view, View::Duplex(_)) {
                let controls = if matches!(view, View::Receive) {
                    "Receiving    [Q] Hang up"
                } else {
                    CONTROLS
                };
                let x = (cols - controls.len()) / 2 + 1;
                let _ = write!(self, "\x1b[{rows};{x}H{controls}");
            }
        }
        if let View::Duplex(fps) = view {
            if self.rate != Some(fps) {
                self.rate = Some(fps);
                let x = (cols - 29) / 2 + 1;
                let _ = write!(
                    self,
                    "\x1b[{rows};{x}H\x1b[0;1;31mCAM ON\x1b[0m   {fps:2} fps   [Q] Hang up"
                );
            }
        }
        let (w, h) = self.raster;
        let left = (cols - w) / 2 + 1;
        let top = (rows - h.div_ceil(2)) / 2 + 1;
        // Address only changed runs. No newline, erase or margin wrap on
        // ordinary refreshes, even when the image reaches the last row.
        for y in (0..h).step_by(2) {
            let mut last = None;
            for x in 0..w {
                let pair = [
                    color(pic, x, y, w, h),
                    color(pic, x, (y + 1).min(h - 1), w, h),
                ];
                let cell = &mut self.cells[y / 2 * w + x];
                if *cell == pair {
                    last = None;
                    continue;
                }
                *cell = pair;
                if last.is_none() {
                    let _ = write!(self, "\x1b[{};{}H", top + y / 2, left + x);
                }
                if last != Some(pair) {
                    let _ = write!(self, "\x1b[38;5;{};48;5;{}m", pair[0], pair[1]);
                }
                let _ = self.write_char('▀');
                last = Some(pair);
            }
            if self.output.len() >= 4096 {
                self.flush()?;
            }
        }
        self.flush()
    }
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
