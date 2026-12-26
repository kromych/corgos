//! Matrix digital rain + jumping Blue Merle Cardigan Welsh Corgi screensaver (`/bin/screensaver`).
//!
//! Renders animated multi-frame jumping corgi sprites using the exact `CORGI_PALETTE`
//! colors over falling Matrix Katakana symbols. Sleeps in `posix::poll_timeout` between
//! frames without busy-polling and exits immediately on any keypress or `Ctrl+C`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use corgos_abi::cap::CAP_PERF_READER;
use corgos_abi::fbcon::{MAX_FB_COLS, MAX_FB_ROWS};
use corgos_abi::posix::{PollFd, POLLERR, POLLHUP, POLLIN, POLLNVAL};
use corgos_apps::terminal::write_frame;
use corgos_elf_posix::screensaver::{diff_canvas_into_ansi, SaverCanvas, Screensaver};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

struct CliOpts {
    corgis: Option<usize>,
    fps: u64,
    size_override: Option<(usize, usize)>,
    ascii_only: bool,
    max_frames: Option<u32>,
    no_clear: bool,
    show_help: bool,
}

fn parse_size_arg(s: &str) -> Option<(usize, usize)> {
    let (w_s, h_s) = s.split_once('x').or_else(|| s.split_once('X'))?;
    let w = w_s.parse::<usize>().ok()?.clamp(1, MAX_FB_COLS);
    let h = h_s.parse::<usize>().ok()?.clamp(1, MAX_FB_ROWS);
    Some((w, h))
}

fn parse_cli(args: &[String]) -> CliOpts {
    let mut opts = CliOpts {
        corgis: None,
        fps: 12,
        size_override: None,
        ascii_only: false,
        max_frames: None,
        no_clear: false,
        show_help: false,
    };
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        let next = args.get(i + 1).map(|s| s.as_str()).unwrap_or("");
        match a {
            "-h" | "--help" => {
                opts.show_help = true;
                i += 1;
            }
            "-c" | "--corgis" if !next.is_empty() => {
                if let Ok(n) = next.parse::<usize>() {
                    opts.corgis = Some(n.clamp(1, 6));
                }
                i += 2;
            }
            "--fps" if !next.is_empty() => {
                opts.fps = next.parse::<u64>().unwrap_or(12).clamp(5, 30);
                i += 2;
            }
            "--size" if !next.is_empty() => {
                opts.size_override = parse_size_arg(next);
                i += 2;
            }
            "--ascii" => {
                opts.ascii_only = true;
                i += 1;
            }
            "--once" => {
                opts.max_frames = Some(1);
                opts.no_clear = true;
                i += 1;
            }
            "--frames" if !next.is_empty() => {
                opts.max_frames = Some(next.parse::<u32>().unwrap_or(1).max(1));
                i += 2;
            }
            "--no-clear" => {
                opts.no_clear = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    opts
}

fn detect_screen_size(size_override: Option<(usize, usize)>) -> (usize, usize) {
    if let Some(sz) = size_override {
        return sz;
    }
    if let Some((c, r)) = posix::tty_size(1) {
        return (c.clamp(1, MAX_FB_COLS), r.clamp(1, MAX_FB_ROWS));
    }
    if posix::isatty(1) {
        if let Some((c, r)) = sys::fb_console_size(CAP_PERF_READER) {
            return (c.clamp(1, MAX_FB_COLS), r.clamp(1, MAX_FB_ROWS));
        }
    }
    (80, 24)
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let opts = parse_cli(&args);
    if opts.show_help {
        pprintln!("Usage: screensaver [options]");
        pprintln!("  -c, --corgis N        Number of jumping corgis (1..6, default scales with screen)");
        pprintln!("  --fps N               Animation frame rate (5..30, default 12)");
        pprintln!("  --size WxH            Override terminal columns x rows");
        pprintln!("  --ascii               Use 7-bit ASCII symbols instead of Katakana/half-blocks");
        pprintln!("  --once                Render one frame and exit");
        pprintln!("  --frames N            Render N frames and exit");
        pprintln!("  --no-clear            Keep final frame on screen after exit");
        pprintln!("  (In shell: 'screensaver -t SEC' sets idle timeout; 'screensaver off' disables)");
        posix::exit(0);
    }

    let (mut cols, mut rows) = detect_screen_size(opts.size_override);
    let is_tty = posix::isatty(0);
    let interactive = opts.max_frames.is_none();
    let frame_ms = (1000 / opts.fps).max(33);
    let seed = sys::clock_ns() ^ ((posix::getpid() as u64) << 32) ^ 0xC061_2026_1337;

    let mut saver = Screensaver::new(cols, rows, opts.corgis, opts.ascii_only, seed);
    let mut prev_canvas: Option<SaverCanvas> = None;
    let mut curr_canvas = SaverCanvas::new(cols, rows);
    let mut ansi = String::new();
    let mut key_buf = [0u8; 32];

    if interactive && is_tty {
        let _ = posix::set_tty_mode(0, false, false);
    }
    let _ = write_frame(b"\x1b[?25l\x1b[2J\x1b[H");

    let mut frames_rendered: u32 = 0;
    loop {
        if opts.size_override.is_none() {
            let live_sz = posix::tty_size(1)
                .or_else(|| if posix::isatty(1) { sys::fb_console_size(CAP_PERF_READER) } else { None });
            if let Some((nc, nr)) = live_sz {
                let nc = nc.clamp(1, MAX_FB_COLS);
                let nr = nr.clamp(1, MAX_FB_ROWS);
                if nc != cols || nr != rows {
                    cols = nc;
                    rows = nr;
                    saver = Screensaver::new(
                        cols,
                        rows,
                        opts.corgis,
                        opts.ascii_only,
                        seed ^ (frames_rendered as u64),
                    );
                    curr_canvas = SaverCanvas::new(cols, rows);
                    prev_canvas = None;
                    let _ = write_frame(b"\x1b[2J\x1b[H");
                }
            }
        }
        saver.step();
        saver.render(&mut curr_canvas);
        diff_canvas_into_ansi(prev_canvas.as_ref(), &curr_canvas, &mut ansi);
        if !write_frame(ansi.as_bytes()) {
            break;
        }
        let prev = prev_canvas.get_or_insert_with(|| SaverCanvas::new(cols, rows));
        core::mem::swap(prev, &mut curr_canvas);

        frames_rendered = frames_rendered.saturating_add(1);
        if let Some(limit) = opts.max_frames {
            if frames_rendered >= limit {
                break;
            }
        }

        if interactive {
            let mut pfds = [PollFd {
                fd: 0,
                events: POLLIN,
                revents: 0,
            }];
            let rc = posix::poll_timeout(&mut pfds, frame_ms as i32);
            if rc < 0 || pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL) != 0 {
                break;
            }
            if rc > 0 && pfds[0].revents & POLLIN != 0 {
                // Consume the waking keypress (or EOF) so it is not echoed to the shell prompt.
                let _ = posix::read(0, &mut key_buf);
                break;
            }
        } else {
            sys::thread_sleep_ns(frame_ms * 1_000_000);
        }
    }

    if opts.no_clear {
        let _ = write_frame(b"\x1b[0m\x1b[?25h\n");
    } else {
        let _ = write_frame(b"\x1b[0m\x1b[?25h\x1b[2J\x1b[H");
    }
    if interactive && is_tty {
        let _ = posix::set_tty_mode(0, true, true);
    }
    posix::exit(0);
}
