//! Matrix digital rain + jumping Blue Merle Cardigan Welsh Corgi screensaver (`/bin/screensaver`).
//!
//! Renders animated multi-frame jumping corgi sprites using the exact `CORGI_PALETTE`
//! colors over falling Matrix Katakana symbols. Sleeps in `posix::poll_timeout` between
//! frames without busy-polling and exits immediately on any keypress or `Ctrl+C`.
//! Automatic launches switch to a static dark console and wait solely for input.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use corgos_abi::fbcon::{MAX_FB_COLS, MAX_FB_ROWS};
use corgos_abi::posix::{PollFd, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLPRI};
use corgos_apps::terminal::{frame_size, write_frame};
use corgos_elf_posix::screensaver::{diff_canvas_into_ansi, IdlePreview, SaverCanvas, Screensaver};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

struct CliOpts {
    corgis: Option<usize>,
    fps: u64,
    size_override: Option<(usize, usize)>,
    ascii_only: bool,
    idle: bool,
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
        idle: false,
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
            "--idle" => {
                opts.idle = true;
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
        pprintln!("  --idle                Clear after a short preview, immediately on battery");
        pprintln!("  --once                Render one frame and exit");
        pprintln!("  --frames N            Render N frames and exit");
        pprintln!("  --no-clear            Keep final frame on screen after exit");
        pprintln!("  Run manually on the console or over SSH. Idle start is console only.");
        pprintln!("  In sh, use screensaver -t [SEC|default] or screensaver off.");
        posix::exit(0);
    }

    let raw = opts.max_frames.is_none() && posix::isatty(0);
    if raw && opts.idle {
        // The seat may have locked between the shell's timeout and exec.
        // Do not overwrite the saved console or start drawing in that case.
        if posix::set_idle_tty_mode(0) != 0 {
            posix::exit(1);
        }
        if wait_for_input(0, true) {
            let _ = posix::set_tty_mode(0, true, true);
            posix::exit(0);
        }
    } else if raw {
        let _ = posix::set_tty_mode(0, false, false);
    }
    if write_frame(b"\x1b[?25l\x1b[2J\x1b[H") && animate(&opts) {
        // The animation buffers have been dropped. No redraws or timer wakeups.
        if write_frame(b"\x1b[0m\x1b[2J\x1b[H") {
            wait_for_input(-1, true);
        }
    }

    if opts.no_clear {
        let _ = write_frame(b"\x1b[0m\x1b[?25h\n");
    } else {
        let _ = write_frame(b"\x1b[0m\x1b[?25h\x1b[2J\x1b[H");
    }
    if raw {
        let _ = posix::set_tty_mode(0, true, true);
    }
    posix::exit(0);
}

/// Return true only for the automatic transition to a static console.
fn animate(opts: &CliOpts) -> bool {
    let interactive = opts.max_frames.is_none();
    let preview = if interactive && opts.idle {
        let battery = posix::read_file_to_string("/proc/battery").unwrap_or_default();
        let Some(preview) = IdlePreview::start(sys::clock_ns(), &battery) else {
            return true;
        };
        Some(preview)
    } else {
        None
    };
    let (mut cols, mut rows) = frame_size(opts.size_override);
    let frame_ms = (1000 / opts.fps).max(33);
    let seed = sys::clock_ns() ^ ((posix::getpid() as u64) << 32) ^ 0xC061_2026_1337;

    let mut saver = Screensaver::new(cols, rows, opts.corgis, opts.ascii_only, seed);
    let mut prev_canvas: Option<SaverCanvas> = None;
    let mut curr_canvas = SaverCanvas::new(cols, rows);
    let mut ansi = String::new();

    let mut frames_rendered: u32 = 0;
    loop {
        if preview.as_ref().is_some_and(|p| p.wait_ms(sys::clock_ns()) == 0) {
            return true;
        }
        let size = frame_size(opts.size_override);
        if size != (cols, rows) {
            (cols, rows) = size;
            saver = Screensaver::new(
                cols, rows, opts.corgis, opts.ascii_only, seed ^ (frames_rendered as u64),
            );
            curr_canvas = SaverCanvas::new(cols, rows);
            prev_canvas = None;
            if !write_frame(b"\x1b[2J\x1b[H") {
                break;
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
            let delay = preview.as_ref().map_or(frame_ms as i32, |p| p.wait_ms(sys::clock_ns()));
            if delay == 0 {
                return true;
            }
            if wait_for_input(delay, opts.idle) {
                break;
            }
        } else {
            sys::thread_sleep_ns(frame_ms * 1_000_000);
        }
    }

    false
}

fn wait_for_input(timeout_ms: i32, idle: bool) -> bool {
    // An automatic saver yields to a console lock without consuming any input,
    // even when the notification and a key become ready together.
    let lock = if idle { POLLPRI } else { 0 };
    let mut pfds = [PollFd {
        fd: 0,
        events: POLLIN | lock,
        revents: 0,
    }];
    let rc = posix::poll_timeout(&mut pfds, timeout_ms);
    if rc < 0 || pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL | lock) != 0 {
        return true;
    }
    if rc > 0 && pfds[0].revents & POLLIN != 0 {
        // Consume the waking keypress (or EOF) so it is not echoed to the shell prompt.
        let _ = posix::read(0, &mut [0u8; 32]);
        return true;
    }
    false
}
