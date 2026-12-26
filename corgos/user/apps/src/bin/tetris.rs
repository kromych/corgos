//! Interactive Tetris terminal game (`/bin/tetris`).
//!
//! Renders a 10x20 playfield with 7-bag SRS rotation, ghost piece, Hold slot, and
//! Next-3 preview over both the local framebuffer/serial console and SSH PTYs.

#![no_std]
#![no_main]

extern crate alloc;

use corgos_abi::posix::{PollFd, POLLHUP, POLLIN};
use corgos_elf_posix::games::tetris::Tetris;
use corgos_elf_posix::games::{parse_key, KeyEvent};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn write_all(s: &str) {
    let b = s.as_bytes();
    if !b.is_empty() {
        let _ = posix::write(1, b);
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut once = false;
    let mut seed_opt: Option<u64> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                pprintln!("Usage: tetris [--seed N] [--once]");
                posix::exit(0);
            }
            "--once" => once = true,
            "--seed" if i + 1 < args.len() => {
                seed_opt = args[i + 1].parse::<u64>().ok();
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    let seed = seed_opt.unwrap_or_else(|| sys::clock_ns() ^ 0x7E72_1500_2026);
    let mut game = Tetris::new(seed);
    if once {
        game.prepare_demo_state();
        write_all(&game.render_ansi(false));
        posix::exit(0);
    }

    let _ = posix::set_tty_mode(0, false, false);
    write_all("\x1b[?25l");
    let mut last_drop_ms = sys::clock_ns() / 1_000_000;
    let mut dirty = true;
    let mut buf = [0u8; 64];

    loop {
        if dirty {
            write_all(&game.render_ansi(true));
            dirty = false;
        }
        let now_ms = sys::clock_ns() / 1_000_000;
        let interval = game.drop_interval_ms();
        let elapsed = now_ms.saturating_sub(last_drop_ms);
        let wait_ms = if game.paused || game.game_over {
            250
        } else {
            interval.saturating_sub(elapsed).clamp(15, 250)
        };

        let mut pfd = [PollFd {
            fd: 0,
            events: POLLIN | POLLHUP,
            revents: 0,
        }];
        let ready = posix::poll_timeout(&mut pfd, wait_ms as i32);
        if ready < 0 || (pfd[0].revents & POLLHUP) != 0 {
            break;
        }
        if ready > 0 && (pfd[0].revents & POLLIN) != 0 {
            let n = posix::read(0, &mut buf);
            if n <= 0 {
                break;
            }
            let mut pos = 0usize;
            let len = n as usize;
            let mut quit = false;
            while pos < len {
                let Some((ev, used)) = parse_key(&buf[pos..len]) else {
                    break;
                };
                pos += used;
                match ev {
                    KeyEvent::Left | KeyEvent::Char(b'a') | KeyEvent::Char(b'h') => {
                        game.move_horiz(-1);
                    }
                    KeyEvent::Right | KeyEvent::Char(b'd') | KeyEvent::Char(b'l') => {
                        game.move_horiz(1);
                    }
                    KeyEvent::Up
                    | KeyEvent::Char(b'w')
                    | KeyEvent::Char(b'k')
                    | KeyEvent::Char(b'x') => {
                        game.rotate(1);
                    }
                    KeyEvent::Char(b'z') => {
                        game.rotate(-1);
                    }
                    KeyEvent::Down | KeyEvent::Char(b's') | KeyEvent::Char(b'j') => {
                        game.soft_drop();
                        last_drop_ms = sys::clock_ns() / 1_000_000;
                    }
                    KeyEvent::Space | KeyEvent::Enter => {
                        game.hard_drop();
                        last_drop_ms = sys::clock_ns() / 1_000_000;
                    }
                    KeyEvent::Char(b'c') | KeyEvent::Char(b'C') => game.hold_piece(),
                    KeyEvent::Char(b'p') | KeyEvent::Char(b'P') => game.paused = !game.paused,
                    KeyEvent::Char(b'r') | KeyEvent::Char(b'R') => {
                        game.reset(sys::clock_ns() ^ 0x1337_C060);
                        last_drop_ms = sys::clock_ns() / 1_000_000;
                    }
                    KeyEvent::Char(b'q')
                    | KeyEvent::Char(b'Q')
                    | KeyEvent::Escape
                    | KeyEvent::CtrlC
                    | KeyEvent::CtrlD => {
                        quit = true;
                        break;
                    }
                    _ => {}
                }
                dirty = true;
            }
            if quit {
                break;
            }
        }

        let after_ms = sys::clock_ns() / 1_000_000;
        if !game.paused && !game.game_over && after_ms.saturating_sub(last_drop_ms) >= interval {
            game.tick_gravity();
            last_drop_ms = after_ms;
            dirty = true;
        }
    }

    write_all("\x1b[?25h\x1b[0m\r\n");
    let _ = posix::set_tty_mode(0, true, true);
    posix::exit(0);
}
