//! Interactive Minesweeper terminal game (`/bin/minesweeper`).
//!
//! Runs over both the local framebuffer/serial console and SSH PTY sessions without
//! busy-polling via `posix::poll_timeout`. Supports `--easy`, `--medium`, `--hard`,
//! and `--once` for single-frame snapshot rendering.

#![no_std]
#![no_main]

extern crate alloc;

use corgos_abi::posix::{PollFd, POLLHUP, POLLIN};
use corgos_elf_posix::games::minesweeper::{Difficulty, MineStatus, Minesweeper};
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
    let mut difficulty = Difficulty::Easy;
    let mut once = false;
    let mut seed_opt: Option<u64> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                pprintln!("Usage: minesweeper [--easy|--medium|--hard] [--seed N] [--once]");
                posix::exit(0);
            }
            "--easy" => difficulty = Difficulty::Easy,
            "--medium" => difficulty = Difficulty::Medium,
            "--hard" => difficulty = Difficulty::Hard,
            "--once" => once = true,
            "--seed" if i + 1 < args.len() => {
                seed_opt = args[i + 1].parse::<u64>().ok();
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    let seed = seed_opt.unwrap_or_else(|| sys::clock_ns() ^ 0x5A17_C060_1337);
    let mut game = Minesweeper::new(difficulty, seed);
    if once {
        game.prepare_demo_state();
        write_all(&game.render_ansi(false));
        posix::exit(0);
    }

    let _ = posix::set_tty_mode(0, false, false);
    write_all("\x1b[?25l");
    let mut start_ns: Option<u64> = None;
    let mut dirty = true;
    let mut buf = [0u8; 64];

    loop {
        if let Some(t0) = start_ns {
            if game.status == MineStatus::Playing {
                let sec = (sys::clock_ns().saturating_sub(t0) / 1_000_000_000) as u32;
                if sec != game.elapsed_secs {
                    game.elapsed_secs = sec;
                    dirty = true;
                }
            }
        }
        if dirty {
            write_all(&game.render_ansi(true));
            dirty = false;
        }

        let mut pfd = [PollFd {
            fd: 0,
            events: POLLIN | POLLHUP,
            revents: 0,
        }];
        let ready = posix::poll_timeout(&mut pfd, 250);
        if ready < 0 || (pfd[0].revents & POLLHUP) != 0 {
            break;
        }
        if ready == 0 || (pfd[0].revents & POLLIN) == 0 {
            continue;
        }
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
                KeyEvent::Up | KeyEvent::Char(b'k') | KeyEvent::Char(b'w') => {
                    game.move_cursor(0, -1);
                }
                KeyEvent::Down | KeyEvent::Char(b'j') | KeyEvent::Char(b's') => {
                    game.move_cursor(0, 1);
                }
                KeyEvent::Left | KeyEvent::Char(b'h') | KeyEvent::Char(b'a') => {
                    game.move_cursor(-1, 0);
                }
                KeyEvent::Right | KeyEvent::Char(b'l') | KeyEvent::Char(b'd') => {
                    game.move_cursor(1, 0);
                }
                KeyEvent::Space | KeyEvent::Enter => {
                    if !game.started {
                        start_ns = Some(sys::clock_ns());
                    }
                    game.reveal_at_cursor();
                }
                KeyEvent::Char(b'f') | KeyEvent::Char(b'F') => game.toggle_flag(),
                KeyEvent::Char(b'r') | KeyEvent::Char(b'R') => {
                    game.reset(sys::clock_ns() ^ 0xCAFE_BABE);
                    start_ns = None;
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

    write_all("\x1b[?25h\x1b[0m\r\n");
    let _ = posix::set_tty_mode(0, true, true);
    posix::exit(0);
}
