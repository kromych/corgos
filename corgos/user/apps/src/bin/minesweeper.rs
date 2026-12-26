//! Interactive Minesweeper terminal game (`/bin/minesweeper`).
//!
//! Runs over both the local framebuffer/serial console and SSH PTY sessions without
//! busy-polling via `posix::poll_timeout`. Supports `--easy`, `--medium`, `--hard`,
//! and `--once` for single-frame snapshot rendering.

#![no_std]
#![no_main]

extern crate alloc;

use corgos_apps::terminal::{write_frame, Terminal};
use corgos_elf_posix::games::minesweeper::{Difficulty, MineStatus, Minesweeper};
use corgos_elf_posix::terminal::KeyEvent;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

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
        let ok = write_frame(game.render_ansi().as_bytes());
        posix::exit(if ok { 0 } else { 1 });
    }

    let mut term = Terminal::open();
    let mut start_ns: Option<u64> = None;
    let mut dirty = true;

    'session: loop {
        if let Some(t0) = start_ns {
            if game.status == MineStatus::Playing {
                let sec = (sys::clock_ns().saturating_sub(t0) / 1_000_000_000) as u32;
                if sec != game.elapsed_secs {
                    game.elapsed_secs = sec;
                    dirty = true;
                }
            }
        }
        if !term.draw(dirty, |_| game.render_ansi()) {
            break;
        }
        dirty = false;

        let Some(events) = term.read(250) else {
            break;
        };
        for ev in events {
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
                | KeyEvent::CtrlD => break 'session,
                _ => {}
            }
            dirty = true;
        }
    }

    term.close();
    posix::exit(0);
}
