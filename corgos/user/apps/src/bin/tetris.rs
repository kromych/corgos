//! Interactive Tetris terminal game (`/bin/tetris`).
//!
//! Renders a 10x20 playfield with 7-bag SRS rotation, ghost piece, Hold slot, and
//! Next-3 preview over both the local framebuffer/serial console and SSH PTYs.

#![no_std]
#![no_main]

extern crate alloc;

use corgos_apps::terminal::{write_frame, Terminal};
use corgos_elf_posix::games::tetris::Tetris;
use corgos_elf_posix::terminal::KeyEvent;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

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
        let ok = write_frame(game.render_ansi().as_bytes());
        posix::exit(if ok { 0 } else { 1 });
    }

    let mut term = Terminal::open();
    let mut last_drop_ms = sys::clock_ns() / 1_000_000;
    let mut dirty = true;

    'session: loop {
        if !term.draw(dirty, |_| game.render_ansi()) {
            break;
        }
        dirty = false;
        let now_ms = sys::clock_ns() / 1_000_000;
        let interval = game.drop_interval_ms();
        let elapsed = now_ms.saturating_sub(last_drop_ms);
        let wait_ms = if game.paused || game.game_over {
            250
        } else {
            interval.saturating_sub(elapsed).clamp(15, 250)
        };

        let Some(events) = term.read(wait_ms as i32) else {
            break;
        };
        for ev in events {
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
                | KeyEvent::CtrlD => break 'session,
                _ => {}
            }
            dirty = true;
        }

        let after_ms = sys::clock_ns() / 1_000_000;
        if !game.paused && !game.game_over && after_ms.saturating_sub(last_drop_ms) >= interval {
            game.tick_gravity();
            last_drop_ms = after_ms;
            dirty = true;
        }
    }

    term.close();
    posix::exit(0);
}
