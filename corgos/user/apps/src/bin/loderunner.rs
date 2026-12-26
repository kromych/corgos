//! Interactive Lode Runner terminal game (`/bin/loderunner`).
//!
//! Classic multi-level platformer with digging, ladders, ropes, gold collection, and
//! pursuing guards that fall into dug pits. Runs over both local console and SSH PTYs.

#![no_std]
#![no_main]

extern crate alloc;

use corgos_apps::terminal::{write_frame, Terminal};
use corgos_elf_posix::games::loderunner::{LodeRunner, MoveDir, RunnerStatus};
use corgos_elf_posix::terminal::KeyEvent;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

const TICK_MS: u64 = 120;

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut once = false;
    let mut start_level = 0usize;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                pprintln!("Usage: loderunner [--level 1..3] [--once]");
                posix::exit(0);
            }
            "--once" => once = true,
            "--level" if i + 1 < args.len() => {
                start_level = args[i + 1].parse::<usize>().unwrap_or(1).saturating_sub(1);
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    let mut game = LodeRunner::new();
    if start_level > 0 {
        game.load_level(start_level);
    }
    if once {
        game.prepare_demo_state();
        let ok = write_frame(game.render_ansi().as_bytes());
        posix::exit(if ok { 0 } else { 1 });
    }

    let mut term = Terminal::open();
    let mut last_tick_ms = sys::clock_ns() / 1_000_000;
    let mut pending_dir = MoveDir::None;
    let mut dirty = true;

    'session: loop {
        if !term.draw(dirty, |_| game.render_ansi()) {
            break;
        }
        dirty = false;
        let now_ms = sys::clock_ns() / 1_000_000;
        let elapsed = now_ms.saturating_sub(last_tick_ms);
        let wait_ms = if game.paused || game.status != RunnerStatus::Playing {
            250
        } else {
            TICK_MS.saturating_sub(elapsed).clamp(15, TICK_MS)
        };

        let Some(events) = term.read(wait_ms as i32) else {
            break;
        };
        for ev in events {
            match ev {
                KeyEvent::Left | KeyEvent::Char(b'a') | KeyEvent::Char(b'h') => {
                    pending_dir = MoveDir::Left;
                }
                KeyEvent::Right | KeyEvent::Char(b'd') | KeyEvent::Char(b'l') => {
                    pending_dir = MoveDir::Right;
                }
                KeyEvent::Up | KeyEvent::Char(b'w') | KeyEvent::Char(b'k') => {
                    pending_dir = MoveDir::Up;
                }
                KeyEvent::Down | KeyEvent::Char(b's') | KeyEvent::Char(b'j') => {
                    pending_dir = MoveDir::Down;
                }
                KeyEvent::Char(b'z') | KeyEvent::Char(b'Z') => {
                    game.dig(-1);
                    dirty = true;
                }
                KeyEvent::Char(b'x') | KeyEvent::Char(b'X') => {
                    game.dig(1);
                    dirty = true;
                }
                KeyEvent::Char(b'n') | KeyEvent::Char(b'N') => {
                    let next = (game.level_idx + 1) % LodeRunner::level_count();
                    game.load_level(next);
                    dirty = true;
                }
                KeyEvent::Char(b'p') | KeyEvent::Char(b'P') => {
                    game.paused = !game.paused;
                    dirty = true;
                }
                KeyEvent::Char(b'r') | KeyEvent::Char(b'R') => {
                    game.reset_game();
                    dirty = true;
                }
                KeyEvent::Char(b'q')
                | KeyEvent::Char(b'Q')
                | KeyEvent::Escape
                | KeyEvent::CtrlC
                | KeyEvent::CtrlD => break 'session,
                _ => {}
            }
        }

        let after_ms = sys::clock_ns() / 1_000_000;
        if !game.paused && game.status == RunnerStatus::Playing
            && (after_ms.saturating_sub(last_tick_ms) >= TICK_MS || pending_dir != MoveDir::None)
        {
            game.step(pending_dir);
            pending_dir = MoveDir::None;
            last_tick_ms = after_ms;
            dirty = true;
        }
    }

    term.close();
    posix::exit(0);
}
