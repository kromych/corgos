//! Interactive forward/backward file pager (`/bin/less`).
//!
//! Displays text files or standard input with full forward/backward scrolling,
//! search (`/` and `?`, `n`/`N`), line numbers (`-N`), horizontal scrolling (`-S`),
//! dynamic terminal resize reflow, and passthrough when stdout is not a TTY.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use corgos_elf_posix::pager::{PagerConfig, PagerMode};
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut cfg = PagerConfig::for_mode(PagerMode::Less);
    let mut files: Vec<String> = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => {
                pprintln!("usage: less [-N] [-S] [-i] [-F] [-e] [+LINE] [file...]");
                pprintln!("  -N      Show 1-based line numbers");
                pprintln!("  -S      Chop long lines instead of wrapping (Left/Right to pan)");
                pprintln!("  -i      Case-insensitive search");
                pprintln!("  -F      Quit immediately if file fits on one screen");
                pprintln!("  -e, -E  Quit when advancing past end-of-file");
                pprintln!("  +LINE   Start at line number LINE");
                posix::exit(0);
            }
            "-N" | "--LINE-NUMBERS" => cfg.show_line_numbers = true,
            "-S" | "--chop-long-lines" => cfg.chop_long_lines = true,
            "-i" | "--ignore-case" => cfg.ignore_case = true,
            "-F" | "--quit-if-one-screen" => cfg.quit_if_one_screen = true,
            "-e" | "-E" | "--QUIT-AT-EOF" => cfg.quit_at_eof = true,
            s if s.starts_with('+') && s.len() > 1 => {
                if let Ok(n) = s[1..].parse::<usize>() {
                    cfg.start_line = n.max(1);
                }
            }
            _ => files.push(args[i].clone()),
        }
        i += 1;
    }

    corgos_apps::pager::run(&cfg, &files)
}
