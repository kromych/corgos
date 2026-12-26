//! Interactive file pager (`/bin/more`).
//!
//! Displays text files or standard input one screen at a time. Exits automatically
//! at end-of-file when advancing forward or when output fits on one screen, and passes
//! raw bytes through when standard output is not a TTY.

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
    let mut cfg = PagerConfig::for_mode(PagerMode::More);
    let mut files: Vec<String> = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => {
                pprintln!("usage: more [-N] [-S] [-i] [-F] [+LINE] [file...]");
                pprintln!("  -N      Show 1-based line numbers");
                pprintln!("  -S      Chop long lines instead of wrapping");
                pprintln!("  -i      Case-insensitive search");
                pprintln!("  -F      Exit immediately if content fits on one screen");
                pprintln!("  +LINE   Start at line number LINE");
                posix::exit(0);
            }
            "-N" | "--line-numbers" => cfg.show_line_numbers = true,
            "-S" => cfg.chop_long_lines = true,
            "-i" => cfg.ignore_case = true,
            "-F" => cfg.quit_if_one_screen = true,
            "-e" | "-E" => cfg.quit_at_eof = true,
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
