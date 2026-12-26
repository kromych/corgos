//! Manual page viewer (`/bin/man`).
//!
//! Displays documentation pages installed under `/usr/share/man/man{1,5,8}/`.
//! Usage:
//! - `man <name>`           : view manual page for `<name>`
//! - `man <sec> <name>`     : view manual page in section `<sec>` (1, 5, or 8)
//! - `man -k <keyword>`     : search page names and descriptions for `<keyword>`
//! - `man --list`           : list all installed manual pages

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{PollFd, POLLHUP, POLLIN};
use libposix::{self as posix, pprint, pprintln};

const SECTIONS: &[&str] = &["1", "8", "5"];

fn list_section_pages(sec: &str) -> Vec<String> {
    let dir = format!("/usr/share/man/man{sec}");
    let Ok(ents) = posix::getdents(&dir) else {
        return Vec::new();
    };
    let suffix = format!(".{sec}");
    let mut out = Vec::new();
    for e in ents {
        let name = core::str::from_utf8(&e.d_name[..e.d_namlen as usize]).unwrap_or("");
        if let Some(stem) = name.strip_suffix(&suffix) {
            out.push(String::from(stem));
        }
    }
    out.sort();
    out
}

fn find_page(section: Option<&str>, name: &str) -> Option<(String, String)> {
    let secs: Vec<&str> = match section {
        Some(s) => alloc::vec![s],
        None => SECTIONS.to_vec(),
    };
    for sec in secs {
        let path = format!("/usr/share/man/man{sec}/{name}.{sec}");
        if let Ok(text) = posix::read_file_to_string(&path) {
            return Some((String::from(sec), text));
        }
    }
    None
}

fn format_man_lines(text: &str, ansi: bool) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if ansi && !line.is_empty() && !line.starts_with(' ') && line.chars().all(|c| !c.is_ascii_lowercase()) {
            out.push(format!("\x1b[1m{line}\x1b[0m"));
        } else {
            out.push(String::from(line));
        }
    }
    out
}

fn display_paged(lines: &[String], title: &str) {
    let is_tty = posix::isatty(1) && posix::isatty(0);
    if !is_tty {
        for l in lines {
            pprintln!("{l}");
        }
        return;
    }
    let (_, rows) = posix::tty_size(1).unwrap_or((80, 24));
    let page_h = rows.saturating_sub(1).max(8);
    if lines.len() <= page_h {
        for l in lines {
            pprintln!("{l}");
        }
        return;
    }
    let _ = posix::set_tty_mode(0, false, false);
    let mut top = 0usize;
    let mut kbuf = [0u8; 8];
    loop {
        pprint!("\x1b[2J\x1b[H");
        let end = (top + page_h).min(lines.len());
        for l in &lines[top..end] {
            pprintln!("{l}");
        }
        pprint!(
            "\x1b[7m Manual page {title} lines {}-{}/{} (Space/j/k scroll, q quit) \x1b[0m",
            top + 1,
            end,
            lines.len()
        );
        let mut pfd = [PollFd {
            fd: 0,
            events: POLLIN,
            revents: 0,
        }];
        if posix::poll_timeout(&mut pfd, 60_000) <= 0 {
            continue;
        }
        if (pfd[0].revents & (POLLIN | POLLHUP)) == 0 {
            continue;
        }
        let n = posix::read(0, &mut kbuf);
        if n <= 0 {
            break;
        }
        match kbuf[0] {
            b'q' | b'Q' | 0x03 | 0x04 => break,
            b' ' | b'f' => {
                if top + page_h < lines.len() {
                    top = (top + page_h).min(lines.len().saturating_sub(page_h));
                }
            }
            b'b' => top = top.saturating_sub(page_h),
            b'j' | b'\n' | b'\r' => {
                if top + page_h < lines.len() {
                    top += 1;
                }
            }
            b'k' => top = top.saturating_sub(1),
            b'g' => top = 0,
            b'G' => top = lines.len().saturating_sub(page_h),
            _ => {}
        }
    }
    pprint!("\r\x1b[2K");
    let _ = posix::set_tty_mode(0, true, true);
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    if args.len() < 2 {
        pprintln!("usage: man [section] <name> | man -k <keyword> | man --list");
        posix::exit(1);
    }

    match args[1].as_str() {
        "-h" | "--help" => {
            pprintln!("usage: man [section] <name> | man -k <keyword> | man --list");
            posix::exit(0);
        }
        "--list" | "-a" => {
            for &sec in SECTIONS {
                for name in list_section_pages(sec) {
                    pprintln!("{name}({sec})");
                }
            }
            posix::exit(0);
        }
        "-k" if args.len() >= 3 => {
            let kw = args[2].to_ascii_lowercase();
            let mut found = 0usize;
            for &sec in SECTIONS {
                for name in list_section_pages(sec) {
                    let path = format!("/usr/share/man/man{sec}/{name}.{sec}");
                    let Ok(text) = posix::read_file_to_string(&path) else {
                        continue;
                    };
                    let summary = text
                        .lines()
                        .skip_while(|l| l.trim() != "NAME")
                        .nth(1)
                        .unwrap_or("")
                        .trim();
                    if name.to_ascii_lowercase().contains(&kw)
                        || summary.to_ascii_lowercase().contains(&kw)
                    {
                        pprintln!("{name}({sec}) - {summary}");
                        found += 1;
                    }
                }
            }
            if found == 0 {
                pprintln!("{}: nothing appropriate.", args[2]);
                posix::exit(1);
            }
            posix::exit(0);
        }
        _ => {}
    }

    let (section, name) = if args.len() >= 3 && matches!(args[1].as_str(), "1" | "5" | "8") {
        (Some(args[1].as_str()), args[2].as_str())
    } else {
        (None, args[1].as_str())
    };

    let Some((sec, text)) = find_page(section, name) else {
        pprintln!("No manual entry for {name}");
        posix::exit(1);
    };
    let lines = format_man_lines(&text, posix::isatty(1));
    let title = format!("{name}({sec})");
    display_paged(&lines, &title);
    posix::exit(0);
}
