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
use libposix::{self as posix, pprintln};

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
    let ok = corgos_apps::pager::manual(format!("{name}({sec})"), &text);
    posix::exit(i32::from(!ok));
}
