//! Pattern search utility (`/bin/grep`).
//!
//! Usage:
//!   `grep [-E|-F] [-i] [-v] [-n] [-c] [-l] [-r|-R] [-o] [-H|-h] [-q] <pattern> [file...]`

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{O_RDONLY, S_IFDIR, S_IFMT};
use corgos_elf_posix::cli_tools::GrepMatcher;
use libposix::{self as posix, pprintln};

const MAX_REC_DEPTH: usize = 64;

#[derive(Clone, Copy)]
struct GrepOpts {
    extended: bool,
    fixed: bool,
    case_insensitive: bool,
    invert: bool,
    line_numbers: bool,
    count_only: bool,
    files_with_matches: bool,
    recursive: bool,
    only_matching: bool,
    quiet: bool,
    force_filename: Option<bool>,
}

fn read_all_fd(fd: i32) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = posix::read(fd, &mut buf);
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
        if out.len() >= 16 * 1024 * 1024 {
            break;
        }
    }
    out
}

fn search_bytes(
    label: &str,
    data: &[u8],
    matcher: &GrepMatcher,
    opts: GrepOpts,
    show_filename: bool,
) -> bool {
    let text = core::str::from_utf8(data).unwrap_or("");
    let mut matches = 0usize;
    for (idx, raw_line) in text.split('\n').enumerate() {
        if idx > 0 && raw_line.is_empty() && text.ends_with('\n') && idx == text.split('\n').count() - 1 {
            break;
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let span = matcher.find_span(line);
        let hit = if opts.invert { span.is_none() } else { span.is_some() };
        if !hit {
            continue;
        }
        matches += 1;
        if opts.quiet {
            return true;
        }
        if opts.files_with_matches {
            pprintln!("{label}");
            return true;
        }
        if opts.count_only {
            continue;
        }
        let body = if opts.only_matching {
            if let Some((s, e)) = span { &line[s..e] } else { line }
        } else {
            line
        };
        match (show_filename, opts.line_numbers) {
            (true, true) => pprintln!("{label}:{}:{body}", idx + 1),
            (true, false) => pprintln!("{label}:{body}"),
            (false, true) => pprintln!("{}:{body}", idx + 1),
            (false, false) => pprintln!("{body}"),
        }
    }
    if opts.count_only && !opts.quiet {
        if show_filename {
            pprintln!("{label}:{matches}");
        } else {
            pprintln!("{matches}");
        }
    }
    matches > 0
}

fn search_path(
    path: &str,
    matcher: &GrepMatcher,
    opts: GrepOpts,
    show_filename: bool,
    depth: usize,
    had_err: &mut bool,
) -> bool {
    if depth > MAX_REC_DEPTH {
        return false;
    }
    match posix::lstat(path) {
        Ok(st) if (st.st_mode & S_IFMT) == S_IFDIR => {
            if !opts.recursive {
                pprintln!("grep: {path}: Is a directory");
                *had_err = true;
                return false;
            }
            let Ok(ents) = posix::getdents(path) else {
                *had_err = true;
                return false;
            };
            let mut any = false;
            for e in ents {
                let name = core::str::from_utf8(&e.d_name[..e.d_namlen as usize]).unwrap_or("");
                if name.is_empty() || name == "." || name == ".." {
                    continue;
                }
                let child = if path == "/" {
                    format!("/{name}")
                } else {
                    format!("{}/{name}", path.trim_end_matches('/'))
                };
                if search_path(&child, matcher, opts, true, depth + 1, had_err) {
                    any = true;
                    if opts.quiet {
                        return true;
                    }
                }
            }
            any
        }
        Ok(_) => {
            let fd = posix::open(path, O_RDONLY, 0);
            if fd < 0 {
                pprintln!("grep: {path}: cannot open (err={fd})");
                *had_err = true;
                return false;
            }
            let data = read_all_fd(fd);
            posix::close(fd);
            search_bytes(path, &data, matcher, opts, show_filename)
        }
        Err(e) => {
            pprintln!("grep: {path}: cannot stat (err={e})");
            *had_err = true;
            false
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut opts = GrepOpts {
        extended: false,
        fixed: false,
        case_insensitive: false,
        invert: false,
        line_numbers: false,
        count_only: false,
        files_with_matches: false,
        recursive: false,
        only_matching: false,
        quiet: false,
        force_filename: None,
    };
    let mut pattern: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut end_opts = false;

    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a == "--help" {
            pprintln!("usage: grep [-E|-F] [-i] [-v] [-n] [-c] [-l] [-r|-R] [-o] [-H|-h] [-q] <pattern> [file...]");
            posix::exit(0);
        }
        if !end_opts && a == "-e" && i + 1 < args.len() {
            pattern = Some(args[i + 1].clone());
            i += 2;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            for b in a.bytes().skip(1) {
                match b {
                    b'E' => opts.extended = true,
                    b'F' => opts.fixed = true,
                    b'i' => opts.case_insensitive = true,
                    b'v' => opts.invert = true,
                    b'n' => opts.line_numbers = true,
                    b'c' => opts.count_only = true,
                    b'l' => opts.files_with_matches = true,
                    b'r' | b'R' => opts.recursive = true,
                    b'o' => opts.only_matching = true,
                    b'q' => opts.quiet = true,
                    b'H' => opts.force_filename = Some(true),
                    b'h' => opts.force_filename = Some(false),
                    _ => {
                        pprintln!("grep: unknown option '-{}'", b as char);
                        posix::exit(2);
                    }
                }
            }
            i += 1;
            continue;
        }
        if pattern.is_none() {
            pattern = Some(String::from(a));
        } else {
            files.push(String::from(a));
        }
        i += 1;
    }

    let Some(pat) = pattern else {
        pprintln!("usage: grep [-E|-F] [-i] [-v] [-n] [-c] [-l] [-r|-R] [-o] [-H|-h] [-q] <pattern> [file...]");
        posix::exit(2);
    };

    let matcher = GrepMatcher::compile(&pat, opts.fixed, opts.extended, opts.case_insensitive);
    let mut matched = false;
    let mut had_err = false;

    if files.is_empty() {
        if opts.recursive {
            matched = search_path(".", &matcher, opts, opts.force_filename.unwrap_or(true), 0, &mut had_err);
        } else {
            let data = read_all_fd(0);
            matched = search_bytes(
                "(standard input)",
                &data,
                &matcher,
                opts,
                opts.force_filename.unwrap_or(false),
            );
        }
    } else {
        let multi = files.len() > 1 || opts.recursive;
        let show_fn = opts.force_filename.unwrap_or(multi);
        for f in &files {
            if search_path(f, &matcher, opts, show_fn, 0, &mut had_err) {
                matched = true;
                if opts.quiet {
                    posix::exit(0);
                }
            }
        }
    }

    if matched {
        posix::exit(0);
    } else if had_err {
        posix::exit(2);
    } else {
        posix::exit(1);
    }
}
