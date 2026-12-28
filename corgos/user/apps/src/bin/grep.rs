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
use corgos_abi::posix::{EISDIR, ELOOP, O_RDONLY, S_IFDIR, S_IFMT};
use corgos_apps::blocking_io::{for_each_line, for_each_name, write_all};
use corgos_elf_posix::cli_tools::GrepMatcher;
use libposix::{self as posix, pprintln};

const MAX_REC_DEPTH: usize = 64;

#[derive(Clone, Copy, Default)]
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

fn search_fd(
    fd: i32,
    label: &str,
    matcher: &GrepMatcher,
    opts: GrepOpts,
    show_filename: bool,
) -> Result<bool, i32> {
    let mut matches = 0;
    let mut number = 0usize;
    let prefix = if show_filename {
        format!("{label}:")
    } else {
        String::new()
    };
    for_each_line(fd, 16 * 1024 * 1024, |line| {
        number += 1;
        let span = matcher.find_span(line);
        if span.is_some() == opts.invert {
            return Ok(true);
        }
        matches += 1;
        if opts.quiet {
            return Ok(false);
        }
        if opts.files_with_matches {
            write_all(1, format!("{label}\n").as_bytes())?;
            return Ok(false);
        }
        if !opts.count_only {
            let body = if opts.only_matching {
                let Some((s, e)) = span else { return Ok(true) };
                &line[s..e]
            } else {
                line
            };
            let output = if opts.line_numbers {
                format!("{prefix}{number}:{body}\n")
            } else {
                format!("{prefix}{body}\n")
            };
            write_all(1, output.as_bytes())?;
        }
        Ok(true)
    })?;
    if opts.count_only && !opts.quiet && !opts.files_with_matches {
        write_all(1, format!("{prefix}{matches}\n").as_bytes())?;
    }
    Ok(matches > 0)
}

fn search_path(
    path: &str,
    matcher: &GrepMatcher,
    opts: GrepOpts,
    show_filename: bool,
    depth: usize,
    had_err: &mut bool,
) -> bool {
    let result = (|| {
        if depth > MAX_REC_DEPTH {
            return Err(-ELOOP);
        }
        if depth == 0 && path == "-" {
            return search_fd(0, "(standard input)", matcher, opts, show_filename);
        }
        if posix::lstat(path)?.st_mode & S_IFMT == S_IFDIR {
            if !opts.recursive {
                return Err(-EISDIR);
            }
            let mut any = false;
            for_each_name(path, |name| {
                let child = format!("{}/{name}", path.trim_end_matches('/'));
                any |= search_path(
                    &child,
                    matcher,
                    opts,
                    opts.force_filename.unwrap_or(true),
                    depth + 1,
                    had_err,
                );
                Ok(!any || !opts.quiet)
            })?;
            return Ok(any);
        }
        let fd = posix::open(path, O_RDONLY, 0);
        if fd < 0 {
            return Err(fd);
        }
        let result = search_fd(fd, path, matcher, opts, show_filename);
        let close = posix::close(fd);
        if close < 0 {
            return Err(close);
        }
        result
    })();
    result.unwrap_or_else(|e| {
        *had_err = true;
        let _ = write_all(2, format!("grep: {path}: failed ({e})\n").as_bytes());
        false
    })
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut opts = GrepOpts::default();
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
        files.push(String::from(if opts.recursive { "." } else { "-" }));
    }
    let show = opts.force_filename.unwrap_or(files.len() > 1);
    for path in &files {
        matched |= search_path(path, &matcher, opts, show, 0, &mut had_err);
        if opts.quiet && matched {
            posix::exit(0);
        }
    }
    posix::exit(if had_err { 2 } else { i32::from(!matched) });
}
