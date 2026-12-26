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
use corgos_abi::posix::{PollFd, O_RDONLY, POLLHUP, POLLIN};
use corgos_elf_posix::pager::{decode_key, PagerConfig, PagerMode, PagerOutcome, PagerState};
use libposix::{self as posix, pprint, pprintln};

fn read_all_fd(fd: i32) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = posix::read(fd, &mut buf);
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
        if out.len() >= 8 * 1024 * 1024 {
            break;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn write_all(bytes: &[u8]) {
    let mut off = 0usize;
    while off < bytes.len() {
        let chunk = (bytes.len() - off).min(4096);
        let w = posix::write(1, &bytes[off..off + chunk]);
        if w <= 0 {
            break;
        }
        off += w as usize;
    }
}

fn page_document(
    title: String,
    content: &str,
    cfg: &PagerConfig,
    tty_fd: i32,
    file_idx: usize,
    file_count: usize,
) -> PagerOutcome {
    let (mut cols, mut rows) = posix::tty_size(1).unwrap_or((80, 24));
    let mut st = PagerState::new(title, content, cfg.clone(), cols, rows, file_idx, file_count);
    if cfg.quit_if_one_screen && st.fits_one_screen() {
        write_all(content.as_bytes());
        if !content.ends_with('\n') {
            write_all(b"\n");
        }
        return PagerOutcome::NextFile;
    }

    let _ = posix::set_tty_mode(tty_fd, false, false);
    let mut kbuf = [0u8; 16];
    let outcome = loop {
        if let Some((nc, nr)) = posix::tty_size(1) {
            if nc != cols || nr != rows {
                cols = nc;
                rows = nr;
                let _ = st.resize(cols, rows);
            }
        }
        let frame = st.render_screen();
        write_all(frame.as_bytes());

        let mut pfd = [PollFd {
            fd: tty_fd,
            events: POLLIN,
            revents: 0,
        }];
        if posix::poll_timeout(&mut pfd, 500) <= 0 {
            continue;
        }
        if (pfd[0].revents & (POLLIN | POLLHUP)) == 0 {
            continue;
        }
        let n = posix::read(tty_fd, &mut kbuf);
        if n <= 0 {
            break PagerOutcome::Quit;
        }
        if let Some(key) = decode_key(&kbuf[..n as usize]) {
            match st.handle_key(key) {
                PagerOutcome::Redraw => {}
                other => break other,
            }
        }
    };
    pprint!("\x1b[2J\x1b[H");
    let _ = posix::set_tty_mode(tty_fd, true, true);
    outcome
}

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

    let stdout_tty = posix::isatty(1);
    let mut owned_tty_fd: Option<i32> = None;
    let tty_fd = if posix::isatty(0) {
        0
    } else if stdout_tty {
        let fd = posix::open("/dev/tty", O_RDONLY, 0);
        if fd >= 0 {
            owned_tty_fd = Some(fd);
            fd
        } else {
            -1
        }
    } else {
        -1
    };

    if files.is_empty() {
        let content = read_all_fd(0);
        if !stdout_tty || tty_fd < 0 {
            write_all(content.as_bytes());
        } else {
            let _ = page_document(String::from("(stdin)"), &content, &cfg, tty_fd, 0, 1);
        }
        if let Some(fd) = owned_tty_fd {
            let _ = posix::close(fd);
        }
        posix::exit(0);
    }

    let mut idx = 0usize;
    let mut exit_code = 0i32;
    while idx < files.len() {
        let path = &files[idx];
        let Ok(content) = posix::read_file_to_string(path) else {
            pprintln!("less: cannot open '{path}'");
            exit_code = 1;
            idx += 1;
            continue;
        };
        if !stdout_tty || tty_fd < 0 {
            write_all(content.as_bytes());
            idx += 1;
            continue;
        }
        match page_document(path.clone(), &content, &cfg, tty_fd, idx, files.len()) {
            PagerOutcome::Quit => break,
            PagerOutcome::PrevFile => idx = idx.saturating_sub(1),
            PagerOutcome::NextFile | PagerOutcome::Redraw => idx += 1,
        }
    }

    if let Some(fd) = owned_tty_fd {
        let _ = posix::close(fd);
    }
    posix::exit(exit_code);
}
