//! Shared terminal and file handling for more, less and man.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{PollFd, O_RDONLY, POLLIN};
use corgos_elf_posix::pager::{PagerConfig, PagerMode, PagerOutcome, PagerPoll, PagerState};
use libposix as posix;

fn read_document(fd: i32, limit: usize) -> Result<String, ()> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while out.len() < limit {
        let len = buf.len().min(limit - out.len());
        let n = usize::try_from(posix::read(fd, &mut buf[..len])).map_err(|_| ())?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

fn write_all(bytes: &[u8]) -> Result<(), ()> {
    crate::terminal::write_frame(bytes).then_some(()).ok_or(())
}

/// A redirected pipeline needs neither the interactive buffer limit nor UTF-8 conversion.
fn stream(fd: i32) -> Result<(), ()> {
    let mut buf = [0; 4096];
    loop {
        let n = usize::try_from(posix::read(fd, &mut buf)).map_err(|_| ())?;
        if n == 0 {
            return Ok(());
        }
        write_all(&buf[..n])?;
    }
}

fn page_loop(tty: i32, st: &mut PagerState, pending: &mut Vec<u8>) -> Result<PagerOutcome, ()> {
    let mut dirty = true;
    let mut expired = false;
    loop {
        match st.handle_input(pending, expired) {
            Some(PagerOutcome::Redraw) => dirty = true,
            Some(action) => {
                match st.config.mode {
                    PagerMode::More => write_all(b"\r\x1b[2K\n")?,
                    PagerMode::Less => write_all(b"\x1b[2J\x1b[H")?,
                    PagerMode::Man => write_all(b"\r\x1b[2K")?,
                }
                return Ok(action);
            }
            None => {}
        }
        if let Some((cols, rows)) = posix::tty_size(1) {
            dirty |= st.resize(cols, rows);
        }
        if dirty {
            write_all(st.render_screen().as_bytes())?;
            dirty = false;
        }

        // Idle timeouts only check for a resize. A partial escape sequence
        // needs a shorter timeout so pressing Escape alone remains responsive.
        let timeout = if pending.is_empty() { 500 } else { 80 };
        let mut pfd = [PollFd {
            fd: tty,
            events: POLLIN,
            revents: 0,
        }];
        let result = posix::poll_timeout(&mut pfd, timeout);
        match PagerPoll::from_poll(result, pfd[0].revents) {
            PagerPoll::Timeout => expired = true,
            PagerPoll::Hangup => return Ok(PagerOutcome::Quit),
            PagerPoll::Error => return Err(()),
            PagerPoll::Read => {
                let mut buf = [0u8; 64];
                let n = usize::try_from(posix::read(tty, &mut buf)).map_err(|_| ())?;
                if n == 0 {
                    return Ok(PagerOutcome::Quit);
                }
                // At most three bytes of an incomplete key precede this read.
                pending.extend_from_slice(&buf[..n]);
                expired = false;
            }
        }
    }
}

fn interact(tty: i32, st: &mut PagerState, pending: &mut Vec<u8>) -> Result<PagerOutcome, ()> {
    if posix::set_tty_mode(tty, false, false) < 0 {
        return Err(());
    }
    let result = page_loop(tty, st, pending);
    if posix::set_tty_mode(tty, true, true) < 0 {
        return Err(());
    }
    result
}

/// Manual pages arrive as text. Keep short pages and redirected output inline.
pub fn manual(title: String, text: &str) -> bool {
    let ansi = posix::isatty(1);
    if ansi && posix::isatty(0) {
        let (cols, rows) = posix::tty_size(1).unwrap_or((80, 24));
        let cfg = PagerConfig::for_mode(PagerMode::Man);
        let mut st = PagerState::new(title, text, cfg, cols, rows, 0, 1);
        if !st.fits_one_screen() {
            return interact(0, &mut st, &mut Vec::new()).is_ok();
        }
    }
    let mut out = String::new();
    for line in text.lines() {
        if ansi && corgos_elf_posix::pager::manual_heading(line) {
            out.push_str("\x1b[1m");
            out.push_str(line);
            out.push_str("\x1b[0m");
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    crate::terminal::write_frame(out.as_bytes())
}

fn display(cfg: &PagerConfig, files: &[String], tty: Option<i32>) -> Result<i32, ()> {
    let mut pending = Vec::new();
    let mut idx = 0usize;
    let mut status = 0;
    let count = files.len().max(1);
    let name = match cfg.mode {
        PagerMode::More => "more",
        PagerMode::Less => "less",
        PagerMode::Man => "man",
    };
    while idx < count {
        let path = files.get(idx).map(String::as_str);
        let title = path.unwrap_or("(stdin)");
        let input = path.map_or(0, |p| posix::open(p, O_RDONLY, 0));
        if input < 0 {
            write_all(format!("{name}: cannot open '{title}'\n").as_bytes())?;
            status = 1;
            idx += 1;
            continue;
        }
        let Some(fd) = tty else {
            if cfg.mode == PagerMode::More && count > 1 {
                write_all(format!("::::::::::::::\n{title}\n::::::::::::::\n").as_bytes())?;
            }
            let result = stream(input);
            posix::close(input);
            result?;
            idx += 1;
            continue;
        };
        let limit = if path.is_none() { 8 * 1024 * 1024 } else { usize::MAX };
        let content = read_document(input, limit);
        // Release the producer even if the piped input reached its buffer limit.
        if input != fd {
            posix::close(input);
        }
        let content = content?;
        let (cols, rows) = posix::tty_size(1).unwrap_or((80, 24));
        let mut st = PagerState::new(
            String::from(title),
            &content,
            cfg.clone(),
            cols,
            rows,
            idx,
            count,
        );
        if cfg.quit_if_one_screen && st.fits_one_screen() {
            write_all(content.as_bytes())?;
            if !content.ends_with('\n') {
                write_all(b"\n")?;
            }
            idx += 1;
            continue;
        }

        match interact(fd, &mut st, &mut pending)? {
            PagerOutcome::Quit => break,
            PagerOutcome::PrevFile if !files.is_empty() => idx = idx.saturating_sub(1),
            _ => idx += 1,
        }
    }
    Ok(status)
}

/// Read documents from stdin or files, keeping command input on the controlling tty.
pub fn run(cfg: &PagerConfig, files: &[String]) -> ! {
    let stdout_tty = posix::isatty(1);
    let stdin_tty = posix::isatty(0);
    let tty = if !stdout_tty {
        None
    } else if stdin_tty {
        Some(0)
    } else {
        let fd = posix::open("/dev/tty", O_RDONLY, 0);
        if fd == 0 && files.is_empty() {
            // A closed stdin must not turn the command tty into the document.
            posix::close(fd);
            posix::exit(1);
        }
        (fd >= 0).then_some(fd)
    };
    let status = display(cfg, files, tty).unwrap_or(1);
    if let Some(fd) = tty.filter(|_| !stdin_tty) {
        posix::close(fd);
    }
    posix::exit(status)
}
