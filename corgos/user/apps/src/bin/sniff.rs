//! Interactive HTTPS reader for terminal and SSH sessions.
#![no_std]
#![no_main]
extern crate alloc;

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use corgos_abi::posix::{ENOENT, O_RDONLY, S_IFMT, S_IFREG};
use corgos_apps::{
    sniff::Loader,
    terminal::{frame_size, write_frame, Terminal},
};
use corgos_elf_posix::terminal::KeyEvent;
use corgos_gfx::browser::{Browser, Ink, MAX_BODY};
use libposix as posix;

const HELP: &str = "usage: sniff [--dump] [--mobile] [--show-ads] [https://HOST/PATH | HOST | FILE]\n\
--show-ads Include ad links. Press a to toggle without reloading.\n\
--mobile Request a mobile page. Press m to toggle and reload.\n\
g Open address   Tab/p Next/previous link   Enter Follow   b Back   r Reload\n\
Arrows Scroll   Space/u Page down/up   t/G Top/end   Esc Cancel   q Quit\n";

fn local(path: &str) -> Result<Browser, &'static str> {
    let st = posix::lstat(path).map_err(|_| "Cannot find file")?;
    if st.st_mode & S_IFMT != S_IFREG || !(0..=MAX_BODY as i64).contains(&st.st_size) {
        return Err("Expected a regular HTML file up to 2 MiB");
    }
    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return Err("Cannot open file");
    }
    let mut data = vec![0; st.st_size as usize + 1];
    let mut used = 0;
    let rc = loop {
        let n = posix::read(fd, &mut data[used..]);
        if n <= 0 {
            break n;
        }
        used += n as usize;
    };
    if posix::close(fd) != 0 || used != st.st_size as usize || rc != 0 {
        return Err("Cannot read complete file");
    }
    let html = core::str::from_utf8(&data[..used]).map_err(|_| "Expected UTF-8 text")?;
    Ok(Browser::new(String::new(), html))
}

fn frame(browser: &Browser, height: usize, width: usize) -> String {
    let (line, count) = browser.position();
    let mode = if browser.mobile() { "Mobile  " } else { "" };
    let mut out = format!(
        "\x1b[1;36mSniff  {mode}{line}/{count}  {}\x1b[0m\n",
        browser.title()
    );
    if let Some(edit) = browser.address() {
        let start = edit.len().saturating_sub(width.saturating_sub(6));
        let _ = writeln!(out, "Go   {}_", &edit[start..]);
    } else {
        let url = browser.pending().unwrap_or_else(|| browser.url());
        let _ = writeln!(out, "{url}");
    }
    for row in 0..height {
        browser.row(row, |text, ink| {
            let style = match ink {
                Ink::Heading => "\x1b[1;33m",
                Ink::Link => "\x1b[4;36m",
                Ink::Selected => "\x1b[7m",
                Ink::Body => "",
            };
            out.push_str(style);
            out.push_str(text);
            if !style.is_empty() {
                out.push_str("\x1b[0m");
            }
        });
        out.push('\n');
    }
    let _ = write!(out, "\x1b[7m{}\x1b[0m", browser.status());
    out
}

fn interactive(mut browser: Browser) {
    let mut loader = Loader::default();
    let mut tty = Terminal::open();
    let mut dirty = true;
    'view: loop {
        dirty |= loader.poll(&mut browser);
        let (cols, rows) = frame_size(None);
        let (width, height) = (cols.saturating_sub(1), rows.saturating_sub(3));
        browser.resize(width, height);
        if !tty.draw(dirty, |_| frame(&browser, height, width)) {
            break;
        }
        dirty = false;
        let wait = if browser.pending().is_some() { 25 } else { 500 };
        let Some(events) = tty.read(wait) else { break };
        for key in events {
            let code = match key {
                KeyEvent::CtrlC | KeyEvent::CtrlD => break 'view,
                KeyEvent::Escape => 27,
                KeyEvent::Enter => b'\n',
                KeyEvent::Space => b' ',
                KeyEvent::Char(c) => c,
                _ if browser.address().is_some() => continue,
                KeyEvent::Left => b'b',
                KeyEvent::Right => b'\n',
                KeyEvent::Up => b'k',
                KeyEvent::Down => b'j',
            };
            if browser.key(code) {
                break 'view;
            }
            dirty = true;
        }
    }
    tty.close();
}

fn run(args: &[&str]) -> Result<(), &'static str> {
    if matches!(args, ["-h" | "--help"]) {
        write_frame(HELP.as_bytes());
        return Ok(());
    }
    let (mut dump, mut mobile, mut show_ads) = (false, false, false);
    let mut rest = args;
    while let Some((arg, tail)) = rest.split_first() {
        match *arg {
            "--dump" if !dump => dump = true,
            "--mobile" if !mobile => mobile = true,
            "--show-ads" if !show_ads => show_ads = true,
            _ => break,
        }
        rest = tail;
    }
    let mut browser = match rest {
        [] => Browser::home(),
        [url] if url.contains("://") => {
            let mut browser = Browser::home();
            browser.navigate(url)?;
            browser
        }
        [host] if host.contains('.') && host.split('.').all(|label| {
            !label.is_empty() && !label.starts_with('-') && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }) && matches!(posix::lstat(host), Err(e) if e == -ENOENT) => {
            let mut browser = Browser::home();
            browser.navigate(&format!("https://{host}"))?;
            browser
        }
        [path] if !path.starts_with('-') => local(path)?,
        _ => return Err(HELP),
    };
    browser.set_mobile(mobile);
    browser.show_ads(show_ads);
    if !dump && posix::isatty(0) && posix::isatty(1) {
        interactive(browser);
        return Ok(());
    }
    let mut loader = Loader::default();
    while browser.pending().is_some() {
        if !loader.poll(&mut browser) {
            libcorgo::sys::thread_sleep_ns(20_000_000);
        }
    }
    if let Some(error) = browser.error() {
        return Err(error);
    }
    if !write_frame(browser.text().trim_end().as_bytes()) || !write_frame(b"\n") {
        return Ok(());
    }
    for (i, target) in browser.links().enumerate() {
        if !write_frame(format!("[{}] {target}\n", i + 1).as_bytes()) {
            break;
        }
    }
    Ok(())
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let args = args.iter().skip(1).map(String::as_str).collect::<Vec<_>>();
    if let Err(message) = run(&args) {
        posix::write(2, format!("sniff: {message}\n").as_bytes());
        posix::exit(1);
    }
    posix::exit(0);
}
