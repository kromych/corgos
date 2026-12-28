//! Full-screen text editor for the console and SSH pseudo-terminals.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use corgos_abi::posix::{PollFd, PosixStat, EINTR, POLLERR, POLLHUP, POLLIN, POLLNVAL};
use corgos_apps::text_file::{metadata, read_text, save, validate_path};
use corgos_elf_posix::editor::{Action, Decoder, Editor, Key, MAX_BYTES};
use libposix::{self as posix, pprintln};

type Result<T> = core::result::Result<T, String>;

fn check(rc: i32, operation: &str) -> Result<i32> {
    if rc < 0 {
        Err(format!("{operation} failed ({rc})"))
    } else {
        Ok(rc)
    }
}

fn write_all(fd: i32, data: &[u8]) -> Result<()> {
    corgos_apps::blocking_io::write_all(fd, data).map_err(|e| format!("Write failed ({e})"))
}

struct Session {
    editor: Editor,
    original: String,
    stat: Option<PosixStat>,
}

impl Session {
    fn load(path: String) -> Result<Self> {
        let stat = if path.is_empty() {
            None
        } else {
            validate_path(&path)?;
            metadata(&path)?
        };
        let original = match &stat {
            Some(st) => read_text(&path, st, MAX_BYTES)?,
            None => String::new(),
        };
        let mut editor = Editor::new(path, original.clone());
        if stat.is_none() {
            editor.message(String::from("New file"));
        }
        Ok(Self {
            editor,
            original,
            stat,
        })
    }

    fn save(&mut self, path: String) -> Result<()> {
        validate_path(&path)?;
        let old = if self.editor.path() == path {
            self.stat
        } else {
            None
        };
        save(&path, self.editor.text().as_bytes(), old, Some(&self.original), 0o600)?;
        self.stat = Some(metadata(&path)?.ok_or("Saved file vanished")?);
        self.original.clear();
        self.original.push_str(self.editor.text());
        self.editor.saved(path);
        Ok(())
    }

    fn key(&mut self, key: Key) -> bool {
        match self.editor.handle(key) {
            Action::Continue => false,
            Action::Quit => true,
            Action::Save { path, exit } => match self.save(path) {
                Ok(()) => exit,
                Err(e) => {
                    self.editor.message(e);
                    false
                }
            },
        }
    }

    fn run(&mut self) -> Result<()> {
        let mut decoder = Decoder::default();
        let mut size = (0, 0);
        let mut redraw = true;
        let mut buf = [0; 256];
        loop {
            let current = posix::tty_size(1).unwrap_or((80, 24));
            if redraw || current != size {
                size = current;
                write_all(1, self.editor.render(size.0, size.1).as_bytes())?;
                redraw = false;
            }
            let mut pfd = [PollFd {
                fd: 0,
                events: POLLIN,
                revents: 0,
            }];
            let rc = posix::poll_timeout(&mut pfd, if decoder.waiting() { 100 } else { 500 });
            if rc == -EINTR {
                continue;
            }
            check(rc, "Poll")?;
            if rc == 0 {
                if let Some(key) = decoder.timeout() {
                    if self.key(key) {
                        return Ok(());
                    }
                    redraw = true;
                }
                continue;
            }
            if pfd[0].revents & POLLIN == 0 || pfd[0].revents & (POLLHUP | POLLERR | POLLNVAL) != 0
            {
                return Err(String::from("Terminal disconnected"));
            }
            let n = posix::read(0, &mut buf);
            if n == -EINTR as isize {
                continue;
            }
            if n <= 0 {
                return Err(format!("Terminal read failed ({n})"));
            }
            for &b in &buf[..n as usize] {
                if let Some(key) = decoder.feed(b) {
                    if self.key(key) {
                        return Ok(());
                    }
                    redraw = true;
                }
            }
        }
    }
}

fn edit(path: String) -> Result<()> {
    if !posix::isatty(0) || !posix::isatty(1) {
        return Err(String::from("Requires an interactive terminal"));
    }
    let mut session = Session::load(path)?;
    check(posix::set_tty_mode(0, false, false), "Enter raw mode")?;
    let result = session.run();
    let restored = posix::set_tty_mode(0, true, true);
    let _ = write_all(1, b"\x1b[0m\x1b[2J\x1b[H");
    check(restored, "Restore terminal")?;
    result
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let path = match args.get(1).map(String::as_str) {
        Some("-h" | "--help") => {
            pprintln!("usage: nano [file]");
            pprintln!("  ^G Help   ^O Write Out   ^S Save   ^W Search   ^X Exit");
            posix::exit(0);
        }
        Some("--") if args.len() == 3 => args[2].clone(),
        Some(name) if args.len() == 2 && !name.starts_with('-') => String::from(name),
        None => String::new(),
        _ => {
            pprintln!("usage: nano [file]");
            posix::exit(2);
        }
    };
    if let Err(e) = edit(path) {
        pprintln!("nano: {e}");
        posix::exit(1);
    }
    posix::exit(0);
}
