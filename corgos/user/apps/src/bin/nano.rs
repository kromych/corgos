//! Full-screen text editor for the console and SSH pseudo-terminals.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{
    PollFd, PosixStat, EEXIST, EINTR, ENOENT, O_CREAT, O_EXCL, O_RDONLY, O_WRONLY, POLLERR,
    POLLHUP, POLLIN, POLLNVAL, S_IFDIR, S_IFMT, S_IFREG,
};
use corgos_elf_posix::editor::{
    replaceable, same_file, Action, Decoder, Editor, Key, MAX_BYTES, MAX_PATH,
};
use libposix::{self as posix, pprintln};

type Result<T> = core::result::Result<T, String>;

fn check(rc: i32, operation: &str) -> Result<i32> {
    if rc < 0 {
        Err(format!("{operation} failed ({rc})"))
    } else {
        Ok(rc)
    }
}

fn write_all(fd: i32, mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
        let n = posix::write(fd, &data[..data.len().min(4096)]);
        if n == -EINTR as isize {
            continue;
        }
        if n <= 0 {
            return Err(format!("Write failed ({n})"));
        }
        data = &data[n as usize..];
    }
    Ok(())
}

fn validate_path(path: &str) -> Result<()> {
    let prefix = if path.starts_with('/') {
        0
    } else {
        posix::getcwd().len() + 1
    };
    if path.is_empty()
        || path.ends_with('/')
        || path.chars().any(char::is_control)
        || prefix + path.len() > MAX_PATH
    {
        return Err(String::from("Invalid file name or path too long"));
    }
    Ok(())
}

fn metadata(path: &str) -> Result<Option<PosixStat>> {
    match posix::lstat(path) {
        Ok(st) if st.st_mode & S_IFMT == S_IFREG => Ok(Some(st)),
        Ok(_) => Err(String::from("Expected a regular file, no symbolic links")),
        Err(e) if e == -ENOENT => Ok(None),
        Err(e) => Err(format!("Cannot inspect file ({e})")),
    }
}

fn read_text(path: &str, st: &PosixStat) -> Result<String> {
    if st.st_size < 0 || st.st_size as usize > MAX_BYTES {
        return Err(String::from("File exceeds 1 MiB"));
    }
    let fd = check(posix::open(path, O_RDONLY, 0), "Open")?;
    let mut data = Vec::with_capacity(st.st_size as usize);
    let mut buf = [0; 4096];
    let result = loop {
        let n = posix::read(fd, &mut buf);
        if n == -EINTR as isize {
            continue;
        }
        if n < 0 {
            break Err(format!("Read failed ({n})"));
        }
        if n == 0 {
            if data.len() != st.st_size as usize {
                break Err(String::from("File size changed while reading"));
            }
            break String::from_utf8(data).map_err(|_| String::from("File is not UTF-8"));
        }
        if data.len() + n as usize > st.st_size as usize || buf[..n as usize].contains(&0) {
            break Err(String::from("Binary file or file changed while reading"));
        }
        data.extend_from_slice(&buf[..n as usize]);
    };
    let _ = posix::close(fd);
    result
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
            Some(st) => read_text(&path, st)?,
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

    fn verify_destination(&self, path: &str, old: Option<&PosixStat>) -> Result<()> {
        match (old, metadata(path)?) {
            (None, None) => return Ok(()),
            (None, Some(_)) => {
                return Err(String::from("File already exists, choose another name"))
            }
            (Some(expected), Some(now))
                if same_file(expected, &now) && read_text(path, &now)? == self.original =>
            {
                return Ok(());
            }
            _ => {}
        }
        Err(String::from(
            "File changed on disk, save under another name",
        ))
    }

    fn save(&mut self, path: String) -> Result<()> {
        validate_path(&path)?;
        let old = if self.editor.path() == path {
            self.stat
        } else {
            None
        };
        if let Some(st) = &old {
            if !replaceable(st) {
                return Err(String::from(
                    "Cannot replace a hard link or special mode file",
                ));
            }
            if !metadata(&path)?.is_some_and(|now| same_file(st, &now)) {
                return Err(String::from(
                    "File changed on disk, save under another name",
                ));
            }
            // Check write permission without truncating the destination.
            let fd = check(posix::open(&path, O_WRONLY, 0), "Open for writing")?;
            check(posix::close(fd), "Close")?;
        } else {
            self.verify_destination(&path, None)?;
        }
        let (temp, fd) = create_temp(&path)?;
        let mut staged = None;
        let result = (|| {
            let st = metadata(&temp)?.ok_or("Temporary file vanished")?;
            if !replaceable(&st) || st.st_mode & 0o777 != 0o600 || st.st_uid != posix::geteuid() {
                return Err(String::from("Cannot create a private temporary file"));
            }
            staged = Some(st);
            write_all(fd, self.editor.text().as_bytes())?;
            self.verify_destination(&path, old.as_ref())?;
            if let Some(dest) = old {
                if st.st_uid != dest.st_uid || st.st_gid != dest.st_gid {
                    check(
                        posix::chown(&temp, Some(dest.st_uid), Some(dest.st_gid)),
                        "Set owner",
                    )?;
                }
                check(posix::chmod(&temp, dest.st_mode & 0o777), "Set permissions")?;
            }
            check(posix::fsync(fd), "Flush temporary file")?;
            let ready = metadata(&temp)?.ok_or("Temporary file vanished")?;
            let wanted = old.unwrap_or(st);
            if !replaceable(&ready)
                || ready.st_ino != st.st_ino
                || ready.st_dev != st.st_dev
                || ready.st_uid != wanted.st_uid
                || ready.st_gid != wanted.st_gid
                || ready.st_mode != wanted.st_mode
                || ready.st_size != self.editor.text().len() as i64
            {
                return Err(String::from("Temporary file changed or permissions differ"));
            }
            if !match (old, metadata(&path)?) {
                (Some(before), Some(now)) => same_file(&before, &now),
                (None, None) => true,
                _ => false,
            } {
                return Err(String::from("File changed while saving"));
            }
            Ok(())
        })();
        if let Err(error) = result {
            let _ = posix::close(fd);
            if let (Some(st), Ok(Some(now))) = (staged, metadata(&temp)) {
                if now.st_dev == st.st_dev && now.st_ino == st.st_ino && now.st_uid == st.st_uid {
                    let _ = posix::unlink(&temp);
                }
            }
            return Err(error);
        }
        // Keep the staged copy for recovery if the filesystem failed during rename.
        let renamed = posix::rename(&temp, &path);
        let flushed = if renamed >= 0 { posix::fsync(fd) } else { 0 };
        let closed = posix::close(fd);
        if renamed < 0 {
            return Err(format!("Rename failed ({renamed}), check {temp}"));
        }
        check(flushed, "File replaced, final flush")?;
        check(closed, "File replaced, close")?;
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

fn create_temp(path: &str) -> Result<(String, i32)> {
    let dir = path.rfind('/').map_or("", |i| &path[..=i]);
    let parent = posix::stat(if dir.is_empty() { "." } else { dir })
        .map_err(|e| format!("Cannot inspect directory ({e})"))?;
    if parent.st_mode & S_IFMT != S_IFDIR
        || parent.st_uid != 0 && parent.st_uid != posix::geteuid()
        || parent.st_mode & 0o022 != 0 && parent.st_mode & 0o1000 == 0
    {
        return Err(String::from(
            "Choose a directory protected from other writers",
        ));
    }
    for attempt in 0..16 {
        let temp = format!("{dir}.nano-{}-{attempt}", posix::getpid());
        if temp == path {
            continue;
        }
        validate_path(&temp)?;
        let fd = posix::open(&temp, O_WRONLY | O_CREAT | O_EXCL, 0o600);
        if fd != -EEXIST {
            return Ok((temp, check(fd, "Create temporary file")?));
        }
    }
    Err(String::from("Temporary names in use"))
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
