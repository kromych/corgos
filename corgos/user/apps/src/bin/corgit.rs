//! CorgOS filesystem adapter for the shared corgit command implementation.
#![no_std]
#![no_main]

extern crate alloc;

#[path = "corgit/deltas.rs"]
mod deltas;
#[path = "corgit/pipeline.rs"]
mod pipeline;
#[path = "corgit/remote.rs"]
mod remote;
#[path = "corgit/shared.rs"]
mod shared;
#[path = "corgit/ssh.rs"]
mod ssh;

use alloc::{boxed::Box, string::String, vec, vec::Vec};
use corgos_abi::posix::{
    DIRENTS_LONG_MAX, EDQUOT, EEXIST, ENAMETOOLONG, ENOENT, ENOMEM, ENOSPC, ENOSYS, EOPNOTSUPP,
    EPIPE, EXDEV, O_CREAT, O_EXCL, O_RDONLY, O_WRONLY, SEEK_CUR, SEEK_SET, SIGPIPE, S_IFDIR,
    S_IFMT, S_IFREG,
};
use corgos_git::{
    CheckoutWriter, Entry, Error, Fs, PackReader, PackWriter, Progress, Result, WorkingEntry,
};
use libposix::{self as posix, pprintln};

fn error(code: i32) -> Error {
    match -code {
        ENOENT => Error::NotFound,
        EEXIST => Error::Exists,
        ENAMETOOLONG => Error::TooLarge,
        EDQUOT => Error::Quota,
        ENOMEM => Error::OutOfMemory,
        ENOSPC => Error::NoSpace,
        EXDEV | EOPNOTSUPP => Error::Unsupported("atomic rename on this filesystem"),
        _ => Error::Io,
    }
}

fn checked(rc: i32) -> Result<()> {
    if rc < 0 {
        Err(error(rc))
    } else {
        Ok(())
    }
}

fn write(fd: i32, mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
        let n = posix::write(fd, data);
        if fd == 1 && n == -EPIPE as isize {
            return Err(Error::OutputClosed);
        }
        if n == -EDQUOT as isize && fd != 1 {
            // Our exclusive files are sequential, unlike redirected stdout.
            // libposix reports any partial progress before the failed chunk.
            if let Ok(limits) = posix::get_user_limits(posix::geteuid()) {
                let offset = posix::lseek(fd, 0, SEEK_CUR);
                let chunk = data.len().min(posix::SHM_BYTES);
                return Err(Error::write_quota(offset, chunk, limits.max_file_bytes));
            }
        }
        if n <= 0 {
            return Err(error(n as i32));
        }
        data = &data[n as usize..];
    }
    Ok(())
}

struct Reader {
    fd: i32,
    legacy_pos: Option<u64>,
    positional_only: bool,
    size: u64,
}

impl Drop for Reader {
    fn drop(&mut self) {
        posix::close(self.fd);
    }
}

impl PackReader for Reader {
    fn resolve_deltas(&mut self, job: &mut dyn corgos_git::DeltaJob, budget: u64) -> Result<bool> {
        if self.legacy_pos.is_some() {
            return Ok(false);
        }
        // Forked descriptors share a seek offset. Never fall back to seek
        // and read in a worker, even after a POSIX service restart.
        self.positional_only = true;
        let result = deltas::run(self, job, budget);
        self.positional_only = false;
        result
    }

    fn len(&self) -> u64 {
        self.size
    }

    fn read_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        if offset > self.size || buf.len() as u64 > self.size - offset {
            return Err(Error::Invalid("pack read range"));
        }
        while !buf.is_empty() {
            let target = i64::try_from(offset).map_err(|_| Error::TooLarge)?;
            let n = if let Some(pos) = &mut self.legacy_pos {
                if *pos != offset {
                    if posix::lseek(self.fd, target, SEEK_SET) != target {
                        return Err(Error::Io);
                    }
                    *pos = offset;
                }
                posix::read(self.fd, buf)
            } else {
                let n = posix::pread(self.fd, buf, target);
                if n == -ENOSYS as isize && !self.positional_only {
                    // This private descriptor starts at zero. No previous
                    // positional read could have advanced it.
                    self.legacy_pos = Some(0);
                    continue;
                }
                n
            };
            if n <= 0 {
                return Err(error(n as i32));
            }
            offset += n as u64;
            if self.legacy_pos.is_some() {
                self.legacy_pos = Some(offset);
            }
            buf = &mut buf[n as usize..];
        }
        Ok(())
    }
}

struct Local {
    cwd_len: usize,
}

impl Local {
    fn validate(&self, path: &str) -> Result<()> {
        if path.is_empty() || path.as_bytes().contains(&0) {
            return Err(Error::Invalid("path"));
        }
        let base = if path.starts_with('/') {
            0
        } else {
            self.cwd_len + 1
        };
        if path.len() + base > 4095 || path.split('/').any(|name| name.len() > 255) {
            return Err(Error::TooLarge);
        }
        Ok(())
    }

    fn read_sized(&self, path: &str, length: i64, limit: usize) -> Result<Vec<u8>> {
        let size = usize::try_from(length).map_err(|_| Error::TooLarge)?;
        if size > limit {
            return Err(Error::TooLarge);
        }
        let mut bytes = vec![0; size];
        let fd = posix::open(path, O_RDONLY, 0);
        checked(fd)?;
        let result = (|| {
            let mut offset = 0;
            while offset < size {
                let n = posix::read(fd, &mut bytes[offset..]);
                if n <= 0 {
                    return Err(Error::Io);
                }
                offset += n as usize;
            }
            if posix::read(fd, &mut [0]) != 0 {
                return Err(Error::Io);
            }
            Ok(())
        })();
        let close = checked(posix::close(fd));
        result.and(close)?;
        Ok(bytes)
    }

    fn create_file(&self, path: &str, data: &[u8], executable: bool, flush: bool) -> Result<()> {
        self.validate(path)?;
        let mode = if executable { 0o700 } else { 0o600 };
        let fd = posix::open(path, O_WRONLY | O_CREAT | O_EXCL, mode);
        checked(fd)?;
        let mut result = write(fd, data);
        if result.is_ok() && flush {
            result = checked(posix::fsync(fd));
        }
        if let Err(e) = result.and(checked(posix::close(fd))) {
            checked(posix::unlink(path))?;
            return Err(e);
        }
        Ok(())
    }
}

impl Progress for Local {
    fn now_ms(&self) -> u64 {
        libcorgo::sys::clock_ns() / 1_000_000
    }

    fn write_status(&self, bytes: &[u8]) -> bool {
        posix::write(2, bytes) == bytes.len() as isize
    }
}

impl Fs for Local {
    fn clone_summary(&self) -> Option<&dyn Progress> {
        Some(self)
    }

    fn clone_progress(&self) -> Option<&dyn Progress> {
        (posix::isatty(1) && posix::isatty(2)).then_some(self)
    }

    fn absolute(&self, path: &str) -> Result<Option<String>> {
        let cwd = posix::getcwd();
        Ok(Some(if path.starts_with('/') {
            String::from(path)
        } else {
            alloc::format!("{}/{path}", cwd.trim_end_matches('/'))
        }))
    }
    fn check_metadata_path(&self, rel: &str) -> Result<()> {
        let mut parts = rel.rsplit('/');
        let leaf = parts.next().unwrap_or("").len() + ".lock".len();
        let longest = leaf.max(parts.map(str::len).max().unwrap_or(0));
        if longest > 255 {
            return Err(Error::TooLarge);
        }
        if longest >= 63 {
            // Never create a ref that this installation cannot enumerate.
            // Old servers reject the new opcode even on an empty page.
            match posix::getdents_long_from("/", usize::MAX) {
                Err(e) if e == -ENOSYS => return Err(Error::TooLarge),
                Err(e) => return Err(error(e)),
                Ok(_) => (),
            }
        }
        Ok(())
    }

    fn unix_seconds(&self) -> Result<u64> {
        corgos_apps::net_client::unix_seconds().map_err(|_| Error::Invalid("system time"))
    }

    fn executable(&self, path: &str) -> Result<bool> {
        self.validate(path)?;
        let st = posix::lstat(path).map_err(error)?;
        if st.st_mode & S_IFMT != S_IFREG {
            return Err(Error::Invalid("file type"));
        }
        Ok(st.st_mode & 0o100 != 0)
    }

    fn kind(&self, path: &str) -> Result<Option<Entry>> {
        self.validate(path)?;
        match posix::lstat(path) {
            Ok(st) => Ok(Some(match st.st_mode & S_IFMT {
                S_IFREG => Entry::File,
                S_IFDIR => Entry::Directory,
                _ => Entry::Other,
            })),
            Err(e) if e == -ENOENT => Ok(None),
            Err(e) => Err(error(e)),
        }
    }

    fn read(&self, path: &str, limit: usize) -> Result<Vec<u8>> {
        self.validate(path)?;
        let st = posix::lstat(path).map_err(error)?;
        if st.st_mode & S_IFMT != S_IFREG {
            return Err(Error::Invalid("file type"));
        }
        self.read_sized(path, st.st_size, limit)
    }

    fn working_entry(&self, path: &str, limit: usize) -> Result<Option<WorkingEntry>> {
        self.validate(path)?;
        let st = match posix::lstat(path) {
            Ok(st) => st,
            Err(e) if e == -ENOENT => return Ok(None),
            Err(e) => return Err(error(e)),
        };
        Ok(Some(match st.st_mode & S_IFMT {
            S_IFREG => WorkingEntry::File {
                executable: st.st_mode & 0o100 != 0,
                data: self.read_sized(path, st.st_size, limit)?,
            },
            S_IFDIR => WorkingEntry::Directory,
            _ => WorkingEntry::Link(self.read_link(path)?),
        }))
    }

    fn list(&self, path: &str) -> Result<Vec<String>> {
        self.validate(path)?;
        let mut entries = Vec::new();
        let mut offset = 0;
        loop {
            let batch = posix::getdents_checked_from(path, offset).map_err(error)?;
            let count = batch.len();
            for entry in batch {
                let name = entry.checked_name().map_err(error)?;
                if !matches!(name, "." | "..") {
                    if entries.len() >= 16_384 {
                        return Err(Error::TooLarge);
                    }
                    entries.push(String::from(name));
                }
            }
            if count < DIRENTS_LONG_MAX {
                break;
            }
            offset += count;
        }
        Ok(entries)
    }

    fn mkdir(&self, path: &str) -> Result<()> {
        self.validate(path)?;
        checked(posix::mkdir(path, 0o700))
    }

    fn create(&self, path: &str, data: &[u8], executable: bool) -> Result<()> {
        self.create_file(path, data, executable, true)
    }

    fn reserve(&self, path: &str) -> Result<()> {
        self.create_file(path, &[], false, false)
    }

    fn symlink(&self, target: &str, path: &str) -> Result<()> {
        self.validate(path)?;
        if path.len() + target.len() + self.cwd_len + 3 > 4096 {
            return Err(Error::TooLarge);
        }
        checked(posix::symlink(target, path))
    }

    fn read_link(&self, path: &str) -> Result<String> {
        self.validate(path)?;
        posix::readlink(path).map_err(error)
    }

    fn open_pack(&self, path: &str) -> Result<Box<dyn PackReader>> {
        self.validate(path)?;
        let st = posix::lstat(path).map_err(error)?;
        if st.st_mode & S_IFMT != S_IFREG {
            return Err(Error::Invalid("pack file type"));
        }
        let size = u64::try_from(st.st_size).map_err(|_| Error::TooLarge)?;
        let fd = posix::open(path, O_RDONLY, 0);
        checked(fd)?;
        Ok(Box::new(Reader {
            fd,
            size,
            legacy_pos: None,
            positional_only: false,
        }))
    }

    fn split_pack(&self) -> Option<corgos_git::PackSplit> {
        pipeline::split()
    }

    fn growing_pack(&self, path: &str) -> Option<Box<dyn PackReader>> {
        self.validate(path).ok()?;
        let fd = posix::open(path, O_RDONLY, 0);
        if fd < 0 {
            return None;
        }
        // A separate open has its own cursor. The scanner uses only
        // ranges the producer has published after a completed write.
        Some(Box::new(Reader {
            fd,
            size: u64::MAX,
            legacy_pos: None,
            positional_only: false,
        }))
    }

    fn create_pack(
        &self,
        path: &str,
        populate: impl FnOnce(&mut PackWriter<'_>) -> Result<()>,
    ) -> Result<()> {
        self.validate(path)?;
        let fd = posix::open(path, O_WRONLY | O_CREAT | O_EXCL, 0o600);
        checked(fd)?;
        let result = populate(&mut |data| write(fd, data))
            .and_then(|_| checked(posix::fsync(fd)))
            .and(checked(posix::close(fd)));
        if result.is_err() {
            // Preserve the transfer failure if removing the incomplete
            // pack also fails. A later exclusive create still sees the lock.
            let _ = self.remove_file(path);
        }
        result
    }

    fn checkout_during<T>(
        &self,
        files: &[corgos_git::CheckoutFile<'_>],
        next: impl FnOnce(&dyn Fn() -> bool) -> Result<T>,
    ) -> Result<(T, corgos_git::CheckoutStamps)> {
        // The parent retains the mount anchor and the only checkout index.
        // A complete tail fits one normal sync group. Flush the final file
        // before reporting success, even when the next request failed.
        let write = |worker: Option<&dyn corgos_git::PackProducer>| {
            for (i, f) in files.iter().enumerate() {
                if let Some(w) = worker {
                    w.advance(i)?;
                }
                self.create_file(&f.path, &f.data, f.executable, i + 1 == files.len())?;
            }
            Ok(())
        };
        let value = pipeline::write_during(files.len(), write, next, || {
            if let Some(progress) = self.clone_progress() {
                progress.write_status(b"Writing verified files during fetch...\n");
            }
        })?;
        Ok((value, vec![None; files.len()]))
    }

    fn checkout_files<T>(
        &self,
        anchor: &str,
        populate: impl FnOnce(&mut CheckoutWriter<'_>) -> Result<T>,
    ) -> Result<T> {
        // CorgOS fsync flushes the entire mount. Hold its original identity
        // across the checkout so a detached USB device cannot be substituted.
        self.validate(anchor)?;
        let fd = posix::open(anchor, O_RDONLY, 0);
        checked(fd)?;
        let (mut files, mut bytes) = (0, 0);
        let result = populate(&mut |path, data, exec| {
            if files >= 128 || bytes >= 4 * 1024 * 1024 {
                checked(posix::fsync(fd))?;
                (files, bytes) = (0, 0);
            }
            self.create_file(path, data, exec, false)?;
            files += 1;
            bytes += data.len();
            Ok(())
        })
        .and_then(|value| {
            // Also cover any trailing directories and empty worktrees.
            checked(posix::fsync(fd))?;
            Ok(value)
        });
        let close = checked(posix::close(fd));
        let value = result?;
        close?;
        Ok(value)
    }

    fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.validate(from)?;
        self.validate(to)?;
        checked(posix::rename_atomic(from, to))
    }

    fn remove_dir(&self, path: &str) -> Result<()> {
        self.validate(path)?;
        checked(posix::rmdir(path))
    }

    fn remove_file(&self, path: &str) -> Result<()> {
        self.validate(path)?;
        checked(posix::unlink(path))
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let argv: Vec<_> = args.iter().skip(1).map(String::as_str).collect();
    let fs = Local {
        cwd_len: posix::getcwd().len(),
    };
    let (auth, args) = match argv.as_slice() {
        ["--auth-file", path, rest @ ..] => (Some(*path), rest),
        args => (None, args),
    };
    let mut peer = remote::Peer::new(auth);
    let result = corgos_git::execute_with_color(
        &fs,
        args,
        &mut peer,
        auth.is_some(),
        posix::isatty(1),
        &mut |buf| {
            let n = posix::read(0, buf);
            if n < 0 {
                Err(error(n as i32))
            } else {
                Ok(n as usize)
            }
        },
        &mut |data| write(1, data),
    );
    match result {
        Ok(()) => posix::exit(0),
        Err(Error::OutputClosed) => posix::exit(128 + SIGPIPE),
        Err(e @ Error::FileSizeLimit(_)) => {
            pprintln!("corgit: {e} (see ulimit -a)");
            posix::exit(1);
        }
        Err(e) => {
            pprintln!("corgit: {e}");
            posix::exit(1);
        }
    }
}
