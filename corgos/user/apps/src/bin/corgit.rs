//! CorgOS filesystem adapter for the shared corgit command implementation.
#![no_std]
#![no_main]

extern crate alloc;

#[path = "corgit/remote.rs"]
mod remote;
#[path = "corgit/ssh.rs"]
mod ssh;

use alloc::{string::String, vec, vec::Vec};
use corgos_abi::posix::{
    PosixDirent, BLK_PROC_MAX_BYTES, EEXIST, ENAMETOOLONG, ENOENT, EOPNOTSUPP, EXDEV, O_CREAT,
    O_EXCL, O_RDONLY, O_WRONLY, S_IFDIR, S_IFMT, S_IFREG,
};
use corgos_git::{CheckoutWriter, Entry, Error, Fs, Result};
use libposix::{self as posix, pprintln};

fn error(code: i32) -> Error {
    match -code {
        ENOENT => Error::NotFound,
        EEXIST => Error::Exists,
        ENAMETOOLONG => Error::TooLarge,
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

fn write(fd: i32, data: &[u8]) -> Result<()> {
    if posix::write(fd, data) == data.len() as isize {
        Ok(())
    } else {
        Err(Error::Io)
    }
}

struct Local {
    cwd_len: usize,
}

impl Local {
    // The path IPC slot holds 4095 bytes after normalization. A directory
    // listing carries 63 bytes per name without a truncation indicator.
    fn validate(&self, path: &str) -> Result<()> {
        if path.is_empty() || path.as_bytes().contains(&0) {
            return Err(Error::Invalid("path"));
        }
        let base = if path.starts_with('/') {
            0
        } else {
            self.cwd_len + 1
        };
        if path.len() + base > 4095 || path.split('/').any(|name| name.len() >= 63) {
            return Err(Error::TooLarge);
        }
        Ok(())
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

impl Fs for Local {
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
        let size = usize::try_from(st.st_size).map_err(|_| Error::TooLarge)?;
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

    fn list(&self, path: &str) -> Result<Vec<String>> {
        self.validate(path)?;
        let mut entries = Vec::new();
        let mut offset = 0;
        loop {
            let batch = posix::getdents_from(path, offset).map_err(error)?;
            let count = batch.len();
            for entry in batch {
                let n = entry.d_namlen as usize;
                if n >= 63 {
                    return Err(Error::TooLarge);
                }
                let name = core::str::from_utf8(&entry.d_name[..n])
                    .map_err(|_| Error::Invalid("filename"))?;
                if !matches!(name, "." | "..") {
                    if entries.len() >= 16_384 {
                        return Err(Error::TooLarge);
                    }
                    entries.push(String::from(name));
                }
            }
            if count < BLK_PROC_MAX_BYTES / core::mem::size_of::<PosixDirent>() {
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
            self.create_file(path, data, exec, false)?;
            files += 1;
            bytes += data.len();
            if files >= 128 || bytes >= 4 * 1024 * 1024 {
                checked(posix::fsync(fd))?;
                (files, bytes) = (0, 0);
            }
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
    let result = corgos_git::network::run(&fs, args, &mut peer, &mut |data| write(1, data))
        .unwrap_or_else(|| {
            if auth.is_some() {
                return Err(Error::Invalid("--auth-file requires an HTTPS remote"));
            }
            corgos_git::run(&fs, args, &mut |data| write(1, data))
        });
    if let Err(e) = result {
        pprintln!("corgit: {e}");
        posix::exit(1);
    }
    posix::exit(0);
}
