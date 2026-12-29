//! File I/O is separate from the message parser. Incoming filenames are
//! hints only. A user-selected destination is published once, on success.
use super::Result;
use alloc::{format, string::String, vec::Vec};
use corgos_abi::posix::*;
use corgos_gfx::mail::File;
use corgos_net::mail::{safe_filename, Attachment};
use corgos_pkg::decompress::Sha256Hasher;
use libcorgo::sys;
use libposix as posix;

const CHANGED: &str = "Attachment changed. Remove it and attach again";
const DEST: &str = "Choose a new file in a writable private directory";

fn checked(path: &str) -> Result<(&str, &str)> {
    let (parent, name) = path.rsplit_once('/').ok_or(DEST)?;
    if path.len() > 1024
        || !path.starts_with('/')
        || !safe_filename(name)
        || parent.split('/').any(|s| matches!(s, "." | ".."))
        || path.chars().any(char::is_control)
        || path.contains("//")
    {
        return Err("Use an absolute file path with a safe basename");
    }
    Ok((parent, name))
}

fn digest(bytes: &[u8]) -> String {
    let mut hash = Sha256Hasher::new();
    hash.update(bytes);
    hash.finish_hex()
}

pub(super) fn describe(file: &Attachment, path: &str) -> File {
    File {
        name: file.name.clone(),
        bytes: file.data.len(),
        digest: digest(&file.data),
        path: path.into(),
    }
}

pub(super) fn verify(file: &Attachment, expected: &File) -> Result<()> {
    if file.name != expected.name
        || file.data.len() != expected.bytes
        || digest(&file.data) != expected.digest
    {
        return Err(CHANGED);
    }
    Ok(())
}

fn same(a: &PosixStat, b: &PosixStat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_uid == b.st_uid && a.st_mode == b.st_mode
}

pub(super) fn read(path: &str, remaining: usize) -> Result<Attachment> {
    let (_, name) = checked(path)?;
    let st = posix::lstat(path).map_err(|_| "Cannot find file")?;
    if st.st_mode & S_IFMT != S_IFREG || st.st_size < 0 {
        return Err("Choose a regular file");
    }
    let size = st.st_size as usize;
    if size > remaining {
        return Err("Attachments exceed 10 MiB");
    }
    let fd = posix::open(path, O_RDONLY | O_REGULAR_NOLINKS, 0);
    if fd < 0 {
        return Err("Cannot open file. Links are disabled");
    }
    let result = (|| {
        let mut data = Vec::new();
        data.try_reserve_exact(size)
            .map_err(|_| "Not enough memory for file")?;
        data.resize(size, 0);
        let mut rest = &mut data[..];
        while !rest.is_empty() {
            let n = posix::read_private(fd, rest);
            if n <= 0 {
                return Err("Incomplete attachment read");
            }
            rest = &mut rest[n as usize..];
        }
        let end = posix::lstat(path).map_err(|_| CHANGED)?;
        if posix::read_private(fd, &mut [0]) != 0
            || !same(&st, &end)
            || end.st_size != st.st_size
            || st.st_mtime != end.st_mtime
            || st.st_ctime != end.st_ctime
        {
            return Err(CHANGED);
        }
        Ok(Attachment {
            name: name.into(),
            data,
        })
    })();
    if posix::close(fd) != 0 {
        return Err("Error closing attachment");
    }
    result
}

/// The parent owns cleanup on cancellation. Only the child can spend
/// time writing the file. The process servicing UI events publishes it.
pub(super) struct Stage {
    pub fd: i32,
    temp: String,
    path: String,
    stat: PosixStat,
}

impl Stage {
    pub fn new(path: &str) -> Result<Self> {
        let (parent, _) = checked(path)?;
        match posix::lstat(path) {
            Err(e) if e == -ENOENT => (),
            Ok(_) => return Err("File already exists. Choose another name"),
            _ => return Err(DEST),
        }
        let dir = posix::lstat(if parent.is_empty() { "/" } else { parent }).map_err(|_| DEST)?;
        if dir.st_mode & S_IFMT != S_IFDIR
            || (dir.st_uid != posix::geteuid() && dir.st_uid != 0)
            || (dir.st_mode & 0o022 != 0 && dir.st_mode & 0o1000 == 0)
        {
            return Err(DEST);
        }
        let mut random = [0; 8];
        sys::random_bytes(&mut random);
        let temp = format!("{parent}/.mail-{:016x}.part", u64::from_ne_bytes(random));
        let fd = posix::open(
            &temp,
            O_WRONLY | O_CREAT | O_EXCL | O_REGULAR_NOLINKS,
            0o600,
        );
        if fd < 0 {
            return Err(DEST);
        }
        match posix::lstat(&temp) {
            Ok(stat)
                if stat.st_mode & (S_IFMT | 0o777) == S_IFREG | 0o600
                    && stat.st_uid == posix::geteuid() =>
            {
                Ok(Self {
                    fd,
                    temp,
                    path: path.into(),
                    stat,
                })
            }
            _ => {
                posix::close(fd);
                posix::unlink(&temp);
                Err(DEST)
            }
        }
    }

    pub fn write(&self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(32768) {
            if posix::write_private(self.fd, chunk) != chunk.len() as isize {
                return Err("Download failed while writing file");
            }
        }
        if posix::fsync(self.fd) != 0 {
            return Err("Cannot flush downloaded file");
        }
        Ok(())
    }

    fn intact(&self) -> bool {
        posix::lstat(&self.temp).is_ok_and(|s| same(&self.stat, &s))
    }

    pub fn publish(&mut self, expected: usize) -> Result<()> {
        let fd = core::mem::replace(&mut self.fd, -1);
        if posix::close(fd) != 0
            || !self.intact()
            || !posix::lstat(&self.temp).is_ok_and(|s| s.st_size == expected as i64)
        {
            return Err("Incomplete downloaded file");
        }
        match posix::rename_new(&self.temp, &self.path) {
            0 => {
                self.temp.clear();
                Ok(())
            }
            n if n == -EEXIST => Err("File already exists. Choose another name"),
            _ => Err("Cannot publish download on this filesystem"),
        }
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if self.fd >= 0 {
            posix::close(self.fd);
        }
        if !self.temp.is_empty() && self.intact() {
            posix::unlink(&self.temp);
        }
    }
}
