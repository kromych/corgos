//! Shared archive publication and quota accounting for jail, pkgget and iso.
use crate::blocking_io::write_all;
use alloc::{collections::BTreeSet, format, string::String};
use corgos_abi::posix::*;
use corgos_pkg::{FsSink, PkgError};
use libposix as posix;

/// The package resolver accepts an absolute host root. Resolve relative
/// command-line paths against the caller's directory before extraction.
pub fn archive_root(path: &str) -> String {
    use corgos_elf_posix::jail::canonicalize_jail_root;
    if path.starts_with('/') {
        canonicalize_jail_root(path)
    } else {
        canonicalize_jail_root(&format!("{}/{path}", posix::getcwd()))
    }
}

fn check(rc: i32, action: &str, path: &str) -> Result<(), PkgError> {
    if rc < 0 {
        Err(PkgError::IoError(format!("{action} {path} failed ({rc})")))
    } else {
        Ok(())
    }
}

/// A truncated archive or quota failure must not leave a partial destination
/// or leak its descriptor. Only finish_file publishes a completed member.
pub struct PendingFile {
    fd: i32,
    temp: String,
    path: String,
}

impl PendingFile {
    pub fn fd(&self) -> i32 {
        self.fd
    }
    pub fn temp_path(&self) -> &str {
        &self.temp
    }
}

impl Drop for PendingFile {
    fn drop(&mut self) {
        if self.fd >= 0 {
            posix::close(self.fd);
        }
        if !self.temp.is_empty() {
            let _ = posix::unlink(&self.temp);
        }
    }
}

pub struct ArchiveSink {
    known_dirs: BTreeSet<String>,
    pub written_bytes: u64,
    max_disk_bytes: u64,
}

impl ArchiveSink {
    pub fn new(max_disk_bytes: u64) -> Self {
        Self {
            known_dirs: BTreeSet::new(),
            written_bytes: 0,
            max_disk_bytes,
        }
    }
}

impl FsSink for ArchiveSink {
    type FileHandle = PendingFile;

    fn mkdir_p(&mut self, host_path: &str, mode: u32) -> Result<(), PkgError> {
        if self.known_dirs.contains(host_path) {
            return Ok(());
        }
        let mut cur = String::new();
        for comp in host_path.split('/').filter(|s| !s.is_empty()) {
            if !cur.is_empty() || host_path.starts_with('/') {
                cur.push('/');
            }
            cur.push_str(comp);
            if !self.known_dirs.contains(&cur) {
                let rc = posix::mkdir(&cur, if mode == 0 { 0o755 } else { mode });
                if rc == 0 || posix::stat(&cur).is_ok_and(|st| st.st_mode & S_IFMT == S_IFDIR) {
                    self.known_dirs.insert(cur.clone());
                } else {
                    return Err(PkgError::IoError(format!("mkdir {cur} failed: {rc}")));
                }
            }
        }
        Ok(())
    }

    fn create_file(&mut self, host_path: &str, mode: u32) -> Result<PendingFile, PkgError> {
        let (temp, fd) = Self::stage(host_path, |tmp| {
            posix::open(tmp, O_CREAT | O_WRONLY | O_EXCL, mode)
        })?;
        Ok(PendingFile {
            fd,
            temp,
            path: String::from(host_path),
        })
    }

    fn write_file(&mut self, file: &mut PendingFile, data: &[u8]) -> Result<(), PkgError> {
        let next = self.written_bytes.saturating_add(data.len() as u64);
        if self.max_disk_bytes > 0 && next > self.max_disk_bytes {
            return Err(PkgError::IoError(String::from(
                "jail disk quota exceeded during rootfs extract",
            )));
        }
        write_all(file.fd, data)
            .map_err(|e| PkgError::IoError(format!("write {} failed ({e})", file.path)))?;
        self.written_bytes = next;
        Ok(())
    }

    fn finish_file(&mut self, mut file: PendingFile) -> Result<(), PkgError> {
        let fd = core::mem::replace(&mut file.fd, -1);
        check(posix::close(fd), "close", &file.path)?;
        let mut rc = posix::rename_atomic(&file.temp, &file.path);
        // FAT has no atomic replace. Allow a new name there, while
        // leaving an existing destination alone on unsupported media.
        if rc == -EOPNOTSUPP && matches!(posix::lstat(&file.path), Err(e) if e == -ENOENT) {
            rc = posix::rename(&file.temp, &file.path);
        }
        check(rc, "publish", &file.path)?;
        file.temp.clear();
        Ok(())
    }

    fn create_symlink(&mut self, path: &str, target: &str) -> Result<(), PkgError> {
        Self::put_link(path, |tmp| posix::symlink(target, tmp))
    }

    fn create_hard_link(&mut self, existing: &str, new: &str) -> Result<(), PkgError> {
        let src = posix::stat(existing)
            .map_err(|e| PkgError::IoError(format!("stat {existing} failed ({e})")))?;
        if posix::lstat(new).is_ok_and(|dst| {
            src.st_ino != 0 && src.st_dev == dst.st_dev && src.st_ino == dst.st_ino
        }) {
            return Ok(());
        }
        Self::put_link(new, |tmp| posix::link(existing, tmp))
    }
}

impl ArchiveSink {
    fn stage(path: &str, mut create: impl FnMut(&str) -> i32) -> Result<(String, i32), PkgError> {
        let dir = path.rfind('/').map_or("", |i| &path[..=i]);
        for attempt in 0..16 {
            let temp = format!("{dir}.unpack-{}-{attempt}", posix::getpid());
            if temp == path {
                continue;
            }
            let rc = create(&temp);
            if rc == -EEXIST {
                continue;
            }
            check(rc, "create", &temp)?;
            return Ok((temp, rc));
        }
        Err(PkgError::IoError(String::from(
            "no temporary name available",
        )))
    }

    fn put_link(path: &str, create: impl Fn(&str) -> i32) -> Result<(), PkgError> {
        if matches!(posix::lstat(path), Err(e) if e == -ENOENT) {
            return check(create(path), "link", path);
        }
        let (temp, _) = Self::stage(path, create)?;
        let rc = posix::rename_atomic(&temp, path);
        if rc < 0 {
            let _ = posix::unlink(&temp);
        }
        check(rc, "publish link", path)
    }

    pub fn put(&mut self, path: &str, data: &[u8], mode: u32) -> Result<(), PkgError> {
        let mut file = self.create_file(path, mode)?;
        self.write_file(&mut file, data)?;
        self.finish_file(file)
    }
}
