//! Open descriptions are shared by dup and fork. Separate opens have independent
//! offsets, but all descriptions of a removed inode must share one backing store.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
use corgos_abi::posix::{
    PosixStat, EACCES, EINVAL, EIO, EISDIR, ENAMETOOLONG, ENOSPC, O_APPEND, S_IFDIR, S_IFMT,
    S_IFREG,
};
use corgos_elf_posix::jail::{resolve_in_jail_with_symlinks_opt, strip_jail_prefix};

/// Native root may skip the permission walk. Open the target itself, but
/// unlink and rename the final entry without following it.
pub fn native_path(
    root: &str,
    path: &str,
    follow: bool,
    readlink: impl FnMut(&str) -> Option<String>,
) -> Result<String, i32> {
    if path.contains('\0') {
        return Err(-EINVAL);
    }
    let relative = strip_jail_prefix(root, path).ok_or(-EACCES)?;
    let (host, _) = resolve_in_jail_with_symlinks_opt(root, "/", &relative, follow, readlink)?;
    if host.len() > 4095 {
        return Err(-ENAMETOOLONG);
    }
    Ok(host)
}

pub const MAX_UNLINKED_BYTES: usize = 16 * 1024 * 1024;

pub struct OpenFileDesc {
    pub private: bool,
    pub path: String,
    /// Attachment selected at open. Zero on built-in filesystems.
    pub media_id: u64,
    pub offset: usize,
    pub flags: u32,
    pub refs: usize,
    pub unlinked_data: Option<Rc<UnlinkedFile>>,
}

pub struct UnlinkedFile {
    stat: PosixStat,
    pub bytes: RefCell<Vec<u8>>,
}

impl UnlinkedFile {
    pub fn stat(&self) -> PosixStat {
        let mut stat = self.stat;
        if !self.is_dir() {
            stat.st_size = self.bytes.borrow().len() as i64;
            stat.st_blocks = (stat.st_size + 511) / 512;
        }
        stat
    }

    pub fn is_dir(&self) -> bool {
        self.stat.st_mode & S_IFMT == S_IFDIR
    }

    pub fn write(
        &self,
        offset: &mut usize,
        explicit: Option<usize>,
        flags: u32,
        data: &[u8],
    ) -> i64 {
        if self.is_dir() {
            return -EISDIR as i64;
        }
        if data.is_empty() {
            return 0;
        }
        let mut buf = self.bytes.borrow_mut();
        let pos = explicit.unwrap_or(if flags & O_APPEND != 0 {
            buf.len()
        } else {
            *offset
        });
        let end = pos.saturating_add(data.len());
        if end > MAX_UNLINKED_BYTES {
            return -ENOSPC as i64;
        }
        if end > buf.len() {
            buf.resize(end, 0);
        }
        buf[pos..end].copy_from_slice(data);
        if explicit.is_none() {
            *offset = end;
        }
        data.len() as i64
    }
}

type Files = BTreeMap<u32, OpenFileDesc>;

/// The caller checks the open file limit, which is smaller than the ID space.
pub fn insert(files: &mut Files, next: &mut u32, file: OpenFileDesc) -> u32 {
    loop {
        let id = *next;
        *next = id.wrapping_add(1).max(1);
        if let alloc::collections::btree_map::Entry::Vacant(entry) = files.entry(id) {
            entry.insert(file);
            return id;
        }
    }
}

pub fn retain(files: &mut Files, id: u32) {
    if let Some(file) = files.get_mut(&id) {
        file.refs += 1;
    }
}

pub fn close(files: &mut Files, id: u32) {
    let Some(file) = files.get_mut(&id) else {
        return;
    };
    if file.refs > 1 {
        file.refs -= 1;
    } else {
        files.remove(&id);
    }
}

enum Backing {
    Linked(String),
    Unlinked(Rc<UnlinkedFile>),
}

pub struct Removal {
    media_id: u64,
    backing: Backing,
}

/// Prepare without changing any live description. On failure or a no-op rename
/// the caller simply drops the plan. Never copy bytes from a replacement mount.
pub fn prepare(
    files: &Files,
    path: &str,
    stat: impl FnOnce() -> Result<(PosixStat, u64), i32>,
    other_link: impl FnOnce(u64) -> Result<String, i32>,
    read: impl FnOnce(u64, usize) -> Result<Vec<u8>, i32>,
) -> Result<Option<Removal>, i32> {
    let mut open = files
        .values()
        .filter(|f| f.unlinked_data.is_none() && f.path == path)
        .peekable();
    if open.peek().is_none() {
        return Ok(None);
    }
    let (mut stat, media_id) = stat()?;
    if !open.any(|f| f.media_id == media_id) {
        return Ok(None);
    }
    let backing = if stat.st_mode & S_IFMT == S_IFREG && stat.st_nlink > 1 {
        Backing::Linked(other_link(media_id)?)
    } else {
        let bytes = match stat.st_mode & S_IFMT {
            S_IFDIR => Vec::new(),
            S_IFREG => {
                let size = usize::try_from(stat.st_size).map_err(|_| -EIO)?;
                if size > MAX_UNLINKED_BYTES {
                    return Err(-ENOSPC);
                }
                let bytes = read(media_id, size)?;
                if bytes.len() != size {
                    return Err(-EIO);
                }
                bytes
            }
            _ => return Ok(None),
        };
        // The filesystem can reuse its inode number immediately. Reserve one
        // synthetic number per snapshot until the last independent open closes.
        let used: BTreeSet<_> = files
            .values()
            .filter_map(|f| f.unlinked_data.as_ref().map(|d| d.stat.st_ino))
            .collect();
        stat.st_ino = (1u64 << 63..).find(|ino| !used.contains(ino)).unwrap();
        stat.st_nlink = 0;
        Backing::Unlinked(Rc::new(UnlinkedFile {
            stat,
            bytes: RefCell::new(bytes),
        }))
    };
    Ok(Some(Removal { media_id, backing }))
}

pub fn move_path(path: &mut String, old: &str, new: &str) {
    if path
        .strip_prefix(old)
        .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
    {
        path.replace_range(..old.len(), new);
    }
}

/// Apply only after a successful, namespace-changing operation. A destination
/// and a source must never both be rebound to the replacement.
pub fn commit(files: &mut Files, old: Option<&str>, path: &str, plan: Option<Removal>) {
    if plan.is_none() && old.is_none() {
        return;
    }
    for file in files.values_mut().filter(|f| f.unlinked_data.is_none()) {
        if file.path == path {
            if let Some(plan) = plan.as_ref().filter(|p| p.media_id == file.media_id) {
                match &plan.backing {
                    Backing::Linked(alias) => file.path.clone_from(alias),
                    Backing::Unlinked(data) => file.unlinked_data = Some(data.clone()),
                }
            }
        } else if let Some(old) = old {
            move_path(&mut file.path, old, path);
        }
    }
}
