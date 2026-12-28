//! Bounded text reads and same-directory publication for editors and settings.
use alloc::{format, string::String, vec::Vec};
use corgos_abi::posix::{
    PosixStat, EEXIST, EINTR, ENOENT, O_CREAT, O_EXCL, O_RDONLY, O_WRONLY, S_IFDIR, S_IFMT, S_IFREG,
};
use corgos_elf_posix::editor::{replaceable, same_file, MAX_BYTES, MAX_PATH};
use libposix as posix;

type Result<T> = core::result::Result<T, String>;

fn check(rc: i32, operation: &str) -> Result<i32> {
    if rc < 0 {
        Err(format!("{operation} failed ({rc})"))
    } else {
        Ok(rc)
    }
}

pub fn validate_path(path: &str) -> Result<()> {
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

pub fn metadata(path: &str) -> Result<Option<PosixStat>> {
    match posix::lstat(path) {
        Ok(st) if st.st_mode & S_IFMT == S_IFREG => Ok(Some(st)),
        Ok(_) => Err(String::from("Expected a regular file, no symbolic links")),
        Err(e) if e == -ENOENT => Ok(None),
        Err(e) => Err(format!("Cannot inspect file ({e})")),
    }
}

pub fn read_text(path: &str, st: &PosixStat, limit: usize) -> Result<String> {
    if st.st_size < 0 || st.st_size as usize > limit {
        return Err(format!("File exceeds {} KiB", limit / 1024));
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

fn verify_destination(path: &str, old: Option<&PosixStat>, original: Option<&str>) -> Result<()> {
    match (old, metadata(path)?) {
        (None, None) => return Ok(()),
        (None, Some(_)) => return Err(String::from("File already exists, choose another name")),
        (Some(expected), Some(now))
            if same_file(expected, &now)
                && match original {
                    Some(text) => read_text(path, &now, MAX_BYTES)? == text,
                    None => true,
                } =>
        {
            return Ok(());
        }
        _ => {}
    }
    Err(String::from(
        "File changed on disk, save under another name",
    ))
}

/// Supply the original contents when editing an existing document. An
/// absent old stat means the new name must still be free at publication.
pub fn save(
    path: &str,
    data: &[u8],
    old: Option<PosixStat>,
    original: Option<&str>,
    create_mode: u32,
) -> Result<()> {
    validate_path(path)?;
    if let Some(st) = &old {
        if !replaceable(st) {
            return Err(String::from(
                "Cannot replace a hard link or special mode file",
            ));
        }
        if !metadata(path)?.is_some_and(|now| same_file(st, &now)) {
            return Err(String::from(
                "File changed on disk, save under another name",
            ));
        }
        // Check write permission without truncating the destination.
        let fd = check(posix::open(path, O_WRONLY, 0), "Open for writing")?;
        check(posix::close(fd), "Close")?;
    } else {
        verify_destination(path, None, original)?;
    }
    let (temp, fd) = create_temp(path)?;
    let mut staged = None;
    let result = (|| {
        let st = metadata(&temp)?.ok_or("Temporary file vanished")?;
        if !replaceable(&st) || st.st_mode & 0o777 != 0o600 || st.st_uid != posix::geteuid() {
            return Err(String::from("Cannot create a private temporary file"));
        }
        staged = Some(st);
        crate::blocking_io::write_all(fd, data).map_err(|e| format!("Write failed ({e})"))?;
        verify_destination(path, old.as_ref(), original)?;
        if let Some(dest) = old {
            if st.st_uid != dest.st_uid || st.st_gid != dest.st_gid {
                check(
                    posix::chown(&temp, Some(dest.st_uid), Some(dest.st_gid)),
                    "Set owner",
                )?;
            }
        }
        let mode = old.map_or(create_mode, |src| src.st_mode & 0o777);
        if mode != 0o600 {
            check(posix::chmod(&temp, mode), "Set permissions")?;
        }
        check(posix::fsync(fd), "Flush temporary file")?;
        let ready = metadata(&temp)?.ok_or("Temporary file vanished")?;
        let wanted = old.unwrap_or(st);
        if !replaceable(&ready)
            || ready.st_ino != st.st_ino
            || ready.st_dev != st.st_dev
            || ready.st_uid != wanted.st_uid
            || ready.st_gid != wanted.st_gid
            || ready.st_mode != S_IFREG | mode
            || ready.st_size != data.len() as i64
        {
            return Err(String::from("Temporary file changed or permissions differ"));
        }
        if !match (old, metadata(path)?) {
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
    let renamed = posix::rename_atomic(&temp, path);
    let flushed = if renamed >= 0 { posix::fsync(fd) } else { 0 };
    let closed = posix::close(fd);
    if renamed < 0 {
        return Err(format!("Rename failed ({renamed}), check {temp}"));
    }
    check(flushed, "File replaced, final flush")?;
    check(closed, "File replaced, close")?;
    Ok(())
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
        let temp = format!("{dir}.edit-{}-{attempt}", posix::getpid());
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
