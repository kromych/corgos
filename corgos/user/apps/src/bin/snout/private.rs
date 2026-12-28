//! Private no-clobber output for keys and snapshots.
use super::posix;
use corgos_abi::posix::{EEXIST, ENOENT, O_CREAT, O_EXCL, O_WRONLY, S_IFDIR, S_IFMT, S_IFREG};

const EXISTS: &str = "output already exists, choose a new file";

pub(super) fn check_destination(path: &str) -> Result<(), &'static str> {
    let prefix = if path.starts_with('/') {
        0
    } else {
        posix::getcwd().len() + 1
    };
    if path.is_empty()
        || path.ends_with('/')
        || path.chars().any(char::is_control)
        || prefix + path.len() > 4095
    {
        return Err("invalid file name or path too long");
    }
    match posix::lstat(path) {
        Ok(_) => return Err(EXISTS),
        Err(e) if e == -ENOENT => {}
        Err(_) => return Err("cannot check output path"),
    }
    let dir = path.rfind('/').map_or(".", |end| &path[..=end]);
    let parent = posix::stat(dir).map_err(|_| "cannot check output directory")?;
    if parent.st_mode & S_IFMT != S_IFDIR
        || parent.st_uid != 0 && parent.st_uid != posix::geteuid()
        || parent.st_mode & 0o022 != 0 && parent.st_mode & 0o1000 == 0
    {
        return Err("choose a directory protected from other writers");
    }
    Ok(())
}

pub(super) fn save(path: &str, mut data: &[u8]) -> Result<(), &'static str> {
    // Check with O_EXCL even though we rejected existing paths before capture.
    let fd = posix::open(path, O_WRONLY | O_CREAT | O_EXCL, 0o600);
    if fd < 0 {
        return Err(if fd == -EEXIST {
            EXISTS
        } else {
            "cannot create output file"
        });
    }
    let initial = posix::lstat(path).ok().filter(|st| {
        st.st_mode == S_IFREG | 0o600
            && st.st_uid == posix::geteuid()
            && st.st_nlink == 1
            && st.st_size == 0
    });
    let result = (|| {
        initial
            .as_ref()
            .ok_or("cannot verify private output file")?;
        while !data.is_empty() {
            let n = posix::write_private(fd, data);
            if n <= 0 || n as usize > data.len() {
                return Err("write failed");
            }
            data = &data[n as usize..];
        }
        if posix::fsync(fd) < 0 {
            return Err("cannot flush output");
        }
        Ok(())
    })();
    let closed = posix::close(fd);
    let result = result.and(if closed < 0 {
        Err("cannot close output")
    } else {
        Ok(())
    });
    if result.is_err() {
        if let (Some(created), Ok(now)) = (initial, posix::lstat(path)) {
            if created.st_dev == now.st_dev && created.st_ino == now.st_ino {
                let _ = posix::unlink(path);
            }
        }
    }
    result
}
