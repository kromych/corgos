//! Two banks of owner-only text files. A small, atomic commit record selects
//! one complete bank. Never restore an older ratchet on authentication failure.
use super::*;
use alloc::string::ToString;
use corgos_abi::posix::{
    EEXIST, ENOENT, ESRCH, O_CREAT, O_EXCL, O_RDONLY, O_WRONLY, PRIVATE_FILE_MAX, S_IFDIR, S_IFMT,
    S_IFREG,
};
use libposix as posix;
use zeroize::Zeroizing;

const CHUNKS: usize = snapshot::MAX_TEXT.div_ceil(PRIVATE_FILE_MAX);

fn check(rc: i32) -> Result<()> {
    if rc < 0 {
        Err(Error::Storage)
    } else {
        Ok(())
    }
}

fn remove_file(path: &str) -> Result<()> {
    let rc = posix::unlink(path);
    if rc == -ENOENT {
        Ok(())
    } else {
        check(rc)
    }
}

fn directory(path: &str) -> Result<String> {
    if path.is_empty() || path.chars().any(char::is_control) || posix::geteuid() != posix::getuid()
    {
        return Err(Error::Storage);
    }
    let full = if path.starts_with('/') {
        String::from(path)
    } else {
        let cwd = posix::getcwd();
        if !cwd.starts_with('/') {
            return Err(Error::Storage);
        }
        format!("{}/{path}", cwd.trim_end_matches('/'))
    };
    if full.len() > 4050 {
        return Err(Error::Storage);
    }
    let mut prefix = String::new();
    let uid = posix::geteuid();
    for component in full[1..].split('/') {
        if matches!(component, "" | "." | "..") {
            return Err(Error::Storage);
        }
        prefix.push('/');
        prefix.push_str(component);
        let last = prefix == full;
        let stat = match posix::lstat(&prefix) {
            Err(e) if e == -ENOENT && last => {
                check(posix::mkdir(&prefix, 0o700))?;
                posix::lstat(&prefix)
            }
            stat => stat,
        }
        .map_err(|_| Error::Storage)?;
        if stat.st_mode & S_IFMT != S_IFDIR
            || (stat.st_uid != uid && stat.st_uid != 0)
            || (stat.st_mode & 0o022 != 0 && stat.st_mode & 0o1000 == 0)
            || last && (stat.st_uid != uid || stat.st_mode != S_IFDIR | 0o700)
        {
            return Err(Error::Storage);
        }
    }
    Ok(full)
}

fn create(path: &str, data: &[u8]) -> Result<()> {
    if data.is_empty() || data.len() > PRIVATE_FILE_MAX {
        return Err(Error::Limit);
    }
    let fd = posix::open(path, O_WRONLY | O_CREAT | O_EXCL, 0o600);
    if fd == -EEXIST {
        return Err(Error::Busy);
    }
    check(fd)?;
    let valid = posix::lstat(path).is_ok_and(|s| {
        s.st_uid == posix::geteuid()
            && s.st_mode == S_IFREG | 0o600
            && s.st_nlink == 1
            && s.st_size == 0
    });
    let written = valid && posix::write_private(fd, data) == data.len() as isize;
    if posix::close(fd) < 0 || !written {
        if valid {
            posix::unlink(path);
        }
        return Err(Error::Storage);
    }
    Ok(())
}

struct Lock(String);
impl Lock {
    fn acquire(dir: &str) -> Result<Self> {
        let path = format!("{dir}/.device-lock");
        let pid = posix::getpid().to_string();
        match create(&path, pid.as_bytes()) {
            Ok(()) => return Ok(Self(path)),
            Err(Error::Busy) => (),
            Err(e) => return Err(e),
        }
        let recover = format!("{path}.recover");
        create(&recover, pid.as_bytes())?;
        let _recover = Self(recover);
        let owner = posix::read_private_text(&path)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or(Error::Busy)?;
        if owner <= 1 || posix::kill(owner, 0) != -ESRCH || posix::unlink(&path) < 0 {
            return Err(Error::Busy);
        }
        create(&path, pid.as_bytes())?;
        Ok(Self(path))
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        posix::unlink(&self.0);
    }
}

/// One exclusive local writer per directory from open through drop.
pub struct Store {
    _lock: Lock,
    dir: String,
    user: String,
    device: String,
}

impl Store {
    pub fn open(directory_path: &str, user: &str, device: &str) -> Result<Self> {
        validate(user, device)?;
        let dir = directory(directory_path)?;
        let lock = Lock::acquire(&dir)?;
        Ok(Self {
            _lock: lock,
            dir,
            user: user.into(),
            device: device.into(),
        })
    }

    fn path(&self, name: &str) -> String {
        format!("{}/.device-{name}", self.dir)
    }
    fn part(&self, slot: u8, index: usize) -> String {
        format!("{}/.device-{slot}-{index}", self.dir)
    }
    fn sync(&self) -> Result<()> {
        // fsync flushes the CorgOS mount, including directory changes.
        let fd = posix::open(&self.path("lock"), O_RDONLY, 0);
        check(fd)?;
        check(posix::fsync(fd)).and(check(posix::close(fd)))
    }

    fn read(&self) -> Result<Option<(u8, Device)>> {
        let head = match posix::read_private_text(&self.path("head")) {
            Ok(h) => Zeroizing::new(h),
            Err(e) if e == -ENOENT => return Ok(None),
            Err(_) => return Err(Error::Storage),
        };
        let mut fields = head.split(' ');
        let slot = match fields.next() {
            Some("0") => 0,
            Some("1") => 1,
            _ => return Err(Error::Corrupt),
        };
        let count = fields
            .next()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|v| (1..=CHUNKS).contains(v))
            .ok_or(Error::Corrupt)?;
        let key = fields.next().ok_or(Error::Corrupt)?;
        if fields.next().is_some() {
            return Err(Error::Corrupt);
        }
        let mut text = String::with_capacity(count * PRIVATE_FILE_MAX);
        for index in 0..count {
            let piece =
                posix::read_private_text(&self.part(slot, index)).map_err(|_| Error::Corrupt)?;
            if index + 1 < count && piece.len() != PRIVATE_FILE_MAX {
                return Err(Error::Corrupt);
            }
            text.push_str(&piece);
        }
        Ok(Some((
            slot,
            Device::restore(&self.user, &self.device, key, &text)?,
        )))
    }

    pub fn load(&self) -> Result<Option<Device>> {
        Ok(self.read()?.map(|(_, d)| d))
    }

    pub fn save(&mut self, device: &Device) -> Result<()> {
        if self.user != device.user_id() || self.device != device.device_id() {
            return Err(Error::Identity);
        }
        let slot = match self.read()? {
            Some((slot, old)) => {
                if old.ed25519() != device.ed25519() || old.curve25519() != device.curve25519() {
                    return Err(Error::Identity);
                }
                1 - slot
            }
            None => 0,
        };
        let sealed = device.seal()?;
        let parts = sealed.text.as_bytes().chunks(PRIVATE_FILE_MAX);
        let head = Zeroizing::new(format!("{slot} {} {}", parts.len(), sealed.key.as_str()));
        let next = self.path("next");
        remove_file(&next)?;
        for (index, chunk) in parts.enumerate() {
            let path = self.part(slot, index);
            remove_file(&path)?;
            create(&path, chunk)?;
        }
        create(&next, head.as_bytes())?;
        self.sync()?;
        check(posix::rename_atomic(&next, &self.path("head")))?;
        self.sync()
    }

    pub fn remove(&mut self) -> Result<()> {
        self.load()?.ok_or(Error::Corrupt)?;
        remove_file(&self.path("next"))?;
        check(posix::unlink(&self.path("head")))?;
        self.sync()?;
        for slot in 0..=1 {
            for index in 0..CHUNKS {
                remove_file(&self.part(slot, index))?;
            }
        }
        self.sync()
    }
}
