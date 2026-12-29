//! Charge the logical length added to named files, including holes.
//! posixd serializes VFS operations, so a size observation stays valid until
//! the corresponding write or truncate finishes.
use super::{PosixState, IPC_SHM_MAX};
use corgos_abi::{cap::CapId, ipc::IpcMsg, posix::*};

enum Source<'a> {
    Shared(CapId, usize),
    Bytes(&'a [u8]),
}

impl PosixState {
    pub fn vfs_file_write_from_shm(&mut self, fid: u32, shm: CapId, len: usize) -> i64 {
        if shm == 0 && len != 0 {
            return -EFAULT as i64;
        }
        if self
            .open_files
            .get(&fid)
            .is_some_and(|f| f.unlinked_data.is_some())
        {
            let data = self.read_client_bytes(shm, len);
            return self.vfs_file_write(fid, None, &data);
        }
        self.write_file(fid, None, Source::Shared(shm, len))
    }

    pub fn vfs_file_write(&mut self, fid: u32, offset: Option<usize>, data: &[u8]) -> i64 {
        self.write_file(fid, offset, Source::Bytes(data))
    }

    fn write_file(&mut self, fid: u32, offset: Option<usize>, src: Source<'_>) -> i64 {
        let Some(f) = self.open_files.get_mut(&fid) else {
            return -EBADF as i64;
        };
        if !matches!(f.flags & 3, O_WRONLY | O_RDWR) {
            return -EBADF as i64;
        }
        if let (Some(buf), Source::Bytes(data)) = (&f.unlinked_data, &src) {
            return buf.write(&mut f.offset, offset, f.flags, data);
        }
        let n = match src {
            Source::Shared(_, n) => n,
            Source::Bytes(b) => b.len(),
        }
        .min(IPC_SHM_MAX);
        if n == 0 {
            return 0;
        }
        let mut off = offset.unwrap_or(f.offset);
        let append = offset.is_none() && f.flags & O_APPEND != 0;
        let media = f.media_id;
        let path = f.path.clone();
        let jail = self.jails.find_by_host_path(&path);
        let mut old = 0;
        if append || jail.is_some() {
            old = match self.vfs_file_stat(fid) {
                Ok(st) => st.st_size.max(0) as u64,
                Err(e) => return e as i64,
            };
            if append {
                off = old as usize;
            }
        }
        let Some(end) = off.checked_add(n) else {
            return -EINVAL as i64;
        };
        let reserved = (end as u64).saturating_sub(old);
        if let Some(id) = jail {
            if !self.jails.charge_disk(id, reserved) {
                return -EDQUOT as i64;
            }
        }
        // Metadata reads above also use shm_data. Stage byte slices only now.
        let shm = match src {
            Source::Shared(cap, _) => cap,
            Source::Bytes(data) => {
                self.write_shm_data(data);
                self.shm_data
            }
        };
        let rc = self
            .vfs_call_with_shm(PosixOp::Write, &path, off as u64, n as u64, media, shm)
            .map_or_else(i64::from, |r| r.words[0] as i64);
        if let Some(id) = jail {
            let growth = if rc > 0 {
                (off as u64 + rc as u64).saturating_sub(old)
            } else {
                0
            };
            self.jails.release_disk(id, reserved.saturating_sub(growth));
        }
        if rc > 0 && offset.is_none() {
            if let Some(f) = self.open_files.get_mut(&fid) {
                f.offset = off + rc as usize;
            }
        }
        rc
    }

    pub fn vfs_truncate(&mut self, path: &str, size: u64, media: u64) -> Result<IpcMsg, i32> {
        self.resize(path, size, |s| {
            s.vfs_call_owned(PosixOp::Truncate, path, size, 0, media)
        })
    }

    pub fn vfs_open_accounted(
        &mut self,
        path: &str,
        flags: u64,
        mode: u64,
        owner: u64,
    ) -> Result<IpcMsg, i32> {
        let open = |s: &Self| s.vfs_call_owned(PosixOp::Open, path, flags, mode, owner);
        if flags as u32 & O_TRUNC != 0 {
            self.resize(path, 0, open)
        } else {
            open(self)
        }
    }

    fn resize(
        &mut self,
        path: &str,
        size: u64,
        perform: impl FnOnce(&Self) -> Result<IpcMsg, i32>,
    ) -> Result<IpcMsg, i32> {
        let Some(id) = self.jails.find_by_host_path(path) else {
            return perform(self);
        };
        let stat = self.vfs_call(PosixOp::Stat, path, 0, 0)?;
        let rc = stat.words[0] as i64;
        if rc == -ENOENT as i64 {
            return perform(self);
        }
        if rc < 0 {
            return Err(rc as i32);
        }
        let old = self.read_shm_stat().st_size.max(0) as u64;
        let growth = size.saturating_sub(old);
        if !self.jails.charge_disk(id, growth) {
            return Err(-EDQUOT);
        }
        let result = perform(self);
        if result.as_ref().is_ok_and(|r| r.words[0] as i64 >= 0) {
            self.jails.release_disk(id, old.saturating_sub(size));
        } else {
            self.jails.release_disk(id, growth);
        }
        result
    }
}
