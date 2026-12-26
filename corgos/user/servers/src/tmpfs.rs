use alloc::vec::Vec;
use corgos_abi::posix::*;

/// Fixed-size page-chunked in-memory file for `/tmp` so sequential appends never trigger
/// multi-megabyte `Vec` reallocations and copies.
const TMPFS_CHUNK_SIZE: usize = 16384;
pub(super) const MAX_TMPFS_FILES: usize = 1024;
pub(super) const MAX_TMPFS_BYTES: usize = 32 * 1024 * 1024;

pub(super) struct TmpFile {
    len: usize,
    pub(super) mode: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    chunks: Vec<alloc::boxed::Box<[u8]>>,
}

impl TmpFile {
    pub(super) fn new_with_meta(mode: u32, uid: u32, gid: u32) -> Self {
        Self {
            len: 0,
            mode: S_IFREG | (mode & 0o777),
            uid,
            gid,
            chunks: Vec::new(),
        }
    }

    pub(super) fn new_dir(mode: u32, uid: u32, gid: u32) -> Self {
        Self {
            len: 0,
            mode: S_IFDIR | (mode & 0o7777),
            uid,
            gid,
            chunks: Vec::new(),
        }
    }

    pub(super) fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn clear(&mut self) {
        self.len = 0;
        self.chunks = Vec::new();
    }

    pub(super) fn allocated(&self) -> usize {
        self.chunks.len() * TMPFS_CHUNK_SIZE
    }

    // Account for whole allocations, including slack in the final chunk.
    // Commit neither length nor charge until all new chunks are available.
    pub(super) fn resize(&mut self, new_len: usize, used: &mut usize) -> Result<(), i32> {
        if new_len > MAX_TMPFS_BYTES {
            return Err(-ENOSPC);
        }
        let count = new_len.div_ceil(TMPFS_CHUNK_SIZE);
        let other = used.checked_sub(self.allocated()).ok_or(-EIO)?;
        let total = other.saturating_add(count * TMPFS_CHUNK_SIZE);
        if total > MAX_TMPFS_BYTES {
            return Err(-ENOSPC);
        }
        let original = self.chunks.len();
        if count == 0 {
            self.clear();
        } else if new_len < self.len {
            self.chunks.truncate(count);
            let rem = new_len % TMPFS_CHUNK_SIZE;
            if rem != 0 {
                if let Some(last) = self.chunks.last_mut() {
                    last[rem..].fill(0);
                }
            }
        } else if count > original {
            self.chunks
                .try_reserve(count - original)
                .map_err(|_| -ENOMEM)?;
            while self.chunks.len() < count {
                let mut chunk = Vec::new();
                if chunk.try_reserve_exact(TMPFS_CHUNK_SIZE).is_err() {
                    self.chunks.truncate(original);
                    return Err(-ENOMEM);
                }
                chunk.resize(TMPFS_CHUNK_SIZE, 0);
                self.chunks.push(chunk.into_boxed_slice());
            }
        }
        self.len = new_len;
        *used = total;
        Ok(())
    }

    pub(super) fn write_at(
        &mut self,
        offset: usize,
        data: &[u8],
        used: &mut usize,
    ) -> Result<(), i32> {
        if data.is_empty() {
            return Ok(());
        }
        let end = offset.checked_add(data.len()).ok_or(-ENOSPC)?;
        if end > self.len {
            self.resize(end, used)?;
        }
        let mut cur = offset;
        let mut src_off = 0usize;
        while src_off < data.len() {
            let ci = cur / TMPFS_CHUNK_SIZE;
            let co = cur % TMPFS_CHUNK_SIZE;
            let take = (TMPFS_CHUNK_SIZE - co).min(data.len() - src_off);
            self.chunks[ci][co..co + take].copy_from_slice(&data[src_off..src_off + take]);
            cur += take;
            src_off += take;
        }
        Ok(())
    }

    pub(super) fn read_at(&self, offset: usize, dst: &mut [u8]) -> usize {
        if offset >= self.len || dst.is_empty() {
            return 0;
        }
        let total = dst.len().min(self.len - offset);
        let mut cur = offset;
        let mut dst_off = 0usize;
        while dst_off < total {
            let ci = cur / TMPFS_CHUNK_SIZE;
            let co = cur % TMPFS_CHUNK_SIZE;
            let take = (TMPFS_CHUNK_SIZE - co).min(total - dst_off);
            dst[dst_off..dst_off + take].copy_from_slice(&self.chunks[ci][co..co + take]);
            cur += take;
            dst_off += take;
        }
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tmpfs_exhaustion_keeps_bytes_and_charge_then_recovers() {
        let dir = TmpFile::new_dir(0o700, 12, 13);
        assert!(dir.is_dir());
        assert_eq!((dir.uid, dir.gid), (12, 13));
        let mut file = TmpFile::new_with_meta(0o600, 0, 0);
        let mut used = MAX_TMPFS_BYTES - TMPFS_CHUNK_SIZE;
        file.write_at(0, b"persist", &mut used).unwrap();
        assert_eq!(used, MAX_TMPFS_BYTES);
        assert_eq!(
            file.write_at(TMPFS_CHUNK_SIZE, b"!", &mut used),
            Err(-ENOSPC)
        );
        assert_eq!(file.write_at(usize::MAX, b"x", &mut used), Err(-ENOSPC));
        assert_eq!(file.len(), 7);
        let mut buf = [0; 7];
        assert_eq!(file.read_at(0, &mut buf), 7);
        assert_eq!(&buf, b"persist");
        file.resize(2, &mut used).unwrap();
        file.resize(7, &mut used).unwrap();
        file.read_at(0, &mut buf);
        assert_eq!(&buf, b"pe\0\0\0\0\0");
        file.resize(0, &mut used).unwrap();
        assert_eq!(file.chunks.capacity(), 0);
        assert_eq!(used, MAX_TMPFS_BYTES - TMPFS_CHUNK_SIZE);
        file.write_at(0, b"ok", &mut used).unwrap();
        file.clear();
        assert_eq!(file.chunks.capacity(), 0);
        assert_eq!(file.allocated(), 0);
        assert!(MAX_TMPFS_FILES * TMPFS_CHUNK_SIZE <= used);
    }
}
