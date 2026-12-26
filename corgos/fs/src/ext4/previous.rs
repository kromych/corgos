//! Keep the previous boot's statistics in a private, fixed-size root file.

use super::*;
use corgos_abi::previous::{BootStats, BOOT_STATS_BYTES};

const PATH: &str = "/.corgos-boot";

impl<D: BlockDevice> ExtFs<D> {
    /// Replace only a recognized record. The caller flushes the filesystem
    /// together with the other shutdown writes.
    pub fn save_boot_stats(&mut self, stats: &BootStats) -> Result<Option<BootStats>, i32> {
        let bytes = stats.encode();
        BootStats::decode(&bytes).ok_or(-EINVAL)?;
        // This single-component lookup cannot follow an intermediate link.
        // We hold exclusive access to the filesystem until the write finishes.
        let previous = match self.resolve_path_nofollow(PATH) {
            Ok(ino) => {
                let inode = self.read_inode(ino)?;
                if inode.mode as u32 != (S_IFREG | 0o600)
                    || inode.uid != 0
                    || inode.gid != 0
                    || inode.links_count != 1
                {
                    return Err(-EACCES);
                }
                if inode.size != bytes.len() as u64 {
                    return Err(-EINVAL);
                }
                let mut old = [0; BOOT_STATS_BYTES];
                if self.read_file_into(PATH, 0, &mut old)? != old.len() {
                    return Err(-EIO);
                }
                Some(BootStats::decode(&old).ok_or(-EINVAL)?)
            }
            Err(e) if e == -ENOENT => {
                self.create_file(PATH, 0o600)?;
                None
            }
            Err(e) => return Err(e),
        };
        match self.write_file(PATH, 0, &bytes) {
            Ok(n) if n == bytes.len() => Ok(previous),
            result => {
                // A failed first write must not strand an empty marker that
                // later boots would correctly refuse to overwrite.
                if previous.is_none() {
                    let _ = self.unlink(PATH);
                }
                Err(result.err().unwrap_or(-EIO))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mkfs::{format_ext2, tests::SparseBlockDev};

    fn fixture() -> ExtFs<SparseBlockDev> {
        let mut dev = SparseBlockDev::new(256);
        format_ext2(&mut dev, "BOOT", 1_798_010_000).unwrap();
        ExtFs::mount(dev).unwrap()
    }

    #[test]
    fn boot_stats_survive_remount_and_reuse_the_same_block() {
        let mut fs = fixture();
        let first = BootStats {
            uptime_ms: 123,
            ..BootStats::default()
        };
        assert!(fs.save_boot_stats(&first).unwrap().is_none());
        let free = fs.free_blocks();
        let mut fs = ExtFs::mount(fs.into_device()).unwrap();
        let stat = fs.lstat_path(PATH).unwrap();
        assert_eq!(stat.st_mode, S_IFREG | 0o600);
        assert_eq!((stat.st_uid, stat.st_gid, stat.st_nlink), (0, 0, 1));
        let next = BootStats {
            uptime_ms: 456,
            ..BootStats::default()
        };
        let previous = fs.save_boot_stats(&next).unwrap().unwrap();
        assert_eq!(previous.uptime_ms, first.uptime_ms);
        assert_eq!(fs.read_file(PATH, 0, BLOCK_SIZE).unwrap(), next.encode());
        assert_eq!(fs.free_blocks(), free);
    }

    #[test]
    fn boot_stats_preserve_unrecognized_contents_and_unsafe_metadata() {
        let mut fs = fixture();
        let stats = BootStats::default();
        fs.create_file(PATH, 0o600).unwrap();
        for bytes in [&b"unrelated"[..], &[0x5a; BOOT_STATS_BYTES][..]] {
            fs.write_file(PATH, 0, bytes).unwrap();
            assert!(fs.save_boot_stats(&stats).is_err());
            assert_eq!(fs.read_file(PATH, 0, BLOCK_SIZE).unwrap(), bytes);
        }
        let original = BootStats {
            uptime_ms: 1,
            ..stats
        }
        .encode();
        fs.write_file(PATH, 0, &original).unwrap();
        for (mode, uid, gid) in [(0o644, 0, 0), (0o600, 1, 0), (0o600, 0, 1)] {
            fs.chmod(PATH, mode).unwrap();
            fs.chown(PATH, Some(uid), Some(gid), true).unwrap();
            assert!(fs.save_boot_stats(&stats).is_err());
            assert_eq!(fs.read_file(PATH, 0, BLOCK_SIZE).unwrap(), original);
        }
    }

    #[test]
    fn failed_first_write_leaves_no_empty_marker() {
        let mut fs = fixture();
        fs.create_file("/fill", 0o600).unwrap();
        // One free block is used for the single-indirect table.
        let bytes = (fs.free_blocks() as usize - 1) * BLOCK_SIZE;
        fs.write_file("/fill", 0, &vec![0; bytes]).unwrap();
        assert_eq!(fs.free_blocks(), 0);
        let stats = BootStats::default();
        assert_eq!(fs.save_boot_stats(&stats), Err(-ENOSPC));
        assert_eq!(fs.resolve_path_nofollow(PATH), Err(-ENOENT));
        fs.unlink("/fill").unwrap();
        assert_eq!(fs.save_boot_stats(&stats), Ok(None));
    }

    #[test]
    fn boot_stats_reject_symlinks_and_multiple_links_even_to_valid_records() {
        let mut fs = fixture();
        let stats = BootStats::default();
        let original = BootStats {
            uptime_ms: 1,
            ..stats
        }
        .encode();
        fs.create_file("/other", 0o600).unwrap();
        fs.write_file("/other", 0, &original).unwrap();
        fs.create_symlink(PATH, "/other").unwrap();
        assert!(fs.save_boot_stats(&stats).is_err());
        fs.unlink(PATH).unwrap();
        fs.create_hard_link("/other", PATH).unwrap();
        assert!(fs.save_boot_stats(&stats).is_err());
        assert_eq!(fs.read_file("/other", 0, BLOCK_SIZE).unwrap(), original);
    }
}
