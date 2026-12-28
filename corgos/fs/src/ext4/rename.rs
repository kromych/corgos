//! Stage the namespace and allocator edits of a single rename. The VFS
//! serializes callers, so no reader sees intermediate names. This is not
//! an on-disk journal. A power failure or permanent media error can still
//! require filesystem recovery.

use super::*;
use alloc::boxed::Box;

// Normal lockfile replacements touch only a few blocks. Bound scratch
// space even if releasing an unusually fragmented destination.
const MAX_CHANGES: usize = 256;
type Block = [u8; BLOCK_SIZE];

struct Change {
    number: u32,
    before: Box<Block>,
    after: Box<Block>,
}

struct Staged<'a, D> {
    base: &'a mut D,
    changes: Vec<Change>,
}

impl<D: BlockDevice> BlockDevice for Staged<'_, D> {
    fn block_count(&self) -> u64 {
        self.base.block_count()
    }

    fn flush(&mut self) -> Result<(), i32> {
        // Retirements from before the transaction may still be cached.
        // The staged changes themselves must stay private until publish.
        self.base.flush()
    }

    fn read_block(&self, number: u32, dst: &mut Block) -> Result<(), i32> {
        if let Some(change) = self.changes.iter().find(|c| c.number == number) {
            dst.copy_from_slice(change.after.as_slice());
            Ok(())
        } else {
            self.base.read_block(number, dst)
        }
    }

    fn write_block(&mut self, number: u32, src: &Block) -> Result<(), i32> {
        if let Some(change) = self.changes.iter_mut().find(|c| c.number == number) {
            change.after.copy_from_slice(src);
            return Ok(());
        }
        if self.changes.len() >= MAX_CHANGES {
            return Err(-ENOMEM);
        }
        let mut before = Box::new([0; BLOCK_SIZE]);
        self.base.read_block(number, &mut before)?;
        self.changes.push(Change {
            number,
            before,
            after: Box::new(*src),
        });
        Ok(())
    }
}

impl<D: BlockDevice> Staged<'_, D> {
    fn publish(mut self, switch: Option<u32>) -> Result<(), i32> {
        // The staged file must be durable before publishing its inode.
        // Persist the directory switch before reclaiming the old inode or
        // blocks, even when writeback sorts by block number.
        if let Some(number) = switch {
            let index = self.changes.iter().position(|c| c.number == number).ok_or(-EIO)?;
            self.changes.swap(0, index);
            self.base.flush()?;
        }
        let mut touched = 0;
        let result = (|| {
            for change in &self.changes {
                // The failed block itself may have been partially transferred.
                touched += 1;
                self.base.write_block(change.number, &change.after)?;
                if switch == Some(change.number) {
                    self.base.flush()?;
                }
            }
            // The cache may accept every write above, then fail midway
            // through a batch. Do not release the before-images yet.
            self.base.writeback()
        })();
        if let Err(error) = result {
            // The switch may already be durable even if its flush failed.
            // Restore its inode and allocation metadata before pointing
            // the directory entry back to it, then commit the name itself.
            let mut failed = false;
            for undo in self.changes[..touched].iter().rev() {
                if switch == Some(undo.number) && touched > 1 {
                    if failed {
                        return Err(-EIO);
                    }
                    self.base.flush()?;
                }
                failed |= self.base.write_block(undo.number, &undo.before).is_err();
            }
            if switch.is_some() {
                self.base.flush()?;
            } else {
                self.base.writeback().map_err(|_| -EIO)?;
            }
            return Err(if failed && error != -EROFS { -EIO } else { error });
        }
        Ok(())
    }
}

impl<D: BlockDevice> ExtFs<D> {
    pub fn rename(&mut self, old_path: &str, new_path: &str) -> Result<(), i32> {
        self.rename_changed(old_path, new_path).map(|_| ())
    }

    /// False means the names already refer to the same inode. Keep
    /// descriptors on both paths attached to the original file.
    pub fn rename_changed(&mut self, old_path: &str, new_path: &str) -> Result<bool, i32> {
        let (old_dir, old_name) = Self::split_parent(old_path)?;
        let (new_dir, new_name) = Self::split_parent(new_path)?;
        for name in [old_name, new_name] {
            if matches!(name, "." | "..") || name.as_bytes().contains(&0) {
                return Err(-EINVAL);
            }
            if name.len() > u8::MAX as usize {
                return Err(-ENAMETOOLONG);
            }
        }
        let src = self.resolve_path_nofollow(old_path)?;
        if src <= 10 {
            return Err(-EIO);
        }
        let is_dir = self.read_inode(src)?.mode as u32 & S_IFMT == S_IFDIR;
        let old_parent = self.resolve_path(old_dir)?;
        let new_parent = self.resolve_path(new_dir)?;
        let dst = match self.resolve_path_nofollow(new_path) {
            Ok(ino) if ino == src => return Ok(false),
            Ok(ino) => {
                let dst_dir = self.read_inode(ino)?.mode as u32 & S_IFMT == S_IFDIR;
                if is_dir != dst_dir {
                    return Err(if is_dir { -ENOTDIR } else { -EISDIR });
                }
                Some(ino)
            }
            Err(e) if e == -ENOENT => None,
            Err(e) => return Err(e),
        };
        for parent in [old_parent, new_parent] {
            if self.read_inode(parent)?.uses_extents() {
                return Err(-EACCES);
            }
        }
        if is_dir && old_parent != new_parent {
            self.validate_move(src, new_parent)?;
        }

        // Unlink may free blocks, inodes or attributes. Keep the allocation
        // hints and counters private as well as the actual directory writes.
        let mut tx = ExtFs {
            dev: Staged {
                base: &mut self.dev,
                changes: Vec::new(),
            },
            sb: self.sb,
            groups: self.groups.clone(),
            group_next_bit: self.group_next_bit.clone(),
            dirty_groups: self.dirty_groups.clone(),
            last_alloc_group: self.last_alloc_group,
            meta_dirty: self.meta_dirty,
            retired: self.retired,
            allocation_fenced: self.allocation_fenced,
            now_unix: self.now_unix,
        };
        // Check the original destination for emptiness while it still
        // contains every child, including the source of a possible move.
        if let (true, Some(ino)) = (is_dir, dst) {
            tx.unlink_inner(new_parent, new_name, ino, true, None)?;
        }
        let (kind, _) = tx.edit_dir_entry(old_parent, old_name, src, None)?;
        let switch = if let (false, Some(ino)) = (is_dir, dst) {
            Some(tx.unlink_inner(new_parent, new_name, ino, false, Some((src, kind)))?)
        } else {
            tx.add_dir_entry(new_parent, src, kind, new_name)?;
            None
        };
        if is_dir && old_parent != new_parent {
            tx.update_dotdot(src, new_parent)?;
            let mut old = tx.read_inode(old_parent)?;
            old.links_count = old.links_count.checked_sub(1).ok_or(-EIO)?;
            old.mtime = tx.now_unix;
            old.ctime = tx.now_unix;
            tx.write_inode(&old)?;
            let mut new = tx.read_inode(new_parent)?;
            new.links_count = new.links_count.checked_add(1).ok_or(-EIO)?;
            new.mtime = tx.now_unix;
            new.ctime = tx.now_unix;
            tx.write_inode(&new)?;
        }
        tx.dev.publish(switch)?;
        self.sb = tx.sb;
        self.groups = tx.groups;
        self.group_next_bit = tx.group_next_bit;
        self.dirty_groups = tx.dirty_groups;
        self.last_alloc_group = tx.last_alloc_group;
        self.meta_dirty = tx.meta_dirty;
        self.retired |= tx.retired;
        Ok(true)
    }

    /// Lookup of ".." and emptiness checks must not depend on a truncated
    /// UTF-8 listing. A live entry with an arbitrary byte name counts too.
    pub(super) fn directory_parent(&self, ino: u32, require_empty: bool) -> Result<u32, i32> {
        let dir = self.read_inode(ino)?;
        if dir.mode as u32 & S_IFMT != S_IFDIR {
            return Err(-ENOTDIR);
        }
        if dir.size == 0 || !dir.size.is_multiple_of(BLOCK_SIZE as u64) {
            return Err(-EIO);
        }
        let blocks = dir.directory_blocks()?;
        let mut parent = None;
        let mut block = [0; BLOCK_SIZE];
        for lb in 0..blocks {
            let pb = self.get_inode_block(&dir, lb)?;
            if pb == 0 || pb >= self.sb.blocks_count {
                return Err(-EIO);
            }
            self.dev.read_block(pb, &mut block)?;
            let mut off = 0;
            while off < BLOCK_SIZE {
                if off + 8 > BLOCK_SIZE {
                    return Err(-EIO);
                }
                let entry = r32(&block, off);
                let len = r16(&block, off + 4) as usize;
                let n = block[off + 6] as usize;
                if len < 8 || !len.is_multiple_of(4) || off + len > BLOCK_SIZE {
                    return Err(-EIO);
                }
                if entry != 0 {
                    if n == 0 || 8 + n > len {
                        return Err(-EIO);
                    }
                    match &block[off + 8..off + 8 + n] {
                        b"." if lb == 0 && off == 0 && entry == ino => {}
                        b".." if lb == 0 && parent.is_none() => {
                            if !require_empty {
                                return Ok(entry);
                            }
                            parent = Some(entry);
                        }
                        b"." | b".." => return Err(-EIO),
                        _ if require_empty => return Err(-ENOTEMPTY),
                        _ => {}
                    }
                }
                off += len;
            }
        }
        parent.ok_or(-EIO)
    }

    fn validate_move(&self, src: u32, mut parent: u32) -> Result<(), i32> {
        // Compare inode numbers so intermediate symlinks cannot hide
        // a move under the source. Bound the walk even on cyclic media.
        for _ in 0..=2048 {
            if parent == src {
                return Err(-EINVAL);
            }
            if parent == EXT_ROOT_INO {
                return Ok(());
            }
            parent = self.directory_parent(parent, false)?;
        }
        Err(-ELOOP)
    }
}
