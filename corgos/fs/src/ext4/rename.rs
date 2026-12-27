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
    fn publish(self) -> Result<(), i32> {
        for (index, change) in self.changes.iter().enumerate() {
            if let Err(mut error) = self.base.write_block(change.number, &change.after) {
                // A failed write may have transferred part of a block.
                // Restore it too, and attempt every remaining undo even
                // if the device has gone offline.
                for undo in self.changes[..=index].iter().rev() {
                    if self.base.write_block(undo.number, &undo.before).is_err() {
                        error = -EIO;
                    }
                }
                return Err(error);
            }
        }
        Ok(())
    }
}

impl<D: BlockDevice> ExtFs<D> {
    pub fn rename(&mut self, old_path: &str, new_path: &str) -> Result<(), i32> {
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
            Ok(ino) if ino == src => return Ok(()),
            Ok(ino) => {
                let dst_dir = self.read_inode(ino)?.mode as u32 & S_IFMT == S_IFDIR;
                if is_dir != dst_dir {
                    return Err(if is_dir { -ENOTDIR } else { -EISDIR });
                }
                true
            }
            Err(e) if e == -ENOENT => false,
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
            now_unix: self.now_unix,
        };
        if dst {
            if is_dir {
                tx.rmdir(new_path)?;
            } else {
                tx.unlink(new_path)?;
            }
        }
        let kind = tx.remove_dir_entry(old_parent, old_name, src)?;
        tx.add_dir_entry(new_parent, src, kind, new_name)?;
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
        tx.dev.publish()?;
        self.sb = tx.sb;
        self.groups = tx.groups;
        self.group_next_bit = tx.group_next_bit;
        self.dirty_groups = tx.dirty_groups;
        self.last_alloc_group = tx.last_alloc_group;
        self.meta_dirty = tx.meta_dirty;
        Ok(())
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
            parent = self
                .read_dir_entries(parent)?
                .into_iter()
                .find(|(_, _, name)| name == "..")
                .ok_or(-EIO)?
                .0;
        }
        Err(-ELOOP)
    }
}
