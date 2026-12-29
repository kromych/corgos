//! `no_std + alloc` Ext2 / Ext3 / Ext4 filesystem library for CorgOS.
//!
//! Parameterized over [`BlockDevice`] so the same implementation runs inside userspace `vfsd`
//! (backed by `blkdevd` IPC) and natively on the host under `cargo test -p corgos_fs`.
//!
//! Limitations: fixed 4 KiB block size; read/write support covers Ext2/Ext3 block-mapped files
//! without journal replay, and Ext4 extent-tree inodes are read-only.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod apfs;
pub mod cache;
pub mod ext4;
pub mod fat32;
pub mod gpt;
pub mod hfsplus;
pub mod hpfs;
pub mod install_window;
pub mod iso9660;
pub mod mkfs;
pub mod ntfs;

pub use apfs::ApfsFs;
pub use cache::CachedBlockDev;
pub use ext4::{ExtFeatures, ExtFs, ExtInode, BLOCK_SIZE};
pub use fat32::Fat32Fs;
pub use hfsplus::HfsPlusFs;
pub use hpfs::HpfsFs;
pub use ntfs::NtfsFs;
use corgos_abi::posix::EIO;

/// Maximum contiguous 4 KiB blocks transferred in a single batched `BlockDevice` I/O call (512 KiB).
pub const MAX_BATCH_BLOCKS: usize = 128;
/// Maximum disjoint runs in a single cache writeback.
pub const MAX_BATCH_RUNS: usize = 32;

/// 4 KiB-block storage backend trait.
pub trait BlockDevice {
    fn block_count(&self) -> u64;
    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32>;
    fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32>;

    /// Check the whole span before issuing I/O or narrowing offsets to u32.
    fn check_span(&self, first: u32, count: usize) -> Result<(), i32> {
        let limit = self.block_count().min(u64::from(u32::MAX) + 1);
        if count as u64 > limit.saturating_sub(u64::from(first)) {
            return Err(-EIO);
        }
        Ok(())
    }

    /// Number of disjoint runs worth gathering before a synchronous write.
    fn max_write_runs(&self) -> usize {
        16
    }

    /// Read a block for a one-pass scan. Caches may skip insertion on a miss
    /// but must still return any pending writes to the requested block.
    fn read_for_scan(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        self.read_blocks_for_scan(blk_num, core::slice::from_mut(dst))
    }

    /// Contiguous scan reads have the same cache-coherency and no-eviction
    /// requirements as a single block. Raw devices can issue one request.
    fn read_blocks_for_scan(&self, first: u32, dst: &mut [[u8; BLOCK_SIZE]]) -> Result<(), i32> {
        self.read_blocks(first, dst)
    }

    /// Write `blocks.len()` contiguous 4 KiB blocks starting at `start_blk`.
    fn write_blocks(&mut self, start_blk: u32, blocks: &[[u8; BLOCK_SIZE]]) -> Result<(), i32> {
        self.check_span(start_blk, blocks.len())?;
        for (i, blk) in blocks.iter().enumerate() {
            self.write_block(start_blk + i as u32, blk)?;
        }
        Ok(())
    }

    /// Write multiple non-contiguous runs `(start_blk, block_count)` packed sequentially in `blocks`.
    /// Block drivers with multi-command queues (e.g. NVMe) can submit all runs in one doorbell batch.
    fn write_block_runs(
        &mut self,
        runs: &[(u32, usize)],
        blocks: &[[u8; BLOCK_SIZE]],
    ) -> Result<(), i32> {
        let mut remaining = blocks.len();
        for &(start_blk, count) in runs {
            remaining = remaining.checked_sub(count).ok_or(-EIO)?;
            self.check_span(start_blk, count)?;
        }
        if remaining != 0 {
            return Err(-EIO);
        }
        let mut off = 0usize;
        for &(start_blk, count) in runs {
            if count == 1 {
                self.write_block(start_blk, &blocks[off])?;
            } else if count > 1 {
                self.write_blocks(start_blk, &blocks[off..off + count])?;
            }
            off += count;
        }
        Ok(())
    }

    /// Write the same run layout directly from borrowed cache pages. Return
    /// `None` only before any I/O to request the contiguous buffer fallback.
    fn write_cached_runs(
        &mut self,
        _runs: &[(u32, usize)],
        _pages: &[&[u8; BLOCK_SIZE]],
    ) -> Option<Result<(), i32>> {
        None
    }

    /// Read `dst.len()` contiguous 4 KiB blocks starting at `start_blk`.
    fn read_blocks(&self, start_blk: u32, dst: &mut [[u8; BLOCK_SIZE]]) -> Result<(), i32> {
        self.check_span(start_blk, dst.len())?;
        for (i, blk) in dst.iter_mut().enumerate() {
            self.read_block(start_blk + i as u32, blk)?;
        }
        Ok(())
    }

    /// Complete buffered writes to the device before releasing undo data.
    /// Direct devices already do this in write_block. Media cache barriers
    /// remain a separate operation so ordinary renames do not force fsync.
    fn writeback(&mut self) -> Result<(), i32> {
        Ok(())
    }

    /// Commit any volatile device write caches to non-volatile media.
    fn flush(&mut self) -> Result<(), i32> {
        Ok(())
    }
}

#[cfg(test)]
mod power_loss;
#[cfg(test)]
mod trace_disk;
