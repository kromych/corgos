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

pub mod cache;
pub mod ext4;
pub mod gpt;

pub use cache::CachedBlockDev;
pub use ext4::{ExtFeatures, ExtFs, ExtInode, BLOCK_SIZE};

/// 4 KiB-block storage backend trait.
pub trait BlockDevice {
    fn block_count(&self) -> u64;
    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32>;
    fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32>;
}
