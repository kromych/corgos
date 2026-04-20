//! `no_std + alloc` write-back Clock 4 KiB block cache for `corgos_fs`.
//!
//! Buffers block reads and coalesces writes in memory to reduce IPC round-trips to `blkdevd`.
//! Dirty blocks are written back on eviction or when callers explicitly invoke `flush_all()`,
//! so durability across crashes or unmounts requires an explicit flush.

#![forbid(unsafe_code)]

use crate::{BlockDevice, BLOCK_SIZE};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use spin::Mutex;

struct CacheSlot {
    blk_num: u32,
    valid: bool,
    dirty: bool,
    referenced: bool,
    data: Box<[u8; BLOCK_SIZE]>,
}

struct CacheInner<D: BlockDevice> {
    dev: D,
    capacity: usize,
    slots: Vec<CacheSlot>,
    index: BTreeMap<u32, usize>,
    clock_hand: usize,
    dirty_count: usize,
}

impl<D: BlockDevice> CacheInner<D> {
    fn evict_or_alloc(&mut self) -> Result<usize, i32> {
        if self.slots.len() < self.capacity {
            let idx = self.slots.len();
            self.slots.push(CacheSlot {
                blk_num: 0,
                valid: false,
                dirty: false,
                referenced: false,
                data: Box::new([0u8; BLOCK_SIZE]),
            });
            return Ok(idx);
        }

        // Second-chance (Clock) eviction: find the first unreferenced slot, clearing reference bits on pass.
        let victim = loop {
            let idx = self.clock_hand;
            self.clock_hand = (self.clock_hand + 1) % self.slots.len();
            if !self.slots[idx].referenced {
                break idx;
            }
            self.slots[idx].referenced = false;
        };

        if self.slots[victim].valid {
            let old_blk = self.slots[victim].blk_num;
            if self.slots[victim].dirty {
                self.dev.write_block(old_blk, &self.slots[victim].data)?;
                self.slots[victim].dirty = false;
                self.dirty_count = self.dirty_count.saturating_sub(1);
            }
            self.index.remove(&old_blk);
            self.slots[victim].valid = false;
        }
        Ok(victim)
    }

    fn flush_all(&mut self) -> Result<(), i32> {
        if self.dirty_count == 0 {
            return Ok(());
        }
        for slot in &mut self.slots {
            if slot.valid && slot.dirty {
                self.dev.write_block(slot.blk_num, &slot.data)?;
                slot.dirty = false;
                self.dirty_count = self.dirty_count.saturating_sub(1);
            }
        }
        self.dirty_count = 0;
        Ok(())
    }
}

/// Write-back Clock-LRU cached wrapper around any [`BlockDevice`].
pub struct CachedBlockDev<D: BlockDevice> {
    total_blocks: u64,
    inner: Mutex<CacheInner<D>>,
}

impl<D: BlockDevice> CachedBlockDev<D> {
    /// Wrap `dev` with a cache holding up to `capacity_blocks` 4 KiB blocks (e.g. `2048` = 8 MiB).
    pub fn new(dev: D, capacity_blocks: usize) -> Self {
        let total_blocks = dev.block_count();
        let cap = capacity_blocks.max(16);
        Self {
            total_blocks,
            inner: Mutex::new(CacheInner {
                dev,
                capacity: cap,
                slots: Vec::new(),
                index: BTreeMap::new(),
                clock_hand: 0,
                dirty_count: 0,
            }),
        }
    }

    /// Flush all dirty cached blocks back to the underlying `BlockDevice`.
    pub fn flush_all(&self) -> Result<(), i32> {
        self.inner.lock().flush_all()
    }

    /// Return `true` if any cached block currently holds unflushed writes (O(1)).
    pub fn has_dirty(&self) -> bool {
        self.inner.lock().dirty_count > 0
    }
}

impl<D: BlockDevice> BlockDevice for CachedBlockDev<D> {
    fn block_count(&self) -> u64 {
        self.total_blocks
    }

    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        let mut g = self.inner.lock();
        if let Some(&idx) = g.index.get(&blk_num) {
            let slot = &mut g.slots[idx];
            slot.referenced = true;
            dst.copy_from_slice(&slot.data[..]);
            return Ok(());
        }
        let idx = g.evict_or_alloc()?;
        g.dev.read_block(blk_num, dst)?;
        let slot = &mut g.slots[idx];
        slot.blk_num = blk_num;
        slot.valid = true;
        slot.dirty = false;
        slot.referenced = true;
        slot.data.copy_from_slice(dst);
        g.index.insert(blk_num, idx);
        Ok(())
    }

    fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        let mut g = self.inner.lock();
        if let Some(&idx) = g.index.get(&blk_num) {
            let was_dirty = g.slots[idx].dirty;
            let slot = &mut g.slots[idx];
            slot.data.copy_from_slice(src);
            slot.dirty = true;
            slot.referenced = true;
            if !was_dirty {
                g.dirty_count += 1;
            }
            return Ok(());
        }
        let idx = g.evict_or_alloc()?;
        let slot = &mut g.slots[idx];
        slot.blk_num = blk_num;
        slot.valid = true;
        slot.dirty = true;
        slot.referenced = true;
        slot.data.copy_from_slice(src);
        g.dirty_count += 1;
        g.index.insert(blk_num, idx);
        Ok(())
    }
}
