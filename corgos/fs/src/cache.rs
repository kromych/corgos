//! `no_std + alloc` write-back Clock 4 KiB block cache for `corgos_fs`.
//!
//! Buffers block reads and coalesces writes in memory to reduce IPC round-trips to `blkdevd`.
//! Dirty blocks are written back on eviction or when callers explicitly invoke `flush_all()`,
//! so durability across crashes or unmounts requires an explicit flush.

#![forbid(unsafe_code)]

use crate::{BlockDevice, BLOCK_SIZE, MAX_BATCH_BLOCKS};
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
    batch_buf: Vec<[u8; BLOCK_SIZE]>,
}

impl<D: BlockDevice> CacheInner<D> {
    /// Coalesce and flush up to `MAX_BATCH_BLOCKS` contiguous dirty blocks starting at `start_blk`.
    fn flush_dirty_run(&mut self, start_blk: u32) -> Result<usize, i32> {
        self.batch_buf.clear();
        let mut run_slots = [0usize; MAX_BATCH_BLOCKS];
        let mut count = 0usize;
        let mut cur = start_blk;

        while count < MAX_BATCH_BLOCKS {
            let Some(&slot_idx) = self.index.get(&cur) else {
                break;
            };
            let slot = &self.slots[slot_idx];
            if !slot.valid || !slot.dirty {
                break;
            }
            self.batch_buf.push(*slot.data);
            run_slots[count] = slot_idx;
            count += 1;
            let Some(next) = cur.checked_add(1) else {
                break;
            };
            cur = next;
        }
        if count == 0 {
            return Ok(0);
        }
        if count == 1 {
            self.dev.write_block(start_blk, &self.batch_buf[0])?;
        } else {
            self.dev.write_blocks(start_blk, &self.batch_buf[..count])?;
        }
        for &slot_idx in &run_slots[..count] {
            self.slots[slot_idx].dirty = false;
            self.dirty_count = self.dirty_count.saturating_sub(1);
        }
        Ok(count)
    }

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
                // Opportunistically batch contiguous dirty blocks starting at `old_blk`
                // so sequential large-file writes flush 64 KiB per DMA transfer.
                self.flush_dirty_run(old_blk)?;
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
        let mut cursor = 0u32;
        while self.dirty_count > 0 {
            let next_dirty = self
                .index
                .range(cursor..)
                .find(|&(_, &idx)| self.slots[idx].valid && self.slots[idx].dirty)
                .map(|(&blk, _)| blk);
            let Some(start_blk) = next_dirty else {
                break;
            };
            let flushed = self.flush_dirty_run(start_blk)?;
            if flushed == 0 {
                break;
            }
            match start_blk.checked_add(flushed as u32) {
                Some(next) => cursor = next,
                None => break,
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
                batch_buf: Vec::with_capacity(MAX_BATCH_BLOCKS),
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

    fn read_blocks(&self, start_blk: u32, dst: &mut [[u8; BLOCK_SIZE]]) -> Result<(), i32> {
        if dst.is_empty() {
            return Ok(());
        }
        if dst.len() == 1 {
            return self.read_block(start_blk, &mut dst[0]);
        }
        let mut g = self.inner.lock();
        let mut i = 0usize;
        while i < dst.len() {
            let bno = start_blk.wrapping_add(i as u32);
            if let Some(&idx) = g.index.get(&bno) {
                let slot = &mut g.slots[idx];
                slot.referenced = true;
                dst[i].copy_from_slice(&slot.data[..]);
                i += 1;
                continue;
            }
            // Count contiguous cache-miss run up to `MAX_BATCH_BLOCKS`.
            let run_start = i;
            let mut run_len = 0usize;
            while i + run_len < dst.len() && run_len < MAX_BATCH_BLOCKS {
                let b = start_blk.wrapping_add((i + run_len) as u32);
                if g.index.contains_key(&b) {
                    break;
                }
                run_len += 1;
            }
            let run_slice = &mut dst[run_start..run_start + run_len];
            if run_len == 1 {
                g.dev.read_block(bno, &mut run_slice[0])?;
            } else {
                g.dev.read_blocks(bno, run_slice)?;
            }
            for (k, blk_data) in run_slice.iter().enumerate() {
                let b = bno.wrapping_add(k as u32);
                let idx = g.evict_or_alloc()?;
                let slot = &mut g.slots[idx];
                slot.blk_num = b;
                slot.valid = true;
                slot.dirty = false;
                slot.referenced = true;
                slot.data.copy_from_slice(blk_data);
                g.index.insert(b, idx);
            }
            i += run_len;
        }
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
