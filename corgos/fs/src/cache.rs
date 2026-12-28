//! `no_std + alloc` write-back Clock 4 KiB block cache for `corgos_fs`.
//!
//! Buffers block reads and coalesces writes in memory to reduce IPC round-trips to block drivers.
//! Uses an open-addressed power-of-2 index table with backward-shift deletion for O(1) lookups
//! and tracks dirty block numbers explicitly so write-through flushes touch only dirty entries
//! rather than scanning the full cache.

#![forbid(unsafe_code)]

use crate::{BlockDevice, BLOCK_SIZE, MAX_BATCH_BLOCKS};
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::EROFS;
use spin::Mutex;

const EMPTY_SLOT: u32 = u32::MAX;

/// Open-addressed power-of-2 map from block number (`u32`) to cache slot index (`usize`).
///
/// Capacity is sized to at least `2 * max_entries`, keeping load factor at or below 0.50.
/// Deletion uses Knuth backward-shift so probe chains never accumulate tombstones.
struct BlockIndex {
    entries: Vec<(u32, u32)>,
    mask: usize,
}

impl BlockIndex {
    fn new(max_entries: usize) -> Self {
        let len = (max_entries.saturating_mul(2)).next_power_of_two().max(64);
        Self {
            entries: vec![(0, EMPTY_SLOT); len],
            mask: len - 1,
        }
    }

    #[inline]
    fn hash(key: u32) -> usize {
        (key.wrapping_mul(0x9E37_79B1)) as usize
    }

    #[inline]
    fn get(&self, key: u32) -> Option<usize> {
        let mut idx = Self::hash(key) & self.mask;
        loop {
            let (k, v) = self.entries[idx];
            if v == EMPTY_SLOT {
                return None;
            }
            if k == key {
                return Some(v as usize);
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline]
    fn contains_key(&self, key: u32) -> bool {
        self.get(key).is_some()
    }

    #[inline]
    fn insert(&mut self, key: u32, slot: usize) {
        let val = slot as u32;
        let mut idx = Self::hash(key) & self.mask;
        loop {
            let (k, v) = self.entries[idx];
            if v == EMPTY_SLOT || k == key {
                self.entries[idx] = (key, val);
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    fn remove(&mut self, key: u32) {
        let mut hole = Self::hash(key) & self.mask;
        loop {
            let (k, v) = self.entries[hole];
            if v == EMPTY_SLOT {
                return;
            }
            if k == key {
                break;
            }
            hole = (hole + 1) & self.mask;
        }

        let mut j = (hole + 1) & self.mask;
        loop {
            let entry = self.entries[j];
            if entry.1 == EMPTY_SLOT {
                break;
            }
            let home = Self::hash(entry.0) & self.mask;
            let dist_j = j.wrapping_sub(home) & self.mask;
            let dist_hole = hole.wrapping_sub(home) & self.mask;
            if dist_hole < dist_j {
                self.entries[hole] = entry;
                hole = j;
            }
            j = (j + 1) & self.mask;
        }
        self.entries[hole] = (0, EMPTY_SLOT);
    }
}

struct CacheSlot {
    blk_num: u32,
    valid: bool,
    dirty: bool,
    referenced: bool,
    data: Box<[u8; BLOCK_SIZE]>,
}

struct CacheInner<D: BlockDevice> {
    dev: D,
    read_only: bool,
    capacity: usize,
    slots: Vec<CacheSlot>,
    index: BlockIndex,
    clock_hand: usize,
    dirty_count: usize,
    dirty_blks: Vec<u32>,
    flush_pending: bool,
    batch_buf: Vec<[u8; BLOCK_SIZE]>,
}

impl<D: BlockDevice> CacheInner<D> {
    fn require_writable(&self) -> Result<(), i32> {
        if self.read_only {
            Err(-EROFS)
        } else {
            Ok(())
        }
    }

    // The cache lock keeps pages stable until the synchronous submission
    // completes. IPC devices can copy them straight into shared memory.
    fn submit(&mut self, runs: &[(u32, usize)], slots: &[usize]) -> Result<(), i32> {
        let first = self.slots[slots[0]].data.as_ref();
        if slots.len() == 1 {
            return self.dev.write_block(runs[0].0, first);
        }
        let mut pages = [first; MAX_BATCH_BLOCKS];
        let pages = &mut pages[..slots.len()];
        for (page, &slot) in pages.iter_mut().zip(slots) {
            *page = self.slots[slot].data.as_ref();
        }
        if let Some(result) = self.dev.write_cached_runs(runs, pages) {
            return result;
        }
        self.batch_buf.clear();
        self.batch_buf.extend(pages.iter().map(|page| **page));
        self.dev.write_block_runs(runs, &self.batch_buf)
    }

    /// Coalesce and flush up to `MAX_BATCH_BLOCKS` contiguous dirty blocks starting at `start_blk`.
    fn flush_dirty_run(&mut self, start_blk: u32) -> Result<usize, i32> {
        self.require_writable()?;
        let mut run_slots = [0usize; MAX_BATCH_BLOCKS];
        let mut count = 0usize;
        let mut cur = start_blk;

        while count < MAX_BATCH_BLOCKS {
            let Some(slot_idx) = self.index.get(cur) else {
                break;
            };
            let slot = &self.slots[slot_idx];
            if !slot.valid || !slot.dirty {
                break;
            }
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
        self.submit(&[(start_blk, count)], &run_slots[..count])?;
        self.flush_pending = true;
        for &slot_idx in &run_slots[..count] {
            self.slots[slot_idx].dirty = false;
            self.dirty_count = self.dirty_count.saturating_sub(1);
        }
        Ok(count)
    }

    // Eviction writes whole runs without removing their old queue entries.
    // Rebuild once per cache's worth of stale entries to bound long streams
    // of writes between explicit flushes, including re-dirtied neighbours.
    fn record_dirty(&mut self, blk_num: u32) {
        if self.dirty_blks.len() < self.capacity.saturating_mul(2) {
            self.dirty_blks.push(blk_num);
        } else {
            self.dirty_blks.clear();
            self.dirty_blks.extend(self.slots.iter().filter(|s| s.valid && s.dirty).map(|s| s.blk_num));
        }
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
                // Coalesce contiguous dirty blocks starting at `old_blk` to keep sequential I/O batched.
                self.flush_dirty_run(old_blk)?;
            }
            self.index.remove(old_blk);
            self.slots[victim].valid = false;
        }
        Ok(victim)
    }

    fn flush_dirty_blocks(&mut self) -> Result<(), i32> {
        let _ = self.flush_dirty_up_to(usize::MAX)?;
        Ok(())
    }

    /// Flush up to `max_blocks` dirty cached blocks in sorted contiguous batches (`<= MAX_BATCH_BLOCKS`
    /// per device call), leaving any remaining dirty blocks queued for subsequent incremental flushes.
    fn flush_dirty_up_to(&mut self, max_blocks: usize) -> Result<usize, i32> {
        if self.dirty_count == 0 || max_blocks == 0 {
            if self.dirty_count == 0 {
                self.dirty_blks.clear();
            }
            return Ok(0);
        }
        self.require_writable()?;
        let max_runs = self.dev.max_write_runs().clamp(1, crate::MAX_BATCH_RUNS);
        let mut pending = core::mem::take(&mut self.dirty_blks);
        pending.sort_unstable();
        pending.dedup();

        let mut runs = [(0u32, 0usize); crate::MAX_BATCH_RUNS];
        let mut slot_list = [0usize; MAX_BATCH_BLOCKS];
        let mut pos = 0usize;
        let mut flushed_total = 0usize;

        while pos < pending.len() && flushed_total < max_blocks {
            let mut run_count = 0usize;
            let mut total_blks = 0usize;
            let batch_cap = (max_blocks - flushed_total).min(MAX_BATCH_BLOCKS);

            while pos < pending.len() && total_blks < batch_cap {
                let blk = pending[pos];
                let Some(idx) = self.index.get(blk) else {
                    pos += 1;
                    continue;
                };
                if !self.slots[idx].valid || !self.slots[idx].dirty {
                    pos += 1;
                    continue;
                }
                match runs[..run_count].last_mut() {
                    Some((start, len)) if start.checked_add(*len as u32) == Some(blk) => *len += 1,
                    _ if run_count == max_runs => break,
                    _ => {
                        runs[run_count] = (blk, 1);
                        run_count += 1;
                    }
                }
                pos += 1;
                slot_list[total_blks] = idx;
                total_blks += 1;
            }

            if total_blks == 0 {
                break;
            }
            if let Err(e) = self.submit(&runs[..run_count], &slot_list[..total_blks]) {
                // Preserve any unflushed dirty blocks so a subsequent retry sees them.
                for &idx in &slot_list[..total_blks] {
                    self.dirty_blks.push(self.slots[idx].blk_num);
                }
                self.dirty_blks.extend_from_slice(&pending[pos..]);
                return Err(e);
            }
            self.flush_pending = true;
            for &slot_idx in &slot_list[..total_blks] {
                self.slots[slot_idx].dirty = false;
                self.dirty_count = self.dirty_count.saturating_sub(1);
            }
            flushed_total += total_blks;
        }
        // Keep any remaining unflushed blocks in `dirty_blks` for the next incremental flush.
        if pos < pending.len() {
            pending.drain(..pos);
            self.dirty_blks = pending;
        } else {
            pending.clear();
            self.dirty_blks = pending;
            self.dirty_count = 0;
        }
        Ok(flushed_total)
    }

    fn flush_all(&mut self) -> Result<(), i32> {
        self.flush_dirty_blocks()?;
        if self.flush_pending {
            self.require_writable()?;
            self.dev.flush()?;
            self.flush_pending = false;
        }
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
                read_only: false,
                capacity: cap,
                slots: Vec::with_capacity(cap.min(2048)),
                index: BlockIndex::new(cap),
                clock_hand: 0,
                dirty_count: 0,
                dirty_blks: Vec::with_capacity(MAX_BATCH_BLOCKS * 2),
                flush_pending: false,
                batch_buf: Vec::new(),
            }),
        }
    }

    /// One-way fence for a damaged mount. Reject writes at cache admission
    /// and writeback, including eviction caused by a reader.
    pub(crate) fn make_read_only(&self) {
        self.inner.lock().read_only = true;
    }

    pub fn is_read_only(&self) -> bool {
        self.inner.lock().read_only
    }

    /// Write all dirty cached blocks through to the underlying `BlockDevice` without issuing a
    /// media-cache sync barrier (preserves durability across VFS daemon crashes).
    pub fn flush_dirty_blocks(&self) -> Result<(), i32> {
        self.inner.lock().flush_dirty_blocks()
    }

    /// Incrementally flush up to `max_blocks` sorted dirty blocks so secondary USB writeback
    /// stays bounded per request without stalling concurrent reader streams.
    pub fn flush_dirty_up_to(&self, max_blocks: usize) -> Result<usize, i32> {
        self.inner.lock().flush_dirty_up_to(max_blocks)
    }

    /// Flush all dirty cached blocks back to the underlying `BlockDevice` and issue a device sync barrier.
    pub fn flush_all(&self) -> Result<(), i32> {
        self.inner.lock().flush_all()
    }

    /// Return `true` if any cached block currently holds unflushed writes (O(1)).
    pub fn has_dirty(&self) -> bool {
        self.inner.lock().dirty_count > 0
    }

    /// Return the exact count of currently dirty 4 KiB blocks in cache (O(1)).
    pub fn dirty_count(&self) -> usize {
        self.inner.lock().dirty_count
    }

    /// Return `true` if dirty blocks remain or a write occurred since the last device flush barrier.
    pub fn needs_device_flush(&self) -> bool {
        let g = self.inner.lock();
        g.dirty_count > 0 || g.flush_pending
    }
}

impl<D: BlockDevice> BlockDevice for CachedBlockDev<D> {
    fn writeback(&mut self) -> Result<(), i32> {
        self.flush_dirty_blocks()
    }

    fn flush(&mut self) -> Result<(), i32> {
        self.flush_all()
    }

    fn block_count(&self) -> u64 {
        self.total_blocks
    }

    fn read_blocks_for_scan(&self, first: u32, dst: &mut [[u8; BLOCK_SIZE]]) -> Result<(), i32> {
        self.check_span(first, dst.len())?;
        let g = self.inner.lock();
        // Split at resident pages. A startup audit must see dirty data and
        // must never trigger writeback by evicting a cache entry.
        let mut i = 0;
        while i < dst.len() {
            let block = first + i as u32;
            if let Some(idx) = g.index.get(block) {
                dst[i].copy_from_slice(&g.slots[idx].data[..]);
                i += 1;
            } else {
                let start = i;
                i += 1;
                while i < dst.len() && !g.index.contains_key(first + i as u32) {
                    i += 1;
                }
                g.dev.read_blocks_for_scan(block, &mut dst[start..i])?;
            }
        }
        Ok(())
    }

    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        self.check_span(blk_num, 1)?;
        let mut g = self.inner.lock();
        if let Some(idx) = g.index.get(blk_num) {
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
        self.check_span(start_blk, dst.len())?;
        if dst.is_empty() {
            return Ok(());
        }
        if dst.len() == 1 {
            return self.read_block(start_blk, &mut dst[0]);
        }
        let mut g = self.inner.lock();
        let mut i = 0usize;
        while i < dst.len() {
            let bno = start_blk + i as u32;
            if let Some(idx) = g.index.get(bno) {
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
                let b = start_blk + (i + run_len) as u32;
                if g.index.contains_key(b) {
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
                let b = bno + k as u32;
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
        self.write_blocks(blk_num, core::slice::from_ref(src))
    }

    fn write_blocks(&mut self, start_blk: u32, blocks: &[[u8; BLOCK_SIZE]]) -> Result<(), i32> {
        self.check_span(start_blk, blocks.len())?;
        if blocks.is_empty() {
            return Ok(());
        }
        let mut g = self.inner.lock();
        g.require_writable()?;
        for (i, src) in blocks.iter().enumerate() {
            let blk_num = start_blk + i as u32;
            let idx = match g.index.get(blk_num) {
                Some(idx) => idx,
                None => {
                    let idx = g.evict_or_alloc()?;
                    g.index.insert(blk_num, idx);
                    g.slots[idx].blk_num = blk_num;
                    g.slots[idx].valid = true;
                    idx
                }
            };
            let slot = &mut g.slots[idx];
            slot.data.copy_from_slice(src);
            slot.referenced = true;
            if !slot.dirty {
                slot.dirty = true;
                g.dirty_count += 1;
                g.record_dirty(blk_num);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use corgos_abi::posix::EIO;

    #[test]
    fn default_io_rejects_the_whole_bad_batch_before_a_prefix() {
        let mut disk = crate::mkfs::tests::SparseBlockDev::new(u64::MAX);
        let mut pages = [[42; BLOCK_SIZE]; 2];
        assert_eq!(disk.read_blocks(u32::MAX, &mut pages), Err(-EIO));
        assert_eq!(pages, [[42; BLOCK_SIZE]; 2]);
        assert_eq!(disk.write_blocks(u32::MAX, &pages), Err(-EIO));
        assert_eq!(disk.write_block_runs(&[(0, 1), (u32::MAX, 2)], &[[42; BLOCK_SIZE]; 3]), Err(-EIO));
        assert_eq!(disk.write_block_runs(&[(0, 1), (1, usize::MAX)], &pages), Err(-EIO));
        assert_eq!(disk.write_block_runs(&[(0, 1)], &pages), Err(-EIO));
        disk.read_block(0, &mut pages[0]).unwrap();
        disk.read_block(u32::MAX, &mut pages[1]).unwrap();
        assert_eq!(pages, [[0; BLOCK_SIZE]; 2]);
    }

    #[test]
    fn invalid_span_does_not_evict_or_cache_a_prefix() {
        for (count, last) in [(17, 16), (u64::MAX, u32::MAX)] {
            let disk = crate::mkfs::tests::SparseBlockDev::new(count);
            let mut cache = CachedBlockDev::new(disk, 16);
            cache.write_blocks(0, &[[7; BLOCK_SIZE]; 16]).unwrap();
            let mut dst = [[42; BLOCK_SIZE]; 2];
            assert_eq!(cache.read_blocks(last, &mut dst), Err(-EIO));
            assert_eq!(cache.write_blocks(last, &dst), Err(-EIO));
            if last != u32::MAX {
                assert_eq!(cache.write_block(last + 1, &dst[0]), Err(-EIO));
                assert_eq!(cache.read_block(last + 1, &mut dst[0]), Err(-EIO));
                assert_eq!(cache.read_for_scan(last + 1, &mut dst[0]), Err(-EIO));
            }
            assert_eq!(dst, [[42; BLOCK_SIZE]; 2]);
            assert_eq!(cache.dirty_count(), 16);
            assert_eq!(cache.inner.lock().clock_hand, 0);
            cache.write_block(last, &dst[0]).unwrap();
            cache.flush_all().unwrap();
            let g = cache.inner.lock();
            g.dev.read_block(0, &mut dst[0]).unwrap();
            g.dev.read_block(last, &mut dst[1]).unwrap();
            assert_eq!(dst, [[7; BLOCK_SIZE], [42; BLOCK_SIZE]]);
        }
    }

    #[derive(Default)]
    struct GatherDisk {
        attempts: Vec<Vec<(u32, usize)>>,
        flushes: usize,
        wide: bool,
    }

    impl BlockDevice for GatherDisk {
        fn max_write_runs(&self) -> usize {
            if self.wide { 32 } else { 16 }
        }

        fn block_count(&self) -> u64 {
            1024
        }

        fn read_block(&self, _: u32, _: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
            panic!("unexpected device read")
        }

        fn write_block(&mut self, block: u32, page: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
            assert_eq!(*page, [block as u8; BLOCK_SIZE]);
            Ok(())
        }

        fn write_cached_runs(
            &mut self,
            runs: &[(u32, usize)],
            pages: &[&[u8; BLOCK_SIZE]],
        ) -> Option<Result<(), i32>> {
            self.attempts.push(runs.to_vec());
            let mut iter = pages.iter();
            for &(start, len) in runs {
                for i in 0..len {
                    self.write_block(start + i as u32, iter.next().unwrap()).unwrap();
                }
            }
            assert_eq!(iter.len(), 0);
            Some(if self.attempts.len() == 1 { Err(-EIO) } else { Ok(()) })
        }

        fn flush(&mut self) -> Result<(), i32> {
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn wider_writeback_halves_scatter_submissions_and_preserves_retries() {
        for (wide, expected) in [(false, 8), (true, 4)] {
            let mut cache = CachedBlockDev::new(GatherDisk { wide, ..Default::default() }, 128);
            for n in (0..256).step_by(2) {
                cache.write_block(n, &[n as u8; BLOCK_SIZE]).unwrap();
            }
            assert_eq!(cache.flush_all(), Err(-EIO));
            assert_eq!(cache.dirty_count(), 128);
            cache.flush_all().unwrap();
            assert_eq!(cache.dirty_count(), 0);
            let g = cache.inner.lock();
            assert_eq!(g.dev.attempts.len(), expected + 1);
            assert_eq!(g.dev.attempts[0], g.dev.attempts[1]);
            assert_eq!(g.dev.flushes, 1);
        }
    }

    #[test]
    fn borrowed_run_error_preserves_the_failed_batch_and_remaining_pages() {
        let mut cache = CachedBlockDev::new(GatherDisk::default(), 64);
        // Sixteen two-page runs, followed by a seventeenth and a singleton.
        for n in (0..17).rev().flat_map(|n| [3 * n + 1, 3 * n]).chain([99]) {
            cache.write_block(n, &[n as u8; BLOCK_SIZE]).unwrap();
        }
        assert_eq!(cache.flush_all(), Err(-EIO));
        assert_eq!(cache.dirty_count(), 35);
        assert_eq!(cache.inner.lock().dev.flushes, 0);
        assert_eq!(cache.flush_dirty_up_to(34), Ok(34));
        assert_eq!(cache.dirty_count(), 1);
        BlockDevice::flush(&mut cache).unwrap();
        BlockDevice::flush(&mut cache).unwrap();
        let g = cache.inner.lock();
        assert_eq!(g.batch_buf.capacity(), 0);
        assert_eq!(g.dev.flushes, 1);
        assert_eq!(g.dev.attempts.len(), 3);
        assert_eq!(g.dev.attempts[0], g.dev.attempts[1]);
        assert_eq!(g.dev.attempts[1].len(), 16);
        assert_eq!(g.dev.attempts[1][15], (45, 2));
        assert_eq!(g.dev.attempts[2], [(48, 2)]);
    }

    #[test]
    fn failed_gather_on_eviction_does_not_replace_the_victim() {
        let mut cache = CachedBlockDev::new(GatherDisk::default(), 16);
        for n in 0..16 {
            cache.write_block(n, &[n as u8; BLOCK_SIZE]).unwrap();
        }
        assert_eq!(cache.write_block(16, &[16; BLOCK_SIZE]), Err(-EIO));
        assert_eq!(cache.dirty_count(), 16);
        let mut buf = [42; BLOCK_SIZE];
        cache.read_block(0, &mut buf).unwrap();
        assert_eq!(buf, [0; BLOCK_SIZE]);
        cache.flush_all().unwrap();
        let g = cache.inner.lock();
        assert_eq!(g.dev.attempts, [vec![(0, 16)], vec![(0, 16)]]);
        assert_eq!(g.dev.flushes, 1);
    }

    #[test]
    fn read_only_fence_blocks_batched_writes_flush_and_dirty_eviction() {
        let dev = crate::mkfs::tests::SparseBlockDev::new(32);
        let mut cache = CachedBlockDev::new(dev, 16);
        cache.write_blocks(0, &[[7; BLOCK_SIZE]; 16]).unwrap();
        cache.make_read_only();
        assert_eq!(cache.write_blocks(0, &[[1; BLOCK_SIZE]; 2]), Err(-EROFS));
        assert_eq!(cache.flush_all(), Err(-EROFS));
        let mut buf = [0; BLOCK_SIZE];
        assert_eq!(cache.read_block(16, &mut buf), Err(-EROFS));
        assert_eq!(cache.dirty_count(), 16);
        cache.read_block(0, &mut buf).unwrap();
        assert_eq!(buf, [7; BLOCK_SIZE]);
        cache.inner.lock().dev.read_block(0, &mut buf).unwrap();
        assert_eq!(buf, [0; BLOCK_SIZE]);
    }

    #[test]
    fn eviction_bounds_dirty_queue_without_losing_rewrites() {
        let dev = crate::mkfs::tests::SparseBlockDev::new(1024);
        let mut cache = CachedBlockDev::new(dev, 16);
        for n in 0..512 {
            cache.write_block(n, &[n as u8; BLOCK_SIZE]).unwrap();
            if n > 0 {
                cache.write_block(n - 1, &[99; BLOCK_SIZE]).unwrap();
            }
            assert!(cache.inner.lock().dirty_blks.len() <= 32);
        }
        while cache.flush_dirty_up_to(3).unwrap() > 0 {}
        let g = cache.inner.lock();
        assert_eq!(g.dirty_count, 0);
        let mut buf = [0; BLOCK_SIZE];
        for n in 0..512 {
            g.dev.read_block(n, &mut buf).unwrap();
            assert_eq!(buf, [if n == 511 { 255 } else { 99 }; BLOCK_SIZE]);
        }
    }

    #[test]
    fn volume_check_does_not_populate_cache_on_misses() {
        let mut dev = crate::mkfs::tests::SparseBlockDev::new(4096);
        crate::mkfs::format_ext2(&mut dev, "CORGOS", 1_798_010_000).unwrap();
        let fs = crate::ExtFs::mount(CachedBlockDev::new(dev, 16)).unwrap();
        let before = fs.device().inner.lock().slots.len();
        let report = fs.check_volume();
        assert_eq!(report.status(), "clean", "{report}");
        assert!(report.reads as usize > before);
        assert_eq!(fs.device().inner.lock().slots.len(), before);
    }

    #[test]
    fn scan_observes_pending_writes_without_evicting_dirty_blocks() {
        let mut dev = crate::mkfs::tests::SparseBlockDev::new(32);
        dev.write_block(16, &[42; BLOCK_SIZE]).unwrap();
        let mut cache = CachedBlockDev::new(dev, 16);
        for block in 0..16 {
            cache.write_block(block, &[7; BLOCK_SIZE]).unwrap();
        }
        let mut buf = [0; BLOCK_SIZE];
        cache.read_for_scan(16, &mut buf).unwrap();
        assert_eq!(buf, [42; BLOCK_SIZE]);
        cache.read_for_scan(0, &mut buf).unwrap();
        assert_eq!(buf, [7; BLOCK_SIZE]);
        let mut run = [[0; BLOCK_SIZE]; 3];
        cache.read_blocks_for_scan(15, &mut run).unwrap();
        assert_eq!(run, [[7; BLOCK_SIZE], [42; BLOCK_SIZE], [0; BLOCK_SIZE]]);
        assert_eq!(cache.read_blocks_for_scan(30, &mut run), Err(-EIO));
        assert_eq!(cache.dirty_count(), 16);
    }

    #[test]
    fn test_block_index_backward_shift_equivalence() {
        let cap = 128usize;
        let mut idx = BlockIndex::new(cap);
        let mut ref_map: BTreeMap<u32, usize> = BTreeMap::new();
        let mut rng = 0x1234_5678_9ABC_DEF1u64;
        let mut next_u32 = || -> u32 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng as u32
        };

        for step in 0..20_000usize {
            let key = next_u32() % 512;
            if ref_map.len() < cap && (next_u32() & 1) == 0 {
                let slot = step % cap;
                idx.insert(key, slot);
                ref_map.insert(key, slot);
            } else if let Some(&victim) = ref_map.keys().next() {
                idx.remove(victim);
                ref_map.remove(&victim);
            }
            if step % 250 == 0 {
                for k in 0..512u32 {
                    assert_eq!(idx.get(k), ref_map.get(&k).copied());
                }
            }
        }
        for k in 0..512u32 {
            assert_eq!(idx.get(k), ref_map.get(&k).copied());
        }
    }
}
