//! Ext2 / Ext3 / Ext4 filesystem implementation (`no_std + alloc`, fixed 4 KiB blocks).
//!
//! Capabilities:
//! - Read/write Ext2/Ext3 block-mapped files across multiple block groups
//! - Direct, single-indirect, double-indirect, and triple-indirect block addressing (files > 4 GiB)
//! - Automatic `EXT2_FEATURE_RO_COMPAT_LARGE_FILE` flag maintenance for files >= 2 GiB
//! - Read-only Ext4 extent-tree (`EXT4_EXTENTS_FL`, magic `0xF30A`, depth 0..=5) traversal
//! - Multi-block directories, inline and block symlinks, hard links, `rename`, `truncate`,
//!   `unlink`, `rmdir`, `chmod`, and timestamp updates
//!
//! Limitations:
//! - Fixed 4 KiB block size (`BLOCK_SIZE`) and 32-bit block addresses (up to 16 TiB volume)
//! - Ext3 journal feature bits are inspected, but journal replay/writes are not implemented
//! - Writes to Ext4 extent-tree inodes return `-EACCES`
//! - Directories are limited to 4 MiB. Oversized directory scans return `-EIO`

pub mod check;
mod previous;
mod rename;

use crate::BlockDevice;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::*;

pub const EXT_MAGIC: u16 = 0xEF53;
pub const EXT_ROOT_INO: u32 = 2;
pub const BLOCK_SIZE: usize = 4096;
const SECTORS_PER_BLOCK: u32 = (BLOCK_SIZE / 512) as u32;
const PTRS_PER_BLOCK: usize = BLOCK_SIZE / 4; // 1024
const DIRECT_LIMIT: usize = 12;
const SINGLE_IND_LIMIT: usize = DIRECT_LIMIT + PTRS_PER_BLOCK;
const MAX_DIR_BLOCKS: usize = 1024;
// The startup checker reads at most one indirect table per directory.
const _: () = assert!(MAX_DIR_BLOCKS <= SINGLE_IND_LIMIT);
const DOUBLE_IND_SPAN: usize = PTRS_PER_BLOCK * PTRS_PER_BLOCK;
const DOUBLE_IND_LIMIT: usize = SINGLE_IND_LIMIT + DOUBLE_IND_SPAN;
const TRIPLE_IND_SPAN: usize = DOUBLE_IND_SPAN * PTRS_PER_BLOCK;

pub const EXT3_FEATURE_COMPAT_HAS_JOURNAL: u32 = 0x0004;
pub const EXT2_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
pub const EXT4_FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
pub const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;
pub const EXT2_FEATURE_RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
pub const EXT2_FEATURE_RO_COMPAT_LARGE_FILE: u32 = 0x0002;
pub const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EXT_MAGIC: u16 = 0xF30A;

#[derive(Debug, Clone, Copy, Default)]
pub struct ExtFeatures {
    pub compat: u32,
    pub incompat: u32,
    pub ro_compat: u32,
}

impl ExtFeatures {
    pub fn has_journal(&self) -> bool {
        (self.compat & EXT3_FEATURE_COMPAT_HAS_JOURNAL) != 0
    }
    pub fn has_extents(&self) -> bool {
        (self.incompat & EXT4_FEATURE_INCOMPAT_EXTENTS) != 0
    }
}

#[derive(Debug, Clone, Copy)]
struct Superblock {
    inodes_count: u32,
    blocks_count: u32,
    free_blocks_count: u32,
    free_inodes_count: u32,
    blocks_per_group: u32,
    inodes_per_group: u32,
    inode_size: u16,
    desc_size: u16,
    features: ExtFeatures,
}

#[derive(Debug, Clone, Copy)]
struct GroupDesc {
    block_bitmap: u32,
    inode_bitmap: u32,
    inode_table: u32,
    free_blocks_count: u16,
    free_inodes_count: u16,
    used_dirs_count: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct ExtInode {
    pub ino: u32,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime: u32,
    pub ctime: u32,
    pub mtime: u32,
    pub links_count: u16,
    pub blocks_512: u32,
    /// External extended attributes occupy one filesystem block per inode's sector count.
    pub file_acl: u32,
    pub flags: u32,
    pub raw_block: [u8; 60], // i_block[0..15]: direct/indirect ptrs, inline symlink, or ext4 extent tree
}

impl ExtInode {
    // A partial scan cannot establish that a name is absent. Check the
    // rounded block count before narrowing the on-disk size to usize.
    fn directory_blocks(&self) -> Result<usize, i32> {
        let blocks = self.size.div_ceil(BLOCK_SIZE as u64);
        if blocks > MAX_DIR_BLOCKS as u64 {
            return Err(-EIO);
        }
        Ok(blocks as usize)
    }

    fn xattr_sectors(&self) -> u32 {
        if self.file_acl != 0 { SECTORS_PER_BLOCK } else { 0 }
    }

    pub fn direct(&self, idx: usize) -> u32 {
        r32(&self.raw_block, idx * 4)
    }
    pub fn set_direct(&mut self, idx: usize, val: u32) {
        w32(&mut self.raw_block, idx * 4, val);
    }
    pub fn indirect(&self) -> u32 {
        r32(&self.raw_block, 12 * 4)
    }
    pub fn set_indirect(&mut self, val: u32) {
        w32(&mut self.raw_block, 12 * 4, val);
    }
    pub fn double_indirect(&self) -> u32 {
        r32(&self.raw_block, 13 * 4)
    }
    pub fn set_double_indirect(&mut self, val: u32) {
        w32(&mut self.raw_block, 13 * 4, val);
    }
    pub fn triple_indirect(&self) -> u32 {
        r32(&self.raw_block, 14 * 4)
    }
    pub fn set_triple_indirect(&mut self, val: u32) {
        w32(&mut self.raw_block, 14 * 4, val);
    }
    pub fn uses_extents(&self) -> bool {
        (self.flags & EXT4_EXTENTS_FL) != 0
    }
}

pub struct ExtFs<D: BlockDevice> {
    dev: D,
    sb: Superblock,
    groups: Vec<GroupDesc>,
    group_next_bit: Vec<usize>,
    dirty_groups: Vec<bool>,
    last_alloc_group: usize,
    meta_dirty: bool,
    retired: bool,
    allocation_fenced: bool,
    now_unix: u32,
}

#[inline]
fn r16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
#[inline]
fn r32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
#[inline]
fn w16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn w32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

impl<D: BlockDevice> ExtFs<D> {
    pub fn mount(dev: D) -> Result<Self, i32> {
        if dev.block_count() < 4 {
            return Err(-EIO);
        }
        let mut blk0 = [0u8; BLOCK_SIZE];
        dev.read_block(0, &mut blk0)?;
        let sb_raw = &blk0[1024..2048];
        if r16(sb_raw, 56) != EXT_MAGIC {
            return Err(-EINVAL);
        }
        let log_bs = r32(sb_raw, 24);
        // Reject any block size other than 4 KiB (`log_bs == 2`) without shifting by untrusted bits.
        if log_bs != 2 {
            return Err(-EINVAL);
        }
        let rev = r32(sb_raw, 76);
        let inode_size = if rev >= 1 { r16(sb_raw, 88) } else { 128 };
        if inode_size < 128
            || (inode_size as usize) > BLOCK_SIZE
            || !BLOCK_SIZE.is_multiple_of(inode_size as usize)
        {
            return Err(-EINVAL);
        }
        let features = ExtFeatures {
            compat: r32(sb_raw, 92),
            incompat: r32(sb_raw, 96),
            ro_compat: r32(sb_raw, 100),
        };
        let desc_size = if (features.incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0 {
            r16(sb_raw, 254).max(32)
        } else {
            32
        };
        if (desc_size as usize) < 32
            || (desc_size as usize) > BLOCK_SIZE
            || !BLOCK_SIZE.is_multiple_of(desc_size as usize)
        {
            return Err(-EINVAL);
        }
        let blocks_count = r32(sb_raw, 4);
        let blocks_per_group = r32(sb_raw, 32);
        let inodes_count = r32(sb_raw, 0);
        let inodes_per_group = r32(sb_raw, 40);
        if blocks_count < 4
            || (blocks_count as u64) > dev.block_count()
            || blocks_per_group < 8
            || blocks_per_group > (BLOCK_SIZE as u32) * 8
            || inodes_count < 11
            || inodes_per_group < 8
            || inodes_per_group > (BLOCK_SIZE as u32) * 8
        {
            return Err(-EINVAL);
        }

        let sb = Superblock {
            inodes_count,
            blocks_count,
            free_blocks_count: r32(sb_raw, 12),
            free_inodes_count: r32(sb_raw, 16),
            blocks_per_group,
            inodes_per_group,
            inode_size,
            desc_size,
            features,
        };

        let num_groups = (blocks_count as usize).div_ceil(blocks_per_group as usize);
        if num_groups == 0 || num_groups > 65536 {
            return Err(-EINVAL);
        }
        let mut groups = Vec::with_capacity(num_groups);
        let mut bg_blk = [0u8; BLOCK_SIZE];
        let mut loaded_blk = u32::MAX;
        for g in 0..num_groups {
            let byte_off = g * (desc_size as usize);
            let blk_no = 1 + (byte_off / BLOCK_SIZE) as u32;
            let in_blk = byte_off % BLOCK_SIZE;
            if blk_no >= blocks_count || in_blk + 32 > BLOCK_SIZE {
                return Err(-EINVAL);
            }
            if blk_no != loaded_blk {
                dev.read_block(blk_no, &mut bg_blk)?;
                loaded_blk = blk_no;
            }
            groups.push(GroupDesc {
                block_bitmap: r32(&bg_blk, in_blk),
                inode_bitmap: r32(&bg_blk, in_blk + 4),
                inode_table: r32(&bg_blk, in_blk + 8),
                free_blocks_count: r16(&bg_blk, in_blk + 12),
                free_inodes_count: r16(&bg_blk, in_blk + 14),
                used_dirs_count: r16(&bg_blk, in_blk + 16),
            });
        }
        let persisted_wtime = r32(sb_raw, 48);
        let init_now = if persisted_wtime >= 1_798_010_000 {
            persisted_wtime.saturating_add(60)
        } else {
            1_798_010_000
        };
        let group_cnt = groups.len();
        Ok(Self {
            dev,
            sb,
            groups,
            group_next_bit: vec![0; group_cnt],
            dirty_groups: vec![false; group_cnt],
            last_alloc_group: 0,
            meta_dirty: false,
            retired: false,
            allocation_fenced: false,
            now_unix: init_now,
        })
    }

    pub fn set_now(&mut self, ts: u32) {
        self.now_unix = ts;
    }

    pub fn now(&self) -> u32 {
        self.now_unix
    }

    pub fn features(&self) -> ExtFeatures {
        self.sb.features
    }

    pub fn free_blocks(&self) -> u32 {
        self.sb.free_blocks_count
    }

    pub fn device(&self) -> &D {
        &self.dev
    }

    pub fn into_device(self) -> D {
        self.dev
    }

    /// Acknowledge the exact record just archived by init. The reserved boot
    /// area shares a cached block with the superblock. Bypassing this cache
    /// would replay the old record on the next metadata write.
    pub fn consume_boot_crash(&mut self, seq: u64, crc: u32) -> Result<(), i32> {
        use corgos_abi::crash::{DiskCrashRecord, DISK_CRASH_BYTES};

        let mut block = [0u8; BLOCK_SIZE];
        self.dev.read_block(0, &mut block)?;
        let raw = block.first_chunk_mut::<DISK_CRASH_BYTES>().ok_or(-EINVAL)?;
        let mut record = DiskCrashRecord::decode(raw).ok_or(-EINVAL)?;
        if record.consumed != 0 || record.seq != seq || record.crc32 != crc {
            return Err(-EINVAL);
        }
        record.consumed = 1;
        *raw = record.encode();
        self.dev.write_block(0, &block)
    }

    fn flush_meta(&mut self, group_idx: usize) -> Result<(), i32> {
        self.meta_dirty = true;
        if group_idx < self.dirty_groups.len() {
            self.dirty_groups[group_idx] = true;
        }
        self.flush_dirty_meta()
    }

    /// Flush modified superblock counters/features and all dirty block-group descriptors once.
    fn flush_dirty_meta(&mut self) -> Result<(), i32> {
        if !self.meta_dirty {
            return Ok(());
        }
        let mut blk0 = [0u8; BLOCK_SIZE];
        self.dev.read_block(0, &mut blk0)?;
        w32(&mut blk0[1024..2048], 12, self.sb.free_blocks_count);
        w32(&mut blk0[1024..2048], 16, self.sb.free_inodes_count);
        w32(&mut blk0[1024..2048], 48, self.now_unix); // s_wtime: monotonic clock across reboots
        w32(
            &mut blk0[1024..2048],
            96,
            self.sb.features.incompat | EXT2_FEATURE_INCOMPAT_FILETYPE,
        );
        w32(&mut blk0[1024..2048], 100, self.sb.features.ro_compat);
        self.dev.write_block(0, &blk0)?;

        let mut loaded_blk = u32::MAX;
        let mut bg_blk = [0u8; BLOCK_SIZE];
        let desc_size = self.sb.desc_size as usize;
        for g_idx in 0..self.groups.len() {
            if !self.dirty_groups[g_idx] {
                continue;
            }
            let byte_off = g_idx * desc_size;
            let blk_no = 1 + (byte_off / BLOCK_SIZE) as u32;
            let in_blk = byte_off % BLOCK_SIZE;
            if blk_no != loaded_blk {
                if loaded_blk != u32::MAX {
                    self.dev.write_block(loaded_blk, &bg_blk)?;
                }
                self.dev.read_block(blk_no, &mut bg_blk)?;
                loaded_blk = blk_no;
            }
            let g = &self.groups[g_idx];
            w16(&mut bg_blk, in_blk + 12, g.free_blocks_count);
            w16(&mut bg_blk, in_blk + 14, g.free_inodes_count);
            w16(&mut bg_blk, in_blk + 16, g.used_dirs_count);
            self.dirty_groups[g_idx] = false;
        }
        if loaded_blk != u32::MAX {
            self.dev.write_block(loaded_blk, &bg_blk)?;
        }
        self.meta_dirty = false;
        Ok(())
    }

    pub fn read_inode(&self, ino: u32) -> Result<ExtInode, i32> {
        if ino == 0 || ino > self.sb.inodes_count {
            return Err(-ENOENT);
        }
        let idx = (ino - 1) as usize;
        let group = idx / (self.sb.inodes_per_group as usize);
        let local_idx = idx % (self.sb.inodes_per_group as usize);
        let g = self.groups.get(group).ok_or(-ENOENT)?;
        let byte_off = local_idx * (self.sb.inode_size as usize);
        let blk_idx = g
            .inode_table
            .checked_add((byte_off / BLOCK_SIZE) as u32)
            .ok_or(-EIO)?;
        let in_blk = byte_off % BLOCK_SIZE;
        if blk_idx >= self.sb.blocks_count || in_blk + 128 > BLOCK_SIZE {
            return Err(-EIO);
        }

        let mut blk = [0u8; BLOCK_SIZE];
        self.dev.read_block(blk_idx, &mut blk)?;
        Ok(Self::decode_inode(ino, &blk[in_blk..in_blk + 128]))
    }

    fn decode_inode(ino: u32, raw: &[u8]) -> ExtInode {
        let mode = r16(raw, 0);
        let uid = (r16(raw, 2) as u32) | ((r16(raw, 120) as u32) << 16);
        let gid = (r16(raw, 24) as u32) | ((r16(raw, 122) as u32) << 16);
        let size_lo = r32(raw, 4) as u64;
        let size_hi = if (mode as u32 & S_IFMT) == S_IFREG {
            r32(raw, 108) as u64
        } else {
            0
        };
        let mut raw_block = [0u8; 60];
        raw_block.copy_from_slice(&raw[40..100]);
        ExtInode {
            ino,
            mode,
            uid,
            gid,
            size: size_lo | (size_hi << 32),
            atime: r32(raw, 8),
            ctime: r32(raw, 12),
            mtime: r32(raw, 16),
            links_count: r16(raw, 26),
            blocks_512: r32(raw, 28),
            file_acl: r32(raw, 104),
            flags: r32(raw, 32),
            raw_block,
        }
    }

    fn write_inode(&mut self, inode: &ExtInode) -> Result<(), i32> {
        self.store_inode(inode, false)
    }

    fn store_inode(&mut self, inode: &ExtInode, fresh: bool) -> Result<(), i32> {
        let idx = (inode.ino - 1) as usize;
        let group = idx / (self.sb.inodes_per_group as usize);
        let local_idx = idx % (self.sb.inodes_per_group as usize);
        let g = self.groups.get(group).ok_or(-ENOENT)?;
        let byte_off = local_idx * (self.sb.inode_size as usize);
        let blk_idx = g
            .inode_table
            .checked_add((byte_off / BLOCK_SIZE) as u32)
            .ok_or(-EIO)?;
        let in_blk = byte_off % BLOCK_SIZE;
        if blk_idx >= self.sb.blocks_count || in_blk + 128 > BLOCK_SIZE {
            return Err(-EIO);
        }

        let mut blk = [0u8; BLOCK_SIZE];
        self.dev.read_block(blk_idx, &mut blk)?;
        let raw = &mut blk[in_blk..in_blk + self.sb.inode_size as usize];
        if fresh {
            // A reused slot can still contain a previous owner's inline xattrs,
            // generation, high bits and other fields outside the base inode.
            raw.fill(0);
        }
        w16(raw, 0, inode.mode);
        w16(raw, 2, (inode.uid & 0xFFFF) as u16);
        w32(raw, 4, inode.size as u32);
        w32(raw, 8, inode.atime);
        w32(raw, 12, inode.ctime);
        w32(raw, 16, inode.mtime);
        let dtime = if inode.links_count > 0 {
            0
        } else {
            self.now_unix.max(1)
        };
        w32(raw, 20, dtime);
        w16(raw, 24, (inode.gid & 0xFFFF) as u16);
        w16(raw, 26, inode.links_count);
        w32(raw, 28, inode.blocks_512);
        w32(raw, 32, inode.flags);
        raw[40..100].copy_from_slice(&inode.raw_block);
        w32(raw, 104, inode.file_acl);
        w16(raw, 120, (inode.uid >> 16) as u16);
        w16(raw, 122, (inode.gid >> 16) as u16);
        if (inode.mode as u32 & S_IFMT) == S_IFREG {
            w32(raw, 108, (inode.size >> 32) as u32);
            if inode.size >= 0x8000_0000
                && (self.sb.features.ro_compat & EXT2_FEATURE_RO_COMPAT_LARGE_FILE) == 0
            {
                self.sb.features.ro_compat |= EXT2_FEATURE_RO_COMPAT_LARGE_FILE;
                self.meta_dirty = true;
            }
        }
        self.dev.write_block(blk_idx, &blk)
    }

    fn find_free_bit(bm: &[u8; BLOCK_SIZE], start: usize, limit: usize) -> Option<usize> {
        let mut bit = start;
        while bit < limit {
            if (bit & 63) == 0 && bit + 64 <= limit {
                let off = bit / 8;
                let word = u64::from_le_bytes([
                    bm[off],
                    bm[off + 1],
                    bm[off + 2],
                    bm[off + 3],
                    bm[off + 4],
                    bm[off + 5],
                    bm[off + 6],
                    bm[off + 7],
                ]);
                if word == u64::MAX {
                    bit += 64;
                    continue;
                }
                return Some(bit + word.trailing_ones() as usize);
            }
            if (bm[bit / 8] & (1 << (bit % 8))) == 0 {
                return Some(bit);
            }
            bit += 1;
        }
        None
    }

    // Block and inode bitmaps are cached independently of the old inode and
    // its directory. Batch retirements, but never reuse a number until the
    // previous references are durably gone. Preserve the flag on failure.
    fn finish_retirements(&mut self) -> Result<(), i32> {
        if self.allocation_fenced {
            return Err(-EIO);
        }
        if self.retired {
            self.dev.flush()?;
            self.retired = false;
        }
        Ok(())
    }

    /// Allocate up to `max_count` contiguous free blocks in a single block bitmap read/write.
    fn alloc_contiguous_blocks(
        &mut self,
        max_count: usize,
        zero: bool,
        defer_meta: bool,
    ) -> Result<(u32, usize), i32> {
        self.finish_retirements()?;
        let want = max_count.max(1);
        let num_groups = self.groups.len();
        for step in 0..num_groups {
            let g_idx = (self.last_alloc_group + step) % num_groups;
            let grp_free = self.groups[g_idx].free_blocks_count as usize;
            if grp_free == 0 {
                continue;
            }
            let bm_blk = self.groups[g_idx].block_bitmap;
            let mut bm = [0u8; BLOCK_SIZE];
            self.dev.read_block(bm_blk, &mut bm)?;
            let group_base = (g_idx as u32) * self.sb.blocks_per_group;
            let limit = self
                .sb
                .blocks_per_group
                .min(self.sb.blocks_count.saturating_sub(group_base)) as usize;
            let hint = self.group_next_bit[g_idx].min(limit);
            let found = Self::find_free_bit(&bm, hint, limit)
                .or_else(|| Self::find_free_bit(&bm, 0, hint));
            if let Some(start_bit) = found {
                let max_run = want.min(grp_free).min(limit - start_bit);
                let mut count = 0usize;
                while count < max_run {
                    let b = start_bit + count;
                    if (bm[b / 8] & (1 << (b % 8))) != 0 {
                        break;
                    }
                    bm[b / 8] |= 1 << (b % 8);
                    count += 1;
                }
                if count == 0 {
                    continue;
                }
                self.dev.write_block(bm_blk, &bm)?;
                self.sb.free_blocks_count =
                    self.sb.free_blocks_count.saturating_sub(count as u32);
                self.groups[g_idx].free_blocks_count =
                    self.groups[g_idx].free_blocks_count.saturating_sub(count as u16);
                self.group_next_bit[g_idx] = (start_bit + count).min(limit);
                self.last_alloc_group = g_idx;
                self.meta_dirty = true;
                self.dirty_groups[g_idx] = true;
                if !defer_meta {
                    self.flush_dirty_meta()?;
                }
                let first_bno = group_base + start_bit as u32;
                if zero {
                    let zero_blk = [0u8; BLOCK_SIZE];
                    for k in 0..count {
                        self.dev.write_block(first_bno + k as u32, &zero_blk)?;
                    }
                }
                return Ok((first_bno, count));
            }
        }
        Err(-ENOSPC)
    }

    fn alloc_block_inner(&mut self, zero: bool, defer_meta: bool) -> Result<u32, i32> {
        let (bno, _) = self.alloc_contiguous_blocks(1, zero, defer_meta)?;
        Ok(bno)
    }

    fn alloc_block(&mut self) -> Result<u32, i32> {
        self.alloc_block_inner(true, false)
    }

    fn free_block_inner(&mut self, bno: u32, defer_meta: bool) -> Result<(), i32> {
        if bno == 0 || bno >= self.sb.blocks_count {
            return Ok(());
        }
        let g_idx = (bno / self.sb.blocks_per_group) as usize;
        let bit = (bno % self.sb.blocks_per_group) as usize;
        if g_idx >= self.groups.len() {
            return Ok(());
        }
        let bm_blk = self.groups[g_idx].block_bitmap;
        let mut bm = [0u8; BLOCK_SIZE];
        self.dev.read_block(bm_blk, &mut bm)?;
        if (bm[bit / 8] & (1 << (bit % 8))) != 0 {
            self.retired = true;
            bm[bit / 8] &= !(1 << (bit % 8));
            self.dev.write_block(bm_blk, &bm)?;
            self.sb.free_blocks_count = self.sb.free_blocks_count.saturating_add(1);
            self.groups[g_idx].free_blocks_count =
                self.groups[g_idx].free_blocks_count.saturating_add(1);
            if bit < self.group_next_bit[g_idx] {
                self.group_next_bit[g_idx] = bit;
            }
            self.meta_dirty = true;
            self.dirty_groups[g_idx] = true;
            if !defer_meta {
                self.flush_dirty_meta()?;
            }
        }
        Ok(())
    }

    fn alloc_inode(&mut self) -> Result<u32, i32> {
        self.finish_retirements()?;
        for g_idx in 0..self.groups.len() {
            if self.groups[g_idx].free_inodes_count == 0 {
                continue;
            }
            let bm_blk = self.groups[g_idx].inode_bitmap;
            let mut bm = [0u8; BLOCK_SIZE];
            self.dev.read_block(bm_blk, &mut bm)?;
            let start_bit = if g_idx == 0 { 10 } else { 0 };
            let limit = self.sb.inodes_per_group as usize;
            if let Some(bit) = Self::find_free_bit(&bm, start_bit, limit) {
                bm[bit / 8] |= 1 << (bit % 8);
                self.dev.write_block(bm_blk, &bm)?;
                self.sb.free_inodes_count = self.sb.free_inodes_count.saturating_sub(1);
                self.groups[g_idx].free_inodes_count =
                    self.groups[g_idx].free_inodes_count.saturating_sub(1);
                self.flush_meta(g_idx)?;
                return Ok((g_idx as u32) * self.sb.inodes_per_group + (bit as u32) + 1);
            }
        }
        Err(-ENOSPC)
    }

    fn free_inode(&mut self, ino: u32) -> Result<(), i32> {
        if ino <= 10 || ino > self.sb.inodes_count {
            return Err(-EIO);
        }
        let idx = (ino - 1) as usize;
        let g_idx = idx / (self.sb.inodes_per_group as usize);
        let bit = idx % (self.sb.inodes_per_group as usize);
        let group = self.groups.get(g_idx).ok_or(-EIO)?;
        let bm_blk = group.inode_bitmap;
        let mut bm = [0u8; BLOCK_SIZE];
        self.dev.read_block(bm_blk, &mut bm)?;
        if (bm[bit / 8] & (1 << (bit % 8))) != 0 {
            // Unlink already recorded deletion. Failed creates may still need it.
            // Never make the inode reusable if its table update failed.
            let byte_off = bit * (self.sb.inode_size as usize);
            let itbl_blk = group
                .inode_table
                .checked_add((byte_off / BLOCK_SIZE) as u32)
                .filter(|&n| n < self.sb.blocks_count)
                .ok_or(-EIO)?;
            let in_blk = byte_off % BLOCK_SIZE;
            let mut itbl = [0u8; BLOCK_SIZE];
            self.dev.read_block(itbl_blk, &mut itbl)?;
            let raw = itbl.get_mut(in_blk..in_blk + 128).ok_or(-EIO)?;
            if r32(raw, 20) == 0 || r16(raw, 26) != 0 {
                w32(raw, 20, self.now_unix.max(1));
                w16(raw, 26, 0);
                self.dev.write_block(itbl_blk, &itbl)?;
            }
            self.retired = true;
            bm[bit / 8] &= !(1 << (bit % 8));
            self.dev.write_block(bm_blk, &bm)?;
            self.sb.free_inodes_count = self.sb.free_inodes_count.saturating_add(1);
            self.groups[g_idx].free_inodes_count =
                self.groups[g_idx].free_inodes_count.saturating_add(1);
            self.flush_meta(g_idx)?;
        }
        Ok(())
    }

    /// Walk an Ext4 Extent Tree (`EXT4_EXTENTS_FL`) with strictly decreasing depth bound
    /// (`MAX_EXTENT_DEPTH = 5`) so corrupt/cyclic disk images can never overflow the stack.
    fn lookup_extent_block(&self, node: &[u8], logical_blk: u32) -> Result<u32, i32> {
        self.lookup_extent_block_bounded(node, logical_blk, 5)
    }

    fn lookup_extent_block_bounded(
        &self,
        node: &[u8],
        logical_blk: u32,
        max_depth: u16,
    ) -> Result<u32, i32> {
        if node.len() < 12 || r16(node, 0) != EXT4_EXT_MAGIC {
            return Err(-EIO);
        }
        let entries = r16(node, 2) as usize;
        let depth = r16(node, 6);
        if depth > max_depth {
            return Err(-EIO);
        }
        if depth == 0 {
            for i in 0..entries {
                let off = 12 + i * 12;
                if off + 12 > node.len() {
                    break;
                }
                let ee_block = r32(node, off);
                let ee_len = (r16(node, off + 4) & 0x7FFF) as u32; // mask uninitialized bit 15
                let ee_start_lo = r32(node, off + 8);
                if logical_blk >= ee_block && logical_blk < ee_block.saturating_add(ee_len) {
                    return Ok(ee_start_lo.saturating_add(logical_blk - ee_block));
                }
            }
            return Ok(0);
        }

        // Internal index node: select the rightmost child whose ei_block <= logical_blk.
        let mut child_phys = 0u32;
        for i in 0..entries {
            let off = 12 + i * 12;
            if off + 12 > node.len() {
                break;
            }
            let ei_block = r32(node, off);
            let ei_leaf_lo = r32(node, off + 4);
            if ei_block <= logical_blk {
                child_phys = ei_leaf_lo;
            } else {
                break;
            }
        }
        if child_phys == 0 || child_phys >= self.sb.blocks_count {
            return Ok(0);
        }
        let mut blk = [0u8; BLOCK_SIZE];
        self.dev.read_block(child_phys, &mut blk)?;
        // Require strictly decreasing depth on descent to guarantee termination on corrupt images.
        self.lookup_extent_block_bounded(&blk, logical_blk, depth - 1)
    }

    fn get_inode_block(&self, inode: &ExtInode, logical_blk: usize) -> Result<u32, i32> {
        if inode.uses_extents() {
            return self.lookup_extent_block(&inode.raw_block, logical_blk as u32);
        }
        if logical_blk < DIRECT_LIMIT {
            return Ok(inode.direct(logical_blk));
        }
        let ind_idx = logical_blk - DIRECT_LIMIT;
        if ind_idx < PTRS_PER_BLOCK {
            let ib = inode.indirect();
            if ib == 0 {
                return Ok(0);
            }
            let mut ind = [0u8; BLOCK_SIZE];
            self.dev.read_block(ib, &mut ind)?;
            return Ok(r32(&ind, ind_idx * 4));
        }
        let dind_idx = ind_idx - PTRS_PER_BLOCK;
        if dind_idx < DOUBLE_IND_SPAN {
            let dib = inode.double_indirect();
            if dib == 0 {
                return Ok(0);
            }
            let l1_idx = dind_idx / PTRS_PER_BLOCK;
            let l2_idx = dind_idx % PTRS_PER_BLOCK;
            let mut l1 = [0u8; BLOCK_SIZE];
            self.dev.read_block(dib, &mut l1)?;
            let l2_blk = r32(&l1, l1_idx * 4);
            if l2_blk == 0 {
                return Ok(0);
            }
            let mut l2 = [0u8; BLOCK_SIZE];
            self.dev.read_block(l2_blk, &mut l2)?;
            return Ok(r32(&l2, l2_idx * 4));
        }
        let tind_idx = dind_idx - DOUBLE_IND_SPAN;
        if tind_idx < TRIPLE_IND_SPAN {
            let tib = inode.triple_indirect();
            if tib == 0 {
                return Ok(0);
            }
            let l1_idx = tind_idx / DOUBLE_IND_SPAN;
            let rem = tind_idx % DOUBLE_IND_SPAN;
            let l2_idx = rem / PTRS_PER_BLOCK;
            let l3_idx = rem % PTRS_PER_BLOCK;
            let mut l1 = [0u8; BLOCK_SIZE];
            self.dev.read_block(tib, &mut l1)?;
            let l2_blk = r32(&l1, l1_idx * 4);
            if l2_blk == 0 {
                return Ok(0);
            }
            let mut l2 = [0u8; BLOCK_SIZE];
            self.dev.read_block(l2_blk, &mut l2)?;
            let l3_blk = r32(&l2, l2_idx * 4);
            if l3_blk == 0 {
                return Ok(0);
            }
            let mut l3 = [0u8; BLOCK_SIZE];
            self.dev.read_block(l3_blk, &mut l3)?;
            return Ok(r32(&l3, l3_idx * 4));
        }
        Ok(0)
    }

    fn append_inode_block(
        &mut self,
        inode: &mut ExtInode,
        logical: usize,
        bytes: &[u8; BLOCK_SIZE],
    ) -> Result<(), i32> {
        self.write_run(inode, logical, 1, |dev, block, _, fresh| {
            if !fresh {
                return Err(-EIO);
            }
            dev.write_block(block, bytes)
        })?;
        self.flush_dirty_meta()?;
        self.dev.flush()
    }

    fn visit_dir(
        &self,
        inode: &ExtInode,
        mut visit: impl FnMut(u32, u8, &[u8]),
    ) -> Result<(), i32> {
        if (inode.mode as u32 & S_IFMT) != S_IFDIR {
            return Err(-ENOTDIR);
        }
        let num_blks = inode.directory_blocks()?;
        let mut blk = [0u8; BLOCK_SIZE];
        for b in 0..num_blks {
            let phys_b = self.get_inode_block(inode, b)?;
            if phys_b == 0 || phys_b >= self.sb.blocks_count {
                continue;
            }
            self.dev.read_block(phys_b, &mut blk)?;
            let mut off = 0usize;
            while off + 8 <= BLOCK_SIZE {
                let ino = r32(&blk, off);
                let rec_len = r16(&blk, off + 4) as usize;
                let name_len = blk[off + 6] as usize;
                let file_type = blk[off + 7];
                if rec_len < 8 || off + rec_len > BLOCK_SIZE {
                    break;
                }
                if ino != 0 && name_len > 0 && 8 + name_len <= rec_len {
                    visit(ino, file_type, &blk[off + 8..off + 8 + name_len]);
                }
                off += rec_len;
            }
        }
        Ok(())
    }

    /// Borrow names in listing order without allocating a directory-sized
    /// vector. Only publish the result after the entire scan succeeds. A
    /// failure in a later block still invalidates an earlier page.
    pub fn visit_dir_entries(
        &self,
        dir_ino: u32,
        mut visit: impl FnMut(u32, u8, &str),
    ) -> Result<(), i32> {
        self.visit_dir(&self.read_inode(dir_ino)?, |ino, file_type, bytes| {
            if let Ok(name) = core::str::from_utf8(bytes) {
                visit(ino, file_type, name);
            }
        })
    }

    pub fn read_dir_entries(&self, dir_ino: u32) -> Result<Vec<(u32, u8, String)>, i32> {
        let mut out = Vec::new();
        self.visit_dir_entries(dir_ino, |ino, file_type, name| {
            out.push((ino, file_type, String::from(name)));
        })?;
        Ok(out)
    }

    // Compare names in the block buffer. As with a full listing, the first
    // match wins and an I/O error in a later block still fails the lookup.
    fn lookup_child(&self, dir: &ExtInode, name: &str) -> Result<Option<u32>, i32> {
        let mut found = None;
        self.visit_dir(dir, |ino, _, bytes| {
            if found.is_none() && bytes == name.as_bytes() {
                found = Some(ino);
            }
        })?;
        Ok(found)
    }

    pub fn readlink_inode(&self, inode: &ExtInode) -> Result<String, i32> {
        if (inode.mode as u32 & S_IFMT) != S_IFLNK {
            return Err(-EINVAL);
        }
        let len = (inode.size as usize).min(4096);
        if inode.blocks_512 == inode.xattr_sectors() && len <= 60 {
            let s = core::str::from_utf8(&inode.raw_block[..len]).map_err(|_| -EIO)?;
            Ok(String::from(s))
        } else {
            let mut out = vec![0u8; len];
            let pb = self.get_inode_block(inode, 0)?;
            if pb != 0 {
                let mut blk = [0u8; BLOCK_SIZE];
                self.dev.read_block(pb, &mut blk)?;
                out.copy_from_slice(&blk[..len]);
            }
            let s = core::str::from_utf8(&out).map_err(|_| -EIO)?;
            Ok(String::from(s))
        }
    }

    pub fn resolve_path(&self, path: &str) -> Result<u32, i32> {
        if path.split('/').all(|s| s.is_empty() || s == ".") {
            return Ok(EXT_ROOT_INO);
        }
        Ok(self.resolve_inode(path, 0)?.ino)
    }

    /// Resolve `path` following intermediate directory symlinks, without following the final
    /// path component if it is a symlink (required for `lstat`, `readlink`, `unlink`, `rename`).
    pub fn resolve_path_nofollow(&self, path: &str) -> Result<u32, i32> {
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "/" {
            return Ok(EXT_ROOT_INO);
        }
        let (parent_path, name) = Self::split_parent(trimmed)?;
        let parent = self.resolve_inode(parent_path, 0)?;
        self.lookup_child(&parent, name)?.ok_or(-ENOENT)
    }

    pub fn readlink_path(&self, path: &str) -> Result<String, i32> {
        let ino = self.resolve_path_nofollow(path)?;
        let inode = self.read_inode(ino)?;
        self.readlink_inode(&inode)
    }

    fn inode_to_stat(inode: &ExtInode) -> PosixStat {
        PosixStat {
            st_dev: 1,
            st_ino: inode.ino as u64,
            st_mode: inode.mode as u32,
            st_nlink: inode.links_count as u32,
            st_uid: inode.uid,
            st_gid: inode.gid,
            st_rdev: 0,
            st_size: inode.size as i64,
            st_blksize: BLOCK_SIZE as i64,
            st_blocks: inode.blocks_512 as i64,
            st_atime: inode.atime as i64,
            st_mtime: inode.mtime as i64,
            st_ctime: inode.ctime as i64,
        }
    }

    pub fn lstat_path(&self, path: &str) -> Result<PosixStat, i32> {
        let ino = self.resolve_path_nofollow(path)?;
        let inode = self.read_inode(ino)?;
        Ok(Self::inode_to_stat(&inode))
    }

    fn resolve_inode(&self, path: &str, depth: usize) -> Result<ExtInode, i32> {
        if depth > 32 {
            return Err(-ELOOP); // symlink loop guard
        }
        let mut inode = self.read_inode(EXT_ROOT_INO)?;
        let parts = path.split('/').filter(|s| !s.is_empty() && *s != ".");
        for (idx, part) in parts.clone().enumerate() {
            let ino = self.lookup_child(&inode, part)?.ok_or(-ENOENT)?;
            inode = self.read_inode(ino)?;
            if (inode.mode as u32 & S_IFMT) == S_IFLNK {
                let target = self.readlink_inode(&inode)?;
                let mut next = if target.starts_with('/') {
                    target
                } else {
                    let mut prefix = String::new();
                    for p in parts.clone().take(idx) {
                        prefix.push('/');
                        prefix.push_str(p);
                    }
                    prefix.push('/');
                    prefix.push_str(&target);
                    prefix
                };
                for rem in parts.skip(idx + 1) {
                    next.push('/');
                    next.push_str(rem);
                }
                return self.resolve_inode(&next, depth + 1);
            }
        }
        Ok(inode)
    }

    fn split_parent(path: &str) -> Result<(&str, &str), i32> {
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(-EINVAL);
        }
        match trimmed.rfind('/') {
            Some(0) => Ok(("/", &trimmed[1..])),
            Some(pos) => Ok((&trimmed[..pos], &trimmed[pos + 1..])),
            None => Ok(("/", trimmed)),
        }
    }

    // A successful negative lookup already identifies the parent. Keep it
    // within this operation only, before any inode or block is allocated.
    fn vacant_child<'a>(&self, path: &'a str) -> Result<(u32, &'a str), i32> {
        if path.trim_end_matches('/').is_empty() {
            return Err(-EEXIST);
        }
        let (parent_path, name) = Self::split_parent(path)?;
        let parent = self.resolve_inode(parent_path, 0)?;
        if self.lookup_child(&parent, name)?.is_some() {
            return Err(-EEXIST);
        }
        Ok((parent.ino, name))
    }

    pub fn stat_path(&self, path: &str) -> Result<PosixStat, i32> {
        let inode = self.resolve_inode(path, 0)?;
        Ok(Self::inode_to_stat(&inode))
    }

    /// Compute total regular-file byte usage under `path` (bounded iterative BFS with visited-inode
    /// tracking so hard links and directory cycles never double-count or loop).
    pub fn dir_usage_bytes(&self, path: &str) -> Result<u64, i32> {
        use alloc::collections::VecDeque;
        let root_ino = self.resolve_path(path)?;
        // One bit per inode. Do not return a partial total for large trees
        // or turn a failed traversal into an apparently empty jail.
        let slots = (self.sb.inodes_count as usize).div_ceil(8);
        let mut seen = Vec::new();
        seen.try_reserve_exact(slots).map_err(|_| -ENOMEM)?;
        seen.resize(slots, 0u8);
        let mut visit = |ino: u32| -> Result<bool, i32> {
            if ino == 0 || ino > self.sb.inodes_count {
                return Err(-EIO);
            }
            let idx = ino as usize - 1;
            let byte = &mut seen[idx / 8];
            let bit = 1 << (idx % 8);
            let fresh = *byte & bit == 0;
            *byte |= bit;
            Ok(fresh)
        };
        let mut queue = VecDeque::new();
        let mut total = 0u64;
        visit(root_ino)?;
        queue.push_back(root_ino);
        while let Some(ino) = queue.pop_front() {
            let inode = self.read_inode(ino)?;
            let ftype = (inode.mode as u32) & S_IFMT;
            if ftype == S_IFDIR {
                for (child_ino, _, name) in self.read_dir_entries(ino)? {
                    if name != "." && name != ".." && visit(child_ino)? {
                        queue.try_reserve(1).map_err(|_| -ENOMEM)?;
                        queue.push_back(child_ino);
                    }
                }
            } else if ftype == S_IFREG {
                total = total.checked_add(inode.size).ok_or(-EIO)?;
            }
        }
        Ok(total)
    }

    pub fn read_file(&self, path: &str, offset: usize, max_len: usize) -> Result<Vec<u8>, i32> {
        let mut out = vec![0u8; max_len];
        let n = self.read_file_into(path, offset, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    /// Read up to `dst.len()` bytes of `path` starting at `offset` directly into `dst`,
    /// coalescing contiguous block-aligned runs via `BlockDevice::read_blocks` with zero extra copies.
    /// Map up to `max_blks` contiguous physical blocks starting at `start_lb` with a single
    /// indirect-table read instead of re-reading indirect blocks per logical block.
    /// Returns `(first_phys_blk, run_len)` where `first_phys_blk == 0` denotes a sparse run.
    fn map_contiguous_read_run(
        &self,
        inode: &ExtInode,
        start_lb: usize,
        max_blks: usize,
    ) -> Result<(u32, usize), i32> {
        let want = max_blks.max(1);
        if inode.uses_extents() {
            let first = self.lookup_extent_block(&inode.raw_block, start_lb as u32)?;
            if first == 0 {
                return Ok((0, 1));
            }
            let mut run = 1usize;
            while run < want {
                let next = self.lookup_extent_block(&inode.raw_block, (start_lb + run) as u32)?;
                if next != first.wrapping_add(run as u32) {
                    break;
                }
                run += 1;
            }
            return Ok((first, run));
        }
        if start_lb < DIRECT_LIMIT {
            let lim = want.min(DIRECT_LIMIT - start_lb);
            let first = inode.direct(start_lb);
            if first == 0 {
                let mut run = 1usize;
                while run < lim && inode.direct(start_lb + run) == 0 {
                    run += 1;
                }
                return Ok((0, run));
            }
            let mut run = 1usize;
            while run < lim && inode.direct(start_lb + run) == first.wrapping_add(run as u32) {
                run += 1;
            }
            return Ok((first, run));
        }

        // Resolve the leaf indirect block (`tbl_blk`) and starting slot (`slot`) once.
        let ind_idx = start_lb - DIRECT_LIMIT;
        let (tbl_blk, slot) = if ind_idx < PTRS_PER_BLOCK {
            (inode.indirect(), ind_idx)
        } else {
            let dind_idx = ind_idx - PTRS_PER_BLOCK;
            if dind_idx < DOUBLE_IND_SPAN {
                let dib = inode.double_indirect();
                if dib == 0 {
                    return Ok((0, want.min(DOUBLE_IND_SPAN - dind_idx)));
                }
                let mut l1 = [0u8; BLOCK_SIZE];
                self.dev.read_block(dib, &mut l1)?;
                let l2_blk = r32(&l1, (dind_idx / PTRS_PER_BLOCK) * 4);
                (l2_blk, dind_idx % PTRS_PER_BLOCK)
            } else {
                let tind_idx = dind_idx - DOUBLE_IND_SPAN;
                if tind_idx >= TRIPLE_IND_SPAN {
                    return Ok((0, 1));
                }
                let tib = inode.triple_indirect();
                if tib == 0 {
                    return Ok((0, want.min(TRIPLE_IND_SPAN - tind_idx)));
                }
                let l1_idx = tind_idx / DOUBLE_IND_SPAN;
                let rem = tind_idx % DOUBLE_IND_SPAN;
                let mut l1 = [0u8; BLOCK_SIZE];
                self.dev.read_block(tib, &mut l1)?;
                let l2_blk = r32(&l1, l1_idx * 4);
                if l2_blk == 0 {
                    return Ok((0, want.min(DOUBLE_IND_SPAN - rem)));
                }
                let mut l2 = [0u8; BLOCK_SIZE];
                self.dev.read_block(l2_blk, &mut l2)?;
                let l3_blk = r32(&l2, (rem / PTRS_PER_BLOCK) * 4);
                (l3_blk, rem % PTRS_PER_BLOCK)
            }
        };

        let lim = want.min(PTRS_PER_BLOCK - slot);
        if tbl_blk == 0 {
            return Ok((0, lim));
        }
        let mut tbl = [0u8; BLOCK_SIZE];
        self.dev.read_block(tbl_blk, &mut tbl)?;
        let first = r32(&tbl, slot * 4);
        if first == 0 {
            let mut run = 1usize;
            while run < lim && r32(&tbl, (slot + run) * 4) == 0 {
                run += 1;
            }
            return Ok((0, run));
        }
        let mut run = 1usize;
        while run < lim && r32(&tbl, (slot + run) * 4) == first.wrapping_add(run as u32) {
            run += 1;
        }
        Ok((first, run))
    }

    /// Initialize a run before publishing any new block pointers. The
    /// callback must initialize every byte of freshly allocated blocks.
    fn write_run(
        &mut self,
        inode: &mut ExtInode,
        start_lb: usize,
        max_blks: usize,
        write: impl FnOnce(&mut D, u32, usize, bool) -> Result<(), i32>,
    ) -> Result<(u32, usize), i32> {
        if inode.uses_extents() {
            return Err(-EACCES);
        }
        let want = max_blks.max(1);
        if start_lb < DIRECT_LIMIT {
            let lim = want.min(DIRECT_LIMIT - start_lb);
            let existing = inode.direct(start_lb);
            if existing != 0 {
                let mut run = 1usize;
                while run < lim && inode.direct(start_lb + run) == existing.wrapping_add(run as u32)
                {
                    run += 1;
                }
                write(&mut self.dev, existing, run, false)?;
                return Ok((existing, run));
            }
            let mut need = 1usize;
            while need < lim && inode.direct(start_lb + need) == 0 {
                need += 1;
            }
            let (first_bno, got) = self.alloc_contiguous_blocks(need, false, true)?;
            if let Err(e) = write(&mut self.dev, first_bno, got, true) {
                for k in 0..got {
                    self.free_block_inner(first_bno + k as u32, true)?;
                }
                return Err(e);
            }
            for k in 0..got {
                inode.set_direct(start_lb + k, first_bno + k as u32);
            }
            inode.blocks_512 = inode
                .blocks_512
                .saturating_add((got as u32).saturating_mul(SECTORS_PER_BLOCK));
            return Ok((first_bno, got));
        }

        let (depth, relative, mut next) = if start_lb < SINGLE_IND_LIMIT {
            (1, start_lb - DIRECT_LIMIT, inode.indirect())
        } else if start_lb < DOUBLE_IND_LIMIT {
            (2, start_lb - SINGLE_IND_LIMIT, inode.double_indirect())
        } else if start_lb < DOUBLE_IND_LIMIT + TRIPLE_IND_SPAN {
            (3, start_lb - DOUBLE_IND_LIMIT, inode.triple_indirect())
        } else {
            return Err(-ENOSPC);
        };
        let slots = [
            relative / DOUBLE_IND_SPAN,
            relative / PTRS_PER_BLOCK % PTRS_PER_BLOCK,
            relative % PTRS_PER_BLOCK,
        ];
        let path = &slots[3 - depth..];
        let slot = slots[2];
        let lim = want.min(PTRS_PER_BLOCK - slot);
        let mut tables = [0u32; 3];
        let mut existing = 0;
        let mut parent = [0u8; BLOCK_SIZE];
        for &index in path {
            if next == 0 {
                break;
            }
            tables[existing] = next;
            existing += 1;
            self.dev.read_block(next, &mut parent)?;
            next = r32(&parent, index * 4);
        }
        if next != 0 {
            let mut run = 1;
            while run < lim && r32(&parent, (slot + run) * 4) == next.wrapping_add(run as u32) {
                run += 1;
            }
            write(&mut self.dev, next, run, false)?;
            return Ok((next, run));
        }

        // Reserve the whole missing branch before publishing even one pointer.
        // ENOSPC can occur after the final free block went to a table.
        let mut need = 1;
        while need < lim && (existing < depth || r32(&parent, (slot + need) * 4) == 0) {
            need += 1;
        }
        let reserved = (|| {
            for table in &mut tables[existing..depth] {
                *table = self.alloc_block_inner(false, true)?;
            }
            self.alloc_contiguous_blocks(need, false, true)
        })();
        let (first, got) = match reserved {
            Ok(run) => run,
            Err(e) => {
                for &table in &tables[existing..depth] {
                    if table != 0 {
                        self.free_block_inner(table, true)?;
                    }
                }
                return Err(e);
            }
        };

        let release = |fs: &mut Self| -> Result<(), i32> {
            for &block in &tables[existing..depth] {
                fs.free_block_inner(block, true)?;
            }
            for k in 0..got {
                fs.free_block_inner(first + k as u32, true)?;
            }
            Ok(())
        };
        if let Err(e) = write(&mut self.dev, first, got, true) {
            release(self)?;
            return Err(e);
        }

        // Fill new tables from leaf to root, then update the existing parent
        // (or the inode) once. Existing siblings must survive unchanged.
        let mut fresh = [0u8; BLOCK_SIZE];
        for level in (existing.saturating_sub(1)..depth).rev() {
            let table = if level < existing {
                &mut parent
            } else {
                fresh.fill(0);
                &mut fresh
            };
            if level + 1 == depth {
                for k in 0..got {
                    w32(table, (slot + k) * 4, first + k as u32);
                }
            } else {
                w32(table, path[level] * 4, tables[level + 1]);
            }
            // An existing table is already reachable, even for a sparse
            // hole below EOF. Persist the new branch before splicing it in.
            if level < existing {
                if let Err(e) = self.dev.flush() {
                    release(self)?;
                    return Err(e);
                }
            }
            if let Err(e) = self.dev.write_block(tables[level], table) {
                // Fresh tables are still unreachable. An existing parent's
                // write may have reached the disk even if completion failed.
                if level >= existing {
                    release(self)?;
                }
                return Err(e);
            }
        }
        if existing == 0 {
            match depth {
                1 => inode.set_indirect(tables[0]),
                2 => inode.set_double_indirect(tables[0]),
                _ => inode.set_triple_indirect(tables[0]),
            }
        }
        let allocated = (got + depth - existing) as u32;
        inode.blocks_512 = inode.blocks_512.saturating_add(allocated * SECTORS_PER_BLOCK);
        Ok((first, got))
    }

    pub fn read_file_into(&self, path: &str, offset: usize, dst: &mut [u8]) -> Result<usize, i32> {
        let inode = self.resolve_inode(path, 0)?;
        self.read_inode_into(&inode, offset, dst)
    }

    /// Validate and read the same inode without following a final symlink or
    /// reopening the pathname. The VFS serializes this call with mutations.
    pub fn read_private_into(
        &self,
        path: &str,
        euid: u32,
        dst: &mut [u8; PRIVATE_FILE_MAX],
    ) -> Result<usize, i32> {
        let inode = self.read_inode(self.resolve_path_nofollow(path)?)?;
        let size = private_file_len(&Self::inode_to_stat(&inode), euid)?;
        let n = self.read_inode_into(&inode, 0, &mut dst[..size])?;
        if n != size {
            return Err(-EIO);
        }
        Ok(n)
    }

    fn read_inode_into(&self, inode: &ExtInode, offset: usize, dst: &mut [u8]) -> Result<usize, i32> {
        if (inode.mode as u32 & S_IFMT) == S_IFDIR {
            return Err(-EISDIR);
        }
        let file_size = inode.size as usize;
        if offset >= file_size || dst.is_empty() {
            return Ok(0);
        }
        let to_read = (file_size - offset).min(dst.len());
        let mut done = 0usize;
        let mut blk = [0u8; BLOCK_SIZE];
        while done < to_read {
            let pos = offset + done;
            let lb = pos / BLOCK_SIZE;
            let in_b = pos % BLOCK_SIZE;
            // Fast path: map and read up to `MAX_BATCH_BLOCKS` full, block-aligned contiguous blocks.
            if in_b == 0 && (to_read - done) >= BLOCK_SIZE {
                let max_blks = ((to_read - done) / BLOCK_SIZE).min(crate::MAX_BATCH_BLOCKS);
                let (first_pb, run) = self.map_contiguous_read_run(inode, lb, max_blks)?;
                let run_bytes = run * BLOCK_SIZE;
                if first_pb == 0 {
                    dst[done..done + run_bytes].fill(0);
                } else {
                    let (chunks, _) = dst[done..done + run_bytes].as_chunks_mut::<BLOCK_SIZE>();
                    self.dev.read_blocks(first_pb, chunks)?;
                }
                done += run_bytes;
                continue;
            }
            let chunk = (BLOCK_SIZE - in_b).min(to_read - done);
            let pb = self.get_inode_block(inode, lb)?;
            if pb == 0 {
                dst[done..done + chunk].fill(0);
            } else {
                self.dev.read_block(pb, &mut blk)?;
                dst[done..done + chunk].copy_from_slice(&blk[in_b..in_b + chunk]);
            }
            done += chunk;
        }
        Ok(to_read)
    }

    fn writable_file(&self, path: &str) -> Result<ExtInode, i32> {
        let inode = self.resolve_inode(path, 0)?;
        match inode.mode as u32 & S_IFMT {
            S_IFDIR => Err(-EISDIR),
            S_IFREG if inode.uses_extents() => Err(-EACCES),
            S_IFREG => Ok(inode),
            _ => Err(-EINVAL),
        }
    }

    pub fn write_file(&mut self, path: &str, offset: usize, data: &[u8]) -> Result<usize, i32> {
        let mut inode = self.writable_file(path)?;
        if data.is_empty() {
            return Ok(0);
        }
        let mut done = 0usize;
        let old_blocks = inode.blocks_512;
        let mut error = None;
        while done < data.len() {
            let pos = offset + done;
            let at = pos % BLOCK_SIZE;
            let remaining = &data[done..];
            let full = at == 0 && remaining.len() >= BLOCK_SIZE;
            let want = if full { (remaining.len() / BLOCK_SIZE).min(crate::MAX_BATCH_BLOCKS) } else { 1 };
            let chunk = (BLOCK_SIZE - at).min(remaining.len());
            let result = self.write_run(&mut inode, pos / BLOCK_SIZE, want, |dev, pb, run, fresh| {
                if full {
                    let (blocks, _) = remaining.as_chunks::<BLOCK_SIZE>();
                    return dev.write_blocks(pb, &blocks[..run]);
                }
                let mut block = [0; BLOCK_SIZE];
                if !fresh {
                    dev.read_block(pb, &mut block)?;
                }
                block[at..at + chunk].copy_from_slice(&remaining[..chunk]);
                dev.write_block(pb, &block)
            });
            match result {
                Ok((_, run)) => done += if full { run * BLOCK_SIZE } else { chunk },
                Err(e) => {
                    error = Some(e);
                    break;
                }
            }
        }
        // A committed prefix advances the caller's offset even if no more
        // blocks fit. An empty write must never extend a sparse file.
        if done != 0 {
            // New direct pointers and indirect roots become visible here.
            // Overwriting allocated blocks requires no extra barrier.
            if inode.blocks_512 != old_blocks {
                self.dev.flush()?;
            }
            inode.size = inode.size.max((offset + done) as u64);
            inode.mtime = self.now_unix;
            inode.ctime = self.now_unix;
            self.write_inode(&inode)?;
        }
        self.flush_dirty_meta()?;
        match error {
            Some(e) if done == 0 || e != -ENOSPC => Err(e),
            _ => Ok(done),
        }
    }

    /// Recursively free an indirect block tree (`depth = 1` for single, `2` for double, `3` for
    /// triple) starting from `start_slot` (in data-block units within this subtree).
    /// Returns `true` if the entire subtree at `tbl_blk` is now empty and was freed.
    fn free_indirect_tree(
        &mut self,
        inode: &mut ExtInode,
        tbl_blk: u32,
        depth: u8,
        start_leaf: usize,
    ) -> Result<bool, i32> {
        if tbl_blk == 0 {
            return Ok(true);
        }
        let mut tbl = [0u8; BLOCK_SIZE];
        self.dev.read_block(tbl_blk, &mut tbl)?;
        let child_span = match depth {
            1 => 1usize,
            2 => PTRS_PER_BLOCK,
            3 => DOUBLE_IND_SPAN,
            _ => return Ok(false),
        };
        let first_idx = start_leaf / child_span;
        let mut modified = false;

        for i in first_idx..PTRS_PER_BLOCK {
            let child = r32(&tbl, i * 4);
            if child == 0 {
                continue;
            }
            let child_start = if i == first_idx {
                start_leaf % child_span
            } else {
                0
            };
            if depth == 1 {
                self.free_block_inner(child, true)?;
                inode.blocks_512 = inode.blocks_512.saturating_sub(SECTORS_PER_BLOCK);
                w32(&mut tbl, i * 4, 0);
                modified = true;
            } else if self.free_indirect_tree(inode, child, depth - 1, child_start)? {
                w32(&mut tbl, i * 4, 0);
                modified = true;
            }
        }

        if start_leaf == 0 {
            self.free_block_inner(tbl_blk, true)?;
            inode.blocks_512 = inode.blocks_512.saturating_sub(SECTORS_PER_BLOCK);
            return Ok(true);
        }
        let all_zero = tbl.iter().all(|&b| b == 0);
        if all_zero {
            self.free_block_inner(tbl_blk, true)?;
            inode.blocks_512 = inode.blocks_512.saturating_sub(SECTORS_PER_BLOCK);
            return Ok(true);
        }
        if modified {
            self.dev.write_block(tbl_blk, &tbl)?;
        }
        Ok(false)
    }

    // Linux ext2 counts the external attribute block in i_blocks, even when
    // shared by many files. Only final unlink releases this inode's reference.
    fn read_xattr_block(&self, inode: &ExtInode) -> Result<alloc::boxed::Box<[u8; BLOCK_SIZE]>, i32> {
        const EXT_ATTR: u32 = 0x0008;
        const METADATA_CSUM: u32 = 0x0400;
        if self.sb.features.ro_compat & METADATA_CSUM != 0 {
            return Err(-EACCES);
        }
        if self.sb.features.compat & EXT_ATTR == 0
            || inode.file_acl >= self.sb.blocks_count
            || inode.blocks_512 < SECTORS_PER_BLOCK
        {
            return Err(-EIO);
        }
        let mut block = alloc::boxed::Box::new([0; BLOCK_SIZE]);
        self.dev.read_block(inode.file_acl, &mut block)?;
        if r32(&block[..], 0) != 0xea02_0000 || r32(&block[..], 4) == 0 || r32(&block[..], 8) != 1 {
            return Err(-EIO);
        }
        Ok(block)
    }

    fn release_xattr_block(&mut self, id: u32, block: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        let refs = r32(block, 4);
        if refs == 1 {
            self.free_block_inner(id, false)
        } else {
            w32(block, 4, refs - 1);
            self.dev.write_block(id, block)
        }
    }

    fn free_all_inode_blocks(&mut self, inode: &mut ExtInode) -> Result<(), i32> {
        if inode.uses_extents() {
            return Ok(());
        }
        // Special files can encode a device number in i_block. Only regular
        // files, directories and block-backed symlinks have pointers to free.
        let kind = inode.mode as u32 & S_IFMT;
        if !matches!(kind, S_IFREG | S_IFDIR | S_IFLNK) {
            return Ok(());
        }
        if kind == S_IFLNK && inode.blocks_512 == inode.xattr_sectors() {
            inode.raw_block.fill(0);
            return Ok(());
        }
        for i in 0..DIRECT_LIMIT {
            let b = inode.direct(i);
            if b != 0 {
                self.free_block_inner(b, true)?;
                inode.set_direct(i, 0);
            }
        }
        let ib = inode.indirect();
        if ib != 0 {
            self.free_indirect_tree(inode, ib, 1, 0)?;
            inode.set_indirect(0);
        }
        let dib = inode.double_indirect();
        if dib != 0 {
            self.free_indirect_tree(inode, dib, 2, 0)?;
            inode.set_double_indirect(0);
        }
        let tib = inode.triple_indirect();
        if tib != 0 {
            self.free_indirect_tree(inode, tib, 3, 0)?;
            inode.set_triple_indirect(0);
        }
        inode.blocks_512 = inode.xattr_sectors();
        self.flush_dirty_meta()?;
        Ok(())
    }

    /// Truncate a file to 0 bytes and reclaim all direct and indirect data/metadata blocks.
    pub fn truncate_file(&mut self, path: &str) -> Result<(), i32> {
        let mut inode = self.writable_file(path)?;
        // Detach first. An inode write failure must never make live blocks
        // available for reuse. Keep the external attribute block attached.
        let mut empty = inode;
        empty.size = 0;
        empty.raw_block.fill(0);
        empty.blocks_512 = inode.xattr_sectors();
        empty.mtime = self.now_unix;
        empty.ctime = self.now_unix;
        self.write_inode(&empty)?;
        self.free_all_inode_blocks(&mut inode)
    }

    /// Truncate or extend a regular file to `new_size` bytes, reclaiming all direct,
    /// single-indirect, double-indirect, and triple-indirect blocks past `new_size`.
    pub fn truncate_to(&mut self, path: &str, new_size: u64) -> Result<(), i32> {
        if new_size == 0 {
            return self.truncate_file(path);
        }
        let inode = self.writable_file(path)?;
        let shrinking = new_size < inode.size;
        let result = self.resize_file(inode, new_size);
        if shrinking && result.is_err() && self.retired {
            // A partly pruned indirect tree may still point at a cleared
            // bitmap bit. No further allocation until remount and check.
            self.allocation_fenced = true;
        }
        result
    }

    fn resize_file(&mut self, mut inode: ExtInode, new_size: u64) -> Result<(), i32> {
        if new_size < inode.size {
            let keep_blks = (new_size as usize).div_ceil(BLOCK_SIZE);
            // Zero tail bytes in the last retained block.
            let tail = (new_size as usize) % BLOCK_SIZE;
            if tail != 0 {
                let pb = self.get_inode_block(&inode, keep_blks - 1)?;
                if pb != 0 {
                    let mut blk = [0u8; BLOCK_SIZE];
                    self.dev.read_block(pb, &mut blk)?;
                    blk[tail..].fill(0);
                    self.dev.write_block(pb, &blk)?;
                }
            }
            for lb in keep_blks..DIRECT_LIMIT {
                let b = inode.direct(lb);
                if b != 0 {
                    self.free_block_inner(b, true)?;
                    inode.set_direct(lb, 0);
                    inode.blocks_512 = inode.blocks_512.saturating_sub(SECTORS_PER_BLOCK);
                }
            }
            if inode.indirect() != 0 && keep_blks < SINGLE_IND_LIMIT {
                let start = keep_blks.saturating_sub(DIRECT_LIMIT);
                let ib = inode.indirect();
                if self.free_indirect_tree(&mut inode, ib, 1, start)? {
                    inode.set_indirect(0);
                }
            }
            if inode.double_indirect() != 0 && keep_blks < DOUBLE_IND_LIMIT {
                let start = keep_blks.saturating_sub(SINGLE_IND_LIMIT);
                let dib = inode.double_indirect();
                if self.free_indirect_tree(&mut inode, dib, 2, start)? {
                    inode.set_double_indirect(0);
                }
            }
            if inode.triple_indirect() != 0 {
                let start = keep_blks.saturating_sub(DOUBLE_IND_LIMIT);
                let tib = inode.triple_indirect();
                if self.free_indirect_tree(&mut inode, tib, 3, start)? {
                    inode.set_triple_indirect(0);
                }
            }
        }
        inode.size = new_size;
        inode.mtime = self.now_unix;
        inode.ctime = self.now_unix;
        self.write_inode(&inode)?;
        self.flush_dirty_meta()
    }

    pub fn chmod(&mut self, path: &str, mode: u32) -> Result<(), i32> {
        let mut inode = self.resolve_inode(path, 0)?;
        let ftype = (inode.mode as u32) & S_IFMT;
        inode.mode = (ftype | (mode & 0o7777)) as u16;
        inode.ctime = self.now_unix;
        self.write_inode(&inode)
    }

    /// Update owner UID and/or GID on an inode (clearing SUID/SGID on regular files per POSIX).
    pub fn chown(
        &mut self,
        path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
        nofollow: bool,
    ) -> Result<(), i32> {
        let ino = if nofollow {
            self.resolve_path_nofollow(path)?
        } else {
            self.resolve_path(path)?
        };
        let mut inode = self.read_inode(ino)?;
        let mut changed = false;
        if let Some(u) = uid {
            if inode.uid != u {
                inode.uid = u;
                changed = true;
            }
        }
        if let Some(g) = gid {
            if inode.gid != g {
                inode.gid = g;
                changed = true;
            }
        }
        if changed && (inode.mode as u32 & S_IFMT) == S_IFREG {
            inode.mode &= !(0o6000u16);
        }
        inode.ctime = self.now_unix;
        self.write_inode(&inode)
    }

    pub fn set_times(&mut self, path: &str, atime: u32, mtime: u32, nofollow: bool) -> Result<(), i32> {
        let ino = if nofollow {
            self.resolve_path_nofollow(path)?
        } else {
            self.resolve_path(path)?
        };
        let mut inode = self.read_inode(ino)?;
        if atime == UTIME_NOW_IPC {
            inode.atime = self.now_unix;
        } else if atime != UTIME_OMIT_IPC {
            inode.atime = atime;
        }
        if mtime == UTIME_NOW_IPC {
            inode.mtime = self.now_unix;
        } else if mtime != UTIME_OMIT_IPC {
            inode.mtime = mtime;
        }
        inode.ctime = self.now_unix;
        self.write_inode(&inode)
    }

    pub fn create_hard_link(&mut self, old_path: &str, new_path: &str) -> Result<(), i32> {
        let (parent_ino, name) = self.vacant_child(new_path)?;
        let target_ino = self.resolve_path_nofollow(old_path)?;
        let mut inode = self.read_inode(target_ino)?;
        if (inode.mode as u32 & S_IFMT) == S_IFDIR {
            return Err(-EPERM);
        }
        let ftype = match (inode.mode as u32) & S_IFMT {
            S_IFREG => 1,
            S_IFLNK => 7,
            _ => 1,
        };
        inode.links_count = inode.links_count.checked_add(1).ok_or(-ENOSPC)?;
        self.add_dir_entry(parent_ino, target_ino, ftype, name)?;
        self.write_inode(&inode)
    }

    fn add_dir_entry(
        &mut self,
        dir_ino: u32,
        child_ino: u32,
        file_type: u8,
        name: &str,
    ) -> Result<(), i32> {
        let mut dir = self.read_inode(dir_ino)?;
        let name_bytes = name.as_bytes();
        if name_bytes.len() > u8::MAX as usize {
            return Err(-ENAMETOOLONG);
        }
        let needed = (8 + name_bytes.len() + 3) & !3;
        let num_blks = dir.directory_blocks()?.max(1);
        let mut blk = [0u8; BLOCK_SIZE];

        // Scan existing directory blocks for slack or deleted space.
        for lb in 0..num_blks {
            let pb = self.get_inode_block(&dir, lb)?;
            if pb == 0 {
                return Err(-EIO);
            }
            self.dev.read_block(pb, &mut blk)?;
            let mut off = 0usize;
            while off + 8 <= BLOCK_SIZE {
                let ino = r32(&blk, off);
                let rec_len = r16(&blk, off + 4) as usize;
                let nlen = blk[off + 6] as usize;
                if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > BLOCK_SIZE {
                    return Err(-EIO);
                }
                let actual_len = if ino == 0 { 0 } else { (8 + nlen + 3) & !3 };
                if actual_len > rec_len {
                    return Err(-EIO);
                }
                if rec_len >= actual_len + needed {
                    if ino != 0 {
                        w16(&mut blk, off + 4, actual_len as u16);
                        let new_off = off + actual_len;
                        let rem = (rec_len - actual_len) as u16;
                        w32(&mut blk, new_off, child_ino);
                        w16(&mut blk, new_off + 4, rem);
                        blk[new_off + 6] = name_bytes.len() as u8;
                        blk[new_off + 7] = file_type;
                        blk[new_off + 8..new_off + 8 + name_bytes.len()]
                            .copy_from_slice(name_bytes);
                    } else {
                        w32(&mut blk, off, child_ino);
                        blk[off + 6] = name_bytes.len() as u8;
                        blk[off + 7] = file_type;
                        blk[off + 8..off + 8 + name_bytes.len()].copy_from_slice(name_bytes);
                    }
                    self.dev.write_block(pb, &blk)?;
                    return Ok(());
                }
                off += rec_len;
            }
        }

        // A directory at the limit can still reuse slack above. Never
        // allocate a block that lookup and enumeration cannot scan.
        if num_blks >= MAX_DIR_BLOCKS {
            return Err(-ENOSPC);
        }
        let new_lb = num_blks;
        blk.fill(0);
        w32(&mut blk, 0, child_ino);
        w16(&mut blk, 4, BLOCK_SIZE as u16);
        blk[6] = name_bytes.len() as u8;
        blk[7] = file_type;
        blk[8..8 + name_bytes.len()].copy_from_slice(name_bytes);
        self.append_inode_block(&mut dir, new_lb, &blk)?;
        dir.size = ((new_lb + 1) * BLOCK_SIZE) as u64;
        self.write_inode(&dir)?;
        Ok(())
    }

    pub fn create_file(&mut self, path: &str, mode: u32) -> Result<u32, i32> {
        self.create_file_owned(path, mode, 0, 0)
    }

    pub fn create_file_owned(
        &mut self,
        path: &str,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> Result<u32, i32> {
        let (parent_ino, name) = self.vacant_child(path)?;
        let ino = self.alloc_inode()?;
        let now = self.now_unix;
        let inode = ExtInode {
            ino,
            mode: ((S_IFREG | (mode & 0o777)) as u16),
            uid,
            gid,
            size: 0,
            atime: now,
            ctime: now,
            mtime: now,
            links_count: 1,
            blocks_512: 0,
            file_acl: 0,
            flags: 0,
            raw_block: [0; 60],
        };
        if let Err(e) = self.store_inode(&inode, true) {
            self.free_inode(ino)?;
            return Err(e);
        }
        if let Err(e) = self.add_dir_entry(parent_ino, ino, 1, name) {
            let _ = self.free_inode(ino);
            return Err(e);
        }
        Ok(ino)
    }

    pub fn create_symlink(&mut self, link_path: &str, target: &str) -> Result<u32, i32> {
        self.create_symlink_owned(link_path, target, 0, 0)
    }

    pub fn create_symlink_owned(
        &mut self,
        link_path: &str,
        target: &str,
        uid: u32,
        gid: u32,
    ) -> Result<u32, i32> {
        if target.len() > BLOCK_SIZE {
            return Err(-ENAMETOOLONG);
        }
        let (parent_ino, name) = self.vacant_child(link_path)?;
        let ino = self.alloc_inode()?;
        let tb = target.as_bytes();
        let now = self.now_unix;
        let mut inode = ExtInode {
            ino,
            mode: (S_IFLNK | 0o777) as u16,
            uid,
            gid,
            size: tb.len() as u64,
            atime: now,
            ctime: now,
            mtime: now,
            links_count: 1,
            blocks_512: 0,
            file_acl: 0,
            flags: 0,
            raw_block: [0; 60],
        };
        if tb.len() <= 60 {
            inode.raw_block[..tb.len()].copy_from_slice(tb);
        } else {
            let mut blk = [0u8; BLOCK_SIZE];
            blk[..tb.len()].copy_from_slice(tb);
            if let Err(e) = self.append_inode_block(&mut inode, 0, &blk) {
                let _ = self.free_all_inode_blocks(&mut inode);
                let _ = self.free_inode(ino);
                return Err(e);
            }
        }
        if let Err(e) = self.store_inode(&inode, true) {
            let _ = self.free_all_inode_blocks(&mut inode);
            let _ = self.free_inode(ino);
            return Err(e);
        }
        if let Err(e) = self.add_dir_entry(parent_ino, ino, 7, name) {
            let _ = self.free_all_inode_blocks(&mut inode);
            let _ = self.free_inode(ino);
            return Err(e);
        }
        Ok(ino)
    }

    pub fn mkdir(&mut self, path: &str, mode: u32) -> Result<u32, i32> {
        self.mkdir_owned(path, mode, 0, 0)
    }

    pub fn mkdir_owned(
        &mut self,
        path: &str,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> Result<u32, i32> {
        let (parent_ino, name) = self.vacant_child(path)?;
        let ino = self.alloc_inode()?;
        let dir_blk = match self.alloc_block() {
            Ok(b) => b,
            Err(e) => {
                let _ = self.free_inode(ino);
                return Err(e);
            }
        };

        let mut blk = [0u8; BLOCK_SIZE];
        w32(&mut blk, 0, ino);
        w16(&mut blk, 4, 12);
        blk[6] = 1;
        blk[7] = 2;
        blk[8] = b'.';
        w32(&mut blk, 12, parent_ino);
        w16(&mut blk, 16, (BLOCK_SIZE - 12) as u16);
        blk[18] = 2;
        blk[19] = 2;
        blk[20] = b'.';
        blk[21] = b'.';
        if let Err(e) = self.dev.write_block(dir_blk, &blk) {
            let _ = self.free_block_inner(dir_blk, false);
            let _ = self.free_inode(ino);
            return Err(e);
        }

        let now = self.now_unix;
        let mut inode = ExtInode {
            ino,
            mode: ((S_IFDIR | (mode & 0o1777)) as u16),
            uid,
            gid,
            size: BLOCK_SIZE as u64,
            atime: now,
            ctime: now,
            mtime: now,
            links_count: 2,
            blocks_512: SECTORS_PER_BLOCK,
            file_acl: 0,
            flags: 0,
            raw_block: [0; 60],
        };
        inode.set_direct(0, dir_blk);
        if let Err(e) = self.store_inode(&inode, true) {
            let _ = self.free_block_inner(dir_blk, false);
            let _ = self.free_inode(ino);
            return Err(e);
        }
        if let Err(e) = self.add_dir_entry(parent_ino, ino, 2, name) {
            let _ = self.free_block_inner(dir_blk, false);
            let _ = self.free_inode(ino);
            return Err(e);
        }
        // Child directory's `".."` entry adds a hard link to `parent_ino`.
        let mut parent = self.read_inode(parent_ino)?;
        parent.links_count = parent.links_count.saturating_add(1);
        parent.mtime = now;
        parent.ctime = now;
        self.write_inode(&parent)?;
        let g = ((ino - 1) / self.sb.inodes_per_group) as usize;
        if g < self.groups.len() {
            self.groups[g].used_dirs_count += 1;
            self.flush_meta(g)?;
        }
        Ok(ino)
    }

    /// Remove a name, or switch an existing name in place during a staged rename.
    /// Return its previous type and the directory block that was edited.
    fn edit_dir_entry(
        &mut self,
        dir_ino: u32,
        target_name: &str,
        expected_ino: u32,
        replacement: Option<(u32, u8)>,
    ) -> Result<(u8, u32), i32> {
        let dir = self.read_inode(dir_ino)?;
        let num_blks = dir.directory_blocks()?;
        let mut blk = [0u8; BLOCK_SIZE];
        for lb in 0..num_blks {
            let pb = self.get_inode_block(&dir, lb)?;
            if pb == 0 {
                continue;
            }
            self.dev.read_block(pb, &mut blk)?;
            let mut off = 0usize;
            let mut prev_off: Option<usize> = None;
            while off + 8 <= BLOCK_SIZE {
                let ino = r32(&blk, off);
                let rec_len = r16(&blk, off + 4) as usize;
                let nlen = blk[off + 6] as usize;
                let ftype = blk[off + 7];
                if rec_len < 8 || off + rec_len > BLOCK_SIZE {
                    break;
                }
                if ino != 0 && 8 + nlen > rec_len {
                    return Err(-EIO);
                }
                if ino != 0 && nlen > 0 {
                    if let Ok(name) = core::str::from_utf8(&blk[off + 8..off + 8 + nlen]) {
                        if name == target_name {
                            if ino != expected_ino {
                                return Err(-EIO);
                            }
                            if let Some((new_ino, kind)) = replacement {
                                w32(&mut blk, off, new_ino);
                                blk[off + 7] = kind;
                            } else if let Some(poff) = prev_off {
                                let prev_len = r16(&blk, poff + 4) as usize;
                                w16(&mut blk, poff + 4, (prev_len + rec_len) as u16);
                            } else {
                                w32(&mut blk, off, 0);
                                blk[off + 6] = 0;
                                blk[off + 7] = 0;
                            }
                            self.dev.write_block(pb, &blk)?;
                            return Ok((ftype, pb));
                        }
                    }
                }
                prev_off = Some(off);
                off += rec_len;
            }
        }
        Err(-ENOENT)
    }

    fn update_dotdot(&mut self, dir_ino: u32, new_parent_ino: u32) -> Result<(), i32> {
        let dir = self.read_inode(dir_ino)?;
        let pb = self.get_inode_block(&dir, 0)?;
        if pb == 0 {
            return Err(-EIO);
        }
        let mut blk = [0u8; BLOCK_SIZE];
        self.dev.read_block(pb, &mut blk)?;
        let mut off = 0usize;
        while off + 8 <= BLOCK_SIZE {
            let rec_len = r16(&blk, off + 4) as usize;
            let nlen = blk[off + 6] as usize;
            if rec_len < 8 || off + rec_len > BLOCK_SIZE {
                break;
            }
            if nlen == 2 && off + 10 <= BLOCK_SIZE && &blk[off + 8..off + 10] == b".." {
                w32(&mut blk, off, new_parent_ino);
                self.dev.write_block(pb, &blk)?;
                return Ok(());
            }
            off += rec_len;
        }
        Err(-ENOENT)
    }

    pub fn unlink(&mut self, path: &str) -> Result<(), i32> {
        self.remove_name(path, false)
    }

    pub fn rmdir(&mut self, path: &str) -> Result<(), i32> {
        self.remove_name(path, true)
    }

    fn remove_name(&mut self, path: &str, directory: bool) -> Result<(), i32> {
        let (parent_path, target_name) = Self::split_parent(path)?;
        if matches!(target_name, "." | "..") {
            return Err(-EINVAL);
        }
        let parent = self.resolve_inode(parent_path, 0)?;
        let ino = self.lookup_child(&parent, target_name)?.ok_or(-ENOENT)?;
        self.unlink_inner(parent.ino, target_name, ino, directory, None).map(|_| ())
    }

    // Resolve both rename parents before editing either directory. The
    // source can itself be a symlink on the path to the destination.
    fn unlink_inner(
        &mut self,
        parent_ino: u32,
        target_name: &str,
        ino: u32,
        directory: bool,
        replacement: Option<(u32, u8)>,
    ) -> Result<u32, i32> {
        let mut inode = self.read_inode(ino)?;
        let is_dir = (inode.mode as u32 & S_IFMT) == S_IFDIR;
        if directory != is_dir {
            return Err(if is_dir { -EISDIR } else { -ENOTDIR });
        }
        if ino <= 10 || inode.links_count == 0 {
            return Err(-EIO);
        }
        if is_dir {
            self.directory_parent(ino, true)?;
        }
        if inode.uses_extents() {
            return Err(-EACCES);
        }
        // Keep the original block pointers locally until the inode no longer
        // references them. On a failed inode write the name can still be restored.
        let mut updated = inode;
        updated.ctime = self.now_unix;
        updated.links_count = if is_dir { 0 } else { inode.links_count - 1 };
        let xattr = if updated.links_count == 0 && inode.file_acl != 0 {
            Some(self.read_xattr_block(&inode)?)
        } else {
            None
        };
        if updated.links_count == 0 {
            updated.size = 0;
            updated.blocks_512 = 0;
            updated.file_acl = 0;
            updated.raw_block.fill(0);
        }
        let (ftype, block) = self.edit_dir_entry(parent_ino, target_name, ino, replacement)?;
        if let Err(e) = self.write_inode(&updated) {
            // Replacement edits are private to a rename transaction.
            if replacement.is_none() {
                self.add_dir_entry(parent_ino, ino, ftype, target_name)?;
            }
            return Err(e);
        }
        if updated.links_count != 0 {
            return Ok(block);
        }
        self.free_all_inode_blocks(&mut inode)?;
        if let Some(mut block) = xattr {
            self.release_xattr_block(inode.file_acl, &mut block)?;
        }
        self.free_inode(ino)?;
        if is_dir {
            let mut parent = self.read_inode(parent_ino)?;
            parent.links_count = parent.links_count.saturating_sub(1);
            parent.mtime = self.now_unix;
            parent.ctime = self.now_unix;
            self.write_inode(&parent)?;
            let g = ((ino - 1) / self.sb.inodes_per_group) as usize;
            self.groups[g].used_dirs_count = self.groups[g].used_dirs_count.saturating_sub(1);
            self.flush_meta(g)?;
        }
        Ok(block)
    }
}
