//! Read-only Apple File System (APFS) reader (`#![forbid(unsafe_code)]`, `no_std + alloc`).
//!
//! Implements APFS Container Superblock (`NXSB`) discovery with checkpoint descriptor scanning
//! and Fletcher-64 integrity verification, Container & Volume Object Map (`OMAP`) B-Tree
//! translation, Volume Superblock (`APSB`) mounting, and Filesystem Object B-Tree traversal
//! (`INODE` + `INO_EXT_TYPE_DSTREAM` xfields, hashed/unhashed `DIR_REC`, `FILE_EXTENT` sparse
//! and multi-extent data reads, and `com.apple.fs.symlink` xattrs) over any [`BlockDevice`].
//!
//! Limitations: strictly read-only; mounts unencrypted volumes (first valid volume in the
//! container) and does not decompress Apple `com.apple.decmpfs` compressed xattr forks.

#![forbid(unsafe_code)]

use crate::{BlockDevice, BLOCK_SIZE};
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{
    PosixStat, EINVAL, EIO, EISDIR, ENOENT, ENOTDIR, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG,
};

const NX_MAGIC: &[u8; 4] = b"NXSB";
const APFS_MAGIC: &[u8; 4] = b"APSB";
const OBJ_TYPE_MASK: u32 = 0x0000_FFFF;
const OBJ_TYPE_NX_SUPERBLOCK: u32 = 1;
const BTNODE_ROOT: u16 = 0x0001;
const BTNODE_LEAF: u16 = 0x0002;
const BTNODE_FIXED_KV_SIZE: u16 = 0x0004;

const APFS_ROOT_DIR_INO: u64 = 2;
const APFS_TYPE_INODE: u8 = 3;
const APFS_TYPE_XATTR: u8 = 4;
const APFS_TYPE_FILE_EXTENT: u8 = 8;
const APFS_TYPE_DIR_REC: u8 = 9;
const INO_EXT_TYPE_DSTREAM: u8 = 8;
const XATTR_DATA_EMBEDDED: u16 = 0x0002;

const MAX_BTREE_DEPTH: usize = 16;
const MAX_VISITED_NODES: usize = 4096;

type KvRecords = Vec<(Vec<u8>, Vec<u8>)>;

/// Compute the APFS 64-bit Fletcher checksum over `block[8..]`.
pub fn fletcher64(block: &[u8]) -> u64 {
    if block.len() < 12 || !block.len().is_multiple_of(4) {
        return 0;
    }
    let mut sum1: u64 = 0;
    let mut sum2: u64 = 0;
    for chunk in block[8..].as_chunks::<4>().0 {
        let w = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64;
        sum1 = (sum1 + w) % 0xFFFF_FFFF;
        sum2 = (sum2 + sum1) % 0xFFFF_FFFF;
    }
    let check1 = 0xFFFF_FFFF - ((sum1 + sum2) % 0xFFFF_FFFF);
    let check2 = 0xFFFF_FFFF - ((sum1 + check1) % 0xFFFF_FFFF);
    (check2 << 32) | check1
}

/// Verify an APFS `obj_phys_t` block's stored Fletcher-64 checksum at bytes `0..8`.
pub fn verify_block_checksum(block: &[u8]) -> bool {
    if block.len() < 32 {
        return false;
    }
    let stored = u64::from_le_bytes(block[0..8].try_into().unwrap());
    stored != 0 && stored == fletcher64(block)
}

#[inline]
fn r_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

#[inline]
fn r_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

#[inline]
fn r_u64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// Validated APFS container superblock header (`NXSB`).
#[derive(Debug, Clone, Copy)]
pub struct ApfsContainerHeader {
    pub block_size: u32,
    pub block_count: u64,
    pub xid: u64,
    pub omap_oid: u64,
    pub xp_desc_blocks: u32,
    pub xp_desc_base: u64,
}

impl ApfsContainerHeader {
    pub fn parse(blk: &[u8]) -> Result<Self, i32> {
        if blk.len() < 200 || &blk[32..36] != NX_MAGIC {
            return Err(-EINVAL);
        }
        let block_size = r_u32(blk, 36).ok_or(-EINVAL)?;
        let block_count = r_u64(blk, 40).ok_or(-EINVAL)?;
        if !(4096..=65536).contains(&block_size) || !block_size.is_power_of_two() || block_count == 0 {
            return Err(-EINVAL);
        }
        if blk.len() >= block_size as usize && !verify_block_checksum(&blk[..block_size as usize]) {
            return Err(-EINVAL);
        }
        let xid = r_u64(blk, 16).ok_or(-EINVAL)?;
        let xp_desc_blocks = r_u32(blk, 104).ok_or(-EINVAL)? & 0x7FFF_FFFF;
        let xp_desc_base = r_u64(blk, 112).ok_or(-EINVAL)?;
        let omap_oid = r_u64(blk, 160).ok_or(-EINVAL)?;
        if omap_oid == 0 || omap_oid >= block_count {
            return Err(-EINVAL);
        }
        Ok(Self {
            block_size,
            block_count,
            xid,
            omap_oid,
            xp_desc_blocks,
            xp_desc_base,
        })
    }
}

struct BTreeNodeView<'a> {
    block: &'a [u8],
    flags: u16,
    level: u16,
    nkeys: usize,
    toc_start: usize,
    key_base: usize,
    val_end: usize,
}

impl<'a> BTreeNodeView<'a> {
    fn parse(block: &'a [u8]) -> Result<Self, i32> {
        if block.len() < 56 || !verify_block_checksum(block) {
            return Err(-EIO);
        }
        let flags = r_u16(block, 32).ok_or(-EIO)?;
        let level = r_u16(block, 34).ok_or(-EIO)?;
        let nkeys = r_u32(block, 36).ok_or(-EIO)? as usize;
        let tbl_off = r_u16(block, 40).ok_or(-EIO)? as usize;
        let tbl_len = r_u16(block, 42).ok_or(-EIO)? as usize;
        let toc_start = 56usize.checked_add(tbl_off).ok_or(-EIO)?;
        let key_base = toc_start.checked_add(tbl_len).ok_or(-EIO)?;
        let val_end = if (flags & BTNODE_ROOT) != 0 {
            block.len().checked_sub(40).ok_or(-EIO)?
        } else {
            block.len()
        };
        if key_base > val_end {
            return Err(-EIO);
        }
        Ok(Self {
            block,
            flags,
            level,
            nkeys,
            toc_start,
            key_base,
            val_end,
        })
    }

    fn is_leaf(&self) -> bool {
        (self.flags & BTNODE_LEAF) != 0 || self.level == 0
    }

    fn entry(&self, idx: usize, fixed_klen: usize, fixed_vlen: usize) -> Option<(&'a [u8], &'a [u8])> {
        if idx >= self.nkeys {
            return None;
        }
        if (self.flags & BTNODE_FIXED_KV_SIZE) != 0 {
            let off = self.toc_start.checked_add(idx.checked_mul(4)?)?;
            let k_off = r_u16(self.block, off)? as usize;
            let v_off = r_u16(self.block, off + 2)? as usize;
            let ks = self.key_base.checked_add(k_off)?;
            let ke = ks.checked_add(fixed_klen)?;
            let vs = self.val_end.checked_sub(v_off)?;
            let ve = vs.checked_add(fixed_vlen)?;
            if ke > self.val_end || ve > self.val_end {
                return None;
            }
            Some((&self.block[ks..ke], &self.block[vs..ve]))
        } else {
            let off = self.toc_start.checked_add(idx.checked_mul(8)?)?;
            let k_off = r_u16(self.block, off)? as usize;
            let k_len = r_u16(self.block, off + 2)? as usize;
            let v_off = r_u16(self.block, off + 4)? as usize;
            let v_len = r_u16(self.block, off + 6)? as usize;
            let ks = self.key_base.checked_add(k_off)?;
            let ke = ks.checked_add(k_len)?;
            let vs = self.val_end.checked_sub(v_off)?;
            let ve = vs.checked_add(v_len)?;
            if ke > self.val_end || ve > self.val_end {
                return None;
            }
            Some((&self.block[ks..ke], &self.block[vs..ve]))
        }
    }
}

#[derive(Debug, Clone)]
struct ApfsInode {
    private_id: u64,
    stat: PosixStat,
}

fn parse_j_inode(ino: u64, val: &[u8], block_size: u32) -> Result<ApfsInode, i32> {
    if val.len() < 92 {
        return Err(-EIO);
    }
    let private_id = r_u64(val, 8).ok_or(-EIO)?;
    let ctime_ns = r_u64(val, 16).ok_or(-EIO)?;
    let mtime_ns = r_u64(val, 24).ok_or(-EIO)?;
    let atime_ns = r_u64(val, 40).ok_or(-EIO)?;
    let uid = r_u32(val, 72).ok_or(-EIO)?;
    let gid = r_u32(val, 76).ok_or(-EIO)?;
    let mode = r_u16(val, 80).ok_or(-EIO)? as u32;
    let mut size = r_u64(val, 84).unwrap_or(0);
    let mut alloced_size = size;

    // Parse variable xfields (`xf_blob_t`) starting at offset 92 to locate `INO_EXT_TYPE_DSTREAM`.
    if val.len() >= 96 {
        let num_exts = r_u16(val, 92).unwrap_or(0) as usize;
        let desc_bytes = num_exts.saturating_mul(4);
        if 96 + desc_bytes <= val.len() {
            let mut data_off = 96 + desc_bytes;
            for i in 0..num_exts {
                let dpos = 96 + i * 4;
                let x_type = val[dpos];
                let x_size = r_u16(val, dpos + 2).unwrap_or(0) as usize;
                let aligned = (x_size + 7) & !7;
                if data_off + x_size <= val.len()
                    && x_type == INO_EXT_TYPE_DSTREAM
                    && x_size >= 16
                {
                    size = r_u64(val, data_off).unwrap_or(size);
                    alloced_size = r_u64(val, data_off + 8).unwrap_or(size);
                }
                data_off = data_off.saturating_add(aligned);
            }
        }
    }

    let eff_mode = if (mode & S_IFMT) == 0 {
        S_IFREG | (mode & 0o7777)
    } else {
        mode
    };
    let stat = PosixStat {
        st_ino: ino,
        st_mode: eff_mode,
        st_nlink: if (eff_mode & S_IFMT) == S_IFDIR { 2 } else { 1 },
        st_uid: uid,
        st_gid: gid,
        st_size: size as i64,
        st_blksize: block_size as i64,
        st_blocks: alloced_size.div_ceil(512) as i64,
        st_atime: (atime_ns / 1_000_000_000) as i64,
        st_mtime: (mtime_ns / 1_000_000_000) as i64,
        st_ctime: (ctime_ns / 1_000_000_000) as i64,
        ..PosixStat::default()
    };
    Ok(ApfsInode {
        private_id,
        stat,
    })
}

fn decode_drec_name(key: &[u8]) -> Option<&str> {
    if key.len() < 11 {
        return None;
    }
    // Prefer `j_drec_hashed_key_t` (8-byte hdr + 4-byte `name_len_and_hash` + name),
    // falling back to unhashed `j_drec_key_t` (8-byte hdr + 2-byte `name_len` + name).
    if key.len() >= 12 {
        let len_hash = r_u32(key, 8)?;
        let nlen = (len_hash & 0x3FF) as usize;
        if 12 + nlen == key.len() {
            let raw = &key[12..12 + nlen];
            let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
            return core::str::from_utf8(trimmed).ok();
        }
    }
    let nlen = r_u16(key, 8)? as usize;
    if 10 + nlen == key.len() {
        let raw = &key[10..10 + nlen];
        let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
        return core::str::from_utf8(trimmed).ok();
    }
    None
}

/// Read-only APFS volume reader over any 4 KiB [`BlockDevice`].
pub struct ApfsFs<D: BlockDevice> {
    dev: D,
    container: ApfsContainerHeader,
    vol_omap_tree_paddr: u64,
    fs_root_oid: u64,
    max_xid: u64,
    vol_name: String,
}

impl<D: BlockDevice> ApfsFs<D> {
    fn read_apfs_block_raw(dev: &D, block_size: u32, block_count: u64, paddr: u64) -> Result<Vec<u8>, i32> {
        if paddr >= block_count {
            return Err(-EIO);
        }
        let bs = block_size as usize;
        let mut out = vec![0u8; bs];
        let byte_off = paddr.checked_mul(bs as u64).ok_or(-EIO)?;
        let mut tmp = [0u8; BLOCK_SIZE];
        let mut pos = 0usize;
        while pos < bs {
            let abs = byte_off + pos as u64;
            let bno = u32::try_from(abs / BLOCK_SIZE as u64).map_err(|_| -EIO)?;
            let in_blk = (abs % BLOCK_SIZE as u64) as usize;
            dev.read_block(bno, &mut tmp)?;
            let take = (BLOCK_SIZE - in_blk).min(bs - pos);
            out[pos..pos + take].copy_from_slice(&tmp[in_blk..in_blk + take]);
            pos += take;
        }
        Ok(out)
    }

    fn omap_lookup_raw(
        dev: &D,
        block_size: u32,
        block_count: u64,
        tree_paddr: u64,
        target_oid: u64,
        max_xid: u64,
    ) -> Result<u64, i32> {
        let mut cur_paddr = tree_paddr;
        let mut visited = BTreeSet::new();
        for _ in 0..MAX_BTREE_DEPTH {
            if !visited.insert(cur_paddr) {
                return Err(-EIO);
            }
            let blk = Self::read_apfs_block_raw(dev, block_size, block_count, cur_paddr)?;
            let view = BTreeNodeView::parse(&blk)?;
            if view.is_leaf() {
                let mut best: Option<(u64, u64)> = None;
                for i in 0..view.nkeys {
                    let Some((k, v)) = view.entry(i, 16, 16) else {
                        continue;
                    };
                    let oid = r_u64(k, 0).ok_or(-EIO)?;
                    let xid = r_u64(k, 8).ok_or(-EIO)?;
                    let paddr = r_u64(v, 8).ok_or(-EIO)?;
                    if oid == target_oid && xid <= max_xid {
                        if best.is_none_or(|(bx, _)| xid >= bx) {
                            best = Some((xid, paddr));
                        }
                    } else if oid > target_oid {
                        break;
                    }
                }
                return best.map(|(_, p)| p).ok_or(-ENOENT);
            }
            let mut next_child: Option<u64> = None;
            for i in 0..view.nkeys {
                let Some((k, v)) = view.entry(i, 16, 8) else {
                    continue;
                };
                let oid = r_u64(k, 0).ok_or(-EIO)?;
                let xid = r_u64(k, 8).ok_or(-EIO)?;
                let child = r_u64(v, 0).ok_or(-EIO)?;
                if (oid, xid) <= (target_oid, max_xid) || next_child.is_none() {
                    next_child = Some(child);
                } else {
                    break;
                }
            }
            cur_paddr = next_child.ok_or(-ENOENT)?;
        }
        Err(-EIO)
    }

    /// Mount the latest valid checkpoint and first APFS volume in the container.
    pub fn mount(dev: D) -> Result<Self, i32> {
        let mut blk0 = [0u8; BLOCK_SIZE];
        dev.read_block(0, &mut blk0)?;
        let base_hdr = ApfsContainerHeader::parse(&blk0)?;
        let bs = base_hdr.block_size;
        let bc = base_hdr.block_count;

        // Scan checkpoint descriptor ring for the newest valid `NXSB` superblock (highest `o_xid`).
        let mut best_blk = Self::read_apfs_block_raw(&dev, bs, bc, 0)?;
        let mut best_hdr = ApfsContainerHeader::parse(&best_blk)?;
        let scan_cnt = base_hdr.xp_desc_blocks.min(256) as u64;
        for i in 0..scan_cnt {
            let paddr = base_hdr.xp_desc_base.saturating_add(i);
            if let Ok(cand) = Self::read_apfs_block_raw(&dev, bs, bc, paddr) {
                let otype = r_u32(&cand, 24).unwrap_or(0) & OBJ_TYPE_MASK;
                if otype == OBJ_TYPE_NX_SUPERBLOCK {
                    if let Ok(ch) = ApfsContainerHeader::parse(&cand) {
                        if ch.xid >= best_hdr.xid {
                            best_hdr = ch;
                            best_blk = cand;
                        }
                    }
                }
            }
        }

        // Resolve Container Object Map -> Volume Superblock (`APSB`).
        let cont_omap = Self::read_apfs_block_raw(&dev, bs, bc, best_hdr.omap_oid)?;
        if !verify_block_checksum(&cont_omap) {
            return Err(-EIO);
        }
        let cont_omap_tree = r_u64(&cont_omap, 48).ok_or(-EIO)?;

        let mut vol_blk_opt = None;
        for slot in 0..100usize {
            let fs_oid = r_u64(&best_blk, 184 + slot * 8).unwrap_or(0);
            if fs_oid == 0 {
                continue;
            }
            if let Ok(vol_paddr) =
                Self::omap_lookup_raw(&dev, bs, bc, cont_omap_tree, fs_oid, best_hdr.xid)
            {
                if let Ok(vblk) = Self::read_apfs_block_raw(&dev, bs, bc, vol_paddr) {
                    if vblk.len() >= 960 && &vblk[32..36] == APFS_MAGIC && verify_block_checksum(&vblk)
                    {
                        vol_blk_opt = Some(vblk);
                        break;
                    }
                }
            }
        }
        let vol_blk = vol_blk_opt.ok_or(-ENOENT)?;
        let vol_omap_oid = r_u64(&vol_blk, 128).ok_or(-EIO)?;
        let fs_root_oid = r_u64(&vol_blk, 136).ok_or(-EIO)?;
        let vol_omap_blk = Self::read_apfs_block_raw(&dev, bs, bc, vol_omap_oid)?;
        if !verify_block_checksum(&vol_omap_blk) {
            return Err(-EIO);
        }
        let vol_omap_tree_paddr = r_u64(&vol_omap_blk, 48).ok_or(-EIO)?;
        let raw_name = &vol_blk[704..960];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
        let vol_name = String::from(core::str::from_utf8(&raw_name[..name_end]).unwrap_or("APFS"));

        Ok(Self {
            dev,
            container: best_hdr,
            vol_omap_tree_paddr,
            fs_root_oid,
            max_xid: best_hdr.xid,
            vol_name,
        })
    }

    pub fn volume_name(&self) -> &str {
        &self.vol_name
    }

    pub fn header(&self) -> ApfsContainerHeader {
        self.container
    }

    pub fn device(&self) -> &D {
        &self.dev
    }

    fn read_apfs_block(&self, paddr: u64) -> Result<Vec<u8>, i32> {
        Self::read_apfs_block_raw(
            &self.dev,
            self.container.block_size,
            self.container.block_count,
            paddr,
        )
    }

    fn vol_omap_lookup(&self, oid: u64) -> Result<u64, i32> {
        Self::omap_lookup_raw(
            &self.dev,
            self.container.block_size,
            self.container.block_count,
            self.vol_omap_tree_paddr,
            oid,
            self.max_xid,
        )
    }

    /// Collect all FS B-Tree leaf `(key, value)` records matching `(target_obj_id, target_type)`.
    fn fs_tree_collect(
        &self,
        target_obj_id: u64,
        target_type: u8,
    ) -> Result<KvRecords, i32> {
        let mut out = Vec::new();
        let mut visited = BTreeSet::new();
        self.fs_tree_walk(
            self.fs_root_oid,
            target_obj_id,
            target_type,
            0,
            &mut visited,
            &mut out,
        )?;
        Ok(out)
    }

    fn fs_tree_walk(
        &self,
        node_oid: u64,
        target_obj_id: u64,
        target_type: u8,
        depth: usize,
        visited: &mut BTreeSet<u64>,
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<(), i32> {
        if depth >= MAX_BTREE_DEPTH || visited.len() >= MAX_VISITED_NODES || !visited.insert(node_oid)
        {
            return Err(-EIO);
        }
        let paddr = self.vol_omap_lookup(node_oid)?;
        let blk = self.read_apfs_block(paddr)?;
        let view = BTreeNodeView::parse(&blk)?;
        let target_pair = (target_obj_id, target_type);

        if view.is_leaf() {
            for i in 0..view.nkeys {
                let Some((k, v)) = view.entry(i, 0, 0) else {
                    continue;
                };
                if k.len() < 8 {
                    continue;
                }
                let raw = r_u64(k, 0).ok_or(-EIO)?;
                let oid = raw & 0x0FFF_FFFF_FFFF_FFFF;
                let ty = (raw >> 60) as u8;
                if (oid, ty) == target_pair {
                    out.push((k.to_vec(), v.to_vec()));
                } else if (oid, ty) > target_pair {
                    break;
                }
            }
            return Ok(());
        }

        // Internal FS B-Tree node: visit every child whose key interval can overlap `target_pair`.
        let mut entries: Vec<((u64, u8), u64)> = Vec::with_capacity(view.nkeys);
        for i in 0..view.nkeys {
            let Some((k, v)) = view.entry(i, 0, 0) else {
                continue;
            };
            if k.len() < 8 || v.len() < 8 {
                continue;
            }
            let raw = r_u64(k, 0).ok_or(-EIO)?;
            let oid = raw & 0x0FFF_FFFF_FFFF_FFFF;
            let ty = (raw >> 60) as u8;
            let child_oid = r_u64(v, 0).ok_or(-EIO)?;
            entries.push(((oid, ty), child_oid));
        }
        for i in 0..entries.len() {
            let low = entries[i].0;
            let next_low = entries.get(i + 1).map(|e| e.0);
            if low > target_pair {
                break;
            }
            if next_low.is_none_or(|nl| nl >= target_pair) {
                self.fs_tree_walk(
                    entries[i].1,
                    target_obj_id,
                    target_type,
                    depth + 1,
                    visited,
                    out,
                )?;
            }
        }
        Ok(())
    }

    fn lookup_inode(&self, ino: u64) -> Result<ApfsInode, i32> {
        let recs = self.fs_tree_collect(ino, APFS_TYPE_INODE)?;
        let (_, val) = recs.into_iter().next().ok_or(-ENOENT)?;
        parse_j_inode(ino, &val, self.container.block_size)
    }

    fn list_dir_entries(&self, dir_ino: u64) -> Result<Vec<(u64, u8, String)>, i32> {
        let recs = self.fs_tree_collect(dir_ino, APFS_TYPE_DIR_REC)?;
        let mut out = Vec::with_capacity(recs.len());
        for (k, v) in recs {
            if v.len() < 18 {
                continue;
            }
            let Some(name) = decode_drec_name(&k) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let child_ino = r_u64(&v, 0).ok_or(-EIO)?;
            let flags = r_u16(&v, 16).unwrap_or(0) & 0x000F;
            let dtype = match flags {
                4 => 2,  // DT_DIR -> CorgOS dir
                10 => 7, // DT_LNK -> CorgOS symlink
                _ => 1,  // DT_REG
            };
            out.push((child_ino, dtype, String::from(name)));
        }
        Ok(out)
    }

    fn resolve_ino(&self, path: &str) -> Result<u64, i32> {
        let comps: Vec<&str> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        let mut cur = APFS_ROOT_DIR_INO;
        for (idx, &comp) in comps.iter().enumerate() {
            let ents = self.list_dir_entries(cur)?;
            let (next_ino, dtype, _) = ents
                .into_iter()
                .find(|(_, _, name)| name == comp)
                .ok_or(-ENOENT)?;
            if idx + 1 < comps.len() && dtype != 2 {
                return Err(-ENOTDIR);
            }
            cur = next_ino;
        }
        Ok(cur)
    }

    pub fn stat_path(&self, path: &str) -> Result<PosixStat, i32> {
        let ino = self.resolve_ino(path)?;
        Ok(self.lookup_inode(ino)?.stat)
    }

    pub fn list_dir(&self, path: &str) -> Result<Vec<(u64, u8, String)>, i32> {
        let ino = self.resolve_ino(path)?;
        let inode = self.lookup_inode(ino)?;
        if (inode.stat.st_mode & S_IFMT) != S_IFDIR {
            return Err(-ENOTDIR);
        }
        self.list_dir_entries(ino)
    }

    pub fn read_file(&self, path: &str, offset: usize, dst: &mut [u8]) -> Result<usize, i32> {
        let ino = self.resolve_ino(path)?;
        let inode = self.lookup_inode(ino)?;
        if (inode.stat.st_mode & S_IFMT) == S_IFDIR {
            return Err(-EISDIR);
        }
        let file_size = inode.stat.st_size.max(0) as u64;
        if (offset as u64) >= file_size || dst.is_empty() {
            return Ok(0);
        }
        let total = ((file_size - offset as u64) as usize).min(dst.len());
        dst[..total].fill(0);

        let extents = self.fs_tree_collect(inode.private_id, APFS_TYPE_FILE_EXTENT)?;
        let bs = self.container.block_size as u64;
        for (k, v) in extents {
            if k.len() < 16 || v.len() < 16 {
                continue;
            }
            let log_addr = r_u64(&k, 8).ok_or(-EIO)?;
            let ext_len = r_u64(&v, 0).ok_or(-EIO)? & 0x00FF_FFFF_FFFF_FFFF;
            let phys_blk = r_u64(&v, 8).ok_or(-EIO)?;
            if ext_len == 0 || phys_blk == 0 {
                continue; // Sparse hole: destination already zeroed.
            }
            let req_start = offset as u64;
            let req_end = req_start + total as u64;
            let ext_end = log_addr.saturating_add(ext_len);
            let ov_start = req_start.max(log_addr);
            let ov_end = req_end.min(ext_end);
            if ov_start >= ov_end {
                continue;
            }
            let mut cur = ov_start;
            while cur < ov_end {
                let in_ext = cur - log_addr;
                let blk_idx = in_ext / bs;
                let in_blk = (in_ext % bs) as usize;
                let take = ((bs as usize) - in_blk).min((ov_end - cur) as usize);
                let blk = self.read_apfs_block(phys_blk.checked_add(blk_idx).ok_or(-EIO)?)?;
                let dst_off = (cur - req_start) as usize;
                dst[dst_off..dst_off + take].copy_from_slice(&blk[in_blk..in_blk + take]);
                cur += take as u64;
            }
        }
        Ok(total)
    }

    pub fn read_symlink(&self, path: &str) -> Result<String, i32> {
        let ino = self.resolve_ino(path)?;
        let inode = self.lookup_inode(ino)?;
        if (inode.stat.st_mode & S_IFMT) != S_IFLNK {
            return Err(-EINVAL);
        }
        let xattrs = self.fs_tree_collect(ino, APFS_TYPE_XATTR)?;
        for (k, v) in xattrs {
            if k.len() < 10 || v.len() < 4 {
                continue;
            }
            let nlen = r_u16(&k, 8).unwrap_or(0) as usize;
            if 10 + nlen > k.len() {
                continue;
            }
            let raw_name = &k[10..10 + nlen];
            let name = raw_name.strip_suffix(&[0]).unwrap_or(raw_name);
            if name == b"com.apple.fs.symlink" {
                let flags = r_u16(&v, 0).unwrap_or(0);
                let dlen = r_u16(&v, 2).unwrap_or(0) as usize;
                if (flags & XATTR_DATA_EMBEDDED) != 0 && 4 + dlen <= v.len() {
                    let raw = &v[4..4 + dlen];
                    let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
                    return Ok(String::from(core::str::from_utf8(trimmed).map_err(|_| -EIO)?));
                }
            }
        }
        Err(-ENOENT)
    }
}
