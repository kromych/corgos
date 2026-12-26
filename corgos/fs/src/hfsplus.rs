//! Read-only Apple HFS+ / HFSX filesystem reader (`#![forbid(unsafe_code)]`, `no_std + alloc`).
//!
//! Implements Apple Technical Note TN1150 volume header validation, Catalog B-Tree traversal,
//! Extents Overflow B-Tree lookup for files exceeding 8 inline extents, UTF-16BE filename
//! decoding, BSD permissions/timestamps, and symlink target reading over any [`BlockDevice`].
//!
//! Limitations: strictly read-only; does not decompress HFS+ transparent `decmpfs` resource-fork
//! compressed files or replay HFS+ journal blocks.

#![forbid(unsafe_code)]

use crate::{BlockDevice, BLOCK_SIZE};
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{PosixStat, EINVAL, EIO, ENOENT, ENOTDIR, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};

const HFSPLUS_SIG: u16 = 0x482B; // "H+"
const HFSX_SIG: u16 = 0x4858; // "HX"
const HFS_ROOT_FOLDER_ID: u32 = 2;
const HFS_EPOCH_OFFSET_SECS: u64 = 2_082_844_800; // 1904-01-01 -> 1970-01-01
const MAX_BTREE_DEPTH: usize = 16;
const MAX_BTREE_NODES_VISITED: usize = 4096;

#[derive(Debug, Clone, Copy, Default)]
struct HfsExtent {
    start_block: u32,
    block_count: u32,
}

#[derive(Debug, Clone, Copy, Default)]
struct HfsForkData {
    logical_size: u64,
    total_blocks: u32,
    extents: [HfsExtent; 8],
}

impl HfsForkData {
    fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < 80 {
            return None;
        }
        let logical_size = u64::from_be_bytes(raw[0..8].try_into().ok()?);
        let total_blocks = u32::from_be_bytes(raw[12..16].try_into().ok()?);
        let mut extents = [HfsExtent::default(); 8];
        for (i, ext) in extents.iter_mut().enumerate() {
            let off = 16 + i * 8;
            ext.start_block = u32::from_be_bytes(raw[off..off + 4].try_into().ok()?);
            ext.block_count = u32::from_be_bytes(raw[off + 4..off + 8].try_into().ok()?);
        }
        Some(Self {
            logical_size,
            total_blocks,
            extents,
        })
    }
}

/// Validated HFS+ / HFSX Volume Header parsed from byte offset 1024 (LBA 2).
#[derive(Debug, Clone, Copy)]
pub struct HfsPlusHeader {
    pub signature: u16,
    pub version: u16,
    pub block_size: u32,
    pub total_blocks: u32,
    pub case_sensitive: bool,
    extents_file: HfsForkData,
    catalog_file: HfsForkData,
}

impl HfsPlusHeader {
    /// Parse and validate a 512-byte HFS+ / HFSX Volume Header (sector 2, byte offset 1024).
    pub fn parse(sec2: &[u8]) -> Result<Self, i32> {
        if sec2.len() < 512 {
            return Err(-EINVAL);
        }
        let signature = u16::from_be_bytes([sec2[0], sec2[1]]);
        let version = u16::from_be_bytes([sec2[2], sec2[3]]);
        let valid_sig = (signature == HFSPLUS_SIG && version == 4)
            || (signature == HFSX_SIG && version == 5);
        if !valid_sig {
            return Err(-EINVAL);
        }
        let block_size = u32::from_be_bytes([sec2[40], sec2[41], sec2[42], sec2[43]]);
        let total_blocks = u32::from_be_bytes([sec2[44], sec2[45], sec2[46], sec2[47]]);
        if !(512..=1_048_576).contains(&block_size)
            || !block_size.is_power_of_two()
            || total_blocks == 0
        {
            return Err(-EINVAL);
        }
        let extents_file = HfsForkData::parse(&sec2[192..272]).ok_or(-EINVAL)?;
        let catalog_file = HfsForkData::parse(&sec2[272..352]).ok_or(-EINVAL)?;
        Ok(Self {
            signature,
            version,
            block_size,
            total_blocks,
            case_sensitive: signature == HFSX_SIG,
            extents_file,
            catalog_file,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct BTreeHeader {
    root_node: u32,
    first_leaf_node: u32,
    node_size: usize,
    total_nodes: u32,
    key_compare_type: u8,
}

#[derive(Debug, Clone)]
enum CatalogEntry {
    Folder {
        cnid: u32,
        stat: PosixStat,
    },
    File {
        cnid: u32,
        stat: PosixStat,
        fork: HfsForkData,
    },
}

fn hfs_to_unix_time(hfs_secs: u32) -> i64 {
    (hfs_secs as u64).saturating_sub(HFS_EPOCH_OFFSET_SECS) as i64
}

fn decode_utf16be(raw: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_chunks::<2>().0 {
        u16s.push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    core::char::decode_utf16(u16s)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect()
}

fn names_match(a: &str, b: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        a == b
    } else {
        a.eq_ignore_ascii_case(b)
    }
}

fn parse_btree_header(node0: &[u8]) -> Result<BTreeHeader, i32> {
    if node0.len() < 120 || node0[8] != 1 {
        return Err(-EINVAL);
    }
    let root_node = u32::from_be_bytes(node0[16..20].try_into().map_err(|_| -EINVAL)?);
    let first_leaf_node = u32::from_be_bytes(node0[24..28].try_into().map_err(|_| -EINVAL)?);
    let node_size = u16::from_be_bytes([node0[32], node0[33]]) as usize;
    let total_nodes = u32::from_be_bytes(node0[36..40].try_into().map_err(|_| -EINVAL)?);
    let key_compare_type = node0[48];
    if !(512..=32768).contains(&node_size) || !node_size.is_power_of_two() || total_nodes == 0 {
        return Err(-EINVAL);
    }
    Ok(BTreeHeader {
        root_node,
        first_leaf_node,
        node_size,
        total_nodes,
        key_compare_type,
    })
}

fn node_record_slice(node: &[u8], idx: usize) -> Option<&[u8]> {
    let n = node.len();
    let off_pos = n.checked_sub(2 * (idx + 1))?;
    let next_pos = n.checked_sub(2 * (idx + 2))?;
    let start = u16::from_be_bytes([node[off_pos], node[off_pos + 1]]) as usize;
    let end = u16::from_be_bytes([node[next_pos], node[next_pos + 1]]) as usize;
    if start < 14 || end < start || end > next_pos {
        return None;
    }
    Some(&node[start..end])
}

fn parse_catalog_record(rec: &[u8], block_size: u32) -> Option<(u32, String, CatalogEntry)> {
    if rec.len() < 8 {
        return None;
    }
    let key_len = u16::from_be_bytes([rec[0], rec[1]]) as usize;
    let payload_off = 2usize.checked_add(key_len)?;
    if payload_off + 2 > rec.len() || key_len < 6 {
        return None;
    }
    let parent_id = u32::from_be_bytes([rec[2], rec[3], rec[4], rec[5]]);
    let name_chars = u16::from_be_bytes([rec[6], rec[7]]) as usize;
    let name_bytes = name_chars.checked_mul(2)?;
    if 8 + name_bytes > payload_off {
        return None;
    }
    let name = decode_utf16be(&rec[8..8 + name_bytes]);
    let data = &rec[payload_off..];
    let rec_type = u16::from_be_bytes([data[0], data[1]]);
    match rec_type {
        1 if data.len() >= 88 => {
            let cnid = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
            let ctime = hfs_to_unix_time(u32::from_be_bytes([data[12], data[13], data[14], data[15]]));
            let mtime = hfs_to_unix_time(u32::from_be_bytes([data[16], data[17], data[18], data[19]]));
            let atime = hfs_to_unix_time(u32::from_be_bytes([data[24], data[25], data[26], data[27]]));
            let uid = u32::from_be_bytes([data[32], data[33], data[34], data[35]]);
            let gid = u32::from_be_bytes([data[36], data[37], data[38], data[39]]);
            let raw_mode = u16::from_be_bytes([data[42], data[43]]) as u32;
            let perm = if raw_mode == 0 { 0o555 } else { raw_mode & 0o7777 };
            let stat = PosixStat {
                st_ino: cnid as u64,
                st_mode: S_IFDIR | perm,
                st_nlink: 2,
                st_uid: uid,
                st_gid: gid,
                st_size: 0,
                st_blksize: block_size as i64,
                st_atime: atime,
                st_mtime: mtime,
                st_ctime: ctime,
                ..PosixStat::default()
            };
            Some((parent_id, name, CatalogEntry::Folder { cnid, stat }))
        }
        2 if data.len() >= 168 => {
            let cnid = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
            let ctime = hfs_to_unix_time(u32::from_be_bytes([data[12], data[13], data[14], data[15]]));
            let mtime = hfs_to_unix_time(u32::from_be_bytes([data[16], data[17], data[18], data[19]]));
            let atime = hfs_to_unix_time(u32::from_be_bytes([data[24], data[25], data[26], data[27]]));
            let uid = u32::from_be_bytes([data[32], data[33], data[34], data[35]]);
            let gid = u32::from_be_bytes([data[36], data[37], data[38], data[39]]);
            let raw_mode = u16::from_be_bytes([data[42], data[43]]) as u32;
            let fd_type = &data[48..52];
            let fd_creator = &data[52..56];
            let is_symlink = (raw_mode & S_IFMT) == S_IFLNK
                || (fd_type == b"slnk" && fd_creator == b"rhap");
            let perm = if raw_mode == 0 { 0o444 } else { raw_mode & 0o7777 };
            let ftype = if is_symlink { S_IFLNK } else { S_IFREG };
            let fork = HfsForkData::parse(&data[88..168])?;
            let stat = PosixStat {
                st_ino: cnid as u64,
                st_mode: ftype | perm,
                st_nlink: 1,
                st_uid: uid,
                st_gid: gid,
                st_size: fork.logical_size as i64,
                st_blksize: block_size as i64,
                st_blocks: ((fork.total_blocks as u64 * block_size as u64).div_ceil(512)) as i64,
                st_atime: atime,
                st_mtime: mtime,
                st_ctime: ctime,
                ..PosixStat::default()
            };
            Some((parent_id, name, CatalogEntry::File { cnid, stat, fork }))
        }
        _ => None,
    }
}

/// Read-only HFS+ / HFSX filesystem reader over any 4 KiB [`BlockDevice`].
pub struct HfsPlusFs<D: BlockDevice> {
    dev: D,
    hdr: HfsPlusHeader,
    cat_bt: BTreeHeader,
    ext_bt: Option<BTreeHeader>,
    case_sensitive: bool,
}

impl<D: BlockDevice> HfsPlusFs<D> {
    /// Mount and validate a read-only HFS+ or HFSX volume.
    pub fn mount(dev: D) -> Result<Self, i32> {
        let mut blk0 = [0u8; BLOCK_SIZE];
        dev.read_block(0, &mut blk0)?;
        let hdr = HfsPlusHeader::parse(&blk0[1024..1536])?;
        let mut fs = Self {
            dev,
            hdr,
            cat_bt: BTreeHeader {
                root_node: 0,
                first_leaf_node: 0,
                node_size: 4096,
                total_nodes: 1,
                key_compare_type: 0xBC,
            },
            ext_bt: None,
            case_sensitive: hdr.case_sensitive,
        };
        let mut cat_hdr_buf = [0u8; 512];
        fs.read_fork_bytes(&hdr.catalog_file, 4, 0, &mut cat_hdr_buf)?;
        let cat_bt = parse_btree_header(&cat_hdr_buf)?;
        if hdr.signature == HFSX_SIG {
            fs.case_sensitive = cat_bt.key_compare_type == 0xCF;
        }
        fs.cat_bt = cat_bt;

        if hdr.extents_file.logical_size >= 512 {
            let mut ext_hdr_buf = [0u8; 512];
            if fs.read_fork_bytes(&hdr.extents_file, 3, 0, &mut ext_hdr_buf).is_ok() {
                fs.ext_bt = parse_btree_header(&ext_hdr_buf).ok();
            }
        }
        Ok(fs)
    }

    pub fn header(&self) -> HfsPlusHeader {
        self.hdr
    }

    pub fn device(&self) -> &D {
        &self.dev
    }

    fn read_volume_bytes(&self, byte_off: u64, dst: &mut [u8]) -> Result<(), i32> {
        let vol_bytes = (self.hdr.total_blocks as u64)
            .checked_mul(self.hdr.block_size as u64)
            .ok_or(-EIO)?;
        if byte_off.checked_add(dst.len() as u64).is_none_or(|e| e > vol_bytes) {
            return Err(-EIO);
        }
        let mut blk = [0u8; BLOCK_SIZE];
        let mut cur_blk = u32::MAX;
        let mut pos = 0usize;
        while pos < dst.len() {
            let abs = byte_off + pos as u64;
            let bno = u32::try_from(abs / BLOCK_SIZE as u64).map_err(|_| -EIO)?;
            let in_blk = (abs % BLOCK_SIZE as u64) as usize;
            if bno != cur_blk {
                self.dev.read_block(bno, &mut blk)?;
                cur_blk = bno;
            }
            let take = (BLOCK_SIZE - in_blk).min(dst.len() - pos);
            dst[pos..pos + take].copy_from_slice(&blk[in_blk..in_blk + take]);
            pos += take;
        }
        Ok(())
    }

    fn read_fork_extents_only(
        &self,
        extents: &[HfsExtent],
        fork_start_blk: u32,
        byte_off: u64,
        dst: &mut [u8],
    ) -> Result<usize, i32> {
        let bs = self.hdr.block_size as u64;
        let mut cur_log_blk = fork_start_blk as u64;
        let mut written = 0usize;
        for ext in extents {
            if ext.block_count == 0 || written >= dst.len() {
                break;
            }
            let run_start = cur_log_blk * bs;
            let run_len = (ext.block_count as u64).checked_mul(bs).ok_or(-EIO)?;
            let run_end = run_start.checked_add(run_len).ok_or(-EIO)?;
            let want_off = byte_off + written as u64;
            if want_off >= run_start && want_off < run_end {
                let in_run = want_off - run_start;
                let avail = (run_end - want_off).min((dst.len() - written) as u64) as usize;
                let phys_off = (ext.start_block as u64)
                    .checked_mul(bs)
                    .and_then(|b| b.checked_add(in_run))
                    .ok_or(-EIO)?;
                self.read_volume_bytes(phys_off, &mut dst[written..written + avail])?;
                written += avail;
            }
            cur_log_blk = cur_log_blk.saturating_add(ext.block_count as u64);
        }
        Ok(written)
    }

    fn lookup_overflow_extents(&self, file_id: u32, target_blk: u32) -> Option<(u32, [HfsExtent; 8])> {
        let bt = self.ext_bt?;
        if bt.root_node == 0 || bt.total_nodes == 0 {
            return None;
        }
        let mut node_num = bt.first_leaf_node;
        let mut visited = BTreeSet::new();
        while node_num != 0 && visited.len() < MAX_BTREE_NODES_VISITED {
            if node_num >= bt.total_nodes || !visited.insert(node_num) {
                break;
            }
            let mut node = vec![0u8; bt.node_size];
            let off = (node_num as u64).checked_mul(bt.node_size as u64)?;
            self.read_fork_extents_only(&self.hdr.extents_file.extents, 0, off, &mut node)
                .ok()?;
            let kind = node[8];
            let f_link = u32::from_be_bytes([node[0], node[1], node[2], node[3]]);
            let nrecs = u16::from_be_bytes([node[10], node[11]]) as usize;
            if kind == 0xFF {
                for i in 0..nrecs {
                    let Some(rec) = node_record_slice(&node, i) else {
                        continue;
                    };
                    if rec.len() < 12 + 64 {
                        continue;
                    }
                    let fork_type = rec[2];
                    let fid = u32::from_be_bytes([rec[4], rec[5], rec[6], rec[7]]);
                    let start_blk = u32::from_be_bytes([rec[8], rec[9], rec[10], rec[11]]);
                    if fork_type == 0 && fid == file_id {
                        let mut exts = [HfsExtent::default(); 8];
                        let mut total = 0u32;
                        for (j, e) in exts.iter_mut().enumerate() {
                            let p = 12 + j * 8;
                            e.start_block = u32::from_be_bytes([rec[p], rec[p + 1], rec[p + 2], rec[p + 3]]);
                            e.block_count = u32::from_be_bytes([rec[p + 4], rec[p + 5], rec[p + 6], rec[p + 7]]);
                            total = total.saturating_add(e.block_count);
                        }
                        if target_blk >= start_blk && target_blk < start_blk.saturating_add(total) {
                            return Some((start_blk, exts));
                        }
                    } else if fid > file_id {
                        return None;
                    }
                }
            }
            node_num = f_link;
        }
        None
    }

    fn read_fork_bytes(
        &self,
        fork: &HfsForkData,
        file_id: u32,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, i32> {
        if offset >= fork.logical_size || dst.is_empty() {
            return Ok(0);
        }
        let max_read = ((fork.logical_size - offset) as usize).min(dst.len());
        let mut done = self.read_fork_extents_only(&fork.extents, 0, offset, &mut dst[..max_read])?;
        let bs = self.hdr.block_size as u64;
        while done < max_read {
            let cur_blk = u32::try_from((offset + done as u64) / bs).map_err(|_| -EIO)?;
            let Some((ext_start, exts)) = self.lookup_overflow_extents(file_id, cur_blk) else {
                break;
            };
            let n = self.read_fork_extents_only(
                &exts,
                ext_start,
                offset + done as u64,
                &mut dst[done..max_read],
            )?;
            if n == 0 {
                break;
            }
            done += n;
        }
        Ok(done)
    }

    fn read_catalog_node(&self, node_num: u32) -> Result<Vec<u8>, i32> {
        if node_num >= self.cat_bt.total_nodes {
            return Err(-EIO);
        }
        let mut buf = vec![0u8; self.cat_bt.node_size];
        let off = (node_num as u64)
            .checked_mul(self.cat_bt.node_size as u64)
            .ok_or(-EIO)?;
        let n = self.read_fork_bytes(&self.hdr.catalog_file, 4, off, &mut buf)?;
        if n < self.cat_bt.node_size {
            return Err(-EIO);
        }
        Ok(buf)
    }

    /// Descend the Catalog B-Tree by numeric `parent_id` (immune to Unicode collation rules)
    /// to find the first leaf node that can contain entries for `parent_id`.
    fn find_first_leaf_for_parent(&self, target_parent: u32) -> Result<u32, i32> {
        let mut node_num = self.cat_bt.root_node;
        if node_num == 0 {
            return Ok(self.cat_bt.first_leaf_node);
        }
        for _ in 0..MAX_BTREE_DEPTH {
            let node = self.read_catalog_node(node_num)?;
            let kind = node[8];
            if kind == 0xFF {
                return Ok(node_num);
            }
            if kind != 0 {
                return Err(-EIO);
            }
            let nrecs = u16::from_be_bytes([node[10], node[11]]) as usize;
            if nrecs == 0 {
                return Err(-EIO);
            }
            let mut chosen_child = None;
            for i in 0..nrecs {
                let Some(rec) = node_record_slice(&node, i) else {
                    continue;
                };
                if rec.len() < 10 {
                    continue;
                }
                let klen = u16::from_be_bytes([rec[0], rec[1]]) as usize;
                let ptr_off = match 2usize.checked_add(klen) {
                    Some(o) if o + 4 <= rec.len() && klen >= 4 => o,
                    _ => continue,
                };
                let key_pid = u32::from_be_bytes([rec[2], rec[3], rec[4], rec[5]]);
                let child = u32::from_be_bytes([
                    rec[ptr_off],
                    rec[ptr_off + 1],
                    rec[ptr_off + 2],
                    rec[ptr_off + 3],
                ]);
                if key_pid < target_parent || chosen_child.is_none() {
                    chosen_child = Some(child);
                } else {
                    break;
                }
            }
            node_num = chosen_child.ok_or(-EIO)?;
        }
        Err(-EIO)
    }

    fn scan_parent(&self, target_parent: u32) -> Result<Vec<(String, CatalogEntry)>, i32> {
        let mut node_num = self.find_first_leaf_for_parent(target_parent)?;
        let mut visited = BTreeSet::new();
        let mut out = Vec::new();
        while node_num != 0 && visited.len() < MAX_BTREE_NODES_VISITED {
            if !visited.insert(node_num) {
                return Err(-EIO);
            }
            let node = self.read_catalog_node(node_num)?;
            if node[8] != 0xFF {
                return Err(-EIO);
            }
            let f_link = u32::from_be_bytes([node[0], node[1], node[2], node[3]]);
            let nrecs = u16::from_be_bytes([node[10], node[11]]) as usize;
            let mut past_parent = false;
            for i in 0..nrecs {
                let Some(rec) = node_record_slice(&node, i) else {
                    continue;
                };
                if rec.len() < 6 {
                    continue;
                }
                let rec_pid = u32::from_be_bytes([rec[2], rec[3], rec[4], rec[5]]);
                if rec_pid > target_parent {
                    past_parent = true;
                    break;
                }
                if rec_pid == target_parent {
                    if let Some((pid, name, entry)) = parse_catalog_record(rec, self.hdr.block_size)
                    {
                        if pid == target_parent && !name.is_empty() && !name.starts_with('\0') {
                            out.push((name, entry));
                        }
                    }
                }
            }
            if past_parent {
                break;
            }
            node_num = f_link;
        }
        Ok(out)
    }

    fn resolve_entry(&self, path: &str) -> Result<CatalogEntry, i32> {
        let comps: Vec<&str> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if comps.is_empty() {
            return Ok(CatalogEntry::Folder {
                cnid: HFS_ROOT_FOLDER_ID,
                stat: PosixStat {
                    st_ino: HFS_ROOT_FOLDER_ID as u64,
                    st_mode: S_IFDIR | 0o555,
                    st_nlink: 2,
                    st_blksize: self.hdr.block_size as i64,
                    ..PosixStat::default()
                },
            });
        }
        let mut cur_dir = HFS_ROOT_FOLDER_ID;
        for (idx, &comp) in comps.iter().enumerate() {
            let children = self.scan_parent(cur_dir)?;
            let found = children
                .into_iter()
                .find(|(name, _)| names_match(name, comp, self.case_sensitive))
                .map(|(_, e)| e)
                .ok_or(-ENOENT)?;
            if idx + 1 == comps.len() {
                return Ok(found);
            }
            match found {
                CatalogEntry::Folder { cnid, .. } => cur_dir = cnid,
                CatalogEntry::File { .. } => return Err(-ENOTDIR),
            }
        }
        Err(-ENOENT)
    }

    pub fn stat_path(&self, path: &str) -> Result<PosixStat, i32> {
        match self.resolve_entry(path)? {
            CatalogEntry::Folder { stat, .. } | CatalogEntry::File { stat, .. } => Ok(stat),
        }
    }

    pub fn list_dir(&self, path: &str) -> Result<Vec<(u64, u8, String)>, i32> {
        let dir_cnid = match self.resolve_entry(path)? {
            CatalogEntry::Folder { cnid, .. } => cnid,
            CatalogEntry::File { .. } => return Err(-ENOTDIR),
        };
        let mut out = Vec::new();
        for (name, entry) in self.scan_parent(dir_cnid)? {
            match entry {
                CatalogEntry::Folder { cnid, .. } => out.push((cnid as u64, 2, name)),
                CatalogEntry::File { cnid, stat, .. } => {
                    let dtype = if (stat.st_mode & S_IFMT) == S_IFLNK {
                        7
                    } else {
                        1
                    };
                    out.push((cnid as u64, dtype, name));
                }
            }
        }
        Ok(out)
    }

    pub fn read_file(&self, path: &str, offset: usize, dst: &mut [u8]) -> Result<usize, i32> {
        match self.resolve_entry(path)? {
            CatalogEntry::Folder { .. } => Err(-corgos_abi::posix::EISDIR),
            CatalogEntry::File { cnid, fork, .. } => {
                self.read_fork_bytes(&fork, cnid, offset as u64, dst)
            }
        }
    }

    pub fn read_symlink(&self, path: &str) -> Result<String, i32> {
        match self.resolve_entry(path)? {
            CatalogEntry::File { cnid, stat, fork } if (stat.st_mode & S_IFMT) == S_IFLNK => {
                let len = (fork.logical_size as usize).min(4096);
                let mut buf = vec![0u8; len];
                let n = self.read_fork_bytes(&fork, cnid, 0, &mut buf)?;
                Ok(String::from(core::str::from_utf8(&buf[..n]).map_err(|_| -EIO)?))
            }
            _ => Err(-EINVAL),
        }
    }
}
