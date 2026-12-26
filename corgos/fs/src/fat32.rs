//! `no_std + alloc` FAT32 filesystem driver (`#![forbid(unsafe_code)]`).
//!
//! Operates directly over any 4 KiB [`BlockDevice`] (typically [`CachedBlockDev`]),
//! reading/writing full contiguous 4 KiB blocks when cluster alignment permits and
//! caching active file cluster chains so large sequential transfers run in O(1) per chunk.
//!
//! Supports full VFAT Long File Names (LFN) and 8.3 Short File Names (SFN), FAT mirror
//! updates across all `num_fats` tables, `FSInfo` free-cluster hints, and POSIX-style
//! path operations (`stat`, `list_dir`, `read_file`, `write_file`, `mkdir`, `unlink`,
//! `rmdir`, `rename`, `truncate`).

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{
    PosixStat, EACCES, EEXIST, EINVAL, EISDIR, ENAMETOOLONG, ENOENT, ENOSPC, ENOTDIR, ENOTEMPTY,
    S_IFDIR, S_IFREG,
};

use crate::{BlockDevice, BLOCK_SIZE, MAX_BATCH_BLOCKS};

const SECTOR_SIZE: usize = 512;
const SECTORS_PER_BLOCK: u64 = (BLOCK_SIZE / SECTOR_SIZE) as u64;
const DIR_ENTRY_SIZE: usize = 32;

const ATTR_READ_ONLY: u8 = 0x01;
const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_ARCHIVE: u8 = 0x20;
const ATTR_LFN: u8 = 0x0F;

const FAT_ENTRY_MASK: u32 = 0x0FFF_FFFF;
const FAT_EOC_MIN: u32 = 0x0FFF_FFF8;
const FAT_EOC_WRITE: u32 = 0x0FFF_FFFF;
const FAT_BAD: u32 = 0x0FFF_FFF7;

const FSINFO_LEAD_SIG: u32 = 0x4161_5252;
const FSINFO_STRUC_SIG: u32 = 0x6141_7272;
const FSINFO_TRAIL_SIG: u32 = 0xAA55_0000;

/// Parsed FAT32 volume geometry from the BIOS Parameter Block (BPB).
#[derive(Debug, Clone, Copy)]
pub struct Fat32Bpb {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u32,
    pub reserved_sectors: u32,
    pub num_fats: u32,
    pub total_sectors: u32,
    pub fat_size_sectors: u32,
    pub root_cluster: u32,
    pub fsinfo_sector: u16,
    pub data_start_sector: u64,
    pub total_clusters: u32,
    pub cluster_bytes: usize,
}

impl Fat32Bpb {
    pub fn parse(sec0: &[u8; SECTOR_SIZE]) -> Result<Self, i32> {
        if sec0[510] != 0x55 || sec0[511] != 0xAA {
            return Err(-EINVAL);
        }
        let bytes_per_sector = u16::from_le_bytes([sec0[11], sec0[12]]);
        let sectors_per_cluster = sec0[13] as u32;
        let reserved_sectors = u16::from_le_bytes([sec0[14], sec0[15]]) as u32;
        let num_fats = sec0[16] as u32;
        let root_entry_cnt = u16::from_le_bytes([sec0[17], sec0[18]]);
        let tot16 = u16::from_le_bytes([sec0[19], sec0[20]]) as u32;
        let fat16 = u16::from_le_bytes([sec0[22], sec0[23]]) as u32;
        let tot32 = u32::from_le_bytes([sec0[32], sec0[33], sec0[34], sec0[35]]);
        let fat32 = u32::from_le_bytes([sec0[36], sec0[37], sec0[38], sec0[39]]);
        let root_cluster = u32::from_le_bytes([sec0[44], sec0[45], sec0[46], sec0[47]]);
        let fsinfo_sector = u16::from_le_bytes([sec0[48], sec0[49]]);

        if bytes_per_sector != 512
            || sectors_per_cluster == 0
            || !sectors_per_cluster.is_power_of_two()
            || sectors_per_cluster > 128
            || reserved_sectors == 0
            || num_fats == 0
            || num_fats > 4
            || root_entry_cnt != 0
            || fat16 != 0
            || fat32 == 0
            || root_cluster < 2
        {
            return Err(-EINVAL);
        }
        let total_sectors = if tot32 != 0 { tot32 } else { tot16 };
        let data_start_sector =
            (reserved_sectors as u64) + (num_fats as u64) * (fat32 as u64);
        if (total_sectors as u64) <= data_start_sector {
            return Err(-EINVAL);
        }
        let data_sectors = (total_sectors as u64) - data_start_sector;
        let total_clusters = (data_sectors / (sectors_per_cluster as u64)) as u32;
        if total_clusters < 65525 || root_cluster >= total_clusters + 2 {
            return Err(-EINVAL);
        }
        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            reserved_sectors,
            num_fats,
            total_sectors,
            fat_size_sectors: fat32,
            root_cluster,
            fsinfo_sector,
            data_start_sector,
            total_clusters,
            cluster_bytes: (sectors_per_cluster as usize) * SECTOR_SIZE,
        })
    }

    #[inline]
    pub fn cluster_to_sector(&self, cluster: u32) -> Option<u64> {
        if cluster < 2 || cluster >= self.total_clusters + 2 {
            return None;
        }
        Some(self.data_start_sector + ((cluster - 2) as u64) * (self.sectors_per_cluster as u64))
    }
}

/// Resolved directory entry location on disk for in-place metadata updates and unlinking.
#[derive(Debug, Clone)]
struct DirEntryRef {
    name: String,
    attr: u8,
    first_cluster: u32,
    size: u32,
    parent_cluster: u32,
    /// Slot index (in 32-byte entries within parent directory chain) of the SFN entry.
    sfn_slot: usize,
    /// Number of contiguous LFN entries immediately preceding `sfn_slot`.
    lfn_count: usize,
}

#[derive(Debug, Clone)]
struct ChainCache {
    first_cluster: u32,
    clusters: Vec<u32>,
}

/// Mounted FAT32 filesystem backed by a 4 KiB [`BlockDevice`].
pub struct Fat32Fs<D: BlockDevice> {
    dev: D,
    bpb: Fat32Bpb,
    next_free_hint: u32,
    free_clusters: u32,
    fsinfo_valid: bool,
    now_sec: u32,
    chain_cache: Option<ChainCache>,
}

impl<D: BlockDevice> Fat32Fs<D> {
    pub fn mount(dev: D) -> Result<Self, i32> {
        let mut blk0 = [0u8; BLOCK_SIZE];
        dev.read_block(0, &mut blk0)?;
        let mut sec0 = [0u8; SECTOR_SIZE];
        sec0.copy_from_slice(&blk0[..SECTOR_SIZE]);
        let bpb = Fat32Bpb::parse(&sec0)?;

        let mut fs = Self {
            dev,
            bpb,
            next_free_hint: 2,
            free_clusters: 0xFFFF_FFFF,
            fsinfo_valid: false,
            now_sec: 1_767_225_600,
            chain_cache: None,
        };
        if bpb.fsinfo_sector > 0 && (bpb.fsinfo_sector as u32) < bpb.reserved_sectors {
            let mut fsi = [0u8; SECTOR_SIZE];
            if fs.read_sector(bpb.fsinfo_sector as u64, &mut fsi).is_ok() {
                let lead = u32::from_le_bytes([fsi[0], fsi[1], fsi[2], fsi[3]]);
                let struc = u32::from_le_bytes([fsi[484], fsi[485], fsi[486], fsi[487]]);
                let trail = u32::from_le_bytes([fsi[508], fsi[509], fsi[510], fsi[511]]);
                if lead == FSINFO_LEAD_SIG && struc == FSINFO_STRUC_SIG && trail == FSINFO_TRAIL_SIG
                {
                    let free_cnt = u32::from_le_bytes([fsi[488], fsi[489], fsi[490], fsi[491]]);
                    let nxt = u32::from_le_bytes([fsi[492], fsi[493], fsi[494], fsi[495]]);
                    fs.free_clusters = free_cnt;
                    if nxt >= 2 && nxt < bpb.total_clusters + 2 {
                        fs.next_free_hint = nxt;
                    }
                    fs.fsinfo_valid = true;
                }
            }
        }
        Ok(fs)
    }

    pub fn device(&self) -> &D {
        &self.dev
    }

    pub fn device_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    pub fn set_now(&mut self, unix_sec: u32) {
        if unix_sec > 0 {
            self.now_sec = unix_sec;
        }
    }

    pub fn bpb(&self) -> Fat32Bpb {
        self.bpb
    }

    /// Return the approximate or exact free byte count on the FAT32 volume.
    pub fn free_bytes(&mut self) -> Result<u64, i32> {
        let clus_bytes = (self.bpb.sectors_per_cluster as u64) * (SECTOR_SIZE as u64);
        if self.free_clusters != 0xFFFF_FFFF && self.free_clusters <= self.bpb.total_clusters {
            return Ok((self.free_clusters as u64) * clus_bytes);
        }
        self.count_free_bytes()
    }

    /// Recount from the FAT before destructive installation steps. FSInfo can be stale.
    pub fn count_free_bytes(&mut self) -> Result<u64, i32> {
        let entries = u64::from(self.bpb.total_clusters) + 2;
        let per_sector = (SECTOR_SIZE / 4) as u64;
        if entries > u64::from(self.bpb.fat_size_sectors) * per_sector {
            return Err(-EINVAL);
        }
        let mut free_cnt = 0u32;
        let mut buf = [0u8; SECTOR_SIZE];
        for i in 0..entries.div_ceil(per_sector) {
            self.read_sector(u64::from(self.bpb.reserved_sectors) + i, &mut buf)?;
            let first = if i == 0 { 2 } else { 0 };
            let n = (entries - i * per_sector).min(per_sector) as usize;
            for bytes in buf[first * 4..n * 4].as_chunks::<4>().0 {
                if u32::from_le_bytes(*bytes) & FAT_ENTRY_MASK == 0 {
                    free_cnt += 1;
                }
            }
        }
        self.free_clusters = free_cnt;
        Ok(u64::from(free_cnt) * self.bpb.cluster_bytes as u64)
    }

    fn read_sector(&self, sec: u64, dst: &mut [u8; SECTOR_SIZE]) -> Result<(), i32> {
        let blk_num = u32::try_from(sec / SECTORS_PER_BLOCK).map_err(|_| -EINVAL)?;
        let off = ((sec % SECTORS_PER_BLOCK) as usize) * SECTOR_SIZE;
        let mut blk = [0u8; BLOCK_SIZE];
        self.dev.read_block(blk_num, &mut blk)?;
        dst.copy_from_slice(&blk[off..off + SECTOR_SIZE]);
        Ok(())
    }

    fn write_sector(&mut self, sec: u64, src: &[u8; SECTOR_SIZE]) -> Result<(), i32> {
        let blk_num = u32::try_from(sec / SECTORS_PER_BLOCK).map_err(|_| -EINVAL)?;
        let off = ((sec % SECTORS_PER_BLOCK) as usize) * SECTOR_SIZE;
        let mut blk = [0u8; BLOCK_SIZE];
        self.dev.read_block(blk_num, &mut blk)?;
        blk[off..off + SECTOR_SIZE].copy_from_slice(src);
        self.dev.write_block(blk_num, &blk)
    }

    fn update_fsinfo(&mut self) {
        if !self.fsinfo_valid {
            return;
        }
        let sec = self.bpb.fsinfo_sector as u64;
        let mut fsi = [0u8; SECTOR_SIZE];
        if self.read_sector(sec, &mut fsi).is_ok() {
            fsi[488..492].copy_from_slice(&self.free_clusters.to_le_bytes());
            fsi[492..496].copy_from_slice(&self.next_free_hint.to_le_bytes());
            let _ = self.write_sector(sec, &fsi);
        }
    }

    fn read_fat_entry(&self, cluster: u32) -> Result<u32, i32> {
        let byte_off = (cluster as u64) * 4;
        let sec = (self.bpb.reserved_sectors as u64) + (byte_off / SECTOR_SIZE as u64);
        let in_sec = (byte_off % SECTOR_SIZE as u64) as usize;
        let mut buf = [0u8; SECTOR_SIZE];
        self.read_sector(sec, &mut buf)?;
        Ok(u32::from_le_bytes([
            buf[in_sec],
            buf[in_sec + 1],
            buf[in_sec + 2],
            buf[in_sec + 3],
        ]) & FAT_ENTRY_MASK)
    }

    fn write_fat_entry(&mut self, cluster: u32, val: u32) -> Result<(), i32> {
        let byte_off = (cluster as u64) * 4;
        let rel_sec = byte_off / SECTOR_SIZE as u64;
        let in_sec = (byte_off % SECTOR_SIZE as u64) as usize;
        let masked = val & FAT_ENTRY_MASK;
        for fat_idx in 0..self.bpb.num_fats {
            let sec = (self.bpb.reserved_sectors as u64)
                + (fat_idx as u64) * (self.bpb.fat_size_sectors as u64)
                + rel_sec;
            let mut buf = [0u8; SECTOR_SIZE];
            self.read_sector(sec, &mut buf)?;
            let old = u32::from_le_bytes([
                buf[in_sec],
                buf[in_sec + 1],
                buf[in_sec + 2],
                buf[in_sec + 3],
            ]);
            let merged = (old & !FAT_ENTRY_MASK) | masked;
            buf[in_sec..in_sec + 4].copy_from_slice(&merged.to_le_bytes());
            self.write_sector(sec, &buf)?;
        }
        Ok(())
    }

    /// Collect the cluster chain starting at `first_cluster` (cached for the active file).
    fn get_chain(&mut self, first_cluster: u32) -> Result<Vec<u32>, i32> {
        if first_cluster < 2 {
            return Ok(Vec::new());
        }
        if let Some(ref cc) = self.chain_cache {
            if cc.first_cluster == first_cluster {
                return Ok(cc.clusters.clone());
            }
        }
        let mut out = Vec::new();
        let mut cur = first_cluster;
        let max_cl = self.bpb.total_clusters + 2;
        let chain_cap = (self.bpb.total_clusters as usize).min(262_144);
        while (2..max_cl).contains(&cur) && out.len() < chain_cap {
            out.push(cur);
            let next = self.read_fat_entry(cur)?;
            if !(2..FAT_EOC_MIN).contains(&next) || next == FAT_BAD || next == cur {
                break;
            }
            cur = next;
        }
        self.chain_cache = Some(ChainCache {
            first_cluster,
            clusters: out.clone(),
        });
        Ok(out)
    }

    fn invalidate_chain_cache(&mut self, first_cluster: u32) {
        if self
            .chain_cache
            .as_ref()
            .is_some_and(|c| c.first_cluster == first_cluster)
        {
            self.chain_cache = None;
        }
    }

    /// Allocate `count` free clusters (preferring contiguous runs from `next_free_hint`),
    /// link them together, and terminate with `FAT_EOC_WRITE`.
    fn alloc_clusters(&mut self, count: usize, zero_fill: bool) -> Result<Vec<u32>, i32> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let max_cl = self.bpb.total_clusters + 2;
        let mut found = Vec::with_capacity(count);
        let start = self.next_free_hint.clamp(2, max_cl - 1);

        // Scan FAT in 4 KiB blocks (1024 entries per block) for fast contiguous allocation.
        let mut cl = start;
        let mut scanned = 0u32;
        let mut cached_blk: Option<(u32, [u8; BLOCK_SIZE])> = None;
        while found.len() < count && scanned < self.bpb.total_clusters {
            let byte_off = (cl as u64) * 4;
            let abs_sec = (self.bpb.reserved_sectors as u64) + (byte_off / SECTOR_SIZE as u64);
            let blk_num = (abs_sec / SECTORS_PER_BLOCK) as u32;
            let in_blk = ((abs_sec % SECTORS_PER_BLOCK) as usize) * SECTOR_SIZE
                + ((byte_off % SECTOR_SIZE as u64) as usize);
            let need_load = cached_blk.as_ref().is_none_or(|(b, _)| *b != blk_num);
            if need_load {
                let mut buf = [0u8; BLOCK_SIZE];
                self.dev.read_block(blk_num, &mut buf)?;
                cached_blk = Some((blk_num, buf));
            }
            let buf = &cached_blk.as_ref().unwrap().1;
            let val = u32::from_le_bytes([
                buf[in_blk],
                buf[in_blk + 1],
                buf[in_blk + 2],
                buf[in_blk + 3],
            ]) & FAT_ENTRY_MASK;
            if val == 0 {
                found.push(cl);
            }
            cl += 1;
            if cl >= max_cl {
                cl = 2;
            }
            scanned += 1;
        }
        if found.len() < count {
            return Err(-ENOSPC);
        }

        // Write FAT chain across all FAT copies.
        for i in 0..found.len() {
            let next = if i + 1 < found.len() {
                found[i + 1]
            } else {
                FAT_EOC_WRITE
            };
            self.write_fat_entry(found[i], next)?;
        }
        self.next_free_hint = if cl >= max_cl { 2 } else { cl };
        if self.free_clusters != 0xFFFF_FFFF {
            self.free_clusters = self.free_clusters.saturating_sub(found.len() as u32);
        }
        self.update_fsinfo();

        if zero_fill {
            let zero_sec = [0u8; SECTOR_SIZE];
            let zero_blk = [0u8; BLOCK_SIZE];
            for &c in &found {
                let start_sec = self.bpb.cluster_to_sector(c).ok_or(-EINVAL)?;
                let nsecs = self.bpb.sectors_per_cluster as u64;
                if start_sec.is_multiple_of(SECTORS_PER_BLOCK)
                    && nsecs.is_multiple_of(SECTORS_PER_BLOCK)
                {
                    let sb = (start_sec / SECTORS_PER_BLOCK) as u32;
                    let nb = (nsecs / SECTORS_PER_BLOCK) as u32;
                    for k in 0..nb {
                        self.dev.write_block(sb + k, &zero_blk)?;
                    }
                } else {
                    for s in 0..nsecs {
                        self.write_sector(start_sec + s, &zero_sec)?;
                    }
                }
            }
        }
        Ok(found)
    }

    fn free_chain(&mut self, first_cluster: u32) -> Result<(), i32> {
        if first_cluster < 2 {
            return Ok(());
        }
        let chain = self.get_chain(first_cluster)?;
        self.invalidate_chain_cache(first_cluster);
        for &c in &chain {
            self.write_fat_entry(c, 0)?;
        }
        if let Some(&min_cl) = chain.iter().min() {
            if min_cl < self.next_free_hint {
                self.next_free_hint = min_cl;
            }
        }
        if self.free_clusters != 0xFFFF_FFFF {
            self.free_clusters = self.free_clusters.saturating_add(chain.len() as u32);
        }
        self.update_fsinfo();
        Ok(())
    }

    fn read_cluster(&self, cluster: u32, dst: &mut [u8]) -> Result<(), i32> {
        let start_sec = self.bpb.cluster_to_sector(cluster).ok_or(-EINVAL)?;
        let nsecs = self.bpb.sectors_per_cluster as usize;
        if dst.len() < nsecs * SECTOR_SIZE {
            return Err(-EINVAL);
        }
        if start_sec.is_multiple_of(SECTORS_PER_BLOCK)
            && (nsecs as u64).is_multiple_of(SECTORS_PER_BLOCK)
        {
            let sb = (start_sec / SECTORS_PER_BLOCK) as u32;
            let nb = nsecs / (SECTORS_PER_BLOCK as usize);
            let mut blk = [0u8; BLOCK_SIZE];
            for k in 0..nb {
                self.dev.read_block(sb + k as u32, &mut blk)?;
                dst[k * BLOCK_SIZE..(k + 1) * BLOCK_SIZE].copy_from_slice(&blk);
            }
        } else {
            let mut sec_buf = [0u8; SECTOR_SIZE];
            for s in 0..nsecs {
                self.read_sector(start_sec + s as u64, &mut sec_buf)?;
                dst[s * SECTOR_SIZE..(s + 1) * SECTOR_SIZE].copy_from_slice(&sec_buf);
            }
        }
        Ok(())
    }

    fn write_dir_slot(&mut self, dir_cluster: u32, slot: usize, raw: &[u8; 32]) -> Result<(), i32> {
        let chain = self.get_chain(dir_cluster)?;
        let slots_per_cl = self.bpb.cluster_bytes / DIR_ENTRY_SIZE;
        let cl_idx = slot / slots_per_cl;
        let in_cl_off = (slot % slots_per_cl) * DIR_ENTRY_SIZE;
        let cl = *chain.get(cl_idx).ok_or(-EINVAL)?;
        let start_sec = self.bpb.cluster_to_sector(cl).ok_or(-EINVAL)?;
        let sec = start_sec + (in_cl_off / SECTOR_SIZE) as u64;
        let in_sec = in_cl_off % SECTOR_SIZE;
        let mut buf = [0u8; SECTOR_SIZE];
        self.read_sector(sec, &mut buf)?;
        buf[in_sec..in_sec + 32].copy_from_slice(raw);
        self.write_sector(sec, &buf)
    }

    fn read_dir_entries(&mut self, dir_cluster: u32) -> Result<Vec<DirEntryRef>, i32> {
        let chain = self.get_chain(dir_cluster)?;
        let cl_bytes = self.bpb.cluster_bytes;
        let mut cl_buf = vec![0u8; cl_bytes];
        let mut entries = Vec::new();
        let mut lfn_parts: Vec<(u8, [u16; 13])> = Vec::new();
        let mut lfn_cksum: Option<u8> = None;
        let mut slot = 0usize;

        'outer: for &cl in &chain {
            self.read_cluster(cl, &mut cl_buf)?;
            for chunk in cl_buf.as_chunks::<DIR_ENTRY_SIZE>().0 {
                let first = chunk[0];
                if first == 0x00 {
                    break 'outer;
                }
                if first == 0xE5 {
                    lfn_parts.clear();
                    lfn_cksum = None;
                    slot += 1;
                    continue;
                }
                let attr = chunk[11];
                if attr == ATTR_LFN {
                    let ord = first & 0x1F;
                    if (first & 0x40) != 0 {
                        lfn_parts.clear();
                        lfn_cksum = Some(chunk[13]);
                    }
                    let mut chars = [0u16; 13];
                    for i in 0..5 {
                        chars[i] = u16::from_le_bytes([chunk[1 + i * 2], chunk[2 + i * 2]]);
                    }
                    for i in 0..6 {
                        chars[5 + i] = u16::from_le_bytes([chunk[14 + i * 2], chunk[15 + i * 2]]);
                    }
                    chars[11] = u16::from_le_bytes([chunk[28], chunk[29]]);
                    chars[12] = u16::from_le_bytes([chunk[30], chunk[31]]);
                    lfn_parts.push((ord, chars));
                    slot += 1;
                    continue;
                }
                if (attr & ATTR_VOLUME_ID) != 0 {
                    lfn_parts.clear();
                    lfn_cksum = None;
                    slot += 1;
                    continue;
                }
                let mut sfn11 = [0u8; 11];
                sfn11.copy_from_slice(&chunk[0..11]);
                let expected_sum = sfn_checksum(&sfn11);
                let lfn_count = if !lfn_parts.is_empty() && lfn_cksum == Some(expected_sum) {
                    lfn_parts.len()
                } else {
                    0
                };
                let name = if lfn_count > 0 {
                    decode_lfn(&mut lfn_parts)
                } else {
                    decode_sfn(&sfn11, chunk[12])
                };
                lfn_parts.clear();
                lfn_cksum = None;
                let hi = u16::from_le_bytes([chunk[20], chunk[21]]) as u32;
                let lo = u16::from_le_bytes([chunk[26], chunk[27]]) as u32;
                let first_cluster = ((hi << 16) | lo) & FAT_ENTRY_MASK;
                let size = u32::from_le_bytes([chunk[28], chunk[29], chunk[30], chunk[31]]);
                entries.push(DirEntryRef {
                    name,
                    attr,
                    first_cluster,
                    size,
                    parent_cluster: dir_cluster,
                    sfn_slot: slot,
                    lfn_count,
                });
                slot += 1;
            }
        }
        Ok(entries)
    }

    fn resolve_path(&mut self, path: &str) -> Result<Option<DirEntryRef>, i32> {
        let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
        if comps.is_empty() {
            return Ok(None); // Root directory
        }
        let mut cur_dir = self.bpb.root_cluster;
        for (i, comp) in comps.iter().enumerate() {
            let entries = self.read_dir_entries(cur_dir)?;
            let found = entries
                .into_iter()
                .find(|e| e.name.eq_ignore_ascii_case(comp))
                .ok_or(-ENOENT)?;
            if i + 1 == comps.len() {
                return Ok(Some(found));
            }
            if (found.attr & ATTR_DIRECTORY) == 0 {
                return Err(-ENOTDIR);
            }
            cur_dir = if found.first_cluster >= 2 {
                found.first_cluster
            } else {
                self.bpb.root_cluster
            };
        }
        Ok(None)
    }

    fn resolve_parent<'a>(&mut self, path: &'a str) -> Result<(u32, &'a str), i32> {
        let trimmed = path.trim_end_matches('/');
        let Some(pos) = trimmed.rfind('/') else {
            return Err(-EINVAL);
        };
        let name = &trimmed[pos + 1..];
        if name.is_empty() || name == "." || name == ".." {
            return Err(-EINVAL);
        }
        if name.len() > 255 {
            return Err(-ENAMETOOLONG);
        }
        let parent_path = if pos == 0 { "/" } else { &trimmed[..pos] };
        let parent_cl = match self.resolve_path(parent_path)? {
            None => self.bpb.root_cluster,
            Some(e) => {
                if (e.attr & ATTR_DIRECTORY) == 0 {
                    return Err(-ENOTDIR);
                }
                if e.first_cluster >= 2 {
                    e.first_cluster
                } else {
                    self.bpb.root_cluster
                }
            }
        };
        Ok((parent_cl, name))
    }

    /// Find `needed` contiguous free (0x00 or 0xE5) directory slots in `dir_cluster`,
    /// extending the directory by 1 zeroed cluster if full.
    fn alloc_dir_slots(&mut self, dir_cluster: u32, needed: usize) -> Result<usize, i32> {
        let chain = self.get_chain(dir_cluster)?;
        let cl_bytes = self.bpb.cluster_bytes;
        let slots_per_cl = cl_bytes / DIR_ENTRY_SIZE;
        let mut cl_buf = vec![0u8; cl_bytes];
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        let mut slot = 0usize;

        for &cl in &chain {
            self.read_cluster(cl, &mut cl_buf)?;
            for chunk in cl_buf.as_chunks::<DIR_ENTRY_SIZE>().0 {
                let first = chunk[0];
                if first == 0x00 || first == 0xE5 {
                    if run_len == 0 {
                        run_start = slot;
                    }
                    run_len += 1;
                    if run_len >= needed {
                        return Ok(run_start);
                    }
                } else {
                    run_len = 0;
                }
                slot += 1;
            }
        }
        // Extend directory by one zeroed cluster.
        let new_cl = self.alloc_clusters(1, true)?[0];
        let last_cl = *chain.last().ok_or(-EINVAL)?;
        self.write_fat_entry(last_cl, new_cl)?;
        self.invalidate_chain_cache(dir_cluster);
        Ok(chain.len() * slots_per_cl)
    }

    fn create_entry(
        &mut self,
        parent_cl: u32,
        name: &str,
        attr: u8,
        first_cluster: u32,
        size: u32,
    ) -> Result<DirEntryRef, i32> {
        let existing = self.read_dir_entries(parent_cl)?;
        if existing.iter().any(|e| e.name.eq_ignore_ascii_case(name)) {
            return Err(-EEXIST);
        }
        let (sfn11, needs_lfn, nt_res) = make_sfn(name, &existing);
        let lfn_entries = if needs_lfn {
            build_lfn_entries(name, sfn_checksum(&sfn11))
        } else {
            Vec::new()
        };
        let total_slots = lfn_entries.len() + 1;
        let first_slot = self.alloc_dir_slots(parent_cl, total_slots)?;
        for (i, lfn) in lfn_entries.iter().enumerate() {
            self.write_dir_slot(parent_cl, first_slot + i, lfn)?;
        }
        let sfn_slot = first_slot + lfn_entries.len();
        let raw = build_sfn_entry(&sfn11, attr, nt_res, first_cluster, size, self.now_sec);
        self.write_dir_slot(parent_cl, sfn_slot, &raw)?;
        Ok(DirEntryRef {
            name: String::from(name),
            attr,
            first_cluster,
            size,
            parent_cluster: parent_cl,
            sfn_slot,
            lfn_count: lfn_entries.len(),
        })
    }

    fn update_entry_meta(
        &mut self,
        entry: &DirEntryRef,
        first_cluster: u32,
        size: u32,
    ) -> Result<(), i32> {
        let chain = self.get_chain(entry.parent_cluster)?;
        let slots_per_cl = self.bpb.cluster_bytes / DIR_ENTRY_SIZE;
        let cl = *chain.get(entry.sfn_slot / slots_per_cl).ok_or(-EINVAL)?;
        let in_cl_off = (entry.sfn_slot % slots_per_cl) * DIR_ENTRY_SIZE;
        let start_sec = self.bpb.cluster_to_sector(cl).ok_or(-EINVAL)?;
        let sec = start_sec + (in_cl_off / SECTOR_SIZE) as u64;
        let in_sec = in_cl_off % SECTOR_SIZE;
        let mut buf = [0u8; SECTOR_SIZE];
        self.read_sector(sec, &mut buf)?;
        let hi = ((first_cluster >> 16) & 0xFFFF) as u16;
        let lo = (first_cluster & 0xFFFF) as u16;
        buf[in_sec + 20..in_sec + 22].copy_from_slice(&hi.to_le_bytes());
        buf[in_sec + 26..in_sec + 28].copy_from_slice(&lo.to_le_bytes());
        buf[in_sec + 28..in_sec + 32].copy_from_slice(&size.to_le_bytes());
        let (d_date, d_time) = unix_to_dos(self.now_sec);
        buf[in_sec + 22..in_sec + 24].copy_from_slice(&d_time.to_le_bytes());
        buf[in_sec + 24..in_sec + 26].copy_from_slice(&d_date.to_le_bytes());
        self.write_sector(sec, &buf)
    }

    fn delete_entry_slots(&mut self, entry: &DirEntryRef) -> Result<(), i32> {
        let start_slot = entry.sfn_slot.saturating_sub(entry.lfn_count);
        let mut del = [0u8; 32];
        del[0] = 0xE5;
        for s in start_slot..=entry.sfn_slot {
            self.write_dir_slot(entry.parent_cluster, s, &del)?;
        }
        Ok(())
    }

    // ---- Public POSIX-compatible operations ----

    pub fn stat_path(&mut self, path: &str) -> Result<PosixStat, i32> {
        let mut st = PosixStat::default();
        match self.resolve_path(path)? {
            None => {
                st.st_ino = self.bpb.root_cluster as u64;
                st.st_mode = S_IFDIR | 0o755;
                st.st_nlink = 2;
                st.st_blksize = self.bpb.cluster_bytes as i64;
                Ok(st)
            }
            Some(e) => {
                let is_dir = (e.attr & ATTR_DIRECTORY) != 0;
                st.st_ino = if e.first_cluster >= 2 {
                    e.first_cluster as u64
                } else {
                    ((e.parent_cluster as u64) << 20) | (e.sfn_slot as u64)
                };
                let perms = if (e.attr & ATTR_READ_ONLY) != 0 {
                    0o555
                } else {
                    0o755
                };
                st.st_mode = if is_dir { S_IFDIR | perms } else { S_IFREG | (perms & 0o666) };
                st.st_nlink = if is_dir { 2 } else { 1 };
                st.st_size = if is_dir { 0 } else { e.size as i64 };
                st.st_blksize = self.bpb.cluster_bytes as i64;
                st.st_blocks = (e.size as u64).div_ceil(512) as i64;
                Ok(st)
            }
        }
    }

    pub fn list_dir(&mut self, path: &str) -> Result<Vec<(u32, u8, String)>, i32> {
        let dir_cl = match self.resolve_path(path)? {
            None => self.bpb.root_cluster,
            Some(e) => {
                if (e.attr & ATTR_DIRECTORY) == 0 {
                    return Err(-ENOTDIR);
                }
                if e.first_cluster >= 2 {
                    e.first_cluster
                } else {
                    self.bpb.root_cluster
                }
            }
        };
        let entries = self.read_dir_entries(dir_cl)?;
        let mut out = Vec::with_capacity(entries.len() + 2);
        if dir_cl == self.bpb.root_cluster {
            out.push((dir_cl, 2, String::from(".")));
            out.push((dir_cl, 2, String::from("..")));
        }
        for e in entries {
            let dtype = if (e.attr & ATTR_DIRECTORY) != 0 { 2 } else { 1 };
            let ino = if e.first_cluster >= 2 {
                e.first_cluster
            } else {
                1
            };
            out.push((ino, dtype, e.name));
        }
        Ok(out)
    }

    pub fn create_file(&mut self, path: &str) -> Result<(), i32> {
        let (parent_cl, name) = self.resolve_parent(path)?;
        let _ = self.create_entry(parent_cl, name, ATTR_ARCHIVE, 0, 0)?;
        Ok(())
    }

    pub fn truncate_file(&mut self, path: &str) -> Result<(), i32> {
        let entry = self.resolve_path(path)?.ok_or(-EISDIR)?;
        if (entry.attr & ATTR_DIRECTORY) != 0 {
            return Err(-EISDIR);
        }
        if (entry.attr & ATTR_READ_ONLY) != 0 {
            return Err(-EACCES);
        }
        let old_cl = entry.first_cluster;
        self.update_entry_meta(&entry, 0, 0)?;
        if old_cl >= 2 {
            self.free_chain(old_cl)?;
        }
        Ok(())
    }

    pub fn mkdir(&mut self, path: &str) -> Result<(), i32> {
        let (parent_cl, name) = self.resolve_parent(path)?;
        let new_cl = self.alloc_clusters(1, true)?[0];
        let dot_parent = if parent_cl == self.bpb.root_cluster {
            0
        } else {
            parent_cl
        };
        let dot = build_sfn_entry(b".          ", ATTR_DIRECTORY, 0, new_cl, 0, self.now_sec);
        let dotdot = build_sfn_entry(b"..         ", ATTR_DIRECTORY, 0, dot_parent, 0, self.now_sec);
        self.write_dir_slot(new_cl, 0, &dot)?;
        self.write_dir_slot(new_cl, 1, &dotdot)?;
        if let Err(e) = self.create_entry(parent_cl, name, ATTR_DIRECTORY, new_cl, 0) {
            let _ = self.free_chain(new_cl);
            return Err(e);
        }
        Ok(())
    }

    pub fn unlink(&mut self, path: &str) -> Result<(), i32> {
        let entry = self.resolve_path(path)?.ok_or(-EISDIR)?;
        if (entry.attr & ATTR_DIRECTORY) != 0 {
            return Err(-EISDIR);
        }
        let old_cl = entry.first_cluster;
        self.delete_entry_slots(&entry)?;
        if old_cl >= 2 {
            self.free_chain(old_cl)?;
        }
        Ok(())
    }

    pub fn rmdir(&mut self, path: &str) -> Result<(), i32> {
        let entry = self.resolve_path(path)?.ok_or(-EINVAL)?;
        if (entry.attr & ATTR_DIRECTORY) == 0 {
            return Err(-ENOTDIR);
        }
        if entry.first_cluster >= 2 {
            let kids = self.read_dir_entries(entry.first_cluster)?;
            if kids.iter().any(|k| k.name != "." && k.name != "..") {
                return Err(-ENOTEMPTY);
            }
        }
        let old_cl = entry.first_cluster;
        self.delete_entry_slots(&entry)?;
        if old_cl >= 2 {
            self.free_chain(old_cl)?;
        }
        Ok(())
    }

    pub fn rename(&mut self, old_path: &str, new_path: &str) -> Result<(), i32> {
        let old_e = self.resolve_path(old_path)?.ok_or(-EINVAL)?;
        if let Ok(Some(dst_e)) = self.resolve_path(new_path) {
            if (dst_e.attr & ATTR_DIRECTORY) != 0 {
                return Err(-EISDIR);
            }
            let _ = self.unlink(new_path);
        }
        let (new_parent, new_name) = self.resolve_parent(new_path)?;
        let _ = self.create_entry(new_parent, new_name, old_e.attr, old_e.first_cluster, old_e.size)?;
        self.delete_entry_slots(&old_e)?;
        Ok(())
    }

    pub fn read_file(&mut self, path: &str, offset: usize, dst: &mut [u8]) -> Result<usize, i32> {
        let entry = self.resolve_path(path)?.ok_or(-EISDIR)?;
        if (entry.attr & ATTR_DIRECTORY) != 0 {
            return Err(-EISDIR);
        }
        let file_size = entry.size as usize;
        if offset >= file_size || dst.is_empty() {
            return Ok(0);
        }
        let to_read = dst.len().min(file_size - offset);
        let chain = self.get_chain(entry.first_cluster)?;
        let cl_bytes = self.bpb.cluster_bytes;
        let spc = self.bpb.sectors_per_cluster as u64;
        let aligned_4k = self.bpb.data_start_sector.is_multiple_of(SECTORS_PER_BLOCK)
            && spc.is_multiple_of(SECTORS_PER_BLOCK);
        let blks_per_cl = (spc / SECTORS_PER_BLOCK) as usize;

        let mut done = 0usize;
        let mut blk_buf = [0u8; BLOCK_SIZE];
        while done < to_read {
            let pos = offset + done;
            let cl_idx = pos / cl_bytes;
            let in_cl = pos % cl_bytes;
            let Some(&cl) = chain.get(cl_idx) else {
                dst[done..to_read].fill(0);
                done = to_read;
                break;
            };
            let rem = to_read - done;
            // Fast path: batch-read contiguous 4 KiB-aligned clusters directly via `read_blocks`.
            if aligned_4k && in_cl.is_multiple_of(BLOCK_SIZE) && rem >= BLOCK_SIZE {
                let mut run_blks = (cl_bytes - in_cl) / BLOCK_SIZE;
                let mut next_idx = cl_idx + 1;
                let mut prev_cl = cl;
                while run_blks < MAX_BATCH_BLOCKS && run_blks * BLOCK_SIZE < rem {
                    if let Some(&nc) = chain.get(next_idx) {
                        if nc == prev_cl + 1 {
                            run_blks += blks_per_cl;
                            prev_cl = nc;
                            next_idx += 1;
                            continue;
                        }
                    }
                    break;
                }
                let take_blks = run_blks.min(rem / BLOCK_SIZE).min(MAX_BATCH_BLOCKS);
                let start_sec = self.bpb.cluster_to_sector(cl).ok_or(-EINVAL)?
                    + (in_cl / SECTOR_SIZE) as u64;
                let first_blk = (start_sec / SECTORS_PER_BLOCK) as u32;
                let mut tmp = vec![[0u8; BLOCK_SIZE]; take_blks];
                self.dev.read_blocks(first_blk, &mut tmp)?;
                for (i, b) in tmp.iter().enumerate() {
                    dst[done + i * BLOCK_SIZE..done + (i + 1) * BLOCK_SIZE].copy_from_slice(b);
                }
                done += take_blks * BLOCK_SIZE;
                continue;
            }
            let start_sec = self.bpb.cluster_to_sector(cl).ok_or(-EINVAL)?;
            let cl_rem = cl_bytes - in_cl;
            let abs_byte = start_sec * (SECTOR_SIZE as u64) + (in_cl as u64);
            let blk_num = (abs_byte / BLOCK_SIZE as u64) as u32;
            let in_blk = (abs_byte % BLOCK_SIZE as u64) as usize;
            let chunk = (BLOCK_SIZE - in_blk).min(cl_rem).min(rem);
            self.dev.read_block(blk_num, &mut blk_buf)?;
            dst[done..done + chunk].copy_from_slice(&blk_buf[in_blk..in_blk + chunk]);
            done += chunk;
        }
        Ok(done)
    }

    pub fn write_file(&mut self, path: &str, offset: usize, data: &[u8]) -> Result<usize, i32> {
        let entry = self.resolve_path(path)?.ok_or(-EISDIR)?;
        if (entry.attr & ATTR_DIRECTORY) != 0 {
            return Err(-EISDIR);
        }
        if (entry.attr & ATTR_READ_ONLY) != 0 {
            return Err(-EACCES);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let end_pos = offset.checked_add(data.len()).ok_or(-EINVAL)?;
        if end_pos > u32::MAX as usize {
            return Err(-ENOSPC);
        }

        let cl_bytes = self.bpb.cluster_bytes;
        let need_clusters = end_pos.div_ceil(cl_bytes);
        let mut first_cl = entry.first_cluster;
        let mut chain = self.get_chain(first_cl)?;
        if chain.len() < need_clusters {
            let add_cnt = need_clusters - chain.len();
            // Zero-fill only if there is an unaligned hole or partial tail cluster.
            let need_zero = offset > entry.size as usize
                || !offset.is_multiple_of(cl_bytes)
                || !end_pos.is_multiple_of(cl_bytes);
            let new_cls = self.alloc_clusters(add_cnt, need_zero)?;
            if let Some(&last_old) = chain.last() {
                self.write_fat_entry(last_old, new_cls[0])?;
            } else {
                first_cl = new_cls[0];
            }
            chain.extend_from_slice(&new_cls);
            self.chain_cache = Some(ChainCache {
                first_cluster: first_cl,
                clusters: chain.clone(),
            });
        }

        let spc = self.bpb.sectors_per_cluster as u64;
        let aligned_4k = self.bpb.data_start_sector.is_multiple_of(SECTORS_PER_BLOCK)
            && spc.is_multiple_of(SECTORS_PER_BLOCK);
        let blks_per_cl = (spc / SECTORS_PER_BLOCK) as usize;
        let mut done = 0usize;
        let mut blk_buf = [0u8; BLOCK_SIZE];

        while done < data.len() {
            let pos = offset + done;
            let cl_idx = pos / cl_bytes;
            let in_cl = pos % cl_bytes;
            let cl = chain[cl_idx];
            let rem = data.len() - done;

            // Fast path: batch-write contiguous 4 KiB-aligned cluster runs via `write_blocks`.
            if aligned_4k && in_cl.is_multiple_of(BLOCK_SIZE) && rem >= BLOCK_SIZE {
                let mut run_blks = (cl_bytes - in_cl) / BLOCK_SIZE;
                let mut next_idx = cl_idx + 1;
                let mut prev_cl = cl;
                while run_blks < MAX_BATCH_BLOCKS && run_blks * BLOCK_SIZE < rem {
                    if let Some(&nc) = chain.get(next_idx) {
                        if nc == prev_cl + 1 {
                            run_blks += blks_per_cl;
                            prev_cl = nc;
                            next_idx += 1;
                            continue;
                        }
                    }
                    break;
                }
                let take_blks = run_blks.min(rem / BLOCK_SIZE).min(MAX_BATCH_BLOCKS);
                let start_sec = self.bpb.cluster_to_sector(cl).ok_or(-EINVAL)?
                    + (in_cl / SECTOR_SIZE) as u64;
                let first_blk = (start_sec / SECTORS_PER_BLOCK) as u32;
                let mut tmp = vec![[0u8; BLOCK_SIZE]; take_blks];
                for (i, b) in tmp.iter_mut().enumerate() {
                    b.copy_from_slice(&data[done + i * BLOCK_SIZE..done + (i + 1) * BLOCK_SIZE]);
                }
                self.dev.write_blocks(first_blk, &tmp)?;
                done += take_blks * BLOCK_SIZE;
                continue;
            }
            let start_sec = self.bpb.cluster_to_sector(cl).ok_or(-EINVAL)?;
            let cl_rem = cl_bytes - in_cl;
            let abs_byte = start_sec * (SECTOR_SIZE as u64) + (in_cl as u64);
            let blk_num = (abs_byte / BLOCK_SIZE as u64) as u32;
            let in_blk = (abs_byte % BLOCK_SIZE as u64) as usize;
            let chunk = (BLOCK_SIZE - in_blk).min(cl_rem).min(rem);
            if in_blk == 0 && chunk == BLOCK_SIZE {
                blk_buf.copy_from_slice(&data[done..done + BLOCK_SIZE]);
            } else {
                self.dev.read_block(blk_num, &mut blk_buf)?;
                blk_buf[in_blk..in_blk + chunk].copy_from_slice(&data[done..done + chunk]);
            }
            self.dev.write_block(blk_num, &blk_buf)?;
            done += chunk;
        }

        let new_size = (entry.size as usize).max(end_pos) as u32;
        if first_cl != entry.first_cluster || new_size != entry.size {
            self.update_entry_meta(&entry, first_cl, new_size)?;
        }
        Ok(done)
    }

    pub fn dir_usage_bytes(&mut self, path: &str) -> Result<u64, i32> {
        let start_cl = match self.resolve_path(path)? {
            None => self.bpb.root_cluster,
            Some(e) => {
                if (e.attr & ATTR_DIRECTORY) == 0 {
                    return Ok(e.size as u64);
                }
                e.first_cluster
            }
        };
        let mut total = 0u64;
        let mut stack = vec![start_cl];
        while let Some(cl) = stack.pop() {
            if cl < 2 {
                continue;
            }
            for e in self.read_dir_entries(cl)? {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                if (e.attr & ATTR_DIRECTORY) != 0 {
                    stack.push(e.first_cluster);
                } else {
                    total = total.saturating_add(e.size as u64);
                }
            }
        }
        Ok(total)
    }
}

fn sfn_checksum(sfn: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &b in sfn {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

fn decode_sfn(sfn: &[u8; 11], nt_res: u8) -> String {
    let lower_base = (nt_res & 0x08) != 0;
    let lower_ext = (nt_res & 0x10) != 0;
    let base_end = sfn[0..8]
        .iter()
        .rposition(|&b| b != b' ')
        .map_or(0, |i| i + 1);
    let ext_end = sfn[8..11]
        .iter()
        .rposition(|&b| b != b' ')
        .map_or(0, |i| i + 1);
    let mut out = String::new();
    for &b in &sfn[..base_end] {
        let ch = if b == 0x05 { 0xE5 } else { b };
        let c = if lower_base {
            ch.to_ascii_lowercase()
        } else {
            ch
        };
        out.push(c as char);
    }
    if ext_end > 0 {
        out.push('.');
        for &b in &sfn[8..8 + ext_end] {
            let c = if lower_ext {
                b.to_ascii_lowercase()
            } else {
                b
            };
            out.push(c as char);
        }
    }
    out
}

fn decode_lfn(parts: &mut [(u8, [u16; 13])]) -> String {
    parts.sort_by_key(|(ord, _)| *ord);
    let mut u16s = Vec::with_capacity(parts.len() * 13);
    'done: for (_, chars) in parts.iter() {
        for &ch in chars {
            if ch == 0x0000 || ch == 0xFFFF {
                break 'done;
            }
            u16s.push(ch);
        }
    }
    String::from_utf16_lossy(&u16s)
}

fn is_valid_sfn_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'(' | b')' | b'-' | b'@' | b'^' | b'_'
                | b'`' | b'{' | b'}' | b'~'
        )
}

/// Generate a valid 8.3 short name and indicate whether LFN entries are needed.
fn make_sfn(name: &str, existing: &[DirEntryRef]) -> ([u8; 11], bool, u8) {
    let mut sfn = [b' '; 11];
    let (base, ext) = match name.rfind('.') {
        Some(dot) if dot > 0 && dot + 1 < name.len() => (&name[..dot], &name[dot + 1..]),
        _ => (name, ""),
    };
    let simple_ascii = !base.is_empty()
        && base.len() <= 8
        && ext.len() <= 3
        && !base.contains('.')
        && base.bytes().all(is_valid_sfn_char)
        && ext.bytes().all(is_valid_sfn_char);
    let base_all_upper = base.bytes().all(|b| !b.is_ascii_lowercase());
    let base_all_lower = base.bytes().all(|b| !b.is_ascii_uppercase());
    let ext_all_upper = ext.bytes().all(|b| !b.is_ascii_lowercase());
    let ext_all_lower = ext.bytes().all(|b| !b.is_ascii_uppercase());

    if simple_ascii && (base_all_upper || base_all_lower) && (ext_all_upper || ext_all_lower) {
        for (i, b) in base.bytes().enumerate() {
            sfn[i] = b.to_ascii_uppercase();
        }
        for (i, b) in ext.bytes().enumerate() {
            sfn[8 + i] = b.to_ascii_uppercase();
        }
        let mut nt_res = 0u8;
        if base_all_lower && !base_all_upper {
            nt_res |= 0x08;
        }
        if ext_all_lower && !ext_all_upper {
            nt_res |= 0x10;
        }
        return (sfn, false, nt_res);
    }

    // Build mangled `XXXXXX~N.EXT` SFN that does not collide with existing names.
    let clean_base: Vec<u8> = base
        .bytes()
        .filter(|&b| is_valid_sfn_char(b))
        .map(|b| b.to_ascii_uppercase())
        .collect();
    let clean_ext: Vec<u8> = ext
        .bytes()
        .filter(|&b| is_valid_sfn_char(b))
        .take(3)
        .map(|b| b.to_ascii_uppercase())
        .collect();
    for (i, &b) in clean_ext.iter().enumerate() {
        sfn[8 + i] = b;
    }
    for n in 1u32..9999 {
        let suffix = format!("~{n}");
        let prefix_len = (8usize.saturating_sub(suffix.len())).min(clean_base.len());
        sfn[0..8].fill(b' ');
        sfn[..prefix_len].copy_from_slice(&clean_base[..prefix_len]);
        for (i, b) in suffix.bytes().enumerate() {
            sfn[prefix_len + i] = b;
        }
        let cand = decode_sfn(&sfn, 0);
        if !existing.iter().any(|e| e.name.eq_ignore_ascii_case(&cand)) {
            return (sfn, true, 0);
        }
    }
    (sfn, true, 0)
}

fn build_lfn_entries(name: &str, cksum: u8) -> Vec<[u8; 32]> {
    let mut u16s: Vec<u16> = name.encode_utf16().collect();
    let chunks = u16s.len().div_ceil(13).max(1);
    let padded_len = chunks * 13;
    if u16s.len() < padded_len {
        u16s.push(0x0000);
        while u16s.len() < padded_len {
            u16s.push(0xFFFF);
        }
    }
    let mut out = Vec::with_capacity(chunks);
    for idx in (0..chunks).rev() {
        let mut ent = [0u8; 32];
        let ord = ((idx + 1) as u8) | if idx + 1 == chunks { 0x40 } else { 0 };
        ent[0] = ord;
        ent[11] = ATTR_LFN;
        ent[13] = cksum;
        let base = idx * 13;
        for i in 0..5 {
            ent[1 + i * 2..3 + i * 2].copy_from_slice(&u16s[base + i].to_le_bytes());
        }
        for i in 0..6 {
            ent[14 + i * 2..16 + i * 2].copy_from_slice(&u16s[base + 5 + i].to_le_bytes());
        }
        ent[28..30].copy_from_slice(&u16s[base + 11].to_le_bytes());
        ent[30..32].copy_from_slice(&u16s[base + 12].to_le_bytes());
        out.push(ent);
    }
    out
}

fn build_sfn_entry(
    sfn11: &[u8; 11],
    attr: u8,
    nt_res: u8,
    first_cluster: u32,
    size: u32,
    unix_sec: u32,
) -> [u8; 32] {
    let mut ent = [0u8; 32];
    ent[0..11].copy_from_slice(sfn11);
    ent[11] = attr;
    ent[12] = nt_res;
    let (d_date, d_time) = unix_to_dos(unix_sec);
    ent[14..16].copy_from_slice(&d_time.to_le_bytes());
    ent[16..18].copy_from_slice(&d_date.to_le_bytes());
    ent[18..20].copy_from_slice(&d_date.to_le_bytes());
    let hi = ((first_cluster >> 16) & 0xFFFF) as u16;
    let lo = (first_cluster & 0xFFFF) as u16;
    ent[20..22].copy_from_slice(&hi.to_le_bytes());
    ent[22..24].copy_from_slice(&d_time.to_le_bytes());
    ent[24..26].copy_from_slice(&d_date.to_le_bytes());
    ent[26..28].copy_from_slice(&lo.to_le_bytes());
    ent[28..32].copy_from_slice(&size.to_le_bytes());
    ent
}

fn unix_to_dos(unix_sec: u32) -> (u16, u16) {
    let ct = corgos_abi::time::CivilTime::from_unix(unix_sec as i64, 0);
    let yr = (ct.year.clamp(1980, 2107) - 1980) as u16;
    let date = (yr << 9) | ((ct.month as u16) << 5) | (ct.day as u16);
    let time =
        ((ct.hour as u16) << 11) | ((ct.minute as u16) << 5) | ((ct.second as u16) / 2);
    (date, time)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CachedBlockDev;
    use alloc::sync::Arc;
    use spin::Mutex;

    struct MemBlkDev {
        blocks: Arc<Mutex<Vec<[u8; BLOCK_SIZE]>>>,
    }

    impl MemBlkDev {
        fn new(n_blocks: usize) -> Self {
            Self {
                blocks: Arc::new(Mutex::new(vec![[0u8; BLOCK_SIZE]; n_blocks])),
            }
        }
    }

    impl BlockDevice for MemBlkDev {
        fn block_count(&self) -> u64 {
            self.blocks.lock().len() as u64
        }
        fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
            let g = self.blocks.lock();
            *dst = *g.get(blk_num as usize).ok_or(-EINVAL)?;
            Ok(())
        }
        fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
            let mut g = self.blocks.lock();
            let slot = g.get_mut(blk_num as usize).ok_or(-EINVAL)?;
            *slot = *src;
            Ok(())
        }
    }

    /// Build a minimal valid FAT32 volume in memory (66000 clusters x 4 KiB = ~265 MiB sparse?
    /// Use 1 sector/cluster = 512 B x 65600 clusters = ~33 MiB -> 8400 blocks).
    fn make_test_fat32_dev() -> MemBlkDev {
        let spc: u32 = 1; // 512 B clusters -> smallest valid FAT32 (>= 65525 clusters)
        let reserved: u32 = 32;
        let num_fats: u32 = 2;
        let fat_sz: u32 = 520; // 520 * 128 = 66560 FAT entries
        let data_start = reserved + num_fats * fat_sz; // 1072
        let clusters: u32 = 65600;
        let total_sectors = data_start + clusters * spc;
        let total_blocks = (total_sectors as usize).div_ceil(8);
        let mut dev = MemBlkDev::new(total_blocks);

        // Sector 0: BPB
        let mut b0 = [0u8; BLOCK_SIZE];
        b0[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        b0[3..11].copy_from_slice(b"CORGOS  ");
        b0[11..13].copy_from_slice(&512u16.to_le_bytes());
        b0[13] = spc as u8;
        b0[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
        b0[16] = num_fats as u8;
        b0[21] = 0xF8;
        b0[32..36].copy_from_slice(&total_sectors.to_le_bytes());
        b0[36..40].copy_from_slice(&fat_sz.to_le_bytes());
        b0[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster = 2
        b0[48..50].copy_from_slice(&1u16.to_le_bytes()); // FSInfo sector = 1
        b0[82..90].copy_from_slice(b"FAT32   ");
        b0[510] = 0x55;
        b0[511] = 0xAA;

        // Sector 1: FSInfo
        b0[512..516].copy_from_slice(&FSINFO_LEAD_SIG.to_le_bytes());
        b0[512 + 484..512 + 488].copy_from_slice(&FSINFO_STRUC_SIG.to_le_bytes());
        b0[512 + 488..512 + 492].copy_from_slice(&(clusters - 1).to_le_bytes());
        b0[512 + 492..512 + 496].copy_from_slice(&3u32.to_le_bytes());
        b0[512 + 508..512 + 512].copy_from_slice(&FSINFO_TRAIL_SIG.to_le_bytes());
        dev.write_block(0, &b0).unwrap();

        // FAT #0 & #1: media entries 0, 1 + EOC for root cluster 2
        for f in 0..num_fats {
            let f_sec = reserved + f * fat_sz;
            let mut fb = [0u8; BLOCK_SIZE];
            let off = ((f_sec % 8) as usize) * 512;
            fb[off..off + 4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
            fb[off + 4..off + 8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
            fb[off + 8..off + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
            dev.write_block(f_sec / 8, &fb).unwrap();
        }
        dev
    }

    #[test]
    fn recount_ignores_stale_fsinfo_and_fat_padding() {
        let dev = make_test_fat32_dev();
        dev.blocks.lock()[0][1000..1004].copy_from_slice(&65600u32.to_le_bytes());
        let mut fs = Fat32Fs::mount(dev).unwrap();
        assert_eq!(fs.free_bytes(), Ok(65600 * 512));
        assert_eq!(fs.count_free_bytes(), Ok(65599 * 512));
        assert_eq!(fs.free_bytes(), Ok(65599 * 512));
    }

    #[test]
    fn fat32_crud_lfn_and_large_multicluster_rw() {
        let dev = CachedBlockDev::new(make_test_fat32_dev(), 1024);
        let mut fs = Fat32Fs::mount(dev).expect("mount fat32");

        // Create nested dir + LFN file + SFN file.
        fs.mkdir("/bench_dir").expect("mkdir");
        fs.create_file("/bench_dir/Long File Name Test 2026.bin")
            .expect("create lfn");
        let payload: Vec<u8> = (0..131_072usize).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        let w = fs
            .write_file("/bench_dir/Long File Name Test 2026.bin", 0, &payload)
            .expect("write 128 KiB");
        assert_eq!(w, payload.len());

        let st = fs
            .stat_path("/bench_dir/Long File Name Test 2026.bin")
            .expect("stat");
        assert_eq!(st.st_size as usize, payload.len());

        let mut readback = vec![0u8; payload.len()];
        let r = fs
            .read_file("/bench_dir/Long File Name Test 2026.bin", 0, &mut readback)
            .expect("readback");
        assert_eq!(r, payload.len());
        assert_eq!(readback, payload);

        let ents = fs.list_dir("/bench_dir").expect("list_dir");
        assert!(ents.iter().any(|(_, _, n)| n == "Long File Name Test 2026.bin"));

        // Truncate, rewrite, rename, unlink, rmdir.
        fs.truncate_file("/bench_dir/Long File Name Test 2026.bin")
            .expect("truncate");
        assert_eq!(
            fs.stat_path("/bench_dir/Long File Name Test 2026.bin")
                .unwrap()
                .st_size,
            0
        );
        fs.rename(
            "/bench_dir/Long File Name Test 2026.bin",
            "/bench_dir/renamed.txt",
        )
        .expect("rename");
        fs.unlink("/bench_dir/renamed.txt").expect("unlink");
        fs.rmdir("/bench_dir").expect("rmdir");
        fs.device().flush_all().expect("flush");

        if let Ok(path) = std::env::var("CORGOS_FAT32_IMG") {
            let raw = std::fs::read(&path).expect("read fat32 img");
            let nblks = raw.len().div_ceil(BLOCK_SIZE);
            let mut blks = vec![[0u8; BLOCK_SIZE]; nblks];
            for (i, chunk) in raw.chunks(BLOCK_SIZE).enumerate() {
                blks[i][..chunk.len()].copy_from_slice(chunk);
            }
            let shared = Arc::new(Mutex::new(blks));
            let dev = MemBlkDev {
                blocks: Arc::clone(&shared),
            };
            let mut rfs = Fat32Fs::mount(CachedBlockDev::new(dev, 4096)).expect("mount real img");
            rfs.mkdir("/corgos_chk").expect("mkdir");
            rfs.create_file("/corgos_chk/_u0.bin").expect("create sfn");
            rfs.create_file("/corgos_chk/Long Check File 2026.bin")
                .expect("create lfn");
            let big: Vec<u8> = (0..1_048_576usize).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
            assert_eq!(rfs.write_file("/corgos_chk/_u0.bin", 0, &big).unwrap(), big.len());
            assert_eq!(
                rfs.write_file("/corgos_chk/Long Check File 2026.bin", 0, &big[..65536])
                    .unwrap(),
                65536
            );
            let mut rb = vec![0u8; big.len()];
            assert_eq!(rfs.read_file("/corgos_chk/_u0.bin", 0, &mut rb).unwrap(), big.len());
            assert_eq!(rb, big);
            rfs.unlink("/corgos_chk/_u0.bin").expect("unlink sfn");
            rfs.unlink("/corgos_chk/Long Check File 2026.bin")
                .expect("unlink lfn");
            rfs.rmdir("/corgos_chk").expect("rmdir");
            rfs.device().flush_all().expect("flush real img");
            drop(rfs);
            let g = shared.lock();
            let mut out = Vec::with_capacity(raw.len());
            for b in g.iter() {
                out.extend_from_slice(b);
            }
            std::fs::write(&path, &out[..raw.len()]).expect("write back img");
        }
    }
}
