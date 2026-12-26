//! Read-only OS/2 HPFS filesystem reader (`#![forbid(unsafe_code)]`, `no_std + alloc`).
//!
//! Parses the HPFS Superblock at sector 16 (`0xF995E849` / `0xFA53E9C5`), Fnode (`0xF7E40AAE`),
//! 2048-byte Directory B-Tree nodes (`DNODE`, `0x77E40AAE`), and File/Anode (`0x37E40AAE`)
//! extent B+trees over any [`BlockDevice`].
//!
//! Limitations: strictly read-only; ignores Extended Attributes (EAs) and OS/2 ACLs.

#![forbid(unsafe_code)]

use crate::{BlockDevice, BLOCK_SIZE};
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{PosixStat, EINVAL, EIO, EISDIR, ENOENT, ENOTDIR, S_IFDIR, S_IFREG};

const HPFS_SB_SECTOR: u32 = 16;
const HPFS_SB_MAGIC1: u32 = 0xF995_E849;
const HPFS_SB_MAGIC2: u32 = 0xFA53_E9C5;
const HPFS_FNODE_MAGIC: u32 = 0xF7E4_0AAE;
const HPFS_DNODE_MAGIC: u32 = 0x77E4_0AAE;
const HPFS_ANODE_MAGIC: u32 = 0x37E4_0AAE;

const DIRENT_FIRST: u8 = 0x01;
const DIRENT_BTREE_DOWN: u8 = 0x04;
const DIRENT_LAST: u8 = 0x08;
const DIRENT_FLAG2_DIR: u8 = 0x10;
const BPLUS_INTERNAL: u8 = 0x80;

const MAX_TREE_DEPTH: usize = 16;
const MAX_VISITED_NODES: usize = 4096;

#[inline]
fn r_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

#[inline]
fn r_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

/// Validated OS/2 HPFS Superblock parsed from sector 16 (`byte offset 0x2000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HpfsSuperblock {
    pub root_fnode: u32,
    pub total_sectors: u32,
}

impl HpfsSuperblock {
    pub fn parse(sec16: &[u8]) -> Result<Self, i32> {
        if sec16.len() < 512 {
            return Err(-EINVAL);
        }
        let m1 = r_u32(sec16, 0).ok_or(-EINVAL)?;
        let m2 = r_u32(sec16, 4).ok_or(-EINVAL)?;
        if m1 != HPFS_SB_MAGIC1 || m2 != HPFS_SB_MAGIC2 {
            return Err(-EINVAL);
        }
        let root_fnode = r_u32(sec16, 12).ok_or(-EINVAL)?;
        let total_sectors = r_u32(sec16, 16).ok_or(-EINVAL)?;
        if root_fnode == 0 || total_sectors < 32 || root_fnode >= total_sectors {
            return Err(-EINVAL);
        }
        Ok(Self {
            root_fnode,
            total_sectors,
        })
    }
}

#[derive(Debug, Clone)]
struct HpfsDirent {
    name: String,
    fnode_sec: u32,
    file_size: u32,
    is_dir: bool,
    mtime: i64,
    atime: i64,
    ctime: i64,
}

/// Read-only OS/2 HPFS reader over any 4 KiB [`BlockDevice`].
pub struct HpfsFs<D: BlockDevice> {
    dev: D,
    sb: HpfsSuperblock,
}

impl<D: BlockDevice> HpfsFs<D> {
    pub fn mount(dev: D) -> Result<Self, i32> {
        let mut blk2 = [0u8; BLOCK_SIZE];
        // Sector 16 sits at the start of 4 KiB block 2 (`16 * 512 = 8192 = 2 * 4096`).
        dev.read_block(HPFS_SB_SECTOR / 8, &mut blk2)?;
        let sb = HpfsSuperblock::parse(&blk2[..512])?;
        Ok(Self { dev, sb })
    }

    pub fn superblock(&self) -> HpfsSuperblock {
        self.sb
    }

    pub fn device(&self) -> &D {
        &self.dev
    }

    fn read_sector(&self, sec: u32, dst: &mut [u8; 512]) -> Result<(), i32> {
        if sec >= self.sb.total_sectors {
            return Err(-EIO);
        }
        let bno = sec / 8;
        let off = ((sec % 8) as usize) * 512;
        let mut blk = [0u8; BLOCK_SIZE];
        self.dev.read_block(bno, &mut blk)?;
        dst.copy_from_slice(&blk[off..off + 512]);
        Ok(())
    }

    fn read_dnode(&self, sec: u32) -> Result<[u8; 2048], i32> {
        let mut out = [0u8; 2048];
        for i in 0..4u32 {
            let mut s = [0u8; 512];
            self.read_sector(sec.checked_add(i).ok_or(-EIO)?, &mut s)?;
            out[(i as usize) * 512..(i as usize + 1) * 512].copy_from_slice(&s);
        }
        if r_u32(&out, 0) != Some(HPFS_DNODE_MAGIC) {
            return Err(-EIO);
        }
        Ok(out)
    }

    fn dir_root_dnode(&self, fnode_sec: u32) -> Result<u32, i32> {
        let mut fn_sec = [0u8; 512];
        self.read_sector(fnode_sec, &mut fn_sec)?;
        if r_u32(&fn_sec, 0) != Some(HPFS_FNODE_MAGIC) {
            return Err(-EIO);
        }
        if (fn_sec[0x36] & 1) == 0 {
            return Err(-ENOTDIR);
        }
        // Directory Fnode stores the root DNODE sector in `u.external[0].disk_secno` at +0x48.
        let dnode = r_u32(&fn_sec, 0x48).ok_or(-EIO)?;
        if dnode == 0 || dnode + 4 > self.sb.total_sectors {
            return Err(-EIO);
        }
        Ok(dnode)
    }

    fn walk_dnode(
        &self,
        dnode_sec: u32,
        depth: usize,
        visited: &mut BTreeSet<u32>,
        out: &mut Vec<HpfsDirent>,
    ) -> Result<(), i32> {
        if depth >= MAX_TREE_DEPTH
            || visited.len() >= MAX_VISITED_NODES
            || !visited.insert(dnode_sec)
        {
            return Err(-EIO);
        }
        let dnode = self.read_dnode(dnode_sec)?;
        let first_free = (r_u32(&dnode, 4).unwrap_or(2048) as usize).min(2048);
        let mut pos = 0x14usize;
        while pos + 32 <= first_free {
            let len = r_u16(&dnode, pos).unwrap_or(0) as usize;
            if len < 32 || pos + len > first_free {
                break;
            }
            let flags = dnode[pos + 2];
            let flag2 = dnode[pos + 3];
            if (flags & DIRENT_BTREE_DOWN) != 0 && len >= 36 {
                let child = r_u32(&dnode, pos + len - 4).unwrap_or(0);
                if child != 0 {
                    self.walk_dnode(child, depth + 1, visited, out)?;
                }
            }
            if (flags & DIRENT_LAST) != 0 {
                break;
            }
            if (flags & DIRENT_FIRST) == 0 {
                let nlen = dnode[pos + 30] as usize;
                if 31 + nlen <= len {
                    let name = String::from_utf8_lossy(&dnode[pos + 31..pos + 31 + nlen]).into_owned();
                    let fnode_sec = r_u32(&dnode, pos + 4).unwrap_or(0);
                    let mtime = r_u32(&dnode, pos + 8).unwrap_or(0) as i64;
                    let file_size = r_u32(&dnode, pos + 12).unwrap_or(0);
                    let atime = r_u32(&dnode, pos + 16).unwrap_or(0) as i64;
                    let ctime = r_u32(&dnode, pos + 20).unwrap_or(0) as i64;
                    if !name.is_empty() && fnode_sec != 0 {
                        out.push(HpfsDirent {
                            name,
                            fnode_sec,
                            file_size,
                            is_dir: (flag2 & DIRENT_FLAG2_DIR) != 0,
                            mtime,
                            atime,
                            ctime,
                        });
                    }
                }
            }
            pos += len;
        }
        Ok(())
    }

    fn list_dir_fnode(&self, fnode_sec: u32) -> Result<Vec<HpfsDirent>, i32> {
        let root_dnode = self.dir_root_dnode(fnode_sec)?;
        let mut visited = BTreeSet::new();
        let mut out = Vec::new();
        self.walk_dnode(root_dnode, 0, &mut visited, &mut out)?;
        Ok(out)
    }

    fn resolve_entry(&self, path: &str) -> Result<HpfsDirent, i32> {
        let comps: Vec<&str> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if comps.is_empty() {
            return Ok(HpfsDirent {
                name: String::from("/"),
                fnode_sec: self.sb.root_fnode,
                file_size: 0,
                is_dir: true,
                mtime: 0,
                atime: 0,
                ctime: 0,
            });
        }
        let mut cur_fnode = self.sb.root_fnode;
        for (idx, &comp) in comps.iter().enumerate() {
            let ents = self.list_dir_fnode(cur_fnode)?;
            let found = ents
                .into_iter()
                .find(|e| e.name.eq_ignore_ascii_case(comp))
                .ok_or(-ENOENT)?;
            if idx + 1 == comps.len() {
                return Ok(found);
            }
            if !found.is_dir {
                return Err(-ENOTDIR);
            }
            cur_fnode = found.fnode_sec;
        }
        Err(-ENOENT)
    }

    fn map_file_sector_in_btree(
        &self,
        sec_buf: &[u8; 512],
        btree_off: usize,
        target_fsec: u32,
        depth: usize,
    ) -> Result<u32, i32> {
        if depth >= MAX_TREE_DEPTH || btree_off + 8 > 512 {
            return Err(-EIO);
        }
        let flags = sec_buf[btree_off];
        let n_used = sec_buf[btree_off + 5] as usize;
        let entries_off = btree_off + 8;
        if (flags & BPLUS_INTERNAL) != 0 {
            let max_ent = (512 - entries_off) / 8;
            let cnt = n_used.min(max_ent);
            for i in 0..cnt {
                let p = entries_off + i * 8;
                let end_fsec = r_u32(sec_buf, p).ok_or(-EIO)?;
                let child_sec = r_u32(sec_buf, p + 4).ok_or(-EIO)?;
                if target_fsec < end_fsec {
                    let mut anode = [0u8; 512];
                    self.read_sector(child_sec, &mut anode)?;
                    if r_u32(&anode, 0) != Some(HPFS_ANODE_MAGIC) {
                        return Err(-EIO);
                    }
                    return self.map_file_sector_in_btree(&anode, 0x0C, target_fsec, depth + 1);
                }
            }
            Err(-EIO)
        } else {
            let max_ent = (512 - entries_off) / 12;
            let cnt = n_used.min(max_ent);
            for i in 0..cnt {
                let p = entries_off + i * 12;
                let file_sec = r_u32(sec_buf, p).ok_or(-EIO)?;
                let run_len = r_u32(sec_buf, p + 4).ok_or(-EIO)?;
                let disk_sec = r_u32(sec_buf, p + 8).ok_or(-EIO)?;
                if target_fsec >= file_sec && target_fsec < file_sec.saturating_add(run_len) {
                    return disk_sec.checked_add(target_fsec - file_sec).ok_or(-EIO);
                }
            }
            Err(-EIO)
        }
    }

    pub fn stat_path(&self, path: &str) -> Result<PosixStat, i32> {
        let e = self.resolve_entry(path)?;
        Ok(PosixStat {
            st_ino: e.fnode_sec as u64,
            st_mode: if e.is_dir { S_IFDIR | 0o555 } else { S_IFREG | 0o444 },
            st_nlink: if e.is_dir { 2 } else { 1 },
            st_size: e.file_size as i64,
            st_blksize: 512,
            st_blocks: (e.file_size as u64).div_ceil(512) as i64,
            st_atime: e.atime,
            st_mtime: e.mtime,
            st_ctime: e.ctime,
            ..PosixStat::default()
        })
    }

    pub fn list_dir(&self, path: &str) -> Result<Vec<(u64, u8, String)>, i32> {
        let e = self.resolve_entry(path)?;
        if !e.is_dir {
            return Err(-ENOTDIR);
        }
        let ents = self.list_dir_fnode(e.fnode_sec)?;
        Ok(ents
            .into_iter()
            .map(|c| (c.fnode_sec as u64, if c.is_dir { 2 } else { 1 }, c.name))
            .collect())
    }

    pub fn read_file(&self, path: &str, offset: usize, dst: &mut [u8]) -> Result<usize, i32> {
        let e = self.resolve_entry(path)?;
        if e.is_dir {
            return Err(-EISDIR);
        }
        let size = e.file_size as usize;
        if offset >= size || dst.is_empty() {
            return Ok(0);
        }
        let mut fnode = [0u8; 512];
        self.read_sector(e.fnode_sec, &mut fnode)?;
        if r_u32(&fnode, 0) != Some(HPFS_FNODE_MAGIC) {
            return Err(-EIO);
        }
        let total = (size - offset).min(dst.len());
        let mut done = 0usize;
        let mut sec_buf = [0u8; 512];
        while done < total {
            let cur_off = offset + done;
            let fsec = (cur_off / 512) as u32;
            let in_sec = cur_off % 512;
            let phys = self.map_file_sector_in_btree(&fnode, 0x38, fsec, 0)?;
            self.read_sector(phys, &mut sec_buf)?;
            let take = (512 - in_sec).min(total - done);
            dst[done..done + take].copy_from_slice(&sec_buf[in_sec..in_sec + take]);
            done += take;
        }
        Ok(total)
    }
}
