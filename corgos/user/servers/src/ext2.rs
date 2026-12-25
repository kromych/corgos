//! Userspace `blkdevd` IPC adapter implementing `corgos_fs::BlockDevice` for ext2/ext3/ext4.
//!
//! Uses a single persistent 4 KiB shared-memory page to transfer one filesystem block
//! per `BlkRead`/`BlkWrite` IPC, wrapped in `CachedBlockDev` whose cache size scales
//! with total system RAM (8 MiB, 32 MiB, or 128 MiB).

use corgos_abi::cap::{CapId, CAP_SELF_ASPACE};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::{BlkBatchRun, PosixOp, EIO, ENOSYS};
use corgos_abi::vm::VmPerms;
use corgos_fs::fat32::Fat32Bpb;
use corgos_fs::ntfs::NtfsBpb;
use corgos_fs::{BlockDevice, CachedBlockDev, ExtFs, Fat32Fs, NtfsFs, BLOCK_SIZE, MAX_BATCH_BLOCKS};
use libcorgo::{heap, sys};

const SECTORS_PER_BLOCK: u64 = (BLOCK_SIZE / 512) as u64;
const IPC_SHM_PAGES: usize = MAX_BATCH_BLOCKS + 1; // 1 header page + MAX_BATCH_BLOCKS payload pages
const IPC_BUF_BYTES: usize = IPC_SHM_PAGES * BLOCK_SIZE;
/// Default 8 MiB block cache for small CI VMs; scales up to 256 MiB on >= 4 GiB hosts.
const VFSD_CACHE_BLOCKS_SMALL: usize = 2048;
const VFSD_CACHE_BLOCKS_MEDIUM: usize = 8192;
const VFSD_CACHE_BLOCKS_LARGE: usize = 32768;
const VFSD_CACHE_BLOCKS_XLARGE: usize = 65536;

pub struct BlkIpcDevice {
    blk_ep: CapId,
    dev_idx: u64,
    shm_cap: CapId,
    shm_va: u64,
    part_start_sector: u64,
    total_blocks: u64,
    supports_write_batch: bool,
}

impl Drop for BlkIpcDevice {
    fn drop(&mut self) {
        if self.shm_va != 0 {
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.shm_va, IPC_SHM_PAGES as u64);
        }
        if self.shm_cap != 0 {
            let _ = sys::cap_delete(self.shm_cap);
        }
    }
}

/// Probe LBA 1 (`EFI PART`) for a GPT Linux/CorgOS ext2 root partition (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`),
/// verifying the ext2 magic (`0xEF53`) at `first_lba + 2`. Returns `(first_lba, sector_count)`.
fn probe_gpt_ext2_partition(
    blk_ep: CapId,
    dev_idx: u64,
    shm_cap: CapId,
    shm_va: u64,
    disk_sectors: u64,
) -> Option<(u64, u64)> {
    const LINUX_FS_GUID: [u8; 16] = [
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D,
        0xE4,
    ];
    let read_secs = |lba: u64, cnt: u64| -> bool {
        let mut req = IpcMsg {
            tag: PosixOp::BlkRead as u64,
            ..IpcMsg::default()
        };
        req.words[0] = lba;
        req.words[1] = cnt;
        req.words[2] = dev_idx;
        req.caps[0] = shm_cap;
        req.cap_count = 1;
        crate::ipc_call_resilient(blk_ep, &req).is_ok_and(|r| (r.words[0] as i64) >= 0)
    };

    if disk_sectors < 64 {
        return None;
    }
    let mut candidates = alloc::vec::Vec::new();
    if read_secs(1, 1) {
        // SAFETY: `shm_va` maps `IPC_BUF_BYTES >= 4096` RW owned exclusively by `BlkIpcDevice::connect_dev`.
        let hdr = unsafe { core::slice::from_raw_parts(shm_va as *const u8, 512) };
        if &hdr[0..8] == b"EFI PART" {
            let part_lba = u64::from_le_bytes(hdr[72..80].try_into().ok()?);
            let num_parts = u32::from_le_bytes(hdr[80..84].try_into().ok()?).min(32) as usize;
            let entry_sz = u32::from_le_bytes(hdr[84..88].try_into().ok()?) as usize;
            if (128..=512).contains(&entry_sz) && part_lba > 0 && part_lba + 8 < disk_sectors {
                let table_secs = (num_parts * entry_sz).div_ceil(512).min(32) as u64;
                if read_secs(part_lba, table_secs) {
                    // SAFETY: `shm_va` maps `IPC_BUF_BYTES >= table_secs * 512` RW.
                    let table = unsafe {
                        core::slice::from_raw_parts(shm_va as *const u8, (table_secs as usize) * 512)
                    };
                    for i in 0..num_parts {
                        let off = i * entry_sz;
                        if off + 128 > table.len() {
                            break;
                        }
                        let ent = &table[off..off + 128];
                        if ent[0..16] != LINUX_FS_GUID {
                            continue;
                        }
                        let first_lba = u64::from_le_bytes(ent[32..40].try_into().ok()?);
                        let last_lba = u64::from_le_bytes(ent[40..48].try_into().ok()?);
                        if first_lba >= 34 && last_lba > first_lba + 16 && last_lba < disk_sectors {
                            candidates.push((first_lba, last_lba - first_lba + 1));
                        }
                    }
                }
            }
        }
    }
    if candidates.is_empty() && read_secs(0, 1) {
        // Fallback: check MBR primary partition table (Linux type 0x83).
        // SAFETY: `shm_va` maps `IPC_BUF_BYTES >= 512` RW.
        let mbr = unsafe { core::slice::from_raw_parts(shm_va as *const u8, 512) };
        if mbr[510] == 0x55 && mbr[511] == 0xAA {
            for p in 0..4usize {
                let off = 446 + p * 16;
                let ptype = mbr[off + 4];
                if ptype == 0x83 {
                    let start = u32::from_le_bytes([
                        mbr[off + 8],
                        mbr[off + 9],
                        mbr[off + 10],
                        mbr[off + 11],
                    ]) as u64;
                    let cnt = u32::from_le_bytes([
                        mbr[off + 12],
                        mbr[off + 13],
                        mbr[off + 14],
                        mbr[off + 15],
                    ]) as u64;
                    if start > 0 && cnt > 16 && start + cnt <= disk_sectors {
                        candidates.push((start, cnt));
                    }
                }
            }
        }
    }
    for (first_lba, part_secs) in candidates {
        if read_secs(first_lba + 2, 2) {
            // SAFETY: `shm_va` maps at least 1024 bytes holding the ext2 superblock at `first_lba + 2`.
            let sb = unsafe { core::slice::from_raw_parts(shm_va as *const u8, 1024) };
            let magic = u16::from_le_bytes([sb[56], sb[57]]);
            if magic == 0xEF53 {
                return Some((first_lba, part_secs));
            }
        }
    }
    None
}

/// Probe GPT Microsoft Basic Data (`EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`), MBR FAT32
/// (`0x0B`/`0x0C`/`0x0E`/`0x06`), or superfloppy LBA 0 for a valid FAT32 volume.
fn probe_fat32_partition(
    blk_ep: CapId,
    dev_idx: u64,
    shm_cap: CapId,
    shm_va: u64,
    disk_sectors: u64,
) -> Option<(u64, u64)> {
    const MS_BASIC_DATA_GUID: [u8; 16] = [
        0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
        0xC7,
    ];
    let read_secs = |lba: u64, cnt: u64| -> bool {
        let mut req = IpcMsg {
            tag: PosixOp::BlkRead as u64,
            ..IpcMsg::default()
        };
        req.words[0] = lba;
        req.words[1] = cnt;
        req.words[2] = dev_idx;
        req.caps[0] = shm_cap;
        req.cap_count = 1;
        crate::ipc_call_resilient(blk_ep, &req).is_ok_and(|r| (r.words[0] as i64) >= 0)
    };
    if disk_sectors < 65600 {
        return None;
    }
    let mut candidates = alloc::vec::Vec::new();
    // 1. Check GPT partition table at LBA 1.
    if read_secs(1, 1) {
        // SAFETY: `shm_va` maps `IPC_BUF_BYTES >= 512` RW.
        let hdr = unsafe { core::slice::from_raw_parts(shm_va as *const u8, 512) };
        if &hdr[0..8] == b"EFI PART" {
            let part_lba = u64::from_le_bytes(hdr[72..80].try_into().ok()?);
            let num_parts = u32::from_le_bytes(hdr[80..84].try_into().ok()?).min(32) as usize;
            let entry_sz = u32::from_le_bytes(hdr[84..88].try_into().ok()?) as usize;
            if (128..=512).contains(&entry_sz) && part_lba > 0 && part_lba + 8 < disk_sectors {
                let table_secs = (num_parts * entry_sz).div_ceil(512).min(32) as u64;
                if read_secs(part_lba, table_secs) {
                    // SAFETY: `shm_va` maps `IPC_BUF_BYTES >= table_secs * 512` RW.
                    let table = unsafe {
                        core::slice::from_raw_parts(shm_va as *const u8, (table_secs as usize) * 512)
                    };
                    for i in 0..num_parts {
                        let off = i * entry_sz;
                        if off + 128 > table.len() {
                            break;
                        }
                        let ent = &table[off..off + 128];
                        if ent[0..16] != MS_BASIC_DATA_GUID {
                            continue;
                        }
                        let first_lba = u64::from_le_bytes(ent[32..40].try_into().ok()?);
                        let last_lba = u64::from_le_bytes(ent[40..48].try_into().ok()?);
                        if first_lba >= 34 && last_lba > first_lba + 65525 && last_lba < disk_sectors
                        {
                            candidates.push((first_lba, last_lba - first_lba + 1));
                        }
                    }
                }
            }
        }
    }
    // 2. Check MBR primary partition table (FAT32 / LBA types 0x0B, 0x0C, 0x0E, 0x06).
    if candidates.is_empty() && read_secs(0, 1) {
        // SAFETY: `shm_va` maps `IPC_BUF_BYTES >= 512` RW.
        let mbr = unsafe { core::slice::from_raw_parts(shm_va as *const u8, 512) };
        if mbr[510] == 0x55 && mbr[511] == 0xAA {
            for p in 0..4usize {
                let off = 446 + p * 16;
                let ptype = mbr[off + 4];
                if matches!(ptype, 0x0B | 0x0C | 0x0E | 0x06) {
                    let start = u32::from_le_bytes([
                        mbr[off + 8],
                        mbr[off + 9],
                        mbr[off + 10],
                        mbr[off + 11],
                    ]) as u64;
                    let cnt = u32::from_le_bytes([
                        mbr[off + 12],
                        mbr[off + 13],
                        mbr[off + 14],
                        mbr[off + 15],
                    ]) as u64;
                    if start > 0 && cnt > 65525 && start + cnt <= disk_sectors {
                        candidates.push((start, cnt));
                    }
                }
            }
        }
    }
    // 3. Superfloppy fallback (FAT32 volume starting directly at LBA 0).
    candidates.push((0, disk_sectors));

    for (first_lba, part_secs) in candidates {
        if read_secs(first_lba, 1) {
            let mut sec0 = [0u8; 512];
            // SAFETY: `shm_va` maps `IPC_BUF_BYTES >= 512` RW.
            unsafe {
                core::ptr::copy_nonoverlapping(shm_va as *const u8, sec0.as_mut_ptr(), 512);
            }
            if Fat32Bpb::parse(&sec0).is_ok() {
                return Some((first_lba, part_secs));
            }
        }
    }
    None
}

/// Probe GPT Microsoft Basic Data (`EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`), MBR NTFS
/// (`0x07`), or raw LBA 0 for a valid NTFS volume (`"NTFS    "` OEM signature).
fn probe_ntfs_partition(
    blk_ep: CapId,
    dev_idx: u64,
    shm_cap: CapId,
    shm_va: u64,
    disk_sectors: u64,
) -> Option<(u64, u64)> {
    const MS_BASIC_DATA_GUID: [u8; 16] = [
        0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
        0xC7,
    ];
    let read_secs = |lba: u64, cnt: u64| -> bool {
        let mut req = IpcMsg {
            tag: PosixOp::BlkRead as u64,
            ..IpcMsg::default()
        };
        req.words[0] = lba;
        req.words[1] = cnt;
        req.words[2] = dev_idx;
        req.caps[0] = shm_cap;
        req.cap_count = 1;
        crate::ipc_call_resilient(blk_ep, &req).is_ok_and(|r| (r.words[0] as i64) >= 0)
    };
    if disk_sectors < 128 {
        return None;
    }
    let mut candidates = alloc::vec::Vec::new();
    if read_secs(1, 1) {
        // SAFETY: `shm_va` maps `IPC_BUF_BYTES >= 512` RW.
        let hdr = unsafe { core::slice::from_raw_parts(shm_va as *const u8, 512) };
        if &hdr[0..8] == b"EFI PART" {
            let part_lba = u64::from_le_bytes(hdr[72..80].try_into().ok()?);
            let num_parts = u32::from_le_bytes(hdr[80..84].try_into().ok()?).min(32) as usize;
            let entry_sz = u32::from_le_bytes(hdr[84..88].try_into().ok()?) as usize;
            if (128..=512).contains(&entry_sz) && part_lba > 0 && part_lba + 8 < disk_sectors {
                let table_secs = (num_parts * entry_sz).div_ceil(512).min(32) as u64;
                if read_secs(part_lba, table_secs) {
                    // SAFETY: `shm_va` maps `IPC_BUF_BYTES >= table_secs * 512` RW.
                    let table = unsafe {
                        core::slice::from_raw_parts(shm_va as *const u8, (table_secs as usize) * 512)
                    };
                    for i in 0..num_parts {
                        let off = i * entry_sz;
                        if off + 128 > table.len() {
                            break;
                        }
                        let ent = &table[off..off + 128];
                        if ent[0..16] != MS_BASIC_DATA_GUID {
                            continue;
                        }
                        let first_lba = u64::from_le_bytes(ent[32..40].try_into().ok()?);
                        let last_lba = u64::from_le_bytes(ent[40..48].try_into().ok()?);
                        if first_lba >= 34 && last_lba > first_lba + 64 && last_lba < disk_sectors {
                            candidates.push((first_lba, last_lba - first_lba + 1));
                        }
                    }
                }
            }
        }
    }
    if candidates.is_empty() && read_secs(0, 1) {
        // SAFETY: `shm_va` maps `IPC_BUF_BYTES >= 512` RW.
        let mbr = unsafe { core::slice::from_raw_parts(shm_va as *const u8, 512) };
        if mbr[510] == 0x55 && mbr[511] == 0xAA {
            for p in 0..4usize {
                let off = 446 + p * 16;
                if mbr[off + 4] == 0x07 {
                    let start = u32::from_le_bytes([
                        mbr[off + 8],
                        mbr[off + 9],
                        mbr[off + 10],
                        mbr[off + 11],
                    ]) as u64;
                    let cnt = u32::from_le_bytes([
                        mbr[off + 12],
                        mbr[off + 13],
                        mbr[off + 14],
                        mbr[off + 15],
                    ]) as u64;
                    if start > 0 && cnt > 64 && start + cnt <= disk_sectors {
                        candidates.push((start, cnt));
                    }
                }
            }
        }
    }
    candidates.push((0, disk_sectors));

    for (first_lba, part_secs) in candidates {
        if read_secs(first_lba, 1) {
            let mut sec0 = [0u8; 512];
            // SAFETY: `shm_va` maps `IPC_BUF_BYTES >= 512` RW.
            unsafe {
                core::ptr::copy_nonoverlapping(shm_va as *const u8, sec0.as_mut_ptr(), 512);
            }
            if NtfsBpb::parse(&sec0).is_ok() {
                return Some((first_lba, part_secs));
            }
        }
    }
    None
}

type PartProbeFn = fn(CapId, u64, CapId, u64, u64) -> Option<(u64, u64)>;

impl BlkIpcDevice {
    pub fn connect(blk_ep: CapId) -> Option<Self> {
        Self::connect_dev(blk_ep, 0)
    }

    fn connect_with_range(
        blk_ep: CapId,
        dev_idx: u64,
        probe: PartProbeFn,
        fallback_raw: bool,
    ) -> Option<Self> {
        let (shm_cap, _) = sys::frame_alloc(IPC_SHM_PAGES).ok()?;
        let shm_va = heap::reserve_va_range(IPC_BUF_BYTES as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            shm_cap,
            shm_va,
            VmPerms::READ | VmPerms::WRITE,
            IPC_SHM_PAGES as u64,
        )
        .is_err()
        {
            let _ = sys::cap_delete(shm_cap);
            return None;
        }
        let mut info_req = IpcMsg {
            tag: PosixOp::BlkInfo as u64,
            ..IpcMsg::default()
        };
        info_req.words[0] = dev_idx;
        let Some(info_rep) = crate::ipc_call_resilient(blk_ep, &info_req).ok() else {
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, shm_va, IPC_SHM_PAGES as u64);
            let _ = sys::cap_delete(shm_cap);
            return None;
        };
        let sectors = info_rep.words[0];
        if sectors < 16 {
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, shm_va, IPC_SHM_PAGES as u64);
            let _ = sys::cap_delete(shm_cap);
            return None;
        }
        let range = probe(blk_ep, dev_idx, shm_cap, shm_va, sectors)
            .or(if fallback_raw { Some((0, sectors)) } else { None });
        let Some((part_start_sector, eff_sectors)) = range else {
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, shm_va, IPC_SHM_PAGES as u64);
            let _ = sys::cap_delete(shm_cap);
            return None;
        };
        Some(Self {
            blk_ep,
            dev_idx,
            shm_cap,
            shm_va,
            part_start_sector,
            total_blocks: eff_sectors / SECTORS_PER_BLOCK,
            supports_write_batch: true,
        })
    }

    pub fn connect_dev(blk_ep: CapId, dev_idx: u64) -> Option<Self> {
        Self::connect_with_range(blk_ep, dev_idx, probe_gpt_ext2_partition, true)
    }

    pub fn connect_fat_dev(blk_ep: CapId, dev_idx: u64) -> Option<Self> {
        Self::connect_with_range(blk_ep, dev_idx, probe_fat32_partition, false)
    }

    pub fn connect_ntfs_dev(blk_ep: CapId, dev_idx: u64) -> Option<Self> {
        Self::connect_with_range(blk_ep, dev_idx, probe_ntfs_partition, false)
    }

    pub fn connect_raw_dev(blk_ep: CapId, dev_idx: u64) -> Option<Self> {
        Self::connect_with_range(blk_ep, dev_idx, |_, _, _, _, _| None, true)
    }
}

impl BlockDevice for BlkIpcDevice {
    fn block_count(&self) -> u64 {
        self.total_blocks
    }

    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        self.read_blocks(blk_num, core::slice::from_mut(dst))
    }

    fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        self.write_blocks(blk_num, core::slice::from_ref(src))
    }

    fn read_blocks(&self, start_blk: u32, dst: &mut [[u8; BLOCK_SIZE]]) -> Result<(), i32> {
        let mut done = 0usize;
        while done < dst.len() {
            let batch = (dst.len() - done).min(MAX_BATCH_BLOCKS);
            let mut req = IpcMsg {
                tag: PosixOp::BlkRead as u64,
                ..IpcMsg::default()
            };
            req.words[0] =
                self.part_start_sector + (start_blk as u64 + done as u64) * SECTORS_PER_BLOCK;
            req.words[1] = (batch as u64) * SECTORS_PER_BLOCK;
            req.words[2] = self.dev_idx;
            req.caps[0] = self.shm_cap;
            req.cap_count = 1;
            let rep = crate::ipc_call_resilient(self.blk_ep, &req).map_err(|_| -EIO)?;
            let got = rep.words[0] as i64;
            if got < 0 {
                return Err(got as i32);
            }
            let xfer_blks = ((got as usize) / BLOCK_SIZE).clamp(1, batch);
            let xfer_bytes = xfer_blks * BLOCK_SIZE;
            // SAFETY: `self.shm_va` maps `self.shm_cap` RW for `IPC_BUF_BYTES >= xfer_bytes` owned exclusively by `self`.
            let shm_slice =
                unsafe { core::slice::from_raw_parts(self.shm_va as *const u8, xfer_bytes) };
            for (i, blk) in dst[done..done + xfer_blks].iter_mut().enumerate() {
                blk.copy_from_slice(&shm_slice[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
            }
            done += xfer_blks;
        }
        Ok(())
    }

    fn write_blocks(&mut self, start_blk: u32, blocks: &[[u8; BLOCK_SIZE]]) -> Result<(), i32> {
        let mut done = 0usize;
        while done < blocks.len() {
            let batch = (blocks.len() - done).min(MAX_BATCH_BLOCKS);
            let bytes = batch * BLOCK_SIZE;
            // SAFETY: `self.shm_va` maps `self.shm_cap` RW for `IPC_BUF_BYTES >= bytes` owned exclusively by `self`.
            let shm_slice =
                unsafe { core::slice::from_raw_parts_mut(self.shm_va as *mut u8, bytes) };
            for (i, blk) in blocks[done..done + batch].iter().enumerate() {
                shm_slice[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(blk);
            }
            let mut req = IpcMsg {
                tag: PosixOp::BlkWrite as u64,
                ..IpcMsg::default()
            };
            req.words[0] =
                self.part_start_sector + (start_blk as u64 + done as u64) * SECTORS_PER_BLOCK;
            req.words[1] = (batch as u64) * SECTORS_PER_BLOCK;
            req.words[2] = self.dev_idx;
            req.caps[0] = self.shm_cap;
            req.cap_count = 1;
            let rep = crate::ipc_call_resilient(self.blk_ep, &req).map_err(|_| -EIO)?;
            let got = rep.words[0] as i64;
            if got < 0 {
                return Err(got as i32);
            }
            let xfer_blks = ((got as usize) / BLOCK_SIZE).clamp(1, batch);
            done += xfer_blks;
        }
        Ok(())
    }

    fn write_block_runs(
        &mut self,
        runs: &[(u32, usize)],
        blocks: &[[u8; BLOCK_SIZE]],
    ) -> Result<(), i32> {
        if runs.is_empty() {
            return Ok(());
        }
        if runs.len() == 1 || !self.supports_write_batch || blocks.len() > MAX_BATCH_BLOCKS {
            let mut off = 0usize;
            for &(start_blk, cnt) in runs {
                self.write_blocks(start_blk, &blocks[off..off + cnt])?;
                off += cnt;
            }
            return Ok(());
        }
        let run_cnt = runs.len().min(16);
        let total_blks = blocks.len();
        let data_bytes = total_blks * BLOCK_SIZE;
        // Pack `BlkBatchRun` descriptors in page 0 and contiguous block payloads starting at page 1.
        // SAFETY: `self.shm_va` maps `IPC_SHM_PAGES` (1 header + `MAX_BATCH_BLOCKS` payload) RW exclusively owned by `self`.
        unsafe {
            let hdr_ptr = self.shm_va as *mut BlkBatchRun;
            let mut off_blks = 0usize;
            for (i, &(start_blk, cnt)) in runs.iter().take(run_cnt).enumerate() {
                core::ptr::write_unaligned(
                    hdr_ptr.add(i),
                    BlkBatchRun {
                        rel_lba: self.part_start_sector + (start_blk as u64) * SECTORS_PER_BLOCK,
                        sector_count: (cnt as u32) * (SECTORS_PER_BLOCK as u32),
                        byte_offset: (off_blks * BLOCK_SIZE) as u32,
                    },
                );
                off_blks += cnt;
            }
            let payload_base = (self.shm_va + BLOCK_SIZE as u64) as *mut u8;
            for (i, blk) in blocks.iter().enumerate() {
                core::ptr::copy_nonoverlapping(blk.as_ptr(), payload_base.add(i * BLOCK_SIZE), BLOCK_SIZE);
            }
        }
        let mut req = IpcMsg {
            tag: PosixOp::BlkWriteBatch as u64,
            ..IpcMsg::default()
        };
        req.words[0] = run_cnt as u64;
        req.words[1] = data_bytes as u64;
        req.words[2] = self.dev_idx;
        req.caps[0] = self.shm_cap;
        req.cap_count = 1;
        let rep = crate::ipc_call_resilient(self.blk_ep, &req).map_err(|_| -EIO)?;
        let got = rep.words[0] as i64;
        if got == -(ENOSYS as i64) {
            self.supports_write_batch = false;
            let mut off = 0usize;
            for &(start_blk, cnt) in runs {
                self.write_blocks(start_blk, &blocks[off..off + cnt])?;
                off += cnt;
            }
            return Ok(());
        }
        if got < 0 {
            return Err(got as i32);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), i32> {
        let mut req = IpcMsg {
            tag: PosixOp::BlkFlush as u64,
            ..IpcMsg::default()
        };
        req.words[0] = self.dev_idx;
        match crate::ipc_call_resilient(self.blk_ep, &req) {
            Ok(rep) => {
                let rv = rep.words[0] as i64;
                if rv < 0 && rv as i32 != -corgos_abi::posix::ENOSYS {
                    Err(rv as i32)
                } else {
                    Ok(())
                }
            }
            Err(_) => Err(-EIO),
        }
    }
}

pub type Ext2Fs = ExtFs<CachedBlockDev<BlkIpcDevice>>;
pub type FatFs = Fat32Fs<CachedBlockDev<BlkIpcDevice>>;
pub type NtfsVolume = NtfsFs<CachedBlockDev<BlkIpcDevice>>;

fn choose_cache_blocks() -> usize {
    let ram_mib = sys::sysinfo().map_or(256, |i| i.total_ram_bytes / (1024 * 1024));
    if ram_mib >= 4096 {
        VFSD_CACHE_BLOCKS_XLARGE
    } else if ram_mib >= 1024 {
        VFSD_CACHE_BLOCKS_LARGE
    } else if ram_mib >= 512 {
        VFSD_CACHE_BLOCKS_MEDIUM
    } else {
        VFSD_CACHE_BLOCKS_SMALL
    }
}

pub fn mount_ipc_ext(blk_ep: CapId) -> Option<Ext2Fs> {
    mount_ipc_ext_dev(blk_ep, 0)
}

pub fn mount_ipc_ext_dev(blk_ep: CapId, dev_idx: u64) -> Option<Ext2Fs> {
    let dev = BlkIpcDevice::connect_dev(blk_ep, dev_idx)?;
    let cached = CachedBlockDev::new(dev, choose_cache_blocks());
    ExtFs::mount(cached).ok()
}

pub fn mount_ipc_fat_dev(blk_ep: CapId, dev_idx: u64) -> Option<FatFs> {
    let dev = BlkIpcDevice::connect_fat_dev(blk_ep, dev_idx)?;
    let cached = CachedBlockDev::new(dev, choose_cache_blocks());
    Fat32Fs::mount(cached).ok()
}

pub fn mount_ipc_ntfs_dev(blk_ep: CapId, dev_idx: u64) -> Option<NtfsVolume> {
    let dev = BlkIpcDevice::connect_ntfs_dev(blk_ep, dev_idx)?;
    let cached = CachedBlockDev::new(dev, choose_cache_blocks());
    NtfsFs::mount(cached).ok()
}

pub fn open_ipc_cached_raw_dev(blk_ep: CapId, dev_idx: u64) -> Option<CachedBlockDev<BlkIpcDevice>> {
    let dev = BlkIpcDevice::connect_raw_dev(blk_ep, dev_idx)?;
    Some(CachedBlockDev::new(dev, choose_cache_blocks().min(4096)))
}
