//! Userspace `blkdevd` IPC adapter implementing `corgos_fs::BlockDevice` for ext2/ext3/ext4.
//!
//! Each device keeps a shared-memory mapping for the batch header and up to
//! `MAX_BATCH_BLOCKS` filesystem blocks, wrapped in `CachedBlockDev`.

use corgos_abi::cap::{CapId, CAP_SELF_ASPACE};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::{BlkBatchRun, PosixOp, BLK_INFO_BATCH32, EIO, ENOSYS};
use corgos_abi::vm::VmPerms;
use corgos_fs::apfs::ApfsContainerHeader;
use corgos_fs::fat32::Fat32Bpb;
use corgos_fs::hfsplus::HfsPlusHeader;
use corgos_fs::hpfs::HpfsSuperblock;
use corgos_fs::ntfs::NtfsBpb;
use corgos_fs::{
    ApfsFs, BlockDevice, CachedBlockDev, ExtFs, Fat32Fs, HfsPlusFs, HpfsFs, NtfsFs, BLOCK_SIZE,
    MAX_BATCH_BLOCKS,
};
use libcorgo::{heap, sys};

const SECTORS_PER_BLOCK: u64 = (BLOCK_SIZE / 512) as u64;
const IPC_SHM_PAGES: usize = MAX_BATCH_BLOCKS + 1; // 1 header page + MAX_BATCH_BLOCKS payload pages
const IPC_BUF_BYTES: usize = IPC_SHM_PAGES * BLOCK_SIZE;
/// Default 8 MiB block cache for small CI VMs; scales up to 256 MiB on >= 4 GiB hosts.
const VFSD_CACHE_BLOCKS_SMALL: usize = 2048;
const VFSD_CACHE_BLOCKS_MEDIUM: usize = 8192;
const VFSD_CACHE_BLOCKS_LARGE: usize = 32768;
const VFSD_CACHE_BLOCKS_XLARGE: usize = 65536;

/// Drivers can cap a transfer. Only complete blocks represent progress.
fn completed_blocks(bytes: usize, requested: usize) -> Result<usize, i32> {
    if bytes == 0 || !bytes.is_multiple_of(BLOCK_SIZE) || bytes / BLOCK_SIZE > requested {
        return Err(-EIO);
    }
    Ok(bytes / BLOCK_SIZE)
}

pub struct BlkIpcDevice {
    blk_ep: CapId,
    dev_idx: u64,
    shm_cap: CapId,
    shm_va: u64,
    ram_va: u64,
    part_start_sector: u64,
    total_blocks: u64,
    supports_write_batch: bool,
    max_write_runs: usize,
}

impl Drop for BlkIpcDevice {
    fn drop(&mut self) {
        if self.ram_va == 0 {
            if self.shm_va != 0
                && sys::vm_unmap(CAP_SELF_ASPACE, self.shm_va, IPC_SHM_PAGES as u64).is_ok()
            {
                heap::release_va_range(self.shm_va, IPC_BUF_BYTES as u64);
            }
            if self.shm_cap != 0 {
                let _ = sys::cap_delete(self.shm_cap);
            }
        }
    }
}

fn read_probe_sectors(
    blk_ep: CapId,
    dev_idx: u64,
    shm_cap: CapId,
    shm_va: u64,
    lba: u64,
    dst: &mut [u8],
) -> bool {
    if dst.is_empty() || dst.len() > IPC_BUF_BYTES {
        return false;
    }
    let cnt = dst.len().div_ceil(512) as u64;
    let mut req = IpcMsg {
        tag: PosixOp::BlkRead as u64,
        ..IpcMsg::default()
    };
    req.words[0] = lba;
    req.words[1] = cnt;
    req.words[2] = dev_idx;
    req.caps[0] = shm_cap;
    req.cap_count = 1;
    if crate::ipc_call_resilient(blk_ep, &req).is_ok_and(|r| r.words[0] == cnt * 512) {
        // SAFETY: `shm_va` maps `IPC_BUF_BYTES >= dst.len()` RW.
        unsafe {
            core::ptr::copy_nonoverlapping(shm_va as *const u8, dst.as_mut_ptr(), dst.len());
        }
        true
    } else {
        false
    }
}

#[derive(Clone, Copy)]
enum Volume {
    Ext,
    Fat,
    Ntfs,
    HfsPlus,
    Apfs,
    Hpfs,
    Raw,
}

impl Volume {
    /// Explicit mounts accept GPT partitions, MBR primary partitions and
    /// whole-volume media. Boot selection has its own stricter policy.
    fn probe(
        self,
        sectors: u64,
        read: impl Fn(u64, &mut [u8]) -> bool,
    ) -> Option<(u64, u64)> {
        use corgos_fs::gpt::{read_disk_table, CORGOS_SCRATCH_TYPE_GUID, LINUX_FS_TYPE_GUID};
        const BASIC: [u8; 16] = [
            0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
        ];
        const HFS: [u8; 16] = [
            0x00, 0x53, 0x46, 0x48, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
        ];
        const APFS: [u8; 16] = [
            0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
        ];
        let (guids, mbr_types, min_sectors): (&[[u8; 16]], &[u8], u64) = match self {
            Self::Ext => (&[LINUX_FS_TYPE_GUID, CORGOS_SCRATCH_TYPE_GUID], &[0x83], 17),
            Self::Fat => (&[BASIC], &[0x0b, 0x0c, 0x0e, 0x06], 65526),
            Self::Ntfs => (&[BASIC], &[0x07], 65),
            Self::HfsPlus => (&[HFS], &[], 17),
            Self::Apfs => (&[APFS], &[], 17),
            Self::Hpfs => (&[], &[0x07], 32),
            Self::Raw => return Some((0, sectors)),
        };
        let mut candidates = alloc::vec::Vec::new();
        if let Ok(table) = read_disk_table(sectors, &read) {
            for part in table.partitions {
                if guids.contains(&part.type_guid) {
                    candidates.push((part.first_lba, part.last_lba - part.first_lba + 1));
                }
            }
        } else {
            let mut mbr = [0u8; 512];
            if !read(0, &mut mbr) {
                return None;
            }
            if mbr[510..] == [0x55, 0xaa] {
                for ent in mbr[446..510].as_chunks::<16>().0 {
                    // A protective MBR with a damaged GPT is not a raw filesystem.
                    if ent[4] == 0xee {
                        return None;
                    }
                    if mbr_types.contains(&ent[4]) {
                        let start = u32::from_le_bytes(ent[8..12].try_into().ok()?) as u64;
                        let count = u32::from_le_bytes(ent[12..16].try_into().ok()?) as u64;
                        if start > 0 && start + count <= sectors {
                            candidates.push((start, count));
                        }
                    }
                }
            }
            if candidates.is_empty() {
                candidates.push((0, sectors));
            }
        }

        let mut sector = [0u8; 512];
        candidates.into_iter().find(|&(start, count)| {
            if count < min_sectors {
                return false;
            }
            match self {
                Self::Ext => read(start + 2, &mut sector) && sector[56..58] == [0x53, 0xef],
                Self::Fat => read(start, &mut sector) && Fat32Bpb::parse(&sector).is_ok(),
                Self::Ntfs => read(start, &mut sector) && NtfsBpb::parse(&sector).is_ok(),
                Self::HfsPlus => read(start + 2, &mut sector) && HfsPlusHeader::parse(&sector).is_ok(),
                Self::Apfs => {
                    let mut blk = [0u8; BLOCK_SIZE];
                    read(start, &mut blk) && ApfsContainerHeader::parse(&blk).is_ok()
                }
                Self::Hpfs => read(start + 16, &mut sector) && HpfsSuperblock::parse(&sector).is_ok(),
                Self::Raw => unreachable!(),
            }
        })
    }
}

impl BlkIpcDevice {
    /// Cache writeback can coalesce a 256 KiB write and its adjacent indirect
    /// block. Split the entire run before IPC, including the metadata tail.
    fn transfer_blocks(&self, remaining: usize) -> usize {
        let limit = if self.blk_ep == crate::SLOT_BLK_EP {
            corgos_abi::posix::PRIMARY_BLK_MAX_SECTORS / SECTORS_PER_BLOCK as usize
        } else {
            MAX_BATCH_BLOCKS
        };
        remaining.min(limit).min(MAX_BATCH_BLOCKS)
    }

    pub fn connect(blk_ep: CapId) -> Option<Self> {
        Self::connect_dev(blk_ep, 0)
    }

    fn connect_with_range(
        blk_ep: CapId,
        dev_idx: u64,
        volume: Volume,
    ) -> Option<Self> {
        let mut info_req = IpcMsg {
            tag: PosixOp::BlkInfo as u64,
            ..IpcMsg::default()
        };
        info_req.words[0] = dev_idx;
        let info = crate::ipc_call_resilient(blk_ep, &info_req).ok()?;
        let sectors = info.words[0];
        // All partition probes and filesystem LBAs below use 512-byte logical sectors.
        if (sectors as i64) < 16 || info.words[1] as u32 != 512 {
            return None;
        }
        // For hot-pluggable media the reply tag identifies this specific attachment.
        let dev_idx = if blk_ep == crate::SLOT_USB_BLK_EP { info.tag } else { dev_idx };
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
            heap::release_va_range(shm_va, IPC_BUF_BYTES as u64);
            let _ = sys::cap_delete(shm_cap);
            return None;
        }
        let mut dev = Self {
            blk_ep,
            dev_idx,
            shm_cap,
            shm_va,
            ram_va: 0,
            part_start_sector: 0,
            total_blocks: sectors / SECTORS_PER_BLOCK,
            supports_write_batch: true,
            max_write_runs: if blk_ep == crate::SLOT_NVME_EP && info.words[1] & BLK_INFO_BATCH32 != 0 {
                corgos_fs::MAX_BATCH_RUNS
            } else {
                16
            },
        };
        let (start, count) = volume.probe(sectors, |lba, dst| {
            read_probe_sectors(blk_ep, dev_idx, shm_cap, shm_va, lba, dst)
        })?;
        dev.part_start_sector = start;
        dev.total_blocks = count / SECTORS_PER_BLOCK;
        Some(dev)
    }

    /// Construct an in-memory block device backed by a pre-mapped Live ISO ext2 RAM disk.
    pub fn from_ramdisk(ram_va: u64, ram_bytes: usize) -> Option<Self> {
        let total_blocks = (ram_bytes / BLOCK_SIZE) as u64;
        if ram_va == 0 || total_blocks < 16 {
            return None;
        }
        Some(Self {
            blk_ep: 0,
            dev_idx: 0,
            shm_cap: 0,
            shm_va: 0,
            ram_va,
            part_start_sector: 0,
            total_blocks,
            supports_write_batch: false,
            max_write_runs: 16,
        })
    }

    pub fn connect_dev(blk_ep: CapId, dev_idx: u64) -> Option<Self> {
        Self::connect_with_range(blk_ep, dev_idx, Volume::Ext)
    }

    pub fn connect_fat_dev(blk_ep: CapId, dev_idx: u64) -> Option<Self> {
        Self::connect_with_range(blk_ep, dev_idx, Volume::Fat)
    }

    pub fn connect_ntfs_dev(blk_ep: CapId, dev_idx: u64) -> Option<Self> {
        Self::connect_with_range(blk_ep, dev_idx, Volume::Ntfs)
    }

    pub fn connect_hfsplus_dev(blk_ep: CapId, dev_idx: u64) -> Option<Self> {
        Self::connect_with_range(blk_ep, dev_idx, Volume::HfsPlus)
    }

    pub fn connect_apfs_dev(blk_ep: CapId, dev_idx: u64) -> Option<Self> {
        Self::connect_with_range(blk_ep, dev_idx, Volume::Apfs)
    }

    pub fn connect_hpfs_dev(blk_ep: CapId, dev_idx: u64) -> Option<Self> {
        Self::connect_with_range(blk_ep, dev_idx, Volume::Hpfs)
    }

    pub fn connect_raw_dev(blk_ep: CapId, dev_idx: u64) -> Option<Self> {
        Self::connect_with_range(blk_ep, dev_idx, Volume::Raw)
    }
}

impl BlockDevice for BlkIpcDevice {
    fn max_write_runs(&self) -> usize {
        self.max_write_runs
    }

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
        let start = start_blk as u64;
        let end = start.checked_add(dst.len() as u64).ok_or(-EIO)?;
        if end > self.total_blocks {
            return Err(-EIO);
        }
        if self.ram_va != 0 {
            let base = (self.ram_va + start * (BLOCK_SIZE as u64)) as *const u8;
            // SAFETY: `init` mapped `self.total_blocks * BLOCK_SIZE` bytes RW at `self.ram_va` exclusively for `vfsd`, and `end <= self.total_blocks`.
            let src = unsafe { core::slice::from_raw_parts(base, dst.len() * BLOCK_SIZE) };
            for (i, blk) in dst.iter_mut().enumerate() {
                blk.copy_from_slice(&src[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE]);
            }
            return Ok(());
        }
        let mut done = 0usize;
        while done < dst.len() {
            let batch = self.transfer_blocks(dst.len() - done);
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
            let xfer_blks = completed_blocks(got as usize, batch)?;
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
        self.write_many(start_blk, blocks)
    }

    fn write_block_runs(
        &mut self,
        runs: &[(u32, usize)],
        blocks: &[[u8; BLOCK_SIZE]],
    ) -> Result<(), i32> {
        self.write_runs(runs, blocks)
    }

    fn write_cached_runs(
        &mut self,
        runs: &[(u32, usize)],
        pages: &[&[u8; BLOCK_SIZE]],
    ) -> Option<Result<(), i32>> {
        Some(self.write_runs(runs, pages))
    }

    fn flush(&mut self) -> Result<(), i32> {
        if self.ram_va != 0 {
            return Ok(());
        }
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

impl BlkIpcDevice {
    fn write_many<B: core::borrow::Borrow<[u8; BLOCK_SIZE]>>(&mut self, start_blk: u32, blocks: &[B]) -> Result<(), i32> {
        let start = start_blk as u64;
        let end = start.checked_add(blocks.len() as u64).ok_or(-EIO)?;
        if end > self.total_blocks {
            return Err(-EIO);
        }
        if self.ram_va != 0 {
            let base = (self.ram_va + start * (BLOCK_SIZE as u64)) as *mut u8;
            // SAFETY: `init` mapped `self.total_blocks * BLOCK_SIZE` bytes RW at `self.ram_va` exclusively for `vfsd`, and `end <= self.total_blocks`.
            let dst = unsafe { core::slice::from_raw_parts_mut(base, blocks.len() * BLOCK_SIZE) };
            for (i, blk) in blocks.iter().enumerate() {
                dst[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(blk.borrow());
            }
            return Ok(());
        }
        let mut done = 0usize;
        while done < blocks.len() {
            let batch = self.transfer_blocks(blocks.len() - done);
            let bytes = batch * BLOCK_SIZE;
            // SAFETY: `self.shm_va` maps `self.shm_cap` RW for `IPC_BUF_BYTES >= bytes` owned exclusively by `self`.
            let shm_slice =
                unsafe { core::slice::from_raw_parts_mut(self.shm_va as *mut u8, bytes) };
            for (i, blk) in blocks[done..done + batch].iter().enumerate() {
                shm_slice[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE].copy_from_slice(blk.borrow());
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
            let xfer_blks = completed_blocks(got as usize, batch)?;
            done += xfer_blks;
        }
        Ok(())
    }

    fn write_runs<B: core::borrow::Borrow<[u8; BLOCK_SIZE]>>(
        &mut self,
        runs: &[(u32, usize)],
        blocks: &[B],
    ) -> Result<(), i32> {
        let mut remaining = blocks.len();
        for &(start, count) in runs {
            remaining = remaining.checked_sub(count).ok_or(-EIO)?;
            if count == 0 || (start as u64).saturating_add(count as u64) > self.total_blocks {
                return Err(-EIO);
            }
        }
        if remaining != 0 {
            return Err(-EIO);
        }
        if runs.is_empty() {
            return Ok(());
        }
        if runs.len() == 1 || runs.len() > self.max_write_runs || !self.supports_write_batch || blocks.len() > MAX_BATCH_BLOCKS {
            let mut off = 0usize;
            for &(start_blk, cnt) in runs {
                self.write_many(start_blk, &blocks[off..off + cnt])?;
                off += cnt;
            }
            return Ok(());
        }
        let run_cnt = runs.len();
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
                core::ptr::copy_nonoverlapping(blk.borrow().as_ptr(), payload_base.add(i * BLOCK_SIZE), BLOCK_SIZE);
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
                self.write_many(start_blk, &blocks[off..off + cnt])?;
                off += cnt;
            }
            return Ok(());
        }
        if got < 0 {
            return Err(got as i32);
        }
        if got as usize != data_bytes {
            return Err(-EIO);
        }
        Ok(())
    }
}

pub type Ext2Fs = ExtFs<CachedBlockDev<BlkIpcDevice>>;
pub type FatFs = Fat32Fs<CachedBlockDev<BlkIpcDevice>>;
pub type NtfsVolume = NtfsFs<CachedBlockDev<BlkIpcDevice>>;
pub type HfsPlusVolume = HfsPlusFs<CachedBlockDev<BlkIpcDevice>>;
pub type ApfsVolume = ApfsFs<CachedBlockDev<BlkIpcDevice>>;
pub type HpfsVolume = HpfsFs<CachedBlockDev<BlkIpcDevice>>;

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

/// Boot discovery is intentionally stricter than an explicit secondary mount.
/// Return the exact LBA for the supervisor's reserved crash block.
pub fn mount_root(
    ep: CapId,
    index: usize,
    sectors: u64,
    guid: [u8; 16],
    partition: bool,
) -> Option<(Ext2Fs, u64)> {
    let mut dev = BlkIpcDevice::connect_raw_dev(ep, index as u64)?;
    let read = |lba, dst: &mut [u8]| {
        read_probe_sectors(ep, dev.dev_idx, dev.shm_cap, dev.shm_va, lba, dst)
    };
    let mut prefix = [0u8; 3 * 512];
    // Raw disks made by tools/mkext2.py carry a fixed UUID. AHCI and writable
    // NVMe already checked the configured GUID and export partition-relative sectors.
    // A stale superblock must never make a partition table look like raw ext2.
    let raw = (partition || guid == [0; 16])
        && read(0, &mut prefix)
        && &prefix[512..520] != b"EFI PART"
        && prefix[510..512] != [0x55, 0xaa]
        && prefix[1024 + 56..1024 + 58] == [0x53, 0xef]
        && (partition || &prefix[1024 + 104..1024 + 120] == b"CORGOS-EXT2-ROOT");
    if !raw {
        if partition {
            return None; // Never recurse into a nested disk inside the selected root.
        }
        let table = corgos_fs::gpt::read_disk_table(sectors, read).ok()?;
        let bounds = table.root_partition(guid, read)?;
        dev.part_start_sector = bounds.first_lba;
        dev.total_blocks = bounds.sector_count / SECTORS_PER_BLOCK;
    }
    let lba = dev.part_start_sector;
    let fs = ExtFs::mount(CachedBlockDev::new(dev, choose_cache_blocks())).ok()?;
    fs.stat_path("/bin/sh").ok()?;
    Some((fs, lba))
}

pub fn mount_ramdisk_ext(ram_va: u64, ram_bytes: usize) -> Option<Ext2Fs> {
    let dev = BlkIpcDevice::from_ramdisk(ram_va, ram_bytes)?;
    let cached = CachedBlockDev::new(dev, choose_cache_blocks().min(2048));
    ExtFs::mount(cached).ok()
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

pub fn mount_ipc_hfsplus_dev(blk_ep: CapId, dev_idx: u64) -> Option<HfsPlusVolume> {
    let dev = BlkIpcDevice::connect_hfsplus_dev(blk_ep, dev_idx)?;
    let cached = CachedBlockDev::new(dev, choose_cache_blocks());
    HfsPlusFs::mount(cached).ok()
}

pub fn mount_ipc_apfs_dev(blk_ep: CapId, dev_idx: u64) -> Option<ApfsVolume> {
    let dev = BlkIpcDevice::connect_apfs_dev(blk_ep, dev_idx)?;
    let cached = CachedBlockDev::new(dev, choose_cache_blocks());
    ApfsFs::mount(cached).ok()
}

pub fn mount_ipc_hpfs_dev(blk_ep: CapId, dev_idx: u64) -> Option<HpfsVolume> {
    let dev = BlkIpcDevice::connect_hpfs_dev(blk_ep, dev_idx)?;
    let cached = CachedBlockDev::new(dev, choose_cache_blocks());
    HpfsFs::mount(cached).ok()
}

pub fn open_ipc_cached_raw_dev(blk_ep: CapId, dev_idx: u64) -> Option<CachedBlockDev<BlkIpcDevice>> {
    let dev = BlkIpcDevice::connect_raw_dev(blk_ep, dev_idx)?;
    Some(CachedBlockDev::new(dev, choose_cache_blocks().min(4096)))
}
