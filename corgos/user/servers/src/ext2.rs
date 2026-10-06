//! Userspace `blkdevd` IPC adapter implementing `corgos_fs::BlockDevice` for ext2/ext3/ext4.
//!
//! Uses a single persistent 4 KiB shared-memory page to transfer one filesystem block
//! per `BlkRead`/`BlkWrite` IPC, wrapped in `CachedBlockDev` whose cache size scales
//! with total system RAM (8 MiB, 32 MiB, or 128 MiB).

use corgos_abi::cap::{CapId, CAP_SELF_ASPACE};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::{PosixOp, EIO};
use corgos_abi::vm::VmPerms;
use corgos_fs::{BlockDevice, CachedBlockDev, ExtFs, BLOCK_SIZE};
use libcorgo::{heap, sys};

const SECTORS_PER_BLOCK: u64 = (BLOCK_SIZE / 512) as u64;
/// Default 8 MiB block cache for small CI VMs; scales up to 128 MiB on >= 1 GiB hosts.
const VFSD_CACHE_BLOCKS_SMALL: usize = 2048;
const VFSD_CACHE_BLOCKS_MEDIUM: usize = 8192;
const VFSD_CACHE_BLOCKS_LARGE: usize = 32768;

pub struct BlkIpcDevice {
    blk_ep: CapId,
    shm_cap: CapId,
    shm_va: u64,
    total_blocks: u64,
}

impl BlkIpcDevice {
    pub fn connect(blk_ep: CapId) -> Option<Self> {
        let (shm_cap, _) = sys::frame_alloc(1).ok()?;
        let shm_va = heap::reserve_va_range(BLOCK_SIZE as u64);
        sys::vm_map(CAP_SELF_ASPACE, shm_cap, shm_va, VmPerms::READ | VmPerms::WRITE, 1).ok()?;

        let info_req = IpcMsg {
            tag: PosixOp::BlkInfo as u64,
            ..IpcMsg::default()
        };
        let info_rep = sys::ipc_call(blk_ep, &info_req).ok()?;
        let sectors = info_rep.words[0];
        if sectors < 16 {
            return None;
        }
        Some(Self {
            blk_ep,
            shm_cap,
            shm_va,
            total_blocks: sectors / SECTORS_PER_BLOCK,
        })
    }
}

impl BlockDevice for BlkIpcDevice {
    fn block_count(&self) -> u64 {
        self.total_blocks
    }

    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        let mut req = IpcMsg {
            tag: PosixOp::BlkRead as u64,
            ..IpcMsg::default()
        };
        req.words[0] = (blk_num as u64) * SECTORS_PER_BLOCK;
        req.words[1] = SECTORS_PER_BLOCK;
        req.caps[0] = self.shm_cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(self.blk_ep, &req).map_err(|_| -EIO)?;
        if (rep.words[0] as i64) < 0 {
            return Err(rep.words[0] as i64 as i32);
        }
        // SAFETY: `self.shm_va` maps `self.shm_cap` RW for `BLOCK_SIZE` (4096) bytes owned exclusively by `self`.
        let shm_slice = unsafe { core::slice::from_raw_parts(self.shm_va as *const u8, BLOCK_SIZE) };
        dst.copy_from_slice(shm_slice);
        Ok(())
    }

    fn write_block(&mut self, blk_num: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        // SAFETY: `self.shm_va` maps `self.shm_cap` RW for `BLOCK_SIZE` (4096) bytes owned exclusively by `self`.
        let shm_slice =
            unsafe { core::slice::from_raw_parts_mut(self.shm_va as *mut u8, BLOCK_SIZE) };
        shm_slice.copy_from_slice(src);
        let mut req = IpcMsg {
            tag: PosixOp::BlkWrite as u64,
            ..IpcMsg::default()
        };
        req.words[0] = (blk_num as u64) * SECTORS_PER_BLOCK;
        req.words[1] = SECTORS_PER_BLOCK;
        req.caps[0] = self.shm_cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(self.blk_ep, &req).map_err(|_| -EIO)?;
        if (rep.words[0] as i64) < 0 {
            return Err(rep.words[0] as i64 as i32);
        }
        Ok(())
    }
}

pub type Ext2Fs = ExtFs<CachedBlockDev<BlkIpcDevice>>;

pub fn mount_ipc_ext(blk_ep: CapId) -> Option<Ext2Fs> {
    let dev = BlkIpcDevice::connect(blk_ep)?;
    let ram_mib = sys::sysinfo().map_or(256, |i| i.total_ram_bytes / (1024 * 1024));
    let cache_blocks = if ram_mib >= 1024 {
        VFSD_CACHE_BLOCKS_LARGE
    } else if ram_mib >= 512 {
        VFSD_CACHE_BLOCKS_MEDIUM
    } else {
        VFSD_CACHE_BLOCKS_SMALL
    };
    let cached = CachedBlockDev::new(dev, cache_blocks);
    ExtFs::mount(cached).ok()
}
