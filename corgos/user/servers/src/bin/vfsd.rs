//! Userspace Virtual Filesystem server (`vfsd`).
//!
//! Routes filesystem IPC requests (`Stat`, `Lstat`, `Open`, `Read`, `Write`, `Mkdir`,
//! `Unlink`, `Rmdir`, `ReadLink`, `Symlink`, `Link`, `Rename`, `Truncate`, `Chmod`,
//! `Sync`, `Utimens`, `DirUsage`, `GetDents`, `Mount`, `Umount`, `ProcPublish`) across:
//! - `/`     : Persistent ext2/ext3/ext4 root filesystem over `blkdevd`/`ahcid` IPC
//! - `/dev`  : Static device nodes (`/dev/ttyS0`, `/dev/console`, `/dev/null`, `/dev/zero`)
//! - `/proc` : Dynamic kernel/system views (`/proc/perf`, `/proc/profile`, `/proc/cpuinfo`,
//!   `/proc/meminfo`, `/proc/uptime`, `/proc/time`, `/proc/mounts`, `/proc/iostat`,
//!   `/proc/blk`, `/proc/pci`, `/proc/usb`, plus driver-published tables)
//! - `/tmp`  : In-memory `tmpfs` backed by a flat map of byte buffers
//! - Loop-mounted ISO 9660 images and secondary ext2/3/4 block devices (`/dev/usb0`,
//!   `/dev/nvme0n1`) mounted via `PosixOp::Mount`
//!
//! Limitations: single-threaded request loop with 256 KiB max IPC transfer per call;
//! `/tmp` stores flat key-value files without subdirectories or metadata. Mutating root
//! ext2/3/4 operations flush dirty blocks to the block driver before replying, while
//! secondary block mounts batch data writes every 2 MiB and flush on metadata ops, `sync`,
//! `umount`, and the 500 ms idle timer.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::boot::{ARCH_X86_64_V2, ARCH_X86_64_V3};
use corgos_abi::cap::{CapId, CAP_PERF_READER, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::perm::CHOWN_NO_CHANGE;
use corgos_abi::posix::*;
use corgos_abi::vm::VmPerms;
use corgos_fs::iso9660::{self, IsoSource, IsoVolumeInfo};
use corgos_fs::{BlockDevice, CachedBlockDev, BLOCK_SIZE, MAX_BATCH_BLOCKS};
use corgos_servers::ext2::{
    mount_ipc_apfs_dev, mount_ipc_ext, mount_ipc_ext_dev, mount_ipc_fat_dev, mount_ipc_hfsplus_dev,
    mount_ipc_hpfs_dev, mount_ipc_ntfs_dev, mount_ramdisk_ext, open_ipc_cached_raw_dev, ApfsVolume,
    BlkIpcDevice, Ext2Fs, FatFs, HfsPlusVolume, HpfsVolume, NtfsVolume,
};
#[cfg(target_arch = "x86_64")]
use corgos_servers::{SLOT_EC_CMD_IO, SLOT_EC_DATA_IO};
use corgos_servers::{
    ipc_call_resilient, read_boot_config, signal_daemon_ready, SLOT_AUDIO_EP, SLOT_BLK_EP,
    SLOT_GFX_EP, SLOT_NVME_EP, SLOT_SVC_EP, SLOT_USB_BLK_EP,
};
use libcorgo::{heap, sys, uprintln};

const VFS_SHM_MAX: usize = 262_144;
const VFS_SHM_PAGES: usize = VFS_SHM_MAX / 4096;
const MAX_USB_BLK: usize = 8;
/// Begin incremental 1 MiB writeback on secondary USB/block mounts once 4 MiB (1024 blocks)
/// are dirty so concurrent download streams interleave without multi-hundred-ms stalls.
const SECONDARY_MOUNT_DIRTY_HIGH_WATER: usize = 1024;
const SECONDARY_MOUNT_FLUSH_CHUNK_BLOCKS: usize = 256;

fn parse_usb_dev_idx(path: &str) -> Option<usize> {
    let rest = path.strip_prefix("/dev/usb")?;
    if rest.len() == 1 {
        let b = rest.as_bytes()[0];
        if (b'0'..b'0' + (MAX_USB_BLK as u8)).contains(&b) {
            return Some((b - b'0') as usize);
        }
    }
    None
}

enum IsoBacking {
    ExtFile,
    BlkDev(alloc::boxed::Box<CachedBlockDev<BlkIpcDevice>>),
}

struct IsoMount {
    mountpoint: String,
    source: String,
    source_size: u64,
    vol: IsoVolumeInfo,
    backing: IsoBacking,
}

struct ExtMount {
    mountpoint: String,
    source: String,
    fs: Ext2Fs,
}

struct FatMount {
    mountpoint: String,
    source: String,
    fs: FatFs,
}

enum RoFs {
    Ntfs(NtfsVolume),
    HfsPlus(HfsPlusVolume),
    Apfs(ApfsVolume),
    Hpfs(HpfsVolume),
}

impl RoFs {
    fn fstype(&self) -> &'static str {
        match self {
            RoFs::Ntfs(_) => "ntfs",
            RoFs::HfsPlus(_) => "hfsplus",
            RoFs::Apfs(_) => "apfs",
            RoFs::Hpfs(_) => "hpfs",
        }
    }

    fn stat_path(&self, path: &str) -> Result<PosixStat, i32> {
        match self {
            RoFs::Ntfs(f) => f.stat_path(path),
            RoFs::HfsPlus(f) => f.stat_path(path),
            RoFs::Apfs(f) => f.stat_path(path),
            RoFs::Hpfs(f) => f.stat_path(path),
        }
    }

    fn list_dir(&self, path: &str) -> Result<Vec<(u64, u8, String)>, i32> {
        match self {
            RoFs::Ntfs(f) => f.list_dir(path),
            RoFs::HfsPlus(f) => f.list_dir(path),
            RoFs::Apfs(f) => f.list_dir(path),
            RoFs::Hpfs(f) => f.list_dir(path),
        }
    }

    fn read_file(&self, path: &str, offset: usize, dst: &mut [u8]) -> Result<usize, i32> {
        match self {
            RoFs::Ntfs(f) => f.read_file(path, offset, dst),
            RoFs::HfsPlus(f) => f.read_file(path, offset, dst),
            RoFs::Apfs(f) => f.read_file(path, offset, dst),
            RoFs::Hpfs(f) => f.read_file(path, offset, dst),
        }
    }

    fn read_symlink(&self, path: &str) -> Result<String, i32> {
        match self {
            RoFs::HfsPlus(f) => f.read_symlink(path),
            RoFs::Apfs(f) => f.read_symlink(path),
            _ => Err(-EINVAL),
        }
    }
}

struct NtfsMount {
    mountpoint: String,
    source: String,
    fs: RoFs,
}

fn ext_fstype(fs: &Ext2Fs) -> &'static str {
    if fs.features().has_extents() {
        "ext4"
    } else if fs.features().has_journal() {
        "ext3"
    } else {
        "ext2"
    }
}

fn unpack_owner(word: u64) -> (u32, u32) {
    ((word & 0xFFFF_FFFF) as u32, (word >> 32) as u32)
}

fn open_on_ext(
    fs: &mut Ext2Fs,
    path: &str,
    flags: u32,
    mode: u32,
    uid: u32,
    gid: u32,
) -> Result<u64, i32> {
    let op_res = match fs.resolve_path(path) {
        Ok(_) => {
            if (flags & O_TRUNC) != 0 {
                fs.truncate_file(path).map(|()| 0)
            } else {
                Ok(0)
            }
        }
        Err(e) if e == -ENOENT && (flags & O_CREAT) != 0 => {
            fs.create_file_owned(path, mode, uid, gid).map(|_| 0)
        }
        Err(e) => Err(e),
    };
    if op_res.is_ok() && fs.device().has_dirty() {
        fs.device().flush_dirty_blocks().and(op_res)
    } else {
        op_res
    }
}

fn read_on_ext(
    fs: &Ext2Fs,
    path: &str,
    offset: usize,
    max_len: usize,
    data_shm: u32,
    scratch_va: u64,
    io_buf: &mut [u8],
) -> Result<(usize, bool), i32> {
    if data_shm != 0 && max_len > 0 {
        let pages = max_len.div_ceil(4096).clamp(1, VFS_SHM_PAGES) as u64;
        if sys::vm_map(
            CAP_SELF_ASPACE,
            data_shm,
            scratch_va,
            VmPerms::READ | VmPerms::WRITE,
            pages,
        )
        .is_ok()
        {
            // SAFETY: `scratch_va` maps `data_shm` RW for `pages * 4096 >= max_len` bytes.
            let dst = unsafe { core::slice::from_raw_parts_mut(scratch_va as *mut u8, max_len) };
            let direct_res = fs.read_file_into(path, offset, dst);
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
            return direct_res.map(|n| (n, true));
        }
    }
    fs.read_file_into(path, offset, &mut io_buf[..max_len])
        .map(|n| (n, false))
}

struct ExtIsoSource<'a> {
    fs: &'a Ext2Fs,
    path: &'a str,
    size: u64,
}

impl IsoSource for ExtIsoSource<'_> {
    fn byte_len(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<usize, i32> {
        self.fs.read_file_into(self.path, offset as usize, dst)
    }
}

struct BlkIsoSource<'a> {
    dev: &'a CachedBlockDev<BlkIpcDevice>,
    size: u64,
}

impl IsoSource for BlkIsoSource<'_> {
    fn byte_len(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<usize, i32> {
        if offset >= self.size || dst.is_empty() {
            return Ok(0);
        }
        let to_read = (dst.len() as u64).min(self.size - offset) as usize;
        let mut done = 0usize;
        let mut blk = [0u8; BLOCK_SIZE];
        while done < to_read {
            let pos = offset + done as u64;
            let bno = (pos / BLOCK_SIZE as u64) as u32;
            let in_b = (pos % BLOCK_SIZE as u64) as usize;
            let rem = to_read - done;
            // Batch full 4 KiB block reads via `read_blocks` (up to 512 KiB per SCSI READ(10)).
            if in_b == 0 && rem >= BLOCK_SIZE {
                let nblks = (rem / BLOCK_SIZE).min(MAX_BATCH_BLOCKS);
                let mut batch = alloc::vec![[0u8; BLOCK_SIZE]; nblks];
                self.dev.read_blocks(bno, &mut batch)?;
                for (i, b) in batch.iter().enumerate() {
                    dst[done + i * BLOCK_SIZE..done + (i + 1) * BLOCK_SIZE].copy_from_slice(b);
                }
                done += nblks * BLOCK_SIZE;
                continue;
            }
            let chunk = (BLOCK_SIZE - in_b).min(rem);
            self.dev.read_block(bno, &mut blk)?;
            dst[done..done + chunk].copy_from_slice(&blk[in_b..in_b + chunk]);
            done += chunk;
        }
        Ok(done)
    }
}

fn open_on_fat(fs: &mut FatFs, path: &str, flags: u32) -> Result<u64, i32> {
    let op_res = match fs.stat_path(path) {
        Ok(_) => {
            if (flags & O_TRUNC) != 0 {
                fs.truncate_file(path).map(|()| 0)
            } else {
                Ok(0)
            }
        }
        Err(e) if e == -ENOENT && (flags & O_CREAT) != 0 => fs.create_file(path).map(|()| 0),
        Err(e) => Err(e),
    };
    if op_res.is_ok() && fs.device().has_dirty() {
        fs.device().flush_dirty_blocks().and(op_res)
    } else {
        op_res
    }
}

fn read_on_fat(
    fs: &mut FatFs,
    path: &str,
    offset: usize,
    max_len: usize,
    data_shm: u32,
    scratch_va: u64,
    io_buf: &mut [u8],
) -> Result<(usize, bool), i32> {
    if data_shm != 0 && max_len > 0 {
        let pages = max_len.div_ceil(4096).clamp(1, VFS_SHM_PAGES) as u64;
        if sys::vm_map(
            CAP_SELF_ASPACE,
            data_shm,
            scratch_va,
            VmPerms::READ | VmPerms::WRITE,
            pages,
        )
        .is_ok()
        {
            // SAFETY: `scratch_va` maps `data_shm` RW for `pages * 4096 >= max_len` bytes.
            let dst = unsafe { core::slice::from_raw_parts_mut(scratch_va as *mut u8, max_len) };
            let direct_res = fs.read_file(path, offset, dst);
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
            return direct_res.map(|n| (n, true));
        }
    }
    fs.read_file(path, offset, &mut io_buf[..max_len])
        .map(|n| (n, false))
}

/// Fixed-size page-chunked in-memory file for `/tmp` so sequential appends never trigger
/// multi-megabyte `Vec` reallocations and copies.
const TMPFS_CHUNK_SIZE: usize = 65536;
const MAX_TMPFS_FILES: usize = 1024;
const MAX_TMPFS_BYTES: usize = 32 * 1024 * 1024;

struct TmpFile {
    len: usize,
    mode: u32,
    uid: u32,
    gid: u32,
    chunks: Vec<alloc::boxed::Box<[u8]>>,
}

impl Default for TmpFile {
    fn default() -> Self {
        Self::new_with_meta(0o644, 0, 0)
    }
}

impl TmpFile {
    fn new_with_meta(mode: u32, uid: u32, gid: u32) -> Self {
        Self {
            len: 0,
            mode: S_IFREG | (mode & 0o777),
            uid,
            gid,
            chunks: Vec::new(),
        }
    }

    fn new_dir(mode: u32, uid: u32, gid: u32) -> Self {
        Self {
            len: 0,
            mode: S_IFDIR | (mode & 0o7777),
            uid,
            gid,
            chunks: Vec::new(),
        }
    }
    fn len(&self) -> usize {
        self.len
    }

    fn clear(&mut self) {
        self.len = 0;
        self.chunks.clear();
    }

    fn resize(&mut self, new_len: usize) {
        if new_len < self.len {
            let keep_chunks = new_len.div_ceil(TMPFS_CHUNK_SIZE);
            self.chunks.truncate(keep_chunks);
            let rem = new_len % TMPFS_CHUNK_SIZE;
            if rem != 0 {
                if let Some(last) = self.chunks.last_mut() {
                    last[rem..].fill(0);
                }
            }
            self.len = new_len;
        } else if new_len > self.len {
            let need_chunks = new_len.div_ceil(TMPFS_CHUNK_SIZE);
            while self.chunks.len() < need_chunks {
                self.chunks.push(alloc::vec![0u8; TMPFS_CHUNK_SIZE].into_boxed_slice());
            }
            self.len = new_len;
        }
    }

    fn write_at(&mut self, offset: usize, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let end = offset.saturating_add(data.len());
        let need_chunks = end.div_ceil(TMPFS_CHUNK_SIZE);
        while self.chunks.len() < need_chunks {
            self.chunks.push(alloc::vec![0u8; TMPFS_CHUNK_SIZE].into_boxed_slice());
        }
        let mut cur = offset;
        let mut src_off = 0usize;
        while src_off < data.len() {
            let ci = cur / TMPFS_CHUNK_SIZE;
            let co = cur % TMPFS_CHUNK_SIZE;
            let take = (TMPFS_CHUNK_SIZE - co).min(data.len() - src_off);
            self.chunks[ci][co..co + take].copy_from_slice(&data[src_off..src_off + take]);
            cur += take;
            src_off += take;
        }
        if end > self.len {
            self.len = end;
        }
    }

    fn read_at(&self, offset: usize, dst: &mut [u8]) -> usize {
        if offset >= self.len || dst.is_empty() {
            return 0;
        }
        let total = dst.len().min(self.len - offset);
        let mut cur = offset;
        let mut dst_off = 0usize;
        while dst_off < total {
            let ci = cur / TMPFS_CHUNK_SIZE;
            let co = cur % TMPFS_CHUNK_SIZE;
            let take = (TMPFS_CHUNK_SIZE - co).min(total - dst_off);
            dst[dst_off..dst_off + take].copy_from_slice(&self.chunks[ci][co..co + take]);
            cur += take;
            dst_off += take;
        }
        total
    }
}

struct VfsState {
    ext2: Option<Ext2Fs>,
    ext_mounts: Vec<ExtMount>,
    fat_mounts: Vec<FatMount>,
    ntfs_mounts: Vec<NtfsMount>,
    tmpfs: BTreeMap<String, TmpFile>,
    tmpfs_bytes: usize,
    proc_tables: BTreeMap<String, Vec<u8>>,
    iso_mounts: Vec<IsoMount>,
    io_buf: Vec<u8>,
    scratch_va: u64,
    has_usb_blk: bool,
    has_nvme_blk: bool,
    has_gfx: bool,
    has_audio: bool,
    root_on_usb: bool,
    root_on_nvme: bool,
    root_on_ramdisk: bool,
    usb_shm_cap: CapId,
    usb_shm_va: u64,
    usb_blk_info_cache: [Option<BlkDevInfo>; MAX_USB_BLK],
    nvme_blk_info_cache: Option<BlkDevInfo>,
    battery: corgos_abi::acpi::AcpiBatteryDiscovery,
}

#[derive(Clone, Copy)]
struct BlkDevInfo {
    sectors: u64,
    sec_sz: u32,
    backend: u32,
    writable: bool,
    r_ops: u64,
    w_ops: u64,
    r_sec: u64,
    w_sec: u64,
}

fn query_blk_ep(ep: CapId) -> Option<BlkDevInfo> {
    query_blk_ep_idx(ep, 0)
}

fn query_blk_ep_idx(ep: CapId, dev_idx: usize) -> Option<BlkDevInfo> {
    let mut req = IpcMsg {
        tag: PosixOp::BlkInfo as u64,
        ..IpcMsg::default()
    };
    req.words[0] = dev_idx as u64;
    let rep = ipc_call_resilient(ep, &req).ok()?;
    let sectors = rep.words[0];
    if sectors == 0 {
        return None;
    }
    let sec_sz = (rep.words[1] & 0xFFFF_FFFF) as u32;
    let backend = ((rep.words[1] >> 32) & 0xFF) as u32;
    let writable = if backend == 3 {
        ((rep.words[1] >> 40) & 1) != 0
    } else {
        true
    };
    Some(BlkDevInfo {
        sectors,
        sec_sz: if sec_sz == 0 { 512 } else { sec_sz },
        backend,
        writable,
        r_ops: rep.words[2],
        w_ops: rep.words[3],
        r_sec: rep.words[4],
        w_sec: rep.words[5],
    })
}

fn query_primary_blk() -> Option<BlkDevInfo> {
    query_blk_ep(SLOT_BLK_EP)
}

fn read_shm_str(shm_cap: u32, len: usize, scratch_va: u64) -> String {
    if shm_cap == 0 || len == 0 {
        return String::new();
    }
    let n = len.min(4096);
    let mut out = String::new();
    if sys::vm_map(CAP_SELF_ASPACE, shm_cap, scratch_va, VmPerms::READ, 1).is_ok() {
        // SAFETY: `scratch_va` maps `shm_cap` readable for 4096 bytes (`n <= 4096`).
        let s = unsafe { core::slice::from_raw_parts(scratch_va as *const u8, n) };
        if let Ok(utf) = core::str::from_utf8(s) {
            out.push_str(utf);
        }
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
    }
    out
}

fn read_shm_bytes(shm_cap: u32, len: usize, dst: &mut [u8], scratch_va: u64) -> usize {
    if shm_cap == 0 || len == 0 {
        return 0;
    }
    let n = len.min(VFS_SHM_MAX).min(dst.len());
    let pages = n.div_ceil(4096).clamp(1, VFS_SHM_PAGES) as u64;
    if sys::vm_map(CAP_SELF_ASPACE, shm_cap, scratch_va, VmPerms::READ, pages).is_ok() {
        // SAFETY: `scratch_va` maps `shm_cap` readable for `pages * 4096 >= n` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(scratch_va as *const u8, dst.as_mut_ptr(), n);
        }
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
        return n;
    }
    0
}

fn write_shm_bytes(shm_cap: u32, data: &[u8], scratch_va: u64) -> usize {
    if shm_cap == 0 || data.is_empty() {
        return 0;
    }
    let n = data.len().min(VFS_SHM_MAX);
    let pages = n.div_ceil(4096).clamp(1, VFS_SHM_PAGES) as u64;
    if sys::vm_map(
        CAP_SELF_ASPACE,
        shm_cap,
        scratch_va,
        VmPerms::READ | VmPerms::WRITE,
        pages,
    )
    .is_ok()
    {
        // SAFETY: `scratch_va` maps `shm_cap` RW for `pages * 4096 >= n` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), scratch_va as *mut u8, n);
        }
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
        return n;
    }
    0
}

fn write_dirents_to_shm(
    shm_cap: u32,
    entries: &[(u64, u8, &str)],
    start_idx: usize,
    scratch_va: u64,
) -> usize {
    let entry_sz = core::mem::size_of::<PosixDirent>();
    let max_entries = VFS_SHM_MAX / entry_sz;
    if shm_cap == 0 || start_idx >= entries.len() {
        return 0;
    }
    let slice = &entries[start_idx..];
    let count = slice.len().min(max_entries);
    if count == 0 {
        return 0;
    }
    let total_bytes = count * entry_sz;
    let pages = total_bytes.div_ceil(4096).clamp(1, VFS_SHM_PAGES) as u64;
    if sys::vm_map(
        CAP_SELF_ASPACE,
        shm_cap,
        scratch_va,
        VmPerms::READ | VmPerms::WRITE,
        pages,
    )
    .is_ok()
    {
        // SAFETY: `scratch_va` is 4 KiB-aligned and maps `shm_cap` RW for `pages * 4096 >= total_bytes`.
        let out = unsafe { core::slice::from_raw_parts_mut(scratch_va as *mut PosixDirent, count) };
        for (i, &(ino, dtype, name)) in slice.iter().take(count).enumerate() {
            let mut d = PosixDirent {
                d_ino: ino,
                d_type: dtype,
                d_namlen: name.len().min(63) as u8,
                _pad: [0; 6],
                d_name: [0; 64],
            };
            let nb = name.as_bytes();
            let l = nb.len().min(63);
            d.d_name[..l].copy_from_slice(&nb[..l]);
            out[i] = d;
        }
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
        return count;
    }
    0
}

impl VfsState {
    fn query_usb_blk_idx(&self, idx: usize) -> Option<BlkDevInfo> {
        if !self.has_usb_blk || idx >= MAX_USB_BLK {
            return None;
        }
        query_blk_ep_idx(SLOT_USB_BLK_EP, idx)
    }

    fn query_nvme_blk(&self) -> Option<BlkDevInfo> {
        if !self.has_nvme_blk {
            return None;
        }
        query_blk_ep(SLOT_NVME_EP)
    }

    fn query_nvme_proc(&self) -> Option<String> {
        if !self.has_nvme_blk || self.usb_shm_cap == 0 {
            return None;
        }
        self.query_blk_proc(SLOT_NVME_EP)
    }

    fn query_usb_proc(&self) -> Option<String> {
        if !self.has_usb_blk || self.usb_shm_cap == 0 {
            return None;
        }
        self.query_blk_proc(SLOT_USB_BLK_EP)
    }

    fn query_gfx_proc(&self) -> Option<String> {
        if !self.has_gfx || self.usb_shm_cap == 0 {
            return None;
        }
        let mut req = IpcMsg {
            tag: corgos_gfx::wayland::WL_OP_QUERY_STATUS,
            ..IpcMsg::default()
        };
        req.caps[0] = self.usb_shm_cap;
        req.cap_count = 1;
        let rep = ipc_call_resilient(SLOT_GFX_EP, &req).ok()?;
        let n = (rep.words[0] as usize).min(4096);
        if n == 0 {
            return None;
        }
        // SAFETY: `self.usb_shm_va` maps `VFS_SHM_MAX >= n` bytes RW exclusively in `vfsd`.
        let slice = unsafe { core::slice::from_raw_parts(self.usb_shm_va as *const u8, n) };
        core::str::from_utf8(slice).ok().map(String::from)
    }

    fn query_audio_proc(&self) -> Option<String> {
        if !self.has_audio || self.usb_shm_cap == 0 {
            return None;
        }
        let mut req = IpcMsg {
            tag: corgos_audio::protocol::AUDIO_OP_PROC_INFO,
            ..IpcMsg::default()
        };
        req.caps[0] = self.usb_shm_cap;
        req.cap_count = 1;
        let rep = ipc_call_resilient(SLOT_AUDIO_EP, &req).ok()?;
        let n = (rep.words[0] as usize).min(4096);
        if n == 0 {
            return None;
        }
        // SAFETY: `self.usb_shm_va` maps `VFS_SHM_MAX >= n` bytes RW exclusively in `vfsd`.
        let slice = unsafe { core::slice::from_raw_parts(self.usb_shm_va as *const u8, n) };
        core::str::from_utf8(slice).ok().map(String::from)
    }

    fn query_blk_proc(&self, ep: CapId) -> Option<String> {
        let mut req = IpcMsg {
            tag: PosixOp::BlkProcInfo as u64,
            ..IpcMsg::default()
        };
        req.caps[0] = self.usb_shm_cap;
        req.cap_count = 1;
        let rep = ipc_call_resilient(ep, &req).ok()?;
        let rv = rep.words[0] as i64;
        if rv < 0 {
            return None;
        }
        let n = (rv as usize).min(VFS_SHM_MAX);
        // SAFETY: `self.usb_shm_va` maps `VFS_SHM_MAX >= n` bytes RW exclusively in `vfsd`.
        let slice = unsafe { core::slice::from_raw_parts(self.usb_shm_va as *const u8, n) };
        core::str::from_utf8(slice).ok().map(String::from)
    }

    fn raw_blk_xfer(
        &self,
        ep: CapId,
        dev_idx: usize,
        op: PosixOp,
        sector: u64,
        count: u64,
    ) -> Result<usize, i32> {
        let mut req = IpcMsg {
            tag: op as u64,
            ..IpcMsg::default()
        };
        req.words[0] = sector;
        req.words[1] = count;
        req.words[2] = dev_idx as u64;
        req.caps[0] = self.usb_shm_cap;
        req.cap_count = 1;
        let rep = ipc_call_resilient(ep, &req).map_err(|_| -EIO)?;
        let rv = rep.words[0] as i64;
        if rv < 0 {
            Err(rv as i32)
        } else {
            Ok(rv as usize)
        }
    }

    fn cached_blk_info(&mut self, ep: CapId, dev_idx: usize) -> Option<BlkDevInfo> {
        if ep == SLOT_USB_BLK_EP && dev_idx < MAX_USB_BLK {
            if let Some(info) = self.usb_blk_info_cache[dev_idx] {
                return Some(info);
            }
            let fresh = query_blk_ep_idx(ep, dev_idx);
            self.usb_blk_info_cache[dev_idx] = fresh;
            return fresh;
        }
        if ep == SLOT_NVME_EP && dev_idx == 0 {
            if let Some(info) = self.nvme_blk_info_cache {
                return Some(info);
            }
            let fresh = query_blk_ep_idx(ep, dev_idx);
            self.nvme_blk_info_cache = fresh;
            return fresh;
        }
        query_blk_ep_idx(ep, dev_idx)
    }

    fn invalidate_blk_info(&mut self, ep: CapId, dev_idx: usize) {
        if ep == SLOT_USB_BLK_EP && dev_idx < MAX_USB_BLK {
            self.usb_blk_info_cache[dev_idx] = None;
        } else if ep == SLOT_NVME_EP && dev_idx == 0 {
            self.nvme_blk_info_cache = None;
        }
    }

    /// Zero-copy fast path for sector-aligned raw block reads straight into the client's `data_shm`.
    fn read_raw_blk_direct(
        &mut self,
        ep: CapId,
        dev_idx: usize,
        offset: usize,
        max_len: usize,
        data_shm: u32,
    ) -> Result<(usize, bool), i32> {
        let info = self.cached_blk_info(ep, dev_idx).ok_or(-ENODEV)?;
        let sec_sz = info.sec_sz as usize;
        let total_bytes = (info.sectors as usize).saturating_mul(sec_sz);
        let req_len = max_len.min(VFS_SHM_MAX);
        if offset >= total_bytes || req_len == 0 {
            return Ok((0, false));
        }
        let to_read = req_len.min(total_bytes - offset);
        if data_shm != 0 && offset.is_multiple_of(sec_sz) && to_read.is_multiple_of(sec_sz) {
            let start_sec = (offset / sec_sz) as u64;
            let need_secs = ((to_read / sec_sz) as u64).min(info.sectors - start_sec);
            let mut req = IpcMsg {
                tag: PosixOp::BlkRead as u64,
                ..IpcMsg::default()
            };
            req.words[0] = start_sec;
            req.words[1] = need_secs;
            req.words[2] = dev_idx as u64;
            req.caps[0] = data_shm;
            req.cap_count = 1;
            let rep = match ipc_call_resilient(ep, &req) {
                Ok(r) => r,
                Err(_) => {
                    self.invalidate_blk_info(ep, dev_idx);
                    return Err(-EIO);
                }
            };
            let rv = rep.words[0] as i64;
            if rv < 0 {
                self.invalidate_blk_info(ep, dev_idx);
                return Err(rv as i32);
            }
            return Ok(((rv as usize).min(to_read), true));
        }
        self.read_raw_blk_into_io_buf(ep, dev_idx, offset, to_read)
            .map(|n| (n, false))
    }

    fn read_raw_blk_into_io_buf(
        &mut self,
        ep: CapId,
        dev_idx: usize,
        offset: usize,
        max_len: usize,
    ) -> Result<usize, i32> {
        let info = self.cached_blk_info(ep, dev_idx).ok_or(-ENODEV)?;
        let sec_sz = info.sec_sz as usize;
        let total_bytes = (info.sectors as usize).saturating_mul(sec_sz);
        let req_len = max_len.min(self.io_buf.len());
        if offset >= total_bytes || req_len == 0 {
            return Ok(0);
        }
        let to_read = req_len.min(total_bytes - offset);
        let mut done = 0usize;
        while done < to_read {
            let pos = offset + done;
            let start_sec = (pos / sec_sz) as u64;
            let sec_off = pos % sec_sz;
            let max_secs = (VFS_SHM_MAX / sec_sz).max(1) as u64;
            let need_secs = ((sec_off + (to_read - done)).div_ceil(sec_sz) as u64)
                .min(max_secs)
                .min(info.sectors - start_sec);
            let got = self.raw_blk_xfer(ep, dev_idx, PosixOp::BlkRead, start_sec, need_secs)?;
            let take = (to_read - done).min(got.saturating_sub(sec_off));
            if take == 0 {
                break;
            }
            // SAFETY: `self.usb_shm_va` maps `VFS_SHM_MAX` RW exclusively in `vfsd`; `sec_off + take <= got <= VFS_SHM_MAX`.
            let src = unsafe {
                core::slice::from_raw_parts((self.usb_shm_va as *const u8).add(sec_off), take)
            };
            self.io_buf[done..done + take].copy_from_slice(src);
            done += take;
        }
        Ok(done)
    }

    fn write_raw_blk(&mut self, ep: CapId, dev_idx: usize, offset: usize, src: &[u8]) -> Result<usize, i32> {
        let info = self.cached_blk_info(ep, dev_idx).ok_or(-ENODEV)?;
        if !info.writable {
            return Err(-EROFS);
        }
        let sec_sz = info.sec_sz as usize;
        let total_bytes = (info.sectors as usize).saturating_mul(sec_sz);
        if offset >= total_bytes || src.is_empty() {
            return Ok(0);
        }
        let to_write = src.len().min(total_bytes - offset);
        let max_secs = (VFS_SHM_MAX / sec_sz).max(1) as u64;
        let mut done = 0usize;
        while done < to_write {
            let pos = offset + done;
            let start_sec = (pos / sec_sz) as u64;
            let sec_off = pos % sec_sz;
            let rem = to_write - done;
            let (need_secs, actual, needs_rmw) = if sec_off != 0 {
                // Sub-sector head: RMW a single sector so clamped drivers stay aligned.
                (1u64, rem.min(sec_sz - sec_off), true)
            } else if rem < sec_sz {
                // Sub-sector tail: RMW a single sector.
                (1u64, rem, true)
            } else {
                let full_secs = ((rem / sec_sz) as u64)
                    .min(max_secs)
                    .min(info.sectors - start_sec);
                (full_secs, (full_secs as usize) * sec_sz, false)
            };
            if needs_rmw {
                let got = self.raw_blk_xfer(ep, dev_idx, PosixOp::BlkRead, start_sec, need_secs)?;
                if got < sec_sz {
                    return Err(-EIO);
                }
            }
            // SAFETY: `self.usb_shm_va` maps `VFS_SHM_MAX` RW exclusively in `vfsd`; `sec_off + actual <= VFS_SHM_MAX`.
            let dst = unsafe {
                core::slice::from_raw_parts_mut((self.usb_shm_va as *mut u8).add(sec_off), actual)
            };
            dst.copy_from_slice(&src[done..done + actual]);
            let wrote = self.raw_blk_xfer(ep, dev_idx, PosixOp::BlkWrite, start_sec, need_secs)?;
            let advanced = actual.min(wrote.saturating_sub(sec_off));
            if advanced == 0 {
                return Err(-EIO);
            }
            done += advanced;
        }
        Ok(done)
    }

    fn find_ext_mount_sub<'p>(&self, path: &'p str) -> Option<(usize, &'p str)> {
        for (i, m) in self.ext_mounts.iter().enumerate() {
            if path == m.mountpoint {
                return Some((i, "/"));
            }
            if let Some(rest) = path.strip_prefix(m.mountpoint.as_str()) {
                if rest.starts_with('/') {
                    return Some((i, rest));
                }
            }
        }
        None
    }

    fn find_fat_mount_sub<'p>(&self, path: &'p str) -> Option<(usize, &'p str)> {
        for (i, m) in self.fat_mounts.iter().enumerate() {
            if path == m.mountpoint {
                return Some((i, "/"));
            }
            if let Some(rest) = path.strip_prefix(m.mountpoint.as_str()) {
                if rest.starts_with('/') {
                    return Some((i, rest));
                }
            }
        }
        None
    }

    fn find_ntfs_mount_sub<'p>(&self, path: &'p str) -> Option<(usize, &'p str)> {
        for (i, m) in self.ntfs_mounts.iter().enumerate() {
            if path == m.mountpoint {
                return Some((i, "/"));
            }
            if let Some(rest) = path.strip_prefix(m.mountpoint.as_str()) {
                if rest.starts_with('/') {
                    return Some((i, rest));
                }
            }
        }
        None
    }

    fn is_primary_raw_blk_dev(&self, path: &str) -> Option<BlkDevInfo> {
        let info = query_primary_blk()?;
        match (path, info.backend) {
            ("/dev/vda", 1) | ("/dev/sda", 2) => Some(info),
            _ => None,
        }
    }

    fn is_blk_dev_mounted(&self, dev: &str) -> bool {
        let root_on_primary =
            self.ext2.is_some() && !self.root_on_usb && !self.root_on_nvme && !self.root_on_ramdisk;
        let is_root_primary = root_on_primary && self.is_primary_raw_blk_dev(dev).is_some();
        is_root_primary
            || (dev == "/dev/usb0" && self.root_on_usb)
            || (dev == "/dev/nvme0n1" && self.root_on_nvme)
            || self.ext_mounts.iter().any(|m| m.source == dev)
            || self.fat_mounts.iter().any(|m| m.source == dev)
            || self.ntfs_mounts.iter().any(|m| m.source == dev)
            || self.iso_mounts.iter().any(|m| m.source == dev)
    }

    fn find_iso_mount<'a>(&'a self, path: &'a str) -> Option<(&'a IsoMount, &'a str)> {
        for m in &self.iso_mounts {
            if path == m.mountpoint {
                return Some((m, ""));
            }
            if let Some(rest) = path.strip_prefix(&m.mountpoint) {
                if let Some(sub) = rest.strip_prefix('/') {
                    return Some((m, sub));
                }
            }
        }
        None
    }

    #[cfg(target_arch = "x86_64")]
    fn ec_wait_ibf_clear() -> bool {
        for _ in 0..20_000 {
            if (sys::ioport_in(SLOT_EC_CMD_IO, 0, 1) & 0x02) == 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    #[cfg(target_arch = "x86_64")]
    fn ec_wait_obf_set() -> bool {
        for _ in 0..20_000 {
            if (sys::ioport_in(SLOT_EC_CMD_IO, 0, 1) & 0x01) != 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    #[cfg(target_arch = "x86_64")]
    fn ec_read_u8(offset: u8) -> Option<u8> {
        if !Self::ec_wait_ibf_clear() {
            return None;
        }
        sys::ioport_out(SLOT_EC_CMD_IO, 0, 1, 0x80); // RD_EC
        if !Self::ec_wait_ibf_clear() {
            return None;
        }
        sys::ioport_out(SLOT_EC_DATA_IO, 0, 1, offset as u32);
        if !Self::ec_wait_obf_set() {
            return None;
        }
        Some(sys::ioport_in(SLOT_EC_DATA_IO, 0, 1) as u8)
    }

    #[cfg(target_arch = "x86_64")]
    fn ec_write_u8(offset: u8, val: u8) -> bool {
        if !Self::ec_wait_ibf_clear() {
            return false;
        }
        sys::ioport_out(SLOT_EC_CMD_IO, 0, 1, 0x81); // WR_EC
        if !Self::ec_wait_ibf_clear() {
            return false;
        }
        sys::ioport_out(SLOT_EC_DATA_IO, 0, 1, offset as u32);
        if !Self::ec_wait_ibf_clear() {
            return false;
        }
        sys::ioport_out(SLOT_EC_DATA_IO, 0, 1, val as u32);
        Self::ec_wait_ibf_clear()
    }

    #[cfg(target_arch = "x86_64")]
    fn ec_read_u16_le(offset: u8) -> Option<u16> {
        let lo = Self::ec_read_u8(offset)?;
        let hi = Self::ec_read_u8(offset.wrapping_add(1))?;
        Some(u16::from_le_bytes([lo, hi]))
    }

    fn query_battery_proc(&self) -> String {
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = self.battery;
            String::from("present: 0\n")
        }
        #[cfg(target_arch = "x86_64")]
        {
            use corgos_abi::acpi::{BATTERY_KIND_DELL_ECDV, BATTERY_KIND_GPD_ECF2, BATTERY_KIND_NONE};

            let b = self.battery;
            if b.kind == BATTERY_KIND_NONE || b.data_port == 0 || b.cmd_port == 0 {
                return String::from("present: 0\n");
            }
            let sts0 = sys::ioport_in(SLOT_EC_CMD_IO, 0, 1) as u8;
            if sts0 == 0xFF {
                return String::from("present: 0\n");
            }
            for _ in 0..8 {
                if (sys::ioport_in(SLOT_EC_CMD_IO, 0, 1) & 0x01) == 0 {
                    break;
                }
                let _ = sys::ioport_in(SLOT_EC_DATA_IO, 0, 1);
            }

            let (present, ac_online, bst_flags, rem, full, volt, direct_pct, src_label) =
                match b.kind {
                    BATTERY_KIND_GPD_ECF2 => {
                        let Some(ecwr) = Self::ec_read_u8(b.ecwr_off) else {
                            return String::from("present: 0\n");
                        };
                        let ac = (ecwr & 0x01) != 0;
                        let pres = (ecwr & 0x02) != 0;
                        if !pres {
                            return String::from("present: 0\n");
                        }
                        let st = Self::ec_read_u8(b.b1st_off).unwrap_or(0);
                        let fc = Self::ec_read_u16_le(b.b1fc_off).unwrap_or(0);
                        let rc = Self::ec_read_u16_le(b.b1rc_off).unwrap_or(0);
                        let vt = if b.b1vt_off != 0 {
                            Self::ec_read_u16_le(b.b1vt_off).unwrap_or(0)
                        } else {
                            0
                        };
                        let dp = if b.bpcn_off != 0 {
                            Self::ec_read_u8(b.bpcn_off).unwrap_or(0)
                        } else {
                            0
                        };
                        (pres, ac, st, rc, fc, vt, dp, "acpi-ec-ecf2")
                    }
                    BATTERY_KIND_DELL_ECDV => {
                        let Some(ecg5) = Self::ec_read_u8(0x06) else {
                            return String::from("present: 0\n");
                        };
                        let pres = (ecg5 & 0x02) != 0;
                        if !pres {
                            return String::from("present: 0\n");
                        }
                        let ac = Self::ec_read_u8(0x00).is_some_and(|v| (v & 0x01) != 0);
                        let _ = Self::ec_write_u8(0x03, 1);
                        let st = Self::ec_read_u8(0x10).unwrap_or(0);
                        let rc = Self::ec_read_u16_le(0x16).unwrap_or(0);
                        let vt = Self::ec_read_u16_le(0x14).unwrap_or(0);
                        let mut fc = Self::ec_read_u16_le(0x1E).unwrap_or(0);
                        if fc == 0 || fc == 0xFFFF {
                            fc = Self::ec_read_u16_le(0x20).unwrap_or(0);
                        }
                        (pres, ac, st, rc, fc, vt, 0u8, "dell-ecdv")
                    }
                    _ => return String::from("present: 0\n"),
                };
            if !present {
                return String::from("present: 0\n");
            }
            let pct: u32 = if (1..=100).contains(&direct_pct) {
                direct_pct as u32
            } else if full > 0 && full != 0xFFFF && rem != 0xFFFF {
                ((rem as u32)
                    .saturating_mul(100)
                    .saturating_add(full as u32 / 2)
                    / (full as u32))
                    .min(100)
            } else {
                0
            };
            let state = if (bst_flags & 0x04) != 0 {
                "critical"
            } else if (bst_flags & 0x02) != 0 {
                "charging"
            } else if (bst_flags & 0x01) != 0 {
                "discharging"
            } else if ac_online && pct >= 99 {
                "full"
            } else {
                "idle"
            };
            format!(
                "present: 1\nac_online: {}\nstate: {state}\npercent: {pct}\nremaining_mah: {rem}\nfull_mah: {full}\nvoltage_mv: {volt}\nsource: {src_label} ({:#x}/{:#x})\n",
                if ac_online { 1 } else { 0 },
                b.data_port,
                b.cmd_port
            )
        }
    }

    fn render_proc_file(&self, name: &str) -> Option<String> {
        match name {
            "perf" => {
                let info = sys::sysinfo().ok()?;
                let mut out = String::from(
                    "CPU  HW_PMU  SAMPLES  CYCLES          INSTRUCTIONS    SYSCALLS  IPC       IRQS      IPIS_TX   IPIS_RX   CTX_SW    PF    BUSY_MS  IDLE_MS  FREE_MAG\n",
                );
                for cpu in 0..info.cpu_count {
                    if let Ok(ro) = sys::perf_read(CAP_PERF_READER, cpu) {
                        let s = ro.latest;
                        out.push_str(&format!(
                            "{:<4} {:<7} {:<8} {:<15} {:<15} {:<9} {:<9} {:<9} {:<9} {:<9} {:<9} {:<5} {:<8} {:<8} {}\n",
                            s.cpu_id,
                            if s.pmu_hw_enabled != 0 { "yes" } else { "tsc" },
                            s.sample_seq,
                            s.cycles,
                            s.instructions,
                            s.syscalls,
                            s.ipc_calls,
                            s.irqs,
                            s.ipis_sent,
                            s.ipis_recv,
                            s.ctx_switches,
                            s.page_faults,
                            s.busy_ns / 1_000_000,
                            s.idle_ns / 1_000_000,
                            s.local_free_pages,
                        ));
                    }
                }
                Some(out)
            }
            "profile" => {
                let hdr = sys::perf_profile_status(CAP_PERF_READER).ok()?;
                Some(format!(
                    "active: {}\nsample_hz: {}\ncpu_count: {}\nring_cap: {}\ntotal_samples: {}\n",
                    hdr.active, hdr.sample_hz, hdr.cpu_count, hdr.ring_cap, hdr.total_samples
                ))
            }
            "cpuinfo" => {
                let info = sys::sysinfo().ok()?;
                let isa = if info.arch == ARCH_X86_64_V3 {
                    "x86-64-v3"
                } else if info.arch == ARCH_X86_64_V2 {
                    "x86-64-v2"
                } else {
                    "ARMv8.4-A"
                };
                Some(format!(
                    "arch: {isa}\ncpus_total: {}\ncpus_online: {}\nfeatures_lo: {:#018x}\nfeatures_hi: {:#018x}\n",
                    info.cpu_count, info.online_cpus, info.cpu_features_lo, info.cpu_features_hi
                ))
            }
            "meminfo" => {
                if let Ok(m) = sys::mem_stats() {
                    let used_kib = m.usable_ram_bytes.saturating_sub(m.free_ram_bytes) / 1024;
                    Some(format!(
                        "MemTotal:         {:>10} kB\n\
                         MemFree:          {:>10} kB\n\
                         MemAvailable:     {:>10} kB\n\
                         MemUsed:          {:>10} kB\n\
                         PhysTotal:        {:>10} kB\n\
                         BootReserved:     {:>10} kB\n\
                         Initrd:           {:>10} kB\n\
                         BitmapFree:       {:>10} kB\n\
                         MagazineFree:     {:>10} kB\n\
                         FrameCaps:        {:>10} kB\n\
                         DmaCaps:          {:>10} kB\n\
                         UserAnon:         {:>10} kB\n\
                         PageTables:       {:>10} kB\n\
                         KernelHeap:       {:>10} kB\n\
                         KernelStacks:     {:>10} kB\n\
                         KernelOther:      {:>10} kB\n\
                         AllocPagesTotal:  {:>10}\n\
                         FreedPagesTotal:  {:>10}\n\
                         LiveAllocPages:   {:>10}\n\
                         AllocCalls:       {:>10}\n\
                         FreeCalls:        {:>10}\n\
                         CowRefEntries:    {:>10}\n\
                         ManagedFrameRuns: {:>10}\n\
                         ActiveAspaces:    {:>10}\n\
                         ActiveThreads:    {:>10}\n\
                         ConservationDelta:{:>10}\n\
                         CategoryDelta:    {:>10}\n",
                        m.usable_ram_bytes / 1024,
                        m.free_ram_bytes / 1024,
                        m.free_ram_bytes / 1024,
                        used_kib,
                        m.phys_total_bytes / 1024,
                        m.boot_reserved_bytes / 1024,
                        m.initrd_bytes / 1024,
                        m.bitmap_free_pages * 4,
                        m.magazine_free_pages * 4,
                        m.frame_cap_pages * 4,
                        m.dma_cap_pages * 4,
                        m.user_anon_pages * 4,
                        m.page_table_pages * 4,
                        m.kernel_heap_pages * 4,
                        m.kernel_stack_pages * 4,
                        m.other_kernel_pages * 4,
                        m.alloc_pages_total,
                        m.freed_pages_total,
                        m.live_allocated_pages,
                        m.alloc_calls,
                        m.free_calls,
                        m.cow_ref_entries,
                        m.managed_frame_runs,
                        m.active_aspaces,
                        m.active_threads,
                        m.conservation_delta_pages,
                        m.category_delta_pages,
                    ))
                } else {
                    let info = sys::sysinfo().ok()?;
                    Some(format!(
                        "MemTotal: {} KiB\nMemFree:  {} KiB\n",
                        info.total_ram_bytes / 1024,
                        info.free_ram_bytes / 1024
                    ))
                }
            }
            "uptime" => {
                let ns = sys::clock_ns();
                Some(format!(
                    "{}.{:03}s\n",
                    ns / 1_000_000_000,
                    (ns % 1_000_000_000) / 1_000_000
                ))
            }
            "time" => {
                let snap = sys::clock_realtime_snapshot();
                let civil = corgos_abi::time::CivilTime::from_unix(snap.unix_sec, snap.unix_nsec);
                let src = corgos_abi::time::ClockSource::from_u32(snap.source).as_str();
                Some(format!(
                    "utc: {civil}\nunix_sec: {}\nunix_nsec: {}\nuptime_ns: {}\nsource: {src}\nstratum: {}\nfreq_ppb: {}\nlast_offset_ns: {}\nlast_rtt_ns: {}\nsync_count: {}\n",
                    snap.unix_sec,
                    snap.unix_nsec,
                    snap.mono_ns,
                    snap.stratum,
                    snap.freq_ppb,
                    snap.last_offset_ns,
                    snap.last_rtt_ns,
                    snap.sync_count,
                ))
            }
            "dmesg" => {
                let mut cursor = 0u64;
                let mut out = String::new();
                let mut buf = [0u8; 4096];
                while out.len() < 262_144 {
                    match sys::console_log_read(CAP_PERF_READER, &mut cursor, &mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            out.push_str(core::str::from_utf8(&buf[..n]).unwrap_or(""));
                        }
                    }
                }
                Some(out)
            }
            "nvme" => self.query_nvme_proc(),
            "gfx" => self.query_gfx_proc(),
            "audio" => self.query_audio_proc(),
            "usb" => self.query_usb_proc().or_else(|| {
                self.proc_tables
                    .get("usb")
                    .and_then(|v| core::str::from_utf8(v).ok())
                    .map(String::from)
            }),
            "mounts" => {
                let mut out = String::new();
                if let Some(ref fs) = self.ext2 {
                    let fstype = if fs.features().has_extents() {
                        "ext4"
                    } else if fs.features().has_journal() {
                        "ext3"
                    } else {
                        "ext2"
                    };
                    let dev = if self.root_on_ramdisk {
                        "/dev/ram0"
                    } else if self.root_on_nvme {
                        "/dev/nvme0n1"
                    } else if self.root_on_usb {
                        "/dev/usb0"
                    } else {
                        match query_primary_blk().map(|b| b.backend) {
                            Some(2) => "/dev/sda",
                            Some(4) => "/dev/ram0",
                            _ => "/dev/vda",
                        }
                    };
                    out.push_str(&format!("{dev} / {fstype} rw 0 0\n"));
                }
                out.push_str("proc /proc procfs ro 0 0\n");
                out.push_str("devfs /dev devfs rw 0 0\n");
                out.push_str("tmpfs /tmp tmpfs rw 0 0\n");
                for m in &self.ext_mounts {
                    out.push_str(&format!(
                        "{} {} {} rw 0 0\n",
                        m.source,
                        m.mountpoint,
                        ext_fstype(&m.fs)
                    ));
                }
                for m in &self.fat_mounts {
                    out.push_str(&format!("{} {} vfat rw 0 0\n", m.source, m.mountpoint));
                }
                for m in &self.ntfs_mounts {
                    out.push_str(&format!("{} {} {} ro 0 0\n", m.source, m.mountpoint, m.fs.fstype()));
                }
                for m in &self.iso_mounts {
                    out.push_str(&format!(
                        "{} {} iso9660 ro 0 0\n",
                        m.source, m.mountpoint
                    ));
                }
                Some(out)
            }
            "iostat" => {
                let mut out = String::new();
                if let Some(b) = query_primary_blk() {
                    let (dev, kind) = match b.backend {
                        2 => ("sda", "ahci-sata"),
                        4 => ("ram0", "ramdisk"),
                        _ => ("vda", "virtio-blk"),
                    };
                    out.push_str(&format!(
                        "{dev} {kind} {} {} {} {} {} {}\n",
                        b.sectors, b.sec_sz, b.r_ops, b.w_ops, b.r_sec, b.w_sec
                    ));
                }
                if let Some(b) = self.query_nvme_blk() {
                    out.push_str(&format!(
                        "nvme0n1 nvme-pci {} {} {} {} {} {}\n",
                        b.sectors, b.sec_sz, b.r_ops, b.w_ops, b.r_sec, b.w_sec
                    ));
                }
                for idx in 0..MAX_USB_BLK {
                    if let Some(b) = self.query_usb_blk_idx(idx) {
                        out.push_str(&format!(
                            "usb{idx} usb-scsi {} {} {} {} {} {}\n",
                            b.sectors, b.sec_sz, b.r_ops, b.w_ops, b.r_sec, b.w_sec
                        ));
                    } else {
                        break;
                    }
                }
                if let Some(extra) = self.proc_tables.get("iostat_extra") {
                    if let Ok(s) = core::str::from_utf8(extra) {
                        out.push_str(s);
                    }
                }
                Some(out)
            }
            "uefi" => {
                #[cfg(target_arch = "x86_64")]
                let arch = "x86_64";
                #[cfg(target_arch = "aarch64")]
                let arch = "aarch64";
                Some(format!(
                    "uefi=1 arch={arch} live={}\n",
                    if self.root_on_ramdisk { 1 } else { 0 }
                ))
            }
            "acpi" => {
                let mut tables =
                    alloc::vec![corgos_abi::acpi::AcpiTableSummary::default(); corgos_abi::acpi::MAX_ACPI_TABLES];
                let count = sys::acpi_list_tables(CAP_PERF_READER, &mut tables).ok()?;
                let n = count.min(tables.len());
                let mut out = String::from(
                    "IDX SIG  INST REV  LENGTH   PHYS               OEM    TABLE_ID CSUM\n",
                );
                for (i, t) in tables[..n].iter().enumerate() {
                    let sig = core::str::from_utf8(&t.signature).unwrap_or("????");
                    let oem = core::str::from_utf8(&t.oem_id).unwrap_or("").trim();
                    let tid = core::str::from_utf8(&t.oem_table_id).unwrap_or("").trim();
                    let ok = if t.checksum_ok != 0 { "ok" } else { "bad" };
                    out.push_str(&format!(
                        "{:<3} {:<4} {:<4} {:<4} {:<8} {:#018x} {:<6} {:<8} {ok}\n",
                        i, sig, t.instance, t.revision, t.length, t.phys_addr, oem, tid
                    ));
                }
                Some(out)
            }
            "battery" => Some(self.query_battery_proc()),
            "efi" => {
                use corgos_abi::efi::*;
                let mut out = String::new();
                if let Ok(info) = sys::efi_var_query_info(CAP_PERF_READER, EFI_VARIABLE_DEFAULT_NV_BS_RT) {
                    if info.supported != 0 {
                        out.push_str(&format!(
                            "nvram_max_bytes: {}\nnvram_remaining_bytes: {}\nnvram_max_var_bytes: {}\n",
                            info.max_storage_bytes,
                            info.remaining_storage_bytes,
                            info.max_variable_bytes
                        ));
                    } else {
                        out.push_str("nvram_runtime: unavailable\n");
                    }
                }
                let mut name_buf = [0u8; 256];
                let mut cur_len = 0usize;
                let mut guid = [0u8; 16];
                let mut count = 0usize;
                let mut val_buf = alloc::vec![0u8; EFI_VAR_MAX_DATA_BYTES];
                while count < 256 {
                    let Ok((st, next_len)) =
                        sys::efi_var_next(CAP_PERF_READER, &mut name_buf, cur_len, &mut guid)
                    else {
                        break;
                    };
                    if st != EFI_SUCCESS || next_len == 0 {
                        break;
                    }
                    cur_len = next_len;
                    count += 1;
                    let name = core::str::from_utf8(&name_buf[..next_len]).unwrap_or("?");
                    let g_fmt = format_guid(&guid);
                    let g_str = core::str::from_utf8(&g_fmt).unwrap_or("?");
                    let (attrs, size) = match sys::efi_var_get(
                        CAP_PERF_READER,
                        &name_buf[..next_len],
                        &guid,
                        &mut val_buf,
                    ) {
                        Ok((_, a, sz)) => (a, sz),
                        Err(_) => (0, 0),
                    };
                    out.push_str(&format!("{name}-{g_str} attrs={attrs:#x} size={size}\n"));
                }
                Some(out)
            }
            "blk" => {
                let mut out = String::new();
                let root_on_primary =
                    self.ext2.is_some() && !self.root_on_usb && !self.root_on_nvme && !self.root_on_ramdisk;
                if self.root_on_ramdisk {
                    let bytes = self.ext2.as_ref().map_or(0, |fs| fs.device().block_count() * 4096);
                    out.push_str(&format!("ram0 disk ramdisk {bytes} ext2 /\n"));
                }
                if let Some(b) = query_primary_blk() {
                    let (dev, transport) = match b.backend {
                        2 => ("sda", "sata"),
                        4 => ("ram0", "ramdisk"),
                        _ => ("vda", "virtio"),
                    };
                    let dev_path = format!("/dev/{dev}");
                    let (fstype, mount) = if root_on_primary {
                        let ft = match self.ext2.as_ref() {
                            Some(fs) if fs.features().has_extents() => "ext4",
                            Some(fs) if fs.features().has_journal() => "ext3",
                            _ => "ext2",
                        };
                        (ft, "/")
                    } else if let Some(m) = self.ext_mounts.iter().find(|m| m.source == dev_path) {
                        (ext_fstype(&m.fs), m.mountpoint.as_str())
                    } else if let Some(m) = self.fat_mounts.iter().find(|m| m.source == dev_path) {
                        ("vfat", m.mountpoint.as_str())
                    } else {
                        ("raw", dev_path.as_str())
                    };
                    let bytes = b.sectors.saturating_mul(b.sec_sz as u64);
                    out.push_str(&format!("{dev} disk {transport} {bytes} {fstype} {mount}\n"));
                }
                if let Some(b) = self.query_nvme_blk() {
                    let bytes = b.sectors.saturating_mul(b.sec_sz as u64);
                    let (fstype, mount) = if self.root_on_nvme {
                        let ft = self.ext2.as_ref().map_or("ext2", ext_fstype);
                        (ft, "/")
                    } else if let Some(m) = self.ext_mounts.iter().find(|m| m.source == "/dev/nvme0n1") {
                        (ext_fstype(&m.fs), m.mountpoint.as_str())
                    } else if b.writable {
                        ("scratch", "/dev/nvme0n1")
                    } else {
                        ("ro-raw", "/dev/nvme0n1")
                    };
                    out.push_str(&format!("nvme0n1 disk nvme {bytes} {fstype} {mount}\n"));
                }
                for idx in 0..MAX_USB_BLK {
                    let Some(b) = self.query_usb_blk_idx(idx) else {
                        break;
                    };
                    let bytes = b.sectors.saturating_mul(b.sec_sz as u64);
                    let dev_path = format!("/dev/usb{idx}");
                    let (fstype, mount) = if idx == 0 && self.root_on_usb {
                        ("ext2", "/")
                    } else if let Some(m) = self.ext_mounts.iter().find(|m| m.source == dev_path) {
                        (ext_fstype(&m.fs), m.mountpoint.as_str())
                    } else if let Some(m) = self.fat_mounts.iter().find(|m| m.source == dev_path) {
                        ("vfat", m.mountpoint.as_str())
                    } else if let Some(m) = self.ntfs_mounts.iter().find(|m| m.source == dev_path) {
                        (m.fs.fstype(), m.mountpoint.as_str())
                    } else if let Some(m) = self.iso_mounts.iter().find(|m| m.source == dev_path) {
                        ("iso9660", m.mountpoint.as_str())
                    } else {
                        ("raw", dev_path.as_str())
                    };
                    out.push_str(&format!("usb{idx} disk usb {bytes} {fstype} {mount}\n"));
                }
                let mut loop_idx = 0usize;
                for m in &self.iso_mounts {
                    if matches!(m.backing, IsoBacking::ExtFile) {
                        out.push_str(&format!(
                            "loop{loop_idx} loop iso {} iso9660 {}\n",
                            m.source_size, m.mountpoint
                        ));
                        loop_idx += 1;
                    }
                }
                if let Some(extra) = self.proc_tables.get("blk_extra") {
                    if let Ok(s) = core::str::from_utf8(extra) {
                        out.push_str(s);
                    }
                }
                Some(out)
            }
            other => self
                .proc_tables
                .get(other)
                .and_then(|v| core::str::from_utf8(v).ok())
                .map(String::from),
        }
    }

    fn stat_path_entry(&mut self, path: &str, nofollow: bool) -> Result<PosixStat, i32> {
        if path == "/tmp" {
            Ok(PosixStat {
                st_mode: S_IFDIR | 0o1777,
                st_nlink: 2,
                st_blksize: 4096,
                ..Default::default()
            })
        } else if path == "/proc" {
            Ok(PosixStat {
                st_mode: S_IFDIR | 0o555,
                st_nlink: 2,
                st_blksize: 4096,
                ..Default::default()
            })
        } else if path == "/dev" {
            Ok(PosixStat {
                st_mode: S_IFDIR | 0o755,
                st_nlink: 2,
                st_blksize: 4096,
                ..Default::default()
            })
        } else if let Some(sub) = path.strip_prefix("/proc/") {
            let mode = if sub == "dmesg" {
                S_IFREG | 0o400
            } else {
                S_IFREG | 0o444
            };
            self.render_proc_file(sub)
                .map(|s| PosixStat {
                    st_mode: mode,
                    st_nlink: 1,
                    st_size: s.len() as i64,
                    st_blksize: 4096,
                    ..Default::default()
                })
                .ok_or(-ENOENT)
        } else if let Some(usb_idx) = parse_usb_dev_idx(path) {
            if let Some(b) = self.query_usb_blk_idx(usb_idx) {
                Ok(PosixStat {
                    st_mode: S_IFBLK | 0o660,
                    st_nlink: 1,
                    st_size: b.sectors.saturating_mul(b.sec_sz as u64) as i64,
                    st_blksize: b.sec_sz as i64,
                    st_blocks: b.sectors as i64,
                    ..Default::default()
                })
            } else {
                Err(-ENOENT)
            }
        } else if path == "/dev/nvme0n1" {
            if let Some(b) = self.query_nvme_blk() {
                Ok(PosixStat {
                    st_mode: S_IFBLK | if b.writable { 0o660 } else { 0o440 },
                    st_nlink: 1,
                    st_size: b.sectors.saturating_mul(b.sec_sz as u64) as i64,
                    st_blksize: b.sec_sz as i64,
                    st_blocks: b.sectors as i64,
                    ..Default::default()
                })
            } else {
                Err(-ENOENT)
            }
        } else if let Some(b) = self.is_primary_raw_blk_dev(path) {
            Ok(PosixStat {
                st_mode: S_IFBLK | if b.writable { 0o660 } else { 0o440 },
                st_nlink: 1,
                st_size: b.sectors.saturating_mul(b.sec_sz as u64) as i64,
                st_blksize: b.sec_sz as i64,
                st_blocks: b.sectors as i64,
                ..Default::default()
            })
        } else if matches!(
            path,
            "/dev/ttyS0" | "/dev/ttyS1" | "/dev/console" | "/dev/null" | "/dev/zero"
        ) {
            Ok(PosixStat {
                st_mode: S_IFCHR | 0o666,
                st_nlink: 1,
                ..Default::default()
            })
        } else if let Some(sub) = path.strip_prefix("/tmp/") {
            self.tmpfs
                .get(sub)
                .map(|v| PosixStat {
                    st_mode: v.mode,
                    st_nlink: 1,
                    st_uid: v.uid,
                    st_gid: v.gid,
                    st_size: v.len() as i64,
                    st_blksize: 4096,
                    ..Default::default()
                })
                .ok_or(-ENOENT)
        } else if let Some((m, sub)) = self.find_iso_mount(path) {
            let entry_res = match &m.backing {
                IsoBacking::BlkDev(dev) => {
                    let src = BlkIsoSource {
                        dev,
                        size: m.source_size,
                    };
                    iso9660::resolve_path(&src, &m.vol, sub)
                }
                IsoBacking::ExtFile => match self.ext2.as_ref() {
                    Some(fs) => {
                        let src = ExtIsoSource {
                            fs,
                            path: &m.source,
                            size: m.source_size,
                        };
                        iso9660::resolve_path(&src, &m.vol, sub)
                    }
                    None => Err(-ENOENT),
                },
            };
            entry_res.map(|e| PosixStat {
                st_ino: e.extent_lba as u64,
                st_mode: if e.is_dir { S_IFDIR | 0o555 } else { S_IFREG | 0o444 },
                st_nlink: if e.is_dir { 2 } else { 1 },
                st_size: e.size as i64,
                st_blksize: 2048,
                st_blocks: (e.size as u64).div_ceil(512) as i64,
                ..Default::default()
            })
        } else if let Some((idx, sub)) = self.find_fat_mount_sub(path) {
            self.fat_mounts[idx].fs.stat_path(sub).map(|mut st| {
                st.st_dev = (idx as u64) + 100;
                st
            })
        } else if let Some((idx, sub)) = self.find_ntfs_mount_sub(path) {
            self.ntfs_mounts[idx].fs.stat_path(sub).map(|mut st| {
                st.st_dev = (idx as u64) + 200;
                st
            })
        } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
            let fs = &self.ext_mounts[idx].fs;
            let res = if nofollow {
                fs.lstat_path(sub)
            } else {
                fs.stat_path(sub)
            };
            res.map(|mut st| {
                st.st_dev = (idx as u64) + 2;
                st
            })
        } else if let Some(fs) = self.ext2.as_ref() {
            if nofollow {
                fs.lstat_path(path)
            } else {
                fs.stat_path(path)
            }
        } else {
            Err(-ENOENT)
        }
    }

    fn handle_stat_open_read(
        &mut self,
        op: u64,
        path: &str,
        msg: &IpcMsg,
        data_shm: u32,
    ) -> Option<IpcMsg> {
        let mut reply = IpcMsg::default();
        match op {
            x if x == PosixOp::Stat as u64 || x == PosixOp::Lstat as u64 => {
                let nofollow = x == PosixOp::Lstat as u64;
                match self.stat_path_entry(path, nofollow) {
                    Ok(st) => {
                        // SAFETY: `PosixStat` is a `#[repr(C)]` plain-old-data ABI struct with no uninit padding.
                        let bytes = unsafe {
                            core::slice::from_raw_parts(
                                &st as *const PosixStat as *const u8,
                                core::mem::size_of::<PosixStat>(),
                            )
                        };
                        write_shm_bytes(data_shm, bytes, self.scratch_va);
                        reply.words[0] = 0;
                    }
                    Err(e) => reply.words[0] = (e as i64) as u64,
                }
            }

            x if x == PosixOp::Open as u64 => {
                let flags = msg.words[1] as u32;
                let mode = msg.words[2] as u32;
                let (uid, gid) = unpack_owner(msg.words[3]);
                let res: Result<u64, i32> = if let Some(sub) = path.strip_prefix("/tmp/") {
                    if !self.tmpfs.contains_key(sub) {
                        if (flags & O_CREAT) != 0 {
                            if self.tmpfs.len() >= MAX_TMPFS_FILES {
                                Err(-ENOSPC)
                            } else {
                                let eff_mode = if mode == 0 { 0o644 } else { mode & 0o777 };
                                self.tmpfs.insert(
                                    String::from(sub),
                                    TmpFile::new_with_meta(eff_mode, uid, gid),
                                );
                                Ok(0)
                            }
                        } else {
                            Err(-ENOENT)
                        }
                    } else {
                        if (flags & O_TRUNC) != 0 {
                            if let Some(v) = self.tmpfs.get_mut(sub) {
                                self.tmpfs_bytes = self.tmpfs_bytes.saturating_sub(v.len());
                                v.clear();
                            }
                        }
                        Ok(0)
                    }
                } else if let Some(sub) = path.strip_prefix("/proc/") {
                    if (sub == "usb" && self.has_usb_blk)
                        || (sub == "nvme" && self.has_nvme_blk)
                        || (sub == "gfx" && self.has_gfx)
                        || (sub == "audio" && self.has_audio)
                        || self.render_proc_file(sub).is_some()
                    {
                        Ok(0)
                    } else {
                        Err(-ENOENT)
                    }
                } else if let Some(usb_idx) = parse_usb_dev_idx(path) {
                    if self.query_usb_blk_idx(usb_idx).is_some() {
                        if self.is_blk_dev_mounted(path)
                            && (flags & (O_WRONLY | O_RDWR | O_TRUNC)) != 0
                        {
                            Err(-EBUSY)
                        } else {
                            Ok(0)
                        }
                    } else {
                        Err(-ENOENT)
                    }
                } else if path == "/dev/nvme0n1" {
                    if let Some(b) = self.query_nvme_blk() {
                        if self.is_blk_dev_mounted("/dev/nvme0n1")
                            && (flags & (O_WRONLY | O_RDWR | O_TRUNC)) != 0
                        {
                            Err(-EBUSY)
                        } else if !b.writable && (flags & (O_WRONLY | O_RDWR | O_TRUNC)) != 0 {
                            Err(-EROFS)
                        } else {
                            Ok(0)
                        }
                    } else {
                        Err(-ENOENT)
                    }
                } else if let Some(b) = self.is_primary_raw_blk_dev(path) {
                    if self.is_blk_dev_mounted(path)
                        && (flags & (O_WRONLY | O_RDWR | O_TRUNC)) != 0
                    {
                        Err(-EBUSY)
                    } else if !b.writable && (flags & (O_WRONLY | O_RDWR | O_TRUNC)) != 0 {
                        Err(-EROFS)
                    } else {
                        Ok(0)
                    }
                } else if path == "/" || path == "/proc" || path == "/dev" || path == "/tmp" {
                    Ok(0)
                } else if let Some((m, sub)) = self.find_iso_mount(path) {
                    if (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0 {
                        Err(-EROFS)
                    } else {
                        match &m.backing {
                            IsoBacking::BlkDev(dev) => {
                                let src = BlkIsoSource {
                                    dev,
                                    size: m.source_size,
                                };
                                iso9660::resolve_path(&src, &m.vol, sub).map(|_| 0)
                            }
                            IsoBacking::ExtFile => match self.ext2.as_ref() {
                                Some(fs) => {
                                    let src = ExtIsoSource {
                                        fs,
                                        path: &m.source,
                                        size: m.source_size,
                                    };
                                    iso9660::resolve_path(&src, &m.vol, sub).map(|_| 0)
                                }
                                None => Err(-ENOENT),
                            },
                        }
                    }
                } else if let Some((idx, sub)) = self.find_fat_mount_sub(path) {
                    open_on_fat(&mut self.fat_mounts[idx].fs, sub, flags)
                } else if let Some((idx, sub)) = self.find_ntfs_mount_sub(path) {
                    if (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) != 0 {
                        Err(-EROFS)
                    } else {
                        self.ntfs_mounts[idx].fs.stat_path(sub).map(|_| 0)
                    }
                } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    open_on_ext(&mut self.ext_mounts[idx].fs, sub, flags, mode, uid, gid)
                } else if let Some(fs) = self.ext2.as_mut() {
                    open_on_ext(fs, path, flags, mode, uid, gid)
                } else {
                    Err(-ENOENT)
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Read as u64 => {
                let offset = msg.words[1] as usize;
                let max_len = (msg.words[2] as usize).min(VFS_SHM_MAX);
                let res: Result<usize, i32> = if let Some(usb_idx) = parse_usb_dev_idx(path) {
                    match self.read_raw_blk_direct(SLOT_USB_BLK_EP, usb_idx, offset, max_len, data_shm) {
                        Ok((n, true)) => {
                            reply.words[0] = n as u64;
                            return Some(reply);
                        }
                        Ok((n, false)) => Ok(n),
                        Err(e) => Err(e),
                    }
                } else if path == "/dev/nvme0n1" {
                    match self.read_raw_blk_direct(SLOT_NVME_EP, 0, offset, max_len, data_shm) {
                        Ok((n, true)) => {
                            reply.words[0] = n as u64;
                            return Some(reply);
                        }
                        Ok((n, false)) => Ok(n),
                        Err(e) => Err(e),
                    }
                } else if self.is_primary_raw_blk_dev(path).is_some() {
                    match self.read_raw_blk_direct(SLOT_BLK_EP, 0, offset, max_len, data_shm) {
                        Ok((n, true)) => {
                            reply.words[0] = n as u64;
                            return Some(reply);
                        }
                        Ok((n, false)) => Ok(n),
                        Err(e) => Err(e),
                    }
                } else if let Some(sub) = path.strip_prefix("/proc/") {
                    match self.render_proc_file(sub) {
                        Some(s) => {
                            let b = s.as_bytes();
                            if offset >= b.len() {
                                Ok(0)
                            } else {
                                let end = (offset + max_len).min(b.len());
                                let n = end - offset;
                                self.io_buf[..n].copy_from_slice(&b[offset..end]);
                                Ok(n)
                            }
                        }
                        None => Err(-ENOENT),
                    }
                } else if let Some(sub) = path.strip_prefix("/tmp/") {
                    match self.tmpfs.get(sub) {
                        Some(v) => {
                            if offset >= v.len() || max_len == 0 {
                                Ok(0)
                            } else if data_shm != 0 {
                                let pages = max_len.div_ceil(4096).clamp(1, VFS_SHM_PAGES) as u64;
                                if sys::vm_map(
                                    CAP_SELF_ASPACE,
                                    data_shm,
                                    self.scratch_va,
                                    VmPerms::READ | VmPerms::WRITE,
                                    pages,
                                )
                                .is_ok()
                                {
                                    // SAFETY: `self.scratch_va` maps `data_shm` RW for `pages * 4096 >= max_len`.
                                    let dst = unsafe {
                                        core::slice::from_raw_parts_mut(
                                            self.scratch_va as *mut u8,
                                            max_len,
                                        )
                                    };
                                    let n = v.read_at(offset, dst);
                                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, pages);
                                    reply.words[0] = n as u64;
                                    return Some(reply);
                                }
                                Ok(v.read_at(offset, &mut self.io_buf[..max_len]))
                            } else {
                                Ok(v.read_at(offset, &mut self.io_buf[..max_len]))
                            }
                        }
                        None => Err(-ENOENT),
                    }
                } else if let Some((m_idx, sub_str)) = self
                    .iso_mounts
                    .iter()
                    .enumerate()
                    .find_map(|(i, m)| {
                        if path == m.mountpoint {
                            Some((i, String::new()))
                        } else {
                            path.strip_prefix(&m.mountpoint)
                                .and_then(|r| r.strip_prefix('/'))
                                .map(|s| (i, String::from(s)))
                        }
                    })
                {
                    let m = &self.iso_mounts[m_idx];
                    match &m.backing {
                        IsoBacking::BlkDev(dev) => {
                            let src = BlkIsoSource {
                                dev,
                                size: m.source_size,
                            };
                            iso9660::resolve_path(&src, &m.vol, &sub_str).and_then(|e| {
                                iso9660::read_file_slice(
                                    &src,
                                    &e,
                                    offset as u64,
                                    &mut self.io_buf[..max_len],
                                )
                            })
                        }
                        IsoBacking::ExtFile => {
                            if let Some(fs) = self.ext2.as_ref() {
                                let src = ExtIsoSource {
                                    fs,
                                    path: &m.source,
                                    size: m.source_size,
                                };
                                iso9660::resolve_path(&src, &m.vol, &sub_str).and_then(|e| {
                                    iso9660::read_file_slice(
                                        &src,
                                        &e,
                                        offset as u64,
                                        &mut self.io_buf[..max_len],
                                    )
                                })
                            } else {
                                Err(-ENOENT)
                            }
                        }
                    }
                } else if let Some((idx, sub)) = self.find_fat_mount_sub(path) {
                    match read_on_fat(
                        &mut self.fat_mounts[idx].fs,
                        sub,
                        offset,
                        max_len,
                        data_shm,
                        self.scratch_va,
                        &mut self.io_buf,
                    ) {
                        Ok((n, true)) => {
                            reply.words[0] = n as u64;
                            return Some(reply);
                        }
                        Ok((n, false)) => Ok(n),
                        Err(e) => Err(e),
                    }
                } else if let Some((idx, sub)) = self.find_ntfs_mount_sub(path) {
                    let direct_res = if data_shm != 0 && max_len > 0 {
                        let pages = max_len.div_ceil(4096).clamp(1, VFS_SHM_PAGES) as u64;
                        if sys::vm_map(
                            CAP_SELF_ASPACE,
                            data_shm,
                            self.scratch_va,
                            VmPerms::READ | VmPerms::WRITE,
                            pages,
                        )
                        .is_ok()
                        {
                            // SAFETY: `self.scratch_va` maps `data_shm` RW for `pages * 4096 >= max_len`.
                            let dst = unsafe {
                                core::slice::from_raw_parts_mut(self.scratch_va as *mut u8, max_len)
                            };
                            let r = self.ntfs_mounts[idx].fs.read_file(sub, offset, dst);
                            let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, pages);
                            Some(r)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    match direct_res {
                        Some(Ok(n)) => {
                            reply.words[0] = n as u64;
                            return Some(reply);
                        }
                        Some(Err(e)) => Err(e),
                        None => self.ntfs_mounts[idx]
                            .fs
                            .read_file(sub, offset, &mut self.io_buf[..max_len]),
                    }
                } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    match read_on_ext(
                        &self.ext_mounts[idx].fs,
                        sub,
                        offset,
                        max_len,
                        data_shm,
                        self.scratch_va,
                        &mut self.io_buf,
                    ) {
                        Ok((n, true)) => {
                            reply.words[0] = n as u64;
                            return Some(reply);
                        }
                        Ok((n, false)) => Ok(n),
                        Err(e) => Err(e),
                    }
                } else if let Some(fs) = self.ext2.as_ref() {
                    match read_on_ext(
                        fs,
                        path,
                        offset,
                        max_len,
                        data_shm,
                        self.scratch_va,
                        &mut self.io_buf,
                    ) {
                        Ok((n, true)) => {
                            reply.words[0] = n as u64;
                            return Some(reply);
                        }
                        Ok((n, false)) => Ok(n),
                        Err(e) => Err(e),
                    }
                } else {
                    Err(-ENOENT)
                };
                match res {
                    Ok(n) => {
                        let written = write_shm_bytes(data_shm, &self.io_buf[..n], self.scratch_va);
                        reply.words[0] = written as u64;
                    }
                    Err(e) => reply.words[0] = (e as i64) as u64,
                }
            }

            _ => return None,
        }
        Some(reply)
    }

    fn handle_mount_and_dents(
        &mut self,
        op: u64,
        path: &str,
        msg: &IpcMsg,
        data_shm: u32,
    ) -> Option<IpcMsg> {
        let mut reply = IpcMsg::default();
        match op {
            x if x == PosixOp::ProcPublish as u64 => {
                let len = (msg.words[1] as usize).min(VFS_SHM_MAX);
                let mut buf = alloc::vec![0u8; len];
                let got = read_shm_bytes(data_shm, len, &mut buf, self.scratch_va);
                buf.truncate(got);
                let key = path.trim_start_matches("/proc/").trim_start_matches('/');
                if !key.is_empty() {
                    self.proc_tables.insert(String::from(key), buf);
                    reply.words[0] = 0;
                } else {
                    reply.words[0] = (-EINVAL as i64) as u64;
                }
            }

            x if x == PosixOp::Mount as u64 => {
                let target = read_shm_str(data_shm, msg.words[1] as usize, self.scratch_va);
                let target_clean = target.trim_end_matches('/');
                if target_clean.is_empty()
                    || !target_clean.starts_with('/')
                    || matches!(target_clean, "/proc" | "/dev" | "/tmp")
                {
                    reply.words[0] = (-EINVAL as i64) as u64;
                    return Some(reply);
                }
                if self.iso_mounts.iter().any(|m| m.mountpoint == target_clean)
                    || self.ext_mounts.iter().any(|m| m.mountpoint == target_clean)
                    || self.fat_mounts.iter().any(|m| m.mountpoint == target_clean)
                    || self.ntfs_mounts.iter().any(|m| m.mountpoint == target_clean)
                {
                    reply.words[0] = (-EBUSY as i64) as u64;
                    return Some(reply);
                }
                let res: Result<(), i32> = if parse_usb_dev_idx(path).is_some()
                    || path == "/dev/nvme0n1"
                {
                    let usb_idx_opt = parse_usb_dev_idx(path);
                    let avail = if let Some(idx) = usb_idx_opt {
                        self.query_usb_blk_idx(idx)
                    } else {
                        self.query_nvme_blk()
                    };
                    let Some(blk_info) = avail else {
                        reply.words[0] = (-ENODEV as i64) as u64;
                        return Some(reply);
                    };
                    if self.is_blk_dev_mounted(path) {
                        Err(-EBUSY)
                    } else {
                        let (ep, dev_idx) = match usb_idx_opt {
                            Some(idx) => (SLOT_USB_BLK_EP, idx as u64),
                            None => (SLOT_NVME_EP, 0),
                        };
                        if let Some(fs) = mount_ipc_ext_dev(ep, dev_idx) {
                            uprintln!(
                                "[vfsd] Mounted {} on {} ({}, rw)",
                                path,
                                target_clean,
                                ext_fstype(&fs)
                            );
                            self.ext_mounts.push(ExtMount {
                                mountpoint: String::from(target_clean),
                                source: String::from(path),
                                fs,
                            });
                            Ok(())
                        } else if let Some(fs) = mount_ipc_fat_dev(ep, dev_idx) {
                            uprintln!("[vfsd] Mounted {} on {} (vfat, rw)", path, target_clean);
                            self.fat_mounts.push(FatMount {
                                mountpoint: String::from(target_clean),
                                source: String::from(path),
                                fs,
                            });
                            Ok(())
                        } else if let Some(fs) = mount_ipc_ntfs_dev(ep, dev_idx) {
                            uprintln!("[vfsd] Mounted {} on {} (ntfs, ro)", path, target_clean);
                            self.ntfs_mounts.push(NtfsMount {
                                mountpoint: String::from(target_clean),
                                source: String::from(path),
                                fs: RoFs::Ntfs(fs),
                            });
                            Ok(())
                        } else if let Some(fs) = mount_ipc_apfs_dev(ep, dev_idx) {
                            uprintln!("[vfsd] Mounted {} on {} (apfs, ro)", path, target_clean);
                            self.ntfs_mounts.push(NtfsMount {
                                mountpoint: String::from(target_clean),
                                source: String::from(path),
                                fs: RoFs::Apfs(fs),
                            });
                            Ok(())
                        } else if let Some(fs) = mount_ipc_hfsplus_dev(ep, dev_idx) {
                            uprintln!("[vfsd] Mounted {} on {} (hfsplus, ro)", path, target_clean);
                            self.ntfs_mounts.push(NtfsMount {
                                mountpoint: String::from(target_clean),
                                source: String::from(path),
                                fs: RoFs::HfsPlus(fs),
                            });
                            Ok(())
                        } else if let Some(fs) = mount_ipc_hpfs_dev(ep, dev_idx) {
                            uprintln!("[vfsd] Mounted {} on {} (hpfs, ro)", path, target_clean);
                            self.ntfs_mounts.push(NtfsMount {
                                mountpoint: String::from(target_clean),
                                source: String::from(path),
                                fs: RoFs::Hpfs(fs),
                            });
                            Ok(())
                        } else if let Some(raw_dev) = open_ipc_cached_raw_dev(ep, dev_idx) {
                            let src_size =
                                blk_info.sectors.saturating_mul(blk_info.sec_sz as u64);
                            let src = BlkIsoSource {
                                dev: &raw_dev,
                                size: src_size,
                            };
                            match iso9660::parse_volume(&src) {
                                Ok(vol) => {
                                    uprintln!(
                                        "[vfsd] Mounted {} on {} (iso9660, ro)",
                                        path,
                                        target_clean
                                    );
                                    self.iso_mounts.push(IsoMount {
                                        mountpoint: String::from(target_clean),
                                        source: String::from(path),
                                        source_size: src_size,
                                        vol,
                                        backing: IsoBacking::BlkDev(alloc::boxed::Box::new(raw_dev)),
                                    });
                                    Ok(())
                                }
                                Err(_) => Err(-EINVAL),
                            }
                        } else {
                            Err(-EINVAL)
                        }
                    }
                } else if let Some(fs) = self.ext2.as_ref() {
                    let st = fs.stat_path(path);
                    match st {
                        Ok(s) if (s.st_mode & S_IFMT) == S_IFREG => {
                            let src_size = s.st_size.max(0) as u64;
                            let src = ExtIsoSource {
                                fs,
                                path,
                                size: src_size,
                            };
                            match iso9660::parse_volume(&src) {
                                Ok(vol) => {
                                    self.iso_mounts.push(IsoMount {
                                        mountpoint: String::from(target_clean),
                                        source: String::from(path),
                                        source_size: src_size,
                                        vol,
                                        backing: IsoBacking::ExtFile,
                                    });
                                    Ok(())
                                }
                                Err(e) => Err(e),
                            }
                        }
                        Ok(_) => Err(-EINVAL),
                        Err(e) => Err(e),
                    }
                } else {
                    Err(-ENODEV)
                };
                reply.words[0] = match res {
                    Ok(()) => 0,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Umount as u64 => {
                let clean = path.trim_end_matches('/');
                if let Some(pos) = self.ext_mounts.iter().position(|m| m.mountpoint == clean) {
                    let flush_res = self.ext_mounts[pos].fs.device().flush_all();
                    let removed = self.ext_mounts.remove(pos);
                    uprintln!(
                        "[vfsd] Unmounted {} from {}",
                        removed.source,
                        removed.mountpoint
                    );
                    reply.words[0] = match flush_res {
                        Ok(()) => 0,
                        Err(e) => (e as i64) as u64,
                    };
                } else if let Some(pos) = self.fat_mounts.iter().position(|m| m.mountpoint == clean)
                {
                    let flush_res = self.fat_mounts[pos].fs.device().flush_all();
                    let removed = self.fat_mounts.remove(pos);
                    uprintln!(
                        "[vfsd] Unmounted {} from {}",
                        removed.source,
                        removed.mountpoint
                    );
                    reply.words[0] = match flush_res {
                        Ok(()) => 0,
                        Err(e) => (e as i64) as u64,
                    };
                } else if let Some(pos) = self.ntfs_mounts.iter().position(|m| m.mountpoint == clean)
                {
                    let removed = self.ntfs_mounts.remove(pos);
                    uprintln!(
                        "[vfsd] Unmounted {} from {}",
                        removed.source,
                        removed.mountpoint
                    );
                    reply.words[0] = 0;
                } else if let Some(pos) = self.iso_mounts.iter().position(|m| m.mountpoint == clean)
                {
                    self.iso_mounts.remove(pos);
                    reply.words[0] = 0;
                } else {
                    reply.words[0] = (-ENOENT as i64) as u64;
                }
            }

            x if x == PosixOp::GetDents as u64 => {
                let start_idx = msg.words[1] as usize;
                let count = if path == "/proc" {
                    let mut names: Vec<&str> = alloc::vec![
                        "perf", "profile", "cpuinfo", "meminfo", "uptime", "time", "mounts",
                        "iostat", "blk", "dmesg", "uefi", "acpi", "efi", "battery",
                    ];
                    if self.has_nvme_blk {
                        names.push("nvme");
                    }
                    if self.has_usb_blk {
                        names.push("usb");
                    }
                    if self.has_gfx {
                        names.push("gfx");
                    }
                    if self.has_audio {
                        names.push("audio");
                    }
                    for k in self.proc_tables.keys() {
                        if !names.contains(&k.as_str()) {
                            names.push(k.as_str());
                        }
                    }
                    let list: Vec<(u64, u8, &str)> = names
                        .iter()
                        .enumerate()
                        .map(|(i, &n)| ((i + 1) as u64, 1, n))
                        .collect();
                    Ok(write_dirents_to_shm(data_shm, &list, start_idx, self.scratch_va))
                } else if path == "/dev" {
                    let mut list = alloc::vec![
                        (1, 3, "ttyS0"),
                        (2, 3, "console"),
                        (3, 3, "null"),
                        (4, 3, "zero"),
                        (7, 3, "tty1"),
                        (8, 3, "tty2"),
                        (9, 3, "tty3"),
                        (10, 3, "tty4"),
                        (11, 3, "tty5"),
                        (12, 3, "tty6"),
                        (13, 3, "tty7"),
                        (14, 3, "tty8"),
                        (15, 3, "tty9"),
                    ];
                    const USB_DEV_NAMES: [&str; MAX_USB_BLK] = [
                        "usb0", "usb1", "usb2", "usb3", "usb4", "usb5", "usb6", "usb7",
                    ];
                    for (idx, &name) in USB_DEV_NAMES.iter().enumerate() {
                        if self.query_usb_blk_idx(idx).is_some() {
                            list.push((20 + idx as u64, 3, name));
                        } else {
                            break;
                        }
                    }
                    if self.query_nvme_blk().is_some() {
                        list.push((6, 3, "nvme0n1"));
                    }
                    if let Some(b) = query_primary_blk() {
                        match b.backend {
                            1 => list.push((16, 3, "vda")),
                            2 => list.push((17, 3, "sda")),
                            _ => {}
                        }
                    }
                    Ok(write_dirents_to_shm(data_shm, &list, start_idx, self.scratch_va))
                } else if path == "/tmp" {
                    let list: Vec<(u64, u8, &str)> = self
                        .tmpfs
                        .iter()
                        .filter(|(k, _)| !k.contains('/'))
                        .enumerate()
                        .map(|(i, (k, v))| {
                            let dtype = if (v.mode & S_IFMT) == S_IFDIR { 2 } else { 1 };
                            ((i + 1) as u64, dtype, k.as_str())
                        })
                        .collect();
                    Ok(write_dirents_to_shm(data_shm, &list, start_idx, self.scratch_va))
                } else if let Some(sub) = path.strip_prefix("/tmp/") {
                    let clean = sub.trim_end_matches('/');
                    if self
                        .tmpfs
                        .get(clean)
                        .is_some_and(|v| (v.mode & S_IFMT) == S_IFDIR)
                    {
                        let prefix = format!("{clean}/");
                        let list: Vec<(u64, u8, &str)> = self
                            .tmpfs
                            .iter()
                            .filter_map(|(k, v)| {
                                let rest = k.strip_prefix(&prefix)?;
                                if rest.is_empty() || rest.contains('/') {
                                    return None;
                                }
                                let dtype = if (v.mode & S_IFMT) == S_IFDIR { 2 } else { 1 };
                                Some((dtype, rest))
                            })
                            .enumerate()
                            .map(|(i, (dt, name))| ((i + 1) as u64, dt, name))
                            .collect();
                        Ok(write_dirents_to_shm(data_shm, &list, start_idx, self.scratch_va))
                    } else {
                        Err(-ENOENT)
                    }
                } else if let Some((m, sub)) = self.find_iso_mount(path) {
                    let ents_res = match &m.backing {
                        IsoBacking::BlkDev(dev) => {
                            let src = BlkIsoSource {
                                dev,
                                size: m.source_size,
                            };
                            iso9660::resolve_path(&src, &m.vol, sub).and_then(|dir| {
                                if !dir.is_dir {
                                    return Err(-ENOTDIR);
                                }
                                iso9660::read_dir_entries(&src, dir.extent_lba, dir.size)
                            })
                        }
                        IsoBacking::ExtFile => match self.ext2.as_ref() {
                            Some(fs) => {
                                let src = ExtIsoSource {
                                    fs,
                                    path: &m.source,
                                    size: m.source_size,
                                };
                                iso9660::resolve_path(&src, &m.vol, sub).and_then(|dir| {
                                    if !dir.is_dir {
                                        return Err(-ENOTDIR);
                                    }
                                    iso9660::read_dir_entries(&src, dir.extent_lba, dir.size)
                                })
                            }
                            None => Err(-ENOENT),
                        },
                    };
                    ents_res.map(|ents| {
                        let refs: Vec<(u64, u8, &str)> = ents
                            .iter()
                            .map(|e| {
                                (
                                    e.extent_lba as u64,
                                    if e.is_dir { 2 } else { 1 },
                                    e.name.as_str(),
                                )
                            })
                            .collect();
                        write_dirents_to_shm(data_shm, &refs, start_idx, self.scratch_va)
                    })
                } else if let Some((idx, sub)) = self.find_fat_mount_sub(path) {
                    match self.fat_mounts[idx].fs.list_dir(sub) {
                        Ok(ents) => {
                            let refs: Vec<(u64, u8, &str)> = ents
                                .iter()
                                .map(|(ino, dt, s)| (*ino as u64, *dt, s.as_str()))
                                .collect();
                            Ok(write_dirents_to_shm(data_shm, &refs, start_idx, self.scratch_va))
                        }
                        Err(e) => Err(e),
                    }
                } else if let Some((idx, sub)) = self.find_ntfs_mount_sub(path) {
                    match self.ntfs_mounts[idx].fs.list_dir(sub) {
                        Ok(ents) => {
                            let refs: Vec<(u64, u8, &str)> = ents
                                .iter()
                                .map(|(ino, dt, s)| (*ino, *dt, s.as_str()))
                                .collect();
                            Ok(write_dirents_to_shm(data_shm, &refs, start_idx, self.scratch_va))
                        }
                        Err(e) => Err(e),
                    }
                } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    let fs = &self.ext_mounts[idx].fs;
                    match fs.resolve_path(sub).and_then(|ino| fs.read_dir_entries(ino)) {
                        Ok(ents) => {
                            let refs: Vec<(u64, u8, &str)> = ents
                                .iter()
                                .map(|(ino, dt, s)| (*ino as u64, *dt, s.as_str()))
                                .collect();
                            Ok(write_dirents_to_shm(data_shm, &refs, start_idx, self.scratch_va))
                        }
                        Err(e) => Err(e),
                    }
                } else if let Some(fs) = self.ext2.as_ref() {
                    match fs.resolve_path(path).and_then(|ino| fs.read_dir_entries(ino)) {
                        Ok(mut ents) => {
                            if path == "/" {
                                for virt in ["dev", "proc", "tmp"] {
                                    if !ents.iter().any(|(_, _, n)| n == virt) {
                                        ents.push((0, 2, String::from(virt)));
                                    }
                                }
                            }
                            let refs: Vec<(u64, u8, &str)> = ents
                                .iter()
                                .map(|(ino, dt, s)| (*ino as u64, *dt, s.as_str()))
                                .collect();
                            Ok(write_dirents_to_shm(data_shm, &refs, start_idx, self.scratch_va))
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    Err(-ENOENT)
                };
                reply.words[0] = match count {
                    Ok(n) => n as u64,
                    Err(e) => (e as i64) as u64,
                };
            }

            _ => return None,
        }
        Some(reply)
    }

    fn write_payload(&mut self, path: &str, offset: usize, payload: &[u8]) -> Result<usize, i32> {
        if let Some(usb_idx) = parse_usb_dev_idx(path) {
            if self.is_blk_dev_mounted(path) {
                return Err(-EBUSY);
            }
            self.write_raw_blk(SLOT_USB_BLK_EP, usb_idx, offset, payload)
        } else if path == "/dev/nvme0n1" {
            if self.is_blk_dev_mounted("/dev/nvme0n1") {
                return Err(-EBUSY);
            }
            self.write_raw_blk(SLOT_NVME_EP, 0, offset, payload)
        } else if self.is_primary_raw_blk_dev(path).is_some() {
            if self.is_blk_dev_mounted(path) {
                return Err(-EBUSY);
            }
            self.write_raw_blk(SLOT_BLK_EP, 0, offset, payload)
        } else if let Some(sub) = path.strip_prefix("/tmp/") {
            let new_entry = !self.tmpfs.contains_key(sub);
            if new_entry && self.tmpfs.len() >= MAX_TMPFS_FILES {
                return Err(-ENOSPC);
            }
            let cur_len = self.tmpfs.get(sub).map_or(0, |f| f.len());
            let end = offset.checked_add(payload.len()).ok_or(-ENOSPC)?;
            let growth = end.saturating_sub(cur_len);
            if self.tmpfs_bytes.saturating_add(growth) > MAX_TMPFS_BYTES {
                return Err(-ENOSPC);
            }
            let v = self.tmpfs.entry(String::from(sub)).or_default();
            v.write_at(offset, payload);
            self.tmpfs_bytes = self.tmpfs_bytes.saturating_add(growth);
            Ok(payload.len())
        } else if let Some((idx, sub)) = self.find_fat_mount_sub(path) {
            let m = &mut self.fat_mounts[idx];
            let written = m.fs.write_file(sub, offset, payload)?;
            if m.fs.device().dirty_count() >= SECONDARY_MOUNT_DIRTY_HIGH_WATER {
                let _ = m
                    .fs
                    .device()
                    .flush_dirty_up_to(SECONDARY_MOUNT_FLUSH_CHUNK_BLOCKS)?;
            }
            Ok(written)
        } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
            let m = &mut self.ext_mounts[idx];
            let written = m.fs.write_file(sub, offset, payload)?;
            if m.fs.device().dirty_count() >= SECONDARY_MOUNT_DIRTY_HIGH_WATER {
                let _ = m
                    .fs
                    .device()
                    .flush_dirty_up_to(SECONDARY_MOUNT_FLUSH_CHUNK_BLOCKS)?;
            }
            Ok(written)
        } else if let Some(fs) = self.ext2.as_mut() {
            let written = fs.write_file(path, offset, payload)?;
            fs.device().flush_dirty_blocks()?;
            Ok(written)
        } else {
            Err(-ENOENT)
        }
    }

    fn handle_mutate_ops(&mut self, op: u64, path: &str, msg: &IpcMsg, data_shm: u32) -> IpcMsg {
        let mut reply = IpcMsg::default();
        if (self.find_iso_mount(path).is_some() || self.find_ntfs_mount_sub(path).is_some())
            && matches!(
                op,
                v if v == PosixOp::Write as u64
                    || v == PosixOp::Mkdir as u64
                    || v == PosixOp::Unlink as u64
                    || v == PosixOp::Rmdir as u64
                    || v == PosixOp::Symlink as u64
                    || v == PosixOp::Link as u64
                    || v == PosixOp::Rename as u64
                    || v == PosixOp::Truncate as u64
                    || v == PosixOp::Chmod as u64
                    || v == PosixOp::Chown as u64
                    || v == PosixOp::Utimens as u64
            )
        {
            reply.words[0] = (-EROFS as i64) as u64;
            return reply;
        }

        let mut ext_mount_meta_dirty: Option<usize> = None;
        let mut fat_mount_meta_dirty: Option<usize> = None;

        match op {
            x if x == PosixOp::Write as u64 => {
                let offset = msg.words[1] as usize;
                let len = (msg.words[2] as usize).min(VFS_SHM_MAX);
                if data_shm != 0 && len > 0 {
                    let pages = len.div_ceil(4096).clamp(1, VFS_SHM_PAGES) as u64;
                    if sys::vm_map(CAP_SELF_ASPACE, data_shm, self.scratch_va, VmPerms::READ, pages)
                        .is_ok()
                    {
                        // SAFETY: `self.scratch_va` maps `data_shm` readable for `pages * 4096 >= len` bytes.
                        let payload = unsafe {
                            core::slice::from_raw_parts(self.scratch_va as *const u8, len)
                        };
                        let res = self.write_payload(path, offset, payload);
                        let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, pages);
                        reply.words[0] = match res {
                            Ok(n) => n as u64,
                            Err(e) => (e as i64) as u64,
                        };
                        return reply;
                    }
                }
                let got = read_shm_bytes(data_shm, len, &mut self.io_buf, self.scratch_va);
                let copy = self.io_buf[..got].to_vec();
                let res = self.write_payload(path, offset, &copy);
                reply.words[0] = match res {
                    Ok(n) => n as u64,
                    Err(e) => (e as i64) as u64,
                };
                return reply;
            }

            x if x == PosixOp::Mkdir as u64 => {
                let mode = msg.words[1] as u32;
                let (uid, gid) = unpack_owner(msg.words[3]);
                let res = if let Some(sub) = path.strip_prefix("/tmp/") {
                    let clean = sub.trim_end_matches('/');
                    if clean.is_empty() || self.tmpfs.contains_key(clean) {
                        Err(-EEXIST)
                    } else if self.tmpfs.len() >= MAX_TMPFS_FILES {
                        Err(-ENOSPC)
                    } else {
                        self.tmpfs.insert(
                            String::from(clean),
                            TmpFile::new_dir(mode, uid, gid),
                        );
                        Ok(0u64)
                    }
                } else if let Some((idx, sub)) = self.find_fat_mount_sub(path) {
                    fat_mount_meta_dirty = Some(idx);
                    self.fat_mounts[idx].fs.mkdir(sub).map(|()| 0u64)
                } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    ext_mount_meta_dirty = Some(idx);
                    self.ext_mounts[idx]
                        .fs
                        .mkdir_owned(sub, mode, uid, gid)
                        .map(|_| 0u64)
                } else {
                    match self.ext2.as_mut() {
                        Some(fs) => fs.mkdir_owned(path, mode, uid, gid).map(|_| 0u64),
                        None => Err(-ENODEV),
                    }
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Unlink as u64 => {
                let res: Result<u64, i32> = if let Some(sub) = path.strip_prefix("/tmp/") {
                    self.tmpfs
                        .remove(sub)
                        .map(|f| {
                            self.tmpfs_bytes = self.tmpfs_bytes.saturating_sub(f.len());
                            0
                        })
                        .ok_or(-ENOENT)
                } else if let Some((idx, sub)) = self.find_fat_mount_sub(path) {
                    fat_mount_meta_dirty = Some(idx);
                    self.fat_mounts[idx].fs.unlink(sub).map(|()| 0)
                } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    ext_mount_meta_dirty = Some(idx);
                    self.ext_mounts[idx].fs.unlink(sub).map(|()| 0)
                } else if let Some(fs) = self.ext2.as_mut() {
                    fs.unlink(path).map(|()| 0)
                } else {
                    Err(-ENOENT)
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Rmdir as u64 => {
                let res: Result<u64, i32> = if let Some(sub) = path.strip_prefix("/tmp/") {
                    self.tmpfs
                        .remove(sub)
                        .map(|f| {
                            self.tmpfs_bytes = self.tmpfs_bytes.saturating_sub(f.len());
                            0
                        })
                        .ok_or(-ENOENT)
                } else if let Some((idx, sub)) = self.find_fat_mount_sub(path) {
                    fat_mount_meta_dirty = Some(idx);
                    self.fat_mounts[idx].fs.rmdir(sub).map(|()| 0)
                } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    ext_mount_meta_dirty = Some(idx);
                    self.ext_mounts[idx].fs.rmdir(sub).map(|()| 0)
                } else if let Some(fs) = self.ext2.as_mut() {
                    fs.rmdir(path).map(|()| 0)
                } else {
                    Err(-ENOENT)
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::ReadLink as u64 => {
                let res = if let Some((idx, sub)) = self.find_ntfs_mount_sub(path) {
                    self.ntfs_mounts[idx].fs.read_symlink(sub)
                } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    self.ext_mounts[idx].fs.readlink_path(sub)
                } else {
                    match self.ext2.as_ref() {
                        Some(fs) => fs.readlink_path(path),
                        None => Err(-ENOENT),
                    }
                };
                match res {
                    Ok(target) => {
                        let written = write_shm_bytes(data_shm, target.as_bytes(), self.scratch_va);
                        reply.words[0] = written as u64;
                    }
                    Err(e) => reply.words[0] = (e as i64) as u64,
                }
            }

            x if x == PosixOp::Symlink as u64 => {
                let target = read_shm_str(data_shm, msg.words[1] as usize, self.scratch_va);
                let (uid, gid) = unpack_owner(msg.words[3]);
                let res = if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    ext_mount_meta_dirty = Some(idx);
                    self.ext_mounts[idx]
                        .fs
                        .create_symlink_owned(sub, &target, uid, gid)
                        .map(|_| 0u64)
                } else {
                    match self.ext2.as_mut() {
                        Some(fs) => fs.create_symlink_owned(path, &target, uid, gid).map(|_| 0u64),
                        None => Err(-ENODEV),
                    }
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Link as u64 => {
                let new_path = read_shm_str(data_shm, msg.words[1] as usize, self.scratch_va);
                let res = match (
                    self.find_ext_mount_sub(path),
                    self.find_ext_mount_sub(&new_path),
                ) {
                    (Some((i1, s1)), Some((i2, s2))) if i1 == i2 => {
                        ext_mount_meta_dirty = Some(i1);
                        self.ext_mounts[i1]
                            .fs
                            .create_hard_link(s1, s2)
                            .map(|()| 0u64)
                    }
                    (Some(_), _) | (_, Some(_)) => Err(-EXDEV),
                    (None, None) => match self.ext2.as_mut() {
                        Some(fs) => fs.create_hard_link(path, &new_path).map(|()| 0u64),
                        None => Err(-ENODEV),
                    },
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Rename as u64 => {
                let new_path = read_shm_str(data_shm, msg.words[1] as usize, self.scratch_va);
                let res: Result<u64, i32> = if let (Some(old_sub), Some(new_sub)) =
                    (path.strip_prefix("/tmp/"), new_path.strip_prefix("/tmp/"))
                {
                    match self.tmpfs.remove(old_sub) {
                        Some(v) => {
                            if let Some(prev) = self.tmpfs.insert(String::from(new_sub), v) {
                                self.tmpfs_bytes = self.tmpfs_bytes.saturating_sub(prev.len());
                            }
                            Ok(0)
                        }
                        None => Err(-ENOENT),
                    }
                } else if let (Some((i1, s1)), Some((i2, s2))) = (
                    self.find_fat_mount_sub(path),
                    self.find_fat_mount_sub(&new_path),
                ) {
                    if i1 == i2 {
                        fat_mount_meta_dirty = Some(i1);
                        self.fat_mounts[i1].fs.rename(s1, s2).map(|()| 0)
                    } else {
                        Err(-EXDEV)
                    }
                } else {
                    match (
                        self.find_ext_mount_sub(path),
                        self.find_ext_mount_sub(&new_path),
                    ) {
                        (Some((i1, s1)), Some((i2, s2))) if i1 == i2 => {
                            ext_mount_meta_dirty = Some(i1);
                            self.ext_mounts[i1].fs.rename(s1, s2).map(|()| 0)
                        }
                        (Some(_), _) | (_, Some(_)) => Err(-EXDEV),
                        (None, None) => match self.ext2.as_mut() {
                            Some(fs) => fs.rename(path, &new_path).map(|()| 0),
                            None => Err(-ENOENT),
                        },
                    }
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Truncate as u64 => {
                let new_size = msg.words[1];
                let res: Result<u64, i32> = if let Some(sub) = path.strip_prefix("/tmp/") {
                    match self.tmpfs.get_mut(sub) {
                        Some(v) => {
                            let target_len = new_size.min(MAX_TMPFS_BYTES as u64) as usize;
                            if target_len > v.len() {
                                let growth = target_len - v.len();
                                if self.tmpfs_bytes.saturating_add(growth) > MAX_TMPFS_BYTES {
                                    Err(-ENOSPC)
                                } else {
                                    v.resize(target_len);
                                    self.tmpfs_bytes = self.tmpfs_bytes.saturating_add(growth);
                                    Ok(0)
                                }
                            } else {
                                let shrunk = v.len() - target_len;
                                v.resize(target_len);
                                self.tmpfs_bytes = self.tmpfs_bytes.saturating_sub(shrunk);
                                Ok(0)
                            }
                        }
                        None => Err(-ENOENT),
                    }
                } else if let Some((idx, sub)) = self.find_fat_mount_sub(path) {
                    fat_mount_meta_dirty = Some(idx);
                    if new_size == 0 {
                        self.fat_mounts[idx].fs.truncate_file(sub).map(|()| 0)
                    } else {
                        Err(-EINVAL)
                    }
                } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    ext_mount_meta_dirty = Some(idx);
                    self.ext_mounts[idx].fs.truncate_to(sub, new_size).map(|()| 0)
                } else if let Some(fs) = self.ext2.as_mut() {
                    fs.truncate_to(path, new_size).map(|()| 0)
                } else {
                    Err(-ENOENT)
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Chmod as u64 => {
                let mode = msg.words[1] as u32;
                let res = if let Some(sub) = path.strip_prefix("/tmp/") {
                    match self.tmpfs.get_mut(sub) {
                        Some(f) => {
                            f.mode = S_IFREG | (mode & 0o7777);
                            Ok(0u64)
                        }
                        None => Err(-ENOENT),
                    }
                } else if self.find_fat_mount_sub(path).is_some() {
                    Ok(0u64)
                } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    ext_mount_meta_dirty = Some(idx);
                    self.ext_mounts[idx].fs.chmod(sub, mode).map(|()| 0u64)
                } else {
                    match self.ext2.as_mut() {
                        Some(fs) => fs.chmod(path, mode).map(|()| 0u64),
                        None => Ok(0),
                    }
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Chown as u64 => {
                let raw_uid = msg.words[1] as u32;
                let raw_gid = msg.words[2] as u32;
                let nofollow = msg.words[3] != 0;
                let uid_opt = if raw_uid == CHOWN_NO_CHANGE {
                    None
                } else {
                    Some(raw_uid)
                };
                let gid_opt = if raw_gid == CHOWN_NO_CHANGE {
                    None
                } else {
                    Some(raw_gid)
                };
                let res = if let Some(sub) = path.strip_prefix("/tmp/") {
                    match self.tmpfs.get_mut(sub) {
                        Some(f) => {
                            if let Some(u) = uid_opt {
                                f.uid = u;
                            }
                            if let Some(g) = gid_opt {
                                f.gid = g;
                            }
                            Ok(0u64)
                        }
                        None => Err(-ENOENT),
                    }
                } else if self.find_fat_mount_sub(path).is_some() {
                    Ok(0u64)
                } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    ext_mount_meta_dirty = Some(idx);
                    self.ext_mounts[idx]
                        .fs
                        .chown(sub, uid_opt, gid_opt, nofollow)
                        .map(|()| 0u64)
                } else {
                    match self.ext2.as_mut() {
                        Some(fs) => fs.chown(path, uid_opt, gid_opt, nofollow).map(|()| 0u64),
                        None => Ok(0),
                    }
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Sync as u64 => {
                let mut res: Result<u64, i32> = match self.ext2.as_ref() {
                    Some(fs) => fs.device().flush_all().map(|()| 0u64),
                    None => Ok(0),
                };
                for m in &mut self.ext_mounts {
                    if let Err(e) = m.fs.device().flush_all() {
                        res = Err(e);
                    }
                }
                for m in &mut self.fat_mounts {
                    if let Err(e) = m.fs.device().flush_all() {
                        res = Err(e);
                    }
                }
                if self.has_usb_blk {
                    for idx in 0..MAX_USB_BLK {
                        if self.query_usb_blk_idx(idx).is_none() {
                            break;
                        }
                        let dev_path = format!("/dev/usb{idx}");
                        if !self.is_blk_dev_mounted(&dev_path) {
                            let mut req = IpcMsg {
                                tag: PosixOp::BlkFlush as u64,
                                ..IpcMsg::default()
                            };
                            req.words[0] = idx as u64;
                            let _ = ipc_call_resilient(SLOT_USB_BLK_EP, &req);
                        }
                    }
                }
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Utimens as u64 => {
                let atime = msg.words[1] as u32;
                let mtime = (msg.words[2] & 0xFFFF_FFFF) as u32;
                let nofollow = (msg.words[2] >> 32) != 0;
                let res = if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    ext_mount_meta_dirty = Some(idx);
                    self.ext_mounts[idx]
                        .fs
                        .set_times(sub, atime, mtime, nofollow)
                        .map(|()| 0u64)
                } else {
                    match self.ext2.as_mut() {
                        Some(fs) => fs.set_times(path, atime, mtime, nofollow).map(|()| 0u64),
                        None => Ok(0),
                    }
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::DirUsage as u64 => {
                let res = if let Some((idx, sub)) = self.find_fat_mount_sub(path) {
                    self.fat_mounts[idx].fs.dir_usage_bytes(sub)
                } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    self.ext_mounts[idx].fs.dir_usage_bytes(sub)
                } else {
                    match self.ext2.as_ref() {
                        Some(fs) => fs.dir_usage_bytes(path),
                        None => Ok(0),
                    }
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            _ => reply.words[0] = (-ENOSYS as i64) as u64,
        }
        // Write any dirty ext2/3/4 metadata or data blocks through to the block driver before
        // acknowledging mutating ops so `vfsd` crashes lose no acknowledged writes; full device
        // sync barriers run on explicit `PosixOp::Sync` and the idle flush timer.
        if (reply.words[0] as i64) >= 0 {
            if let Some(idx) = ext_mount_meta_dirty {
                let m = &mut self.ext_mounts[idx];
                if m.fs.device().has_dirty() {
                    if let Err(e) = m.fs.device().flush_dirty_blocks() {
                        reply.words[0] = (e as i64) as u64;
                    }
                }
            }
            if let Some(idx) = fat_mount_meta_dirty {
                let m = &mut self.fat_mounts[idx];
                if m.fs.device().has_dirty() {
                    if let Err(e) = m.fs.device().flush_dirty_blocks() {
                        reply.words[0] = (e as i64) as u64;
                    }
                }
            }
            if let Some(ref fs) = self.ext2 {
                if fs.device().has_dirty() {
                    if let Err(e) = fs.device().flush_dirty_blocks() {
                        reply.words[0] = (e as i64) as u64;
                    }
                }
            }
        }
        reply
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);
    let scratch_va = heap::reserve_va_range(VFS_SHM_MAX as u64);

    let has_usb_blk = (cfg.hw_present & 1) != 0;
    let has_nvme_blk = (cfg.hw_present & 2) != 0;
    let has_gfx = (cfg.hw_present & 4) != 0;
    let has_audio = (cfg.hw_present & 8) != 0;
    let has_live_rd = (cfg.hw_present & 16) != 0 && cfg.bar_phys != 0 && cfg.bar_size >= 65536;
    let mut root_on_usb = false;
    let mut root_on_nvme = false;
    let mut root_on_ramdisk = false;
    let primary_is_ramdisk = query_primary_blk().is_some_and(|b| b.backend == 4);
    let mut ext2 = None;

    if has_live_rd {
        if let Some(rd_fs) = mount_ramdisk_ext(cfg.bar_phys, cfg.bar_size as usize) {
            ext2 = Some(rd_fs);
            root_on_ramdisk = true;
        }
    }
    if ext2.is_none() && has_nvme_blk {
        if let Some(nv) = query_blk_ep(SLOT_NVME_EP) {
            if nv.writable && (primary_is_ramdisk || query_primary_blk().is_none()) {
                if let Some(nvme_fs) = mount_ipc_ext(SLOT_NVME_EP) {
                    if nvme_fs.stat_path("/bin/sh").is_ok() {
                        ext2 = Some(nvme_fs);
                        root_on_nvme = true;
                    }
                }
            }
        }
    }
    if ext2.is_none() {
        ext2 = mount_ipc_ext(SLOT_BLK_EP);
    }
    if ext2.is_none() && has_usb_blk {
        // `init` starts `vfsd` only after both `PrimaryBlk` and `Xhci` signaled readiness.
        if let Some(usb_fs) = mount_ipc_ext(SLOT_USB_BLK_EP) {
            ext2 = Some(usb_fs);
            root_on_usb = true;
        }
    }
    if let Some(ref fs) = ext2 {
        let feat = fs.features();
        let src_label = if root_on_ramdisk {
            "Live ISO RAM disk"
        } else if root_on_nvme {
            "NVMe CorgOS-Scratch"
        } else if root_on_usb {
            "USB SCSI"
        } else {
            "primary"
        };
        uprintln!(
            "[vfsd] Mounted persistent read/write ext2/3/4 root filesystem ({src_label}) on CPU {} (journal={}, extents={})",
            cfg.target_cpu,
            feat.has_journal(),
            feat.has_extents()
        );
    } else {
        uprintln!(
            "[vfsd] No ext2 disk detected; running with devfs + procfs + tmpfs on CPU {}",
            cfg.target_cpu
        );
    }

    let (usb_shm_cap, usb_shm_va) = {
        let (cap, _) = sys::frame_alloc(VFS_SHM_PAGES).expect("vfsd raw blk shm");
        let va = heap::reserve_va_range(VFS_SHM_MAX as u64);
        sys::vm_map(
            CAP_SELF_ASPACE,
            cap,
            va,
            VmPerms::READ | VmPerms::WRITE,
            VFS_SHM_PAGES as u64,
        )
        .expect("vfsd map raw blk shm");
        (cap, va)
    };

    let mut st = VfsState {
        ext2,
        ext_mounts: Vec::new(),
        fat_mounts: Vec::new(),
        ntfs_mounts: Vec::new(),
        tmpfs: BTreeMap::new(),
        tmpfs_bytes: 0,
        proc_tables: BTreeMap::new(),
        iso_mounts: Vec::new(),
        io_buf: alloc::vec![0u8; VFS_SHM_MAX],
        scratch_va,
        has_usb_blk,
        has_nvme_blk,
        has_gfx,
        has_audio,
        root_on_usb,
        root_on_nvme,
        root_on_ramdisk,
        usb_shm_cap,
        usb_shm_va,
        usb_blk_info_cache: [None; MAX_USB_BLK],
        nvme_blk_info_cache: None,
        battery: cfg.battery,
    };
    let mut wait_items = [EventWaitItem {
        cap: SLOT_SVC_EP,
        kind: 1,
        user_data: 1,
        triggered_badge: 0,
    }];

    signal_daemon_ready();

    loop {
        let needs_flush = st
            .ext2
            .as_ref()
            .is_some_and(|fs| fs.device().needs_device_flush())
            || st
                .ext_mounts
                .iter()
                .any(|m| m.fs.device().has_dirty() || m.fs.device().needs_device_flush())
            || st
                .fat_mounts
                .iter()
                .any(|m| m.fs.device().has_dirty() || m.fs.device().needs_device_flush());
        wait_items[0].triggered_badge = 0;
        let timeout_ns = if needs_flush { 500_000_000 } else { 0 };
        let wait_res = sys::event_wait(&mut wait_items, timeout_ns);
        if wait_res.is_err() || wait_items[0].triggered_badge == 0 {
            if let Some(ref fs) = st.ext2 {
                let _ = fs.device().flush_all();
            }
            for m in &mut st.ext_mounts {
                let _ = m.fs.device().flush_all();
            }
            for m in &mut st.fat_mounts {
                let _ = m.fs.device().flush_all();
            }
            continue;
        }
        let batch = (wait_items[0].triggered_badge as usize).clamp(1, 16);
        let now_sec = (sys::clock_realtime_ns() / 1_000_000_000) as u32;
        for _ in 0..batch {
            let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) else {
                break;
            };
            if let Some(ref mut fs) = st.ext2 {
                fs.set_now(now_sec);
            }
            for m in &mut st.ext_mounts {
                m.fs.set_now(now_sec);
            }
            for m in &mut st.fat_mounts {
                m.fs.set_now(now_sec);
            }
            let path_shm = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
            let data_shm = if msg.cap_count > 1 { msg.caps[1] } else { 0 };
            let path = read_shm_str(path_shm, msg.words[0] as usize, st.scratch_va);

            let reply = st
                .handle_stat_open_read(msg.tag, &path, &msg, data_shm)
                .or_else(|| st.handle_mount_and_dents(msg.tag, &path, &msg, data_shm))
                .unwrap_or_else(|| st.handle_mutate_ops(msg.tag, &path, &msg, data_shm));

            if path_shm != 0 {
                let _ = sys::cap_delete(path_shm);
            }
            if data_shm != 0 {
                let _ = sys::cap_delete(data_shm);
            }
            let _ = sys::ipc_reply(reply_cap, &reply);
        }
    }
}
