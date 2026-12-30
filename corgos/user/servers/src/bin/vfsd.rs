//! Userspace Virtual Filesystem server (`vfsd`).
//!
//! Routes filesystem IPC requests (`Stat`, `Lstat`, `Open`, `Read`, `Write`, `Mkdir`,
//! `Unlink`, `Rmdir`, `ReadLink`, `Symlink`, `Link`, `Rename`, `Truncate`, `Chmod`,
//! `Sync`, `Utimens`, `DirUsage`, `GetDents`, `Mount`, `Umount`, `ProcPublish`) across:
//! - `/`     : Persistent ext2/ext3/ext4 root filesystem over `blkdevd`/`ahcid` IPC
//! - `/dev`  : Static device nodes (`/dev/ttyS0`, `/dev/console`, `/dev/null`, `/dev/zero`)
//! - `/proc` : Dynamic kernel/system views (`/proc/perf`, `/proc/profile`, `/proc/cpuinfo`,
//!   `/proc/meminfo`, `/proc/uptime`, `/proc/time`, `/proc/mounts`, `/proc/iostat`,
//!   `/proc/blk`, `/proc/pci`, `/proc/usb`, `/proc/cameras`, plus driver-published tables)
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
use core::fmt::Write;
use corgos_abi::boot::{ARCH_X86_64_V2, ARCH_X86_64_V3};
use corgos_abi::cap::{CapId, CAP_PERF_READER, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::perf::PERF_SNAPSHOT_INTERVAL_NS;
use corgos_abi::perm::CHOWN_NO_CHANGE;
use corgos_abi::posix::*;
use corgos_abi::vm::VmPerms;
use corgos_elf_posix::stack_symbols::{private_map_size, StackSymbols};
use corgos_fs::install_window::{parse_node, PREVIEW};
use corgos_fs::iso9660::{self, IsoSource, IsoVolumeInfo};
use corgos_fs::{BlockDevice, CachedBlockDev, BLOCK_SIZE, MAX_BATCH_BLOCKS};
use corgos_servers::ext2::{
    mount_ipc_apfs_dev, mount_ipc_ext_dev, mount_ipc_fat_dev, mount_ipc_hfsplus_dev,
    mount_ipc_hpfs_dev, mount_ipc_ntfs_dev, mount_ramdisk_ext, mount_root, open_ipc_cached_raw_dev, ApfsVolume,
    BlkIpcDevice, Ext2Fs, FatFs, HfsPlusVolume, HpfsVolume, NtfsVolume,
};
#[cfg(target_arch = "x86_64")]
use corgos_servers::{SLOT_EC_CMD_IO, SLOT_EC_DATA_IO};
use corgos_servers::{
    ipc_call_resilient, read_boot_config, signal_daemon_ready, SLOT_AUDIO_EP, SLOT_BLK_EP,
    SLOT_GFX_EP, SLOT_NVME_EP, SLOT_SVC_EP, SLOT_USB_BLK_EP,
};
use libcorgo::{heap, sys, uprintln};

const VFS_SHM_MAX: usize = BLK_PROC_MAX_BYTES;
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

fn virtual_path(path: &str) -> bool {
    matches!(path, "/tmp" | "/proc" | "/dev")
        || path.starts_with("/tmp/") || path.starts_with("/proc/") || path.starts_with("/dev/")
}

/// A pathname alone cannot distinguish an old descriptor after a remount.
/// The mount token also changes if vfsd restarts. The optional USB identity
/// prevents cached blocks from serving an unplugged attachment.
#[derive(Clone, Copy)]
struct MountIdentity {
    token: u64,
    usb: Option<(usize, u64)>,
}

enum IsoBacking {
    ExtFile,
    BlkDev(alloc::boxed::Box<CachedBlockDev<BlkIpcDevice>>),
}

struct IsoMount {
    identity: MountIdentity,
    mountpoint: String,
    source: String,
    source_size: u64,
    vol: IsoVolumeInfo,
    backing: IsoBacking,
}

struct ExtMount {
    identity: MountIdentity,
    mountpoint: String,
    source: String,
    fs: Ext2Fs,
}

struct FatMount {
    identity: MountIdentity,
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
    identity: MountIdentity,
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
    if flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC) != 0 && fs.device().is_read_only() {
        return Err(-EROFS);
    }
    if flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL) {
        // Creation checks the final name without following symlinks. Even
        // with O_TRUNC, an existing name must fail before any modification.
        fs.create_file_owned(path, mode, uid, gid)?;
    } else {
        match fs.resolve_path(path) {
            Ok(_) if flags & O_TRUNC != 0 => fs.truncate_file(path)?,
            // A prior writeback error must not block an unrelated read-only open.
            Ok(_) => return Ok(0),
            Err(e) if e == -ENOENT && flags & O_CREAT != 0 => {
                fs.create_file_owned(path, mode, uid, gid)?;
            }
            Err(e) => return Err(e),
        }
    }
    if fs.device().has_dirty() {
        fs.device().flush_dirty_blocks()?;
    }
    Ok(0)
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
    match fs.stat_path(path) {
        Ok(_) if flags & O_TRUNC != 0 => fs.truncate_file(path)?,
        Ok(_) => return Ok(0),
        Err(e) if e == -ENOENT && flags & O_CREAT != 0 => fs.create_file(path)?,
        Err(e) => return Err(e),
    }
    if fs.device().has_dirty() {
        fs.device().flush_dirty_blocks()?;
    }
    Ok(0)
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

#[path = "../hardlink.rs"]
mod hardlink;

#[path = "../tmpfs.rs"]
mod tmpfs;
use tmpfs::{TmpFile, MAX_TMPFS_BYTES, MAX_TMPFS_FILES};

#[derive(Clone, Copy, PartialEq, Eq)]
enum RootSource {
    Primary(u64),
    Usb(usize, u64),
    Nvme,
    Live,
}

/// Read only the installed root's private maps. Never enter POSIX IPC from
/// vfsd or follow a mount or symbolic link supplied by a sampled process.
fn read_stack_map(root: &Ext2Fs, path: &str, buf: &mut [u8]) -> Option<usize> {
    for dir in ["/etc", "/etc/syms"] {
        if dir == "/etc/syms" && path == "/etc/kernel.syms" {
            continue;
        }
        let st = root.lstat_path(dir).ok()?;
        if st.st_uid != 0 || st.st_mode & S_IFMT != S_IFDIR || st.st_mode & 0o022 != 0 {
            return None;
        }
    }
    let n = private_map_size(&root.lstat_path(path).ok()?)?;
    let got = root.read_file_into(path, 0, buf.get_mut(..n)?).ok()?;
    (n == got).then_some(n)
}

struct VfsState {
    ext2: Option<Ext2Fs>,
    ext_mounts: Vec<ExtMount>,
    fat_mounts: Vec<FatMount>,
    ntfs_mounts: Vec<NtfsMount>,
    tmpfs: BTreeMap<String, TmpFile>,
    tmpfs_bytes: usize,
    proc_tables: BTreeMap<String, Vec<u8>>,
    stack_snapshot: String,
    stack_symbols: StackSymbols,
    next_stack_snapshot_ns: u64,
    iso_mounts: Vec<IsoMount>,
    io_buf: Vec<u8>,
    scratch_va: u64,
    has_usb_blk: bool,
    has_nvme_blk: bool,
    has_gfx: bool,
    has_audio: bool,
    root: Option<RootSource>,
    usb_shm_cap: CapId,
    usb_shm_va: u64,
    dirty_usb: [Option<u64>; MAX_USB_BLK],
    nvme_blk_info_cache: Option<BlkDevInfo>,
    battery: corgos_abi::acpi::AcpiBatteryDiscovery,
    battery_cache: Option<(u64, String)>,
    #[cfg(target_arch = "x86_64")]
    battery_reply_pending: bool,
}

#[derive(Clone, Copy)]
struct BlkDevInfo {
    // BlkInfo tags pin USB attachments and Live installer write plans.
    device_id: u64,
    sectors: u64,
    sec_sz: u32,
    backend: u32,
    partition: bool,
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
    let sec_sz = rep.words[1] as u32;
    if (sectors as i64) <= 0 || !(512..=VFS_SHM_MAX).contains(&(sec_sz as usize))
        || !sec_sz.is_power_of_two() || (ep == SLOT_USB_BLK_EP && rep.tag == 0)
    {
        return None;
    }
    let backend = ((rep.words[1] >> 32) & 0xFF) as u32;
    let install = dev_idx as u64 & PREVIEW != 0;
    if install && (sec_sz != 512 || rep.tag & PREVIEW == 0
        || !matches!((ep, backend), (SLOT_BLK_EP, 2) | (SLOT_NVME_EP, 3))
        || (rep.tag == PREVIEW) != (dev_idx as u64 == PREVIEW))
    {
        return None;
    }
    // USB and NVMe both report transport ID 3. Only the internal drivers
    // return a preselected partition. USB reports an entire attachment.
    let partition = ep != SLOT_USB_BLK_EP && matches!(backend, 2 | 3)
        && rep.words[1] & BLK_INFO_PARTITION != 0;
    let writable = match backend {
        2 => partition,
        3 => (ep == SLOT_USB_BLK_EP || partition) && rep.words[1] & (1 << 40) != 0,
        _ => true,
    };
    Some(BlkDevInfo {
        device_id: if ep == SLOT_USB_BLK_EP || install { rep.tag } else { dev_idx as u64 },
        sectors,
        sec_sz,
        backend,
        partition,
        writable: if install { rep.tag != PREVIEW } else { writable },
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

/// The ext2 directory may occupy 4 MiB. Only retain one IPC page of
/// names, including synthetic mount points at the end of the root listing.
fn ext_dirents_to_shm<const N: usize>(
    fs: &Ext2Fs,
    path: &str,
    root: bool,
    mut skip: usize,
    shm_cap: u32,
    scratch: u64,
) -> Result<usize, i32> {
    let max = VFS_SHM_MAX / core::mem::size_of::<PosixDirentRecord<N>>();
    let mut entries = Vec::new();
    let mut push = |ino: u32, dtype: u8, name: &str| {
        if skip > 0 {
            skip -= 1;
        } else if entries.len() < max {
            entries.push((ino as u64, dtype, String::from(name)));
        }
    };
    let mut virtuals = [Some("dev"), Some("proc"), Some("tmp")];
    fs.visit_dir_entries(fs.resolve_path(path)?, |ino, dtype, name| {
        if root {
            for slot in &mut virtuals {
                if *slot == Some(name) {
                    *slot = None;
                }
            }
        }
        push(ino, dtype, name);
    })?;
    if root {
        for name in virtuals.into_iter().flatten() {
            push(0, 2, name);
        }
    }
    let refs: Vec<_> = entries.iter().map(|(ino, dt, s)| (*ino, *dt, s.as_str())).collect();
    write_dirents_to_shm::<N>(shm_cap, &refs, 0, scratch)
}

fn write_dirents_to_shm<const N: usize>(
    shm_cap: u32,
    entries: &[(u64, u8, &str)],
    start_idx: usize,
    scratch_va: u64,
) -> Result<usize, i32> {
    let entry_sz = core::mem::size_of::<PosixDirentRecord<N>>();
    let max_entries = VFS_SHM_MAX / entry_sz;
    if start_idx >= entries.len() {
        return Ok(0);
    }
    if shm_cap == 0 {
        return Err(-EIO);
    }
    let slice = &entries[start_idx..];
    let count = slice.len().min(max_entries);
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
        let out = unsafe {
            core::slice::from_raw_parts_mut(scratch_va as *mut PosixDirentRecord<N>, count)
        };
        // Always release the scratch mapping, including an overlong name
        // error. No record from a failed batch is returned to the caller.
        let result = out.iter_mut().zip(slice).try_for_each(|(slot, &(ino, dtype, name))| {
            *slot = PosixDirentRecord::encode(ino, dtype, name)?;
            Ok(())
        });
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
        return result.map(|()| count);
    }
    Err(-EIO)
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
        self.query_blk_proc(SLOT_NVME_EP, BLK_PROC_DEFAULT)
    }

    fn query_usb_proc(&self, report: u64) -> Option<String> {
        if !self.has_usb_blk || self.usb_shm_cap == 0 {
            return None;
        }
        self.query_blk_proc(SLOT_USB_BLK_EP, report)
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

    fn query_blk_proc(&self, ep: CapId, report: u64) -> Option<String> {
        let mut req = IpcMsg {
            tag: PosixOp::BlkProcInfo as u64,
            ..IpcMsg::default()
        };
        req.words[0] = report;
        req.caps[0] = self.usb_shm_cap;
        req.cap_count = 1;
        let rep = ipc_call_resilient(ep, &req).ok()?;
        let n = rep.words[0] as usize;
        if n > VFS_SHM_MAX {
            return None;
        }
        // SAFETY: `self.usb_shm_va` maps `VFS_SHM_MAX >= n` bytes RW exclusively in `vfsd`.
        let slice = unsafe { core::slice::from_raw_parts(self.usb_shm_va as *const u8, n) };
        core::str::from_utf8(slice).ok().map(String::from)
    }

    fn raw_blk_xfer(
        ep: CapId,
        info: BlkDevInfo,
        op: PosixOp,
        sector: u64,
        count: u64,
        shm_cap: CapId,
    ) -> Result<usize, i32> {
        let mut req = IpcMsg {
            tag: op as u64,
            ..IpcMsg::default()
        };
        req.words[0] = sector;
        req.words[1] = count;
        req.words[2] = info.device_id;
        req.caps[0] = shm_cap;
        req.cap_count = 1;
        let rep = ipc_call_resilient(ep, &req).map_err(|_| -EIO)?;
        let rv = rep.words[0] as i64;
        if rv < 0 {
            Err(rv as i32)
        } else if rv as u64 != count * u64::from(info.sec_sz) {
            Err(-EIO)
        } else {
            Ok(rv as usize)
        }
    }

    fn raw_blk_ep(&self, path: &str) -> Option<(CapId, usize)> {
        if let Some(idx) = parse_usb_dev_idx(path) {
            Some((SLOT_USB_BLK_EP, idx))
        } else if let Some((disk, selector)) = parse_node(path) {
            let ep = if disk == "/dev/sda" { SLOT_BLK_EP } else { SLOT_NVME_EP };
            (self.root == Some(RootSource::Live) && (ep != SLOT_NVME_EP || self.has_nvme_blk))
                .then_some((ep, selector as usize))
        } else if path == "/dev/nvme0n1" {
            Some((SLOT_NVME_EP, 0))
        } else {
            self.is_primary_raw_blk_dev(path).map(|_| (SLOT_BLK_EP, 0))
        }
    }

    fn cached_blk_info(&mut self, ep: CapId, idx: usize, media_id: u64) -> Result<BlkDevInfo, i32> {
        // Only Open can select fresh media. A stale descriptor must never adopt
        // the geometry or attachment ID of a device opened by a later caller.
        if ep == SLOT_USB_BLK_EP {
            return self.query_usb_blk_idx(idx).filter(|i| i.device_id == media_id).ok_or(-ENODEV);
        }
        if idx as u64 & PREVIEW != 0 {
            let disk = if ep == SLOT_BLK_EP { "/dev/sda" } else { "/dev/nvme0n1" };
            if self.root != Some(RootSource::Live) || self.is_blk_dev_mounted(disk) {
                return Err(-EBUSY);
            }
            if media_id & PREVIEW == 0 || (media_id == PREVIEW) != (idx as u64 == PREVIEW) {
                return Err(-ENODEV);
            }
            // A stat or transfer may inspect geometry but must never re-open
            // a plan. The driver checks this descriptor's original tag.
            let mut info = query_blk_ep_idx(ep, PREVIEW as usize).ok_or(-ENODEV)?;
            info.device_id = media_id;
            info.writable = media_id != PREVIEW;
            return Ok(info);
        }
        if ep == SLOT_NVME_EP {
            if self.nvme_blk_info_cache.is_none() {
                self.nvme_blk_info_cache = query_blk_ep(ep);
            }
            return self.nvme_blk_info_cache.ok_or(-ENODEV);
        }
        query_blk_ep(ep).ok_or(-ENODEV)
    }

    /// Zero-copy fast path for sector-aligned raw block reads straight into the client's `data_shm`.
    fn read_raw_blk_direct(
        &mut self,
        (ep, idx): (CapId, usize),
        media_id: u64,
        offset: usize,
        max_len: usize,
        data_shm: u32,
    ) -> Result<(usize, bool), i32> {
        let info = self.cached_blk_info(ep, idx, media_id)?;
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
            let n = Self::raw_blk_xfer(ep, info, PosixOp::BlkRead, start_sec, need_secs, data_shm)?;
            return Ok((n, true));
        }
        let mut done = 0usize;
        while done < to_read {
            let pos = offset + done;
            let start_sec = (pos / sec_sz) as u64;
            let sec_off = pos % sec_sz;
            let max_secs = (VFS_SHM_MAX / sec_sz).max(1) as u64;
            let need_secs = ((sec_off + (to_read - done)).div_ceil(sec_sz) as u64)
                .min(max_secs)
                .min(info.sectors - start_sec);
            let got = Self::raw_blk_xfer(ep, info, PosixOp::BlkRead, start_sec, need_secs, self.usb_shm_cap)?;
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
        Ok((done, false))
    }

    fn write_raw_blk(
        &mut self,
        (ep, idx): (CapId, usize),
        media_id: u64,
        offset: usize,
        src: &[u8],
    ) -> Result<usize, i32> {
        let info = self.cached_blk_info(ep, idx, media_id)?;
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
                Self::raw_blk_xfer(ep, info, PosixOp::BlkRead, start_sec, need_secs, self.usb_shm_cap)?;
            }
            // SAFETY: `self.usb_shm_va` maps `VFS_SHM_MAX` RW exclusively in `vfsd`; `sec_off + actual <= VFS_SHM_MAX`.
            let dst = unsafe {
                core::slice::from_raw_parts_mut((self.usb_shm_va as *mut u8).add(sec_off), actual)
            };
            dst.copy_from_slice(&src[done..done + actual]);
            Self::raw_blk_xfer(ep, info, PosixOp::BlkWrite, start_sec, need_secs, self.usb_shm_cap)?;
            if ep == SLOT_USB_BLK_EP {
                self.dirty_usb[idx] = Some(info.device_id);
            }
            done += actual;
        }
        Ok(done)
    }

    fn flush_raw(ep: CapId, media_id: u64) -> Result<(), i32> {
        let mut req = IpcMsg {
            tag: PosixOp::BlkFlush as u64,
            ..IpcMsg::default()
        };
        req.words[0] = media_id;
        let rc = ipc_call_resilient(ep, &req).map_err(|_| -EIO)?.words[0] as i32;
        // The primary VirtIO/AHCI drivers still complete writes synchronously
        // without an explicit flush operation, as in BlkIpcDevice::flush.
        if rc == 0 || (ep == SLOT_BLK_EP && rc == -ENOSYS) {
            Ok(())
        } else {
            Err(rc)
        }
    }

    fn sync_file(&mut self, path: &str, media_id: u64) -> Result<(), i32> {
        if let Some((ep, idx)) = self.raw_blk_ep(path) {
            let info = self.cached_blk_info(ep, idx, media_id)?;
            Self::flush_raw(ep, info.device_id)?;
            if ep == SLOT_USB_BLK_EP && self.dirty_usb[idx] == Some(info.device_id) {
                self.dirty_usb[idx] = None;
            }
            return Ok(());
        }
        if self.find_iso_mount(path).is_some() || self.find_ntfs_mount_sub(path).is_some() {
            return Ok(());
        }
        if let Some((idx, _)) = self.find_fat_mount_sub(path) {
            return self.fat_mounts[idx].fs.device().flush_all();
        }
        if let Some((idx, _)) = self.find_ext_mount_sub(path) {
            return self.ext_mounts[idx].fs.device().flush_all();
        }
        if virtual_path(path) {
            return Ok(());
        }
        self.ext2.as_ref().ok_or(-ENODEV)?.device().flush_all()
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
        if !matches!(path, "/dev/vda" | "/dev/sda") {
            return None;
        }
        let info = query_primary_blk()?;
        match (path, info.backend) {
            ("/dev/vda", 1) | ("/dev/sda", 2) => Some(info),
            _ => None,
        }
    }

    fn is_blk_dev_mounted(&self, dev: &str) -> bool {
        // A failed device-info query must never unlock raw writes to the root.
        let is_root_primary = matches!(self.root, Some(RootSource::Primary(_)))
            && matches!(dev, "/dev/sda" | "/dev/vda");
        is_root_primary
            || parse_usb_dev_idx(dev).is_some_and(|idx| matches!(self.root, Some(RootSource::Usb(slot, _)) if slot == idx))
            || (dev == "/dev/nvme0n1" && self.root == Some(RootSource::Nvme))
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
    fn ec_wait(mask: u32, expected: u32, deadline: u64) -> Option<()> {
        // A single deadline covers all fields in the sample on the shared VFS thread.
        for _ in 0..20_000 {
            if sys::clock_ns() >= deadline {
                break;
            }
            if (sys::ioport_in(SLOT_EC_CMD_IO, 0, 1) & mask) == expected {
                return Some(());
            }
            core::hint::spin_loop();
        }
        None
    }

    #[cfg(target_arch = "x86_64")]
    fn ec_read_u8(offset: u8, deadline: u64) -> Option<u8> {
        Self::ec_read_tracked(offset, deadline, &mut false)
    }

    #[cfg(target_arch = "x86_64")]
    fn ec_read_tracked(offset: u8, deadline: u64, pending: &mut bool) -> Option<u8> {
        Self::ec_wait(2, 0, deadline)?; // IBF clear
        sys::ioport_out(SLOT_EC_CMD_IO, 0, 1, 0x80); // RD_EC
        Self::ec_wait(2, 0, deadline)?;
        sys::ioport_out(SLOT_EC_DATA_IO, 0, 1, offset as u32);
        *pending = true;
        Self::ec_wait(1, 1, deadline)?; // OBF set
        *pending = false;
        Some(sys::ioport_in(SLOT_EC_DATA_IO, 0, 1) as u8)
    }

    #[cfg(target_arch = "x86_64")]
    fn ec_write_u8(offset: u8, val: u8, deadline: u64) -> Option<()> {
        Self::ec_wait(2, 0, deadline)?;
        sys::ioport_out(SLOT_EC_CMD_IO, 0, 1, 0x81); // WR_EC
        Self::ec_wait(2, 0, deadline)?;
        sys::ioport_out(SLOT_EC_DATA_IO, 0, 1, offset as u32);
        Self::ec_wait(2, 0, deadline)?;
        sys::ioport_out(SLOT_EC_DATA_IO, 0, 1, val as u32);
        Self::ec_wait(2, 0, deadline)
    }

    #[cfg(target_arch = "x86_64")]
    fn ec_read_u16_le(offset: u8, deadline: u64) -> Option<u16> {
        let lo = Self::ec_read_u8(offset, deadline)?;
        let hi = Self::ec_read_u8(offset.wrapping_add(1), deadline)?;
        Some(u16::from_le_bytes([lo, hi]))
    }

    fn read_battery_proc(&mut self) -> String {
        let now = sys::clock_ns();
        if let Some((stamp, sample)) = &self.battery_cache {
            if now.saturating_sub(*stamp) < 1_000_000_000 {
                return sample.clone();
            }
        }
        // Cache negative results too. A failed controller must not stall each read and EOF.
        let sample = self.query_battery_proc().unwrap_or_else(|| {
            if self.battery.kind == corgos_abi::acpi::BATTERY_KIND_NONE {
                String::from("present: 0\nreason: no supported battery interface\n")
            } else {
                String::from("present: 0\nreason: EC sample unavailable\n")
            }
        });
        self.battery_cache = Some((sys::clock_ns(), sample.clone()));
        sample
    }

    fn query_battery_proc(&mut self) -> Option<String> {
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = self.battery;
            None
        }
        #[cfg(target_arch = "x86_64")]
        {
            use corgos_abi::acpi::{
                thinkpad, BATTERY_KIND_DELL_ECDV, BATTERY_KIND_GPD_ECF2,
                BATTERY_KIND_NONE, BATTERY_KIND_THINKPAD_N23,
            };

            let b = self.battery;
            if b.kind == BATTERY_KIND_NONE || b.data_port == 0 || b.cmd_port == 0 {
                return None;
            }
            let deadline = sys::clock_ns().saturating_add(20_000_000);
            let mut sts0 = sys::ioport_in(SLOT_EC_CMD_IO, 0, 1) as u8;
            if sts0 == 0xFF {
                return None;
            }
            if b.kind == BATTERY_KIND_THINKPAD_N23 {
                // Discard at most one late reply to our own timed-out RD_EC.
                // Leave an unrelated byte alone, including on first use.
                if self.battery_reply_pending && sts0 & 3 == 1 {
                    let _ = sys::ioport_in(SLOT_EC_DATA_IO, 0, 1);
                    sts0 = sys::ioport_in(SLOT_EC_CMD_IO, 0, 1) as u8;
                    self.battery_reply_pending = false;
                }
                if sts0 & 3 != 0 {
                    return Some(String::from("present: 0\nreason: EC busy\n"));
                }
                self.battery_reply_pending = false;
                // Match BAT0._BST: select the live telemetry bank, never
                // change charging parameters or enable SCI handling.
                let sample = thinkpad::sample(
                    |addr| Self::ec_read_tracked(addr, deadline, &mut self.battery_reply_pending),
                    || Self::ec_write_u8(thinkpad::HIID, 0, deadline),
                );
                return Some(match sample {
                    Ok(Some(s)) => format!(
                        "present: 1\nac_online: {}\nstate: {}\npercent: {}\nvoltage_mv: {}\nsource: thinkpad-n23\n",
                        u8::from(s.ac), s.state, s.percent, s.voltage_mv
                    ),
                    Ok(None) => String::from("present: 0\n"),
                    Err(why) => format!("present: 0\nreason: {why}\nsource: thinkpad-n23\n"),
                });
            }
            for _ in 0..8 {
                if (sys::ioport_in(SLOT_EC_CMD_IO, 0, 1) & 0x01) == 0 {
                    break;
                }
                let _ = sys::ioport_in(SLOT_EC_DATA_IO, 0, 1);
            }
            let (ac_online, bst_flags, rem, full, volt, direct_pct, src_label) =
                match b.kind {
                    BATTERY_KIND_GPD_ECF2 => {
                        let ecwr = Self::ec_read_u8(b.ecwr_off, deadline)?;
                        let ac = (ecwr & 0x01) != 0;
                        if ecwr & 0x02 == 0 {
                            return Some(String::from("present: 0\n"));
                        }
                        let st = Self::ec_read_u8(b.b1st_off, deadline)?;
                        let fc = Self::ec_read_u16_le(b.b1fc_off, deadline)?;
                        let rc = Self::ec_read_u16_le(b.b1rc_off, deadline)?;
                        let vt = if b.b1vt_off != 0 {
                            Self::ec_read_u16_le(b.b1vt_off, deadline)?
                        } else {
                            0
                        };
                        let dp = if b.bpcn_off != 0 {
                            Self::ec_read_u8(b.bpcn_off, deadline)?
                        } else {
                            0
                        };
                        (ac, st, rc, fc, vt, dp, "acpi-ec-ecf2")
                    }
                    BATTERY_KIND_DELL_ECDV => {
                        let ecg5 = Self::ec_read_u8(0x06, deadline)?;
                        if ecg5 & 0x02 == 0 {
                            return Some(String::from("present: 0\n"));
                        }
                        let ac = Self::ec_read_u8(0x00, deadline)? & 0x01 != 0;
                        Self::ec_write_u8(0x03, 1, deadline)?;
                        let st = Self::ec_read_u8(0x10, deadline)?;
                        let rc = Self::ec_read_u16_le(0x16, deadline)?;
                        let vt = Self::ec_read_u16_le(0x14, deadline)?;
                        let mut fc = Self::ec_read_u16_le(0x1E, deadline)?;
                        if fc == 0 || fc == 0xFFFF {
                            fc = Self::ec_read_u16_le(0x20, deadline)?;
                        }
                        (ac, st, rc, fc, vt, 0u8, "dell-ecdv")
                    }
                    _ => return None,
                };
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
            Some(format!(
                "present: 1\nac_online: {}\nstate: {state}\npercent: {pct}\nremaining_mah: {rem}\nfull_mah: {full}\nvoltage_mv: {volt}\nsource: {src_label} ({:#x}/{:#x})\n",
                if ac_online { 1 } else { 0 },
                b.data_port,
                b.cmd_port
            ))
        }
    }

    /// Refresh on a read from offset zero only. Small reads and EOF probes
    /// consume the cached text without sending another round of IPIs.
    #[inline(never)]
    fn read_stacks(&mut self, offset: usize, max_len: usize) -> usize {
        if max_len == 0 {
            return 0;
        }
        if self.stack_snapshot.is_empty() || (offset == 0 && sys::clock_ns() >= self.next_stack_snapshot_ns) {
            self.stack_snapshot.clear();
            self.next_stack_snapshot_ns = sys::clock_ns().saturating_add(PERF_SNAPSHOT_INTERVAL_NS);
            if let (Ok(info), Ok(seq)) = (sys::sysinfo(), sys::perf_snapshot(CAP_PERF_READER)) {
                let _ = writeln!(self.stack_snapshot, "snapshot_ns={seq} cpus={}", info.cpu_count);
                let capture = |cpu| sys::perf_snapshot_read_with_images(CAP_PERF_READER, cpu, seq).ok();
                let mut samples: Vec<_> = (0..info.cpu_count).map(capture).collect();
                // Finish collecting late IPIs before doing any symbol I/O.
                if samples.iter().any(Option::is_none) {
                    sys::thread_sleep_ns(250_000);
                    for (cpu, sample) in samples.iter_mut().enumerate() {
                        if sample.is_none() {
                            *sample = capture(cpu as u32);
                        }
                    }
                }
                let root = self.ext2.as_ref();
                let _ = self.stack_symbols.write(
                    &mut self.stack_snapshot,
                    &samples,
                    sys::perf_kernel_id(CAP_PERF_READER).unwrap_or_default(),
                    &mut self.io_buf,
                    |path, buf| read_stack_map(root?, path, buf),
                );
            } else {
                self.stack_snapshot.push_str("stack snapshot unavailable\n");
            }
        }
        let bytes = self.stack_snapshot.as_bytes().get(offset..).unwrap_or_default();
        let n = bytes.len().min(max_len);
        self.io_buf[..n].copy_from_slice(&bytes[..n]);
        n
    }

    fn render_proc_file(&mut self, name: &str) -> Option<String> {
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
                let mut bytes = Vec::new();
                let mut buf = [0u8; 4096];
                // Bound work by input bytes, even across invalid UTF-8 or a
                // ring wrap in the middle of a character.
                while bytes.len() < 262_144 {
                    match sys::console_log_read(CAP_PERF_READER, &mut cursor, &mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => bytes.extend_from_slice(&buf[..n]),
                    }
                }
                Some(String::from_utf8_lossy(&bytes).into_owned())
            }
            "nvme" => self.query_nvme_proc(),
            "gfx" => self.query_gfx_proc(),
            "audio" => self.query_audio_proc(),
            "cameras" => self.query_usb_proc(BLK_PROC_CAMERAS),
            "usb" => self.query_usb_proc(BLK_PROC_DEFAULT).or_else(|| {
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
                    let dev = match self.root {
                        Some(RootSource::Live) => String::from("/dev/ram0"),
                        Some(RootSource::Nvme) => String::from("/dev/nvme0n1"),
                        Some(RootSource::Usb(idx, _)) => format!("/dev/usb{idx}"),
                        _ => String::from(match query_primary_blk().map(|b| b.backend) {
                            Some(2) => "/dev/sda",
                            Some(4) => "/dev/ram0",
                            _ => "/dev/vda",
                        }),
                    };
                    let access = if fs.device().is_read_only() { "ro" } else { "rw" };
                    out.push_str(&format!("{dev} / {fstype} {access} 0 0\n"));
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
                    if self.root == Some(RootSource::Live) { 1 } else { 0 }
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
            "battery" => Some(self.read_battery_proc()),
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
                    matches!(self.root, Some(RootSource::Primary(_)));
                if self.root == Some(RootSource::Live) {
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
                    let (fstype, mount) = if self.root == Some(RootSource::Nvme) {
                        let ft = self.ext2.as_ref().map_or("ext2", ext_fstype);
                        (ft, "/")
                    } else if let Some(m) = self.ext_mounts.iter().find(|m| m.source == "/dev/nvme0n1") {
                        (ext_fstype(&m.fs), m.mountpoint.as_str())
                    } else if b.writable {
                        ("partition", "/dev/nvme0n1")
                    } else {
                        ("ro-raw", "/dev/nvme0n1")
                    };
                    out.push_str(&format!("nvme0n1 disk nvme {bytes} {fstype} {mount}\n"));
                }
                for idx in 0..MAX_USB_BLK {
                    let Some(b) = self.query_usb_blk_idx(idx) else {
                        continue;
                    };
                    let bytes = b.sectors.saturating_mul(b.sec_sz as u64);
                    let dev_path = format!("/dev/usb{idx}");
                    let (fstype, mount) = if matches!(self.root, Some(RootSource::Usb(slot, _)) if slot == idx) {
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

    fn stat_path_entry(&mut self, path: &str, nofollow: bool, media_id: u64) -> Result<PosixStat, i32> {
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
            let mode = if corgos_abi::perm::root_only_proc(sub) {
                S_IFREG | 0o400
            } else {
                S_IFREG | 0o444
            };
            // Only reads should contact the EC or request CPU stacks.
            let size = if sub == "battery" {
                Some(self.battery_cache.as_ref().map_or(0, |(_, s)| s.len()))
            } else if sub == "stacks" {
                Some(self.stack_snapshot.len())
            } else if sub == "jails" {
                // posixd captures this dynamic file after checking the opener.
                Some(0)
            } else {
                self.render_proc_file(sub).map(|s| s.len())
            };
            size.map(|len| PosixStat {
                st_mode: mode,
                st_nlink: 1,
                st_size: len as i64,
                st_blksize: 4096,
                ..Default::default()
            })
            .ok_or(-ENOENT)
        } else if let Some(usb_idx) = parse_usb_dev_idx(path) {
            let b = if media_id == 0 {
                self.query_usb_blk_idx(usb_idx).ok_or(-ENOENT)?
            } else {
                self.cached_blk_info(SLOT_USB_BLK_EP, usb_idx, media_id)?
            };
            Ok(PosixStat {
                st_mode: S_IFBLK | if b.writable { 0o600 } else { 0o400 },
                st_nlink: 1,
                st_size: b.sectors.saturating_mul(b.sec_sz as u64) as i64,
                st_blksize: b.sec_sz as i64,
                st_blocks: b.sectors as i64,
                ..Default::default()
            })
        } else if path.starts_with("/dev/install-") {
            let (ep, selector) = self.raw_blk_ep(path).ok_or(-ENOENT)?;
            let b = query_blk_ep_idx(ep, PREVIEW as usize).ok_or(-ENOENT)?;
            Ok(PosixStat {
                st_mode: S_IFBLK | if selector as u64 == PREVIEW { 0o400 } else { 0o600 },
                st_nlink: 1,
                st_size: b.sectors.saturating_mul(b.sec_sz as u64) as i64,
                st_blksize: b.sec_sz as i64,
                st_blocks: b.sectors as i64,
                ..Default::default()
            })
        } else if path == "/dev/nvme0n1" {
            if let Some(b) = self.query_nvme_blk() {
                Ok(PosixStat {
                    st_mode: S_IFBLK | if b.writable { 0o600 } else { 0o400 },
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
                st_mode: S_IFBLK | if b.writable { 0o600 } else { 0o400 },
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

    fn mount_identity(&self, path: &str) -> Option<MountIdentity> {
        if let Some((mount, _)) = self.find_iso_mount(path) {
            return Some(mount.identity);
        }
        if let Some((idx, _)) = self.find_fat_mount_sub(path) {
            return Some(self.fat_mounts[idx].identity);
        }
        if let Some((idx, _)) = self.find_ntfs_mount_sub(path) {
            return Some(self.ntfs_mounts[idx].identity);
        }
        if let Some((idx, _)) = self.find_ext_mount_sub(path) {
            return Some(self.ext_mounts[idx].identity);
        }
        if !virtual_path(path) {
            if let Some(RootSource::Usb(idx, id)) = self.root {
                return Some(MountIdentity { token: id, usb: Some((idx, id)) });
            }
        }
        None
    }

    /// Only the root ext filesystem and native tmpfs provide the required
    /// owner and link semantics here. Never fall through a mount to the root.
    fn read_private_into(
        &mut self,
        path: &str,
        euid: u32,
        dst: &mut [u8; PRIVATE_FILE_MAX],
    ) -> Result<usize, i32> {
        if let Some(sub) = path.strip_prefix("/tmp/") {
            let len = private_file_len(&self.stat_path_entry(path, true, 0)?, euid)?;
            let file = self.tmpfs.get(sub).ok_or(-ENOENT)?;
            if file.read_at(0, dst) != len {
                return Err(-EIO);
            }
            return Ok(len);
        }
        if virtual_path(path) || self.find_iso_mount(path).is_some()
            || self.find_fat_mount_sub(path).is_some() || self.find_ntfs_mount_sub(path).is_some()
            || self.find_ext_mount_sub(path).is_some()
        {
            return Err(-EOPNOTSUPP);
        }
        self.ext2.as_ref().ok_or(-ENODEV)?.read_private_into(path, euid, dst)
    }

    fn handle_stat_open_read(
        &mut self,
        op: u64,
        path: &str,
        msg: &IpcMsg,
        data_shm: u32,
    ) -> Option<IpcMsg> {
        let mut reply = IpcMsg::default();
        let opening = op == PosixOp::Open as u64;
        let file_op = opening || op == PosixOp::FindHardLink as u64
            || op == PosixOp::Stat as u64 || op == PosixOp::Lstat as u64
            || op == PosixOp::Read as u64 || op == PosixOp::Write as u64
            || op == PosixOp::GetDents as u64 || op == PosixOp::GetDentsLong as u64
            || op == PosixOp::Truncate as u64
            || op == PosixOp::Fsync as u64 || op == PosixOp::ReadPrivate as u64;
        if op == PosixOp::Truncate as u64 && self.raw_blk_ep(path).is_some() {
            reply.words[0] = (-EINVAL as i64) as u64;
            return Some(reply);
        }
        // Raw USB operations check the attachment directly in cached_blk_info.
        // Open carries the owner in words[3]. A zero token on subsequent
        // operations is a direct path lookup rather than a mounted descriptor.
        if file_op && parse_usb_dev_idx(path).is_none() && parse_node(path).is_none() {
            let identity = self.mount_identity(path);
            let token = identity.map_or(0, |m| m.token);
            let stale = !opening && msg.words[3] != 0 && msg.words[3] != token;
            if stale || identity.and_then(|m| m.usb).is_some_and(|(idx, id)| {
                self.query_usb_blk_idx(idx).is_none_or(|info| info.device_id != id)
            }) {
                reply.words[0] = (-ENODEV as i64) as u64;
                return Some(reply);
            }
            if opening || op == PosixOp::Lstat as u64 {
                reply.words[1] = token;
            }
        }
        match op {
            x if x == PosixOp::FindHardLink as u64 => {
                let result = if self.unsupported_link_path(path) {
                    Err(-EOPNOTSUPP)
                } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    let mount = &self.ext_mounts[idx];
                    hardlink::surviving_link(&mount.fs, sub, &mount.mountpoint, |p| {
                        !self.unsupported_link_path(p)
                            && self.find_ext_mount_sub(p).is_some_and(|(i, _)| i == idx)
                    })
                } else if let Some(fs) = self.ext2.as_ref() {
                    hardlink::surviving_link(fs, path, "", |p| {
                        !self.unsupported_link_path(p) && self.find_ext_mount_sub(p).is_none()
                    })
                } else {
                    Err(-ENOENT)
                };
                reply.words[0] = match result {
                    Ok(alias) if write_shm_bytes(data_shm, alias.as_bytes(), self.scratch_va) == alias.len() => {
                        alias.len() as u64
                    }
                    Ok(_) => (-EIO as i64) as u64,
                    Err(e) => e as u64,
                };
            }
            x if x == PosixOp::ReadPrivate as u64 => {
                // Complete the check and read in one serialized dispatch.
                // A failed or short read must never publish partial contents.
                let mut buf = [0; PRIVATE_FILE_MAX];
                let result = self.read_private_into(path, msg.words[1] as u32, &mut buf);
                reply.words[0] = match result {
                    Ok(n) if write_shm_bytes(data_shm, &buf[..n], self.scratch_va) == n => n as u64,
                    Ok(_) => (-EIO as i64) as u64,
                    Err(e) => (e as i64) as u64,
                };
                buf.fill(0);
                core::hint::black_box(&buf);
            }
            x if x == PosixOp::Stat as u64 || x == PosixOp::Lstat as u64 => {
                let nofollow = x == PosixOp::Lstat as u64;
                match self.stat_path_entry(path, nofollow, msg.words[3]) {
                    Ok(st) => {
                        // SAFETY: `PosixStat` is a `#[repr(C)]` plain-old-data ABI struct with no uninit padding.
                        let bytes = unsafe {
                            core::slice::from_raw_parts(
                                &st as *const PosixStat as *const u8,
                                core::mem::size_of::<PosixStat>(),
                            )
                        };
                        reply.words[0] = if write_shm_bytes(data_shm, bytes, self.scratch_va) == bytes.len() {
                            0
                        } else {
                            (-EIO as i64) as u64
                        };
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
                    } else if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL {
                        Err(-EEXIST)
                    } else if (flags & (O_WRONLY | O_RDWR | O_TRUNC)) != 0
                        && self.tmpfs.get(sub).is_some_and(TmpFile::is_dir)
                    {
                        Err(-EISDIR)
                    } else {
                        if (flags & O_TRUNC) != 0 {
                            if let Some(v) = self.tmpfs.get_mut(sub) {
                                self.tmpfs_bytes = self.tmpfs_bytes.saturating_sub(v.allocated());
                                v.clear();
                            }
                        }
                        Ok(0)
                    }
                } else if let Some(sub) = path.strip_prefix("/proc/") {
                    if (matches!(sub, "usb" | "cameras") && self.has_usb_blk)
                        || (sub == "nvme" && self.has_nvme_blk)
                        || (sub == "gfx" && self.has_gfx)
                        || (sub == "audio" && self.has_audio)
                        || matches!(sub, "battery" | "stacks")
                        || self.render_proc_file(sub).is_some()
                    {
                        Ok(0)
                    } else {
                        Err(-ENOENT)
                    }
                } else if let Some(usb_idx) = parse_usb_dev_idx(path) {
                    if let Some(info) = self.query_usb_blk_idx(usb_idx) {
                        if self.is_blk_dev_mounted(path)
                            && (flags & (O_WRONLY | O_RDWR | O_TRUNC)) != 0
                        {
                            Err(-EBUSY)
                        } else if !info.writable && (flags & (O_WRONLY | O_RDWR | O_TRUNC)) != 0 {
                            Err(-EROFS)
                        } else {
                            reply.words[1] = info.device_id;
                            Ok(0)
                        }
                    } else {
                        Err(-ENOENT)
                    }
                } else if let Some((disk, selector)) = parse_node(path) {
                    let expected = if selector == PREVIEW { O_RDONLY } else { O_RDWR };
                    if flags & O_DIRECTORY != 0 {
                        Err(-ENOTDIR)
                    } else if uid != 0 || flags & !O_CLOEXEC != expected {
                        Err(-EACCES)
                    } else if self.is_blk_dev_mounted(disk) {
                        Err(-EBUSY)
                    } else if let Some(info) = self.raw_blk_ep(path)
                        .and_then(|(ep, idx)| query_blk_ep_idx(ep, idx))
                    {
                        reply.words[1] = info.device_id;
                        Ok(0)
                    } else {
                        Err(-ENODEV)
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
                let res: Result<usize, i32> = if let Some(dev) = self.raw_blk_ep(path) {
                    match self.read_raw_blk_direct(dev, msg.words[3], offset, max_len, data_shm) {
                        Ok((n, true)) => {
                            reply.words[0] = n as u64;
                            return Some(reply);
                        }
                        Ok((n, false)) => Ok(n),
                        Err(e) => Err(e),
                    }
                } else if path == "/proc/stacks" {
                    Ok(self.read_stacks(offset, max_len))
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
                        Some(v) if v.is_dir() => Err(-EISDIR),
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
                        reply.words[0] = if written == n { written as u64 } else { (-EIO as i64) as u64 };
                    }
                    Err(e) => reply.words[0] = (e as i64) as u64,
                }
            }

            _ => return None,
        }
        Some(reply)
    }

    fn handle_service_ops(
        &mut self,
        op: u64,
        path: &str,
        msg: &IpcMsg,
        data_shm: u32,
    ) -> Option<IpcMsg> {
        let mut reply = IpcMsg::default();
        match op {
            x if x == PosixOp::RootBootBlock as u64 => {
                // Do not give init a raw crash-write target or request durable
                // crash archival on a quarantined filesystem.
                if self.ext2.as_ref().is_some_and(|fs| fs.device().is_read_only()) {
                    reply.words[0] = (-EROFS as i64) as u64;
                    return Some(reply);
                }
                reply.words[0] = match self.root {
                    Some(RootSource::Primary(lba)) => lba,
                    _ => (-ENODEV as i64) as u64,
                };
                reply.words[1] = u64::from(matches!(self.root,
                    Some(RootSource::Primary(_) | RootSource::Nvme | RootSource::Usb(..))));
            }
            x if x == PosixOp::ConsumeRootCrash as u64 => {
                let result = match (self.root, &mut self.ext2) {
                    (Some(RootSource::Primary(_)), Some(fs)) => fs
                        .consume_boot_crash(msg.words[1], msg.words[2] as u32)
                        .and_then(|()| fs.device().flush_all()),
                    _ => Err(-ENODEV),
                };
                reply.words[0] = result.err().unwrap_or(0) as u64;
            }
            x if x == PosixOp::BootSnapshot as u64 => {
                use corgos_abi::previous::{BootReason, BootStats, BOOT_STATS_BYTES};
                let mut raw = [0; BOOT_STATS_BYTES];
                let exchange = msg.words[2] == 1;
                let result = (|| {
                    if !matches!(self.root, Some(RootSource::Primary(_) | RootSource::Nvme | RootSource::Usb(..))) {
                        return Err(-ENODEV);
                    }
                    if path != "/" || msg.words[1] != raw.len() as u64
                        || read_shm_bytes(data_shm, raw.len(), &mut raw, self.scratch_va) != raw.len()
                    {
                        return Err(-EIO);
                    }
                    let stats = BootStats::decode(&raw).ok_or(-EINVAL)?;
                    let fs = self.ext2.as_mut().ok_or(-ENODEV)?;
                    if fs.device().is_read_only() {
                        return Err(-EROFS);
                    }
                    let previous = fs.save_boot_stats(&stats)?;
                    // Busy readers can indefinitely defer the idle flush. Commit
                    // even a running checkpoint now. Final saves use shutdown sync.
                    if exchange || stats.reason == BootReason::Running as u64 {
                        fs.device().flush_all()?;
                    }
                    if exchange {
                        if let Some(old) = previous {
                            if write_shm_bytes(data_shm, &old.encode(), self.scratch_va) != raw.len() {
                                return Err(-EIO);
                            }
                            reply.words[1] = 1;
                        }
                    }
                    Ok(())
                })();
                reply.words[0] = result.err().unwrap_or(0) as u64;
            }

            x if x == PosixOp::ProcPublish as u64 => {
                let key = path.strip_prefix("/proc/").unwrap_or(path);
                let len = msg.words[1] as usize;
                // Leave existing snapshots intact on a failed or oversized publication.
                // These files have dedicated providers.
                let result = if matches!(key, "e2fsck" | "cameras" | "jails") {
                    Err(-EROFS)
                } else if key.is_empty() || key.len() > 64 || key.contains('/') {
                    Err(-EINVAL)
                } else if len > 65536 || (self.proc_tables.len() >= 32 && !self.proc_tables.contains_key(key)) {
                    Err(-ENOSPC)
                } else {
                    let mut buf = Vec::new();
                    if buf.try_reserve_exact(len).is_err() {
                        Err(-ENOMEM)
                    } else {
                        buf.resize(len, 0);
                        if read_shm_bytes(data_shm, len, &mut buf, self.scratch_va) != len {
                            Err(-EIO)
                        } else {
                            self.proc_tables.insert(String::from(key), buf);
                            Ok(())
                        }
                    }
                };
                reply.words[0] = result.err().unwrap_or(0) as u64;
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
            x if x == PosixOp::Mount as u64 => {
                let target = read_shm_str(data_shm, msg.words[1] as usize, self.scratch_va);
                if target.is_empty() || target.len() as u64 != msg.words[1] {
                    reply.words[0] = (-EIO as i64) as u64;
                    return Some(reply);
                }
                let target_clean = target.trim_end_matches('/');
                let mut identity = MountIdentity { token: sys::clock_ns().max(1), usb: None };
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
                    identity.usb = usb_idx_opt.map(|idx| (idx, blk_info.device_id));
                    if self.is_blk_dev_mounted(path) {
                        Err(-EBUSY)
                    } else {
                        let (ep, dev_idx) = match usb_idx_opt {
                            Some(idx) => (SLOT_USB_BLK_EP, idx as u64),
                            None => (SLOT_NVME_EP, 0),
                        };
                        if let Some(fs) = mount_ipc_ext_dev(ep, dev_idx) {
                            if !blk_info.writable {
                                reply.words[0] = (-EROFS as i64) as u64;
                                return Some(reply);
                            }
                            uprintln!(
                                "[vfsd] Mounted {} on {} ({}, rw)",
                                path,
                                target_clean,
                                ext_fstype(&fs)
                            );
                            self.ext_mounts.push(ExtMount {
                                identity,
                                mountpoint: String::from(target_clean),
                                source: String::from(path),
                                fs,
                            });
                            Ok(())
                        } else if let Some(fs) = mount_ipc_fat_dev(ep, dev_idx) {
                            if !blk_info.writable {
                                reply.words[0] = (-EROFS as i64) as u64;
                                return Some(reply);
                            }
                            uprintln!("[vfsd] Mounted {} on {} (vfat, rw)", path, target_clean);
                            self.fat_mounts.push(FatMount {
                                identity,
                                mountpoint: String::from(target_clean),
                                source: String::from(path),
                                fs,
                            });
                            Ok(())
                        } else if let Some(fs) = mount_ipc_ntfs_dev(ep, dev_idx) {
                            uprintln!("[vfsd] Mounted {} on {} (ntfs, ro)", path, target_clean);
                            self.ntfs_mounts.push(NtfsMount {
                                identity,
                                mountpoint: String::from(target_clean),
                                source: String::from(path),
                                fs: RoFs::Ntfs(fs),
                            });
                            Ok(())
                        } else if let Some(fs) = mount_ipc_apfs_dev(ep, dev_idx) {
                            uprintln!("[vfsd] Mounted {} on {} (apfs, ro)", path, target_clean);
                            self.ntfs_mounts.push(NtfsMount {
                                identity,
                                mountpoint: String::from(target_clean),
                                source: String::from(path),
                                fs: RoFs::Apfs(fs),
                            });
                            Ok(())
                        } else if let Some(fs) = mount_ipc_hfsplus_dev(ep, dev_idx) {
                            uprintln!("[vfsd] Mounted {} on {} (hfsplus, ro)", path, target_clean);
                            self.ntfs_mounts.push(NtfsMount {
                                identity,
                                mountpoint: String::from(target_clean),
                                source: String::from(path),
                                fs: RoFs::HfsPlus(fs),
                            });
                            Ok(())
                        } else if let Some(fs) = mount_ipc_hpfs_dev(ep, dev_idx) {
                            uprintln!("[vfsd] Mounted {} on {} (hpfs, ro)", path, target_clean);
                            self.ntfs_mounts.push(NtfsMount {
                                identity,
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
                                        identity,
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
                                        identity,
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
                    // Preserve dirty data for retry on transient failure. An unplugged
                    // attachment cannot be recovered by writing to its replacement.
                    if let Err(e) = flush_res {
                        if e != -ENODEV {
                            reply.words[0] = (e as i64) as u64;
                            return Some(reply);
                        }
                    }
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
                    // Preserve dirty data for retry on transient failure. An unplugged
                    // attachment cannot be recovered by writing to its replacement.
                    if let Err(e) = flush_res {
                        if e != -ENODEV {
                            reply.words[0] = (e as i64) as u64;
                            return Some(reply);
                        }
                    }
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

            x if x == PosixOp::GetDents as u64 || x == PosixOp::GetDentsLong as u64 => {
                let start_idx = msg.words[1] as usize;
                let scratch = self.scratch_va;
                let emit = |entries: &[(u64, u8, &str)]| {
                    if x == PosixOp::GetDentsLong as u64 {
                        write_dirents_to_shm::<256>(data_shm, entries, start_idx, scratch)
                    } else {
                        write_dirents_to_shm::<64>(data_shm, entries, start_idx, scratch)
                    }
                };
                let emit_ext = |fs: &Ext2Fs, sub: &str, root| {
                    if x == PosixOp::GetDentsLong as u64 {
                        ext_dirents_to_shm::<256>(fs, sub, root, start_idx, data_shm, scratch)
                    } else {
                        ext_dirents_to_shm::<64>(fs, sub, root, start_idx, data_shm, scratch)
                    }
                };
                let count = if path == "/proc" {
                    let mut names: Vec<&str> = alloc::vec![
                        "perf", "profile", "stacks", "cpuinfo", "meminfo", "uptime", "time", "mounts",
                        "iostat", "blk", "dmesg", "uefi", "acpi", "efi", "battery", "jails",
                    ];
                    if self.has_nvme_blk {
                        names.push("nvme");
                    }
                    if self.has_usb_blk {
                        names.push("usb");
                        names.push("cameras");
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
                    emit(&list)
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
                    emit(&list)
                } else if path == "/tmp" {
                    let list: Vec<(u64, u8, &str)> = self
                        .tmpfs
                        .iter()
                        .filter(|(k, _)| !k.contains('/'))
                        .enumerate()
                        .map(|(i, (k, v))| {
                            let dtype = if v.is_dir() { 2 } else { 1 };
                            ((i + 1) as u64, dtype, k.as_str())
                        })
                        .collect();
                    emit(&list)
                } else if let Some(sub) = path.strip_prefix("/tmp/") {
                    let clean = sub.trim_end_matches('/');
                    if self.tmpfs.get(clean).is_some_and(TmpFile::is_dir) {
                        let prefix = format!("{clean}/");
                        let list: Vec<(u64, u8, &str)> = self
                            .tmpfs
                            .iter()
                            .filter_map(|(k, v)| {
                                let rest = k.strip_prefix(&prefix)?;
                                if rest.is_empty() || rest.contains('/') {
                                    return None;
                                }
                                let dtype = if v.is_dir() { 2 } else { 1 };
                                Some((dtype, rest))
                            })
                            .enumerate()
                            .map(|(i, (dt, name))| ((i + 1) as u64, dt, name))
                            .collect();
                        emit(&list)
                    } else if self.tmpfs.contains_key(clean) {
                        Err(-ENOTDIR)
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
                    ents_res.and_then(|ents| {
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
                        emit(&refs)
                    })
                } else if let Some((idx, sub)) = self.find_fat_mount_sub(path) {
                    match self.fat_mounts[idx].fs.list_dir(sub) {
                        Ok(ents) => {
                            let refs: Vec<(u64, u8, &str)> = ents
                                .iter()
                                .map(|(ino, dt, s)| (*ino as u64, *dt, s.as_str()))
                                .collect();
                            emit(&refs)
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
                            emit(&refs)
                        }
                        Err(e) => Err(e),
                    }
                } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
                    emit_ext(&self.ext_mounts[idx].fs, sub, false)
                } else if let Some(fs) = self.ext2.as_ref() {
                    emit_ext(fs, path, path == "/")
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

    fn write_payload(&mut self, path: &str, offset: usize, payload: &[u8], media_id: u64) -> Result<usize, i32> {
        if let Some(dev) = self.raw_blk_ep(path) {
            if self.is_blk_dev_mounted(path) {
                return Err(-EBUSY);
            }
            self.write_raw_blk(dev, media_id, offset, payload)
        } else if let Some(sub) = path.strip_prefix("/tmp/") {
            let entry = self.tmpfs.get_mut(sub).ok_or(-ENOENT)?;
            if entry.is_dir() {
                return Err(-EISDIR);
            }
            if payload.is_empty() {
                return Ok(0);
            }
            entry.write_at(offset, payload, &mut self.tmpfs_bytes)?;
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

    fn remove_tmp(&mut self, sub: &str, dir: bool) -> Result<u64, i32> {
        let entry = self.tmpfs.get(sub).ok_or(-ENOENT)?;
        if entry.is_dir() != dir {
            return Err(if dir { -ENOTDIR } else { -EISDIR });
        }
        if dir {
            let prefix = format!("{sub}/");
            if self.tmpfs.keys().any(|key| key.starts_with(&prefix)) {
                return Err(-ENOTEMPTY);
            }
        }
        let file = self.tmpfs.remove(sub).ok_or(-ENOENT)?;
        self.tmpfs_bytes = self.tmpfs_bytes.saturating_sub(file.allocated());
        Ok(0)
    }

    fn rename_tmp(&mut self, old: &str, new: &str) -> Result<bool, i32> {
        let dir = self.tmpfs.get(old).ok_or(-ENOENT)?.is_dir();
        if old == new {
            return Ok(false);
        }
        let prefix = format!("{old}/");
        if dir && new.starts_with(&prefix) {
            return Err(-EINVAL);
        }
        if let Some((parent, _)) = new.rsplit_once('/') {
            if !self.tmpfs.get(parent).ok_or(-ENOENT)?.is_dir() {
                return Err(-ENOTDIR);
            }
        }
        // The flat map holds the whole subtree. Validate every new path before changing it.
        let mut children = Vec::new();
        if dir {
            for key in self.tmpfs.keys().filter(|key| key.starts_with(&prefix)) {
                if "/tmp/".len() + new.len() + key.len() - old.len() > 4095 {
                    return Err(-ENAMETOOLONG);
                }
                children.push(key.clone());
            }
        }
        if self.tmpfs.contains_key(new) {
            self.remove_tmp(new, dir)?;
        }
        let entry = self.tmpfs.remove(old).ok_or(-ENOENT)?;
        self.tmpfs.insert(String::from(new), entry);
        for key in children {
            if let Some(child) = self.tmpfs.remove(&key) {
                self.tmpfs.insert(format!("{new}{}", &key[old.len()..]), child);
            }
        }
        Ok(true)
    }

    // Report no-op renames to keep descriptors on both paths attached. Flush
    // only the affected mount: ext2 already completes writeback with undo data.
    fn rename_paths(&mut self, old: &str, new: &str, strict: bool) -> Result<bool, i32> {
        if strict && old.rsplit_once('/').map(|p| p.0) != new.rsplit_once('/').map(|p| p.0) {
            return Err(-EXDEV);
        }
        if old == "/tmp" || new == "/tmp" {
            return Err(-EBUSY);
        }
        if self.find_iso_mount(new).is_some() || self.find_ntfs_mount_sub(new).is_some() {
            return Err(-EROFS);
        }
        match (old.strip_prefix("/tmp/"), new.strip_prefix("/tmp/")) {
            (Some(src), Some(dst)) => return self.rename_tmp(src, dst),
            (None, None) => (),
            _ => return Err(-EXDEV),
        }
        match (self.find_fat_mount_sub(old), self.find_fat_mount_sub(new)) {
            (Some((i, src)), Some((j, dst))) if i == j => {
                if strict {
                    return Err(-EOPNOTSUPP);
                }
                let fs = &mut self.fat_mounts[i].fs;
                let changed = fs.rename_changed(src, dst)?;
                if changed {
                    fs.device().flush_dirty_blocks()?;
                }
                return Ok(changed);
            }
            (None, None) => (),
            _ => return Err(-EXDEV),
        }
        match (self.find_ext_mount_sub(old), self.find_ext_mount_sub(new)) {
            (Some((i, src)), Some((j, dst))) if i == j => {
                self.ext_mounts[i].fs.rename_changed(src, dst)
            }
            (None, None) => self.ext2.as_mut().ok_or(-ENOENT)?.rename_changed(old, new),
            _ => Err(-EXDEV),
        }
    }

    // Link operations are implemented only by ext filesystems. Never
    // direct a link to a hidden directory beneath another mount.
    fn unsupported_link_path(&self, path: &str) -> bool {
        virtual_path(path) || self.find_fat_mount_sub(path).is_some()
            || self.find_iso_mount(path).is_some() || self.find_ntfs_mount_sub(path).is_some()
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
                    || v == PosixOp::RenameAtomic as u64
                    || v == PosixOp::RenameNew as u64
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
                        let res = self.write_payload(path, offset, payload, msg.words[3]);
                        let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, pages);
                        reply.words[0] = match res {
                            Ok(n) => n as u64,
                            Err(e) => (e as i64) as u64,
                        };
                        return reply;
                    }
                }
                let got = read_shm_bytes(data_shm, len, &mut self.io_buf, self.scratch_va);
                if got != len {
                    reply.words[0] = (-EIO as i64) as u64;
                    return reply;
                }
                let copy = self.io_buf[..got].to_vec();
                let res = self.write_payload(path, offset, &copy, msg.words[3]);
                reply.words[0] = match res {
                    Ok(n) => n as u64,
                    Err(e) => (e as i64) as u64,
                };
                return reply;
            }

            x if x == PosixOp::Mkdir as u64 => {
                let mode = msg.words[1] as u32;
                let (uid, gid) = unpack_owner(msg.words[3]);
                let res = if path == "/tmp" {
                    Err(-EEXIST)
                } else if let Some(sub) = path.strip_prefix("/tmp/") {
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
                let res: Result<u64, i32> = if path == "/tmp" {
                    Err(-EBUSY)
                } else if let Some(sub) = path.strip_prefix("/tmp/") {
                    self.remove_tmp(sub, false)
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
                let res: Result<u64, i32> = if path == "/tmp" {
                    Err(-EBUSY)
                } else if let Some(sub) = path.strip_prefix("/tmp/") {
                    self.remove_tmp(sub, true)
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
                } else if self.unsupported_link_path(path) {
                    Err(-EINVAL)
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
                        reply.words[0] = if written == target.len() { written as u64 } else { (-EIO as i64) as u64 };
                    }
                    Err(e) => reply.words[0] = (e as i64) as u64,
                }
            }

            x if x == PosixOp::Symlink as u64 => {
                let target = read_shm_str(data_shm, msg.words[1] as usize, self.scratch_va);
                if target.is_empty() || target.len() as u64 != msg.words[1] {
                    reply.words[0] = (-EIO as i64) as u64;
                    return reply;
                }
                let (uid, gid) = unpack_owner(msg.words[3]);
                let res = if self.unsupported_link_path(path) {
                    Err(-EOPNOTSUPP)
                } else if let Some((idx, sub)) = self.find_ext_mount_sub(path) {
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
                if new_path.is_empty() || new_path.len() as u64 != msg.words[1] {
                    reply.words[0] = (-EIO as i64) as u64;
                    return reply;
                }
                if self.unsupported_link_path(path) || self.unsupported_link_path(&new_path) {
                    reply.words[0] = (-EXDEV as i64) as u64;
                    return reply;
                }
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

            x if x == PosixOp::Rename as u64
                || x == PosixOp::RenameAtomic as u64
                || x == PosixOp::RenameNew as u64 => {
                let new_path = read_shm_str(data_shm, msg.words[1] as usize, self.scratch_va);
                if new_path.is_empty() || new_path.len() as u64 != msg.words[1] {
                    reply.words[0] = (-EIO as i64) as u64;
                    return reply;
                }
                // Keep the no-follow lookup and publication in this one
                // VFS dispatch, including on tmpfs. Fail closed on I/O errors.
                if x == PosixOp::RenameNew as u64 {
                    match self.stat_path_entry(&new_path, true, 0) {
                        Err(e) if e == -ENOENT => (),
                        result => {
                            reply.words[0] = (result.err().unwrap_or(-EEXIST) as i64) as u64;
                            return reply;
                        }
                    }
                }
                let strict = x != PosixOp::Rename as u64;
                match self.rename_paths(path, &new_path, strict) {
                    Ok(changed) => reply.words[1] = u64::from(!changed),
                    Err(e) => reply.words[0] = (e as i64) as u64,
                }
                return reply;
            }

            x if x == PosixOp::Truncate as u64 => {
                let new_size = msg.words[1];
                let res: Result<u64, i32> = if let Some(sub) = path.strip_prefix("/tmp/") {
                    match self.tmpfs.get_mut(sub) {
                        Some(v) if v.is_dir() => Err(-EISDIR),
                        Some(_) if new_size > MAX_TMPFS_BYTES as u64 => Err(-ENOSPC),
                        Some(v) => v.resize(new_size as usize, &mut self.tmpfs_bytes).map(|_| 0),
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
                            f.mode = (f.mode & S_IFMT) | (mode & 0o7777);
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

            x if x == PosixOp::Fsync as u64 => {
                reply.words[0] = self.sync_file(path, msg.words[3]).err().unwrap_or(0) as u64;
                return reply;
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
                // Only raw writes require a separate barrier. Use the recorded
                // attachment, never whichever disk now occupies the slot.
                for pending in &mut self.dirty_usb {
                    let Some(id) = *pending else { continue };
                    match Self::flush_raw(SLOT_USB_BLK_EP, id) {
                        Ok(()) => *pending = None,
                        Err(e) => {
                            if e == -ENODEV {
                                *pending = None;
                            }
                            res = Err(e);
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

fn select_root(cfg: &corgos_servers::ServerBootConfig) -> Option<(Ext2Fs, RootSource)> {
    if cfg.hw_present & corgos_servers::STORAGE_LIVE != 0 {
        // A broken Live image must never turn an installation target into /.
        return mount_ramdisk_ext(cfg.bar_phys, cfg.bar_size as usize)
            .map(|fs| (fs, RootSource::Live));
    }
    let guid = sys::root_partition_guid().ok()?;
    let primary = query_primary_blk();
    let usable = |b: &BlkDevInfo| b.writable && b.sec_sz == 512;
    let mut selected = primary.filter(usable).filter(|b| b.backend != 4).and_then(|b| {
        mount_root(SLOT_BLK_EP, 0, b.sectors, guid, b.partition)
            .map(|(fs, lba)| (fs, RootSource::Primary(lba)))
    });
    if cfg.hw_present & 2 != 0 {
        if let Some((fs, _)) = query_blk_ep(SLOT_NVME_EP).filter(usable)
            .filter(|b| b.partition)
            .and_then(|b| mount_root(SLOT_NVME_EP, 0, b.sectors, guid, true))
        {
            if selected.replace((fs, RootSource::Nvme)).is_some() {
                uprintln!("[vfsd] Ambiguous CorgOS root partition");
                return None;
            }
        }
    }
    if cfg.hw_present & 1 != 0 {
        for idx in 0..MAX_USB_BLK {
            let Some(b) = query_blk_ep_idx(SLOT_USB_BLK_EP, idx).filter(usable) else {
                continue;
            };
            if let Some((fs, _)) = mount_root(SLOT_USB_BLK_EP, idx, b.sectors, guid, false) {
                if selected.replace((fs, RootSource::Usb(idx, b.device_id))).is_some() {
                    uprintln!("[vfsd] Ambiguous CorgOS root partition");
                    return None;
                }
            }
        }
    }
    if selected.is_none() && guid != [0; 16] {
        uprintln!("[vfsd] Configured CorgOS root partition is unavailable");
    }
    selected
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
    let (ext2, root) = select_root(&cfg).unzip();
    if let (Some(fs), Some(source)) = (&ext2, root) {
        let feat = fs.features();
        let src_label = match source {
            RootSource::Live => "Live ISO RAM disk",
            RootSource::Nvme => "NVMe root partition",
            RootSource::Usb(..) => "USB SCSI",
            RootSource::Primary(_) => "primary",
        };
        uprintln!(
            "[vfsd] Mounted ext2/3/4 root filesystem ({src_label}) on CPU {} (journal={}, extents={})",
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

    // Take the snapshot before publishing the VFS endpoint or provisioning
    // accounts. Keep it available even if the console ring later wraps.
    let mut proc_tables = BTreeMap::new();
    let audit = if let Some(fs) = ext2.as_ref() {
        let start = sys::clock_ns();
        let report = fs.check_and_protect_root(Some((sys::clock_ns, start.saturating_add(10_000_000_000))));
        let ms = sys::clock_ns().saturating_sub(start) / 1_000_000;
        let mut audit = format!("{report}elapsed_ms={ms} mode=read-only\n");
        if fs.device().is_read_only() {
            audit.push_str("root quarantined read-only due to filesystem errors, repair offline\n");
        }
        audit
    } else {
        String::from("status=unavailable errors=0 warnings=1\nwarning no mounted ext root\n")
    };
    for line in audit.lines() {
        uprintln!("[e2fsck] {line}");
    }
    proc_tables.insert(String::from("e2fsck"), audit.into_bytes());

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
        proc_tables,
        stack_snapshot: String::new(),
        stack_symbols: StackSymbols::default(),
        next_stack_snapshot_ns: 0,
        iso_mounts: Vec::new(),
        io_buf: alloc::vec![0u8; VFS_SHM_MAX],
        scratch_va,
        has_usb_blk,
        has_nvme_blk,
        has_gfx,
        has_audio,
        root,
        usb_shm_cap,
        usb_shm_va,
        dirty_usb: [None; MAX_USB_BLK],
        nvme_blk_info_cache: None,
        battery: cfg.battery,
        battery_cache: None,
        #[cfg(target_arch = "x86_64")]
        battery_reply_pending: false,
    };
    let mut wait_items = [EventWaitItem {
        cap: SLOT_SVC_EP,
        kind: 1,
        user_data: 1,
        triggered_badge: 0,
    }];

    signal_daemon_ready();

    let mut next_flush_warning = 0;
    loop {
        let needs_flush = st
            .ext2
            .as_ref()
            .is_some_and(|fs| fs.device().needs_device_flush())
            || st
                .ext_mounts
                .iter()
                .any(|m| m.fs.device().needs_device_flush())
            || st
                .fat_mounts
                .iter()
                .any(|m| m.fs.device().needs_device_flush());
        wait_items[0].triggered_badge = 0;
        let timeout_ns = if needs_flush { 500_000_000 } else { 0 };
        let wait_res = sys::event_wait(&mut wait_items, timeout_ns);
        if wait_res.is_err() || wait_items[0].triggered_badge == 0 {
            let mut report_flush = |mount: &str, result: Result<(), i32>| {
                if let Err(e) = result {
                    let now = sys::clock_ns();
                    if now >= next_flush_warning {
                        uprintln!("[vfsd] Idle flush failed on {mount:?} (err={e}), will retry");
                        next_flush_warning = now.saturating_add(30_000_000_000);
                    }
                }
            };
            if let Some(ref fs) = st.ext2 {
                report_flush("/", fs.device().flush_all());
            }
            for m in &mut st.ext_mounts {
                report_flush(&m.mountpoint, m.fs.device().flush_all());
            }
            for m in &mut st.fat_mounts {
                report_flush(&m.mountpoint, m.fs.device().flush_all());
            }
            continue;
        }
        let batch = (wait_items[0].triggered_badge as usize).clamp(1, 16);
        let now_sec = (sys::clock_realtime_ns() / 1_000_000_000) as u32;
        for _ in 0..batch {
            let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) else {
                break;
            };
            if msg.tag == PosixOp::CameraCapture as u64 {
                // There is no path in this request. The single shared frame
                // comes from posixd and must never enter the procfs cache.
                let mut reply = IpcMsg::default();
                match corgos_servers::posix_state::camera::relay(&msg, st.has_usb_blk) {
                    Ok(words) => reply.words = words,
                    Err(e) => reply.words[0] = e as u64,
                }
                for &cap in msg.caps.iter().take(msg.cap_count as usize) {
                    let _ = sys::cap_delete(cap);
                }
                let _ = sys::ipc_reply(reply_cap, &reply);
                continue;
            }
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

            // Mapping failure must not turn a path operation into a lookup of /.
            let reply = if path.len() as u64 != msg.words[0] {
                let mut error = IpcMsg::default();
                error.words[0] = (-EIO as i64) as u64;
                error
            } else {
                st.handle_stat_open_read(msg.tag, &path, &msg, data_shm)
                    .or_else(|| st.handle_service_ops(msg.tag, &path, &msg, data_shm))
                    .or_else(|| st.handle_mount_and_dents(msg.tag, &path, &msg, data_shm))
                    .unwrap_or_else(|| st.handle_mutate_ops(msg.tag, &path, &msg, data_shm))
            };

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
