//! Userspace Virtual Filesystem server (`vfsd`).
//!
//! Routes filesystem IPC requests (`Stat`, `Lstat`, `Open`, `Read`, `Write`, `Mkdir`,
//! `Unlink`, `Rmdir`, `ReadLink`, `Symlink`, `Link`, `Rename`, `Truncate`, `Chmod`,
//! `Sync`, `Utimens`, `DirUsage`, `GetDents`) across four namespaces:
//! - `/`     : Persistent ext2/ext3/ext4 root filesystem over `blkdevd` IPC
//! - `/dev`  : Static device nodes (`/dev/ttyS0`, `/dev/console`, `/dev/null`, `/dev/zero`)
//! - `/proc` : Dynamic kernel/system views (`/proc/perf`, `/proc/profile`, `/proc/cpuinfo`,
//!   `/proc/meminfo`, `/proc/uptime`, `/proc/time`)
//! - `/tmp`  : In-memory `tmpfs` backed by a flat map of byte buffers
//!
//! Limitations: single-threaded request loop with 64 KiB max IPC transfer per call;
//! `/tmp` stores flat key-value files without subdirectories or metadata; and dirty
//! ext2/3/4 blocks are flushed lazily after 500 ms of idle time or on explicit `Sync`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::boot::{ARCH_X86_64_V2, ARCH_X86_64_V3};
use corgos_abi::cap::{CAP_PERF_READER, CAP_SELF_ASPACE};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::*;
use corgos_abi::vm::VmPerms;
use corgos_servers::ext2::mount_ipc_ext;
use corgos_servers::{read_boot_config, SLOT_BLK_EP, SLOT_SVC_EP};
use libcorgo::{heap, sys, uprintln};

fn render_proc_file(name: &str) -> Option<String> {
    match name {
        "perf" => {
            let info = sys::sysinfo().ok()?;
            let mut out = String::from(
                "CPU  HW_PMU  SAMPLES  CYCLES          INSTRUCTIONS    SYSCALLS  IPC       IRQS      IPIS_TX   IPIS_RX   CTX_SW    PF    BUSY_MS  IDLE_MS  FREE_MAG\n"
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
            let info = sys::sysinfo().ok()?;
            Some(format!(
                "MemTotal: {} KiB\nMemFree:  {} KiB\n",
                info.total_ram_bytes / 1024,
                info.free_ram_bytes / 1024
            ))
        }
        "uptime" => {
            let ns = sys::clock_ns();
            Some(format!("{}.{:03}s\n", ns / 1_000_000_000, (ns % 1_000_000_000) / 1_000_000))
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
        _ => None,
    }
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

const VFS_SHM_MAX: usize = 65536;
const VFS_SHM_PAGES: usize = VFS_SHM_MAX / 4096;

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

fn write_dirents_to_shm(shm_cap: u32, entries: &[(u64, u8, &str)], start_idx: usize, scratch_va: u64) -> usize {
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
        // SAFETY: `scratch_va` is 4 KiB-aligned and maps `shm_cap` RW for `pages * 4096 >= count * size_of::<PosixDirent>()`.
        let out = unsafe {
            core::slice::from_raw_parts_mut(scratch_va as *mut PosixDirent, count)
        };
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

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);
    let scratch_va = heap::reserve_va_range(VFS_SHM_MAX as u64);

    let mut ext2 = mount_ipc_ext(SLOT_BLK_EP);
    if let Some(ref fs) = ext2 {
        let feat = fs.features();
        uprintln!(
            "[vfsd] Mounted persistent read/write ext2/3/4 root filesystem on CPU {} (journal={}, extents={})",
            cfg.target_cpu,
            feat.has_journal(),
            feat.has_extents()
        );
    } else {
        uprintln!("[vfsd] No ext2 disk detected; running with devfs + procfs + tmpfs on CPU {}", cfg.target_cpu);
    }

    let mut tmpfs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut io_buf: Vec<u8> = alloc::vec![0u8; VFS_SHM_MAX];
    let mut wait_items = [EventWaitItem {
        cap: SLOT_SVC_EP,
        kind: 1,
        user_data: 1,
        triggered_badge: 0,
    }];

    loop {
        let is_dirty = ext2.as_ref().is_some_and(|fs| fs.device().has_dirty());
        // Block indefinitely when the block cache is clean, or wait up to 500 ms when dirty
        // blocks exist so pending writes flush once IPC traffic goes idle.
        wait_items[0].triggered_badge = 0;
        let timeout_ns = if is_dirty { 500_000_000 } else { 0 };
        let wait_res = sys::event_wait(&mut wait_items, timeout_ns);
        if wait_res.is_err() || wait_items[0].triggered_badge == 0 {
            if let Some(ref fs) = ext2 {
                let _ = fs.device().flush_all();
            }
            continue;
        }
        let Ok((msg, reply_cap)) = sys::ipc_recv(SLOT_SVC_EP) else {
            continue;
        };
        if let Some(ref mut fs) = ext2 {
            fs.set_now((sys::clock_realtime_ns() / 1_000_000_000) as u32);
        }
        let path_shm = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
        let data_shm = if msg.cap_count > 1 { msg.caps[1] } else { 0 };
        let path = read_shm_str(path_shm, msg.words[0] as usize, scratch_va);
        let mut reply = IpcMsg::default();

        match msg.tag {
            x if x == PosixOp::Stat as u64 || x == PosixOp::Lstat as u64 => {
                let nofollow = x == PosixOp::Lstat as u64;
                let st_res: Result<PosixStat, i32> = if path == "/proc" || path == "/dev" || path == "/tmp" {
                    Ok(PosixStat {
                        st_mode: S_IFDIR | 0o755,
                        st_nlink: 2,
                        st_blksize: 4096,
                        ..Default::default()
                    })
                } else if let Some(sub) = path.strip_prefix("/proc/") {
                    render_proc_file(sub)
                        .map(|s| PosixStat {
                            st_mode: S_IFREG | 0o444,
                            st_nlink: 1,
                            st_size: s.len() as i64,
                            st_blksize: 4096,
                            ..Default::default()
                        })
                        .ok_or(-ENOENT)
                } else if matches!(path.as_str(), "/dev/ttyS0" | "/dev/console" | "/dev/null" | "/dev/zero") {
                    Ok(PosixStat {
                        st_mode: S_IFCHR | 0o666,
                        st_nlink: 1,
                        ..Default::default()
                    })
                } else if let Some(sub) = path.strip_prefix("/tmp/") {
                    tmpfs
                        .get(sub)
                        .map(|v| PosixStat {
                            st_mode: S_IFREG | 0o644,
                            st_nlink: 1,
                            st_size: v.len() as i64,
                            st_blksize: 4096,
                            ..Default::default()
                        })
                        .ok_or(-ENOENT)
                } else if let Some(fs) = ext2.as_ref() {
                    if nofollow {
                        fs.lstat_path(&path)
                    } else {
                        fs.stat_path(&path)
                    }
                } else {
                    Err(-ENOENT)
                };

                match st_res {
                    Ok(st) => {
                        // SAFETY: `PosixStat` is a `#[repr(C)]` plain-old-data ABI struct with no uninit padding.
                        let bytes = unsafe {
                            core::slice::from_raw_parts(
                                &st as *const PosixStat as *const u8,
                                core::mem::size_of::<PosixStat>(),
                            )
                        };
                        write_shm_bytes(data_shm, bytes, scratch_va);
                        reply.words[0] = 0;
                    }
                    Err(e) => reply.words[0] = (e as i64) as u64,
                }
            }

            x if x == PosixOp::Open as u64 => {
                let flags = msg.words[1] as u32;
                let mode = msg.words[2] as u32;
                let res: Result<u64, i32> = if let Some(sub) = path.strip_prefix("/tmp/") {
                    if !tmpfs.contains_key(sub) {
                        if (flags & O_CREAT) != 0 {
                            tmpfs.insert(String::from(sub), Vec::new());
                            Ok(0)
                        } else {
                            Err(-ENOENT)
                        }
                    } else {
                        if (flags & O_TRUNC) != 0 {
                            if let Some(v) = tmpfs.get_mut(sub) {
                                v.clear();
                            }
                        }
                        Ok(0)
                    }
                } else if let Some(sub) = path.strip_prefix("/proc/") {
                    if render_proc_file(sub).is_some() { Ok(0) } else { Err(-ENOENT) }
                } else if path == "/" || path == "/proc" || path == "/dev" || path == "/tmp" {
                    Ok(0)
                } else if let Some(fs) = ext2.as_mut() {
                    match fs.resolve_path(&path) {
                        Ok(_) => {
                            if (flags & O_TRUNC) != 0 {
                                fs.truncate_file(&path).map(|()| 0)
                            } else {
                                Ok(0)
                            }
                        }
                        Err(e) if e == -ENOENT && (flags & O_CREAT) != 0 => {
                            fs.create_file(&path, mode).map(|_| 0)
                        }
                        Err(e) => Err(e),
                    }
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
                let res: Result<usize, i32> = if let Some(sub) = path.strip_prefix("/proc/") {
                    match render_proc_file(sub) {
                        Some(s) => {
                            let b = s.as_bytes();
                            if offset >= b.len() {
                                Ok(0)
                            } else {
                                let end = (offset + max_len).min(b.len());
                                let n = end - offset;
                                io_buf[..n].copy_from_slice(&b[offset..end]);
                                Ok(n)
                            }
                        }
                        None => Err(-ENOENT),
                    }
                } else if let Some(sub) = path.strip_prefix("/tmp/") {
                    match tmpfs.get(sub) {
                        Some(v) => {
                            if offset >= v.len() {
                                Ok(0)
                            } else {
                                let end = (offset + max_len).min(v.len());
                                let n = end - offset;
                                io_buf[..n].copy_from_slice(&v[offset..end]);
                                Ok(n)
                            }
                        }
                        None => Err(-ENOENT),
                    }
                } else if let Some(fs) = ext2.as_ref() {
                    fs.read_file_into(&path, offset, &mut io_buf[..max_len])
                } else {
                    Err(-ENOENT)
                };
                match res {
                    Ok(n) => {
                        let written = write_shm_bytes(data_shm, &io_buf[..n], scratch_va);
                        reply.words[0] = written as u64;
                    }
                    Err(e) => reply.words[0] = (e as i64) as u64,
                }
            }

            x if x == PosixOp::Write as u64 => {
                let offset = msg.words[1] as usize;
                let len = (msg.words[2] as usize).min(VFS_SHM_MAX);
                let pages = len.div_ceil(4096).clamp(1, VFS_SHM_PAGES) as u64;
                if data_shm != 0
                    && len > 0
                    && sys::vm_map(CAP_SELF_ASPACE, data_shm, scratch_va, VmPerms::READ, pages).is_ok()
                {
                    // SAFETY: `scratch_va` maps `data_shm` readable for `pages * 4096 >= len` bytes.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            scratch_va as *const u8,
                            io_buf.as_mut_ptr(),
                            len,
                        );
                    }
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, pages);
                }
                let payload = &io_buf[..len];
                let res: Result<usize, i32> = if let Some(sub) = path.strip_prefix("/tmp/") {
                    let v = tmpfs.entry(String::from(sub)).or_default();
                    if offset + payload.len() > v.len() {
                        v.resize(offset + payload.len(), 0);
                    }
                    v[offset..offset + payload.len()].copy_from_slice(payload);
                    Ok(payload.len())
                } else if let Some(fs) = ext2.as_mut() {
                    fs.write_file(&path, offset, payload)
                } else {
                    Err(-ENOENT)
                };
                reply.words[0] = match res {
                    Ok(n) => n as u64,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Mkdir as u64 => {
                let mode = msg.words[1] as u32;
                let res = match ext2.as_mut() {
                    Some(fs) => fs.mkdir(&path, mode).map(|_| 0u64),
                    None => Err(-ENODEV),
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Unlink as u64 => {
                let res: Result<u64, i32> = if let Some(sub) = path.strip_prefix("/tmp/") {
                    tmpfs.remove(sub).map(|_| 0).ok_or(-ENOENT)
                } else if let Some(fs) = ext2.as_mut() {
                    fs.unlink(&path).map(|()| 0)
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
                    tmpfs.remove(sub).map(|_| 0).ok_or(-ENOENT)
                } else if let Some(fs) = ext2.as_mut() {
                    fs.rmdir(&path).map(|()| 0)
                } else {
                    Err(-ENOENT)
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::ReadLink as u64 => {
                let res = match ext2.as_ref() {
                    Some(fs) => fs.readlink_path(&path),
                    None => Err(-ENOENT),
                };
                match res {
                    Ok(target) => {
                        let written = write_shm_bytes(data_shm, target.as_bytes(), scratch_va);
                        reply.words[0] = written as u64;
                    }
                    Err(e) => reply.words[0] = (e as i64) as u64,
                }
            }

            x if x == PosixOp::Symlink as u64 => {
                let target = read_shm_str(data_shm, msg.words[1] as usize, scratch_va);
                let res = match ext2.as_mut() {
                    Some(fs) => fs.create_symlink(&path, &target).map(|_| 0u64),
                    None => Err(-ENODEV),
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Link as u64 => {
                let new_path = read_shm_str(data_shm, msg.words[1] as usize, scratch_va);
                let res = match ext2.as_mut() {
                    Some(fs) => fs.create_hard_link(&path, &new_path).map(|()| 0u64),
                    None => Err(-ENODEV),
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Rename as u64 => {
                let new_path = read_shm_str(data_shm, msg.words[1] as usize, scratch_va);
                let res: Result<u64, i32> = if let (Some(old_sub), Some(new_sub)) =
                    (path.strip_prefix("/tmp/"), new_path.strip_prefix("/tmp/"))
                {
                    match tmpfs.remove(old_sub) {
                        Some(v) => {
                            tmpfs.insert(String::from(new_sub), v);
                            Ok(0)
                        }
                        None => Err(-ENOENT),
                    }
                } else if let Some(fs) = ext2.as_mut() {
                    fs.rename(&path, &new_path).map(|()| 0)
                } else {
                    Err(-ENOENT)
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Truncate as u64 => {
                let new_size = msg.words[1];
                let res: Result<u64, i32> = if let Some(sub) = path.strip_prefix("/tmp/") {
                    match tmpfs.get_mut(sub) {
                        Some(v) => {
                            v.resize(new_size as usize, 0);
                            Ok(0)
                        }
                        None => Err(-ENOENT),
                    }
                } else if let Some(fs) = ext2.as_mut() {
                    fs.truncate_to(&path, new_size).map(|()| 0)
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
                let res = match ext2.as_mut() {
                    Some(fs) => fs.chmod(&path, mode).map(|()| 0u64),
                    None => Ok(0),
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Sync as u64 => {
                let res = match ext2.as_ref() {
                    Some(fs) => fs.device().flush_all().map(|()| 0u64),
                    None => Ok(0),
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::Utimens as u64 => {
                let atime = msg.words[1] as u32;
                let mtime = (msg.words[2] & 0xFFFF_FFFF) as u32;
                let nofollow = (msg.words[2] >> 32) != 0;
                let res = match ext2.as_mut() {
                    Some(fs) => fs.set_times(&path, atime, mtime, nofollow).map(|()| 0u64),
                    None => Ok(0),
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::DirUsage as u64 => {
                let res = match ext2.as_ref() {
                    Some(fs) => fs.dir_usage_bytes(&path),
                    None => Ok(0),
                };
                reply.words[0] = match res {
                    Ok(v) => v,
                    Err(e) => (e as i64) as u64,
                };
            }

            x if x == PosixOp::GetDents as u64 => {
                let start_idx = msg.words[1] as usize;
                let count = if path == "/proc" {
                    let list = [
                        (1, 1, "perf"),
                        (2, 1, "cpuinfo"),
                        (3, 1, "meminfo"),
                        (4, 1, "uptime"),
                        (5, 1, "time"),
                    ];
                    Ok(write_dirents_to_shm(data_shm, &list, start_idx, scratch_va))
                } else if path == "/dev" {
                    let list = [
                        (1, 3, "ttyS0"),
                        (2, 3, "console"),
                        (3, 3, "null"),
                        (4, 3, "zero"),
                    ];
                    Ok(write_dirents_to_shm(data_shm, &list, start_idx, scratch_va))
                } else if path == "/tmp" {
                    let list: Vec<(u64, u8, &str)> = tmpfs
                        .keys()
                        .enumerate()
                        .map(|(i, k)| ((i + 1) as u64, 1, k.as_str()))
                        .collect();
                    Ok(write_dirents_to_shm(data_shm, &list, start_idx, scratch_va))
                } else if let Some(fs) = ext2.as_ref() {
                    match fs.resolve_path(&path).and_then(|ino| fs.read_dir_entries(ino)) {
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
                            Ok(write_dirents_to_shm(data_shm, &refs, start_idx, scratch_va))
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

            _ => reply.words[0] = (-ENOSYS as i64) as u64,
        }

        if path_shm != 0 {
            let _ = sys::cap_delete(path_shm);
        }
        if data_shm != 0 {
            let _ = sys::cap_delete(data_shm);
        }
        let _ = sys::ipc_reply(reply_cap, &reply);
    }
}
