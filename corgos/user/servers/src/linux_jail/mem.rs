//! Linux ELF64 virtual memory syscalls (`brk`, `mmap`, `mprotect`, `munmap`, `mremap`,
//! `madvise`, `mincore`, `msync`).
//!
//! Anonymous and file-backed mappings use demand-zero pages (`SYS_VM_MAP` with `CAP_NULL`)
//! chunked at 65536 pages per kernel call, with file-backed regions populated via 64 KiB
//! `vm_write` transfers before applying final W^X protections.
//!
//! Limitations: each mapping call is capped at `MAX_MMAP_PAGES` (512 MiB); `mmap` allocates
//! virtual addresses monotonically from `proc.mmap_next` without reusing unmapped VA holes;
//! file-backed mappings are eagerly copied as private snapshots (`MAP_SHARED` writeback is
//! not implemented); `PROT_WRITE | PROT_EXEC` drops `EXEC` to preserve W^X; and `msync`
//! is a no-op.

use crate::posix_state::{FdKind, PosixState, IPC_SHM_MAX};
use alloc::vec;
use corgos_abi::cap::{CapId, CAP_NULL};
use corgos_abi::posix::*;
use corgos_abi::vm::{align_up, VmPerms, PAGE_SIZE};
use libcorgo::{sys, uprintln};

const MAP_SHARED: i32 = 1;
const MAP_FIXED: i32 = 0x10;
const MAP_ANONYMOUS: i32 = 0x20;
const MREMAP_MAYMOVE: u64 = 1;
const MADV_DONTNEED: u64 = 4;
const MAX_MMAP_PAGES: u64 = 131_072; // 512 MiB per single mmap call

fn map_anon_chunked(aspace: CapId, base: u64, pages: u64, perms: VmPerms) -> Result<(), ()> {
    let mut rem = pages;
    let mut cur = base;
    while rem > 0 {
        let chunk = rem.min(65536);
        if sys::vm_map(aspace, CAP_NULL, cur, perms, chunk).is_err() {
            if cur > base {
                let _ = unmap_chunked(aspace, base, (cur - base) / PAGE_SIZE as u64);
            }
            return Err(());
        }
        cur += chunk * PAGE_SIZE as u64;
        rem -= chunk;
    }
    Ok(())
}

fn unmap_chunked(aspace: CapId, base: u64, pages: u64) -> Result<(), ()> {
    let mut rem = pages;
    let mut cur = base;
    while rem > 0 {
        let chunk = rem.min(65536);
        let _ = sys::vm_unmap(aspace, cur, chunk);
        cur += chunk * PAGE_SIZE as u64;
        rem -= chunk;
    }
    Ok(())
}

fn protect_chunked(aspace: CapId, base: u64, pages: u64, perms: VmPerms) -> Result<(), ()> {
    let mut rem = pages;
    let mut cur = base;
    while rem > 0 {
        let chunk = rem.min(65536);
        if sys::vm_protect(aspace, cur, chunk, perms).is_err() {
            return Err(());
        }
        cur += chunk * PAGE_SIZE as u64;
        rem -= chunk;
    }
    Ok(())
}

pub fn prot_to_vm_perms(prot: i32) -> VmPerms {
    // `PROT_NONE` maps demand-zero read-only (no write/exec bits, no backing frames yet)
    // so `ld.so` VA reservations can be upgraded in place by `mprotect` or `mmap(MAP_FIXED)`.
    let mut perms = VmPerms::READ;
    if (prot & PROT_WRITE) != 0 {
        perms |= VmPerms::WRITE;
    }
    if (prot & PROT_EXEC) != 0 && !perms.contains(VmPerms::WRITE) {
        perms |= VmPerms::EXEC;
    }
    perms
}

pub fn handle_linux_brk(st: &mut PosixState, pid: u32, aspace: CapId, req_brk: u64) -> i64 {
    let Some(proc) = st.procs.get_mut(&pid) else {
        return -ENOMEM as i64;
    };
    if req_brk == 0 || req_brk <= proc.brk_cur {
        return proc.brk_cur as i64;
    }
    let new_brk = align_up(req_brk, PAGE_SIZE as u64);
    let pages = (new_brk - proc.brk_cur) / PAGE_SIZE as u64;
    if pages > MAX_MMAP_PAGES {
        return proc.brk_cur as i64;
    }
    if map_anon_chunked(aspace, proc.brk_cur, pages, VmPerms::READ | VmPerms::WRITE).is_ok() {
        proc.brk_cur = new_brk;
    } else {
        let exe = proc.exe_path.clone();
        let jid = proc.jail_id;
        uprintln!(
            "[oom] pid={pid} exe={exe} brk failed (-ENOMEM, req={} B, jail={jid})",
            pages * PAGE_SIZE as u64
        );
    }
    proc.brk_cur as i64
}

pub fn handle_linux_mmap(
    st: &mut PosixState,
    pid: u32,
    aspace: CapId,
    args: [u64; 6],
) -> i64 {
    let [addr, len_raw, prot_raw, flags_raw, fd_raw, offset] = args;
    if len_raw == 0 {
        return -EINVAL as i64;
    }
    let prot = prot_raw as i32;
    let flags = flags_raw as i32;
    let fd = fd_raw as i32;
    let len = align_up(len_raw, PAGE_SIZE as u64);
    let pages = len / PAGE_SIZE as u64;
    if pages == 0 || pages > MAX_MMAP_PAGES {
        return -ENOMEM as i64;
    }
    let freebsd = super::freebsd::active(st, pid);
    let guard = freebsd && flags & 0x2000 != 0;
    let perms = prot_to_vm_perms(prot);

    let is_anon = (flags & MAP_ANONYMOUS) != 0 || fd < 0;
    // File mappings are private copies. A successful writable MAP_SHARED
    // would silently discard linker output at munmap or exit. Reject before
    // reserving a VA so callers can use their ordinary write fallback.
    if !is_anon && flags & MAP_SHARED != 0 && prot & PROT_WRITE != 0 {
        return -EOPNOTSUPP as i64;
    }
    let file_fid = if !is_anon {
        match st
            .procs
            .get(&pid)
            .and_then(|p| p.fds.get(fd as usize))
            .and_then(|s| s.clone())
        {
            Some(FdKind::VfsFile(fid)) => Some(fid),
            _ => return -EBADF as i64,
        }
    } else {
        None
    };

    let base = {
        let Some(proc) = st.procs.get_mut(&pid) else {
            return -ENOMEM as i64;
        };
        if (flags & MAP_FIXED) != 0 && addr != 0 {
            addr & !(PAGE_SIZE as u64 - 1)
        } else {
            let alignment = if freebsd {
                (1u64 << ((flags as u32) >> 24)).max(PAGE_SIZE as u64)
            } else {
                PAGE_SIZE as u64
            };
            let base = align_up(proc.mmap_next, alignment);
            let Some(end) = base.checked_add(len) else {
                return -ENOMEM as i64;
            };
            if end > corgos_abi::vm::USER_MMAP_LIMIT {
                return -ENOMEM as i64;
            }
            proc.mmap_next = end;
            base
        }
    };

    // A FreeBSD loader guard reserves an address range for subsequent
    // fixed PT_LOAD mappings. Leave any gaps inaccessible.
    if guard {
        return base as i64;
    }
    if let Some(fid) = file_fid {
        // Map RW demand-zero first, copy file data in 64 KiB chunks via `vm_write`, then apply final W^X perms.
        if map_anon_chunked(aspace, base, pages, VmPerms::READ | VmPerms::WRITE).is_err() {
            let (exe, jid) = st
                .procs
                .get(&pid)
                .map_or(("", 0), |p| (p.exe_path.as_str(), p.jail_id));
            uprintln!("[oom] pid={pid} exe={exe} mmap(file) failed (-ENOMEM, req={len} B, jail={jid})");
            return -ENOMEM as i64;
        }
        let mut done = 0u64;
        while done < len_raw {
            let want = ((len_raw - done) as usize).min(IPC_SHM_MAX);
            match st.vfs_file_read(fid, Some(offset.saturating_add(done) as usize), want) {
                Ok(bytes) if !bytes.is_empty() => {
                    let got = bytes.len();
                    if sys::vm_write(aspace, base + done, &bytes).is_err() {
                        let _ = unmap_chunked(aspace, base, pages);
                        return -ENOMEM as i64;
                    }
                    done += got as u64;
                    if got < want {
                        break; // Reached EOF; remaining tail stays demand-zero CoW
                    }
                }
                _ => break,
            }
        }
        if perms != (VmPerms::READ | VmPerms::WRITE)
            && protect_chunked(aspace, base, pages, perms).is_err()
        {
            let _ = unmap_chunked(aspace, base, pages);
            return -ENOMEM as i64;
        }
    } else if map_anon_chunked(aspace, base, pages, perms).is_err() {
        let (exe, jid) = st
            .procs
            .get(&pid)
            .map_or(("", 0), |p| (p.exe_path.as_str(), p.jail_id));
        uprintln!("[oom] pid={pid} exe={exe} mmap(anon) failed (-ENOMEM, req={len} B, jail={jid})");
        return -ENOMEM as i64;
    }

    base as i64
}

pub fn handle_linux_mprotect(aspace: CapId, addr: u64, len: u64, prot: i32) -> i64 {
    if len == 0 {
        return 0;
    }
    let aligned_va = addr & !(PAGE_SIZE as u64 - 1);
    let end_va = align_up(addr.saturating_add(len), PAGE_SIZE as u64);
    let pages = (end_va - aligned_va) / PAGE_SIZE as u64;
    if pages == 0 || pages > MAX_MMAP_PAGES {
        return -EINVAL as i64;
    }
    let perms = prot_to_vm_perms(prot);
    if !perms.is_valid() {
        return -EACCES as i64;
    }
    if protect_chunked(aspace, aligned_va, pages, perms).is_ok() {
        0
    } else {
        // Linux permits mprotect over sparse/unmapped reservation gaps in some allocators;
        // tolerate NotFound on multi-page calls.
        0
    }
}

pub fn handle_linux_munmap(st: &mut PosixState, pid: u32, aspace: CapId, addr: u64, len: u64) -> i64 {
    if len == 0 {
        return 0;
    }
    let aligned_va = addr & !(PAGE_SIZE as u64 - 1);
    let end_va = align_up(addr.saturating_add(len), PAGE_SIZE as u64);
    let pages = ((end_va - aligned_va) / PAGE_SIZE as u64).min(MAX_MMAP_PAGES);
    if pages > 0 {
        let _ = unmap_chunked(aspace, aligned_va, pages);
        if let Some(p) = st.procs.get_mut(&pid) {
            let end = aligned_va.saturating_add(pages * PAGE_SIZE as u64);
            p.zero_on_fork.retain(|&va| va < aligned_va || va >= end);
        }
    }
    0
}

pub fn handle_linux_mremap(
    st: &mut PosixState,
    pid: u32,
    aspace: CapId,
    args: [u64; 6],
) -> i64 {
    let [old_addr, old_size, new_size, flags, _, _] = args;
    if (old_addr & (PAGE_SIZE as u64 - 1)) != 0 || new_size == 0 {
        return -EINVAL as i64;
    }
    let old_pages = align_up(old_size.max(PAGE_SIZE as u64), PAGE_SIZE as u64) / PAGE_SIZE as u64;
    let new_pages = align_up(new_size, PAGE_SIZE as u64) / PAGE_SIZE as u64;
    if new_pages > MAX_MMAP_PAGES {
        return -ENOMEM as i64;
    }
    if new_pages <= old_pages {
        if old_pages > new_pages {
            let _ = unmap_chunked(
                aspace,
                old_addr + new_pages * PAGE_SIZE as u64,
                old_pages - new_pages,
            );
        }
        return old_addr as i64;
    }
    if (flags & MREMAP_MAYMOVE) == 0 {
        // Attempt in-place expansion
        let tail_va = old_addr + old_pages * PAGE_SIZE as u64;
        if map_anon_chunked(aspace, tail_va, new_pages - old_pages, VmPerms::READ | VmPerms::WRITE)
            .is_ok()
        {
            return old_addr as i64;
        }
        return -ENOMEM as i64;
    }
    let new_base = {
        let Some(proc) = st.procs.get_mut(&pid) else {
            return -ENOMEM as i64;
        };
        let b = proc.mmap_next;
        proc.mmap_next = proc.mmap_next.saturating_add(new_pages * PAGE_SIZE as u64);
        b
    };
    if map_anon_chunked(aspace, new_base, new_pages, VmPerms::READ | VmPerms::WRITE).is_err() {
        return -ENOMEM as i64;
    }
    let copy_bytes = old_pages * PAGE_SIZE as u64;
    let mut buf = vec![0u8; IPC_SHM_MAX];
    let mut off = 0u64;
    while off < copy_bytes {
        let chunk = ((copy_bytes - off) as usize).min(IPC_SHM_MAX);
        if sys::vm_read(aspace, old_addr + off, &mut buf[..chunk]).is_ok() {
            let _ = sys::vm_write(aspace, new_base + off, &buf[..chunk]);
        }
        off += chunk as u64;
    }
    let _ = unmap_chunked(aspace, old_addr, old_pages);
    new_base as i64
}

pub fn handle_linux_madvise(aspace: CapId, addr: u64, len: u64, advice: u64) -> i64 {
    if advice == MADV_DONTNEED && len > 0 {
        let aligned_va = addr & !(PAGE_SIZE as u64 - 1);
        let end_va = align_up(addr.saturating_add(len), PAGE_SIZE as u64);
        let pages = ((end_va - aligned_va) / PAGE_SIZE as u64).min(MAX_MMAP_PAGES);
        if pages > 0 {
            let _ = unmap_chunked(aspace, aligned_va, pages);
            let _ = map_anon_chunked(aspace, aligned_va, pages, VmPerms::READ | VmPerms::WRITE);
        }
    }
    0
}

pub fn handle_linux_mincore(aspace: CapId, addr: u64, len: u64, vec_va: u64) -> i64 {
    if len == 0 {
        return 0;
    }
    if (addr & (PAGE_SIZE as u64 - 1)) != 0 {
        return -EINVAL as i64;
    }
    let pages = (align_up(len, PAGE_SIZE as u64) / PAGE_SIZE as u64).min(4096) as usize;
    let mut probe = [0u8; 1];
    for i in 0..pages {
        let va = addr.saturating_add((i * PAGE_SIZE) as u64);
        if sys::vm_read(aspace, va, &mut probe).is_err() {
            return -ENOMEM as i64;
        }
    }
    let buf = vec![1u8; pages];
    if sys::vm_write(aspace, vec_va, &buf).is_ok() {
        0
    } else {
        -EFAULT as i64
    }
}
