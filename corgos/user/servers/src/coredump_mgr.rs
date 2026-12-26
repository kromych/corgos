//! Userspace ELF64 core dump writer and abnormal process termination logger for `posixd`.
//!
//! Handles hardware faults (`SIGSEGV`/`SIGILL`/`SIGFPE`/`SIGBUS`/`SIGTRAP`/`SIGXCPU`),
//! physical CoW/demand-zero OOM kills, and fatal signals (`kill -ABRT`/`-QUIT`/`-SEGV`).
//! Writes GDB-compatible ELF64 `ET_CORE` files into `/var/cores/core.<name>.<pid>` via
//! `corgos_elf_posix::coredump::write_elf64_coredump` without kernel file I/O.

use crate::posix_state::{PosixState, IPC_SHM_MAX};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::boot::is_x86_64_arch;
use corgos_abi::cap::CapId;
use corgos_abi::crash::{VmMapRegion, FAULT_FLAG_OOM};
use corgos_abi::posix::*;
use corgos_abi::vm::VmPerms;
use corgos_elf_posix::coredump::{
    write_elf64_coredump, CoreArch, CoreDumpMeta, CoreVmRegion, PF_R, PF_W, PF_X,
};
use libcorgo::{sys, uprintln};

const MAX_CORE_REGIONS: usize = 256;
const CORE_DIR: &str = "/var/cores";

fn lstat(st: &PosixState, path: &str) -> Result<PosixStat, i32> {
    // A missing stat payload must not reuse a previous file's metadata.
    st.write_shm_data(&[0; core::mem::size_of::<PosixStat>()]);
    let rc = st.vfs_call(PosixOp::Lstat, path, 0, 0)?.words[0] as i64;
    if rc < 0 {
        return Err(rc as i32);
    }
    Ok(st.read_shm_stat())
}

/// Inspect only the private core directory. A recursive DirUsage call can
/// return a partial count on an I/O error and walk unrelated subdirectories.
fn core_budget(st: &PosixState) -> Result<usize, i32> {
    for (path, mode) in [("/", 0o755), ("/var", 0o755), (CORE_DIR, 0o700)] {
        let dir = match lstat(st, path) {
            Err(e) if e == -ENOENT && path != "/" => {
                let rc = st.vfs_call(PosixOp::Mkdir, path, mode, 0)?.words[0] as i64;
                if rc < 0 {
                    return Err(rc as i32);
                }
                lstat(st, path)?
            }
            other => other?,
        };
        if dir.st_uid != 0 || dir.st_gid != 0 || dir.st_mode & (S_IFMT | 0o7022) != S_IFDIR {
            return Err(-EACCES);
        }
        if path == CORE_DIR {
            if dir.st_mode != S_IFDIR | 0o700 {
                return Err(-EACCES);
            }
            // Bound directory scanning even when many old files have been removed.
            if !(1..=16 * 1024).contains(&dir.st_size) {
                return Err(-EDQUOT);
            }
        }
    }
    let count = st.vfs_call(PosixOp::GetDents, CORE_DIR, 0, 0)?.words[0] as i64;
    if count < 0 {
        return Err(count as i32);
    }
    let mut entries = [PosixDirent::default(); MAX_CORE_FILES + 2];
    let entries = entries.get_mut(..count as usize).ok_or(-EDQUOT)?;
    // SAFETY: The bounded array fits the page-aligned IPC_SHM_MAX mapping.
    // Copy the returned repr(C) entries before Lstat reuses the same frame.
    unsafe {
        core::ptr::copy_nonoverlapping(
            st.shm_data_va as *const PosixDirent,
            entries.as_mut_ptr(),
            entries.len(),
        );
    }
    core_dump_budget(entries, |name| lstat(st, &format!("{CORE_DIR}/{name}")))
}

fn sanitize_comm(exe_path: &str) -> String {
    let base = exe_path.rsplit('/').next().unwrap_or("proc");
    let mut out = String::new();
    for ch in base.chars().take(24) {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        String::from("proc")
    } else {
        out
    }
}

fn vm_perms_to_pf(perms_bits: u64) -> u32 {
    let p = VmPerms::from_bits_truncate(perms_bits);
    let mut f = 0u32;
    if p.contains(VmPerms::READ) {
        f |= PF_R;
    }
    if p.contains(VmPerms::WRITE) {
        f |= PF_W;
    }
    if p.contains(VmPerms::EXEC) {
        f |= PF_X;
    }
    if f == 0 {
        PF_R
    } else {
        f
    }
}

/// Inspect `aspace`, assemble an ELF64 `ET_CORE` image, and stream it to
/// `/var/cores/core.<name>.<pid>` via `vfsd`.
pub fn write_core_dump_for_proc(
    st: &PosixState,
    pid: u32,
    tid_hint: u32,
    sig: i32,
    fault_addr_hint: u64,
) -> Option<(String, usize)> {
    let proc = st.procs.get(&pid)?;
    let (ppid, exe_path, aspace) = (proc.ppid, proc.exe_path.as_str(), proc.aspace_cap?);
    if aspace == 0 {
        return None;
    }
    let budget = match core_budget(st) {
        Ok(bytes) => bytes,
        Err(e) => {
            uprintln!("[proc] pid={pid} core skipped, {CORE_DIR} unavailable or over quota ({e})");
            return None;
        }
    };
    let snap = sys::aspace_inspect_regs(aspace).ok()?;
    let mut raw_regions = vec![VmMapRegion::default(); MAX_CORE_REGIONS];
    let n_reg = sys::aspace_inspect_regions(aspace, &mut raw_regions).ok()?;
    let regions: Vec<CoreVmRegion> = raw_regions.get(..n_reg)?
        .iter()
        .filter(|r| r.end > r.start)
        .map(|r| CoreVmRegion {
            start: r.start,
            end: r.end,
            flags: vm_perms_to_pf(r.perms),
        })
        .collect();
    if regions.is_empty() {
        return None;
    }

    let arch = if is_x86_64_arch(snap.arch)
        || (snap.arch == 0 && cfg!(target_arch = "x86_64"))
    {
        CoreArch::X86_64
    } else {
        CoreArch::Aarch64
    };
    let comm = sanitize_comm(exe_path);
    let fault_addr = if snap.fault_addr != 0 {
        snap.fault_addr
    } else {
        fault_addr_hint
    };
    let eff_tid = if snap.tid != 0 {
        snap.tid
    } else if tid_hint != 0 {
        tid_hint
    } else {
        pid
    };
    let greg_n = (snap.reg_count as usize).min(snap.gprs.len());
    let meta = CoreDumpMeta {
        arch,
        pid,
        ppid,
        tid: eff_tid,
        signal: sig,
        fault_addr,
        fault_pc: snap.fault_pc,
        fault_sp: snap.fault_sp,
        tls_base: snap.tls_base,
        comm: &comm,
        psargs: exe_path,
        exe_path,
        images: proc.images,
        files: &proc.core_files,
        gprs: &snap.gprs[..greg_n],
    };

    // Never truncate a previous boot's dump when a PID is reused.
    let core_path = format!("{CORE_DIR}/core.{comm}.{pid}");
    let open_flags = (O_CREAT | O_EXCL | O_WRONLY) as u64;
    let open_rep = st.vfs_call(PosixOp::Open, &core_path, open_flags, 0o600).ok()?;
    if (open_rep.words[0] as i64) < 0 {
        return None;
    }
    // The directory is private and posixd serializes namespace mutations.
    // Check the newly created inode before sending any guest memory.
    let created = lstat(st, &core_path).ok()?;
    if created.st_uid != 0 || created.st_gid != 0 || created.st_nlink != 1
        || created.st_size != 0 || created.st_mode != S_IFREG | 0o600
    {
        return None;
    }
    let mut file_off = 0u64;
    let write_res = write_elf64_coredump(
        &meta,
        &regions,
        budget,
        |va, dst| read_guest_chunk(aspace, va, dst),
        |chunk| -> Result<(), ()> {
            // Include the ELF header and notes even when very little quota remains.
            if chunk.len() > budget.saturating_sub(file_off as usize) {
                return Err(());
            }
            let mut pos = 0usize;
            while pos < chunk.len() {
                let take = (chunk.len() - pos).min(IPC_SHM_MAX);
                let n = st.write_shm_data(&chunk[pos..pos + take]);
                let rep = st
                    .vfs_call_owned(PosixOp::Write, &core_path, file_off, n as u64, open_rep.words[1])
                    .map_err(|_| ())?;
                let wrote = rep.words[0] as i64;
                if wrote <= 0 || wrote as usize > n {
                    return Err(());
                }
                file_off = file_off.saturating_add(wrote as u64);
                pos += wrote as usize;
            }
            Ok(())
        },
    );

    match write_res {
        Ok(total) => Some((core_path, total)),
        Err(()) => {
            let _ = st.vfs_call(PosixOp::Unlink, &core_path, 0, 0);
            None
        }
    }
}

fn read_guest_chunk(aspace: CapId, va: u64, dst: &mut [u8]) -> usize {
    if let Ok(n) = sys::vm_read(aspace, va, dst) {
        return n;
    }
    // Page-by-page fallback if a region spans an unmapped or partially readable boundary.
    let mut done = 0usize;
    while done < dst.len() {
        let step = (dst.len() - done).min(4096);
        let cur_va = va.saturating_add(done as u64);
        let page = &mut dst[done..done + step];
        let n = sys::vm_read(aspace, cur_va, page).unwrap_or(0).min(step);
        page[n..].fill(0);
        done += step;
    }
    dst.len()
}

/// Handle a synthetic kernel fault/OOM notification (`msg.tag == u64::MAX`) delivered to
/// `posixd` for either a native CorgOS process or a confined Linux ELF64 guest.
pub fn handle_process_fault(
    st: &mut PosixState,
    pid: u32,
    caller_tid: u32,
    raw_code: i32,
    fault_addr_msg: u64,
    flags: u32,
) {
    let Some((exe_path, aspace, already_exited, images)) = st
        .procs
        .get(&pid)
        .map(|p| (p.exe_path.clone(), p.aspace_cap.unwrap_or(0), p.exited, p.images))
    else {
        return;
    };
    if already_exited {
        return;
    }
    if aspace == 0 {
        if let Some(proc) = st.procs.get_mut(&pid) {
            proc.pending_fault = Some((caller_tid, raw_code, fault_addr_msg, flags));
        }
        return;
    }

    let sig = if raw_code > 128 {
        (raw_code - 128).clamp(1, 64)
    } else {
        raw_code.clamp(1, 64)
    };
    let is_oom = (flags & FAULT_FLAG_OOM) != 0;
    let snap = if aspace != 0 {
        sys::aspace_inspect_regs(aspace).unwrap_or_default()
    } else {
        Default::default()
    };
    let pc = snap.fault_pc;
    let mut location = if let Some(rva) = images.image.rva(pc) {
        format!("rva={rva:#x}")
    } else if let Some(rva) = images.interp.rva(pc) {
        format!("interp_rva={rva:#x}")
    } else {
        String::from("rva=unknown")
    };
    if sig == SIGSYS && snap.signal == SIGSYS {
        let arch = if is_x86_64_arch(snap.arch) { CoreArch::X86_64 } else { CoreArch::Aarch64 };
        location.push_str(&format!(" syscall={}", snap.gprs[arch.syscall_reg()]));
    }
    let sp = snap.fault_sp;
    let addr = if snap.fault_addr != 0 {
        snap.fault_addr
    } else {
        fault_addr_msg
    };
    let tid = if snap.tid != 0 {
        snap.tid
    } else if caller_tid != 0 {
        caller_tid
    } else {
        pid
    };

    let core_info = if !is_oom && signal_dumps_core(sig) {
        write_core_dump_for_proc(st, pid, tid, sig, addr)
    } else {
        None
    };

    let sig_str = signal_name(sig).unwrap_or("?");
    if is_oom {
        uprintln!(
            "[oom] pid={pid} tid={tid} exe={exe_path} killed (SIG{sig_str}={sig}) due to memory exhaustion pc={pc:#018x} {location} addr={addr:#018x} sp={sp:#018x}"
        );
    } else if let Some((ref path, bytes)) = core_info {
        uprintln!(
            "[proc] pid={pid} tid={tid} exe={exe_path} faulted with SIG{sig_str}({sig}) pc={pc:#018x} {location} addr={addr:#018x} sp={sp:#018x} core={path} ({bytes} B)"
        );
    } else {
        uprintln!(
            "[proc] pid={pid} tid={tid} exe={exe_path} faulted with SIG{sig_str}({sig}) pc={pc:#018x} {location} addr={addr:#018x} sp={sp:#018x}"
        );
    }

    st.cleanup_proc_resources(pid, true);
    let wait_status = (sig & 0x7F) | if core_info.is_some() { 0x80 } else { 0 };
    if let Some(proc) = st.procs.get_mut(&pid) {
        proc.exited = true;
        proc.exit_status = wait_status;
    }
    st.notify_parent_exit(pid, wait_status);
    st.reap_if_orphaned(pid);
}
