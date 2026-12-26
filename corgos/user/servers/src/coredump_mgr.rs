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

const MAX_CORE_BYTES: usize = 8 * 1024 * 1024;
const MAX_CORE_REGIONS: usize = 256;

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
    let (ppid, exe_path, aspace) = {
        let proc = st.procs.get(&pid)?;
        (proc.ppid, proc.exe_path.clone(), proc.aspace_cap?)
    };
    if aspace == 0 {
        return None;
    }
    let snap = sys::aspace_inspect_regs(aspace).ok()?;
    let mut raw_regions = vec![VmMapRegion::default(); MAX_CORE_REGIONS];
    let n_reg = sys::aspace_inspect_regions(aspace, &mut raw_regions).ok()?;
    let regions: Vec<CoreVmRegion> = raw_regions[..n_reg]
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
    let comm = sanitize_comm(&exe_path);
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
        psargs: &exe_path,
        exe_path: &exe_path,
        gprs: &snap.gprs[..greg_n],
    };

    // Ensure `/var` and `/var/cores` (`0o700`) exist before creating the `0o600` core file.
    let _ = st.vfs_call(PosixOp::Mkdir, "/var", 0o755, 0);
    let _ = st.vfs_call(PosixOp::Mkdir, "/var/cores", 0o700, 0);
    let _ = st.vfs_call(PosixOp::Chmod, "/var/cores", 0o700, 0);
    let core_path = format!("/var/cores/core.{comm}.{pid}");
    let open_flags = (O_CREAT | O_TRUNC | O_WRONLY) as u64;
    let open_rep = st.vfs_call(PosixOp::Open, &core_path, open_flags, 0o600).ok()?;
    if (open_rep.words[0] as i64) < 0 {
        return None;
    }
    let _ = st.vfs_call(PosixOp::Chmod, &core_path, 0o600, 0);
    let _ = st.vfs_call_owned(PosixOp::Chown, &core_path, 0, 0, 0);

    let mut file_off = 0u64;
    let write_res = write_elf64_coredump(
        &meta,
        &regions,
        MAX_CORE_BYTES,
        |va, dst| read_guest_chunk(aspace, va, dst),
        |chunk| -> Result<(), ()> {
            let mut pos = 0usize;
            while pos < chunk.len() {
                let take = (chunk.len() - pos).min(IPC_SHM_MAX);
                let n = st.write_shm_data(&chunk[pos..pos + take]);
                let rep = st
                    .vfs_call(PosixOp::Write, &core_path, file_off, n as u64)
                    .map_err(|_| ())?;
                let wrote = rep.words[0] as i64;
                if wrote <= 0 {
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
    if sys::vm_read(aspace, va, dst).is_ok() {
        return dst.len();
    }
    // Page-by-page fallback if a region spans an unmapped or partially readable boundary.
    let mut done = 0usize;
    while done < dst.len() {
        let step = (dst.len() - done).min(4096);
        let cur_va = va.saturating_add(done as u64);
        if sys::vm_read(aspace, cur_va, &mut dst[done..done + step]).is_err() {
            dst[done..done + step].fill(0);
        }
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
    let Some((exe_path, aspace, already_exited)) = st
        .procs
        .get(&pid)
        .map(|p| (p.exe_path.clone(), p.aspace_cap.unwrap_or(0), p.exited))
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
            "[oom] pid={pid} tid={tid} exe={exe_path} killed (SIG{sig_str}={sig}) due to memory exhaustion pc={pc:#018x} addr={addr:#018x} sp={sp:#018x}"
        );
    } else if let Some((ref path, bytes)) = core_info {
        uprintln!(
            "[proc] pid={pid} tid={tid} exe={exe_path} faulted with SIG{sig_str}({sig}) pc={pc:#018x} addr={addr:#018x} sp={sp:#018x} core={path} ({bytes} B)"
        );
    } else {
        uprintln!(
            "[proc] pid={pid} tid={tid} exe={exe_path} faulted with SIG{sig_str}({sig}) pc={pc:#018x} addr={addr:#018x} sp={sp:#018x}"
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
