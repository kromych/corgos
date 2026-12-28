//! Linux ELF64 process, thread, futex, signal, scheduling, rlimit, and time syscalls.
//!
//! Supports:
//! - Shared-address-space threads (`clone(CLONE_VM | CLONE_THREAD)`) with per-thread TLS,
//!   `clear_child_tid`, and blocking `futex` (`FUTEX_WAIT`, `FUTEX_WAKE`, `FUTEX_REQUEUE`).
//! - Process creation (`fork`, `vfork`, `clone`) via copy-on-write `SYS_VM_CLONE`.
//! - `execve` with `#!` shebang resolution and `O_CLOEXEC` cleanup.
//! - Per-jail `prlimit64`/`getrlimit`, `wait4`, `clock_gettime`, `nanosleep`, and `getrandom`.
//!
//! Limitations: signals are mostly stubbed (only fatal termination and `SIGCHLD`
//! handler tracking for interrupting blocked pipe reads are active); `clone3` and `rseq`
//! return `-ENOSYS`; `nanosleep` is capped at 60 s via `LinuxDelayReply`; and
//! `getrandom` uses the boot-seeded kernel RNG.

use crate::posix_state::{
    GuestWaitOutput, PendingFutex, PendingWaitPid, PosixProc, PosixState, ThreadMeta, MAX_PROCS,
};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::CapId;
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::*;
use corgos_elf_posix::linux_abi::*;
use libcorgo::{sys, uprintln};

fn read_guest_cstr_array(
    st: &PosixState,
    aspace: CapId,
    arr_va: u64,
    max_items: usize,
) -> Vec<String> {
    let mut out = Vec::new();
    if arr_va == 0 {
        return out;
    }
    for i in 0..max_items {
        let mut ptr_bytes = [0u8; 8];
        if sys::vm_read(aspace, arr_va + (i * 8) as u64, &mut ptr_bytes).is_err() {
            break;
        }
        let ptr = u64::from_le_bytes(ptr_bytes);
        if ptr == 0 {
            break;
        }
        out.push(st.read_remote_cstr(aspace, ptr));
    }
    out
}

pub fn handle_linux_clone(
    st: &mut PosixState,
    arch: LinuxArch,
    pid: u32,
    caller_tid: u32,
    parent_aspace: CapId,
    args: [u64; 6],
) -> i64 {
    if parent_aspace == 0 {
        return -ENOMEM as i64;
    }
    let flags = args[0];
    let child_stack = args[1];
    // Linux ABI argument order differs by architecture: x86_64 uses
    // (flags, stack, ptid, ctid, tls), whereas aarch64 uses (flags, stack, ptid, tls, ctid).
    let (ptid_va, ctid_va, tls) = match arch {
        LinuxArch::X86_64 => (args[2], args[3], args[4]),
        LinuxArch::Aarch64 => (args[2], args[4], args[3]),
    };

    // Thread creation sharing the caller's address space, FD table, and PID (`pthread_create`).
    if (flags & (CLONE_VM | CLONE_THREAD)) == (CLONE_VM | CLONE_THREAD) {
        let target_cpu = (st.threads.len() as u32 + 1) % st.cpu_count;
        let eff_tls = if (flags & CLONE_SETTLS) != 0 { tls } else { 0 };
        let Ok(child_tid) = sys::thread_spawn_clone(
            parent_aspace,
            parent_aspace,
            caller_tid,
            child_stack,
            eff_tls,
            target_cpu,
        ) else {
            return -ENOMEM as i64;
        };
        if (flags & CLONE_PARENT_SETTID) != 0 && ptid_va != 0 {
            let _ = sys::vm_write(parent_aspace, ptid_va, &(child_tid as i32).to_le_bytes());
        }
        if (flags & CLONE_CHILD_SETTID) != 0 && ctid_va != 0 {
            let _ = sys::vm_write(parent_aspace, ctid_va, &(child_tid as i32).to_le_bytes());
        }
        st.threads.insert(
            child_tid,
            ThreadMeta {
                tid: child_tid,
                pid,
                clear_child_tid: if (flags & CLONE_CHILD_CLEARTID) != 0 {
                    ctid_va
                } else {
                    0
                },
            },
        );
        return child_tid as i64;
    }

    // Process creation (`fork`/`vfork`/`posix_spawn`) via copy-on-write `SYS_VM_CLONE`.
    if st.procs.len() >= MAX_PROCS {
        return -EAGAIN as i64;
    }
    let child_pid = st.next_pid;
    st.next_pid += 1;

    let (creds, cwd, exe_path, envp, umask, sigchld_handled, jail_id, jail_root, fds, fd_cloexec, fd_nonblock, brk_cur, mmap_next) =
        match st.procs.get(&pid) {
            Some(p) => (
                p.creds(),
                p.cwd.clone(),
                p.exe_path.clone(),
                p.envp.clone(),
                p.umask,
                p.sigchld_handled,
                p.jail_id,
                p.jail_root.clone(),
                p.fds.clone(),
                p.fd_cloexec.clone(),
                p.fd_nonblock.clone(),
                p.brk_cur,
                p.mmap_next,
            ),
            None => return -ESRCH as i64,
        };

    if jail_id != 0 && !st.jails.inc_proc(jail_id) {
        return -EAGAIN as i64;
    }

    let Ok(child_aspace) = sys::vm_clone(parent_aspace) else {
        st.jails.dec_proc(jail_id);
        uprintln!("[oom] pid={pid} exe={exe_path} clone/fork vm_clone failed (-ENOMEM, jail={jail_id})");
        return -ENOMEM as i64;
    };
    // The child has no runnable threads yet. vm_write breaks copy-on-write
    // privately. Never publish a child if a requested wipe failed.
    if let Some(parent) = st.procs.get(&pid) {
        for &va in &parent.zero_on_fork {
            if sys::vm_write(child_aspace, va, &[0; corgos_abi::vm::PAGE_SIZE]).is_err() {
                st.jails.dec_proc(jail_id);
                let _ = sys::cap_delete(child_aspace);
                return -ENOMEM as i64;
            }
        }
    }
    let mut badge = child_pid as u64;
    if super::freebsd::active(st, pid) {
        badge |= corgos_abi::jail::ERROR_CARRY;
    }
    if sys::personality_bind(child_aspace, st.linux_ep, badge).is_err() {
        st.jails.dec_proc(jail_id);
        let _ = sys::cap_delete(child_aspace);
        return -ENOMEM as i64;
    }

    for fd in fds.iter().flatten() {
        st.dup_fd_kind(fd);
    }

    let mut child = PosixProc::new_detached(child_pid, pid, cwd);
    child.console_session = st.procs.get(&pid).map_or(0, |p| p.console_session);
    child.uid = creds.uid;
    child.gid = creds.gid;
    child.euid = creds.euid;
    child.egid = creds.egid;
    child.exe_path = exe_path;
    if let Some(parent) = st.procs.get(&pid) {
        child.abi = parent.abi;
        child.bsd_signals.mask = parent.bsd_signals.mask;
        child.zero_on_fork.clone_from(&parent.zero_on_fork);
        child.origin_uid = parent.origin_uid;
        child.controlling_tty = parent.controlling_tty;
        child.images = parent.images;
        child.core_files.clone_from(&parent.core_files);
    }
    child.envp = envp;
    child.umask = umask;
    child.sigchld_handled = sigchld_handled;
    child.jail_id = jail_id;
    child.jail_root = jail_root;
    child.fds = fds;
    child.fd_cloexec = fd_cloexec;
    child.fd_nonblock = fd_nonblock;
    child.mux_window = st.procs.get(&pid).map_or(0, |p| p.mux_window);
    child.aspace_cap = Some(child_aspace);
    child.brk_cur = brk_cur;
    child.mmap_next = mmap_next;
    st.procs.insert(child_pid, child);

    let eff_tls = if (flags & CLONE_SETTLS) != 0 { tls } else { 0 };
    if eff_tls != 0 {
        let _ = sys::aspace_set_tls(child_aspace, eff_tls);
    }
    if (flags & CLONE_PARENT_SETTID) != 0 && ptid_va != 0 {
        let _ = sys::vm_write(parent_aspace, ptid_va, &(child_pid as i32).to_le_bytes());
    }
    if (flags & CLONE_CHILD_SETTID) != 0 && ctid_va != 0 {
        let _ = sys::vm_write(child_aspace, ctid_va, &(child_pid as i32).to_le_bytes());
    }

    let target_cpu = child_pid % st.cpu_count;
    match sys::thread_spawn_clone(
        child_aspace,
        parent_aspace,
        caller_tid,
        child_stack,
        eff_tls,
        target_cpu,
    ) {
        Ok(child_tid) => {
            st.threads.insert(
                child_tid,
                ThreadMeta {
                    tid: child_tid,
                    pid: child_pid,
                    clear_child_tid: if (flags & CLONE_CHILD_CLEARTID) != 0 {
                        ctid_va
                    } else {
                        0
                    },
                },
            );
            child_pid as i64
        }
        Err(_) => {
            if let Some(dead) = st.procs.remove(&child_pid) {
                if dead.jail_id != 0 {
                    st.jails.dec_proc(dead.jail_id);
                }
                for fd in dead.fds.into_iter().flatten() {
                    st.close_fd_kind(fd);
                }
                if let Some(as_cap) = dead.aspace_cap {
                    let _ = sys::cap_delete(as_cap);
                }
            }
            -ENOMEM as i64
        }
    }
}

pub fn handle_linux_execve(
    st: &mut PosixState,
    pid: u32,
    aspace: CapId,
    args: [u64; 6],
    reply_cap: CapId,
) -> Option<i64> {
    let [path_va, argv_va, envp_va, _, _, _] = args;
    let raw_path = st.read_remote_cstr(aspace, path_va);
    let (host_path, _) = match st.resolve_linux_path(pid, &raw_path) {
        Ok(v) => v,
        Err(e) => return Some(e as i64),
    };
    let mut argv = read_guest_cstr_array(st, aspace, argv_va, 4096);
    if argv.is_empty() {
        argv.push(raw_path);
    }
    let envp = if envp_va != 0 {
        read_guest_cstr_array(st, aspace, envp_va, 512)
    } else {
        st.procs.get(&pid).map(|p| p.envp.clone()).unwrap_or_default()
    };

    match st.spawn_elf_process_with_env(pid, &host_path, &argv, &envp) {
        Ok(_) => {
            let reply = IpcMsg {
                tag: REFLECT_REPLY_EXIT,
                ..IpcMsg::default()
            };
            let _ = sys::ipc_reply(reply_cap, &reply);
            None
        }
        Err(e) => Some(e as i64),
    }
}

pub fn handle_linux_futex(
    st: &mut PosixState,
    aspace: CapId,
    args: [u64; 6],
    reply_cap: CapId,
) -> Option<i64> {
    let [uaddr, op_raw, val, timeout_or_val2, uaddr2, _val3] = args;
    let cmd = (op_raw as u32) & 0x7F; // Strip FUTEX_PRIVATE_FLAG (128) & FUTEX_CLOCK_REALTIME (256)
    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let mut cur_bytes = [0u8; 4];
            if sys::vm_read(aspace, uaddr, &mut cur_bytes).is_err() {
                return Some(-EFAULT as i64);
            }
            let cur = u32::from_le_bytes(cur_bytes);
            if cur != val as u32 {
                return Some(-EAGAIN as i64);
            }
            let mut deadline_ns = 0u64;
            if timeout_or_val2 != 0 {
                let mut ts = [0u8; 16];
                if sys::vm_read(aspace, timeout_or_val2, &mut ts).is_ok() {
                    let sec = i64::from_le_bytes(ts[0..8].try_into().unwrap()).max(0) as u64;
                    let nsec = i64::from_le_bytes(ts[8..16].try_into().unwrap()).max(0) as u64;
                    let dur = sec.saturating_mul(1_000_000_000).saturating_add(nsec);
                    deadline_ns = if cmd == FUTEX_WAIT_BITSET {
                        dur.max(sys::clock_ns())
                    } else {
                        sys::clock_ns().saturating_add(dur.max(1))
                    };
                }
            }
            st.futex_waiters
                .entry((aspace, uaddr))
                .or_default()
                .push_back(PendingFutex {
                    reply_cap,
                    deadline_ns,
                });
            None // Deferred until `FUTEX_WAKE` or timeout.
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let max_wake = (val as usize).min(1024);
            Some(st.wake_futex(aspace, uaddr, max_wake) as i64)
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            let wake_n = (val as usize).min(1024);
            let move_n = (timeout_or_val2 as usize).min(1024);
            let woken = st.wake_futex(aspace, uaddr, wake_n);
            let mut moved = VecDeque::new();
            if let Some(q) = st.futex_waiters.get_mut(&(aspace, uaddr)) {
                while moved.len() < move_n {
                    let Some(w) = q.pop_front() else { break };
                    moved.push_back(w);
                }
                if q.is_empty() {
                    st.futex_waiters.remove(&(aspace, uaddr));
                }
            }
            if !moved.is_empty() {
                st.futex_waiters
                    .entry((aspace, uaddr2))
                    .or_default()
                    .extend(moved);
            }
            Some(woken as i64)
        }
        _ => Some(0),
    }
}

pub fn handle_linux_exit(
    st: &mut PosixState,
    pid: u32,
    caller_tid: u32,
    aspace: CapId,
    code: i32,
    is_group: bool,
    reply_cap: CapId,
) {
    let status = (code & 0xFF) << 8;
    // Zero `*clear_child_tid` and wake a `pthread_join` futex waiter if registered.
    if let Some(meta) = st.threads.remove(&caller_tid) {
        if meta.clear_child_tid != 0 && aspace != 0 {
            let _ = sys::vm_write(aspace, meta.clear_child_tid, &0i32.to_le_bytes());
            let _ = st.wake_futex(aspace, meta.clear_child_tid, 1);
        }
    }

    let had_siblings = st.threads.values().any(|m| m.pid == pid);
    let siblings_alive = !is_group && had_siblings;

    // Reply `REFLECT_REPLY_EXIT` before tearing down the address space so the exiting thread
    // terminates on its own reply and `aspace_kill` only needs to run for remaining siblings.
    let reply = IpcMsg {
        tag: REFLECT_REPLY_EXIT,
        ..IpcMsg::default()
    };
    let _ = sys::ipc_reply(reply_cap, &reply);

    if !siblings_alive {
        st.cleanup_proc_resources(pid, is_group && had_siblings);
        if let Some(proc) = st.procs.get_mut(&pid) {
            proc.exited = true;
            proc.exit_status = status;
        }
        st.notify_parent_exit(pid, status);
        st.reap_if_orphaned(pid);
    }
}

pub fn handle_linux_wait4(
    st: &mut PosixState,
    pid: u32,
    aspace: CapId,
    args: [u64; 4],
    reply_cap: CapId,
) -> Option<i64> {
    let [target, status_va, options, usage_va] = args;
    let target = target as i32;
    let output = GuestWaitOutput { aspace, status_va, usage_va };
    let opts = options as i32;
    let nohang = (opts & WNOHANG) != 0;
    let want_stopped = (opts & WUNTRACED) != 0;
    let want_cont = (opts & WCONTINUED) != 0;
    let zombie = st
        .procs
        .values()
        .find(|p| p.ppid == pid && p.exited && (target <= 0 || p.pid as i32 == target))
        .map(|p| (p.pid, p.exit_status, p.wait_cpu_ns()));
    if let Some((zpid, zst, cpu_ns)) = zombie {
        if !output.write(zst, cpu_ns) {
            return Some(-EFAULT as i64);
        }
        if let Some(parent) = st.procs.get_mut(&pid) {
            parent.retired_cpu_ns = parent.retired_cpu_ns.saturating_add(cpu_ns);
        }
        if let Some(old_proc) = st.procs.remove(&zpid) {
            if let Some(as_cap) = old_proc.aspace_cap {
                let _ = sys::cap_delete(as_cap);
            }
        }
        Some(zpid as i64)
    } else if let Some(spid) = if want_stopped {
        st.procs
            .values()
            .find(|p| {
                p.ppid == pid
                    && !p.exited
                    && p.stopped
                    && !p.stop_reported
                    && (target <= 0 || p.pid as i32 == target)
            })
            .map(|p| p.pid)
    } else {
        None
    } {
        if let Some(p) = st.procs.get_mut(&spid) {
            if !output.write(make_stopped_status(p.stop_sig), p.wait_cpu_ns()) {
                return Some(-EFAULT as i64);
            }
            p.stop_reported = true;
        }
        Some(spid as i64)
    } else if let Some(cpid) = if want_cont {
        st.procs
            .values()
            .find(|p| {
                p.ppid == pid
                    && !p.exited
                    && !p.stopped
                    && !p.cont_reported
                    && (target <= 0 || p.pid as i32 == target)
            })
            .map(|p| p.pid)
    } else {
        None
    } {
        if let Some(p) = st.procs.get_mut(&cpid) {
            if !output.write(WCONTINUED_STATUS, p.wait_cpu_ns()) {
                return Some(-EFAULT as i64);
            }
            p.cont_reported = true;
        }
        Some(cpid as i64)
    } else {
        let has_children = st
            .procs
            .values()
            .any(|p| p.ppid == pid && (target <= 0 || p.pid as i32 == target));
        if !has_children {
            Some(-ECHILD as i64)
        } else if nohang {
            Some(0)
        } else {
            if let Some(parent) = st.procs.get_mut(&pid) {
                parent.waiters.push(PendingWaitPid {
                    target_pid: if target <= 0 { -1 } else { target },
                    options: opts,
                    reply_cap,
                    guest_output: Some(output),
                });
            }
            None
        }
    }
}

pub fn handle_linux_proc_misc(
    st: &mut PosixState,
    arch: LinuxArch,
    pid: u32,
    caller_tid: u32,
    aspace: CapId,
    sc: LinuxSyscall,
    args: [u64; 6],
) -> Option<i64> {
    let [a0, a1, a2, a3, _, _] = args;
    match sc {
        LinuxSyscall::GetPid => Some(pid as i64),
        LinuxSyscall::GetTid => Some(if caller_tid != 0 { caller_tid } else { pid } as i64),
        LinuxSyscall::GetPPid => Some(st.procs.get(&pid).map_or(0, |p| p.ppid as i64)),
        LinuxSyscall::GetPgrp | LinuxSyscall::GetPgid | LinuxSyscall::GetSid => Some(pid as i64),
        LinuxSyscall::SetPgid | LinuxSyscall::SetSid => Some(0),
        LinuxSyscall::GetUid => Some(st.proc_creds(pid).uid as i64),
        LinuxSyscall::GetEuid => Some(st.proc_creds(pid).euid as i64),
        LinuxSyscall::GetGid => Some(st.proc_creds(pid).gid as i64),
        LinuxSyscall::GetEgid => Some(st.proc_creds(pid).egid as i64),
        LinuxSyscall::SetUid => Some(st.set_proc_uid(pid, a0 as u32) as i64),
        LinuxSyscall::SetGid => Some(st.set_proc_gid(pid, a0 as u32) as i64),
        LinuxSyscall::SetReUid | LinuxSyscall::SetResUid => {
            let r = a0 as i32;
            let e = a1 as i32;
            let target = if e >= 0 { e as u32 } else if r >= 0 { r as u32 } else { return Some(0); };
            Some(st.set_proc_uid(pid, target) as i64)
        }
        LinuxSyscall::SetReGid | LinuxSyscall::SetResGid => {
            let r = a0 as i32;
            let e = a1 as i32;
            let target = if e >= 0 { e as u32 } else if r >= 0 { r as u32 } else { return Some(0); };
            Some(st.set_proc_gid(pid, target) as i64)
        }
        LinuxSyscall::GetResUid => {
            let c = st.proc_creds(pid);
            if a0 != 0 {
                let _ = sys::vm_write(aspace, a0, &c.uid.to_le_bytes());
            }
            if a1 != 0 {
                let _ = sys::vm_write(aspace, a1, &c.euid.to_le_bytes());
            }
            if a2 != 0 {
                let _ = sys::vm_write(aspace, a2, &c.euid.to_le_bytes());
            }
            Some(0)
        }
        LinuxSyscall::GetResGid => {
            let c = st.proc_creds(pid);
            if a0 != 0 {
                let _ = sys::vm_write(aspace, a0, &c.gid.to_le_bytes());
            }
            if a1 != 0 {
                let _ = sys::vm_write(aspace, a1, &c.egid.to_le_bytes());
            }
            if a2 != 0 {
                let _ = sys::vm_write(aspace, a2, &c.egid.to_le_bytes());
            }
            Some(0)
        }
        LinuxSyscall::GetGroups => Some(0),
        LinuxSyscall::SetTidAddress => {
            let tid = if caller_tid != 0 { caller_tid } else { pid };
            st.threads
                .entry(tid)
                .and_modify(|m| m.clear_child_tid = a0)
                .or_insert(ThreadMeta {
                    tid,
                    pid,
                    clear_child_tid: a0,
                });
            Some(tid as i64)
        }
        LinuxSyscall::RtSigAction => {
            if a0 as i32 == SIGCHLD && a1 != 0 {
                let mut h = [0u8; 8];
                if sys::vm_read(aspace, a1, &mut h).is_ok() {
                    let handler = u64::from_le_bytes(h);
                    if let Some(p) = st.procs.get_mut(&pid) {
                        p.sigchld_handled = handler > 1;
                    }
                }
            }
            Some(0)
        }
        LinuxSyscall::SetRobustList
        | LinuxSyscall::RtSigProcMask
        | LinuxSyscall::RtSigReturn
        | LinuxSyscall::SigAltStack
        | LinuxSyscall::Prctl
        | LinuxSyscall::SchedSetAffinity
        | LinuxSyscall::SetRlimit => Some(0),
        LinuxSyscall::RtSigPending => {
            if a0 != 0 {
                let _ = sys::vm_write(aspace, a0, &0u64.to_le_bytes());
            }
            Some(0)
        }
        LinuxSyscall::Rseq | LinuxSyscall::Clone3 => Some(-ENOSYS as i64),
        LinuxSyscall::SchedYield => {
            sys::thread_yield();
            Some(0)
        }
        LinuxSyscall::SchedGetAffinity => {
            let len = (a1 as usize).min(128);
            if len < 8 {
                return Some(-EINVAL as i64);
            }
            let mask: u64 = if st.cpu_count >= 64 {
                u64::MAX
            } else {
                (1u64 << st.cpu_count) - 1
            };
            let mut out = vec![0u8; len];
            out[0..8].copy_from_slice(&mask.to_le_bytes());
            if sys::vm_write(aspace, a2, &out).is_ok() {
                Some(8)
            } else {
                Some(-EFAULT as i64)
            }
        }
        LinuxSyscall::Prlimit64 | LinuxSyscall::GetRlimit => {
            let (resource, new_rlim_va, old_rlim_va) = if sc == LinuxSyscall::Prlimit64 {
                (a1 as u32, a2, a3)
            } else {
                (a0 as u32, 0, a1)
            };
            let jid = st.procs.get(&pid).map_or(0, |p| p.jail_id);
            let lims = st.jails.get(jid).map(|j| j.limits).unwrap_or_default();
            let jail_ceil = match resource {
                0 => {
                    if lims.max_cpu_ns > 0 {
                        lims.max_cpu_ns.div_ceil(1_000_000_000)
                    } else {
                        u64::MAX
                    }
                }
                1 => {
                    if lims.max_disk_bytes > 0 {
                        lims.max_disk_bytes
                    } else {
                        u64::MAX
                    }
                }
                2 | 9 => {
                    if lims.max_mem_bytes > 0 {
                        lims.max_mem_bytes
                    } else {
                        u64::MAX
                    }
                }
                3 => 8 * 1024 * 1024, // RLIMIT_STACK = 8 MiB
                7 => 256,             // RLIMIT_NOFILE = 256
                _ => u64::MAX,
            };
            if old_rlim_va != 0 {
                let (cur, max) = if resource == 3 {
                    (8 * 1024 * 1024, u64::MAX)
                } else {
                    (jail_ceil, jail_ceil)
                };
                let wire = serialize_linux_rlimit(cur, max);
                if sys::vm_write(aspace, old_rlim_va, &wire).is_err() {
                    return Some(-EFAULT as i64);
                }
            }
            if new_rlim_va != 0 {
                let mut nb = [0u8; 16];
                if sys::vm_read(aspace, new_rlim_va, &mut nb).is_err() {
                    return Some(-EFAULT as i64);
                }
                let req_soft = u64::from_le_bytes(nb[0..8].try_into().unwrap());
                let req_hard = u64::from_le_bytes(nb[8..16].try_into().unwrap());
                let ceiling_arg = if jail_ceil == u64::MAX { 0 } else { jail_ceil };
                if corgos_abi::jail::validate_rlimit_update(jail_ceil, ceiling_arg, req_soft, req_hard)
                    .is_none()
                {
                    return Some(-EPERM as i64);
                }
            }
            Some(0)
        }
        LinuxSyscall::Sysinfo => {
            let info = sys::sysinfo().unwrap_or_default();
            let up = (sys::clock_ns() / 1_000_000_000) as i64;
            let wire = serialize_linux_sysinfo(
                up,
                info.total_ram_bytes,
                info.free_ram_bytes,
                st.procs.len() as u16,
            );
            if sys::vm_write(aspace, a0, &wire).is_ok() {
                Some(0)
            } else {
                Some(-EFAULT as i64)
            }
        }
        LinuxSyscall::GetRusage => {
            let zeros = [0u8; 144];
            if sys::vm_write(aspace, a1, &zeros).is_ok() {
                Some(0)
            } else {
                Some(-EFAULT as i64)
            }
        }
        LinuxSyscall::Times => {
            if a0 != 0 {
                let zeros = [0u8; 32];
                let _ = sys::vm_write(aspace, a0, &zeros);
            }
            Some((sys::clock_ns() / 10_000_000) as i64)
        }
        LinuxSyscall::Uname => {
            let uts = build_linux_utsname_with_host(arch, &st.hostname);
            // SAFETY: `LinuxUtsname` is `#[repr(C)]` plain byte arrays with no padding.
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    &uts as *const LinuxUtsname as *const u8,
                    core::mem::size_of::<LinuxUtsname>(),
                )
            };
            if aspace != 0 && sys::vm_write(aspace, a0, bytes).is_ok() {
                Some(0)
            } else {
                Some(-EFAULT as i64)
            }
        }
        LinuxSyscall::SetHostName => {
            let len = (a1 as usize).min(64);
            let mut buf = vec![0u8; len];
            if a0 == 0 || (len > 0 && sys::vm_read(aspace, a0, &mut buf).is_err()) {
                return Some(-EFAULT as i64);
            }
            let name = core::str::from_utf8(&buf).unwrap_or("").trim_end_matches('\0');
            Some(st.set_hostname(pid, name) as i64)
        }
        LinuxSyscall::SetDomainName => {
            if st.procs.get(&pid).is_some_and(|p| p.jail_id != 0) {
                Some(-EPERM as i64)
            } else {
                Some(0)
            }
        }
        LinuxSyscall::ArchPrctl => {
            if a0 == ARCH_SET_FS && aspace != 0 {
                if caller_tid != 0 {
                    let _ = sys::aspace_set_thread_tls(aspace, a1, caller_tid);
                }
                let _ = sys::aspace_set_tls(aspace, a1);
                Some(0)
            } else if a0 == ARCH_GET_FS {
                Some(0)
            } else {
                Some(-EINVAL as i64)
            }
        }
        LinuxSyscall::Kill | LinuxSyscall::Tkill | LinuxSyscall::Tgkill => {
            let (target_pid, sig) = if sc == LinuxSyscall::Tgkill {
                (a0 as u32, a2 as i32)
            } else {
                (a0 as u32, a1 as i32)
            };
            Some(st.kill_process(pid, target_pid, sig) as i64)
        }
        LinuxSyscall::ClockGetTime => {
            // CLOCK_REALTIME (0) & CLOCK_REALTIME_COARSE (5) read the lock-free kernel wall clock
            // (seeded from UEFI RTC and disciplined by SNTP); monotonic clocks use `sys::clock_ns()`.
            let ns = if a0 == 0 || a0 == 5 {
                sys::clock_realtime_ns()
            } else {
                sys::clock_ns()
            };
            let ts = Timespec {
                tv_sec: (ns / 1_000_000_000) as i64,
                tv_nsec: (ns % 1_000_000_000) as i64,
            };
            // SAFETY: `Timespec` is `#[repr(C)]` two `i64` fields (16 bytes, no padding).
            let bytes =
                unsafe { core::slice::from_raw_parts(&ts as *const Timespec as *const u8, 16) };
            if sys::vm_write(aspace, a1, bytes).is_ok() {
                Some(0)
            } else {
                Some(-EFAULT as i64)
            }
        }
        LinuxSyscall::ClockGetRes => {
            if a1 != 0 {
                let ts = Timespec { tv_sec: 0, tv_nsec: 1 };
                // SAFETY: `Timespec` is `#[repr(C)]` two `i64` fields (16 bytes, no padding).
                let bytes =
                    unsafe { core::slice::from_raw_parts(&ts as *const Timespec as *const u8, 16) };
                let _ = sys::vm_write(aspace, a1, bytes);
            }
            Some(0)
        }
        LinuxSyscall::GetTimeOfDay => {
            if a0 != 0 {
                let ns = sys::clock_realtime_ns();
                let tv = [
                    (ns / 1_000_000_000) as i64,
                    ((ns % 1_000_000_000) / 1000) as i64,
                ];
                let mut b = [0u8; 16];
                b[0..8].copy_from_slice(&tv[0].to_le_bytes());
                b[8..16].copy_from_slice(&tv[1].to_le_bytes());
                let _ = sys::vm_write(aspace, a0, &b);
            }
            Some(0)
        }
        LinuxSyscall::NanoSleep | LinuxSyscall::ClockNanoSleep => {
            let req_va = if sc == LinuxSyscall::ClockNanoSleep { a2 } else { a0 };
            let mut ts_buf = [0u8; 16];
            if sys::vm_read(aspace, req_va, &mut ts_buf).is_ok() {
                let sec = i64::from_le_bytes(ts_buf[0..8].try_into().unwrap()).max(0) as u64;
                let nsec = i64::from_le_bytes(ts_buf[8..16].try_into().unwrap()).max(0) as u64;
                let total_ns = sec.saturating_mul(1_000_000_000).saturating_add(nsec);
                if total_ns > 0 {
                    st.pending_bw_delay_ns =
                        st.pending_bw_delay_ns.max(total_ns.min(60_000_000_000));
                }
                Some(0)
            } else {
                Some(-EFAULT as i64)
            }
        }
        LinuxSyscall::GetRandom => {
            let len = (a1 as usize).min(4096);
            let mut out = vec![0u8; len];
            sys::random_bytes(&mut out);
            if sys::vm_write(aspace, a0, &out).is_ok() {
                Some(len as i64)
            } else {
                Some(-EFAULT as i64)
            }
        }
        _ => None,
    }
}
