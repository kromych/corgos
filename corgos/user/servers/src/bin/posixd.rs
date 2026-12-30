//! Userspace POSIX and Linux ELF64 personality server (`posixd`).
//!
//! Multiplexes three wait items in a single `SYS_EVENT_WAIT` loop:
//!   0. `SLOT_WAKE_NOTIF` — readiness notifications from `seriald` and `netd`
//!   1. `SLOT_SVC_EP`     — native CorgOS POSIX IPC requests from `libposix`
//!   2. `linux_ep`        — reflected Linux ELF64 syscalls bound via `SYS_PERSONALITY_BIND`
//!
//! Maintains process tables, file descriptors, pipes, deferred I/O waiters, jail
//! policies, and ELF64 loading (delegated to `posix_state` and `linux_jail`).
//!
//! Limitations: single-threaded server loop; synchronous IPC calls to `vfsd`, `netd`,
//! and `seriald` serialize across clients while in flight; and only a subset of POSIX
//! signals (`SIGKILL`, `SIGTERM`, `SIGCHLD` wakeup) is implemented.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::{CapId, CapKind, CapRights};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::jail::{
    JailFilterPolicy, JailInfo, JailRlimits, FILTER_PROTO_ICMP, FILTER_PROTO_TCP, FILTER_PROTO_UDP,
};
use corgos_abi::perm::{check_bind_port_allowed, check_kill_allowed, AUTH_OP_EXEC_LOG, AUTH_OP_LIMIT_LOG, AUTH_OP_LOGIN_LOG};
use corgos_abi::posix::*;
use corgos_servers::posix_auth::pack_owner;
use corgos_servers::desktop_hid as hid;
use corgos_servers::posix_state::{
    pick_user_cpu, DeferredIo, FdKind, PendingPipeRead, PendingWaitPid, PosixProc,
    PosixState, SocketMeta, IPC_SHM_MAX, MAX_PROCS, WAKE_NET, WAKE_PIPE,
    WAKE_SERIAL, WAKE_TIMER,
};
use corgos_servers::{
    read_boot_config, serial_ep_for_tty, serial_vt_for_tty, tty_for_vt, NUM_VTS, SLOT_NET_EP,
    SLOT_SVC_EP, SLOT_WAKE_NOTIF, WAKE_LOCK_BIT, WAKE_SIGINT_SEC_BIT, WAKE_SIGINT_VT_BASE_BIT,
    WAKE_SIGTSTP_SEC_BIT, WAKE_SIGTSTP_VT_BASE_BIT, WAKE_VT_BASE_BIT,
};
use libcorgo::{sys, uprintln};

fn handle_proc_ops(st: &mut PosixState, pid: u32, msg: IpcMsg, shm0: CapId, reply_cap: CapId) -> Option<(IpcMsg, bool, bool)> {
    let mut reply = IpcMsg::default();
    let mut deferred = false;
    match msg.tag {
        x if x == PosixOp::Tmux as u64 => {
            if let Err(e) = st.tmux(pid, msg.words[0], msg.words[1], shm0, &mut reply) {
                reply.words[0] = (e as i64) as u64;
            }
        }
        x if x == PosixOp::GetPid as u64 => reply.words[0] = pid as u64,
        x if x == PosixOp::GetPPid as u64 => {
            reply.words[0] = st.procs.get(&pid).map_or(0, |p| p.ppid as u64);
        }
        x if x == PosixOp::GetUid as u64 => {
            reply.words[0] = st.proc_creds(pid).uid as u64;
        }
        x if x == PosixOp::GetGid as u64 => {
            reply.words[0] = st.proc_creds(pid).gid as u64;
        }
        x if x == PosixOp::GetEuid as u64 => {
            reply.words[0] = st.proc_creds(pid).euid as u64;
        }
        x if x == PosixOp::GetEgid as u64 => {
            reply.words[0] = st.proc_creds(pid).egid as u64;
        }
        x if x == PosixOp::SetUid as u64 => {
            reply.words[0] = (st.set_proc_uid(pid, msg.words[0] as u32) as i64) as u64;
        }
        x if x == PosixOp::SetGid as u64 => {
            reply.words[0] = (st.set_proc_gid(pid, msg.words[0] as u32) as i64) as u64;
        }
        x if x == PosixOp::DisableCore as u64 => {
            reply.words[0] = if let Some(proc) = st.procs.get_mut(&pid) {
                proc.core_disabled = true;
                0
            } else {
                (-ESRCH as i64) as u64
            };
        }
        x if x == PosixOp::Umask as u64 => {
            let prev = st.procs.get(&pid).map_or(0o022, |p| p.umask);
            if let Some(p) = st.procs.get_mut(&pid) {
                p.umask = (msg.words[0] as u32) & 0o777;
            }
            reply.words[0] = prev as u64;
        }
        x if x == PosixOp::Auth as u64 => {
            let subop = msg.words[0];
            let len = msg.words[1] as usize;
            if matches!(subop, AUTH_OP_LOGIN_LOG | AUTH_OP_EXEC_LOG | AUTH_OP_LIMIT_LOG) {
                reply.words[0] = if pid == 0 || !st.is_host_root(pid) {
                    (-EPERM as i64) as u64
                } else {
                    let log = match subop {
                        AUTH_OP_EXEC_LOG => st.exec_log.snapshot(),
                        AUTH_OP_LIMIT_LOG => st.limit_log.borrow().snapshot(),
                        _ => st.login_log.snapshot(),
                    };
                    if st.write_client_bytes(shm0, log.as_bytes()) == log.len() {
                        log.len() as u64
                    } else {
                        (-EIO as i64) as u64
                    }
                };
                return Some((reply, false, false));
            }
            if len > corgos_abi::perm::AUTH_PAYLOAD_MAX {
                reply.words[0] = (-EINVAL as i64) as u64;
                return Some((reply, false, false));
            }
            let mut raw = st.read_client_bytes(shm0, len);
            let result = st.handle_auth_op(pid, subop, &raw);
            raw.fill(0);
            core::hint::black_box(&raw);
            match result {
                Ok((uid, gid)) => {
                    reply.words[0] = uid as u64;
                    reply.words[1] = gid as u64;
                }
                Err(e) => reply.words[0] = (e as i64) as u64,
            }
        }
        x if x == PosixOp::UserLimits as u64 => {
            let subop = msg.words[0];
            let target_uid = msg.words[1] as u32;
            let raw = st.read_client_bytes(shm0, core::mem::size_of::<corgos_abi::perm::UserResourceLimits>());
            let req_lim = if raw.len() == core::mem::size_of::<corgos_abi::perm::UserResourceLimits>() {
                // SAFETY: `UserResourceLimits` is `#[repr(C)]` POD and `raw.len()` equals its exact size.
                unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const corgos_abi::perm::UserResourceLimits) }
            } else {
                corgos_abi::perm::UserResourceLimits::default()
            };
            match st.handle_user_limits_op(pid, subop, target_uid, req_lim) {
                Ok(out_lim) => {
                    // SAFETY: `UserResourceLimits` is `#[repr(C)]` POD with no padding-dependent invariants.
                    let bytes = unsafe {
                        core::slice::from_raw_parts(
                            &out_lim as *const corgos_abi::perm::UserResourceLimits as *const u8,
                            core::mem::size_of::<corgos_abi::perm::UserResourceLimits>(),
                        )
                    };
                    st.write_client_bytes(shm0, bytes);
                    reply.words[0] = 0;
                }
                Err(e) => reply.words[0] = (e as i64) as u64,
            }
        }
        x if x == PosixOp::Fork as u64 => {
            if st.procs.len() >= MAX_PROCS {
                reply.words[0] = (-EAGAIN as i64) as u64;
                return Some((reply, false, false));
            }
            let Some(parent) = st.procs.get(&pid).filter(|p| !p.exited && !p.fork_pending) else {
                reply.words[0] = (-ESRCH as i64) as u64;
                return Some((reply, false, false));
            };
            if let Err(e) = st.check_user_proc_limit(pid) {
                reply.words[0] = (e as i64) as u64;
                return Some((reply, false, false));
            }
            let jail_id = parent.jail_id;
            if jail_id != 0 && !st.jails.inc_proc(jail_id) {
                reply.words[0] = (-EAGAIN as i64) as u64;
                return Some((reply, false, false));
            }
            let child_pid = st.next_pid;
            st.next_pid += 1;
            let Ok(badged) =
                sys::cap_derive(SLOT_SVC_EP, CapRights::SEND | CapRights::GRANT, child_pid as u64)
            else {
                if jail_id != 0 {
                    st.jails.dec_proc(jail_id);
                }
                uprintln!("[oom] pid={pid} exe={} fork capability allocation failed (-ENOMEM)", parent.exe_path);
                reply.words[0] = (-ENOMEM as i64) as u64;
                return Some((reply, false, false));
            };
            let mut child = PosixProc::new_detached(child_pid, pid, parent.cwd.clone());
            child.fork_pending = true;
            child.console_session = parent.console_session;
            child.test_ssh_root = parent.test_ssh_root;
            child.controlling_tty = parent.controlling_tty;
            child.uid = parent.uid;
            child.gid = parent.gid;
            child.euid = parent.euid;
            child.egid = parent.egid;
            child.exe_path.clone_from(&parent.exe_path);
            child.origin_uid = parent.origin_uid;
            child.images = parent.images;
            child.core_files.clone_from(&parent.core_files);
            if !parent.envp.is_empty() {
                child.envp.clone_from(&parent.envp);
            }
            child.umask = parent.umask;
            child.core_disabled = parent.core_disabled;
            child.jail_id = jail_id;
            child.jail_root.clone_from(&parent.jail_root);
            child.fds.clone_from(&parent.fds);
            child.fd_cloexec.clone_from(&parent.fd_cloexec);
            child.fd_nonblock.clone_from(&parent.fd_nonblock);
            parent.inherit_mux(&mut child);
            for fd in child.fds.iter().flatten() {
                st.dup_fd_kind(fd);
            }
            st.procs.insert(child_pid, child);
            if msg.words[0] == 1 {
                if let Some(p) = st.procs.get_mut(&pid) {
                    p.fg_pid = child_pid;
                }
                st.check_display_owner();
            }

            reply.words[0] = child_pid as u64;
            reply.words[1] = pick_user_cpu(child_pid, st.cpu_count) as u64;
            reply.caps[0] = badged;
            reply.cap_count = 1;
            // If endpoint delivery fails, the caller never learns the child
            // PID and cannot issue ForkAbort to release the inherited FDs.
            if sys::ipc_reply(reply_cap, &reply).is_err() {
                st.abort_fork(pid, child_pid);
            }
            let _ = sys::cap_delete(badged);
            return Some((reply, true, false));
        }
        x if x == PosixOp::ForkBind as u64 || x == PosixOp::ForkReady as u64 => {
            let from_child = x == PosixOp::ForkReady as u64;
            let child_pid = if from_child { pid } else { msg.words[0] as u32 };
            let mut deferred_fault = None;
            let mut keep_aspace = false;
            let rc = match st.procs.get_mut(&child_pid) {
                _ if shm0 == 0 => -EINVAL,
                Some(p) if !from_child && p.ppid != pid => -EPERM,
                Some(p) if !p.exited => {
                    if !p.fork_pending {
                        // The other side already bound this child. It may
                        // even have exec'd into a new address space.
                        0
                    } else if sys::fault_bind(shm0, st.linux_ep, child_pid as u64).is_err() {
                        -EINVAL
                    } else {
                        p.fork_pending = false;
                        p.aspace_cap = Some(shm0);
                        keep_aspace = true;
                        deferred_fault = p.pending_fault.take();
                        if st.is_host_root(child_pid) {
                            let _ = st.sync_client_caps(shm0, true);
                        }
                        0
                    }
                }
                _ => {
                    if !from_child {
                        // The child was killed before its parent could bind it.
                        let _ = sys::aspace_kill(shm0);
                    }
                    -ESRCH
                }
            };
            if let Some((ftid, fcode, faddr, fflags)) = deferred_fault {
                corgos_servers::coredump_mgr::handle_process_fault(
                    st, child_pid, ftid, fcode, faddr, fflags,
                );
            }
            reply.words[0] = (rc as i64) as u64;
            return Some((reply, false, keep_aspace));
        }
        x if x == PosixOp::ForkAbort as u64 => {
            st.abort_fork(pid, msg.words[0] as u32);
            reply.words[0] = 0;
        }
        x if x == PosixOp::ExecVe as u64 => {
            let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
            let parts: Vec<String> = raw
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from(core::str::from_utf8(s).unwrap_or("")))
                .collect();
            if parts.is_empty() {
                reply.words[0] = (-EINVAL as i64) as u64;
            } else {
                let args = if parts.len() > 1 { &parts[1..] } else { &parts[..1] };
                let result = if pid == 0 {
                    st.spawn_init_process(msg.words[1], &parts[0], args)
                } else {
                    let norm = st.normalize_path(pid, &parts[0]);
                    st.spawn_elf_process(pid, &norm, args).map(|_| pid)
                };
                reply.words[0] = result.map_or_else(|e| (e as i64) as u64, u64::from);
            }
        }
        x if x == PosixOp::Exit as u64 => {
            let status = ((msg.words[0] as i32) & 0xFF) << 8;
            st.cleanup_proc_resources(pid, false);
            if let Some(proc) = st.procs.get_mut(&pid) {
                proc.exited = true;
                proc.exit_status = status;
            }
            let _ = sys::ipc_reply(reply_cap, &reply);
            st.notify_parent_exit(pid, status);
            st.reap_if_orphaned(pid);
            return Some((reply, true, false));
        }
        x if x == PosixOp::WaitPid as u64 => {
            let target = msg.words[0] as i64 as i32;
            let options = msg.words[1] as i32;
            let nohang = (options & WNOHANG) != 0;
            let want_stopped = (options & WUNTRACED) != 0;
            let want_cont = (options & WCONTINUED) != 0;
            let zombie = st
                .procs
                .values()
                .find(|p| p.ppid == pid && p.exited && (target == -1 || p.pid as i32 == target))
                .map(|p| (p.pid, p.exit_status));
            if let Some((zpid, zst)) = zombie {
                if let Some(old_proc) = st.procs.remove(&zpid) {
                    if let Some(as_cap) = old_proc.aspace_cap {
                        let _ = sys::cap_delete(as_cap);
                    }
                }
                reply.words[0] = zpid as u64;
                reply.words[1] = zst as u64;
            } else if let Some((spid, ssig)) = if want_stopped {
                st.procs
                    .values()
                    .find(|p| {
                        p.ppid == pid
                            && !p.exited
                            && p.stopped
                            && !p.stop_reported
                            && (target == -1 || p.pid as i32 == target)
                    })
                    .map(|p| (p.pid, p.stop_sig))
            } else {
                None
            } {
                if let Some(p) = st.procs.get_mut(&spid) {
                    p.stop_reported = true;
                }
                reply.words[0] = spid as u64;
                reply.words[1] = make_stopped_status(ssig) as u64;
            } else if let Some(cpid) = if want_cont {
                st.procs
                    .values()
                    .find(|p| {
                        p.ppid == pid
                            && !p.exited
                            && !p.stopped
                            && !p.cont_reported
                            && (target == -1 || p.pid as i32 == target)
                    })
                    .map(|p| p.pid)
            } else {
                None
            } {
                if let Some(p) = st.procs.get_mut(&cpid) {
                    p.cont_reported = true;
                }
                reply.words[0] = cpid as u64;
                reply.words[1] = WCONTINUED_STATUS as u64;
            } else {
                let has_children = st
                    .procs
                    .values()
                    .any(|p| p.ppid == pid && (target == -1 || p.pid as i32 == target));
                if !has_children {
                    reply.words[0] = (-ECHILD as i64) as u64;
                } else if nohang {
                    reply.words[0] = 0;
                } else if let Some(parent) = st.procs.get_mut(&pid) {
                    parent.waiters.push(PendingWaitPid {
                        target_pid: target,
                        options,
                        reply_cap,
                        guest_output: None,
                    });
                    deferred = true;
                }
            }
        }
        x if x == PosixOp::AcquireDisplay as u64 => {
            reply.words[0] = st.acquire_display(pid).err().unwrap_or(0) as u64;
        }
        x if x == PosixOp::DisplayStatus as u64 => {
            reply = st.display_status(pid, shm0);
        }
        x if x == PosixOp::SetFgPid as u64 => {
            let fg_pid = msg.words[0] as u32;
            let caller_creds = st.proc_creds(pid);
            let caller_jail = st.procs.get(&pid).map_or(0, |p| p.jail_id);
            let allowed = if fg_pid == 0 {
                true
            } else if fg_pid <= 1 {
                false
            } else {
                st.procs.get(&fg_pid).is_some_and(|t| {
                    !t.exited
                        && check_kill_allowed(caller_creds, caller_jail, t.uid, t.euid, t.jail_id)
                })
            };
            if !allowed {
                reply.words[0] = (-EPERM as i64) as u64;
            } else if let Some(p) = st.procs.get_mut(&pid) {
                p.fg_pid = fg_pid;
                st.check_display_owner();
                reply.words[0] = 0;
            } else {
                reply.words[0] = (-ESRCH as i64) as u64;
            }
        }
        x if x == PosixOp::Kill as u64 => {
            let target_pid = msg.words[0] as u32;
            let sig = msg.words[1] as i32;
            reply.words[0] = (st.kill_process(pid, target_pid, sig) as i64) as u64;
        }
        x if x == PosixOp::ProcList as u64 => {
            let mut text = String::new();
            for p in st.procs.values() {
                let state = if p.exited {
                    "Z"
                } else if p.stopped {
                    "T"
                } else if !p.waiters.is_empty() {
                    "S"
                } else {
                    "R"
                };
                let open_fds = p.fds.iter().filter(|f| f.is_some()).count();
                text.push_str(&format!(
                    "{} {} {} {} {} {} {} {}\n",
                    p.pid, p.ppid, state, p.jail_id, open_fds, p.cwd, p.exe_path, p.euid
                ));
            }
            reply.words[0] = st.write_client_bytes(shm0, text.as_bytes()) as u64;
        }
        x if x == PosixOp::GetCwd as u64 => {
            let cwd = st.procs.get(&pid).map_or("/", |p| p.cwd.as_str()).as_bytes().to_vec();
            reply.words[0] = st.write_client_bytes(shm0, &cwd) as u64;
        }
        x if x == PosixOp::GetHostname as u64 => {
            let host = st.hostname.as_bytes().to_vec();
            reply.words[0] = st.write_client_bytes(shm0, &host) as u64;
        }
        x if x == PosixOp::SetHostname as u64 => {
            let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
            let name = core::str::from_utf8(&raw).unwrap_or("");
            reply.words[0] = (st.set_hostname(pid, name) as i64) as u64;
        }
        x if x == PosixOp::Sysctl as u64 => {
            let subop = msg.words[0];
            let raw = st.read_client_bytes(shm0, msg.words[1] as usize);
            let arg = core::str::from_utf8(&raw).unwrap_or("");
            match st.handle_sysctl(pid, subop, arg) {
                Ok(text) => reply.words[0] = st.write_client_bytes(shm0, text.as_bytes()) as u64,
                Err(e) => reply.words[0] = (e as i64) as u64,
            }
        }
        x if x == PosixOp::SystemShutdown as u64 => {
            reply.words[0] = (st.start_system_shutdown(pid, msg.words[0], msg.words[1], msg.words[2])
                as i64) as u64;
        }
        x if x == PosixOp::Chdir as u64 => {
            let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
            let s = core::str::from_utf8(&raw).unwrap_or("");
            let norm = st.normalize_path(pid, s);
            match st.check_chdir_perm(pid, &norm) {
                Ok(()) => {
                    if let Some(p) = st.procs.get_mut(&pid) {
                        if let Some(ref jr) = p.jail_root {
                            let virt = norm
                                .strip_prefix(jr.as_str())
                                .map(|r| if r.is_empty() { String::from("/") } else { String::from(r) })
                                .unwrap_or_else(|| String::from("/"));
                            p.cwd = virt;
                        } else {
                            p.cwd = norm;
                        }
                    }
                    reply.words[0] = 0;
                }
                Err(e) => reply.words[0] = (e as i64) as u64,
            }
        }
        _ => return None,
    }
    Some((reply, deferred, false))
}

fn handle_fd_io_ops(st: &mut PosixState, pid: u32, msg: IpcMsg, shm0: CapId, reply_cap: CapId) -> Option<(IpcMsg, bool, bool)> {
    let mut reply = IpcMsg::default();
    let mut deferred = false;
    let mut keep_shm0 = false;

    match msg.tag {
        x if x == PosixOp::Open as u64 => {
            let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
            let s = core::str::from_utf8(&raw).unwrap_or("");
            let flags = msg.words[1] as u32;
            let mode = msg.words[2] as u32;
            let norm = st.normalize_path(pid, s);
            // A jailed shell sees its own controlling tty at the same virtual path.
            let root = st.procs.get(&pid).and_then(|p| p.jail_root.as_deref()).unwrap_or("");
            let relative = norm.strip_prefix(root.trim_end_matches('/'));
            if flags & O_REGULAR_NOLINKS != 0 && relative.is_none_or(|path| {
                path.starts_with("/dev/") || path.starts_with("/proc/") || path.starts_with("/sys/")
            }) {
                reply.words[0] = (-EACCES as i64) as u64;
                return Some((reply, false, false));
            }
            if relative == Some("/dev/tty") {
                reply.words[0] = st.open_controlling_tty(pid, flags).unwrap_or_else(|e| e) as u64;
                return Some((reply, false, false));
            }
            if let Err(e) = st.check_user_fd_limit(pid, 1) {
                reply.words[0] = (e as i64) as u64;
                return Some((reply, false, false));
            }
            let creds = st.proc_creds(pid);
            let umask = st.procs.get(&pid).map_or(0o022, |p| p.umask);
            let eff_mode = (if mode == 0 { 0o666 } else { mode & 0o777 }) & !umask;
            let kind_res: Result<FdKind, i32> = match norm.as_str() {
                "/dev/ttyS0" | "/dev/console" | "/dev/tty1" => {
                    if creds.is_root() { Ok(FdKind::SerialTty(0)) } else { Err(-EACCES) }
                }
                "/dev/ttyS1" => {
                    if creds.is_root() { Ok(FdKind::SerialTty(1)) } else { Err(-EACCES) }
                }
                "/dev/tty2" => if creds.is_root() { Ok(FdKind::SerialTty(2)) } else { Err(-EACCES) },
                "/dev/tty3" => if creds.is_root() { Ok(FdKind::SerialTty(3)) } else { Err(-EACCES) },
                "/dev/tty4" => if creds.is_root() { Ok(FdKind::SerialTty(4)) } else { Err(-EACCES) },
                "/dev/tty5" => if creds.is_root() { Ok(FdKind::SerialTty(5)) } else { Err(-EACCES) },
                "/dev/tty6" => if creds.is_root() { Ok(FdKind::SerialTty(6)) } else { Err(-EACCES) },
                "/dev/tty7" => if creds.is_root() { Ok(FdKind::SerialTty(7)) } else { Err(-EACCES) },
                "/dev/tty8" => if creds.is_root() { Ok(FdKind::SerialTty(8)) } else { Err(-EACCES) },
                "/dev/tty9" => if creds.is_root() { Ok(FdKind::SerialTty(9)) } else { Err(-EACCES) },
                "/dev/null" => Ok(FdKind::NullDev),
                "/dev/zero" => Ok(FdKind::ZeroDev),
                "/proc/sys/kernel/hostname" => {
                    if (flags & 3) != O_RDONLY {
                        Err(-EACCES)
                    } else {
                        Ok(FdKind::VirtualFile {
                            content: format!("{}\n", st.hostname).into_bytes(),
                            offset: 0,
                        })
                    }
                }
                _ => match st.check_vfs_open_capacity(pid)
                    .and_then(|_| st.check_open_perm(pid, &norm, flags))
                    .and_then(|path| {
                        if st.is_host_root(pid) {
                            st.native_descriptor_path(pid, &path, flags & (O_CREAT | O_EXCL) != O_CREAT | O_EXCL)
                        } else {
                            Ok(path)
                        }
                    })
                {
                    Err(e) => Err(e),
                    Ok(eff_path) if eff_path == "/proc/jails" => {
                        if !st.is_host_root(pid) || flags & (3 | O_TRUNC | O_CREAT | O_APPEND) != O_RDONLY {
                            Err(-EACCES)
                        } else if flags & O_DIRECTORY != 0 {
                            Err(-ENOTDIR)
                        } else {
                            Ok(FdKind::VirtualFile {
                                content: st.jails.snapshot().into_bytes(),
                                offset: 0,
                            })
                        }
                    }
                    Ok(eff_path) => match st.vfs_open_accounted(
                        &eff_path,
                        flags as u64,
                        eff_mode as u64,
                        pack_owner(creds),
                    ) {
                        Ok(r) if (r.words[0] as i64) >= 0 => st.alloc_vfs_file(eff_path, flags, r.words[1]),
                        Ok(r) => Err(r.words[0] as i64 as i32),
                        Err(e) => Err(e),
                    },
                },
            };
            reply.words[0] = match kind_res {
                Ok(k) => match st.procs.get_mut(&pid).ok_or(-ESRCH).and_then(|p| {
                    let fd = p.alloc_fd_with_cloexec(k, flags & O_CLOEXEC != 0)?;
                    p.fd_nonblock[fd as usize] = flags & O_NONBLOCK != 0;
                    Ok(fd)
                }) {
                    Ok(fd) => fd as u64,
                    Err(e) => (e as i64) as u64,
                },
                Err(e) => (e as i64) as u64,
            };
        }
        x if x == PosixOp::Close as u64 => {
            let old = st.procs.get_mut(&pid).and_then(|p| p.fds.get_mut(msg.words[0] as usize)).and_then(|s| s.take());
            match old {
                Some(k) => {
                    st.close_fd_kind(k);
                    if msg.words[0] == 0 {
                        st.check_display_owner();
                    }
                    reply.words[0] = 0;
                }
                None => reply.words[0] = (-EBADF as i64) as u64,
            }
        }
        x if x == PosixOp::Dup as u64 || x == PosixOp::Dup2 as u64 => {
            let target = (x == PosixOp::Dup2 as u64).then_some(msg.words[1] as usize);
            reply.words[0] = st.duplicate_fd(pid, msg.words[0] as usize, target, 0, false)
                .unwrap_or_else(|e| e) as u64;
        }
        x if x == PosixOp::Pipe as u64 => {
            match st.check_user_fd_limit(pid, 2)
                .and_then(|_| st.create_pipe(pid, false, false, |_, _| Ok(()))) {
                Ok((rfd, wfd)) => {
                    reply.words[1] = rfd as u64;
                    reply.words[2] = wfd as u64;
                }
                Err(e) => reply.words[0] = e as u64,
            }
        }
        x if x == PosixOp::Pread as u64 => {
            // handle_request releases the first capability after dispatch.
            for &cap in msg.caps.iter().take(msg.cap_count as usize).skip(1) {
                if cap != 0 {
                    let _ = sys::cap_delete(cap);
                }
            }
            reply.words[0] = match pread_request(&msg) {
                Err(e) => e as i64,
                Ok([fd, len, off]) => match st.procs.get(&pid).and_then(|p| p.fds.get(fd)?.as_ref()) {
                    Some(FdKind::VfsFile(fid)) => st.vfs_file_read_to_shm(*fid, Some(off), len, shm0),
                    Some(_) => -ESPIPE as i64,
                    None => -EBADF as i64,
                },
            } as u64;
        }
        x if x == PosixOp::Read as u64 => {
            let fd = msg.words[0] as usize;
            let max_len = (msg.words[1] as usize).min(IPC_SHM_MAX);
            let proc = st.procs.get(&pid);
            let kind = proc.and_then(|p| p.fds.get(fd)).and_then(|s| s.clone());
            let nonblock = proc.and_then(|p| p.fd_nonblock.get(fd)).copied().unwrap_or(false);
            match kind {
                None | Some(FdKind::PipeWrite(_)) => reply.words[0] = (-EBADF as i64) as u64,
                Some(_) if max_len == 0 => reply.words[0] = 0,
                Some(FdKind::NullDev) => reply.words[0] = 0,
                Some(FdKind::ZeroDev) => reply.words[0] = st.write_client_bytes(shm0, &vec![0u8; max_len]) as u64,
                Some(FdKind::RandomDev) => {
                    let mut out = vec![0u8; max_len];
                    let mut x = sys::clock_ns() ^ 0x9E37_79B9_7F4A_7C15;
                    for b in &mut out {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        *b = x as u8;
                    }
                    reply.words[0] = st.write_client_bytes(shm0, &out) as u64;
                }
                Some(FdKind::VirtualFile { content, offset }) => {
                    let take = content.len().saturating_sub(offset).min(max_len);
                    if take > 0 && st.write_client_bytes(shm0, &content[offset..offset + take]) != take {
                        reply.words[0] = (-EFAULT as i64) as u64;
                    } else {
                        if let Some(p) = st.procs.get_mut(&pid) {
                            p.fds[fd] = Some(FdKind::VirtualFile { content, offset: offset + take });
                        }
                        reply.words[0] = take as u64;
                    }
                }
                Some(FdKind::SerialTty(tty)) => {
                    let tty_len = max_len.min(4096);
                    let mut req = IpcMsg {
                        tag: PosixOp::SerialRead as u64,
                        ..IpcMsg::default()
                    };
                    req.words[0] = tty_len as u64;
                    req.words[1] = 1;
                    req.words[2] = serial_vt_for_tty(tty) as u64;
                    req.caps[0] = shm0;
                    req.cap_count = if shm0 != 0 { 1 } else { 0 };
                    // A lock can clear ready_rx between a saver poll and read.
                    // Never queue that read to consume the next shell key.
                    let idle = proc.is_some_and(|p| p.idle_watch.attach(tty, &mut req));
                    match corgos_servers::ipc_call_resilient(serial_ep_for_tty(tty), &req) {
                        Ok(r) if !idle && !nonblock && (r.words[0] as i64) == (-EAGAIN as i64) => {
                            st.deferred_io.push(DeferredIo::SerialRead { pid, tty, reply_cap, shm_cap: shm0, max_len: tty_len });
                            deferred = true;
                            keep_shm0 = true;
                        }
                        Ok(r) => reply.words[0] = r.words[0],
                        Err(_) => reply.words[0] = (-EIO as i64) as u64,
                    }
                }
                Some(FdKind::VfsFile(fid)) => {
                    reply.words[0] = st.vfs_file_read_to_shm(fid, None, max_len, shm0) as u64;
                }
                Some(FdKind::PipeRead(pipe_id)) => {
                    let ready_or_eof = st
                        .pipes
                        .get(&pipe_id)
                        .map(|pipe| !pipe.buf.is_empty() || pipe.writers == 0);
                    match ready_or_eof {
                        Some(true) => {
                            let got = st.pipe_read_to_shm(pipe_id, max_len, shm0);
                            reply.words[0] = got as u64;
                        }
                        Some(false) if nonblock => reply.words[0] = (-EAGAIN as i64) as u64,
                        Some(false) => {
                            if let Some(pipe) = st.pipes.get_mut(&pipe_id) {
                                pipe.waiting_reads.push_back(PendingPipeRead {
                                    pid,
                                    reply_cap,
                                    shm_cap: shm0,
                                    max_len,
                                    linux_dst: None,
                                });
                                deferred = true;
                                keep_shm0 = true;
                            }
                        }
                        None => reply.words[0] = (-EBADF as i64) as u64,
                    }
                }
                Some(FdKind::Socket(sid)) => {
                    let mut req = IpcMsg {
                        tag: PosixOp::RecvFrom as u64,
                        ..IpcMsg::default()
                    };
                    req.words[0] = sid as u64;
                    req.words[1] = max_len as u64;
                    req.words[2] = 1;
                    req.caps[0] = shm0;
                    req.cap_count = if shm0 != 0 { 1 } else { 0 };
                    match corgos_servers::ipc_call_resilient(SLOT_NET_EP, &req) {
                        Ok(r) if (r.words[0] as i64) == (-EAGAIN as i64) => {
                            st.deferred_io.push(DeferredIo::NetRecv { pid, sid, reply_cap, shm_cap: shm0, max_len });
                            deferred = true;
                            keep_shm0 = true;
                        }
                        Ok(r) => reply = r,
                        Err(_) => reply.words[0] = (-EIO as i64) as u64,
                    }
                }
            }
        }
        x if x == PosixOp::Write as u64 => {
            let fd = msg.words[0] as usize;
            let len = (msg.words[1] as usize).min(IPC_SHM_MAX);
            let kind = st.procs.get(&pid).and_then(|p| p.fds.get(fd)).and_then(|s| s.clone());
            match kind {
                Some(FdKind::Socket(sid)) => {
                    let mut req = IpcMsg {
                        tag: PosixOp::SendTo as u64,
                        ..IpcMsg::default()
                    };
                    req.words[0] = sid as u64;
                    req.words[1] = len as u64;
                    req.caps[0] = shm0;
                    req.cap_count = if shm0 != 0 { 1 } else { 0 };
                    match corgos_servers::ipc_call_resilient(SLOT_NET_EP, &req) {
                        Ok(r) if (r.words[0] as i64) == (-EAGAIN as i64) => {
                            st.deferred_io.push(DeferredIo::NetSend {
                                pid,
                                sid,
                                reply_cap,
                                shm_cap: shm0,
                                len,
                                dst_ip: 0,
                                dst_port: 0,
                            });
                            deferred = true;
                            keep_shm0 = true;
                        }
                        Ok(r) => reply = r,
                        Err(_) => reply.words[0] = (-EIO as i64) as u64,
                    }
                }
                Some(FdKind::VfsFile(fid)) => {
                    let cur_off = st.open_files.get(&fid).map_or(0, |f| f.offset as u64);
                    if let Err(e) = st.check_user_file_size_limit(pid, cur_off.saturating_add(len as u64)) {
                        reply.words[0] = (e as i64) as u64;
                    } else {
                        reply.words[0] = st.vfs_file_write_from_shm(fid, shm0, len) as u64;
                    }
                }
                Some(FdKind::PipeWrite(pipe_id)) => {
                    reply.words[0] = st.pipe_write_from_shm(pipe_id, shm0, len) as u64;
                }
                _ => {
                    let data = st.read_client_bytes(shm0, len);
                    reply.words[0] = st.write_fd_bytes(pid, fd, &data) as u64;
                }
            }
        }
        x if x == PosixOp::Lseek as u64 => {
            let fd = msg.words[0] as usize;
            let delta = msg.words[1] as i64;
            let whence = msg.words[2] as i32;
            let kind = st.procs.get(&pid).and_then(|p| p.fds.get(fd)).and_then(|s| s.clone());
            match kind {
                Some(FdKind::VfsFile(fid)) => {
                    reply.words[0] = st.vfs_file_lseek(fid, delta, whence) as u64;
                }
                Some(_) => reply.words[0] = (-ESPIPE as i64) as u64,
                None => reply.words[0] = (-EBADF as i64) as u64,
            }
        }
        _ => return None,
    }
    Some((reply, deferred, keep_shm0))
}

fn handle_vfs_path_ops(st: &mut PosixState, pid: u32, msg: IpcMsg, shm0: CapId) -> Option<IpcMsg> {
    let mut reply = IpcMsg::default();
    match msg.tag {
        x if x == PosixOp::ReadPrivate as u64 => {
            reply.words[0] = st.read_private(pid, msg.words[0] as usize, shm0)
                .map_or_else(|e| (e as i64) as u64, |n| n as u64);
            Some(reply)
        }
        x if x == PosixOp::Stat as u64
            || x == PosixOp::Lstat as u64
            || x == PosixOp::Mkdir as u64
            || x == PosixOp::Unlink as u64
            || x == PosixOp::Rmdir as u64
            || x == PosixOp::GetDents as u64
            || x == PosixOp::GetDentsLong as u64
            || x == PosixOp::ReadLink as u64
            || x == PosixOp::Truncate as u64
            || x == PosixOp::Chmod as u64
            || x == PosixOp::Chown as u64 =>
        {
            let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
            let norm = st.normalize_path(pid, core::str::from_utf8(&raw).unwrap_or(""));
            let op = match x {
                v if v == PosixOp::Stat as u64 => PosixOp::Stat,
                v if v == PosixOp::Lstat as u64 => PosixOp::Lstat,
                v if v == PosixOp::Mkdir as u64 => PosixOp::Mkdir,
                v if v == PosixOp::Unlink as u64 => PosixOp::Unlink,
                v if v == PosixOp::Rmdir as u64 => PosixOp::Rmdir,
                v if v == PosixOp::ReadLink as u64 => PosixOp::ReadLink,
                v if v == PosixOp::Truncate as u64 => PosixOp::Truncate,
                v if v == PosixOp::Chmod as u64 => PosixOp::Chmod,
                v if v == PosixOp::Chown as u64 => PosixOp::Chown,
                v if v == PosixOp::GetDentsLong as u64 => PosixOp::GetDentsLong,
                _ => PosixOp::GetDents,
            };
            let creds = st.proc_creds(pid);
            let mut w1 = msg.words[1];
            let w2 = msg.words[2];
            let mut w3 = msg.words[3];
            let perm_res: Result<(), i32> = match op {
                PosixOp::Stat => st.check_stat_perm(pid, &norm, true),
                PosixOp::Lstat | PosixOp::ReadLink => st.check_stat_perm(pid, &norm, false),
                PosixOp::GetDents | PosixOp::GetDentsLong => st.check_dir_read_perm(pid, &norm),
                PosixOp::Mkdir => {
                    let umask = st.procs.get(&pid).map_or(0o022, |p| p.umask);
                    let raw_m = if w1 == 0 { 0o777 } else { (w1 as u32) & 0o1777 };
                    w1 = (raw_m & !umask) as u64;
                    w3 = pack_owner(creds);
                    st.check_create_perm(pid, &norm)
                }
                PosixOp::Unlink | PosixOp::Rmdir => st.check_delete_perm(pid, &norm),
                PosixOp::Truncate => st.check_truncate_perm(pid, &norm),
                PosixOp::Chmod => match st.check_chmod_perm(pid, &norm, w1 as u32) {
                    Ok(sanitized) => {
                        w1 = sanitized as u64;
                        Ok(())
                    }
                    Err(e) => Err(e),
                },
                PosixOp::Chown => {
                    st.check_chown_perm(pid, &norm, w1 as u32, w2 as u32, w3 != 0)
                }
                _ => Ok(()),
            };
            if let Err(e) = perm_res {
                reply.words[0] = (e as i64) as u64;
                return Some(reply);
            }
            let result = if matches!(op, PosixOp::Unlink | PosixOp::Rmdir) {
                st.native_descriptor_path(pid, &norm, false).and_then(|path| st.vfs_remove(op, &path))
            } else if op == PosixOp::Truncate {
                st.native_descriptor_path(pid, &norm, true).and_then(|path| st.vfs_truncate(&path, w1, 0))
            } else {
                st.vfs_call_owned(op, &norm, w1, w2, w3)
            };
            match result {
                Ok(r) => {
                    if (r.words[0] as i64) >= 0
                        && matches!(
                            op,
                            PosixOp::Stat | PosixOp::Lstat | PosixOp::GetDents
                                | PosixOp::GetDentsLong | PosixOp::ReadLink
                        )
                    {
                        let copy_len = match op {
                            PosixOp::Stat | PosixOp::Lstat => core::mem::size_of::<PosixStat>(),
                            PosixOp::GetDents | PosixOp::GetDentsLong => {
                                let size = if op == PosixOp::GetDentsLong {
                                    core::mem::size_of::<PosixDirentLong>()
                                } else {
                                    core::mem::size_of::<PosixDirent>()
                                };
                                if r.words[0] > (IPC_SHM_MAX / size) as u64 {
                                    reply.words[0] = (-EIO as i64) as u64;
                                    return Some(reply);
                                }
                                r.words[0] as usize * size
                            }
                            _ => r.words[0] as usize,
                        };
                        let bytes = match op {
                            PosixOp::Stat | PosixOp::Lstat => st.stat_bytes(),
                            _ => st.read_shm_data(copy_len),
                        };
                        if st.write_client_bytes(shm0, bytes) != copy_len {
                            reply.words[0] = (-EIO as i64) as u64;
                            return Some(reply);
                        }
                    }
                    reply.words[0] = r.words[0];
                }
                Err(e) => reply.words[0] = (e as i64) as u64,
            }
            Some(reply)
        }
        x if x == PosixOp::Symlink as u64
            || x == PosixOp::Link as u64
            || x == PosixOp::Rename as u64
            || x == PosixOp::RenameAtomic as u64
            || x == PosixOp::RenameNew as u64 =>
        {
            // Two NUL-separated strings packed in `shm0`: `path1\0path2`
            let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
            let mut parts = raw.splitn(2, |&b| b == 0);
            let s1 = core::str::from_utf8(parts.next().unwrap_or(&[])).unwrap_or("");
            let s2 = core::str::from_utf8(parts.next().unwrap_or(&[])).unwrap_or("");
            let p1 = st.normalize_path(pid, s1);
            let p2 = if x == PosixOp::Symlink as u64 {
                String::from(s2) // Store symlink target verbatim without normalizing.
            } else {
                st.normalize_path(pid, s2)
            };
            let creds = st.proc_creds(pid);
            let (op, perm_res, w3) = if x == PosixOp::Symlink as u64 {
                (PosixOp::Symlink, st.check_create_perm(pid, &p1), pack_owner(creds))
            } else if x == PosixOp::Link as u64 {
                let pr = st.check_hardlink_perm(pid, &p1, &p2);
                (PosixOp::Link, pr, 0)
            } else {
                let op = if x == PosixOp::RenameNew as u64 {
                    PosixOp::RenameNew
                } else if x == PosixOp::RenameAtomic as u64 {
                    PosixOp::RenameAtomic
                } else {
                    PosixOp::Rename
                };
                (op, st.check_rename_perm(pid, &p1, &p2), 0)
            };
            if let Err(e) = perm_res {
                reply.words[0] = (e as i64) as u64;
                return Some(reply);
            }
            let result = if matches!(op, PosixOp::Rename | PosixOp::RenameAtomic | PosixOp::RenameNew) {
                st.native_descriptor_path(pid, &p1, false).and_then(|src| {
                    let dst = st.native_descriptor_path(pid, &p2, false)?;
                    st.vfs_call_two_paths(op, &src, &dst)
                })
            } else {
                st.vfs_call_two_paths_owned(op, &p1, &p2, w3)
            };
            reply.words[0] = result.map_or_else(|e| (e as i64) as u64, |r| r.words[0]);
            Some(reply)
        }
        _ => None,
    }
}

fn handle_dns(st: &mut PosixState, pid: u32, msg: IpcMsg, shm0: CapId, reply_cap: CapId) -> (IpcMsg, bool, bool) {
    let mut reply = IpcMsg::default();
    let jid = st.procs.get(&pid).map_or(0, |p| p.jail_id);
    let limit = sys::clock_ns().saturating_add(corgos_net::stack::DNS_TIMEOUT_NS);
    let deadline_ns = if msg.words[5] == 0 { limit } else { limit.min(msg.words[5]) };
    if deadline_ns <= sys::clock_ns() {
        reply.words[0] = (-ETIMEDOUT as i64) as u64;
        return (reply, false, false);
    }
    if jid != 0 {
        let info_req = IpcMsg {
            tag: PosixOp::NetInfo as u64,
            ..IpcMsg::default()
        };
        let dns_ip = corgos_servers::ipc_call_resilient(SLOT_NET_EP, &info_req)
            .map_or(u32::from_be_bytes([10, 0, 2, 3]), |r| (r.words[5] >> 32) as u32);
        let eff_dns = if dns_ip == 0 { u32::from_be_bytes([10, 0, 2, 3]) } else { dns_ip };
        if !st.jails.check_net_egress(jid, FILTER_PROTO_UDP, eff_dns, 53) {
            reply.words[0] = (-EACCES as i64) as u64;
            return (reply, false, false);
        }
    }
    // One opaque ticket per blocking call, including concurrent
    // requests for the same hostname from the same process.
    use core::sync::atomic::{AtomicU64, Ordering};
    static NEXT_QUERY: AtomicU64 = AtomicU64::new(1);
    let owner = NEXT_QUERY.fetch_add(1, Ordering::Relaxed);
    let mut req = msg;
    req.words[1] = owner;
    req.words[2] = 0;
    req.words[5] = deadline_ns;
    match corgos_servers::ipc_call_resilient(SLOT_NET_EP, &req) {
        Ok(r) if (r.words[0] as i64) == (-EAGAIN as i64) => {
            st.deferred_io.push(DeferredIo::NetDns {
                owner,
                deadline_ns,
                pid,
                reply_cap,
                shm_cap: shm0,
                len: msg.words[0] as usize,
            });
            return (reply, true, true);
        }
        Ok(r) => reply = r,
        Err(_) => reply.words[0] = (-ENOENT as i64) as u64,
    }
    (reply, false, false)
}

fn handle_vfs_poll_net_ops(st: &mut PosixState, pid: u32, msg: IpcMsg, shm0: CapId, reply_cap: CapId) -> (IpcMsg, bool, bool) {
    if let Some(reply) = handle_vfs_path_ops(st, pid, msg, shm0) {
        return (reply, false, false);
    }
    let mut reply = IpcMsg::default();
    let mut deferred = false;
    let mut keep_shm0 = false;

    match msg.tag {
        x if x == PosixOp::Poll as u64 => {
            let nfds = (msg.words[0] as usize).min(32);
            let timeout_ms = msg.words[1];
            let bytes = st.read_client_bytes(shm0, nfds * core::mem::size_of::<PollFd>());
            let mut pfds = vec![PollFd::default(); nfds];
            // SAFETY: `PollFd` is `#[repr(C)]` POD (`8` bytes) and `bytes.len() == nfds * size_of::<PollFd>()`.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), pfds.as_mut_ptr() as *mut u8, bytes.len());
            }
            let ready = st.eval_poll_fds(pid, &mut pfds);
            if ready == 0 && timeout_ms != 0 {
                let deadline_ns = if timeout_ms == u64::MAX {
                    u64::MAX
                } else {
                    sys::clock_ns().saturating_add(timeout_ms.saturating_mul(1_000_000))
                };
                st.deferred_io.push(DeferredIo::PollWait {
                    pid,
                    reply_cap,
                    target: corgos_servers::linux_jail::PollTarget::Native(shm0),
                    pfds,
                    deadline_ns,
                });
                deferred = true;
                keep_shm0 = true;
            } else {
                // SAFETY: `PollFd` is `#[repr(C)]` POD with no uninitialized padding bytes.
                let out_bytes = unsafe {
                    core::slice::from_raw_parts(pfds.as_ptr() as *const u8, pfds.len() * core::mem::size_of::<PollFd>())
                };
                st.write_client_bytes(shm0, out_bytes);
                reply.words[0] = ready as u64;
            }
        }
        x if x == PosixOp::Isatty as u64 => {
            let fd_kind = st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(msg.words[0] as usize))
                .and_then(|s| s.as_ref())
                .cloned();
            let is_tty = match fd_kind {
                Some(FdKind::SerialTty(_)) => true,
                Some(FdKind::PipeRead(pipe_id)) | Some(FdKind::PipeWrite(pipe_id)) => {
                    st.pipes.get(&pipe_id).is_some_and(|p| p.is_pty)
                }
                _ => false,
            };
            reply.words[0] = if is_tty { 1 } else { 0 };
            if is_tty && msg.words[0] == 0 {
                if let Some(timeout) = st.console_idle_timeout(pid) {
                    reply.words[1] = 1;
                    reply.words[2] = u64::from(timeout);
                }
            }
        }
        x if x == PosixOp::PtyCtl as u64 => {
            let fd = msg.words[0] as usize;
            let subop = msg.words[1];
            let fd_kind = st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(fd))
                .and_then(|s| s.as_ref())
                .cloned();
            match (subop, fd_kind) {
                (PTY_CTL_SET_CTTY, _) => {
                    reply.words[0] = st.set_controlling_pty(pid, msg.words[2] != 0)
                        .err().unwrap_or(0) as u64;
                }
                (
                    PTY_CTL_SET_SIZE,
                    Some(FdKind::PipeRead(pipe_id)) | Some(FdKind::PipeWrite(pipe_id)),
                ) => {
                    let cols = (msg.words[2] as u16).clamp(20, 320);
                    let rows = (msg.words[3] as u16).clamp(6, 120);
                    if let Some(p) = st.pipes.get_mut(&pipe_id) {
                        p.is_pty = true;
                        p.pty_cols = cols;
                        p.pty_rows = rows;
                        reply.words[0] = 0;
                    } else {
                        reply.words[0] = (-EBADF as i64) as u64;
                    }
                }
                (
                    PTY_CTL_GET_SIZE,
                    Some(FdKind::PipeRead(pipe_id)) | Some(FdKind::PipeWrite(pipe_id)),
                ) => {
                    if let Some(p) = st.pipes.get(&pipe_id).filter(|p| p.is_pty) {
                        reply.words[0] = ((p.pty_cols as u64) << 16) | (p.pty_rows as u64);
                    } else {
                        reply.words[0] = (-ENOTTY as i64) as u64;
                    }
                }
                (PTY_CTL_GET_SIZE, Some(FdKind::SerialTty(_))) => {
                    if let Some((c, r)) = sys::fb_console_size(corgos_abi::cap::CAP_PERF_READER) {
                        reply.words[0] = (((c as u64) & 0xFFFF) << 16) | ((r as u64) & 0xFFFF);
                    } else {
                        reply.words[0] = (80u64 << 16) | 24u64;
                    }
                }
                _ => {
                    reply.words[0] = (-ENOTTY as i64) as u64;
                }
            }
        }
        x if x == PosixOp::SerialSetMode as u64 => {
            let fd = msg.words[0] as usize;
            let fd_kind = st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(fd))
                .and_then(|s| s.as_ref())
                .cloned();
            if let Some(FdKind::SerialTty(tty)) = fd_kind {
                let mut req = IpcMsg {
                    tag: PosixOp::SerialSetMode as u64,
                    ..IpcMsg::default()
                };
                req.words[0] = msg.words[1];
                req.words[1] = msg.words[2];
                req.words[2] = serial_vt_for_tty(tty) as u64;
                reply.words[0] = match corgos_servers::ipc_call_resilient(serial_ep_for_tty(tty), &req) {
                    Ok(r) if r.words[0] == 0 => {
                        if let Some(p) = st.procs.get_mut(&pid) {
                            p.idle_watch.set_mode(tty, &msg, r.words[1]);
                        }
                        0
                    }
                    Ok(r) => r.words[0],
                    Err(_) => (-EIO as i64) as u64,
                };
            } else if let Some(FdKind::PipeRead(pipe_id) | FdKind::PipeWrite(pipe_id)) = fd_kind {
                if let Some(p) = st.pipes.get_mut(&pipe_id).filter(|p| p.is_pty) {
                    p.pty_canonical = msg.words[1] != 0;
                    p.pty_echo = msg.words[2] != 0;
                    reply.words[0] = 0;
                } else {
                    reply.words[0] = (-corgos_abi::posix::ENOTTY as i64) as u64;
                }
            } else {
                reply.words[0] = (-corgos_abi::posix::ENOTTY as i64) as u64;
            }
        }
        x if x == PosixOp::Socket as u64 => {
            if let Err(e) = st.check_user_fd_limit(pid, 1) {
                reply.words[0] = (e as i64) as u64;
                return (reply, false, false);
            }
            let sock_type = msg.words[1] as i32;
            let proto = if sock_type == SOCK_DGRAM {
                FILTER_PROTO_UDP
            } else {
                FILTER_PROTO_TCP
            };
            let mut req = IpcMsg {
                tag: PosixOp::Socket as u64,
                ..IpcMsg::default()
            };
            req.words[0] = msg.words[1];
            match corgos_servers::ipc_call_resilient(SLOT_NET_EP, &req) {
                Ok(r) if (r.words[0] as i64) > 0 => {
                    let sid = r.words[0] as u32;
                    let meta = SocketMeta { proto, ..Default::default() };
                    reply.words[0] = st.install_socket(pid, sid, meta, false) as u64;
                }
                Ok(r) => reply.words[0] = r.words[0],
                Err(_) => reply.words[0] = (-EIO as i64) as u64,
            }
        }
        x if matches!(
            x,
            v if v == PosixOp::Bind as u64
                || v == PosixOp::Listen as u64
                || v == PosixOp::Accept as u64
                || v == PosixOp::Connect as u64
                || v == PosixOp::SocketIpv4 as u64
                || v == PosixOp::SendTo as u64
                || v == PosixOp::RecvFrom as u64
        ) =>
        {
            let sid_opt = match st.procs.get(&pid).and_then(|p| p.fds.get(msg.words[0] as usize)).and_then(|s| s.as_ref()) {
                Some(FdKind::Socket(sid)) => Some(*sid),
                _ => None,
            };
            let Some(sid) = sid_opt else {
                reply.words[0] = (-EBADF as i64) as u64;
                return (reply, false, false);
            };
            let jid = st.procs.get(&pid).map_or(0, |p| p.jail_id);
            if x == PosixOp::Bind as u64
                && !check_bind_port_allowed(msg.words[2] as u16, st.proc_creds(pid))
            {
                reply.words[0] = (-EACCES as i64) as u64;
                return (reply, false, false);
            }
            let meta = st.socket_meta.get(&sid).copied().unwrap_or(SocketMeta {
                options: Default::default(),
                proto: FILTER_PROTO_TCP,
                local_port: 0,
                peer_ip: 0,
                peer_port: 0,
            });
            if jid != 0 {
                let allowed = if x == PosixOp::Bind as u64 {
                    st.jails.check_net_bind(jid, meta.proto, msg.words[2] as u16)
                } else if x == PosixOp::Connect as u64 {
                    st.jails.check_net_egress(jid, meta.proto, msg.words[1] as u32, msg.words[2] as u16)
                } else if x == PosixOp::SendTo as u64 {
                    let dip = if msg.words[2] != 0 { msg.words[2] as u32 } else { meta.peer_ip };
                    let dport = if msg.words[3] != 0 { msg.words[3] as u16 } else { meta.peer_port };
                    dip == 0 || st.jails.check_net_egress(jid, meta.proto, dip, dport)
                } else {
                    true
                };
                if !allowed {
                    reply.words[0] = (-EACCES as i64) as u64;
                    return (reply, false, false);
                }
            }
            if x == PosixOp::Connect as u64 && msg.words[5] != 0 && msg.words[5] <= sys::clock_ns() {
                reply.words[0] = (-ETIMEDOUT as i64) as u64;
                return (reply, false, false);
            }
            let mut req = msg;
            req.words[0] = sid as u64;
            if x == PosixOp::Accept as u64 { req.words[1] = 1; }
            if x == PosixOp::RecvFrom as u64 { req.words[2] = 1; }
            match corgos_servers::ipc_call_resilient(SLOT_NET_EP, &req) {
                Ok(r) if x == PosixOp::Accept as u64 && (r.words[0] as i64) == (-EAGAIN as i64) => {
                    st.deferred_io.push(DeferredIo::NetAccept { pid, sid, reply_cap });
                    deferred = true;
                }
                Ok(r) if x == PosixOp::Accept as u64 && (r.words[0] as i64) > 0 => {
                    let peer_sid = r.words[0] as u32;
                    let peer_ip = r.words[1] as u32;
                    let peer_port = r.words[2] as u16;
                    if jid != 0
                        && !st.jails.check_net_ingress(jid, FILTER_PROTO_TCP, peer_ip, meta.local_port)
                    {
                        st.close_net_socket(peer_sid);
                        st.deferred_io.push(DeferredIo::NetAccept { pid, sid, reply_cap });
                        deferred = true;
                    } else {
                        let meta = SocketMeta {
                            options: Default::default(),
                            proto: FILTER_PROTO_TCP,
                            local_port: meta.local_port,
                            peer_ip,
                            peer_port,
                        };
                        reply.words[0] = st.install_socket(pid, peer_sid, meta, false) as u64;
                    }
                }
                Ok(r) if x == PosixOp::Connect as u64 && (r.words[0] as i64) == (-EAGAIN as i64) => {
                    if let Some(m) = st.socket_meta.get_mut(&sid) {
                        m.peer_ip = msg.words[1] as u32;
                        m.peer_port = msg.words[2] as u16;
                    }
                    // netd owns the TCP state. Recheck at its deadline even
                    // if a disconnected NIC never posts another event.
                    let deadline_ns = sys::clock_ns()
                        .saturating_add(corgos_net::stack::TCP_CONNECT_TIMEOUT_NS);
                    let deadline_ns = if msg.words[5] == 0 { deadline_ns } else { deadline_ns.min(msg.words[5]) };
                    st.deferred_io.push(DeferredIo::NetConnect { pid, sid, reply_cap, deadline_ns });
                    deferred = true;
                }
                Ok(r) if x == PosixOp::SendTo as u64 && msg.words[5] != 1 && (r.words[0] as i64) == (-EAGAIN as i64) => {
                    st.deferred_io.push(DeferredIo::NetSend {
                        pid,
                        sid,
                        reply_cap,
                        shm_cap: shm0,
                        len: (msg.words[1] as usize).min(IPC_SHM_MAX),
                        dst_ip: msg.words[2] as u32,
                        dst_port: msg.words[3] as u16,
                    });
                    deferred = true;
                    keep_shm0 = true;
                }
                Ok(r) if x == PosixOp::RecvFrom as u64 && msg.words[5] != 1 && (r.words[0] as i64) == (-EAGAIN as i64) => {
                    st.deferred_io.push(DeferredIo::NetRecv {
                        pid,
                        sid,
                        reply_cap,
                        shm_cap: shm0,
                        max_len: (msg.words[1] as usize).min(IPC_SHM_MAX),
                    });
                    deferred = true;
                    keep_shm0 = true;
                }
                Ok(r) => {
                    if (r.words[0] as i64) == 0 {
                        if x == PosixOp::Bind as u64 {
                            if let Some(m) = st.socket_meta.get_mut(&sid) {
                                m.local_port = msg.words[2] as u16;
                            }
                        } else if x == PosixOp::Connect as u64 {
                            if let Some(m) = st.socket_meta.get_mut(&sid) {
                                m.peer_ip = msg.words[1] as u32;
                                m.peer_port = msg.words[2] as u16;
                            }
                        }
                    }
                    reply = r;
                }
                Err(_) => reply.words[0] = (-EIO as i64) as u64,
            }
        }
        x if x == PosixOp::Fsync as u64 => {
            reply.words[0] = st.fsync(pid, msg.words[0] as usize) as u64;
        }
        x if x == PosixOp::Sync as u64 => {
            reply.words[0] = st
                .vfs_call(PosixOp::Sync, "/", 0, 0)
                .map_or((-EIO as i64) as u64, |r| r.words[0]);
        }
        x if x == PosixOp::DnsResolve as u64 => return handle_dns(st, pid, msg, shm0, reply_cap),
        x if x == PosixOp::NtpSync as u64 => {
            if !st.is_host_root(pid) {
                reply.words[0] = (-EPERM as i64) as u64;
            } else {
                match corgos_servers::ipc_call_resilient(SLOT_NET_EP, &msg) {
                    Ok(r) if (r.words[0] as i64) == (-EAGAIN as i64) => {
                        st.deferred_io.push(DeferredIo::NetNtpSync {
                            pid,
                            reply_cap,
                            req_gen: r.words[1],
                        });
                        deferred = true;
                    }
                    Ok(r) => reply = r,
                    Err(_) => reply.words[0] = (-EIO as i64) as u64,
                }
            }
        }
        x if x == PosixOp::Mount as u64 => {
            if !st.is_host_root(pid) {
                reply.words[0] = (-EPERM as i64) as u64;
            } else {
                let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
                let mut parts = raw.splitn(2, |&b| b == 0);
                let s1 = core::str::from_utf8(parts.next().unwrap_or(&[])).unwrap_or("");
                let s2 = core::str::from_utf8(parts.next().unwrap_or(&[])).unwrap_or("");
                let src = st.normalize_path(pid, s1);
                let tgt = st.normalize_path(pid, s2);
                reply.words[0] = if st.mount_busy(&tgt) {
                    (-EBUSY as i64) as u64
                } else {
                    st.vfs_call_two_paths(PosixOp::Mount, &src, &tgt)
                        .map_or((-EIO as i64) as u64, |r| r.words[0])
                };
            }
        }
        x if x == PosixOp::Umount as u64 => {
            if !st.is_host_root(pid) {
                reply.words[0] = (-EPERM as i64) as u64;
            } else {
                let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
                let tgt = st.normalize_path(pid, core::str::from_utf8(&raw).unwrap_or(""));
                reply.words[0] = if st.mount_busy(&tgt) {
                    (-EBUSY as i64) as u64
                } else {
                    st.invalidate_symlink_cache();
                    st.vfs_call(PosixOp::Umount, &tgt, 0, 0)
                        .map_or((-EIO as i64) as u64, |r| r.words[0])
                };
            }
        }
        x if x == PosixOp::NetStat as u64 => {
            reply = corgos_servers::ipc_call_resilient(SLOT_NET_EP, &msg).unwrap_or_default();
        }
        x if x == PosixOp::NetInfo as u64 => {
            reply = corgos_servers::ipc_call_resilient(SLOT_NET_EP, &msg).unwrap_or_default();
        }
        x if x == PosixOp::NetDdnsAnnounce as u64 => {
            if !st.is_host_root(pid) {
                reply.words[0] = (-EPERM as i64) as u64;
            } else {
                reply = corgos_servers::ipc_call_resilient(SLOT_NET_EP, &msg).unwrap_or_default();
            }
        }
        x if x == PosixOp::NetCtl as u64 => {
            if !st.is_host_root(pid) {
                reply.words[0] = (-EPERM as i64) as u64;
            } else {
                reply = corgos_servers::ipc_call_resilient(SLOT_NET_EP, &msg).unwrap_or_default();
            }
        }
        x if x == PosixOp::NetCapOpen as u64 => {
            if !st.is_host_root(pid) {
                reply.words[0] = (-EPERM as i64) as u64;
            } else {
                reply = corgos_servers::ipc_call_resilient(SLOT_NET_EP, &msg).unwrap_or_default();
                let cid = reply.words[0] as i64;
                if cid > 0 {
                    if let Some(p) = st.procs.get_mut(&pid) {
                        p.cap_ids.push(cid as u32);
                    }
                }
            }
            if msg.cap_count > 1 && msg.caps[1] != 0 {
                let _ = sys::cap_delete(msg.caps[1]);
            }
        }
        x if x == PosixOp::NetCapClose as u64 => {
            if !st.is_host_root(pid) {
                reply.words[0] = (-EPERM as i64) as u64;
            } else {
                let cid = msg.words[0] as u32;
                if let Some(p) = st.procs.get_mut(&pid) {
                    p.cap_ids.retain(|&id| id != cid);
                }
                reply = corgos_servers::ipc_call_resilient(SLOT_NET_EP, &msg).unwrap_or_default();
            }
        }
        x if x == PosixOp::NetPing as u64 => {
            let jid = st.procs.get(&pid).map_or(0, |p| p.jail_id);
            if x == PosixOp::Bind as u64
                && !check_bind_port_allowed(msg.words[2] as u16, st.proc_creds(pid))
            {
                reply.words[0] = (-EACCES as i64) as u64;
                return (reply, false, false);
            }
            if jid != 0 && !st.jails.check_net_egress(jid, FILTER_PROTO_ICMP, msg.words[0] as u32, 0) {
                reply.words[0] = (-EACCES as i64) as u64;
                return (reply, false, false);
            }
            let mut req = msg;
            req.words[2] = 1; // submit once, subsequent polls only collect
            req.words[3] = pid as u64;
            match corgos_servers::ipc_call_resilient(SLOT_NET_EP, &req) {
                Ok(r) if (r.words[0] as i64) == (-EAGAIN as i64) => {
                    st.deferred_io.push(DeferredIo::NetPing {
                        pid,
                        dst_ip: msg.words[0] as u32,
                        seq: msg.words[1] as u16,
                        reply_cap,
                        deadline_ns: sys::clock_ns().saturating_add(corgos_net::stack::PING_TIMEOUT_NS),
                    });
                    deferred = true;
                }
                Ok(r) => reply = r,
                Err(_) => reply.words[0] = 0,
            }
        }
        _ => reply.words[0] = (-ENOSYS as i64) as u64,
    }
    (reply, deferred, keep_shm0)
}

fn handle_jail_ops(
    st: &mut PosixState,
    pid: u32,
    msg: IpcMsg,
    shm0: CapId,
) -> Option<IpcMsg> {
    let mut reply = IpcMsg::default();
    let caller_unpriv = !st.is_host_root(pid);
    match msg.tag {
        x if x == PosixOp::JailCreate as u64 => {
            if caller_unpriv {
                reply.words[0] = (-EPERM as i64) as u64;
                return Some(reply);
            }
            let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
            let lim_sz = core::mem::size_of::<JailRlimits>();
            if raw.len() < lim_sz {
                reply.words[0] = (-EINVAL as i64) as u64;
                return Some(reply);
            }
            // SAFETY: `JailRlimits` is `#[repr(C)]` POD and `raw.len() >= size_of::<JailRlimits>()`.
            let limits = unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const JailRlimits) };
            let mut strs = raw[lim_sz..].split(|&b| b == 0);
            let name = core::str::from_utf8(strs.next().unwrap_or(&[])).unwrap_or("");
            let root = core::str::from_utf8(strs.next().unwrap_or(&[])).unwrap_or("");
            let result = st.jail_dir_usage(root).and_then(|used|
                st.jails.create(name, root, limits, used, sys::clock_ns()));
            reply.words[0] = match result {
                Ok(id) => id as u64,
                Err(e) => (e as i64) as u64,
            };
        }
        x if x == PosixOp::JailSetLimits as u64 => {
            if caller_unpriv {
                reply.words[0] = (-EPERM as i64) as u64;
                return Some(reply);
            }
            let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
            let lim_sz = core::mem::size_of::<JailRlimits>();
            if raw.len() < lim_sz {
                reply.words[0] = (-EINVAL as i64) as u64;
                return Some(reply);
            }
            // SAFETY: `JailRlimits` is `#[repr(C)]` POD and `raw.len() >= size_of::<JailRlimits>()`.
            let limits = unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const JailRlimits) };
            let name = core::str::from_utf8(&raw[lim_sz..]).unwrap_or("").trim_end_matches('\0');
            let disk_opt = st
                .jails
                .find_by_name(name)
                .and_then(|id| st.jails.get(id).map(|j| j.root_path.clone()))
                .map(|r| st.jail_dir_usage(&r))
                .transpose();
            reply.words[0] = match disk_opt.and_then(|disk|
                st.jails.set_limits(name, limits, disk, sys::clock_ns())) {
                Ok(id) => id as u64,
                Err(e) => (e as i64) as u64,
            };
        }
        x if x == PosixOp::JailInspect as u64 => {
            let raw = st.read_client_bytes(shm0, (msg.words[0] as usize).min(33));
            let name = core::str::from_utf8(&raw).unwrap_or("").trim_end_matches('\0');
            reply.words[0] = match st.inspect_jail(pid, name) {
                Ok(report) => st.write_client_bytes(shm0, report.as_bytes()) as u64,
                Err(err) => err as i64 as u64,
            };
        }
        x if x == PosixOp::JailStat as u64 => {
            let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
            let name = core::str::from_utf8(&raw).unwrap_or("").trim_end_matches('\0');
            match st.jails.stat_by_name(name) {
                Some(info) => {
                    // SAFETY: `JailInfo` is `#[repr(C)]` POD with no uninitialized padding.
                    let bytes = unsafe {
                        core::slice::from_raw_parts(
                            &info as *const JailInfo as *const u8,
                            core::mem::size_of::<JailInfo>(),
                        )
                    };
                    st.write_client_bytes(shm0, bytes);
                    reply.words[0] = 0;
                }
                None => reply.words[0] = (-ENOENT as i64) as u64,
            }
        }
        x if x == PosixOp::JailList as u64 => {
            let list = st.jails.list_all();
            let entry_sz = core::mem::size_of::<JailInfo>();
            let max_cnt = (IPC_SHM_MAX / entry_sz).min(list.len());
            let mut buf = Vec::with_capacity(max_cnt * entry_sz);
            for info in list.iter().take(max_cnt) {
                // SAFETY: `JailInfo` is `#[repr(C)]` POD with no uninitialized padding.
                let bytes = unsafe {
                    core::slice::from_raw_parts(
                        info as *const JailInfo as *const u8,
                        entry_sz,
                    )
                };
                buf.extend_from_slice(bytes);
            }
            st.write_client_bytes(shm0, &buf);
            reply.words[0] = max_cnt as u64;
        }
        x if x == PosixOp::JailExec as u64 => {
            if caller_unpriv {
                reply.words[0] = (-EPERM as i64) as u64;
                return Some(reply);
            }
            // Wire format in shm0: `jail_name\0virt_cmd_path\0arg0\0arg1\0...`
            let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
            let parts: Vec<String> = raw
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from(core::str::from_utf8(s).unwrap_or("")))
                .collect();
            if parts.len() < 2 {
                reply.words[0] = (-EINVAL as i64) as u64;
                return Some(reply);
            }
            let Some(jid) = st.jails.find_by_name(&parts[0]) else {
                reply.words[0] = (-ENOENT as i64) as u64;
                return Some(reply);
            };
            let Some(root_path) = st.jails.get(jid).map(|j| j.root_path.clone()) else {
                reply.words[0] = (-ENOENT as i64) as u64;
                return Some(reply);
            };
            let (host_cmd, _) = corgos_elf_posix::jail::resolve_in_jail(&root_path, "/", &parts[1]);
            let args = if parts.len() > 2 { &parts[2..] } else { &parts[1..2] };
            match st.spawn_elf_process(pid, &host_cmd, args) {
                Ok(_) => reply.words[0] = pid as u64,
                Err(e) => reply.words[0] = (e as i64) as u64,
            }
        }
        x if x == PosixOp::JailSetFilter as u64 => {
            if caller_unpriv {
                reply.words[0] = (-EPERM as i64) as u64;
                return Some(reply);
            }
            let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
            let pol_sz = core::mem::size_of::<JailFilterPolicy>();
            if raw.len() < pol_sz {
                reply.words[0] = (-EINVAL as i64) as u64;
                return Some(reply);
            }
            // SAFETY: `JailFilterPolicy` is `#[repr(C)]` POD and `raw.len() >= size_of::<JailFilterPolicy>()`.
            let policy = unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const JailFilterPolicy) };
            let name = core::str::from_utf8(&raw[pol_sz..])
                .unwrap_or("")
                .trim_end_matches('\0');
            reply.words[0] = match st.jails.set_filter(name, policy) {
                Ok(id) => id as u64,
                Err(e) => (e as i64) as u64,
            };
        }
        x if x == PosixOp::JailGetFilter as u64 => {
            let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
            let name = core::str::from_utf8(&raw).unwrap_or("").trim_end_matches('\0');
            match st.jails.get_filter(name) {
                Some(policy) => {
                    // SAFETY: `JailFilterPolicy` is `#[repr(C)]` POD with no uninitialized padding.
                    let bytes = unsafe {
                        core::slice::from_raw_parts(
                            &policy as *const JailFilterPolicy as *const u8,
                            core::mem::size_of::<JailFilterPolicy>(),
                        )
                    };
                    st.write_client_bytes(shm0, bytes);
                    reply.words[0] = 0;
                }
                None => reply.words[0] = (-ENOENT as i64) as u64,
            }
        }
        x if x == PosixOp::JailKill as u64 => {
            let raw = st.read_client_bytes(shm0, msg.words[0] as usize);
            let spec = core::str::from_utf8(&raw).unwrap_or("").trim_end_matches('\0');
            let sig = msg.words[1] as i32;
            reply.words[0] = (st.kill_jail(pid, spec, sig) as i64) as u64;
        }
        _ => return None,
    }
    Some(reply)
}

/// Keep EAGAIN a synchronous result. In particular, no DeferredIo may hold
/// the caller's frame while its owner advances an independent media timer.
fn udp_op(st: &mut PosixState, pid: u32, mut msg: IpcMsg) -> Result<IpcMsg, i32> {
    let now = sys::clock_ns();
    udp_request(&msg, now)?;
    let [fd, _, addr, port, ..] = msg.words;
    let proc = st.procs.get(&pid).ok_or(-EBADF)?;
    let Some(Some(FdKind::Socket(sid))) = proc.fds.get(fd as usize) else {
        return Err(-EBADF);
    };
    let (sid, jail) = (*sid, proc.jail_id);
    if st.socket_meta.get(&sid).is_none_or(|meta| meta.proto != FILTER_PROTO_UDP) {
        return Err(-EINVAL);
    }
    let binding = msg.tag == PosixOp::UdpBind as u64;
    if binding {
        let requested = addr as u16;
        if !check_bind_port_allowed(requested, st.proc_creds(pid))
            || (jail != 0 && !st.jails.check_net_bind(jail, FILTER_PROTO_UDP, requested))
        {
            return Err(-EACCES);
        }
    } else if msg.tag == PosixOp::UdpTrySend as u64 && jail != 0
        && !st.jails.check_net_egress(jail, FILTER_PROTO_UDP, addr as u32, port as u16)
    {
        return Err(-EACCES);
    }
    msg.words[0] = sid as u64;
    // An IPC failure can leave the transfer frame in use. Return EIO so
    // the client retires it. ETIMEDOUT is reserved for a rejected deadline
    // before a transfer starts, when the frame is safe to use again.
    let reply = sys::ipc_call_timeout(SLOT_NET_EP, &msg, 100_000_000).map_err(|_| -EIO)?;
    if binding && reply.words[0] == 0 {
        if let Some(meta) = st.socket_meta.get_mut(&sid) {
            meta.local_port = reply.words[2] as u16;
        }
    }
    Ok(reply)
}

fn bluetooth_control(st: &mut PosixState, pid: u32, msg: &IpcMsg) -> Result<IpcMsg, i32> {
    st.require_device_control(pid)?;
    corgos_abi::bt_control::validate(msg)?;
    // Enabling input always needs a separate local text-console grant,
    // even when remote device control was enabled for testing.
    let grant = if msg.words[0] == corgos_abi::bt_control::HID_ON {
        st.refresh_active_vt()?;
        let mut arm = IpcMsg { tag: hid::AUTHORIZE, ..IpcMsg::default() };
        arm.words[0] = u64::from(st.hid_console_login(pid)?);
        arm.words[1] = u64::from(st.active_vt);
        arm.words[2] = msg.words[4];
        let resp = sys::ipc_call_timeout(hid::SLOT, &arm, hid::IPC_NS).map_err(|_| -EIO)?;
        if resp.words[0] != 0 {
            return Err(resp.words[0] as i32);
        }
        if resp.words[1] == 0 {
            return Err(-EIO);
        }
        Some(resp.words[1])
    } else {
        None
    };
    let request = IpcMsg { tag: msg.tag, words: msg.words, ..IpcMsg::default() };
    let response = sys::ipc_call_timeout(corgos_servers::SLOT_BLUETOOTH_EP, &request, 1_500_000_000);
    if let Some(id) = grant {
        if !response.as_ref().is_ok_and(|r| r.cap_count == 0 && r.words[0] == 0) {
            let mut abort = IpcMsg { tag: hid::ABORT, ..IpcMsg::default() };
            abort.words[0] = id;
            let _ = sys::ipc_call_timeout(hid::SLOT, &abort, hid::IPC_NS);
        }
    }
    response.map_err(|_| -EIO)
}

fn handle_request(st: &mut PosixState, msg: IpcMsg, reply_cap: CapId) {
    let pid = msg.badge as u32;
    let shm0 = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
    if (PosixOp::UdpBind as u64..=PosixOp::UdpTryRecv as u64).contains(&msg.tag) {
        let reply = udp_op(st, pid, msg).unwrap_or_else(|e| IpcMsg {
            words: [e as u64, 0, 0, 0, 0, 0], ..IpcMsg::default()
        });
        for &cap in msg.caps.iter().take(msg.cap_count as usize) {
            let _ = sys::cap_delete(cap);
        }
        let _ = sys::ipc_reply(reply_cap, &reply);
        return;
    }
    if msg.tag == corgos_abi::bt_control::TAG {
        // No controller capabilities reach clients. Drop any attempted grants
        // even on a rejected call. Forward only validated scalar arguments.
        let result = bluetooth_control(st, pid, &msg);
        for &cap in msg.caps.iter().take(msg.cap_count as usize) {
            let _ = sys::cap_delete(cap);
        }
        let mut reply = IpcMsg::default();
        match result {
            Ok(response) if response.cap_count != 0 => {
                for &cap in response.caps.iter().take(response.cap_count as usize) {
                    let _ = sys::cap_delete(cap);
                }
                reply.words[0] = -EIO as i64 as u64;
            }
            Ok(response) => reply.words = response.words,
            Err(err) => reply.words[0] = err as i64 as u64,
        }
        let _ = sys::ipc_reply(reply_cap, &reply);
        return;
    }
    if msg.tag == PosixOp::Microphone as u64 {
        st.handle_microphone(pid, &msg, reply_cap);
        return;
    }
    if msg.tag == PosixOp::AudioOutput as u64 {
        st.handle_audio_output(pid, msg, reply_cap);
        return;
    }
    if msg.tag == PosixOp::AudioStream as u64 {
        st.handle_playback(pid, &msg, reply_cap);
        return;
    }
    if msg.tag == PosixOp::CameraCapture as u64 {
        st.handle_camera(pid, &msg, reply_cap);
        return;
    }
    if let Some(reply) = handle_jail_ops(st, pid, msg, shm0) {
        if shm0 != 0 {
            let _ = sys::cap_delete(shm0);
        }
        let _ = sys::ipc_reply(reply_cap, &reply);
        return;
    }
    let (reply, deferred, keep_shm0) = handle_proc_ops(st, pid, msg, shm0, reply_cap)
        .or_else(|| handle_fd_io_ops(st, pid, msg, shm0, reply_cap))
        .unwrap_or_else(|| handle_vfs_poll_net_ops(st, pid, msg, shm0, reply_cap));

    if !keep_shm0 && shm0 != 0 {
        let _ = sys::cap_delete(shm0);
    }
    if !deferred {
        let _ = sys::ipc_reply(reply_cap, &reply);
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);
    let info = sys::sysinfo().unwrap_or_default();
    let linux_ep = sys::cap_create(CapKind::Endpoint, 0, 0, 0).expect("posixd linux_ep");
    let mut state = PosixState::new(info.cpu_count, linux_ep);
    state.init_hostname();
    state.init_security_layout();
    state.sync_console_lock();
    if corgos_servers::posix_state::TEST_SSH_MEDIA {
        uprintln!("[posixd] CORGOS_TEST_SSH_MEDIA_ENABLED: SSH root can play sound and control Bluetooth");
    }
    uprintln!(
        "[posixd] POSIX + Foreign Linux ELF64 personality server online on CPU {} ({} CPUs, host={})",
        cfg.target_cpu,
        info.cpu_count,
        state.hostname
    );

    let mut wait_items = [
        EventWaitItem { cap: SLOT_WAKE_NOTIF, kind: 0, user_data: 1, triggered_badge: 0 },
        EventWaitItem { cap: SLOT_SVC_EP, kind: 1, user_data: 2, triggered_badge: 0 },
        EventWaitItem { cap: linux_ep, kind: 1, user_data: 3, triggered_badge: 0 },
    ];
    corgos_servers::signal_daemon_ready();

    let mut next_checkpoint = info.uptime_ns.saturating_add(60_000_000_000);
    loop {
        let now = sys::clock_ns();
        let timeout_ns = state.next_timer_timeout_ns(now);
        for item in &mut wait_items {
            item.triggered_badge = 0;
        }
        let _ = sys::event_wait(&mut wait_items, timeout_ns);
        let after = sys::clock_ns();
        state.service_console_lock(after, wait_items[0].triggered_badge & (1u64 << WAKE_LOCK_BIT) != 0);
        state.expire_camera(after);
        state.expire_playback(after);
        state.expire_microphone(after);
        if state.has_timed_futexes() {
            state.expire_timed_futexes(after);
        }
        state.flush_bw_delays(after);
        state.step_pending_shutdown(after);
        // Preserve an early VT switch without letting a --no-rc shell claim PID 1.
        let primary_pending = state.vt_shell_pids[0] == 0;
        // Notification bits coalesce. Only seriald knows which VT was selected last.
        let vt_mask = ((1u64 << NUM_VTS) - 1) << WAKE_VT_BASE_BIT;
        if wait_items[0].triggered_badge & vt_mask != 0 && state.refresh_active_vt().is_ok()
            && !primary_pending
        {
            state.ensure_vt_shell(state.active_vt);
        }
        let mut handled_sigint = false;
        for vt in 0..NUM_VTS {
            if (wait_items[0].triggered_badge & (1u64 << (WAKE_SIGINT_VT_BASE_BIT + vt as u32))) != 0
            {
                let tty = tty_for_vt(vt as u8);
                let shell_pid = state.vt_shell_pids[vt];
                state.kill_tty_foreground(tty, shell_pid, SIGINT);
                handled_sigint = true;
            }
        }
        if (wait_items[0].triggered_badge & (1u64 << WAKE_SIGINT_SEC_BIT)) != 0 {
            let shell_pid = state.secondary_shell_pid;
            state.kill_tty_foreground(1, shell_pid, SIGINT);
            handled_sigint = true;
        }
        if !handled_sigint && (wait_items[0].triggered_badge & (1 << 3)) != 0 {
            let active_tty = tty_for_vt(state.active_vt);
            let shell_pid = state.vt_shell_pids[state.active_vt as usize];
            state.kill_tty_foreground(active_tty, shell_pid, SIGINT);
        }
        for vt in 0..NUM_VTS {
            if (wait_items[0].triggered_badge & (1u64 << (WAKE_SIGTSTP_VT_BASE_BIT + vt as u32))) != 0
            {
                let tty = tty_for_vt(vt as u8);
                let shell_pid = state.vt_shell_pids[vt];
                state.kill_tty_foreground(tty, shell_pid, SIGTSTP);
            }
        }
        if (wait_items[0].triggered_badge & (1u64 << WAKE_SIGTSTP_SEC_BIT)) != 0 {
            let shell_pid = state.secondary_shell_pid;
            state.kill_tty_foreground(1, shell_pid, SIGTSTP);
        }
        let mut wake_mask = 0u32;
        if (wait_items[0].triggered_badge & 1) != 0 {
            wake_mask |= WAKE_SERIAL;
        }
        if (wait_items[0].triggered_badge & 2) != 0 {
            wake_mask |= WAKE_NET;
        }
        if state.has_expired_timers(after) {
            wake_mask |= WAKE_TIMER;
        }
        if wake_mask != 0 {
            state.retry_deferred_io(wake_mask);
        }
        if wait_items[1].triggered_badge != 0 {
            let batch = (wait_items[1].triggered_badge as usize).clamp(1, 16);
            for _ in 0..batch {
                let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) else {
                    break;
                };
                handle_request(&mut state, msg, reply_cap);
            }
            // Start a deferred VT after replying to the primary launch request.
            if primary_pending && state.vt_shell_pids[0] != 0 && state.active_vt != 0 {
                state.ensure_vt_shell(state.active_vt);
            }
        }
        if wait_items[2].triggered_badge != 0 {
            let batch = (wait_items[2].triggered_badge as usize).clamp(1, 32);
            for _ in 0..batch {
                let Ok((msg, reply_cap)) = sys::ipc_try_recv(linux_ep) else {
                    break;
                };
                state.handle_linux_syscall(msg, reply_cap);
            }
        }
        // A final endpoint can disappear outside a close request, including
        // during exec, dup2, signal delivery and faults on the Linux endpoint.
        if core::mem::take(&mut state.pipe_poll_pending) {
            state.retry_deferred_io(WAKE_PIPE);
        }
        // Piggyback on ordinary work after replying to clients. Idle systems
        // need no extra wakeup, and missed checkpoints never cause a burst.
        if after >= next_checkpoint && state.pending_shutdown.is_none() {
            state.checkpoint_boot_stats();
            next_checkpoint = sys::clock_ns().saturating_add(300_000_000_000);
        }
    }
}
