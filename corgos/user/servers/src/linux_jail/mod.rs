//! Linux and FreeBSD ELF64 syscall personality dispatcher for confined guest processes (`x86_64` and `aarch64`).
//!
//! Receives reflected Linux syscalls on `posixd`'s `linux_ep` (bound per address space via
//! `SYS_PERSONALITY_BIND`) and delegates them to `mem`, `proc`, `fs`, and `net`. Guest
//! address spaces hold no CorgOS capabilities and have all filesystem paths confined to
//! their jail root (default `/linux`).
//!
//! Limitations: implements the Linux syscall subset needed by common toolchains and CLI
//! utilities. Unsupported syscalls return `-ENOSYS`. The first 128 distinct
//! numbers are logged once each for the lifetime of the server.

mod file_read;
mod freebsd;
mod fs;
mod mem;
mod net;
mod proc;
mod poll;
mod wait;

pub use poll::PollTarget;
pub use wait::{SocketOptions, SocketWait};

use crate::posix_state::PosixState;
use alloc::vec::Vec;
use corgos_abi::cap::CapId;
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::{EFAULT, EINVAL, ENOSYS};
use corgos_elf_posix::linux_abi::{decode_linux_syscall, LinuxArch, LinuxSyscall};
use libcorgo::{sys, uprintln};

const MAX_SYSCALL_WARNINGS: usize = 128;

/// Snapshot the descriptor array before a read can overwrite it. Socket and
/// file descriptors share the same bounds and ELF64 iovec layout.
fn read_iovecs(aspace: CapId, addr: u64, count: u64) -> Result<Vec<(u64, usize)>, i32> {
    if count > 64 {
        return Err(-EINVAL);
    }
    let mut spans = Vec::with_capacity(count as usize);
    let mut total = 0usize;
    for i in 0..count {
        let mut iov = [0u8; 16];
        let ptr = addr.checked_add(16 * i).ok_or(-EFAULT)?;
        if sys::vm_read(aspace, ptr, &mut iov).ok() != Some(iov.len()) {
            return Err(-EFAULT);
        }
        let va = u64::from_le_bytes(iov[..8].try_into().unwrap());
        let len = u64::from_le_bytes(iov[8..].try_into().unwrap()) as usize;
        total = total.checked_add(len).ok_or(-EINVAL)?;
        if total > isize::MAX as usize {
            return Err(-EINVAL);
        }
        spans.push((va, len));
    }
    Ok(spans)
}

/// Primary Linux ELF64 syscall reflection dispatcher invoked by `posixd`.
pub fn dispatch_linux_syscall(st: &mut PosixState, mut msg: IpcMsg, reply_cap: CapId) {
    let pid = (msg.badge & 0xFFFF_FFFF) as u32;
    let caller_tid = (msg.badge >> 32) as u32;
    let aspace = st.procs.get(&pid).and_then(|p| p.aspace_cap).unwrap_or(0);
    st.pending_bw_delay_ns = 0;
    // Synthetic kernel fault/OOM notification (`tag == u64::MAX`) from either a native
    // CorgOS process or a confined Linux guest: log, write ELF64 core dump, and wake `wait4`.
    if msg.tag == u64::MAX {
        crate::coredump_mgr::handle_process_fault(
            st,
            pid,
            caller_tid,
            msg.words[0] as i32,
            msg.words[1],
            msg.words[2] as u32,
        );
        return;
    }
    let arch = if cfg!(target_arch = "x86_64") {
        LinuxArch::X86_64
    } else {
        LinuxArch::Aarch64
    };
    let bsd = freebsd::active(st, pid);
    let sc = if bsd {
        match freebsd::translate(st, pid, aspace, caller_tid, arch, &mut msg) {
            Ok(sc) => sc,
            Err(result) => {
                reply_i64(reply_cap, result);
                return;
            }
        }
    } else {
        decode_linux_syscall(arch, msg.tag)
    };
    if wait::dispatch(st, pid, aspace, sc, msg.words, reply_cap) {
        return;
    }
    let [a0, a1, a2, a3, _, _] = msg.words;

    // 1. Syscalls that may defer reply or terminate the calling thread (`read`, `execve`, `wait4`, `futex`, `exit`).
    match sc {
        LinuxSyscall::Poll | LinuxSyscall::PPoll | LinuxSyscall::Select | LinuxSyscall::PSelect6 => {
            return poll::dispatch(st, pid, aspace, sc, msg.words, reply_cap);
        }
        LinuxSyscall::Read => {
            if let Some(r) = fs::handle_linux_read(
                st,
                pid,
                aspace,
                a0 as usize,
                a1,
                a2 as usize,
                reply_cap,
            ) {
                finish_reply(st, pid, reply_cap, r);
            }
            return;
        }
        LinuxSyscall::Readv => {
            if let Some(r) = fs::handle_linux_readv(st, pid, aspace, msg.words, reply_cap) {
                finish_reply(st, pid, reply_cap, r);
            }
            return;
        }
        LinuxSyscall::ExecVe => {
            if let Some(err) = proc::handle_linux_execve(st, pid, aspace, msg.words, reply_cap) {
                reply_i64(reply_cap, err);
            }
            return;
        }
        LinuxSyscall::Wait4 => {
            if let Some(r) = proc::handle_linux_wait4(
                st,
                pid,
                aspace,
                a0 as i64 as i32,
                a1,
                a2,
                reply_cap,
            ) {
                reply_i64(reply_cap, r);
            }
            return;
        }
        LinuxSyscall::WaitId => {
            // Map `waitid(idtype, id, infop, options)` for `P_PID` (1) or `P_ALL` (0) onto `wait4` (does not populate `siginfo_t`).
            let target = if a0 == 1 { a1 as i32 } else { -1 };
            if let Some(r) = proc::handle_linux_wait4(st, pid, aspace, target, 0, a3, reply_cap) {
                reply_i64(reply_cap, if r > 0 { 0 } else { r });
            }
            return;
        }
        LinuxSyscall::Futex => {
            if let Some(r) = proc::handle_linux_futex(st, aspace, msg.words, reply_cap) {
                reply_i64(reply_cap, r);
            }
            return;
        }
        LinuxSyscall::Exit | LinuxSyscall::ExitGroup => {
            proc::handle_linux_exit(
                st,
                pid,
                caller_tid,
                aspace,
                a0 as i32,
                sc == LinuxSyscall::ExitGroup,
                reply_cap,
            );
            return;
        }
        _ => {}
    }

    // 2. Synchronous memory, process, filesystem, and network handlers.
    let ret: i64 = match sc {
        LinuxSyscall::Brk => mem::handle_linux_brk(st, pid, aspace, a0),
        LinuxSyscall::Mmap => mem::handle_linux_mmap(st, pid, aspace, msg.words),
        LinuxSyscall::Mprotect => mem::handle_linux_mprotect(aspace, a0, a1, a2 as i32),
        LinuxSyscall::Munmap => mem::handle_linux_munmap(st, pid, aspace, a0, a1),
        LinuxSyscall::Mremap => mem::handle_linux_mremap(st, pid, aspace, msg.words),
        LinuxSyscall::Madvise => mem::handle_linux_madvise(aspace, a0, a1, a2),
        LinuxSyscall::Mincore => mem::handle_linux_mincore(aspace, a0, a1, a2),
        LinuxSyscall::Msync => 0,
        LinuxSyscall::Fork | LinuxSyscall::Vfork => {
            proc::handle_linux_clone(st, arch, pid, caller_tid, aspace, [0; 6])
        }
        LinuxSyscall::Clone => {
            proc::handle_linux_clone(st, arch, pid, caller_tid, aspace, msg.words)
        }
        LinuxSyscall::Unknown(nr) => {
            let key = if bsd { nr | (1 << 63) } else { nr };
            if st.warned_syscalls.len() < MAX_SYSCALL_WARNINGS && st.warned_syscalls.insert(key) {
                let abi = if bsd { "freebsd" } else { "linux" };
                uprintln!("[{abi}-jail] unimplemented syscall nr={nr} (pid={pid}) -> -ENOSYS");
                if st.warned_syscalls.len() == MAX_SYSCALL_WARNINGS {
                    uprintln!("[linux-jail] further unimplemented syscall warnings suppressed");
                }
            }
            -ENOSYS as i64
        }
        _ => fs::handle_linux_io_and_fds(st, pid, aspace, sc, msg.words)
            .or_else(|| fs::handle_linux_path_ops(st, arch, pid, aspace, sc, msg.words))
            .or_else(|| proc::handle_linux_proc_misc(st, arch, pid, caller_tid, aspace, sc, msg.words))
            .or_else(|| net::handle_linux_net(st, pid, aspace, sc, msg.words))
            .unwrap_or(-ENOSYS as i64),
    };

    let ret = if bsd && sc == LinuxSyscall::GetCwd && ret >= 0 { 0 } else { ret };
    finish_reply(st, pid, reply_cap, ret);
}

#[inline]
fn finish_reply(st: &mut PosixState, pid: u32, reply_cap: CapId, val: i64) {
    let delay = st.pending_bw_delay_ns;
    st.pending_bw_delay_ns = 0;
    if delay > 0 {
        st.deferred_io.push(crate::posix_state::DeferredIo::LinuxDelayReply {
            pid,
            reply_cap,
            wake_ns: sys::clock_ns().saturating_add(delay),
            ret_val: val,
        });
    } else {
        reply_i64(reply_cap, val);
    }
}

#[inline]
fn reply_i64(reply_cap: CapId, val: i64) {
    let mut reply = IpcMsg::default();
    reply.words[0] = val as u64;
    let _ = sys::ipc_reply(reply_cap, &reply);
}
