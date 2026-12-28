//! Park a Linux socket call on the same network notifications and timer queue as native I/O.
//! Only a request that transferred no bytes is retried. The process owns its address space
//! and descriptor. We never retain scratch mappings or borrowed netd capabilities.
use super::{finish_reply, net};
use crate::posix_state::{DeferredIo, FdKind, PosixState};
use crate::SLOT_NET_EP;
use corgos_abi::cap::CapId;
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::*;
use corgos_elf_posix::linux_abi::LinuxSyscall as Sc;
use libcorgo::sys;

const MSG_DONTWAIT: u64 = 0x40;
const EINPROGRESS: i64 = 115;

#[derive(Clone, Copy, Default)]
pub struct SocketOptions {
    pub nonblock: bool,
    pub recv_ns: u64,
    pub send_ns: u64,
    pub connecting: bool,
}

pub fn socket(st: &PosixState, pid: u32, fd: usize) -> Option<u32> {
    match st.procs.get(&pid)?.fds.get(fd)?.as_ref()? {
        FdKind::Socket(sid) => Some(*sid),
        _ => None,
    }
}

pub fn set_nonblock(st: &mut PosixState, pid: u32, fd: usize, value: bool) {
    if let Some(meta) = socket(st, pid, fd).and_then(|sid| st.socket_meta.get_mut(&sid)) {
        meta.options.nonblock = value;
    } else if let Some(flag) = st.procs.get_mut(&pid).and_then(|p| p.fd_nonblock.get_mut(fd)) {
        *flag = value;
    }
}

pub struct SocketWait {
    pub sid: u32,
    aspace: CapId,
    sc: Sc,
    args: [u64; 6],
}

pub(super) fn connect_state(st: &mut PosixState, sid: u32) -> i64 {
    let mut req = IpcMsg {
        tag: PosixOp::Connect as u64,
        ..IpcMsg::default()
    };
    req.words[0] = sid as u64;
    req.words[3] = 1; // Poll an existing handshake, never submit a second SYN.
    let rc = crate::ipc_call_resilient(SLOT_NET_EP, &req).map_or(-EIO as i64, |r| r.words[0] as i64);
    if rc != -EAGAIN as i64 {
        if let Some(meta) = st.socket_meta.get_mut(&sid) {
            meta.options.connecting = false;
        }
    }
    rc
}

impl SocketWait {
    pub fn valid(&self, st: &PosixState, pid: u32) -> bool {
        socket(st, pid, self.args[0] as usize) == Some(self.sid)
            && st.procs.get(&pid).and_then(|p| p.aspace_cap) == Some(self.aspace)
    }

    fn invoke(&self, st: &mut PosixState, pid: u32) -> i64 {
        net::handle_linux_net(st, pid, self.aspace, self.sc, self.args).unwrap_or(-ENOSYS as i64)
    }

    pub fn retry(self, st: &mut PosixState, pid: u32, reply_cap: CapId, deadline_ns: u64, now: u64) {
        st.pending_bw_delay_ns = 0;
        let mut rc = if !self.valid(st, pid) {
            -EBADF as i64
        } else if self.sc == Sc::Connect {
            connect_state(st, self.sid)
        } else {
            self.invoke(st, pid)
        };
        if rc == -EAGAIN as i64 {
            if now < deadline_ns {
                st.deferred_io.push(DeferredIo::LinuxSocket {
                    pid,
                    reply_cap,
                    op: self,
                    deadline_ns,
                });
                return;
            }
            if self.sc == Sc::Connect {
                rc = -ETIMEDOUT as i64;
            }
        }
        finish_reply(st, pid, reply_cap, rc);
    }
}

/// Returns false for non-sockets, including pipe reads which have their own wait queues.
pub(super) fn dispatch(
    st: &mut PosixState,
    pid: u32,
    aspace: CapId,
    sc: Sc,
    args: [u64; 6],
    reply_cap: CapId,
) -> bool {
    let (send, flags) = match sc {
        Sc::Read | Sc::Readv | Sc::Accept | Sc::Accept4 => (false, 0),
        Sc::Write | Sc::Writev | Sc::Connect => (true, 0),
        Sc::RecvFrom => (false, args[3]),
        Sc::SendTo => (true, args[3]),
        Sc::RecvMsg => (false, args[2]),
        Sc::SendMsg => (true, args[2]),
        _ => return false,
    };
    let Some(sid) = socket(st, pid, args[0] as usize) else {
        return false;
    };
    let op = SocketWait {
        sid,
        aspace,
        sc,
        args,
    };
    let opts = st.socket_meta.get(&sid).map(|m| m.options).unwrap_or_default();
    let mut rc = op.invoke(st, pid);
    if rc == -EAGAIN as i64 {
        if !opts.nonblock && flags & MSG_DONTWAIT == 0 {
            let mut timeout = if send { opts.send_ns } else { opts.recv_ns };
            if timeout == 0 {
                timeout = u64::MAX;
            }
            if sc == Sc::Connect {
                timeout = timeout.min(corgos_net::stack::TCP_CONNECT_TIMEOUT_NS);
            }
            let deadline_ns = sys::clock_ns().saturating_add(timeout);
            st.deferred_io.push(DeferredIo::LinuxSocket {
                pid,
                reply_cap,
                op,
                deadline_ns,
            });
            return true;
        }
        if sc == Sc::Connect {
            rc = -EINPROGRESS;
        }
    }
    finish_reply(st, pid, reply_cap, rc);
    true
}

/// A shared open socket carries the same timeouts and nonblocking status across fork and dup.
pub(super) fn option(st: &mut PosixState, pid: u32, aspace: CapId, sc: Sc, args: [u64; 6]) -> i64 {
    const SOL_SOCKET: u64 = 1;
    const SO_ERROR: u64 = 4;
    const SO_RCVTIMEO: u64 = 20;
    const SO_SNDTIMEO: u64 = 21;
    let [fd, level, key, addr, len, _] = args;
    let Some(sid) = socket(st, pid, fd as usize) else {
        return -EBADF as i64;
    };
    let Some(meta) = st.socket_meta.get_mut(&sid) else {
        return -EBADF as i64;
    };
    if level != SOL_SOCKET || !matches!(key, SO_ERROR | SO_RCVTIMEO | SO_SNDTIMEO) {
        return 0; // Other socket options are still compatibility stubs.
    }
    let opts = &mut meta.options;
    if sc == Sc::SetSockOpt {
        if key == SO_ERROR || len < 16 {
            return -EINVAL as i64;
        }
        let ns = match super::poll::duration_ns(aspace, addr, true) {
            Ok(ns) => ns,
            Err(e) => return e as i64,
        };
        if key == SO_RCVTIMEO {
            opts.recv_ns = ns;
        } else {
            opts.send_ns = ns;
        }
        return 0;
    }
    let mut size = [0; 4];
    if sys::vm_read(aspace, len, &mut size).is_err() {
        return -EFAULT as i64;
    }
    let mut value = [0; 16];
    let n = if key == SO_ERROR {
        let rc = if opts.connecting {
            connect_state(st, sid)
        } else {
            0
        };
        let errno = if rc == -EAGAIN as i64 { 0 } else { -rc as i32 };
        let errno = if super::freebsd::active(st, pid) {
            corgos_abi::jail::carry_result((-(errno as i64)) as u64).0 as i32
        } else {
            errno
        };
        value[..4].copy_from_slice(&errno.to_le_bytes());
        4
    } else {
        let ns = if key == SO_RCVTIMEO {
            opts.recv_ns
        } else {
            opts.send_ns
        };
        value[..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
        value[8..].copy_from_slice(&(ns % 1_000_000_000 / 1_000).to_le_bytes());
        16
    };
    let n = n.min(u32::from_le_bytes(size));
    if n != 0 && sys::vm_write(aspace, addr, &value[..n as usize]).is_err()
        || sys::vm_write(aspace, len, &n.to_le_bytes()).is_err()
    {
        return -EFAULT as i64;
    }
    0
}
