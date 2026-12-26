//! Linux ELF64 socket and networking syscalls (`socket`, `socketpair`, `bind`, `listen`,
//! `accept`/`accept4`, `connect`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `getsockname`,
//! `getpeername`, `setsockopt`, `getsockopt`, `shutdown`).
//!
//! Enforces per-jail ingress/egress/bind packet filters and token-bucket bandwidth shaping
//! before forwarding IPv4 TCP/UDP operations to `netd`.
//!
//! Limitations: IPv4 only; `socketpair` is backed by a unidirectional pipe rather than a
//! full-duplex `AF_UNIX` socket; `sendmsg`/`recvmsg` only process the first `iovec` and
//! ignore ancillary control data; and `setsockopt`/`getsockopt`/`shutdown` are no-op stubs.

use crate::posix_state::{FdKind, Pipe, PosixState, SocketMeta, IPC_SHM_MAX, MAX_PIPES};
use crate::SLOT_NET_EP;
use alloc::collections::VecDeque;
use alloc::vec;
use corgos_abi::cap::CapId;
use corgos_abi::ipc::IpcMsg;
use corgos_abi::jail::{FILTER_PROTO_TCP, FILTER_PROTO_UDP};
use corgos_abi::perm::check_bind_port_allowed;
use corgos_abi::posix::*;
use corgos_elf_posix::linux_abi::LinuxSyscall;
use libcorgo::sys;

const SOCK_CLOEXEC: i32 = 0o2000000;

fn parse_sockaddr_in(aspace: CapId, va: u64) -> Option<(u32, u16)> {
    let mut sa = [0u8; 16];
    sys::vm_read(aspace, va, &mut sa).ok()?;
    let port = u16::from_be_bytes([sa[2], sa[3]]);
    let ip = u32::from_be_bytes([sa[4], sa[5], sa[6], sa[7]]);
    Some((ip, port))
}

fn write_sockaddr_in(aspace: CapId, addr_va: u64, len_va: u64, ip_be: u32, port: u16) -> i64 {
    if addr_va != 0 {
        let mut sa = [0u8; 16];
        sa[0..2].copy_from_slice(&AF_INET.to_le_bytes());
        sa[2..4].copy_from_slice(&port.to_be_bytes());
        let ip_bytes = if ip_be == 0 { [10, 0, 2, 15] } else { ip_be.to_be_bytes() };
        sa[4..8].copy_from_slice(&ip_bytes);
        let _ = sys::vm_write(aspace, addr_va, &sa);
    }
    if len_va != 0 {
        let _ = sys::vm_write(aspace, len_va, &16u32.to_le_bytes());
    }
    0
}

pub fn handle_linux_net(
    st: &mut PosixState,
    pid: u32,
    aspace: CapId,
    sc: LinuxSyscall,
    args: [u64; 6],
) -> Option<i64> {
    let [a0, a1, a2, _a3, a4, _a5] = args;
    match sc {
        LinuxSyscall::Socket => {
            let cloexec = (a1 as i32 & SOCK_CLOEXEC) != 0;
            let sock_type = (a1 as i32) & 0xF;
            let proto = if sock_type == SOCK_DGRAM {
                FILTER_PROTO_UDP
            } else {
                FILTER_PROTO_TCP
            };
            let mut req = IpcMsg {
                tag: PosixOp::Socket as u64,
                ..IpcMsg::default()
            };
            req.words[0] = sock_type as u64;
            match crate::ipc_call_resilient(SLOT_NET_EP, &req) {
                Ok(r) if (r.words[0] as i64) > 0 => {
                    let sid = r.words[0] as u32;
                    *st.socket_refs.entry(sid).or_insert(0) += 1;
                    st.socket_meta.insert(
                        sid,
                        SocketMeta {
                            proto,
                            local_port: 0,
                            peer_ip: 0,
                            peer_port: 0,
                        },
                    );
                    Some(
                        st.procs
                            .get_mut(&pid)
                            .unwrap()
                            .alloc_fd_with_cloexec(FdKind::Socket(sid), cloexec)
                            .unwrap_or(-EMFILE) as i64,
                    )
                }
                Ok(r) => Some(r.words[0] as i64),
                Err(_) => Some(-EIO as i64),
            }
        }
        LinuxSyscall::SocketPair => {
            // Approximate local `AF_UNIX` `socketpair()` with a pipe pair (sufficient for one-way IPC in `git`/`cargo`/`perl`).
            if st.pipes.len() >= MAX_PIPES {
                return Some(-EMFILE as i64);
            }
            let cloexec = (a1 as i32 & SOCK_CLOEXEC) != 0;
            let pipe_id = st.next_pipe;
            st.next_pipe += 1;
            st.pipes.insert(
                pipe_id,
                Pipe {
                    buf: VecDeque::new(),
                    readers: 1,
                    writers: 1,
                    waiting_reads: VecDeque::new(),
                },
            );
            let Some(proc) = st.procs.get_mut(&pid) else {
                return Some(-ESRCH as i64);
            };
            match (
                proc.alloc_fd_with_cloexec(FdKind::PipeRead(pipe_id), cloexec),
                proc.alloc_fd_with_cloexec(FdKind::PipeWrite(pipe_id), cloexec),
            ) {
                (Ok(f0), Ok(f1)) => {
                    let mut pair = [0u8; 8];
                    pair[0..4].copy_from_slice(&f0.to_le_bytes());
                    pair[4..8].copy_from_slice(&f1.to_le_bytes());
                    if sys::vm_write(aspace, _a3, &pair).is_ok() {
                        Some(0)
                    } else {
                        Some(-EFAULT as i64)
                    }
                }
                _ => Some(-EMFILE as i64),
            }
        }
        LinuxSyscall::Bind | LinuxSyscall::Connect => {
            let sid = match st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(a0 as usize))
                .and_then(|s| s.as_ref())
            {
                Some(FdKind::Socket(sid)) => *sid,
                _ => return Some(-EBADF as i64),
            };
            let Some((ip, port)) = parse_sockaddr_in(aspace, a1) else {
                return Some(-EFAULT as i64);
            };
            let jid = st.procs.get(&pid).map_or(0, |p| p.jail_id);
            if sc == LinuxSyscall::Bind && !check_bind_port_allowed(port, st.proc_creds(pid)) {
                return Some(-EACCES as i64);
            }
            let proto = st
                .socket_meta
                .get(&sid)
                .map_or(FILTER_PROTO_TCP, |m| m.proto);
            if jid != 0 {
                let allowed = if sc == LinuxSyscall::Bind {
                    st.jails.check_net_bind(jid, proto, port)
                } else {
                    st.jails.check_net_egress(jid, proto, ip, port)
                };
                if !allowed {
                    return Some(-EACCES as i64);
                }
            }
            let mut req = IpcMsg {
                tag: if sc == LinuxSyscall::Bind {
                    PosixOp::Bind as u64
                } else {
                    PosixOp::Connect as u64
                },
                ..IpcMsg::default()
            };
            req.words[0] = sid as u64;
            req.words[1] = ip as u64;
            req.words[2] = port as u64;
            let rc = crate::ipc_call_resilient(SLOT_NET_EP, &req).map_or(-EIO as i64, |r| r.words[0] as i64);
            if rc == 0 || rc == (-EAGAIN as i64) {
                let meta = st.socket_meta.entry(sid).or_insert(SocketMeta {
                    proto,
                    local_port: 0,
                    peer_ip: 0,
                    peer_port: 0,
                });
                if sc == LinuxSyscall::Bind {
                    meta.local_port = port;
                } else {
                    meta.peer_ip = ip;
                    meta.peer_port = port;
                }
            }
            Some(rc)
        }
        LinuxSyscall::Listen => {
            let sid = match st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(a0 as usize))
                .and_then(|s| s.as_ref())
            {
                Some(FdKind::Socket(sid)) => *sid,
                _ => return Some(-EBADF as i64),
            };
            let mut req = IpcMsg {
                tag: PosixOp::Listen as u64,
                ..IpcMsg::default()
            };
            req.words[0] = sid as u64;
            req.words[1] = a1;
            Some(crate::ipc_call_resilient(SLOT_NET_EP, &req).map_or(-EIO as i64, |r| r.words[0] as i64))
        }
        LinuxSyscall::Accept | LinuxSyscall::Accept4 => {
            let cloexec = sc == LinuxSyscall::Accept4 && (_a3 as i32 & SOCK_CLOEXEC) != 0;
            let sid = match st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(a0 as usize))
                .and_then(|s| s.as_ref())
            {
                Some(FdKind::Socket(sid)) => *sid,
                _ => return Some(-EBADF as i64),
            };
            let jid = st.procs.get(&pid).map_or(0, |p| p.jail_id);
            let local_port = st.socket_meta.get(&sid).map_or(0, |m| m.local_port);
            for _ in 0..16 {
                let mut req = IpcMsg {
                    tag: PosixOp::Accept as u64,
                    ..IpcMsg::default()
                };
                req.words[0] = sid as u64;
                req.words[1] = 0;
                match crate::ipc_call_resilient(SLOT_NET_EP, &req) {
                    Ok(r) if (r.words[0] as i64) > 0 => {
                        let peer_sid = r.words[0] as u32;
                        let peer_ip = r.words[1] as u32;
                        let peer_port = r.words[2] as u16;
                        if jid != 0
                            && !st
                                .jails
                                .check_net_ingress(jid, FILTER_PROTO_TCP, peer_ip, local_port)
                        {
                            st.close_net_socket(peer_sid);
                            continue;
                        }
                        *st.socket_refs.entry(peer_sid).or_insert(0) += 1;
                        st.socket_meta.insert(
                            peer_sid,
                            SocketMeta {
                                proto: FILTER_PROTO_TCP,
                                local_port,
                                peer_ip,
                                peer_port,
                            },
                        );
                        if a1 != 0 {
                            write_sockaddr_in(aspace, a1, a2, peer_ip, peer_port);
                        }
                        return Some(
                            st.procs
                                .get_mut(&pid)
                                .unwrap()
                                .alloc_fd_with_cloexec(FdKind::Socket(peer_sid), cloexec)
                                .unwrap_or(-EMFILE) as i64,
                        );
                    }
                    Ok(r) => return Some(r.words[0] as i64),
                    Err(_) => return Some(-EIO as i64),
                }
            }
            Some(-EAGAIN as i64)
        }
        LinuxSyscall::SendTo => {
            let sid = match st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(a0 as usize))
                .and_then(|s| s.as_ref())
            {
                Some(FdKind::Socket(sid)) => *sid,
                _ => return Some(-EBADF as i64),
            };
            let jid = st.procs.get(&pid).map_or(0, |p| p.jail_id);
            let (ip, port) = if a4 != 0 {
                parse_sockaddr_in(aspace, a4).unwrap_or((0, 0))
            } else {
                (0, 0)
            };
            if jid != 0 {
                let meta = st.socket_meta.get(&sid).copied().unwrap_or(SocketMeta {
                    proto: FILTER_PROTO_UDP,
                    local_port: 0,
                    peer_ip: 0,
                    peer_port: 0,
                });
                let eff_ip = if ip != 0 { ip } else { meta.peer_ip };
                let eff_port = if port != 0 { port } else { meta.peer_port };
                if eff_ip != 0 && !st.jails.check_net_egress(jid, meta.proto, eff_ip, eff_port) {
                    return Some(-EACCES as i64);
                }
            }
            let mut len = (a2 as usize).min(IPC_SHM_MAX);
            if let Some(cap) = st.jails.net_max_chunk(jid) {
                len = len.min(cap);
            }
            let mut buf = vec![0u8; len];
            if len > 0 && sys::vm_read(aspace, a1, &mut buf).is_err() {
                return Some(-EFAULT as i64);
            }
            // SAFETY: `st.shm_data_va` maps `IPC_SHM_MAX` RW bytes exclusively owned by `posixd` (`len <= IPC_SHM_MAX`).
            unsafe {
                core::ptr::copy_nonoverlapping(buf.as_ptr(), st.shm_data_va as *mut u8, len);
            }
            let mut req = IpcMsg {
                tag: PosixOp::SendTo as u64,
                ..IpcMsg::default()
            };
            req.words[0] = sid as u64;
            req.words[1] = len as u64;
            req.words[2] = ip as u64;
            req.words[3] = port as u64;
            req.caps[0] = st.shm_data;
            req.cap_count = 1;
            let sent = crate::ipc_call_resilient(SLOT_NET_EP, &req).map_or(-EIO as i64, |r| r.words[0] as i64);
            if sent > 0 && jid != 0 {
                if let Err(wait_ns) =
                    st.jails.consume_net_bw(jid, sent as u64, true, sys::clock_ns())
                {
                    st.pending_bw_delay_ns = st.pending_bw_delay_ns.max(wait_ns);
                }
            }
            Some(sent)
        }
        LinuxSyscall::RecvFrom => {
            let sid = match st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(a0 as usize))
                .and_then(|s| s.as_ref())
            {
                Some(FdKind::Socket(sid)) => *sid,
                _ => return Some(-EBADF as i64),
            };
            let jid = st.procs.get(&pid).map_or(0, |p| p.jail_id);
            let meta = st.socket_meta.get(&sid).copied().unwrap_or(SocketMeta {
                proto: FILTER_PROTO_TCP,
                local_port: 0,
                peer_ip: 0,
                peer_port: 0,
            });
            let mut max_len = (a2 as usize).min(IPC_SHM_MAX);
            if let Some(cap) = st.jails.net_max_chunk(jid) {
                max_len = max_len.min(cap);
            }
            for _ in 0..16 {
                let mut req = IpcMsg {
                    tag: PosixOp::RecvFrom as u64,
                    ..IpcMsg::default()
                };
                req.words[0] = sid as u64;
                req.words[1] = max_len as u64;
                req.words[2] = 0;
                req.caps[0] = st.shm_data;
                req.cap_count = 1;
                match crate::ipc_call_resilient(SLOT_NET_EP, &req) {
                    Ok(r) if (r.words[0] as i64) >= 0 => {
                        let src_ip = r.words[1] as u32;
                        let src_port = r.words[2] as u16;
                        if jid != 0
                            && meta.proto == FILTER_PROTO_UDP
                            && !st.jails.check_net_ingress(
                                jid,
                                FILTER_PROTO_UDP,
                                src_ip,
                                meta.local_port,
                            )
                        {
                            // Drop ingress UDP datagrams denied by the jail filter and try the next queued packet.
                            continue;
                        }
                        let n = (r.words[0] as usize).min(max_len);
                        let bytes = st.read_shm_data(n);
                        if n > 0 && sys::vm_write(aspace, a1, bytes).is_err() {
                            return Some(-EFAULT as i64);
                        }
                        if a4 != 0 {
                            let ip = src_ip.to_be_bytes();
                            let port = src_port.to_be_bytes();
                            let mut sa = [0u8; 16];
                            sa[0..2].copy_from_slice(&AF_INET.to_le_bytes());
                            sa[2..4].copy_from_slice(&port);
                            sa[4..8].copy_from_slice(&ip);
                            let _ = sys::vm_write(aspace, a4, &sa);
                        }
                        if n > 0 && jid != 0 {
                            if let Err(wait_ns) =
                                st.jails.consume_net_bw(jid, n as u64, false, sys::clock_ns())
                            {
                                st.pending_bw_delay_ns = st.pending_bw_delay_ns.max(wait_ns);
                            }
                        }
                        return Some(n as i64);
                    }
                    Ok(r) => return Some(r.words[0] as i64),
                    Err(_) => return Some(-EIO as i64),
                }
            }
            Some(-EAGAIN as i64)
        }
        LinuxSyscall::SendMsg | LinuxSyscall::RecvMsg => {
            // Parse Linux `struct msghdr`: `[msg_name(0), msg_namelen(8), msg_iov(16), msg_iovlen(24)]`
            let mut hdr = [0u8; 32];
            if sys::vm_read(aspace, a1, &mut hdr).is_err() {
                return Some(-EFAULT as i64);
            }
            let name_va = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
            let iov_va = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
            let iov_len = (u64::from_le_bytes(hdr[24..32].try_into().unwrap()) as usize).min(16);
            if iov_len == 0 {
                return Some(0);
            }
            let mut iov = [0u8; 16];
            if sys::vm_read(aspace, iov_va, &mut iov).is_err() {
                return Some(-EFAULT as i64);
            }
            let base = u64::from_le_bytes(iov[0..8].try_into().unwrap());
            let len = u64::from_le_bytes(iov[8..16].try_into().unwrap());
            let fwd_sc = if sc == LinuxSyscall::SendMsg {
                LinuxSyscall::SendTo
            } else {
                LinuxSyscall::RecvFrom
            };
            handle_linux_net(st, pid, aspace, fwd_sc, [a0, base, len, a2, name_va, 0])
        }
        LinuxSyscall::GetSockName | LinuxSyscall::GetPeerName => {
            let sid = st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(a0 as usize))
                .and_then(|s| match s {
                    Some(FdKind::Socket(sid)) => Some(*sid),
                    _ => None,
                });
            let (ip, port) = sid
                .and_then(|s| st.socket_meta.get(&s))
                .map_or((0, 0), |m| {
                    if sc == LinuxSyscall::GetPeerName {
                        (m.peer_ip, m.peer_port)
                    } else {
                        (0, m.local_port)
                    }
                });
            Some(write_sockaddr_in(aspace, a1, a2, ip, port))
        }
        LinuxSyscall::SetSockOpt | LinuxSyscall::GetSockOpt | LinuxSyscall::Shutdown => Some(0),
        _ => None,
    }
}
