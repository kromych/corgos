//! Linux ELF64 socket and networking syscalls (`socket`, `socketpair`, `bind`, `listen`,
//! `accept`/`accept4`, `connect`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `getsockname`,
//! `getpeername`, `setsockopt`, `getsockopt`, `shutdown`).
//!
//! Enforces per-jail ingress/egress/bind packet filters and token-bucket bandwidth shaping
//! before forwarding IPv4 TCP/UDP operations to `netd`.
//!
//! Limitations: IPv4 only; `socketpair` is backed by a unidirectional pipe rather than a
//! full-duplex AF_UNIX socket. Ancillary data, shutdown and most socket options
//! are not implemented. Polling and blocking I/O use the server's deferred queue.

use crate::posix_state::{PosixState, SocketMeta, IPC_SHM_MAX};
use crate::SLOT_NET_EP;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::CapId;
use corgos_abi::ipc::IpcMsg;
use corgos_abi::jail::{FILTER_PROTO_TCP, FILTER_PROTO_UDP};
use corgos_abi::perm::check_bind_port_allowed;
use corgos_abi::posix::*;
use corgos_elf_posix::linux_abi::LinuxSyscall;
use libcorgo::sys;

const SOCK_CLOEXEC: i32 = 0o2000000;
const EAFNOSUPPORT: i64 = 97;
const EALREADY: i64 = 114;

/// One data operation can span multiple iovecs, but a datagram stays one datagram.
struct Buffers {
    spans: Vec<(u64, usize)>,
    len: usize,
    name: u64,
    name_len: u64,
}

impl Buffers {
    fn parse(aspace: CapId, sc: LinuxSyscall, args: [u64; 6]) -> Result<Self, i32> {
        use LinuxSyscall::*;
        let [_, mut addr, mut count, _, mut name, mut name_len] = args;
        match sc {
            Read | Write | Readv | Writev => {
                name = 0;
                name_len = 0;
            }
            SendMsg | RecvMsg => {
                let mut hdr = [0u8; 32];
                sys::vm_read(aspace, addr, &mut hdr).map_err(|_| -EFAULT)?;
                name = u64::from_le_bytes(hdr[..8].try_into().unwrap());
                name_len = if sc == RecvMsg {
                    addr.checked_add(8).ok_or(-EFAULT)?
                } else {
                    u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as u64
                };
                addr = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
                count = u64::from_le_bytes(hdr[24..].try_into().unwrap());
            }
            _ => {}
        }
        let mut result = Self {
            spans: Vec::new(),
            len: 0,
            name,
            name_len,
        };
        if matches!(sc, Readv | Writev | SendMsg | RecvMsg) {
            if count > 64 {
                return Err(-EINVAL);
            }
            for i in 0..count {
                let mut iov = [0u8; 16];
                let ptr = addr.checked_add(16 * i).ok_or(-EFAULT)?;
                sys::vm_read(aspace, ptr, &mut iov).map_err(|_| -EFAULT)?;
                let va = u64::from_le_bytes(iov[..8].try_into().unwrap());
                let n = u64::from_le_bytes(iov[8..].try_into().unwrap()) as usize;
                result.spans.push((va, n));
                result.len = result.len.checked_add(n).ok_or(-EINVAL)?;
            }
        } else {
            result.spans.push((addr, count as usize));
            result.len = count as usize;
        }
        Ok(result)
    }

    fn transfer(&self, mut n: usize, mut f: impl FnMut(u64, core::ops::Range<usize>) -> bool) -> bool {
        let mut offset = 0;
        for &(addr, size) in &self.spans {
            if n == 0 {
                break;
            }
            let take = n.min(size);
            if take != 0 && !f(addr, offset..offset + take) {
                return false;
            }
            offset += take;
            n -= take;
        }
        n == 0
    }
}

fn parse_sockaddr_in(aspace: CapId, va: u64) -> Option<(u32, u16)> {
    let mut sa = [0u8; 16];
    sys::vm_read(aspace, va, &mut sa).ok()?;
    let port = u16::from_be_bytes([sa[2], sa[3]]);
    let ip = u32::from_be_bytes([sa[4], sa[5], sa[6], sa[7]]);
    Some((ip, port))
}

fn write_sockaddr_in(bsd: bool, aspace: CapId, addr_va: u64, len_va: u64, ip_be: u32, port: u16) -> i64 {
    if addr_va == 0 {
        return 0;
    }
    let mut len = [0; 4];
    if sys::vm_read(aspace, len_va, &mut len).is_err() {
        return -EFAULT as i64;
    }
    let n = (u32::from_le_bytes(len) as usize).min(16);
    let mut sa = [0u8; 16];
    sa[..2].copy_from_slice(&if bsd { [16, AF_INET as u8] } else { AF_INET.to_le_bytes() });
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&ip_be.to_be_bytes());
    if n != 0 && sys::vm_write(aspace, addr_va, &sa[..n]).is_err()
        || sys::vm_write(aspace, len_va, &16u32.to_le_bytes()).is_err()
    {
        return -EFAULT as i64;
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
    let [a0, a1, a2, a3, _, _] = args;
    let bsd = super::freebsd::active(st, pid);
    match sc {
        LinuxSyscall::Socket => {
            if a0 != AF_INET as u64 {
                return Some(-EAFNOSUPPORT);
            }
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
                    let mut meta = SocketMeta {
                        proto,
                        ..Default::default()
                    };
                    meta.options.nonblock = a1 as u32 & O_NONBLOCK != 0;
                    Some(st.install_socket(pid, sid, meta, cloexec) as i64)
                }
                Ok(r) => Some(r.words[0] as i64),
                Err(_) => Some(-EIO as i64),
            }
        }
        LinuxSyscall::SocketPair => {
            // Approximate local `AF_UNIX` `socketpair()` with a pipe pair (sufficient for one-way IPC in `git`/`cargo`/`perl`).
            let cloexec = (a1 as i32 & SOCK_CLOEXEC) != 0;
            Some(super::fs::create_linux_pipe(st, pid, aspace, a3, cloexec, false))
        }
        LinuxSyscall::Bind | LinuxSyscall::Connect => {
            let Some(sid) = super::wait::socket(st, pid, a0 as usize) else {
                return Some(-EBADF as i64);
            };
            if a2 < 16 {
                return Some(-EINVAL as i64);
            }
            let Some((ip, port)) = parse_sockaddr_in(aspace, a1) else {
                return Some(-EFAULT as i64);
            };
            let jid = st.procs.get(&pid).map_or(0, |p| p.jail_id);
            if sc == LinuxSyscall::Bind && !check_bind_port_allowed(port, st.proc_creds(pid)) {
                return Some(-EACCES as i64);
            }
            let proto = st.socket_meta.get(&sid).map_or(FILTER_PROTO_TCP, |m| m.proto);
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
            if sc == LinuxSyscall::Connect {
                if let Some(m) = st.socket_meta.get_mut(&sid) {
                    if proto == FILTER_PROTO_UDP {
                        m.peer_ip = ip;
                        m.peer_port = port;
                        return Some(0);
                    }
                    if m.options.connecting {
                        let rc = super::wait::connect_state(st, sid);
                        return Some(if rc == -EAGAIN as i64 { -EALREADY } else { rc });
                    }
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
            if sc == LinuxSyscall::Connect {
                let limit = st.socket_meta.get(&sid).map_or(0, |m| m.options.send_ns);
                if limit > 0 {
                    req.words[5] = sys::clock_ns().saturating_add(limit);
                }
            }
            let rc = crate::ipc_call_resilient(SLOT_NET_EP, &req).map_or(-EIO as i64, |r| r.words[0] as i64);
            if rc == 0 || rc == (-EAGAIN as i64) {
                let meta = st.socket_meta.entry(sid).or_insert(SocketMeta {
                    proto,
                    ..Default::default()
                });
                if sc == LinuxSyscall::Bind {
                    meta.local_port = port;
                } else {
                    meta.options.connecting = rc != 0;
                    meta.peer_ip = ip;
                    meta.peer_port = port;
                }
            }
            Some(rc)
        }
        LinuxSyscall::Listen => {
            let Some(sid) = super::wait::socket(st, pid, a0 as usize) else {
                return Some(-EBADF as i64);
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
            let flags = if sc == LinuxSyscall::Accept4 { a3 as u32 } else { 0 };
            if flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
                return Some(-EINVAL as i64);
            }
            let cloexec = flags & O_CLOEXEC != 0;
            let Some(sid) = super::wait::socket(st, pid, a0 as usize) else {
                return Some(-EBADF as i64);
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
                        if write_sockaddr_in(bsd, aspace, a1, a2, peer_ip, peer_port) != 0 {
                            st.close_net_socket(peer_sid);
                            return Some(-EFAULT as i64);
                        }
                        let mut options = st.socket_meta.get(&sid).map(|m| m.options).unwrap_or_default();
                        options.nonblock = flags & O_NONBLOCK != 0;
                        options.connecting = false;
                        let meta = SocketMeta {
                            proto: FILTER_PROTO_TCP,
                            local_port,
                            peer_ip,
                            peer_port,
                            options,
                        };
                        return Some(st.install_socket(pid, peer_sid, meta, cloexec) as i64);
                    }
                    Ok(r) => return Some(r.words[0] as i64),
                    Err(_) => return Some(-EIO as i64),
                }
            }
            Some(-EAGAIN as i64)
        }
        LinuxSyscall::Write | LinuxSyscall::Writev | LinuxSyscall::SendTo | LinuxSyscall::SendMsg => {
            let Some(sid) = super::wait::socket(st, pid, a0 as usize) else {
                return Some(-EBADF as i64);
            };
            let jid = st.procs.get(&pid).map_or(0, |p| p.jail_id);
            let meta = st.socket_meta.get(&sid).copied().unwrap_or_default();
            let buffers = match Buffers::parse(aspace, sc, args) {
                Ok(buffers) => buffers,
                Err(e) => return Some(e as i64),
            };
            if buffers.len == 0 && meta.proto == FILTER_PROTO_TCP {
                return Some(0);
            }
            let (ip, port) = if meta.proto == FILTER_PROTO_UDP && buffers.name != 0 {
                if buffers.name_len < 16 {
                    return Some(-EINVAL as i64);
                }
                let Some(peer) = parse_sockaddr_in(aspace, buffers.name) else {
                    return Some(-EFAULT as i64);
                };
                peer
            } else {
                (meta.peer_ip, meta.peer_port)
            };
            if ip != 0 && !st.jails.check_net_egress(jid, meta.proto, ip, port) {
                return Some(-EACCES as i64);
            }
            let mut len = buffers.len.min(IPC_SHM_MAX);
            if let Some(cap) = st.jails.net_max_chunk(jid) {
                len = len.min(cap);
            }
            if meta.proto == FILTER_PROTO_UDP && len < buffers.len {
                return Some(-EMSGSIZE as i64);
            }
            let mut buf = vec![0u8; len];
            if !buffers.transfer(len, |va, range| sys::vm_read(aspace, va, &mut buf[range]).is_ok()) {
                return Some(-EFAULT as i64);
            }
            st.write_shm_data(&buf);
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
            let sent =
                crate::ipc_call_resilient(SLOT_NET_EP, &req).map_or(-EIO as i64, |r| r.words[0] as i64);
            if sent > 0 && jid != 0 {
                if let Err(wait_ns) = st.jails.consume_net_bw(jid, sent as u64, true, sys::clock_ns()) {
                    st.pending_bw_delay_ns = st.pending_bw_delay_ns.max(wait_ns);
                }
            }
            Some(sent)
        }
        LinuxSyscall::Read | LinuxSyscall::Readv | LinuxSyscall::RecvFrom | LinuxSyscall::RecvMsg => {
            let Some(sid) = super::wait::socket(st, pid, a0 as usize) else {
                return Some(-EBADF as i64);
            };
            let jid = st.procs.get(&pid).map_or(0, |p| p.jail_id);
            let meta = st.socket_meta.get(&sid).copied().unwrap_or_default();
            let buffers = match Buffers::parse(aspace, sc, args) {
                Ok(buffers) => buffers,
                Err(e) => return Some(e as i64),
            };
            const MSG_PEEK: u64 = 2;
            let peek = match sc {
                LinuxSyscall::RecvMsg => a2 & MSG_PEEK != 0,
                LinuxSyscall::RecvFrom => a3 & MSG_PEEK != 0,
                _ => false,
            };
            let mut max_len = buffers.len.min(IPC_SHM_MAX);
            if max_len == 0 {
                return Some(0);
            }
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
                req.words[2] = if peek { MSG_PEEK } else { 0 };
                req.caps[0] = st.shm_data;
                req.cap_count = 1;
                match crate::ipc_call_resilient(SLOT_NET_EP, &req) {
                    Ok(r) if (r.words[0] as i64) >= 0 => {
                        let src_ip = r.words[1] as u32;
                        let src_port = r.words[2] as u16;
                        if meta.proto == FILTER_PROTO_UDP {
                            let connected =
                                meta.peer_ip == 0 || (src_ip == meta.peer_ip && src_port == meta.peer_port);
                            if !connected
                                || !st
                                    .jails
                                    .check_net_ingress(jid, FILTER_PROTO_UDP, src_ip, meta.local_port)
                            {
                                // A denied datagram must leave the queue even when the caller peeks.
                                if peek {
                                    req.words[2] = 0;
                                    let _ = crate::ipc_call_resilient(SLOT_NET_EP, &req);
                                }
                                continue;
                            }
                        }
                        let n = (r.words[0] as usize).min(max_len);
                        let bytes = st.read_shm_data(n);
                        if !buffers.transfer(n, |va, range| sys::vm_write(aspace, va, &bytes[range]).is_ok())
                            || write_sockaddr_in(bsd, aspace, buffers.name, buffers.name_len, src_ip, src_port)
                                != 0
                        {
                            return Some(-EFAULT as i64);
                        }
                        if !peek && n > 0 && jid != 0 {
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
        LinuxSyscall::GetSockName | LinuxSyscall::GetPeerName => {
            let sid = super::wait::socket(st, pid, a0 as usize);
            let (ip, port) = sid.and_then(|s| st.socket_meta.get(&s)).map_or((0, 0), |m| {
                if sc == LinuxSyscall::GetPeerName {
                    (m.peer_ip, m.peer_port)
                } else {
                    (0, m.local_port)
                }
            });
            Some(write_sockaddr_in(bsd, aspace, a1, a2, ip, port))
        }
        LinuxSyscall::SetSockOpt | LinuxSyscall::GetSockOpt => {
            Some(super::wait::option(st, pid, aspace, sc, args))
        }
        LinuxSyscall::Shutdown => Some(0),
        _ => None,
    }
}
