//! Linux ELF64 filesystem, file-descriptor, directory, symlink, and I/O syscalls.
//!
//! Resolves guest paths within the process's jail root via `resolve_in_jail_with_symlinks_opt`,
//! overlays synthetic `/proc/*`, `/etc/resolv.conf`, and `/dev/*` entries, and forwards
//! backing storage operations to `vfsd` in chunks up to `IPC_SHM_MAX` (64 KiB).
//!
//! Limitations: `poll`/`ppoll` perform a single non-blocking readiness check (yielding once
//! if nothing is ready rather than blocking until timeout); `select`, `epoll`, `eventfd`,
//! `chown`, `fallocate`, and `flock` are minimal stubs; extended attributes return
//! `-EOPNOTSUPP`; and `sendfile`/`copy_file_range` return `-ENOSYS`.

use crate::posix_auth::pack_owner;
use crate::posix_state::{
    FdKind, PendingPipeRead, Pipe, PosixState, IPC_SHM_MAX, MAX_FDS, MAX_PIPES, PIPE_BUF_CAP,
};
use crate::{serial_ep_for_tty, serial_vt_for_tty, SLOT_NET_EP};
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::CapId;
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::*;
use corgos_elf_posix::jail::DEFAULT_LINUX_JAIL_ROOT;
use corgos_elf_posix::linux_abi::*;
use libcorgo::sys;

const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;

fn synthetic_proc_content(st: &PosixState, pid: u32, virt_path: &str) -> Option<Vec<u8>> {
    let self_prefix = format!("/proc/{pid}/");
    let sub = virt_path
        .strip_prefix("/proc/self/")
        .or_else(|| virt_path.strip_prefix(&self_prefix));
    if let Some(sub) = sub {
        return match sub {
            "status" => {
                let ppid = st.procs.get(&pid).map_or(0, |p| p.ppid);
                let threads = st.threads.values().filter(|m| m.pid == pid).count().max(1);
                Some(
                    format!("Name:\tcorgos-guest\nPid:\t{pid}\nPPid:\t{ppid}\nThreads:\t{threads}\n")
                        .into_bytes(),
                )
            }
            "maps" => Some(b"00400000-00800000 r-xp 00000000 00:01 1 /bin/sh\n".to_vec()),
            "cmdline" => {
                let mut v = st
                    .procs
                    .get(&pid)
                    .map_or("/bin/sh", |p| p.exe_path.as_str())
                    .as_bytes()
                    .to_vec();
                v.push(0);
                Some(v)
            }
            _ => None,
        };
    }
    match virt_path {
        "/proc/cpuinfo" => {
            let mut s = String::new();
            for c in 0..st.cpu_count {
                if cfg!(target_arch = "aarch64") {
                    s.push_str(&format!(
                        "processor\t: {c}\nFeatures\t: fp asimd evtstrm crc32 atomics\nCPU architecture: 8\n\n"
                    ));
                } else {
                    let info = sys::sysinfo().unwrap_or_default();
                    if info.arch == corgos_abi::boot::ARCH_X86_64_V2 {
                        s.push_str(&format!(
                            "processor\t: {c}\nmodel name\t: CorgOS x86-64-v2\nflags\t\t: sse4_1 sse4_2 popcnt cx16\n\n"
                        ));
                    } else {
                        s.push_str(&format!(
                            "processor\t: {c}\nmodel name\t: CorgOS x86-64-v3\nflags\t\t: sse4_2 avx avx2 bmi1 bmi2\n\n"
                        ));
                    }
                }
            }
            Some(s.into_bytes())
        }
        "/proc/meminfo" => {
            let info = sys::sysinfo().unwrap_or_default();
            let tot = info.total_ram_bytes / 1024;
            let free = info.free_ram_bytes / 1024;
            Some(
                format!("MemTotal: {tot} kB\nMemFree: {free} kB\nMemAvailable: {free} kB\n")
                    .into_bytes(),
            )
        }
        "/proc/stat" => {
            let mut s = String::from("cpu  100 0 50 1000 0 0 0 0 0 0\n");
            for c in 0..st.cpu_count {
                s.push_str(&format!("cpu{c} 25 0 12 250 0 0 0 0 0 0\n"));
            }
            Some(s.into_bytes())
        }
        "/proc/sys/kernel/osrelease" => Some(b"6.8.0-corgos\n".to_vec()),
        "/proc/sys/kernel/hostname" => Some(format!("{}\n", st.hostname).into_bytes()),
        "/proc/net/corgos" => {
            let req = IpcMsg {
                tag: PosixOp::NetInfo as u64,
                ..IpcMsg::default()
            };
            let rep = crate::ipc_call_resilient(SLOT_NET_EP, &req).unwrap_or_default();
            let ip = (rep.words[0] as u32).to_be_bytes();
            let gw = (rep.words[5] as u32).to_be_bytes();
            let dns = ((rep.words[5] >> 32) as u32).to_be_bytes();
            let dhcp = (rep.words[4] & 2) != 0;
            Some(
                format!(
                    "ip: {}.{}.{}.{}\ngateway: {}.{}.{}.{}\ndns: {}.{}.{}.{}\ndhcp: {}\nrx_packets: {}\ntx_packets: {}\n",
                    ip[0], ip[1], ip[2], ip[3],
                    gw[0], gw[1], gw[2], gw[3],
                    dns[0], dns[1], dns[2], dns[3],
                    dhcp, rep.words[1], rep.words[2]
                )
                .into_bytes(),
            )
        }
        "/etc/resolv.conf" => {
            let req = IpcMsg {
                tag: PosixOp::NetInfo as u64,
                ..IpcMsg::default()
            };
            let rep = crate::ipc_call_resilient(SLOT_NET_EP, &req).unwrap_or_default();
            let dns = ((rep.words[5] >> 32) as u32).to_be_bytes();
            let d = if dns == [0, 0, 0, 0] { [10, 0, 2, 3] } else { dns };
            Some(format!("nameserver {}.{}.{}.{}\n", d[0], d[1], d[2], d[3]).into_bytes())
        }
        _ => None,
    }
}

fn synthetic_readlink(st: &PosixState, pid: u32, virt_path: &str) -> Option<String> {
    let self_exe = format!("/proc/{pid}/exe");
    let self_cwd = format!("/proc/{pid}/cwd");
    if virt_path == "/proc/self/exe" || virt_path == self_exe {
        return Some(
            st.procs
                .get(&pid)
                .map_or_else(|| String::from("/bin/sh"), |p| p.exe_path.clone()),
        );
    }
    if virt_path == "/proc/self/cwd" || virt_path == self_cwd {
        return Some(
            st.procs
                .get(&pid)
                .map_or_else(|| String::from("/"), |p| p.cwd.clone()),
        );
    }
    let fd_prefix = format!("/proc/{pid}/fd/");
    let fd_str = virt_path
        .strip_prefix("/proc/self/fd/")
        .or_else(|| virt_path.strip_prefix(&fd_prefix))?;
    let fd_num = fd_str.parse::<usize>().ok()?;
    let proc = st.procs.get(&pid)?;
    let jr = proc.jail_root.as_deref().unwrap_or(DEFAULT_LINUX_JAIL_ROOT);
    match proc.fds.get(fd_num).and_then(|s| s.as_ref())? {
        FdKind::VfsFile(fid) => {
            let path = st.open_files.get(fid).map_or("/", |f| f.path.as_str());
            let virt = path.strip_prefix(jr).unwrap_or("/");
            Some(if virt.is_empty() {
                String::from("/")
            } else {
                String::from(virt)
            })
        }
        FdKind::SerialTty(_) => Some(String::from("/dev/tty")),
        FdKind::NullDev => Some(String::from("/dev/null")),
        FdKind::ZeroDev => Some(String::from("/dev/zero")),
        FdKind::RandomDev => Some(String::from("/dev/urandom")),
        _ => Some(format!("pipe:[{fd_num}]")),
    }
}

fn fill_random(buf: &mut [u8], seed: u64) {
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    for b in buf.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
}

pub fn handle_linux_read(
    st: &mut PosixState,
    pid: u32,
    aspace: CapId,
    fd: usize,
    dst_va: u64,
    max_len: usize,
    reply_cap: CapId,
) -> Option<i64> {
    let max_len = max_len.min(IPC_SHM_MAX);
    let kind = st
        .procs
        .get(&pid)
        .and_then(|p| p.fds.get(fd))
        .and_then(|s| s.clone());
    match kind {
        Some(FdKind::VfsFile(fid)) => match st.vfs_file_read(fid, None, max_len) {
            Ok(bytes) => {
                if !bytes.is_empty() && sys::vm_write(aspace, dst_va, &bytes).is_err() {
                    Some(-EFAULT as i64)
                } else {
                    Some(bytes.len() as i64)
                }
            }
            Err(e) => Some(e as i64),
        },
        Some(FdKind::VirtualFile { content, offset }) => {
            let take = content.len().saturating_sub(offset).min(max_len);
            if take > 0 && sys::vm_write(aspace, dst_va, &content[offset..offset + take]).is_err() {
                return Some(-EFAULT as i64);
            }
            if let Some(p) = st.procs.get_mut(&pid) {
                p.fds[fd] = Some(FdKind::VirtualFile {
                    content,
                    offset: offset + take,
                });
            }
            Some(take as i64)
        }
        Some(FdKind::PipeRead(pipe_id)) => {
            let (is_nonblock, has_pending_chld) = st.procs.get(&pid).map_or((false, false), |p| {
                (
                    p.fd_nonblock.get(fd).copied().unwrap_or(false),
                    p.sigchld_handled && (p.pending_signals & (1u64 << (SIGCHLD as u32))) != 0,
                )
            });
            let Some(pipe) = st.pipes.get_mut(&pipe_id) else {
                return Some(-EBADF as i64);
            };
            if !pipe.buf.is_empty() || pipe.writers == 0 {
                let take = max_len.min(pipe.buf.len());
                let mut tmp = vec![0u8; take];
                let got = pipe.pop_into_slice(&mut tmp);
                if got > 0 && sys::vm_write(aspace, dst_va, &tmp[..got]).is_err() {
                    return Some(-EFAULT as i64);
                }
                Some(got as i64)
            } else if is_nonblock {
                Some(-EAGAIN as i64)
            } else if has_pending_chld {
                if let Some(p) = st.procs.get_mut(&pid) {
                    p.pending_signals &= !(1u64 << (SIGCHLD as u32));
                }
                Some(-EINTR as i64)
            } else {
                pipe.waiting_reads.push_back(PendingPipeRead {
                    pid,
                    reply_cap,
                    shm_cap: 0,
                    max_len,
                    linux_dst: Some((aspace, dst_va)),
                });
                None
            }
        }
        Some(FdKind::Socket(sid)) => {
            let jid = st.procs.get(&pid).map_or(0, |p| p.jail_id);
            let meta = st.socket_meta.get(&sid).copied().unwrap_or_default();
            let eff_max = st
                .jails
                .net_max_chunk(jid)
                .map_or(max_len, |c| max_len.min(c));
            for _ in 0..16 {
                let mut req = IpcMsg {
                    tag: PosixOp::RecvFrom as u64,
                    ..IpcMsg::default()
                };
                req.words[0] = sid as u64;
                req.words[1] = eff_max as u64;
                req.words[2] = 0;
                req.caps[0] = st.shm_data;
                req.cap_count = 1;
                match crate::ipc_call_resilient(SLOT_NET_EP, &req) {
                    Ok(r) if (r.words[0] as i64) >= 0 => {
                        let src_ip = r.words[1] as u32;
                        if jid != 0
                            && meta.proto == corgos_abi::jail::FILTER_PROTO_UDP
                            && !st.jails.check_net_ingress(
                                jid,
                                corgos_abi::jail::FILTER_PROTO_UDP,
                                src_ip,
                                meta.local_port,
                            )
                        {
                            continue;
                        }
                        let n = (r.words[0] as usize).min(eff_max);
                        let bytes = st.read_shm_data(n);
                        if n > 0 && sys::vm_write(aspace, dst_va, bytes).is_err() {
                            return Some(-EFAULT as i64);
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
        Some(FdKind::ZeroDev) => {
            let zeroes = vec![0u8; max_len];
            if sys::vm_write(aspace, dst_va, &zeroes).is_ok() {
                Some(max_len as i64)
            } else {
                Some(-EFAULT as i64)
            }
        }
        Some(FdKind::RandomDev) => {
            let mut out = vec![0u8; max_len];
            fill_random(&mut out, sys::clock_ns() ^ (pid as u64));
            if sys::vm_write(aspace, dst_va, &out).is_ok() {
                Some(max_len as i64)
            } else {
                Some(-EFAULT as i64)
            }
        }
        Some(FdKind::NullDev) => Some(0),
        Some(FdKind::SerialTty(tty)) => {
            let tty_len = max_len.min(4096);
            let mut req = IpcMsg {
                tag: PosixOp::SerialRead as u64,
                ..IpcMsg::default()
            };
            req.words[0] = tty_len as u64;
            req.words[1] = 1;
            req.words[2] = serial_vt_for_tty(tty) as u64;
            req.caps[0] = st.shm_data;
            req.cap_count = 1;
            match crate::ipc_call_resilient(serial_ep_for_tty(tty), &req) {
                Ok(r) if (r.words[0] as i64) > 0 => {
                    let n = (r.words[0] as usize).min(tty_len);
                    let bytes = st.read_shm_data(n);
                    if sys::vm_write(aspace, dst_va, bytes).is_ok() {
                        Some(n as i64)
                    } else {
                        Some(-EFAULT as i64)
                    }
                }
                _ => Some(0),
            }
        }
        None | Some(FdKind::PipeWrite(_)) => Some(-EBADF as i64),
    }
}

fn stat_fd_kind(st: &PosixState, kind: &FdKind) -> Result<PosixStat, i32> {
    match kind {
        FdKind::VfsFile(fid) => st.vfs_file_stat(*fid),
        FdKind::VirtualFile { content, .. } => Ok(PosixStat {
            st_dev: 3,
            st_ino: 100,
            st_mode: S_IFREG | 0o444,
            st_nlink: 1,
            st_size: content.len() as i64,
            st_blksize: 4096,
            ..PosixStat::default()
        }),
        FdKind::PipeRead(id) | FdKind::PipeWrite(id) => Ok(PosixStat {
            st_dev: 4,
            st_ino: *id as u64,
            st_mode: S_IFIFO | 0o600,
            st_nlink: 1,
            st_blksize: 4096,
            ..PosixStat::default()
        }),
        FdKind::Socket(sid) => Ok(PosixStat {
            st_dev: 5,
            st_ino: *sid as u64,
            st_mode: S_IFSOCK | 0o666,
            st_nlink: 1,
            st_blksize: 4096,
            ..PosixStat::default()
        }),
        FdKind::NullDev => Ok(PosixStat {
            st_dev: 2,
            st_ino: 1,
            st_rdev: (1 << 8) | 3,
            st_mode: S_IFCHR | 0o666,
            st_nlink: 1,
            st_blksize: 4096,
            ..PosixStat::default()
        }),
        FdKind::ZeroDev => Ok(PosixStat {
            st_dev: 2,
            st_ino: 2,
            st_rdev: (1 << 8) | 5,
            st_mode: S_IFCHR | 0o666,
            st_nlink: 1,
            st_blksize: 4096,
            ..PosixStat::default()
        }),
        FdKind::RandomDev => Ok(PosixStat {
            st_dev: 2,
            st_ino: 3,
            st_rdev: (1 << 8) | 9,
            st_mode: S_IFCHR | 0o666,
            st_nlink: 1,
            st_blksize: 4096,
            ..PosixStat::default()
        }),
        FdKind::SerialTty(_) => Ok(PosixStat {
            st_dev: 2,
            st_ino: 4,
            st_rdev: 5 << 8,
            st_mode: S_IFCHR | 0o666,
            st_nlink: 1,
            st_blksize: 4096,
            ..PosixStat::default()
        }),
    }
}

fn stat_virt_or_host(
    st: &mut PosixState,
    pid: u32,
    dirfd: i32,
    raw: &str,
    flags: u32,
) -> Result<PosixStat, i32> {
    if (flags & AT_EMPTY_PATH) != 0 && raw.is_empty() {
        let kind = st
            .procs
            .get(&pid)
            .and_then(|p| p.fds.get(dirfd as usize))
            .and_then(|s| s.clone())
            .ok_or(-EBADF)?;
        return stat_fd_kind(st, &kind);
    }
    let nofollow = (flags & AT_SYMLINK_NOFOLLOW) != 0;
    let (host_path, virt_path) = st.resolve_linux_at(pid, dirfd, raw, !nofollow)?;
    match virt_path.as_str() {
        "/dev/null" => return stat_fd_kind(st, &FdKind::NullDev),
        "/dev/zero" => return stat_fd_kind(st, &FdKind::ZeroDev),
        "/dev/urandom" | "/dev/random" => return stat_fd_kind(st, &FdKind::RandomDev),
        "/dev/tty" | "/dev/ttyS0" | "/dev/console" => return stat_fd_kind(st, &FdKind::SerialTty(0)),
        "/dev/ttyS1" => return stat_fd_kind(st, &FdKind::SerialTty(1)),
        _ => {}
    }
    if virt_path == "/proc" || virt_path == "/proc/self" || virt_path == "/dev" {
        return Ok(PosixStat {
            st_dev: 3,
            st_ino: 1,
            st_mode: S_IFDIR | 0o555,
            st_nlink: 2,
            st_blksize: 4096,
            ..PosixStat::default()
        });
    }
    if synthetic_readlink(st, pid, &virt_path).is_some() {
        return Ok(PosixStat {
            st_mode: if nofollow { S_IFLNK | 0o777 } else { S_IFREG | 0o755 },
            st_nlink: 1,
            st_blksize: 4096,
            ..PosixStat::default()
        });
    }
    if let Some(content) = synthetic_proc_content(st, pid, &virt_path) {
        return Ok(PosixStat {
            st_mode: S_IFREG | 0o444,
            st_nlink: 1,
            st_size: content.len() as i64,
            st_blksize: 4096,
            ..PosixStat::default()
        });
    }
    st.check_stat_perm(pid, &host_path, !nofollow)?;
    let op = if nofollow { PosixOp::Lstat } else { PosixOp::Stat };
    match st.vfs_call(op, &host_path, 0, 0) {
        Ok(r) if (r.words[0] as i64) >= 0 => Ok(st.read_shm_stat()),
        Ok(r) => Err(r.words[0] as i64 as i32),
        Err(e) => Err(e),
    }
}

pub fn handle_linux_io_and_fds(
    st: &mut PosixState,
    pid: u32,
    aspace: CapId,
    sc: LinuxSyscall,
    args: [u64; 6],
) -> Option<i64> {
    let [a0, a1, a2, a3, _, _] = args;
    match sc {
        LinuxSyscall::Write => {
            let len = (a2 as usize).min(IPC_SHM_MAX);
            let mut buf = vec![0u8; len];
            if aspace != 0 && sys::vm_read(aspace, a1, &mut buf).is_ok() {
                Some(st.write_fd_bytes(pid, a0 as usize, &buf))
            } else {
                Some(-EFAULT as i64)
            }
        }
        LinuxSyscall::Writev => {
            let iovcnt = (a2 as usize).min(64);
            let mut total = 0i64;
            for i in 0..iovcnt {
                let mut iov = [0u8; 16];
                if sys::vm_read(aspace, a1 + (i * 16) as u64, &mut iov).is_err() {
                    break;
                }
                let base = u64::from_le_bytes(iov[0..8].try_into().unwrap());
                let len = u64::from_le_bytes(iov[8..16].try_into().unwrap()) as usize;
                let mut off = 0usize;
                while off < len {
                    let chunk = (len - off).min(IPC_SHM_MAX);
                    let mut buf = vec![0u8; chunk];
                    if sys::vm_read(aspace, base + off as u64, &mut buf).is_err() {
                        return Some(if total > 0 { total } else { -EFAULT as i64 });
                    }
                    let w = st.write_fd_bytes(pid, a0 as usize, &buf);
                    if w <= 0 {
                        return Some(if total > 0 { total } else { w });
                    }
                    total += w;
                    off += w as usize;
                }
            }
            Some(total)
        }
        LinuxSyscall::Readv => {
            let iovcnt = (a2 as usize).min(64);
            let mut total = 0i64;
            for i in 0..iovcnt {
                let mut iov = [0u8; 16];
                if sys::vm_read(aspace, a1 + (i * 16) as u64, &mut iov).is_err() {
                    break;
                }
                let base = u64::from_le_bytes(iov[0..8].try_into().unwrap());
                let len = (u64::from_le_bytes(iov[8..16].try_into().unwrap()) as usize)
                    .min(IPC_SHM_MAX);
                if len == 0 {
                    continue;
                }
                let kind = st
                    .procs
                    .get(&pid)
                    .and_then(|p| p.fds.get(a0 as usize))
                    .and_then(|s| s.clone());
                match kind {
                    Some(FdKind::VfsFile(fid)) => match st.vfs_file_read(fid, None, len) {
                        Ok(bytes) if !bytes.is_empty() => {
                            if sys::vm_write(aspace, base, &bytes).is_err() {
                                return Some(-EFAULT as i64);
                            }
                            let n = bytes.len();
                            total += n as i64;
                            if n < len {
                                break;
                            }
                        }
                        _ => break,
                    },
                    _ => break,
                }
            }
            Some(total)
        }
        LinuxSyscall::Pread64 => {
            let fd = a0 as usize;
            let max_len = (a2 as usize).min(IPC_SHM_MAX);
            let off = a3;
            let kind = st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(fd))
                .and_then(|s| s.clone());
            match kind {
                Some(FdKind::VfsFile(fid)) => {
                    match st.vfs_file_read(fid, Some(off as usize), max_len) {
                        Ok(bytes) => {
                            if !bytes.is_empty() && sys::vm_write(aspace, a1, &bytes).is_err() {
                                Some(-EFAULT as i64)
                            } else {
                                Some(bytes.len() as i64)
                            }
                        }
                        Err(e) => Some(e as i64),
                    }
                }
                Some(FdKind::VirtualFile { content, .. }) => {
                    let o = off as usize;
                    let take = content.len().saturating_sub(o).min(max_len);
                    if take > 0 && sys::vm_write(aspace, a1, &content[o..o + take]).is_err() {
                        Some(-EFAULT as i64)
                    } else {
                        Some(take as i64)
                    }
                }
                _ => Some(-EBADF as i64),
            }
        }
        LinuxSyscall::Pwrite64 => {
            let fd = a0 as usize;
            let len = (a2 as usize).min(IPC_SHM_MAX);
            let off = a3;
            let kind = st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(fd))
                .and_then(|s| s.clone());
            match kind {
                Some(FdKind::VfsFile(fid)) => {
                    let mut buf = vec![0u8; len];
                    if len > 0 && sys::vm_read(aspace, a1, &mut buf).is_err() {
                        return Some(-EFAULT as i64);
                    }
                    Some(st.vfs_file_write(fid, Some(off as usize), &buf))
                }
                _ => Some(-EBADF as i64),
            }
        }
        LinuxSyscall::Pipe | LinuxSyscall::Pipe2 => {
            let cloexec = sc == LinuxSyscall::Pipe2 && (a1 as u32 & O_CLOEXEC) != 0;
            let nonblock = sc == LinuxSyscall::Pipe2 && (a1 as u32 & O_NONBLOCK) != 0;
            if st.pipes.len() >= MAX_PIPES {
                return Some(-EMFILE as i64);
            }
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
                (Ok(rfd), Ok(wfd)) => {
                    if nonblock {
                        proc.fd_nonblock[rfd as usize] = true;
                        proc.fd_nonblock[wfd as usize] = true;
                    }
                    let mut pair = [0u8; 8];
                    pair[0..4].copy_from_slice(&rfd.to_le_bytes());
                    pair[4..8].copy_from_slice(&wfd.to_le_bytes());
                    if sys::vm_write(aspace, a0, &pair).is_ok() {
                        Some(0)
                    } else {
                        Some(-EFAULT as i64)
                    }
                }
                _ => Some(-EMFILE as i64),
            }
        }
        LinuxSyscall::Dup | LinuxSyscall::Dup2 | LinuxSyscall::Dup3 => {
            let cloexec = sc == LinuxSyscall::Dup3 && (a2 as u32 & O_CLOEXEC) != 0;
            let dup_kind = st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(a0 as usize))
                .and_then(|s| s.clone());
            let Some(k) = dup_kind else {
                return Some(-EBADF as i64);
            };
            if sc == LinuxSyscall::Dup2 && a0 == a1 {
                return Some(a1 as i64);
            }
            if sc == LinuxSyscall::Dup3 && a0 == a1 {
                return Some(-EINVAL as i64);
            }
            st.dup_fd_kind(&k);
            if sc == LinuxSyscall::Dup {
                Some(
                    st.procs
                        .get_mut(&pid)
                        .unwrap()
                        .alloc_fd_with_cloexec(k, false)
                        .unwrap_or(-EMFILE) as i64,
                )
            } else {
                let newfd = a1 as usize;
                if newfd >= MAX_FDS {
                    st.close_fd_kind(k);
                    Some(-EBADF as i64)
                } else {
                    let proc = st.procs.get_mut(&pid).unwrap();
                    let prev = proc.fds[newfd].replace(k);
                    proc.fd_cloexec[newfd] = cloexec;
                    if let Some(pk) = prev {
                        st.close_fd_kind(pk);
                    }
                    Some(newfd as i64)
                }
            }
        }
        LinuxSyscall::Close => {
            let old = st.procs.get_mut(&pid).and_then(|p| {
                let idx = a0 as usize;
                if idx < p.fd_cloexec.len() {
                    p.fd_cloexec[idx] = false;
                }
                p.fds.get_mut(idx).and_then(|s| s.take())
            });
            match old {
                Some(k) => {
                    st.close_fd_kind(k);
                    Some(0)
                }
                None => Some(-EBADF as i64),
            }
        }
        LinuxSyscall::CloseRange => {
            let first = (a0 as usize).min(MAX_FDS);
            let last = (a1 as usize).min(MAX_FDS.saturating_sub(1));
            let mut to_close = Vec::new();
            if let Some(proc) = st.procs.get_mut(&pid) {
                for idx in first..=last {
                    proc.fd_cloexec[idx] = false;
                    if let Some(k) = proc.fds[idx].take() {
                        to_close.push(k);
                    }
                }
            }
            for k in to_close {
                st.close_fd_kind(k);
            }
            Some(0)
        }
        LinuxSyscall::Fcntl => {
            let fd = a0 as usize;
            let exists = st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(fd))
                .is_some_and(|s| s.is_some());
            if !exists {
                return Some(-EBADF as i64);
            }
            match a1 {
                F_GETFD => {
                    let c = st.procs.get(&pid).is_some_and(|p| p.fd_cloexec[fd]);
                    Some(if c { 1 } else { 0 })
                }
                F_SETFD => {
                    if let Some(p) = st.procs.get_mut(&pid) {
                        p.fd_cloexec[fd] = (a2 & 1) != 0;
                    }
                    Some(0)
                }
                F_GETFL => {
                    let nb = st
                        .procs
                        .get(&pid)
                        .is_some_and(|p| p.fd_nonblock.get(fd).copied().unwrap_or(false));
                    let base = match st.procs.get(&pid).and_then(|p| p.fds[fd].as_ref()) {
                        Some(FdKind::VfsFile(fid)) => {
                            st.open_files.get(fid).map_or(O_RDWR, |f| f.flags)
                        }
                        _ => O_RDWR,
                    };
                    Some((base | if nb { O_NONBLOCK } else { 0 }) as i64)
                }
                F_SETFL => {
                    let vfs_fid = match st.procs.get(&pid).and_then(|p| p.fds[fd].as_ref()) {
                        Some(FdKind::VfsFile(fid)) => Some(*fid),
                        _ => None,
                    };
                    if let Some(fid) = vfs_fid {
                        if let Some(f) = st.open_files.get_mut(&fid) {
                            f.flags = (f.flags & 3) | ((a2 as u32) & (O_APPEND | O_NONBLOCK));
                        }
                    }
                    if let Some(p) = st.procs.get_mut(&pid) {
                        if fd < p.fd_nonblock.len() {
                            p.fd_nonblock[fd] = (a2 as u32 & O_NONBLOCK) != 0;
                        }
                    }
                    Some(0)
                }
                F_DUPFD | F_DUPFD_CLOEXEC => {
                    let min_fd = (a2 as usize).min(MAX_FDS);
                    let cloexec = a1 == F_DUPFD_CLOEXEC;
                    let kind = st.procs.get(&pid).and_then(|p| p.fds[fd].clone()).unwrap();
                    st.dup_fd_kind(&kind);
                    if let Some(proc) = st.procs.get_mut(&pid) {
                        for idx in min_fd..MAX_FDS {
                            if proc.fds[idx].is_none() {
                                proc.fds[idx] = Some(kind);
                                proc.fd_cloexec[idx] = cloexec;
                                return Some(idx as i64);
                            }
                        }
                    }
                    st.close_fd_kind(kind);
                    Some(-EMFILE as i64)
                }
                _ => Some(0),
            }
        }
        LinuxSyscall::Lseek => {
            let fd = a0 as usize;
            let delta = a1 as i64;
            let whence = a2 as i32;
            let kind = st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(fd))
                .and_then(|s| s.clone());
            match kind {
                Some(FdKind::VfsFile(fid)) => Some(st.vfs_file_lseek(fid, delta, whence)),
                Some(FdKind::VirtualFile { content, offset }) => {
                    let base: i64 = match whence {
                        SEEK_SET => 0,
                        SEEK_CUR => offset as i64,
                        SEEK_END => content.len() as i64,
                        _ => -1,
                    };
                    if base < 0 || base + delta < 0 {
                        Some(-EINVAL as i64)
                    } else {
                        let new_off = (base + delta) as usize;
                        st.procs.get_mut(&pid).unwrap().fds[fd] = Some(FdKind::VirtualFile {
                            content,
                            offset: new_off,
                        });
                        Some(new_off as i64)
                    }
                }
                Some(_) => Some(-ESPIPE as i64),
                None => Some(-EBADF as i64),
            }
        }
        LinuxSyscall::Ioctl => {
            let fd = a0 as usize;
            let kind = st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(fd))
                .and_then(|s| s.clone());
            match (kind, a1) {
                (Some(FdKind::SerialTty(_)), 0x5413) => {
                    // `TIOCGWINSZ`: fixed 25 rows x 80 cols window size.
                    let ws: [u16; 4] = [25, 80, 0, 0];
                    let mut b = [0u8; 8];
                    for (i, w) in ws.iter().enumerate() {
                        b[i * 2..i * 2 + 2].copy_from_slice(&w.to_le_bytes());
                    }
                    let _ = sys::vm_write(aspace, a2, &b);
                    Some(0)
                }
                (Some(FdKind::SerialTty(_)), 0x5401) => {
                    // `TCGETS`: raw Linux kernel `struct termios` is 36 bytes (4 * u32 + u8 + [u8; 19]).
                    let _ = sys::vm_write(aspace, a2, &[0u8; 36]);
                    Some(0)
                }
                (Some(FdKind::SerialTty(_)), 0x5402..=0x5404 | 0x540F | 0x5410) => Some(0),
                (Some(_), 0x5421) => {
                    // `FIONBIO`: toggle non-blocking mode on an FD (used by Rust `std::process` pipes).
                    let mut val = [0u8; 4];
                    let nb = sys::vm_read(aspace, a2, &mut val).is_ok()
                        && i32::from_le_bytes(val) != 0;
                    if let Some(p) = st.procs.get_mut(&pid) {
                        if fd < p.fd_nonblock.len() {
                            p.fd_nonblock[fd] = nb;
                        }
                    }
                    Some(0)
                }
                (Some(_), 0x5450) => {
                    // `FIONCLEX`: clear close-on-exec flag.
                    if let Some(p) = st.procs.get_mut(&pid) {
                        if fd < p.fd_cloexec.len() {
                            p.fd_cloexec[fd] = false;
                        }
                    }
                    Some(0)
                }
                (Some(_), 0x5451) => {
                    // `FIOCLEX`: set close-on-exec flag.
                    if let Some(p) = st.procs.get_mut(&pid) {
                        if fd < p.fd_cloexec.len() {
                            p.fd_cloexec[fd] = true;
                        }
                    }
                    Some(0)
                }
                (Some(FdKind::PipeRead(id)), 0x541B) => {
                    // `FIONREAD`: readable byte count currently buffered in the pipe.
                    let avail = st.pipes.get(&id).map_or(0i32, |p| p.buf.len() as i32);
                    let _ = sys::vm_write(aspace, a2, &avail.to_le_bytes());
                    Some(0)
                }
                (None, _) => Some(-EBADF as i64),
                _ => Some(-ENOTTY as i64),
            }
        }
        LinuxSyscall::Poll | LinuxSyscall::PPoll => {
            let nfds = (a1 as usize).min(64);
            let mut raw = vec![0u8; nfds * 8];
            if nfds > 0 && sys::vm_read(aspace, a0, &mut raw).is_err() {
                return Some(-EFAULT as i64);
            }
            let mut ready = 0i64;
            for i in 0..nfds {
                let fd = i32::from_le_bytes(raw[i * 8..i * 8 + 4].try_into().unwrap());
                let events = i16::from_le_bytes(raw[i * 8 + 4..i * 8 + 6].try_into().unwrap());
                let kind = if fd >= 0 {
                    st.procs
                        .get(&pid)
                        .and_then(|p| p.fds.get(fd as usize))
                        .and_then(|s| s.clone())
                } else {
                    None
                };
                let avail: i16 = match kind {
                    None => POLLNVAL,
                    Some(
                        FdKind::VfsFile(_)
                        | FdKind::VirtualFile { .. }
                        | FdKind::NullDev
                        | FdKind::ZeroDev
                        | FdKind::RandomDev,
                    ) => POLLIN | POLLOUT,
                    Some(FdKind::PipeRead(id)) => st.pipes.get(&id).map_or(POLLHUP, |p| {
                        let mut e = 0;
                        if !p.buf.is_empty() {
                            e |= POLLIN;
                        }
                        if p.writers == 0 {
                            e |= POLLHUP;
                        }
                        e
                    }),
                    Some(FdKind::PipeWrite(id)) => st.pipes.get(&id).map_or(POLLERR, |p| {
                        if p.readers == 0 {
                            POLLERR
                        } else if p.buf.len() < PIPE_BUF_CAP {
                            POLLOUT
                        } else {
                            0
                        }
                    }),
                    Some(FdKind::SerialTty(_)) => POLLIN | POLLOUT,
                    Some(FdKind::Socket(sid)) => {
                        let mut req = IpcMsg {
                            tag: PosixOp::Poll as u64,
                            ..IpcMsg::default()
                        };
                        req.words[0] = sid as u64;
                        crate::ipc_call_resilient(SLOT_NET_EP, &req).map_or(POLLOUT, |r| r.words[0] as i16)
                    }
                };
                let revents = avail & (events | POLLERR | POLLHUP | POLLNVAL);
                raw[i * 8 + 6..i * 8 + 8].copy_from_slice(&revents.to_le_bytes());
                if revents != 0 {
                    ready += 1;
                }
            }
            if nfds > 0 {
                let _ = sys::vm_write(aspace, a0, &raw);
            }
            if ready == 0 {
                sys::thread_yield();
            }
            Some(ready)
        }
        LinuxSyscall::Select | LinuxSyscall::PSelect6 => {
            if let Some(p) = st.procs.get_mut(&pid) {
                if p.sigchld_handled && (p.pending_signals & (1u64 << (SIGCHLD as u32))) != 0 {
                    p.pending_signals &= !(1u64 << (SIGCHLD as u32));
                    return Some(-EINTR as i64);
                }
            }
            Some(1)
        }
        LinuxSyscall::EpollCreate1 | LinuxSyscall::EventFd2 => Some(
            st.procs
                .get_mut(&pid)
                .unwrap()
                .alloc_fd(FdKind::NullDev)
                .unwrap_or(-EMFILE) as i64,
        ),
        LinuxSyscall::EpollCtl | LinuxSyscall::EpollPwait => Some(0),
        LinuxSyscall::Splice => Some(-EINVAL as i64),
        LinuxSyscall::Sendfile | LinuxSyscall::CopyFileRange => Some(-ENOSYS as i64),
        _ => None,
    }
}

pub fn handle_linux_path_ops(
    st: &mut PosixState,
    arch: LinuxArch,
    pid: u32,
    aspace: CapId,
    sc: LinuxSyscall,
    args: [u64; 6],
) -> Option<i64> {
    let [a0, a1, a2, a3, a4, _] = args;
    match sc {
        LinuxSyscall::Open | LinuxSyscall::OpenAt => {
            let (dirfd, path_va, flags, mode) = if sc == LinuxSyscall::Open {
                (AT_FDCWD, a0, a1 as u32, a2 as u32)
            } else {
                (a0 as i32, a1, a2 as u32, a3 as u32)
            };
            let cloexec = (flags & O_CLOEXEC) != 0;
            let raw = st.read_remote_cstr(aspace, path_va);
            match st.resolve_linux_at(pid, dirfd, &raw, true) {
                Err(e) => Some(e as i64),
                Ok((host_path, virt_path)) => {
                    if let Some(content) = synthetic_proc_content(st, pid, &virt_path) {
                        return Some(
                            st.procs
                                .get_mut(&pid)
                                .unwrap()
                                .alloc_fd_with_cloexec(
                                    FdKind::VirtualFile { content, offset: 0 },
                                    cloexec,
                                )
                                .unwrap_or(-EMFILE) as i64,
                        );
                    }
                    match virt_path.as_str() {
                        "/dev/tty" | "/dev/ttyS0" | "/dev/console" => Some(
                            st.procs
                                .get_mut(&pid)
                                .unwrap()
                                .alloc_fd_with_cloexec(FdKind::SerialTty(0), cloexec)
                                .unwrap_or(-EMFILE) as i64,
                        ),
                        "/dev/ttyS1" => Some(
                            st.procs
                                .get_mut(&pid)
                                .unwrap()
                                .alloc_fd_with_cloexec(FdKind::SerialTty(1), cloexec)
                                .unwrap_or(-EMFILE) as i64,
                        ),
                        "/dev/null" => Some(
                            st.procs
                                .get_mut(&pid)
                                .unwrap()
                                .alloc_fd_with_cloexec(FdKind::NullDev, cloexec)
                                .unwrap_or(-EMFILE) as i64,
                        ),
                        "/dev/zero" => Some(
                            st.procs
                                .get_mut(&pid)
                                .unwrap()
                                .alloc_fd_with_cloexec(FdKind::ZeroDev, cloexec)
                                .unwrap_or(-EMFILE) as i64,
                        ),
                        "/dev/urandom" | "/dev/random" => Some(
                            st.procs
                                .get_mut(&pid)
                                .unwrap()
                                .alloc_fd_with_cloexec(FdKind::RandomDev, cloexec)
                                .unwrap_or(-EMFILE) as i64,
                        ),
                        _ => {
                            let eff_host_path = match st.check_open_perm(pid, &host_path, flags) {
                                Ok(p) => p,
                                Err(e) => return Some(e as i64),
                            };
                            if (flags & linux_o_directory(arch)) != 0 {
                                match st.vfs_call(PosixOp::Stat, &eff_host_path, 0, 0) {
                                    Ok(r) if (r.words[0] as i64) >= 0 => {
                                        if (st.read_shm_stat().st_mode & S_IFMT) != S_IFDIR {
                                            return Some(-ENOTDIR as i64);
                                        }
                                    }
                                    Ok(r) => return Some(r.words[0] as i64),
                                    Err(e) => return Some(e as i64),
                                }
                            }
                            let eff_mode = (if mode == 0 { 0o666 } else { mode & 0o777 })
                                & !st.procs.get(&pid).map_or(0o022, |p| p.umask);
                            if (flags & O_TRUNC) != 0 {
                                let _ = st.account_jail_truncate(&eff_host_path, 0);
                            }
                            let owner_word = pack_owner(st.proc_creds(pid));
                            match st.vfs_call_owned(
                                PosixOp::Open,
                                &eff_host_path,
                                flags as u64,
                                eff_mode as u64,
                                owner_word,
                            ) {
                                Ok(r) if (r.words[0] as i64) >= 0 => {
                                    let kind = match st.alloc_vfs_file(eff_host_path, flags) {
                                        Ok(k) => k,
                                        Err(e) => return Some(e as i64),
                                    };
                                    let proc = st.procs.get_mut(&pid).unwrap();
                                    let fd = proc
                                        .alloc_fd_with_cloexec(kind, cloexec)
                                        .unwrap_or(-EMFILE);
                                    if fd >= 0 && (flags & O_NONBLOCK) != 0 {
                                        proc.fd_nonblock[fd as usize] = true;
                                    }
                                    Some(fd as i64)
                                }
                                Ok(r) => Some(r.words[0] as i64),
                                Err(e) => Some(e as i64),
                            }
                        }
                    }
                }
            }
        }
        LinuxSyscall::Stat | LinuxSyscall::Lstat | LinuxSyscall::NewFstatAt => {
            let (dirfd, path_va, out_va, flags) = match sc {
                LinuxSyscall::Stat => (AT_FDCWD, a0, a1, 0),
                LinuxSyscall::Lstat => (AT_FDCWD, a0, a1, AT_SYMLINK_NOFOLLOW),
                _ => (a0 as i32, a1, a2, a3 as u32),
            };
            let raw = st.read_remote_cstr(aspace, path_va);
            match stat_virt_or_host(st, pid, dirfd, &raw, flags) {
                Ok(stat) => {
                    let wire = serialize_linux_stat(arch, &stat);
                    Some(if sys::vm_write(aspace, out_va, &wire).is_ok() {
                        0
                    } else {
                        -EFAULT as i64
                    })
                }
                Err(e) => Some(e as i64),
            }
        }
        LinuxSyscall::Statx => {
            let raw = st.read_remote_cstr(aspace, a1);
            match stat_virt_or_host(st, pid, a0 as i32, &raw, a2 as u32) {
                Ok(stat) => {
                    let wire = serialize_linux_statx(&stat);
                    Some(if sys::vm_write(aspace, a4, &wire).is_ok() {
                        0
                    } else {
                        -EFAULT as i64
                    })
                }
                Err(e) => Some(e as i64),
            }
        }
        LinuxSyscall::Fstat => {
            let kind = st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(a0 as usize))
                .and_then(|s| s.clone());
            match kind {
                Some(k) => match stat_fd_kind(st, &k) {
                    Ok(stat) => {
                        let wire = serialize_linux_stat(arch, &stat);
                        Some(if sys::vm_write(aspace, a1, &wire).is_ok() {
                            0
                        } else {
                            -EFAULT as i64
                        })
                    }
                    Err(e) => Some(e as i64),
                },
                None => Some(-EBADF as i64),
            }
        }
        LinuxSyscall::StatFs | LinuxSyscall::FstatFs => {
            let wire = serialize_linux_statfs(1_048_576, 524_288);
            Some(if sys::vm_write(aspace, a1, &wire).is_ok() {
                0
            } else {
                -EFAULT as i64
            })
        }
        LinuxSyscall::Access | LinuxSyscall::FaccessAt | LinuxSyscall::FaccessAt2 => {
            let (dirfd, path_va, amode) = if sc == LinuxSyscall::Access {
                (AT_FDCWD, a0, a1 as u32)
            } else {
                (a0 as i32, a1, a2 as u32)
            };
            let raw = st.read_remote_cstr(aspace, path_va);
            match st.resolve_linux_at(pid, dirfd, &raw, true) {
                Err(e) => Some(e as i64),
                Ok((host_path, virt_path)) => {
                    if synthetic_proc_content(st, pid, &virt_path).is_some()
                        || matches!(
                            virt_path.as_str(),
                            "/dev/null" | "/dev/zero" | "/dev/urandom" | "/dev/random" | "/dev/tty"
                        )
                    {
                        Some(0)
                    } else {
                        Some(match st.check_access_perm(pid, &host_path, amode) {
                            Ok(()) => 0,
                            Err(e) => e as i64,
                        })
                    }
                }
            }
        }
        LinuxSyscall::ReadLink | LinuxSyscall::ReadLinkAt => {
            let (dirfd, path_va, buf_va, bufsiz) = if sc == LinuxSyscall::ReadLink {
                (AT_FDCWD, a0, a1, (a2 as usize).min(4096))
            } else {
                (a0 as i32, a1, a2, (a3 as usize).min(4096))
            };
            let raw = st.read_remote_cstr(aspace, path_va);
            match st.resolve_linux_at(pid, dirfd, &raw, false) {
                Err(e) => Some(e as i64),
                Ok((host_path, virt_path)) => {
                    if let Some(target) = synthetic_readlink(st, pid, &virt_path) {
                        let bytes = target.as_bytes();
                        let n = bytes.len().min(bufsiz);
                        return Some(if sys::vm_write(aspace, buf_va, &bytes[..n]).is_ok() {
                            n as i64
                        } else {
                            -EFAULT as i64
                        });
                    }
                    match st.vfs_call(PosixOp::ReadLink, &host_path, 0, 0) {
                        Ok(r) if (r.words[0] as i64) >= 0 => {
                            let n = (r.words[0] as usize).min(bufsiz);
                            let bytes = st.read_shm_data(n);
                            Some(if sys::vm_write(aspace, buf_va, bytes).is_ok() {
                                n as i64
                            } else {
                                -EFAULT as i64
                            })
                        }
                        Ok(r) => Some(r.words[0] as i64),
                        Err(e) => Some(e as i64),
                    }
                }
            }
        }
        LinuxSyscall::Symlink | LinuxSyscall::SymlinkAt => {
            let (target_va, dirfd, link_va) = if sc == LinuxSyscall::Symlink {
                (a0, AT_FDCWD, a1)
            } else {
                (a0, a1 as i32, a2)
            };
            let target = st.read_remote_cstr(aspace, target_va);
            let link_raw = st.read_remote_cstr(aspace, link_va);
            match st.resolve_linux_at(pid, dirfd, &link_raw, false) {
                Err(e) => Some(e as i64),
                Ok((link_host, _)) => {
                    if let Err(e) = st.check_create_perm(pid, &link_host) {
                        return Some(e as i64);
                    }
                    let owner = pack_owner(st.proc_creds(pid));
                    Some(
                        st.vfs_call_two_paths_owned(PosixOp::Symlink, &link_host, &target, owner)
                            .map_or(-EIO as i64, |r| r.words[0] as i64),
                    )
                }
            }
        }
        LinuxSyscall::Link | LinuxSyscall::LinkAt => {
            let (old_dirfd, old_va, new_dirfd, new_va) = if sc == LinuxSyscall::Link {
                (AT_FDCWD, a0, AT_FDCWD, a1)
            } else {
                (a0 as i32, a1, a2 as i32, a3)
            };
            let old_raw = st.read_remote_cstr(aspace, old_va);
            let new_raw = st.read_remote_cstr(aspace, new_va);
            let Ok((old_host, _)) = st.resolve_linux_at(pid, old_dirfd, &old_raw, false) else {
                return Some(-ENOENT as i64);
            };
            let Ok((new_host, _)) = st.resolve_linux_at(pid, new_dirfd, &new_raw, false) else {
                return Some(-EACCES as i64);
            };
            if let Err(e) = st.check_hardlink_perm(pid, &old_host, &new_host) {
                return Some(e as i64);
            }
            Some(
                st.vfs_call_two_paths(PosixOp::Link, &old_host, &new_host)
                    .map_or(-EIO as i64, |r| r.words[0] as i64),
            )
        }
        LinuxSyscall::GetCwd => {
            let cwd = st.procs.get(&pid).map_or("/", |p| p.cwd.as_str());
            let need = cwd.len() + 1;
            if (a1 as usize) < need {
                Some(-EINVAL as i64)
            } else {
                let mut out = cwd.as_bytes().to_vec();
                out.push(0);
                Some(if aspace != 0 && sys::vm_write(aspace, a0, &out).is_ok() {
                    need as i64
                } else {
                    -EFAULT as i64
                })
            }
        }
        LinuxSyscall::Chdir => {
            let raw = st.read_remote_cstr(aspace, a0);
            match st.resolve_linux_path(pid, &raw) {
                Err(e) => Some(e as i64),
                Ok((host_path, virt_path)) => match st.check_chdir_perm(pid, &host_path) {
                    Ok(()) => {
                        if let Some(p) = st.procs.get_mut(&pid) {
                            p.cwd = virt_path;
                        }
                        Some(0)
                    }
                    Err(e) => Some(e as i64),
                },
            }
        }
        LinuxSyscall::Fchdir => {
            let info = st.procs.get(&pid).and_then(|p| {
                let jr = p.jail_root.as_deref().unwrap_or(DEFAULT_LINUX_JAIL_ROOT);
                match p.fds.get(a0 as usize).and_then(|s| s.as_ref()) {
                    Some(FdKind::VfsFile(fid)) => {
                        let path = st.open_files.get(fid).map_or("/", |f| f.path.as_str());
                        let virt = path.strip_prefix(jr).unwrap_or("/");
                        Some(if virt.is_empty() {
                            String::from("/")
                        } else {
                            String::from(virt)
                        })
                    }
                    _ => None,
                }
            });
            match info {
                Some(v) => {
                    if let Some(p) = st.procs.get_mut(&pid) {
                        p.cwd = v;
                    }
                    Some(0)
                }
                None => Some(-EBADF as i64),
            }
        }
        LinuxSyscall::Mkdir | LinuxSyscall::MkdirAt => {
            let (dirfd, path_va, mode) = if sc == LinuxSyscall::Mkdir {
                (AT_FDCWD, a0, a1)
            } else {
                (a0 as i32, a1, a2)
            };
            let raw = st.read_remote_cstr(aspace, path_va);
            match st.resolve_linux_at(pid, dirfd, &raw, false) {
                Err(e) => Some(e as i64),
                Ok((host_path, _)) => {
                    if let Err(e) = st.check_create_perm(pid, &host_path) {
                        return Some(e as i64);
                    }
                    let umask = st.procs.get(&pid).map_or(0o022, |p| p.umask);
                    let eff_mode = ((mode as u32) & 0o1777) & !umask;
                    let owner = pack_owner(st.proc_creds(pid));
                    Some(
                        st.vfs_call_owned(PosixOp::Mkdir, &host_path, eff_mode as u64, 0, owner)
                            .map_or(-EIO as i64, |r| r.words[0] as i64),
                    )
                }
            }
        }
        LinuxSyscall::Rmdir => {
            let raw = st.read_remote_cstr(aspace, a0);
            match st.resolve_linux_path_nofollow(pid, &raw) {
                Err(e) => Some(e as i64),
                Ok((host_path, _)) => {
                    if let Err(e) = st.check_delete_perm(pid, &host_path) {
                        return Some(e as i64);
                    }
                    st.invalidate_symlink_cache();
                    Some(
                        st.vfs_call(PosixOp::Rmdir, &host_path, 0, 0)
                            .map_or(-EIO as i64, |r| r.words[0] as i64),
                    )
                }
            }
        }
        LinuxSyscall::Unlink | LinuxSyscall::UnlinkAt => {
            let (dirfd, path_va, is_rmdir) = if sc == LinuxSyscall::Unlink {
                (AT_FDCWD, a0, false)
            } else {
                (a0 as i32, a1, (a2 as u32 & AT_REMOVEDIR) != 0)
            };
            let raw = st.read_remote_cstr(aspace, path_va);
            match st.resolve_linux_at(pid, dirfd, &raw, false) {
                Err(e) => Some(e as i64),
                Ok((host_path, _)) => {
                    if let Err(e) = st.check_delete_perm(pid, &host_path) {
                        return Some(e as i64);
                    }
                    if !is_rmdir {
                        st.account_jail_unlink(&host_path);
                        st.detach_unlinked_open_files(&host_path);
                    }
                    st.invalidate_symlink_cache();
                    let op = if is_rmdir {
                        PosixOp::Rmdir
                    } else {
                        PosixOp::Unlink
                    };
                    Some(
                        st.vfs_call(op, &host_path, 0, 0)
                            .map_or(-EIO as i64, |r| r.words[0] as i64),
                    )
                }
            }
        }
        LinuxSyscall::Rename | LinuxSyscall::RenameAt | LinuxSyscall::RenameAt2 => {
            let (old_dirfd, old_va, new_dirfd, new_va) = if sc == LinuxSyscall::Rename {
                (AT_FDCWD, a0, AT_FDCWD, a1)
            } else {
                (a0 as i32, a1, a2 as i32, a3)
            };
            let old_raw = st.read_remote_cstr(aspace, old_va);
            let new_raw = st.read_remote_cstr(aspace, new_va);
            let Ok((old_host, _)) = st.resolve_linux_at(pid, old_dirfd, &old_raw, false) else {
                return Some(-ENOENT as i64);
            };
            let Ok((new_host, _)) = st.resolve_linux_at(pid, new_dirfd, &new_raw, false) else {
                return Some(-EACCES as i64);
            };
            if let Err(e) = st.check_rename_perm(pid, &old_host, &new_host) {
                return Some(e as i64);
            }
            st.detach_unlinked_open_files(&new_host);
            Some(
                st.vfs_call_two_paths(PosixOp::Rename, &old_host, &new_host)
                    .map_or(-EIO as i64, |r| r.words[0] as i64),
            )
        }
        LinuxSyscall::Chmod | LinuxSyscall::FchmodAt => {
            let (dirfd, path_va, mode) = if sc == LinuxSyscall::Chmod {
                (AT_FDCWD, a0, a1)
            } else {
                (a0 as i32, a1, a2)
            };
            let raw = st.read_remote_cstr(aspace, path_va);
            match st.resolve_linux_at(pid, dirfd, &raw, true) {
                Err(e) => Some(e as i64),
                Ok((host_path, _)) => match st.check_chmod_perm(pid, &host_path, mode as u32) {
                    Ok(sanitized) => Some(
                        st.vfs_call(PosixOp::Chmod, &host_path, sanitized as u64, 0)
                            .map_or(-EIO as i64, |r| r.words[0] as i64),
                    ),
                    Err(e) => Some(e as i64),
                },
            }
        }
        LinuxSyscall::Fchmod => {
            let path_opt = st.procs.get(&pid).and_then(|p| {
                match p.fds.get(a0 as usize).and_then(|s| s.as_ref()) {
                    Some(FdKind::VfsFile(fid)) => st
                        .open_files
                        .get(fid)
                        .filter(|f| f.unlinked_data.is_none())
                        .map(|f| f.path.clone()),
                    _ => None,
                }
            });
            match path_opt {
                Some(path) => match st.check_chmod_perm(pid, &path, a1 as u32) {
                    Ok(sanitized) => Some(
                        st.vfs_call(PosixOp::Chmod, &path, sanitized as u64, 0)
                            .map_or(-EIO as i64, |r| r.words[0] as i64),
                    ),
                    Err(e) => Some(e as i64),
                },
                None => Some(0),
            }
        }
        LinuxSyscall::Truncate => {
            let raw = st.read_remote_cstr(aspace, a0);
            match st.resolve_linux_path(pid, &raw) {
                Err(e) => Some(e as i64),
                Ok((host_path, _)) => {
                    if let Err(e) = st.check_truncate_perm(pid, &host_path) {
                        return Some(e as i64);
                    }
                    if let Err(e) = st.account_jail_truncate(&host_path, a1) {
                        return Some(e as i64);
                    }
                    Some(
                        st.vfs_call(PosixOp::Truncate, &host_path, a1, 0)
                            .map_or(-EIO as i64, |r| r.words[0] as i64),
                    )
                }
            }
        }
        LinuxSyscall::Ftruncate => {
            let fid_opt = st.procs.get(&pid).and_then(|p| {
                match p.fds.get(a0 as usize).and_then(|s| s.as_ref()) {
                    Some(FdKind::VfsFile(fid)) => Some(*fid),
                    _ => None,
                }
            });
            match fid_opt {
                Some(fid) => Some(st.vfs_file_truncate(fid, a1)),
                None => Some(-EBADF as i64),
            }
        }
        LinuxSyscall::Umask => {
            let prev = st.procs.get(&pid).map_or(0o022, |p| p.umask);
            if let Some(p) = st.procs.get_mut(&pid) {
                p.umask = (a0 as u32) & 0o777;
            }
            Some(prev as i64)
        }
        LinuxSyscall::GetDents64 => {
            let fd = a0 as usize;
            let max_bytes = (a2 as usize).min(IPC_SHM_MAX);
            let kind = st
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(fd))
                .and_then(|s| s.clone());
            match kind {
                Some(FdKind::VfsFile(fid)) => {
                    let Some((path, offset)) =
                        st.open_files.get(&fid).map(|f| (f.path.clone(), f.offset))
                    else {
                        return Some(-EBADF as i64);
                    };
                    if let Err(e) = st.check_dir_read_perm(pid, &path) {
                        return Some(e as i64);
                    }
                    match st.vfs_call(PosixOp::GetDents, &path, offset as u64, 0) {
                        Ok(r) if (r.words[0] as i64) > 0 => {
                            let max_ents = IPC_SHM_MAX / core::mem::size_of::<PosixDirent>();
                            let cnt = (r.words[0] as usize).min(max_ents);
                            // SAFETY: `st.shm_data_va` maps `IPC_SHM_MAX` bytes populated by `vfsd` with `cnt` `PosixDirent`s.
                            let ents = unsafe {
                                core::slice::from_raw_parts(
                                    st.shm_data_va as *const PosixDirent,
                                    cnt,
                                )
                            };
                            // Count how many dirent64 records fit in `max_bytes` so the directory offset advances accurately.
                            let mut packed = 0usize;
                            let mut byte_acc = 0usize;
                            for ent in ents {
                                let nlen = (ent.d_namlen as usize).min(63);
                                let reclen = (19 + nlen + 1 + 7) & !7;
                                if byte_acc + reclen > max_bytes {
                                    break;
                                }
                                byte_acc += reclen;
                                packed += 1;
                            }
                            let wire = serialize_linux_dirent64(&ents[..packed], max_bytes);
                            if !wire.is_empty() && sys::vm_write(aspace, a1, &wire).is_err() {
                                Some(-EFAULT as i64)
                            } else {
                                if let Some(f) = st.open_files.get_mut(&fid) {
                                    f.offset = offset + packed;
                                }
                                Some(wire.len() as i64)
                            }
                        }
                        Ok(r) => Some(r.words[0] as i64),
                        Err(e) => Some(e as i64),
                    }
                }
                _ => Some(-ENOTDIR as i64),
            }
        }
        LinuxSyscall::Fsync | LinuxSyscall::Fdatasync | LinuxSyscall::Sync => {
            let _ = st.vfs_call(PosixOp::Sync, "/", 0, 0);
            Some(0)
        }
        LinuxSyscall::UtimensAt => {
            const LINUX_UTIME_NOW: i64 = 0x3FFF_FFFF;
            const LINUX_UTIME_OMIT: i64 = 0x3FFF_FFFE;
            let nofollow = (a3 as u32 & AT_SYMLINK_NOFOLLOW) != 0;
            let (atime, mtime) = if a2 == 0 {
                (UTIME_NOW_IPC, UTIME_NOW_IPC)
            } else {
                let mut ts = [0u8; 32];
                if sys::vm_read(aspace, a2, &mut ts).is_err() {
                    return Some(-EFAULT as i64);
                }
                let parse_ts = |off: usize| -> u32 {
                    let sec = i64::from_le_bytes(ts[off..off + 8].try_into().unwrap());
                    let nsec = i64::from_le_bytes(ts[off + 8..off + 16].try_into().unwrap());
                    if nsec == LINUX_UTIME_NOW {
                        UTIME_NOW_IPC
                    } else if nsec == LINUX_UTIME_OMIT {
                        UTIME_OMIT_IPC
                    } else {
                        (sec.max(0) as u64).min((u32::MAX - 2) as u64) as u32
                    }
                };
                (parse_ts(0), parse_ts(16))
            };
            let target_host = if a1 == 0 {
                // `futimens(dirfd, times)`
                match st
                    .procs
                    .get(&pid)
                    .and_then(|p| p.fds.get(a0 as usize))
                    .and_then(|s| s.as_ref())
                {
                    Some(FdKind::VfsFile(fid)) => match st.open_files.get(fid) {
                        Some(f) if f.unlinked_data.is_none() => Ok(f.path.clone()),
                        Some(_) => return Some(0),
                        None => Err(-EBADF),
                    },
                    Some(_) => return Some(0),
                    None => Err(-EBADF),
                }
            } else {
                let raw = st.read_remote_cstr(aspace, a1);
                st.resolve_linux_at(pid, a0 as i32, &raw, !nofollow)
                    .map(|(h, _)| h)
            };
            match target_host {
                Ok(host_path) => {
                    let both_now = atime == UTIME_NOW_IPC && mtime == UTIME_NOW_IPC;
                    if let Err(e) = st.check_utimens_perm(pid, &host_path, nofollow, both_now) {
                        return Some(e as i64);
                    }
                    let w2 = (mtime as u64) | if nofollow { 1u64 << 32 } else { 0 };
                    Some(
                        st.vfs_call(PosixOp::Utimens, &host_path, atime as u64, w2)
                            .map_or(-EIO as i64, |r| r.words[0] as i64),
                    )
                }
                Err(e) => Some(e as i64),
            }
        }
        LinuxSyscall::Chown | LinuxSyscall::Lchown | LinuxSyscall::FchownAt => {
            let (dirfd, path_va, uid_raw, gid_raw, nofollow) = match sc {
                LinuxSyscall::Chown => (AT_FDCWD, a0, a1 as u32, a2 as u32, false),
                LinuxSyscall::Lchown => (AT_FDCWD, a0, a1 as u32, a2 as u32, true),
                _ => (
                    a0 as i32,
                    a1,
                    a2 as u32,
                    a3 as u32,
                    (a4 as u32 & AT_SYMLINK_NOFOLLOW) != 0,
                ),
            };
            let raw = st.read_remote_cstr(aspace, path_va);
            match st.resolve_linux_at(pid, dirfd, &raw, !nofollow) {
                Err(e) => Some(e as i64),
                Ok((host_path, _)) => {
                    if let Err(e) = st.check_chown_perm(pid, &host_path, uid_raw, gid_raw, nofollow)
                    {
                        return Some(e as i64);
                    }
                    Some(
                        st.vfs_call_owned(
                            PosixOp::Chown,
                            &host_path,
                            uid_raw as u64,
                            gid_raw as u64,
                            if nofollow { 1 } else { 0 },
                        )
                        .map_or(-EIO as i64, |r| r.words[0] as i64),
                    )
                }
            }
        }
        LinuxSyscall::Fchown => {
            let path_opt = st.procs.get(&pid).and_then(|p| {
                match p.fds.get(a0 as usize).and_then(|s| s.as_ref()) {
                    Some(FdKind::VfsFile(fid)) => st
                        .open_files
                        .get(fid)
                        .filter(|f| f.unlinked_data.is_none())
                        .map(|f| f.path.clone()),
                    _ => None,
                }
            });
            match path_opt {
                Some(path) => {
                    let uid_raw = a1 as u32;
                    let gid_raw = a2 as u32;
                    if let Err(e) = st.check_chown_perm(pid, &path, uid_raw, gid_raw, false) {
                        return Some(e as i64);
                    }
                    Some(
                        st.vfs_call_owned(
                            PosixOp::Chown,
                            &path,
                            uid_raw as u64,
                            gid_raw as u64,
                            0,
                        )
                        .map_or(-EIO as i64, |r| r.words[0] as i64),
                    )
                }
                None => Some(0),
            }
        }
        LinuxSyscall::SetXattr
        | LinuxSyscall::LSetXattr
        | LinuxSyscall::FSetXattr
        | LinuxSyscall::GetXattr
        | LinuxSyscall::LGetXattr
        | LinuxSyscall::FGetXattr
        | LinuxSyscall::ListXattr
        | LinuxSyscall::LListXattr
        | LinuxSyscall::FListXattr
        | LinuxSyscall::RemoveXattr
        | LinuxSyscall::LRemoveXattr
        | LinuxSyscall::FRemoveXattr => Some(-EOPNOTSUPP as i64),
        LinuxSyscall::Fadvise64
        | LinuxSyscall::Fallocate
        | LinuxSyscall::Flock => Some(0),
        _ => None,
    }
}
