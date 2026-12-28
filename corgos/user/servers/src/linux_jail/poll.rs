//! Translate Linux pollfd arrays and fd_sets to the process server's readiness queue.
use crate::posix_state::{DeferredIo, PosixState, MAX_FDS};
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::CapId;
use corgos_abi::posix::*;
use corgos_elf_posix::linux_abi::LinuxSyscall;
use libcorgo::sys;

/// The address space belongs to the process. Exec and exit cancel its queued calls.
pub enum PollTarget {
    Native(CapId),
    Poll {
        aspace: CapId,
        addr: u64,
    },
    Select {
        aspace: CapId,
        sets: [u64; 3],
        bytes: usize,
    },
}

const READ: i16 = POLLIN | POLLERR | POLLHUP;
const WRITE: i16 = POLLOUT | POLLERR;
const MASKS: [i16; 3] = [READ, WRITE, POLLPRI];

impl PollTarget {
    pub fn complete(self, st: &PosixState, fds: &[PollFd], ready: usize) -> i64 {
        // SAFETY: PollFd is a repr(C) i32 and two i16s with no padding.
        let raw =
            unsafe { core::slice::from_raw_parts(fds.as_ptr().cast::<u8>(), core::mem::size_of_val(fds)) };
        match self {
            Self::Native(cap) => {
                st.write_client_bytes(cap, raw);
                if cap != 0 {
                    let _ = sys::cap_delete(cap);
                }
            }
            Self::Poll { aspace, addr } => {
                if !raw.is_empty() && sys::vm_write(aspace, addr, raw).is_err() {
                    return -EFAULT as i64;
                }
            }
            Self::Select { aspace, sets, bytes } => {
                if fds.iter().any(|p| p.revents & POLLNVAL != 0) {
                    return -EBADF as i64;
                }
                let mut count = 0;
                for (addr, mask) in sets.into_iter().zip(MASKS) {
                    if addr == 0 || bytes == 0 {
                        continue;
                    }
                    let mut out = vec![0u8; bytes];
                    for p in fds {
                        if p.events & mask & (POLLIN | POLLOUT | POLLPRI) != 0 && p.revents & mask != 0 {
                            out[p.fd as usize / 8] |= 1 << (p.fd % 8);
                            count += 1;
                        }
                    }
                    if sys::vm_write(aspace, addr, &out).is_err() {
                        return -EFAULT as i64;
                    }
                }
                return count;
            }
        }
        ready as i64
    }
}

/// Parse a 64-bit Linux timespec or timeval. Zero is an immediate poll.
pub(super) fn duration_ns(aspace: CapId, addr: u64, timeval: bool) -> Result<u64, i32> {
    let mut raw = [0; 16];
    sys::vm_read(aspace, addr, &mut raw).map_err(|_| -EFAULT)?;
    let sec = i64::from_le_bytes(raw[..8].try_into().unwrap());
    let sub = i64::from_le_bytes(raw[8..].try_into().unwrap());
    let scale = if timeval { 1_000 } else { 1 };
    if sec < 0 || !(0..1_000_000_000 / scale).contains(&sub) {
        return Err(-EINVAL);
    }
    Ok((sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add((sub * scale) as u64))
}

fn timeout(aspace: CapId, addr: u64, timeval: bool) -> Result<u64, i32> {
    if addr == 0 {
        Ok(u64::MAX)
    } else {
        duration_ns(aspace, addr, timeval)
    }
}

fn prepare(
    aspace: CapId,
    sc: LinuxSyscall,
    [a, b, c, d, e, _]: [u64; 6],
) -> Result<(PollTarget, Vec<PollFd>, u64), i32> {
    if matches!(sc, LinuxSyscall::Poll | LinuxSyscall::PPoll) {
        if b > MAX_FDS as u64 {
            return Err(-EINVAL);
        }
        let delay = if sc == LinuxSyscall::PPoll {
            timeout(aspace, c, false)?
        } else if (c as i32) < 0 {
            u64::MAX
        } else {
            (c as u32 as u64) * 1_000_000
        };
        let mut raw = vec![0; b as usize * 8];
        if !raw.is_empty() {
            sys::vm_read(aspace, a, &mut raw).map_err(|_| -EFAULT)?;
        }
        let fds = raw
            .as_chunks::<8>()
            .0
            .iter()
            .map(|p| PollFd {
                fd: i32::from_le_bytes(p[..4].try_into().unwrap()),
                events: i16::from_le_bytes(p[4..6].try_into().unwrap()),
                revents: 0,
            })
            .collect();
        Ok((PollTarget::Poll { aspace, addr: a }, fds, delay))
    } else {
        if a > MAX_FDS as u64 {
            return Err(-EINVAL);
        }
        let delay = timeout(aspace, e, sc == LinuxSyscall::Select)?;
        let bytes = (a as usize).div_ceil(64) * 8;
        let sets = [b, c, d];
        let mut fds = vec![PollFd::default(); a as usize];
        for (addr, mask) in sets.into_iter().zip([POLLIN, POLLOUT, POLLPRI]) {
            if addr == 0 || bytes == 0 {
                continue;
            }
            let mut buf = vec![0; bytes];
            sys::vm_read(aspace, addr, &mut buf).map_err(|_| -EFAULT)?;
            for (i, p) in fds.iter_mut().enumerate() {
                if buf[i / 8] & (1 << (i % 8)) != 0 {
                    p.fd = i as i32;
                    p.events |= mask;
                }
            }
        }
        fds.retain(|p| p.events != 0);
        Ok((PollTarget::Select { aspace, sets, bytes }, fds, delay))
    }
}

pub(super) fn dispatch(
    st: &mut PosixState,
    pid: u32,
    aspace: CapId,
    sc: LinuxSyscall,
    args: [u64; 6],
    reply_cap: CapId,
) {
    let (target, mut pfds, delay) = match prepare(aspace, sc, args) {
        Ok(p) => p,
        Err(err) => return super::reply_i64(reply_cap, err as i64),
    };
    let ready = st.eval_poll_fds(pid, &mut pfds);
    if ready != 0 || delay == 0 {
        super::reply_i64(reply_cap, target.complete(st, &pfds, ready));
        return;
    }
    if let Some(p) = st.procs.get_mut(&pid) {
        let signal = 1u64 << (SIGCHLD as u32);
        if p.sigchld_handled && p.pending_signals & signal != 0 {
            p.pending_signals &= !signal;
            return super::reply_i64(reply_cap, -EINTR as i64);
        }
    }
    let deadline_ns = sys::clock_ns().saturating_add(delay);
    st.deferred_io.push(DeferredIo::PollWait {
        pid,
        reply_cap,
        target,
        pfds,
        deadline_ns,
    });
}
