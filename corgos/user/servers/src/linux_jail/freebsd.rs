//! Special FreeBSD calls that cannot go through the common syscall table.
use crate::posix_state::PosixState;
use corgos_abi::{cap::CapId, ipc::IpcMsg, posix::*};
use corgos_elf_posix::{
    elf_loader::ImageAbi,
    freebsd_abi,
    linux_abi::{serialize_linux_stat, LinuxArch, LinuxSyscall, ARCH_SET_FS, AT_FDCWD, AT_SYMLINK_NOFOLLOW},
};
use libcorgo::sys;

pub(super) fn active(st: &PosixState, pid: u32) -> bool {
    st.procs.get(&pid).is_some_and(|p| p.abi == ImageAbi::FreeBsd)
}

pub(super) fn stat_wire(
    st: &PosixState,
    pid: u32,
    arch: LinuxArch,
    stat: &PosixStat,
) -> alloc::vec::Vec<u8> {
    if active(st, pid) {
        freebsd_abi::stat(stat)
    } else {
        serialize_linux_stat(arch, stat)
    }
}

/// Err carries the completed syscall result for operations handled here.
pub(super) fn translate(
    st: &mut PosixState,
    pid: u32,
    aspace: CapId,
    tid: u32,
    arch: LinuxArch,
    msg: &mut IpcMsg,
) -> Result<LinuxSyscall, i64> {
    let a = &mut msg.words;
    match msg.tag {
        165 if arch == LinuxArch::X86_64 && matches!(a[0], 129 | 136) => {
            let mut fs = [0; 8];
            sys::vm_read(aspace, a[1], &mut fs).map_err(|_| -(EFAULT as i64))?;
            a[0] = ARCH_SET_FS;
            a[1] = u64::from_le_bytes(fs);
            Ok(LinuxSyscall::ArchPrctl)
        }
        191 | 513 if matches!(a[1] as u32, 59 | 64) => {
            // pathconf/lpathconf for _PC_ACL_EXTENDED and _PC_ACL_NFS4.
            // Neither ACL model is present. Still require a valid, accessible path.
            let flags = if msg.tag == 513 { AT_SYMLINK_NOFOLLOW } else { 0 };
            let path = st.read_remote_cstr(aspace, a[0]);
            super::fs::stat_virt_or_host(st, pid, AT_FDCWD, &path, flags).map_err(i64::from)?;
            Err(0)
        }
        194 => {
            let proc = st.procs.get(&pid).ok_or(-(ESRCH as i64))?;
            let lim = st.jails.get(proc.jail_id).map(|j| j.limits).unwrap_or_default();
            let limit = match a[0] {
                0 => lim.max_cpu_ns.div_ceil(1_000_000_000),
                1 => lim.max_disk_bytes,
                2 | 5 | 10 => lim.max_mem_bytes,
                3 => proc.main_stack.end - proc.main_stack.start,
                7 => u64::from(lim.max_procs),
                8 => crate::posix_state::MAX_FDS as u64,
                4 | 6 | 9 | 11..=15 => 0,
                _ => return Err(-(EINVAL as i64)),
            };
            let value = if limit == 0 { i64::MAX } else { limit.min(i64::MAX as u64) as i64 };
            let mut pair = [0u8; 16];
            pair[..8].copy_from_slice(&value.to_le_bytes());
            pair[8..].copy_from_slice(&value.to_le_bytes());
            sys::vm_write(aspace, a[1], &pair).map_err(|_| -(EFAULT as i64))?;
            Err(0)
        }
        202 if a[1] == 2 && a[4] == 0 && a[5] == 0 => {
            let mut buf = [0; 8];
            sys::vm_read(aspace, a[0], &mut buf).map_err(|_| -(EFAULT as i64))?;
            let name = u64::from_le_bytes(buf);
            let mib = (name as u32, (name >> 32) as u32);
            sys::vm_read(aspace, a[3], &mut buf).map_err(|_| -(EFAULT as i64))?;
            let capacity = usize::from_le_bytes(buf);
            let data = if mib == (1, 37) {
                // libc requests up to 256 bytes via KERN_ARND.
                let mut bytes = alloc::vec![0u8; capacity.min(256)];
                if a[2] != 0 && !bytes.is_empty() {
                    sys::random_bytes(&mut bytes);
                }
                bytes
            } else {
                freebsd_abi::sysctl_value(arch, mib, &st.hostname, st.cpu_count)
                    .map_err(|e| -(e as i64))?
            };
            let len = if a[2] == 0 { data.len() } else { capacity.min(data.len()) };
            if a[2] != 0 && len > 0 {
                sys::vm_write(aspace, a[2], &data[..len]).map_err(|_| -(EFAULT as i64))?;
            }
            sys::vm_write(aspace, a[3], &len.to_le_bytes()).map_err(|_| -(EFAULT as i64))?;
            Err(if len < data.len() { -(ENOMEM as i64) } else { 0 })
        }
        202 => Err(if a[4] != 0 || a[5] != 0 { -(EPERM as i64) } else { -(ENOENT as i64) }),
        250 => Err(minherit(st, pid, aspace, a[0], a[1], a[2])),
        253 => {
            let p = st.procs.get(&pid).ok_or(-(ESRCH as i64))?;
            Err(i64::from(p.uid != p.euid || p.gid != p.egid))
        }
        340 => {
            let p = st.procs.get_mut(&pid).ok_or(-(ESRCH as i64))?;
            let old = p.bsd_signals.mask;
            let new = if a[1] == 0 {
                old
            } else {
                let mut bytes = [0; 16];
                sys::vm_read(aspace, a[1], &mut bytes).map_err(|_| -(EFAULT as i64))?;
                p.bsd_signals.updated(a[0], u128::from_le_bytes(bytes)).map_err(|e| -(e as i64))?
            };
            if a[2] != 0 {
                sys::vm_write(aspace, a[2], &old.to_le_bytes()).map_err(|_| -(EFAULT as i64))?;
            }
            p.bsd_signals.mask = new;
            while let Some(sig) = st.procs.get_mut(&pid).and_then(|p| p.bsd_signals.take_ready()) {
                st.kill_process(0, pid, sig);
            }
            Err(0)
        }
        432 => {
            sys::vm_write(aspace, a[0], &(tid as u64).to_le_bytes())
                .map_err(|_| -(EFAULT as i64))?;
            Err(0)
        }
        // No descriptor pairs currently implement accelerated range copying.
        // FreeBSD cat and cp use EINVAL to retry through regular read/write.
        569 => Err(-(EINVAL as i64)),
        _ => freebsd_abi::decode(arch, msg.tag, a).map_err(|e| -(e as i64)),
    }
}

/// FreeBSD libc marks private RNG state INHERIT_ZERO. Resolve the entire
/// request before changing any inheritance flags. Bound metadata per process.
fn minherit(st: &mut PosixState, pid: u32, aspace: CapId, addr: u64, len: u64, mode: u64) -> i64 {
    use corgos_abi::vm::PAGE_SIZE;
    const MAX_ZERO_PAGES: usize = 4096;
    if !addr.is_multiple_of(PAGE_SIZE as u64) || !matches!(mode, 1 | 3) {
        return -EINVAL as i64;
    }
    let pages = len.div_ceil(PAGE_SIZE as u64);
    if pages > MAX_ZERO_PAGES as u64 {
        return -ENOMEM as i64;
    }
    let Some(end) = addr.checked_add(pages * PAGE_SIZE as u64) else {
        return -EINVAL as i64;
    };
    let Some(p) = st.procs.get_mut(&pid) else { return -ESRCH as i64 };
    let range = (addr..end).step_by(PAGE_SIZE);
    let mut count = p.zero_on_fork.len();
    for va in range.clone() {
        if sys::vm_read(aspace, va, &mut [0]).is_err() {
            return -ENOMEM as i64;
        }
        if mode == 3 && !p.zero_on_fork.contains(&va) {
            count += 1;
            if count > MAX_ZERO_PAGES {
                return -ENOMEM as i64;
            }
        }
    }
    for va in range {
        if mode == 3 {
            p.zero_on_fork.insert(va);
        } else {
            p.zero_on_fork.remove(&va);
        }
    }
    0
}
