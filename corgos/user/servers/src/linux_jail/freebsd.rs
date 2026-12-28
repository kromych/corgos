//! Special FreeBSD calls that cannot go through the common syscall table.
use crate::posix_state::PosixState;
use corgos_abi::{cap::CapId, ipc::IpcMsg, posix::*};
use corgos_elf_posix::{
    elf_loader::ImageAbi,
    freebsd_abi,
    linux_abi::{serialize_linux_stat, LinuxArch, LinuxSyscall, ARCH_SET_FS},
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
    if st
        .procs
        .get(&pid)
        .is_some_and(|p| p.abi == ImageAbi::FreeBsd)
    {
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
        202 if a[1] == 2 && a[4] == 0 && a[5] == 0 => {
            // libc requests up to 256 bytes via CTL_KERN / KERN_ARND.
            let mut buf = [0; 8];
            sys::vm_read(aspace, a[0], &mut buf).map_err(|_| -(EFAULT as i64))?;
            if buf != [1, 0, 0, 0, 37, 0, 0, 0] {
                return Err(-(ENOENT as i64));
            }
            sys::vm_read(aspace, a[3], &mut buf).map_err(|_| -(EFAULT as i64))?;
            let len = usize::from_le_bytes(buf).min(256);
            if a[2] != 0 && len > 0 {
                let mut bytes = [0u8; 256];
                sys::random_bytes(&mut bytes[..len]);
                sys::vm_write(aspace, a[2], &bytes[..len]).map_err(|_| -(EFAULT as i64))?;
            }
            sys::vm_write(aspace, a[3], &len.to_le_bytes()).map_err(|_| -(EFAULT as i64))?;
            Err(0)
        }
        253 => {
            let p = st.procs.get(&pid).ok_or(-(ESRCH as i64))?;
            Err(i64::from(p.uid != p.euid || p.gid != p.egid))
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
