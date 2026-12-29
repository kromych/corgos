//! FreeBSD 14 ELF64 wire formats for amd64 and arm64.
//! See FreeBSD releng/14.4 sys/sys/{syscall,fcntl,stat,mman}.h.

use crate::linux_abi::{linux_o_directory, LinuxArch, LinuxSyscall, AT_FDCWD, AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW};
use alloc::{vec, vec::Vec};
use corgos_abi::posix::*;

pub const OSRELDATE: u32 = 1_404_000;

/// Read-only scalar and string MIBs from FreeBSD 14.4 sys/sys/sysctl.h.
/// Return guest ABI information, without forwarding arbitrary host sysctls.
pub fn sysctl_value(
    arch: LinuxArch,
    mib: (u32, u32),
    hostname: &str,
    cpus: u32,
) -> Result<Vec<u8>, i32> {
    let text = match mib {
        (1, 1) => "FreeBSD",
        (1, 2) => "14.4-RELEASE",
        (1, 4) => "FreeBSD 14.4-RELEASE (CorgOS jail)",
        (1, 10) => hostname,
        (1, 24) => return Ok(OSRELDATE.to_le_bytes().to_vec()),
        (6, 1 | 11) if arch == LinuxArch::X86_64 => "amd64",
        (6, 1) => "arm64",
        (6, 11) => "aarch64",
        (6, 3) => return Ok(cpus.to_le_bytes().to_vec()),
        (6, 7) => return Ok(4096u32.to_le_bytes().to_vec()),
        _ => return Err(ENOENT),
    };
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    Ok(bytes)
}

fn open_flags(arch: LinuxArch, raw: u32) -> Result<u64, i32> {
    let mut flags = raw & 3;
    // The FreeBSD loader uses O_VERIFY on shared libraries. CorgOS has
    // no veriexec policy. Enforce normal jailed read access in this case.
    let mut unknown = raw & !3;
    if flags == O_RDONLY {
        unknown &= !0x200000;
    }
    for (bsd, common) in [
        (4, O_NONBLOCK),
        (8, O_APPEND),
        (0x200, O_CREAT),
        (0x400, O_TRUNC),
        (0x800, O_EXCL),
        (0x20000, linux_o_directory(arch)),
        (0x100000, O_CLOEXEC),
    ] {
        if raw & bsd != 0 {
            flags |= common;
            unknown &= !bsd;
        }
    }
    if unknown != 0 || flags & 3 == 3 {
        return Err(EOPNOTSUPP);
    }
    Ok(flags as u64)
}

/// Unknown operations never fall through to a numerically coincident Linux call.
pub fn decode(arch: LinuxArch, nr: u64, a: &mut [u64; 6]) -> Result<LinuxSyscall, i32> {
    use LinuxSyscall::*;
    Ok(match nr {
        1 => ExitGroup,
        2 => Fork,
        3 => Read,
        4 => Write,
        5 => {
            a[1] = open_flags(arch, a[1] as u32)?;
            Open
        }
        6 => Close,
        7 if a[2] & !3 == 0 => Wait4,
        9 => {
            // FreeBSD link(2) follows the source if it is a symbolic link.
            *a = [AT_FDCWD as u64, a[0], AT_FDCWD as u64, a[1], AT_SYMLINK_FOLLOW as u64, 0];
            LinkAt
        }
        10 => Unlink,
        12 => Chdir,
        13 => Fchdir,
        15 => Chmod,
        20 => GetPid,
        24 => GetUid,
        25 => GetEuid,
        29 | 133 => {
            if a[3] & !(if nr == 29 { 0x82 } else { 0x80 }) != 0 {
                return Err(EOPNOTSUPP);
            }
            a[3] = (a[3] & 2) | ((a[3] & 0x80) >> 1); // MSG_PEEK and MSG_DONTWAIT
            if nr == 29 {
                RecvFrom
            } else {
                SendTo
            }
        }
        30 => Accept,
        31 => GetPeerName,
        32 => GetSockName,
        33 | 376 => {
            // eaccess uses the effective credentials checked by the jail.
            if a[1] as u32 & !7 != 0 {
                return Err(EINVAL);
            }
            Access
        }
        39 => GetPPid,
        41 => Dup,
        43 => GetEgid,
        47 => GetGid,
        54 => Ioctl,
        57 => Symlink,
        58 => ReadLink,
        59 => ExecVe,
        60 => Umask,
        66 => Vfork,
        73 => Munmap,
        74 => Mprotect,
        75 => Madvise,
        90 => Dup2,
        92 => {
            match a[1] {
                0..=3 => (),
                4 => a[2] = open_flags(arch, a[2] as u32)?,
                17 => a[1] = 1030, // F_DUPFD_CLOEXEC
                _ => return Err(EINVAL),
            }
            Fcntl
        }
        105 | 118 if a[1] == 0xffff => {
            a[1] = 1; // SOL_SOCKET
            a[2] = match a[2] {
                4 => 2,
                0x200 => 15,
                0x1005 => 21,
                0x1006 => 20,
                0x1007 => 4,
                _ => return Err(EOPNOTSUPP),
            };
            if nr == 105 {
                SetSockOpt
            } else {
                GetSockOpt
            }
        }
        95 => Fsync,
        97 | 541 => {
            let i = if nr == 97 { 1 } else { 3 };
            let raw = a[i];
            if raw & !0x3000_00ff != 0 {
                return Err(EINVAL);
            }
            a[i] = raw & 255;
            if raw & 0x1000_0000 != 0 {
                a[i] |= O_CLOEXEC as u64;
            }
            if raw & 0x2000_0000 != 0 {
                a[i] |= O_NONBLOCK as u64;
            }
            if nr == 97 {
                Socket
            } else {
                Accept4
            }
        }
        98 => Connect,
        104 => Bind,
        106 => Listen,
        116 => GetTimeOfDay,
        120 => Readv,
        121 => Writev,
        124 => Fchmod,
        128 => Rename,
        134 => Shutdown,
        136 => Mkdir,
        137 => Rmdir,
        209 => Poll,
        232 | 234 => {
            a[0] = match a[0] {
                0 | 9 | 10 => 0,
                4 | 5 | 7 | 8 | 11 | 12 => 1,
                _ => return Err(EINVAL),
            };
            if nr == 232 {
                ClockGetTime
            } else {
                ClockGetRes
            }
        }
        240 => NanoSleep,
        // FreeBSD libc retries posix_spawn with vfork only on EINVAL.
        // RFSPAWN is unsupported here and is invalid with any other flag.
        251 if a[0] as u32 & (1 << 31) != 0 => return Err(EINVAL),
        326 => GetCwd,
        475 => Pread64,
        476 => Pwrite64,
        477 => {
            // MAP_ALIGNED_SUPER (1) is a hint. jemalloc uses an explicit
            // log2 alignment for ordinary anonymous allocations.
            let align = (a[3] as u32) >> 24;
            if a[3] & (0x4000 | 0x80000) != 0 || !matches!(align, 0 | 1 | 12..=30)
                || (align > 1 && a[3] & 0x10 != 0) {
                return Err(EOPNOTSUPP);
            }
            if a[3] & 0x2000 != 0 {
                if a[3] & !0x01002000 != 0 || a[2] != 0 || a[4] as i32 != -1 || a[5] != 0 {
                    return Err(EINVAL);
                }
                // MAP_GUARD is a reservation with no accessible pages.
                return Ok(Mmap);
            }
            a[3] = (a[3] & 0xff00_0013) | if a[3] & 0x1000 != 0 { 0x20 } else { 0 };
            Mmap
        }
        478 => Lseek,
        479 => Truncate,
        480 => Ftruncate,
        489 if matches!(a[3] as u32, 0 | 0x100) => {
            if a[2] as u32 & !7 != 0 {
                return Err(EINVAL);
            }
            FaccessAt
        }
        // The shared chmod handler always follows the final symlink.
        490 if a[3] as u32 == 0 => FchmodAt,
        490 => return Err(EOPNOTSUPP),
        495 if a[4] as u32 & !AT_SYMLINK_FOLLOW == 0 => LinkAt,
        496 => MkdirAt,
        499 => {
            a[2] = open_flags(arch, a[2] as u32)?;
            OpenAt
        }
        500 => ReadLinkAt,
        501 => RenameAt,
        502 => SymlinkAt,
        503 => {
            a[2] = match a[2] {
                0 => 0,
                0x800 => 0x200,
                _ => return Err(EINVAL),
            };
            UnlinkAt
        }
        542 => {
            if a[1] & !0x100004 != 0 {
                return Err(EINVAL);
            }
            a[1] = open_flags(arch, a[1] as u32)?;
            Pipe2
        }
        545 if a[3] == 0 => PPoll,
        547 => {
            // A null pathname selects futimens in the shared handler.
            if a[1] == 0 {
                return Err(EFAULT);
            }
            a[3] = match a[3] as u32 {
                0 => 0,
                0x200 => u64::from(AT_SYMLINK_NOFOLLOW),
                _ => return Err(EINVAL),
            };
            UtimensAt
        }
        551 => Fstat,
        552 => {
            a[3] = match a[3] {
                0 => 0,
                0x200 => u64::from(AT_SYMLINK_NOFOLLOW),
                _ => return Err(EINVAL),
            };
            NewFstatAt
        }
        554 => GetDents64,
        563 => GetRandom,
        575 if a[2] == 0 => CloseRange,
        _ => Unknown(nr),
    })
}

/// FreeBSD 12+ struct stat, including the reserved tail and four timespecs.
pub fn stat(s: &PosixStat) -> Vec<u8> {
    let mut out = vec![0; 224];
    for (offset, value) in [
        (0, s.st_dev),
        (8, s.st_ino),
        (16, s.st_nlink as u64),
        (40, s.st_rdev),
        (48, s.st_atime as u64),
        (64, s.st_mtime as u64),
        (80, s.st_ctime as u64),
        (112, s.st_size as u64),
        (120, s.st_blocks as u64),
    ] {
        out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    out[24..26].copy_from_slice(&(s.st_mode as u16).to_le_bytes());
    out[28..32].copy_from_slice(&s.st_uid.to_le_bytes());
    out[32..36].copy_from_slice(&s.st_gid.to_le_bytes());
    out[128..132].copy_from_slice(&(s.st_blksize as u32).to_le_bytes());
    out
}

/// FreeBSD sigset_t holds four little-endian 32-bit words. CorgOS delivers
/// signals by their native number and only supports a subset of dispositions.
#[derive(Default)]
pub struct SignalMask {
    pub mask: u128,
    held: u64,
}

impl SignalMask {
    pub fn updated(&self, how: u64, set: u128) -> Result<u128, i32> {
        let mask = match how {
            1 => self.mask | set,
            2 => self.mask & !set,
            3 => set,
            _ => return Err(EINVAL),
        };
        // BSD SIGKILL (9) and SIGSTOP (17) are unmaskable.
        Ok(mask & !((1 << 8) | (1 << 16)))
    }

    fn blocks(&self, sig: i32) -> bool {
        let bsd = match sig {
            SIGBUS => 10,
            SIGUSR1 => 30,
            SIGUSR2 => 31,
            SIGCHLD => 20,
            SIGCONT => 19,
            SIGSTOP => 17,
            SIGTSTP => 18,
            SIGSYS => 12,
            n @ (1..=6 | 8 | 9 | 11 | 13..=15 | 21..=22 | 24..=28) => n,
            _ => return false,
        };
        self.mask & (1 << (bsd - 1)) != 0
    }

    /// Stop and continue side effects are immediate. SIGCHLD is tracked by wait4.
    pub fn defer(&mut self, sig: i32) -> bool {
        if matches!(sig, SIGKILL | SIGSTOP | SIGCONT | SIGCHLD) || !self.blocks(sig) {
            return false;
        }
        self.held |= 1 << sig;
        true
    }

    pub fn take_ready(&mut self) -> Option<i32> {
        let sig = (1..64).find(|&s| self.held & (1 << s) != 0 && !self.blocks(s))?;
        self.held &= !(1 << sig);
        Some(sig)
    }
}
