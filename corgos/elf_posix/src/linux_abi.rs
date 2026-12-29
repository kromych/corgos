//! Linux x86-64 and AArch64 syscall ABI decoder and wire-struct serializers (`no_std`).
//!
//! Used by userspace `posixd` to serve Linux ELF64 binaries via microkernel IPC
//! reflection without placing Linux ABI translation code in Ring 0 / EL1. Unmapped
//! syscall numbers decode to `LinuxSyscall::Unknown(nr)`.

use alloc::vec::Vec;
use corgos_abi::posix::{PosixDirent, PosixDirentRecord, PosixStat};

pub const AT_FDCWD: i32 = -100;
pub const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
pub const AT_REMOVEDIR: u32 = 0x200;
pub const AT_EACCESS: u32 = 0x200;
pub const AT_SYMLINK_FOLLOW: u32 = 0x400;
pub const AT_EMPTY_PATH: u32 = 0x1000;

/// Guest-visible subset of /proc/self/maps. Exec records the executable
/// segments and full stack reservation. A core dump's resident page list
/// would omit the unused stack pages needed to locate the guard page.
pub fn serialize_linux_maps(
    path: &str,
    files: &[crate::coredump::CoreFileMapping],
    stack: &core::ops::Range<u64>,
) -> Vec<u8> {
    use core::fmt::Write;
    let mut out = alloc::string::String::new();
    let path = path.replace('\n', "\\012");
    for file in files {
        let _ = writeln!(
            out, "{:08x}-{:08x} r-xp {:08x} 00:00 0 {path}",
            file.start, file.end, file.file_offset
        );
    }
    if !stack.is_empty() {
        let _ = writeln!(
            out, "{:08x}-{:08x} rw-p 00000000 00:00 0 [stack]",
            stack.start, stack.end
        );
    }
    out.into_bytes()
}

/// Linux and FreeBSD on amd64 and arm64 share the wait4 output layout.
/// Report scheduled process CPU as user time. The scheduler has no split
/// between user and kernel time, and unmeasured counters remain zero.
pub fn copy_wait_result(
    status_va: u64,
    usage_va: u64,
    status: i32,
    cpu_ns: u64,
    mut write: impl FnMut(u64, &[u8]) -> bool,
) -> bool {
    if status_va != 0 && !write(status_va, &status.to_le_bytes()) {
        return false;
    }
    if usage_va == 0 {
        return true;
    }
    // Two 64-bit timevals followed by fourteen signed longs.
    let mut usage = [0u8; 144];
    usage[..8].copy_from_slice(&(cpu_ns / 1_000_000_000).to_le_bytes());
    usage[8..16].copy_from_slice(&((cpu_ns / 1_000) % 1_000_000).to_le_bytes());
    write(usage_va, &usage)
}

/// Architecture-specific Linux `O_DIRECTORY` open flag (`0o200000` on x86_64, `0o40000` on aarch64).
pub const fn linux_o_directory(arch: LinuxArch) -> u32 {
    match arch {
        LinuxArch::X86_64 => 0o200000,
        LinuxArch::Aarch64 => 0o40000,
    }
}

pub const ARCH_SET_FS: u64 = 0x1002;
pub const ARCH_GET_FS: u64 = 0x1003;

pub const CLONE_VM: u64 = 0x0000_0100;
pub const CLONE_FS: u64 = 0x0000_0200;
pub const CLONE_FILES: u64 = 0x0000_0400;
pub const CLONE_SIGHAND: u64 = 0x0000_0800;
pub const CLONE_VFORK: u64 = 0x0000_4000;
pub const CLONE_THREAD: u64 = 0x0001_0000;
pub const CLONE_SETTLS: u64 = 0x0008_0000;
pub const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
pub const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
pub const CLONE_CHILD_SETTID: u64 = 0x0100_0000;

pub const FUTEX_WAIT: u32 = 0;
pub const FUTEX_WAKE: u32 = 1;
pub const FUTEX_REQUEUE: u32 = 3;
pub const FUTEX_CMP_REQUEUE: u32 = 4;
pub const FUTEX_WAIT_BITSET: u32 = 9;
pub const FUTEX_WAKE_BITSET: u32 = 10;

/// Sentinel IPC reply tag telling the microkernel that the reflected Linux syscall
/// terminated the calling thread (`exit` / `exit_group`).
pub const REFLECT_REPLY_EXIT: u64 = 0xDEAD_E001;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxArch {
    X86_64,
    Aarch64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxSyscall {
    // I/O & FDs
    Read,
    Write,
    Readv,
    Writev,
    Pread64,
    Pwrite64,
    Open,
    OpenAt,
    Close,
    CloseRange,
    Lseek,
    Pipe,
    Pipe2,
    Dup,
    Dup2,
    Dup3,
    Fcntl,
    Ioctl,
    Poll,
    PPoll,
    Select,
    PSelect6,
    EpollCreate1,
    EpollCtl,
    EpollPwait,
    EventFd2,
    Sendfile,
    Splice,
    CopyFileRange,
    // Filesystem & Metadata
    Stat,
    Lstat,
    Fstat,
    NewFstatAt,
    Statx,
    StatFs,
    FstatFs,
    Access,
    FaccessAt,
    FaccessAt2,
    GetCwd,
    Chdir,
    Fchdir,
    Mkdir,
    MkdirAt,
    Rmdir,
    Unlink,
    UnlinkAt,
    Rename,
    RenameAt,
    RenameAt2,
    ReadLink,
    ReadLinkAt,
    Symlink,
    SymlinkAt,
    Link,
    LinkAt,
    Chmod,
    Fchmod,
    FchmodAt,
    Chown,
    Fchown,
    Lchown,
    FchownAt,
    Umask,
    Truncate,
    Ftruncate,
    UtimensAt,
    GetDents64,
    Fsync,
    Fdatasync,
    Sync,
    Fadvise64,
    Fallocate,
    Flock,
    SetXattr,
    LSetXattr,
    FSetXattr,
    GetXattr,
    LGetXattr,
    FGetXattr,
    ListXattr,
    LListXattr,
    FListXattr,
    RemoveXattr,
    LRemoveXattr,
    FRemoveXattr,
    // Virtual Memory
    Mmap,
    Mprotect,
    Munmap,
    Mremap,
    Madvise,
    Msync,
    Mincore,
    Brk,
    // Process, Threads, Scheduling & Signals
    Clone,
    Clone3,
    Fork,
    Vfork,
    ExecVe,
    Wait4,
    WaitId,
    Exit,
    ExitGroup,
    Kill,
    Tkill,
    Tgkill,
    RtSigAction,
    RtSigProcMask,
    RtSigPending,
    RtSigReturn,
    SigAltStack,
    GetPid,
    GetPPid,
    GetTid,
    GetPgrp,
    GetPgid,
    SetPgid,
    GetSid,
    SetSid,
    GetUid,
    GetEuid,
    GetGid,
    GetEgid,
    GetResUid,
    GetResGid,
    SetUid,
    SetGid,
    SetReUid,
    SetReGid,
    SetResUid,
    SetResGid,
    GetGroups,
    SetTidAddress,
    SetRobustList,
    Futex,
    Rseq,
    ArchPrctl,
    Prctl,
    SchedGetAffinity,
    SchedSetAffinity,
    SchedYield,
    // System Info, Limits & Time
    Uname,
    SetHostName,
    SetDomainName,
    Sysinfo,
    GetRlimit,
    SetRlimit,
    Prlimit64,
    GetRusage,
    Times,
    GetTimeOfDay,
    ClockGetTime,
    ClockGetRes,
    NanoSleep,
    ClockNanoSleep,
    GetRandom,
    // Sockets
    Socket,
    SocketPair,
    Bind,
    Listen,
    Accept,
    Accept4,
    Connect,
    GetSockName,
    GetPeerName,
    SendTo,
    RecvFrom,
    SendMsg,
    RecvMsg,
    SetSockOpt,
    GetSockOpt,
    Shutdown,
    Unknown(u64),
}

/// Decode a raw Linux syscall number for x86-64 or AArch64 into a canonical `LinuxSyscall`.
pub const fn decode_linux_syscall(arch: LinuxArch, nr: u64) -> LinuxSyscall {
    match arch {
        LinuxArch::X86_64 => match nr {
            0 => LinuxSyscall::Read,
            1 => LinuxSyscall::Write,
            2 => LinuxSyscall::Open,
            3 => LinuxSyscall::Close,
            4 => LinuxSyscall::Stat,
            5 => LinuxSyscall::Fstat,
            6 => LinuxSyscall::Lstat,
            7 => LinuxSyscall::Poll,
            8 => LinuxSyscall::Lseek,
            9 => LinuxSyscall::Mmap,
            10 => LinuxSyscall::Mprotect,
            11 => LinuxSyscall::Munmap,
            12 => LinuxSyscall::Brk,
            13 => LinuxSyscall::RtSigAction,
            14 => LinuxSyscall::RtSigProcMask,
            15 => LinuxSyscall::RtSigReturn,
            16 => LinuxSyscall::Ioctl,
            17 => LinuxSyscall::Pread64,
            18 => LinuxSyscall::Pwrite64,
            19 => LinuxSyscall::Readv,
            20 => LinuxSyscall::Writev,
            21 => LinuxSyscall::Access,
            22 => LinuxSyscall::Pipe,
            23 => LinuxSyscall::Select,
            24 => LinuxSyscall::SchedYield,
            25 => LinuxSyscall::Mremap,
            26 => LinuxSyscall::Msync,
            27 => LinuxSyscall::Mincore,
            28 => LinuxSyscall::Madvise,
            32 => LinuxSyscall::Dup,
            33 => LinuxSyscall::Dup2,
            35 => LinuxSyscall::NanoSleep,
            39 => LinuxSyscall::GetPid,
            40 => LinuxSyscall::Sendfile,
            41 => LinuxSyscall::Socket,
            42 => LinuxSyscall::Connect,
            43 => LinuxSyscall::Accept,
            44 => LinuxSyscall::SendTo,
            45 => LinuxSyscall::RecvFrom,
            46 => LinuxSyscall::SendMsg,
            47 => LinuxSyscall::RecvMsg,
            48 => LinuxSyscall::Shutdown,
            49 => LinuxSyscall::Bind,
            50 => LinuxSyscall::Listen,
            51 => LinuxSyscall::GetSockName,
            52 => LinuxSyscall::GetPeerName,
            53 => LinuxSyscall::SocketPair,
            54 => LinuxSyscall::SetSockOpt,
            55 => LinuxSyscall::GetSockOpt,
            56 => LinuxSyscall::Clone,
            57 => LinuxSyscall::Fork,
            58 => LinuxSyscall::Vfork,
            59 => LinuxSyscall::ExecVe,
            60 => LinuxSyscall::Exit,
            61 => LinuxSyscall::Wait4,
            62 => LinuxSyscall::Kill,
            63 => LinuxSyscall::Uname,
            72 => LinuxSyscall::Fcntl,
            73 => LinuxSyscall::Flock,
            74 => LinuxSyscall::Fsync,
            75 => LinuxSyscall::Fdatasync,
            76 => LinuxSyscall::Truncate,
            77 => LinuxSyscall::Ftruncate,
            79 => LinuxSyscall::GetCwd,
            80 => LinuxSyscall::Chdir,
            81 => LinuxSyscall::Fchdir,
            82 => LinuxSyscall::Rename,
            83 => LinuxSyscall::Mkdir,
            84 => LinuxSyscall::Rmdir,
            86 => LinuxSyscall::Link,
            87 => LinuxSyscall::Unlink,
            88 => LinuxSyscall::Symlink,
            89 => LinuxSyscall::ReadLink,
            90 => LinuxSyscall::Chmod,
            91 => LinuxSyscall::Fchmod,
            92 => LinuxSyscall::Chown,
            93 => LinuxSyscall::Fchown,
            94 => LinuxSyscall::Lchown,
            95 => LinuxSyscall::Umask,
            96 => LinuxSyscall::GetTimeOfDay,
            97 => LinuxSyscall::GetRlimit,
            98 => LinuxSyscall::GetRusage,
            99 => LinuxSyscall::Sysinfo,
            100 => LinuxSyscall::Times,
            102 => LinuxSyscall::GetUid,
            104 => LinuxSyscall::GetGid,
            105 => LinuxSyscall::SetUid,
            106 => LinuxSyscall::SetGid,
            107 => LinuxSyscall::GetEuid,
            108 => LinuxSyscall::GetEgid,
            109 => LinuxSyscall::SetPgid,
            110 => LinuxSyscall::GetPPid,
            111 => LinuxSyscall::GetPgrp,
            112 => LinuxSyscall::SetSid,
            113 => LinuxSyscall::SetReUid,
            114 => LinuxSyscall::SetReGid,
            115 => LinuxSyscall::GetGroups,
            117 => LinuxSyscall::SetResUid,
            118 => LinuxSyscall::GetResUid,
            119 => LinuxSyscall::SetResGid,
            120 => LinuxSyscall::GetResGid,
            121 => LinuxSyscall::GetPgid,
            124 => LinuxSyscall::GetSid,
            127 => LinuxSyscall::RtSigPending,
            131 => LinuxSyscall::SigAltStack,
            137 => LinuxSyscall::StatFs,
            138 => LinuxSyscall::FstatFs,
            157 => LinuxSyscall::Prctl,
            158 => LinuxSyscall::ArchPrctl,
            160 => LinuxSyscall::SetRlimit,
            162 => LinuxSyscall::Sync,
            170 => LinuxSyscall::SetHostName,
            171 => LinuxSyscall::SetDomainName,
            186 => LinuxSyscall::GetTid,
            188 => LinuxSyscall::SetXattr,
            189 => LinuxSyscall::LSetXattr,
            190 => LinuxSyscall::FSetXattr,
            191 => LinuxSyscall::GetXattr,
            192 => LinuxSyscall::LGetXattr,
            193 => LinuxSyscall::FGetXattr,
            194 => LinuxSyscall::ListXattr,
            195 => LinuxSyscall::LListXattr,
            196 => LinuxSyscall::FListXattr,
            197 => LinuxSyscall::RemoveXattr,
            198 => LinuxSyscall::LRemoveXattr,
            199 => LinuxSyscall::FRemoveXattr,
            200 => LinuxSyscall::Tkill,
            202 => LinuxSyscall::Futex,
            203 => LinuxSyscall::SchedSetAffinity,
            204 => LinuxSyscall::SchedGetAffinity,
            217 => LinuxSyscall::GetDents64,
            218 => LinuxSyscall::SetTidAddress,
            221 => LinuxSyscall::Fadvise64,
            228 => LinuxSyscall::ClockGetTime,
            229 => LinuxSyscall::ClockGetRes,
            230 => LinuxSyscall::ClockNanoSleep,
            231 => LinuxSyscall::ExitGroup,
            233 => LinuxSyscall::EpollCtl,
            234 => LinuxSyscall::Tgkill,
            247 => LinuxSyscall::WaitId,
            257 => LinuxSyscall::OpenAt,
            258 => LinuxSyscall::MkdirAt,
            260 => LinuxSyscall::FchownAt,
            262 => LinuxSyscall::NewFstatAt,
            263 => LinuxSyscall::UnlinkAt,
            264 => LinuxSyscall::RenameAt,
            265 => LinuxSyscall::LinkAt,
            266 => LinuxSyscall::SymlinkAt,
            267 => LinuxSyscall::ReadLinkAt,
            268 => LinuxSyscall::FchmodAt,
            269 => LinuxSyscall::FaccessAt,
            270 => LinuxSyscall::PSelect6,
            271 => LinuxSyscall::PPoll,
            273 => LinuxSyscall::SetRobustList,
            275 => LinuxSyscall::Splice,
            280 => LinuxSyscall::UtimensAt,
            281 => LinuxSyscall::EpollPwait,
            285 => LinuxSyscall::Fallocate,
            288 => LinuxSyscall::Accept4,
            290 => LinuxSyscall::EventFd2,
            291 => LinuxSyscall::EpollCreate1,
            292 => LinuxSyscall::Dup3,
            293 => LinuxSyscall::Pipe2,
            302 => LinuxSyscall::Prlimit64,
            316 => LinuxSyscall::RenameAt2,
            318 => LinuxSyscall::GetRandom,
            326 => LinuxSyscall::CopyFileRange,
            332 => LinuxSyscall::Statx,
            334 => LinuxSyscall::Rseq,
            435 => LinuxSyscall::Clone3,
            436 => LinuxSyscall::CloseRange,
            439 => LinuxSyscall::FaccessAt2,
            _ => LinuxSyscall::Unknown(nr),
        },
        LinuxArch::Aarch64 => match nr {
            5 => LinuxSyscall::SetXattr,
            6 => LinuxSyscall::LSetXattr,
            7 => LinuxSyscall::FSetXattr,
            8 => LinuxSyscall::GetXattr,
            9 => LinuxSyscall::LGetXattr,
            10 => LinuxSyscall::FGetXattr,
            11 => LinuxSyscall::ListXattr,
            12 => LinuxSyscall::LListXattr,
            13 => LinuxSyscall::FListXattr,
            14 => LinuxSyscall::RemoveXattr,
            15 => LinuxSyscall::LRemoveXattr,
            16 => LinuxSyscall::FRemoveXattr,
            17 => LinuxSyscall::GetCwd,
            19 => LinuxSyscall::EventFd2,
            20 => LinuxSyscall::EpollCreate1,
            21 => LinuxSyscall::EpollCtl,
            22 => LinuxSyscall::EpollPwait,
            23 => LinuxSyscall::Dup,
            24 => LinuxSyscall::Dup3,
            25 => LinuxSyscall::Fcntl,
            29 => LinuxSyscall::Ioctl,
            32 => LinuxSyscall::Flock,
            34 => LinuxSyscall::MkdirAt,
            35 => LinuxSyscall::UnlinkAt,
            36 => LinuxSyscall::SymlinkAt,
            37 => LinuxSyscall::LinkAt,
            38 => LinuxSyscall::RenameAt,
            43 => LinuxSyscall::StatFs,
            44 => LinuxSyscall::FstatFs,
            45 => LinuxSyscall::Truncate,
            46 => LinuxSyscall::Ftruncate,
            47 => LinuxSyscall::Fallocate,
            48 => LinuxSyscall::FaccessAt,
            49 => LinuxSyscall::Chdir,
            50 => LinuxSyscall::Fchdir,
            52 => LinuxSyscall::Fchmod,
            53 => LinuxSyscall::FchmodAt,
            54 => LinuxSyscall::FchownAt,
            55 => LinuxSyscall::Fchown,
            56 => LinuxSyscall::OpenAt,
            57 => LinuxSyscall::Close,
            59 => LinuxSyscall::Pipe2,
            61 => LinuxSyscall::GetDents64,
            62 => LinuxSyscall::Lseek,
            63 => LinuxSyscall::Read,
            64 => LinuxSyscall::Write,
            65 => LinuxSyscall::Readv,
            66 => LinuxSyscall::Writev,
            67 => LinuxSyscall::Pread64,
            68 => LinuxSyscall::Pwrite64,
            71 => LinuxSyscall::Sendfile,
            72 => LinuxSyscall::PSelect6,
            73 => LinuxSyscall::PPoll,
            76 => LinuxSyscall::Splice,
            78 => LinuxSyscall::ReadLinkAt,
            79 => LinuxSyscall::NewFstatAt,
            80 => LinuxSyscall::Fstat,
            81 => LinuxSyscall::Sync,
            82 => LinuxSyscall::Fsync,
            83 => LinuxSyscall::Fdatasync,
            88 => LinuxSyscall::UtimensAt,
            93 => LinuxSyscall::Exit,
            94 => LinuxSyscall::ExitGroup,
            95 => LinuxSyscall::WaitId,
            96 => LinuxSyscall::SetTidAddress,
            98 => LinuxSyscall::Futex,
            99 => LinuxSyscall::SetRobustList,
            101 => LinuxSyscall::NanoSleep,
            113 => LinuxSyscall::ClockGetTime,
            114 => LinuxSyscall::ClockGetRes,
            115 => LinuxSyscall::ClockNanoSleep,
            122 => LinuxSyscall::SchedSetAffinity,
            123 => LinuxSyscall::SchedGetAffinity,
            124 => LinuxSyscall::SchedYield,
            129 => LinuxSyscall::Kill,
            130 => LinuxSyscall::Tkill,
            131 => LinuxSyscall::Tgkill,
            132 => LinuxSyscall::SigAltStack,
            134 => LinuxSyscall::RtSigAction,
            135 => LinuxSyscall::RtSigProcMask,
            136 => LinuxSyscall::RtSigPending,
            139 => LinuxSyscall::RtSigReturn,
            143 => LinuxSyscall::SetReGid,
            144 => LinuxSyscall::SetGid,
            145 => LinuxSyscall::SetReUid,
            146 => LinuxSyscall::SetUid,
            147 => LinuxSyscall::SetResUid,
            148 => LinuxSyscall::GetResUid,
            149 => LinuxSyscall::SetResGid,
            150 => LinuxSyscall::GetResGid,
            153 => LinuxSyscall::Times,
            154 => LinuxSyscall::SetPgid,
            155 => LinuxSyscall::GetPgid,
            156 => LinuxSyscall::GetSid,
            157 => LinuxSyscall::SetSid,
            158 => LinuxSyscall::GetGroups,
            160 => LinuxSyscall::Uname,
            161 => LinuxSyscall::SetHostName,
            162 => LinuxSyscall::SetDomainName,
            165 => LinuxSyscall::GetRusage,
            166 => LinuxSyscall::Umask,
            167 => LinuxSyscall::Prctl,
            169 => LinuxSyscall::GetTimeOfDay,
            172 => LinuxSyscall::GetPid,
            173 => LinuxSyscall::GetPPid,
            174 => LinuxSyscall::GetUid,
            175 => LinuxSyscall::GetEuid,
            176 => LinuxSyscall::GetGid,
            177 => LinuxSyscall::GetEgid,
            178 => LinuxSyscall::GetTid,
            179 => LinuxSyscall::Sysinfo,
            198 => LinuxSyscall::Socket,
            199 => LinuxSyscall::SocketPair,
            200 => LinuxSyscall::Bind,
            201 => LinuxSyscall::Listen,
            202 => LinuxSyscall::Accept,
            203 => LinuxSyscall::Connect,
            204 => LinuxSyscall::GetSockName,
            205 => LinuxSyscall::GetPeerName,
            206 => LinuxSyscall::SendTo,
            207 => LinuxSyscall::RecvFrom,
            208 => LinuxSyscall::SetSockOpt,
            209 => LinuxSyscall::GetSockOpt,
            210 => LinuxSyscall::Shutdown,
            211 => LinuxSyscall::SendMsg,
            212 => LinuxSyscall::RecvMsg,
            214 => LinuxSyscall::Brk,
            215 => LinuxSyscall::Munmap,
            216 => LinuxSyscall::Mremap,
            220 => LinuxSyscall::Clone,
            221 => LinuxSyscall::ExecVe,
            222 => LinuxSyscall::Mmap,
            223 => LinuxSyscall::Fadvise64,
            226 => LinuxSyscall::Mprotect,
            227 => LinuxSyscall::Msync,
            232 => LinuxSyscall::Mincore,
            233 => LinuxSyscall::Madvise,
            242 => LinuxSyscall::Accept4,
            260 => LinuxSyscall::Wait4,
            261 => LinuxSyscall::Prlimit64,
            276 => LinuxSyscall::RenameAt2,
            278 => LinuxSyscall::GetRandom,
            285 => LinuxSyscall::CopyFileRange,
            291 => LinuxSyscall::Statx,
            293 => LinuxSyscall::Rseq,
            435 => LinuxSyscall::Clone3,
            436 => LinuxSyscall::CloseRange,
            439 => LinuxSyscall::FaccessAt2,
            _ => LinuxSyscall::Unknown(nr),
        },
    }
}

/// Linux `struct new_utsname` (6 fields × 65 bytes = 390 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinuxUtsname {
    pub sysname: [u8; 65],
    pub nodename: [u8; 65],
    pub release: [u8; 65],
    pub version: [u8; 65],
    pub machine: [u8; 65],
    pub domainname: [u8; 65],
}

fn copy_cstr65(src: &str) -> [u8; 65] {
    let mut buf = [0u8; 65];
    let b = src.as_bytes();
    let n = b.len().min(64);
    buf[..n].copy_from_slice(&b[..n]);
    buf
}

pub fn build_linux_utsname(arch: LinuxArch) -> LinuxUtsname {
    build_linux_utsname_with_host(arch, "corgos")
}

pub fn build_linux_utsname_with_host(arch: LinuxArch, hostname: &str) -> LinuxUtsname {
    let machine = match arch {
        LinuxArch::X86_64 => "x86_64",
        LinuxArch::Aarch64 => "aarch64",
    };
    let node = if hostname.is_empty() { "corgos" } else { hostname };
    LinuxUtsname {
        sysname: copy_cstr65("Linux"),
        nodename: copy_cstr65(node),
        release: copy_cstr65("6.8.0-corgos"),
        version: copy_cstr65(corgos_abi::build_info::BUILD),
        machine: copy_cstr65(machine),
        domainname: copy_cstr65("(none)"),
    }
}

/// Serialize `PosixStat` into Linux ABI `struct stat` (144 B on x86_64, 128 B on aarch64).
pub fn serialize_linux_stat(arch: LinuxArch, st: &PosixStat) -> Vec<u8> {
    match arch {
        LinuxArch::X86_64 => {
            let mut b = alloc::vec![0u8; 144];
            b[0..8].copy_from_slice(&st.st_dev.to_le_bytes());
            b[8..16].copy_from_slice(&st.st_ino.to_le_bytes());
            b[16..24].copy_from_slice(&(st.st_nlink as u64).to_le_bytes());
            b[24..28].copy_from_slice(&st.st_mode.to_le_bytes());
            b[28..32].copy_from_slice(&st.st_uid.to_le_bytes());
            b[32..36].copy_from_slice(&st.st_gid.to_le_bytes());
            b[40..48].copy_from_slice(&st.st_rdev.to_le_bytes());
            b[48..56].copy_from_slice(&st.st_size.to_le_bytes());
            b[56..64].copy_from_slice(&st.st_blksize.to_le_bytes());
            b[64..72].copy_from_slice(&st.st_blocks.to_le_bytes());
            b[72..80].copy_from_slice(&st.st_atime.to_le_bytes());
            b[88..96].copy_from_slice(&st.st_mtime.to_le_bytes());
            b[104..112].copy_from_slice(&st.st_ctime.to_le_bytes());
            b
        }
        LinuxArch::Aarch64 => {
            let mut b = alloc::vec![0u8; 128];
            b[0..8].copy_from_slice(&st.st_dev.to_le_bytes());
            b[8..16].copy_from_slice(&st.st_ino.to_le_bytes());
            b[16..20].copy_from_slice(&st.st_mode.to_le_bytes());
            b[20..24].copy_from_slice(&st.st_nlink.to_le_bytes());
            b[24..28].copy_from_slice(&st.st_uid.to_le_bytes());
            b[28..32].copy_from_slice(&st.st_gid.to_le_bytes());
            b[32..40].copy_from_slice(&st.st_rdev.to_le_bytes());
            b[48..56].copy_from_slice(&st.st_size.to_le_bytes());
            b[56..60].copy_from_slice(&(st.st_blksize as i32).to_le_bytes());
            b[64..72].copy_from_slice(&st.st_blocks.to_le_bytes());
            b[72..80].copy_from_slice(&st.st_atime.to_le_bytes());
            b[88..96].copy_from_slice(&st.st_mtime.to_le_bytes());
            b[104..112].copy_from_slice(&st.st_ctime.to_le_bytes());
            b
        }
    }
}

/// Serialize `PosixStat` into Linux ABI `struct statx` (256 bytes, arch-independent).
pub fn serialize_linux_statx(st: &PosixStat) -> Vec<u8> {
    let mut b = alloc::vec![0u8; 256];
    let mask: u32 = 0x07FF; // STATX_BASIC_STATS
    b[0..4].copy_from_slice(&mask.to_le_bytes());
    b[4..8].copy_from_slice(&(st.st_blksize.max(4096) as u32).to_le_bytes());
    b[16..20].copy_from_slice(&st.st_nlink.to_le_bytes());
    b[20..24].copy_from_slice(&st.st_uid.to_le_bytes());
    b[24..28].copy_from_slice(&st.st_gid.to_le_bytes());
    b[28..30].copy_from_slice(&(st.st_mode as u16).to_le_bytes());
    b[32..40].copy_from_slice(&st.st_ino.to_le_bytes());
    b[40..48].copy_from_slice(&(st.st_size.max(0) as u64).to_le_bytes());
    b[48..56].copy_from_slice(&(st.st_blocks.max(0) as u64).to_le_bytes());
    b[64..72].copy_from_slice(&st.st_atime.to_le_bytes());
    b[80..88].copy_from_slice(&st.st_ctime.to_le_bytes());
    b[96..104].copy_from_slice(&st.st_ctime.to_le_bytes());
    b[112..120].copy_from_slice(&st.st_mtime.to_le_bytes());
    b[136..140].copy_from_slice(&1u32.to_le_bytes()); // stx_dev_major
    b
}

/// Serialize Linux 64-bit `struct statfs` (120 bytes on both x86_64 & aarch64).
pub fn serialize_linux_statfs(total_blocks: u64, free_blocks: u64) -> Vec<u8> {
    let mut b = alloc::vec![0u8; 120];
    b[0..8].copy_from_slice(&0xEF53u64.to_le_bytes()); // EXT2_SUPER_MAGIC
    b[8..16].copy_from_slice(&4096u64.to_le_bytes()); // f_bsize
    b[16..24].copy_from_slice(&total_blocks.to_le_bytes());
    b[24..32].copy_from_slice(&free_blocks.to_le_bytes());
    b[32..40].copy_from_slice(&free_blocks.to_le_bytes());
    b[40..48].copy_from_slice(&262_144u64.to_le_bytes()); // f_files
    b[48..56].copy_from_slice(&200_000u64.to_le_bytes()); // f_ffree
    b[64..72].copy_from_slice(&255u64.to_le_bytes()); // f_namelen
    b[72..80].copy_from_slice(&4096u64.to_le_bytes()); // f_frsize
    b
}

/// Serialize Linux 64-bit `struct sysinfo` (112 bytes on both x86_64 & aarch64).
pub fn serialize_linux_sysinfo(uptime_s: i64, total_ram: u64, free_ram: u64, procs: u16) -> Vec<u8> {
    let mut b = alloc::vec![0u8; 112];
    b[0..8].copy_from_slice(&uptime_s.to_le_bytes());
    b[32..40].copy_from_slice(&total_ram.to_le_bytes());
    b[40..48].copy_from_slice(&free_ram.to_le_bytes());
    b[80..82].copy_from_slice(&procs.to_le_bytes());
    b[104..108].copy_from_slice(&1u32.to_le_bytes()); // mem_unit = 1 byte
    b
}

/// Translate two ELF64 timespecs to the filesystem's whole-second representation.
pub fn decode_file_times(ts: &[u8; 32], abi: crate::elf_loader::ImageAbi) -> Result<(u32, u32), i32> {
    use corgos_abi::posix::{EINVAL, UTIME_NOW_IPC, UTIME_OMIT_IPC};

    let (now, omit) = if abi == crate::elf_loader::ImageAbi::FreeBsd {
        (-1, -2)
    } else {
        (0x3fff_ffff, 0x3fff_fffe)
    };
    let decode = |off: usize| {
        let sec = i64::from_le_bytes(ts[off..off + 8].try_into().unwrap());
        let nsec = i64::from_le_bytes(ts[off + 8..off + 16].try_into().unwrap());
        if nsec == now {
            Ok(UTIME_NOW_IPC)
        } else if nsec == omit {
            Ok(UTIME_OMIT_IPC)
        } else if (0..1_000_000_000).contains(&nsec) && (0..i64::from(UTIME_OMIT_IPC)).contains(&sec) {
            Ok(sec as u32)
        } else {
            Err(EINVAL)
        }
    };
    Ok((decode(0)?, decode(16)?))
}

/// Serialize Linux `struct rlimit64` (16 bytes).
pub fn serialize_linux_rlimit(cur: u64, max: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&cur.to_le_bytes());
    b[8..16].copy_from_slice(&max.to_le_bytes());
    b
}

/// Serialize `PosixDirent` entries into Linux `getdents64` (`struct linux_dirent64`) stream.
pub fn serialize_linux_dirent64(entries: &[PosixDirent], max_bytes: usize) -> Vec<u8> {
    directory_records(entries, max_bytes, 0, crate::elf_loader::ImageAbi::Linux).0
}

/// Return bytes and count together. The two ABIs have different header lengths.
pub fn directory_records<const N: usize>(
    entries: &[PosixDirentRecord<N>],
    max_bytes: usize,
    offset: usize,
    abi: crate::elf_loader::ImageAbi,
) -> (Vec<u8>, usize) {
    let freebsd = abi == crate::elf_loader::ImageAbi::FreeBsd;
    let header = if freebsd { 24 } else { 19 };
    let mut count = 0;
    let mut out = Vec::new();
    for (idx, ent) in entries.iter().enumerate() {
        let nlen = (ent.d_namlen as usize).min(N.saturating_sub(1));
        let reclen = (header + nlen + 1 + 7) & !7;
        if out.len() + reclen > max_bytes {
            break;
        }
        let start = out.len();
        out.resize(start + reclen, 0);
        out[start..start + 8].copy_from_slice(&ent.d_ino.to_le_bytes());
        out[start + 8..start + 16].copy_from_slice(&(offset.saturating_add(idx + 1) as u64).to_le_bytes());
        out[start + 16..start + 18].copy_from_slice(&(reclen as u16).to_le_bytes());
        out[start + 18] = match ent.d_type {
            2 => 4,  // DT_DIR
            3 => 2,  // DT_CHR
            7 => 10, // DT_LNK
            _ => 8,  // DT_REG
        };
        if freebsd {
            out[start + 20..start + 22].copy_from_slice(&(nlen as u16).to_le_bytes());
        }
        out[start + header..start + header + nlen].copy_from_slice(&ent.d_name[..nlen]);
        count += 1;
    }
    (out, count)
}
