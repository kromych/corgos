//! POSIX wire protocol, errno values, stat/dirent/poll/socket types shared
//! between `posixd`, `vfsd`, `seriald`, `blkdevd`, `netd`, and `libposix`.

/// BlkInfo words[1] marks a verified GPT window with partition-relative LBAs.
pub const BLK_INFO_PARTITION: u64 = 1 << 41;

/// BlkInfo words[1] permits up to 32 scattered runs in BlkWriteBatch.
pub const BLK_INFO_BATCH32: u64 = 1 << 42;

/// BlkProcInfo words[0] selects the report. Zero preserves the default USB
/// or NVMe table. All replies must fit vfsd's shared transfer window.
pub const BLK_PROC_DEFAULT: u64 = 0;
pub const BLK_PROC_CAMERAS: u64 = 1;
pub const BLK_PROC_MAX_BYTES: usize = 256 * 1024;
/// init grants this VFS endpoint badge only to posixd.
pub const POSIX_VFS_BADGE: u64 = 1;
pub const CAMERA_DISPATCH_NS: u64 = 500_000_000;
pub const CAMERA_MJPEG: u64 = 0;
pub const CAMERA_YUY2: u64 = 1;
/// Distinct from the one-shot selectors. Old services reject this request.
pub const CAMERA_MJPEG_STREAM: u64 = 0x100;

/// The driver enforces these limits independently of POSIX. A stalled peer
/// cannot hold the camera forever, even if a cancellation message is lost.
#[derive(Clone, Copy)]
pub struct CameraLease {
    expires: u64,
    deadline: u64,
}

impl CameraLease {
    pub const IDLE_NS: u64 = 1_500_000_000;
    pub const MAX_NS: u64 = 65_000_000_000;

    pub fn new(now: u64) -> Self {
        Self {
            expires: now.saturating_add(Self::MAX_NS),
            deadline: now.saturating_add(Self::IDLE_NS),
        }
    }

    pub fn deadline(&self) -> u64 {
        self.deadline
    }

    pub fn renew(&mut self, now: u64) -> Result<u64, i32> {
        if now >= self.deadline {
            return Err(-ETIMEDOUT);
        }
        self.deadline = self.expires.min(now.saturating_add(Self::IDLE_NS));
        Ok(self.deadline)
    }
}

/// The primary endpoint uses 256 KiB DMA buffers for both AHCI and VirtIO.
pub const PRIMARY_BLK_MAX_SECTORS: usize = 512;

pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_CREAT: u32 = 0o100;
pub const O_EXCL: u32 = 0o200;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;
pub const O_NONBLOCK: u32 = 0o4000;
pub const O_DIRECTORY: u32 = 0o200000;
pub const O_CLOEXEC: u32 = 0o2000000;
/// Native Open. Require a regular file and reject links in every component.
/// Also permitted with exclusive creation. Checked inside the open RPC.
pub const O_REGULAR_NOLINKS: u32 = 0x2000_0000;

pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFIFO: u32 = 0o010000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFBLK: u32 = 0o060000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFSOCK: u32 = 0o140000;

pub const POLLIN: i16 = 0x0001;
pub const POLLPRI: i16 = 0x0002;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;

pub const SIGHUP: i32 = 1;
pub const SIGINT: i32 = 2;
pub const SIGQUIT: i32 = 3;
pub const SIGILL: i32 = 4;
pub const SIGTRAP: i32 = 5;
pub const SIGABRT: i32 = 6;
pub const SIGBUS: i32 = 7;
pub const SIGFPE: i32 = 8;
pub const SIGKILL: i32 = 9;
pub const SIGUSR1: i32 = 10;
pub const SIGSEGV: i32 = 11;
pub const SIGUSR2: i32 = 12;
pub const SIGPIPE: i32 = 13;
pub const SIGALRM: i32 = 14;
pub const SIGTERM: i32 = 15;
pub const SIGCHLD: i32 = 17;
pub const SIGCONT: i32 = 18;
pub const SIGSTOP: i32 = 19;
pub const SIGTSTP: i32 = 20;
pub const SIGXCPU: i32 = 24;
pub const SIGSYS: i32 = 31;

/// `waitpid` option flags matching POSIX / Linux ABI.
pub const WNOHANG: i32 = 1;
pub const WUNTRACED: i32 = 2;
pub const WCONTINUED: i32 = 8;

/// `waitpid` status encoding for a process resumed by `SIGCONT`.
pub const WCONTINUED_STATUS: i32 = 0xFFFF;

/// Encode a `waitpid` status word for a process stopped by `sig`.
#[inline]
pub const fn make_stopped_status(sig: i32) -> i32 {
    ((sig & 0xFF) << 8) | 0x7F
}

/// Return `true` if `status` indicates a stopped child (`WIFSTOPPED`).
#[inline]
pub const fn wifstopped(status: i32) -> bool {
    (status & 0xFF) == 0x7F
}

/// Extract the stop signal from a `WIFSTOPPED` status (`WSTOPSIG`).
#[inline]
pub const fn wstopsig(status: i32) -> i32 {
    (status >> 8) & 0xFF
}

/// Return `true` if `status` indicates a child continued by `SIGCONT` (`WIFCONTINUED`).
#[inline]
pub const fn wifcontinued(status: i32) -> bool {
    status == WCONTINUED_STATUS
}

/// Validate an RFC 1123 hostname (1..=63 ASCII bytes, dot-separated alphanumeric/hyphen labels,
/// no empty labels and no leading or trailing hyphen in any label).
pub fn validate_hostname(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    for label in name.split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return false;
        }
        if lb[0] == b'-' || lb[lb.len() - 1] == b'-' {
            return false;
        }
        if !lb.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-') {
            return false;
        }
    }
    true
}

/// Named POSIX signals supported by `kill` and `jail kill`.
pub const NAMED_SIGNALS: &[(i32, &str)] = &[
    (SIGHUP, "HUP"),
    (SIGINT, "INT"),
    (SIGQUIT, "QUIT"),
    (SIGILL, "ILL"),
    (SIGTRAP, "TRAP"),
    (SIGABRT, "ABRT"),
    (SIGBUS, "BUS"),
    (SIGFPE, "FPE"),
    (SIGKILL, "KILL"),
    (SIGUSR1, "USR1"),
    (SIGSEGV, "SEGV"),
    (SIGUSR2, "USR2"),
    (SIGPIPE, "PIPE"),
    (SIGALRM, "ALRM"),
    (SIGTERM, "TERM"),
    (SIGCHLD, "CHLD"),
    (SIGCONT, "CONT"),
    (SIGSTOP, "STOP"),
    (SIGTSTP, "TSTP"),
    (SIGXCPU, "XCPU"),
    (SIGSYS, "SYS"),
];

/// Return true if POSIX default disposition for `sig` generates an ELF64 core dump.
pub const fn signal_dumps_core(sig: i32) -> bool {
    matches!(
        sig,
        SIGQUIT | SIGILL | SIGTRAP | SIGABRT | SIGBUS | SIGFPE | SIGSEGV | SIGXCPU | SIGSYS
    )
}

/// Parse a numeric signal (`0..=64`) or case-insensitive signal name with or without a `SIG` prefix.
pub fn parse_signal(spec: &str) -> Option<i32> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(num) = trimmed.parse::<i32>() {
        return if (0..=64).contains(&num) { Some(num) } else { None };
    }
    let name = if trimmed.len() > 3 && trimmed[..3].eq_ignore_ascii_case("SIG") {
        &trimmed[3..]
    } else {
        trimmed
    };
    for &(sig, canonical) in NAMED_SIGNALS {
        if name.eq_ignore_ascii_case(canonical) {
            return Some(sig);
        }
    }
    None
}

/// Return the canonical short name (without `SIG` prefix) for a known signal number.
pub fn signal_name(sig: i32) -> Option<&'static str> {
    for &(num, name) in NAMED_SIGNALS {
        if num == sig {
            return Some(name);
        }
    }
    None
}

pub const AF_INET: u16 = 2;
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const IPPROTO_ICMP: i32 = 1;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;
/// Ethernet IPv4 without fragmentation (1500 byte MTU, 20 + 8 byte headers).
pub const UDP_MAX_PAYLOAD: usize = 1472;

pub const PROT_NONE: i32 = 0;
pub const PROT_READ: i32 = 1;
pub const PROT_WRITE: i32 = 2;
pub const PROT_EXEC: i32 = 4;
pub const MAP_SHARED: i32 = 0x01;
pub const MAP_PRIVATE: i32 = 0x02;
pub const MAP_ANONYMOUS: i32 = 0x20;

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const EBADF: i32 = 9;
pub const ECHILD: i32 = 10;
pub const EAGAIN: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EFAULT: i32 = 14;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const EXDEV: i32 = 18;
pub const ENODEV: i32 = 19;
pub const ENOTDIR: i32 = 20;
pub const EISDIR: i32 = 21;
pub const EINVAL: i32 = 22;
pub const EMFILE: i32 = 24;
pub const ENOTTY: i32 = 25;
pub const ENOSPC: i32 = 28;
pub const ESPIPE: i32 = 29;
pub const EROFS: i32 = 30;
pub const EPIPE: i32 = 32;
pub const ENAMETOOLONG: i32 = 36;
pub const ENOSYS: i32 = 38;
pub const ENOTEMPTY: i32 = 39;
pub const ELOOP: i32 = 40;
pub const ENODATA: i32 = 61;
pub const EMSGSIZE: i32 = 90;
pub const EOPNOTSUPP: i32 = 95;
pub const EADDRINUSE: i32 = 98;
pub const ECONNREFUSED: i32 = 111;
pub const ENOTCONN: i32 = 107;
pub const ETIMEDOUT: i32 = 110;
pub const EDQUOT: i32 = 122;

pub const CLOCK_REALTIME: i32 = 0;
pub const CLOCK_MONOTONIC: i32 = 1;

/// Sentinel timestamp values for `PosixOp::Utimens` IPC calls.
pub const UTIME_NOW_IPC: u32 = u32::MAX;
pub const UTIME_OMIT_IPC: u32 = u32::MAX - 1;

/// Sub-operations for `PosixOp::PtyCtl`.
pub const PTY_CTL_SET_SIZE: u64 = 0;
pub const PTY_CTL_GET_SIZE: u64 = 1;
/// Bind this process to the two PTY pipes on stdin and stdout, or detach.
pub const PTY_CTL_SET_CTTY: u64 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct PosixStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_mtime: i64,
    pub st_ctime: i64,
}

/// GetDents (31) and GetDentsLong (124) use separate record layouts.
/// The original 80-byte layout is frozen for prebuilt clients and servers.
/// d_namlen counts bytes before the NUL, excluding the terminator.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PosixDirentRecord<const N: usize> {
    pub d_ino: u64,
    pub d_type: u8,
    pub d_namlen: u8,
    pub _pad: [u8; 6],
    pub d_name: [u8; N],
}

pub type PosixDirent = PosixDirentRecord<64>;
pub type PosixDirentLong = PosixDirentRecord<256>;
pub const DIRENTS_LONG_MAX: usize = BLK_PROC_MAX_BYTES / core::mem::size_of::<PosixDirentLong>();

impl<const N: usize> Default for PosixDirentRecord<N> {
    fn default() -> Self {
        Self { d_ino: 0, d_type: 0, d_namlen: 0, _pad: [0; 6], d_name: [0; N] }
    }
}

impl<const N: usize> PosixDirentRecord<N> {
    pub fn encode(ino: u64, dtype: u8, name: &str) -> Result<Self, i32> {
        let len = match N {
            64 => name.len().min(63),
            256 if name.len() <= 255 => name.len(),
            _ => return Err(-ENAMETOOLONG),
        };
        let mut record = Self {
            d_ino: ino,
            d_type: dtype,
            d_namlen: len as u8,
            ..Self::default()
        };
        record.d_name[..len].copy_from_slice(&name.as_bytes()[..len]);
        Ok(record)
    }

    /// Only use complete, single components in a path. A legacy record
    /// at maximum capacity cannot distinguish a full name from a prefix.
    pub fn checked_name(&self) -> Result<&str, i32> {
        let n = self.d_namlen as usize;
        if N == 64 && n >= 63 {
            return Err(-ENAMETOOLONG);
        }
        if n == 0 || n >= N || self.d_name[n] != 0 {
            return Err(-EIO);
        }
        let name = core::str::from_utf8(&self.d_name[..n]).map_err(|_| -EIO)?;
        if name.contains(['/', '\0']) {
            return Err(-EIO);
        }
        Ok(name)
    }
}

pub const PRIVATE_FILE_MAX: usize = 4096;

/// Only a nonempty, single-link regular file readable solely by its owner.
/// Privileged callers must also own the file. Reject special permission bits.
pub fn private_file_len(st: &PosixStat, euid: u32) -> Result<usize, i32> {
    if st.st_uid != euid || st.st_nlink != 1
        || (st.st_mode != S_IFREG | 0o400 && st.st_mode != S_IFREG | 0o600)
    {
        return Err(-EACCES);
    }
    if !(1..=PRIVATE_FILE_MAX as i64).contains(&st.st_size) {
        return Err(-EINVAL);
    }
    Ok(st.st_size as usize)
}

pub const MAX_CORE_FILES: usize = 32;
const MAX_CORE_DIRECTORY_BYTES: usize = 64 * 1024 * 1024;
const MAX_CORE_BYTES: usize = 8 * 1024 * 1024;

/// Bound the work and storage used by automatic ELF core dumps. Charge all
/// regular files in the private directory, including dumps from earlier boots.
/// A short listing or a truncated name cannot establish a safe byte budget.
pub fn core_dump_budget(
    entries: &[PosixDirent],
    mut lstat: impl FnMut(&str) -> Result<PosixStat, i32>,
) -> Result<usize, i32> {
    if entries.len() < 2 {
        return Err(-EIO);
    }
    if entries.len() >= MAX_CORE_FILES + 2 {
        return Err(-EDQUOT);
    }
    let mut left = MAX_CORE_DIRECTORY_BYTES;
    for (i, entry) in entries.iter().enumerate() {
        let len = entry.d_namlen as usize;
        if len == 0 || len >= entry.d_name.len() - 1 {
            return Err(-EIO);
        }
        let name = core::str::from_utf8(&entry.d_name[..len]).map_err(|_| -EIO)?;
        if i < 2 {
            if name != [".", ".."][i] {
                return Err(-EIO);
            }
            continue;
        }
        if matches!(name, "." | "..") || name.contains(['/', '\0']) {
            return Err(-EIO);
        }
        let st = lstat(name)?;
        if st.st_ino != entry.d_ino || st.st_mode & S_IFMT != S_IFREG {
            return Err(-EIO);
        }
        if st.st_uid != 0 || st.st_gid != 0 || st.st_nlink != 1
            || !matches!(st.st_mode & 0o7777, 0o400 | 0o600)
        {
            return Err(-EACCES);
        }
        let bytes = usize::try_from(st.st_size).map_err(|_| -EIO)?;
        left = left.checked_sub(bytes).ok_or(-EDQUOT)?;
    }
    if left < crate::vm::PAGE_SIZE {
        return Err(-EDQUOT);
    }
    Ok(left.min(MAX_CORE_BYTES))
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct BlkBatchRun {
    pub rel_lba: u64,
    pub sector_count: u32,
    pub byte_offset: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SockAddrIn {
    pub sin_family: u16,
    pub sin_port: u16, // Big-endian network byte order
    pub sin_addr: u32, // Big-endian IPv4 address
    pub sin_zero: [u8; 8],
}

/// Flags for `PosixOp::SystemShutdown`.
pub const SYS_SHUTDOWN_FORCE: u64 = 1 << 0;
pub const SYS_SHUTDOWN_NOSYNC: u64 = 1 << 1;

/// Shared IPC opcodes sent to `posixd`, `vfsd`, `seriald`, `blkdevd`, and `netd`.
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PosixOp {
    // Process & identity
    GetPid = 1,
    GetPPid = 2,
    Fork = 3,
    ExecVe = 4,
    Exit = 5,
    WaitPid = 6,
    Kill = 7,
    SigAction = 8,
    Uname = 9,
    GetCwd = 10,
    Chdir = 11,
    ProcList = 12,
    ForkBind = 13,
    ForkAbort = 14,
    GetHostname = 15,
    SetHostname = 16,
    SetFgPid = 17,
    Sysctl = 18,
    GetUid = 19,

    // File descriptors & VFS
    Open = 20,
    Close = 21,
    Read = 22,
    Write = 23,
    Lseek = 24,
    Stat = 25,
    Fstat = 26,
    Mkdir = 27,
    Rmdir = 28,
    Unlink = 29,
    Rename = 30,
    GetDents = 31,
    Dup = 32,
    Dup2 = 33,
    Pipe = 34,
    Poll = 35,
    Ioctl = 36,
    /// words[0] is the fd. Reply with the TTY flag. For stdin, words[1]
    /// marks direct foreground console I/O and words[2] is its idle timeout.
    Isatty = 37,
    Fcntl = 38,
    ReadLink = 39,
    Symlink = 40,
    Link = 41,
    Lstat = 42,
    Truncate = 43,
    Chmod = 44,
    Sync = 45,
    Utimens = 46,
    DirUsage = 47,
    Mount = 48,
    Umount = 49,

    // Sockets
    Socket = 50,
    /// Bind fd to an IPv4 address and port. Optional words[3..5] select an
    /// exact interface for a fresh TCP socket and must be echoed in reply[1..3].
    Bind = 51,
    Listen = 52,
    Accept = 53,
    /// words[5] optionally shortens the TCP handshake deadline (absolute
    /// monotonic ns). On timeout close the socket before any further use.
    Connect = 54,
    /// SendTo and RecvFrom return EAGAIN without deferral if words[5] is 1.
    SendTo = 55,
    RecvFrom = 56,
    Shutdown = 57,

    // Credentials, authentication & ownership
    GetGid = 58,
    GetEuid = 59,
    GetEgid = 60,
    SetUid = 61,
    SetGid = 62,
    Umask = 63,
    Auth = 64,
    Chown = 65,
    PtyCtl = 66,
    UserLimits = 67,
    SystemShutdown = 68,
    /// POSIX fd in words[0]. vfsd accepts a path and its Open identity in words[3].
    Fsync = 69,
    /// Per-user terminal session rendezvous. Bulk traffic uses pipes.
    Tmux = 70,
    /// Atomic owner-only file read. Only posixd supplies the euid to vfsd.
    ReadPrivate = 71,
    /// Child confirms its badged endpoint with its own address space.
    ForkReady = 72,
    /// Request the compositor endpoint for the active console's foreground job.
    AcquireDisplay = 73,
    /// Ask for read-only display information without granting screen access.
    DisplayStatus = 74,
    /// Capture a still or fetch the newest stream frame. words[0..2] are a USB bus and slot (0,0 selects
    /// the sole camera). Client words[2] is 0 to start, 1 to poll a still,
    /// or the stream session returned on -EAGAIN in reply.words[3]. Only
    /// posixd keeps the driver's token, supplied instead of the poll flag
    /// on the driver path, where words[3] requests cancellation. words[4]
    /// is the absolute monotonic deadline in ns, shortened at each relay.
    /// words[5] selects CAMERA_MJPEG, CAMERA_YUY2 or CAMERA_MJPEG_STREAM
    /// for the entire job. Only a stream client can poll again on success
    /// and cancel with words[2..4] = [session,1].
    /// caps[0] is BLK_PROC_MAX_BYTES. Reply with length, width and height,
    /// or negative errno. Only driver replies include a token on -EAGAIN.
    CameraCapture = 75,

    // Driver-internal RPCs
    BlkInfo = 80,
    BlkRead = 81,
    BlkWrite = 82,
    BlkFlush = 83,
    BlkProcInfo = 84,
    BlkWriteBatch = 85,
    /// vfsd returns the primary root boot LBA or -ENODEV, plus a persistent-root flag.
    RootBootBlock = 86,
    /// Acknowledge the archived boot-block record by sequence and CRC through vfsd's cache.
    ConsumeRootCrash = 87,
    /// Exchange a fixed-size previous-boot record on the mounted CorgOS root.
    BootSnapshot = 88,
    /// Internal posixd to vfsd lookup before removing an open hard link.
    /// Return another visible name on the same mount in the data frame.
    FindHardLink = 89,
    NetInfo = 90,
    NetPing = 91,
    /// Optional absolute monotonic deadline in ns in words[5].
    DnsResolve = 92,
    NtpSync = 93,
    NetStat = 94,
    NetPollBatch = 95,
    NetSetHostname = 96,
    NetDdnsAnnounce = 97,
    NetCtl = 98,
    SerialRead = 100,
    SerialWrite = 101,
    SerialSetMode = 102,
    /// Primary multiplexer returns a one-based active VT and a switch counter.
    SerialActiveVt = 103,
    /// Private posixd to primary seriald console lock protocol.
    SerialLock = 104,
    NetCapOpen = 105,
    NetCapClose = 106,
    JailCreate = 110,
    JailSetLimits = 111,
    JailStat = 112,
    JailList = 113,
    JailExec = 114,
    JailSetFilter = 115,
    JailGetFilter = 116,
    JailKill = 117,
    RegisterService = 120,
    LookupService = 121,
    ProcPublish = 122,
    /// Same-directory replacement on a filesystem with staged rename.
    /// This is a visibility guarantee, not a power-loss durability barrier.
    RenameAtomic = 123,
    /// GetDents with 272-byte PosixDirentLong records. words[0] is the
    /// request path length and reply record count, words[1] the start index.
    /// Independent opcode so an older server returns ENOSYS, never a short
    /// record that a newer client might misinterpret as a longer one.
    GetDentsLong = 124,
    /// Positional file read. A separate opcode keeps old servers from
    /// interpreting the request as Read and advancing the shared offset.
    Pread = 125,
    /// Query the caller's connected socket, words[0] = fd. On success
    /// reply[1..4] carries the interface IPv4, prefix length and peer IPv4.
    /// reply[4..6] is the NIC key when available.
    SocketIpv4 = 126,
    /// Bind a fresh UDP socket to an active local IPv4, port (0 allocates)
    /// and optional NIC key. The address must select exactly one interface.
    UdpBind = 127,
    /// Query the bound IPv4 and actual UDP port in reply[1..3].
    UdpLocal = 128,
    /// Nonblocking datagram I/O. Unlike SendTo and RecvFrom, never enqueue
    /// a deferred request. The absolute monotonic deadline is in words[5].
    UdpTrySend = 129,
    /// Consume one datagram or return EAGAIN. EMSGSIZE consumes a truncated
    /// datagram without delivering its prefix as a successful receive.
    UdpTryRecv = 130,
    /// One foreground playback stream. No raw mixer, input or volume RPCs.
    AudioStream = 131,
    /// One explicitly authorized foreground microphone session.
    Microphone = 132,
    /// Private posixd to seriald one-shot confirmation.
    SerialMicConsent = 133,
    /// Host root only. Bounded per-jail process, socket and filter diagnostics.
    JailInspect = 134,
    /// Permanently suppress memory dumps for this process and its forks.
    DisableCore = 135,
    /// Atomic same-directory rename that fails if any entry exists.
    RenameNew = 136,
    /// Mixer output and volume for a logged-in local session.
    AudioOutput = 137,
}

pub const PLAYBACK_OPEN: u64 = 1;
pub const PLAYBACK_WRITE: u64 = 2;
pub const PLAYBACK_STATUS: u64 = 3;
pub const PLAYBACK_CLOSE: u64 = 4;
pub const PLAYBACK_RELAY_BADGE: u64 = 1;
pub const PLAYBACK_IDLE_NS: u64 = 1_000_000_000;
/// Up to 120 ms of stereo 48 kHz signed 16-bit PCM.
pub const PLAYBACK_MAX_FRAMES: usize = 5760;

/// Validate both sides of the playback relay. An opening request has no
/// token. All subsequent operations reference a live audiod generation.
pub fn playback_request(msg: &crate::ipc::IpcMsg, now: u64) -> Result<(), i32> {
    let [op, token, frames, reserved, spare, deadline] = msg.words;
    let writing = op == PLAYBACK_WRITE;
    if msg.tag != PosixOp::AudioStream as u64 || !(PLAYBACK_OPEN..=PLAYBACK_CLOSE).contains(&op)
        || (op == PLAYBACK_OPEN) != (token == 0)
        || reserved != 0 || spare != 0
        || msg.cap_count != u8::from(writing)
        || (writing && msg.caps[0] == 0)
        || writing != (frames > 0) || frames > PLAYBACK_MAX_FRAMES as u64
    {
        return Err(-EINVAL);
    }
    if deadline <= now {
        return Err(-ETIMEDOUT);
    }
    Ok(())
}

/// Validate the UDP request before forwarding any client capability.
pub fn udp_request(msg: &crate::ipc::IpcMsg, now_ns: u64) -> Result<(), i32> {
    let [fd, n, addr, port, reserved, deadline] = msg.words;
    let send = msg.tag == PosixOp::UdpTrySend as u64;
    let recv = msg.tag == PosixOp::UdpTryRecv as u64;
    if fd > i32::MAX as u64 || msg.cap_count != u8::from(send || recv) {
        return Err(-EINVAL);
    }
    if send || recv {
        if msg.caps[0] == 0 || reserved != 0
            || (send && (addr == 0 || addr > u32::MAX as u64 || port == 0 || port > u16::MAX as u64))
            || (recv && (addr != 0 || port != 0))
        {
            return Err(-EINVAL);
        }
        if n > UDP_MAX_PAYLOAD as u64 {
            return Err(-EMSGSIZE);
        }
    } else if msg.tag == PosixOp::UdpBind as u64 {
        if n == 0 || n > u32::MAX as u64 || addr > u16::MAX as u64 {
            return Err(-EINVAL);
        }
    } else if msg.tag != PosixOp::UdpLocal as u64 || msg.words[1..5] != [0; 4] {
        return Err(-EINVAL);
    }
    if deadline <= now_ns {
        return Err(-ETIMEDOUT);
    }
    Ok(())
}

/// Decode a single positional read into the caller's shared memory.
pub fn pread_request(msg: &crate::ipc::IpcMsg) -> Result<[usize; 3], i32> {
    let [fd, count, offset, ..] = msg.words;
    if msg.tag != PosixOp::Pread as u64 || msg.cap_count != 1 || msg.caps[0] == 0
        || count > BLK_PROC_MAX_BYTES as u64 || offset > i64::MAX as u64
    {
        return Err(-EINVAL);
    }
    if fd > i32::MAX as u64 {
        return Err(-EBADF);
    }
    Ok([fd as usize, count as usize, offset as usize])
}

/// Bind the format to the selected bus and slot, including the (0,0) default.
pub fn camera_selector(msg: &crate::ipc::IpcMsg) -> Result<[u64; 3], i32> {
    let [bus, slot, _, _, _, format] = msg.words;
    if msg.tag != PosixOp::CameraCapture as u64 || msg.cap_count != 1 || msg.caps[0] == 0
        || bus > 255 || slot > 255 || (bus == 0) != (slot == 0)
        || !matches!(format, CAMERA_MJPEG | CAMERA_YUY2 | CAMERA_MJPEG_STREAM)
    {
        return Err(-EINVAL);
    }
    Ok([bus, slot, format])
}

/// Only the POSIX server may start, poll or cancel work through vfsd.
pub fn camera_relay_timeout(msg: &crate::ipc::IpcMsg, has_usb: bool, now_ns: u64) -> Result<u64, i32> {
    if msg.badge != POSIX_VFS_BADGE {
        return Err(-EPERM);
    }
    camera_selector(msg)?;
    let [_, _, token, abort, deadline, _] = msg.words;
    if abort > 1 || (abort != 0 && token == 0) {
        return Err(-EINVAL);
    }
    if !has_usb {
        return Err(-ENODEV);
    }
    if deadline <= now_ns {
        return Err(-ETIMEDOUT);
    }
    Ok((deadline - now_ns).min(CAMERA_DISPATCH_NS))
}

/// Packed YUY2 stores two adjacent pixels in four bytes, with no row padding.
pub fn camera_yuy2_len(width: u32, height: u32) -> Option<usize> {
    if width == 0 || width & 1 != 0 || width > u16::MAX as u32
        || height == 0 || height > u16::MAX as u32
    {
        return None;
    }
    let bytes = u64::from(width) * u64::from(height) * 2;
    (bytes <= BLK_PROC_MAX_BYTES as u64).then_some(bytes as usize)
}

/// Validate the extent against the requested format before accessing the frame.
pub fn camera_result(msg: &crate::ipc::IpcMsg, format: u64) -> Result<(usize, u32, u32), i32> {
    let [n, w, h, ..] = msg.words;
    if (n as i64) < 0 {
        return Err(i32::try_from(n as i64).unwrap_or(-EIO));
    }
    if !(4..=BLK_PROC_MAX_BYTES as u64).contains(&n)
        || !(1..=65535).contains(&w) || !(1..=65535).contains(&h)
        || !matches!(format, CAMERA_MJPEG | CAMERA_YUY2 | CAMERA_MJPEG_STREAM)
        || (format == CAMERA_YUY2 && camera_yuy2_len(w as u32, h as u32) != Some(n as usize))
    {
        return Err(-EIO);
    }
    Ok((n as usize, w as u32, h as u32))
}

/// Pack an exact netd interface name. Zero preserves ordinary bind routing.
pub fn nic_binding_key(name: &str) -> Option<[u64; 2]> {
    if !(1..=16).contains(&name.len())
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    let mut bytes = [0; 16];
    bytes[..name.len()].copy_from_slice(name.as_bytes());
    let (lo, hi) = bytes.split_at(8);
    Some([u64::from_le_bytes(lo.try_into().ok()?), u64::from_le_bytes(hi.try_into().ok()?)])
}

pub const TMUX_LISTEN: u64 = 1;
pub const TMUX_ATTACH: u64 = 2;
pub const TMUX_LIST: u64 = 3;
pub const TMUX_KILL: u64 = 4;

pub fn valid_tmux_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

/// A terminal session is private even from another jail's UID 0.
pub const fn same_tmux_owner(
    daemon: crate::perm::Credentials,
    daemon_jail: u32,
    client: crate::perm::Credentials,
    client_jail: u32,
) -> bool {
    daemon_jail == client_jail
        && daemon.uid == daemon.euid
        && daemon.uid == client.uid
        && client.uid == client.euid
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn playback_limits_foreground_relay_to_one_stereo_block() {
        let mut msg = crate::ipc::IpcMsg {
            tag: PosixOp::AudioStream as u64,
            words: [PLAYBACK_OPEN, 0, 0, 0, 0, 100],
            ..Default::default()
        };
        assert_eq!(playback_request(&msg, 99), Ok(()));
        assert_eq!(playback_request(&msg, 100), Err(-ETIMEDOUT));
        msg.words[1] = 7;
        assert_eq!(playback_request(&msg, 0), Err(-EINVAL));
        for op in [PLAYBACK_STATUS, PLAYBACK_CLOSE] {
            msg.words[0] = op;
            assert_eq!(playback_request(&msg, 0), Ok(()));
        }
        msg.words = [PLAYBACK_WRITE, 7, PLAYBACK_MAX_FRAMES as u64, 0, 0, 100];
        assert_eq!(playback_request(&msg, 0), Err(-EINVAL));
        msg.cap_count = 1;
        msg.caps[0] = 9;
        assert_eq!(playback_request(&msg, 0), Ok(()));
        for (idx, value) in [(0, 9), (1, 0), (2, 0), (2, PLAYBACK_MAX_FRAMES as u64 + 1), (3, 1), (4, 1)] {
            let mut invalid = msg;
            invalid.words[idx] = value;
            assert_eq!(playback_request(&invalid, 0), Err(-EINVAL));
        }
        msg.cap_count = 2;
        assert_eq!(playback_request(&msg, 0), Err(-EINVAL));
    }

    #[test]
    fn udp_requests_validate_caps_lengths_endpoints_and_deadlines() {
        let ip = u32::from_be_bytes([10, 1, 2, 3]) as u64;
        let mut msg = crate::ipc::IpcMsg {
            tag: PosixOp::UdpBind as u64,
            words: [3, ip, 0, 0, 0, 100],
            ..Default::default()
        };
        assert_eq!(udp_request(&msg, 99), Ok(()));
        assert_eq!(udp_request(&msg, 100), Err(-ETIMEDOUT));
        msg.words[2] = 65536;
        assert_eq!(udp_request(&msg, 0), Err(-EINVAL));
        msg.tag = PosixOp::UdpLocal as u64;
        assert_eq!(udp_request(&msg, 0), Err(-EINVAL));
        msg.words = [3, 0, 0, 0, 0, 100];
        assert_eq!(udp_request(&msg, 0), Ok(()));
        msg.cap_count = 1;
        assert_eq!(udp_request(&msg, 0), Err(-EINVAL));
        msg.tag = PosixOp::UdpTrySend as u64;
        msg.words = [3, UDP_MAX_PAYLOAD as u64, ip, 5001, 0, 100];
        assert_eq!(udp_request(&msg, 0), Err(-EINVAL));
        msg.caps[0] = 7;
        assert_eq!(udp_request(&msg, 0), Ok(()));
        msg.words[1] += 1;
        assert_eq!(udp_request(&msg, 0), Err(-EMSGSIZE));
        msg.words[1] = 0;
        for (idx, value) in [(0, u64::MAX), (2, 1 << 32), (3, 0), (3, 65536), (4, 1)] {
            let mut invalid = msg;
            invalid.words[idx] = value;
            assert_eq!(udp_request(&invalid, 0), Err(-EINVAL));
        }
        msg.tag = PosixOp::UdpTryRecv as u64;
        assert_eq!(udp_request(&msg, 0), Err(-EINVAL));
        msg.words = [3, 0, 0, 0, 0, 100];
        assert_eq!(udp_request(&msg, 0), Ok(()));
        msg.cap_count = 2;
        assert_eq!(udp_request(&msg, 0), Err(-EINVAL));
        msg.tag = PosixOp::RecvFrom as u64;
        msg.cap_count = 0;
        assert_eq!(udp_request(&msg, 0), Err(-EINVAL));
    }

    #[test]
    fn camera_relay_requires_posix_and_a_live_bounded_request() {
        let mut msg = crate::ipc::IpcMsg {
            tag: PosixOp::CameraCapture as u64,
            words: [0, 0, 0, 0, 100, 0],
            caps: [7, 0, 0, 0],
            cap_count: 1,
            ..Default::default()
        };
        for badge in [0, 2, u64::MAX] {
            msg.badge = badge;
            assert_eq!(camera_relay_timeout(&msg, true, 1), Err(-EPERM));
        }
        msg.badge = POSIX_VFS_BADGE;
        assert_eq!(camera_relay_timeout(&msg, false, 1), Err(-ENODEV));
        assert_eq!(camera_relay_timeout(&msg, true, 100), Err(-ETIMEDOUT));
        assert_eq!(camera_relay_timeout(&msg, true, 99), Ok(1));
        for (i, value) in [(0, 1), (1, 1), (3, 1), (3, 2), (5, 2), (5, u64::MAX)] {
            let mut bad = msg;
            bad.words[i] = value;
            assert_eq!(camera_relay_timeout(&bad, true, 1), Err(-EINVAL));
        }
        msg.words = [1, 255, 32, 1, u64::MAX, 0];
        assert_eq!(camera_relay_timeout(&msg, true, 0), Ok(CAMERA_DISPATCH_NS));
        assert!(camera_selector(&crate::ipc::IpcMsg { tag: PosixOp::BlkRead as u64, ..msg }).is_err());
        for cap_count in [0, 2, 255] {
            assert!(camera_selector(&crate::ipc::IpcMsg { cap_count, ..msg }).is_err());
        }
        msg.words[0] = 257;
        assert!(camera_selector(&msg).is_err());
    }

    #[test]
    fn camera_format_is_part_of_the_selector_for_start_poll_and_cancel() {
        let mut msg = crate::ipc::IpcMsg {
            tag: PosixOp::CameraCapture as u64,
            badge: POSIX_VFS_BADGE,
            caps: [7, 0, 0, 0],
            cap_count: 1,
            ..Default::default()
        };
        for (bus, slot) in [(0, 0), (1, 255)] {
            for (token, cancel) in [(0, 0), (32, 0), (32, 1)] {
                msg.words = [bus, slot, token, cancel, 100, CAMERA_MJPEG];
                let jpeg = camera_selector(&msg).unwrap();
                assert_eq!(jpeg, [bus, slot, CAMERA_MJPEG]);
                assert_eq!(camera_relay_timeout(&msg, true, 1), Ok(99));
                msg.words[5] = CAMERA_YUY2;
                assert_ne!(camera_selector(&msg).unwrap(), jpeg);
                assert_eq!(camera_relay_timeout(&msg, true, 1), Ok(99));
                msg.words[5] = 1 + (1 << 32);
                assert_eq!(camera_relay_timeout(&msg, true, 1), Err(-EINVAL));
            }
        }
    }

    #[test]
    fn camera_reply_has_bounded_nonzero_dimensions_and_length() {
        let max = BLK_PROC_MAX_BYTES as u64;
        let result = |n, w, h| camera_result(&crate::ipc::IpcMsg {
            words: [n, w, h, 0, 0, 0], ..Default::default()
        }, CAMERA_MJPEG);
        assert_eq!(result(max, 640, 480), Ok((BLK_PROC_MAX_BYTES, 640, 480)));
        assert_eq!(result((-EAGAIN) as u64, u64::MAX, 0), Err(-EAGAIN));
        for (n, w, h) in [(0, 1, 1), (3, 1, 1), (max + 1, 1, 1), (4, 0, 1),
            (4, 1, 0), (4, 65536, 1), (4, 1, u64::MAX), (i64::MIN as u64, 1, 1)]
        {
            assert_eq!(result(n, w, h), Err(-EIO));
        }
    }

    #[test]
    fn yuy2_replies_require_complete_pixel_pairs_and_exact_length() {
        let result = |n, w, h| camera_result(&crate::ipc::IpcMsg {
            words: [n, w, h, 0, 0, 0], ..Default::default()
        }, CAMERA_YUY2);
        let max = BLK_PROC_MAX_BYTES as u64;
        assert_eq!(result(4, 2, 1), Ok((4, 2, 1)));
        assert_eq!(result(153600, 320, 240), Ok((153600, 320, 240)));
        assert_eq!(result(max, 512, 256), Ok((BLK_PROC_MAX_BYTES, 512, 256)));
        assert_eq!(result((-EAGAIN) as u64, u64::MAX, 0), Err(-EAGAIN));
        for (n, w, h) in [
            (153599, 320, 240), (153601, 320, 240), (12, 3, 2), (0, 0, 2), (0, 2, 0),
            (max + 512, 512, 257), (131072, 65536, 1), (max, 2, 65536), (4, u64::MAX, 1),
        ] {
            assert_eq!(result(n, w, h), Err(-EIO));
        }
        for (w, h) in [(0, 2), (2, 0), (3, 2), (65536, 1), (2, 65536),
            (640, 480), (65534, 65535), (u32::MAX - 1, u32::MAX)]
        {
            assert_eq!(camera_yuy2_len(w, h), None);
        }
    }

    #[test]
    fn nic_binding_never_aliases_a_default_or_truncated_name() {
        assert_eq!(nic_binding_key("eth0"), Some([u64::from_le_bytes(*b"eth0\0\0\0\0"), 0]));
        assert!(nic_binding_key("rtl8168-eth0").is_some());
        assert_ne!(nic_binding_key("rtl8168-eth0"), nic_binding_key("rtl8168-eth1"));
        assert_ne!(nic_binding_key("usb0"), nic_binding_key("usb1"));
        for name in ["", "eth0\0", "eth 0", "12345678901234567"] {
            assert_eq!(nic_binding_key(name), None);
        }
    }

    #[test]
    fn private_files_require_exact_permissions_owner_links_and_length() {
        let mut st = PosixStat {
            st_mode: S_IFREG | 0o400, st_uid: 27, st_nlink: 1,
            st_size: PRIVATE_FILE_MAX as i64, ..Default::default()
        };
        assert_eq!(private_file_len(&st, 27), Ok(PRIVATE_FILE_MAX));
        assert_eq!(private_file_len(&st, 0), Err(-EACCES));
        for n in [0, 2, u32::MAX] {
            assert_eq!(private_file_len(&PosixStat { st_nlink: n, ..st }, 27), Err(-EACCES));
        }
        for n in [-1, 0, PRIVATE_FILE_MAX as i64 + 1, i64::MAX] {
            assert_eq!(private_file_len(&PosixStat { st_size: n, ..st }, 27), Err(-EINVAL));
        }
        st.st_size = 1;
        for mode in 0..=0o177777 {
            st.st_mode = mode;
            assert_eq!(private_file_len(&st, 27).is_ok(), matches!(mode, 0o100400 | 0o100600));
        }
    }

    #[test]
    fn positional_reads_require_one_window_and_a_nonnegative_offset() {
        assert_eq!(PosixOp::Read as u64, 22);
        assert_eq!(PosixOp::Pread as u64, 125);
        let msg = crate::ipc::IpcMsg {
            tag: PosixOp::Pread as u64,
            words: [3, BLK_PROC_MAX_BYTES as u64, 1 << 35, 0, 0, 0],
            caps: [7, 0, 0, 0],
            cap_count: 1,
            ..Default::default()
        };
        assert_eq!(pread_request(&msg), Ok([3, BLK_PROC_MAX_BYTES, 1 << 35]));
        for (i, value, errno) in [
            (0, 1 << 32, EBADF),
            (1, BLK_PROC_MAX_BYTES as u64 + 1, EINVAL),
            (2, 1 << 63, EINVAL),
            (2, u64::MAX, EINVAL),
        ] {
            let mut bad = msg;
            bad.words[i] = value;
            assert_eq!(pread_request(&bad), Err(-errno));
        }
        for cap_count in [0, 2, 255] {
            assert!(pread_request(&crate::ipc::IpcMsg { cap_count, ..msg }).is_err());
        }
        assert!(pread_request(&crate::ipc::IpcMsg { caps: [0; 4], ..msg }).is_err());
    }

    #[test]
    fn directory_records_preserve_the_legacy_layout_and_never_guess_a_truncated_name() {
        assert_eq!(PosixOp::GetDents as u64, 31);
        assert_eq!(PosixOp::GetDentsLong as u64, 124);
        assert_eq!(core::mem::size_of::<PosixDirent>(), 80);
        assert_eq!(core::mem::size_of::<PosixDirentLong>(), 272);
        assert_eq!(DIRENTS_LONG_MAX, 963);
        for n in [1, 62, 63, 64, 254, 255, 256] {
            let buf = [b'x'; 256];
            let name = core::str::from_utf8(&buf[..n]).unwrap();
            let legacy = PosixDirent::encode(9, 2, name).unwrap();
            assert_eq!(legacy.d_namlen as usize, n.min(63));
            assert_eq!(legacy.checked_name(), if n < 63 { Ok(name) } else { Err(-ENAMETOOLONG) });
            let long = PosixDirentLong::encode(9, 2, name);
            if n > 255 {
                assert_eq!(long.unwrap_err(), -ENAMETOOLONG);
            } else {
                let record = long.unwrap();
                assert_eq!(record.checked_name(), Ok(name));
                assert_eq!((record.d_ino, record.d_type), (9, 2));
                assert!(record.d_name[n..].iter().all(|&b| b == 0));
            }
        }
        for bad in ["", "../other", "bad\0name"] {
            assert_eq!(PosixDirentLong::encode(1, 1, bad).unwrap().checked_name(), Err(-EIO));
        }
        let mut bad = PosixDirentLong::encode(1, 1, "ok").unwrap();
        bad.d_name[2] = b'x';
        assert_eq!(bad.checked_name(), Err(-EIO));
        bad.d_name[2] = 0;
        bad.d_name[0] = 0xff;
        assert_eq!(bad.checked_name(), Err(-EIO));
    }

    fn dirent(name: &str) -> PosixDirent {
        let mut entry = PosixDirent {
            d_namlen: name.len() as u8,
            d_ino: 11,
            ..Default::default()
        };
        entry.d_name[..name.len()].copy_from_slice(name.as_bytes());
        entry
    }

    #[test]
    fn core_dump_budget_bounds_bytes_and_files_across_boots() {
        let entries = [dirent("."), dirent(".."), dirent("core.sh.8")];
        let mut st = PosixStat {
            st_mode: S_IFREG | 0o600,
            st_ino: 11,
            st_nlink: 1,
            ..Default::default()
        };
        assert_eq!(core_dump_budget(&entries, |_| Ok(st)), Ok(MAX_CORE_BYTES));
        st.st_size = (MAX_CORE_DIRECTORY_BYTES - crate::vm::PAGE_SIZE) as i64;
        assert_eq!(core_dump_budget(&entries, |_| Ok(st)), Ok(crate::vm::PAGE_SIZE));
        st.st_size += 1;
        assert_eq!(core_dump_budget(&entries, |_| Ok(st)), Err(-EDQUOT));
        let full = [PosixDirent::default(); MAX_CORE_FILES + 2];
        assert_eq!(core_dump_budget(&full, |_| unreachable!()), Err(-EDQUOT));
    }

    #[test]
    fn core_dump_budget_requires_a_complete_listing_and_regular_files() {
        let entries = [dirent("."), dirent(".."), dirent("core.sh.8")];
        assert_eq!(core_dump_budget(&entries[..1], |_| unreachable!()), Err(-EIO));
        assert_eq!(core_dump_budget(&entries, |_| Err(-EACCES)), Err(-EACCES));
        let symlink = PosixStat { st_mode: S_IFLNK, st_ino: 11, ..Default::default() };
        assert_eq!(core_dump_budget(&entries, |_| Ok(symlink)), Err(-EIO));
        let private = PosixStat { st_mode: S_IFREG | 0o400, st_ino: 11, st_nlink: 1, ..Default::default() };
        assert_eq!(core_dump_budget(&entries, |_| Ok(private)), Ok(MAX_CORE_BYTES));
        for insecure in [
            PosixStat { st_uid: 1, ..private },
            PosixStat { st_gid: 1, ..private },
            PosixStat { st_nlink: 2, ..private },
            PosixStat { st_mode: S_IFREG | 0o644, ..private },
        ] {
            assert_eq!(core_dump_budget(&entries, |_| Ok(insecure)), Err(-EACCES));
        }
        let mut bad = entries;
        bad[2].d_namlen = 63;
        assert_eq!(core_dump_budget(&bad, |_| unreachable!()), Err(-EIO));
    }

    #[test]
    fn parse_signal_numeric_and_named() {
        assert_eq!(parse_signal("0"), Some(0));
        assert_eq!(parse_signal("9"), Some(SIGKILL));
        assert_eq!(parse_signal("15"), Some(SIGTERM));
        assert_eq!(parse_signal("64"), Some(64));
        assert_eq!(parse_signal("65"), None);
        assert_eq!(parse_signal("-1"), None);
        assert_eq!(parse_signal(""), None);

        assert_eq!(parse_signal("KILL"), Some(SIGKILL));
        assert_eq!(parse_signal("SIGKILL"), Some(SIGKILL));
        assert_eq!(parse_signal("sigterm"), Some(SIGTERM));
        assert_eq!(parse_signal("int"), Some(SIGINT));
        assert_eq!(parse_signal("SIGHUP"), Some(SIGHUP));
        assert_eq!(parse_signal("abrt"), Some(SIGABRT));
        assert_eq!(parse_signal("xcpu"), Some(SIGXCPU));
        assert_eq!(parse_signal("BOGUS"), None);

        assert_eq!(signal_name(SIGKILL), Some("KILL"));
        assert_eq!(signal_name(SIGTERM), Some("TERM"));
        assert_eq!(signal_name(99), None);
    }
}
