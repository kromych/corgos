//! Core process, file-descriptor, pipe, ELF64 loader, and deferred-I/O state for `posixd`.
//!
//! Holds the runtime tables shared between native `libposix` IPC handlers (`bin/posixd.rs`)
//! and the Linux syscall personality (`linux_jail/`): process entries, open file
//! descriptions, pipes, socket metadata, futex wait queues, jail quotas/filters,
//! symlink and parsed-ELF caches, and `vfsd` shared-memory IPC helpers.
//!
//! Limitations: each process is limited to `MAX_FDS` (256) open descriptors; pipes buffer
//! up to 2 MiB in memory; and unlinked-while-open files are snapshotted into memory up to
//! 16 MiB instead of relying on on-disk orphan inodes.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::rc::Rc;
use core::cell::RefCell;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::{
    CapId, CapKind, CapRights, CAP_NULL, CAP_PERF_READER,
    CAP_POSIX_ENDPOINT, CAP_SELF_ASPACE,
};
use corgos_abi::elf64::{EM_AARCH64, EM_X86_64};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::perf::PerfImages;
use corgos_abi::perm::{check_kill_allowed, Credentials};
use corgos_abi::posix::*;
use corgos_abi::previous::{BootReason, BootStats};
use corgos_abi::sysctl::{SysctlAction, SysctlStore, SYSCTL_OP_GET, SYSCTL_OP_LIST, SYSCTL_OP_SET};
use corgos_audio::protocol::AUDIO_OP_SET_VOLUME;
use corgos_gfx::wayland::{WL_DISP_AUTO, WL_DISP_INTERNAL, WL_OP_CLIENT_EXIT, WL_OP_DISPLAY_CTRL};
use corgos_abi::vm::{
    VmPerms, PAGE_SIZE, SMALL_STACK_PAGES, STACK_BAND_SIZE, USER_STACK_PAGES,
};
use corgos_elf_posix::console_lock::IdleWatch;
use corgos_elf_posix::coredump::CoreFileMapping;
use corgos_elf_posix::elf_loader::{
    build_initial_stack_pages_with_creds, extract_interp_path, plan_elf64_load, relocated_run, Layout, LoadedElfPlan,
};
use corgos_elf_posix::jail::{
    is_confined_to_jail, resolve_in_jail_with_symlinks_opt, DEFAULT_LINUX_JAIL_ROOT,
};
use corgos_elf_posix::linux_abi::*;
use crate::jail_mgr::JailManager;
use crate::{
    serial_ep_for_tty, serial_vt_for_tty, tty_for_vt, NUM_VTS, SLOT_AUDIO_EP, SLOT_GFX_EP,
    SLOT_JAIL_CTRL, SLOT_NET_EP, SLOT_SVC_EP, SLOT_VFS_EP,
};
use libcorgo::{heap, sys};

pub const MAX_FDS: usize = 256;
pub const MAX_PROCS: usize = 256;
pub const MAX_PIPES: usize = 512;
pub const MAX_OPEN_FILES: usize = 4096;
const MAX_UNLINKED_BYTES: usize = 16 * 1024 * 1024;
type UnlinkedFile = Rc<RefCell<Vec<u8>>>;
pub const PIPE_BUF_CAP: usize = 2 * 1024 * 1024;
pub const IPC_SHM_MAX: usize = 262_144;
pub const IPC_SHM_PAGES: usize = IPC_SHM_MAX / 4096;
pub const WAKE_SERIAL: u32 = 1 << 0;
pub const WAKE_NET: u32 = 1 << 1;
pub const WAKE_PIPE: u32 = 1 << 2;
pub const WAKE_TIMER: u32 = 1 << 3;
const ENOEXEC_OR_INVAL: i32 = 8; // `ENOEXEC`

/// Spread user processes across all available CPUs, favoring non-daemon CPUs (`4..cpu_count`)
/// on 5+ CPU systems and CPUs `1`/`3` over CPU `0` (`posixd`) and CPU `2` (`netd`) on 4-CPU systems.
#[inline]
pub fn pick_user_cpu(pid: u32, cpu_count: u32) -> u32 {
    if cpu_count > 4 {
        let extra = cpu_count - 4;
        // Weight dedicated user CPUs `4..cpu_count` 2x over daemon-hosting CPUs `0..4`.
        let cycle = extra * 2 + 4;
        let slot = pid % cycle;
        if slot < extra * 2 {
            4 + (slot % extra)
        } else {
            const DAEMON_ORDER: [u32; 4] = [1, 3, 2, 0];
            DAEMON_ORDER[(slot - extra * 2) as usize]
        }
    } else if cpu_count == 4 {
        const ORDER: [u32; 6] = [1, 3, 1, 3, 2, 0];
        ORDER[(pid as usize) % ORDER.len()]
    } else {
        pid % cpu_count.max(1)
    }
}

#[derive(Clone)]
pub enum FdKind {
    SerialTty(u8),
    NullDev,
    ZeroDev,
    RandomDev,
    VirtualFile { content: Vec<u8>, offset: usize },
    /// Handle into `PosixState::open_files` (shared across `fork`/`dup`/`dup2` per POSIX).
    VfsFile(u32),
    PipeRead(u64),
    PipeWrite(u64),
    Socket(u32),
}

/// Shared POSIX Open File Description (`struct file`) referenced by one or more FDs across processes.
pub struct OpenFileDesc {
    pub private: bool,
    pub path: String,
    /// Attachment or mount selected at Open. Shared by dup/fork, zero on the built-in filesystems.
    pub media_id: u64,
    pub offset: usize,
    pub flags: u32,
    pub refs: usize,
    /// When unlinked while still open (`tmpfile()`, shell here-docs), holds the live file payload
    /// in memory until the final referencing FD closes.
    pub unlinked_data: Option<UnlinkedFile>,
}

pub struct ThreadMeta {
    pub tid: u32,
    pub pid: u32,
    pub clear_child_tid: u64,
}

pub struct PendingFutex {
    pub reply_cap: CapId,
    pub deadline_ns: u64,
}

pub struct PendingPipeRead {
    pub pid: u32,
    pub reply_cap: CapId,
    pub shm_cap: CapId,
    pub max_len: usize,
    /// When set, deliver pipe bytes directly to a foreign Linux guest VA via `sys::vm_write`.
    pub linux_dst: Option<(CapId, u64)>,
}

pub struct Pipe {
    pub buf: VecDeque<u8>,
    pub readers: usize,
    pub writers: usize,
    pub waiting_reads: VecDeque<PendingPipeRead>,
    pub is_pty: bool,
    pub pty_cols: u16,
    pub pty_rows: u16,
    pub pty_canonical: bool,
    pub pty_echo: bool,
}

impl Pipe {
    pub fn new(readers: usize, writers: usize) -> Self {
        Self {
            buf: VecDeque::new(),
            readers,
            writers,
            waiting_reads: VecDeque::new(),
            is_pty: false,
            pty_cols: 80,
            pty_rows: 24,
            pty_canonical: true,
            pty_echo: true,
        }
    }
    /// Bulk-append as many bytes of `src` as fit within `PIPE_BUF_CAP` using slice copies.
    pub fn push_slice(&mut self, src: &[u8]) -> usize {
        let avail = PIPE_BUF_CAP.saturating_sub(self.buf.len());
        let n = src.len().min(avail);
        if n > 0 {
            // Jump directly to `PIPE_BUF_CAP` on bulk writes (>= 16 KiB) to avoid repeated
            // geometric `VecDeque` reallocations while keeping small command pipes tiny.
            if n >= 16384 && self.buf.capacity() < PIPE_BUF_CAP {
                self.buf.reserve_exact(PIPE_BUF_CAP - self.buf.len());
            }
            self.buf.extend(&src[..n]);
        }
        n
    }

    /// Bulk-pop up to `dst.len()` bytes from the pipe ring into `dst` using at most two memcpys.
    pub fn pop_into_slice(&mut self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.buf.len());
        if n == 0 {
            return 0;
        }
        let (s1, s2) = self.buf.as_slices();
        let n1 = n.min(s1.len());
        dst[..n1].copy_from_slice(&s1[..n1]);
        let n2 = n - n1;
        if n2 > 0 {
            dst[n1..n].copy_from_slice(&s2[..n2]);
        }
        self.buf.drain(..n);
        n
    }
}

#[derive(Clone, Copy, Default)]
pub struct SocketMeta {
    pub proto: u8,
    pub local_port: u16,
    pub peer_ip: u32,
    pub peer_port: u16,
}

pub struct PendingWaitPid {
    pub target_pid: i32,
    pub options: i32,
    pub reply_cap: CapId,
    /// When set, write Linux `wstatus` (i32) into `(aspace_cap, status_va)` upon child state change.
    pub linux_status_out: Option<(CapId, u64)>,
}

pub enum DeferredIo {
    SerialRead { pid: u32, tty: u8, reply_cap: CapId, shm_cap: CapId, max_len: usize },
    NetAccept { pid: u32, sid: u32, reply_cap: CapId },
    NetConnect { pid: u32, sid: u32, reply_cap: CapId, deadline_ns: u64 },
    NetSend { pid: u32, sid: u32, reply_cap: CapId, shm_cap: CapId, len: usize, dst_ip: u32, dst_port: u16 },
    NetRecv { pid: u32, sid: u32, reply_cap: CapId, shm_cap: CapId, max_len: usize },
    NetPing { pid: u32, dst_ip: u32, seq: u16, reply_cap: CapId },
    NetDns { pid: u32, reply_cap: CapId, shm_cap: CapId, len: usize, deadline_ns: u64 },
    NetNtpSync { pid: u32, reply_cap: CapId, req_gen: u64 },
    /// Delayed reply used for jail network bandwidth token-bucket shaping.
    LinuxDelayReply { pid: u32, reply_cap: CapId, wake_ns: u64, ret_val: i64 },
    /// Blocking `poll()` waiting for socket, pipe, or serial readiness or timeout.
    PollWait { pid: u32, reply_cap: CapId, shm_cap: CapId, pfds: Vec<PollFd>, deadline_ns: u64 },
}

impl DeferredIo {
    pub fn owner_pid(&self) -> u32 {
        match *self {
            DeferredIo::SerialRead { pid, .. }
            | DeferredIo::NetAccept { pid, .. }
            | DeferredIo::NetConnect { pid, .. }
            | DeferredIo::NetSend { pid, .. }
            | DeferredIo::NetRecv { pid, .. }
            | DeferredIo::NetPing { pid, .. }
            | DeferredIo::NetDns { pid, .. }
            | DeferredIo::NetNtpSync { pid, .. }
            | DeferredIo::LinuxDelayReply { pid, .. }
            | DeferredIo::PollWait { pid, .. } => pid,
        }
    }

    /// Release capability slots held by a cancelled deferred I/O operation.
    pub fn discard_caps(self) {
        match self {
            DeferredIo::SerialRead { reply_cap, shm_cap, .. }
            | DeferredIo::NetSend { reply_cap, shm_cap, .. }
            | DeferredIo::NetRecv { reply_cap, shm_cap, .. }
            | DeferredIo::NetDns { reply_cap, shm_cap, .. }
            | DeferredIo::PollWait { reply_cap, shm_cap, .. } => {
                if shm_cap != 0 {
                    let _ = sys::cap_delete(shm_cap);
                }
                if reply_cap != 0 {
                    let _ = sys::cap_delete(reply_cap);
                }
            }
            DeferredIo::NetAccept { reply_cap, .. }
            | DeferredIo::NetConnect { reply_cap, .. }
            | DeferredIo::NetPing { reply_cap, .. }
            | DeferredIo::NetNtpSync { reply_cap, .. }
            | DeferredIo::LinuxDelayReply { reply_cap, .. } => {
                if reply_cap != 0 {
                    let _ = sys::cap_delete(reply_cap);
                }
            }
        }
    }
}

#[path = "tmux.rs"]
mod tmux;
#[path = "display.rs"]
mod display;
#[path = "session_lock.rs"]
mod session_lock;
#[path = "camera.rs"]
pub mod camera;
#[path = "playback.rs"]
mod playback;
#[path = "microphone.rs"]
mod microphone;

/// Weak identities only. A controlling terminal must never hold a pipe open
/// or delay EOF on disconnect. Pipe IDs are monotonic for the server lifetime.
#[derive(Clone, Copy)]
pub enum ControllingTty {
    Serial(u8),
    Pty { input: u64, output: u64 },
}

pub struct PosixProc {
    pub pid: u32,
    pub ppid: u32,
    /// Authenticated console leader PID, inherited across fork/exec. Zero for
    /// pre-login boot jobs, login prompts and non-console processes.
    pub console_session: u32,
    pub controlling_tty: Option<ControllingTty>,
    pub idle_watch: IdleWatch,
    /// Only the daemon owns a listener. Each shell and its descendants
    /// share a window ID, even after a background job is orphaned.
    mux: Option<tmux::Listener>,
    pub mux_window: u32,
    /// Login UID inherited across fork, su, sudo and exec.
    pub origin_uid: u32,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    pub cwd: String,
    pub exe_path: String,
    pub images: PerfImages,
    pub core_files: Vec<CoreFileMapping>,
    pub envp: Vec<String>,
    pub umask: u32,
    pub jail_id: u32,
    pub jail_root: Option<String>,
    pub exited: bool,
    pub exit_status: i32,
    pub stopped: bool,
    pub stop_sig: i32,
    pub stop_reported: bool,
    pub cont_reported: bool,
    /// Current foreground job leader PID owned by this interactive shell (`0` = none).
    pub fg_pid: u32,
    pub pending_signals: u64,
    pub sigchld_handled: bool,
    pub fds: Vec<Option<FdKind>>,
    pub fd_cloexec: Vec<bool>,
    pub fd_nonblock: Vec<bool>,
    pub waiters: Vec<PendingWaitPid>,
    pub aspace_cap: Option<CapId>,
    /// Native fork reservation until either side supplies the child's address space.
    pub fork_pending: bool,
    /// Deferred fault notification `(tid, raw_code, fault_addr, flags)` if a forked child
    /// faulted before the parent's `PosixOp::ForkBind` delivered `aspace_cap`.
    pub pending_fault: Option<(u32, i32, u64, u32)>,
    /// Active `netd` packet capture session IDs opened by this process (`NetCapOpen`),
    /// automatically closed on process exit or signal termination so rings cannot leak.
    pub cap_ids: Vec<u32>,
    pub brk_cur: u64,
    pub mmap_next: u64,
}

impl PosixProc {
    pub fn new_on_tty(pid: u32, ppid: u32, cwd: String, tty: u8) -> Self {
        Self::new_with_stdio(pid, ppid, cwd, FdKind::SerialTty(tty))
    }

    pub fn new_detached(pid: u32, ppid: u32, cwd: String) -> Self {
        Self::new_with_stdio(pid, ppid, cwd, FdKind::NullDev)
    }

    fn new_with_stdio(pid: u32, ppid: u32, cwd: String, stdio: FdKind) -> Self {
        let controlling_tty = match stdio {
            FdKind::SerialTty(tty) => Some(ControllingTty::Serial(tty)),
            _ => None,
        };
        let mut fds = vec![None; MAX_FDS];
        fds[0] = Some(stdio.clone());
        fds[1] = Some(stdio.clone());
        fds[2] = Some(stdio);
        Self {
            pid,
            ppid,
            console_session: 0,
            controlling_tty,
            idle_watch: IdleWatch::default(),
            mux: None,
            mux_window: 0,
            origin_uid: 0,
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            cwd,
            exe_path: String::from("/bin/sh"),
            images: PerfImages::default(),
            core_files: Vec::new(),
            envp: vec![
                String::from("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
                String::from("HOME=/root"),
                String::from("TERM=vt100"),
                String::from("LANG=C"),
                String::from("LC_ALL=C"),
                String::from("TMPDIR=/tmp"),
            ],
            umask: 0o022,
            jail_id: 0,
            jail_root: None,
            exited: false,
            exit_status: 0,
            stopped: false,
            stop_sig: 0,
            stop_reported: true,
            cont_reported: true,
            fg_pid: 0,
            pending_signals: 0,
            sigchld_handled: false,
            fds,
            fd_cloexec: vec![false; MAX_FDS],
            fd_nonblock: vec![false; MAX_FDS],
            waiters: Vec::new(),
            aspace_cap: None,
            fork_pending: false,
            pending_fault: None,
            cap_ids: Vec::new(),
            brk_cur: 0x0000_0000_0080_0000,
            mmap_next: 0,
        }
    }

    pub fn creds(&self) -> Credentials {
        Credentials {
            uid: self.uid,
            gid: self.gid,
            euid: self.euid,
            egid: self.egid,
        }
    }

    pub fn alloc_fd(&mut self, kind: FdKind) -> Result<i32, i32> {
        self.alloc_fd_with_cloexec(kind, false)
    }

    pub fn alloc_fd_with_cloexec(&mut self, kind: FdKind, cloexec: bool) -> Result<i32, i32> {
        for (i, slot) in self.fds.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(kind);
                if i < self.fd_cloexec.len() {
                    self.fd_cloexec[i] = cloexec;
                    self.fd_nonblock[i] = false;
                }
                return Ok(i as i32);
            }
        }
        Err(-EMFILE)
    }
}

/// Pre-parsed ELF64 segment with non-zero pages grouped into <= 64 KiB `sys::vm_write` runs.
pub struct CachedSeg {
    pub va_start: u64,
    pub file_offset: u64,
    pub total_pages: u64,
    pub perms: VmPerms,
    pub relocations: Vec<u32>,
    pub write_runs: Vec<(u64, Vec<u8>)>,
}

/// `(st_mtime, st_size)`-validated parsed ELF64 load plan cached across `execve` calls.
pub struct CachedElf {
    pub alignment: u64,
    pub mtime: i64,
    pub size: usize,
    pub total_bytes: usize,
    pub entry_va: u64,
    pub program_entry_va: u64,
    pub phdr_va: u64,
    pub phent: u64,
    pub phnum: u64,
    pub interp_base: u64,
    pub brk_initial: u64,
    pub is_foreign_linux: bool,
    pub segs: Vec<CachedSeg>,
}

impl CachedElf {
    /// Relocate the mapping metadata per exec. Never cache a process's
    /// randomized addresses in the shared ELF template.
    fn debug_images(
        &self,
        layout: corgos_elf_posix::elf_loader::Layout,
    ) -> (PerfImages, Vec<CoreFileMapping>) {
        use corgos_elf_posix::elf_loader::INTERP_LOAD_BIAS;
        let mut images = PerfImages::default();
        let mut files = Vec::new();
        for seg in &self.segs {
            let interp = seg.va_start >= INTERP_LOAD_BIAS;
            let (object, bias) = if interp {
                (&mut images.interp, layout.interp)
            } else {
                (&mut images.image, layout.image)
            };
            let start = seg.va_start + layout.slide(seg.va_start);
            let end = start + seg.total_pages * PAGE_SIZE as u64;
            object.bias = bias;
            object.start = if object.end == 0 { start } else { object.start.min(start) };
            object.end = object.end.max(end);
            if !interp && seg.perms.contains(VmPerms::EXEC) {
                files.push(CoreFileMapping { start, end, file_offset: seg.file_offset });
            }
        }
        (images, files)
    }

    fn from_plan(mtime: i64, size: usize, plan: LoadedElfPlan) -> Self {
        let mut segs = Vec::with_capacity(plan.segments.len());
        let mut total_bytes = 0usize;
        for seg in plan.segments {
            total_bytes += seg.relocations.len() * core::mem::size_of::<u32>();
            let total_pages = seg.pages.len() as u64;
            let mut write_runs = Vec::new();
            let mut idx = 0usize;
            while idx < seg.pages.len() {
                if seg.pages[idx].iter().all(|&b| b == 0) {
                    idx += 1;
                    continue;
                }
                let run_start = idx;
                let mut run_buf = Vec::new();
                while idx < seg.pages.len()
                    && run_buf.len() + PAGE_SIZE <= IPC_SHM_MAX
                    && !seg.pages[idx].iter().all(|&b| b == 0)
                {
                    run_buf.extend_from_slice(&seg.pages[idx]);
                    idx += 1;
                }
                total_bytes += run_buf.len();
                let va = seg.va_start + (run_start * PAGE_SIZE) as u64;
                write_runs.push((va, run_buf));
            }
            segs.push(CachedSeg {
                va_start: seg.va_start,
                file_offset: seg.file_offset,
                relocations: seg.relocations,
                total_pages,
                perms: seg.perms,
                write_runs,
            });
        }
        Self {
            mtime,
            size,
            total_bytes,
            alignment: plan.alignment,
            entry_va: plan.entry_va,
            program_entry_va: plan.program_entry_va,
            phdr_va: plan.phdr_va,
            phent: plan.phent,
            phnum: plan.phnum,
            interp_base: plan.interp_base,
            brk_initial: plan.brk_initial,
            is_foreign_linux: plan.is_foreign_linux,
            segs,
        }
    }

    fn meta_plan(&self) -> LoadedElfPlan {
        LoadedElfPlan {
            alignment: self.alignment,
            entry_va: self.entry_va,
            program_entry_va: self.program_entry_va,
            phdr_va: self.phdr_va,
            phent: self.phent,
            phnum: self.phnum,
            interp_base: self.interp_base,
            brk_initial: self.brk_initial,
            is_foreign_linux: self.is_foreign_linux,
            segments: Vec::new(),
        }
    }
}

/// Orderly reboot/poweroff state machine driven by `posixd`'s main timer loop so
/// active `sshd` sessions can flush SSH channel close + TCP FIN before platform reset.
pub struct PendingShutdown {
    pub mode: u64,
    pub nosync: bool,
    pub phase: u8,
    pub phase_start_ns: u64,
    pub phase_deadline_ns: u64,
    snapshot: Option<BootStats>,
}

pub struct PosixState {
    pub procs: BTreeMap<u32, PosixProc>,
    pub threads: BTreeMap<u32, ThreadMeta>,
    pub futex_waiters: BTreeMap<(CapId, u64), VecDeque<PendingFutex>>,
    pub open_files: BTreeMap<u32, OpenFileDesc>,
    pub pipes: BTreeMap<u64, Pipe>,
    /// Coalesce readiness changes from native requests, Linux and fault cleanup.
    pub pipe_poll_pending: bool,
    pub socket_refs: BTreeMap<u32, usize>,
    pub socket_meta: BTreeMap<u32, SocketMeta>,
    pub deferred_io: Vec<DeferredIo>,
    pub warned_syscalls: BTreeSet<u64>,
    pub next_pid: u32,
    pub next_file_id: u32,
    pub next_pipe: u64,
    pub cpu_count: u32,
    pub linux_ep: CapId,
    pub scratch_va: u64,
    pub shm_path: CapId,
    pub shm_path_va: u64,
    shm_stat: CapId,
    shm_stat_va: u64,
    pub shm_data: CapId,
    pub shm_data_va: u64,
    /// Cache of `host_path -> Option<symlink_target>`, invalidated on namespace mutations.
    pub symlink_cache: BTreeMap<String, Option<String>>,
    /// Parsed ELF load plan cache (`host_path -> Arc<CachedElf>`), revalidated via `(st_mtime, st_size)`.
    pub plan_cache: BTreeMap<String, Arc<CachedElf>>,
    pub plan_cache_bytes: usize,
    pub plan_cache_limit: usize,
    /// Small cache for raw `PT_INTERP` dynamic linker bytes (`ld-linux-*.so.1`).
    pub interp_cache: BTreeMap<String, (i64, usize, Vec<u8>)>,
    /// Multi-jail registry and rlimit manager (disk, net bandwidth, proc count, kernel CPU/mem).
    pub jails: JailManager,
    /// Temporary per-syscall bandwidth shaping delay set by socket handlers in `linux_jail`.
    pub pending_bw_delay_ns: u64,
    /// Currently displayed primary virtual console (`0..NUM_VTS`, `Alt+1`..`Alt+9`).
    pub active_vt: u8,
    seat_locked: bool,
    /// One foreground process may control scanout and physical input.
    display_pid: Option<u32>,
    camera: Option<camera::Capture>,
    playback: Option<playback::Playback>,
    microphone: Option<microphone::Capture>,
    /// PID of the interactive shell owning each virtual console (`0` = not spawned yet).
    pub vt_shell_pids: [u32; NUM_VTS],
    console_lock: session_lock::ConsoleLock,
    /// PID of the interactive shell on the secondary serial console (`ttyS1`, `0` = none).
    pub secondary_shell_pid: u32,
    /// PID of the detached sshd launched by init (`0` = none).
    init_sshd_pid: u32,
    /// System hostname (`gethostname` / `sethostname` / `/etc/hostname` / mDNS / DHCP Option 12).
    pub hostname: String,
    /// Runtime policy registry (`sysctl`).
    pub sysctl: SysctlStore,
    /// Host-root-only histories, separate from public terminal output.
    pub exec_log: corgos_elf_posix::exec_log::ExecLog,
    pub login_log: corgos_elf_posix::login_log::LoginLog,
    pub limit_log: core::cell::RefCell<corgos_elf_posix::limit_log::LimitLog>,
    /// Failed auth by PID, or by UID with separate high words for sudo (1) and unlock (2).
    pub auth_fails: BTreeMap<u64, (u64, u32)>,
    /// Per-UID resource limits loaded from `/etc/limits.conf` and updated via `PosixOp::UserLimits`.
    pub user_limits: BTreeMap<u32, corgos_abi::perm::UserResourceLimits>,
    /// Default resource limits applied to non-root UIDs without an explicit per-UID rule.
    pub default_user_limits: corgos_abi::perm::UserResourceLimits,
    /// Active orderly reboot/poweroff sequence (`None` during normal operation).
    pub pending_shutdown: Option<PendingShutdown>,
}

impl PosixState {
    pub fn new(cpu_count: u32, linux_ep: CapId) -> Self {
        let (shm_path, _) = sys::frame_alloc(1).expect("posixd path shm");
        let shm_path_va = heap::reserve_va_range(4096);
        sys::vm_map(CAP_SELF_ASPACE, shm_path, shm_path_va, VmPerms::READ | VmPerms::WRITE, 1)
            .expect("posixd map path shm");

        // Path permission walks issue a stat for each component. Share
        // only a single reply page rather than the full file I/O window.
        const _: () = assert!(core::mem::size_of::<PosixStat>() <= 4096);
        let (shm_stat, _) = sys::frame_alloc(1).expect("posixd stat shm");
        let shm_stat_va = heap::reserve_va_range(4096);
        sys::vm_map(CAP_SELF_ASPACE, shm_stat, shm_stat_va, VmPerms::READ, 1)
            .expect("posixd map stat shm");

        let (shm_data, _) = sys::frame_alloc(IPC_SHM_PAGES).expect("posixd data shm");
        let shm_data_va = heap::reserve_va_range(IPC_SHM_MAX as u64);
        sys::vm_map(
            CAP_SELF_ASPACE,
            shm_data,
            shm_data_va,
            VmPerms::READ | VmPerms::WRITE,
            IPC_SHM_PAGES as u64,
        )
        .expect("posixd map data shm");

        let ram_mib = sys::sysinfo().map_or(256, |i| i.total_ram_bytes / (1024 * 1024));
        let plan_cache_limit = if ram_mib >= 1024 {
            96 * 1024 * 1024
        } else {
            4 * 1024 * 1024
        };
        Self {
            procs: BTreeMap::new(),
            threads: BTreeMap::new(),
            futex_waiters: BTreeMap::new(),
            open_files: BTreeMap::new(),
            pipes: BTreeMap::new(),
            pipe_poll_pending: false,
            socket_refs: BTreeMap::new(),
            socket_meta: BTreeMap::new(),
            deferred_io: Vec::new(),
            warned_syscalls: BTreeSet::new(),
            next_pid: 1,
            next_file_id: 1,
            next_pipe: 1,
            cpu_count: cpu_count.max(1),
            linux_ep,
            scratch_va: heap::reserve_va_range(IPC_SHM_MAX as u64),
            shm_path,
            shm_path_va,
            shm_stat,
            shm_stat_va,
            shm_data,
            shm_data_va,
            symlink_cache: BTreeMap::new(),
            plan_cache: BTreeMap::new(),
            plan_cache_bytes: 0,
            plan_cache_limit,
            interp_cache: BTreeMap::new(),
            jails: JailManager::new(),
            pending_bw_delay_ns: 0,
            active_vt: 0,
            seat_locked: false,
            display_pid: None,
            camera: None,
            playback: None,
            microphone: None,
            vt_shell_pids: [0; NUM_VTS],
            console_lock: session_lock::ConsoleLock::new(),
            secondary_shell_pid: 0,
            init_sshd_pid: 0,
            hostname: String::from("corgos"),
            sysctl: SysctlStore::new("corgos"),
            auth_fails: BTreeMap::new(),
            exec_log: Default::default(),
            login_log: Default::default(),
            limit_log: Default::default(),
            user_limits: BTreeMap::new(),
            default_user_limits: corgos_abi::perm::UserResourceLimits::default_non_root(),
            pending_shutdown: None,
        }
    }

    /// Load persisted `/etc/hostname` from `vfsd` (if present and valid RFC 1123) and push
    /// the active hostname to `netd` for DHCPv4 Option 12 and mDNS `<hostname>.local`.
    pub fn init_hostname(&mut self) {
        if let Ok(rep) = self.vfs_call(PosixOp::Read, "/etc/hostname", 0, 128) {
            let n = rep.words[0] as i64;
            if n > 0 {
                let raw = self.read_shm_data((n as usize).min(128));
                if let Ok(s) = core::str::from_utf8(raw) {
                    let first = s.lines().next().unwrap_or("").trim();
                    if validate_hostname(first) {
                        let h = String::from(first);
                        self.sysctl.set_hostname_cached(&h);
                        self.hostname = h;
                    }
                }
            }
        }
        self.sync_hostname_to_netd();
    }

    /// Forward `self.hostname` to `netd` so DHCP Option 12 and mDNS stay synchronized.
    pub fn sync_hostname_to_netd(&self) {
        let len = self.write_shm_path(self.hostname.as_bytes());
        let mut req = IpcMsg {
            tag: PosixOp::NetSetHostname as u64,
            ..IpcMsg::default()
        };
        req.words[0] = len as u64;
        req.caps[0] = self.shm_path;
        req.cap_count = 1;
        let _ = crate::ipc_call_resilient(SLOT_NET_EP, &req);
    }

    /// Validate, apply, persist (`/etc/hostname`), and broadcast a new system hostname.
    pub fn set_hostname(&mut self, caller_pid: u32, raw_name: &str) -> i32 {
        if !self.is_host_root(caller_pid) {
            return -EPERM;
        }
        let name = raw_name.trim();
        if !validate_hostname(name) {
            return -EINVAL;
        }
        self.hostname = String::from(name);
        self.sysctl.set_hostname_cached(name);
        // Persist to `/etc/hostname` (best effort if rootfs is read-only).
        let _ = self.vfs_call(PosixOp::Mkdir, "/etc", 0o755, 0);
        let open_flags = (O_WRONLY | O_CREAT | O_TRUNC) as u64;
        if let Ok(r) = self.vfs_call(PosixOp::Open, "/etc/hostname", open_flags, 0o644) {
            if (r.words[0] as i64) >= 0 {
                let mut line = String::with_capacity(name.len() + 1);
                line.push_str(name);
                line.push('\n');
                let n = self.write_shm_data(line.as_bytes());
                let _ = self.vfs_call(PosixOp::Write, "/etc/hostname", 0, n as u64);
            }
        }
        self.sync_hostname_to_netd();
        0
    }

    /// Forward an internal `NetCtl` command string from `posixd` to `netd`.
    fn send_net_ctl_cmd(&self, cmd: &str) {
        let len = self.write_shm_path(cmd.as_bytes());
        let mut req = IpcMsg {
            tag: PosixOp::NetCtl as u64,
            ..IpcMsg::default()
        };
        req.words[0] = len as u64;
        req.caps[0] = self.shm_path;
        req.cap_count = 1;
        let _ = crate::ipc_call_resilient(SLOT_NET_EP, &req);
    }

    /// Handle `PosixOp::Sysctl` (list, get, or set non-security policies) and propagate
    /// runtime side effects to `netd`, `gfxd`, `audiod`, and framebuffer console.
    pub fn handle_sysctl(&mut self, caller_pid: u32, subop: u64, arg: &str) -> Result<String, i32> {
        self.sysctl.set_hostname_cached(&self.hostname);
        match subop {
            SYSCTL_OP_LIST => {
                let mut out = String::new();
                self.sysctl.write_all(&mut out);
                Ok(out)
            }
            SYSCTL_OP_GET => {
                let mut out = String::new();
                self.sysctl.write_prefix(arg, &mut out)?;
                Ok(out)
            }
            SYSCTL_OP_SET => {
                if !self.is_host_root(caller_pid) {
                    return Err(-EPERM);
                }
                let mut updated = self.sysctl;
                let (key, action) = updated.set_assignment(arg)?;
                if key == "hw.console.lock_sec" {
                    self.set_console_lock_timeout(updated.console_lock_sec)?;
                }
                if matches!(action, SysctlAction::SetDisplayAutoSwitch(_) | SysctlAction::SetConsoleScale(_)) {
                    self.refresh_active_vt()?;
                    if !self.foreground_console(caller_pid) {
                        return Err(-EPERM);
                    }
                }
                self.sysctl = updated;
                match action {
                    SysctlAction::None => {}
                    SysctlAction::SetHostname(h) => {
                        let rc = self.set_hostname(caller_pid, h.as_str());
                        if rc < 0 {
                            return Err(rc);
                        }
                    }
                    SysctlAction::SetIpForward(on) => {
                        self.send_net_ctl_cmd(if on { "fwd on" } else { "fwd off" });
                    }
                    SysctlAction::SetMdnsEnabled(on) => {
                        self.send_net_ctl_cmd(if on { "mdns on" } else { "mdns off" });
                    }
                    SysctlAction::SetDisplayAutoSwitch(on) => {
                        let mut req = IpcMsg {
                            tag: WL_OP_DISPLAY_CTRL,
                            ..IpcMsg::default()
                        };
                        req.words[0] = if on { WL_DISP_AUTO } else { WL_DISP_INTERNAL };
                        let _ = sys::ipc_call(SLOT_GFX_EP, &req);
                    }
                    SysctlAction::SetConsoleScale(scale) => {
                        let _ = sys::fb_console_set_scale(CAP_PERF_READER, scale as u64);
                    }
                    SysctlAction::SetAudioVolume(vol) => {
                        let mut req = IpcMsg {
                            tag: AUDIO_OP_SET_VOLUME,
                            ..IpcMsg::default()
                        };
                        req.words[0] = vol as u64;
                        let _ = sys::ipc_call(SLOT_AUDIO_EP, &req);
                    }
                }
                let mut out = String::new();
                self.sysctl.write_prefix(key, &mut out)?;
                Ok(out)
            }
            _ => Err(-EINVAL),
        }
    }

    /// Init may retry an accepted ExecVe after a dependency exit canceled
    /// its reply. Each of its three startup roles owns at most one process.
    pub fn spawn_init_process(&mut self, role: u64, path: &str, args: &[String]) -> Result<u32, i32> {
        let existing = match role {
            0 => self.vt_shell_pids[0],
            1 => self.secondary_shell_pid,
            2 => self.init_sshd_pid,
            _ => return Err(-EINVAL),
        };
        if self.procs.get(&existing).is_some_and(|p| !p.exited) {
            return Ok(existing);
        }
        if self.procs.len() >= MAX_PROCS {
            return Err(-EAGAIN);
        }
        let pid = self.next_pid;
        let proc = if role == 2 {
            PosixProc::new_detached(pid, 0, String::from("/"))
        } else {
            PosixProc::new_on_tty(pid, 0, String::from("/"), role as u8)
        };
        self.procs.insert(pid, proc);
        let norm = self.normalize_path(pid, path);
        if let Err(e) = self.spawn_elf_process(pid, &norm, args) {
            // The loader rolls back its own resources on failure. This
            // provisional entry only owns the initial tty or null descriptors.
            self.procs.remove(&pid);
            return Err(e);
        }
        self.next_pid += 1;
        match role {
            0 => self.vt_shell_pids[0] = pid,
            1 => self.secondary_shell_pid = pid,
            _ => self.init_sshd_pid = pid,
        }
        Ok(pid)
    }

    /// Ensure an interactive `/bin/sh` is running on primary virtual console `vt` (`0..NUM_VTS`).
    /// Spawns lazily on first `Alt+2`..`Alt+9` switch and respawns if the prior shell exited.
    pub fn ensure_vt_shell(&mut self, vt: u8) {
        let idx = vt as usize;
        if idx >= NUM_VTS {
            return;
        }
        if self.procs.get(&self.vt_shell_pids[idx]).is_some_and(|p| !p.exited) {
            return;
        }
        let np = self.next_pid;
        self.next_pid += 1;
        let tty = tty_for_vt(vt);
        self.procs
            .insert(np, PosixProc::new_on_tty(np, 0, String::from("/"), tty));
        let vt_num = format!("{}", idx + 1);
        let args = [
            String::from("sh"),
            String::from("--vt"),
            vt_num,
            String::from("--no-rc"),
        ];
        if self.spawn_elf_process(np, "/bin/sh", &args).is_ok() {
            self.vt_shell_pids[idx] = np;
        } else {
            self.procs.remove(&np);
        }
    }

    pub fn jail_dir_usage(&self, root_path: &str) -> u64 {
        self.vfs_call(PosixOp::DirUsage, root_path, 0, 0)
            .ok()
            .filter(|r| (r.words[0] as i64) >= 0)
            .map_or(0, |r| r.words[0])
    }

    pub fn vfs_remove(&mut self, op: PosixOp, path: &str) -> Result<IpcMsg, i32> {
        let snapshot = if op == PosixOp::Unlink {
            self.snapshot_open_file(path)?
        } else {
            None
        };
        let charge = self.jails.find_by_host_path(path).and_then(|jid| {
            let rep = self.vfs_call(PosixOp::Stat, path, 0, 0).ok()?;
            if (rep.words[0] as i64) < 0 {
                return None;
            }
            let st = self.read_shm_stat();
            ((st.st_mode & S_IFMT) == S_IFREG && st.st_size > 0).then_some((jid, st.st_size as u64))
        });
        let rep = self.vfs_call(op, path, 0, 0)?;
        if (rep.words[0] as i64) >= 0 {
            self.invalidate_symlink_cache();
            self.detach_open_file(path, snapshot);
            if let Some((jid, size)) = charge {
                self.jails.release_disk(jid, size);
            }
        }
        Ok(rep)
    }

    pub fn account_jail_truncate(&mut self, host_path: &str, new_size: u64) -> Result<(), i32> {
        let Some(jid) = self.jails.find_by_host_path(host_path) else {
            return Ok(());
        };
        let old_size = self
            .vfs_call(PosixOp::Stat, host_path, 0, 0)
            .ok()
            .filter(|r| (r.words[0] as i64) >= 0)
            .map_or(0, |_| self.read_shm_stat().st_size.max(0) as u64);
        if new_size > old_size {
            if !self.jails.charge_disk(jid, new_size - old_size) {
                return Err(-EDQUOT);
            }
        } else if old_size > new_size {
            self.jails.release_disk(jid, old_size - new_size);
        }
        Ok(())
    }

    pub fn has_expired_timers(&self, now_ns: u64) -> bool {
        for item in &self.deferred_io {
            match item {
                DeferredIo::LinuxDelayReply { wake_ns, .. } if now_ns >= *wake_ns => return true,
                DeferredIo::PollWait { deadline_ns, .. }
                | DeferredIo::NetDns { deadline_ns, .. }
                | DeferredIo::NetConnect { deadline_ns, .. }
                    if *deadline_ns != u64::MAX && now_ns >= *deadline_ns =>
                {
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    /// Next wakeup timeout (ns) across timed futexes, deferred I/O and shutdown.
    pub fn next_timer_timeout_ns(&self, now_ns: u64) -> u64 {
        let mut best: Option<u64> = None;
        if let Some(ref ps) = self.pending_shutdown {
            let rem = if ps.phase == 0 {
                ps.phase_deadline_ns.saturating_sub(now_ns).clamp(1_000_000, 20_000_000)
            } else {
                15_000_000
            };
            best = Some(rem);
        }
        if self.has_timed_futexes() {
            best = Some(5_000_000);
        }
        for item in &self.deferred_io {
            match item {
                DeferredIo::LinuxDelayReply { wake_ns, .. } => {
                    let rem = wake_ns.saturating_sub(now_ns).max(1_000_000);
                    best = Some(best.map_or(rem, |b| b.min(rem)));
                }
                DeferredIo::PollWait { deadline_ns, .. }
                | DeferredIo::NetDns { deadline_ns, .. }
                | DeferredIo::NetConnect { deadline_ns, .. } if *deadline_ns != u64::MAX => {
                    let rem = deadline_ns.saturating_sub(now_ns).max(1_000_000);
                    best = Some(best.map_or(rem, |b| b.min(rem)));
                }
                _ => {}
            }
        }
        if let Some(capture) = &self.camera {
            let rem = capture.deadline.saturating_sub(now_ns).max(1);
            best = Some(best.map_or(rem, |b| b.min(rem)));
        }
        if let Some(stream) = &self.playback {
            let rem = stream.deadline.saturating_sub(now_ns).max(1);
            best = Some(best.map_or(rem, |b| b.min(rem)));
        }
        if let Some(stream) = &self.microphone {
            let rem = stream.deadline.saturating_sub(now_ns).max(1);
            best = Some(best.map_or(rem, |b| b.min(rem)));
        }
        if let Some(deadline) = self.console_lock.retry_at {
            let rem = deadline.saturating_sub(now_ns).max(1);
            best = Some(best.map_or(rem, |b| b.min(rem)));
        }
        best.unwrap_or(0)
    }

    pub fn flush_bw_delays(&mut self, now_ns: u64) {
        let mut i = 0;
        while i < self.deferred_io.len() {
            if let DeferredIo::LinuxDelayReply { wake_ns, .. } = self.deferred_io[i] {
                if now_ns >= wake_ns {
                    let DeferredIo::LinuxDelayReply {
                        reply_cap,
                        ret_val,
                        ..
                    } = self.deferred_io.remove(i)
                    else {
                        unreachable!()
                    };
                    let mut rep = IpcMsg::default();
                    rep.words[0] = ret_val as u64;
                    let _ = sys::ipc_reply(reply_cap, &rep);
                    continue;
                }
            }
            i += 1;
        }
    }

    pub fn has_timed_futexes(&self) -> bool {
        self.futex_waiters
            .values()
            .any(|q| q.iter().any(|w| w.deadline_ns != 0))
    }

    pub fn wake_futex(&mut self, aspace: CapId, uaddr: u64, max_wake: usize) -> usize {
        let mut woken = 0usize;
        if let Some(q) = self.futex_waiters.get_mut(&(aspace, uaddr)) {
            while woken < max_wake {
                let Some(waiter) = q.pop_front() else {
                    break;
                };
                let mut rep = IpcMsg::default();
                rep.words[0] = 0;
                let _ = sys::ipc_reply(waiter.reply_cap, &rep);
                woken += 1;
            }
            if q.is_empty() {
                self.futex_waiters.remove(&(aspace, uaddr));
            }
        }
        woken
    }

    pub fn expire_timed_futexes(&mut self, now_ns: u64) {
        let mut empty_keys = Vec::new();
        for (key, q) in self.futex_waiters.iter_mut() {
            let mut kept = VecDeque::new();
            while let Some(w) = q.pop_front() {
                if w.deadline_ns != 0 && now_ns >= w.deadline_ns {
                    let mut rep = IpcMsg::default();
                    rep.words[0] = (-ETIMEDOUT as i64) as u64;
                    let _ = sys::ipc_reply(w.reply_cap, &rep);
                } else {
                    kept.push_back(w);
                }
            }
            *q = kept;
            if q.is_empty() {
                empty_keys.push(*key);
            }
        }
        for k in empty_keys {
            self.futex_waiters.remove(&k);
        }
    }

    pub fn invalidate_symlink_cache(&mut self) {
        self.symlink_cache.clear();
    }

    pub fn readlink_host_cached(&mut self, host_path: &str) -> Option<String> {
        if let Some(cached) = self.symlink_cache.get(host_path) {
            return cached.clone();
        }
        let target = match self.vfs_call(PosixOp::ReadLink, host_path, 0, 0) {
            Ok(r) if (r.words[0] as i64) > 0 => {
                let n = (r.words[0] as usize).min(4096);
                let bytes = self.read_shm_data(n);
                core::str::from_utf8(bytes).ok().map(String::from)
            }
            _ => None,
        };
        if self.symlink_cache.len() >= 4096 {
            self.symlink_cache.clear();
        }
        self.symlink_cache
            .insert(String::from(host_path), target.clone());
        target
    }

    /// Two-path VFS RPC (`Rename`, `Symlink`, `Link`) placing `path1` in `shm_path` and `path2` in `shm_data`.
    pub fn vfs_call_two_paths(&mut self, op: PosixOp, path1: &str, path2: &str) -> Result<IpcMsg, i32> {
        self.vfs_call_two_paths_owned(op, path1, path2, 0)
    }

    /// Two-path VFS RPC carrying creator ownership in `words[3]`.
    pub fn vfs_call_two_paths_owned(
        &mut self,
        op: PosixOp,
        path1: &str,
        path2: &str,
        w3: u64,
    ) -> Result<IpcMsg, i32> {
        if path1.len() > 4095 || path2.len() > 4095 {
            return Err(-ENAMETOOLONG);
        }
        let rename = matches!(op, PosixOp::Rename | PosixOp::RenameAtomic) && path1 != path2;
        let snapshot = if rename { self.snapshot_open_file(path2)? } else { None };
        self.invalidate_symlink_cache();
        let len1 = self.write_shm_path(path1.as_bytes());
        let len2 = self.write_shm_data(path2.as_bytes());
        let mut req = IpcMsg {
            tag: op as u64,
            ..IpcMsg::default()
        };
        req.words[0] = len1 as u64;
        req.words[1] = len2 as u64;
        req.words[3] = w3;
        req.caps[0] = self.shm_path;
        req.caps[1] = self.shm_data;
        req.cap_count = 2;
        let rep = crate::ipc_call_resilient(SLOT_VFS_EP, &req).map_err(|_| -EIO)?;
        // A rename between hard links to one inode changes neither path.
        if rename && (rep.words[0] as i64) >= 0 && rep.words[1] == 0 {
            self.detach_open_file(path2, snapshot);
            // Open descriptions are path-backed. Follow the source and its children.
            let move_path = |path: &mut String| {
                if path.strip_prefix(path1).is_some_and(|tail| tail.is_empty() || tail.starts_with('/')) {
                    path.replace_range(..path1.len(), path2);
                }
            };
            for f in self.open_files.values_mut().filter(|f| f.unlinked_data.is_none()) {
                move_path(&mut f.path);
            }
            for proc in self.procs.values_mut().filter(|p| p.jail_root.is_none()) {
                move_path(&mut proc.cwd);
            }
        }
        Ok(rep)
    }

    pub fn normalize_path(&self, pid: u32, raw: &str) -> String {
        if let Some(p) = self.procs.get(&pid) {
            if let Some(ref jroot) = p.jail_root {
                let (host, _) = corgos_elf_posix::jail::resolve_in_jail(jroot, &p.cwd, raw);
                return host;
            }
        }
        let full = if raw.starts_with('/') {
            String::from(raw)
        } else {
            let cwd = self.procs.get(&pid).map_or("/", |p| p.cwd.as_str());
            if cwd == "/" {
                format!("/{raw}")
            } else {
                format!("{cwd}/{raw}")
            }
        };
        let mut parts: Vec<&str> = Vec::new();
        for comp in full.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." {
                parts.pop();
            } else {
                parts.push(comp);
            }
        }
        if parts.is_empty() {
            String::from("/")
        } else {
            let mut out = String::new();
            for p in parts {
                out.push('/');
                out.push_str(p);
            }
            out
        }
    }

    fn write_shm_path(&self, bytes: &[u8]) -> usize {
        let n = bytes.len().min(4095);
        // SAFETY: `self.shm_path_va` is a mapped 4 KiB RW page exclusively owned by `posixd`.
        let dst = unsafe { core::slice::from_raw_parts_mut(self.shm_path_va as *mut u8, n) };
        dst.copy_from_slice(&bytes[..n]);
        n
    }

    pub fn write_shm_data(&self, bytes: &[u8]) -> usize {
        let n = bytes.len().min(IPC_SHM_MAX);
        // SAFETY: `self.shm_data_va` is a mapped `IPC_SHM_MAX` RW buffer exclusively owned by `posixd`.
        let dst = unsafe { core::slice::from_raw_parts_mut(self.shm_data_va as *mut u8, n) };
        dst.copy_from_slice(&bytes[..n]);
        n
    }

    pub fn read_shm_data(&self, len: usize) -> &[u8] {
        let n = len.min(IPC_SHM_MAX);
        // SAFETY: `self.shm_data_va` is a mapped `IPC_SHM_MAX` initialized buffer exclusively owned by `posixd`.
        unsafe { core::slice::from_raw_parts(self.shm_data_va as *const u8, n) }
    }

    pub fn read_shm_stat(&self) -> PosixStat {
        // SAFETY: vfsd populated the mapped reply page with a PosixStat on success.
        unsafe { core::ptr::read_unaligned(self.shm_stat_va as *const PosixStat) }
    }

    pub fn stat_bytes(&self) -> &[u8] {
        // SAFETY: the complete PosixStat fits on this mapped page and vfsd
        // writes all bytes before replying to Stat or Lstat.
        unsafe { core::slice::from_raw_parts(self.shm_stat_va as *const u8, core::mem::size_of::<PosixStat>()) }
    }

    pub fn vfs_call(&self, op: PosixOp, path: &str, w1: u64, w2: u64) -> Result<IpcMsg, i32> {
        self.vfs_call_with_shm(op, path, w1, w2, 0, self.shm_data)
    }

    pub fn vfs_call_owned(
        &self,
        op: PosixOp,
        path: &str,
        w1: u64,
        w2: u64,
        w3: u64,
    ) -> Result<IpcMsg, i32> {
        self.vfs_call_with_shm(op, path, w1, w2, w3, self.shm_data)
    }

    fn vfs_call_with_shm(
        &self,
        op: PosixOp,
        path: &str,
        w1: u64,
        w2: u64,
        w3: u64,
        data_shm: CapId,
    ) -> Result<IpcMsg, i32> {
        let plen = self.write_shm_path(path.as_bytes());
        let mut req = IpcMsg {
            tag: op as u64,
            ..IpcMsg::default()
        };
        req.words[0] = plen as u64;
        req.words[1] = w1;
        req.words[2] = w2;
        req.words[3] = w3;
        req.caps[0] = self.shm_path;
        match op {
            PosixOp::Open | PosixOp::Mkdir | PosixOp::Unlink | PosixOp::Rmdir
            | PosixOp::Truncate | PosixOp::Chmod | PosixOp::Chown
            | PosixOp::Fsync | PosixOp::Sync => req.cap_count = 1,
            _ => {
                req.caps[1] = match op {
                    PosixOp::Stat | PosixOp::Lstat => self.shm_stat,
                    _ => data_shm,
                };
                req.cap_count = 2;
            }
        }
        crate::ipc_call_resilient(SLOT_VFS_EP, &req).map_err(|_| -EIO)
    }

    fn stat_file_meta(&self, path: &str) -> Result<(i64, usize), i32> {
        let st_rep = self.vfs_call(PosixOp::Stat, path, 0, 0)?;
        if (st_rep.words[0] as i64) < 0 {
            return Err(st_rep.words[0] as i64 as i32);
        }
        let st = self.read_shm_stat();
        let size = st.st_size.max(0) as usize;
        if size == 0 || size > 128 * 1024 * 1024 {
            return Err(-ENOENT);
        }
        Ok((st.st_mtime, size))
    }

    pub fn load_elf_from_vfs(&self, path: &str, size: usize) -> Result<Vec<u8>, i32> {
        let mut buf = Vec::with_capacity(size);
        let mut off = 0usize;
        while off < size {
            let chunk = (size - off).min(IPC_SHM_MAX);
            let rep = self.vfs_call(PosixOp::Read, path, off as u64, chunk as u64)?;
            let got = rep.words[0] as i64;
            if got <= 0 {
                break;
            }
            buf.extend_from_slice(self.read_shm_data(got as usize));
            off += got as usize;
        }
        Ok(buf)
    }

    fn load_interp_cached(&mut self, path: &str) -> Result<Vec<u8>, i32> {
        let (mtime, size) = self.stat_file_meta(path)?;
        if let Some((cm, cs, bytes)) = self.interp_cache.get(path) {
            if *cm == mtime && *cs == size {
                return Ok(bytes.clone());
            }
        }
        let bytes = self.load_elf_from_vfs(path, size)?;
        if bytes.len() == size && size <= 2 * 1024 * 1024 {
            if self.interp_cache.len() >= 8 {
                self.interp_cache.clear();
            }
            self.interp_cache.insert(String::from(path), (mtime, size, bytes.clone()));
        }
        Ok(bytes)
    }

    fn load_or_plan_elf(
        &mut self,
        pid: u32,
        host_path: &str,
        jail_root: &str,
        expected_machine: u16,
    ) -> Result<Arc<CachedElf>, i32> {
        let (mtime, size) = self.stat_file_meta(host_path)?;
        if let Some(cached) = self.plan_cache.get(host_path) {
            if cached.mtime == mtime && cached.size == size {
                return Ok(Arc::clone(cached));
            }
        }
        let elf_bytes = self.load_elf_from_vfs(host_path, size)?;
        let interp_bytes =
            match extract_interp_path(&elf_bytes, expected_machine).map_err(|_| -EINVAL)? {
                Some(interp_path) => {
                    let (jailed_interp, _) = resolve_in_jail_with_symlinks_opt(
                        jail_root,
                        "/",
                        &interp_path,
                        true,
                        |hp| self.readlink_host_cached(hp),
                    )?;
                    if !is_confined_to_jail(jail_root, &jailed_interp) {
                        return Err(-EACCES);
                    }
                    self.check_exec_perm(pid, &jailed_interp)?;
                    Some(self.load_interp_cached(&jailed_interp)?)
                }
                None => None,
            };
        let plan = plan_elf64_load(&elf_bytes, interp_bytes.as_deref(), expected_machine)
            .map_err(|_| -EINVAL)?;
        let cached = Arc::new(CachedElf::from_plan(mtime, size, plan));
        let bytes_cost = cached.total_bytes;
        // Recheck the interpreter metadata and permissions on each exec.
        if interp_bytes.is_none() && bytes_cost > 0 && bytes_cost <= self.plan_cache_limit / 2 {
            if let Some(old) = self.plan_cache.remove(host_path) {
                self.plan_cache_bytes = self.plan_cache_bytes.saturating_sub(old.total_bytes);
            }
            while self.plan_cache_bytes + bytes_cost > self.plan_cache_limit {
                let Some(first_key) = self.plan_cache.keys().next().cloned() else {
                    break;
                };
                if let Some(ev) = self.plan_cache.remove(&first_key) {
                    self.plan_cache_bytes = self.plan_cache_bytes.saturating_sub(ev.total_bytes);
                }
            }
            self.plan_cache.insert(String::from(host_path), Arc::clone(&cached));
            self.plan_cache_bytes += bytes_cost;
        }
        Ok(cached)
    }

    /// Load a static, PIE (`ET_DYN`), dynamically linked (`PT_INTERP`) ELF64 binary, or `#!`
    /// shebang script into a new W^X `AddressSpace`. Foreign Linux ELF64 binaries are confined
    /// to their jail root (`/linux` by default) with no CorgOS capabilities and bound to
    /// `self.linux_ep` via `SYS_PERSONALITY_BIND`.
    pub fn spawn_elf_process(&mut self, pid: u32, path: &str, args: &[String]) -> Result<u32, i32> {
        let envs = self
            .procs
            .get(&pid)
            .map(|p| p.envp.clone())
            .unwrap_or_else(|| {
                vec![
                    String::from("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
                    String::from("HOME=/root"),
                    String::from("TERM=vt100"),
                    String::from("LANG=C.UTF-8"),
                    String::from("LC_ALL=C.UTF-8"),
                    String::from("TMPDIR=/tmp"),
                ]
            });
        self.spawn_elf_process_with_env(pid, path, args, &envs)
    }

    pub fn spawn_elf_process_with_env(
        &mut self,
        pid: u32,
        path: &str,
        args: &[String],
        envs: &[String],
    ) -> Result<u32, i32> {
        let existing_jid = self.procs.get(&pid).map_or(0, |p| p.jail_id);
        let (target_jail_id, jail_root) = if existing_jid != 0 {
            let jr = self
                .procs
                .get(&pid)
                .and_then(|p| p.jail_root.clone())
                .or_else(|| self.jails.get(existing_jid).map(|j| j.root_path.clone()))
                .unwrap_or_else(|| String::from(DEFAULT_LINUX_JAIL_ROOT));
            (existing_jid, jr)
        } else if let Some(matched_jid) = self.jails.find_by_host_path(path) {
            let jr = self
                .jails
                .get(matched_jid)
                .map(|j| j.root_path.clone())
                .unwrap_or_else(|| String::from(DEFAULT_LINUX_JAIL_ROOT));
            (matched_jid, jr)
        } else {
            let jr = self
                .procs
                .get(&pid)
                .and_then(|p| p.jail_root.clone())
                .unwrap_or_else(|| String::from(DEFAULT_LINUX_JAIL_ROOT));
            (1, jr)
        };

        // Resolve symlinks inside `jail_root` when applicable, then follow `#!` shebangs.
        let mut cur_host = String::from(path);
        let mut cur_virt = path
            .strip_prefix(&jail_root)
            .map(|s| if s.is_empty() { String::from("/") } else { String::from(s) })
            .unwrap_or_else(|| String::from(path));
        if path == jail_root || path.starts_with(&format!("{jail_root}/")) {
            if let Ok((h, v)) = resolve_in_jail_with_symlinks_opt(
                &jail_root,
                "/",
                &cur_virt,
                true,
                |hp| self.readlink_host_cached(hp),
            ) {
                cur_host = h;
                cur_virt = v;
            }
        }
        let mut cur_args: Vec<String> = args.to_vec();
        // Enforce UNIX execute permission on the executable and any `#!` interpreter.
        cur_host = self.check_exec_perm(pid, &cur_host)?;
        if existing_jid == 0 && !is_confined_to_jail(&jail_root, &cur_host) {
            cur_virt.clone_from(&cur_host);
        }
        // Check for a `#!` shebang using only the first 256 bytes so `plan_cache` hits avoid reading the whole ELF.
        for _hop in 0..4 {
            let hdr_rep = self.vfs_call(PosixOp::Read, &cur_host, 0, 256)?;
            let got = hdr_rep.words[0] as i64;
            if got < 2 {
                if got < 0 {
                    return Err(got as i32);
                }
                break;
            }
            let hdr = self.read_shm_data(got as usize).to_vec();
            if &hdr[..2] == b"#!" {
                let nl = hdr
                    .iter()
                    .position(|&b| b == b'\n' || b == b'\r')
                    .unwrap_or(hdr.len());
                let line = core::str::from_utf8(&hdr[2..nl]).unwrap_or("").trim();
                let mut parts = line.split_whitespace();
                let Some(interp) = parts.next() else {
                    return Err(-ENOEXEC_OR_INVAL);
                };
                let opt_arg = parts.next();
                let (next_host, next_virt) = resolve_in_jail_with_symlinks_opt(
                    &jail_root,
                    "/",
                    interp,
                    true,
                    |hp| self.readlink_host_cached(hp),
                )?;
                if !is_confined_to_jail(&jail_root, &next_host) {
                    return Err(-EACCES);
                }
                let next_host = self.check_exec_perm(pid, &next_host)?;
                let mut next_args = Vec::with_capacity(cur_args.len() + 2);
                next_args.push(String::from(interp));
                if let Some(oa) = opt_arg {
                    next_args.push(String::from(oa));
                }
                next_args.push(cur_virt.clone());
                if cur_args.len() > 1 {
                    next_args.extend_from_slice(&cur_args[1..]);
                }
                cur_host = next_host;
                cur_virt = next_virt;
                cur_args = next_args;
            } else {
                break;
            }
        }

        let expected_machine = if cfg!(target_arch = "x86_64") {
            EM_X86_64
        } else {
            EM_AARCH64
        };
        let plan = self.load_or_plan_elf(pid, &cur_host, &jail_root, expected_machine)?;
        let layout = Layout::random(sys::random_word).aligned(plan.alignment);
        let slide = |va: u64| layout.slide(va);
        let mut meta = plan.meta_plan();
        meta.entry_va += slide(meta.entry_va);
        meta.program_entry_va += slide(meta.program_entry_va);
        meta.phdr_va += slide(meta.phdr_va);
        meta.brk_initial += slide(meta.brk_initial) + layout.brk_gap;
        if meta.interp_base != 0 {
            meta.interp_base = layout.interp;
        }

        let aspace = match sys::cap_create(CapKind::AddressSpace, 0, 0, 0) {
            Ok(a) => a,
            Err(_) => {
                libcorgo::uprintln!(
                    "[oom] pid={pid} exe={cur_virt} execve AddressSpace allocation failed (-ENOMEM)"
                );
                return Err(-ENOMEM);
            }
        };
        let _ = sys::aspace_set_name(aspace, &cur_virt);
        let (images, core_files) = plan.debug_images(layout);
        let _ = sys::aspace_set_images(aspace, &images);
        if plan.is_foreign_linux {
            if existing_jid == 0 && !self.jails.inc_proc(target_jail_id) {
                let _ = sys::cap_delete(aspace);
                return Err(-EAGAIN);
            }
            if sys::aspace_set_jail(aspace, SLOT_JAIL_CTRL, target_jail_id).is_err() {
                if existing_jid == 0 {
                    self.jails.dec_proc(target_jail_id);
                }
                let _ = sys::cap_delete(aspace);
                return Err(-ENOMEM);
            }
        }
        let stack_pages = if plan.is_foreign_linux {
            let mem_lim = self
                .jails
                .get(target_jail_id)
                .map_or(0, |j| j.limits.max_mem_bytes);
            if mem_lim > 0 && mem_lim < 4 * 1024 * 1024 {
                SMALL_STACK_PAGES // 256 KiB stack for tightly memory-bounded jails (< 4 MiB)
            } else {
                USER_STACK_PAGES
            }
        } else {
            USER_STACK_PAGES
        };

        let stack_top = if stack_pages == SMALL_STACK_PAGES {
            layout.stack - STACK_BAND_SIZE
        } else {
            layout.stack
        };

        // Map each segment demand-zero RW (`CAP_NULL`), populate non-zero runs via `vm_write`, then apply W^X perms.
        let map_res: Result<u64, i32> = (|| {
            for seg in &plan.segs {
                let total_pages = seg.total_pages;
                if total_pages == 0 {
                    continue;
                }
                let mut rem = total_pages;
                let mut cur_va = seg.va_start + slide(seg.va_start);
                while rem > 0 {
                    let chunk = rem.min(65536);
                    sys::vm_map(
                        aspace,
                        CAP_NULL,
                        cur_va,
                        VmPerms::READ | VmPerms::WRITE,
                        chunk,
                    )
                    .map_err(|_| -ENOMEM)?;
                    cur_va += chunk * PAGE_SIZE as u64;
                    rem -= chunk;
                }
                for (va, run_buf) in &seg.write_runs {
                    let delta = slide(seg.va_start);
                    let data = relocated_run(run_buf, *va - seg.va_start, &seg.relocations, delta);
                    sys::vm_write(aspace, *va + delta, &data).map_err(|_| -ENOMEM)?;
                }
                if seg.perms != (VmPerms::READ | VmPerms::WRITE) {
                    let mut rem_p = total_pages;
                    let mut cur_p = seg.va_start + slide(seg.va_start);
                    while rem_p > 0 {
                        let chunk = rem_p.min(65536);
                        sys::vm_protect(aspace, cur_p, chunk, seg.perms).map_err(|_| -ENOMEM)?;
                        cur_p += chunk * PAGE_SIZE as u64;
                        rem_p -= chunk;
                    }
                }
            }

            // Map the demand-zero user stack in a single `vm_map` call and populate the initial SysV/Linux stack frame.
            let mut seed = [0; 16];
            sys::random_bytes(&mut seed);
            let str_bytes: usize = cur_args.iter().map(|s| s.len() + 1).sum::<usize>()
                + envs.iter().map(|s| s.len() + 1).sum::<usize>()
                + (cur_args.len() + envs.len() + 48) * 8;
            let init_stack_pages = str_bytes.div_ceil(PAGE_SIZE).clamp(4, 256).min(stack_pages);
            let proc_creds = self.proc_creds(pid);
            let (top_pages, init_sp) = build_initial_stack_pages_with_creds(
                stack_top,
                init_stack_pages,
                &cur_args,
                envs,
                &meta,
                seed,
                proc_creds,
            );
            let stack_bottom = stack_top - (stack_pages * PAGE_SIZE) as u64;
            sys::vm_map(
                aspace,
                CAP_NULL,
                stack_bottom,
                VmPerms::READ | VmPerms::WRITE,
                stack_pages as u64,
            )
            .map_err(|_| -ENOMEM)?;
            let first_init_va = stack_top - (init_stack_pages * PAGE_SIZE) as u64;
            let mut soff = 0usize;
            while soff < top_pages.len() {
                let chunk = (top_pages.len() - soff).min(IPC_SHM_MAX);
                sys::vm_write(aspace, first_init_va + soff as u64, &top_pages[soff..soff + chunk])
                    .map_err(|_| -ENOMEM)?;
                soff += chunk;
            }
            Ok(init_sp)
        })();
        let init_sp = match map_res {
            Ok(sp) => sp,
            Err(e) => {
                if e == -ENOMEM {
                    libcorgo::uprintln!(
                        "[oom] pid={pid} exe={cur_virt} execve memory map failed (-ENOMEM, jail={target_jail_id})"
                    );
                }
                if plan.is_foreign_linux && existing_jid == 0 {
                    self.jails.dec_proc(target_jail_id);
                }
                let _ = sys::cap_delete(aspace);
                return Err(e);
            }
        };

        // Bind capabilities/personality and spawn the new thread before mutating `proc`,
        // so OOM or thread exhaustion leaves the caller intact and leaks no address spaces.
        let spawn_res: Result<u32, i32> = (|| {
            if plan.is_foreign_linux {
                sys::personality_bind(aspace, self.linux_ep, pid as u64).map_err(|_| -ENOMEM)?;
            } else {
                let _ = sys::fault_bind(aspace, self.linux_ep, pid as u64);
                let badged_ep =
                    sys::cap_derive(SLOT_SVC_EP, CapRights::SEND | CapRights::GRANT, pid as u64)
                        .map_err(|_| -ENOMEM)?;
                let cp_res = sys::cap_copy(badged_ep, aspace, CAP_POSIX_ENDPOINT);
                let _ = sys::cap_delete(badged_ep);
                cp_res.map_err(|_| -ENOMEM)?;
                let proc_creds = self.proc_creds(pid);
                if proc_creds.is_root() && existing_jid == 0 {
                    self.sync_client_caps(aspace, true)?;
                }
            }

            let target_cpu = pick_user_cpu(pid, self.cpu_count);
            // Native CorgOS ELF binaries enter a Rust `extern "C" fn _start(arg0)` directly,
            // which on x86-64 System V ABI assumes `rsp % 16 == 8` (as after a `call` instruction).
            // Foreign Linux ELF binaries enter crt0 assembly expecting `rsp == init_sp` (`rsp % 16 == 0`).
            let spawn_sp = if !plan.is_foreign_linux && cfg!(target_arch = "x86_64") {
                init_sp - 8
            } else {
                init_sp
            };
            sys::thread_spawn(aspace, meta.entry_va, spawn_sp, init_sp, target_cpu)
                .map_err(|_| -ENOMEM)
        })();
        let tid = match spawn_res {
            Ok(tid) => tid,
            Err(e) => {
                if plan.is_foreign_linux && existing_jid == 0 {
                    self.jails.dec_proc(target_jail_id);
                }
                let _ = sys::cap_delete(aspace);
                return Err(e);
            }
        };

        if plan.is_foreign_linux {
            self.close_private_fds(pid);
        }
        self.release_display(pid);
        // Close `O_CLOEXEC` file descriptors across `execve` and adopt the new address space.
        let mut to_close = Vec::new();
        let mut adopted = false;
        if let Some(proc) = self.procs.get_mut(&pid) {
            adopted = true;
            for i in 0..proc.fds.len() {
                if i < proc.fd_cloexec.len() && proc.fd_cloexec[i] {
                    proc.fd_cloexec[i] = false;
                    proc.fd_nonblock[i] = false;
                    if let Some(k) = proc.fds[i].take() {
                        to_close.push(k);
                    }
                }
            }
            proc.fg_pid = 0;
            proc.exe_path = cur_virt;
            proc.idle_watch = IdleWatch::default();
            proc.images = images;
            proc.core_files = core_files;
            proc.envp = envs.to_vec();
            proc.sigchld_handled = false;
            // A legacy child can exec before the parent's ForkBind arrives.
            proc.fork_pending = false;
            if let Some(old_as) = proc.aspace_cap.replace(aspace) {
                let _ = sys::cap_delete(old_as);
            }
            if plan.is_foreign_linux {
                if proc.jail_root.is_none() {
                    proc.cwd = String::from("/"); // Virtual jail root on initial entry into jail
                }
                proc.jail_id = target_jail_id;
                proc.jail_root = Some(jail_root);
                proc.brk_cur = meta.brk_initial;
                proc.mmap_next = layout.mmap;
            }
            // The image is now live. A failed lookup, fork or rejected
            // sudo never reaches this point. Do not inspect argv or envp.
            if proc.euid == 0 {
                let launch = corgos_elf_posix::exec_log::Launch {
                    unix: sys::clock_realtime_ns() / 1_000_000_000,
                    pid,
                    ppid: proc.ppid,
                    origin_uid: proc.origin_uid,
                    jail: proc.jail_id,
                };
                self.exec_log.record(launch, path, &cur_host);
            }
        }
        self.check_display_owner();
        if !adopted {
            let _ = sys::cap_delete(aspace);
        }
        for k in to_close {
            self.close_fd_kind(k);
        }
        if plan.is_foreign_linux {
            self.threads.retain(|_, m| m.pid != pid);
            self.threads.insert(
                tid,
                ThreadMeta {
                    tid,
                    pid,
                    clear_child_tid: 0,
                },
            );
        }
        Ok(tid)
    }

    /// Zero-allocation pipe read directly from `Pipe::buf` into `client_shm`.
    pub fn pipe_read_to_shm(&mut self, pipe_id: u64, max_len: usize, client_shm: CapId) -> usize {
        let Some(pipe) = self.pipes.get_mut(&pipe_id) else {
            return 0;
        };
        let take = max_len.min(pipe.buf.len()).min(IPC_SHM_MAX);
        if take == 0 || client_shm == 0 {
            return 0;
        }
        let pages = take.div_ceil(4096).clamp(1, IPC_SHM_PAGES) as u64;
        if sys::vm_map(
            CAP_SELF_ASPACE,
            client_shm,
            self.scratch_va,
            VmPerms::READ | VmPerms::WRITE,
            pages,
        )
        .is_ok()
        {
            // SAFETY: `self.scratch_va` maps `client_shm` RW for `pages * 4096 >= take` bytes.
            let dst = unsafe { core::slice::from_raw_parts_mut(self.scratch_va as *mut u8, take) };
            // Even a partial read makes a previously full pipe writable.
            self.pipe_poll_pending |= pipe.buf.len() == PIPE_BUF_CAP;
            let got = pipe.pop_into_slice(dst);
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, pages);
            return got;
        }
        0
    }

    /// Zero-allocation pipe write directly from `client_shm` into `Pipe::buf`, then wakes readers.
    pub fn pipe_write_from_shm(&mut self, pipe_id: u64, client_shm: CapId, len: usize) -> i64 {
        let n = len.min(IPC_SHM_MAX);
        let mut pty_sig: Option<i32> = None;
        let res = match self.pipes.get_mut(&pipe_id) {
            None => Err(-EBADF),
            Some(pipe) if pipe.readers == 0 => Err(-EPIPE),
            Some(pipe) => {
                let avail = PIPE_BUF_CAP.saturating_sub(pipe.buf.len());
                let to_copy = n.min(avail);
                if to_copy == 0 {
                    if n > 0 {
                        Err(-EAGAIN)
                    } else {
                        Ok(0)
                    }
                } else if client_shm != 0 {
                    let pages = to_copy.div_ceil(4096).clamp(1, IPC_SHM_PAGES) as u64;
                    if sys::vm_map(CAP_SELF_ASPACE, client_shm, self.scratch_va, VmPerms::READ, pages)
                        .is_ok()
                    {
                        // SAFETY: `self.scratch_va` maps `client_shm` RO for `pages * 4096 >= to_copy` bytes.
                        let src = unsafe {
                            core::slice::from_raw_parts(self.scratch_va as *const u8, to_copy)
                        };
                        let written = if pipe.is_pty && pipe.pty_canonical {
                            let mut filtered = Vec::with_capacity(src.len());
                            for &b in src {
                                if b == 0x03 {
                                    pipe.buf.clear();
                                    filtered.clear();
                                    pty_sig = Some(SIGINT);
                                } else if b == 0x1A {
                                    pipe.buf.clear();
                                    filtered.clear();
                                    pty_sig = Some(SIGTSTP);
                                } else {
                                    filtered.push(b);
                                }
                            }
                            if !filtered.is_empty() {
                                let _ = pipe.push_slice(&filtered);
                            }
                            to_copy
                        } else {
                            pipe.push_slice(src)
                        };
                        let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, pages);
                        Ok(written)
                    } else {
                        Err(-EIO)
                    }
                } else {
                    Ok(0)
                }
            }
        };
        if let Some(sig) = pty_sig {
            let _ = self.signal_pty_foreground(pipe_id, sig);
        }
        if res.is_ok() {
            self.flush_pipe_readers(pipe_id);
        }
        match res {
            Ok(w) => w as i64,
            Err(e) => e as i64,
        }
    }

    /// Deliver `SIGINT` (`Ctrl+C`) or `SIGTSTP` (`Ctrl+Z`) generated by canonical PTY input
    /// on `pipe_id` (e.g., an SSH session) to the foreground job tree without killing the shell.
    pub fn signal_pty_foreground(&mut self, pipe_id: u64, sig: i32) -> usize {
        let mut shell_candidate: Option<u32> = None;
        let mut direct_candidates: Vec<u32> = Vec::new();
        for p in self.procs.values() {
            if p.pid <= 1 || p.exited {
                continue;
            }
            let reads_pipe = p
                .fds
                .iter()
                .take(3)
                .any(|f| matches!(f.as_ref(), Some(FdKind::PipeRead(id)) if *id == pipe_id));
            if !reads_pipe {
                continue;
            }
            if p.fg_pid > 1 || !p.waiters.is_empty() {
                shell_candidate = Some(p.pid);
                break;
            }
            direct_candidates.push(p.pid);
        }

        let mut out_pipe_id: Option<u64> = None;
        let killed = if let Some(sh_pid) = shell_candidate {
            if let Some(sh) = self.procs.get(&sh_pid) {
                if let Some(Some(FdKind::PipeWrite(oid))) = sh.fds.get(1) {
                    if self.pipes.get(oid).is_some_and(|op| op.is_pty && op.pty_echo) {
                        out_pipe_id = Some(*oid);
                    }
                }
            }
            self.kill_tty_foreground(255, sh_pid, sig)
        } else {
            let reason = if sig == SIGTSTP { "Ctrl+Z" } else { "Ctrl+C" };
            let mut n = 0usize;
            direct_candidates.sort_unstable_by(|a, b| b.cmp(a));
            for cpid in direct_candidates {
                if let Some(p) = self.procs.get(&cpid) {
                    if out_pipe_id.is_none() {
                        if let Some(Some(FdKind::PipeWrite(oid))) = p.fds.get(1) {
                            if self.pipes.get(oid).is_some_and(|op| op.is_pty && op.pty_echo) {
                                out_pipe_id = Some(*oid);
                            }
                        }
                    }
                    if p.exe_path == "/bin/sh" {
                        continue;
                    }
                }
                if self.kill_process_with_reason(0, cpid, sig, reason) == 0 {
                    n += 1;
                }
            }
            n
        };

        if killed > 0 {
            if let Some(oid) = out_pipe_id {
                let echo: &[u8] = if sig == SIGTSTP { b"^Z\n" } else { b"^C\n" };
                if let Some(op) = self.pipes.get_mut(&oid) {
                    let _ = op.push_slice(echo);
                }
                self.flush_pipe_readers(oid);
            }
        }
        killed
    }

    /// Initiate an orderly or forced system shutdown/reboot (`mode`: `0`=poweroff, `2`=reboot,
    /// `3`=reboot with boot log saved). Root on host only.
    pub fn start_system_shutdown(
        &mut self,
        caller_pid: u32,
        mode: u64,
        flags: u64,
        delay_ms: u64,
    ) -> i32 {
        if !self.is_host_root(caller_pid) {
            return -EPERM;
        }
        let force = (flags & SYS_SHUTDOWN_FORCE) != 0;
        let nosync = (flags & SYS_SHUTDOWN_NOSYNC) != 0;
        let act = if mode == 0 { "poweroff" } else { "reboot" };
        if force {
            libcorgo::uprintln!(
                "[posixd] Forced {act} requested by pid {caller_pid} (nosync={nosync})"
            );
            if !nosync {
                let reason = if mode == 0 {
                    BootReason::ForcedPoweroff
                } else {
                    BootReason::ForcedReboot
                };
                self.sync_shutdown(&self.boot_stats(reason));
            }
            sys::shutdown(mode);
        }
        if self.pending_shutdown.is_some() {
            return 0;
        }
        let now = sys::clock_ns();
        let wait_ms = delay_ms.clamp(40, 600_000);
        libcorgo::uprintln!(
            "[posixd] Orderly {act} initiated by pid {caller_pid} (delay_ms={delay_ms})"
        );
        self.pending_shutdown = Some(PendingShutdown {
            mode,
            nosync,
            phase: 0,
            phase_start_ns: now,
            phase_deadline_ns: now.saturating_add(wait_ms.saturating_mul(1_000_000)),
            snapshot: None,
        });
        0
    }

    /// Advance an in-progress orderly shutdown without blocking `posixd`'s main loop so
    /// active `sshd` sessions can flush SSH channel close + TCP FIN before hardware reset.
    pub fn step_pending_shutdown(&mut self, now_ns: u64) {
        let Some(ps) = self.pending_shutdown.as_ref() else {
            return;
        };
        let (mode, nosync, phase, start_ns, deadline_ns) = (
            ps.mode,
            ps.nosync,
            ps.phase,
            ps.phase_start_ns,
            ps.phase_deadline_ns,
        );
        if phase == 0 {
            if now_ns < deadline_ns {
                return;
            }
            // Sample memory and live process count before terminating the workload.
            let snapshot = (!nosync).then(|| {
                self.boot_stats(match mode {
                    0 => BootReason::Poweroff,
                    3 => BootReason::SaveLog,
                    _ => BootReason::Reboot,
                })
            });
            // Terminate all non-sshd user processes first (highest PID first) so SSH shells
            // close stdout and `sshd` workers send exit-status/EOF/CLOSE + TCP FIN.
            let mut victims: Vec<u32> = self
                .procs
                .values()
                .filter(|p| p.pid > 1 && !p.exited && p.exe_path != "/bin/sshd")
                .map(|p| p.pid)
                .collect();
            victims.sort_unstable_by(|a, b| b.cmp(a));
            for vpid in victims {
                let _ = self.kill_process_with_reason(0, vpid, SIGTERM, "shutdown");
            }
            self.retry_deferred_io(WAKE_PIPE | WAKE_NET);
            if let Some(ref mut ps_mut) = self.pending_shutdown {
                ps_mut.snapshot = snapshot;
                ps_mut.phase = 1;
                ps_mut.phase_start_ns = now_ns;
                ps_mut.phase_deadline_ns = now_ns.saturating_add(800_000_000);
            }
            return;
        }

        // Phase 1: wait for active `sshd` session workers to flush SSH close + TCP FIN and exit.
        let has_ssh_workers = self
            .procs
            .values()
            .any(|p| p.pid > 1 && !p.exited && p.exe_path == "/bin/sshd" && p.ppid > 1);
        let elapsed = now_ns.saturating_sub(start_ns);
        if (has_ssh_workers || elapsed < 80_000_000) && now_ns < deadline_ns {
            return;
        }

        // Phase 2 (final): kill remaining user processes, release graphics, close remaining
        // sockets + flush NIC TX rings in `netd`, flush filesystems/disks in `vfsd`, then reset.
        let mut rest: Vec<u32> = self
            .procs
            .values()
            .filter(|p| p.pid > 1 && !p.exited)
            .map(|p| p.pid)
            .collect();
        rest.sort_unstable_by(|a, b| b.cmp(a));
        for vpid in rest {
            let _ = self.kill_process_with_reason(0, vpid, SIGKILL, "shutdown");
        }

        let gfx_req = IpcMsg {
            tag: WL_OP_CLIENT_EXIT,
            ..IpcMsg::default()
        };
        let _ = crate::ipc_call_resilient(SLOT_GFX_EP, &gfx_req);

        let nlen = self.write_shm_path(b"shutdown");
        let mut net_req = IpcMsg {
            tag: PosixOp::NetCtl as u64,
            ..IpcMsg::default()
        };
        net_req.words[0] = nlen as u64;
        net_req.caps[0] = self.shm_path;
        net_req.cap_count = 1;
        let net = crate::ipc_call_resilient(SLOT_NET_EP, &net_req).ok();

        let synced = if nosync {
            false
        } else if let Some(stats) = self.pending_shutdown.as_mut().and_then(|ps| ps.snapshot.take()) {
            self.finish_boot_stats(stats, net)
        } else {
            self.vfs_call(PosixOp::Sync, "/", 0, 0).is_ok_and(|r| r.words[0] == 0)
        };
        let act = if mode == 0 { "poweroff" } else { "reboot" };
        if synced {
            libcorgo::uprintln!("[posixd] Orderly {act} complete");
        } else {
            libcorgo::uprintln!("[posixd] Proceeding with {act} without confirmed sync");
        }
        sys::shutdown(mode);
    }

    pub fn flush_pipe_readers(&mut self, pipe_id: u64) {
        let Some(pipe) = self.pipes.get_mut(&pipe_id) else {
            return;
        };
        // Every write and final writer close comes through here. Direct
        // readers may also free buffer space for a blocked POLLOUT waiter.
        self.pipe_poll_pending = true;
        while !pipe.waiting_reads.is_empty() && (!pipe.buf.is_empty() || pipe.writers == 0) {
            let pr = pipe.waiting_reads.pop_front().unwrap();
            let take = pr.max_len.min(pipe.buf.len()).min(IPC_SHM_MAX);
            if take > 0 {
                let pages = take.div_ceil(4096).clamp(1, IPC_SHM_PAGES) as u64;
                if let Some((aspace, dst_va)) = pr.linux_dst {
                    let mut tmp = vec![0u8; take];
                    let got = pipe.pop_into_slice(&mut tmp);
                    let _ = sys::vm_write(aspace, dst_va, &tmp[..got]);
                } else if pr.shm_cap != 0
                    && sys::vm_map(
                        CAP_SELF_ASPACE,
                        pr.shm_cap,
                        self.scratch_va,
                        VmPerms::READ | VmPerms::WRITE,
                        pages,
                    )
                    .is_ok()
                {
                    // SAFETY: `self.scratch_va` maps `pr.shm_cap` RW for `pages * 4096 >= take` bytes.
                    let dst = unsafe {
                        core::slice::from_raw_parts_mut(self.scratch_va as *mut u8, take)
                    };
                    let _ = pipe.pop_into_slice(dst);
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, pages);
                }
            }
            if pr.shm_cap != 0 {
                let _ = sys::cap_delete(pr.shm_cap);
            }
            let mut reply = IpcMsg::default();
            reply.words[0] = take as u64;
            let _ = sys::ipc_reply(pr.reply_cap, &reply);
        }
    }

    /// Check capacity before forwarding O_CREAT/O_TRUNC. No other request can
    /// consume a slot during a synchronous VFS call in the posixd event loop.
    pub fn check_vfs_open_capacity(&self, pid: u32) -> Result<(), i32> {
        let proc = self.procs.get(&pid).ok_or(-ESRCH)?;
        if self.open_files.len() >= MAX_OPEN_FILES || !proc.fds.iter().any(Option::is_none) {
            return Err(-EMFILE);
        }
        Ok(())
    }

    /// A socket handed off by netd is ours even when descriptor installation fails.
    pub fn install_socket(&mut self, pid: u32, sid: u32, meta: SocketMeta, cloexec: bool) -> i32 {
        let fd = self
            .procs
            .get_mut(&pid)
            .ok_or(-ESRCH)
            .and_then(|p| p.alloc_fd_with_cloexec(FdKind::Socket(sid), cloexec));
        match fd {
            Ok(fd) => {
                *self.socket_refs.entry(sid).or_default() += 1;
                self.socket_meta.insert(sid, meta);
                fd
            }
            Err(e) => {
                self.close_net_socket(sid);
                e
            }
        }
    }

    /// Walk from the prompt back to the active login, checking each parent's
    /// foreground choice. Unlike a display grant, an idle timer is independent
    /// of user identity and requires all three standard fds on that console.
    pub fn console_idle_timeout(&self, pid: u32) -> Option<u32> {
        if self.seat_locked {
            return None;
        }
        let leader = self.vt_shell_pids[self.active_vt as usize];
        let tty = tty_for_vt(self.active_vt);
        let mut current = pid;
        let mut foreground = 0;
        for _ in 0..MAX_PROCS {
            let p = self.procs.get(&current)?;
            if leader == 0 || p.console_session != leader || p.fg_pid != foreground
                || p.exited || p.stopped || p.fork_pending || p.jail_id != 0
                || p.mux.is_some() || p.mux_window != 0
                || !matches!(p.controlling_tty, Some(ControllingTty::Serial(t)) if t == tty)
                || !p.fds.get(..3)?.iter().all(|fd| matches!(fd, Some(FdKind::SerialTty(t)) if *t == tty))
            {
                return None;
            }
            if current == leader {
                return Some(self.sysctl.screensaver_sec);
            }
            foreground = current;
            current = p.ppid;
        }
        None
    }

    /// Only the calling process's own pair of live PTY descriptors can
    /// establish a session. No pipe ID is accepted from userspace.
    pub fn set_controlling_pty(&mut self, pid: u32, attached: bool) -> Result<(), i32> {
        let proc = self.procs.get_mut(&pid).ok_or(-ESRCH)?;
        proc.controlling_tty = if attached {
            let (Some(FdKind::PipeRead(input)), Some(FdKind::PipeWrite(output))) =
                (&proc.fds[0], &proc.fds[1])
            else {
                return Err(-ENOTTY);
            };
            let is_pty = |id| self.pipes.get(id).is_some_and(|p| p.is_pty);
            if input == output || !is_pty(input) || !is_pty(output) {
                return Err(-ENOTTY);
            }
            Some(ControllingTty::Pty { input: *input, output: *output })
        } else {
            None
        };
        self.check_display_owner();
        Ok(())
    }

    pub fn open_controlling_tty(&mut self, pid: u32, flags: u32) -> Result<i32, i32> {
        let proc = self.procs.get(&pid).ok_or(-ESRCH)?;
        self.check_user_fd_limit(pid, 1)?;
        let kind = match proc.controlling_tty.ok_or(-ENODEV)? {
            ControllingTty::Serial(tty) => FdKind::SerialTty(tty),
            ControllingTty::Pty { input, output } => match flags & 3 {
                O_RDONLY if self.pipes.get(&input).is_some_and(|p| p.writers > 0) => FdKind::PipeRead(input),
                O_WRONLY if self.pipes.get(&output).is_some_and(|p| p.readers > 0) => FdKind::PipeWrite(output),
                O_RDONLY | O_WRONLY => return Err(-ENODEV),
                // A pipe descriptor represents one direction only.
                _ => return Err(-EINVAL),
            },
        };
        // Claim a reference only after allocation succeeds.
        let proc = self.procs.get_mut(&pid).ok_or(-ESRCH)?;
        let fd = proc.alloc_fd_with_cloexec(kind.clone(), flags & O_CLOEXEC != 0)?;
        proc.fd_nonblock[fd as usize] = flags & O_NONBLOCK != 0;
        self.dup_fd_kind(&kind);
        Ok(fd)
    }

    /// Select both slots before publishing a pipe. Linux also needs a successful
    /// copy to userspace before committing either descriptor.
    pub fn create_pipe(
        &mut self,
        pid: u32,
        cloexec: bool,
        nonblock: bool,
        copy_out: impl FnOnce(i32, i32) -> Result<(), i32>,
    ) -> Result<(i32, i32), i32> {
        if self.pipes.len() >= MAX_PIPES {
            return Err(-EMFILE);
        }
        let proc = self.procs.get_mut(&pid).ok_or(-ESRCH)?;
        let mut free = proc.fds.iter().enumerate().filter(|(_, f)| f.is_none());
        let (r, _) = free.next().ok_or(-EMFILE)?;
        let (w, _) = free.next().ok_or(-EMFILE)?;
        copy_out(r as i32, w as i32)?;
        let id = self.next_pipe;
        self.next_pipe += 1;
        self.pipes.insert(id, Pipe::new(1, 1));
        proc.fds[r] = Some(FdKind::PipeRead(id));
        proc.fds[w] = Some(FdKind::PipeWrite(id));
        for fd in [r, w] {
            proc.fd_cloexec[fd] = cloexec;
            proc.fd_nonblock[fd] = nonblock;
        }
        Ok((r as i32, w as i32))
    }

    /// Validate the destination before acquiring a reference. In particular a
    /// failed dup must never keep a pipe writer alive and prevent EOF.
    pub fn duplicate_fd(
        &mut self,
        pid: u32,
        old: usize,
        target: Option<usize>,
        min_fd: usize,
        cloexec: bool,
    ) -> Result<i32, i32> {
        let proc = self.procs.get(&pid).ok_or(-ESRCH)?;
        let kind = proc.fds.get(old).and_then(Option::as_ref).ok_or(-EBADF)?;
        let new = match target {
            Some(fd) if fd >= proc.fds.len() => return Err(-EBADF),
            Some(fd) if fd == old => return Ok(old as i32),
            Some(fd) => fd,
            None => proc
                .fds
                .iter()
                .enumerate()
                .skip(min_fd)
                .find(|(_, slot)| slot.is_none())
                .ok_or(-EMFILE)?
                .0,
        };
        let nonblock = proc.fd_nonblock[old];
        let kind = kind.clone();
        self.dup_fd_kind(&kind);
        let proc = self.procs.get_mut(&pid).unwrap();
        proc.fd_cloexec[new] = cloexec;
        proc.fd_nonblock[new] = nonblock;
        if let Some(prev) = proc.fds[new].replace(kind) {
            self.close_fd_kind(prev);
        }
        if new == 0 {
            self.check_display_owner();
        }
        Ok(new as i32)
    }

    pub fn alloc_vfs_file(&mut self, path: String, flags: u32, media_id: u64) -> Result<FdKind, i32> {
        if self.open_files.len() >= MAX_OPEN_FILES {
            return Err(-EMFILE);
        }
        let fid = self.next_file_id;
        self.next_file_id += 1;
        self.open_files.insert(
            fid,
            OpenFileDesc {
                private: crate::posix_auth::host_private(&path),
                path,
                media_id,
                offset: 0,
                flags,
                refs: 1,
                unlinked_data: None,
            },
        );
        Ok(FdKind::VfsFile(fid))
    }

    pub fn stop_captures(ids: Vec<u32>) {
        for cap_id in ids {
            let mut req = IpcMsg {
                tag: PosixOp::NetCapClose as u64,
                ..IpcMsg::default()
            };
            req.words[0] = cap_id as u64;
            let _ = crate::ipc_call_resilient(SLOT_NET_EP, &req);
        }
    }

    pub fn dup_fd_kind(&mut self, kind: &FdKind) {
        match kind {
            FdKind::VfsFile(fid) => {
                if let Some(f) = self.open_files.get_mut(fid) {
                    f.refs += 1;
                }
            }
            FdKind::PipeRead(id) => {
                if let Some(p) = self.pipes.get_mut(id) {
                    p.readers += 1;
                }
            }
            FdKind::PipeWrite(id) => {
                if let Some(p) = self.pipes.get_mut(id) {
                    p.writers += 1;
                }
            }
            FdKind::Socket(sid) => {
                *self.socket_refs.entry(*sid).or_insert(0) += 1;
            }
            _ => {}
        }
    }

    /// Snapshot once per path. Commit it only after the VFS confirms removal.
    fn snapshot_open_file(&self, path: &str) -> Result<Option<UnlinkedFile>, i32> {
        if !self.open_files.values().any(|f| f.unlinked_data.is_none() && f.path == path) {
            return Ok(None);
        }
        let rep = self.vfs_call(PosixOp::Stat, path, 0, 0)?;
        if (rep.words[0] as i64) < 0 {
            return Err(rep.words[0] as i64 as i32);
        }
        let st = self.read_shm_stat();
        if (st.st_mode & S_IFMT) != S_IFREG {
            return Ok(None);
        }
        let size = st.st_size.max(0) as usize;
        if size > MAX_UNLINKED_BYTES {
            return Err(-ENOSPC);
        }
        let mut buf = Vec::with_capacity(size);
        while buf.len() < size {
            let chunk = (size - buf.len()).min(IPC_SHM_MAX);
            let rep = self.vfs_call(PosixOp::Read, path, buf.len() as u64, chunk as u64)?;
            let got = rep.words[0] as usize;
            if got == 0 || got > chunk {
                return Err(-EIO);
            }
            buf.extend_from_slice(self.read_shm_data(got));
        }
        Ok(Some(Rc::new(RefCell::new(buf))))
    }

    fn detach_open_file(&mut self, path: &str, snapshot: Option<UnlinkedFile>) {
        let Some(data) = snapshot else { return };
        for f in self.open_files.values_mut() {
            if f.unlinked_data.is_none() && f.path == path {
                f.unlinked_data = Some(data.clone());
            }
        }
    }

    pub fn vfs_file_read(
        &mut self,
        fid: u32,
        explicit_off: Option<usize>,
        max_len: usize,
    ) -> Result<Vec<u8>, i32> {
        let max_len = max_len.min(IPC_SHM_MAX);
        let (path, off, media_id) = match self.open_files.get_mut(&fid) {
            None => return Err(-EBADF),
            Some(f) => {
                if (f.flags & 3) == O_WRONLY {
                    return Err(-EBADF);
                }
                let off = explicit_off.unwrap_or(f.offset);
                if let Some(ref data) = f.unlinked_data {
                    let data = data.borrow();
                    if off >= data.len() {
                        return Ok(Vec::new());
                    }
                    let take = (data.len() - off).min(max_len);
                    let out = data[off..off + take].to_vec();
                    if explicit_off.is_none() {
                        f.offset = off + take;
                    }
                    return Ok(out);
                }
                (f.path.clone(), off, f.media_id)
            }
        };
        match self.vfs_call_owned(PosixOp::Read, &path, off as u64, max_len as u64, media_id) {
            Ok(r) if (r.words[0] as i64) >= 0 => {
                let n = (r.words[0] as usize).min(max_len);
                let out = self.read_shm_data(n).to_vec();
                if explicit_off.is_none() {
                    if let Some(f) = self.open_files.get_mut(&fid) {
                        f.offset = off + n;
                    }
                }
                Ok(out)
            }
            Ok(r) => Err(r.words[0] as i64 as i32),
            Err(e) => Err(e),
        }
    }

    /// Forward the caller's SHM directly to vfsd. Positional reads never
    /// advance the shared offset, including after unlink or replacement.
    pub fn vfs_file_read_to_shm(
        &mut self,
        fid: u32,
        explicit_off: Option<usize>,
        max_len: usize,
        client_shm: CapId,
    ) -> i64 {
        let max_len = max_len.min(IPC_SHM_MAX);
        let Some(f) = self.open_files.get(&fid) else { return -EBADF as i64 };
        if (f.flags & 3) == O_WRONLY {
            return -EBADF as i64;
        }
        let off = explicit_off.unwrap_or(f.offset);
        let n = if let Some(data) = &f.unlinked_data {
            let data = data.borrow();
            if off >= data.len() {
                return 0;
            }
            let take = (data.len() - off).min(max_len);
            if self.write_client_bytes(client_shm, &data[off..off + take]) != take {
                return -EIO as i64;
            }
            take
        } else {
            let target_shm = if client_shm != 0 { client_shm } else { self.shm_data };
            match self.vfs_call_with_shm(
                PosixOp::Read, &f.path, off as u64, max_len as u64, f.media_id, target_shm,
            ) {
                Ok(r) if (r.words[0] as i64) < 0 => return r.words[0] as i64,
                Ok(r) if r.words[0] <= max_len as u64 => r.words[0] as usize,
                Ok(_) => return -EIO as i64,
                Err(e) => return e as i64,
            }
        };
        if explicit_off.is_none() {
            if let Some(f) = self.open_files.get_mut(&fid) {
                f.offset = off + n;
            }
        }
        n as i64
    }

    /// Streaming zero-allocation `VfsFile` write directly from `client_shm` into `vfsd`'s `shm_data`.
    pub fn vfs_file_write_from_shm(&mut self, fid: u32, client_shm: CapId, len: usize) -> i64 {
        let n = len.min(IPC_SHM_MAX);
        let is_unlinked = self
            .open_files
            .get(&fid)
            .is_some_and(|f| f.unlinked_data.is_some());
        if is_unlinked {
            let data = self.read_client_bytes(client_shm, n);
            return self.vfs_file_write(fid, None, &data);
        }
        let (path, mut off, flags, media_id) = match self.open_files.get(&fid) {
            None => return -EBADF as i64,
            Some(f) => {
                let acc = f.flags & 3;
                if acc != O_WRONLY && acc != O_RDWR {
                    return -EBADF as i64;
                }
                (f.path.clone(), f.offset, f.flags, f.media_id)
            }
        };
        let mut old_size = 0u64;
        let check_stat = (flags & O_APPEND) != 0
            || self.jails.find_by_host_path(&path).is_some_and(|jid| {
                self.jails
                    .get(jid)
                    .is_some_and(|j| j.limits.max_disk_bytes > 0)
            });
        if check_stat {
            old_size = match self.vfs_file_stat(fid) {
                Ok(st) => st.st_size.max(0) as u64,
                Err(e) => return e as i64,
            };
            if (flags & O_APPEND) != 0 {
                off = old_size as usize;
            }
        }
        let charged = if let Some(jid) = self.jails.find_by_host_path(&path) {
            let new_end = (off as u64).saturating_add(n as u64);
            let growth = new_end.saturating_sub(old_size);
            if growth > 0 {
                if !self.jails.charge_disk(jid, growth) {
                    return -EDQUOT as i64;
                }
                Some((jid, growth))
            } else {
                None
            }
        } else {
            None
        };
        // Direct SHM passthrough: forward `client_shm` straight to `vfsd` when provided.
        let target_shm = if client_shm != 0 { client_shm } else { self.shm_data };
        match self.vfs_call_with_shm(PosixOp::Write, &path, off as u64, n as u64, media_id, target_shm) {
            Ok(r) if (r.words[0] as i64) >= 0 => {
                let written = r.words[0] as usize;
                if let Some(f) = self.open_files.get_mut(&fid) {
                    f.offset = off + written;
                }
                written as i64
            }
            Ok(r) => {
                if let Some((jid, g)) = charged {
                    self.jails.release_disk(jid, g);
                }
                r.words[0] as i64
            }
            Err(e) => {
                if let Some((jid, g)) = charged {
                    self.jails.release_disk(jid, g);
                }
                e as i64
            }
        }
    }

    pub fn vfs_file_write(
        &mut self,
        fid: u32,
        explicit_off: Option<usize>,
        data: &[u8],
    ) -> i64 {
        let (path, mut off, flags, media_id) = match self.open_files.get_mut(&fid) {
            None => return -EBADF as i64,
            Some(f) => {
                let acc = f.flags & 3;
                if acc != O_WRONLY && acc != O_RDWR {
                    return -EBADF as i64;
                }
                if let Some(ref buf) = f.unlinked_data {
                    let mut buf = buf.borrow_mut();
                    let pos = if let Some(eo) = explicit_off {
                        eo
                    } else if (f.flags & O_APPEND) != 0 {
                        buf.len()
                    } else {
                        f.offset
                    };
                    if data.is_empty() {
                        return 0;
                    }
                    let end = pos.saturating_add(data.len());
                    if end > MAX_UNLINKED_BYTES {
                        return -ENOSPC as i64;
                    }
                    if end > buf.len() {
                        buf.resize(end, 0);
                    }
                    buf[pos..end].copy_from_slice(data);
                    if explicit_off.is_none() {
                        f.offset = end;
                    }
                    return data.len() as i64;
                }
                (f.path.clone(), explicit_off.unwrap_or(f.offset), f.flags, f.media_id)
            }
        };
        let mut old_size = 0u64;
        let check_stat = (explicit_off.is_none() && (flags & O_APPEND) != 0)
            || self.jails.find_by_host_path(&path).is_some_and(|jid| {
                self.jails
                    .get(jid)
                    .is_some_and(|j| j.limits.max_disk_bytes > 0)
            });
        if check_stat {
            old_size = match self.vfs_file_stat(fid) {
                Ok(st) => st.st_size.max(0) as u64,
                Err(e) => return e as i64,
            };
            if explicit_off.is_none() && (flags & O_APPEND) != 0 {
                off = old_size as usize;
            }
        }
        let charged = if let Some(jid) = self.jails.find_by_host_path(&path) {
            let new_end = (off as u64).saturating_add(data.len() as u64);
            let growth = new_end.saturating_sub(old_size);
            if growth > 0 {
                if !self.jails.charge_disk(jid, growth) {
                    return -EDQUOT as i64;
                }
                Some((jid, growth))
            } else {
                None
            }
        } else {
            None
        };
        let n = self.write_shm_data(data);
        match self.vfs_call_owned(PosixOp::Write, &path, off as u64, n as u64, media_id) {
            Ok(r) if (r.words[0] as i64) >= 0 => {
                let written = r.words[0] as usize;
                if explicit_off.is_none() {
                    if let Some(f) = self.open_files.get_mut(&fid) {
                        f.offset = off + written;
                    }
                }
                written as i64
            }
            Ok(r) => {
                if let Some((jid, g)) = charged {
                    self.jails.release_disk(jid, g);
                }
                r.words[0] as i64
            }
            Err(e) => {
                if let Some((jid, g)) = charged {
                    self.jails.release_disk(jid, g);
                }
                e as i64
            }
        }
    }

    /// Changing the mount under an open path would redirect its descriptor.
    pub fn mount_busy(&self, target: &str) -> bool {
        let beneath = |p: &str| {
            p.strip_prefix(target).is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
        };
        self.open_files.values().any(|f| f.unlinked_data.is_none() && beneath(&f.path))
            || self.procs.values().any(|p| !p.exited && beneath(&self.normalize_path(p.pid, ".")))
    }

    /// Validate an attachment before using a descriptor as a pathname for
    /// Linux metadata operations or as the base of a relative lookup.
    pub fn checked_fd_path(&self, pid: u32, fd: usize) -> Result<Option<String>, i32> {
        let kind = self.procs.get(&pid).and_then(|p| p.fds.get(fd)?.as_ref()).ok_or(-EBADF)?;
        let FdKind::VfsFile(fid) = kind else { return Ok(None) };
        let f = self.open_files.get(fid).ok_or(-EBADF)?;
        if f.unlinked_data.is_some() {
            return Ok(None);
        }
        if f.media_id != 0 {
            self.vfs_file_stat(*fid)?;
        }
        Ok(Some(f.path.clone()))
    }

    pub fn fsync(&self, pid: u32, fd: usize) -> i64 {
        match self.procs.get(&pid).and_then(|p| p.fds.get(fd)?.as_ref()) {
            Some(FdKind::VfsFile(fid)) => {
                let Some(f) = self.open_files.get(fid) else { return -EBADF as i64 };
                if f.unlinked_data.is_some() {
                    return 0;
                }
                self.vfs_call_owned(PosixOp::Fsync, &f.path, 0, 0, f.media_id)
                    .map_or_else(|e| e as i64, |rep| rep.words[0] as i64)
            }
            Some(_) => -EINVAL as i64,
            None => -EBADF as i64,
        }
    }

    pub fn vfs_file_lseek(&mut self, fid: u32, delta: i64, whence: i32) -> i64 {
        let Some(file) = self.open_files.get(&fid) else { return -EBADF as i64 };
        let base: i64 = match whence {
            SEEK_SET => 0,
            SEEK_CUR => file.offset as i64,
            SEEK_END => match self.vfs_file_stat(fid) {
                Ok(st) => st.st_size,
                Err(e) => return e as i64,
            },
            _ => -1,
        };
        let Some(new_off) = base.checked_add(delta).filter(|&n| base >= 0 && n >= 0) else {
            return -EINVAL as i64;
        };
        if let Some(f) = self.open_files.get_mut(&fid) {
            f.offset = new_off as usize;
        }
        new_off
    }

    pub fn vfs_file_stat(&self, fid: u32) -> Result<PosixStat, i32> {
        let f = self.open_files.get(&fid).ok_or(-EBADF)?;
        if let Some(ref data) = f.unlinked_data {
            return Ok(PosixStat {
                st_dev: 1,
                st_ino: (fid as u64) | 0x8000_0000,
                st_mode: S_IFREG | 0o600,
                st_nlink: 0,
                st_size: data.borrow().len() as i64,
                st_blksize: 4096,
                ..PosixStat::default()
            });
        }
        match self.vfs_call_owned(PosixOp::Stat, &f.path, 0, 0, f.media_id) {
            Ok(r) if (r.words[0] as i64) >= 0 => Ok(self.read_shm_stat()),
            Ok(r) => Err(r.words[0] as i64 as i32),
            Err(e) => Err(e),
        }
    }

    pub fn vfs_file_truncate(&mut self, fid: u32, new_size: u64) -> i64 {
        let (path, media_id) = match self.open_files.get_mut(&fid) {
            None => return -EBADF as i64,
            Some(f) => {
                let acc = f.flags & 3;
                if acc != O_WRONLY && acc != O_RDWR {
                    return -EBADF as i64;
                }
                if let Some(ref data) = f.unlinked_data {
                    if new_size > MAX_UNLINKED_BYTES as u64 {
                        return -ENOSPC as i64;
                    }
                    data.borrow_mut().resize(new_size as usize, 0);
                    return 0;
                }
                (f.path.clone(), f.media_id)
            }
        };
        if let Err(e) = self.account_jail_truncate(&path, new_size) {
            return e as i64;
        }
        self.vfs_call_owned(PosixOp::Truncate, &path, new_size, 0, media_id)
            .map_or(-EIO as i64, |r| r.words[0] as i64)
    }

    pub fn close_net_socket(&self, sid: u32) {
        let mut req = IpcMsg {
            tag: PosixOp::Close as u64,
            ..IpcMsg::default()
        };
        req.words[0] = sid as u64;
        let _ = crate::ipc_call_resilient(SLOT_NET_EP, &req);
    }

    pub fn close_fd_kind(&mut self, kind: FdKind) {
        match kind {
            FdKind::VfsFile(fid) => {
                let remove = if let Some(f) = self.open_files.get_mut(&fid) {
                    f.refs = f.refs.saturating_sub(1);
                    f.refs == 0
                } else {
                    false
                };
                if remove {
                    self.open_files.remove(&fid);
                }
            }
            FdKind::PipeRead(id) => {
                let remove = if let Some(p) = self.pipes.get_mut(&id) {
                    p.readers = p.readers.saturating_sub(1);
                    self.pipe_poll_pending |= p.readers == 0 && p.writers != 0;
                    p.readers == 0 && p.writers == 0
                } else {
                    false
                };
                if remove {
                    self.pipes.remove(&id);
                }
            }
            FdKind::PipeWrite(id) => {
                let Some(p) = self.pipes.get_mut(&id) else {
                    return;
                };
                p.writers = p.writers.saturating_sub(1);
                if p.writers != 0 {
                    return;
                }
                let remove = p.readers == 0;
                self.flush_pipe_readers(id);
                if remove {
                    self.pipes.remove(&id);
                }
            }
            FdKind::Socket(sid) => {
                let rem = if let Some(c) = self.socket_refs.get_mut(&sid) {
                    if *c > 1 {
                        *c -= 1;
                        *c
                    } else {
                        self.socket_refs.remove(&sid);
                        0
                    }
                } else {
                    0
                };
                if rem == 0 {
                    self.socket_meta.remove(&sid);
                    self.close_net_socket(sid);
                }
            }
            _ => {}
        }
    }

    pub fn read_client_bytes(&self, shm: CapId, len: usize) -> Vec<u8> {
        let n = len.min(IPC_SHM_MAX);
        let pages = n.div_ceil(4096).clamp(1, IPC_SHM_PAGES) as u64;
        let mut out = vec![0u8; n];
        if shm != 0
            && n > 0
            && sys::vm_map(CAP_SELF_ASPACE, shm, self.scratch_va, VmPerms::READ, pages).is_ok()
        {
            // SAFETY: `self.scratch_va` maps `shm` readable for `pages * 4096 >= n` bytes.
            let src = unsafe { core::slice::from_raw_parts(self.scratch_va as *const u8, n) };
            out.copy_from_slice(src);
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, pages);
        }
        out
    }

    pub fn write_client_bytes(&self, shm: CapId, data: &[u8]) -> usize {
        let n = data.len().min(IPC_SHM_MAX);
        if shm == 0 || n == 0 {
            return 0;
        }
        let pages = n.div_ceil(4096).clamp(1, IPC_SHM_PAGES) as u64;
        if sys::vm_map(
            CAP_SELF_ASPACE,
            shm,
            self.scratch_va,
            VmPerms::READ | VmPerms::WRITE,
            pages,
        )
        .is_ok()
        {
            // SAFETY: `self.scratch_va` maps `shm` RW for `pages * 4096 >= n` bytes.
            let dst = unsafe { core::slice::from_raw_parts_mut(self.scratch_va as *mut u8, n) };
            dst.copy_from_slice(&data[..n]);
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, pages);
            return n;
        }
        0
    }

    pub fn abort_fork(&mut self, parent: u32, child: u32) {
        if self.procs.get(&child).is_some_and(|p| {
            p.ppid == parent && !p.exited && p.fork_pending
        }) {
            if let Some(p) = self.procs.get_mut(&parent).filter(|p| p.fg_pid == child) {
                p.fg_pid = 0;
            }
            self.cleanup_proc_resources(child, false);
            self.procs.remove(&child);
        }
    }

    /// Tear down all server-side and kernel resources owned by `target_pid` (address space,
    /// deferred I/O, pipe/futex/waitpid waiters, thread records, open FDs, jail proc count,
    /// and any already-exited orphan children).
    pub fn cleanup_proc_resources(&mut self, target_pid: u32, kill_aspace: bool) {
        self.release_display(target_pid);
        self.cleanup_mux(target_pid);
        let (aspace_cap, old_fds, old_waiters, old_cap_ids, was_alive, jail_id) =
            match self.procs.get_mut(&target_pid) {
                Some(p) => {
                    let was_alive = !p.exited;
                    let jid = p.jail_id;
                    let as_cap = p.aspace_cap.take();
                    let fds = core::mem::take(&mut p.fds);
                    let waiters = core::mem::take(&mut p.waiters);
                    let cap_ids = core::mem::take(&mut p.cap_ids);
                    (as_cap, fds, waiters, cap_ids, was_alive, jid)
                }
                None => return,
            };

        if let Some(as_cap) = aspace_cap {
            if kill_aspace {
                let _ = sys::aspace_kill(as_cap);
            }
            let futex_keys: Vec<(CapId, u64)> = self
                .futex_waiters
                .keys()
                .filter(|&&(as_id, _)| as_id == as_cap)
                .copied()
                .collect();
            for key in futex_keys {
                if let Some(mut q) = self.futex_waiters.remove(&key) {
                    while let Some(w) = q.pop_front() {
                        if w.reply_cap != 0 {
                            let _ = sys::cap_delete(w.reply_cap);
                        }
                    }
                }
            }
            let _ = sys::cap_delete(as_cap);
        }

        // Cancel deferred I/O owned by `target_pid` and release held reply/SHM caps.
        let mut kept_io = Vec::with_capacity(self.deferred_io.len());
        for item in self.deferred_io.drain(..) {
            if item.owner_pid() == target_pid {
                item.discard_caps();
            } else {
                kept_io.push(item);
            }
        }
        self.deferred_io = kept_io;

        // Cancel blocked pipe reads owned by `target_pid`.
        for pipe in self.pipes.values_mut() {
            let mut kept = VecDeque::with_capacity(pipe.waiting_reads.len());
            while let Some(w) = pipe.waiting_reads.pop_front() {
                if w.pid == target_pid {
                    if w.shm_cap != 0 {
                        let _ = sys::cap_delete(w.shm_cap);
                    }
                    if w.reply_cap != 0 {
                        let _ = sys::cap_delete(w.reply_cap);
                    }
                } else {
                    kept.push_back(w);
                }
            }
            pipe.waiting_reads = kept;
        }

        for w in old_waiters {
            if w.reply_cap != 0 {
                let _ = sys::cap_delete(w.reply_cap);
            }
        }

        self.threads.retain(|_, m| m.pid != target_pid);
        self.auth_fails.remove(&u64::from(target_pid));
        for fd in old_fds.into_iter().flatten() {
            self.close_fd_kind(fd);
        }
        Self::stop_captures(old_cap_ids);
        self.check_display_owner();
        if was_alive && jail_id != 0 {
            self.jails.dec_proc(jail_id);
        }

        // An interrupted fork may never have created a thread. Either the
        // parent's ForkBind or the child's ForkReady protects a live child.
        let orphans: Vec<_> = self
            .procs
            .values()
            .filter(|p| p.ppid == target_pid && (p.exited || p.fork_pending))
            .map(|p| (p.pid, p.exited))
            .collect();
        for (child, exited) in orphans {
            if !exited {
                self.abort_fork(target_pid, child);
            } else if let Some(old_proc) = self.procs.remove(&child) {
                if let Some(as_cap) = old_proc.aspace_cap {
                    let _ = sys::cap_delete(as_cap);
                }
            }
        }
    }

    /// Remove `child_pid` from `procs` if it is already exited and its parent is gone or exited.
    pub fn reap_if_orphaned(&mut self, child_pid: u32) {
        let should_reap = match self.procs.get(&child_pid) {
            Some(p) if p.exited => {
                p.ppid == 0
                    || match self.procs.get(&p.ppid) {
                        None => true,
                        Some(parent) => parent.exited,
                    }
            }
            _ => false,
        };
        if should_reap {
            if let Some(old_proc) = self.procs.remove(&child_pid) {
                if let Some(as_cap) = old_proc.aspace_cap {
                    let _ = sys::cap_delete(as_cap);
                }
                if old_proc.console_session == child_pid && self.pending_shutdown.is_none() {
                    self.end_console_session(child_pid);
                }
            }
        }
    }

    /// A background process from the previous session must not keep reading
    /// the terminal while a new user enters their password.
    fn end_console_session(&mut self, leader: u32) {
        let remaining: Vec<u32> = self.procs.values()
            .filter(|p| p.console_session == leader && !p.exited)
            .map(|p| p.pid)
            .collect();
        for pid in remaining {
            let _ = self.kill_process_with_reason(0, pid, SIGKILL, "logout");
        }
        self.unregister_console_lock(leader);
        if self.secondary_shell_pid == leader {
            let args = [String::from("sh"), String::from("--tty1")];
            let _ = self.spawn_init_process(1, "/bin/sh", &args);
        } else if self.vt_shell_pids[0] == leader {
            let args = [String::from("sh"), String::from("--no-rc")];
            let _ = self.spawn_init_process(0, "/bin/sh", &args);
        } else if let Some(idx) = self.vt_shell_pids.iter().position(|&pid| pid == leader) {
            self.ensure_vt_shell(idx as u8);
        }
    }

    /// Deliver POSIX signal `sig` from `caller_pid` (`0` = kernel/TTY) to `target_pid`.
    /// Enforces jail isolation and protects PID 1 from fatal signals.
    pub fn kill_process(&mut self, caller_pid: u32, target_pid: u32, sig: i32) -> i32 {
        self.kill_process_with_reason(caller_pid, target_pid, sig, "")
    }

    /// Deliver POSIX signal `sig` to `target_pid`, logging all fatal terminations and writing
    /// an ELF64 core dump into `/var/cores/` for core-generating signals.
    pub fn kill_process_with_reason(
        &mut self,
        caller_pid: u32,
        target_pid: u32,
        sig: i32,
        reason: &str,
    ) -> i32 {
        if !(0..=64).contains(&sig) {
            return -EINVAL;
        }
        let caller_creds = self.proc_creds(caller_pid);
        let caller_jail = if caller_pid == 0 {
            0
        } else {
            self.procs.get(&caller_pid).map_or(0, |p| p.jail_id)
        };
        let (target_jail, target_exited, target_exe, target_uid, target_euid) =
            match self.procs.get(&target_pid) {
                Some(p) => (p.jail_id, p.exited, p.exe_path.clone(), p.uid, p.euid),
                None => return -ESRCH,
            };
        if target_exited {
            return -ESRCH;
        }
        if !check_kill_allowed(caller_creds, caller_jail, target_uid, target_euid, target_jail) {
            return -EPERM;
        }
        if sig == 0 {
            return 0;
        }
        if sig == SIGSTOP || sig == SIGTSTP {
            if target_pid <= 1 {
                return -EPERM;
            }
            let (as_cap_opt, was_stopped) = match self.procs.get_mut(&target_pid) {
                Some(p) if !p.exited => {
                    let prev = p.stopped;
                    p.stopped = true;
                    p.stop_sig = sig;
                    p.stop_reported = false;
                    p.pending_signals |= 1u64 << ((sig as u32) & 63);
                    (p.aspace_cap, prev)
                }
                _ => return -ESRCH,
            };
            if let Some(as_cap) = as_cap_opt {
                let _ = sys::aspace_stop(as_cap);
            }
            self.check_display_owner();
            if !was_stopped {
                self.notify_parent_state_change(target_pid, make_stopped_status(sig), false);
            }
            return 0;
        }
        if sig == SIGCONT {
            let (as_cap_opt, was_stopped) = match self.procs.get_mut(&target_pid) {
                Some(p) if !p.exited => {
                    let prev = p.stopped;
                    p.stopped = false;
                    p.stop_sig = 0;
                    p.stop_reported = true;
                    p.cont_reported = !prev;
                    p.pending_signals |= 1u64 << ((sig as u32) & 63);
                    (p.aspace_cap, prev)
                }
                _ => return -ESRCH,
            };
            if let Some(as_cap) = as_cap_opt {
                let _ = sys::aspace_continue(as_cap);
            }
            if was_stopped {
                self.notify_parent_state_change(target_pid, WCONTINUED_STATUS, true);
            }
            return 0;
        }
        let is_fatal = sig != SIGCHLD;
        if is_fatal && target_pid <= 1 {
            return -EPERM;
        }
        if let Some(p) = self.procs.get_mut(&target_pid) {
            p.pending_signals |= 1u64 << ((sig as u32) & 63);
        }
        if is_fatal {
            let core_info = if signal_dumps_core(sig) {
                crate::coredump_mgr::write_core_dump_for_proc(self, target_pid, 0, sig, 0)
            } else {
                None
            };
            let sig_str = signal_name(sig).unwrap_or("?");
            let src = if !reason.is_empty() {
                String::from(reason)
            } else if caller_pid == 0 {
                String::from("system")
            } else {
                format!("pid {caller_pid}")
            };
            if let Some((ref path, bytes)) = core_info {
                libcorgo::uprintln!(
                    "[proc] pid={target_pid} exe={target_exe} killed by {src} (SIG{sig_str}={sig}) core={path} ({bytes} B)"
                );
            } else {
                libcorgo::uprintln!(
                    "[proc] pid={target_pid} exe={target_exe} killed by {src} (SIG{sig_str}={sig})"
                );
            }
            self.cleanup_proc_resources(target_pid, true);
            let status = (sig & 0x7F) | if core_info.is_some() { 0x80 } else { 0 };
            if let Some(p) = self.procs.get_mut(&target_pid) {
                p.exited = true;
                p.exit_status = status;
            }
            self.notify_parent_exit(target_pid, status);
            self.reap_if_orphaned(target_pid);
        }
        0
    }

    /// Terminate the foreground job tree on `tty` (waited foreground process, any pipeline
    /// siblings connected via shared pipes, and all live descendants) without killing the
    /// interactive shell owning `tty`, unrelated background jobs, or PID 1.
    pub fn kill_tty_foreground(&mut self, tty: u8, shell_pid: u32, sig: i32) -> usize {
        let eff_shell = if tty == 0 && shell_pid == 0 {
            1
        } else {
            shell_pid
        };
        let proc_on_tty = |p: &PosixProc| -> bool {
            p.fds
                .iter()
                .take(3)
                .any(|f| matches!(f.as_ref(), Some(FdKind::SerialTty(t)) if *t == tty))
        };

        let mut victims = BTreeSet::new();
        if eff_shell != 0 {
            if let Some(sh) = self.procs.get(&eff_shell) {
                if sh.fg_pid > 1
                    && sh.fg_pid != eff_shell
                    && self.procs.get(&sh.fg_pid).is_some_and(|p| !p.exited)
                {
                    victims.insert(sh.fg_pid);
                }
                if victims.is_empty() && !sh.waiters.is_empty() {
                    let mut wait_any = false;
                    for w in &sh.waiters {
                        if w.target_pid > 0 {
                            let tpid = w.target_pid as u32;
                            if tpid > 1 && tpid != eff_shell {
                                victims.insert(tpid);
                            }
                        } else {
                            wait_any = true;
                        }
                    }
                    if wait_any {
                        for p in self.procs.values() {
                            if p.pid > 1 && p.pid != eff_shell && !p.exited && p.ppid == eff_shell {
                                victims.insert(p.pid);
                            }
                        }
                    }
                }
            }
        } else {
            // No shell registered on this TTY: fall back to direct TTY-attached processes.
            for p in self.procs.values() {
                if p.pid > 1 && !p.exited && proc_on_tty(p) {
                    victims.insert(p.pid);
                }
            }
        }

        // Transitively collect all pipeline siblings (sharing a pipe ID) and live descendants.
        loop {
            let mut pipe_ids = BTreeSet::new();
            for &vpid in &victims {
                if let Some(p) = self.procs.get(&vpid) {
                    for fd in p.fds.iter().flatten() {
                        if let FdKind::PipeRead(id) | FdKind::PipeWrite(id) = *fd {
                            pipe_ids.insert(id);
                        }
                    }
                }
            }
            let cur: Vec<u32> = self
                .procs
                .values()
                .filter(|p| {
                    if p.pid <= 1 || p.pid == eff_shell || p.exited || victims.contains(&p.pid) {
                        return false;
                    }
                    if victims.contains(&p.ppid) {
                        return true;
                    }
                    p.ppid == eff_shell
                        && p.fds.iter().flatten().any(|fd| {
                            matches!(
                                *fd,
                                FdKind::PipeRead(id) | FdKind::PipeWrite(id) if pipe_ids.contains(&id)
                            )
                        })
                })
                .map(|p| p.pid)
                .collect();
            if cur.is_empty() {
                break;
            }
            for cpid in cur {
                victims.insert(cpid);
            }
        }

        let shell_creds = if eff_shell != 0 {
            self.proc_creds(eff_shell)
        } else {
            Credentials::root()
        };
        let shell_jail = if eff_shell != 0 {
            self.procs.get(&eff_shell).map_or(0, |p| p.jail_id)
        } else {
            0
        };
        let mut ordered: Vec<u32> = victims
            .into_iter()
            .filter(|&vpid| {
                self.procs.get(&vpid).is_some_and(|t| {
                    check_kill_allowed(shell_creds, shell_jail, t.uid, t.euid, t.jail_id)
                })
            })
            .collect();
        ordered.sort_unstable_by(|a, b| b.cmp(a));
        let reason = if sig == SIGTSTP { "Ctrl+Z" } else { "Ctrl+C" };
        let mut killed = 0usize;
        for vpid in ordered {
            if self.kill_process_with_reason(0, vpid, sig, reason) == 0 {
                killed += 1;
            }
        }
        killed
    }

    /// Wake a parent `waitpid`/`wait4` waiter registered with `WUNTRACED` or `WCONTINUED`
    /// when `child_pid` stops (`SIGSTOP`/`SIGTSTP`) or resumes (`SIGCONT`).
    pub fn notify_parent_state_change(&mut self, child_pid: u32, status: i32, is_cont: bool) {
        let ppid = match self.procs.get(&child_pid) {
            Some(p) => p.ppid,
            None => return,
        };
        let req_flag = if is_cont { WCONTINUED } else { WUNTRACED };
        let delivered = if let Some(parent) = self.procs.get_mut(&ppid) {
            parent.pending_signals |= 1u64 << (SIGCHLD as u32);
            if let Some(pos) = parent.waiters.iter().position(|w| {
                (w.target_pid == -1 || w.target_pid == child_pid as i32)
                    && (w.options & req_flag) != 0
            }) {
                let waiter = parent.waiters.remove(pos);
                if let Some((aspace, st_va)) = waiter.linux_status_out {
                    if aspace != 0 && st_va != 0 {
                        let _ = sys::vm_write(aspace, st_va, &status.to_le_bytes());
                    }
                }
                let mut rep = IpcMsg::default();
                rep.words[0] = child_pid as u64;
                rep.words[1] = status as u64;
                let _ = sys::ipc_reply(waiter.reply_cap, &rep);
                true
            } else {
                false
            }
        } else {
            false
        };
        if delivered {
            if let Some(child) = self.procs.get_mut(&child_pid) {
                if is_cont {
                    child.cont_reported = true;
                } else {
                    child.stop_reported = true;
                }
            }
        }
    }

    /// Deliver POSIX signal `sig` to all live processes confined to the jail identified by
    /// `jail_spec` (either jail name or numeric jail ID > 0). Returns signaled process count
    /// or negative errno.
    pub fn kill_jail(&mut self, caller_pid: u32, jail_spec: &str, sig: i32) -> i32 {
        if !self.is_host_root(caller_pid) {
            return -EPERM;
        }
        if !(0..=64).contains(&sig) {
            return -EINVAL;
        }
        let spec = jail_spec.trim();
        if spec.is_empty() {
            return -EINVAL;
        }
        let jail_id = if let Some(id) = self.jails.find_by_name(spec) {
            id
        } else if let Ok(id) = spec.parse::<u32>() {
            if id == 0 {
                return -EPERM;
            }
            if self.jails.get(id).is_some() {
                id
            } else {
                return -ENOENT;
            }
        } else {
            return -ENOENT;
        };

        let mut victims: Vec<u32> = self
            .procs
            .values()
            .filter(|p| !p.exited && p.jail_id == jail_id && p.pid > 1)
            .map(|p| p.pid)
            .collect();
        victims.sort_unstable_by(|a, b| b.cmp(a));
        if sig == 0 {
            return victims.len() as i32;
        }
        let mut killed = 0i32;
        for vpid in victims {
            if self.kill_process_with_reason(caller_pid, vpid, sig, "jail-kill") == 0 {
                killed += 1;
            }
        }
        killed
    }

    pub fn notify_parent_exit(&mut self, child_pid: u32, status: i32) {
        let ppid = match self.procs.get(&child_pid) {
            Some(p) => p.ppid,
            None => return,
        };
        let mut wake_sigchld_pipe = false;
        if let Some(parent) = self.procs.get_mut(&ppid) {
            parent.pending_signals |= 1u64 << (SIGCHLD as u32);
            if let Some(pos) = parent
                .waiters
                .iter()
                .position(|w| w.target_pid == -1 || w.target_pid == child_pid as i32)
            {
                let waiter = parent.waiters.remove(pos);
                if let Some((aspace, st_va)) = waiter.linux_status_out {
                    if aspace != 0 && st_va != 0 {
                        let _ = sys::vm_write(aspace, st_va, &status.to_le_bytes());
                    }
                }
                let mut rep = IpcMsg::default();
                rep.words[0] = child_pid as u64;
                rep.words[1] = status as u64;
                let _ = sys::ipc_reply(waiter.reply_cap, &rep);
                if let Some(old_proc) = self.procs.remove(&child_pid) {
                    if let Some(as_cap) = old_proc.aspace_cap {
                        let _ = sys::cap_delete(as_cap);
                    }
                }
            } else if parent.sigchld_handled {
                wake_sigchld_pipe = true;
            }
        }
        // Interrupt any blocked pipe read (such as GNU Make's `-jN` jobserver pipe) with `-EINTR`
        // when the parent has a `SIGCHLD` handler installed so it can reap the exited child.
        if wake_sigchld_pipe {
            let mut interrupted = false;
            for pipe in self.pipes.values_mut() {
                if let Some(pos) = pipe.waiting_reads.iter().position(|w| w.pid == ppid) {
                    let pr = pipe.waiting_reads.remove(pos).unwrap();
                    if pr.shm_cap != 0 {
                        let _ = sys::cap_delete(pr.shm_cap);
                    }
                    let mut rep = IpcMsg::default();
                    rep.words[0] = (-EINTR as i64) as u64;
                    let _ = sys::ipc_reply(pr.reply_cap, &rep);
                    interrupted = true;
                }
            }
            if interrupted {
                if let Some(parent) = self.procs.get_mut(&ppid) {
                    parent.pending_signals &= !(1u64 << (SIGCHLD as u32));
                }
            }
        }
    }

    /// Batch-query `netd` for socket readiness across up to all waiting sockets (24 per IPC)
    /// so `retry_deferred_io` performs 1 cross-CPU IPC instead of N individual `PosixOp::Poll` calls.
    fn batch_poll_net_sockets(&self, sids: &[u32]) -> BTreeMap<u32, i16> {
        let mut out = BTreeMap::new();
        let mut idx = 0usize;
        while idx < sids.len() {
            let chunk = (sids.len() - idx).min(24);
            let mut req = IpcMsg {
                tag: PosixOp::NetPollBatch as u64,
                ..IpcMsg::default()
            };
            for i in 0..chunk {
                let sid = sids[idx + i];
                if sid <= 0xFFFF {
                    req.words[i / 4] |= (sid as u64) << ((i % 4) * 16);
                }
            }
            if let Ok(rep) = crate::ipc_call_resilient(SLOT_NET_EP, &req) {
                for i in 0..chunk {
                    let sid = sids[idx + i];
                    if sid <= 0xFFFF {
                        let rev = ((rep.words[i / 4] >> ((i % 4) * 16)) & 0xFFFF) as u16 as i16;
                        out.insert(sid, rev);
                    }
                }
            }
            idx += chunk;
        }
        out
    }

    pub fn retry_deferred_io(&mut self, wake_mask: u32) {
        if self.deferred_io.is_empty() || wake_mask == 0 {
            return;
        }
        let now_ns = if (wake_mask & WAKE_TIMER) != 0 {
            sys::clock_ns()
        } else {
            0
        };
        let do_serial = (wake_mask & WAKE_SERIAL) != 0;
        let do_net = (wake_mask & WAKE_NET) != 0;
        let do_pipe = (wake_mask & WAKE_PIPE) != 0;
        let do_timer = (wake_mask & WAKE_TIMER) != 0;

        // Pre-fetch all waiting socket revents in a single batched IPC when network events fired.
        let net_revents: BTreeMap<u32, i16> = if do_net {
            let mut sids: Vec<u32> = Vec::new();
            for item in &self.deferred_io {
                if let DeferredIo::PollWait { pid, pfds, .. } = item {
                    if let Some(proc) = self.procs.get(pid) {
                        for pfd in pfds {
                            if pfd.fd >= 0 {
                                if let Some(Some(FdKind::Socket(sid))) = proc.fds.get(pfd.fd as usize)
                                {
                                    if !sids.contains(sid) {
                                        sids.push(*sid);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if sids.is_empty() {
                BTreeMap::new()
            } else {
                self.batch_poll_net_sockets(&sids)
            }
        } else {
            BTreeMap::new()
        };

        let pending = core::mem::take(&mut self.deferred_io);
        for item in pending {
            match item {
                DeferredIo::SerialRead { pid, tty, reply_cap, shm_cap, max_len } => {
                    if !do_serial {
                        self.deferred_io.push(DeferredIo::SerialRead { pid, tty, reply_cap, shm_cap, max_len });
                        continue;
                    }
                    let mut req = IpcMsg {
                        tag: PosixOp::SerialRead as u64,
                        ..IpcMsg::default()
                    };
                    req.words[0] = max_len as u64;
                    req.words[1] = 1;
                    req.words[2] = serial_vt_for_tty(tty) as u64;
                    req.caps[0] = shm_cap;
                    req.cap_count = if shm_cap != 0 { 1 } else { 0 };
                    match crate::ipc_call_resilient(serial_ep_for_tty(tty), &req) {
                        Ok(r) if (r.words[0] as i64) == (-EAGAIN as i64) => {
                            self.deferred_io.push(DeferredIo::SerialRead { pid, tty, reply_cap, shm_cap, max_len });
                        }
                        Ok(r) => {
                            if shm_cap != 0 { let _ = sys::cap_delete(shm_cap); }
                            let _ = sys::ipc_reply(reply_cap, &r);
                        }
                        Err(_) => {
                            if shm_cap != 0 { let _ = sys::cap_delete(shm_cap); }
                            let mut r = IpcMsg::default();
                            r.words[0] = (-EIO as i64) as u64;
                            let _ = sys::ipc_reply(reply_cap, &r);
                        }
                    }
                }
                DeferredIo::NetAccept { pid, sid, reply_cap } => {
                    if !do_net {
                        self.deferred_io.push(DeferredIo::NetAccept { pid, sid, reply_cap });
                        continue;
                    }
                    let mut req = IpcMsg {
                        tag: PosixOp::Accept as u64,
                        ..IpcMsg::default()
                    };
                    req.words[0] = sid as u64;
                    req.words[1] = 1;
                    match crate::ipc_call_resilient(SLOT_NET_EP, &req) {
                        Ok(r) if (r.words[0] as i64) == (-EAGAIN as i64) => {
                            self.deferred_io.push(DeferredIo::NetAccept { pid, sid, reply_cap });
                        }
                        Ok(r) if (r.words[0] as i64) > 0 => {
                            let peer_sid = r.words[0] as u32;
                            let peer_ip = r.words[1] as u32;
                            let peer_port = r.words[2] as u16;
                            let jid = self.procs.get(&pid).map_or(0, |p| p.jail_id);
                            let local_port = self.socket_meta.get(&sid).map_or(0, |m| m.local_port);
                            if jid != 0
                                && !self.jails.check_net_ingress(
                                    jid,
                                    corgos_abi::jail::FILTER_PROTO_TCP,
                                    peer_ip,
                                    local_port,
                                )
                            {
                                self.close_net_socket(peer_sid);
                                self.deferred_io.push(DeferredIo::NetAccept { pid, sid, reply_cap });
                                continue;
                            }
                            let meta = SocketMeta {
                                proto: corgos_abi::jail::FILTER_PROTO_TCP,
                                local_port,
                                peer_ip,
                                peer_port,
                            };
                            let mut rep = IpcMsg::default();
                            rep.words[0] = self.install_socket(pid, peer_sid, meta, false) as u64;
                            let _ = sys::ipc_reply(reply_cap, &rep);
                        }
                        Ok(r) => { let _ = sys::ipc_reply(reply_cap, &r); }
                        Err(_) => {
                            let mut rep = IpcMsg::default();
                            rep.words[0] = (-EIO as i64) as u64;
                            let _ = sys::ipc_reply(reply_cap, &rep);
                        }
                    }
                }
                DeferredIo::NetRecv { pid, sid, reply_cap, shm_cap, max_len } => {
                    if !do_net {
                        self.deferred_io.push(DeferredIo::NetRecv { pid, sid, reply_cap, shm_cap, max_len });
                        continue;
                    }
                    let mut req = IpcMsg {
                        tag: PosixOp::RecvFrom as u64,
                        ..IpcMsg::default()
                    };
                    req.words[0] = sid as u64;
                    req.words[1] = max_len as u64;
                    req.words[2] = 1;
                    req.caps[0] = shm_cap;
                    req.cap_count = if shm_cap != 0 { 1 } else { 0 };
                    match crate::ipc_call_resilient(SLOT_NET_EP, &req) {
                        Ok(r) if (r.words[0] as i64) == (-EAGAIN as i64) => {
                            self.deferred_io.push(DeferredIo::NetRecv { pid, sid, reply_cap, shm_cap, max_len });
                        }
                        Ok(r) => {
                            if shm_cap != 0 { let _ = sys::cap_delete(shm_cap); }
                            let _ = sys::ipc_reply(reply_cap, &r);
                        }
                        Err(_) => {
                            if shm_cap != 0 { let _ = sys::cap_delete(shm_cap); }
                            let mut r = IpcMsg::default();
                            r.words[0] = (-EIO as i64) as u64;
                            let _ = sys::ipc_reply(reply_cap, &r);
                        }
                    }
                }
                item @ DeferredIo::NetConnect { sid, reply_cap, deadline_ns, .. } => {
                    let expired = do_timer && now_ns >= deadline_ns;
                    if !do_net && !expired {
                        self.deferred_io.push(item);
                        continue;
                    }
                    let mut req = IpcMsg {
                        tag: PosixOp::Connect as u64,
                        ..IpcMsg::default()
                    };
                    req.words[0] = sid as u64;
                    req.words[3] = 1; // poll handshake progress
                    match crate::ipc_call_resilient(SLOT_NET_EP, &req) {
                        Ok(mut r) if (r.words[0] as i64) == (-EAGAIN as i64) => {
                            if expired {
                                r.words[0] = (-ETIMEDOUT as i64) as u64;
                                let _ = sys::ipc_reply(reply_cap, &r);
                            } else {
                                self.deferred_io.push(item);
                            }
                        }
                        Ok(r) => {
                            let _ = sys::ipc_reply(reply_cap, &r);
                        }
                        Err(_) => {
                            let mut r = IpcMsg::default();
                            r.words[0] = (-EIO as i64) as u64;
                            let _ = sys::ipc_reply(reply_cap, &r);
                        }
                    }
                }
                DeferredIo::NetSend { pid, sid, reply_cap, shm_cap, len, dst_ip, dst_port } => {
                    if !do_net {
                        self.deferred_io.push(DeferredIo::NetSend {
                            pid,
                            sid,
                            reply_cap,
                            shm_cap,
                            len,
                            dst_ip,
                            dst_port,
                        });
                        continue;
                    }
                    let mut req = IpcMsg {
                        tag: PosixOp::SendTo as u64,
                        ..IpcMsg::default()
                    };
                    req.words[0] = sid as u64;
                    req.words[1] = len as u64;
                    req.words[2] = dst_ip as u64;
                    req.words[3] = dst_port as u64;
                    req.caps[0] = shm_cap;
                    req.cap_count = if shm_cap != 0 { 1 } else { 0 };
                    match crate::ipc_call_resilient(SLOT_NET_EP, &req) {
                        Ok(r) if (r.words[0] as i64) == (-EAGAIN as i64) => {
                            self.deferred_io.push(DeferredIo::NetSend {
                                pid,
                                sid,
                                reply_cap,
                                shm_cap,
                                len,
                                dst_ip,
                                dst_port,
                            });
                        }
                        Ok(r) => {
                            if shm_cap != 0 {
                                let _ = sys::cap_delete(shm_cap);
                            }
                            let _ = sys::ipc_reply(reply_cap, &r);
                        }
                        Err(_) => {
                            if shm_cap != 0 {
                                let _ = sys::cap_delete(shm_cap);
                            }
                            let mut r = IpcMsg::default();
                            r.words[0] = (-EIO as i64) as u64;
                            let _ = sys::ipc_reply(reply_cap, &r);
                        }
                    }
                }
                item @ DeferredIo::NetDns { reply_cap, shm_cap, len, deadline_ns, .. } => {
                    if now_ns >= deadline_ns {
                        if shm_cap != 0 {
                            let _ = sys::cap_delete(shm_cap);
                        }
                        let mut r = IpcMsg::default();
                        r.words[0] = (-ETIMEDOUT as i64) as u64;
                        let _ = sys::ipc_reply(reply_cap, &r);
                        continue;
                    }
                    if !do_net {
                        self.deferred_io.push(item);
                        continue;
                    }
                    let mut req = IpcMsg {
                        tag: PosixOp::DnsResolve as u64,
                        ..IpcMsg::default()
                    };
                    req.words[0] = len as u64;
                    req.caps[0] = shm_cap;
                    req.cap_count = if shm_cap != 0 { 1 } else { 0 };
                    match crate::ipc_call_resilient(SLOT_NET_EP, &req) {
                        Ok(r) if (r.words[0] as i64) == (-EAGAIN as i64) => {
                            self.deferred_io.push(item);
                        }
                        Ok(r) => {
                            if shm_cap != 0 {
                                let _ = sys::cap_delete(shm_cap);
                            }
                            let _ = sys::ipc_reply(reply_cap, &r);
                        }
                        Err(_) => {
                            if shm_cap != 0 {
                                let _ = sys::cap_delete(shm_cap);
                            }
                            let mut r = IpcMsg::default();
                            r.words[0] = (-ENOENT as i64) as u64;
                            let _ = sys::ipc_reply(reply_cap, &r);
                        }
                    }
                }
                DeferredIo::NetNtpSync { pid, reply_cap, req_gen } => {
                    if !do_net {
                        self.deferred_io.push(DeferredIo::NetNtpSync {
                            pid,
                            reply_cap,
                            req_gen,
                        });
                        continue;
                    }
                    let mut req = IpcMsg {
                        tag: PosixOp::NtpSync as u64,
                        ..IpcMsg::default()
                    };
                    req.words[1] = req_gen;
                    match crate::ipc_call_resilient(SLOT_NET_EP, &req) {
                        Ok(r) if (r.words[0] as i64) == (-EAGAIN as i64) => {
                            self.deferred_io.push(DeferredIo::NetNtpSync {
                                pid,
                                reply_cap,
                                req_gen,
                            });
                        }
                        Ok(r) => {
                            let _ = sys::ipc_reply(reply_cap, &r);
                        }
                        Err(_) => {
                            let mut r = IpcMsg::default();
                            r.words[0] = (-EIO as i64) as u64;
                            let _ = sys::ipc_reply(reply_cap, &r);
                        }
                    }
                }
                DeferredIo::LinuxDelayReply {
                    pid,
                    reply_cap,
                    wake_ns,
                    ret_val,
                } => {
                    if do_timer && now_ns >= wake_ns {
                        let mut r = IpcMsg::default();
                        r.words[0] = ret_val as u64;
                        let _ = sys::ipc_reply(reply_cap, &r);
                    } else {
                        self.deferred_io.push(DeferredIo::LinuxDelayReply {
                            pid,
                            reply_cap,
                            wake_ns,
                            ret_val,
                        });
                    }
                }
                DeferredIo::NetPing { pid, dst_ip, seq, reply_cap } => {
                    if !do_net {
                        self.deferred_io.push(DeferredIo::NetPing { pid, dst_ip, seq, reply_cap });
                        continue;
                    }
                    let mut req = IpcMsg {
                        tag: PosixOp::NetPing as u64,
                        ..IpcMsg::default()
                    };
                    req.words[0] = dst_ip as u64;
                    req.words[1] = seq as u64;
                    req.words[2] = 1;
                    match crate::ipc_call_resilient(SLOT_NET_EP, &req) {
                        Ok(r) if (r.words[0] as i64) == (-EAGAIN as i64) => {
                            self.deferred_io.push(DeferredIo::NetPing { pid, dst_ip, seq, reply_cap });
                        }
                        Ok(r) => { let _ = sys::ipc_reply(reply_cap, &r); }
                        Err(_) => {
                            let mut r = IpcMsg::default();
                            r.words[0] = 0;
                            let _ = sys::ipc_reply(reply_cap, &r);
                        }
                    }
                }
                DeferredIo::PollWait {
                    pid,
                    reply_cap,
                    shm_cap,
                    mut pfds,
                    deadline_ns,
                } => {
                    let expired = do_timer && deadline_ns != u64::MAX && now_ns >= deadline_ns;
                    let ready = if do_net || do_pipe || do_serial {
                        self.eval_poll_fds_scoped(pid, &mut pfds, wake_mask, Some(&net_revents))
                    } else {
                        0
                    };
                    if ready > 0 || expired {
                        // SAFETY: `PollFd` is `#[repr(C)]` POD with no uninitialized padding bytes.
                        let out_bytes = unsafe {
                            core::slice::from_raw_parts(
                                pfds.as_ptr() as *const u8,
                                pfds.len() * core::mem::size_of::<PollFd>(),
                            )
                        };
                        self.write_client_bytes(shm_cap, out_bytes);
                        if shm_cap != 0 {
                            let _ = sys::cap_delete(shm_cap);
                        }
                        let mut r = IpcMsg::default();
                        r.words[0] = ready as u64;
                        let _ = sys::ipc_reply(reply_cap, &r);
                    } else {
                        self.deferred_io.push(DeferredIo::PollWait {
                            pid,
                            reply_cap,
                            shm_cap,
                            pfds,
                            deadline_ns,
                        });
                    }
                }
            }
        }
    }

    /// Evaluate current readiness flags for a slice of `PollFd` descriptors owned by `pid`.
    pub fn eval_poll_fds(&self, pid: u32, pfds: &mut [PollFd]) -> usize {
        self.eval_poll_fds_scoped(pid, pfds, WAKE_SERIAL | WAKE_NET | WAKE_PIPE, None)
    }

    fn eval_poll_fds_scoped(
        &self,
        pid: u32,
        pfds: &mut [PollFd],
        wake_mask: u32,
        net_cache: Option<&BTreeMap<u32, i16>>,
    ) -> usize {
        let mut ready = 0usize;
        for pfd in pfds.iter_mut() {
            pfd.revents = 0;
            if pfd.fd < 0 {
                continue;
            }
            let kind = self
                .procs
                .get(&pid)
                .and_then(|p| p.fds.get(pfd.fd as usize))
                .and_then(|s| s.clone());
            let avail: i16 = match kind {
                None => POLLNVAL,
                Some(
                    FdKind::VfsFile(_)
                    | FdKind::VirtualFile { .. }
                    | FdKind::NullDev
                    | FdKind::ZeroDev
                    | FdKind::RandomDev,
                ) => POLLIN | POLLOUT,
                Some(FdKind::PipeRead(id)) => self.pipes.get(&id).map_or(POLLHUP, |p| {
                    let mut e = 0;
                    if !p.buf.is_empty() {
                        e |= POLLIN;
                    }
                    if p.writers == 0 {
                        e |= POLLHUP;
                    }
                    e
                }),
                Some(FdKind::PipeWrite(id)) => self.pipes.get(&id).map_or(POLLERR, |p| {
                    if p.readers == 0 {
                        POLLERR
                    } else if p.buf.len() < PIPE_BUF_CAP {
                        POLLOUT
                    } else {
                        0
                    }
                }),
                Some(FdKind::SerialTty(tty)) => {
                    if (wake_mask & WAKE_SERIAL) == 0 {
                        0
                    } else {
                        let mut req = IpcMsg {
                            tag: PosixOp::Poll as u64,
                            ..IpcMsg::default()
                        };
                        req.words[0] = serial_vt_for_tty(tty) as u64;
                        if pfd.events & POLLPRI != 0 {
                            if let Some(proc) = self.procs.get(&pid) {
                                proc.idle_watch.attach(tty, &mut req);
                            }
                        }
                        crate::ipc_call_resilient(serial_ep_for_tty(tty), &req)
                            .map_or(POLLOUT, |r| r.words[0] as i16)
                    }
                }
                Some(FdKind::Socket(sid)) => {
                    if let Some(cache) = net_cache {
                        cache.get(&sid).copied().unwrap_or(0)
                    } else if (wake_mask & WAKE_NET) == 0 {
                        0
                    } else {
                        let mut req = IpcMsg {
                            tag: PosixOp::Poll as u64,
                            ..IpcMsg::default()
                        };
                        req.words[0] = sid as u64;
                        crate::ipc_call_resilient(SLOT_NET_EP, &req).map_or(POLLOUT, |r| r.words[0] as i16)
                    }
                }
            };
            pfd.revents = avail & (pfd.events | POLLERR | POLLHUP | POLLNVAL);
            if pfd.revents != 0 {
                ready += 1;
            }
        }
        ready
    }

    pub fn write_fd_bytes(&mut self, pid: u32, fd: usize, data: &[u8]) -> i64 {
        let kind = self.procs.get(&pid).and_then(|p| p.fds.get(fd)).and_then(|s| s.clone());
        match kind {
            None => -EBADF as i64,
            Some(FdKind::NullDev | FdKind::ZeroDev | FdKind::RandomDev) => data.len() as i64,
            Some(FdKind::SerialTty(tty)) => {
                let n = self.write_shm_data(&data[..data.len().min(4096)]);
                let mut req = IpcMsg {
                    tag: PosixOp::SerialWrite as u64,
                    ..IpcMsg::default()
                };
                req.words[0] = (n as u64) | ((serial_vt_for_tty(tty) as u64) << 16);
                req.caps[0] = self.shm_data;
                req.cap_count = 1;
                crate::ipc_call_resilient(serial_ep_for_tty(tty), &req).map_or(-EIO as i64, |r| r.words[0] as i64)
            }
            Some(FdKind::VfsFile(fid)) => self.vfs_file_write(fid, None, data),
            Some(FdKind::PipeWrite(pipe_id)) => {
                let mut pty_sig: Option<i32> = None;
                let res = match self.pipes.get_mut(&pipe_id) {
                    None => Err(-EBADF),
                    Some(pipe) if pipe.readers == 0 => Err(-EPIPE),
                    Some(pipe) => {
                        let written = if pipe.is_pty && pipe.pty_canonical {
                            let mut filtered = Vec::with_capacity(data.len());
                            for &b in data {
                                if b == 0x03 {
                                    pipe.buf.clear();
                                    filtered.clear();
                                    pty_sig = Some(SIGINT);
                                } else if b == 0x1A {
                                    pipe.buf.clear();
                                    filtered.clear();
                                    pty_sig = Some(SIGTSTP);
                                } else {
                                    filtered.push(b);
                                }
                            }
                            if !filtered.is_empty() {
                                let _ = pipe.push_slice(&filtered);
                            }
                            data.len()
                        } else {
                            pipe.push_slice(data)
                        };
                        if written == 0 && !data.is_empty() {
                            Err(-EAGAIN)
                        } else {
                            Ok(written)
                        }
                    }
                };
                if let Some(sig) = pty_sig {
                    let _ = self.signal_pty_foreground(pipe_id, sig);
                }
                if res.is_ok() {
                    self.flush_pipe_readers(pipe_id);
                }
                match res {
                    Ok(n) => n as i64,
                    Err(e) => e as i64,
                }
            }
            Some(FdKind::Socket(sid)) => {
                let jid = self.procs.get(&pid).map_or(0, |p| p.jail_id);
                if jid != 0 {
                    if let Some(meta) = self.socket_meta.get(&sid).copied() {
                        if meta.peer_ip != 0
                            && !self.jails.check_net_egress(
                                jid,
                                meta.proto,
                                meta.peer_ip,
                                meta.peer_port,
                            )
                        {
                            return -EACCES as i64;
                        }
                    }
                }
                let max_chunk = self
                    .jails
                    .net_max_chunk(jid)
                    .map_or(data.len(), |c| data.len().min(c));
                let n = self.write_shm_data(&data[..max_chunk]);
                let mut req = IpcMsg {
                    tag: PosixOp::SendTo as u64,
                    ..IpcMsg::default()
                };
                req.words[0] = sid as u64;
                req.words[1] = n as u64;
                req.caps[0] = self.shm_data;
                req.cap_count = 1;
                let sent = crate::ipc_call_resilient(SLOT_NET_EP, &req)
                    .map_or(-EIO as i64, |r| r.words[0] as i64);
                if sent > 0 && jid != 0 {
                    if let Err(wait_ns) = self.jails.consume_net_bw(jid, sent as u64, true, sys::clock_ns()) {
                        self.pending_bw_delay_ns = self.pending_bw_delay_ns.max(wait_ns);
                    }
                }
                sent
            }
            _ => -EBADF as i64,
        }
    }

    pub fn read_remote_cstr(&self, aspace: CapId, va: u64) -> String {
        if va == 0 {
            return String::new();
        }
        // Read up to 128 KiB (Linux `MAX_ARG_STRLEN`) without crossing unmapped trailing pages.
        let mut out = Vec::new();
        let mut cur = va;
        let mut chunk_buf = [0u8; 512];
        while out.len() < 131_072 {
            let page_rem = PAGE_SIZE - ((cur as usize) & (PAGE_SIZE - 1));
            let chunk = page_rem.min(chunk_buf.len()).min(131_072 - out.len());
            if sys::vm_read(aspace, cur, &mut chunk_buf[..chunk]).is_err() {
                break;
            }
            if let Some(pos) = chunk_buf[..chunk].iter().position(|&b| b == 0) {
                out.extend_from_slice(&chunk_buf[..pos]);
                break;
            }
            out.extend_from_slice(&chunk_buf[..chunk]);
            cur = cur.saturating_add(chunk as u64);
        }
        String::from(core::str::from_utf8(&out).unwrap_or(""))
    }

    /// Resolve a Linux guest path relative to `dirfd` (`AT_FDCWD` or an open directory FD),
    /// confined within the process's jail root.
    pub fn resolve_linux_at(
        &mut self,
        pid: u32,
        dirfd: i32,
        raw: &str,
        follow_final: bool,
    ) -> Result<(String, String), i32> {
        let (jail_root, base_virt) = match self.procs.get(&pid) {
            Some(p) => {
                let jr = String::from(p.jail_root.as_deref().unwrap_or(DEFAULT_LINUX_JAIL_ROOT));
                let bv = if raw.starts_with('/') || dirfd == AT_FDCWD {
                    p.cwd.clone()
                } else {
                    let path = self.checked_fd_path(pid, dirfd as usize)?.ok_or(-EBADF)?;
                    let stripped = path.strip_prefix(&jr).ok_or(-EACCES)?;
                    String::from(if stripped.is_empty() { "/" } else { stripped })
                };
                (jr, bv)
            }
            None => (String::from(DEFAULT_LINUX_JAIL_ROOT), String::from("/")),
        };
        let (host, virt) = resolve_in_jail_with_symlinks_opt(
            &jail_root,
            &base_virt,
            raw,
            follow_final,
            |hp| self.readlink_host_cached(hp),
        )?;
        if !is_confined_to_jail(&jail_root, &host) {
            return Err(-EACCES);
        }
        Ok((host, virt))
    }

    /// Resolve a Linux guest path within the process's jail root, expanding on-disk
    /// symlinks component-by-component inside `jail_root` (modeled in `formal/src/models/jail_path.rs`).
    pub fn resolve_linux_path(&mut self, pid: u32, raw: &str) -> Result<(String, String), i32> {
        self.resolve_linux_at(pid, AT_FDCWD, raw, true)
    }

    pub fn resolve_linux_path_nofollow(
        &mut self,
        pid: u32,
        raw: &str,
    ) -> Result<(String, String), i32> {
        self.resolve_linux_at(pid, AT_FDCWD, raw, false)
    }

    pub fn resolve_linux_path_opt(
        &mut self,
        pid: u32,
        raw: &str,
        follow_final: bool,
    ) -> Result<(String, String), i32> {
        self.resolve_linux_at(pid, AT_FDCWD, raw, follow_final)
    }

    pub fn linux_stat_to_user(&self, arch: LinuxArch, aspace: CapId, host_path: &str, out_va: u64) -> i64 {
        self.linux_stat_to_user_opt(arch, aspace, host_path, out_va, false)
    }

    pub fn linux_stat_to_user_opt(
        &self,
        arch: LinuxArch,
        aspace: CapId,
        host_path: &str,
        out_va: u64,
        nofollow: bool,
    ) -> i64 {
        let op = if nofollow { PosixOp::Lstat } else { PosixOp::Stat };
        match self.vfs_call(op, host_path, 0, 0) {
            Ok(r) if (r.words[0] as i64) >= 0 => {
                let st = self.read_shm_stat();
                let wire = serialize_linux_stat(arch, &st);
                if sys::vm_write(aspace, out_va, &wire).is_ok() { 0 } else { -EFAULT as i64 }
            }
            Ok(r) => r.words[0] as i64,
            Err(e) => e as i64,
        }
    }

    /// Dispatch a reflected Linux ELF64 syscall to `crate::linux_jail`.
    pub fn handle_linux_syscall(&mut self, msg: IpcMsg, reply_cap: CapId) {
        crate::linux_jail::dispatch_linux_syscall(self, msg, reply_cap);
    }
}
