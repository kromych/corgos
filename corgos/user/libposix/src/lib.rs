//! Userspace POSIX client library (`libposix`).
//!
//! Wraps IPC calls to `posixd` over the process's PID-badged `CAP_POSIX_ENDPOINT`
//! capability. Bulk payloads (paths, file data, stat/dirent arrays, socket buffers)
//! are exchanged through a lazily allocated 256 KiB shared-memory scratch window
//! (`SHM`) serialized by a spin mutex.
//!
//! Limitations: `SHM` is global per address space so concurrent calls serialize on
//! its lock. A single `read` or `pread` transfers up to 256 KiB. `write` loops
//! in 256 KiB chunks. `poll` supports at most 32 descriptors.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use corgos_abi::cap::{CapId, CAP_POSIX_ENDPOINT, CAP_SELF_ASPACE};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::*;
use corgos_abi::vm::VmPerms;
use libcorgo::{heap, sys};
use spin::Mutex;

struct ShmScratch {
    cap: CapId,
    va: u64,
}

/// Media operations have independent timers. Do not hold the process-wide
/// scratch mutex over a socket wait or a playback transfer.
struct TransferWindow<const PAGES: usize> {
    cap: CapId,
    va: u64,
}

impl<const PAGES: usize> TransferWindow<PAGES> {
    fn new() -> Result<Self, i32> {
        let cap = sys::frame_alloc(PAGES).map_err(|_| -ENOMEM)?.0;
        let bytes = PAGES as u64 * 4096;
        let va = heap::reserve_va_range(bytes);
        if sys::vm_map(CAP_SELF_ASPACE, cap, va, VmPerms::READ | VmPerms::WRITE, PAGES as u64).is_err() {
            heap::release_va_range(va, bytes);
            let _ = sys::cap_delete(cap);
            return Err(-ENOMEM);
        }
        Ok(Self { cap, va })
    }
}

impl<const PAGES: usize> Drop for TransferWindow<PAGES> {
    fn drop(&mut self) {
        if sys::vm_unmap(CAP_SELF_ASPACE, self.va, PAGES as u64).is_ok() {
            heap::release_va_range(self.va, PAGES as u64 * 4096);
        }
        let _ = sys::cap_delete(self.cap);
    }
}

static SHM: Mutex<Option<ShmScratch>> = Mutex::new(None);

#[inline]
fn posix_msg(op: PosixOp) -> IpcMsg {
    IpcMsg {
        tag: op as u64,
        ..IpcMsg::default()
    }
}

const SHM_PAGES: usize = 64;
/// Maximum bytes per bulk I/O request. Larger writes are split at this boundary.
pub const SHM_BYTES: usize = SHM_PAGES * 4096;

/// Safe exclusive handle to the per-process 256 KiB IPC shared-memory scratch buffer.
struct ShmBuf<'a> {
    cap: CapId,
    bytes: &'a mut [u8; SHM_BYTES],
}

impl ShmBuf<'_> {
    fn write_bytes(&mut self, src: &[u8]) -> usize {
        let n = src.len().min(self.bytes.len());
        self.bytes[..n].copy_from_slice(&src[..n]);
        n
    }

    fn write_path(&mut self, path: &str) -> usize {
        let b = path.as_bytes();
        let n = b.len().min(4095);
        self.bytes[..n].copy_from_slice(&b[..n]);
        n
    }

    fn read_pod<T: Copy>(&self) -> T {
        assert!(core::mem::size_of::<T>() <= self.bytes.len());
        // SAFETY: `self.bytes` is a 4 KiB-aligned, exclusively borrowed, initialized page large
        // enough for `T`, and `T` is a plain-old-data ABI struct (`PosixStat`, etc.).
        unsafe { core::ptr::read_unaligned(self.bytes.as_ptr() as *const T) }
    }

    fn read_pod_vec<T: Copy>(&self, count: usize) -> Vec<T> {
        let max_cnt = self.bytes.len() / core::mem::size_of::<T>();
        let cnt = count.min(max_cnt);
        let mut out = Vec::with_capacity(cnt);
        for i in 0..cnt {
            let off = i * core::mem::size_of::<T>();
            // SAFETY: `off + size_of::<T>() <= self.bytes.len()` and `T` is `#[repr(C)]` POD.
            out.push(unsafe { core::ptr::read_unaligned(self.bytes.as_ptr().add(off) as *const T) });
        }
        out
    }

    fn write_pod_slice<T: Copy>(&mut self, items: &[T]) -> usize {
        let max_cnt = self.bytes.len() / core::mem::size_of::<T>();
        let cnt = items.len().min(max_cnt);
        for (i, item) in items.iter().take(cnt).enumerate() {
            let off = i * core::mem::size_of::<T>();
            // SAFETY: `off + size_of::<T>() <= self.bytes.len()` and `self.bytes` is exclusively owned.
            unsafe { core::ptr::write_unaligned(self.bytes.as_mut_ptr().add(off) as *mut T, *item) };
        }
        cnt
    }

    fn read_pod_into<T: Copy>(&self, dst: &mut [T]) {
        let max_cnt = self.bytes.len() / core::mem::size_of::<T>();
        for (i, slot) in dst.iter_mut().take(max_cnt).enumerate() {
            let off = i * core::mem::size_of::<T>();
            // SAFETY: `off + size_of::<T>() <= self.bytes.len()` and `T` is `#[repr(C)]` POD.
            *slot = unsafe { core::ptr::read_unaligned(self.bytes.as_ptr().add(off) as *const T) };
        }
    }
}

fn with_shm<R>(f: impl FnOnce(&mut ShmBuf<'_>) -> R) -> R {
    let mut g = SHM.lock();
    if g.is_none() {
        let (cap, _) = sys::frame_alloc(SHM_PAGES).expect("libposix shm alloc");
        let va = heap::reserve_va_range(SHM_BYTES as u64);
        sys::vm_map(
            CAP_SELF_ASPACE,
            cap,
            va,
            VmPerms::READ | VmPerms::WRITE,
            SHM_PAGES as u64,
        )
        .expect("libposix shm map");
        *g = Some(ShmScratch { cap, va });
    }
    let s = g.as_ref().unwrap();
    // SAFETY: `s.va` points to a mapped `SHM_BYTES` (256 KiB) read/write zero-initialized buffer
    // owned by `SHM`, and holding `SHM.lock()` guarantees exclusive access for the duration of `f`.
    let bytes = unsafe { &mut *(s.va as *mut [u8; SHM_BYTES]) };
    let mut shm = ShmBuf { cap: s.cap, bytes };
    f(&mut shm)
}

/// Parse standard POSIX initial stack `(argc, argv[])` passed via `arg0` (`init_sp`).
pub fn read_args(init_sp: u64) -> Vec<String> {
    if init_sp == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    // SAFETY: When non-zero, `init_sp` is the kernel/posixd-constructed POSIX initial stack
    // layout (`argc: u64`, followed by `argc` NUL-terminated C string pointers).
    unsafe {
        let argc = *(init_sp as *const u64) as usize;
        let argv = (init_sp + 8) as *const u64;
        for i in 0..argc.min(256) {
            let ptr = *argv.add(i) as *const u8;
            if ptr.is_null() {
                break;
            }
            let mut len = 0usize;
            while len < 65536 && *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = core::slice::from_raw_parts(ptr, len);
            if let Ok(s) = core::str::from_utf8(slice) {
                out.push(String::from(s));
            }
        }
    }
    out
}

pub fn getpid() -> u32 {
    let req = posix_msg(PosixOp::GetPid);
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(0, |r| r.words[0] as u32)
}

pub fn getppid() -> u32 {
    let req = posix_msg(PosixOp::GetPPid);
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(0, |r| r.words[0] as u32)
}

pub fn getuid() -> u32 {
    let req = posix_msg(PosixOp::GetUid);
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(65534, |r| r.words[0] as u32)
}

pub fn getgid() -> u32 {
    let req = posix_msg(PosixOp::GetGid);
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(65534, |r| r.words[0] as u32)
}

pub fn geteuid() -> u32 {
    let req = posix_msg(PosixOp::GetEuid);
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(65534, |r| r.words[0] as u32)
}

pub fn getegid() -> u32 {
    let req = posix_msg(PosixOp::GetEgid);
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(65534, |r| r.words[0] as u32)
}

pub fn setuid(uid: u32) -> i32 {
    let mut req = posix_msg(PosixOp::SetUid);
    req.words[0] = uid as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
}

pub fn setgid(gid: u32) -> i32 {
    let mut req = posix_msg(PosixOp::SetGid);
    req.words[0] = gid as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
}

/// Call before collecting credentials. Inherited across native fork.
pub fn disable_core() -> Result<(), i32> {
    let req = posix_msg(PosixOp::DisableCore);
    let r = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
    match r.words[0] as i32 {
        0 => Ok(()),
        error => Err(error),
    }
}

pub fn umask(mask: u32) -> u32 {
    let mut req = posix_msg(PosixOp::Umask);
    req.words[0] = (mask & 0o777) as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(0o022, |r| r.words[0] as u32)
}

pub fn chown(path: &str, uid: Option<u32>, gid: Option<u32>) -> i32 {
    chown_inner(path, uid, gid, false)
}

pub fn lchown(path: &str, uid: Option<u32>, gid: Option<u32>) -> i32 {
    chown_inner(path, uid, gid, true)
}

fn chown_inner(path: &str, uid: Option<u32>, gid: Option<u32>, nofollow: bool) -> i32 {
    with_shm(|shm| {
        let n = shm.write_path(path);
        let mut req = posix_msg(PosixOp::Chown);
        req.words[0] = n as u64;
        req.words[1] = uid.unwrap_or(corgos_abi::perm::CHOWN_NO_CHANGE) as u64;
        req.words[2] = gid.unwrap_or(corgos_abi::perm::CHOWN_NO_CHANGE) as u64;
        req.words[3] = if nofollow { 1 } else { 0 };
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
    })
}

fn auth_ipc(subop: u64, fields: &[&str]) -> Result<(u32, u32), i32> {
    let mut len = fields.len().saturating_sub(1);
    for field in fields {
        len = len.saturating_add(field.len());
        if len > corgos_abi::perm::AUTH_PAYLOAD_MAX || field.as_bytes().contains(&0) {
            return Err(-EINVAL);
        }
    }
    with_shm(|shm| {
        let mut n = 0;
        for (i, f) in fields.iter().enumerate() {
            if i > 0 {
                shm.bytes[n] = 0;
                n += 1;
            }
            shm.bytes[n..n + f.len()].copy_from_slice(f.as_bytes());
            n += f.len();
        }
        let mut req = posix_msg(PosixOp::Auth);
        req.words[0] = subop;
        req.words[1] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req);
        shm.bytes[..n].fill(0);
        let rep = rep.map_err(|_| -EIO)?;
        let rc = rep.words[0] as i64;
        if rc < 0 {
            Err(rc as i32)
        } else {
            Ok((rep.words[0] as u32, rep.words[1] as u32))
        }
    })
}

pub fn ssh_auth_audit(fd: i32, method: &str, user: &str, success: bool) -> Result<(), i32> {
    let status = if success { "success" } else { "failure" };
    auth_ipc(corgos_abi::perm::AUTH_OP_SSH_AUDIT, &[&alloc::format!("{fd}"), method, user, status]).map(|_| ())
}

pub fn login_log() -> Result<String, i32> {
    private_history(corgos_abi::perm::AUTH_OP_LOGIN_LOG)
}

pub fn exec_log() -> Result<String, i32> {
    private_history(corgos_abi::perm::AUTH_OP_EXEC_LOG)
}

pub fn limit_log() -> Result<String, i32> {
    private_history(corgos_abi::perm::AUTH_OP_LIMIT_LOG)
}

fn private_history(subop: u64) -> Result<String, i32> {
    with_shm(|shm| {
        let mut req = posix_msg(PosixOp::Auth);
        req.words[0] = subop;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let n = rep.words[0] as i64;
        if n < 0 {
            return Err(n as i32);
        }
        let bytes = shm.bytes.get_mut(..n as usize).ok_or(-EIO)?;
        let log = String::from_utf8_lossy(bytes).into_owned();
        bytes.fill(0);
        Ok(log)
    })
}

pub fn auth_verify(username: &str, password: &str) -> Result<(u32, u32), i32> {
    auth_ipc(corgos_abi::perm::AUTH_OP_VERIFY, &[username, password])
}

pub fn auth_login(username: &str, password: &str) -> Result<(u32, u32), i32> {
    auth_ipc(corgos_abi::perm::AUTH_OP_LOGIN, &[username, password])
}

pub fn console_login_required() -> Result<bool, i32> {
    auth_ipc(corgos_abi::perm::AUTH_OP_CONSOLE_STATUS, &[]).map(|r| r.0 != 0)
}

fn console_login_prompt() -> Result<String, i32> {
    use corgos_abi::build_info::{arch_name, GIT_REV, VERSION};
    let (_, tty) = auth_ipc(corgos_abi::perm::AUTH_OP_CONSOLE_STATUS, &[])?;
    let terminal = match tty {
        0 => String::from("tty1"),
        1 => String::from("ttyS1"),
        n => alloc::format!("tty{n}"),
    };
    let arch = arch_name(sys::sysinfo().unwrap_or_default().arch);
    Ok(alloc::format!(
        "CorgOS {arch} on {} v{VERSION}, git {GIT_REV}\n {terminal} login: ",
        gethostname()
    ))
}

/// Read exactly one field in raw mode. Drain invalid or overlong lines so
/// their trailing bytes cannot be interpreted as the next field.
fn login_field<'a>(
    prompt: &str,
    echo: bool,
    buf: &'a mut [u8],
    after_cr: &mut bool,
) -> Result<&'a str, i32> {
    if write(2, prompt.as_bytes()) != prompt.len() as isize {
        return Err(-EIO);
    }
    let mut n = 0;
    let mut invalid = false;
    loop {
        let mut b = [0u8];
        if read(0, &mut b) != 1 {
            return Err(-EIO);
        }
        // Treat a CRLF pair as one terminator, including a pair split across
        // reads. A stray LF must not turn the password into the next username.
        if core::mem::take(after_cr) && b[0] == b'\n' {
            continue;
        }
        match b[0] {
            b'\r' | b'\n' => {
                *after_cr = b[0] == b'\r';
                break;
            }
            3 | 4 | 26 => return Err(-EINTR),
            8 | 127 => {
                if n > 0 && !invalid {
                    n -= 1;
                    while n > 0 && buf[n] & 0xc0 == 0x80 {
                        n -= 1;
                    }
                    if echo {
                        let _ = write(2, b"\x08 \x08");
                    }
                }
            }
            c if c >= 0x20 && n < buf.len() && !invalid => {
                buf[n] = c;
                n += 1;
                if echo && c.is_ascii() {
                    let _ = write(2, &b);
                }
            }
            _ => invalid = true,
        }
    }
    if invalid {
        return Err(-EINVAL);
    }
    core::str::from_utf8(&buf[..n]).map_err(|_| -EINVAL)
}

/// Disable echo before showing either prompt, including when the user pastes
/// both lines at once. Restore canonical mode before any credential change.
pub fn prompt_auth<T>(
    ask_username: bool,
    authenticate: impl FnOnce(&str, &str) -> Result<T, i32>,
) -> Result<T, i32> {
    let prompt = ask_username.then(console_login_prompt).transpose()?;
    if !isatty(0) || set_tty_mode(0, false, false) < 0 {
        return Err(-ENOTTY);
    }
    let mut name = [0u8; 32];
    let mut secret = [0u8; 256];
    let mut after_cr = false;
    let user = if let Some(prompt) = prompt {
        let user = login_field(&prompt, true, &mut name, &mut after_cr);
        let _ = write(2, b"\n");
        // Consume a password even after a malformed username. Do not echo
        // the next pasted line as a username on the next attempt.
        user.or_else(|err| if err == -EINVAL { Ok("") } else { Err(err) })
    } else {
        Ok("")
    };
    let credentials = user.and_then(|u| {
        login_field("Password: ", false, &mut secret, &mut after_cr).map(|p| (u, p))
    });
    let _ = write(2, b"\n");
    let result = if set_tty_mode(0, true, true) < 0 {
        Err(-EIO)
    } else {
        credentials.and_then(|(user, password)| authenticate(user, password))
    };
    secret.fill(0);
    core::hint::black_box(&secret);
    result
}

/// Keep echo off across both fields. Never send password bytes to the shell.
pub fn prompt_new_password<T>(apply: impl FnOnce(&str) -> T) -> Result<T, i32> {
    if !isatty(0) || set_tty_mode(0, false, false) < 0 {
        return Err(-ENOTTY);
    }
    let mut first = [0u8; 256];
    let mut second = [0u8; 256];
    let mut after_cr = false;
    let password = login_field("New password: ", false, &mut first, &mut after_cr);
    // Drain a pasted confirmation even when the first field is too long or
    // malformed. An explicit interruption cancels without another prompt.
    let verified = if password.is_ok() || password == Err(-EINVAL) {
        login_field("\nRetype new password: ", false, &mut second, &mut after_cr)
            .and_then(|again| password.and_then(|p| if p == again { Ok(p) } else { Err(-EINVAL) }))
    } else {
        password
    };
    let _ = write(2, b"\n");
    let result = if set_tty_mode(0, true, true) < 0 {
        Err(-EIO)
    } else {
        verified.map(apply)
    };
    first.fill(0);
    second.fill(0);
    core::hint::black_box((&first, &second));
    result
}

pub fn console_login() -> Result<(u32, u32), i32> {
    prompt_auth(true, |user, password| {
        auth_ipc(corgos_abi::perm::AUTH_OP_CONSOLE_LOGIN, &[user, password])
    })
}

pub fn sudo_exec(args: &[String]) -> i32 {
    let run = |_: &str, password: &str| {
        let mut fields = Vec::with_capacity(args.len() + 1);
        fields.push(password);
        fields.extend(args.iter().map(String::as_str));
        auth_ipc(corgos_abi::perm::AUTH_OP_SUDO, &fields)
    };
    let skip_prompt = getuid() == 0
        || auth_ipc(corgos_abi::perm::AUTH_OP_SUDO_STATUS, &[]).is_ok_and(|(allow, _)| allow == 1);
    match if skip_prompt { run("", "") } else { prompt_auth(false, run) } {
        Ok(_) => sys::thread_exit(0),
        Err(err) => err,
    }
}

pub fn auth_passwd(username: &str, old_password: &str, new_password: &str) -> Result<(u32, u32), i32> {
    auth_ipc(
        corgos_abi::perm::AUTH_OP_PASSWD,
        &[username, old_password, new_password],
    )
}

pub fn auth_useradd(
    username: &str,
    uid: Option<u32>,
    gid: Option<u32>,
    home: &str,
    shell: &str,
    password: &str,
) -> Result<(u32, u32), i32> {
    let uid_s = uid.map(|u| alloc::format!("{u}")).unwrap_or_default();
    let gid_s = gid.map(|g| alloc::format!("{g}")).unwrap_or_default();
    auth_ipc(
        corgos_abi::perm::AUTH_OP_USERADD,
        &[username, &uid_s, &gid_s, home, shell, password],
    )
}

pub fn getcwd() -> String {
    with_shm(|shm| {
        let mut req = posix_msg(PosixOp::GetCwd);
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let Ok(rep) = sys::ipc_call(CAP_POSIX_ENDPOINT, &req) else {
            return String::from("/");
        };
        let n = (rep.words[0] as usize).min(4096);
        String::from(core::str::from_utf8(&shm.bytes[..n]).unwrap_or("/"))
    })
}

pub fn gethostname() -> String {
    with_shm(|shm| {
        let mut req = posix_msg(PosixOp::GetHostname);
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let Ok(rep) = sys::ipc_call(CAP_POSIX_ENDPOINT, &req) else {
            return String::from("corgos");
        };
        let n = (rep.words[0] as usize).min(64);
        let s = core::str::from_utf8(&shm.bytes[..n]).unwrap_or("corgos");
        if s.is_empty() {
            String::from("corgos")
        } else {
            String::from(s)
        }
    })
}

pub fn sethostname(name: &str) -> i32 {
    with_shm(|shm| {
        let n = shm.write_path(name);
        let mut req = posix_msg(PosixOp::SetHostname);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
    })
}

/// Capture one MJPEG frame from the active local terminal. (0, 0) requires
/// exactly one camera. The result is (bytes written, width, height).
pub fn camera_capture(bus: u8, slot: u8, out: &mut [u8]) -> Result<(usize, u32, u32), i32> {
    capture_frame(bus, slot, CAMERA_MJPEG, out)
}

/// As for `camera_capture`, returning packed YUY2 (Y0 U Y1 V) without row padding.
pub fn camera_capture_yuy2(bus: u8, slot: u8, out: &mut [u8]) -> Result<(usize, u32, u32), i32> {
    capture_frame(bus, slot, CAMERA_YUY2, out)
}

mod camera;
pub use camera::MjpegStream;
use camera::capture_frame;

mod udp;
pub use udp::UdpSocket;
mod playback;
pub use playback::{audio_output, AudioStatus, AudioStream};
mod microphone;
pub use microphone::{MicStatus, Microphone};

/// Request exclusive access before using the physical screen, input or clipboard.
pub fn require_console_display(program: &str) {
    let req = posix_msg(PosixOp::AcquireDisplay);
    match sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map(|r| r.words[0] as i32) {
        Ok(0) => return,
        Ok(code) if code == -EPERM => {
            if program == "desktop" {
                crate::pprintln!("desktop: requires the active local console in the foreground as its owner or root");
            } else {
                crate::pprintln!("{program}: requires the active local console in the foreground as root");
            }
        }
        _ => crate::pprintln!("{program}: display unavailable or busy"),
    }
    exit(1);
}

pub fn set_fg_pid(fg_pid: u32) -> i32 {
    let mut req = posix_msg(PosixOp::SetFgPid);
    req.words[0] = fg_pid as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
}

pub fn net_ddns_announce() -> i32 {
    let req = posix_msg(PosixOp::NetDdnsAnnounce);
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
}

pub fn chdir(path: &str) -> i32 {
    with_shm(|shm| {
        let n = shm.write_path(path);
        let mut req = posix_msg(PosixOp::Chdir);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
    })
}

pub fn open(path: &str, flags: u32, mode: u32) -> i32 {
    with_shm(|shm| {
        let n = shm.write_path(path);
        let mut req = posix_msg(PosixOp::Open);
        req.words[0] = n as u64;
        req.words[1] = flags as u64;
        req.words[2] = mode as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
    })
}

pub fn close(fd: i32) -> i32 {
    let mut req = posix_msg(PosixOp::Close);
    req.words[0] = fd as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
}

pub fn read(fd: i32, buf: &mut [u8]) -> isize {
    read_into::<false>(fd, buf, PosixOp::Read, 0)
}

/// Read from an already authorized descriptor. Wipe the IPC scratch copy
/// before unlocking the shared buffer, even on a short or failed transfer.
pub fn read_private(fd: i32, buf: &mut [u8]) -> isize {
    read_into::<true>(fd, buf, PosixOp::Read, 0)
}

/// Read at offset without changing the open file description's cursor.
pub fn pread(fd: i32, buf: &mut [u8], offset: i64) -> isize {
    if offset < 0 {
        return -EINVAL as isize;
    }
    read_into::<false>(fd, buf, PosixOp::Pread, offset)
}

fn read_into<const PRIVATE: bool>(fd: i32, buf: &mut [u8], op: PosixOp, offset: i64) -> isize {
    if buf.is_empty() {
        return 0;
    }
    let chunk = buf.len().min(SHM_BYTES);
    with_shm(|shm| {
        let mut req = posix_msg(op);
        req.words[0] = fd as u64;
        req.words[1] = chunk as u64;
        req.words[2] = offset as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let n = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO as i64, |r| r.words[0] as i64);
        let result = if n > chunk as i64 {
            -EIO as isize
        } else if n > 0 {
            let take = n as usize;
            buf[..take].copy_from_slice(&shm.bytes[..take]);
            take as isize
        } else {
            n as isize
        };
        if PRIVATE {
            wipe_scratch(&mut shm.bytes[..chunk]);
        }
        result
    })
}

fn wipe_scratch(bytes: &mut [u8]) {
    bytes.fill(0);
    core::hint::black_box(bytes);
}

pub fn write(fd: i32, buf: &[u8]) -> isize {
    write_from::<false>(fd, buf)
}

/// Write to an already authorized descriptor. Wipe each IPC scratch copy
/// after the server replies. The caller still owns the source bytes.
pub fn write_private(fd: i32, buf: &[u8]) -> isize {
    write_from::<true>(fd, buf)
}

fn write_from<const PRIVATE: bool>(fd: i32, buf: &[u8]) -> isize {
    if buf.is_empty() {
        return 0;
    }
    let mut total = 0usize;
    while total < buf.len() {
        let chunk = (buf.len() - total).min(SHM_BYTES);
        let res = with_shm(|shm| {
            shm.write_bytes(&buf[total..total + chunk]);
            let mut req = posix_msg(PosixOp::Write);
            req.words[0] = fd as u64;
            req.words[1] = chunk as u64;
            req.caps[0] = shm.cap;
            req.cap_count = 1;
            let n = sys::ipc_call(CAP_POSIX_ENDPOINT, &req)
                .map_or(-EIO as isize, |r| r.words[0] as i64 as isize);
            if PRIVATE {
                wipe_scratch(&mut shm.bytes[..chunk]);
            }
            if n > chunk as isize { -EIO as isize } else { n }
        });
        if res <= 0 {
            return if total > 0 { total as isize } else { res };
        }
        total += res as usize;
    }
    total as isize
}

pub fn lseek(fd: i32, offset: i64, whence: i32) -> i64 {
    let mut req = posix_msg(PosixOp::Lseek);
    req.words[0] = fd as u64;
    req.words[1] = offset as u64;
    req.words[2] = whence as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO as i64, |r| r.words[0] as i64)
}

pub fn dup(fd: i32) -> i32 {
    let mut req = posix_msg(PosixOp::Dup);
    req.words[0] = fd as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
}

pub fn dup2(oldfd: i32, newfd: i32) -> i32 {
    let mut req = posix_msg(PosixOp::Dup2);
    req.words[0] = oldfd as u64;
    req.words[1] = newfd as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
}

pub fn pipe() -> Result<(i32, i32), i32> {
    let req = posix_msg(PosixOp::Pipe);
    let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
    let rc = rep.words[0] as i64 as i32;
    if rc < 0 {
        Err(rc)
    } else {
        Ok((rep.words[1] as i32, rep.words[2] as i32))
    }
}

/// Rendezvous only. Listen and attach return (read, write), list returns
/// a newline-delimited snapshot. No descriptors cross a uid or jail.
pub fn tmux(op: u64, name: &str) -> Result<(i32, i32, String), i32> {
    if op != TMUX_LIST && !valid_tmux_name(name) {
        return Err(-EINVAL);
    }
    with_shm(|shm| {
        let mut req = posix_msg(PosixOp::Tmux);
        req.words[0] = op;
        req.words[1] = shm.write_path(name) as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let rc = rep.words[0] as i64;
        if rc < 0 {
            return Err(rc as i32);
        }
        let bytes = shm.bytes.get(..rc as usize).ok_or(-EIO)?;
        Ok((rep.words[1] as i32, rep.words[2] as i32, String::from_utf8_lossy(bytes).into_owned()))
    })
}

/// Read an owner-only, single-link UTF-8 file of at most 4096 bytes.
/// The returned text belongs to the caller. Clear the shared IPC copy here.
pub fn read_private_text(path: &str) -> Result<String, i32> {
    if path.len() > 4095 {
        return Err(-ENAMETOOLONG);
    }
    with_shm(|shm| {
        let mut req = posix_msg(PosixOp::ReadPrivate);
        req.words[0] = shm.write_path(path) as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let result = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO).and_then(|r| {
            let n = r.words[0] as i64;
            if n < 0 {
                return Err(n as i32);
            }
            if !(1..=PRIVATE_FILE_MAX as i64).contains(&n) {
                return Err(-EIO);
            }
            core::str::from_utf8(&shm.bytes[..n as usize]).map(String::from).map_err(|_| -EINVAL)
        });
        wipe_scratch(&mut shm.bytes[..PRIVATE_FILE_MAX]);
        result
    })
}

pub fn lstat(path: &str) -> Result<PosixStat, i32> {
    with_shm(|shm| {
        let n = shm.write_path(path);
        let mut req = posix_msg(PosixOp::Lstat);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            return Err(rc);
        }
        Ok(shm.read_pod::<PosixStat>())
    })
}

pub fn stat(path: &str) -> Result<PosixStat, i32> {
    with_shm(|shm| {
        let n = shm.write_path(path);
        let mut req = posix_msg(PosixOp::Stat);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            return Err(rc);
        }
        Ok(shm.read_pod::<PosixStat>())
    })
}

pub fn mkdir(path: &str, mode: u32) -> i32 {
    with_shm(|shm| {
        let n = shm.write_path(path);
        let mut req = posix_msg(PosixOp::Mkdir);
        req.words[0] = n as u64;
        req.words[1] = mode as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
    })
}

pub fn unlink(path: &str) -> i32 {
    with_shm(|shm| {
        let n = shm.write_path(path);
        let mut req = posix_msg(PosixOp::Unlink);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
    })
}

pub fn rmdir(path: &str) -> i32 {
    with_shm(|shm| {
        let n = shm.write_path(path);
        let mut req = posix_msg(PosixOp::Rmdir);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
    })
}

fn two_path_op(op: PosixOp, p1: &str, p2: &str) -> i32 {
    for path in [p1, p2] {
        if path.is_empty() || path.as_bytes().contains(&0) {
            return -EINVAL;
        }
        if path.len() > 4095 {
            return -ENAMETOOLONG;
        }
    }
    with_shm(|shm| {
        let mut buf = Vec::with_capacity(p1.len() + 1 + p2.len());
        buf.extend_from_slice(p1.as_bytes());
        buf.push(0);
        buf.extend_from_slice(p2.as_bytes());
        let n = shm.write_bytes(&buf);
        let mut req = posix_msg(op);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
    })
}

pub fn symlink(target: &str, linkpath: &str) -> i32 {
    two_path_op(PosixOp::Symlink, linkpath, target)
}

pub fn link(oldpath: &str, newpath: &str) -> i32 {
    two_path_op(PosixOp::Link, oldpath, newpath)
}

pub fn rename(oldpath: &str, newpath: &str) -> i32 {
    two_path_op(PosixOp::Rename, oldpath, newpath)
}

/// Publish a completed file within its directory. Unsupported filesystems
/// fail before removing the old name. Use fsync separately for durability.
pub fn rename_atomic(oldpath: &str, newpath: &str) -> i32 {
    two_path_op(PosixOp::RenameAtomic, oldpath, newpath)
}

/// Publish a complete file without replacing any existing name.
pub fn rename_new(oldpath: &str, newpath: &str) -> i32 {
    two_path_op(PosixOp::RenameNew, oldpath, newpath)
}

pub fn readlink(path: &str) -> Result<String, i32> {
    with_shm(|shm| {
        let n = shm.write_path(path);
        let mut req = posix_msg(PosixOp::ReadLink);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let got = rep.words[0] as i64;
        if got < 0 {
            return Err(got as i32);
        }
        let len = (got as usize).min(4096);
        Ok(String::from(core::str::from_utf8(&shm.bytes[..len]).unwrap_or("")))
    })
}

pub fn chmod(path: &str, mode: u32) -> i32 {
    with_shm(|shm| {
        let n = shm.write_path(path);
        let mut req = posix_msg(PosixOp::Chmod);
        req.words[0] = n as u64;
        req.words[1] = mode as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
    })
}

pub fn truncate(path: &str, size: u64) -> i32 {
    with_shm(|shm| {
        let n = shm.write_path(path);
        let mut req = posix_msg(PosixOp::Truncate);
        req.words[0] = n as u64;
        req.words[1] = size;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
    })
}

/// Flush only the device backing this file descriptor.
pub fn fsync(fd: i32) -> i32 {
    let mut req = posix_msg(PosixOp::Fsync);
    req.words[0] = fd as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i32)
}

pub fn sync() -> i32 {
    let req = posix_msg(PosixOp::Sync);
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
}

pub fn dns_resolve(host: &str) -> Result<u32, i32> {
    dns_resolve_until(host, 0)
}

/// Bound the resolver wait, including a silent interface. Zero uses the
/// ordinary resolver lifetime. Deadlines use the monotonic clock in ns.
pub fn dns_resolve_until(host: &str, deadline_ns: u64) -> Result<u32, i32> {
    with_shm(|shm| {
        let n = shm.write_path(host);
        let mut req = posix_msg(PosixOp::DnsResolve);
        req.words[0] = n as u64;
        req.words[5] = deadline_ns;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let raw = rep.words[0] as i64;
        if raw < 0 {
            Err(raw as i32)
        } else {
            Ok(rep.words[0] as u32)
        }
    })
}

pub fn getdents(path: &str) -> Result<Vec<PosixDirent>, i32> {
    getdents_from(path, 0)
}

/// Legacy 63-byte names. Use getdents_checked_from before building paths.
pub fn getdents_from(path: &str, start: usize) -> Result<Vec<PosixDirent>, i32> {
    dirent_page(path, start, PosixOp::GetDents)
}

/// Read up to DIRENTS_LONG_MAX complete names, resuming by entry count in
/// a stable directory. A short page indicates EOF. No legacy fallback.
pub fn getdents_long_from(path: &str, start: usize) -> Result<Vec<PosixDirentLong>, i32> {
    dirent_page(path, start, PosixOp::GetDentsLong)
}

/// Prefer 255-byte names. Only retry a server missing the new operation.
/// On older servers, fail the page on any possible truncation rather than
/// using a partial name. Preserve the wide page size for pagination.
pub fn getdents_checked_from(path: &str, start: usize) -> Result<Vec<PosixDirentLong>, i32> {
    match getdents_long_from(path, start) {
        Err(e) if e == -ENOSYS => getdents_from(path, start)?
            .into_iter()
            .take(DIRENTS_LONG_MAX)
            .map(|d| PosixDirentLong::encode(d.d_ino, d.d_type, d.checked_name()?))
            .collect(),
        Ok(page) => {
            for d in &page {
                d.checked_name()?;
            }
            Ok(page)
        }
        Err(e) => Err(e),
    }
}

fn dirent_page<const N: usize>(
    path: &str,
    start: usize,
    op: PosixOp,
) -> Result<Vec<PosixDirentRecord<N>>, i32> {
    if path.len() > 4095 {
        return Err(-ENAMETOOLONG);
    }
    if path.as_bytes().contains(&0) {
        return Err(-EINVAL);
    }
    with_shm(|shm| {
        let n = shm.write_path(path);
        let mut req = posix_msg(op);
        req.words[0] = n as u64;
        req.words[1] = start as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let cnt = rep.words[0] as i64;
        if cnt < 0 {
            return Err(cnt as i32);
        }
        if cnt as usize > SHM_BYTES / core::mem::size_of::<PosixDirentRecord<N>>() {
            return Err(-EIO);
        }
        Ok(shm.read_pod_vec(cnt as usize))
    })
}

pub fn poll(fds: &mut [PollFd]) -> i32 {
    poll_timeout(fds, 0)
}

/// Poll up to 32 descriptors, optionally blocking in `posixd` (`timeout_ms < 0` waits indefinitely,
/// `0` returns immediately, `> 0` waits up to `timeout_ms` milliseconds).
pub fn poll_timeout(fds: &mut [PollFd], timeout_ms: i32) -> i32 {
    let nfds = fds.len().min(32);
    let wire_timeout = if timeout_ms < 0 {
        u64::MAX
    } else {
        timeout_ms as u64
    };
    with_shm(|shm| {
        let written = shm.write_pod_slice(&fds[..nfds]);
        let mut req = posix_msg(PosixOp::Poll);
        req.words[0] = written as u64;
        req.words[1] = wire_timeout;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let Ok(rep) = sys::ipc_call(CAP_POSIX_ENDPOINT, &req) else {
            return -EIO;
        };
        shm.read_pod_into(&mut fds[..written]);
        rep.words[0] as i64 as i32
    })
}

pub fn isatty(fd: i32) -> bool {
    let mut req = posix_msg(PosixOp::Isatty);
    req.words[0] = fd as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).is_ok_and(|r| r.words[0] != 0)
}

/// The current system default, only for a direct foreground console.
/// A zero default is distinct from an ineligible terminal or a failed query.
pub fn console_idle_timeout() -> Option<u32> {
    let req = posix_msg(PosixOp::Isatty);
    let reply = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).ok()?;
    if reply.words[0] != 1 || reply.words[1] != 1 {
        return None;
    }
    u32::try_from(reply.words[2]).ok()
}

pub fn set_tty_mode(fd: i32, canonical: bool, echo: bool) -> i32 {
    set_tty_mode_inner(fd, canonical, echo, false)
}

/// Watch for a lock across idle animation and sleep. On a physical tty
/// POLLPRI stays ready after unlock and reads never block or consume keys
/// from the restored session. Restore the mode with set_tty_mode on exit.
pub fn set_idle_tty_mode(fd: i32) -> i32 {
    set_tty_mode_inner(fd, false, false, true)
}

fn set_tty_mode_inner(fd: i32, canonical: bool, echo: bool, idle: bool) -> i32 {
    let mut req = posix_msg(PosixOp::SerialSetMode);
    req.words[0] = fd as u64;
    req.words[1] = u64::from(canonical);
    req.words[2] = u64::from(echo);
    req.words[3] = u64::from(idle);
    match sys::ipc_call(CAP_POSIX_ENDPOINT, &req) {
        Ok(r) => r.words[0] as i64 as i32,
        Err(_) => -EIO,
    }
}

/// Mark a pipe FD as a pseudo-terminal and set its window dimensions (`cols x rows`).
pub fn pty_set_size(fd: i32, cols: u16, rows: u16) -> i32 {
    let mut req = posix_msg(PosixOp::PtyCtl);
    req.words[0] = fd as u64;
    req.words[1] = PTY_CTL_SET_SIZE;
    req.words[2] = cols as u64;
    req.words[3] = rows as u64;
    match sys::ipc_call(CAP_POSIX_ENDPOINT, &req) {
        Ok(r) => r.words[0] as i64 as i32,
        Err(_) => -EIO,
    }
}

/// Attach to the PTY on stdin/stdout, or drop the inherited controlling terminal.
/// Children inherit this association through fork, exec and stdio redirection.
pub fn set_controlling_pty(attached: bool) -> i32 {
    let mut req = posix_msg(PosixOp::PtyCtl);
    req.words[1] = PTY_CTL_SET_CTTY;
    req.words[2] = u64::from(attached);
    match sys::ipc_call(CAP_POSIX_ENDPOINT, &req) {
        Ok(r) => r.words[0] as i64 as i32,
        Err(_) => -EIO,
    }
}

/// Query terminal window dimensions `(cols, rows)` for a serial/framebuffer TTY or SSH PTY FD.
pub fn tty_size(fd: i32) -> Option<(usize, usize)> {
    let mut req = posix_msg(PosixOp::PtyCtl);
    req.words[0] = fd as u64;
    req.words[1] = PTY_CTL_GET_SIZE;
    let r = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).ok()?;
    let val = r.words[0] as i64;
    if val <= 0 {
        return None;
    }
    let cols = ((r.words[0] >> 16) & 0xFFFF) as usize;
    let rows = (r.words[0] & 0xFFFF) as usize;
    if cols > 0 && rows > 0 {
        Some((cols, rows))
    } else {
        None
    }
}

/// Drop the IPC window before cloning an address space with a raw fork.
/// Otherwise a later copy-on-write can separate the caller's mapping from
/// the frame the server receives. Normal POSIX fork does this internally.
pub fn discard_fork_scratch() {
    if let Some(s) = SHM.lock().take() {
        if sys::vm_unmap(CAP_SELF_ASPACE, s.va, SHM_PAGES as u64).is_ok() {
            heap::release_va_range(s.va, SHM_BYTES as u64);
        }
        let _ = sys::cap_delete(s.cap);
    }
}

/// Fork the calling process via `posixd` and `SYS_THREAD_FORK`:
/// 1. Registers a child PID and cloned FD table in `posixd`, receiving a badged endpoint cap.
/// 2. Tears down the local `SHM` mapping so parent and child do not share a scratch buffer.
/// 3. Calls `sys::thread_fork`, which clones the address space, CSpace, and trap frame,
///    installs `child_ep` at `CAP_POSIX_ENDPOINT`, and schedules the child on `target_cpu`
///    (returning `0` in the child and the child PID in the parent).
pub fn fork() -> i32 {
    fork_job(false)
}

/// Register a foreground job before its first instruction. The child may
/// run and request the display before the parent returns from fork.
pub fn fork_job(foreground: bool) -> i32 {
    let mut req = posix_msg(PosixOp::Fork);
    req.words[0] = u64::from(foreground);
    let Ok(rep) = sys::ipc_call(CAP_POSIX_ENDPOINT, &req) else {
        return -ENOMEM;
    };
    let child_pid = rep.words[0] as i64 as i32;
    if child_pid <= 0 || rep.cap_count == 0 {
        return child_pid;
    }
    let target_cpu = rep.words[1] as u32;
    let child_ep = rep.caps[0];

    discard_fork_scratch();

    // Clone address space, CSpace, and trap frame, replacing `CAP_POSIX_ENDPOINT` with `child_ep` in the child,
    // and receiving a parent-side child `AddressSpace` capability so `posixd` can enforce `kill()`.
    let res = sys::thread_fork_with_aspace(child_ep, CAP_POSIX_ENDPOINT, target_cpu);
    match res {
        Ok((0, _)) => {
            // The child may run first. Register through its PID-badged
            // endpoint before application code can use inherited FDs.
            let mut ready = posix_msg(PosixOp::ForkReady);
            ready.caps[0] = CAP_SELF_ASPACE;
            ready.cap_count = 1;
            match sys::ipc_call(CAP_POSIX_ENDPOINT, &ready) {
                Ok(reply) if reply.words[0] == 0 => 0,
                // Parent cleanup already discarded this reservation.
                Ok(reply) if reply.words[0] as i64 == -i64::from(ESRCH) => sys::thread_exit(127),
                // An IPC failure may leave a bound record to clean up.
                _ => exit(127),
            }
        }
        Ok((_, child_aspace)) => {
            if child_aspace != 0 {
                let mut bind = posix_msg(PosixOp::ForkBind);
                bind.words[0] = child_pid as u64;
                bind.caps[0] = child_aspace;
                bind.cap_count = 1;
                let _ = sys::ipc_call(CAP_POSIX_ENDPOINT, &bind);
                let _ = sys::cap_delete(child_aspace);
            }
            let _ = sys::cap_delete(child_ep);
            child_pid
        }
        Err(_) => {
            let mut abort = posix_msg(PosixOp::ForkAbort);
            abort.words[0] = child_pid as u64;
            let _ = sys::ipc_call(CAP_POSIX_ENDPOINT, &abort);
            let _ = sys::cap_delete(child_ep);
            -EAGAIN
        }
    }
}

pub fn execve(path: &str, args: &[&str]) -> i32 {
    let rc = with_shm(|shm| {
        let mut buf = Vec::new();
        buf.extend_from_slice(path.as_bytes());
        buf.push(0);
        for a in args {
            buf.extend_from_slice(a.as_bytes());
            buf.push(0);
        }
        let n = shm.write_bytes(&buf);
        let mut req = posix_msg(PosixOp::ExecVe);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
    });
    if rc >= 0 {
        sys::thread_exit(0);
    }
    rc
}

pub fn exit(code: i32) -> ! {
    let mut req = posix_msg(PosixOp::Exit);
    req.words[0] = code as u64;
    let _ = sys::ipc_call(CAP_POSIX_ENDPOINT, &req);
    sys::thread_exit(code)
}

pub fn waitpid(pid: i32, options: i32) -> Result<(u32, i32), i32> {
    let mut req = posix_msg(PosixOp::WaitPid);
    req.words[0] = pid as i64 as u64;
    req.words[1] = options as u64;
    let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
    let r = rep.words[0] as i64 as i32;
    if r < 0 {
        Err(r)
    } else {
        Ok((r as u32, rep.words[1] as i32))
    }
}

pub fn kill(pid: u32, sig: i32) -> i32 {
    let mut req = posix_msg(PosixOp::Kill);
    req.words[0] = pid as u64;
    req.words[1] = sig as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
}

pub fn socket(domain: u16, sock_type: i32, proto: i32) -> i32 {
    let mut req = posix_msg(PosixOp::Socket);
    req.words[0] = domain as u64;
    req.words[1] = sock_type as u64;
    req.words[2] = proto as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
}

pub fn bind(fd: i32, ip_be: u32, port: u16) -> i32 {
    let mut req = posix_msg(PosixOp::Bind);
    req.words[0] = fd as u64;
    req.words[1] = ip_be as u64;
    req.words[2] = port as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
}

/// Pin a fresh TCP socket to a named, active interface and its current
/// source IPv4 address. Close the socket on error, including on old servers
/// which performed an ordinary bind without confirming the interface.
pub fn bind_interface(fd: i32, name: &str, ip_be: u32) -> Result<(), i32> {
    let key = nic_binding_key(name).ok_or(-EINVAL)?;
    let mut req = posix_msg(PosixOp::Bind);
    req.words = [fd as u64, ip_be as u64, 0, key[0], key[1], 0];
    let reply = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
    if reply.words[0] != 0 {
        return Err(reply.words[0] as i32);
    }
    if reply.words[1..3] != key {
        return Err(-EOPNOTSUPP);
    }
    Ok(())
}

pub fn listen(fd: i32, backlog: i32) -> i32 {
    let mut req = posix_msg(PosixOp::Listen);
    req.words[0] = fd as u64;
    req.words[1] = backlog as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
}

pub fn accept(fd: i32) -> i32 {
    let mut req = posix_msg(PosixOp::Accept);
    req.words[0] = fd as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
}

/// Local interface address, CIDR prefix and peer for this socket, in the
/// same byte order as connect(). No fallback to a default interface.
pub fn socket_ipv4(fd: i32) -> Result<(u32, u8, u32), i32> {
    let mut req = posix_msg(PosixOp::SocketIpv4);
    req.words[0] = fd as u64;
    let r = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
    if r.words[0] != 0 {
        return Err(r.words[0] as i32);
    }
    let [_, local, prefix, peer, ..] = r.words;
    if !(1..=32).contains(&prefix) || local == 0 || peer == 0 {
        return Err(-EIO);
    }
    Ok((local as u32, prefix as u8, peer as u32))
}

pub fn connect(fd: i32, ip_be: u32, port: u16) -> i32 {
    connect_until(fd, ip_be, port, 0)
}

/// Shorten the normal TCP handshake timeout. Close fd on failure.
pub fn connect_until(fd: i32, ip_be: u32, port: u16, deadline_ns: u64) -> i32 {
    let mut req = posix_msg(PosixOp::Connect);
    req.words[5] = deadline_ns;
    req.words[0] = fd as u64;
    req.words[1] = ip_be as u64;
    req.words[2] = port as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
}

pub fn sendto(fd: i32, data: &[u8], ip_be: u32, port: u16) -> isize {
    sendto_impl(fd, data, ip_be, port, false)
}

/// A poll indication may be stale. Never sleep waiting for space.
pub fn try_send(fd: i32, data: &[u8]) -> isize {
    sendto_impl(fd, data, 0, 0, true)
}

fn sendto_impl(fd: i32, data: &[u8], ip_be: u32, port: u16, nonblock: bool) -> isize {
    with_shm(|shm| {
        let n = shm.write_bytes(data);
        let mut req = posix_msg(PosixOp::SendTo);
        req.words[5] = u64::from(nonblock);
        req.words[0] = fd as u64;
        req.words[1] = n as u64;
        req.words[2] = ip_be as u64;
        req.words[3] = port as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO as isize, |r| r.words[0] as i64 as isize)
    })
}

pub fn recvfrom(fd: i32, buf: &mut [u8]) -> Result<(usize, u32, u16), i32> {
    recvfrom_impl(fd, buf, false)
}

pub fn try_recv(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    recvfrom_impl(fd, buf, true).map(|(n, _, _)| n)
}

fn recvfrom_impl(fd: i32, buf: &mut [u8], nonblock: bool) -> Result<(usize, u32, u16), i32> {
    let max_len = buf.len().min(SHM_BYTES);
    with_shm(|shm| {
        let mut req = posix_msg(PosixOp::RecvFrom);
        req.words[5] = u64::from(nonblock);
        req.words[0] = fd as u64;
        req.words[1] = max_len as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let n = rep.words[0] as i64;
        if n < 0 {
            return Err(n as i32);
        }
        let take = (n as usize).min(max_len);
        buf[..take].copy_from_slice(&shm.bytes[..take]);
        Ok((take, rep.words[1] as u32, rep.words[2] as u16))
    })
}

pub fn net_info() -> (u32, u64, u64, u64, bool) {
    let req = posix_msg(PosixOp::NetInfo);
    match sys::ipc_call(CAP_POSIX_ENDPOINT, &req) {
        Ok(r) => (r.words[0] as u32, r.words[1], r.words[2], r.words[3], r.words[4] != 0),
        Err(_) => (0, 0, 0, 0, false),
    }
}

pub fn mount(source: &str, target: &str) -> i32 {
    two_path_op(PosixOp::Mount, source, target)
}

pub fn umount(target: &str) -> i32 {
    with_shm(|shm| {
        let n = shm.write_path(target);
        let mut req = posix_msg(PosixOp::Umount);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
    })
}

pub fn proc_list() -> Result<String, i32> {
    with_shm(|shm| {
        let mut req = posix_msg(PosixOp::ProcList);
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let n = rep.words[0] as i64;
        if n < 0 {
            return Err(n as i32);
        }
        let len = (n as usize).min(SHM_BYTES);
        Ok(String::from(core::str::from_utf8(&shm.bytes[..len]).unwrap_or("")))
    })
}

pub fn net_stat(mode: u64) -> Result<String, i32> {
    with_shm(|shm| {
        let mut req = posix_msg(PosixOp::NetStat);
        req.words[0] = mode;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let n = rep.words[0] as i64;
        if n < 0 {
            return Err(n as i32);
        }
        let len = (n as usize).min(SHM_BYTES);
        Ok(String::from(core::str::from_utf8(&shm.bytes[..len]).unwrap_or("")))
    })
}

pub fn net_dns() -> u32 {
    let req = posix_msg(PosixOp::NetInfo);
    match sys::ipc_call(CAP_POSIX_ENDPOINT, &req) {
        Ok(r) => (r.words[5] >> 32) as u32,
        Err(_) => 0,
    }
}

pub fn net_gateway() -> u32 {
    let req = posix_msg(PosixOp::NetInfo);
    match sys::ipc_call(CAP_POSIX_ENDPOINT, &req) {
        Ok(r) => r.words[5] as u32,
        Err(_) => 0,
    }
}

pub fn net_ping(dst_ip_be: u32, seq: u16) -> bool {
    let mut req = posix_msg(PosixOp::NetPing);
    req.words[0] = dst_ip_be as u64;
    req.words[1] = seq as u64;
    sys::ipc_call(CAP_POSIX_ENDPOINT, &req).is_ok_and(|r| r.words[0] == 1)
}

// Keep the extent of each reservation, including across a partial unmap.
// The allocator appends a guard page. Returning an arbitrary subrange to
// it could put a still-mapped neighbour or the same guard on the free list.
static ANON_MAPS: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

pub fn mmap_anon(pages: usize, perms: VmPerms) -> Result<u64, i32> {
    if pages == 0 {
        return Err(-EINVAL);
    }
    if pages > 65536 {
        return Err(-ENOMEM);
    }
    let mut maps = ANON_MAPS.lock();
    maps.try_reserve(1).map_err(|_| -ENOMEM)?;
    let len = (pages * 4096) as u64;
    let va = heap::reserve_va_range(len);
    if sys::vm_map(CAP_SELF_ASPACE, corgos_abi::cap::CAP_NULL, va, perms, pages as u64).is_err() {
        heap::release_va_range(va, len);
        return Err(-ENOMEM);
    }
    maps.push((va, len));
    Ok(va)
}

pub fn munmap(va: u64, pages: usize) -> i32 {
    let mut maps = ANON_MAPS.lock();
    if sys::vm_unmap(CAP_SELF_ASPACE, va, pages as u64).is_err() {
        return -EINVAL;
    }
    let end = va + pages as u64 * 4096;
    maps.retain(|&(start, len)| {
        if start >= va && start + len <= end {
            heap::release_va_range(start, len);
            false
        } else {
            true
        }
    });
    0
}

pub fn clock_gettime(clk_id: i32) -> Timespec {
    let ns = if clk_id == CLOCK_REALTIME {
        sys::clock_realtime_ns()
    } else {
        sys::clock_ns()
    };
    Timespec {
        tv_sec: (ns / 1_000_000_000) as i64,
        tv_nsec: (ns % 1_000_000_000) as i64,
    }
}

pub fn clock_snapshot() -> corgos_abi::time::RealtimeClockSnapshot {
    sys::clock_realtime_snapshot()
}

pub fn ntp_sync(server: &str) -> Result<corgos_abi::time::RealtimeClockSnapshot, i32> {
    with_shm(|shm| {
        let n = shm.write_path(server);
        let mut req = posix_msg(PosixOp::NtpSync);
        req.words[0] = n as u64;
        req.words[1] = 0;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            Err(rc)
        } else {
            Ok(sys::clock_realtime_snapshot())
        }
    })
}

pub fn jail_create(
    name: &str,
    root_path: &str,
    limits: &corgos_abi::jail::JailRlimits,
) -> Result<u32, i32> {
    with_shm(|shm| {
        let lim_sz = core::mem::size_of::<corgos_abi::jail::JailRlimits>();
        let mut buf = Vec::with_capacity(lim_sz + name.len() + 1 + root_path.len() + 1);
        // SAFETY: `JailRlimits` is `#[repr(C)]` POD with no uninitialized padding.
        let lim_bytes = unsafe {
            core::slice::from_raw_parts(limits as *const corgos_abi::jail::JailRlimits as *const u8, lim_sz)
        };
        buf.extend_from_slice(lim_bytes);
        buf.extend_from_slice(name.as_bytes());
        buf.push(0);
        buf.extend_from_slice(root_path.as_bytes());
        buf.push(0);
        let n = shm.write_bytes(&buf);
        let mut req = posix_msg(PosixOp::JailCreate);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 { Err(rc) } else { Ok(rc as u32) }
    })
}

pub fn jail_set_limits(
    name: &str,
    limits: &corgos_abi::jail::JailRlimits,
) -> Result<u32, i32> {
    with_shm(|shm| {
        let lim_sz = core::mem::size_of::<corgos_abi::jail::JailRlimits>();
        let mut buf = Vec::with_capacity(lim_sz + name.len() + 1);
        // SAFETY: `JailRlimits` is `#[repr(C)]` POD with no uninitialized padding.
        let lim_bytes = unsafe {
            core::slice::from_raw_parts(limits as *const corgos_abi::jail::JailRlimits as *const u8, lim_sz)
        };
        buf.extend_from_slice(lim_bytes);
        buf.extend_from_slice(name.as_bytes());
        buf.push(0);
        let n = shm.write_bytes(&buf);
        let mut req = posix_msg(PosixOp::JailSetLimits);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 { Err(rc) } else { Ok(rc as u32) }
    })
}

pub fn jail_set_filter(
    name: &str,
    policy: &corgos_abi::jail::JailFilterPolicy,
) -> Result<u32, i32> {
    with_shm(|shm| {
        let pol_sz = core::mem::size_of::<corgos_abi::jail::JailFilterPolicy>();
        let mut buf = Vec::with_capacity(pol_sz + name.len() + 1);
        // SAFETY: `JailFilterPolicy` is `#[repr(C)]` POD with no uninitialized padding.
        let pol_bytes = unsafe {
            core::slice::from_raw_parts(
                policy as *const corgos_abi::jail::JailFilterPolicy as *const u8,
                pol_sz,
            )
        };
        buf.extend_from_slice(pol_bytes);
        buf.extend_from_slice(name.as_bytes());
        buf.push(0);
        let n = shm.write_bytes(&buf);
        let mut req = posix_msg(PosixOp::JailSetFilter);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 { Err(rc) } else { Ok(rc as u32) }
    })
}

pub fn jail_get_filter(name: &str) -> Result<corgos_abi::jail::JailFilterPolicy, i32> {
    with_shm(|shm| {
        let n = shm.write_path(name);
        let mut req = posix_msg(PosixOp::JailGetFilter);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            Err(rc)
        } else {
            Ok(shm.read_pod::<corgos_abi::jail::JailFilterPolicy>())
        }
    })
}

pub fn jail_inspect(name: &str) -> Result<String, i32> {
    with_shm(|shm| {
        let mut req = posix_msg(PosixOp::JailInspect);
        req.words[0] = shm.write_path(name) as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let n = rep.words[0] as i64;
        if n < 0 {
            return Err(n as i32);
        }
        let bytes = shm.bytes.get(..n as usize).ok_or(-EIO)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| -EIO)
    })
}

pub fn jail_stat(name: &str) -> Result<corgos_abi::jail::JailInfo, i32> {
    with_shm(|shm| {
        let n = shm.write_path(name);
        let mut req = posix_msg(PosixOp::JailStat);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            Err(rc)
        } else {
            Ok(shm.read_pod::<corgos_abi::jail::JailInfo>())
        }
    })
}

pub fn jail_list() -> Result<Vec<corgos_abi::jail::JailInfo>, i32> {
    with_shm(|shm| {
        let mut req = posix_msg(PosixOp::JailList);
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let cnt = rep.words[0] as i64;
        if cnt < 0 {
            Err(cnt as i32)
        } else {
            Ok(shm.read_pod_vec::<corgos_abi::jail::JailInfo>(cnt as usize))
        }
    })
}

pub fn jail_exec(name: &str, virt_cmd: &str, args: &[&str]) -> i32 {
    let rc = with_shm(|shm| {
        let mut buf = Vec::new();
        buf.extend_from_slice(name.as_bytes());
        buf.push(0);
        buf.extend_from_slice(virt_cmd.as_bytes());
        buf.push(0);
        for a in args {
            buf.extend_from_slice(a.as_bytes());
            buf.push(0);
        }
        let n = shm.write_bytes(&buf);
        let mut req = posix_msg(PosixOp::JailExec);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
    });
    if rc >= 0 {
        sys::thread_exit(0);
    }
    rc
}

pub fn jail_kill(name_or_id: &str, sig: i32) -> i32 {
    with_shm(|shm| {
        let n = shm.write_path(name_or_id);
        let mut req = posix_msg(PosixOp::JailKill);
        req.words[0] = n as u64;
        req.words[1] = sig as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_or(-EIO, |r| r.words[0] as i64 as i32)
    })
}

pub fn net_ctl(cmd: &str) -> Result<String, i32> {
    with_shm(|shm| {
        let n = shm.write_bytes(cmd.as_bytes());
        let mut req = posix_msg(PosixOp::NetCtl);
        req.words[0] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let rv = rep.words[0] as i64;
        if rv < 0 {
            Err(rv as i32)
        } else {
            let len = (rv as usize).min(SHM_BYTES);
            Ok(String::from(core::str::from_utf8(&shm.bytes[..len]).unwrap_or("")))
        }
    })
}

fn sysctl_ipc(subop: u64, payload: &str) -> Result<String, i32> {
    with_shm(|shm| {
        let n = shm.write_bytes(payload.as_bytes());
        let mut req = posix_msg(PosixOp::Sysctl);
        req.words[0] = subop;
        req.words[1] = n as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let rv = rep.words[0] as i64;
        if rv < 0 {
            Err(rv as i32)
        } else {
            let len = (rv as usize).min(SHM_BYTES);
            Ok(String::from(core::str::from_utf8(&shm.bytes[..len]).unwrap_or("")))
        }
    })
}

pub fn sysctl_list() -> Result<String, i32> {
    sysctl_ipc(corgos_abi::sysctl::SYSCTL_OP_LIST, "")
}

pub fn sysctl_get(key: &str) -> Result<String, i32> {
    sysctl_ipc(corgos_abi::sysctl::SYSCTL_OP_GET, key)
}

pub fn sysctl_set(key: &str, value: &str) -> Result<String, i32> {
    let mut expr = String::with_capacity(key.len() + 1 + value.len());
    expr.push_str(key);
    expr.push('=');
    expr.push_str(value);
    sysctl_ipc(corgos_abi::sysctl::SYSCTL_OP_SET, &expr)
}

/// Query effective per-user resource limits for `uid` (non-root may only query own UID).
pub fn get_user_limits(uid: u32) -> Result<corgos_abi::perm::UserResourceLimits, i32> {
    use corgos_abi::perm::{UserResourceLimits, USER_LIMIT_OP_GET};
    with_shm(|shm| {
        let mut req = posix_msg(PosixOp::UserLimits);
        req.words[0] = USER_LIMIT_OP_GET;
        req.words[1] = uid as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 {
            return Err(rc);
        }
        Ok(shm.read_pod::<UserResourceLimits>())
    })
}

/// Update persistent per-user resource limits for `uid` (host root only).
pub fn set_user_limits(
    uid: u32,
    limits: &corgos_abi::perm::UserResourceLimits,
) -> Result<(), i32> {
    use corgos_abi::perm::USER_LIMIT_OP_SET;
    with_shm(|shm| {
        shm.write_pod_slice(core::slice::from_ref(limits));
        let mut req = posix_msg(PosixOp::UserLimits);
        req.words[0] = USER_LIMIT_OP_SET;
        req.words[1] = uid as u64;
        req.caps[0] = shm.cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
        let rc = rep.words[0] as i64 as i32;
        if rc < 0 { Err(rc) } else { Ok(()) }
    })
}

pub fn net_cap_open(
    ring_cap: CapId,
    notif_cap: CapId,
    filter_w0: u64,
    filter_w1: u64,
) -> Result<u32, i32> {
    let mut req = posix_msg(PosixOp::NetCapOpen);
    req.words[0] = filter_w0;
    req.words[1] = filter_w1;
    req.caps[0] = ring_cap;
    req.caps[1] = notif_cap;
    req.cap_count = 2;
    let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
    let rv = rep.words[0] as i64;
    if rv < 0 {
        Err(rv as i32)
    } else {
        Ok(rv as u32)
    }
}

pub fn net_cap_close(cap_id: u32) -> Result<(u64, u64, u64), i32> {
    let mut req = posix_msg(PosixOp::NetCapClose);
    req.words[0] = cap_id as u64;
    let rep = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
    let rv = rep.words[0] as i64;
    if rv < 0 {
        Err(rv as i32)
    } else {
        Ok((rep.words[1], rep.words[2], rep.words[3]))
    }
}

pub fn nanosleep(ns: u64) {
    sys::thread_sleep_ns(ns);
}

/// Request an orderly or forced system power-off/reboot through `posixd` (root only).
///
/// `mode`: `0` = poweroff, `2` = reboot, `3` = reboot saving boot log.
/// `flags`: bitmask of `SYS_SHUTDOWN_FORCE` (`-f`) and `SYS_SHUTDOWN_NOSYNC` (`-n`).
pub fn system_shutdown(mode: u64, flags: u64, delay_ms: u64) -> i32 {
    let mut req = posix_msg(PosixOp::SystemShutdown);
    req.words[0] = mode;
    req.words[1] = flags;
    req.words[2] = delay_ms;
    match sys::ipc_call(CAP_POSIX_ENDPOINT, &req) {
        Ok(rep) => rep.words[0] as i64 as i32,
        Err(_) => -EIO,
    }
}

pub fn read_file_bytes(path: &str) -> Result<Vec<u8>, i32> {
    let fd = open(path, O_RDONLY, 0);
    if fd < 0 {
        return Err(fd);
    }
    let mut out = Vec::new();
    let mut buf = vec![0u8; 32768];
    loop {
        let n = read(fd, &mut buf);
        if n < 0 {
            close(fd);
            return Err(n as i32);
        }
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    close(fd);
    Ok(out)
}

pub fn read_file_to_string(path: &str) -> Result<String, i32> {
    let out = read_file_bytes(path)?;
    String::from_utf8(out).map_err(|_| -EINVAL)
}

pub struct StdoutWriter;

impl Write for StdoutWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write(1, s.as_bytes());
        Ok(())
    }
}

pub fn _print(args: fmt::Arguments<'_>) {
    let _ = StdoutWriter.write_fmt(args);
}

#[macro_export]
macro_rules! pprint {
    ($($arg:tt)*) => ($crate::_print(format_args!($($arg)*)));
}

#[macro_export]
macro_rules! pprintln {
    () => ($crate::pprint!("\n"));
    ($($arg:tt)*) => ($crate::pprint!("{}\n", format_args!($($arg)*)));
}
