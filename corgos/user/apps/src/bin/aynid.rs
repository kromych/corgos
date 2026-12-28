//! AllYouNeedIsDoom (`/bin/aynid`) for CorgOS.
//!
//! Renders the vendored `#![no_std]` Rust Doom engine directly into a Wayland
//! `wl_shm` XRGB8888 surface served by `gfxd` (`CAP_GFX_ENDPOINT`), streams
//! 22,050 Hz 16-bit stereo SFX + OPL/GENMIDI music to `audiod`
//! (`CAP_AUDIO_ENDPOINT`, defaulting to 10% master volume), and reads keyboard
//! and mouse events from `gfxd` (`WL_OP_POLL_EVENT`).
//!
//! Usage:
//!   aynid [doom options...]          Run interactively (auto-detects IWAD in /usr/share/doom)
//!   aynid --bench [N] [options...]   Uncapped N-frame benchmark (default 150) with per-stage timing
//!   aynid -classic                   Run in original 320x200 mode
//!   aynid -render-scale 1|2|4        Set software render scale (F11 cycles live)
//!   aynid -art-scale 1|2|4|8         Set Scale2x/MMPX art upscale factor (F12 cycles live)
//!   aynid -iwad <path>               Explicit IWAD path
//!   aynid -nosound                   Disable audio output

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::{CStr, c_char, c_int, c_long, c_void};
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};
use corgos_abi::cap::{CapId, CAP_AUDIO_ENDPOINT, CAP_GFX_ENDPOINT, CAP_SELF_ASPACE};
use corgos_abi::input::{
    InputEvent, INPUT_DISPLAY_CHANGED, INPUT_KEY, INPUT_MOUSE_MOVE, INPUT_MOUSE_SCROLL, KEY_BS,
    KEY_DELETE, KEY_DOWN, KEY_END, KEY_ENTER, KEY_ESC, KEY_F1, KEY_F10, KEY_F11, KEY_F12, KEY_F2,
    KEY_F3, KEY_F4, KEY_F5, KEY_F6, KEY_F7, KEY_F8, KEY_F9, KEY_HOME, KEY_INSERT, KEY_KP_0,
    KEY_KP_9, KEY_KP_ADD, KEY_KP_DECIMAL, KEY_KP_DIVIDE, KEY_KP_ENTER, KEY_KP_MULTIPLY,
    KEY_KP_SUBTRACT, KEY_LALT, KEY_LCTRL, KEY_LEFT, KEY_LSHIFT, KEY_MOD_ALT, KEY_MOD_CTRL,
    KEY_MOD_SHIFT, KEY_PAUSE, KEY_PGDN, KEY_PGUP, KEY_RALT, KEY_RCTRL, KEY_RIGHT, KEY_RSHIFT,
    KEY_TAB, KEY_UP, MOUSE_BTN_LEFT, MOUSE_BTN_RIGHT,
};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::{
    EINVAL, EIO, EISDIR, ENOMEM, O_APPEND, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY,
    PollFd, POLLIN, SEEK_CUR, SEEK_END, SEEK_SET, S_IFDIR, S_IFMT,
};
use corgos_abi::vm::VmPerms;
use corgos_audio::protocol::{
    AudioInfo, AUDIO_OP_GET_INFO, AUDIO_OP_GET_QUEUED, AUDIO_OP_WRITE_PCM,
};
use corgos_gfx::blit::Rect;
use corgos_gfx::png::encode_argb_png;
use corgos_gfx::wayland::{
    WlDisplayInfo, WL_OP_COMMIT_SURFACE, WL_OP_CREATE_SURFACE, WL_OP_DESTROY_SURFACE,
    WL_OP_GET_DISPLAY_INFO, WL_OP_POLL_EVENT, WL_SURFACE_FLAG_OPAQUE,
};
use libcorgo::{heap, sys};
use libposix::{self as posix, pprintln};

// ============================================================================
// Single-threaded host state container (`aynid` is single-threaded)
// ============================================================================

struct SyncCell<T>(UnsafeCell<T>);
// SAFETY: `/bin/aynid` executes exclusively on its single main thread; no secondary
// threads are spawned and all C ABI callbacks execute synchronously on that thread.
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }

    #[inline]
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: Single-threaded process and non-reentrant leaf accessors.
        let r = unsafe { &mut *self.0.get() };
        f(r)
    }
}

static LAST_ERRNO: AtomicI32 = AtomicI32::new(0);

// ============================================================================
// Buffered POSIX `FILE` implementation (256 KiB read cache for fast WAD I/O)
// ============================================================================

const FILE_READ_BUF: usize = 256 * 1024;
const FILE_WRITE_BUF: usize = 16 * 1024;

struct CorgosFile {
    fd: i32,
    writable: bool,
    pos: u64,
    size: u64,
    error: bool,
    rbuf_off: u64,
    rbuf_len: usize,
    rbuf: Vec<u8>,
    wbuf: Vec<u8>,
}

impl CorgosFile {
    fn open(path: &str, mode: &str) -> Option<Box<Self>> {
        let mut flags = if mode.contains('+') {
            O_RDWR
        } else if mode.contains('w') || mode.contains('a') {
            O_WRONLY
        } else {
            O_RDONLY
        };
        let writable = flags != O_RDONLY;
        if mode.contains('w') {
            flags |= O_CREAT | O_TRUNC;
        } else if mode.contains('a') {
            flags |= O_CREAT | O_APPEND;
        }

        if let Ok(st) = posix::stat(path) {
            if (st.st_mode & S_IFMT) == S_IFDIR {
                LAST_ERRNO.store(EISDIR, Ordering::Relaxed);
                return None;
            }
        }

        let fd = posix::open(path, flags, 0o644);
        if fd < 0 {
            LAST_ERRNO.store(-fd, Ordering::Relaxed);
            return None;
        }
        LAST_ERRNO.store(0, Ordering::Relaxed);

        let size = posix::stat(path).map_or(0, |st| st.st_size.max(0) as u64);
        let pos = if mode.contains('a') { size } else { 0 };
        Some(Box::new(Self {
            fd,
            writable,
            pos,
            size,
            error: false,
            rbuf_off: 0,
            rbuf_len: 0,
            rbuf: Vec::new(),
            wbuf: Vec::new(),
        }))
    }

    fn flush_write(&mut self) -> bool {
        if self.wbuf.is_empty() {
            return true;
        }
        let n = posix::write(self.fd, &self.wbuf);
        if n < 0 || (n as usize) != self.wbuf.len() {
            self.error = true;
            self.wbuf.clear();
            return false;
        }
        self.wbuf.clear();
        true
    }

    fn read_bytes(&mut self, dst: &mut [u8]) -> usize {
        if dst.is_empty() {
            return 0;
        }
        if self.writable && !self.wbuf.is_empty() {
            let _ = self.flush_write();
        }
        let mut done = 0usize;
        while done < dst.len() {
            // Serve from the 256 KiB read-ahead window when possible.
            if self.rbuf_len > 0
                && self.pos >= self.rbuf_off
                && self.pos < self.rbuf_off + self.rbuf_len as u64
            {
                let rel = (self.pos - self.rbuf_off) as usize;
                let avail = self.rbuf_len - rel;
                let take = avail.min(dst.len() - done);
                dst[done..done + take].copy_from_slice(&self.rbuf[rel..rel + take]);
                self.pos += take as u64;
                done += take;
                continue;
            }

            // Large uncached reads bypass the small-window copy.
            if !self.writable && dst.len() - done >= FILE_READ_BUF {
                let _ = posix::lseek(self.fd, self.pos as i64, SEEK_SET);
                let got = posix::read(self.fd, &mut dst[done..]);
                if got <= 0 {
                    if got < 0 {
                        self.error = true;
                    }
                    break;
                }
                self.pos += got as u64;
                done += got as usize;
                continue;
            }

            // Refill the 256 KiB read cache at `self.pos`.
            if self.rbuf.is_empty() {
                self.rbuf = vec![0u8; FILE_READ_BUF];
            }
            let _ = posix::lseek(self.fd, self.pos as i64, SEEK_SET);
            let got = posix::read(self.fd, &mut self.rbuf);
            if got <= 0 {
                if got < 0 {
                    self.error = true;
                }
                self.rbuf_len = 0;
                break;
            }
            self.rbuf_off = self.pos;
            self.rbuf_len = got as usize;
        }
        done
    }

    fn write_bytes(&mut self, src: &[u8]) -> usize {
        if src.is_empty() {
            return 0;
        }
        self.rbuf_len = 0;
        if self.wbuf.len() + src.len() > FILE_WRITE_BUF {
            if !self.flush_write() {
                return 0;
            }
            if src.len() >= FILE_WRITE_BUF {
                let n = posix::write(self.fd, src);
                if n < 0 || (n as usize) != src.len() {
                    self.error = true;
                    return 0;
                }
                self.pos += src.len() as u64;
                if self.pos > self.size {
                    self.size = self.pos;
                }
                return src.len();
            }
        }
        self.wbuf.extend_from_slice(src);
        self.pos += src.len() as u64;
        if self.pos > self.size {
            self.size = self.pos;
        }
        src.len()
    }

    fn seek(&mut self, offset: i64, origin: i32) -> i32 {
        if !self.wbuf.is_empty() && !self.flush_write() {
            return -1;
        }
        let target: i64 = match origin {
            SEEK_SET => offset,
            SEEK_CUR => (self.pos as i64).saturating_add(offset),
            SEEK_END => {
                if self.writable {
                    let cur = posix::lseek(self.fd, 0, SEEK_END);
                    if cur < 0 {
                        return -1;
                    }
                    self.size = cur as u64;
                }
                (self.size as i64).saturating_add(offset)
            }
            _ => return -1,
        };
        if target < 0 {
            return -1;
        }
        self.pos = target as u64;
        if self.writable {
            let rc = posix::lseek(self.fd, target, SEEK_SET);
            if rc < 0 {
                return -1;
            }
        }
        0
    }
}

// ============================================================================
// POSIX C ABI hooks consumed by `aynid_engine`
// ============================================================================

fn cstr_to_str<'a>(p: *const c_char) -> &'a str {
    if p.is_null() {
        return "";
    }
    // SAFETY: Caller passes a valid NUL-terminated C string from `aynid_engine`.
    unsafe { CStr::from_ptr(p).to_str().unwrap_or("") }
}

/// # Safety
/// `data` must point to at least `len` readable bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn aynid_write(fd: i32, data: *const u8, len: usize) -> isize {
    if data.is_null() || len == 0 {
        return 0;
    }
    // SAFETY: `data` points to `len` readable bytes provided by `corgos_platform`.
    let slice = unsafe { core::slice::from_raw_parts(data, len) };
    posix::write(fd, slice)
}

/// # Safety
/// `data` must point to at least `len` readable bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn write(fd: i32, data: *const u8, len: usize) -> isize {
    // SAFETY: Same contract as `aynid_write`.
    unsafe { aynid_write(fd, data, len) }
}

#[no_mangle]
pub extern "C" fn aynid_rename(old: *const c_char, new: *const c_char) -> i32 {
    let rc = posix::rename(cstr_to_str(old), cstr_to_str(new));
    if rc < 0 {
        LAST_ERRNO.store(-rc, Ordering::Relaxed);
        -1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn aynid_getpid() -> u32 {
    posix::getpid()
}

#[no_mangle]
pub extern "C" fn aynid_errno_is_dir() -> i32 {
    i32::from(LAST_ERRNO.load(Ordering::Relaxed) == EISDIR)
}

#[no_mangle]
pub extern "C" fn DoomMkdir(path: *const c_char, mode: i32) {
    let _ = posix::mkdir(cstr_to_str(path), mode as u32);
}

#[no_mangle]
pub extern "C" fn remove(path: *const c_char) -> i32 {
    let rc = posix::unlink(cstr_to_str(path));
    if rc < 0 { -1 } else { 0 }
}

#[no_mangle]
pub extern "C" fn fopen(path: *const c_char, mode: *const c_char) -> *mut c_void {
    match CorgosFile::open(cstr_to_str(path), cstr_to_str(mode)) {
        Some(f) => Box::into_raw(f).cast(),
        None => ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn fread(
    dst: *mut c_void,
    width: usize,
    count: usize,
    file: *mut c_void,
) -> usize {
    if dst.is_null() || file.is_null() || width == 0 || count == 0 {
        return 0;
    }
    let Some(total) = width.checked_mul(count) else {
        return 0;
    };
    // SAFETY: `file` was allocated by `fopen` via `Box::into_raw`, and `dst` holds `total` writable bytes.
    let f = unsafe { &mut *file.cast::<CorgosFile>() };
    // SAFETY: Caller guarantees `dst` is valid for `total` bytes.
    let buf = unsafe { core::slice::from_raw_parts_mut(dst.cast::<u8>(), total) };
    f.read_bytes(buf) / width
}

#[no_mangle]
pub extern "C" fn fwrite(
    src: *const c_void,
    width: usize,
    count: usize,
    file: *mut c_void,
) -> usize {
    if src.is_null() || file.is_null() || width == 0 || count == 0 {
        return 0;
    }
    let Some(total) = width.checked_mul(count) else {
        return 0;
    };
    // SAFETY: `file` was allocated by `fopen` via `Box::into_raw`.
    let f = unsafe { &mut *file.cast::<CorgosFile>() };
    // SAFETY: Caller guarantees `src` is readable for `total` bytes.
    let buf = unsafe { core::slice::from_raw_parts(src.cast::<u8>(), total) };
    f.write_bytes(buf) / width
}

/// # Safety
/// `file` must be a valid handle returned by `fopen` or null.
#[no_mangle]
pub unsafe extern "C" fn fseek(file: *mut c_void, offset: c_long, origin: c_int) -> c_int {
    if file.is_null() {
        return -1;
    }
    // SAFETY: `file` was allocated by `fopen` via `Box::into_raw`.
    let f = unsafe { &mut *file.cast::<CorgosFile>() };
    f.seek(offset, origin)
}

#[no_mangle]
pub extern "C" fn ftell(file: *mut c_void) -> c_long {
    if file.is_null() {
        return -1;
    }
    // SAFETY: `file` was allocated by `fopen` via `Box::into_raw`.
    let f = unsafe { &*file.cast::<CorgosFile>() };
    f.pos as c_long
}

#[no_mangle]
pub extern "C" fn aynid_ferror(file: *mut c_void) -> c_int {
    if file.is_null() {
        return 1;
    }
    // SAFETY: `file` was allocated by `fopen` via `Box::into_raw`.
    let f = unsafe { &*file.cast::<CorgosFile>() };
    i32::from(f.error)
}

#[no_mangle]
pub extern "C" fn aynid_fflush(file: *mut c_void) -> c_int {
    if file.is_null() {
        return 0;
    }
    // SAFETY: `file` was allocated by `fopen` via `Box::into_raw`.
    let f = unsafe { &mut *file.cast::<CorgosFile>() };
    if f.flush_write() { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn fclose(file: *mut c_void) -> c_int {
    if file.is_null() {
        return 0;
    }
    // SAFETY: `file` was allocated by `fopen` via `Box::into_raw` and is closed once.
    let mut f = unsafe { Box::from_raw(file.cast::<CorgosFile>()) };
    let ok = f.flush_write();
    let rc = posix::close(f.fd);
    if ok && rc == 0 { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn exit(code: i32) -> ! {
    aynid_host_shutdown();
    posix::exit(code)
}

fn map_shm(pages: usize) -> Option<(CapId, u64)> {
    let (cap, _) = sys::frame_alloc(pages).ok()?;
    let bytes = pages as u64 * 4096;
    let va = heap::reserve_va_range(bytes);
    if sys::vm_map(
        CAP_SELF_ASPACE,
        cap,
        va,
        VmPerms::READ | VmPerms::WRITE | VmPerms::SHARED,
        pages as u64,
    )
    .is_err()
    {
        heap::release_va_range(va, bytes);
        let _ = sys::cap_delete(cap);
        return None;
    }
    Some((cap, va))
}

fn release_shm(cap: CapId, va: u64, pages: u64) {
    if sys::vm_unmap(CAP_SELF_ASPACE, va, pages).is_ok() {
        heap::release_va_range(va, pages * 4096);
    }
    let _ = sys::cap_delete(cap);
}

// ============================================================================
// Intel HDA audio stream bridge (`CAP_AUDIO_ENDPOINT`, 10% boot volume)
// ============================================================================

#[repr(C)]
pub struct AudioStream {
    buffer: *mut c_void,
    processor: *mut c_void,
    rate: u32,
    bits: u32,
    channels: u32,
}

struct AudioHost {
    input: u64,
    ready: bool,
    stream_open: bool,
    rate: u32,
    channels: u32,
    shm_cap: CapId,
    shm_va: u64,
    shm_pages: u64,
    chunks_sent: u64,
    audio_ns: u64,
}

static AUDIO: SyncCell<AudioHost> = SyncCell::new(AudioHost {
    input: 0,
    ready: false,
    stream_open: false,
    rate: 22_050,
    channels: 2,
    shm_cap: 0,
    shm_va: 0,
    shm_pages: 0,
    chunks_sent: 0,
    audio_ns: 0,
});

fn query_audio_info() -> Option<AudioInfo> {
    let req = IpcMsg {
        tag: AUDIO_OP_GET_INFO,
        ..IpcMsg::default()
    };
    let rep = sys::ipc_call(CAP_AUDIO_ENDPOINT, &req).ok()?;
    Some(AudioInfo::unpack_words(rep.words))
}

#[no_mangle]
pub extern "C" fn InitAudioDevice() {
    AUDIO.with(|a| {
        if a.ready {
            return;
        }
        let input = u64::from(posix::getpid());
        if input == 0 || query_audio_info().is_none() {
            return;
        }
        // Pre-map 2 shared pages (8 KiB) for zero-allocation 1024-frame PCM submissions.
        let pages = 2usize;
        let Some((cap, va)) = map_shm(pages) else {
            return;
        };
        a.input = input;
        a.shm_cap = cap;
        a.shm_va = va;
        a.shm_pages = pages as u64;
        a.ready = true;
    });
}

#[no_mangle]
pub extern "C" fn IsAudioDeviceReady() -> bool {
    AUDIO.with(|a| a.ready)
}

#[no_mangle]
pub extern "C" fn CloseAudioDevice() {
    AUDIO.with(|a| {
        if a.shm_cap != 0 {
            release_shm(a.shm_cap, a.shm_va, a.shm_pages);
            a.shm_cap = 0;
            a.shm_va = 0;
            a.shm_pages = 0;
        }
        a.stream_open = false;
        a.ready = false;
    });
}

#[no_mangle]
pub extern "C" fn SetAudioStreamBufferSizeDefault(_size: i32) {}

/// # Safety
/// `stream` must be null or point to a writable `AudioStream`.
#[no_mangle]
pub unsafe extern "C" fn rlLoadStream(
    stream: *mut AudioStream,
    rate: u32,
    bits: u32,
    channels: u32,
) {
    AUDIO.with(|a| {
        if !a.ready || stream.is_null() {
            return;
        }
        a.rate = rate.max(8_000);
        a.channels = channels.clamp(1, 2);
        a.stream_open = true;
        // SAFETY: `stream` is a valid non-null pointer owned by `desktop::audio`.
        unsafe {
            (*stream).buffer = ptr::dangling_mut::<c_void>();
            (*stream).processor = ptr::null_mut();
            (*stream).rate = a.rate;
            (*stream).bits = bits;
            (*stream).channels = a.channels;
        }
    });
}

#[no_mangle]
pub extern "C" fn rlStreamReady(stream: *const AudioStream) -> i32 {
    if stream.is_null() {
        return 0;
    }
    AUDIO.with(|a| i32::from(a.ready && a.stream_open))
}

#[no_mangle]
pub extern "C" fn rlStreamProcessed(_stream: *const AudioStream) -> i32 {
    AUDIO.with(|a| {
        if !a.ready || !a.stream_open {
            return 0;
        }
        let t0 = sys::clock_ns();
        let req = IpcMsg {
            tag: AUDIO_OP_GET_QUEUED,
            words: [0, 0, 0, 0, 0, a.input],
            ..IpcMsg::default()
        };
        let ready = sys::ipc_call(CAP_AUDIO_ENDPOINT, &req)
            .is_ok_and(|r| r.words[0] < 4800 && r.words[1] != 0);
        a.audio_ns += sys::clock_ns().saturating_sub(t0);
        // Keep ~100 ms (~4800 frames @ 48 kHz) buffered in `audiod` for glitch-free playback.
        i32::from(ready)
    })
}

#[no_mangle]
pub extern "C" fn rlStartStream(_stream: *const AudioStream) {}

#[no_mangle]
pub extern "C" fn rlSubmitStream(
    _stream: *const AudioStream,
    data: *const i16,
    frames: i32,
) {
    if data.is_null() || frames <= 0 {
        return;
    }
    AUDIO.with(|a| {
        if !a.ready || !a.stream_open || a.shm_cap == 0 {
            return;
        }
        let t0 = sys::clock_ns();
        let bytes = (frames as usize)
            .saturating_mul(a.channels as usize)
            .saturating_mul(2)
            .min((a.shm_pages as usize) * 4096);
        // SAFETY: `data` holds `bytes` readable PCM bytes and `a.shm_va` maps `a.shm_pages * 4096` writable bytes.
        unsafe {
            ptr::copy_nonoverlapping(data.cast::<u8>(), a.shm_va as *mut u8, bytes);
        }
        let mut req = IpcMsg {
            tag: AUDIO_OP_WRITE_PCM,
            words: [0, 0, 0, 0, 0, a.input],
            ..IpcMsg::default()
        };
        req.words[0] = bytes as u64;
        req.words[1] = a.rate as u64;
        req.words[2] = a.channels as u64;
        req.caps[0] = a.shm_cap;
        req.cap_count = 1;
        if sys::ipc_call(CAP_AUDIO_ENDPOINT, &req).is_ok_and(|r| r.words[0] == bytes as u64) {
            a.chunks_sent += 1;
        }
        a.audio_ns += sys::clock_ns().saturating_sub(t0);
    });
}

/// # Safety
/// `stream` must be null or point to a writable `AudioStream`.
#[no_mangle]
pub unsafe extern "C" fn rlReleaseStream(stream: *mut AudioStream) {
    AUDIO.with(|a| a.stream_open = false);
    if !stream.is_null() {
        // SAFETY: `stream` is a valid mutable pointer owned by `desktop::audio`.
        unsafe {
            (*stream).buffer = ptr::null_mut();
        }
    }
}

// ============================================================================
// Graphics (`gfxd` Wayland `wl_shm`) + Input (`wl_seat` + serial) + Benchmark
// ============================================================================

struct WlSurface {
    id: u32,
    shm_cap: CapId,
    va: u64,
    pages: u64,
    w: u32,
    h: u32,
}

struct HostState {
    bench_frames: Option<u32>,
    bench_clock_tics: u64,
    bench_start_ns: u64,
    last_frame_end_ns: u64,
    frames_drawn: u32,
    doom_ns: u64,
    present_ns: u64,
    gfxd_ns: u64,
    start_ns: u64,
    should_quit: bool,
    shutdown_done: bool,
    surface: Option<WlSurface>,
    fallback_fb: Vec<u32>,
    fallback_w: u32,
    fallback_h: u32,
    screenshot_path: Option<String>,
    key_queue: VecDeque<(i32, u8, i32)>,
    last_letter: i32,
    last_mods: u8,
    last_cursor: Option<(i16, i16)>,
    stdin_tty: bool,
}

static HOST: SyncCell<HostState> = SyncCell::new(HostState {
    bench_frames: None,
    bench_clock_tics: 35_000,
    bench_start_ns: 0,
    last_frame_end_ns: 0,
    frames_drawn: 0,
    doom_ns: 0,
    present_ns: 0,
    gfxd_ns: 0,
    start_ns: 0,
    should_quit: false,
    shutdown_done: false,
    surface: None,
    fallback_fb: Vec::new(),
    fallback_w: 640,
    fallback_h: 400,
    screenshot_path: None,
    key_queue: VecDeque::new(),
    last_letter: -1,
    last_mods: 0,
    last_cursor: None,
    stdin_tty: false,
});

fn query_display_info() -> Option<WlDisplayInfo> {
    let req = IpcMsg {
        tag: WL_OP_GET_DISPLAY_INFO,
        ..IpcMsg::default()
    };
    let rep = sys::ipc_call(CAP_GFX_ENDPOINT, &req).ok()?;
    WlDisplayInfo::from_reply([rep.words[0], rep.words[1], rep.words[2], rep.words[3]])
}

fn choose_surface_size(info: WlDisplayInfo) -> (u32, u32) {
    let lw = info.logical_w;
    let lh = info.logical_h;
    if !aynid_engine::art::is_enabled() {
        // Classic 320x200 mode: exact integer multiple fitting display.
        if lw >= 1280 && lh >= 800 {
            return (1280, 800);
        }
        if lw >= 960 && lh >= 600 {
            return (960, 600);
        }
        if lw >= 640 && lh >= 400 {
            return (640, 400);
        }
        return (lw.min(640), lh.min(400));
    }
    // Native 1280x800 fast path when the display fits it directly (1920x1200, 2560x1440, etc.).
    if lw >= 1280 && lh >= 800 {
        return (1280, 800);
    }
    // Fit exact 4:3 box (e.g. 960x720 on GPD MicroPC 1280x720, 1024x768 on QEMU 1024x768).
    let by_h_w = (lh * 4) / 3;
    if by_h_w <= lw {
        (by_h_w & !3, lh & !3)
    } else {
        let by_w_h = (lw * 3) / 4;
        (lw & !3, by_w_h & !3)
    }
}

fn create_wl_surface() -> Result<WlSurface, i32> {
    let info = query_display_info().ok_or(-EIO)?;
    let (w, h) = choose_surface_size(info);
    if w == 0 || h == 0 {
        return Err(-EINVAL);
    }
    let bytes = (w as usize).saturating_mul(h as usize).saturating_mul(4);
    let pages = bytes.div_ceil(4096);
    let (shm_cap, va) = map_shm(pages).ok_or(-ENOMEM)?;

    // New surfaces are raised on creation. Center this one in the same request.
    let cx = info.logical_w.saturating_sub(w) / 2;
    let cy = info.logical_h.saturating_sub(h) / 2;
    let mut req = IpcMsg {
        tag: WL_OP_CREATE_SURFACE,
        ..IpcMsg::default()
    };
    req.words[0] = (w as u64) | ((h as u64) << 32);
    req.words[1] = (cx as u64) | ((cy as u64) << 32);
    req.words[2] = WL_SURFACE_FLAG_OPAQUE as u64;
    req.caps[0] = shm_cap;
    req.cap_count = 1;
    let id = sys::ipc_call(CAP_GFX_ENDPOINT, &req).map_or(0, |rep| rep.words[0]);
    if id == 0 || id > u64::from(u32::MAX) {
        release_shm(shm_cap, va, pages as u64);
        return Err(-EIO);
    }

    Ok(WlSurface {
        id: id as u32,
        shm_cap,
        va,
        pages: pages as u64,
        w,
        h,
    })
}

fn destroy_wl_surface(surf: WlSurface) {
    let mut req = IpcMsg {
        tag: WL_OP_DESTROY_SURFACE,
        ..IpcMsg::default()
    };
    req.words[0] = surf.id as u64;
    let _ = sys::ipc_call(CAP_GFX_ENDPOINT, &req);
    release_shm(surf.shm_cap, surf.va, surf.pages);
}

fn commit_wl_surface(surf: &WlSurface) -> bool {
    let damage = Rect::new(0, 0, surf.w as i32, surf.h as i32);
    let mut req = IpcMsg {
        tag: WL_OP_COMMIT_SURFACE,
        ..IpcMsg::default()
    };
    req.words[0] = surf.id as u64;
    req.words[1] = ((damage.x as u32) as u64) | (((damage.y as u32) as u64) << 32);
    req.words[2] = ((damage.w as u32) as u64) | (((damage.h as u32) as u64) << 32);
    sys::ipc_call(CAP_GFX_ENDPOINT, &req).is_ok_and(|rep| (rep.words[0] as i64) >= 0)
}

fn unshift_gameplay_ascii(ch: u8) -> u8 {
    match ch {
        b'!' => b'1',
        b'@' => b'2',
        b'#' => b'3',
        b'$' => b'4',
        b'%' => b'5',
        b'^' => b'6',
        b'&' => b'7',
        b'*' => b'8',
        b'(' => b'9',
        b')' => b'0',
        b'_' => b'-',
        b'+' => b'=',
        b'<' => b',',
        b'>' => b'.',
        _ => ch,
    }
}

fn map_corgos_key_to_doom(ev: InputEvent, gameplay: bool) -> (u8, i32) {
    let asc = ev.ascii();
    let lower = asc.to_ascii_lowercase();
    let base_asc = if gameplay {
        unshift_gameplay_ascii(lower)
    } else {
        lower
    };
    let raylib_equiv: Option<usize> = match ev.code {
        KEY_ESC => Some(256),
        KEY_ENTER | KEY_KP_ENTER => Some(257),
        KEY_TAB => Some(258),
        KEY_BS => Some(259),
        KEY_INSERT => Some(260),
        KEY_DELETE => Some(261),
        KEY_RIGHT => Some(262),
        KEY_LEFT => Some(263),
        KEY_DOWN => Some(264),
        KEY_UP => Some(265),
        KEY_PGUP => Some(266),
        KEY_PGDN => Some(267),
        KEY_HOME => Some(268),
        KEY_END => Some(269),
        KEY_PAUSE => Some(284),
        KEY_F1 => Some(290),
        KEY_F2 => Some(291),
        KEY_F3 => Some(292),
        KEY_F4 => Some(293),
        KEY_F5 => Some(294),
        KEY_F6 => Some(295),
        KEY_F7 => Some(296),
        KEY_F8 => Some(297),
        KEY_F9 => Some(298),
        KEY_F10 => Some(299),
        KEY_F11 => Some(300),
        KEY_F12 => Some(301),
        KEY_LSHIFT => Some(340),
        KEY_LCTRL => Some(341),
        KEY_LALT => Some(342),
        KEY_RSHIFT => Some(344),
        KEY_RCTRL => Some(345),
        KEY_RALT => Some(346),
        _ if base_asc.is_ascii_lowercase() => Some(usize::from(base_asc.to_ascii_uppercase())),
        _ if base_asc == b' ' => Some(32),
        _ => None,
    };

    if gameplay {
        if let Some(rk) = raylib_equiv {
            if let Some(bound) = aynid_engine::desktop::binding_for_raylib_key(rk) {
                let letter = if lower.is_ascii_alphabetic() {
                    i32::from(lower)
                } else {
                    -1
                };
                return (bound, letter);
            }
        }
    }

    let code = match ev.code {
        KEY_ESC => 27,
        KEY_ENTER | KEY_KP_ENTER => 13,
        KEY_TAB => 9,
        KEY_BS => 127,
        KEY_RIGHT => 0xAE,
        KEY_LEFT => 0xAC,
        KEY_DOWN => 0xAF,
        KEY_UP => 0xAD,
        KEY_HOME => 0xC7,
        KEY_PGUP => 0xC9,
        KEY_END => 0xCF,
        KEY_PGDN => 0xD1,
        KEY_INSERT => 0xD2,
        KEY_DELETE => 0xD3,
        KEY_PAUSE => 0xFF,
        KEY_LCTRL | KEY_RCTRL => 0xA3,   // KEY_FIRE
        KEY_LSHIFT | KEY_RSHIFT => 0xB6, // KEY_RSHIFT (Run)
        KEY_LALT | KEY_RALT => 0xB8,     // KEY_RALT (Strafe)
        KEY_F1 => 0xBB,
        KEY_F2 => 0xBC,
        KEY_F3 => 0xBD,
        KEY_F4 => 0xBE,
        KEY_F5 => 0xBF,
        KEY_F6 => 0xC0,
        KEY_F7 => 0xC1,
        KEY_F8 => 0xC2,
        KEY_F9 => 0xC3,
        KEY_F10 => 0xC4,
        KEY_F11 => 0xD7,
        KEY_F12 => 0xD8,
        KEY_KP_ADD => b'=',
        KEY_KP_SUBTRACT => b'-',
        KEY_KP_DIVIDE => b'/',
        KEY_KP_MULTIPLY => b'*',
        KEY_KP_DECIMAL => b'.',
        KEY_KP_0..=KEY_KP_9 => b'0' + (ev.code - KEY_KP_0) as u8,
        _ if base_asc == b' ' && gameplay => 0xA2, // KEY_USE
        _ if (0x20..=0x7E).contains(&base_asc) => base_asc,
        _ => 0,
    };
    let letter = if lower.is_ascii_alphabetic() {
        i32::from(lower)
    } else {
        -1
    };
    (code, letter)
}

fn poll_host_input(h: &mut HostState) {
    let gameplay = aynid_engine::desktop::is_mouse_grabbed();

    // 1. Drain Wayland `wl_seat` events from `gfxd`.
    if h.surface.is_some() {
        for _ in 0..32 {
            let Some(surface) = h.surface.as_ref() else { break };
            let mut req = IpcMsg {
                tag: WL_OP_POLL_EVENT,
                ..IpcMsg::default()
            };
            req.words[0] = surface.id as u64;
            let Ok(rep) = sys::ipc_call(CAP_GFX_ENDPOINT, &req) else {
                h.should_quit = true;
                return;
            };
            if (rep.words[0] as i64) < 0 {
                h.should_quit = true;
                return;
            }
            if rep.words[0] == 0 {
                break;
            }
            let ev = InputEvent::from_u64s(rep.words[1], rep.words[2]);
            match ev.kind {
                INPUT_DISPLAY_CHANGED => {
                    // Keep the seat and the old mapping until the new surface is ready.
                    let Ok(new_surface) = create_wl_surface() else {
                        h.should_quit = true;
                        return;
                    };
                    if let Some(old) = h.surface.replace(new_surface) {
                        destroy_wl_surface(old);
                    }
                }
                INPUT_KEY => {
                    let pressed = ev.is_pressed();
                    // Quit on Alt+F4 or Ctrl+Shift+Q (avoid plain Ctrl+Q/Ctrl+C so holding
                    // Ctrl to fire while moving with WASD cannot exit the game accidentally).
                    if pressed
                        && ((ev.alt() && ev.code == KEY_F4)
                            || (ev.ctrl() && ev.shift() && ev.ascii().eq_ignore_ascii_case(&b'q')))
                    {
                        h.should_quit = true;
                        return;
                    }
                    // Track modifier bitmap so non-standalone fallback events stay synchronized,
                    // while standalone `KEY_LCTRL`/`KEY_LSHIFT`/`KEY_LALT` map directly below.
                    let mods = ev.flags & (KEY_MOD_CTRL | KEY_MOD_SHIFT | KEY_MOD_ALT);
                    let is_direct_mod = matches!(
                        ev.code,
                        KEY_LCTRL
                            | KEY_RCTRL
                            | KEY_LSHIFT
                            | KEY_RSHIFT
                            | KEY_LALT
                            | KEY_RALT
                    );
                    if !is_direct_mod {
                        let diff = mods ^ h.last_mods;
                        if (diff & KEY_MOD_CTRL) != 0 {
                            h.key_queue
                                .push_back((i32::from((mods & KEY_MOD_CTRL) != 0), 0xA3, -1));
                        }
                        if (diff & KEY_MOD_SHIFT) != 0 {
                            h.key_queue
                                .push_back((i32::from((mods & KEY_MOD_SHIFT) != 0), 0xB6, -1));
                        }
                        if (diff & KEY_MOD_ALT) != 0 {
                            h.key_queue
                                .push_back((i32::from((mods & KEY_MOD_ALT) != 0), 0xB8, -1));
                        }
                    }
                    h.last_mods = mods;

                    let (code, letter) = map_corgos_key_to_doom(ev, gameplay);
                    if code != 0 {
                        h.key_queue.push_back((i32::from(pressed), code, letter));
                    }
                }
                INPUT_MOUSE_MOVE => {
                    let dx = match h.last_cursor {
                        Some((px, _)) => (ev.dx as i32) - (px as i32),
                        None => 0,
                    };
                    h.last_cursor = Some((ev.dx, ev.dy));
                    let btns = i32::from((ev.flags & MOUSE_BTN_LEFT) != 0)
                        | (i32::from((ev.flags & MOUSE_BTN_RIGHT) != 0) << 1);
                    // SAFETY: Called synchronously on the main Doom thread inside `DG_DrawFrame`.
                    unsafe {
                        aynid_engine::desktop::post_mouse_event(btns, dx.saturating_mul(3), 0);
                    }
                }
                INPUT_MOUSE_SCROLL => {
                    let bit = if ev.dy > 0 { 8 } else { 16 };
                    // SAFETY: Called synchronously on the main Doom thread inside `DG_DrawFrame`.
                    unsafe {
                        aynid_engine::desktop::post_mouse_event(bit, 0, 0);
                    }
                }
                _ => {}
            }
        }
    }

    // 2. Non-blocking check on serial stdin for Ctrl+C / Ctrl+Q.
    if h.stdin_tty {
        let mut pfds = [PollFd {
            fd: 0,
            events: POLLIN,
            revents: 0,
        }];
        if posix::poll_timeout(&mut pfds, 0) > 0 && (pfds[0].revents & POLLIN) != 0 {
            let mut buf = [0u8; 16];
            let n = posix::read(0, &mut buf);
            if n > 0 {
                for &b in &buf[..n as usize] {
                    if b == 0x03 || b == 0x11 {
                        h.should_quit = true;
                        return;
                    }
                }
            }
        }
    }
}

fn cleanup_host_resources() {
    HOST.with(|h| {
        if let Some(surf) = h.surface.take() {
            destroy_wl_surface(surf);
        }
    });
    CloseAudioDevice();
}

#[no_mangle]
pub extern "C" fn aynid_host_init() {
    let ready = HOST.with(|h| {
        h.start_ns = sys::clock_ns();
        h.last_frame_end_ns = h.start_ns;
        h.stdin_tty = posix::isatty(0);
        match create_wl_surface() {
            Ok(surface) => h.surface = Some(surface),
            // Only a benchmark may run offscreen after a local allocation failure.
            Err(e) if e == -ENOMEM && h.bench_frames.is_some() => {
                if aynid_engine::art::is_enabled() {
                    h.fallback_w = 1280;
                    h.fallback_h = 800;
                }
                let count = h.fallback_w as usize * h.fallback_h as usize;
                if h.fallback_fb.try_reserve_exact(count).is_err() {
                    return false;
                }
                h.fallback_fb.resize(count, 0);
            }
            Err(_) => return false,
        }
        true
    });
    if !ready {
        pprintln!("aynid: cannot open the console display");
        exit(1);
    }
}

#[no_mangle]
pub extern "C" fn aynid_host_ticks_ms() -> u32 {
    HOST.with(|h| {
        if h.bench_frames.is_some() {
            return h.bench_clock_tics.div_ceil(35) as u32;
        }
        let elapsed_ms = sys::clock_ns().saturating_sub(h.start_ns) / 1_000_000;
        1000u32.wrapping_add(elapsed_ms as u32)
    })
}

#[no_mangle]
pub extern "C" fn aynid_host_sleep_ms(ms: u32) {
    let bench = HOST.with(|h| {
        if h.bench_frames.is_some() {
            h.bench_clock_tics = h.bench_clock_tics.saturating_add(u64::from(ms) * 35);
            true
        } else {
            false
        }
    });
    if !bench && ms > 0 {
        sys::thread_sleep_ns(u64::from(ms) * 1_000_000);
    }
}

#[no_mangle]
pub extern "C" fn aynid_host_draw_frame() {
    HOST.with(|h| {
        if h.should_quit {
            return;
        }
        let now = sys::clock_ns();
        if h.frames_drawn == 0 {
            h.bench_start_ns = now;
        } else {
            h.doom_ns = h.doom_ns.saturating_add(now.saturating_sub(h.last_frame_end_ns));
        }

        let t_pres = sys::clock_ns();
        if let Some(ref surf) = h.surface {
            // SAFETY: `surf.va` maps `surf.pages * 4096 >= surf.w * surf.h * 4` writable XRGB8888 bytes.
            unsafe {
                aynid_engine::art::present_xrgb8888(
                    surf.va as *mut u32,
                    surf.w as usize,
                    surf.h as usize,
                    surf.w as usize,
                );
            }
            let t_gfx = sys::clock_ns();
            h.present_ns = h.present_ns.saturating_add(t_gfx.saturating_sub(t_pres));
            if !commit_wl_surface(surf) {
                h.should_quit = true;
                return;
            }
            h.gfxd_ns = h.gfxd_ns.saturating_add(sys::clock_ns().saturating_sub(t_gfx));
        } else {
            let w = h.fallback_w as usize;
            let h_px = h.fallback_h as usize;
            if h.fallback_fb.len() != w * h_px || query_display_info().is_none() {
                h.should_quit = true;
                return;
            }
            // SAFETY: `h.fallback_fb` holds `w * h_px` writable `u32` pixels.
            unsafe {
                aynid_engine::art::present_xrgb8888(h.fallback_fb.as_mut_ptr(), w, h_px, w);
            }
            h.present_ns = h
                .present_ns
                .saturating_add(sys::clock_ns().saturating_sub(t_pres));
        }

        h.frames_drawn = h.frames_drawn.saturating_add(1);
        if let Some(limit) = h.bench_frames {
            // Advance virtual Doom clock by 1 full game tic (1/35s = 1000/35 ms) every frame.
            h.bench_clock_tics = h.bench_clock_tics.saturating_add(1000);
            if h.frames_drawn >= limit {
                if let Some(path) = h.screenshot_path.take() {
                    let png = if let Some(ref surf) = h.surface {
                        let count = (surf.w as usize).saturating_mul(surf.h as usize);
                        // SAFETY: `surf.va` maps `count` readable XRGB8888 pixels.
                        let pixels = unsafe { core::slice::from_raw_parts(surf.va as *const u32, count) };
                        encode_argb_png(pixels, surf.w, surf.h)
                    } else {
                        encode_argb_png(&h.fallback_fb, h.fallback_w, h.fallback_h)
                    };
                    match corgos_apps::blocking_io::save_png(&path, &png) {
                        Ok(()) => pprintln!("[aynid] saved screenshot {} ({} bytes)", path, png.len()),
                        Err(e) => pprintln!("[aynid] cannot save screenshot {path} ({e})"),
                    }
                }
                h.should_quit = true;
            }
        } else {
            poll_host_input(h);
        }
        h.last_frame_end_ns = sys::clock_ns();
    });
}

/// # Safety
/// `pressed` and `key` must be null or valid writable pointers owned by the caller.
#[no_mangle]
pub unsafe extern "C" fn aynid_host_get_key(pressed: *mut i32, key: *mut u8) -> i32 {
    if pressed.is_null() || key.is_null() {
        return 0;
    }
    HOST.with(|h| {
        if let Some((p, k, letter)) = h.key_queue.pop_front() {
            h.last_letter = letter;
            // SAFETY: Pointers validated non-null and owned by caller `I_GetEvent`.
            unsafe {
                *pressed = p;
                *key = k;
            }
            1
        } else {
            0
        }
    })
}

#[no_mangle]
pub extern "C" fn aynid_host_input_text() -> i32 {
    HOST.with(|h| h.last_letter)
}

#[no_mangle]
pub extern "C" fn aynid_host_should_quit() -> i32 {
    HOST.with(|h| i32::from(h.should_quit))
}

#[no_mangle]
pub extern "C" fn aynid_host_shutdown() {
    let already = HOST.with(|h| {
        if h.shutdown_done {
            true
        } else {
            h.shutdown_done = true;
            false
        }
    });
    if already {
        return;
    }
    let audio_info = query_audio_info();
    let (chunks, audio_ns) = AUDIO.with(|a| (a.chunks_sent, a.audio_ns));
    HOST.with(|h| {
        if h.frames_drawn > 0 && h.bench_frames == Some(h.frames_drawn) {
            let total_ns = sys::clock_ns().saturating_sub(h.bench_start_ns).max(1);
            let total_ms = total_ns / 1_000_000;
            let fps_x10 = ((h.frames_drawn as u128) * 10_000_000_000u128 / (total_ns as u128)) as u64;
            let n = u64::from(h.frames_drawn);
            let total_us = (total_ns / 1000) / n;
            let doom_us = (h.doom_ns / 1000) / n;
            let pres_us = (h.present_ns / 1000) / n;
            let gfxd_us = (h.gfxd_ns / 1000) / n;
            let aud_us = (audio_ns / 1000) / n;
            let (sw, sh, mode) = match &h.surface {
                Some(s) => (s.w, s.h, "gfxd"),
                None => (h.fallback_w, h.fallback_h, "offscreen"),
            };
            pprintln!(
                "[aynid] bench complete: {} frames in {} ms ({}.{} fps)",
                h.frames_drawn,
                total_ms,
                fps_x10 / 10,
                fps_x10 % 10
            );
            pprintln!(
                "  surface={}x{} ({}) enhanced={} render_scale={} art_scale={}",
                sw,
                sh,
                mode,
                aynid_engine::art::is_enabled(),
                aynid_engine::art::render_scale(),
                aynid_engine::art::art_scale()
            );
            pprintln!(
                "  avg frame: total={}.{:02}ms (doom={}.{:02}ms present={}.{:02}ms gfxd={}.{:02}ms audio={}.{:02}ms)",
                total_us / 1000,
                (total_us % 1000) / 10,
                doom_us / 1000,
                (doom_us % 1000) / 10,
                pres_us / 1000,
                (pres_us % 1000) / 10,
                gfxd_us / 1000,
                (gfxd_us % 1000) / 10,
                aud_us / 1000,
                (aud_us % 1000) / 10,
            );
            if let Some(ai) = audio_info {
                pprintln!(
                    "  audio: chunks={} hw={} vol={}% played={} irqs={} underruns={}",
                    chunks,
                    ai.hw_present,
                    ai.volume_pct,
                    ai.frames_played,
                    ai.irq_count,
                    ai.underruns
                );
            }
        }
    });
    cleanup_host_resources();
}

// ============================================================================
// Argument discovery & entry point
// ============================================================================

fn find_default_iwad() -> Option<&'static str> {
    const CANDIDATES: &[&str] = &[
        "/usr/share/doom/freedoom1.wad",
        "/usr/share/doom/freedoom2.wad",
        "/usr/share/doom/doom.wad",
        "/usr/share/doom/doom2.wad",
        "/usr/share/doom/doom1.wad",
        "freedoom1.wad",
        "freedoom2.wad",
        "doom1.wad",
        "doom.wad",
    ];
    CANDIDATES.iter().copied().find(|&p| posix::stat(p).is_ok())
}

fn is_doom2_wad(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("doom2") || lower.contains("tnt") || lower.contains("plutonia")
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let raw_args = posix::read_args(arg0);
    let mut doom_args: Vec<String> = Vec::new();
    doom_args.push(String::from("aynid"));

    let mut bench_frames: Option<u32> = None;
    let mut has_iwad = false;
    let mut iwad_path = String::new();
    let mut has_warp_or_demo = false;

    let mut i = 1usize;
    while i < raw_args.len() {
        let a = raw_args[i].as_str();
        match a {
            "-h" | "--help" => {
                pprintln!("Usage: aynid [--bench [N]] [-classic] [-render-scale 1|2|4] [-art-scale 1|2|4|8] [-iwad FILE] [-nosound]");
                pprintln!("  Controls: WASD/Arrows move, Ctrl/LMB fire, Space/E use, Shift run, Esc menu, Ctrl+Q quit");
                posix::exit(0);
            }
            "--bench" => {
                let mut frames = 150u32;
                if let Some(next) = raw_args.get(i + 1) {
                    if let Ok(n) = next.parse::<u32>() {
                        frames = n.max(1);
                        i += 1;
                    }
                }
                bench_frames = Some(frames);
            }
            "--screenshot" => {
                if let Some(next) = raw_args.get(i + 1) {
                    let p = next.clone();
                    HOST.with(|h| h.screenshot_path = Some(p));
                    i += 1;
                }
            }
            "-iwad" => {
                has_iwad = true;
                doom_args.push(String::from(a));
                if let Some(next) = raw_args.get(i + 1) {
                    iwad_path = next.clone();
                    doom_args.push(next.clone());
                    i += 1;
                }
            }
            "-warp" | "-playdemo" | "-timedemo" => {
                has_warp_or_demo = true;
                doom_args.push(String::from(a));
            }
            _ => doom_args.push(String::from(a)),
        }
        i += 1;
    }

    posix::require_console_display("aynid");
    if !has_iwad {
        if let Some(found) = find_default_iwad() {
            iwad_path = String::from(found);
            doom_args.push(String::from("-iwad"));
            doom_args.push(iwad_path.clone());
        } else {
            pprintln!("aynid: no IWAD found in /usr/share/doom (expected freedoom1.wad / doom1.wad)");
            posix::exit(1);
        }
    }

    if let Some(n) = bench_frames {
        HOST.with(|h| h.bench_frames = Some(n));
        // Avoid mutating user preferences during automated benchmark runs.
        doom_args.push(String::from("-noprefs"));
        if !has_warp_or_demo {
            doom_args.push(String::from("-warp"));
            if is_doom2_wad(&iwad_path) {
                doom_args.push(String::from("1"));
            } else {
                doom_args.push(String::from("1"));
                doom_args.push(String::from("1"));
            }
        }
    }

    // Build NUL-terminated C argv array for `doomgeneric_Create`.
    let mut c_storage: Vec<Vec<u8>> = doom_args
        .iter()
        .map(|s| {
            let mut v = Vec::with_capacity(s.len() + 1);
            v.extend_from_slice(s.as_bytes());
            v.push(0);
            v
        })
        .collect();
    let mut c_ptrs: Vec<*mut c_char> = c_storage
        .iter_mut()
        .map(|v| v.as_mut_ptr().cast::<c_char>())
        .collect();
    c_ptrs.push(ptr::null_mut());

    // SAFETY: `c_ptrs` contains `doom_args.len()` valid NUL-terminated strings that outlive `run_corgos`.
    let rc = unsafe { aynid_engine::desktop::run_corgos(doom_args.len() as i32, c_ptrs.as_mut_ptr()) };
    if bench_frames.is_some_and(|limit| HOST.with(|h| h.frames_drawn < limit)) {
        pprintln!("aynid: benchmark interrupted");
        posix::exit(1);
    }
    posix::exit(rc)
}
