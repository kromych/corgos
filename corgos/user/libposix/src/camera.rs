//! Private capture window. Neither client memory nor a driver token is shared
//! with USB. Keep a separate cap even for a still: a timed-out IPC may finish
//! late and must never write into the global POSIX scratch page.
use super::*;

const _: () = assert!(BLK_PROC_MAX_BYTES == SHM_BYTES);

struct Window(IpcMsg);

impl Window {
    fn new(bus: u8, slot: u8, format: u64) -> Result<Self, i32> {
        if (bus == 0) != (slot == 0) {
            return Err(-EINVAL);
        }
        let mut req = posix_msg(PosixOp::CameraCapture);
        req.words = [bus.into(), slot.into(), 0, 0, 0, format];
        req.caps[0] = sys::frame_alloc(SHM_PAGES).map_err(|_| -ENOMEM)?.0;
        req.cap_count = 1;
        Ok(Self(req))
    }

    fn poll(&mut self, out: &mut [u8], deadline: u64) -> Result<(usize, u32, u32), i32> {
        if out.is_empty() {
            return Err(-ENOSPC);
        }
        let left = deadline.saturating_sub(sys::clock_ns());
        if left == 0 {
            return Err(-ETIMEDOUT);
        }
        let req = &mut self.0;
        req.words[4] = deadline;
        let reply =
            sys::ipc_call_timeout(CAP_POSIX_ENDPOINT, req, left).map_err(|err| match err {
                corgos_abi::syscall::SysError::TimedOut => -ETIMEDOUT,
                _ => -EIO,
            })?;
        let streaming = req.words[5] == CAMERA_MJPEG_STREAM;
        if reply.words[0] == (-EAGAIN) as u64 {
            let session = if streaming { reply.words[3] } else { 1 };
            if session == 0 || (req.words[2] != 0 && session != req.words[2]) {
                return Err(-EIO);
            }
            req.words[2] = session;
            return Err(-EAGAIN);
        }
        let (n, w, h) = camera_result(&reply, req.words[5])?;
        if streaming && req.words[2] == 0 {
            return Err(-EIO);
        }
        if n > out.len() {
            return Err(-ENOSPC);
        }
        let va = heap::reserve_va_range(SHM_BYTES as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            req.caps[0],
            va,
            VmPerms::READ,
            SHM_PAGES as u64,
        )
        .is_err()
        {
            heap::release_va_range(va, SHM_BYTES as u64);
            return Err(-ENOMEM);
        }
        // SAFETY: posixd has finished writing this frame. The length is
        // validated against the mapped size and no further poll can overlap.
        let bytes = unsafe { core::slice::from_raw_parts(va as *const u8, n) };
        out[..n].copy_from_slice(bytes);
        if sys::vm_unmap(CAP_SELF_ASPACE, va, SHM_PAGES as u64).is_err() {
            out.fill(0);
            return Err(-EIO);
        }
        heap::release_va_range(va, SHM_BYTES as u64);
        Ok((n, w, h))
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        let req = &mut self.0;
        if req.words[5] == CAMERA_MJPEG_STREAM && req.words[2] != 0 {
            req.words[3] = 1;
            req.words[4] = sys::clock_ns().saturating_add(100_000_000);
            let _ = sys::ipc_call_timeout(CAP_POSIX_ENDPOINT, req, 100_000_000);
        }
        let _ = sys::cap_delete(req.caps[0]);
    }
}

/// MJPEG streaming remains bound to this foreground process and console.
/// Dropping the stream requests immediate stop, with an independent idle
/// timeout in xhcid even on process death.
pub struct MjpegStream(Window);

impl MjpegStream {
    /// Allocate the private transfer window. The first poll starts capture.
    pub fn new(bus: u8, slot: u8) -> Result<Self, i32> {
        Window::new(bus, slot, CAMERA_MJPEG_STREAM).map(Self)
    }

    /// Fetch one complete, new frame. On -EAGAIN, wait before polling again.
    /// All other errors end the stream. Only the returned prefix is valid.
    pub fn poll(&mut self, out: &mut [u8]) -> Result<(usize, u32, u32), i32> {
        self.0
            .poll(out, sys::clock_ns().saturating_add(CAMERA_DISPATCH_NS))
    }
}

pub(super) fn capture_frame(
    bus: u8,
    slot: u8,
    format: u64,
    out: &mut [u8],
) -> Result<(usize, u32, u32), i32> {
    out.fill(0);
    let mut window = Window::new(bus, slot, format)?;
    let deadline = sys::clock_ns().saturating_add(6_000_000_000);
    loop {
        match window.poll(out, deadline) {
            Err(e) if e == -EAGAIN => sys::thread_sleep_ns(20_000_000),
            result => return result,
        }
    }
}
