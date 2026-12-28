//! Foreground camera controller. Each pass can request at most one new frame.
//! The surface must show the capture indicator before the first request.
#[path = "../snout/bytes.rs"]
mod bytes;
#[path = "../snout/private.rs"]
mod private;

use super::{join_path, posix, sys, try_read_dir_entries, DesktopShell, WindowKind};
use alloc::{format, string::String, vec::Vec};
use bytes::PrivateBytes;
use corgos_abi::posix::{
    BLK_PROC_MAX_BYTES, EACCES, EAGAIN, EBUSY, EINVAL, ENODEV, ENOSPC, EOPNOTSUPP, EPERM, ETIMEDOUT,
};
use corgos_gfx::picture::Picture;

pub(super) struct Camera {
    stream: posix::MjpegStream,
    scratch: PrivateBytes,
    next_poll_ms: u64,
}

fn now_ms() -> u64 {
    sys::clock_ns() / 1_000_000
}

fn capture_error(err: i32) -> &'static str {
    match -err {
        EPERM | EACCES => "Camera requires an active local console",
        ENODEV => "No camera detected",
        EINVAL => "Select one camera with snout --camera",
        EBUSY => "Camera is busy",
        EOPNOTSUPP => "No MJPEG mode. Try snout --preview",
        ETIMEDOUT => "Camera timed out",
        ENOSPC => "Frame exceeds the capture buffer",
        _ => "Camera capture failed",
    }
}

impl Camera {
    pub(super) fn open() -> Result<Self, &'static str> {
        let size = BLK_PROC_MAX_BYTES + Picture::CAMERA_JPEG_EXTRA;
        let mut buf = Vec::new();
        buf.try_reserve_exact(size)
            .map_err(|_| "Not enough memory for preview")?;
        buf.resize(size, 0);
        Ok(Self {
            stream: posix::MjpegStream::new(0, 0).map_err(capture_error)?,
            scratch: PrivateBytes(buf),
            next_poll_ms: 0,
        })
    }

    pub(super) fn poll(&mut self, shell: &mut DesktopShell) -> Result<(), &'static str> {
        let now = now_ms();
        if let Some(msg) = shell.snout.expired(now) {
            return Err(msg);
        }
        if now < self.next_poll_ms {
            return Ok(());
        }
        // Input notifications may arrive far faster than the camera's frame rate.
        self.next_poll_ms = now.saturating_add(30);
        let raw = &mut self.scratch.0;
        match self.stream.poll(&mut raw[..BLK_PROC_MAX_BYTES]) {
            Ok((len, w, h)) => {
                shell.snout.frame(raw, len, w, h, now_ms())?;
                shell.mark_window_dirty(WindowKind::Snout);
                Ok(())
            }
            Err(e) if e == -EAGAIN => Ok(()),
            Err(e) => Err(capture_error(e)),
        }
    }
}

pub(super) fn stop(camera: &mut Option<Camera>, shell: &mut DesktopShell, msg: &str) {
    *camera = None;
    if shell.snout.active() {
        shell.snout.stop(msg);
        shell.mark_window_dirty(WindowKind::Snout);
    }
}

fn save_jpeg(shell: &DesktopShell) -> Result<String, &'static str> {
    if shell.focused_window() != Some(WindowKind::Snout)
        || shell.start_menu_open
        || posix::console_idle_timeout().is_none()
    {
        return Err("Active local console required");
    }
    if let Some(msg) = shell.snout.expired(now_ms()) {
        return Err(msg);
    }
    let jpeg = shell.snout.jpeg().ok_or("No frame available")?;
    let stamp = sys::clock_realtime_ns().max(sys::clock_ns()) / 1_000_000;
    let name = format!("snout-{stamp}.jpg");
    let path = join_path(&shell.explorer.home, &name);
    private::check_destination(&path)?;
    private::save(&path, jpeg)?;
    Ok(name)
}

pub(super) fn save(shell: &mut DesktopShell) {
    let result = save_jpeg(shell);
    shell.snout.stop(match &result {
        Ok(name) => format!("Saved ~/{name}"),
        Err(msg) => String::from(*msg),
    });
    shell.mark_window_dirty(WindowKind::Snout);
    if result.is_ok() && shell.explorer.cwd == shell.explorer.home {
        if let Ok(entries) = try_read_dir_entries(&shell.explorer.home) {
            shell
                .explorer
                .set_entries(shell.explorer.home.clone(), entries);
            shell.mark_window_dirty(WindowKind::FileExplorer);
        }
    }
}

fn wait_child(pid: i32, options: i32) -> Result<(u32, i32), i32> {
    loop {
        match posix::waitpid(pid, options) {
            Err(e) if e == -corgos_abi::posix::EINTR => continue,
            result => return result,
        }
    }
}

pub(super) fn wait_call(pid: i32, pending: &mut Option<i32>) -> &'static str {
    use corgos_abi::posix::{wifstopped, ECHILD, WUNTRACED};

    let reason = match wait_child(pid, WUNTRACED) {
        Ok((child, status)) if child == pid as u32 => match status {
            0 => return "Call finished",
            st if wifstopped(st) => "Call stopped",
            _ => return "Call failed. Check peer, subnet and camera.",
        },
        Err(e) if e == -ECHILD => return "Call status unavailable",
        _ => "Call interrupted",
    };
    *pending = Some(pid);
    reap_call(pending);
    reason
}

/// A lost reply may already have reaped the child. Signal only a confirmed
/// live child. Keep the PID across transport failures for the next desktop tick.
pub(super) fn reap_call(pending: &mut Option<i32>) {
    use corgos_abi::posix::{ECHILD, SIGKILL, WNOHANG};

    let Some(pid) = *pending else { return };
    let result = match wait_child(pid, WNOHANG) {
        Ok((0, _)) => {
            let _ = posix::kill(pid as u32, SIGKILL);
            wait_child(pid, WNOHANG)
        }
        result => result,
    };
    if matches!(result, Ok((child, _)) if child == pid as u32) || result == Err(-ECHILD) {
        *pending = None;
    }
}
