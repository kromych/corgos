//! One authenticated foreground terminal job may take a still or hold a short stream lease.
//! Only posixd receives the driver's token or its writable frame. A caller's
//! buffer is never passed to a device, including on a timed-out IPC.

use super::{FdKind, PosixProc, PosixState, IPC_SHM_PAGES, MAX_PROCS};
use crate::{tty_for_vt, SLOT_SERIAL_EP, SLOT_USB_BLK_EP, SLOT_VFS_EP};
use alloc::collections::BTreeMap;
use corgos_abi::cap::{CapId, CAP_SELF_ASPACE};
use corgos_abi::ipc::{IpcMsg, IPC_MAX_WORDS};
use corgos_abi::posix::{
    camera_relay_timeout, camera_result, camera_selector, PosixOp, BLK_PROC_MAX_BYTES, CAMERA_DISPATCH_NS,
    CameraLease, CAMERA_MJPEG, CAMERA_MJPEG_STREAM, EAGAIN, EBUSY, EFAULT, EINVAL, EIO, ENOMEM, EPERM, ETIMEDOUT,
};
use corgos_abi::syscall::SysError;
use corgos_abi::vm::VmPerms;
use corgos_elf_posix::job_control::{foreground_camera_job, CameraJob};
use libcorgo::{heap, sys};

const SERIAL_NS: u64 = 50_000_000;
const ABORT_NS: u64 = 25_000_000;
const SESSION_NS: u64 = 5_000_000_000;
const _: () = assert!(super::IPC_SHM_MAX == BLK_PROC_MAX_BYTES);

fn call(ep: CapId, msg: &IpcMsg, ns: u64) -> Result<IpcMsg, i32> {
    sys::ipc_call_timeout(ep, msg, ns).map_err(|e| match e {
        SysError::TimedOut => -ETIMEDOUT,
        _ => -EIO,
    })
}

/// vfsd routes only this fixed RPC to the endpoint it already owns. No
/// generic block access or driver capability passes to POSIX clients.
pub fn relay(msg: &IpcMsg, has_usb: bool) -> Result<[u64; IPC_MAX_WORDS], i32> {
    let left = camera_relay_timeout(msg, has_usb, sys::clock_ns())?;
    Ok(call(SLOT_USB_BLK_EP, msg, left)?.words)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Owner {
    pub(super) pid: u32,
    aspace: CapId,
    login: u32,
    pub(super) uid: u32,
    pub(super) generation: u64,
}

pub(super) fn owner(procs: &BTreeMap<u32, PosixProc>, leader: u32, tty: u8, generation: u64, pid: u32) -> Option<Owner> {
    let job = foreground_camera_job(leader, tty, pid, MAX_PROCS, |current| {
        let p = procs.get(&current)?;
        let terminal = |fd: usize| match p.fds.get(fd) {
            Some(Some(FdKind::SerialTty(t))) => Some(*t),
            _ => None,
        };
        Some(CameraJob {
            job: p.console_job(),
            uid: p.uid,
            multiplexed: p.mux.is_some() || p.mux_window != 0,
            stdout: terminal(1),
            stderr: terminal(2),
        })
    })?;
    Some(Owner {
        pid,
        aspace: procs.get(&pid)?.aspace_cap?,
        login: leader,
        uid: job.euid,
        generation,
    })
}

pub(super) struct Capture {
    owner: Owner,
    selector: [u64; 3],
    frame: CapId,
    token: u64,
    lease: Option<CameraLease>,
    session: u64,
    pub(super) deadline: u64,
}

impl Drop for Capture {
    fn drop(&mut self) {
        if self.lease.is_some() {
            self.stop();
        }
        let _ = sys::cap_delete(self.frame);
    }
}

impl Capture {
    fn request(&self, cancel: bool) -> Result<IpcMsg, i32> {
        let now = sys::clock_ns();
        let timeout = if cancel {
            ABORT_NS
        } else {
            CAMERA_DISPATCH_NS.min(self.deadline.saturating_sub(now))
        };
        if timeout == 0 {
            return Err(-ETIMEDOUT);
        }
        let mut req = IpcMsg {
            tag: PosixOp::CameraCapture as u64,
            cap_count: 1,
            ..IpcMsg::default()
        };
        let [bus, slot, format] = self.selector;
        req.words = [
            bus,
            slot,
            self.token,
            cancel as u64,
            now.saturating_add(timeout),
            format,
        ];
        req.caps[0] = self.frame;
        call(SLOT_VFS_EP, &req, timeout)
    }

    fn cancel(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        if self.token != 0 {
            // A dead server must not hold up logout or signal handling. xhcid
            // also stops abandoned streams on its own deadline.
            let _ = self.request(true);
            self.token = 0;
        }
    }
}

impl PosixState {
    pub(super) fn cancel_camera(&mut self) {
        if let Some(c) = self.camera.take() {
            c.cancel();
        }
    }

    pub(super) fn check_camera_vt(&mut self, generation: u64) {
        if self
            .camera
            .as_ref()
            .is_some_and(|c| c.owner.generation != generation)
        {
            self.cancel_camera();
        }
    }

    pub(super) fn check_camera_owner(&mut self) {
        if let Some(c) = &self.camera {
            let vt = self.active_vt;
            if owner(
                &self.procs,
                self.vt_shell_pids[vt as usize],
                tty_for_vt(vt),
                c.owner.generation,
                c.owner.pid,
            ) != Some(c.owner)
            {
                self.cancel_camera();
            }
        }
    }

    pub fn expire_camera(&mut self, now: u64) {
        if self.camera.as_ref().is_some_and(|c| now >= c.deadline) {
            self.cancel_camera();
        }
    }

    pub(super) fn media_owner(&self, pid: u32) -> Result<Owner, i32> {
        let vt = self.active_vt;
        let leader = self.vt_shell_pids[vt as usize];
        let mut who = owner(&self.procs, leader, tty_for_vt(vt), 0, pid).ok_or(-EPERM)?;
        let req = IpcMsg {
            tag: PosixOp::SerialActiveVt as u64,
            ..IpcMsg::default()
        };
        let reply = call(SLOT_SERIAL_EP, &req, SERIAL_NS)?;
        if reply.words[0] != u64::from(vt) + 1 || reply.words[2] != 0 {
            return Err(-EPERM);
        }
        who.generation = reply.words[1];
        Ok(who)
    }

    pub fn handle_camera(&mut self, pid: u32, msg: &IpcMsg, reply_cap: CapId) {
        // Do not start a capture for a one-way send. Stop a pending
        // capture if its waiting client has disappeared.
        if reply_cap != 0 {
            let reply = self.camera_capture(pid, msg).unwrap_or_else(|e| IpcMsg {
                words: [e as u64, 0, 0, 0, 0, 0],
                ..IpcMsg::default()
            });
            if sys::ipc_reply(reply_cap, &reply).is_err()
                && (reply.words[0] == (-EAGAIN) as u64 || (reply.words[0] as i64) > 0)
                && self.camera.as_ref().is_some_and(|c| c.owner.pid == pid)
            {
                self.cancel_camera();
            }
        }
        for &cap in msg.caps.iter().take(msg.cap_count as usize) {
            let _ = sys::cap_delete(cap);
        }
    }

    fn camera_capture(&mut self, pid: u32, msg: &IpcMsg) -> Result<IpcMsg, i32> {
        let caller = self.media_owner(pid)?;
        let selector = camera_selector(msg)?;
        let [_, _, poll, abort, deadline, format] = msg.words;
        let streaming = format == CAMERA_MJPEG_STREAM;
        if (!streaming && (poll > 1 || abort != 0)) || abort > 1 || (abort != 0 && poll == 0) {
            return Err(-EINVAL);
        }
        if deadline <= sys::clock_ns() {
            return Err(-ETIMEDOUT);
        }
        let mut capture = if poll != 0 {
            let active = self.camera.as_ref().ok_or(-ETIMEDOUT)?;
            if active.owner != caller || active.selector != selector || active.session != poll {
                return Err(-EPERM);
            }
            if abort != 0 {
                self.cancel_camera();
                return Ok(IpcMsg::default());
            }
            self.camera.take().ok_or(-ETIMEDOUT)?
        } else {
            if self.camera.is_some() {
                return Err(-EBUSY);
            }
            // Check that this caller supplied a writable full-sized result window
            // before asking xhcid to start the camera.
            let pages = IPC_SHM_PAGES as u64;
            sys::vm_map(
                CAP_SELF_ASPACE,
                msg.caps[0],
                self.scratch_va,
                VmPerms::READ | VmPerms::WRITE,
                pages,
            )
            .map_err(|_| -EFAULT)?;
            sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, pages).map_err(|_| -EFAULT)?;
            let (frame, _) = sys::frame_alloc(IPC_SHM_PAGES).map_err(|_| -ENOMEM)?;
            Capture {
                owner: caller,
                selector,
                token: 0,
                session: if streaming { sys::random_word().max(1) } else { 1 },
                lease: streaming.then(|| CameraLease::new(sys::clock_ns())),
                frame,
                deadline: deadline.min(sys::clock_ns().saturating_add(SESSION_NS)),
            }
        };
        if let Some(lease) = capture.lease.as_mut() {
            capture.deadline = lease.renew(sys::clock_ns())?.min(deadline);
        }
        // Never retry a failed start. A late reply can only affect the private
        // frame, which is discarded on any transport failure.
        let reply = capture.request(false)?;
        if let Some(lease) = capture.lease {
            // A single IPC deadline must not shorten the authorized idle
            // period between successful fetches.
            capture.deadline = lease.deadline();
        }
        let [n, w, h, ..] = reply.words;
        if n == (-EAGAIN) as u64 {
            if w == 0 || (capture.token != 0 && capture.token != w) {
                return Err(-EIO);
            }
            capture.token = w;
            if self.media_owner(pid) != Ok(caller) {
                capture.cancel();
                return Err(-EPERM);
            }
            let session = if streaming { capture.session } else { 0 };
            self.camera = Some(capture);
            return Ok(IpcMsg {
                words: [(-EAGAIN) as u64, 0, 0, session, 0, 0],
                ..IpcMsg::default()
            });
        }
        let (length, _, _) = camera_result(&reply, format)?;
        // read_client_bytes returns zeros on a failed map, indistinguishable
        // from legitimate raw samples. Map the private frame separately from
        // the caller's scratch window and avoid an extra heap copy.
        let size = BLK_PROC_MAX_BYTES as u64;
        let pages = IPC_SHM_PAGES as u64;
        let va = heap::reserve_va_range(size);
        if sys::vm_map(CAP_SELF_ASPACE, capture.frame, va, VmPerms::READ, pages).is_err() {
            heap::release_va_range(va, size);
            return Err(-ENOMEM);
        }
        // SAFETY: xhcid has finished writing, and camera_result bounded length
        // to the private frame mapped above. Only posixd holds its capability.
        let bytes = unsafe { core::slice::from_raw_parts(va as *const u8, length) };
        let result = if matches!(format, CAMERA_MJPEG | CAMERA_MJPEG_STREAM)
            && (!bytes.starts_with(&[0xff, 0xd8]) || !bytes.ends_with(&[0xff, 0xd9]))
        {
            Err(-EIO)
        } else if self.media_owner(pid) != Ok(caller) {
            Err(-EPERM)
        } else if self.write_client_bytes(msg.caps[0], bytes) != bytes.len() {
            Err(-EFAULT)
        } else {
            Ok(IpcMsg {
                words: [n, w, h, 0, 0, 0],
                ..IpcMsg::default()
            })
        };
        sys::vm_unmap(CAP_SELF_ASPACE, va, pages).map_err(|_| -EIO)?;
        heap::release_va_range(va, size);
        if streaming && result.is_ok() && capture.token != 0 {
            self.camera = Some(capture);
        }
        result
    }
}
