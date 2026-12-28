//! Foreground-only microphone broker. posixd holds the driver's frame and
//! copies out one mono block only after rechecking the original console job.
use super::{camera, PosixState};
use crate::{tty_for_vt, SLOT_AUDIO_EP, SLOT_SERIAL_EP};
use corgos_abi::{
    cap::{CapId, CapRights, CAP_SELF_ASPACE},
    ipc::IpcMsg,
    microphone as mic,
    posix::*,
    vm::VmPerms,
};
use libcorgo::{heap, sys};

const CALL_NS: u64 = 60_000_000;

pub(super) struct Capture {
    owner: camera::Owner,
    ep: CapId,
    frame: CapId,
    token: u64,
    lease: Option<mic::Lease>,
    pub(super) deadline: u64,
}

fn call(ep: CapId, req: &IpcMsg) -> Result<IpcMsg, i32> {
    let reply = sys::ipc_call_timeout(ep, req, CALL_NS).map_err(|_| -EIO)?;
    if (reply.words[0] as i64) < 0 {
        return Err(reply.words[0] as i32);
    }
    if reply.words[1] != req.words[1] {
        return Err(-EIO);
    }
    Ok(reply)
}

impl Capture {
    fn console(&self, op: u64) -> Result<IpcMsg, i32> {
        let owner = self.owner;
        let req = IpcMsg {
            tag: PosixOp::SerialMicConsent as u64,
            words: [
                op,
                self.token,
                owner.generation,
                self.deadline,
                owner.pid as u64,
                owner.uid as u64,
            ],
            ..IpcMsg::default()
        };
        call(SLOT_SERIAL_EP, &req)
    }

    fn driver(&self, op: u64) -> Result<IpcMsg, i32> {
        let until = sys::clock_ns().saturating_add(CALL_NS);
        let mut req = IpcMsg {
            tag: PosixOp::Microphone as u64,
            words: [op, self.token, 0, 0, 0, until],
            ..IpcMsg::default()
        };
        if op == mic::READ {
            req.cap_count = 1;
            req.caps[0] = self.frame;
        }
        call(self.ep, &req)
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        if self.lease.is_some() {
            let _ = self.driver(mic::CLOSE);
        }
        let _ = self.console(mic::CLOSE);
        let _ = sys::cap_delete(self.frame);
        let _ = sys::cap_delete(self.ep);
    }
}

impl PosixState {
    pub(super) fn release_microphone(&mut self, pid: u32) {
        if self.microphone.as_ref().is_some_and(|s| s.owner.pid == pid) {
            self.microphone = None;
        }
    }

    pub(super) fn check_microphone(&mut self, generation: Option<u64>) {
        let Some(s) = &self.microphone else { return };
        let vt = self.active_vt;
        if self.seat_locked
            || generation.is_some_and(|g| s.owner.generation != g)
            || camera::owner(
                &self.procs,
                self.vt_shell_pids[vt as usize],
                tty_for_vt(vt),
                s.owner.generation,
                s.owner.pid,
            ) != Some(s.owner)
        {
            self.microphone = None;
        }
    }

    pub fn expire_microphone(&mut self, now: u64) {
        if self.microphone.as_ref().is_some_and(|s| now >= s.deadline) {
            self.microphone = None;
        }
    }

    fn ask_mic(&mut self, owner: camera::Owner, now: u64) -> Result<IpcMsg, i32> {
        if self.microphone.is_some() || self.display_pid.is_some() {
            return Err(-EBUSY);
        }
        let ep = sys::cap_derive(
            SLOT_AUDIO_EP,
            CapRights::SEND | CapRights::GRANT,
            mic::BADGE,
        )
        .map_err(|_| -ENODEV)?;
        let Ok((frame, _)) = sys::frame_alloc(1) else {
            let _ = sys::cap_delete(ep);
            return Err(-ENOMEM);
        };
        let mut random = [0; 8];
        sys::random_bytes(&mut random);
        let request = Capture {
            owner,
            ep,
            frame,
            token: u64::from_le_bytes(random).max(1),
            lease: None,
            deadline: now.saturating_add(mic::PROMPT_NS),
        };
        let reply = request.console(mic::ASK)?;
        self.microphone = Some(request);
        Ok(reply)
    }

    fn copy_mic(&self, active: &Capture, dst: CapId) -> Result<(), i32> {
        let va = heap::reserve_va_range(4096);
        if sys::vm_map(CAP_SELF_ASPACE, active.frame, va, VmPerms::READ, 1).is_err() {
            heap::release_va_range(va, 4096);
            return Err(-EIO);
        }
        // SAFETY: audiod completed the transfer and holds no reference.
        // The fixed-size mono block fits the private mapped page.
        let pcm = unsafe { core::slice::from_raw_parts(va as *const u8, mic::FRAMES * 2) };
        let result = if self.media_owner(active.owner.pid) != Ok(active.owner)
            || sys::clock_ns() >= active.deadline
        {
            Err(-EPERM)
        } else if self.write_client_bytes(dst, pcm) != pcm.len() {
            Err(-EFAULT)
        } else {
            Ok(())
        };
        sys::vm_unmap(CAP_SELF_ASPACE, va, 1).map_err(|_| -EIO)?;
        heap::release_va_range(va, 4096);
        result
    }

    fn mic_op(&mut self, pid: u32, msg: &IpcMsg) -> Result<IpcMsg, i32> {
        let now = sys::clock_ns();
        mic::validate(msg, now)?;
        self.expire_microphone(now);
        let caller = self
            .media_owner(pid)
            .inspect_err(|_| self.release_microphone(pid))?;
        self.check_microphone(Some(caller.generation));
        let [op, token, ..] = msg.words;
        if op == mic::ASK {
            return self.ask_mic(caller, now);
        }
        let old = self.microphone.as_ref().ok_or(-ETIMEDOUT)?;
        if old.owner != caller || old.token != token {
            return Err(-EPERM);
        }
        let mut s = self.microphone.take().ok_or(-ETIMEDOUT)?;
        let result = match op {
            mic::CLOSE => {
                return Ok(IpcMsg {
                    words: [0, token, 0, 0, 0, 0],
                    ..IpcMsg::default()
                })
            }
            mic::START if s.lease.is_none() => match s.console(mic::START) {
                Ok(_) if self.media_owner(pid) == Ok(caller) && sys::clock_ns() < s.deadline => {
                    let lease = mic::Lease::new(token, now);
                    s.deadline = lease.deadline;
                    s.lease = Some(lease);
                    s.driver(mic::START)
                }
                Ok(_) => Err(-EPERM),
                Err(e) => Err(e),
            },
            mic::READ if s.lease.is_some() => {
                let result = s.driver(mic::READ);
                if result.is_ok() {
                    self.copy_mic(&s, msg.caps[0])?;
                    let lease = s.lease.as_mut().ok_or(-EIO)?;
                    if !lease.delivered(sys::clock_ns()) {
                        return Err(-ETIMEDOUT);
                    }
                    s.deadline = lease.deadline;
                }
                result
            }
            _ => Err(-EINVAL),
        };
        if result.is_ok() || matches!(result, Err(e) if e == -EAGAIN) {
            self.microphone = Some(s);
        }
        result
    }

    pub fn handle_microphone(&mut self, pid: u32, msg: &IpcMsg, cap: CapId) {
        if cap != 0 {
            let reply = self.mic_op(pid, msg).unwrap_or_else(|e| IpcMsg {
                words: [e as u64, 0, 0, 0, 0, 0],
                ..IpcMsg::default()
            });
            if sys::ipc_reply(cap, &reply).is_err() {
                self.release_microphone(pid);
            }
        }
        for &frame in msg.caps.iter().take(msg.cap_count as usize) {
            let _ = sys::cap_delete(frame);
        }
    }
}
