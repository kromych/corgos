//! Forward only bounded stereo playback for the active foreground user.
//! audiod owns playback generations and independently expires idle streams.
use super::{camera, PosixState};
use crate::{tty_for_vt, SLOT_AUDIO_EP};
use corgos_abi::cap::{CapId, CapRights};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::*;
use libcorgo::sys;

const CALL_NS: u64 = 50_000_000;

pub(super) struct Playback {
    owner: camera::Owner,
    ep: CapId,
    token: u64,
    pub(super) deadline: u64,
}

impl Playback {
    fn relay(&self, msg: &IpcMsg) -> Result<IpcMsg, i32> {
        let reply = sys::ipc_call_timeout(self.ep, msg, CALL_NS).map_err(|_| -EIO)?;
        if (reply.words[0] as i64) < 0 {
            return Err(reply.words[0] as i32);
        }
        if reply.words[1] == 0 || self.token != 0 && reply.words[1] != self.token {
            return Err(-EIO);
        }
        Ok(reply)
    }
}

impl Drop for Playback {
    fn drop(&mut self) {
        if self.token != 0 {
            let req = IpcMsg {
                tag: PosixOp::AudioStream as u64,
                words: [
                    PLAYBACK_CLOSE,
                    self.token,
                    0,
                    0,
                    0,
                    sys::clock_ns().saturating_add(CALL_NS),
                ],
                ..IpcMsg::default()
            };
            let _ = self.relay(&req);
        }
        let _ = sys::cap_delete(self.ep);
    }
}

impl PosixState {
    pub(super) fn cancel_playback(&mut self) {
        self.playback = None;
    }

    pub(super) fn release_playback(&mut self, pid: u32) {
        if self.playback.as_ref().is_some_and(|s| s.owner.pid == pid) {
            self.cancel_playback();
        }
    }

    pub(super) fn check_playback_vt(&mut self, generation: u64) {
        if self
            .playback
            .as_ref()
            .is_some_and(|s| self.seat_locked || s.owner.generation != generation)
        {
            self.cancel_playback();
        }
    }

    pub(super) fn check_playback_owner(&mut self) {
        if let Some(s) = &self.playback {
            let vt = self.active_vt;
            if camera::owner(
                &self.procs,
                self.vt_shell_pids[vt as usize],
                tty_for_vt(vt),
                s.owner.generation,
                s.owner.pid,
            ) != Some(s.owner)
            {
                self.cancel_playback();
            }
        }
    }

    pub fn expire_playback(&mut self, now: u64) {
        if self.playback.as_ref().is_some_and(|s| now >= s.deadline) {
            self.cancel_playback();
        }
    }

    fn playback_op(&mut self, pid: u32, msg: &IpcMsg) -> Result<IpcMsg, i32> {
        let now = sys::clock_ns();
        playback_request(msg, now)?;
        self.expire_playback(now);
        let caller = match self.media_owner(pid) {
            Ok(caller) => caller,
            Err(e) => {
                self.release_playback(pid);
                return Err(e);
            }
        };
        self.check_playback_vt(caller.generation);
        self.check_playback_owner();
        let [op, token, ..] = msg.words;
        let mut stream = if op == PLAYBACK_OPEN {
            if self.playback.is_some() {
                return Err(-EBUSY);
            }
            let ep = sys::cap_derive(
                SLOT_AUDIO_EP,
                CapRights::SEND | CapRights::GRANT,
                PLAYBACK_RELAY_BADGE,
            )
            .map_err(|_| -ENODEV)?;
            Playback {
                owner: caller,
                ep,
                token: 0,
                deadline: 0,
            }
        } else {
            let current = self.playback.as_ref().ok_or(-ETIMEDOUT)?;
            if current.owner != caller || current.token != token {
                return Err(-EPERM);
            }
            self.playback.take().ok_or(-ETIMEDOUT)?
        };
        let reply = match stream.relay(msg) {
            Err(e) if e == -EAGAIN && op == PLAYBACK_WRITE => {
                self.playback = Some(stream);
                return Err(e);
            }
            result => result?,
        };
        if op == PLAYBACK_CLOSE {
            stream.token = 0;
        } else {
            stream.token = reply.words[1];
            if op == PLAYBACK_OPEN || op == PLAYBACK_WRITE {
                stream.deadline = now.saturating_add(PLAYBACK_IDLE_NS);
            }
            self.playback = Some(stream);
        }
        Ok(reply)
    }

    pub fn handle_playback(&mut self, pid: u32, msg: &IpcMsg, reply_cap: CapId) {
        if reply_cap != 0 {
            let result = self.playback_op(pid, msg);
            let reply = result.unwrap_or_else(|e| IpcMsg {
                words: [e as u64, 0, 0, 0, 0, 0],
                ..IpcMsg::default()
            });
            if sys::ipc_reply(reply_cap, &reply).is_err() && result.is_ok() {
                self.release_playback(pid);
            }
        }
        for &cap in msg.caps.iter().take(msg.cap_count as usize) {
            let _ = sys::cap_delete(cap);
        }
    }
}
