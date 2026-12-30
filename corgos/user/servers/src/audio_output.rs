//! Session authorization stays in posixd. Only output operations reach
//! audiod, and the kernel-supplied PID always selects the mixer input.
use super::{ControllingTty, PosixState, TEST_SSH_MEDIA};
use crate::{tty_for_vt, SLOT_AUDIO_EP};
use corgos_abi::cap::CapId;
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::{EBUSY, EINVAL, EIO, EPERM};
use corgos_audio::protocol::*;
use libcorgo::sys;

impl PosixState {
    fn lab_media(&self, pid: u32) -> bool {
        TEST_SSH_MEDIA
            && self.procs.get(&pid).is_some_and(|p| {
                p.test_ssh_root
                    && p.console_session == 0
                    && p.uid == 0
                    && p.euid == 0
                    && p.origin_uid == 0
                    && p.jail_id == 0
                    && !p.fork_pending
                    && !p.stopped
                    && !p.exited
            })
    }

    /// A player may outlive a VT switch. Its original local login must
    /// still own that terminal, even for background jobs and root.
    fn local_player(&self, pid: u32) -> bool {
        let Some(p) = self.procs.get(&pid) else {
            return false;
        };
        let leader = p.console_session;
        if self.seat_locked
            || leader == 0
            || p.exited
            || p.stopped
            || p.fork_pending
            || p.jail_id != 0
            || p.uid != p.euid
            || (p.uid != p.origin_uid && p.uid != 0)
        {
            return false;
        }
        let Some(vt) = self.vt_shell_pids.iter().position(|&id| id == leader) else {
            return false;
        };
        let tty = tty_for_vt(vt as u8);
        matches!(p.controlling_tty, Some(ControllingTty::Serial(t)) if t == tty)
            && self.procs.get(&leader).is_some_and(|login| {
                !login.exited && login.console_session == leader && login.origin_uid == p.origin_uid
            })
    }

    /// Global changes require the foreground job of the unlocked seat.
    /// HID activation still has its own local-only check in all builds.
    pub fn require_device_control(&mut self, pid: u32) -> Result<(), i32> {
        if self.lab_media(pid) {
            return Ok(());
        }
        self.refresh_active_vt()?;
        if !self.local_player(pid) || self.foreground_login(pid).is_none() {
            return Err(-EPERM);
        }
        Ok(())
    }

    fn output_request(&mut self, pid: u32, mut msg: IpcMsg) -> Result<IpcMsg, i32> {
        let op = msg.words[5];
        if !valid_output_request(msg.words, msg.cap_count)
            || (msg.cap_count != 0 && msg.caps[0] == 0)
        {
            return Err(-EINVAL);
        }
        if matches!(
            op,
            AUDIO_OP_SET_VOLUME | AUDIO_OP_ADJUST_VOLUME | AUDIO_OP_TOGGLE_MUTE
        ) {
            self.require_device_control(pid)?;
        } else if !self.local_player(pid) && !self.lab_media(pid) {
            return Err(-EPERM);
        }
        // A foreground call owns the leased output. A normal mixer client
        // must not cancel the call by submitting its first PCM block.
        if op == AUDIO_OP_WRITE_PCM && self.playback.is_some() && !self.is_host_root(pid) {
            return Err(-EBUSY);
        }
        msg.tag = op;
        msg.words[5] = u64::from(pid);
        msg.badge = 0;
        sys::ipc_call_timeout(SLOT_AUDIO_EP, &msg, 50_000_000).map_err(|_| -EIO)
    }

    pub fn handle_audio_output(&mut self, pid: u32, msg: IpcMsg, reply_cap: CapId) {
        if reply_cap != 0 {
            let mut reply = IpcMsg::default();
            match self.output_request(pid, msg) {
                Ok(r) if r.cap_count == 0 => reply.words = r.words,
                Ok(r) => {
                    for &cap in r.caps.iter().take(r.cap_count as usize) {
                        let _ = sys::cap_delete(cap);
                    }
                    reply.words[0] = (-EIO) as u64;
                }
                Err(err) => reply.words[0] = err as u64,
            }
            let _ = sys::ipc_reply(reply_cap, &reply);
        }
        for &cap in msg.caps.iter().take(msg.cap_count as usize) {
            let _ = sys::cap_delete(cap);
        }
    }
}
