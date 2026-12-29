//! Attach the physical display to one authenticated foreground job. A PTY,
//! an open /dev/console, and host root credentials alone confer no seat.
use super::{ControllingTty, FdKind, PosixProc, PosixState, MAX_PROCS};
use crate::{ipc_call_resilient, tty_for_vt, NUM_VTS, SLOT_GFX_EP, SLOT_SERIAL_EP};
use corgos_abi::cap::{CapId, CapRights, CAP_GFX_ENDPOINT, CAP_PERF_READER};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::{PosixOp, EBUSY, EIO, ENOMEM, EPERM};
use corgos_elf_posix::job_control::{foreground_console_job, ConsoleJob};
use corgos_gfx::wayland::{
    display_client_badge, WL_DISP_STATUS_TEXT, WL_OP_CLIENT_ENTER, WL_OP_CLIENT_EXIT, WL_OP_DISPLAY_CTRL,
};
use libcorgo::sys;

impl PosixProc {
    pub(super) fn console_job(&self) -> ConsoleJob {
        ConsoleJob {
            parent: self.ppid,
            foreground: self.fg_pid,
            session: self.console_session,
            controlling_tty: match self.controlling_tty {
                Some(ControllingTty::Serial(t)) => Some(t),
                _ => None,
            },
            stdin: match self.fds.first() {
                Some(Some(FdKind::SerialTty(t))) => Some(*t),
                _ => None,
            },
            running: !self.exited && !self.stopped && !self.fork_pending,
            jailed: self.jail_id != 0,
            origin_uid: self.origin_uid,
            euid: self.euid,
            desktop: self.exe_path == "/bin/desktop" && self.uid == self.euid,
        }
    }
}

impl PosixState {
    pub fn refresh_active_vt(&mut self) -> Result<(), i32> {
        let req = IpcMsg { tag: PosixOp::SerialActiveVt as u64, ..IpcMsg::default() };
        match ipc_call_resilient(SLOT_SERIAL_EP, &req) {
            Ok(r) if (1..=NUM_VTS as u64).contains(&r.words[0]) => {
                self.active_vt = (r.words[0] - 1) as u8;
                self.seat_locked = r.words[2] != 0;
                self.check_camera_vt(r.words[1]);
                self.check_playback_vt(r.words[1]);
                self.check_microphone(Some(r.words[1]));
                self.check_display_owner();
                Ok(())
            }
            _ => {
                self.cancel_camera();
                self.cancel_playback();
                self.microphone = None;
                if let Some(owner) = self.display_pid {
                    self.release_display(owner);
                }
                Err(-EIO)
            }
        }
    }

    pub(super) fn foreground_console(&self, pid: u32) -> bool {
        let leader = self.vt_shell_pids[self.active_vt as usize];
        let tty = tty_for_vt(self.active_vt);
        foreground_console_job(leader, tty, pid, MAX_PROCS, |current| {
            self.procs.get(&current).map(PosixProc::console_job)
        })
    }

    pub fn acquire_display(&mut self, pid: u32) -> Result<(), i32> {
        if self.procs.get(&pid).is_none_or(|p| p.console_session == 0 || p.jail_id != 0) {
            return Err(-EPERM);
        }
        self.refresh_active_vt()?;
        if self.seat_locked || !self.foreground_console(pid) {
            return Err(-EPERM);
        }
        if let Some(owner) = self.display_pid {
            return if owner == pid { Ok(()) } else { Err(-EBUSY) };
        }
        let aspace = self.procs.get(&pid).and_then(|p| p.aspace_cap).ok_or(-EPERM)?;
        let badge = display_client_badge(pid, self.is_host_root(pid));
        let mut req = IpcMsg { tag: WL_OP_CLIENT_ENTER, ..IpcMsg::default() };
        req.words[0] = badge;
        // Only this server can enter the Wayland seat. A pending HID grant
        // from the console must never follow a different login to the desktop.
        req.words[1] = u64::from(self.procs[&pid].console_session);
        if !ipc_call_resilient(SLOT_GFX_EP, &req).is_ok_and(|r| r.words[0] == 0) {
            return Err(-EIO);
        }
        self.display_pid = Some(pid);
        let result = sys::cap_derive(SLOT_GFX_EP, CapRights::SEND | CapRights::GRANT, badge)
            .and_then(|cap| {
                // Only SEND reaches the client. No derivation, delegation or fork inheritance.
                let result = sys::client_cap(cap, aspace, CAP_GFX_ENDPOINT, true);
                let _ = sys::cap_delete(cap);
                result
            });
        if result.is_err() {
            self.release_display(pid);
            return Err(-ENOMEM);
        }
        Ok(())
    }

    pub fn check_display_owner(&mut self) {
        self.check_camera_owner();
        self.check_playback_owner();
        self.check_microphone(None);
        if let Some(pid) = self.display_pid {
            if !self.foreground_console(pid) {
                self.release_display(pid);
            }
        }
    }

    pub(crate) fn release_display(&mut self, pid: u32) {
        self.release_playback(pid);
        self.release_microphone(pid);
        if self.display_pid != Some(pid) {
            return;
        }
        self.display_pid = None;
        if let Some(aspace) = self.procs.get(&pid).and_then(|p| p.aspace_cap) {
            let _ = sys::client_cap(CAP_PERF_READER, aspace, CAP_GFX_ENDPOINT, false);
        }
        let mut req = IpcMsg { tag: WL_OP_CLIENT_EXIT, ..IpcMsg::default() };
        req.words[0] = u64::from(pid);
        let _ = ipc_call_resilient(SLOT_GFX_EP, &req);
    }

    /// Proxy the fixed status operation. Never forward a user-supplied subcommand.
    pub fn display_status(&self, pid: u32, frame: CapId) -> IpcMsg {
        let mut req = IpcMsg { tag: WL_OP_DISPLAY_CTRL, ..IpcMsg::default() };
        if pid == 0 || !self.is_host_root(pid) || frame == 0 {
            req.words[0] = (-EPERM as i64) as u64;
            return req;
        }
        req.words[0] = WL_DISP_STATUS_TEXT;
        req.caps[0] = frame;
        req.cap_count = 1;
        ipc_call_resilient(SLOT_GFX_EP, &req).unwrap_or_else(|_| {
            let mut error = IpcMsg::default();
            error.words[0] = (-EIO as i64) as u64;
            error
        })
    }
}
