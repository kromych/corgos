//! Authentication half of the physical console lock. Only seriald can
//! submit an attempt. A client cannot choose the terminal or the account.

use super::PosixState;
use crate::console_lock::{CONFIG, RESULT, TAKE};
use crate::{ipc_call_resilient, NUM_VTS, SLOT_SERIAL_EP};
use alloc::string::String;
use corgos_abi::cap::{CapId, CAP_SELF_ASPACE};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::{PosixOp, EIO};
use corgos_abi::vm::{VmPerms, PAGE_SIZE};
use corgos_elf_posix::auth::MAX_PASSWORD_LEN;
use corgos_elf_posix::login_log::Origin;
use libcorgo::{heap, sys};

#[derive(Clone)]
struct Login {
    leader: u32,
    uid: u32,
    name: String,
}

pub(super) struct ConsoleLock {
    logins: [Option<Login>; NUM_VTS],
    frame: CapId,
    va: u64,
    pub(super) retry_at: Option<u64>,
}

impl ConsoleLock {
    pub(super) fn new() -> Self {
        // Never share the password page with client, filesystem or network IPC.
        let (frame, _) = sys::frame_alloc(1).expect("posixd unlock page");
        let va = heap::reserve_va_range(PAGE_SIZE as u64);
        sys::vm_map(CAP_SELF_ASPACE, frame, va, VmPerms::READ | VmPerms::WRITE, 1)
            .expect("posixd map unlock page");
        Self { logins: Default::default(), frame, va, retry_at: None }
    }

    fn mask(&self) -> u64 {
        self.logins.iter().enumerate().fold(0, |mask, (i, login)| {
            mask | (u64::from(login.is_some()) << i)
        })
    }
}

fn request(op: u64) -> IpcMsg {
    let mut msg = IpcMsg { tag: PosixOp::SerialLock as u64, ..IpcMsg::default() };
    msg.words[0] = op;
    msg
}

fn configure(mask: u64, seconds: u32) -> bool {
    let mut msg = request(CONFIG);
    msg.words[1] = mask;
    msg.words[2] = u64::from(seconds);
    ipc_call_resilient(SLOT_SERIAL_EP, &msg).is_ok_and(|reply| reply.words[0] == 0)
}

impl PosixState {
    /// Publish only committed state at startup, logout or seriald restart.
    /// Failed delivery keeps input gated at startup and is retried on a timer.
    pub fn sync_console_lock(&mut self) {
        let ok = configure(self.console_lock.mask(), self.sysctl.console_lock_sec);
        self.console_lock.retry_at = (!ok).then(|| sys::clock_ns().saturating_add(1_000_000_000));
    }

    /// Do not expose a login or change the sysctl until seriald acknowledges.
    /// If the reply was lost, restore the previous committed configuration.
    fn prepare_console_lock(&mut self, mask: u64, seconds: u32) -> Result<(), i32> {
        if !configure(mask, seconds) {
            self.sync_console_lock();
            return Err(-EIO);
        }
        self.console_lock.retry_at = None;
        Ok(())
    }

    pub(super) fn set_console_lock_timeout(&mut self, seconds: u32) -> Result<(), i32> {
        self.prepare_console_lock(self.console_lock.mask(), seconds)
    }

    pub(crate) fn register_console_lock(
        &mut self,
        leader: u32,
        uid: u32,
        name: &str,
        passwordless_live: bool,
    ) -> Result<(), i32> {
        let Some(vt) = self.vt_shell_pids.iter().position(|&pid| pid == leader) else {
            return Ok(()); // Secondary serial console
        };
        let bit = 1u64 << vt;
        let mask = (self.console_lock.mask() & !bit) | if passwordless_live { 0 } else { bit };
        self.prepare_console_lock(mask, self.sysctl.console_lock_sec)?;
        self.console_lock.logins[vt] = (!passwordless_live).then(|| Login {
            leader,
            uid,
            name: String::from(name),
        });
        Ok(())
    }

    pub(super) fn unregister_console_lock(&mut self, leader: u32) {
        if let Some(vt) = self.vt_shell_pids.iter().position(|&pid| pid == leader) {
            self.console_lock.logins[vt] = None;
            self.sync_console_lock();
        }
    }

    fn check_unlock(&mut self, vt: usize, password: Option<&str>) -> bool {
        let login = self.console_lock.logins[vt].clone();
        let ok = login.as_ref().is_some_and(|login| {
            self.vt_shell_pids[vt] == login.leader
                && self.procs.get(&login.leader).is_some_and(|p| {
                    !p.exited && p.console_session == login.leader && p.origin_uid == login.uid
                })
                && self.verify_unlock(login.uid, &login.name, password)
        });
        self.login_log.record(
            sys::clock_realtime_ns() / 1_000_000_000,
            Origin::Unlock((vt + 1) as u8),
            login.as_ref().map_or("", |login| login.name.as_str()),
            ok,
        );
        ok
    }

    pub fn service_console_lock(&mut self, now: u64, notified: bool) {
        if self.console_lock.retry_at.is_some_and(|deadline| now >= deadline) {
            self.sync_console_lock();
        }
        if !notified {
            return;
        }
        let mut take = request(TAKE);
        take.caps[0] = self.console_lock.frame;
        take.cap_count = 1;
        // Do not replay a submission or a successful RESULT into a new
        // seriald instance. The new instance requests its own CONFIG.
        let reply = sys::ipc_call(SLOT_SERIAL_EP, &take);
        // SAFETY: this dedicated page is mapped RW for the lifetime of
        // posixd. The synchronous TAKE has finished and seriald relinquishes
        // the page before replying. No other operation uses this frame.
        let page = unsafe {
            core::slice::from_raw_parts_mut(self.console_lock.va as *mut u8, PAGE_SIZE)
        };
        let mut result = request(RESULT);
        let tty = reply.as_ref().map_or(0, |r| r.words[0]);
        let attempt = (1..=NUM_VTS as u64).contains(&tty);
        if let Ok(reply) = reply {
            if attempt {
                let len = reply.words[2] as usize;
                let password = (1..=MAX_PASSWORD_LEN).contains(&len)
                    .then(|| core::str::from_utf8(&page[..len]).ok())
                    .flatten();
                result.words[1] = tty;
                result.words[2] = reply.words[1];
                result.words[3] = u64::from(self.check_unlock(tty as usize - 1, password));
            }
        }
        page.fill(0);
        core::hint::black_box(page);
        if attempt {
            let _ = sys::ipc_call(SLOT_SERIAL_EP, &result);
        } else if tty == NUM_VTS as u64 + 1 {
            self.sync_console_lock();
        }
    }
}
