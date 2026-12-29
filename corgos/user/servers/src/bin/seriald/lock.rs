//! Keep lock input ahead of the TTY line discipline. Only posixd holds
//! the service endpoint. Notify it to pull a password, never call it here:
//! posixd may already be blocked in a synchronous serial request.
use super::*;
use corgos_abi::fbcon::FB_LOCK_VT;
use corgos_elf_posix::auth::MAX_PASSWORD_LEN;
use corgos_elf_posix::console_lock::Input;
use corgos_servers::console_lock::{CONFIG, RESULT, TAKE};
use corgos_servers::WAKE_LOCK_BIT;

const _: () = assert!(NUM_VTS == FB_LOCK_VT);
const PROMPT: &[u8] = b"\x1b[0m\x1b[?25h\x1b[2J\x1b[HConsole locked. Login password: ";
const RETRY: &[u8] = b"\x1b[0m\x1b[2J\x1b[HConsole locked. Try again. Login password: ";
const CLEAR: &[u8] = b"\x1b[0m\x1b[?25h\x1b[2J\x1b[H";

impl TtyMux {
    fn lock_prompt(&mut self, text: &[u8]) {
        if self.is_fb || self.mirror_fb {
            let _ = sys::fb_console_write_vt(CAP_PERF_READER, FB_LOCK_VT as u8, text);
        }
        if !self.is_fb {
            self.tx_q.clear();
            enqueue_tx_buf(&mut self.tx_q, text);
        }
    }

    pub(super) fn show_lock(&mut self) {
        self.end_mic();
        self.esc_meta_deadline = None;
        self.tx_q.clear();
        let ch = &mut self.vts[self.active_vt];
        ch.ready_rx.clear();
        ch.line_edit.clear();
        ch.sigint_pending = false;
        ch.sigtstp_pending = false;
        self.lock_prompt(PROMPT);
        if self.is_fb || self.mirror_fb {
            let _ = sys::fb_console_switch_vt(CAP_PERF_READER, FB_LOCK_VT as u8);
        }
        if let Some(ring) = self.ring {
            ring.set_console_locked(true);
            let _ = sys::notify_signal(SLOT_INPUT_NOTIF, 1);
        }
        // Drop in-flight camera access. The auto saver polls for POLLPRI
        // so it can restore the shell behind the lock without a synthetic key.
        self.notify_lock_change();
    }

    fn notify_lock_change(&mut self) {
        self.vt_generation = self.vt_generation.wrapping_add(1);
        let bit = 1 << (WAKE_VT_BASE_BIT + self.active_vt as u32);
        let _ = sys::notify_signal(SLOT_WAKE_NOTIF, bit | 1);
    }

    fn restore_vt(&mut self) {
        self.tx_q.clear();
        if self.is_fb || self.mirror_fb {
            let _ = sys::fb_console_switch_vt(CAP_PERF_READER, self.active_vt as u8);
        }
        if !self.is_fb {
            enqueue_tx_buf(&mut self.tx_q, CLEAR);
            let replay = self.vts[self.active_vt].replay_buf.make_contiguous();
            enqueue_tx_buf(&mut self.tx_q, replay);
        }
        if let Some(ring) = self.ring {
            ring.set_console_locked(false);
            let _ = sys::notify_signal(SLOT_INPUT_NOTIF, 1);
        }
        self.notify_lock_change();
    }

    /// Called before sleeping and before dispatching a wakeup. Video frames
    /// and console output never count as activity.
    pub(super) fn lock_deadline(&mut self, hw: &mut SerialHw) -> u64 {
        if self.is_secondary || self.lock.armed_mask() & (1 << self.active_vt) == 0 {
            return 0;
        }
        let now = sys::clock_ns();
        if let Some(due) = self.attempt_deadline {
            if due > now {
                return due - now;
            }
            self.attempt_deadline = None;
            self.lock.cancel();
            self.lock_prompt(RETRY);
            hw.pump_tx(self.active_vt, &mut self.tx_q);
        }
        if self.lock.locked(self.active_vt) {
            return 0;
        }
        if let Some(ring) = self.ring {
            let last = ring.last_gfx_input_ns();
            if last > self.vt_since {
                self.lock.activity(self.active_vt, last);
            }
        }
        let delay = self.lock.expire(self.active_vt, now);
        if self.lock.locked(self.active_vt) {
            self.show_lock();
            hw.pump_tx(self.active_vt, &mut self.tx_q);
        }
        delay
    }

    pub(super) fn lock_input(&mut self, raw: &mut VecDeque<u8>) {
        // Ignore any bytes trailing a submission, including pasted commands.
        let mut finished = false;
        for b in raw.iter_mut() {
            let byte = core::mem::take(b);
            if finished || !self.lock.synced() {
                continue;
            }
            match self.lock.input(byte) {
                Input::More => {}
                Input::Reset => self.lock_prompt(PROMPT),
                Input::Submit => {
                    self.attempt_deadline = Some(sys::clock_ns().saturating_add(10_000_000_000));
                    let _ = sys::notify_signal(SLOT_WAKE_NOTIF, 1 << WAKE_LOCK_BIT);
                    finished = true;
                }
            }
        }
        raw.clear();
    }

    pub(super) fn lock_request(&mut self, msg: &IpcMsg, scratch: u64) -> IpcMsg {
        let mut reply = IpcMsg::default();
        let vt = self.active_vt;
        let now = sys::clock_ns();
        match msg.words[0] {
            CONFIG if msg.words[1] < 1 << NUM_VTS && msg.words[2] <= 86_400 => {
                let was_locked = self.lock.locked(vt);
                let interrupted =
                    !self.lock.synced() && self.ring.is_some_and(|r| r.console_locked());
                let removed = self.lock.armed_mask() & !msg.words[1];
                for i in 0..NUM_VTS {
                    if removed & (1 << i) != 0 {
                        self.vts[i].replay_buf.clear();
                        self.vts[i].ready_rx.clear();
                        self.vts[i].line_edit.clear();
                        if self.is_fb || self.mirror_fb {
                            let _ = sys::fb_console_write_vt(CAP_PERF_READER, i as u8, CLEAR);
                        }
                    }
                }
                self.lock
                    .configure(vt, msg.words[1], msg.words[2] as u32, now);
                if self.lock.locked(vt) && !was_locked {
                    self.show_lock();
                } else if (was_locked || interrupted) && !self.lock.locked(vt) {
                    self.attempt_deadline = None;
                    self.restore_vt();
                }
            }
            TAKE if !self.lock.synced() => reply.words[0] = NUM_VTS as u64 + 1,
            TAKE if self.lock.locked(vt) && msg.cap_count == 1 => {
                if sys::vm_map(
                    CAP_SELF_ASPACE,
                    msg.caps[0],
                    scratch,
                    VmPerms::READ | VmPerms::WRITE,
                    1,
                )
                .is_ok()
                {
                    // SAFETY: scratch maps the dedicated RW posixd request page
                    // for this synchronous call. MAX_PASSWORD_LEN fits in a page.
                    let dst = unsafe { &mut *(scratch as *mut [u8; MAX_PASSWORD_LEN]) };
                    if let Some((epoch, len)) = self.lock.take(dst) {
                        reply.words[0] = (vt + 1) as u64;
                        reply.words[1] = epoch;
                        reply.words[2] = len as u64;
                    }
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch, 1);
                }
            }
            TAKE => {}
            RESULT if msg.words[1] == (vt + 1) as u64 => {
                let ok = msg.words[3] == 1;
                if self.lock.complete(vt, msg.words[2], ok, now) {
                    self.attempt_deadline = None;
                    if ok {
                        self.restore_vt();
                    } else {
                        self.lock_prompt(RETRY);
                    }
                }
            }
            _ => reply.words[0] = (-corgos_abi::posix::EINVAL as i64) as u64,
        }
        for cap in msg.caps.iter().take(msg.cap_count as usize) {
            let _ = sys::cap_delete(*cap);
        }
        reply
    }
}
