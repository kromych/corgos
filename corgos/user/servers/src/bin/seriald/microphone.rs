//! One-shot console confirmation. Only fresh input from the physical
//! foreground VT is accepted. Never use the requesting program's stdin.
use super::*;
use corgos_abi::{
    microphone as mic,
    posix::{EACCES, EAGAIN, EBUSY, EPERM, ETIMEDOUT},
};

pub(super) struct Prompt {
    token: u64,
    expires: u64,
    digits: [u8; 4],
    matched: usize,
    answer: Option<bool>,
    active: bool,
    interrupted: bool,
}

impl TtyMux {
    pub(super) fn end_mic(&mut self) {
        if self.mic.take().is_some() {
            self.write_vt(self.active_vt, b"\r\n[MIC OFF]\r\n", false);
        }
    }

    pub(super) fn mic_input(&mut self, raw: &mut VecDeque<u8>) -> bool {
        let Some(p) = &mut self.mic else { return false };
        if p.active || sys::clock_ns() >= p.expires {
            return false;
        }
        for b in raw.drain(..) {
            if matches!(b, b'q' | b'Q' | 3 | 4 | 27) {
                p.interrupted = true;
                p.answer = Some(false);
            }
            if p.answer.is_some() {
                continue;
            }
            if matches!(b, b'\n' | b'\r') {
                p.answer = Some(p.matched == p.digits.len());
            } else if p.digits.get(p.matched) == Some(&b) {
                p.matched += 1;
            } else {
                p.answer = Some(false);
            }
        }
        true
    }

    fn mic_op(&mut self, msg: &IpcMsg) -> Result<(), i32> {
        let [op, token, generation, deadline, pid, uid] = msg.words;
        if token == 0
            || self.is_secondary
            || self.vt_generation != generation
            || !self.lock.synced()
            || self.lock.locked(self.active_vt)
        {
            return Err(-EPERM);
        }
        if op == mic::CLOSE && self.mic.as_ref().is_some_and(|p| p.token == token) {
            self.end_mic();
            return Ok(());
        }
        let now = sys::clock_ns();
        if deadline <= now {
            return Err(-ETIMEDOUT);
        }
        if self.ring.is_some_and(|r| r.is_gfx_active()) {
            return Err(-EBUSY);
        }
        if op == mic::ASK {
            if self.mic.as_ref().is_some_and(|p| p.expires > now) {
                return Err(-EBUSY);
            }
            let mut digits = [0; 4];
            sys::random_bytes(&mut digits);
            for b in &mut digits {
                *b = b'0' + *b % 10;
            }
            self.mic = Some(Prompt {
                token,
                expires: deadline.min(now.saturating_add(mic::PROMPT_NS)),
                digits,
                matched: 0,
                answer: None,
                active: false,
                interrupted: false,
            });
            self.esc_meta_pending = false;
            let text = alloc::format!(
                "\r\n[MIC OFF] Allow microphone for PID {pid}, UID {uid} for up to 60 seconds?\r\nType {} then Enter to allow, any other key to deny: ",
                core::str::from_utf8(&digits).unwrap_or("")
            );
            self.write_vt(self.active_vt, text.as_bytes(), false);
            return Ok(());
        }
        let prompt = self.mic.as_mut().ok_or(-EPERM)?;
        if prompt.token != token || op != mic::START || prompt.active {
            return Err(-EPERM);
        }
        if now >= prompt.expires {
            return Err(-ETIMEDOUT);
        }
        if prompt.interrupted {
            return Err(-corgos_abi::posix::EINTR);
        }
        match prompt.answer {
            None => Err(-EAGAIN),
            Some(false) => Err(-EACCES),
            Some(true) => {
                prompt.active = true;
                prompt.expires = now.saturating_add(mic::HARD_NS);
                self.write_vt(self.active_vt, b"\r\n\x1b[1;31m[MIC ON]\x1b[0m\r\n", false);
                Ok(())
            }
        }
    }

    pub(super) fn mic_request(&mut self, msg: &IpcMsg) -> IpcMsg {
        let mut reply = IpcMsg::default();
        reply.words[0] = self.mic_op(msg).err().unwrap_or(0) as u64;
        reply.words[1] = msg.words[1];
        reply
    }
}
