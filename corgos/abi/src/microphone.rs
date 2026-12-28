//! Microphone-only protocol. The console consumes fresh local confirmation
//! before posixd may ask the driver to start a bounded capture generation.
use crate::{
    ipc::IpcMsg,
    posix::{PosixOp, EINVAL, ETIMEDOUT},
};

pub const ASK: u64 = 1;
pub const START: u64 = 2;
pub const READ: u64 = 3;
pub const CLOSE: u64 = 4;
pub const BADGE: u64 = 2;
pub const FRAMES: usize = 960;
pub const PERIOD_NS: u64 = 20_000_000;
pub const PROMPT_NS: u64 = 10_000_000_000;
pub const IDLE_NS: u64 = 1_000_000_000;
pub const HARD_NS: u64 = 60_000_000_000;

pub fn validate(msg: &IpcMsg, now: u64) -> Result<(), i32> {
    let [op, token, a, b, c, deadline] = msg.words;
    if msg.tag != PosixOp::Microphone as u64
        || !(ASK..=CLOSE).contains(&op)
        || (op == ASK) != (token == 0)
        || [a, b, c] != [0; 3]
        || msg.cap_count != u8::from(op == READ)
        || (op == READ && msg.caps[0] == 0)
    {
        return Err(-EINVAL);
    }
    if deadline <= now {
        return Err(-ETIMEDOUT);
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub struct Lease {
    pub token: u64,
    pub deadline: u64,
    limit: u64,
}

impl Lease {
    pub fn new(token: u64, now: u64) -> Self {
        Self {
            token,
            deadline: now.saturating_add(IDLE_NS),
            limit: now.saturating_add(HARD_NS),
        }
    }

    /// Only completed reads extend the idle timeout. No operation can
    /// resurrect an expired generation or extend the hard limit.
    pub fn delivered(&mut self, now: u64) -> bool {
        if now >= self.deadline {
            return false;
        }
        self.deadline = now.saturating_add(IDLE_NS).min(self.limit);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_needs_a_valid_generation_and_one_destination() {
        let mut r = IpcMsg {
            tag: PosixOp::Microphone as u64,
            words: [ASK, 0, 0, 0, 0, 10],
            ..IpcMsg::default()
        };
        assert_eq!(validate(&r, 9), Ok(()));
        assert_eq!(validate(&r, 10), Err(-ETIMEDOUT));
        r.words[0] = START;
        assert_eq!(validate(&r, 1), Err(-EINVAL));
        r.words[1] = 9;
        assert_eq!(validate(&r, 1), Ok(()));
        r.words[0] = READ;
        assert_eq!(validate(&r, 1), Err(-EINVAL));
        r.cap_count = 1;
        r.caps[0] = 1;
        assert_eq!(validate(&r, 1), Ok(()));
        r.words[0] = CLOSE;
        assert_eq!(validate(&r, 1), Err(-EINVAL));
        r.cap_count = 0;
        assert_eq!(validate(&r, 1), Ok(()));
    }

    #[test]
    fn microphone_cannot_be_kept_open_or_revived() {
        let mut idle = Lease::new(1, 0);
        assert!(!idle.delivered(IDLE_NS));
        let mut busy = Lease::new(2, 0);
        for n in 1..HARD_NS / PERIOD_NS {
            assert!(busy.delivered(n * PERIOD_NS));
            assert!(busy.deadline <= HARD_NS);
        }
        assert!(!busy.delivered(HARD_NS));
        assert!(!busy.delivered(HARD_NS + 1));
    }
}
