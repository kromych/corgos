//! Per-VT idle deadlines and non-echoed password collection for seriald.
//! Only the trusted session owner in posixd can approve a submitted attempt.
use crate::auth::MAX_PASSWORD_LEN;
use corgos_abi::ipc::IpcMsg;

/// Per process. Only the automatic saver opts in when it takes raw mode.
/// A mode change by a different process or on a different tty cannot
/// acknowledge its lock notification.
#[derive(Default)]
pub struct IdleWatch(Option<(u8, u64)>);

impl IdleWatch {
    pub fn set_mode(&mut self, tty: u8, mode: &IpcMsg, generation: u64) {
        if mode.words[1] == 0 && mode.words[3] == 1 {
            self.0 = Some((tty, generation));
        } else if self.0.is_some_and(|(t, _)| t == tty) {
            self.0 = None;
        }
    }

    /// SerialRead and Poll reserve the same two words for this observation.
    pub fn attach(&self, tty: u8, req: &mut IpcMsg) -> bool {
        let Some((_, generation)) = self.0.filter(|&(t, _)| t == tty) else {
            return false;
        };
        req.words[3] = 1;
        req.words[4] = generation;
        true
    }

    pub fn decode(req: &IpcMsg) -> Option<u64> {
        (req.words[3] == 1).then_some(req.words[4])
    }
}

pub struct ConsoleLock<const N: usize> {
    synced: bool,
    armed: u64,
    locked: u64,
    last: [u64; N],
    generation: [u64; N],
    timeout: u64,
    epoch: u64,
    submitted: bool,
    escape: Escape,
    secret: [u8; MAX_PASSWORD_LEN],
    len: usize,
}

enum Escape {
    None,
    Start,
    Sequence,
}

#[derive(PartialEq, Eq, Debug)]
pub enum Input {
    More,
    Reset,
    Submit,
}

impl<const N: usize> ConsoleLock<N> {
    pub fn new(epoch: u64) -> Self {
        Self {
            synced: false,
            armed: 0,
            locked: 0,
            last: [0; N],
            generation: [epoch; N],
            timeout: 0,
            epoch,
            submitted: false,
            escape: Escape::None,
            secret: [0; MAX_PASSWORD_LEN],
            len: 0,
        }
    }

    pub fn synced(&self) -> bool {
        self.synced
    }

    pub fn armed_mask(&self) -> u64 {
        self.armed
    }

    pub fn locked(&self, vt: usize) -> bool {
        self.locked & (1 << vt) != 0
    }

    /// Snapshot when the idle saver takes the terminal. Unlock and login
    /// changes invalidate only this VT, even between two polls.
    pub fn generation(&self, vt: usize) -> u64 {
        self.generation[vt]
    }

    pub fn interrupted(&self, vt: usize, watch: Option<u64>) -> bool {
        self.locked(vt) || watch.is_some_and(|seen| seen != self.generation(vt))
    }

    pub fn configure(&mut self, active: usize, mask: u64, seconds: u32, now: u64) {
        // A driver restart loses the last activity times. Require fresh
        // authentication for existing sessions, even if the timer is now off.
        if !self.synced {
            self.locked = mask;
            self.synced = true;
        }
        for vt in 0..N {
            if (mask ^ self.armed) & (1 << vt) != 0 {
                self.last[vt] = now;
                self.generation[vt] = self.generation[vt].wrapping_add(1);
            }
        }
        if self.locked(active) && mask & (1 << active) == 0 {
            self.cancel();
        }
        self.locked &= mask;
        self.armed = mask;
        self.timeout = u64::from(seconds) * 1_000_000_000;
    }

    pub fn activity(&mut self, vt: usize, now: u64) {
        if !self.locked(vt) {
            self.last[vt] = self.last[vt].max(now);
        }
    }

    /// Return the time to the next deadline, or zero for indefinite sleep.
    /// Check again before dispatching input in case a timer raced with a key.
    pub fn expire(&mut self, vt: usize, now: u64) -> u64 {
        if self.timeout == 0 || self.armed & (1 << vt) == 0 || self.locked(vt) {
            return 0;
        }
        let remaining = self.last[vt]
            .saturating_add(self.timeout)
            .saturating_sub(now);
        if remaining == 0 {
            self.locked |= 1 << vt;
        }
        remaining
    }

    fn wipe(&mut self) {
        self.secret.fill(0);
        core::hint::black_box(&self.secret);
        self.len = 0;
    }

    pub fn cancel(&mut self) {
        self.wipe();
        self.submitted = false;
        self.escape = Escape::None;
        self.epoch = self.epoch.wrapping_add(1);
    }

    pub fn input(&mut self, byte: u8) -> Input {
        if self.submitted {
            return Input::More;
        }
        // Consume navigation sequences and UART Alt+digit shortcuts, even
        // when the driver delivered them in separate interrupt batches.
        match core::mem::replace(&mut self.escape, Escape::None) {
            Escape::Start if matches!(byte, b'[' | b'O') => {
                self.escape = Escape::Sequence;
                return Input::More;
            }
            Escape::Start if byte.is_ascii_digit() => return Input::More,
            Escape::Sequence if (0x20..=0x7e).contains(&byte) => {
                if byte < 0x40 {
                    self.escape = Escape::Sequence;
                }
                return Input::More;
            }
            _ => {}
        }
        match byte {
            27 => {
                self.escape = Escape::Start;
                Input::More
            }
            b'\r' | b'\n' if self.len > 0 && self.len <= MAX_PASSWORD_LEN => {
                self.submitted = true;
                Input::Submit
            }
            b'\r' | b'\n' | 3 | 4 | 21 | 26 => {
                self.cancel();
                Input::Reset
            }
            8 | 127 if self.len <= MAX_PASSWORD_LEN => {
                while self.len > 0 {
                    self.len -= 1;
                    let byte = core::mem::take(&mut self.secret[self.len]);
                    if byte & 0xc0 != 0x80 {
                        break;
                    }
                }
                Input::More
            }
            32..=126 | 128..=255 if self.len <= MAX_PASSWORD_LEN => {
                // A too-long line is invalid until reset, never truncated.
                if self.len < MAX_PASSWORD_LEN {
                    self.secret[self.len] = byte;
                }
                self.len += 1;
                Input::More
            }
            _ => Input::More,
        }
    }

    pub fn take(&mut self, dst: &mut [u8; MAX_PASSWORD_LEN]) -> Option<(u64, usize)> {
        if !self.submitted || self.len == 0 {
            return None;
        }
        let n = self.len;
        dst[..n].copy_from_slice(&self.secret[..n]);
        self.wipe();
        Some((self.epoch, n))
    }

    pub fn complete(&mut self, vt: usize, epoch: u64, success: bool, now: u64) -> bool {
        if !self.locked(vt) || !self.submitted || self.len != 0 || self.epoch != epoch {
            return false;
        }
        self.cancel();
        if success {
            self.locked &= !(1 << vt);
            self.last[vt] = now;
            self.generation[vt] = self.generation[vt].wrapping_add(1);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SEC: u64 = 1_000_000_000;

    #[test]
    fn idle_saver_observes_unlock_even_if_it_never_polled_while_locked() {
        let mut lock = ConsoleLock::<2>::new(u64::MAX - 1);
        lock.configure(0, 0, 5, 0);
        lock.configure(0, 3, 5, 0);
        let saver = Some(lock.generation(0));
        let other = Some(lock.generation(1));
        assert!(!lock.interrupted(0, saver));
        lock.expire(0, 5 * SEC);
        lock.input(b'a');
        assert_eq!(lock.input(b'\n'), Input::Submit);
        let (epoch, _) = lock.take(&mut [0; MAX_PASSWORD_LEN]).unwrap();
        assert!(lock.complete(0, epoch, true, 6 * SEC));

        // First poll after painting, then a pending read. Neither may
        // consume a command typed for the restored shell.
        assert!(lock.interrupted(0, saver));
        assert!(lock.interrupted(0, saver));
        assert!(!lock.interrupted(0, None));
        assert!(!lock.interrupted(1, other));
        let fresh = Some(lock.generation(0));
        assert_eq!(fresh, Some(0));
        assert!(!lock.interrupted(0, fresh));
        lock.configure(0, 3, 60, 6 * SEC);
        assert!(!lock.interrupted(0, fresh));
        lock.configure(0, 2, 60, 7 * SEC);
        lock.configure(0, 3, 60, 8 * SEC);
        assert!(lock.interrupted(0, fresh));
        assert!(!lock.interrupted(0, Some(lock.generation(0))));
    }

    #[test]
    fn deadlines_are_independent_and_disabled_policy_cannot_unlock() {
        let mut lock = ConsoleLock::<3>::new(41);
        lock.configure(0, 0, 5, 0);
        lock.configure(0, 3, 5, SEC);
        lock.activity(0, 4 * SEC);
        assert_eq!(lock.expire(0, 6 * SEC), 3 * SEC);
        assert_eq!(lock.expire(1, 6 * SEC), 0);
        assert!(lock.locked(1));
        assert_eq!(lock.expire(2, 60 * SEC), 0);
        assert!(!lock.locked(2));
        lock.configure(1, 3, 0, 7 * SEC);
        lock.activity(1, 20 * SEC);
        assert!(lock.locked(1));
        assert_eq!(lock.expire(0, 30 * SEC), 0);
        assert!(!lock.locked(0));
    }

    #[test]
    fn restart_interrupts_and_stale_approval_never_release_a_session() {
        let mut lock = ConsoleLock::<2>::new(123);
        lock.configure(0, 1, 5, 0);
        assert!(lock.locked(0));
        for key in [3, 4, 26, 21] {
            lock.input(b'x');
            assert_eq!(lock.input(key), Input::Reset);
            assert!(lock.locked(0));
        }
        for &b in "ü\u{8}co\x1b2rr\x1b[3~ect\x1b[A\nextra".as_bytes() {
            lock.input(b);
        }
        let mut dst = [0; MAX_PASSWORD_LEN];
        let (epoch, n) = lock.take(&mut dst).unwrap();
        assert_eq!(&dst[..n], b"correct");
        assert_eq!(lock.secret, [0; MAX_PASSWORD_LEN]);
        assert!(!lock.complete(0, epoch - 1, true, 0));
        assert!(lock.complete(0, epoch, false, 0));
        assert!(lock.locked(0));
        lock.input(b'a');
        lock.input(b'\r');
        let (next, _) = lock.take(&mut dst).unwrap();
        assert!(!lock.complete(0, epoch, true, 0));
        assert!(lock.complete(0, next, true, SEC));
        assert!(!lock.locked(0));
        assert_eq!(lock.expire(0, 2 * SEC), 4 * SEC);
    }

    #[test]
    fn logout_invalidates_submission_and_long_password_never_truncates() {
        let mut lock = ConsoleLock::<1>::new(0);
        lock.configure(0, 1, 5, 0);
        for _ in 0..=MAX_PASSWORD_LEN {
            lock.input(b'a');
        }
        assert_eq!(lock.input(b'\n'), Input::Reset);
        assert_eq!(lock.input(b'\r'), Input::Reset);
        lock.input(b'p');
        assert_eq!(lock.input(b'\n'), Input::Submit);
        let (epoch, _) = lock.take(&mut [0; MAX_PASSWORD_LEN]).unwrap();
        lock.configure(0, 0, 5, 0);
        lock.configure(0, 1, 5, 0);
        lock.expire(0, 5 * SEC);
        assert!(!lock.complete(0, epoch, true, 5 * SEC));
        assert!(lock.locked(0));
    }
}
