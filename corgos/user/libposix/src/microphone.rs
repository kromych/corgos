//! Explicit physical-console authorization, separate from speaker output.
use super::*;
use corgos_abi::microphone as mic;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MicStatus {
    /// Estimated monotonic start time of this 20 ms block.
    pub sample_ns: u64,
    /// Cumulative mono frames discarded in this generation.
    pub dropped_frames: u64,
}

pub struct Microphone {
    token: u64,
    window: TransferWindow<1>,
    started: bool,
    failed: bool,
}

impl Microphone {
    /// Ask seriald to display a fresh, one-use physical console prompt.
    /// No DMA starts here. Request before entering fullscreen graphics.
    pub fn request() -> Result<Self, i32> {
        let mut s = Self {
            token: 0,
            window: TransferWindow::new()?,
            started: false,
            failed: false,
        };
        s.token = s.call(mic::ASK)?.words[1];
        Ok(s)
    }

    /// EAGAIN while awaiting confirmation. Only an affirmative local
    /// response can start the driver. No prompt is implicitly renewed.
    pub fn try_start(&mut self) -> Result<(), i32> {
        if self.started || self.failed {
            return Err(-EINVAL);
        }
        self.call(mic::START)?;
        self.started = true;
        Ok(())
    }

    /// Wait up to ten seconds for the trusted console prompt.
    pub fn open() -> Result<Self, i32> {
        let mut s = Self::request()?;
        let until = sys::clock_ns().saturating_add(mic::PROMPT_NS);
        while sys::clock_ns() < until {
            match s.try_start() {
                Err(e) if e == -EAGAIN => sys::thread_sleep_ns(25_000_000),
                Ok(()) => return Ok(s),
                Err(e) => return Err(e),
            }
        }
        Err(-ETIMEDOUT)
    }

    /// Receive exactly 20 ms at 48 kHz, mono. On EAGAIN no output is written.
    pub fn try_read(&mut self, mono: &mut [i16; mic::FRAMES]) -> Result<MicStatus, i32> {
        if !self.started || self.failed {
            return Err(-EPERM);
        }
        let [_, _, sample_ns, dropped_frames, ..] = self.call(mic::READ)?.words;
        // SAFETY: The fixed-size mono block fits one private page. posixd
        // completed its foreground recheck and copy before replying.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.window.va as *const i16,
                mono.as_mut_ptr(),
                mic::FRAMES,
            );
            core::ptr::write_bytes(self.window.va as *mut u8, 0, mic::FRAMES * 2);
        }
        Ok(MicStatus {
            sample_ns,
            dropped_frames,
        })
    }

    fn call(&mut self, op: u64) -> Result<IpcMsg, i32> {
        const GUARD_NS: u64 = 250_000_000;
        let mut req = posix_msg(PosixOp::Microphone);
        req.words = [
            op,
            self.token,
            0,
            0,
            0,
            sys::clock_ns().saturating_add(GUARD_NS),
        ];
        if op == mic::READ {
            req.caps[0] = self.window.cap;
            req.cap_count = 1;
        }
        let result = sys::ipc_call_timeout(CAP_POSIX_ENDPOINT, &req, GUARD_NS);
        let err = match result {
            Ok(reply) if (reply.words[0] as i64) < 0 => reply.words[0] as i32,
            Ok(reply)
                if reply.words[1] != 0 && (op == mic::ASK || reply.words[1] == self.token) =>
            {
                return Ok(reply)
            }
            _ => -EIO,
        };
        if err != -EAGAIN {
            self.failed = true;
        }
        Err(err)
    }
}

impl Drop for Microphone {
    fn drop(&mut self) {
        if self.token != 0 {
            let _ = self.call(mic::CLOSE);
        }
    }
}
