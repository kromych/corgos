//! A revocable, output-only foreground stream. The process receives no
//! capability to audiod, the mixer, hardware controls or audio input.
use super::*;

/// Output only. The server selects the mixer input from the caller's PID.
/// No direct audiod capability or microphone operation is exposed here.
pub fn audio_output(mut req: IpcMsg) -> Result<IpcMsg, i32> {
    req.words[5] = req.tag;
    req.tag = PosixOp::AudioOutput as u64;
    let reply = sys::ipc_call(CAP_POSIX_ENDPOINT, &req).map_err(|_| -EIO)?;
    if (reply.words[0] as i64) < 0 {
        return Err(reply.words[0] as i32);
    }
    Ok(reply)
}

const GUARD_NS: u64 = 150_000_000;
const PAGES: usize = (PLAYBACK_MAX_FRAMES * 4).div_ceil(4096);

/// Stream-local counters at sample_ns. Queued frames include any audio
/// submitted to hardware that has not yet reached its playback position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioStatus {
    pub queued_frames: usize,
    pub played_frames: u64,
    pub underruns: u64,
    pub sample_ns: u64,
}

pub struct AudioStream {
    token: u64,
    window: TransferWindow<PAGES>,
    usable: bool,
}

impl AudioStream {
    /// A stream expires after one second without a successful write, on
    /// loss of the foreground job, or when the privileged mixer takes over.
    pub fn open() -> Result<Self, i32> {
        let mut stream = Self {
            token: 0,
            window: TransferWindow::new()?,
            usable: true,
        };
        stream.call(PLAYBACK_OPEN, 0)?;
        Ok(stream)
    }

    /// Submit one complete block of interleaved 48 kHz stereo PCM.
    /// EAGAIN means the whole block would exceed 120 ms of queued audio.
    pub fn try_write(&mut self, pcm: &[i16]) -> Result<AudioStatus, i32> {
        if !self.usable {
            return Err(-EIO);
        }
        if pcm.is_empty() || !pcm.len().is_multiple_of(2) || pcm.len() > PLAYBACK_MAX_FRAMES * 2 {
            return Err(-EINVAL);
        }
        // SAFETY: The aligned private window covers the checked stereo
        // block. A previous transfer has completed and no page is shared
        // with another stream.
        unsafe {
            core::ptr::copy_nonoverlapping(pcm.as_ptr(), self.window.va as *mut i16, pcm.len())
        };
        self.call(PLAYBACK_WRITE, pcm.len() / 2)
    }

    /// Query the audio clock without extending the lease.
    pub fn status(&mut self) -> Result<AudioStatus, i32> {
        self.call(PLAYBACK_STATUS, 0)
    }

    fn call(&mut self, op: u64, frames: usize) -> Result<AudioStatus, i32> {
        let mut req = posix_msg(PosixOp::AudioStream);
        req.words = [
            op,
            self.token,
            frames as u64,
            0,
            0,
            sys::clock_ns().saturating_add(GUARD_NS),
        ];
        if op == PLAYBACK_WRITE {
            req.caps[0] = self.window.cap;
            req.cap_count = 1;
        }
        // A lost reply may leave a frame in use. Do not reuse this mapping.
        let r = sys::ipc_call_timeout(CAP_POSIX_ENDPOINT, &req, GUARD_NS).map_err(|_| {
            self.usable = false;
            -EIO
        })?;
        let [code, token, queued, played, underruns, sample_ns] = r.words;
        if (code as i64) < 0 {
            if code as i32 == -EIO {
                self.usable = false;
            }
            return Err(code as i32);
        }
        if token == 0
            || self.token != 0 && token != self.token
            || queued > PLAYBACK_MAX_FRAMES as u64
        {
            self.usable = false;
            return Err(-EIO);
        }
        self.token = token;
        Ok(AudioStatus {
            queued_frames: queued as usize,
            played_frames: played,
            underruns,
            sample_ns,
        })
    }
}

impl Drop for AudioStream {
    fn drop(&mut self) {
        if self.token != 0 {
            let _ = self.call(PLAYBACK_CLOSE, 0);
        }
    }
}
