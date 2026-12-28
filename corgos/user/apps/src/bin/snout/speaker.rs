//! A quiet or missing output device does not grant authority to raw audio.
//! Keep the current call viewable if the output is busy or revoked.
use super::posix;
use corgos_abi::posix::EAGAIN;
use corgos_rtc::Receiver;

#[derive(Default)]
pub(super) struct Speaker {
    stream: Option<posix::AudioStream>,
    status: Option<posix::AudioStatus>,
    failed: bool,
    check: u64,
    scratch: alloc::vec::Vec<i16>,
    pub frames: u64,
    /// All transitions to empty reported by the playback driver.
    pub drains: u64,
    /// Discontinuities with consecutive sequence numbers and skipped audio.
    pub dtx: u64,
    pub underruns: u64,
    pending_drain: bool,
}

impl Speaker {
    /// Half duplex until we can measure acoustic echo and route headsets.
    pub fn suspend(&mut self, rx: &mut Receiver, ms: u64) {
        self.stream = None;
        self.status = None;
        self.pending_drain = false;
        if let Some(mut buffer) = rx.playout(ms) {
            for _ in 0..8 {
                if buffer.pop().is_none() {
                    break;
                }
            }
        }
    }

    fn observe(&mut self, status: posix::AudioStatus) {
        let drains = status
            .underruns
            .saturating_sub(self.status.map_or(0, |s| s.underruns));
        self.drains += drains;
        self.underruns += drains;
        self.pending_drain |= drains != 0;
        self.status = Some(status);
    }

    fn pump(&mut self, rx: &mut Receiver, now: u64) -> Result<(), i32> {
        let Some(mut buffer) = rx.playout(now) else {
            self.stream = None;
            self.status = None;
            self.pending_drain = false;
            return Ok(());
        };
        if self.failed || now < self.check {
            return Ok(());
        }
        // A status IPC cannot make progress with no packets ready. The
        // cached sample clock still tells us when to check for a drain.
        if !buffer.has_pending() && self.queued_at(now) != 0 {
            return Ok(());
        }
        self.check = now + 5;
        if let Some(sink) = &mut self.stream {
            let status = sink.status()?;
            self.observe(status);
        }
        // Batch adjacent blocks into one IPC, including at most 120 ms
        // across the driver, pending DMA and this write.
        self.scratch.clear();
        let queued = self.status.map_or(0, |s| s.queued_frames);
        let before = buffer.dtx();
        let mut resumed = false;
        for _ in 0..8 {
            let Some(block) = buffer.pop_for_sink(queued + self.scratch.len() / 2) else {
                break;
            };
            let first = self.scratch.is_empty();
            self.scratch.extend_from_slice(block);
            if first {
                resumed = buffer.dtx() != before;
            }
        }
        self.dtx += buffer.dtx() - before;
        if !self.scratch.is_empty() {
            if self.stream.is_none() {
                self.stream = Some(posix::AudioStream::open()?);
            }
            let sink = self.stream.as_mut().unwrap();
            let result = sink.try_write(&self.scratch);
            self.scratch.fill(0);
            core::hint::black_box(&self.scratch);
            match result {
                Ok(status) => {
                    self.frames += (self.scratch.len() / 2) as u64;
                    self.observe(status);
                    // A drain is a genuine underrun unless the next decoded
                    // RTP packet proves the sender intentionally skipped time.
                    if self.pending_drain && resumed {
                        self.underruns -= 1;
                    }
                    self.pending_drain = false;
                }
                Err(e) if e == -EAGAIN => {}
                Err(e) => return Err(e),
            }
        } else if queued == 0 && self.pending_drain {
            // Release an empty sink during silence. Polling status alone
            // never renews the lease. Reopen only with a fresh batch.
            self.stream = None;
            self.status = None;
        }
        if let Some(s) = self.status {
            self.check = now
                + (s.queued_frames as u64 / 48)
                    .saturating_sub(90)
                    .clamp(3, 12);
        }
        Ok(())
    }

    pub fn update(&mut self, rx: &mut Receiver, now: u64) {
        if self.pump(rx, now).is_err() {
            self.stream = None;
            self.status = None;
            self.failed = true;
            posix::pprintln!("snout: audio output unavailable");
        }
    }
    pub fn failed(&self) -> bool {
        self.failed
    }
    fn queued_at(&self, now: u64) -> usize {
        let Some(s) = self.status else { return 0 };
        let elapsed = now.saturating_sub(s.sample_ns / 1_000_000).min(120) as usize;
        s.queued_frames.saturating_sub(elapsed * 48)
    }

    pub fn delay(&self, rx: &Receiver, now: u64) -> u64 {
        let queued = self.queued_at(now);
        if queued == 0 {
            0
        } else {
            rx.video_delay(queued, now)
        }
    }
}
