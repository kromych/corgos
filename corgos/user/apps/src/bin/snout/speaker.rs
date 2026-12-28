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
    pub underruns: u64,
}

impl Speaker {
    fn pump(&mut self, rx: &mut Receiver, now: u64) -> Result<(), i32> {
        let Some(buffer) = &mut rx.sound else {
            self.stream = None;
            self.status = None;
            return Ok(());
        };
        if self.failed || now < self.check {
            return Ok(());
        }
        self.check = now + 5;
        if let Some(sink) = &mut self.stream {
            self.status = Some(sink.status()?);
        }
        // Batch adjacent 20 ms blocks into one IPC. At most 80 ms queued
        // leaves room for an entire last block under the 120 ms sink limit.
        self.scratch.clear();
        let queued = self.status.map_or(0, |s| s.queued_frames);
        for _ in 0..8 {
            if queued + self.scratch.len() / 2 >= 3840 {
                break;
            }
            let Some(block) = buffer.pop(now) else { break };
            self.scratch.extend_from_slice(block);
        }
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
                    self.status = Some(status);
                }
                Err(e) if e == -EAGAIN => {}
                Err(e) => return Err(e),
            }
        }
        if let Some(s) = self.status {
            self.underruns = s.underruns;
            self.check = now
                + (s.queued_frames as u64 / 48)
                    .saturating_sub(55)
                    .clamp(3, 20);
        }
        Ok(())
    }

    pub fn update(&mut self, rx: &mut Receiver, now: u64) {
        if self.pump(rx, now).is_err() {
            self.stream = None;
            self.status = None;
            self.failed = true;
            posix::pprintln!("snout: audio output unavailable, continuing with video");
        }
    }
    pub fn delay(&self, rx: &Receiver, now: u64) -> u64 {
        let Some(s) = self.status else { return 0 };
        let elapsed = now.saturating_sub(s.sample_ns / 1_000_000).min(120) as usize;
        let queued = s.queued_frames.saturating_sub(elapsed * 48);
        if queued == 0 {
            0
        } else {
            rx.video_delay(queued, now)
        }
    }
}
