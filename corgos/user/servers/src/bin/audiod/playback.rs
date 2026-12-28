//! A single leased stream may use the existing output while the raw mixer
//! is idle. A privileged mixer write or a flush of input zero revokes that stream.
use super::*;
use corgos_abi::posix::{
    playback_request, EAGAIN, EBUSY, EFAULT, EIO, EPERM, ETIMEDOUT, PLAYBACK_CLOSE,
    PLAYBACK_IDLE_NS, PLAYBACK_MAX_FRAMES, PLAYBACK_OPEN, PLAYBACK_RELAY_BADGE, PLAYBACK_WRITE,
};

const _: () = assert!(PLAYBACK_MAX_FRAMES * 4 <= AUDIO_MAX_IPC_BYTES);

impl HdaHw {
    /// The mixer counts frames copied into DMA. Discount those still ahead
    /// of the hardware playback position in this and later periods.
    fn pending(&self) -> usize {
        let pos = self.r32(hda_sd_base(self.out_sd_idx) + HDA_SD_LPIB) as usize % RING_DMA_BYTES;
        let current = pos / PERIOD_BYTES;
        let played = (pos % PERIOD_BYTES / 4).min(self.period_frames[current]);
        self.period_frames.iter().sum::<usize>() - played
    }

    fn discard(&mut self) {
        // SAFETY: The full PCM DMA span is mapped RW for this device.
        // audiod is the sole writer. The controller only reads these bytes.
        unsafe { core::ptr::write_bytes(self.pcm_dma_va as *mut u8, 0, RING_DMA_BYTES) };
        self.period_frames.fill(0);
    }
}

#[derive(Default)]
pub(super) struct Playback {
    generation: u64,
    until: u64,
    played_at_open: u64,
    underruns_at_open: u64,
}

impl Playback {
    pub(super) fn active(&self) -> bool {
        self.until != 0
    }

    pub(super) fn cancel(&mut self, ring: &mut PcmPlaybackRing, hw: &mut Option<HdaHw>) {
        if self.active() {
            self.until = 0;
            ring.revoke();
            if let Some(h) = hw {
                h.discard();
            }
        }
    }

    pub(super) fn expire(&mut self, ring: &mut PcmPlaybackRing, hw: &mut Option<HdaHw>) {
        if self.active() && sys::clock_ns() >= self.until {
            self.cancel(ring, hw);
        }
    }

    fn request(
        &mut self,
        msg: &IpcMsg,
        va: u64,
        ring: &mut PcmPlaybackRing,
        hw: &mut Option<HdaHw>,
    ) -> Result<IpcMsg, i32> {
        if msg.badge != PLAYBACK_RELAY_BADGE {
            return Err(-EPERM);
        }
        self.expire(ring, hw);
        let now = sys::clock_ns();
        playback_request(msg, now)?;
        let [op, token, frames, ..] = msg.words;
        let pending = hw.as_ref().map_or(0, HdaHw::pending);
        if op == PLAYBACK_OPEN {
            if self.active() || pending + ring.queued_frames() != 0 {
                return Err(-EBUSY);
            }
            self.generation = self.generation.wrapping_add(1).max(1);
            self.until = now.saturating_add(PLAYBACK_IDLE_NS);
            self.played_at_open = ring.frames_played;
            self.underruns_at_open = ring.underruns;
            ring.revoke();
        } else if !self.active() || token != self.generation {
            return Err(-ETIMEDOUT);
        } else if op == PLAYBACK_WRITE {
            if pending + ring.queued_frames() + frames as usize > PLAYBACK_MAX_FRAMES {
                return Err(-EAGAIN);
            }
            let bytes = frames as usize * 4;
            let pages = bytes.div_ceil(PAGE_SIZE) as u64;
            sys::vm_map(CAP_SELF_ASPACE, msg.caps[0], va, VmPerms::READ, pages)
                .map_err(|_| -EFAULT)?;
            // SAFETY: The checked frame count fits the mapped, read-only
            // span. PCM data is copied immediately into the private ring.
            let pcm = unsafe { core::slice::from_raw_parts(va as *const u8, bytes) };
            let accepted = ring.push_pcm_bytes(pcm, AUDIO_OUTPUT_RATE, AUDIO_OUTPUT_CHANNELS);
            if sys::vm_unmap(CAP_SELF_ASPACE, va, pages).is_err() || accepted != bytes {
                self.cancel(ring, hw);
                return Err(-EIO);
            }
            self.until = now.saturating_add(PLAYBACK_IDLE_NS);
        }
        let played = ring
            .frames_played
            .wrapping_sub(self.played_at_open)
            .saturating_sub(pending as u64);
        let reply = IpcMsg {
            words: [
                0,
                self.generation,
                (pending + ring.queued_frames()) as u64,
                played,
                ring.underruns.wrapping_sub(self.underruns_at_open),
                now,
            ],
            ..IpcMsg::default()
        };
        if op == PLAYBACK_CLOSE {
            self.cancel(ring, hw);
        }
        Ok(reply)
    }

    pub(super) fn handle(
        &mut self,
        msg: &IpcMsg,
        reply_cap: CapId,
        va: u64,
        ring: &mut PcmPlaybackRing,
        hw: &mut Option<HdaHw>,
    ) {
        if reply_cap != 0 {
            let result = self.request(msg, va, ring, hw);
            let reply = result.unwrap_or_else(|e| IpcMsg {
                words: [e as u64, 0, 0, 0, 0, 0],
                ..IpcMsg::default()
            });
            if sys::ipc_reply(reply_cap, &reply).is_err() && result.is_ok() {
                self.cancel(ring, hw);
            }
        }
        for &cap in msg.caps.iter().take(msg.cap_count as usize) {
            let _ = sys::cap_delete(cap);
        }
    }
}
