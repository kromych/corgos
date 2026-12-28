//! Stereo PCM ring buffer, linear resampler, and master volume attenuator (`#![forbid(unsafe_code)]`).
//!
//! Converts incoming 16-bit mono/stereo PCM at arbitrary sample rates (e.g. Doom's 22,050 Hz
//! or 44,100 Hz) to native 48,000 Hz stereo `i16` frames with safe default 10% master volume.

use crate::protocol::{AUDIO_OUTPUT_RATE, DEFAULT_VOLUME_PCT};
use alloc::vec;
use alloc::vec::Vec;

/// Ring capacity in stereo frames (`32,768` frames @ 48 kHz = ~682 ms).
pub const MIXER_RING_FRAMES: usize = 32_768;
const MIXER_RING_MASK: usize = MIXER_RING_FRAMES - 1;

/// Stereo 48 kHz PCM playback ring with resampling, volume scaling, and click-free underrun fade.
pub struct PcmPlaybackRing {
    buf: Vec<[i16; 2]>,
    head: usize,
    tail: usize,
    volume_pct: u32,
    muted: bool,
    last_sample: [i16; 2],
    playing: bool,
    pub frames_played: u64,
    pub underruns: u64,
}

impl PcmPlaybackRing {
    pub fn new() -> Self {
        Self {
            buf: vec![[0, 0]; MIXER_RING_FRAMES],
            head: 0,
            tail: 0,
            volume_pct: DEFAULT_VOLUME_PCT,
            muted: false,
            last_sample: [0, 0],
            playing: false,
            frames_played: 0,
            underruns: 0,
        }
    }

    pub fn volume_pct(&self) -> u32 {
        self.volume_pct
    }

    pub fn set_volume_pct(&mut self, pct: u32) {
        self.volume_pct = pct.min(100);
    }

    pub fn is_muted(&self) -> bool {
        self.muted
    }

    pub fn set_muted(&mut self, muted: bool) {
        self.muted = muted;
    }

    pub fn toggle_mute(&mut self) -> bool {
        self.muted = !self.muted;
        self.muted
    }

    /// Adjust master volume by signed `delta` (`-100..=100`). Unmutes automatically if raising volume.
    pub fn adjust_volume(&mut self, delta: i32) -> (u32, bool) {
        let next = (self.volume_pct as i32 + delta).clamp(0, 100) as u32;
        self.volume_pct = next;
        if delta > 0 && self.muted {
            self.muted = false;
        }
        (self.volume_pct, self.muted)
    }

    /// Effective hardware volume percentage (`0` while muted).
    pub fn effective_volume_pct(&self) -> u32 {
        if self.muted {
            0
        } else {
            self.volume_pct
        }
    }

    /// Discard all queued frames immediately without clicks (decaying `last_sample` on next period).
    pub fn clear_queue(&mut self) {
        self.head = self.tail;
        self.playing = false;
    }

    /// A revoked stream must leave neither queued samples nor a fade
    /// from its last frame in the next user's playback.
    pub fn revoke(&mut self) {
        self.clear_queue();
        self.last_sample = [0, 0];
    }

    pub fn queued_frames(&self) -> usize {
        self.tail.wrapping_sub(self.head)
    }

    pub fn free_frames(&self) -> usize {
        MIXER_RING_FRAMES.saturating_sub(self.queued_frames() + 1)
    }

    /// Push little-endian 16-bit PCM bytes (`channels` = 1 or 2, `src_rate` Hz),
    /// resampling linearly to 48,000 Hz stereo. Returns source byte count accepted.
    pub fn push_pcm_bytes(&mut self, pcm_le: &[u8], src_rate: u32, channels: u32) -> usize {
        let ch = if channels == 1 { 1usize } else { 2usize };
        let frame_bytes = ch * 2;
        let src_frames = pcm_le.len() / frame_bytes;
        if src_frames == 0 {
            return 0;
        }
        let rate = src_rate.clamp(4_000, 192_000);
        let free = self.free_frames();
        if free == 0 {
            return 0;
        }

        let read_frame = |idx: usize| -> [i16; 2] {
            let off = idx * frame_bytes;
            let l = i16::from_le_bytes([pcm_le[off], pcm_le[off + 1]]);
            let r = if ch == 2 {
                i16::from_le_bytes([pcm_le[off + 2], pcm_le[off + 3]])
            } else {
                l
            };
            [l, r]
        };

        if rate == AUDIO_OUTPUT_RATE {
            let take = src_frames.min(free);
            for i in 0..take {
                let s = read_frame(i);
                self.buf[self.tail & MIXER_RING_MASK] = s;
                self.tail = self.tail.wrapping_add(1);
            }
            return take * frame_bytes;
        }

        // Fixed-point 16.16 linear resampling (`step = (rate << 16) / 48000`).
        let step_fp: u64 = ((rate as u64) << 16) / (AUDIO_OUTPUT_RATE as u64);
        let est_out = ((src_frames as u64) * (AUDIO_OUTPUT_RATE as u64)).div_ceil(rate as u64) as usize;
        if est_out > free {
            // Accept only as many source frames as fit within `free`.
            let max_src = ((free as u64) * (rate as u64) / (AUDIO_OUTPUT_RATE as u64)) as usize;
            if max_src == 0 {
                return 0;
            }
            return self.push_pcm_bytes(&pcm_le[..max_src * frame_bytes], rate, channels);
        }

        let limit_fp = (src_frames as u64) << 16;
        let mut pos_fp: u64 = 0;
        while pos_fp < limit_fp && self.free_frames() > 0 {
            let idx = (pos_fp >> 16) as usize;
            let frac = (pos_fp & 0xFFFF) as i32;
            let a = read_frame(idx);
            let b = if idx + 1 < src_frames {
                read_frame(idx + 1)
            } else {
                a
            };
            let l = (a[0] as i32) + (((b[0] as i32 - a[0] as i32) * frac) >> 16);
            let r = (a[1] as i32) + (((b[1] as i32 - a[1] as i32) * frac) >> 16);
            self.buf[self.tail & MIXER_RING_MASK] = [
                l.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                r.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            ];
            self.tail = self.tail.wrapping_add(1);
            pos_fp += step_fp;
        }
        src_frames * frame_bytes
    }

    /// Pop `dst_bytes.len() / 4` stereo 48 kHz frames into a DMA period buffer,
    /// scaling by `effective_volume_pct()` (0 while muted, default 10%). Decays to silence on underrun.
    pub fn drain_to_dma_period(&mut self, dst_bytes: &mut [u8]) {
        let frames = dst_bytes.len() / 4;
        let vol = self.effective_volume_pct().min(100) as i32;
        let mut had_underrun = false;

        for i in 0..frames {
            let sample = if self.head != self.tail {
                let raw = self.buf[self.head & MIXER_RING_MASK];
                self.head = self.head.wrapping_add(1);
                let l = ((raw[0] as i32) * vol) / 100;
                let r = ((raw[1] as i32) * vol) / 100;
                let s = [l as i16, r as i16];
                self.last_sample = s;
                self.playing = true;
                self.frames_played = self.frames_played.wrapping_add(1);
                s
            } else {
                if self.playing {
                    had_underrun = true;
                    self.playing = false;
                }
                // Exponential decay to zero avoids pops when audio stops or underruns.
                self.last_sample[0] /= 2;
                self.last_sample[1] /= 2;
                self.last_sample
            };
            let off = i * 4;
            dst_bytes[off..off + 2].copy_from_slice(&sample[0].to_le_bytes());
            dst_bytes[off + 2..off + 4].copy_from_slice(&sample[1].to_le_bytes());
        }
        if had_underrun {
            self.underruns = self.underruns.wrapping_add(1);
        }
    }
}

impl Default for PcmPlaybackRing {
    fn default() -> Self {
        Self::new()
    }
}

/// Track fractional frames between virtual-sink wakeups. Rounding each
/// short wake independently would let the media clock drift over time.
pub struct VirtualClock {
    last_ns: u64,
    fraction: u64,
}

impl VirtualClock {
    pub fn new(now_ns: u64) -> Self {
        Self { last_ns: now_ns, fraction: 0 }
    }

    pub fn due(&mut self, now_ns: u64) -> usize {
        let delta = now_ns.saturating_sub(self.last_ns);
        self.last_ns = self.last_ns.max(now_ns);
        let units = delta as u128 * AUDIO_OUTPUT_RATE as u128 + self.fraction as u128;
        self.fraction = (units % 1_000_000_000) as u64;
        ((units / 1_000_000_000) as usize).min(MIXER_RING_FRAMES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_preserves_fraction_and_bounds_stalls() {
        let mut clock = VirtualClock::new(0);
        let frames: usize = (1..=10_000).map(|i| clock.due(i * 100_001)).sum();
        assert_eq!(frames, 48_000);
        assert_eq!(clock.due(0), 0);
        assert_eq!(clock.due(u64::MAX), MIXER_RING_FRAMES);
    }

    #[test]
    fn exact_period_underrun_counts_once_and_revoke_silences_tail() {
        let mut ring = PcmPlaybackRing::new();
        let mut dma = [0; 4];
        ring.push_pcm_bytes(&[0xff, 0x7f, 0xff, 0x7f], 48_000, 2);
        ring.drain_to_dma_period(&mut dma);
        assert_eq!(ring.underruns, 0);
        ring.drain_to_dma_period(&mut dma);
        ring.drain_to_dma_period(&mut dma);
        assert_eq!(ring.underruns, 1);
        ring.push_pcm_bytes(&[0xff; 64], 48_000, 2);
        ring.revoke();
        ring.drain_to_dma_period(&mut dma);
        assert_eq!(dma, [0; 4]);
        assert_eq!(ring.frames_played, 1);
        assert_eq!(ring.queued_frames(), 0);
    }

    #[test]
    fn test_default_volume_is_10_percent_and_scales_cleanly() {
        let mut ring = PcmPlaybackRing::new();
        assert_eq!(ring.volume_pct(), 10);

        let mut src = Vec::new();
        for _ in 0..16 {
            src.extend_from_slice(&20000i16.to_le_bytes());
            src.extend_from_slice(&(-10000i16).to_le_bytes());
        }
        let accepted = ring.push_pcm_bytes(&src, 48_000, 2);
        assert_eq!(accepted, src.len());

        let mut dma = [0u8; 64];
        ring.drain_to_dma_period(&mut dma);
        let l0 = i16::from_le_bytes([dma[0], dma[1]]);
        let r0 = i16::from_le_bytes([dma[2], dma[3]]);
        assert_eq!(l0, 2000); // 10% of 20000
        assert_eq!(r0, -1000); // 10% of -10000
    }

    #[test]
    fn test_resample_22050_to_48000_stereo() {
        let mut ring = PcmPlaybackRing::new();
        ring.set_volume_pct(100);
        // 2205 frames @ 22,050 Hz (100 ms) -> ~4800 frames @ 48,000 Hz.
        let mut src = Vec::with_capacity(2205 * 4);
        for i in 0..2205i16 {
            let v = (i % 100) * 100;
            src.extend_from_slice(&v.to_le_bytes());
            src.extend_from_slice(&(-v).to_le_bytes());
        }
        let accepted = ring.push_pcm_bytes(&src, 22_050, 2);
        assert_eq!(accepted, src.len());
        let q = ring.queued_frames();
        assert!((4750..=4850).contains(&q), "unexpected resampled frame count: {q}");
    }
}
