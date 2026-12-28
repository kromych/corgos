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

/// At most 1 MiB of PCM storage. Drained slots can be reused immediately,
/// including after an application exits without sending a close request.
pub const MAX_MIX_INPUTS: usize = 8;

struct Input {
    id: u64,
    buf: Vec<[i16; 2]>,
    head: usize,
    tail: usize,
    rate: u32,
    phase: u32,
    previous: [i16; 2],
}

impl Input {
    fn queued_frames(&self) -> usize {
        self.tail.wrapping_sub(self.head)
    }

    fn free_frames(&self) -> usize {
        MIXER_RING_FRAMES.saturating_sub(self.queued_frames() + 1)
    }

    /// Push little-endian 16-bit PCM bytes (`channels` = 1 or 2, `src_rate` Hz),
    /// resampling linearly to 48,000 Hz stereo. Returns source byte count accepted.
    fn push_pcm_bytes(&mut self, pcm_le: &[u8], src_rate: u32, channels: u32) -> usize {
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

        if rate != self.rate {
            // Rejecting a format change must leave the previous clock intact.
            if free < AUDIO_OUTPUT_RATE.div_ceil(rate) as usize {
                return 0;
            }
            self.phase = 0;
            self.rate = rate;
            self.previous = read_frame(0);
        }
        if rate == AUDIO_OUTPUT_RATE {
            let take = src_frames.min(free);
            for i in 0..take {
                let s = read_frame(i);
                self.buf[self.tail & MIXER_RING_MASK] = s;
                self.tail = self.tail.wrapping_add(1);
            }
            return take * frame_bytes;
        }

        // Track phase in exact units of 1/48000 source frames. Carry the
        // previous sample across writes so IPC chunk size cannot change
        // either pitch or duration. Accept only whole source intervals.
        for i in 0..src_frames {
            let required = AUDIO_OUTPUT_RATE.saturating_sub(self.phase).div_ceil(rate);
            if required as usize > self.free_frames() {
                return i * frame_bytes;
            }
            let current = read_frame(i);
            while self.phase < AUDIO_OUTPUT_RATE {
                let sample = core::array::from_fn(|ch| {
                    let a = i64::from(self.previous[ch]);
                    let b = i64::from(current[ch]);
                    (a + (b - a) * i64::from(self.phase) / i64::from(AUDIO_OUTPUT_RATE)) as i16
                });
                self.buf[self.tail & MIXER_RING_MASK] = sample;
                self.tail = self.tail.wrapping_add(1);
                self.phase += rate;
            }
            self.phase -= AUDIO_OUTPUT_RATE;
            self.previous = current;
        }
        src_frames * frame_bytes
    }
}

/// Independent resampled inputs share one 48 kHz stereo output clock.
pub struct PcmPlaybackRing {
    inputs: Vec<Input>,
    volume_pct: u32,
    muted: bool,
    last_sample: [i16; 2],
    playing: bool,
    pub frames_played: u64,
    /// Output frames with non-silent PCM from at least two distinct inputs.
    pub mixed_frames: u64,
    pub underruns: u64,
}

impl PcmPlaybackRing {
    pub fn new() -> Self {
        Self {
            inputs: Vec::new(),
            volume_pct: DEFAULT_VOLUME_PCT,
            muted: false,
            last_sample: [0, 0],
            playing: false,
            frames_played: 0,
            mixed_frames: 0,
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

    /// Drop all queued audio. A foreground stream revocation also silences the fade.
    pub fn clear_queue(&mut self) {
        for input in &mut self.inputs {
            input.head = input.tail;
            input.rate = 0;
        }
        self.playing = false;
    }

    pub fn revoke(&mut self) {
        self.clear_queue();
        self.last_sample = [0, 0];
    }

    pub fn clear_input(&mut self, id: u64) {
        if let Some(input) = self.inputs.iter_mut().find(|v| v.id == id) {
            let had_frames = input.head != input.tail;
            input.head = input.tail;
            input.rate = 0;
            if had_frames && self.queued_frames() == 0 {
                self.playing = false;
                self.last_sample = [0, 0];
            }
        }
    }

    /// The output duration is the longest queue. Concurrent samples overlap.
    pub fn queued_frames(&self) -> usize {
        self.inputs
            .iter()
            .map(Input::queued_frames)
            .max()
            .unwrap_or(0)
    }

    pub fn active_inputs(&self) -> usize {
        self.inputs
            .iter()
            .filter(|v| v.queued_frames() != 0)
            .count()
    }

    pub fn input_frames(&self, id: u64) -> (usize, usize) {
        if let Some(v) = self.inputs.iter().find(|v| v.id == id) {
            (v.queued_frames(), v.free_frames())
        } else if self.active_inputs() == MAX_MIX_INPUTS {
            (0, 0)
        } else {
            (0, MIXER_RING_FRAMES - 1)
        }
    }

    pub fn free_frames(&self) -> usize {
        self.input_frames(0).1
    }

    /// Input zero retains the single-stream API for the leased playback path.
    pub fn push_pcm_bytes(&mut self, pcm: &[u8], rate: u32, channels: u32) -> usize {
        self.push_input(0, pcm, rate, channels)
    }

    pub fn push_input(&mut self, id: u64, pcm: &[u8], rate: u32, channels: u32) -> usize {
        if pcm.len() < if channels == 1 { 2 } else { 4 } {
            return 0;
        }
        let input = if let Some(i) = self
            .inputs
            .iter()
            .position(|v| v.id == id)
            .or_else(|| self.inputs.iter().position(|v| v.queued_frames() == 0))
        {
            &mut self.inputs[i]
        } else {
            if self.inputs.len() == MAX_MIX_INPUTS {
                return 0;
            }
            self.inputs.push(Input {
                id,
                buf: vec![[0, 0]; MIXER_RING_FRAMES],
                head: 0,
                tail: 0,
                rate: 0,
                phase: 0,
                previous: [0; 2],
            });
            self.inputs.last_mut().unwrap()
        };
        if input.id != id {
            input.id = id;
            input.rate = 0;
        }
        input.push_pcm_bytes(pcm, rate, channels)
    }

    /// Pop `dst_bytes.len() / 4` stereo 48 kHz frames into a DMA period buffer,
    /// scaling by `effective_volume_pct()` (0 while muted, default 10%). Decays to silence on underrun.
    pub fn drain_to_dma_period(&mut self, dst_bytes: &mut [u8]) {
        let frames = dst_bytes.len() / 4;
        let vol = self.effective_volume_pct() as i32;
        if vol == 0 {
            self.last_sample = [0, 0];
        }

        for i in 0..frames {
            let mut sum = [0i32; 2];
            let mut active = false;
            let mut audible = 0;
            for input in &mut self.inputs {
                if input.head != input.tail {
                    let raw = input.buf[input.head & MIXER_RING_MASK];
                    input.head = input.head.wrapping_add(1);
                    sum[0] += i32::from(raw[0]);
                    sum[1] += i32::from(raw[1]);
                    audible += usize::from(raw != [0, 0]);
                    active = true;
                }
            }
            let sample = if active {
                let s = sum.map(|n| (n * vol / 100).clamp(i16::MIN as i32, i16::MAX as i32) as i16);
                self.last_sample = s;
                self.playing = true;
                self.frames_played = self.frames_played.wrapping_add(1);
                self.mixed_frames = self
                    .mixed_frames
                    .wrapping_add(u64::from(audible > 1 && vol > 0));
                s
            } else {
                if self.playing {
                    self.underruns = self.underruns.wrapping_add(1);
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
        Self {
            last_ns: now_ns,
            fraction: 0,
        }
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
    fn simultaneous_inputs_share_time_and_clip_only_after_mixing() {
        let mut ring = PcmPlaybackRing::new();
        ring.set_volume_pct(100);
        let a = [31000i16, -31000, 100, 500].map(i16::to_le_bytes).concat();
        let b = [9000i16, -9000, -100, 750].map(i16::to_le_bytes).concat();
        assert_eq!(ring.push_input(5, &a, 48000, 2), 8);
        assert_eq!(ring.push_input(6, &b, 48000, 2), 8);
        assert_eq!(ring.queued_frames(), 2);
        let mut dst = [0; 8];
        ring.drain_to_dma_period(&mut dst);
        assert_eq!(
            dst,
            [i16::MAX, i16::MIN, 0, 1250]
                .map(i16::to_le_bytes)
                .concat()
                .as_slice()
        );
        assert_eq!(ring.frames_played, 2);
        assert_eq!(ring.mixed_frames, 2);
        assert_eq!(ring.active_inputs(), 0);
        assert_eq!(ring.underruns, 0);
    }

    #[test]
    fn seek_and_backpressure_are_local_and_empty_slots_are_reused() {
        let mut ring = PcmPlaybackRing::new();
        for id in 1..=MAX_MIX_INPUTS as u64 {
            ring.push_input(id, &1000i16.to_le_bytes(), 24000, 1);
        }
        assert_eq!(ring.push_input(99, &[1; 4], 48000, 2), 0);
        assert_eq!(ring.input_frames(99), (0, 0));
        ring.clear_input(2);
        assert_eq!(ring.input_frames(1).0, 2);
        assert_eq!(ring.input_frames(2).0, 0);
        assert_eq!(ring.push_input(99, &(-1000i16).to_le_bytes(), 48000, 1), 2);
        let mut dst = [0; 8];
        ring.drain_to_dma_period(&mut dst);
        assert_eq!(
            dst,
            [600i16, 600, 700, 700]
                .map(i16::to_le_bytes)
                .concat()
                .as_slice()
        );
        ring.revoke();
        ring.drain_to_dma_period(&mut dst);
        assert_eq!(dst, [0; 8]);
    }

    #[test]
    fn short_pcm_writes_resume_at_the_exact_sample_across_buffers() {
        use crate::protocol::{Feed, PendingPcm};

        let mut ring = PcmPlaybackRing::new();
        ring.set_volume_pct(100);
        let mut pending = PendingPcm::default();
        // Two 8 kHz buffers of 3456 stereo samples each expand to 41,472
        // output frames, more than one ring. Use a ramp of one unit per
        // output frame so dropped or duplicated samples are unambiguous.
        let stereo = |x: i16| [x, -x].map(i16::to_le_bytes).into_iter().flatten();
        for first in [0, 3456] {
            let status = pending.pump(
                |buf| {
                    buf.extend((first..first + 3456).flat_map(|i| stereo((6 * i - 18000) as i16)));
                    Some((8000, 2))
                },
                |buf, rate, ch| ring.push_input(1, buf, rate, ch),
            );
            assert_eq!(status, Feed::Sent);
        }
        assert_eq!(ring.input_frames(1).1, 1);
        let retry = |ring: &mut PcmPlaybackRing, pending: &mut PendingPcm| {
            pending.pump(
                |_| panic!("decoded over pending PCM"),
                |buf, rate, ch| ring.push_input(1, buf, rate, ch),
            )
        };
        assert_eq!(retry(&mut ring, &mut pending), Feed::Wait);
        let mut output = vec![0; 41472 * 4];
        let (head, tail) = output.split_at_mut(24576 * 4);
        ring.drain_to_dma_period(head);
        assert_eq!(retry(&mut ring, &mut pending), Feed::Sent);
        assert_eq!(pending.pump(|_| None, |_, _, _| unreachable!()), Feed::End);
        ring.drain_to_dma_period(tail);
        assert_eq!(ring.queued_frames(), 0);
        assert_eq!(ring.frames_played, 41472);
        for (i, frame) in output.as_chunks::<4>().0.iter().enumerate() {
            let x = (i.saturating_sub(6) as i32 - 18000) as i16;
            assert!(frame.iter().copied().eq(stereo(x)), "frame {i}");
        }
    }

    #[test]
    fn clearing_a_drained_input_does_not_reset_another_resampler() {
        let mut ring = PcmPlaybackRing::new();
        // Two 44.1 kHz source frames produce three output frames even if
        // a different player pauses while both queues happen to be empty.
        ring.push_input(1, &[1; 2], 44_100, 1);
        ring.push_input(2, &[2; 2], 48_000, 1);
        ring.drain_to_dma_period(&mut [0; 8]);
        ring.clear_input(2);
        ring.push_input(1, &[3; 2], 44_100, 1);
        assert_eq!(ring.input_frames(1).0, 1);
    }

    #[test]
    fn no_space_for_a_new_rate_preserves_the_old_phase() {
        let mut ring = PcmPlaybackRing::new();
        ring.push_input(1, &vec![0; (MIXER_RING_FRAMES - 4) * 2], 48_000, 1);
        ring.push_input(1, &[1; 2], 44_100, 1);
        assert_eq!(ring.input_frames(1).1, 1);
        assert_eq!(ring.push_input(1, &[2; 2], 8_000, 1), 0);
        // The next 44.1 kHz frame still fits in exactly one output slot.
        assert_eq!(ring.push_input(1, &[3; 2], 44_100, 1), 2);
    }

    #[test]
    fn mute_silences_underrun_fade_and_excludes_muted_mix_counts() {
        let mut ring = PcmPlaybackRing::new();
        let mut dst = [0; 4];
        ring.push_input(1, &[0x7f; 2], 48_000, 1);
        ring.drain_to_dma_period(&mut dst);
        ring.set_muted(true);
        ring.drain_to_dma_period(&mut dst);
        assert_eq!(dst, [0; 4]);
        for id in [1, 2] {
            ring.push_input(id, &[0x7f; 2], 48_000, 1);
        }
        ring.drain_to_dma_period(&mut dst);
        assert_eq!(dst, [0; 4]);
        assert_eq!(ring.mixed_frames, 0);
    }

    #[test]
    fn resampling_matches_across_chunk_boundaries_and_independent_rates() {
        let source: Vec<_> = (0..4410i16)
            .flat_map(|i| i.wrapping_mul(257).to_le_bytes())
            .collect();
        for rate in [22_050, 44_100, 96_000] {
            let mut one = PcmPlaybackRing::new();
            let mut split = PcmPlaybackRing::new();
            one.push_input(5, &source, rate, 1);
            for chunk in source.chunks(34) {
                split.push_input(5, chunk, rate, 1);
                split.push_input(8, &[0; 4], 24_000, 2);
            }
            let count = (4410 * 48_000usize).div_ceil(rate as usize);
            assert_eq!(split.input_frames(5).0, count);
            let mut a = vec![0; count * 4];
            let mut b = a.clone();
            one.drain_to_dma_period(&mut a);
            split.drain_to_dma_period(&mut b);
            assert_eq!(a, b);
        }
    }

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
        assert!(
            (4750..=4850).contains(&q),
            "unexpected resampled frame count: {q}"
        );
    }
}
