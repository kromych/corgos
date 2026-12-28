//! One bounded Opus jitter buffer per incoming SSRC. Arrival times use the
//! receiver's monotonic milliseconds. RTP timestamps count 48 kHz frames.
use crate::{
    opus::{self, Decoder},
    Result,
};
use alloc::{collections::VecDeque, vec, vec::Vec};
use zeroize::Zeroizing;

const MAX_PACKETS: usize = 24;
const START_MS: u64 = 40;
const STALE_MS: u64 = 160;
const FRAMES_PER_MS: u64 = 48;
const MAX_GAP: u32 = 60 * 48;
const BLOCK: usize = 960 * opus::CHANNELS;
// The foreground audio service admits 120 ms, including the last 20 ms
// block. A single delayed video frame can take 80-90 ms on a busy guest.
const SINK_LEAD: usize = 100 * FRAMES_PER_MS as usize;

#[derive(Default, Clone, Copy, Debug)]
pub struct Stats {
    pub decoded: u64,
    pub concealed: u64,
    pub dropped: u64,
    pub resets: u64,
    pub dtx: u64,
}

struct Packet {
    seq: u16,
    timestamp: u32,
    received: u64,
    frames: usize,
    bytes: Zeroizing<Vec<u8>>,
}

struct Cursor {
    seq: u16,
    timestamp: u32,
    due: u64,
}

pub struct Buffer {
    decoder: Decoder,
    packets: VecDeque<Packet>,
    start: u64,
    delay: u64,
    cursor: Option<Cursor>,
    // Keep only sequence and timestamp across idle periods. With no packets
    // lost, skipped samples identify discontinuous transmission (DTX).
    expected: Option<(u16, u32)>,
    pcm: Zeroizing<Vec<i16>>,
    offset: usize,
    end: usize,
    // Capture authority and stall detection use original arrival time.
    // Neither PLC nor draining a buffered block renews the media lease.
    pub(crate) last_decoded: Option<u64>,
    pub stats: Stats,
}

/// A speaker may drain authenticated packets during this poll, never
/// enqueue payloads or alter the receiver's media freshness timestamps.
pub struct Reader<'a> {
    source: &'a mut Buffer,
    ms: u64,
}

impl Reader<'_> {
    pub fn pop(&mut self) -> Option<&[i16]> {
        self.source.pop(self.ms)
    }
    pub fn pop_for_sink(&mut self, queued: usize) -> Option<&[i16]> {
        self.source.pop_for_sink(self.ms, queued)
    }
    pub fn has_pending(&self) -> bool {
        self.source.has_pending()
    }
    pub fn dtx(&self) -> u64 {
        self.source.stats.dtx
    }
}

impl Buffer {
    pub fn reader(&mut self, ms: u64) -> Reader<'_> {
        Reader { source: self, ms }
    }

    pub fn new() -> Result<Self> {
        Self::with_delay(START_MS)
    }

    pub fn with_delay(delay: u64) -> Result<Self> {
        Ok(Self {
            delay: delay.clamp(START_MS, 80),
            decoder: Decoder::new()?,
            packets: VecDeque::with_capacity(MAX_PACKETS),
            start: 0,
            cursor: None,
            expected: None,
            pcm: Zeroizing::new(vec![0; opus::MAX_FRAMES * opus::CHANNELS]),
            offset: 0,
            end: 0,
            last_decoded: None,
            stats: Stats::default(),
        })
    }

    fn reset(&mut self) {
        self.cursor = None;
        self.offset = 0;
        self.end = 0;
        self.stats.resets += 1;
    }

    fn expire(&mut self, now: u64) {
        let stale = |p: &Packet| now.saturating_sub(p.received) > STALE_MS;
        let before = self.packets.len();
        self.packets.retain(|p| !stale(p));
        self.stats.dropped += (before - self.packets.len()) as u64;
        let late = self.cursor.as_ref().is_some_and(|c| {
            now.saturating_mul(FRAMES_PER_MS) > c.due.saturating_add(STALE_MS * FRAMES_PER_MS)
        });
        if before != self.packets.len() || late {
            self.reset();
            self.start = now;
        }
    }

    /// Queue one authenticated Opus payload. Reject late and duplicate
    /// sequence numbers before copying any packet data.
    pub fn push(&mut self, seq: u16, timestamp: u32, packet: &[u8], now_ms: u64) -> bool {
        self.expire(now_ms);
        let late = self
            .cursor
            .as_ref()
            .is_some_and(|c| (seq.wrapping_sub(c.seq) as i16) < 0);
        if late || self.packets.iter().any(|p| p.seq == seq) {
            self.stats.dropped += 1;
            return false;
        }
        let Ok(frames) = opus::packet_frames(packet) else {
            self.stats.dropped += 1;
            return false;
        };
        if self.cursor.is_none() && self.packets.is_empty() {
            self.start = now_ms.saturating_add(self.delay);
        }
        let mut index = self
            .packets
            .iter()
            .position(|p| (seq.wrapping_sub(p.seq) as i16) < 0)
            .unwrap_or(self.packets.len());
        if self.packets.len() == MAX_PACKETS {
            self.stats.dropped += 1;
            if index == 0 {
                return false;
            }
            self.packets.pop_front();
            index -= 1;
            self.reset();
            self.start = now_ms;
        }
        self.packets.insert(
            index,
            Packet {
                seq,
                timestamp,
                received: now_ms,
                frames,
                bytes: Zeroizing::new(packet.to_vec()),
            },
        );
        true
    }

    fn decode_next(&mut self, now_ms: u64, queued: Option<usize>) -> Option<usize> {
        let now = now_ms.saturating_mul(FRAMES_PER_MS);
        let front = self.packets.front()?;
        if self.cursor.is_none() && now_ms < self.start {
            return None;
        }
        let dtx = self.expected.is_some_and(|(seq, timestamp)| {
            let gap = front.timestamp.wrapping_sub(timestamp);
            front.seq == seq && (120..1 << 31).contains(&gap) && gap.is_multiple_of(120)
        });
        let mut due = self.start.saturating_mul(FRAMES_PER_MS);
        if let Some(cursor) = &self.cursor {
            // An actual playback clock takes precedence over the initial
            // packet arrival estimate, especially after a stall or drift.
            due = queued.map_or(cursor.due, |n| now.saturating_add(n as u64));
            if queued.is_none() && now.saturating_add(self.delay * FRAMES_PER_MS) < due {
                return None;
            }
            let gap = front.timestamp.wrapping_sub(cursor.timestamp);
            if dtx && gap <= MAX_GAP && gap != 0 && queued.is_some_and(|n| n != 0) {
                // Preserve short silences in a running stream. Do not use
                // packet loss concealment to repeat speech during DTX.
                self.pcm[..gap as usize * opus::CHANNELS].fill(0);
                self.cursor = Some(Cursor {
                    seq: front.seq,
                    timestamp: front.timestamp,
                    due: due.saturating_add(gap as u64),
                });
                self.expected = None;
                self.stats.dtx += 1;
                return Some(gap as usize);
            }
            if !dtx && gap != 0 && gap <= MAX_GAP && gap.is_multiple_of(120) {
                // Allow reordering until close to playout. With a hardware
                // queue leave two 20 ms periods for the next pump.
                let guard = if queued.is_some() { 40 } else { 5 };
                if now.saturating_add(guard * FRAMES_PER_MS) < due {
                    return None;
                }
                let frames = self.decoder.conceal(gap as usize, &mut self.pcm).ok()?;
                self.cursor = Some(Cursor {
                    seq: front.seq,
                    timestamp: front.timestamp,
                    due: due.saturating_add(gap as u64),
                });
                self.stats.concealed += 1;
                return Some(frames);
            }
            if gap != 0 {
                // Long discontinuities, including DTX, must not synthesize
                // seconds of stale speech or hold the next talk spurt.
                self.stats.resets += 1;
                due = now;
            }
        }
        let packet = self.packets.pop_front()?;
        let frames = match self.decoder.decode(&packet.bytes, &mut self.pcm) {
            Ok(frames) => {
                self.stats.decoded += 1;
                self.last_decoded = self.last_decoded.max(Some(packet.received));
                frames
            }
            Err(_) => {
                self.stats.dropped += 1;
                return None;
            }
        };
        self.cursor = Some(Cursor {
            seq: packet.seq.wrapping_add(1),
            timestamp: packet.timestamp.wrapping_add(frames as u32),
            due: due.saturating_add(frames as u64),
        });
        self.expected = Some((
            packet.seq.wrapping_add(1),
            packet.timestamp.wrapping_add(frames as u32),
        ));
        self.stats.dtx += u64::from(dtx);
        Some(frames)
    }

    /// RTP timestamp immediately after the last block returned to the sink.
    /// A long packet may already be decoded but only partly submitted.
    pub fn next_timestamp(&self) -> Option<u32> {
        let buffered = (self.end - self.offset) / opus::CHANNELS;
        self.cursor
            .as_ref()
            .map(|c| c.timestamp.wrapping_sub(buffered as u32))
    }

    pub fn has_pending(&self) -> bool {
        self.offset != self.end || !self.packets.is_empty()
    }

    /// Return at most 20 ms of interleaved stereo. Call when the audio
    /// sink has room. Long Opus packets span multiple calls.
    pub fn pop(&mut self, now_ms: u64) -> Option<&[i16]> {
        self.pop_inner(now_ms, None)
    }

    /// Use the device queue, including blocks already prepared for the
    /// next write. Re-prime a drained sink instead of repeatedly submitting
    /// lone packets. Sparse streams wait no more than 100 ms for a batch.
    pub fn pop_for_sink(&mut self, now_ms: u64, queued: usize) -> Option<&[i16]> {
        if queued > SINK_LEAD {
            return None;
        }
        self.pop_inner(now_ms, Some(queued))
    }

    fn pop_inner(&mut self, now_ms: u64, queued: Option<usize>) -> Option<&[i16]> {
        self.expire(now_ms);
        if self.offset == self.end {
            if queued == Some(0) {
                let oldest = self.packets.iter().map(|p| p.received).min()?;
                if now_ms.saturating_sub(oldest) < SINK_LEAD as u64 / FRAMES_PER_MS
                    && self.packets.iter().map(|p| p.frames).sum::<usize>()
                        < SINK_LEAD + BLOCK / opus::CHANNELS
                {
                    return None;
                }
            }
            self.end = self.decode_next(now_ms, queued)? * opus::CHANNELS;
            self.offset = 0;
        }
        let start = self.offset;
        self.offset = (self.offset + BLOCK).min(self.end);
        Some(&self.pcm[start..self.offset])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SILENCE: &[u8] = &[0xf8, 0xff, 0xfe];

    #[test]
    fn sink_rebuffers_after_stall_and_covers_busy_video_ticks() {
        let mut b = Buffer::with_delay(80).unwrap();
        let mut seq = 0u16;
        let mut queued = 0;
        let mut last = 0;
        // Each incoming packet holds 20 ms. The video task may not service
        // sound for 90 ms even while audio continues arriving.
        for time in [0, 20, 40, 60, 80, 100, 190, 270, 360, 435, 525] {
            while u64::from(seq) * 20 <= time {
                b.push(seq, u32::from(seq) * 960, SILENCE, u64::from(seq) * 20);
                seq += 1;
            }
            if time > 100 {
                let elapsed = (time - last) as usize * 48;
                assert!(queued > elapsed);
                queued -= elapsed;
            }
            while let Some(pcm) = b.pop_for_sink(time, queued) {
                queued += pcm.len() / 2;
            }
            if time >= 100 {
                assert!((100 * 48..=120 * 48).contains(&queued));
            } else {
                assert_eq!(queued, 0);
            }
            last = time;
        }
        assert_eq!(b.stats.dropped + b.stats.concealed + b.stats.dtx, 0);
        assert!(b.push(seq, u32::from(seq) * 960, SILENCE, 710));
        assert!(b.pop_for_sink(710, 0).is_none());
        assert!(b.pop_for_sink(809, 0).is_none());
        assert!(b.pop_for_sink(810, 0).is_some());
        assert_eq!(b.stats.dtx, 0);
    }

    #[test]
    fn contiguous_sequence_and_skipped_samples_distinguish_dtx_from_packet_loss() {
        let mut b = Buffer::new().unwrap();
        let start = u32::MAX - 2000;
        assert!(b.push(u16::MAX, start, SILENCE, 0));
        assert!(b.pop_for_sink(100, 0).is_some());
        // Longer than the output lease. Keep just enough RTP metadata to
        // distinguish resumed speech from loss after the sink is reopened.
        assert!(b.pop_for_sink(1_500, 0).is_none());
        let resumed = start.wrapping_add(1_500 * 48);
        assert!(b.push(0, resumed, SILENCE, 1_500));
        assert!(b.pop_for_sink(1_600, 0).is_some());
        assert_eq!(b.stats.dtx, 1);
        assert!(b.push(1, resumed + 1920, SILENCE, 1_600));
        let gap = b.pop_for_sink(1_601, 912).unwrap();
        assert_eq!(gap.len(), BLOCK);
        assert!(gap.iter().all(|&v| v == 0));
        assert_eq!(b.stats.dtx, 2);
        assert_eq!(b.stats.concealed, 0);
        assert!(b.has_pending());
        assert!(b.pop_for_sink(1_601, 1872).is_some());
        assert!(!b.has_pending());
        assert!(b.push(3, resumed + 3840, SILENCE, 1_620));
        assert!(b.pop_for_sink(1_620, 3 * 960).is_none());
        assert!(b.pop_for_sink(1_645, 1680).is_some());
        assert_eq!(b.stats.concealed, 1);
        assert!(b.pop_for_sink(1_645, 2640).is_some());
        assert_eq!(b.stats.dtx, 2);
        assert_eq!(b.stats.decoded, 4);
    }

    #[test]
    fn deeper_jitter_buffer_reserves_a_bounded_startup_window() {
        let mut b = Buffer::with_delay(u64::MAX).unwrap();
        for i in 0..4 {
            b.push(i, u32::from(i) * 960, SILENCE, u64::from(i) * 20);
        }
        assert!(b.pop(79).is_none());
        for _ in 0..4 {
            assert_eq!(b.pop(80).unwrap().len(), BLOCK);
        }
        assert!(b.pop(80).is_none());
    }

    #[test]
    fn reorders_and_rejects_duplicates_across_both_wraps() {
        let mut b = Buffer::new().unwrap();
        assert!(b.push(0, 0, SILENCE, 0));
        assert!(b.push(u16::MAX, 0u32.wrapping_sub(960), SILENCE, 5));
        assert!(!b.push(0, 0, SILENCE, 8));
        assert!(b.pop(39).is_none());
        assert_eq!(b.pop(40).unwrap().len(), BLOCK);
        assert_eq!(b.pop(40).unwrap().len(), BLOCK);
        assert!(!b.push(u16::MAX, 0, SILENCE, 42));
        assert_eq!(b.stats.decoded, 2);
        assert_eq!(b.stats.dropped, 2);
        assert_eq!(b.stats.concealed, 0);
    }

    #[test]
    fn waits_for_late_packet_then_conceals_only_bounded_gaps() {
        let mut b = Buffer::new().unwrap();
        assert!(b.push(1, 0, SILENCE, 0));
        assert!(b.push(3, 1920, SILENCE, 36));
        assert!(b.pop(40).is_some());
        assert!(b.pop(50).is_none());
        assert!(b.pop(55).is_some());
        assert_eq!(b.stats.concealed, 1);
        assert!(!b.push(2, 960, SILENCE, 59));
        assert!(b.pop(60).is_some());
        assert!(b.push(4, 99_000, SILENCE, 80));
        assert!(b.pop(80).is_some());
        assert_eq!(b.stats.resets, 1);
        assert_eq!(b.stats.decoded, 3);
        assert!(b.pop(400).is_none());
    }

    #[test]
    fn caps_queue_and_discards_stalled_audio_before_resuming() {
        let mut b = Buffer::new().unwrap();
        for i in 0..100 {
            assert!(b.push(i, i as u32 * 960, SILENCE, 0));
            assert!(b.packets.len() <= MAX_PACKETS);
        }
        assert!(b.pop(STALE_MS + 1).is_none());
        assert_eq!(b.stats.dropped, 100);
        assert!(!b.push(1, 0, &[3], 200));
        assert!(b.push(2, 0, SILENCE, 201));
        assert!(b.pop(241).is_some());
    }

    #[test]
    fn splits_a_forty_millisecond_packet_into_two_blocks() {
        let mut b = Buffer::new().unwrap();
        let start = u32::MAX - 1023;
        assert!(b.push(1, start, &[0xf9, 0xff, 0xfe, 0xff, 0xfe], 0));
        assert_eq!(b.next_timestamp(), None);
        assert_eq!(b.pop(40).unwrap().len(), BLOCK);
        assert_eq!(b.next_timestamp(), Some(start.wrapping_add(960)));
        assert_eq!(b.pop(40).unwrap().len(), BLOCK);
        assert_eq!(b.next_timestamp(), Some(start.wrapping_add(1920)));
        assert!(b.pop(40).is_none());
        assert_eq!(b.stats.decoded, 1);
    }
}
