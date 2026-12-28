//! One bounded Opus jitter buffer per incoming SSRC. Arrival times use the
//! receiver's monotonic milliseconds. RTP timestamps count 48 kHz frames.
use crate::{
    opus::{self, Decoder},
    Result,
};
use alloc::{collections::VecDeque, vec, vec::Vec};

const MAX_PACKETS: usize = 24;
const START_MS: u64 = 40;
const STALE_MS: u64 = 160;
const FRAMES_PER_MS: u64 = 48;
const MAX_GAP: u32 = 60 * 48;
const BLOCK: usize = 960 * opus::CHANNELS;

#[derive(Default, Clone, Copy, Debug)]
pub struct Stats {
    pub decoded: u64,
    pub concealed: u64,
    pub dropped: u64,
    pub resets: u64,
}

struct Packet {
    seq: u16,
    timestamp: u32,
    received: u64,
    bytes: Vec<u8>,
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
    pcm: Vec<i16>,
    offset: usize,
    end: usize,
    pub stats: Stats,
}

impl Buffer {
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
            pcm: vec![0; opus::MAX_FRAMES * opus::CHANNELS],
            offset: 0,
            end: 0,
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
        if late || self.packets.iter().any(|p| p.seq == seq) || opus::packet_frames(packet).is_err()
        {
            self.stats.dropped += 1;
            return false;
        }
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
                bytes: packet.to_vec(),
            },
        );
        true
    }

    fn decode_next(&mut self, now_ms: u64) -> Option<usize> {
        let now = now_ms.saturating_mul(FRAMES_PER_MS);
        let front = self.packets.front()?;
        if self.cursor.is_none() && now_ms < self.start {
            return None;
        }
        let mut due = self.start.saturating_mul(FRAMES_PER_MS);
        if let Some(cursor) = &self.cursor {
            due = cursor.due;
            // Keep the requested lead available for the sink. For a missing
            // packet leave all but the final 5 ms open for reordering.
            if now.saturating_add(self.delay * FRAMES_PER_MS) < due {
                return None;
            }
            let gap = front.timestamp.wrapping_sub(cursor.timestamp);
            if gap != 0 && gap <= MAX_GAP && gap.is_multiple_of(120) {
                if now.saturating_add(5 * FRAMES_PER_MS) < due {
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

    /// Return at most 20 ms of interleaved stereo. Call when the audio
    /// sink has room. Long Opus packets span multiple calls.
    pub fn pop(&mut self, now_ms: u64) -> Option<&[i16]> {
        self.expire(now_ms);
        if self.offset == self.end {
            self.end = self.decode_next(now_ms)? * opus::CHANNELS;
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
