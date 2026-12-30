//! Userspace audio IPC protocol served by `audiod` on `CAP_AUDIO_ENDPOINT`.
//!
//! The output relay takes an operation in words[5] and replaces it with
//! the caller's PID before forwarding to audiod. Input zero is reserved
//! for the leased call path.

use alloc::vec::Vec;

/// Default master output volume on boot (10% for safe night-time playback).
pub const DEFAULT_VOLUME_PCT: u32 = 10;

/// Native Intel HDA output stream sample rate (48 kHz 16-bit stereo PCM).
pub const AUDIO_OUTPUT_RATE: u32 = 48_000;
pub const AUDIO_OUTPUT_CHANNELS: u32 = 2;

/// Maximum PCM payload accepted in a single `AUDIO_OP_WRITE_PCM` IPC call.
pub const AUDIO_MAX_IPC_BYTES: usize = 32_768;

/// IPC opcodes handled by `audiod` on `CAP_AUDIO_ENDPOINT`.
pub const AUDIO_OP_GET_INFO: u64 = 1;
pub const AUDIO_OP_SET_VOLUME: u64 = 2;
pub const AUDIO_OP_WRITE_PCM: u64 = 3;
pub const AUDIO_OP_GET_QUEUED: u64 = 4;
pub const AUDIO_OP_PROC_INFO: u64 = 5;
/// Adjust volume by signed delta (`words[0] as i64`, clamped `0..=100`); unmutes when raising.
pub const AUDIO_OP_ADJUST_VOLUME: u64 = 6;
/// Control mute state (`words[0]`: `0` = toggle, `1` = mute, `2` = unmute).
pub const AUDIO_OP_TOGGLE_MUTE: u64 = 7;
/// Flush the selected input’s queued PCM frames (used when stopping, skipping, or seeking tracks).
pub const AUDIO_OP_CLEAR_QUEUE: u64 = 8;

/// Accept only complete output frames and scalar mixer controls. Never
/// relay a driver-private operation, capture request or client-selected ID.
pub fn valid_output_request([arg, rate, channels, r0, r1, op]: [u64; 6], caps: u8) -> bool {
    if r0 != 0 || r1 != 0 {
        return false;
    }
    if op == AUDIO_OP_WRITE_PCM {
        return caps == 1
            && matches!(channels, 1 | 2)
            && (4_000..=192_000).contains(&rate)
            && (1..=AUDIO_MAX_IPC_BYTES as u64).contains(&arg)
            && arg.is_multiple_of(2 * channels);
    }
    if caps != 0 || rate != 0 || channels != 0 {
        return false;
    }
    match op {
        AUDIO_OP_GET_INFO | AUDIO_OP_CLEAR_QUEUE | AUDIO_OP_GET_QUEUED => arg == 0,
        AUDIO_OP_SET_VOLUME => arg <= 100,
        AUDIO_OP_ADJUST_VOLUME => (-100..=100).contains(&(arg as i64)),
        AUDIO_OP_TOGGLE_MUTE => arg <= 2,
        _ => false,
    }
}

#[test]
fn output_relay_accepts_complete_pcm_or_known_scalar_controls_only() {
    let pcm = [
        AUDIO_MAX_IPC_BYTES as u64,
        48_000,
        2,
        0,
        0,
        AUDIO_OP_WRITE_PCM,
    ];
    assert!(valid_output_request(pcm, 1));
    for caps in [0, 2, 3, 4] {
        assert!(!valid_output_request(pcm, caps));
    }
    for (slot, value) in [
        (0, 0),
        (0, 6),
        (0, pcm[0] + 4),
        (1, 0),
        (1, 192_001),
        (2, 0),
        (2, 3),
        (3, 1),
        (4, 1),
        (5, AUDIO_OP_PROC_INFO),
    ] {
        let mut bad = pcm;
        bad[slot] = value;
        assert!(!valid_output_request(bad, 1));
    }
    for (op, max) in [
        (AUDIO_OP_GET_INFO, 0),
        (AUDIO_OP_GET_QUEUED, 0),
        (AUDIO_OP_CLEAR_QUEUE, 0),
        (AUDIO_OP_TOGGLE_MUTE, 2),
        (AUDIO_OP_SET_VOLUME, 100),
        (AUDIO_OP_ADJUST_VOLUME, 100),
    ] {
        let request = [max, 0, 0, 0, 0, op];
        assert!(valid_output_request(request, 0));
        assert!(!valid_output_request(request, 1));
        assert!(!valid_output_request([max + 1, 0, 0, 0, 0, op], 0));
    }
    assert!(valid_output_request(
        [(-5i64) as u64, 0, 0, 0, 0, AUDIO_OP_ADJUST_VOLUME],
        0
    ));
    assert!(!valid_output_request(
        [0, 0, 0, 0, 0, AUDIO_OP_PROC_INFO],
        0
    ));
}

/// A client retains a short write's remaining samples and format until
/// audiod accepts them. A queue query cannot reserve an input or space.
#[derive(Default)]
pub struct PendingPcm {
    bytes: Vec<u8>,
    rate: u32,
    channels: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Feed {
    Sent,
    Wait,
    End,
}

impl PendingPcm {
    pub fn clear(&mut self) {
        self.bytes.clear();
    }

    /// Try one write per poll. Only ask the decoder for more when drained.
    pub fn pump(
        &mut self,
        decode: impl FnOnce(&mut Vec<u8>) -> Option<(u32, u32)>,
        write: impl FnOnce(&[u8], u32, u32) -> usize,
    ) -> Feed {
        if self.bytes.is_empty() {
            let Some(format) = decode(&mut self.bytes) else {
                return Feed::End;
            };
            (self.rate, self.channels) = format;
        }
        let len = self.bytes.len().min(AUDIO_MAX_IPC_BYTES);
        let accepted = write(&self.bytes[..len], self.rate, self.channels);
        if accepted == 0 || accepted > len {
            return Feed::Wait;
        }
        self.bytes.drain(..accepted);
        Feed::Sent
    }
}

/// Packed audio device summary returned by `AUDIO_OP_GET_INFO`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AudioInfo {
    pub hw_present: bool,
    pub stream_running: bool,
    pub muted: bool,
    pub sample_rate: u32,
    pub channels: u32,
    pub volume_pct: u32,
    pub queued_frames: u32,
    pub frames_played: u64,
    pub underruns: u64,
    pub irq_count: u64,
}

impl AudioInfo {
    pub fn pack_words(&self) -> [u64; 6] {
        let flags = u64::from(self.hw_present)
            | (u64::from(self.stream_running) << 1)
            | (u64::from(self.muted) << 2);
        [
            flags | ((self.volume_pct as u64) << 16) | ((self.channels as u64) << 32),
            (self.sample_rate as u64) | ((self.queued_frames as u64) << 32),
            self.frames_played,
            self.underruns,
            self.irq_count,
            0,
        ]
    }

    pub fn unpack_words(w: [u64; 6]) -> Self {
        Self {
            hw_present: (w[0] & 1) != 0,
            stream_running: (w[0] & 2) != 0,
            muted: (w[0] & 4) != 0,
            volume_pct: ((w[0] >> 16) & 0xFFFF) as u32,
            channels: ((w[0] >> 32) & 0xFFFF) as u32,
            sample_rate: (w[1] & 0xFFFF_FFFF) as u32,
            queued_frames: (w[1] >> 32) as u32,
            frames_played: w[2],
            underruns: w[3],
            irq_count: w[4],
        }
    }
}
