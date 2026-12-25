//! Userspace audio IPC protocol served by `audiod` on `CAP_AUDIO_ENDPOINT`.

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

/// Packed audio device summary returned by `AUDIO_OP_GET_INFO`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AudioInfo {
    pub hw_present: bool,
    pub stream_running: bool,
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
        let flags = u64::from(self.hw_present) | (u64::from(self.stream_running) << 1);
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
