//! Streaming `#![no_std]` MP3 decoder, ID3v1/ID3v2 metadata parser, and visualizer
//! metering built on `sori-mp3-dec` (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use sori_mp3_dec::info::FrameIter;
use sori_mp3_dec::{Decoder, DecoderOptions, Event, Trim};

/// Parsed ID3 tags and stream parameters for an MP3 file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mp3Metadata {
    pub title: String,
    pub artist: String,
    pub album: String,
    pub sample_rate: u32,
    pub channels: u8,
    pub bitrate_kbps: u32,
    pub duration_ms: u32,
    pub total_frames: u32,
    pub audio_offset: usize,
}

fn decode_synchsafe(b: &[u8]) -> usize {
    if b.len() < 4 {
        return 0;
    }
    (((b[0] & 0x7F) as usize) << 21)
        | (((b[1] & 0x7F) as usize) << 14)
        | (((b[2] & 0x7F) as usize) << 7)
        | ((b[3] & 0x7F) as usize)
}

fn decode_id3_text(payload: &[u8]) -> String {
    if payload.is_empty() {
        return String::new();
    }
    let enc = payload[0];
    let body = &payload[1..];
    match enc {
        0 | 3 => {
            // ISO-8859-1 or UTF-8.
            let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
            String::from_utf8_lossy(&body[..end]).trim().into()
        }
        1 | 2 => {
            // UTF-16 with optional BOM (`0xFF 0xFE` LE or `0xFE 0xFF` BE).
            let (le, bytes) = if body.len() >= 2 && body[0] == 0xFF && body[1] == 0xFE {
                (true, &body[2..])
            } else if body.len() >= 2 && body[0] == 0xFE && body[1] == 0xFF {
                (false, &body[2..])
            } else {
                (enc == 1, body)
            };
            let mut out = String::new();
            let mut i = 0usize;
            while i + 1 < bytes.len() {
                let u = if le {
                    u16::from_le_bytes([bytes[i], bytes[i + 1]])
                } else {
                    u16::from_be_bytes([bytes[i], bytes[i + 1]])
                };
                if u == 0 {
                    break;
                }
                if let Some(ch) = char::from_u32(u as u32) {
                    out.push(ch);
                }
                i += 2;
            }
            String::from(out.trim())
        }
        _ => String::new(),
    }
}

/// Extract ID3v2/ID3v1 tags, audio stream offset, sample rate, bitrate, and duration.
pub fn parse_mp3_metadata(data: &[u8]) -> Mp3Metadata {
    let mut meta = Mp3Metadata::default();

    // 1. Parse ID3v2 header (`ID3` + major + minor + flags + 4-byte synchsafe size).
    if data.len() >= 10 && &data[0..3] == b"ID3" {
        let major = data[3];
        let tag_size = decode_synchsafe(&data[6..10]);
        let end = (10 + tag_size).min(data.len());
        meta.audio_offset = end;

        if major == 3 || major == 4 {
            let mut pos = 10usize;
            while pos + 10 <= end {
                let id = &data[pos..pos + 4];
                if id[0] == 0 {
                    break;
                }
                let fsize = if major == 4 {
                    decode_synchsafe(&data[pos + 4..pos + 8])
                } else {
                    u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
                        as usize
                };
                pos += 10;
                if fsize == 0 || pos + fsize > end {
                    break;
                }
                let body = &data[pos..pos + fsize];
                match id {
                    b"TIT2" if meta.title.is_empty() => meta.title = decode_id3_text(body),
                    b"TPE1" if meta.artist.is_empty() => meta.artist = decode_id3_text(body),
                    b"TALB" if meta.album.is_empty() => meta.album = decode_id3_text(body),
                    _ => {}
                }
                pos += fsize;
            }
        }
    }

    // 2. Fall back to trailing 128-byte ID3v1 tag if any field is empty.
    if data.len() >= 128 {
        let tail = &data[data.len() - 128..];
        if &tail[0..3] == b"TAG" {
            let clean = |s: &[u8]| -> String {
                let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
                String::from(String::from_utf8_lossy(&s[..end]).trim())
            };
            if meta.title.is_empty() {
                meta.title = clean(&tail[3..33]);
            }
            if meta.artist.is_empty() {
                meta.artist = clean(&tail[33..63]);
            }
            if meta.album.is_empty() {
                meta.album = clean(&tail[63..93]);
            }
        }
    }

    // 3. Scan MPEG Layer III frame headers for exact sample rate, channel count, and duration.
    let audio = &data[meta.audio_offset..];
    let mut total_samples: u64 = 0;
    let mut frames: u32 = 0;
    let mut bitrate_sum: u64 = 0;
    for frame in FrameIter::new(audio) {
        let h = frame.header;
        if frames == 0 {
            meta.sample_rate = h.sample_rate_hz();
            meta.channels = h.channels();
        }
        total_samples = total_samples.saturating_add(h.samples_per_frame() as u64);
        bitrate_sum = bitrate_sum.saturating_add(h.bitrate_kbps().unwrap_or(0) as u64);
        frames = frames.saturating_add(1);
    }
    meta.total_frames = frames;
    if frames > 0 {
        meta.bitrate_kbps = (bitrate_sum / frames as u64) as u32;
        if meta.sample_rate > 0 {
            meta.duration_ms = ((total_samples * 1000) / meta.sample_rate as u64) as u32;
        }
    }
    meta
}

/// Streaming in-memory MP3 decoder with gapless output, seeking, and 8-band visualizer metering.
pub struct Mp3StreamDecoder {
    data: Vec<u8>,
    meta: Mp3Metadata,
    frame_offsets: Vec<usize>,
    decoder: Box<Decoder>,
    cursor: usize,
    eof_pushed: bool,
    finished: bool,
    sample_rate: u32,
    channels: u8,
    played_samples: u64,
    total_samples: u64,
    pub peak_l: u8,
    pub peak_r: u8,
    pub bars: [u8; 8],
}

impl Mp3StreamDecoder {
    pub fn from_bytes(data: Vec<u8>) -> Option<Self> {
        let meta = parse_mp3_metadata(&data);
        if meta.total_frames == 0 || meta.sample_rate == 0 {
            return None;
        }
        let audio = &data[meta.audio_offset..];
        let mut frame_offsets = Vec::with_capacity(meta.total_frames as usize);
        let mut total_samples = 0u64;
        for f in FrameIter::new(audio) {
            frame_offsets.push(meta.audio_offset + f.offset);
            total_samples = total_samples.saturating_add(f.header.samples_per_frame() as u64);
        }
        let cursor = frame_offsets.first().copied().unwrap_or(meta.audio_offset);
        let decoder = Box::new(Decoder::new(DecoderOptions {
            trim: Trim::Gapless,
            output_channels: Some(2),
        }));
        Some(Self {
            data,
            sample_rate: meta.sample_rate,
            channels: 2,
            meta,
            frame_offsets,
            decoder,
            cursor,
            eof_pushed: false,
            finished: false,
            played_samples: 0,
            total_samples,
            peak_l: 0,
            peak_r: 0,
            bars: [0; 8],
        })
    }

    pub fn metadata(&self) -> &Mp3Metadata {
        &self.meta
    }

    pub fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    pub fn channels(&self) -> u8 {
        self.channels
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    pub fn position_ms(&self) -> u32 {
        if self.sample_rate == 0 {
            return 0;
        }
        ((self.played_samples * 1000) / self.sample_rate as u64) as u32
    }

    pub fn duration_ms(&self) -> u32 {
        self.meta.duration_ms
    }

    /// Seek to `target_ms` by resetting the decoder at the corresponding MPEG frame
    /// (with 2-frame bit-reservoir preroll).
    pub fn seek_ms(&mut self, target_ms: u32) {
        if self.frame_offsets.is_empty() || self.meta.duration_ms == 0 {
            return;
        }
        let clamped = target_ms.min(self.meta.duration_ms);
        let frac_idx = ((clamped as u64) * (self.frame_offsets.len() as u64)
            / (self.meta.duration_ms.max(1) as u64)) as usize;
        let target_idx = frac_idx.min(self.frame_offsets.len().saturating_sub(1));
        let preroll_idx = target_idx.saturating_sub(2);
        self.cursor = self.frame_offsets[preroll_idx];
        self.eof_pushed = false;
        self.finished = false;
        *self.decoder = Decoder::new(DecoderOptions {
            trim: Trim::Gapless,
            output_channels: Some(2),
        });
        self.played_samples = ((clamped as u64) * (self.sample_rate as u64)) / 1000;
        self.peak_l = 0;
        self.peak_r = 0;
        self.bars = [0; 8];
    }

    /// Decode up to `max_bytes` of interleaved 16-bit LE stereo PCM into `out_pcm`.
    /// Returns `Some((sample_rate, channels))` when audio bytes were produced, or `None` on EOF.
    pub fn decode_chunk(&mut self, out_pcm: &mut Vec<u8>, max_bytes: usize) -> Option<(u32, u32)> {
        out_pcm.clear();
        if self.finished {
            return None;
        }
        let limit = max_bytes.max(4608);
        while out_pcm.len() < limit {
            if let Some(ev) = self.decoder.next_event() {
                match ev {
                    Event::Format(fmt) => {
                        self.sample_rate = fmt.sample_rate;
                        self.channels = fmt.channels.max(1);
                    }
                    Event::Tag(_) => {}
                    Event::Pcm(frame) => {
                        let ch = frame.channels.max(1) as usize;
                        let nframes = frame.frames;
                        self.played_samples = self.played_samples.saturating_add(nframes as u64);
                        if self.played_samples > self.total_samples {
                            self.played_samples = self.total_samples;
                        }
                        update_meters_into(
                            frame.pcm,
                            ch,
                            &mut self.peak_l,
                            &mut self.peak_r,
                            &mut self.bars,
                        );
                        if ch == 2 {
                            for &s in frame.pcm {
                                let v = (s.clamp(-1.0, 1.0) * 32767.0) as i16;
                                out_pcm.extend_from_slice(&v.to_le_bytes());
                            }
                        } else {
                            for &s in frame.pcm {
                                let v = (s.clamp(-1.0, 1.0) * 32767.0) as i16;
                                let b = v.to_le_bytes();
                                out_pcm.extend_from_slice(&b);
                                out_pcm.extend_from_slice(&b);
                            }
                        }
                        if out_pcm.len() + 4608 > limit {
                            break;
                        }
                    }
                    Event::End { .. } => {
                        self.finished = true;
                        break;
                    }
                }
                continue;
            }
            if self.cursor < self.data.len() {
                let end = (self.cursor + 4096).min(self.data.len());
                let _ = self.decoder.push(&self.data[self.cursor..end]);
                self.cursor = end;
            } else if !self.eof_pushed {
                self.decoder.finish();
                self.eof_pushed = true;
            } else {
                self.finished = true;
                break;
            }
        }
        if out_pcm.is_empty() {
            None
        } else {
            Some((self.sample_rate, 2))
        }
    }
}

fn update_meters_into(
    pcm: &[f32],
    ch: usize,
    peak_l: &mut u8,
    peak_r: &mut u8,
    bars: &mut [u8; 8],
) {
    if pcm.is_empty() {
        return;
    }
    let mut max_l = 0.0f32;
    let mut max_r = 0.0f32;
    let step = ch.max(1);
    let nframes = pcm.len() / step;
    let seg = (nframes / 8).max(1);
    let mut band_acc = [0.0f32; 8];
    let mut prev = 0.0f32;
    for f in 0..nframes {
        let l = pcm[f * step];
        let r = if step >= 2 { pcm[f * step + 1] } else { l };
        let al = if l < 0.0 { -l } else { l };
        let ar = if r < 0.0 { -r } else { r };
        if al > max_l {
            max_l = al;
        }
        if ar > max_r {
            max_r = ar;
        }
        let mono = 0.5 * (l + r);
        let diff = mono - prev;
        prev = mono;
        let b = (f / seg).min(7);
        // Weight higher bands slightly toward spectral flux so visualizer bars animate lively.
        let energy = if b < 4 {
            if mono < 0.0 { -mono } else { mono }
        } else {
            let ad = if diff < 0.0 { -diff } else { diff };
            (if mono < 0.0 { -mono } else { mono }) * 0.55 + ad * 1.15
        };
        band_acc[b] += energy;
    }
    *peak_l = ((max_l.clamp(0.0, 1.0)) * 100.0) as u8;
    *peak_r = ((max_r.clamp(0.0, 1.0)) * 100.0) as u8;
    for (i, acc) in band_acc.iter().enumerate() {
        let avg = (*acc / (seg as f32)) * 240.0;
        let level = avg.clamp(0.0, 100.0) as u8;
        // Smooth decay so visualizer bars fall gradually.
        bars[i] = level.max(bars[i].saturating_mul(3) / 4);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_MP3: &[u8] = include_bytes!("../../../assets/music/01_corgi_meadow.mp3");

    #[test]
    fn test_decode_bundled_mp3_and_id3_metadata() {
        let meta = parse_mp3_metadata(SAMPLE_MP3);
        assert_eq!(meta.title, "Corgi Meadow");
        assert_eq!(meta.artist, "CorgOS Audio");
        assert_eq!(meta.album, "CorgOS Tunes");
        assert_eq!(meta.sample_rate, 44_100);
        assert_eq!(meta.channels, 2);
        assert!(meta.duration_ms > 20_000, "duration_ms={}", meta.duration_ms);

        let mut dec = Mp3StreamDecoder::from_bytes(SAMPLE_MP3.to_vec()).expect("mp3 stream");
        let mut pcm = Vec::new();
        let mut total_bytes = 0usize;
        let mut peak_abs: i32 = 0;
        for _ in 0..8 {
            let Some((sr, ch)) = dec.decode_chunk(&mut pcm, 16_384) else {
                break;
            };
            assert_eq!(sr, 44_100);
            assert_eq!(ch, 2);
            total_bytes += pcm.len();
            for &[lo, hi] in pcm.as_chunks::<2>().0 {
                let s = i16::from_le_bytes([lo, hi]) as i32;
                peak_abs = peak_abs.max(s.abs());
            }
        }
        assert!(total_bytes > 65_536);
        assert!(peak_abs > 1000, "expected audible PCM signal, peak={peak_abs}");
        assert!(dec.peak_l > 0 || dec.peak_r > 0);

        // Verify mid-track seeking resumes with audible audio.
        dec.seek_ms(10_000);
        assert!(dec.position_ms() >= 9_500);
        let (sr2, ch2) = dec.decode_chunk(&mut pcm, 16_384).expect("post-seek decode");
        assert_eq!((sr2, ch2), (44_100, 2));
        assert!(!pcm.is_empty());
    }
}
