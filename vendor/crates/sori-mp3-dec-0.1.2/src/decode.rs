//! Minimal whole-stream decode path D-01 → D-06 (task D-06): frames → side info →
//! reservoir → scalefactors/Huffman → requantise/stereo → hybrid → synthesis → PCM `f32`,
//! channels interleaved.
//!
//! This is **not** the public streaming API — that is [`crate::stream`] (D-09), and
//! [`decode_stream`] is now a thin wrapper over it. [`FrameDecoder`] stays for the ISO
//! conformance path (D-08: frames in their own channel count). Its policies, provisional
//! before S-07:
//! - A leading Xing/Info/VBRI tag frame produces no audio (its LAME extension is returned).
//! - A frame whose side info is rejected, whose main data is not available (reservoir
//!   `Skipped` / `Err`), or that is otherwise undecodable still produces its samples:
//!   its granules run as all-zero spectra through the hybrid and synthesis stages, so
//!   the overlap and `V` tails fade out and the timeline stays aligned.
//! - The output channel count is that of the first audio frame. A later frame with
//!   another count (a stream violation, design 01 §7) is mapped onto it: mono → both
//!   channels get channel 0; stereo → mono keeps channel 0. Each channel keeps its own
//!   state (design 05 §6).
//! - Corrupt granules (D-0039 ①) decode as `spectrum` gives them; nothing extra here.

use alloc::vec::Vec;

use sori_mp3_core::tables::ISO_BIG_VALUE_TABLES;
use sori_mp3_core::{FrameHeader, LameTag, SideInfo};

use crate::granule::{decode_main_data_into, FrameMainData};
use crate::hybrid::{HybridBlock, HybridState, SubbandSamples};
use crate::reservoir::{Assembled, BitReservoir};
use crate::spectrum::{decode_granule_into, GranuleSpectrum};
use crate::stream::{decode_all, DecoderOptions, Trim};
use crate::synth::SynthState;

/// Decoder state for the minimal path: reservoir, hybrid overlap and synthesis `V`.
#[derive(Debug, Clone)]
pub struct FrameDecoder {
    reservoir: BitReservoir,
    hybrid: HybridState,
    synth: SynthState,
    channels: Option<u8>,
    /// Work areas of one frame, kept so that they are neither rebuilt nor moved for every
    /// granule (as in [`crate::stream::Decoder`], task D-16). Nothing in them outlives a
    /// frame.
    md: FrameMainData,
    spec: GranuleSpectrum,
    sb: [SubbandSamples; 2],
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameDecoder {
    /// Fresh decoder.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            reservoir: BitReservoir::new(),
            hybrid: HybridState::new(),
            synth: SynthState::new(),
            channels: None,
            md: FrameMainData::new(),
            spec: GranuleSpectrum::new(),
            sb: [[[0.0; 18]; 32]; 2],
        }
    }

    /// Output channel count (fixed by the first audio frame; `None` before it).
    #[must_use]
    pub const fn channels(&self) -> Option<u8> {
        self.channels
    }

    /// Decode one audio frame (not a tag frame) and append its
    /// `samples_per_frame × channels` interleaved samples to `out`. Returns the number of
    /// samples per channel appended. Never panics.
    pub fn decode_frame(
        &mut self,
        header: &FrameHeader,
        bytes: &[u8],
        out: &mut Vec<f32>,
    ) -> usize {
        self.decode_frame_inner(header, bytes, out).0
    }

    /// [`decode_frame`](Self::decode_frame), also telling whether the frame's main data
    /// was decoded (`false`: side info rejected or main data not available, e.g. a
    /// `main_data_begin` reaching before the first frame — silence was output).
    fn decode_frame_inner(
        &mut self,
        header: &FrameHeader,
        bytes: &[u8],
        out: &mut Vec<f32>,
    ) -> (usize, bool) {
        let fch = header.channels().clamp(1, 2);
        let och = *self.channels.get_or_insert(fch);
        self.decode_frame_with(header, bytes, |synth, sb, _| {
            Self::synth_granule(synth, sb, och, out);
        })
    }

    /// Decode one frame up to the subband samples and hand each granule (`sb`: one entry
    /// per channel of the frame; granule index 0 or 1) to `emit` for synthesis. Returns
    /// `(samples per channel, main data decoded)`.
    fn decode_frame_with(
        &mut self,
        header: &FrameHeader,
        bytes: &[u8],
        mut emit: impl FnMut(&mut SynthState, &[SubbandSamples], usize),
    ) -> (usize, bool) {
        let fch = header.channels().clamp(1, 2);
        let ngr = usize::from(header.granules().clamp(1, 2));
        let mut decoded = false;
        if let Ok(si) = SideInfo::parse_frame(header, bytes) {
            if let Ok(Assembled::Ready(main)) = self.reservoir.push(header, bytes, &si) {
                decode_main_data_into(header, &si, &main, &ISO_BIG_VALUE_TABLES, &mut self.md);
                decoded = true;
                for gr in 0..ngr {
                    decode_granule_into(header, &si, &self.md, gr, &mut self.spec);
                    self.hybrid
                        .granule_spectrum_into(&si, gr, &mut self.spec, &mut self.sb);
                    let nch = usize::from(self.spec.channels.clamp(1, 2));
                    emit(&mut self.synth, &self.sb[..nch], gr);
                }
            }
        } else {
            let _ = self.reservoir.push_slots_only(header, bytes);
        }
        if !decoded {
            for gr in 0..ngr {
                for (ch, s) in self.sb.iter_mut().enumerate().take(usize::from(fch)) {
                    let mut xr = [0.0f32; 576];
                    self.hybrid
                        .granule_into(ch, &mut xr, HybridBlock::Long(0), s);
                }
                emit(&mut self.synth, &self.sb[..usize::from(fch)], gr);
            }
        }
        (576 * ngr, decoded)
    }

    /// Like [`decode_frame`](Self::decode_frame) but appends the frame in **its own**
    /// channel count instead of mapping it onto the first frame's (task D-08: the ISO
    /// 11172-4 reference outputs, e.g. `he_mode`, switch between mono and stereo with the
    /// stream). Each channel keeps its own state as in `decode_frame`. Returns
    /// `(samples per channel, channels appended, main data decoded)`; the last is `false`
    /// when the frame was output as silence (side info rejected or main data not
    /// available).
    pub fn decode_frame_native(
        &mut self,
        header: &FrameHeader,
        bytes: &[u8],
        out: &mut Vec<f32>,
    ) -> (usize, u8, bool) {
        let fch = header.channels().clamp(1, 2);
        let kept = self.channels.replace(fch);
        let (n, decoded) = self.decode_frame_inner(header, bytes, out);
        self.channels = kept.or(Some(fch));
        (n, fch, decoded)
    }

    /// Like [`decode_frame_native`](Self::decode_frame_native) but planar: the frame's
    /// first channel goes to `left` and, for a stereo frame, the second to `right`, each
    /// from index 0 (a mono frame leaves `right` untouched). A frame has at most 1152
    /// samples per channel; samples that do not fit in a slice are computed and not
    /// stored. The samples are those of the interleaved functions, bit for bit. Returns
    /// `(samples per channel, channels written, main data decoded)`.
    pub fn decode_frame_planar(
        &mut self,
        header: &FrameHeader,
        bytes: &[u8],
        left: &mut [f32],
        right: &mut [f32],
    ) -> (usize, u8, bool) {
        let fch = header.channels().clamp(1, 2);
        self.channels.get_or_insert(fch);
        let (n, decoded) = self.decode_frame_with(header, bytes, |synth, sb, gr| {
            for (ch, (s, plane)) in sb.iter().zip([&mut *left, &mut *right]).enumerate() {
                let dst = plane.get_mut(gr * 576..).unwrap_or(&mut []);
                synth.granule_into(ch, s, dst, 1, 0);
            }
        });
        (n, fch, decoded)
    }

    /// Synthesise one granule of `sb.len()` channels and append it interleaved with `och`
    /// output channels.
    fn synth_granule(synth: &mut SynthState, sb: &[SubbandSamples], och: u8, out: &mut Vec<f32>) {
        let Some(first) = sb.first() else {
            return;
        };
        let stride = if och == 1 { 1 } else { 2 };
        let at = out.len();
        out.resize(at + 576 * stride, 0.0);
        let dst = &mut out[at..];
        synth.granule_into(0, first, dst, stride, 0);
        match (sb.get(1), stride) {
            (Some(second), 2) => synth.granule_into(1, second, dst, 2, 1),
            (Some(second), _) => {
                // Stereo frame, mono output: channel 1 keeps its own state.
                let _ = synth.granule(1, second);
            }
            (None, 2) => {
                // Mono frame, stereo output: both channels get channel 0.
                for pair in dst.chunks_exact_mut(2) {
                    pair[1] = pair[0];
                }
            }
            (None, _) => {}
        }
    }
}

/// Result of [`decode_stream`].
#[derive(Debug, Clone, Default)]
pub struct DecodedStream {
    /// Interleaved PCM of every audio frame, nothing trimmed.
    pub pcm: Vec<f32>,
    /// Output channels (0 if there was no audio frame).
    pub channels: u8,
    /// Sample rate of the first audio frame (0 if none).
    pub sample_rate: u32,
    /// Audio frames decoded (tag frames not counted).
    pub frames: usize,
    /// LAME extension of a leading Xing/Info tag frame, if any (gapless values).
    pub lame: Option<LameTag>,
}

/// Decode a whole in-memory stream, untrimmed. Since D-09 a thin wrapper over the public
/// stream API ([`crate::stream::decode_all`] with [`Trim::Raw`]), whose policies (design 07,
/// D-0050) replace the provisional ones above for this function. Never panics.
#[must_use]
pub fn decode_stream(data: &[u8]) -> DecodedStream {
    let d = decode_all(
        data,
        DecoderOptions {
            trim: Trim::Raw,
            output_channels: None,
        },
    );
    DecodedStream {
        pcm: d.pcm,
        channels: d.format.map_or(0, |f| f.channels),
        sample_rate: d.format.map_or(0, |f| f.sample_rate),
        frames: usize::try_from(d.audio_frames).unwrap_or(usize::MAX),
        lame: d.tag.and_then(|t| t.lame),
    }
}

#[cfg(test)]
mod tests;
