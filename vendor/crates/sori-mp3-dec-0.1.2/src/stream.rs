//! Public streaming decoder (task D-09, `docs/design/07-decoder-pipeline.md`,
//! DECISIONS D-0050).
//!
//! - **push** ([`Decoder`]): [`push`](Decoder::push) input pieces of any size,
//!   [`finish`](Decoder::finish) at the end of input, and drain [`Event`]s with
//!   [`next_event`](Decoder::next_event). The PCM is borrowed from the decoder.
//! - **pull** ([`PullDecoder`]): the same over a [`ByteSource`]; the `std` feature adds `StdRead`.
//!
//! Without the `alloc` feature (task D-13) the decoder owns fixed arrays instead of heap
//! buffers and there is no `push`: [`push_some`](Decoder::push_some) takes as much of a
//! piece as the input buffer can hold. Events and PCM are the same in both builds.
//!
//! The output does not depend on how the input is split (design 07 §3.2): the frame
//! synchroniser gives the same frames for any split (D-01b) and everything after it only
//! sees whole frames.
//!
//! # Policies (D-0050)
//!
//! - ① **Trim**: [`Trim::Gapless`] (default) drops `enc_delay + 529` samples at the start and
//!   `max(enc_padding, 529)` at the end of a segment whose tag frame has a LAME extension
//!   (D-0027, as ffmpeg); without one nothing is trimmed. The end is not known until the
//!   input ends, so up to `4095 − 529` samples per channel are held back (design 07 §4.3).
//!   [`Trim::Raw`] outputs every sample of every audio frame (ISO conformance).
//! - ② **Sample-count-preserving concealment**: every audio frame the synchroniser accepts
//!   yields `samples_per_frame` samples per channel (before trimming). What cannot be
//!   decoded runs as an all-zero spectrum through the IMDCT and synthesis stages. See
//!   [`FrameFlags`] and design 07 §5.
//! - ③ **Lost sync** (junk bytes between two audio frames; tags do not count) resets the
//!   bit reservoir and keeps the IMDCT overlap and synthesis history; the next frame has
//!   [`FrameFlags::after_gap`].
//! - ④ **Segments**: a change of MPEG version or sample rate starts a new segment
//!   ([`Event::Format`], full reset; its first frame may be a tag frame). The stream's
//!   first frame with a Xing/Info/VBRI marker is the tag frame even when its fields do not
//!   parse (no audio, no [`Event::Tag`], D-0082); at a later segment start only a tag that
//!   parses is dropped. A change of the
//!   channel count keeps the output channel count: mono → stereo output duplicates channel
//!   0, stereo → mono output keeps channel 0, and the frame has
//!   [`FrameFlags::channel_mapped`]. A channel that reappears starts from zero state.
//! - ⑤ **Seeking**: the caller starts decoding a few frames early (preroll:
//!   [`sori_mp3_core::cut::preroll_first`] with a frame list, [`preroll_frames`] from a
//!   header alone) and calls [`Decoder::seek`]. Output before the target sample is dropped;
//!   output that may still differ from a decode from the start of the stream carries
//!   [`FrameFlags::unclean`]. No automatic re-seek.
//! - ⑥ **Errors**: [`DecodeError`] is API misuse only. Broken input is never an error: it
//!   shows in flags, silence and [`Event::End`].

#[cfg(feature = "alloc")]
use alloc::boxed::Box;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::fmt;

use sori_mp3_core::crc::layer3_crc_ok;
use sori_mp3_core::sync::{FrameRef, FrameSync};
use sori_mp3_core::tables::ISO_BIG_VALUE_TABLES;
use sori_mp3_core::{FrameHeader, InfoTag, SideInfo, Version};

use crate::buf::PcmBuf;
use crate::granule::{decode_main_data_into, FrameMainData, GranuleStatus};
use crate::hybrid::{HybridBlock, HybridState, SubbandSamples};
use crate::reservoir::{Assembled, BitReservoir};
use crate::spectrum::{decode_granule_into, GranuleSpectrum};
use crate::synth::SynthState;

/// Raw decoder delay of the synthesis filterbank (LAME / ffmpeg convention, D-0027).
const DECODER_DELAY: u64 = 529;
/// Largest end trim: the 12-bit `enc_padding` field minus the decoder delay (D-0027; design
/// 07 §4.3 writes `max(enc_padding, 529)`, which counts the 529 twice).
const MAX_HOLD: usize = 4095 - 529;
/// Most samples per channel one frame yields.
const MAX_SPF: usize = 1152;
/// Samples (interleaved) the end hold can contain: the held tail plus one frame.
const HOLD_CAP: usize = 2 * (MAX_HOLD + MAX_SPF);
/// Samples (interleaved) of one frame.
const FRAME_CAP: usize = 2 * MAX_SPF;
/// Output samples of an LSF frame that depend on frame `k − 2` (D-0019).
const LSF_SYNTH_HISTORY: u64 = 480;

/// How the decoder aligns its output (design 07 §4, D-0050 ①).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Trim {
    /// Drop the LAME encoder delay + 529 at the start and `max(padding, 529)` at the end of
    /// a segment with a LAME extension (as ffmpeg and browsers); untouched otherwise.
    #[default]
    Gapless,
    /// Every sample of every audio frame (the ISO decoder output).
    Raw,
}

/// Decoder construction options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DecoderOptions {
    /// Output alignment.
    pub trim: Trim,
    /// Output channel count (1 or 2). `None`: the channel count of each segment's first
    /// frame.
    pub output_channels: Option<u8>,
}

/// Where [`Decoder::seek`] resumes (design 07 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeekTarget {
    /// Resume output at gapless sample `sample` (the timeline of [`AudioFrame::first_sample`]
    /// and of `plan_cut`). `frame` is the index of the audio frame (tag frame excluded,
    /// counted from the segment start) that starts at the byte offset given to
    /// [`Decoder::seek`], typically [`sori_mp3_core::cut::preroll_first`] of the target.
    Sample {
        /// Audio frame at the seek byte offset.
        frame: u64,
        /// First gapless sample to output.
        sample: u64,
    },
}

/// Format of a segment (design 07 §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamFormat {
    /// MPEG version.
    pub version: Version,
    /// Sample rate in Hz.
    pub sample_rate: u32,
    /// Output channels (1 or 2).
    pub channels: u8,
    /// Samples per channel of one frame (1152 or 576).
    pub samples_per_frame: u16,
}

/// What happened to the source frame of an [`AudioFrame`] (design 07 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct FrameFlags {
    /// The frame's CRC did not match; it was decoded anyway (D-0016).
    pub crc_failed: bool,
    /// The side info was rejected: the frame is silence.
    pub side_info_rejected: bool,
    /// The main data was not available (reservoir `Skipped` or overrun): silence.
    pub main_data_missing: bool,
    /// Bit `gr * 2 + ch`: granule/channel decoded as silence (D-0039 ①, ③).
    pub corrupt_granules: u8,
    /// Joint stereo with different block types in the two channels (D-0041 ③).
    pub stereo_mismatch: bool,
    /// The frame's channel count differs from the output's.
    pub channel_mapped: bool,
    /// Junk bytes (lost sync) came right before this frame; the reservoir was reset.
    pub after_gap: bool,
    /// Part of the samples may differ from a decode from the start of the stream (after a
    /// seek or a lost sync, design 07 §6.3).
    pub unclean: bool,
    /// Any concealment: `side_info_rejected || main_data_missing || corrupt_granules != 0`.
    pub concealed: bool,
}

/// A batch of decoded samples (design 07 §3.1).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioFrame<'a> {
    /// Interleaved samples, borrowed from the decoder until its next `&mut` call.
    pub pcm: &'a [f32],
    /// Channels of `pcm`.
    pub channels: u8,
    /// Samples per channel (`pcm.len() / channels`, never 0).
    pub frames: usize,
    /// Gapless sample number of the first sample in its segment (after trimming).
    pub first_sample: u64,
    /// Audio frame just decoded (index in the segment, tag frame excluded). With
    /// [`Trim::Gapless`] the samples may come from earlier frames: the end hold delays the
    /// output by up to `4095 − 529` samples.
    pub source_frame: u64,
    /// Input byte offset of that frame.
    pub byte_offset: u64,
    /// Flags of that frame; `unclean` refers to the samples in `pcm`.
    pub flags: FrameFlags,
}

/// Something the decoder has to report, in stream order.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Event<'a> {
    /// A segment starts (before its first samples, again on a format change).
    Format(StreamFormat),
    /// The segment's Xing/Info/VBRI tag frame (LAME extension included).
    Tag(&'a InfoTag),
    /// Decoded samples.
    Pcm(AudioFrame<'a>),
    /// End of input, once after [`Decoder::finish`] when everything has been output. With
    /// `audio_frames == 0` the input held no MPEG Layer III audio (design 07 §5, change
    /// proposal 3).
    End {
        /// Audio frames decoded (all segments; tag frames excluded).
        audio_frames: u64,
        /// Junk bytes skipped (neither frames nor tags; since the start or the last seek).
        junk_bytes: u64,
    },
}

/// API misuse. Broken input is never an error (D-0014, D-0050 ⑥).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// [`Decoder::push`] after [`Decoder::finish`]; the bytes were ignored.
    PushAfterFinish,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PushAfterFinish => f.write_str("bytes pushed after finish()"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for DecodeError {}

/// Upper bound on the preroll frames needed before a frame with this header, from the
/// header alone (design 07 §6.2): `⌈max_begin / min_slots⌉ + 1`, plus 1 for LSF, where
/// `max_begin` is 511 (MPEG-1) or 255 (LSF) and `min_slots` the main-data bytes of an
/// unpadded frame with this header. Free format (no length): `max_begin + 1 (+1)`.
/// Practical values: MPEG-1 ≤ 10; the MPEG-2 extreme (24 kHz, 8 kbps, stereo, CRC) is 257.
#[must_use]
pub fn preroll_frames(header: &FrameHeader) -> u32 {
    let lsf = header.version.is_lsf();
    let max_begin: u32 = if lsf { 255 } else { 511 };
    let extra = 1 + u32::from(lsf);
    let unpadded = FrameHeader {
        padding: false,
        ..*header
    };
    let slots = unpadded
        .frame_len()
        .and_then(|len| len.checked_sub(unpadded.main_data_offset()))
        .and_then(|s| u32::try_from(s).ok())
        .filter(|&s| s > 0);
    match slots {
        Some(s) => max_begin.div_ceil(s) + extra,
        None => max_begin + extra,
    }
}

/// Spectrum inspection hook (`inspect` feature, design 07 §7 change proposal 5):
/// `(granule, channel, xr)` after requantisation, stereo and reordering, before alias
/// reduction.
#[cfg(feature = "inspect")]
pub type SpectrumHook = Box<dyn FnMut(usize, usize, &[f32; 576])>;

/// Segment format and trim parameters.
#[derive(Debug, Clone, Copy)]
struct Segment {
    version: Version,
    sample_rate: u32,
    spf: u16,
    och: u8,
}

/// Metadata of the pending [`Event::Pcm`].
#[derive(Debug, Clone, Copy)]
struct PcmMeta {
    frames: usize,
    first_sample: u64,
    source_frame: u64,
    byte_offset: u64,
    flags: FrameFlags,
}

/// Everything except the synchroniser (split so a borrowed frame can be processed).
struct State {
    opts: DecoderOptions,
    reservoir: BitReservoir,
    hybrid: HybridState,
    synth: SynthState,
    seg: Option<Segment>,
    tag: Option<InfoTag>,
    pending_format: bool,
    pending_tag: bool,
    pending_pcm: Option<PcmMeta>,
    /// Gapless offset `D` (raw = gapless + D).
    delay: u64,
    /// Samples per channel held back for the end trim.
    hold_len: usize,
    /// Raw samples before this one are dropped.
    skip_until: u64,
    /// Raw index of the next decoded sample.
    raw_pos: u64,
    /// Held samples (interleaved) and the raw index of the first not yet emitted. The
    /// pending PCM event borrows `hold[..emitted]`; that prefix is dropped on the next frame.
    hold: PcmBuf<HOLD_CAP>,
    hold_raw: u64,
    emitted: usize,
    /// One frame of interleaved PCM.
    frame_pcm: PcmBuf<FRAME_CAP>,
    /// Work areas of one frame, kept here so that they are neither rebuilt nor moved for
    /// every granule (task D-16). Nothing in them outlives a frame.
    md: FrameMainData,
    spec: GranuleSpectrum,
    sb: [SubbandSamples; 2],
    /// Index of the next audio frame in the segment.
    seg_frame: u64,
    audio_frames: u64,
    /// Channel count of the previous audio frame in this segment (0: none).
    prev_fch: u8,
    /// Pending seek target, applied at the next frame.
    seek: Option<(u64, u64)>,
    /// After a seek or a lost sync: still checking whether output is clean.
    dirty: bool,
    /// Main data decoded for the previous two frames (`[j−1, j−2]`).
    ready_hist: [bool; 2],
    /// Main-data slot bytes seen since the reset, before frames `j−1` and `j−2`.
    slots_hist: [u64; 2],
    slots_seen: u64,
    /// Raw samples before this one may be unclean.
    unclean_until: u64,
    #[cfg(feature = "inspect")]
    hook: Option<SpectrumHook>,
}

/// Push decoder (design 07 §3.1). See the module docs.
///
#[cfg_attr(feature = "alloc", doc = "```")]
#[cfg_attr(not(feature = "alloc"), doc = "```ignore")]
/// use sori_mp3_dec::stream::{Decoder, DecoderOptions, Event};
/// let mut dec = Decoder::new(DecoderOptions::default());
/// let input: &[u8] = &[]; // the stream, arriving in pieces
/// let mut pcm = Vec::new();
/// for piece in input.chunks(4096) {
///     dec.push(piece).unwrap();
///     while let Some(ev) = dec.next_event() {
///         if let Event::Pcm(a) = ev {
///             pcm.extend_from_slice(a.pcm);
///         }
///     }
/// }
/// dec.finish();
/// while let Some(ev) = dec.next_event() {
///     match ev {
///         Event::Pcm(a) => pcm.extend_from_slice(a.pcm),
///         Event::End { audio_frames, .. } => assert_eq!(audio_frames, 0),
///         _ => {}
///     }
/// }
/// ```
///
/// Without the `alloc` feature the decoder holds all its buffers itself (about 64 KB — put
/// it in a `static` or another long-lived place rather than on a small stack; `new` is
/// `const` in that build) and input is fed with [`push_some`](Self::push_some). This form
/// works in every build:
///
/// ```
/// use sori_mp3_dec::stream::{Decoder, DecoderOptions, Event};
/// let mut dec = Decoder::new(DecoderOptions::default());
/// let mut input: &[u8] = &[]; // the stream, arriving in pieces
/// let mut samples = 0;
/// while !input.is_empty() {
///     let taken = dec.push_some(input).unwrap();
///     input = &input[taken..];
///     while let Some(ev) = dec.next_event() {
///         if let Event::Pcm(a) = ev {
///             samples += a.pcm.len(); // play / store `a.pcm`
///         }
///     }
/// }
/// dec.finish();
/// while let Some(ev) = dec.next_event() {
///     if let Event::Pcm(a) = ev {
///         samples += a.pcm.len();
///     }
/// }
/// assert_eq!(samples, 0);
/// ```
pub struct Decoder {
    sync: FrameSync,
    finished: bool,
    misuse: bool,
    end_pending: bool,
    ended: bool,
    st: State,
}

impl fmt::Debug for Decoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder")
            .field("opts", &self.st.opts)
            .field("position", &self.sync.position())
            .field("finished", &self.finished)
            .field("audio_frames", &self.st.audio_frames)
            .finish_non_exhaustive()
    }
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new(DecoderOptions::default())
    }
}

/// Initial state of a [`Decoder`] (shared by the `alloc` and the `const` constructor).
macro_rules! decoder_init {
    ($opts:expr) => {
        Self {
            sync: FrameSync::new(),
            finished: false,
            misuse: false,
            end_pending: false,
            ended: false,
            st: State {
                opts: $opts,
                reservoir: BitReservoir::new(),
                hybrid: HybridState::new(),
                synth: SynthState::new(),
                seg: None,
                tag: None,
                pending_format: false,
                pending_tag: false,
                pending_pcm: None,
                delay: 0,
                hold_len: 0,
                skip_until: 0,
                raw_pos: 0,
                hold: PcmBuf::new(),
                hold_raw: 0,
                emitted: 0,
                frame_pcm: PcmBuf::new(),
                md: FrameMainData::new(),
                spec: GranuleSpectrum::new(),
                sb: [[[0.0; 18]; 32]; 2],
                seg_frame: 0,
                audio_frames: 0,
                prev_fch: 0,
                seek: None,
                dirty: false,
                ready_hist: [false; 2],
                slots_hist: [0; 2],
                slots_seen: 0,
                unclean_until: 0,
                #[cfg(feature = "inspect")]
                hook: None,
            },
        }
    };
}

impl Decoder {
    /// A decoder at input offset 0. Allocates its buffers once (≈ 60 KB, design 07 §3.4).
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn new(opts: DecoderOptions) -> Self {
        decoder_init!(opts)
    }

    /// A decoder at input offset 0. No heap: every buffer is inside the value (about
    /// 64 KB, see `size_of::<Decoder>()`), so construct it where it will live — it is
    /// `const`, e.g. for a `static`.
    #[cfg(not(feature = "alloc"))]
    #[must_use]
    pub const fn new(opts: DecoderOptions) -> Self {
        decoder_init!(opts)
    }

    /// Options given at construction.
    #[must_use]
    pub const fn options(&self) -> DecoderOptions {
        self.st.opts
    }

    /// Feed the next piece of input (any size, empty allowed; `alloc` feature). The bytes
    /// are copied once into the synchroniser's buffer.
    ///
    /// # Errors
    /// [`DecodeError::PushAfterFinish`] after [`finish`](Self::finish) (bytes ignored).
    #[cfg(feature = "alloc")]
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), DecodeError> {
        self.push_some(bytes).map(|_| ())
    }

    /// Feed as much of the next piece of input as the input buffer can take and return
    /// that count. Give the rest again after draining [`next_event`](Self::next_event)
    /// until it returns `None`; alternating the two always makes progress. With the `alloc`
    /// feature the buffer grows and the whole piece is always taken (this is then
    /// [`push`](Self::push)); without it the buffer holds
    /// [`SYNC_CAPACITY`](sori_mp3_core::sync::SYNC_CAPACITY) bytes. The output does not
    /// depend on how the input ends up being split.
    ///
    /// # Errors
    /// [`DecodeError::PushAfterFinish`] after [`finish`](Self::finish) (bytes ignored).
    pub fn push_some(&mut self, bytes: &[u8]) -> Result<usize, DecodeError> {
        if self.finished {
            if bytes.is_empty() {
                return Ok(0);
            }
            self.misuse = true;
            return Err(DecodeError::PushAfterFinish);
        }
        Ok(self.sync.push_some(bytes))
    }

    /// End of input: the last frame, the end trim and [`Event::End`] can now be produced.
    pub fn finish(&mut self) {
        self.finished = true;
        self.sync.finish();
    }

    /// Restart at input byte `byte_offset` (push the input from that byte on). Decoder
    /// state is reset; the segment format and its tag (gapless values) are kept.
    pub fn seek(&mut self, byte_offset: u64, target: SeekTarget) {
        self.sync = FrameSync::at_offset(byte_offset);
        self.finished = false;
        self.end_pending = false;
        self.ended = false;
        let st = &mut self.st;
        st.reservoir.reset();
        st.hybrid.reset();
        st.synth.reset();
        st.pending_format = false;
        st.pending_tag = false;
        st.pending_pcm = None;
        st.end_segment();
        st.prev_fch = 0;
        let SeekTarget::Sample { frame, sample } = target;
        st.seek = Some((frame, sample));
        st.reset_clean(frame > 0);
    }

    /// Install the spectrum inspection hook (`inspect` feature, off by default).
    #[cfg(feature = "inspect")]
    pub fn on_spectrum(&mut self, hook: SpectrumHook) {
        self.st.hook = Some(hook);
    }

    /// The next event; `None` when more input (or [`finish`](Self::finish)) is needed, or
    /// after [`Event::End`]. Never panics; each call does a bounded amount of work per
    /// input byte.
    pub fn next_event(&mut self) -> Option<Event<'_>> {
        if self.advance() {
            self.take_event()
        } else {
            None
        }
    }

    /// Process input until an event is ready (`true`) or more input is needed (`false`).
    fn advance(&mut self) -> bool {
        loop {
            if self.st.has_event() || self.end_pending {
                return true;
            }
            if self.ended {
                return false;
            }
            // `Err` (push after finish) cannot happen: `push` checks it first.
            let Ok(Some(frame)) = self.sync.next_frame_ref() else {
                if self.finished {
                    self.st.end_segment();
                    self.end_pending = true;
                    return true;
                }
                return false;
            };
            self.st.process(&frame);
        }
    }

    /// Hand out the ready event (after [`advance`](Self::advance) returned `true`).
    fn take_event(&mut self) -> Option<Event<'_>> {
        let st = &mut self.st;
        if st.pending_format {
            st.pending_format = false;
            return st.format().map(Event::Format);
        }
        if st.pending_tag {
            st.pending_tag = false;
            return st.tag.as_ref().map(Event::Tag);
        }
        if let Some(m) = st.pending_pcm.take() {
            let channels = st.seg.map_or(1, |s| s.och);
            return Some(Event::Pcm(AudioFrame {
                pcm: st.hold.as_slice().get(..st.emitted).unwrap_or(&[]),
                channels,
                frames: m.frames,
                first_sample: m.first_sample,
                source_frame: m.source_frame,
                byte_offset: m.byte_offset,
                flags: m.flags,
            }));
        }
        if self.end_pending {
            self.end_pending = false;
            self.ended = true;
            return Some(Event::End {
                audio_frames: st.audio_frames,
                junk_bytes: self.sync.junk_bytes(),
            });
        }
        None
    }

    /// `true` once [`push`](Self::push) was called after [`finish`](Self::finish).
    #[must_use]
    pub const fn misused(&self) -> bool {
        self.misuse
    }
}

impl State {
    const fn has_event(&self) -> bool {
        self.pending_format || self.pending_tag || self.pending_pcm.is_some()
    }

    fn format(&self) -> Option<StreamFormat> {
        self.seg.map(|s| StreamFormat {
            version: s.version,
            sample_rate: s.sample_rate,
            channels: s.och,
            samples_per_frame: s.spf,
        })
    }

    fn reset_clean(&mut self, dirty: bool) {
        self.dirty = dirty;
        self.ready_hist = [false; 2];
        self.slots_hist = [0; 2];
        self.slots_seen = 0;
        self.unclean_until = 0;
    }

    /// End of a segment (format change or end of input): the held samples are the end
    /// padding and are dropped.
    fn end_segment(&mut self) {
        self.hold.clear();
        self.emitted = 0;
    }

    fn start_segment(&mut self, h: &FrameHeader) {
        self.end_segment();
        let och = self
            .opts
            .output_channels
            .unwrap_or_else(|| h.channels())
            .clamp(1, 2);
        self.seg = Some(Segment {
            version: h.version,
            sample_rate: h.sample_rate_hz(),
            spf: h.samples_per_frame(),
            och,
        });
        self.tag = None;
        self.pending_format = true;
        self.reservoir.reset();
        self.hybrid.reset();
        self.synth.reset();
        self.delay = 0;
        self.hold_len = 0;
        self.skip_until = 0;
        self.raw_pos = 0;
        self.seg_frame = 0;
        self.prev_fch = 0;
        self.reset_clean(false);
    }

    fn set_tag(&mut self, tag: InfoTag) {
        if let (Trim::Gapless, Some(l)) = (self.opts.trim, tag.lame) {
            self.delay = u64::from(l.enc_delay) + DECODER_DELAY;
            // D-0027: ffmpeg drops `max(padding, 529) − 529` at the end (the 529 of the
            // decoder delay are already accounted for by the front trim).
            self.hold_len = usize::from(l.enc_padding).saturating_sub(529).min(MAX_HOLD);
            self.skip_until = self.delay;
        }
        self.tag = Some(tag);
        self.pending_tag = true;
    }

    fn process(&mut self, frame: &FrameRef<'_>) {
        let h = frame.header;
        let new_seg = self
            .seg
            .is_none_or(|s| s.version != h.version || s.sample_rate != h.sample_rate_hz());
        if new_seg {
            let first_of_stream = self.seg.is_none();
            self.start_segment(&h);
            if frame.is_info_tag() {
                if let Ok(tag) = InfoTag::parse_with_header(frame.bytes, &h) {
                    self.set_tag(tag);
                    return;
                }
                // D-0082: a marked first frame of the stream whose tag fields do not parse
                // is still the tag frame (no audio, no tag value), as in ffmpeg and
                // `core::analyze_stream`. Later segments keep the old rule.
                if first_of_stream {
                    return;
                }
            }
        }
        let Some(seg) = self.seg else { return };
        let spf = u64::from(seg.spf);
        if let Some((f, s)) = self.seek.take() {
            self.seg_frame = f;
            self.raw_pos = f.saturating_mul(spf);
            self.skip_until = s.saturating_add(self.delay);
        }
        let mut flags = FrameFlags::default();
        if frame.junk_before > 0 && self.prev_fch != 0 {
            // Lost sync (D-0050 ③): the reservoir no longer continues this frame's data.
            self.reservoir.reset();
            flags.after_gap = true;
            self.reset_clean(true);
        }
        let ready = self.decode_frame(&h, frame.bytes, seg.och, &mut flags);
        flags.concealed =
            flags.side_info_rejected || flags.main_data_missing || flags.corrupt_granules != 0;
        let raw0 = self.raw_pos;
        self.track_clean(ready, raw0, spf, h.version.is_lsf(), frame.bytes.len(), &h);
        self.raw_pos = raw0 + spf;
        self.audio_frames += 1;
        let source_frame = self.seg_frame;
        self.seg_frame += 1;
        self.trim_and_emit(raw0, seg, flags, source_frame, frame.offset);
    }

    /// Update the clean-output tracking for frame `j` decoded at raw sample `raw0`
    /// (design 07 §6.3; the same rule as `core::cut`'s unclean lead, D-0022).
    fn track_clean(
        &mut self,
        ready: bool,
        raw0: u64,
        spf: u64,
        lsf: bool,
        len: usize,
        h: &FrameHeader,
    ) {
        if self.dirty {
            let [r1, r2] = self.ready_hist;
            if !(ready && r1) {
                self.unclean_until = raw0 + spf;
            } else if lsf && !r2 {
                self.unclean_until = raw0 + LSF_SYNTH_HISTORY;
            }
            // Once the reservoir holds more than any main_data_begin can reach before
            // frame j − 2, later frames have all the data a decode from the start has.
            let max_begin = if lsf { 255 } else { 511 };
            if self.unclean_until <= raw0 && self.slots_hist[1] > max_begin {
                self.dirty = false;
            }
        }
        self.ready_hist = [ready, self.ready_hist[0]];
        self.slots_hist = [self.slots_seen, self.slots_hist[0]];
        let slots = len.saturating_sub(h.main_data_offset());
        self.slots_seen = self.slots_seen.saturating_add(slots as u64);
    }

    /// Decode one audio frame into `frame_pcm` (`spf × och` interleaved). Returns whether
    /// its main data was decoded.
    fn decode_frame(
        &mut self,
        h: &FrameHeader,
        bytes: &[u8],
        och: u8,
        flags: &mut FrameFlags,
    ) -> bool {
        let fch = h.channels().clamp(1, 2);
        if fch == 2 && self.prev_fch == 1 {
            // Channel 1 reappears: start it from zero (design 07 §2.2).
            self.hybrid.reset_channel(1);
            self.synth.reset_channel(1);
        }
        self.prev_fch = fch;
        flags.channel_mapped = fch != och;
        flags.crc_failed = layer3_crc_ok(h, bytes) == Some(false);
        let ngr = usize::from(h.granules().clamp(1, 2));
        self.frame_pcm.clear();
        let mut ready = false;
        if let Ok(si) = SideInfo::parse_frame(h, bytes) {
            match self.reservoir.push(h, bytes, &si) {
                Ok(Assembled::Ready(main)) => {
                    ready = true;
                    decode_main_data_into(h, &si, &main, &ISO_BIG_VALUE_TABLES, &mut self.md);
                    for gr in 0..ngr {
                        for (ch, g) in self.md.granules[gr]
                            .iter()
                            .enumerate()
                            .take(usize::from(fch))
                        {
                            if matches!(g.status, GranuleStatus::Corrupt(_)) {
                                flags.corrupt_granules |= 1 << (gr * 2 + ch);
                            }
                        }
                        decode_granule_into(h, &si, &self.md, gr, &mut self.spec);
                        flags.stereo_mismatch |= self.spec.stereo_mismatch;
                        let nch = usize::from(self.spec.channels.clamp(1, 2));
                        #[cfg(feature = "inspect")]
                        if let Some(hook) = self.hook.as_mut() {
                            for (ch, xr) in self.spec.xr.iter().enumerate().take(nch) {
                                hook(gr, ch, xr);
                            }
                        }
                        self.hybrid
                            .granule_spectrum_into(&si, gr, &mut self.spec, &mut self.sb);
                        Self::synth_granule(
                            &mut self.synth,
                            &mut self.frame_pcm,
                            &self.sb[..nch],
                            och,
                        );
                    }
                }
                Ok(Assembled::Skipped { .. }) | Err(_) => flags.main_data_missing = true,
            }
        } else {
            flags.side_info_rejected = true;
            let _ = self.reservoir.push_slots_only(h, bytes);
        }
        if !ready {
            for _ in 0..ngr {
                for (ch, s) in self.sb.iter_mut().enumerate().take(usize::from(fch)) {
                    let mut xr = [0.0f32; 576];
                    self.hybrid
                        .granule_into(ch, &mut xr, HybridBlock::Long(0), s);
                }
                Self::synth_granule(
                    &mut self.synth,
                    &mut self.frame_pcm,
                    &self.sb[..usize::from(fch)],
                    och,
                );
            }
        }
        ready
    }

    /// Synthesise one granule of `sb.len()` channels and append it to `frame_pcm`
    /// interleaved with `och` output channels (mono → both get channel 0; stereo → mono
    /// keeps channel 0).
    fn synth_granule(
        synth: &mut SynthState,
        frame_pcm: &mut PcmBuf<FRAME_CAP>,
        sb: &[SubbandSamples],
        och: u8,
    ) {
        let Some(first) = sb.first() else {
            return;
        };
        let stride = usize::from(och.clamp(1, 2));
        // The filterbank writes straight into the frame buffer (task D-16).
        let dst = frame_pcm.grow(576 * stride);
        synth.granule_into(0, first, dst, stride, 0);
        match (sb.get(1), stride) {
            (Some(second), 2) => synth.granule_into(1, second, dst, 2, 1),
            // Stereo decoded to mono keeps channel 0, but channel 1's filterbank state
            // still advances.
            (Some(second), _) => {
                let _ = synth.granule(1, second);
            }
            (None, 2) => {
                for frame in dst.chunks_exact_mut(2) {
                    frame[1] = frame[0];
                }
            }
            (None, _) => {}
        }
    }

    /// Front trim, end hold, and the PCM event for the samples that leave the hold.
    fn trim_and_emit(
        &mut self,
        raw0: u64,
        seg: Segment,
        mut flags: FrameFlags,
        source_frame: u64,
        byte_offset: u64,
    ) {
        // Drop what the previous PCM event lent out.
        if self.emitted > 0 {
            self.hold.drop_front(self.emitted);
            self.emitted = 0;
        }
        let och = usize::from(seg.och);
        let n = self.frame_pcm.len() / och;
        let drop = usize::try_from(self.skip_until.saturating_sub(raw0))
            .unwrap_or(usize::MAX)
            .min(n);
        if drop == n {
            return;
        }
        if self.hold.is_empty() {
            self.hold_raw = raw0 + drop as u64;
        }
        self.hold
            .extend_from_slice(&self.frame_pcm.as_slice()[drop * och..]);
        let held = self.hold.len() / och;
        let emit = held.saturating_sub(self.hold_len);
        if emit == 0 {
            return;
        }
        self.emitted = emit * och;
        let start = self.hold_raw;
        self.hold_raw += emit as u64;
        flags.unclean = start < self.unclean_until;
        self.pending_pcm = Some(PcmMeta {
            frames: emit,
            first_sample: start.saturating_sub(self.delay),
            source_frame,
            byte_offset,
            flags,
        });
    }
}

/// A source of input bytes for [`PullDecoder`] (design 07 §3.2).
pub trait ByteSource {
    /// Read error.
    type Error;
    /// Fill `buf` with up to `buf.len()` bytes; `Ok(0)` = end of input.
    ///
    /// # Errors
    /// Whatever the source reports; [`PullDecoder::next_event`] passes it on.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error>;
}

impl ByteSource for &[u8] {
    type Error = core::convert::Infallible;
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let n = buf.len().min(self.len());
        buf[..n].copy_from_slice(&self[..n]);
        *self = &self[n..];
        Ok(n)
    }
}

/// [`ByteSource`] over a [`std::io::Read`].
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct StdRead<R>(pub R);

#[cfg(feature = "std")]
impl<R: std::io::Read> ByteSource for StdRead<R> {
    type Error = std::io::Error;
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        loop {
            match self.0.read(buf) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                r => return r,
            }
        }
    }
}

/// Bytes [`PullDecoder`] asks its source for at a time: 4096 on the heap with the `alloc`
/// feature, 512 inside the value without it.
#[cfg(feature = "alloc")]
const PULL_CHUNK: usize = 4096;
#[cfg(not(feature = "alloc"))]
const PULL_CHUNK: usize = 512;

/// Pull decoder: a [`Decoder`] that reads its input from a [`ByteSource`] in pieces (4096
/// bytes; 512 without the `alloc` feature) when it needs more (design 07 §3.2). Same events
/// as pushing the same bytes.
pub struct PullDecoder<S: ByteSource> {
    dec: Decoder,
    src: S,
    #[cfg(feature = "alloc")]
    chunk: Box<[u8; PULL_CHUNK]>,
    #[cfg(not(feature = "alloc"))]
    chunk: [u8; PULL_CHUNK],
    /// `chunk[lo..hi]` was read from the source and not yet taken by the decoder.
    lo: usize,
    hi: usize,
}

impl<S: ByteSource> fmt::Debug for PullDecoder<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PullDecoder")
            .field("dec", &self.dec)
            .finish_non_exhaustive()
    }
}

impl<S: ByteSource> PullDecoder<S> {
    /// Decode `src` with `opts`.
    pub fn new(src: S, opts: DecoderOptions) -> Self {
        Self {
            dec: Decoder::new(opts),
            src,
            #[cfg(feature = "alloc")]
            chunk: Box::new([0; PULL_CHUNK]),
            #[cfg(not(feature = "alloc"))]
            chunk: [0; PULL_CHUNK],
            lo: 0,
            hi: 0,
        }
    }

    /// The inner push decoder (e.g. for [`Decoder::seek`] — then position the source).
    pub fn decoder_mut(&mut self) -> &mut Decoder {
        &mut self.dec
    }

    /// The next event, reading from the source as needed; `Ok(None)` after [`Event::End`].
    ///
    /// # Errors
    /// A read error of the source (the decoder state is kept; calling again retries).
    pub fn next_event(&mut self) -> Result<Option<Event<'_>>, S::Error> {
        loop {
            if self.dec.advance() {
                return Ok(self.dec.take_event());
            }
            if self.dec.ended || self.dec.finished {
                return Ok(None);
            }
            if self.lo < self.hi {
                // The decoder has drained what it had, so it can take more of the piece.
                let n = self.dec.sync.push_some(&self.chunk[self.lo..self.hi]);
                // `n == 0` cannot happen here (see `FrameSync::push_some`); dropping the
                // piece instead of spinning keeps this loop finite regardless.
                self.lo = if n == 0 { self.hi } else { self.lo + n };
                continue;
            }
            let n = self.src.read(&mut self.chunk[..])?;
            if n == 0 {
                self.dec.finish();
            } else {
                self.hi = n.min(PULL_CHUNK);
                self.lo = self.dec.sync.push_some(&self.chunk[..self.hi]);
            }
        }
    }
}

/// Result of [`decode_all`] (`alloc` feature).
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, Default)]
pub struct DecodedAll {
    /// Format of the first segment (`None`: no audio).
    pub format: Option<StreamFormat>,
    /// Tag of the first segment.
    pub tag: Option<InfoTag>,
    /// All PCM, interleaved (segments concatenated).
    pub pcm: Vec<f32>,
    /// Flags of every PCM event, with its sample count per channel.
    pub flags: Vec<(usize, FrameFlags)>,
    /// From [`Event::End`].
    pub audio_frames: u64,
    /// From [`Event::End`].
    pub junk_bytes: u64,
}

/// Decode a whole in-memory stream (convenience for tests and tools; allocates the
/// output; `alloc` feature). Never panics.
#[cfg(feature = "alloc")]
#[must_use]
pub fn decode_all(data: &[u8], opts: DecoderOptions) -> DecodedAll {
    let mut out = DecodedAll::default();
    let mut dec = Decoder::new(opts);
    let _ = dec.push(data);
    dec.finish();
    while let Some(ev) = dec.next_event() {
        match ev {
            Event::Format(f) => {
                out.format.get_or_insert(f);
            }
            Event::Tag(t) => {
                if out.tag.is_none() {
                    out.tag = Some(*t);
                }
            }
            Event::Pcm(a) => {
                out.pcm.extend_from_slice(a.pcm);
                out.flags.push((a.frames, a.flags));
            }
            Event::End {
                audio_frames,
                junk_bytes,
            } => {
                out.audio_frames = audio_frames;
                out.junk_bytes = junk_bytes;
            }
        }
    }
    out
}

#[cfg(all(test, feature = "alloc"))]
mod tests;
