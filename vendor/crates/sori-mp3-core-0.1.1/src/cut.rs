//! Frame-accurate cut planning without re-encoding (task D-01d).
//!
//! A cut file is `(new tag frame) + (a contiguous byte range of the source's audio frames)`.
//! [`plan_cut`] chooses that range and the new LAME `enc_delay` / `enc_padding` so that a
//! gapless decoder plays exactly the requested samples; [`crate::info::write_info_frame`]
//! writes the tag frame. Copying the bytes is the caller's job.
//!
//! # Why the frame headers alone are not enough (preroll)
//!
//! 1. **Bit reservoir.** Frame `k`'s main data starts `main_data_begin` bytes back in the
//!    main-data slots of earlier frames (docs/design/01 §6). Keeping only frame `k` makes it
//!    undecodable.
//! 2. **IMDCT overlap.** The first half of frame `k`'s output is overlap-added with the
//!    IMDCT tail of frame `k-1`, so frame `k-1` must also decode *correctly* — its own
//!    reservoir must be kept too.
//! 3. **Encoder and decoder delay.** The encoder delay (LAME `enc_delay`) and the decoder
//!    delay (529 samples, synthesis filterbank) mean frame boundaries are not sound
//!    boundaries. The extra leading frames we keep (the *preroll*) are hidden by writing a
//!    larger `enc_delay` into the new tag.
//!
//! The same principle applies to seeking with a stateful decoder: to output sample `s`
//! correctly, start decoding at frame `first` as computed below and discard the output
//! before `s`. A decoder that starts exactly at the frame containing `s` produces wrong
//! samples for (at least) that frame.
//!
//! # Definitions
//!
//! Timeline: *gapless output sample number* `s` per channel, 0 = first sample a gapless
//! decoder outputs for the source.
//! - `D = enc_delay + 529` if the source tag has a LAME extension, else `D = 0` (the same
//!   convention as ffmpeg, which only trims when it finds a LAME extension).
//! - Raw decoder output index `r = s + D`; it lies in audio frame `k = floor(r / spf)`
//!   (`spf` = 1152 or 576). Frames are numbered from 0 **without** the tag frame.
//! - `slots(i) = len(i) - main_data_offset(i)` (header, CRC and side info excluded).
//! - `reach(i)`: earliest frame holding the start of frame `i`'s main data. With
//!   `need = main_data_begin(i)`, walk `j = i-1, i-2, …` subtracting `slots(j)` until
//!   `need <= 0`; that `j` is `reach(i)`. `reach(i) = i` when `main_data_begin(i) = 0`; it
//!   stops at 0 if the reservoir runs off the start of the stream.
//!
//! For the cut `[s_start, s_end)`:
//! ```text
//! r_start = s_start + D ; r_end = s_end + D
//! k_start = r_start / spf ; k_last = (r_end - 1) / spf
//! first = if k_start == 0 { 0 } else { min(reach(k_start - 1), reach(k_start), k_start - 1) }
//! // MPEG-2/2.5 only (spf = 576), when k_start >= 2 and r_start % 576 < 480:
//! first = min(first, reach(k_start - 2), k_start - 2)
//! F = k_last - first + 1                     // audio frames in the new file
//! lead = r_start - first * spf               // raw samples to drop at the new file's start
//! new_enc_delay = lead - 529
//! L = s_end - s_start
//! new_enc_padding = F * spf - new_enc_delay - L
//! ```
//! The MPEG-2/2.5 extra frame: the first 480 output samples of a frame (15 subband time
//! slots × 32) still depend, through the 512-tap synthesis window, on the previous frame's
//! last 15 time slots. In MPEG-1 those lie in granule 1 of frame `k-1`, whose IMDCT overlap
//! comes from granule 0 of the same frame, so frame `k-1` is enough. An LSF frame has a
//! single granule, so its time slots carry the IMDCT overlap of frame `k-2`: when the cut
//! starts in the first 480 samples of frame `k`, frame `k-2` must decode correctly too.
//! (Measured with ffmpeg 6.1: a threshold of 470 leaves mismatches at offsets 470..479;
//! 480 removes them all.)
//!
//! Delay and padding are 12-bit fields (0..=4095). When `new_enc_delay` does not fit (a
//! long reservoir preroll, or cutting within the first 529 samples of an untagged source),
//! the value is clamped, [`CutPlan::exact`] is `false` and [`CutPlan::start_error`] gives
//! the resulting start offset. The end stays exact (the padding is computed from the end).
//! `s_end` past the end of the stream is clamped; an empty range is [`CutError::EmptyRange`].
//!
//! # Ranges inside one source frame (ffmpeg quirk, DECISIONS D-0021)
//!
//! When ffmpeg's start skip (`enc_delay + 529` raw samples) ends in the same decoded
//! packet (= frame of the new file) where its end discard begins, ffmpeg (6.1) applies only
//! the end discard to that packet and loses the in-packet start skip
//! (`(enc_delay + 529) % spf` samples), so it outputs too many samples. This happens when
//! the whole range lies in one source frame (`k_start == k_last`), unless a clamped delay
//! moved the output start into an earlier packet. Keeping one
//! more frame after `k_last` (D-0021) does not help — the range still sits in one packet
//! and the measured output is identical (task D-01f `## 결과`) — so [`plan_cut`] does not
//! do it. The plan itself is sample exact (a decoder applying delay and padding to the
//! whole stream, and the T-02 manual oracle, match); only ffmpeg's packet-wise trimming
//! differs. Ranges that cross a source frame boundary, even by one sample, are not
//! affected.
//!
//! # Unclean lead (DECISIONS D-0022)
//!
//! When `exact == false` with `start_error < 0` the output starts `|start_error|` samples
//! before `s_start`. Those early samples come from preroll frames, which may lack their
//! reservoir data or IMDCT history, so they need not be the source's sound.
//! [`CutPlan::unclean_lead`] is an upper bound on how many leading output samples may
//! differ from the source's decode. It is computed per frame `j >= first` of the new file:
//! - `ok(j)`: frame `j` has all its main data, i.e. `reach(j) >= first` (and `j >= first`).
//! - MPEG-1: frame `j` is clean when `ok(j) && ok(j-1)`. Granule 0 of `j` overlap-adds the
//!   IMDCT tail of granule 1 of `j-1`, and the synthesis history of granule 0 is granule 1
//!   of `j-1`, whose own overlap comes from granule 0 of the same frame `j-1`.
//! - MPEG-2/2.5 (one granule per frame): samples `[480, 576)` of frame `j` are clean when
//!   `ok(j) && ok(j-1)`; samples `[0, 480)` additionally need `ok(j-2)`, because their
//!   synthesis history (15 time slots of `j-1`) carries the IMDCT tail of `j-2` (D-0019).
//!
//! Scanning back from the sample at `r_start`, the clean region is extended while whole
//! frames are clean; `unclean_lead` is the distance from the first output sample to the
//! start of that region, capped at `|start_error|`. It is 0 when `exact`, when
//! `start_error > 0` (output starts late), and when `first == 0`: decoding then starts
//! where the source's decode starts, so every sample equals the source's decode.
//!
//! # Clean start (task D-10, DECISIONS D-0076)
//!
//! [`plan_cut_with`] with [`CutPolicy::CleanStart`] trades the early, possibly unclean
//! lead for a late start: every output sample equals the source's decode and none comes
//! before `s_start` (`start_error >= 0`, `unclean_lead == 0`). When the default plan already
//! has that property (in particular whenever it is `exact`) it is returned unchanged.
//! Otherwise the start frame `f` is moved past the preroll `first`, trying `f = first + 1,
//! first + 2, …`. For a start frame `f >= 1`:
//! - `ok_f(j)` (`j >= f`): frame `j` has all its main data, i.e. the slots of frames
//!   `f..j` hold at least `main_data_begin(j)` bytes (equivalent to `reach(j) >= f`);
//!   frames before `f` are not ok. Frame `j` is clean from `0`, from 480 (LSF without
//!   `ok_f(j-2)`) or not at all, exactly as in "Unclean lead"; frame `f` itself is never
//!   clean (its IMDCT overlap is missing).
//! - The output may start at raw sample `a` (relative to frame `f`) when `a >= r_start -
//!   f*spf` (not early), `a >= 529` (delay >= 0) and every sample of frames `f..=k_last`
//!   from `a` on is clean. The smallest such `a` is the *clean start* `a(f)`.
//! - `f` is usable when `a(f) <= 4095 + 529`; the plan is then `first_frame = f`,
//!   `enc_delay = a(f) - 529`, `start_error = f*spf + a(f) - r_start`, and the end and
//!   padding are computed exactly as for the default plan.
//!
//! The absolute clean start `f*spf + a(f)` never decreases as `f` grows (every condition
//! gets harder), so the first usable `f` loses the fewest samples, and the search can jump
//! over every `f` with `f*spf + 4624` below a clean start already found. If the clean
//! start reaches `r_end`, no sample of the range can be output cleanly:
//! [`CutError::NoCleanStart`] (e.g. a short range in a frame whose reservoir reaches back
//! further than 4624 samples).
//!
//! Stream length used for the clamp: `N * spf` without a LAME extension; with one,
//! `N * spf - enc_delay - max(enc_padding, 529)` (a decoder never outputs raw samples past
//! `N * spf`).
//!
//! # Reservoir carrier frame (task D-10b, DECISIONS D-0087)
//!
//! [`CutPolicy::Carrier`] removes the reservoir preroll instead of hiding it: the cut file
//! becomes `(tag frame) + (carrier frame) + (source frames first..=k_last)`, where the
//! *carrier* is a new silent frame (side info all zero: `main_data_begin = 0`, every
//! `part2_3_length = 0`) whose main-data slots end with the source's reservoir bytes that the
//! kept frames point back into, copied unchanged. The source frames are copied unchanged.
//!
//! - When the default plan is `exact` it is returned unchanged (no carrier; the same plan as
//!   [`CutPolicy::EarlyStart`] and [`CutPolicy::CleanStart`]). Otherwise the plan has a
//!   carrier and is always `exact`.
//! - Start frame: `first = k_start - 1` (`0` when `k_start == 0`); MPEG-2/2.5 with
//!   `r_start % 576 < 480`: `k_start - 2` (floored at 0). This is [`preroll_first`] without
//!   the reservoir terms: the IMDCT overlap and synthesis history still need the one or two
//!   frames before `k_start`, but the reservoir now comes from the carrier. The decoder state
//!   after the silent carrier is the start-of-stream state (zero overlap, zero synthesis
//!   history), so frame `first` itself decodes like a stream's first frame and is hidden by
//!   the delay.
//! - Carried bytes: with `slots(f..j) = slots(f) + … + slots(j-1)`,
//!   `need = max(0, max over j in first..=k_last of main_data_begin(j) - slots(first..j))`,
//!   the last `need` bytes of the source's main-data stream before frame `first`. In the new
//!   stream the carrier's slots end with exactly those bytes, so every kept frame finds the
//!   same main data as in the source (frame `j` starts `main_data_begin(j)` bytes before its
//!   own slots, which is inside the carrier when `main_data_begin(j) > slots(first..j)`).
//!   `need <= max main_data_begin`, so it is at most 511 (MPEG-1) / 255 (LSF) for a real
//!   stream; a larger value is [`CutError::CarrierTooLarge`] — an invalid [`FrameSummary`],
//!   or a stream of mixed formats (e.g. an LSF template and `spf` with MPEG-1 frames whose
//!   `main_data_begin` exceeds 255). One carrier frame of the smallest frame size of any
//!   version holds 457 slots, so two carriers are never needed.
//!
//! The cut API handles a stream of **one format** (one MPEG version and sample rate): `spf`,
//! the template header and every [`FrameSummary`] must belong to that format. Mixed streams
//! are not cut correctly; with [`CutPolicy::Carrier`] they may fail with
//! [`CutError::CarrierTooLarge`] (never a panic).
//! - Carrier frame: header copied from the source template (version, sample rate, channel
//!   mode, mode extension, CRC protection, copyright, original, emphasis), padding and
//!   private bit cleared, and the **smallest bitrate index** whose slots hold `need` bytes
//!   ([`carrier_frame_header`]); the carried bytes fill the end of the slots, zeros before
//!   them; with CRC protection the check word is computed ([`crate::crc`]).
//! - Timeline: the carrier outputs `spf` silent raw samples before frame `first`, so
//!   `lead = r_start - first * spf + spf` and `enc_delay = lead - 529`. That is below
//!   `3 * 1152 - 529` (MPEG-1) or `4 * 576 - 529` (LSF), so it always fits; the padding is
//!   the default plan's (it only depends on the end).
//! - If the source stream itself has fewer than `need` main-data bytes before `first` (the
//!   reservoir runs off the start of the stream — a damaged stream), the missing front of the
//!   carried bytes is zero.
//!
//! Writing: [`crate::info::write_info_frame`] counts the carrier (frames + 1, bytes +
//! carrier length, TOC entries shifted), [`write_carrier_frame`] writes it from the source
//! bytes `[Carrier::src_start, byte_start)`; the cut file is the tag frame, the carrier, then
//! the source bytes `[byte_start, byte_end)`.

use core::fmt;
use core::ops::Range;

use crate::crc::layer3_frame_crc;
use crate::header::FrameHeader;
use crate::info::{InfoTag, LameTag, WriteInfoError};
use crate::sideinfo::main_data_begin;
use crate::sync::Frame;

/// Decoder delay of the Layer III synthesis filterbank, in samples (LAME/ffmpeg convention).
pub const DECODER_DELAY: u64 = 529;

/// Output samples of one frame that still depend on the previous frame's last 15 subband
/// time slots through the synthesis window (15 × 32 = 480; ISO/IEC 11172-3 Annex A, synthesis subband filter:
/// the 512-tap window spans 16 slots of the V vector).
const LSF_SYNTH_HISTORY: u64 = 480;

/// Largest value of the 12-bit LAME delay / padding fields.
const MAX_12BIT: i64 = 0xFFF;
/// [`DECODER_DELAY`] as a signed value.
const DECODER_DELAY_I: i64 = 529;

/// What [`plan_cut`] needs to know about one audio frame. 16 bytes, so an hour of audio
/// (about 140 000 frames) is about 2.2 MB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FrameSummary {
    /// Byte offset of the frame header in the input.
    pub offset: u64,
    /// Frame length in bytes.
    pub len: u32,
    /// Offset of the frame's own main-data slots ([`FrameHeader::main_data_offset`]).
    pub main_data_offset: u16,
    /// `main_data_begin` from the side info.
    pub main_data_begin: u16,
}

impl FrameSummary {
    /// Summarise a frame given its absolute offset, header and bytes (starting at the
    /// header). Returns `None` if `bytes` is too short to hold `main_data_begin`.
    pub fn new(offset: u64, header: &FrameHeader, bytes: &[u8]) -> Option<Self> {
        Some(Self {
            offset,
            len: u32::try_from(bytes.len()).ok()?,
            // main_data_offset() is at most 4 + 2 + 32.
            main_data_offset: u16::try_from(header.main_data_offset()).ok()?,
            main_data_begin: main_data_begin(bytes, header)?,
        })
    }

    /// Bytes of main-data slots this frame contributes to the reservoir stream.
    pub const fn slots(&self) -> u32 {
        self.len.saturating_sub(self.main_data_offset as u32)
    }
}

impl From<&Frame<'_>> for FrameSummary {
    /// Summarise a frame from [`crate::sync::FrameIter`]. A frame too short to hold its side
    /// info (corrupt) gets `main_data_begin = 0`.
    fn from(f: &Frame<'_>) -> Self {
        let offset = f.offset as u64;
        Self::new(offset, &f.header, f.bytes).unwrap_or(Self {
            offset,
            len: u32::try_from(f.bytes.len()).unwrap_or(u32::MAX),
            main_data_offset: u16::try_from(f.header.main_data_offset()).unwrap_or(u16::MAX),
            main_data_begin: 0,
        })
    }
}

/// Why [`plan_cut`] could not plan a cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutError {
    /// The range is empty after clamping its end to the stream length.
    EmptyRange,
    /// The frame list is empty.
    NoFrames,
    /// `spf` is neither 576 nor 1152.
    BadSamplesPerFrame,
    /// The kept byte range or frame count does not fit the 32-bit tag fields.
    TooLarge,
    /// [`CutPolicy::CleanStart`]: no sample of the range can be output cleanly — every
    /// start frame either needs a delay over 4095 or leaves nothing of the range (task D-10).
    NoCleanStart,
    /// [`CutPolicy::Carrier`]: the kept frames need more reservoir bytes than
    /// `main_data_begin` can address (511 MPEG-1, 255 LSF) — only possible with invalid
    /// frame summaries (task D-10b).
    CarrierTooLarge,
}

impl fmt::Display for CutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyRange => "empty cut range",
            Self::NoFrames => "no audio frames",
            Self::BadSamplesPerFrame => "samples per frame must be 576 or 1152",
            Self::TooLarge => "cut too large for 32-bit tag fields",
            Self::NoCleanStart => "no clean start possible within the cut range",
            Self::CarrierTooLarge => "carrier frame would need more than main_data_begin allows",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CutError {}

/// Result of [`plan_cut`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CutPlan {
    /// First kept audio frame (index into the frame list).
    pub first_frame: u32,
    /// Last kept audio frame (inclusive).
    pub last_frame: u32,
    /// Source byte offset of the first kept frame.
    pub byte_start: u64,
    /// Source byte offset just past the last kept frame.
    pub byte_end: u64,
    /// Number of kept audio frames (`last_frame - first_frame + 1`).
    pub frame_count: u32,
    /// Audio bytes kept (`byte_end - byte_start`) **only — the tag frame is not included**
    /// (DECISIONS D-0020): its length is only known when it is written.
    /// [`crate::info::write_info_frame`] returns that length and adds it to the Xing byte
    /// count, so the cut file is `byte_count + write_info_frame(..)?` bytes long.
    pub byte_count: u32,
    /// New LAME encoder delay (clamped to 0..=4095).
    pub enc_delay: u16,
    /// New LAME end padding (clamped to 0..=4095).
    pub enc_padding: u16,
    /// `true` when delay and padding fit their 12-bit fields, i.e. the cut is sample exact.
    pub exact: bool,
    /// First sample a gapless decoder will output minus `s_start`. 0 when exact. Positive:
    /// the output starts late and misses that many samples. Negative: the output starts
    /// `|start_error|` samples early, and those leading samples may not be the source's
    /// sound (preroll frames whose reservoir data was cut off); see
    /// [`CutPlan::unclean_lead`].
    pub start_error: i32,
    /// Upper bound on the number of leading output samples that may differ from the
    /// source's decode (DECISIONS D-0022; see the module docs). 0 when `exact`; at most
    /// `|start_error|` when `start_error < 0`. Silencing or fading them is the caller's job.
    pub unclean_lead: u32,
    /// The output starts and ends in the same frame of the new file, where ffmpeg-based
    /// decoders (6.1) apply only the end discard and may play up to one frame too much at
    /// the front (DECISIONS D-0021, D-0026; "Ranges inside one source frame" in the module
    /// docs). The plan itself is still as described by the other fields; this is a hint for
    /// telling the user (task D-10).
    pub single_frame_span: bool,
    /// LAME extension of the source, kept so the new tag can reuse its encoder string.
    pub src_lame: Option<LameTag>,
    /// [`CutPolicy::Carrier`] only: the reservoir carrier frame that goes between the tag
    /// frame and the source bytes (task D-10b, "Reservoir carrier frame" in the module
    /// docs). `None` for the other policies and when the plan is exact without one.
    /// `frame_count` and `byte_count` do **not** include it (see
    /// [`CutPlan::output_frames`]).
    pub carrier: Option<Carrier>,
}

impl CutPlan {
    /// Audio frames of the cut file: `frame_count`, plus 1 for a carrier frame.
    #[must_use]
    pub const fn output_frames(&self) -> u32 {
        self.frame_count
            .saturating_add(if self.carrier.is_some() { 1 } else { 0 })
    }
}

/// The reservoir carrier frame of a [`CutPolicy::Carrier`] plan (task D-10b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Carrier {
    /// Main-data bytes the carrier holds at the end of its slots: the last `bytes` bytes of
    /// the source's main-data stream before frame [`CutPlan::first_frame`] (0..=511; 0 when
    /// the carrier only provides the delay, e.g. a cut near the start of an untagged file).
    pub bytes: u16,
    /// Source byte offset of the earliest frame whose slots supply those bytes
    /// ([`CutPlan::byte_start`] when `bytes == 0`). [`write_carrier_frame`] reads the source
    /// bytes `[src_start, byte_start)`.
    pub src_start: u64,
}

/// Earliest frame holding the start of frame `i`'s main data (see the module docs).
fn reach(frames: &[FrameSummary], i: usize) -> usize {
    let Some(f) = frames.get(i) else {
        return i;
    };
    let mut need = i64::from(f.main_data_begin);
    let mut j = i;
    while need > 0 {
        if j == 0 {
            return 0;
        }
        j -= 1;
        need -= i64::from(frames[j].slots());
    }
    j
}

/// Frame-relative sample from which frame `j`'s output equals the source's decode when
/// decoding starts at frame `first` (see "Unclean lead" in the module docs): 0 (whole frame),
/// [`LSF_SYNTH_HISTORY`] (LSF, last 96 samples only) or `spf` (none).
fn clean_from(frames: &[FrameSummary], first: usize, spf: u64, j: usize) -> u64 {
    let ok = |i: Option<usize>| matches!(i, Some(i) if i >= first && reach(frames, i) >= first);
    if !ok(Some(j)) || !ok(j.checked_sub(1)) {
        spf
    } else if spf == 576 && !ok(j.checked_sub(2)) {
        LSF_SYNTH_HISTORY
    } else {
        0
    }
}

/// [`CutPlan::unclean_lead`]: `lead` is the raw sample (relative to frame `first`) where the
/// requested range starts, `out_start` where the output starts (`out_start < lead`).
fn unclean_lead(frames: &[FrameSummary], first: usize, spf: u64, lead: u64, out_start: u64) -> u64 {
    if first == 0 {
        return 0;
    }
    // Earliest relative sample such that everything in [clean, lead) is clean: walk back
    // from the frame holding `lead` while whole frames are clean.
    let mut clean = lead;
    let mut j = lead / spf;
    while let Ok(rel) = usize::try_from(j) {
        let cf = clean_from(frames, first, spf, first.saturating_add(rel));
        clean = clean.min(j * spf + cf);
        if cf != 0 || j == 0 {
            break;
        }
        j -= 1;
    }
    clean
        .saturating_sub(out_start)
        .min(lead.saturating_sub(out_start))
}

/// First frame to decode so that frame `k`'s output from frame-relative raw sample
/// `offset_in_frame` on equals the decode from the start of the stream (see "Definitions"
/// in the module docs: the `first` of a cut starting in frame `k`). Shared by [`plan_cut`]
/// and decoder seeking (design 07 §6.1, change proposal 4; DECISIONS D-0050 ⑤).
///
/// `frames` are the audio frames (tag frame excluded); `spf` is 576 or 1152 (any value
/// other than 576 takes the MPEG-1 rule). `k` past the end of `frames` uses only the
/// frames that exist. Never panics.
#[must_use]
pub fn preroll_first(frames: &[FrameSummary], k: usize, offset_in_frame: u64, spf: u64) -> usize {
    if k == 0 {
        return 0;
    }
    let mut f = reach(frames, k - 1).min(reach(frames, k)).min(k - 1);
    if spf == 576 && k >= 2 && offset_in_frame < LSF_SYNTH_HISTORY {
        f = f.min(reach(frames, k - 2)).min(k - 2);
    }
    f
}

/// How [`plan_cut_with`] handles a start that cannot be both on time and exact (task D-10,
/// DECISIONS D-0076). Only matters when the start is not exact; when [`CutPlan::exact`]
/// holds, both policies give the same plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CutPolicy {
    /// Keep every requested sample: when the preroll does not fit the 12-bit delay, the
    /// output starts early (`start_error < 0`) and up to [`CutPlan::unclean_lead`] leading
    /// samples may differ from the source. The behaviour of [`plan_cut`] (default).
    #[default]
    EarlyStart,
    /// Never output an early or unclean sample: the start frame is moved later until every
    /// output sample equals the source's decode, losing the front of the range
    /// (`start_error >= 0`, `unclean_lead == 0`). See "Clean start" in the module docs.
    CleanStart,
    /// Exact cut of any range: when the default plan is not exact, put a new silent
    /// *carrier frame* holding the reservoir bytes the kept frames need in front of them
    /// ([`CutPlan::carrier`]; task D-10b, DECISIONS D-0087). See "Reservoir carrier frame"
    /// in the module docs.
    Carrier,
}

/// Plan a cut of the gapless sample range `range` (see the module docs for the definitions)
/// with the default [`CutPolicy::EarlyStart`]. Same as
/// `plan_cut_with(frames, spf, src_tag, range, CutPolicy::EarlyStart)`.
///
/// `frames` are the source's **audio** frames in order (the Xing/Info/VBRI tag frame
/// excluded); `spf` is 1152 (MPEG-1) or 576 (MPEG-2/2.5); `src_tag` is the source's tag
/// frame, if any. Never panics.
///
/// # Errors
/// [`CutError::EmptyRange`] if the (end-clamped) range is empty, [`CutError::NoFrames`],
/// [`CutError::BadSamplesPerFrame`], or [`CutError::TooLarge`].
pub fn plan_cut(
    frames: &[FrameSummary],
    spf: u16,
    src_tag: Option<&InfoTag>,
    range: Range<u64>,
) -> Result<CutPlan, CutError> {
    plan_cut_with(frames, spf, src_tag, range, CutPolicy::EarlyStart)
}

/// [`plan_cut`] with an explicit start policy. Never panics.
///
/// # Errors
/// As [`plan_cut`]; with [`CutPolicy::CleanStart`] also [`CutError::NoCleanStart`] when no
/// sample of the range can be output cleanly; with [`CutPolicy::Carrier`] also
/// [`CutError::CarrierTooLarge`] — invalid frame summaries, or a stream of mixed formats
/// (e.g. an LSF template and `spf` with MPEG-1 frames). The frames must be of one format
/// (one MPEG version and sample rate; module docs).
pub fn plan_cut_with(
    frames: &[FrameSummary],
    spf: u16,
    src_tag: Option<&InfoTag>,
    range: Range<u64>,
    policy: CutPolicy,
) -> Result<CutPlan, CutError> {
    if spf != 576 && spf != 1152 {
        return Err(CutError::BadSamplesPerFrame);
    }
    if frames.is_empty() {
        return Err(CutError::NoFrames);
    }
    let spf = u64::from(spf);
    let n_frames = u64::try_from(frames.len()).map_err(|_| CutError::TooLarge)?;
    let raw_total = n_frames.checked_mul(spf).ok_or(CutError::TooLarge)?;
    let src_lame = src_tag.and_then(|t| t.lame);
    let (dec_delay, total) = match src_lame {
        Some(l) => {
            let delay = u64::from(l.enc_delay);
            let tail = u64::from(l.enc_padding).max(DECODER_DELAY);
            (
                delay + DECODER_DELAY,
                raw_total.saturating_sub(delay + tail),
            )
        }
        None => (0, raw_total),
    };
    let s_start = range.start;
    let s_end = range.end.min(total);
    if s_start >= s_end {
        return Err(CutError::EmptyRange);
    }
    // s_end <= total <= raw_total - d, so none of these overflow and k_last < n.
    let cut = Span {
        spf,
        r_start: s_start + dec_delay,
        r_end: s_end + dec_delay,
        src_lame,
    };
    let k_start = cut.r_start / spf;
    let first = preroll_first(frames, idx(k_start)?, cut.r_start % spf, spf) as u64;
    let lead = cut.r_start - first * spf;
    let delay = i64::try_from(lead).map_err(|_| CutError::TooLarge)? - DECODER_DELAY_I;
    let delay_c = delay.clamp(0, MAX_12BIT);
    // Output starts at raw sample delay_c + 529 relative to frame `first`.
    let out_start = u64::try_from(delay_c + DECODER_DELAY_I).unwrap_or(0);
    let unclean = if delay_c < delay {
        unclean_lead(frames, idx(first)?, spf, lead, out_start)
    } else {
        0
    };
    let early = cut.plan(frames, first, out_start, unclean, None)?;
    match policy {
        CutPolicy::EarlyStart => Ok(early),
        CutPolicy::CleanStart if early.start_error >= 0 && early.unclean_lead == 0 => Ok(early),
        CutPolicy::CleanStart => clean_start(frames, &cut, first + 1),
        CutPolicy::Carrier if early.exact => Ok(early),
        CutPolicy::Carrier => carrier_plan(frames, &cut),
    }
}

/// `u64` frame index to `usize`.
fn idx(k: u64) -> Result<usize, CutError> {
    usize::try_from(k).map_err(|_| CutError::TooLarge)
}

/// The requested range on the raw decoder timeline (see "Definitions").
struct Span {
    spf: u64,
    r_start: u64,
    r_end: u64,
    src_lame: Option<LameTag>,
}

impl Span {
    /// The plan that keeps frames `first..=k_last` and lets the output start at raw sample
    /// `out_start` (relative to the first audio frame of the new file: frame `first`, or the
    /// carrier when there is one; `out_start >= 529`, `out_start - 529 <= 4095`).
    fn plan(
        &self,
        frames: &[FrameSummary],
        first: u64,
        out_start: u64,
        unclean: u64,
        carrier: Option<Carrier>,
    ) -> Result<CutPlan, CutError> {
        let spf = self.spf;
        let k_last = (self.r_end - 1) / spf;
        // A carrier adds `spf` raw samples in front of frame `first`.
        let pre = if carrier.is_some() { spf } else { 0 };
        let base = first * spf;
        let frame_count = k_last - first + 1;
        // Raw sample (relative to the new file's first audio frame) where the output must
        // end; the padding follows from it alone, so the end is exact whatever the start.
        let end_rel = self.r_end - base + pre;
        let delay = i64::try_from(out_start).map_err(|_| CutError::TooLarge)? - DECODER_DELAY_I;
        let padding = i64::try_from(frame_count * spf + pre - end_rel)
            .map_err(|_| CutError::TooLarge)?
            + DECODER_DELAY_I;
        let padding_c = padding.clamp(0, MAX_12BIT);
        let start_error = i128::from(base + out_start) - i128::from(pre) - i128::from(self.r_start);
        let first_f = *frames.get(idx(first)?).ok_or(CutError::TooLarge)?;
        let last_f = *frames.get(idx(k_last)?).ok_or(CutError::TooLarge)?;
        let byte_start = first_f.offset;
        let byte_end = last_f.offset.saturating_add(u64::from(last_f.len));
        let tl = |v: u64| u32::try_from(v).map_err(|_| CutError::TooLarge);
        Ok(CutPlan {
            first_frame: tl(first)?,
            last_frame: tl(k_last)?,
            byte_start,
            byte_end,
            frame_count: tl(frame_count)?,
            byte_count: tl(byte_end.saturating_sub(byte_start))?,
            // Callers keep delay in 0..=4095; the padding is clamped above.
            enc_delay: u16::try_from(delay.clamp(0, MAX_12BIT)).unwrap_or(0),
            enc_padding: u16::try_from(padding_c).unwrap_or(0),
            exact: start_error == 0 && padding == padding_c,
            start_error: i32::try_from(
                start_error.clamp(i128::from(i32::MIN), i128::from(i32::MAX)),
            )
            .unwrap_or(0),
            unclean_lead: u32::try_from(unclean).unwrap_or(u32::MAX),
            single_frame_span: out_start / spf == frame_count - 1 + pre / spf,
            src_lame: self.src_lame,
            carrier,
        })
    }
}

/// Largest raw output start (relative to the first kept frame) the 12-bit delay allows.
const MAX_OUT_START: u64 = 4095 + DECODER_DELAY;

/// [`CutPolicy::CleanStart`] search (see "Clean start" in the module docs): the first
/// `f >= from` whose earliest clean, not-early output start fits the 12-bit delay.
fn clean_start(frames: &[FrameSummary], cut: &Span, from: u64) -> Result<CutPlan, CutError> {
    let spf = cut.spf;
    let k_last = (cut.r_end - 1) / spf;
    let mut f = from.max(1);
    while f <= k_last {
        let base = f * spf;
        let a = clean_out_start(frames, cut, f);
        if base.saturating_add(a) >= cut.r_end {
            // a only grows with f (module docs), so no later f outputs anything either.
            break;
        }
        if a <= MAX_OUT_START {
            return cut.plan(frames, f, a, 0, None);
        }
        // Every f' with f' * spf + MAX_OUT_START < base + a is infeasible as well.
        f = (f + 1).max((base.saturating_add(a) - MAX_OUT_START).div_ceil(spf));
    }
    Err(CutError::NoCleanStart)
}

/// Earliest raw output start relative to frame `f >= 1` that is not before the range,
/// not before the decoder delay, and from which every sample up to the end of the range is
/// clean when decoding starts at `f`. Stops early once it exceeds [`MAX_OUT_START`].
fn clean_out_start(frames: &[FrameSummary], cut: &Span, f: u64) -> u64 {
    let spf = cut.spf;
    let k_last = (cut.r_end - 1) / spf;
    let base = f * spf;
    let mut a = cut.r_start.saturating_sub(base).max(DECODER_DELAY);
    // ok(j) <=> reach(j) >= f <=> slots of frames f..j >= main_data_begin(j) (f >= 1; the
    // reservoir running off the stream start is "not ok" as in `reach`).
    let mut slots_rel: u64 = 0;
    let (mut ok1, mut ok2) = (false, false); // ok(j-1), ok(j-2); frames before f are not ok
    let mut j = f;
    while j <= k_last && a <= MAX_OUT_START {
        let Some(fr) = usize::try_from(j).ok().and_then(|i| frames.get(i)) else {
            return u64::MAX;
        };
        let ok0 = slots_rel >= u64::from(fr.main_data_begin);
        let cf = if !ok0 || !ok1 {
            spf
        } else if spf == 576 && !ok2 {
            LSF_SYNTH_HISTORY
        } else {
            0
        };
        if cf > 0 {
            a = a.max((j - f) * spf + cf);
        }
        slots_rel = slots_rel.saturating_add(u64::from(fr.slots()));
        (ok2, ok1) = (ok1, ok0);
        j += 1;
    }
    a
}

/// [`CutPolicy::Carrier`] plan for a range whose default plan is not exact (see "Reservoir
/// carrier frame" in the module docs).
fn carrier_plan(frames: &[FrameSummary], cut: &Span) -> Result<CutPlan, CutError> {
    let spf = cut.spf;
    let k_start = cut.r_start / spf;
    let k_last = (cut.r_end - 1) / spf;
    let first = if spf == 576 && cut.r_start % spf < LSF_SYNTH_HISTORY {
        k_start.saturating_sub(2)
    } else {
        k_start.saturating_sub(1)
    };
    let fi = idx(first)?;
    let li = idx(k_last)?;
    let kept = frames.get(fi..=li).ok_or(CutError::TooLarge)?;
    // need = max_j main_data_begin(j) - slots(first..j); once the running slot sum reaches
    // the largest possible main_data_begin no later frame can reach the carrier.
    let mut need: u64 = 0;
    let mut slots: u64 = 0;
    for f in kept {
        need = need.max(u64::from(f.main_data_begin).saturating_sub(slots));
        slots += u64::from(f.slots());
        if slots > u64::from(u16::MAX) {
            break;
        }
    }
    let max_begin: u64 = if spf == 576 { 255 } else { 511 };
    if need > max_begin {
        return Err(CutError::CarrierTooLarge);
    }
    // Earliest source frame whose slots supply the last `need` bytes before `first`.
    let mut src = fi;
    let mut rem = need;
    while rem > 0 && src > 0 {
        src -= 1;
        rem = rem.saturating_sub(u64::from(frames[src].slots()));
    }
    let carrier = Carrier {
        bytes: u16::try_from(need).map_err(|_| CutError::CarrierTooLarge)?,
        src_start: frames[src].offset,
    };
    // Output starts at r_start; the carrier puts `spf` raw samples before frame `first`.
    let out_start = cut.r_start - first * spf + spf;
    cut.plan(frames, first, out_start, 0, Some(carrier))
}

/// Header and length of the carrier frame that holds `bytes` main-data bytes (task D-10b):
/// the template's version, sample rate, channel mode, mode extension, CRC protection,
/// copyright, original and emphasis; padding and private bit cleared; the smallest standard
/// bitrate index (1..=14, ISO/IEC 11172-3 §2.4.2.3 / 13818-3 §2.4.2.3 bitrate tables) whose
/// slots (frame length minus header, CRC and side info) hold `bytes`.
///
/// # Errors
/// [`WriteInfoError::NoFittingBitrate`] if even the largest frame is too small.
pub fn carrier_frame_header(
    template: &FrameHeader,
    bytes: u16,
) -> Result<(FrameHeader, usize), WriteInfoError> {
    let mut h = FrameHeader {
        padding: false,
        private: false,
        ..*template
    };
    let need = h.main_data_offset() + usize::from(bytes);
    for i in 1..15 {
        h.bitrate_index = i;
        if let Some(n) = h.frame_len().filter(|&n| n >= need) {
            return Ok((h, n));
        }
    }
    Err(WriteInfoError::NoFittingBitrate)
}

/// Write the carrier frame of a [`CutPolicy::Carrier`] plan to the front of `out` and return
/// its length; `Ok(0)` (nothing written) when `plan.carrier` is `None` (task D-10b).
///
/// - `template`: the source's audio frame header (the same one given to
///   [`crate::info::write_info_frame`]); see [`carrier_frame_header`].
/// - `frames`: the same frame list that was given to [`plan_cut_with`].
/// - `src`: source bytes starting at source offset `src_offset`, covering at least
///   `[carrier.src_start, plan.byte_start)` (the whole file with `src_offset = 0` works).
///
/// The frame is the header, the CRC check word if the template is protected, an all-zero
/// side info (`main_data_begin = 0`, every `part2_3_length = 0`: a silent frame), zeros,
/// and the carried bytes at the end of the slots. Never panics.
///
/// # Errors
/// [`WriteInfoError::BufferTooSmall`], [`WriteInfoError::NoFittingBitrate`],
/// [`WriteInfoError::TocFramesMismatch`] when `frames` is not the plan's frame list, and
/// [`WriteInfoError::CarrierSourceMissing`] when `src` does not cover the carried bytes.
pub fn write_carrier_frame(
    template: &FrameHeader,
    plan: &CutPlan,
    frames: &[FrameSummary],
    src: &[u8],
    src_offset: u64,
    out: &mut [u8],
) -> Result<usize, WriteInfoError> {
    let Some(c) = plan.carrier else {
        return Ok(0);
    };
    let (h, len) = carrier_frame_header(template, c.bytes)?;
    let first = usize::try_from(plan.first_frame).map_err(|_| WriteInfoError::TocFramesMismatch)?;
    if frames.get(first).map(|f| f.offset) != Some(plan.byte_start) {
        return Err(WriteInfoError::TocFramesMismatch);
    }
    let frame = out
        .get_mut(..len)
        .ok_or(WriteInfoError::BufferTooSmall { needed: len })?;
    frame.fill(0);
    frame[..4].copy_from_slice(&h.to_bytes());
    // Carried bytes: walk back over the slots of frames first-1, first-2, … filling the end
    // of the carrier's slots backwards.
    let mut end = len;
    let mut rem = usize::from(c.bytes);
    let mut j = first;
    while rem > 0 && j > 0 {
        j -= 1;
        let f = frames[j];
        let take = rem.min(f.slots() as usize);
        let f_end = f
            .offset
            .checked_add(u64::from(f.len))
            .and_then(|e| e.checked_sub(src_offset))
            .and_then(|e| usize::try_from(e).ok())
            .ok_or(WriteInfoError::CarrierSourceMissing)?;
        let from = f_end
            .checked_sub(take)
            .and_then(|a| src.get(a..f_end))
            .ok_or(WriteInfoError::CarrierSourceMissing)?;
        frame[end - take..end].copy_from_slice(from);
        end -= take;
        rem -= take;
    }
    if h.crc_protected {
        let crc =
            layer3_frame_crc(&h, frame).ok_or(WriteInfoError::BufferTooSmall { needed: len })?;
        frame[4..6].copy_from_slice(&crc.to_be_bytes());
    }
    Ok(len)
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::many_single_char_names)]
mod tests {
    extern crate alloc;
    use super::*;
    use crate::info::{write_info_frame, InfoKind, LameCrcMethod, XING_TOC_LEN};
    use alloc::vec;
    use alloc::vec::Vec;

    /// `n` frames of `len` bytes starting at byte 100, main data at `mdo`, no reservoir.
    fn frames(n: usize, len: u32, mdo: u16) -> Vec<FrameSummary> {
        (0..n)
            .map(|i| FrameSummary {
                offset: 100 + i as u64 * u64::from(len),
                len,
                main_data_offset: mdo,
                main_data_begin: 0,
            })
            .collect()
    }

    /// MPEG-1 stereo 128 kbps: 417-byte frames, 36 bytes header + side info, 381 slots.
    fn mpeg1(n: usize) -> Vec<FrameSummary> {
        frames(n, 417, 36)
    }

    fn lame(enc_delay: u16, enc_padding: u16) -> LameTag {
        LameTag {
            encoder: *b"LAME3.100",
            revision: 1,
            vbr_method: 1,
            lowpass: 160,
            enc_delay,
            enc_padding,
            music_length: 0,
            music_crc: 0,
            tag_crc: 0,
            crc_ok: true,
            crc_method: Some(LameCrcMethod::Lame),
        }
    }

    fn tag(enc_delay: u16, enc_padding: u16) -> InfoTag {
        InfoTag {
            kind: InfoKind::Info,
            frames: None,
            bytes: None,
            toc: None,
            quality: None,
            lame: Some(lame(enc_delay, enc_padding)),
            vbri: None,
        }
    }

    /// Fields checked by the hand-computed cases: (first, last, delay, padding, exact, err).
    fn key(p: &CutPlan) -> (u32, u32, u16, u16, bool, i32) {
        (
            p.first_frame,
            p.last_frame,
            p.enc_delay,
            p.enc_padding,
            p.exact,
            p.start_error,
        )
    }

    #[test]
    fn case1_cbr_no_reservoir() {
        // D = 576 + 529 = 1105. [5000, 9000): r = [6105, 10105).
        // k_start = 6105/1152 = 5, k_last = 10104/1152 = 8, first = k_start - 1 = 4.
        // F = 5, lead = 6105 - 4*1152 = 1497, delay = 1497 - 529 = 968,
        // padding = 5*1152 - 968 - 4000 = 792.
        // Bytes: 100 + 4*417 = 1768 .. 100 + 9*417 = 3853 (2085 bytes).
        let f = mpeg1(10);
        let t = tag(576, 1000);
        let p = plan_cut(&f, 1152, Some(&t), 5000..9000).unwrap();
        assert_eq!(key(&p), (4, 8, 968, 792, true, 0));
        assert_eq!((p.byte_start, p.byte_end), (1768, 3853));
        assert_eq!((p.frame_count, p.byte_count), (5, 2085));
        assert_eq!(p.src_lame, t.lame);
    }

    #[test]
    fn case2_reservoir_pulls_first_back() {
        // Frame 5 begins 500 bytes back: 500 - 381 (frame 4) = 119 > 0, - 381 (frame 3) < 0
        // => reach(5) = 3. Same range as case 1: first = min(reach(4)=4, 3, 4) = 3.
        // F = 6, lead = 6105 - 3456 = 2649, delay = 2120, padding = 6912 - 2120 - 4000 = 792.
        let mut f = mpeg1(10);
        f[5].main_data_begin = 500;
        let t = tag(576, 1000);
        let p = plan_cut(&f, 1152, Some(&t), 5000..9000).unwrap();
        assert_eq!(key(&p), (3, 8, 2120, 792, true, 0));
        assert_eq!(p.byte_start, 100 + 3 * 417);
        // Frame 4 (= k_start - 1) at 511: 511 - 381 (frame 3) = 130, - 381 (frame 2) < 0
        // => reach(4) = 2, first = 2. lead = 6105 - 2304 = 3801, delay = 3272,
        // padding = 7*1152 - 3272 - 4000 = 792.
        f[4].main_data_begin = 511;
        let p = plan_cut(&f, 1152, Some(&t), 5000..9000).unwrap();
        assert_eq!(key(&p), (2, 8, 3272, 792, true, 0));
        assert_eq!(p.frame_count, 7);
    }

    #[test]
    fn preroll_first_matches_hand_computed_cases() {
        // Same frames as case 2: reach(5) = 3, then frame 4 reaching back to 2.
        let mut f = mpeg1(10);
        f[5].main_data_begin = 500;
        assert_eq!(preroll_first(&f, 0, 0, 1152), 0);
        assert_eq!(preroll_first(&f, 3, 100, 1152), 2);
        assert_eq!(preroll_first(&f, 5, 345, 1152), 3);
        f[4].main_data_begin = 511;
        assert_eq!(preroll_first(&f, 5, 345, 1152), 2);
        // LSF: the k-2 rule applies only in the first 480 samples of frame k.
        let g = frames(10, 208, 13);
        assert_eq!(preroll_first(&g, 7, 73, 576), 5);
        assert_eq!(preroll_first(&g, 7, 480, 576), 6);
        assert_eq!(preroll_first(&g, 1, 0, 576), 0);
        // k past the end does not panic.
        assert_eq!(preroll_first(&g, 50, 0, 576), 48);
    }

    #[test]
    fn case3_start_in_frame_zero() {
        // [0, 500): r = [1105, 1605) => k_start = 0 => first = 0; k_last = 1604/1152 = 1.
        // F = 2, lead = 1105, delay = 576 (unchanged), padding = 2304 - 576 - 500 = 1228.
        let f = mpeg1(10);
        let p = plan_cut(&f, 1152, Some(&tag(576, 1000)), 0..500).unwrap();
        assert_eq!(key(&p), (0, 1, 576, 1228, true, 0));
        assert_eq!(p.byte_start, 100);
    }

    #[test]
    fn case4_untagged_source() {
        // D = 0. [2000, 3000): k_start = 1, k_last = 2999/1152 = 2, first = 0.
        // F = 3, lead = 2000, delay = 1471, padding = 3456 - 1471 - 1000 = 985.
        let f = mpeg1(10);
        let p = plan_cut(&f, 1152, None, 2000..3000).unwrap();
        assert_eq!(key(&p), (0, 2, 1471, 985, true, 0));
        assert!(p.src_lame.is_none());
        // A tag without a LAME extension counts as untagged (D = 0).
        let mut t = tag(0, 0);
        t.lame = None;
        assert_eq!(plan_cut(&f, 1152, Some(&t), 2000..3000).unwrap(), p);
        // [0, 100) of an untagged source: lead = 0 < 529 => delay -529 clamps to 0, output
        // starts 529 samples late. padding = 1152 - 0 - 100 + 529 = 1581.
        let p = plan_cut(&f, 1152, None, 0..100).unwrap();
        assert_eq!(key(&p), (0, 0, 0, 1581, false, 529));
        assert_eq!(p.unclean_lead, 0); // late start, nothing extra in front
    }

    #[test]
    fn case5_delay_over_4095() {
        // 32 kbps frames: 104 bytes, 68 slots. Frame 5 begins 300 bytes back:
        // 300 - 68*5 = -40 => reach(5) = 0. [5000, 9000) with D = 1105: first = 0,
        // lead = 6105, delay = 5576 > 4095 => clamped, start_error = 4095 - 5576 = -1481.
        // F = 9, padding = 9*1152 - 5576 - 4000 = 792 (still exact at the end).
        let mut f = frames(10, 104, 36);
        f[5].main_data_begin = 300;
        let p = plan_cut(&f, 1152, Some(&tag(576, 1000)), 5000..9000).unwrap();
        assert_eq!(key(&p), (0, 8, 4095, 792, false, -1481));
        // first == 0: decoding starts where the source's does, so the 1481 early samples are
        // the source's own decode.
        assert_eq!(p.unclean_lead, 0);
    }

    #[test]
    fn unclean_lead_reservoir_reaching_before_first() {
        // 32 kbps MPEG-1 frames: 104 bytes, 68 slots. A consistent reservoir (each frame's
        // main data starts at or after the previous one's: mdb(j+1) <= mdb(j) + 68):
        //   frame:  3   4    5    6    7    8
        //   mdb:   40  100  150  210  270  330
        //   reach:  2   2    2    2    3    3
        // e.g. reach(8): 330 - 68*5 = -10 (frames 7..3) => 3; reach(6): 210 - 68*3 = 6 > 0,
        // - 68 < 0 => 2.
        let mut f = frames(20, 104, 36);
        for (j, mdb) in [(3, 40), (4, 100), (5, 150), (6, 210), (7, 270), (8, 330)] {
            f[j].main_data_begin = mdb;
        }
        // D = 1105. [9000, 9500): r_start = 10105, k_start = 8 (9216..10367),
        // first = min(reach(7) = 3, reach(8) = 3, 7) = 3, lead = 10105 - 3456 = 6649,
        // delay = 6120 > 4095 => start_error = 4095 - 6120 = -2025.
        // Output starts at relative sample 4095 + 529 = 4624 (in frame 3 + 4 = 7).
        // ok(j) = reach(j) >= 3: frames 3..6 no, 7 and 8 yes. Frame 8 is clean (ok(7), ok(8)),
        // frame 7 is not (ok(6) false) => clean region starts at (8 - 3) * 1152 = 5760.
        // unclean_lead = 5760 - 4624 = 1136 <= 2025.
        let t = tag(576, 1000);
        let p = plan_cut(&f, 1152, Some(&t), 9000..9500).unwrap();
        assert_eq!(
            (p.first_frame, p.enc_delay, p.exact, p.start_error),
            (3, 4095, false, -2025)
        );
        assert_eq!(p.unclean_lead, 1136);
        // If frame 6 also had all its data (mdb 202 => 202 - 68*3 = -2 => reach(6) = 3;
        // still consistent with frame 7), frame 7 is clean too and the clean region starts
        // at 4 * 1152 = 4608 < 4624 => 0.
        f[6].main_data_begin = 202;
        let p = plan_cut(&f, 1152, Some(&t), 9000..9500).unwrap();
        assert_eq!((p.start_error, p.unclean_lead), (-2025, 0));
    }

    #[test]
    fn unclean_lead_lsf_480_rule() {
        // LSF frames of 26 bytes with main data at 13 => 13 slots each, spf 576.
        // Consistent reservoir (mdb(j+1) <= mdb(j) + 13):
        //   frame:  3   4   5   6   7   8   9   10
        //   mdb:   26  39  52  65  78  91  91  100
        //   reach:  1   1   1   1   1   1   2    2
        // e.g. reach(8): 91 - 13*7 = 0 => 1; reach(9): 91 - 13*7 = 0 (frames 8..2) => 2;
        // reach(10): 100 - 13*8 = -4 => 2.
        let mut f = frames(20, 26, 13);
        for (j, mdb) in [
            (3, 26),
            (4, 39),
            (5, 52),
            (6, 65),
            (7, 78),
            (8, 91),
            (9, 91),
            (10, 100),
        ] {
            f[j].main_data_begin = mdb;
        }
        // D = 1105. [5140, 5150): r_start = 6245, k_start = 10 (5760..6335), offset 485
        // >= 480 => no k-2 rule; first = min(reach(9) = 2, reach(10) = 2, 9) = 2.
        // lead = 6245 - 1152 = 5093, delay = 4564 > 4095 => start_error = -469.
        // Output starts at relative 4624 = frame 10 (relative 8, 4608) + 16.
        // ok(j) = reach(j) >= 2: frames 2, 9, 10 yes; 3..8 no.
        // Frame 10: ok(10), ok(9) but not ok(8) => clean only from 480 => 4608 + 480 = 5088.
        // unclean_lead = 5088 - 4624 = 464 < 469: the 5 samples just before lead are clean,
        // which only the 480 split shows (whole-frame granularity would give 469).
        let t = tag(576, 1000);
        let p = plan_cut(&f, 576, Some(&t), 5140..5150).unwrap();
        assert_eq!((p.first_frame, p.start_error), (2, -469));
        assert_eq!(p.unclean_lead, 464);
        // Give frame 8 its data (mdb 78 => reach(8) = 2; consistent): frame 10 is clean from
        // 0 (8, 9, 10 ok) => 4608; frame 9 (relative 7): ok(9), ok(8), not ok(7) => clean
        // from 480 => 4032 + 480 = 4512 < 4624 => unclean_lead = 0.
        f[8].main_data_begin = 78;
        let p = plan_cut(&f, 576, Some(&t), 5140..5150).unwrap();
        assert_eq!((p.first_frame, p.start_error, p.unclean_lead), (2, -469, 0));
    }

    // ---- CutPolicy::CleanStart (task D-10) ------------------------------------------------

    fn clean(
        f: &[FrameSummary],
        spf: u16,
        t: Option<&InfoTag>,
        r: Range<u64>,
    ) -> Result<CutPlan, CutError> {
        plan_cut_with(f, spf, t, r, CutPolicy::CleanStart)
    }

    #[test]
    fn clean_start_equals_default_when_exact_or_late() {
        let t = tag(576, 1000);
        let mut f = mpeg1(10);
        f[5].main_data_begin = 500;
        let g = frames(12, 208, 21);
        for (fr, spf, tg, r) in [
            (&f, 1152, Some(&t), 5000..9000),
            (&f, 1152, Some(&t), 0..500),
            (&f, 1152, None, 2000..3000),
            (&f, 1152, None, 0..100), // late start (untagged, inside the first 529)
            (&g, 576, Some(&t), 3000..4000),
            (&g, 576, Some(&t), 3500..4000),
            (&f, 1152, Some(&t), 9000..u64::MAX),
        ] {
            let early = plan_cut(fr, spf, tg, r.clone()).unwrap();
            assert_eq!(clean(fr, spf, tg, r.clone()).unwrap(), early, "{r:?}");
            assert_eq!(
                plan_cut_with(fr, spf, tg, r, CutPolicy::EarlyStart).unwrap(),
                early
            );
        }
        assert_eq!(CutPolicy::default(), CutPolicy::EarlyStart);
    }

    #[test]
    fn clean_start_gopang_48k_mono_vbr() {
        // Gopang's case (D-0076): 48 kHz mono MPEG-1, the delay limit and a deep reservoir
        // together. 96-byte frames (32 kbps), side info 17 => 75 slots. The reservoir is
        // refilled every 12 frames (consistent: mdb(j+1) <= mdb(j) + 75):
        //   j % 12:  0   1    2    3    4    5    6    7..11
        //   mdb:     0  75  150  225  300  375  450  511
        // so reach(j) = j - (j % 12) for j % 12 <= 6 and j - 7 otherwise.
        let mut f = frames(100, 96, 21);
        for (j, x) in f.iter_mut().enumerate() {
            x.main_data_begin = [0, 75, 150, 225, 300, 375, 450, 511, 511, 511, 511, 511][j % 12];
        }
        let t = tag(576, 1000);
        // D = 1105. [51456, 96000): r_start = 52561 = 45*1152 + 721, r_end = 97105, k_last = 84.
        // Default: first = min(reach(44) = 37, reach(45) = 38, 44) = 37,
        // lead = 52561 - 42624 = 9937, delay 9408 > 4095 => start_error = -5313 (110.7 ms
        // early, as reported by Gopang: 104..115 ms). F = 48, end_rel = 97105 - 42624 = 54481,
        // padding = 55296 - 54481 + 529 = 1344. Output starts at relative 4624 (frame 41);
        // frame 45 is clean (ok(45), ok(44)), frame 44 is not (reach(43) = 36 < 37)
        // => clean from 8 * 1152 = 9216, unclean_lead = 9216 - 4624 = 4592.
        let r = 51_456..96_000;
        let early = plan_cut(&f, 1152, Some(&t), r.clone()).unwrap();
        assert_eq!(key(&early), (37, 84, 4095, 1344, false, -5313));
        assert_eq!(early.unclean_lead, 4592);
        // Clean start: f = 38: lead 8785 > 4624, jump to ceil((43776 + 8785 - 4624)/1152) = 42.
        // f = 42..44: frames f.. lack data until frame 48 (mdb 0), frame 48 lacks the overlap of
        // 47 => a = (49 - f)*1152 > 4624. f = 45: frames 45, 46, 47 not ok (slots 0, 75, 150 <
        // 511), 48 ok but 47 not => a = 4 * 1152 = 4608 <= 4624; frames 49.. are clean.
        // delay = 4079, output starts at 51840 + 4608 = 56448 => start_error = 3887 (81 ms late).
        // F = 40, end_rel = 97105 - 51840 = 45265, padding = 46080 - 45265 + 529 = 1344.
        let c = clean(&f, 1152, Some(&t), r).unwrap();
        assert_eq!(key(&c), (45, 84, 4079, 1344, false, 3887));
        assert_eq!((c.unclean_lead, c.single_frame_span), (0, false));
        assert_eq!(c.byte_start, 100 + 45 * 96);
        assert_eq!(c.byte_end, early.byte_end);
        // A reservoir that never empties (every frame 511 bytes back = 7 frames) needs 8 frames
        // (9216 samples) of preroll for any start: no clean start fits the 12-bit delay.
        for x in &mut f {
            x.main_data_begin = 511;
        }
        assert_eq!(
            clean(&f, 1152, Some(&t), 51_456..96_000),
            Err(CutError::NoCleanStart)
        );
        assert!(!plan_cut(&f, 1152, Some(&t), 51_456..96_000).unwrap().exact);
    }

    #[test]
    fn clean_start_reservoir_reaching_before_first() {
        // Frames of `unclean_lead_reservoir_reaching_before_first`.
        let mut f = frames(20, 104, 36);
        for (j, mdb) in [(3, 40), (4, 100), (5, 150), (6, 210), (7, 270), (8, 330)] {
            f[j].main_data_begin = mdb;
        }
        let t = tag(576, 1000);
        // [9000, 9500): every clean start lies past r_end = 10605 (f = 6 gives
        // 6912 + 4608 = 11520) => NoCleanStart.
        assert_eq!(
            clean(&f, 1152, Some(&t), 9000..9500),
            Err(CutError::NoCleanStart)
        );
        // [9000, 12000): r_end = 13105, k_last = 11. f = 4: lead 5497 > 4624, jump to 5.
        // f = 5: frames 5..8 not ok (slots 0, 68, 136, 204 < mdb), 9 ok but 8 not
        // => a = 5 * 1152 = 5760 > 4624, jump to ceil((5760 + 5760 - 4624)/1152) = 6.
        // f = 6: frames 6, 7, 8 not ok, 9 => a = 4 * 1152 = 4608, delay 4079,
        // output at 6912 + 4608 = 11520 => start_error = 11520 - 10105 = 1415.
        // F = 6, end_rel = 13105 - 6912 = 6193, padding = 6912 - 6193 + 529 = 1248.
        let c = clean(&f, 1152, Some(&t), 9000..12_000).unwrap();
        assert_eq!(key(&c), (6, 11, 4079, 1248, false, 1415));
        assert_eq!(c.unclean_lead, 0);
        // The default plan keeps the early, unclean lead.
        let e = plan_cut(&f, 1152, Some(&t), 9000..12_000).unwrap();
        assert_eq!(
            (e.first_frame, e.start_error, e.unclean_lead),
            (3, -2025, 1136)
        );
    }

    #[test]
    fn clean_start_moves_past_clean_early_lead() {
        // case 5: first = 0, so the default plan's 1481 early samples are clean, but they are
        // before s_start; CleanStart starts late instead.
        // 104-byte frames (68 slots), frame 5 reaching 300 bytes back.
        // f = 1: lead 4953 > 4624 => jump to ceil((1152 + 4953 - 4624)/1152) = 2.
        // f = 2: frame 5 not ok (204 < 300), frame 6 lacks 5's overlap => a = 4 * 1152 + 1152
        // = 5760 > 4624, jump to ceil((2304 + 5760 - 4624)/1152) = 3.
        // f = 3: frame 5 not ok (136 < 300), 6 not clean => a = 4 * 1152 = 4608, delay 4079,
        // output at 3456 + 4608 = 8064 => start_error = 8064 - 6105 = 1959.
        // F = 6, end_rel = 10105 - 3456 = 6649, padding = 6912 - 6649 + 529 = 792.
        let mut f = frames(10, 104, 36);
        f[5].main_data_begin = 300;
        let c = clean(&f, 1152, Some(&tag(576, 1000)), 5000..9000).unwrap();
        assert_eq!(key(&c), (3, 8, 4079, 792, false, 1959));
        assert_eq!(c.unclean_lead, 0);
    }

    /// Slow reference for `CleanStart`: try every start frame, cleanliness from `clean_from`
    /// (which uses `reach`), no jumps.
    fn clean_reference(
        f: &[FrameSummary],
        spf: u64,
        t: Option<&InfoTag>,
        r: Range<u64>,
    ) -> Option<(u64, u64)> {
        let raw = f.len() as u64 * spf;
        let (d, total) = t.and_then(|t| t.lame).map_or((0, raw), |l| {
            let d = u64::from(l.enc_delay);
            (
                d + 529,
                raw.saturating_sub(d + u64::from(l.enc_padding).max(529)),
            )
        });
        let (r_start, r_end) = (r.start + d, r.end.min(total) + d);
        let k_last = (r_end - 1) / spf;
        let first0 = preroll_first(f, (r_start / spf) as usize, r_start % spf, spf) as u64;
        for first in (first0 + 1).max(1)..=k_last {
            let base = first * spf;
            let mut a = r_start.saturating_sub(base).max(529);
            for j in first..=k_last {
                let cf = clean_from(f, first as usize, spf, j as usize);
                if cf > 0 {
                    a = a.max((j - first) * spf + cf);
                }
            }
            if base + a >= r_end {
                return None;
            }
            if a <= 4624 {
                return Some((first, a));
            }
        }
        None
    }

    #[test]
    fn clean_start_matches_slow_reference() {
        // Pseudo-random frame lists (no consistency required): the fast search with jumps and
        // running slot sums must pick the same start as trying every frame.
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let mut rnd = |m: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % m
        };
        let mut checked = 0;
        for _ in 0..400 {
            let spf: u16 = if rnd(2) == 0 { 576 } else { 1152 };
            let n = 20 + rnd(60) as usize;
            let mut f = frames(n, 0, 13);
            let mut off = 0;
            for x in &mut f {
                x.len = 20 + rnd(200) as u32;
                x.offset = off;
                off += u64::from(x.len);
                x.main_data_begin = match rnd(4) {
                    0 => 0,
                    1 => rnd(100) as u16,
                    _ => rnd(512) as u16,
                };
            }
            let t = tag(rnd(1200) as u16, rnd(2000) as u16);
            let tg = if rnd(3) == 0 { None } else { Some(&t) };
            let total = n as u64 * u64::from(spf);
            let a = rnd(total);
            let b = a + 1 + rnd(total / 2);
            let Ok(early) = plan_cut(&f, spf, tg, a..b) else {
                continue;
            };
            let got = clean(&f, spf, tg, a..b);
            if early.start_error >= 0 && early.unclean_lead == 0 {
                assert_eq!(got, Ok(early));
                continue;
            }
            let want = clean_reference(&f, u64::from(spf), tg, a..b);
            match (got, want) {
                (Err(CutError::NoCleanStart), None) => {}
                (Ok(p), Some((first, a_rel))) => {
                    assert_eq!(u64::from(p.first_frame), first);
                    assert_eq!(u64::from(p.enc_delay), a_rel - 529);
                    assert!(p.start_error > 0 && p.unclean_lead == 0);
                    assert_eq!(p.enc_padding, early.enc_padding);
                    assert_eq!(p.last_frame, early.last_frame);
                    checked += 1;
                }
                (g, w) => panic!("{g:?} vs {w:?}"),
            }
        }
        assert!(checked > 20, "only {checked} clean plans");
    }

    #[test]
    fn single_frame_span_flag() {
        let f = mpeg1(10);
        let t = tag(576, 1000);
        // D = 1105. [100, 200): r = [1205, 1305), both in frame 1 => true.
        assert!(
            plan_cut(&f, 1152, Some(&t), 100..200)
                .unwrap()
                .single_frame_span
        );
        // [100, 1200): r_end - 1 = 2304 is in frame 2 => false (crosses by one sample).
        assert!(
            !plan_cut(&f, 1152, Some(&t), 100..1200)
                .unwrap()
                .single_frame_span
        );
        assert!(
            plan_cut(&f, 1152, Some(&t), 100..1199)
                .unwrap()
                .single_frame_span
        );
        assert!(
            !plan_cut(&f, 1152, Some(&t), 5000..9000)
                .unwrap()
                .single_frame_span
        );
        // Clamped delay moving the output start into an earlier frame of the new file
        // (case 5 frames): [5000, 5010) lies in source frame 5, but the output starts in
        // new-file frame 4095 + 529 = 4624 / 1152 = 4 of F = 6 frames => false.
        let mut g = frames(10, 104, 36);
        g[5].main_data_begin = 300;
        let p = plan_cut(&g, 1152, Some(&t), 5000..5010).unwrap();
        assert_eq!((p.first_frame, p.last_frame, p.exact), (0, 5, false));
        assert!(!p.single_frame_span);
    }

    #[test]
    fn case6_end_clamped() {
        // Length = 10*1152 - 576 - 1000 = 9944. [9000, MAX) -> [9000, 9944).
        // r = [10105, 11049): k_start = 8, k_last = 9, first = 7. F = 3,
        // lead = 10105 - 8064 = 2041, delay = 1512, L = 944,
        // padding = 3456 - 1512 - 944 = 1000 (the source padding, as expected).
        let f = mpeg1(10);
        let p = plan_cut(&f, 1152, Some(&tag(576, 1000)), 9000..u64::MAX).unwrap();
        assert_eq!(key(&p), (7, 9, 1512, 1000, true, 0));
        assert_eq!(p.byte_end, 100 + 10 * 417);
        // Padding below 529: the decoder stops at raw sample N*spf, so the length is
        // 11520 - 1105 = 10415. [10000, MAX) -> 415 samples, padding exactly 529.
        let p = plan_cut(&f, 1152, Some(&tag(576, 100)), 10_000..u64::MAX).unwrap();
        assert_eq!(p.last_frame, 9);
        assert_eq!(p.enc_padding, 529);
    }

    #[test]
    fn case7_empty_and_bad_input() {
        let f = mpeg1(10);
        let t = tag(576, 1000);
        assert_eq!(
            plan_cut(&f, 1152, Some(&t), 9944..10_000),
            Err(CutError::EmptyRange)
        );
        assert_eq!(
            plan_cut(&f, 1152, Some(&t), 5..5),
            Err(CutError::EmptyRange)
        );
        #[allow(clippy::reversed_empty_ranges)]
        let backwards = 6..5;
        assert_eq!(
            plan_cut(&f, 1152, Some(&t), backwards),
            Err(CutError::EmptyRange)
        );
        assert_eq!(
            plan_cut(&f, 1152, Some(&t), u64::MAX..u64::MAX),
            Err(CutError::EmptyRange)
        );
        assert_eq!(plan_cut(&[], 1152, None, 0..10), Err(CutError::NoFrames));
        assert_eq!(
            plan_cut(&f, 1000, None, 0..10),
            Err(CutError::BadSamplesPerFrame)
        );
    }

    #[test]
    fn lsf_extra_preroll_in_first_480_samples() {
        // spf 576, D = 1105. [3000, 4000): r = [4105, 5105), k_start = 7 (4032..4607),
        // offset 73 < 480 => first = k_start - 2 = 5. k_last = 5104/576 = 8.
        // F = 4, lead = 4105 - 2880 = 1225, delay = 696, padding = 2304 - 696 - 1000 = 608.
        let f = frames(12, 208, 21);
        let t = tag(576, 1000);
        let p = plan_cut(&f, 576, Some(&t), 3000..4000).unwrap();
        assert_eq!(key(&p), (5, 8, 696, 608, true, 0));
        // [3500, 4000): r_start = 4605, offset 573 >= 480 => first = 6.
        // F = 3, lead = 4605 - 3456 = 1149, delay = 620, padding = 1728 - 620 - 500 = 608.
        let p = plan_cut(&f, 576, Some(&t), 3500..4000).unwrap();
        assert_eq!(key(&p), (6, 8, 620, 608, true, 0));
        // The reservoir of frame k_start - 2 counts too: reach(5) = 4 (100 bytes back,
        // 187 slots) => first = 4, lead = 4105 - 2304 = 1801, delay = 1272,
        // padding = 5*576 - 1272 - 1000 = 608.
        let mut f = f;
        f[5].main_data_begin = 100;
        let p = plan_cut(&f, 576, Some(&t), 3000..4000).unwrap();
        assert_eq!(key(&p), (4, 8, 1272, 608, true, 0));
    }

    #[test]
    fn hostile_summaries_do_not_panic() {
        // Zero-length frames (no slots) and maximal reservoirs: reach walks to frame 0.
        let mut f = frames(50, 0, 36);
        for (i, x) in f.iter_mut().enumerate() {
            x.main_data_begin = if i % 2 == 0 { 511 } else { u16::MAX };
            x.main_data_offset = u16::MAX;
        }
        for spf in [576, 1152] {
            for (a, b) in [
                (0, 1),
                (0, u64::MAX),
                (1000, 30_000),
                (u64::MAX - 1, u64::MAX),
            ] {
                let _ = plan_cut(&f, spf, None, a..b);
                let _ = plan_cut(&f, spf, Some(&tag(4095, 4095)), a..b);
            }
        }
        assert_eq!(reach(&f, 1000), 1000);
        // A single frame.
        let p = plan_cut(&frames(1, 417, 36), 1152, None, 0..1152).unwrap();
        assert_eq!((p.first_frame, p.last_frame), (0, 0));
    }

    #[test]
    fn summary_from_frame_iter() {
        // Three MPEG-1 128 kbps frames (417 bytes) with main_data_begin 0, 5, 300.
        let word = 0xFFFB_9064u32;
        let mut buf = Vec::new();
        for mdb in [0u16, 5, 300] {
            let mut fr = vec![0u8; 417];
            fr[..4].copy_from_slice(&word.to_be_bytes());
            fr[4] = (mdb >> 1) as u8;
            fr[5] = ((mdb & 1) << 7) as u8;
            buf.extend_from_slice(&fr);
        }
        let s: Vec<FrameSummary> = crate::sync::FrameIter::new(&buf)
            .map(|f| FrameSummary::from(&f))
            .collect();
        assert_eq!(s.len(), 3);
        for (i, mdb) in [0u16, 5, 300].into_iter().enumerate() {
            assert_eq!(
                s[i],
                FrameSummary {
                    offset: 417 * i as u64,
                    len: 417,
                    main_data_offset: 36,
                    main_data_begin: mdb
                }
            );
        }
        assert_eq!(s[0].slots(), 381);
        let h = FrameHeader::parse(word).unwrap();
        assert!(FrameSummary::new(0, &h, &buf[..5]).is_none());
        assert_eq!(core::mem::size_of::<FrameSummary>(), 16);
    }

    // ---- write_info_frame -------------------------------------------------------------

    const H128: u32 = 0xFFFB_9064; // MPEG-1 128 kbps 44.1 kHz joint stereo
    const H32: u32 = 0xFFFB_1064; // same at 32 kbps (104 bytes: too small for the tag)
    const H_LSF_MONO: u32 = 0xFFF3_80C4; // MPEG-2 64 kbps 22.05 kHz mono, 208 bytes

    fn hdr(word: u32) -> FrameHeader {
        FrameHeader::parse(word).unwrap()
    }

    #[test]
    fn info_frame_round_trip_cbr_with_toc() {
        let f = mpeg1(10);
        let t = tag(576, 1000);
        let p = plan_cut(&f, 1152, Some(&t), 5000..9000).unwrap();
        let mut out = [0xAAu8; 600];
        let n = write_info_frame(&hdr(H128), &p, false, Some(&f), &mut out).unwrap();
        assert_eq!(n, 417); // template bitrate kept for CBR
        let back = InfoTag::parse(&out[..n]).unwrap();
        assert_eq!(back.kind, InfoKind::Info);
        assert_eq!(back.frames, Some(5));
        assert_eq!(back.bytes, Some(417 + 2085));
        let l = back.lame.unwrap();
        assert_eq!(&l.encoder, b"LAME3.100");
        assert_eq!((l.revision, l.vbr_method, l.lowpass), (1, 1, 160));
        assert_eq!((l.enc_delay, l.enc_padding), (968, 792));
        assert_eq!(l.music_length, 417 + 2085);
        assert_eq!(l.crc_method, Some(LameCrcMethod::Lame));
        assert!(l.crc_ok);
        // Side info is zero; header is the template's with no CRC and no padding.
        let h = FrameHeader::parse_bytes(&out).unwrap();
        assert_eq!(
            (h.bitrate_index, h.padding, h.crc_protected),
            (9, false, false)
        );
        assert!(out[4..36].iter().all(|&b| b == 0));
        // TOC: kept frame floor(i*5/100) at new-file offset 417 + j*417, total 2502.
        // toc[0] = floor(256*417/2502) = 42; toc[20] (j = 1) = floor(256*834/2502) = 85;
        // toc[99] (j = 4) = floor(256*2085/2502) = 213.
        let toc = back.toc.unwrap();
        assert_eq!((toc[0], toc[19], toc[20], toc[99]), (42, 42, 85, 213));
        assert!(toc.windows(2).all(|w| w[0] <= w[1]));
        // Bytes after the frame are untouched.
        assert!(out[n..].iter().all(|&b| b == 0xAA));
    }

    #[test]
    fn info_frame_vbr_untagged_source_small_template() {
        let f = mpeg1(10);
        let p = plan_cut(&f, 1152, None, 2000..3000).unwrap();
        let mut out = [0u8; 600];
        // VBR: lowest bitrate that holds 36 + 116 + 36 = 188 bytes => 64 kbps, 208 bytes.
        let n = write_info_frame(&hdr(H128), &p, true, Some(&f), &mut out).unwrap();
        assert_eq!(n, 208);
        let back = InfoTag::parse(&out[..n]).unwrap();
        assert_eq!(back.kind, InfoKind::Xing);
        let l = back.lame.unwrap();
        assert_eq!(&l.encoder, b"LAMEsori1");
        assert_eq!((l.enc_delay, l.enc_padding, l.vbr_method), (1471, 985, 0));
        assert!(l.crc_ok);
        // CBR with a 32 kbps template that cannot hold the tag: also 64 kbps.
        let n = write_info_frame(&hdr(H32), &p, false, None, &mut out).unwrap();
        // Without TOC: 36 + 16 + 36 = 88 bytes fit in 32 kbps (104).
        assert_eq!(n, 104);
        let back = InfoTag::parse(&out[..n]).unwrap();
        assert!(back.toc.is_none());
        assert_eq!(back.lame.unwrap().vbr_method, 1);
        let n = write_info_frame(&hdr(H32), &p, false, Some(&f), &mut out).unwrap();
        assert_eq!(n, 208);
    }

    #[test]
    fn info_frame_lsf_mono() {
        let f = frames(12, 208, 13);
        let p = plan_cut(&f, 576, Some(&tag(576, 1000)), 3000..4000).unwrap();
        let mut out = [0u8; 300];
        let n = write_info_frame(&hdr(H_LSF_MONO), &p, false, Some(&f), &mut out).unwrap();
        assert_eq!(n, 208);
        let back = InfoTag::parse(&out[..n]).unwrap();
        assert_eq!(back.frames, Some(4));
        let l = back.lame.unwrap();
        assert_eq!((l.enc_delay, l.enc_padding), (696, 608));
        assert_eq!(l.crc_method, Some(LameCrcMethod::Lame));
    }

    #[test]
    fn info_frame_errors() {
        let f = mpeg1(10);
        let p = plan_cut(&f, 1152, None, 2000..3000).unwrap();
        let mut small = [0u8; 100];
        assert_eq!(
            write_info_frame(&hdr(H128), &p, false, Some(&f), &mut small),
            Err(WriteInfoError::BufferTooSmall { needed: 417 })
        );
        let mut out = [0u8; 600];
        // TOC list that does not cover the plan.
        assert_eq!(
            write_info_frame(&hdr(H128), &p, false, Some(&f[..2]), &mut out),
            Err(WriteInfoError::TocFramesMismatch)
        );
        assert_eq!(
            write_info_frame(&hdr(H128), &p, false, Some(&f[1..]), &mut out),
            Err(WriteInfoError::TocFramesMismatch)
        );
        // MPEG-2.5 8 kHz mono: the largest frame (160 kbps) is 72*160000/8000 = 1440 bytes,
        // so it fits; the smallest (8 kbps, 72 bytes) does not hold a 13 + 116 + 36 tag.
        let h25 = FrameHeader::parse(0xFFE2_18C4).unwrap();
        assert_eq!(h25.sample_rate_hz(), 8000);
        let n = write_info_frame(&h25, &p, false, Some(&f), &mut out).unwrap();
        assert!(n >= 13 + 116 + 36);
        let huge = CutPlan {
            byte_count: u32::MAX,
            ..p
        };
        assert_eq!(
            write_info_frame(&hdr(H128), &huge, false, None, &mut out),
            Err(WriteInfoError::TooLarge)
        );
        assert_eq!(XING_TOC_LEN, 100);
    }

    // ---- CutPolicy::Carrier (task D-10b) ---------------------------------------------------

    fn carrier(
        f: &[FrameSummary],
        spf: u16,
        t: Option<&InfoTag>,
        r: Range<u64>,
    ) -> Result<CutPlan, CutError> {
        plan_cut_with(f, spf, t, r, CutPolicy::Carrier)
    }

    /// Frames of `clean_start_gopang_48k_mono_vbr`: 96-byte frames, 75 slots, reservoir
    /// refilled every 12 frames.
    fn gopang_frames() -> Vec<FrameSummary> {
        let mut f = frames(100, 96, 21);
        for (j, x) in f.iter_mut().enumerate() {
            x.main_data_begin = [0, 75, 150, 225, 300, 375, 450, 511, 511, 511, 511, 511][j % 12];
        }
        f
    }

    #[test]
    fn carrier_equals_default_when_exact() {
        // Every exact default plan comes back unchanged (no carrier); the other policies are
        // untouched (their own tests above still pass).
        let t = tag(576, 1000);
        let mut f = mpeg1(10);
        f[5].main_data_begin = 500;
        let g = frames(12, 208, 21);
        for (fr, spf, tg, r) in [
            (&f, 1152, Some(&t), 5000..9000),
            (&f, 1152, Some(&t), 0..500),
            (&f, 1152, None, 2000..3000),
            (&g, 576, Some(&t), 3000..4000),
            (&g, 576, Some(&t), 3500..4000),
            (&f, 1152, Some(&t), 9000..u64::MAX),
        ] {
            let early = plan_cut(fr, spf, tg, r.clone()).unwrap();
            assert!(early.exact && early.carrier.is_none());
            assert_eq!(carrier(fr, spf, tg, r.clone()).unwrap(), early, "{r:?}");
            assert_eq!(early.output_frames(), early.frame_count);
        }
        // The other policies never produce a carrier.
        let gf = gopang_frames();
        for policy in [CutPolicy::EarlyStart, CutPolicy::CleanStart] {
            let p = plan_cut_with(&gf, 1152, Some(&t), 51_456..96_000, policy).unwrap();
            assert!(p.carrier.is_none());
        }
    }

    #[test]
    fn carrier_gopang_48k_mono_vbr() {
        // Range of `clean_start_gopang_48k_mono_vbr`: r_start = 52561 = 45*1152 + 721,
        // r_end = 97105, k_last = 84. Default: 5313 samples early, unclean 4592; CleanStart:
        // 3887 late. Carrier: first = k_start - 1 = 44.
        // need: j = 44 (44 % 12 = 8): 511 - 0 = 511; 45: 511 - 75 = 436; 46: 511 - 150;
        // 47: 511 - 225; 48: 0 - 300 => need = 511. Source bytes: 511 bytes before frame
        // 44's slots = 7 frames of 75 (525 >= 511) => frames 37..43, src_start = 100 + 37*96.
        // out_start = 52561 - 44*1152 + 1152 = 3025 => delay 2496, start_error 0.
        // padding = (84 + 1)*1152 - 97105 + 529 = 1344 (the default plan's).
        let f = gopang_frames();
        let t = tag(576, 1000);
        let p = carrier(&f, 1152, Some(&t), 51_456..96_000).unwrap();
        assert_eq!(key(&p), (44, 84, 2496, 1344, true, 0));
        assert_eq!(
            p.carrier,
            Some(Carrier {
                bytes: 511,
                src_start: 100 + 37 * 96
            })
        );
        assert_eq!((p.frame_count, p.output_frames()), (41, 42));
        assert_eq!((p.byte_start, p.byte_end), (100 + 44 * 96, 100 + 85 * 96));
        assert_eq!(p.byte_count, 41 * 96);
        assert_eq!((p.unclean_lead, p.single_frame_span), (0, false));
        // Every start in the file is exact with a carrier (the default never is here).
        for a in (3000..100_000).step_by(2311) {
            let p = carrier(&f, 1152, Some(&t), a..a + 5000).unwrap();
            let e = plan_cut(&f, 1152, Some(&t), a..a + 5000).unwrap();
            assert!(p.exact && p.start_error == 0, "{a}");
            assert_eq!(p.carrier.is_some(), !e.exact, "{a}");
        }
    }

    #[test]
    fn carrier_lsf_480_rule() {
        // Frames of `unclean_lead_lsf_480_rule` (26 bytes, 13 slots, spf 576).
        let mut f = frames(20, 26, 13);
        for (j, mdb) in [
            (3, 26),
            (4, 39),
            (5, 52),
            (6, 65),
            (7, 78),
            (8, 91),
            (9, 91),
            (10, 100),
        ] {
            f[j].main_data_begin = mdb;
        }
        let t = tag(576, 1000);
        // [5140, 5150): r_start = 6245 (frame 10, offset 485 >= 480) => first = 9.
        // need: 9: 91; 10: 100 - 13 = 87 => 91 = 7 frames of 13 (2..8), src_start = 100 + 52.
        // out_start = 6245 - 9*576 + 576 = 1637 => delay 1108. k_last = 6254/576 = 10,
        // padding = 11*576 - 6255 + 529 = 610.
        let p = carrier(&f, 576, Some(&t), 5140..5150).unwrap();
        assert_eq!(key(&p), (9, 10, 1108, 610, true, 0));
        assert_eq!(
            p.carrier,
            Some(Carrier {
                bytes: 91,
                src_start: 152
            })
        );
        assert_eq!(
            p.enc_padding,
            plan_cut(&f, 576, Some(&t), 5140..5150).unwrap().enc_padding
        );
        // Output starts at 1637 in new-file frame 2 (carrier, 9, 10) = the last => single span.
        assert!(p.single_frame_span);
        // [5130, 5150): r_start = 6235, offset 475 < 480 => first = 8 (k_start - 2).
        // need: 8: 91; 9: 78; 10: 74 => 91 = frames 1..7, src_start = 126.
        // out_start = 6235 - 4608 + 576 = 2203 => delay 1674.
        let p = carrier(&f, 576, Some(&t), 5130..5150).unwrap();
        assert_eq!(key(&p), (8, 10, 1674, 610, true, 0));
        assert_eq!(p.carrier.map(|c| (c.bytes, c.src_start)), Some((91, 126)));
    }

    #[test]
    fn carrier_without_bytes_fixes_untagged_start() {
        // Untagged [0, 100): the default starts 529 samples late (case 4). With a carrier of
        // 0 bytes the carrier's 1152 silent samples absorb the decoder delay:
        // first = 0, out_start = 0 + 1152 => delay 623, F = 1 (+ carrier),
        // padding = 1152 - 100 + 529 = 1581.
        let f = mpeg1(10);
        let p = carrier(&f, 1152, None, 0..100).unwrap();
        assert_eq!(key(&p), (0, 0, 623, 1581, true, 0));
        assert_eq!(
            p.carrier,
            Some(Carrier {
                bytes: 0,
                src_start: 100
            })
        );
        assert_eq!(p.output_frames(), 2);
        assert!(p.single_frame_span);
    }

    /// D-12: a mixed-format stream — LSF `spf` with MPEG-1 frames (417 bytes, 381 slots)
    /// whose `main_data_begin` is 300 (valid for MPEG-1, past LSF's 255) — is
    /// `CarrierTooLarge`, not a panic.
    #[test]
    fn carrier_too_large_for_mixed_formats() {
        let t = tag(576, 1000);
        let mut f = frames(15, 26, 13);
        f.extend(frames(15, 417, 36).into_iter().map(|mut x| {
            x.offset += 1000;
            x.main_data_begin = 300;
            x
        }));
        assert_eq!(
            carrier(&f, 576, Some(&t), 9_000..12_000),
            Err(CutError::CarrierTooLarge)
        );
    }

    #[test]
    fn carrier_too_large_for_invalid_summaries() {
        // main_data_begin past the 9-bit (MPEG-1) / 8-bit (LSF) field: no carrier.
        let t = tag(576, 1000);
        let mut f = frames(30, 104, 36);
        for x in &mut f {
            x.main_data_begin = 600;
        }
        assert_eq!(
            carrier(&f, 1152, Some(&t), 20_000..25_000),
            Err(CutError::CarrierTooLarge)
        );
        let mut g = frames(30, 26, 13);
        for x in &mut g {
            x.main_data_begin = 256;
        }
        assert_eq!(
            carrier(&g, 576, Some(&t), 10_000..12_000),
            Err(CutError::CarrierTooLarge)
        );
        // 255 is fine for LSF.
        for x in &mut g {
            x.main_data_begin = 255;
        }
        let p = carrier(&g, 576, Some(&t), 10_000..12_000).unwrap();
        assert_eq!(p.carrier.map(|c| c.bytes), Some(255));
        // Hostile summaries do not panic.
        let mut h = frames(50, 0, 36);
        for (i, x) in h.iter_mut().enumerate() {
            x.main_data_begin = if i % 2 == 0 { 511 } else { u16::MAX };
            x.main_data_offset = u16::MAX;
        }
        for spf in [576, 1152] {
            for (a, b) in [(0, 1), (0, u64::MAX), (1000, 30_000)] {
                let _ = carrier(&h, spf, None, a..b);
            }
        }
    }

    #[test]
    fn carrier_plans_match_reference() {
        // Pseudo-random frame lists: the Carrier plan is exact, keeps the default end, and
        // its `bytes` is the smallest carrier with which every kept frame finds all of its
        // main data (found by trying every size, D-0006).
        let mut seed = 0x0DDB_1A5E_5BAD_5EEDu64;
        let mut rnd = |m: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % m
        };
        let mut with = 0;
        for _ in 0..400 {
            let spf: u16 = if rnd(2) == 0 { 576 } else { 1152 };
            let max_mdb = if spf == 576 { 256 } else { 512 };
            let n = 20 + rnd(60) as usize;
            let mut f = frames(n, 0, 13);
            let mut off = 0;
            for x in &mut f {
                x.len = 20 + rnd(200) as u32;
                x.offset = off;
                off += u64::from(x.len);
                x.main_data_begin = if rnd(4) == 0 { 0 } else { rnd(max_mdb) as u16 };
            }
            let t = tag(rnd(1200) as u16, rnd(2000) as u16);
            let tg = if rnd(3) == 0 { None } else { Some(&t) };
            let total = n as u64 * u64::from(spf);
            let a = rnd(total);
            let b = a + 1 + rnd(total / 2);
            let Ok(early) = plan_cut(&f, spf, tg, a..b) else {
                continue;
            };
            let p = carrier(&f, spf, tg, a..b).unwrap();
            assert!(p.exact && p.start_error == 0 && p.unclean_lead == 0);
            assert_eq!(
                (p.last_frame, p.byte_end, p.enc_padding),
                (early.last_frame, early.byte_end, early.enc_padding)
            );
            let Some(c) = p.carrier else {
                assert_eq!(p, early);
                continue;
            };
            assert!(!early.exact);
            with += 1;
            let kept = &f[p.first_frame as usize..=p.last_frame as usize];
            let fits = |m: u64| {
                let mut avail = m;
                kept.iter().all(|x| {
                    let ok = u64::from(x.main_data_begin) <= avail;
                    avail += u64::from(x.slots());
                    ok
                })
            };
            let want = (0..512).find(|&m| fits(m)).unwrap();
            assert_eq!(u64::from(c.bytes), want);
            // Delay: carrier + preroll frames + offset (always fits 12 bits).
            assert!(p.enc_delay < 3 * 1152 - 529);
            assert_eq!(p.byte_start, f[p.first_frame as usize].offset);
            assert!(c.src_start <= p.byte_start);
        }
        assert!(with > 50, "only {with} carrier plans");
    }

    // ---- carrier frame bytes (task D-10b) -------------------------------------------------

    /// MPEG-1 48 kHz mono 32 kbps (96 bytes, side info 17), unprotected / CRC-protected.
    const H48_MONO_32: u32 = 0xFFFB_14C0;
    const H48_MONO_32_CRC: u32 = 0xFFFA_14C0;

    /// A real byte stream of `mdbs.len()` frames with header `word`; frame `j` has
    /// `main_data_begin = mdbs[j]` and its slot bytes are `(position in the main-data
    /// stream) % 251`, so every reservoir byte is recognisable.
    fn stream(word: u32, mdbs: &[u16]) -> (Vec<u8>, Vec<FrameSummary>) {
        let h = hdr(word);
        let len = h.frame_len().unwrap();
        let mdo = h.main_data_offset();
        let si = h.side_info_offset();
        let mut buf = vec![0xEEu8; 7]; // junk before the first frame
        let mut m = 0usize;
        for &mdb in mdbs {
            let start = buf.len();
            buf.resize(start + len, 0);
            let fr = &mut buf[start..];
            fr[..4].copy_from_slice(&word.to_be_bytes());
            fr[si] = (mdb >> 1) as u8;
            fr[si + 1] = ((mdb & 1) << 7) as u8;
            for b in &mut fr[mdo..] {
                *b = (m % 251) as u8;
                m += 1;
            }
            if h.crc_protected {
                let c = crate::crc::layer3_frame_crc(&h, fr).unwrap();
                fr[4..6].copy_from_slice(&c.to_be_bytes());
            }
        }
        let frames = crate::sync::FrameIter::new(&buf)
            .map(|f| FrameSummary::from(&f))
            .collect();
        (buf, frames)
    }

    /// The main-data stream (slot bytes only) of a byte stream.
    fn main_data(bytes: &[u8]) -> (Vec<u8>, Vec<(usize, u16)>) {
        let mut m = Vec::new();
        let mut at = Vec::new(); // (stream position of the frame's slots, main_data_begin)
        for f in crate::sync::FrameIter::new(bytes) {
            let s = FrameSummary::from(&f);
            at.push((m.len(), s.main_data_begin));
            m.extend_from_slice(&f.bytes[usize::from(s.main_data_offset)..]);
        }
        (m, at)
    }

    #[test]
    fn carrier_frame_holds_the_reservoir_bytes() {
        for word in [H48_MONO_32, H48_MONO_32_CRC] {
            // 75 slots per frame (73 with CRC). The reservoir deepens to 511 and stays.
            let mdbs: Vec<u16> = (0..40u16).map(|j| (j * 75).min(511)).collect();
            let (src, f) = stream(word, &mdbs);
            assert_eq!(f.len(), 40);
            let h = hdr(word);
            let slots = f[0].slots() as usize;
            assert_eq!(slots, if h.crc_protected { 73 } else { 75 });
            let p = carrier(&f, 1152, Some(&tag(576, 1000)), 20_000..30_000).unwrap();
            // r_start = 21105 = 18*1152 + 369 => first = 17; every frame from 7 on has
            // main_data_begin 511 => need = 511.
            assert_eq!(p.first_frame, 17);
            let c = p.carrier.unwrap();
            assert_eq!(c.bytes, 511);
            let back = 511usize.div_ceil(slots); // frames supplying the bytes
            assert_eq!(c.src_start, f[17 - back].offset);
            // 511 + 21 (23) bytes: 160 kbps (480) is too small, 192 kbps (576) holds them.
            let (ch, clen) = carrier_frame_header(&h, 511).unwrap();
            assert_eq!((ch.bitrate_kbps(), clen), (Some(192), 576));
            assert_eq!(ch.crc_protected, h.crc_protected);
            let mut out = vec![0xAAu8; 700];
            let n = write_carrier_frame(&h, &p, &f, &src, 0, &mut out).unwrap();
            assert_eq!(n, 576);
            assert!(out[n..].iter().all(|&b| b == 0xAA));
            let cf = &out[..n];
            // Header, all-zero side info (main_data_begin 0, part2_3_length 0), CRC.
            let got = FrameHeader::parse_bytes(cf).unwrap();
            assert_eq!(
                got,
                FrameHeader {
                    bitrate_index: 11,
                    ..h
                }
            );
            let si = got.side_info_offset();
            assert!(cf[si..si + 17].iter().all(|&b| b == 0));
            if h.crc_protected {
                assert_eq!(crate::crc::layer3_crc_ok(&got, cf), Some(true));
            }
            let mdo = got.main_data_offset();
            assert!(cf[mdo..n - 511].iter().all(|&b| b == 0));
            // The same with only the needed source window passed in.
            let a = c.src_start as usize;
            let mut out2 = vec![0u8; 700];
            let n2 = write_carrier_frame(
                &h,
                &p,
                &f,
                &src[a..p.byte_start as usize],
                c.src_start,
                &mut out2,
            )
            .unwrap();
            assert_eq!(&out2[..n2], cf);
            // New stream: carrier + kept source frames (the tag frame has no slots that
            // matter: its main_data_begin is 0 and the carrier's too).
            let mut new = cf.to_vec();
            new.extend_from_slice(&src[p.byte_start as usize..p.byte_end as usize]);
            let (m_src, at_src) = main_data(&src);
            let (m_new, at_new) = main_data(&new);
            assert_eq!(at_new.len(), 1 + p.frame_count as usize);
            assert_eq!(at_new[0], (0, 0));
            // First kept frame: its main data starts 511 bytes before its slots, i.e. at byte
            // 555 - 511 = 44 of the carrier's 555 slots — the first carried byte.
            assert_eq!(at_new[1].0, n - mdo);
            assert_eq!(at_new[1].0 - usize::from(at_new[1].1), n - mdo - 511);
            // Every kept frame sees the source's reservoir bytes (and its own slots).
            for (k, &(pos, mdb)) in at_new[1..].iter().enumerate() {
                let (spos, smdb) = at_src[p.first_frame as usize + k];
                assert_eq!(mdb, smdb);
                let mdb = usize::from(mdb);
                assert_eq!(
                    &m_new[pos - mdb..pos + slots],
                    &m_src[spos - mdb..spos + slots],
                    "frame {k}"
                );
            }
            // The source frames are copied unchanged.
            assert_eq!(&new[n..], &src[p.byte_start as usize..p.byte_end as usize]);
        }
    }

    #[test]
    fn carrier_frame_errors_and_no_carrier() {
        let mdbs: Vec<u16> = (0..40u16).map(|j| (j * 75).min(511)).collect();
        let (src, f) = stream(H48_MONO_32, &mdbs);
        let h = hdr(H48_MONO_32);
        let t = tag(576, 1000);
        let p = carrier(&f, 1152, Some(&t), 20_000..30_000).unwrap();
        let mut out = vec![0u8; 700];
        // No carrier: nothing written.
        let e = plan_cut(&f, 1152, Some(&t), 20_000..30_000).unwrap();
        assert_eq!(write_carrier_frame(&h, &e, &f, &src, 0, &mut out), Ok(0));
        assert_eq!(
            write_carrier_frame(&h, &p, &f, &src, 0, &mut out[..575]),
            Err(WriteInfoError::BufferTooSmall { needed: 576 })
        );
        // Source window missing the first or the last carried byte, or past the end.
        let b = p.byte_start as usize;
        assert_eq!(
            write_carrier_frame(&h, &p, &f, &src[b - 500..], (b - 500) as u64, &mut out),
            Err(WriteInfoError::CarrierSourceMissing)
        );
        assert_eq!(
            write_carrier_frame(&h, &p, &f, &src[..b - 1], 0, &mut out),
            Err(WriteInfoError::CarrierSourceMissing)
        );
        assert_eq!(
            write_carrier_frame(&h, &p, &f, &src[..100], 0, &mut out),
            Err(WriteInfoError::CarrierSourceMissing)
        );
        assert_eq!(
            write_carrier_frame(&h, &p, &f, &src, u64::MAX, &mut out),
            Err(WriteInfoError::CarrierSourceMissing)
        );
        // A different frame list.
        assert_eq!(
            write_carrier_frame(&h, &p, &f[1..], &src, 0, &mut out),
            Err(WriteInfoError::TocFramesMismatch)
        );
        // Header choice: 0 bytes => smallest bitrate (32 kbps, 96 bytes); LSF 8 kHz mono.
        assert_eq!(carrier_frame_header(&h, 0).unwrap().1, 96);
        assert_eq!(carrier_frame_header(&h, 75).unwrap().1, 96);
        assert_eq!(carrier_frame_header(&h, 76).unwrap().1, 120);
        let h25 = FrameHeader::parse(0xFFE2_18C4).unwrap();
        let (c25, n25) = carrier_frame_header(&h25, 255).unwrap();
        assert!(n25 - c25.main_data_offset() >= 255);
        assert!(carrier_frame_header(&h, 2000).is_err());
    }

    #[test]
    fn carrier_frame_reservoir_running_off_the_stream_start() {
        // Frame 2 claims 300 bytes but only 150 (frames 0 and 1) exist before it: the missing
        // front of the carried bytes is zero. (A plan never needs this for a valid stream;
        // the plan is built by hand from an exact one.)
        let mut f = frames(10, 96, 21);
        f[2].main_data_begin = 300;
        let src: Vec<u8> = (0..2000u32).map(|i| (i % 200 + 1) as u8).collect();
        let p = carrier(&f, 1152, Some(&tag(3000, 0)), 0..1000).unwrap();
        assert!(p.carrier.is_none());
        let plan = CutPlan {
            first_frame: 2,
            byte_start: f[2].offset,
            carrier: Some(Carrier {
                bytes: 300,
                src_start: f[0].offset,
            }),
            ..p
        };
        let h = hdr(H48_MONO_32);
        let mut out = vec![0u8; 700];
        let n = write_carrier_frame(&h, &plan, &f, &src, 0, &mut out).unwrap();
        let c = &out[..n];
        // 150 source bytes (slots of frames 0 and 1) at the end, 150 zeros before them.
        assert!(c[n - 300..n - 150].iter().all(|&b| b == 0));
        assert_eq!(&c[n - 150..n - 75], &src[100 + 21..100 + 96]);
        assert_eq!(&c[n - 75..], &src[196 + 21..196 + 96]);
    }

    #[test]
    fn info_frame_counts_the_carrier() {
        let f = gopang_frames();
        let t = tag(576, 1000);
        let p = carrier(&f, 1152, Some(&t), 51_456..96_000).unwrap();
        let h = hdr(H48_MONO_32);
        let mut out = [0u8; 600];
        let n = write_info_frame(&h, &p, true, Some(&f), &mut out).unwrap();
        // VBR tag: 21 + 116 + 36 = 173 bytes => 64 kbps at 48 kHz (192 bytes).
        assert_eq!(n, 192);
        let back = InfoTag::parse(&out[..n]).unwrap();
        // 41 kept frames + the carrier (511 bytes => 192 kbps, 576 bytes).
        assert_eq!(back.frames, Some(42));
        let total = 192 + 576 + 41 * 96;
        assert_eq!(back.bytes, Some(total));
        let l = back.lame.unwrap();
        assert_eq!(
            (l.enc_delay, l.enc_padding, l.music_length),
            (2496, 1344, total)
        );
        assert!(l.crc_ok);
        // TOC over 42 frames: entry i -> frame floor(i*42/100); frame 0 = carrier at 192,
        // frame j >= 1 at 192 + 576 + (j-1)*96. toc[0] = floor(256*192/4704) = 10,
        // toc[3] (j = 1) = floor(256*768/4704) = 41, toc[99] (j = 41) =
        // floor(256*(768 + 40*96)/4704) = 250.
        let toc = back.toc.unwrap();
        assert_eq!((toc[0], toc[2], toc[3], toc[99]), (10, 10, 41, 250));
        assert!(toc.windows(2).all(|w| w[0] <= w[1]));
        // Without the carrier the same plan counts 41 frames (EarlyStart/CleanStart output).
        let q = CutPlan { carrier: None, ..p };
        let n = write_info_frame(&h, &q, true, Some(&f), &mut out).unwrap();
        let back = InfoTag::parse(&out[..n]).unwrap();
        assert_eq!((back.frames, back.bytes), (Some(41), Some(192 + 41 * 96)));
    }
}
