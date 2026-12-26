//! Whole-file analysis for cutting and progress display (task D-10, DECISIONS D-0076).
//!
//! [`analyze_stream`] walks a complete in-memory stream once with [`FrameIter`] and returns
//! everything [`crate::cut::plan_cut`] and [`crate::info::write_info_frame`] need: the audio
//! frame list, the tag frame, the template header and whether the stream is VBR.
//!
//! [`estimate_total_samples`] guesses the length of a tagless CBR stream from its byte
//! length (for a progress bar before the whole file is read); [`total_samples`] prefers the
//! tag's frame count when there is one.
//!
//! Length convention (DECISIONS D-0027): `N` audio frames (tag frame excluded) of `spf`
//! samples give `N * spf - enc_delay - max(enc_padding, 529)` gapless samples when the tag
//! has a LAME extension, otherwise `N * spf` (no trimming), as the stream decoder outputs.
//!
//! Tag frame (DECISIONS D-0082): a first frame with a `Xing`/`Info` or `VBRI` marker
//! ([`crate::sync::is_info_tag`]) is the tag frame and never audio, even when its fields do
//! not parse (then [`StreamInfo::tag`] is `None`), as ffmpeg does. A marker in any later
//! frame is not looked at.

#[cfg(any(feature = "alloc", test))]
use alloc::vec::Vec;

#[cfg(any(feature = "alloc", test))]
use crate::cut::FrameSummary;
use crate::cut::DECODER_DELAY;
use crate::header::FrameHeader;
#[cfg(any(feature = "alloc", test))]
use crate::info::InfoKind;
use crate::info::InfoTag;
#[cfg(any(feature = "alloc", test))]
use crate::sync::FrameIter;

/// Result of [`analyze_stream`] (`alloc` feature).
#[cfg(any(feature = "alloc", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamInfo {
    /// The audio frames in order (the tag frame excluded), ready for
    /// [`crate::cut::plan_cut`].
    pub frames: Vec<FrameSummary>,
    /// The Xing/Info/VBRI tag, when the **first** frame is a tag frame that parses
    /// (the same rule as the stream decoder).
    pub tag: Option<InfoTag>,
    /// Header of the first audio frame: the template for
    /// [`crate::info::write_info_frame`] and the source of `spf`
    /// ([`FrameHeader::samples_per_frame`]).
    pub template: FrameHeader,
    /// `true` when the bitrate index changes between audio frames or the tag is a `"Xing"`
    /// (VBR) tag. Pass it to [`crate::info::write_info_frame`].
    pub vbr: bool,
    /// `true` when some audio frame differs from the template in MPEG version, sample rate
    /// or channel count ([`FrameHeader::is_compatible_with`]). Such a stream is not one
    /// timeline (the decoder starts a new segment on a version or sample-rate change,
    /// DECISIONS D-0050 ④); cutting it with one `spf` is not meaningful.
    pub mixed_format: bool,
}

#[cfg(any(feature = "alloc", test))]
impl StreamInfo {
    /// Samples per frame of the template (1152 or 576).
    pub const fn samples_per_frame(&self) -> u16 {
        self.template.samples_per_frame()
    }

    /// Gapless length in samples per channel from the counted frames (exact, not an
    /// estimate; see the module docs for the convention).
    pub fn total_samples(&self) -> u64 {
        let n = u64::try_from(self.frames.len()).unwrap_or(u64::MAX);
        gapless_len(n, self.samples_per_frame(), self.tag.as_ref())
    }
}

/// `n` audio frames of `spf` samples, trimmed by the tag's LAME extension (D-0027).
fn gapless_len(n: u64, spf: u16, tag: Option<&InfoTag>) -> u64 {
    let raw = n.saturating_mul(u64::from(spf));
    match tag.and_then(|t| t.lame) {
        Some(l) => {
            raw.saturating_sub(u64::from(l.enc_delay) + u64::from(l.enc_padding).max(DECODER_DELAY))
        }
        None => raw,
    }
}

/// Analyse a complete stream (tags and junk are skipped as by [`FrameIter`]). Returns
/// `None` when it holds no Layer III audio frame. Never panics; `no_std` + `alloc`
/// (`alloc` feature).
#[cfg(any(feature = "alloc", test))]
pub fn analyze_stream(bytes: &[u8]) -> Option<StreamInfo> {
    let mut iter = FrameIter::new(bytes).peekable();
    let first = iter.peek()?;
    // D-0082: a marked first frame is the tag frame even when its fields do not parse
    // (the tag value is then `None`); it never counts as audio. As ffmpeg does.
    let tag = if first.is_info_tag() {
        let t = InfoTag::parse_with_header(first.bytes, &first.header).ok();
        iter.next();
        t
    } else {
        None
    };
    let mut frames = Vec::new();
    let mut template: Option<FrameHeader> = None;
    let mut vbr = matches!(
        tag,
        Some(InfoTag {
            kind: InfoKind::Xing,
            ..
        })
    );
    let mut mixed_format = false;
    for f in iter {
        match template {
            None => template = Some(f.header),
            Some(t) => {
                vbr |= f.header.bitrate_index != t.bitrate_index;
                mixed_format |= !f.header.is_compatible_with(&t);
            }
        }
        frames.push(FrameSummary::from(&f));
    }
    Some(StreamInfo {
        frames,
        tag,
        template: template?,
        vbr,
        mixed_format,
    })
}

/// Estimated gapless length, in samples per channel, of a stream **without** a usable tag,
/// assuming CBR: every byte between the tags is audio at `first_header`'s bitrate.
/// **This is an estimate** (a VBR stream without a tag, junk or a truncated last frame make
/// it wrong); use it for progress display only. With a tag use [`total_samples`].
///
/// - `first_header`: header of the first audio frame.
/// - `stream_len_bytes`: length of the whole input.
/// - `tags_len`: bytes that are not audio frames (`ID3v2` in front, `ID3v1`/`APEv2` at the
///   end, a tag frame without a frame count, …).
///
/// Frames: `N = round(audio_bytes * 8 * sample_rate / (bitrate * spf))` (the average CBR
/// frame is `spf / 8 * bitrate / sample_rate` bytes, ISO/IEC 11172-3 §2.4.3.1, padding
/// included); result `N * spf` (no LAME trimming without a tag). `None` for free format
/// or when the count does not fit `u64`.
pub fn estimate_total_samples(
    first_header: &FrameHeader,
    stream_len_bytes: u64,
    tags_len: u64,
) -> Option<u64> {
    let kbps = u128::from(first_header.bitrate_kbps()?);
    let spf = u128::from(first_header.samples_per_frame());
    let audio = u128::from(stream_len_bytes.saturating_sub(tags_len));
    let num = audio * 8 * u128::from(first_header.sample_rate_hz());
    let den = kbps * 1000 * spf;
    let n = (num + den / 2) / den;
    u64::try_from(n * spf).ok()
}

/// A stream length and whether it was estimated (see [`total_samples`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TotalSamples {
    /// Gapless samples per channel.
    pub samples: u64,
    /// `true`: [`estimate_total_samples`] (CBR assumption); `false`: from the tag's frame
    /// count.
    pub estimated: bool,
}

/// Stream length for progress display: from the tag's frame count when `tag` has one
/// (trimmed by its LAME extension, D-0027), otherwise [`estimate_total_samples`]. The tag's
/// frame count is taken to count audio frames only (the tag frame excluded), as LAME writes
/// it and [`crate::info::write_info_frame`] does. `None` when there is no frame count and
/// the stream is free format.
pub fn total_samples(
    tag: Option<&InfoTag>,
    first_header: &FrameHeader,
    stream_len_bytes: u64,
    tags_len: u64,
) -> Option<TotalSamples> {
    if let Some(n) = tag.and_then(|t| t.frames) {
        return Some(TotalSamples {
            samples: gapless_len(u64::from(n), first_header.samples_per_frame(), tag),
            estimated: false,
        });
    }
    Some(TotalSamples {
        samples: estimate_total_samples(first_header, stream_len_bytes, tags_len)?,
        estimated: true,
    })
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::cut::{plan_cut, CutPlan};
    use crate::info::write_info_frame;
    use alloc::vec;

    const H128: u32 = 0xFFFB_9064; // MPEG-1 128 kbps 44.1 kHz joint stereo, 417 bytes
    const H128_PAD: u32 = 0xFFFB_9264; // same with the padding bit, 418 bytes
    const H160: u32 = 0xFFFB_A064; // MPEG-1 160 kbps 44.1 kHz, 522 bytes
    const H48K: u32 = 0xFFFB_9464; // MPEG-1 128 kbps 48 kHz, 384 bytes
    const H_LSF: u32 = 0xFFF3_80C4; // MPEG-2 64 kbps 22.05 kHz mono, 208 bytes
    const HFREE: u32 = 0xFFFB_0064;

    fn hdr(w: u32) -> FrameHeader {
        FrameHeader::parse(w).unwrap()
    }

    /// One frame of the header's length with `main_data_begin = mdb` (MPEG-1 side info).
    fn frame(w: u32, mdb: u16) -> Vec<u8> {
        let len = hdr(w).frame_len().unwrap();
        let mut f = vec![0u8; len];
        f[..4].copy_from_slice(&w.to_be_bytes());
        f[4] = (mdb >> 1) as u8;
        f[5] = ((mdb & 1) << 7) as u8;
        f
    }

    fn id3v2(body: usize) -> Vec<u8> {
        let mut v = b"ID3\x04\x00\x00".to_vec();
        let s = body as u32;
        v.extend([
            (s >> 21) as u8 & 0x7F,
            (s >> 14) as u8 & 0x7F,
            (s >> 7) as u8 & 0x7F,
            s as u8 & 0x7F,
        ]);
        v.resize(10 + body, 0);
        v
    }

    /// A LAME Info tag frame for `n` 417-byte frames, written by our own writer.
    fn info_frame(n: u32, delay: u16, padding: u16, vbr: bool) -> Vec<u8> {
        let plan = CutPlan {
            first_frame: 0,
            last_frame: n - 1,
            byte_start: 0,
            byte_end: u64::from(n) * 417,
            frame_count: n,
            byte_count: n * 417,
            enc_delay: delay,
            enc_padding: padding,
            exact: true,
            start_error: 0,
            unclean_lead: 0,
            single_frame_span: false,
            src_lame: None,
            carrier: None,
        };
        let mut out = vec![0u8; 2000];
        let len = write_info_frame(&hdr(H128), &plan, vbr, None, &mut out).unwrap();
        out.truncate(len);
        out
    }

    #[test]
    fn hand_made_cbr_with_id3_and_info_tag() {
        // ID3v2 (110 bytes) + Info tag + 4 frames (mdb 0, 5, 300, 0) + ID3v1.
        let mut buf = id3v2(100);
        let tag_at = buf.len();
        buf.extend(info_frame(4, 576, 1000, false));
        let audio_at = buf.len();
        for mdb in [0, 5, 300, 0] {
            buf.extend(frame(H128, mdb));
        }
        let mut v1 = b"TAG".to_vec();
        v1.resize(128, 0);
        buf.extend(v1);
        let s = analyze_stream(&buf).unwrap();
        assert_eq!(tag_at, 110);
        assert_eq!(s.tag.unwrap().kind, InfoKind::Info);
        assert_eq!(s.tag.unwrap().frames, Some(4));
        assert_eq!(s.template, hdr(H128));
        assert!(!s.vbr && !s.mixed_format);
        assert_eq!(s.frames.len(), 4);
        for (i, mdb) in [0u16, 5, 300, 0].into_iter().enumerate() {
            assert_eq!(
                s.frames[i],
                FrameSummary {
                    offset: (audio_at + 417 * i) as u64,
                    len: 417,
                    main_data_offset: 36,
                    main_data_begin: mdb,
                }
            );
        }
        // 4 * 1152 - 576 - 1000 = 3032.
        assert_eq!(s.total_samples(), 3032);
        assert_eq!(s.samples_per_frame(), 1152);
        // The result plugs straight into plan_cut.
        let p = plan_cut(&s.frames, s.samples_per_frame(), s.tag.as_ref(), 100..200).unwrap();
        assert_eq!(p.byte_start, audio_at as u64);
    }

    const H32: u32 = 0xFFFB_1064; // MPEG-1 32 kbps 44.1 kHz joint stereo, 104 bytes
    const H_LSF16: u32 = 0xFFF3_20C4; // MPEG-2 16 kbps 22.05 kHz mono, 52 bytes

    /// T-14 ① repro (D-0082): a 104-byte `Info` frame whose flags announce frames, bytes,
    /// TOC and quality — the 100-byte TOC runs past the frame end, so the tag does not parse.
    fn unparsable_info_frame() -> Vec<u8> {
        let mut t = frame(H32, 0);
        t[36..40].copy_from_slice(b"Info");
        t[40..44].copy_from_slice(&0x0Fu32.to_be_bytes());
        t[44..48].copy_from_slice(&43u32.to_be_bytes());
        t[48..52].copy_from_slice(&4500u32.to_be_bytes());
        for (i, b) in t[52..].iter_mut().enumerate() {
            *b = (i * 2) as u8;
        }
        t
    }

    #[test]
    fn unparsable_tag_frame_is_not_audio() {
        let tag = unparsable_info_frame();
        assert_eq!(
            InfoTag::parse(&tag),
            Err(crate::info::InfoTagError::Truncated)
        );
        let mut buf = tag;
        for _ in 0..40 {
            buf.extend(frame(H32, 0));
        }
        let s = analyze_stream(&buf).unwrap();
        assert!(s.tag.is_none());
        assert_eq!(s.frames.len(), 40);
        assert_eq!(s.frames[0].offset, 104);
        assert_eq!(s.total_samples(), 46_080);
        assert!(!s.vbr && !s.mixed_format);
        let p = plan_cut(&s.frames, 1152, s.tag.as_ref(), 0..46_080).unwrap();
        assert_eq!((p.byte_start, p.frame_count), (104, 40));

        // A `Xing` frame cut right after its flags, and a `VBRI` frame shorter than the
        // 26-byte VBRI header (MPEG-2 52-byte frame): tag frames too.
        let mut x = frame(H32, 0);
        x[36..40].copy_from_slice(b"Xing");
        x[40..44].copy_from_slice(&0x0Fu32.to_be_bytes());
        x[44..].fill(0xFF);
        x[52..].fill(0); // frames = bytes = 0xFFFF_FFFF, TOC truncated
        let mut v = frame(H_LSF16, 0);
        v[36..40].copy_from_slice(b"VBRI");
        for (t, w, n) in [(x, H32, 104), (v, H_LSF16, 52)] {
            assert!(InfoTag::parse(&t).is_err());
            let mut buf = t;
            for _ in 0..3 {
                buf.extend(frame(w, 0));
            }
            let s = analyze_stream(&buf).unwrap();
            assert!(s.tag.is_none());
            assert_eq!(s.frames.len(), 3);
            assert_eq!(s.frames[0].offset, n);
        }
        // The same frame alone holds no audio; behind an audio frame it is audio (only the
        // first frame is checked for a marker).
        assert!(analyze_stream(&unparsable_info_frame()).is_none());
        let mut buf = frame(H32, 0);
        buf.extend(unparsable_info_frame());
        assert_eq!(analyze_stream(&buf).unwrap().frames.len(), 2);
    }

    #[test]
    fn vbr_mixed_and_untagged() {
        // No tag, bitrate changes (128 -> 160) => vbr; same format => not mixed.
        let mut buf = frame(H128, 0);
        buf.extend(frame(H160, 0));
        buf.extend(frame(H128_PAD, 0));
        let s = analyze_stream(&buf).unwrap();
        assert!(s.tag.is_none());
        assert!(s.vbr && !s.mixed_format);
        assert_eq!(
            s.frames.iter().map(|f| f.len).collect::<Vec<_>>(),
            [417, 522, 418]
        );
        assert_eq!(s.total_samples(), 3 * 1152); // no LAME tag: no trimming
                                                 // The padding bit alone does not make a stream VBR.
        let mut buf = frame(H128, 0);
        buf.extend(frame(H128_PAD, 0));
        buf.extend(frame(H128, 0));
        assert!(!analyze_stream(&buf).unwrap().vbr);
        // A Xing (VBR) tag makes it VBR even with constant frames.
        let mut buf = info_frame(2, 576, 1000, true);
        buf.extend(frame(H128, 0));
        buf.extend(frame(H128, 0));
        let s = analyze_stream(&buf).unwrap();
        assert_eq!(s.tag.unwrap().kind, InfoKind::Xing);
        assert!(s.vbr);
        // 48 kHz frames after 44.1 kHz ones => mixed.
        let mut buf = frame(H128, 0);
        buf.extend(frame(H128, 0));
        buf.extend(frame(H48K, 0));
        buf.extend(frame(H48K, 0));
        let s = analyze_stream(&buf).unwrap();
        assert!(s.mixed_format);
        assert_eq!(s.template, hdr(H128));
        // No audio at all.
        assert!(analyze_stream(&[]).is_none());
        assert!(analyze_stream(&[0u8; 1000]).is_none());
        assert!(analyze_stream(&info_frame(2, 0, 0, false)).is_none());
    }

    #[test]
    fn estimate_cbr_length() {
        // 10 frames of 128 kbps 44.1 kHz with the usual padding pattern: the average frame is
        // 144 * 128000 / 44100 = 417.959 bytes; 10 frames ≈ 4180 bytes.
        // N = round(4180 * 8 * 44100 / (128000 * 1152)) = round(10.001) = 10.
        assert_eq!(
            estimate_total_samples(&hdr(H128), 4180 + 300, 300),
            Some(11_520)
        );
        // Unpadded frames (417 bytes each, 0.23 % short) still round to the right count for
        // short streams: 100 frames = 41700 bytes => 99.77 => 100.
        assert_eq!(estimate_total_samples(&hdr(H128), 41_700, 0), Some(115_200));
        // LSF: 72 * 64000 / 22050 = 208.98 bytes per frame, 576 samples.
        // 1000 frames ≈ 208980 bytes => N = round(208980 * 8 * 22050 / (64000 * 576)) = 1000.
        assert_eq!(
            estimate_total_samples(&hdr(H_LSF), 208_980, 0),
            Some(576_000)
        );
        // Free format: no bitrate, no estimate. Tags longer than the stream: 0.
        assert_eq!(estimate_total_samples(&hdr(HFREE), 10_000, 0), None);
        assert_eq!(estimate_total_samples(&hdr(H128), 100, 500), Some(0));
        // A sample count beyond u64 (≈ 2.8 samples per byte here): None, no panic.
        assert_eq!(estimate_total_samples(&hdr(H128), u64::MAX, 0), None);
    }

    #[test]
    fn total_prefers_tag() {
        let t = InfoTag::parse(&info_frame(100, 576, 1000, false)).unwrap();
        // Tag: 100 * 1152 - 576 - 1000 = 113624, whatever the byte length says.
        assert_eq!(
            total_samples(Some(&t), &hdr(H128), 1, 0),
            Some(TotalSamples {
                samples: 113_624,
                estimated: false
            })
        );
        // Tag without a frame count => estimate.
        let mut t2 = t;
        t2.frames = None;
        assert_eq!(
            total_samples(Some(&t2), &hdr(H128), 41_700, 0),
            Some(TotalSamples {
                samples: 115_200,
                estimated: true
            })
        );
        assert_eq!(
            total_samples(None, &hdr(H128), 41_700, 0).map(|t| t.estimated),
            Some(true)
        );
        assert_eq!(total_samples(None, &hdr(HFREE), 41_700, 0), None);
        // Frame count without LAME extension: no trimming.
        t2.frames = Some(10);
        t2.lame = None;
        assert_eq!(
            total_samples(Some(&t2), &hdr(H_LSF), 0, 0).unwrap().samples,
            5760
        );
    }
}
