//! Hand-built streams for the stream API (task D-09): one test per row of the
//! concealment table (design 07 §5), segments, trimming, split independence, pull and seek.
#![allow(
    clippy::float_cmp,
    clippy::cast_possible_truncation,
    clippy::single_match_else
)]

extern crate std;

use alloc::vec;
use alloc::vec::Vec;

use sori_mp3_core::cut::CutPlan;
use sori_mp3_core::{write_info_frame, FrameHeader};

use super::*;

/// MPEG-1 Layer III 128 kbps 44.1 kHz: mono / joint stereo (M/S on) / mono with CRC.
const MONO: u32 = 0xFFFB_90C4;
const JOINT_MS: u32 = 0xFFFB_9064;
const MONO_CRC: u32 = 0xFFFA_90C4;
/// MPEG-2 64 kbps 22.05 kHz mono.
const LSF_MONO: u32 = 0xFFF3_80C4;
/// MPEG-2.5 16 kbps 8 kHz mono.
const M25_8K_MONO: u32 = 0xFFE3_28C4;
/// MPEG-1 Layer II 128 kbps 44.1 kHz mono (not decoded: junk to the synchroniser).
const LAYER2: u32 = 0xFFFD_90C4;

/// MSB-first bit writer.
struct Bits {
    bytes: Vec<u8>,
    bit: usize,
}

impl Bits {
    fn new(len: usize) -> Self {
        Self {
            bytes: vec![0; len],
            bit: 0,
        }
    }
    fn put(&mut self, n: u32, v: u32) {
        for i in (0..n).rev() {
            if (v >> i) & 1 == 1 {
                self.bytes[self.bit / 8] |= 0x80 >> (self.bit % 8);
            }
            self.bit += 1;
        }
    }
}

/// One granule/channel of side info.
#[derive(Clone, Copy, Default)]
struct Gc {
    part23: u32,
    big_values: u32,
    global_gain: u32,
    table0: u32,
    /// `Some((block_type, mixed))` for window switching.
    ws: Option<(u32, u32)>,
}

impl Gc {
    const SILENT: Self = Self {
        part23: 0,
        big_values: 0,
        global_gain: 0,
        table0: 0,
        ws: None,
    };
    /// `is[0] = 1` at gain 1 (table 1, code `01`, sign 0): 3 bits of main data.
    const IMPULSE: Self = Self {
        part23: 3,
        big_values: 1,
        global_gain: 210,
        table0: 1,
        ws: None,
    };
}

fn put_gc(b: &mut Bits, g: &Gc, lsf: bool) {
    b.put(12, g.part23);
    b.put(9, g.big_values);
    b.put(8, g.global_gain);
    b.put(if lsf { 9 } else { 4 }, 0); // scalefac_compress
    match g.ws {
        Some((bt, mixed)) => {
            b.put(1, 1);
            b.put(2, bt);
            b.put(1, mixed);
            b.put(5, g.table0);
            b.put(5, 0);
            b.put(9, 0); // subblock_gain
        }
        None => {
            b.put(1, 0);
            b.put(5, g.table0);
            b.put(5, 0);
            b.put(5, 0);
            b.put(4, 0); // region0_count
            b.put(3, 0); // region1_count
        }
    }
    if !lsf {
        b.put(1, 0); // preflag
    }
    b.put(1, 0); // scalefac_scale
    b.put(1, 0); // count1table_select
}

/// A frame with header `word`, `main_data_begin` `mdb`, side info `gcs[gr][ch]` and the
/// given main-data bits right after the side info. A CRC-protected header gets the right
/// check word.
fn frame(word: u32, mdb: u32, gcs: &[&[Gc]], main: &[(u32, u32)]) -> Vec<u8> {
    let h = FrameHeader::parse(word).unwrap();
    let lsf = h.version.is_lsf();
    let nch = usize::from(h.channels());
    let mut b = Bits::new(h.frame_len().unwrap());
    b.put(32, word);
    if h.crc_protected {
        b.put(16, 0);
    }
    b.put(if lsf { 8 } else { 9 }, mdb);
    b.put(
        match (lsf, nch) {
            (false, 1) => 5,
            (false, _) => 3,
            (true, 1) => 1,
            (true, _) => 2,
        },
        0,
    );
    if !lsf {
        b.put(4 * nch as u32, 0); // scfsi
    }
    for gr in gcs {
        for g in gr.iter().take(nch) {
            put_gc(&mut b, g, lsf);
        }
    }
    assert_eq!(b.bit, h.main_data_offset() * 8);
    for &(n, v) in main {
        b.put(n, v);
    }
    let mut f = b.bytes;
    if let Some(crc) = sori_mp3_core::crc::layer3_frame_crc(&h, &f) {
        if h.crc_protected {
            f[4..6].copy_from_slice(&crc.to_be_bytes());
        }
    }
    f
}

const IMPULSE_BITS: &[(u32, u32)] = &[(2, 0b01), (1, 0)];

fn impulse(word: u32) -> Vec<u8> {
    frame(word, 0, &[&[Gc::IMPULSE], &[Gc::SILENT]], IMPULSE_BITS)
}

fn silent(word: u32) -> Vec<u8> {
    let h = FrameHeader::parse(word).unwrap();
    let ngr = usize::from(h.granules());
    let rows: Vec<&[Gc]> = (0..ngr).map(|_| &[Gc::SILENT, Gc::SILENT][..]).collect();
    frame(word, 0, &rows, &[])
}

const RAW: DecoderOptions = DecoderOptions {
    trim: Trim::Raw,
    output_channels: None,
};

/// Every event of `data` pushed in pieces of `chunk` bytes, PCM concatenated.
#[derive(Debug, Default, PartialEq)]
struct Run {
    formats: Vec<StreamFormat>,
    tags: usize,
    pcm: Vec<f32>,
    /// `(frames, first_sample, source_frame, byte_offset, flags)` per PCM event.
    batches: Vec<(usize, u64, u64, u64, FrameFlags)>,
    end: Option<(u64, u64)>,
}

fn drain(dec: &mut Decoder, run: &mut Run) {
    while let Some(ev) = dec.next_event() {
        match ev {
            Event::Format(f) => run.formats.push(f),
            Event::Tag(_) => run.tags += 1,
            Event::Pcm(a) => {
                assert_eq!(a.pcm.len(), a.frames * usize::from(a.channels));
                assert!(a.frames > 0);
                run.pcm.extend_from_slice(a.pcm);
                run.batches.push((
                    a.frames,
                    a.first_sample,
                    a.source_frame,
                    a.byte_offset,
                    a.flags,
                ));
            }
            Event::End {
                audio_frames,
                junk_bytes,
            } => {
                assert!(run.end.is_none(), "End twice");
                run.end = Some((audio_frames, junk_bytes));
            }
        }
    }
}

fn run_chunks(data: &[u8], opts: DecoderOptions, chunk: usize) -> Run {
    let mut dec = Decoder::new(opts);
    let mut run = Run::default();
    for piece in data.chunks(chunk.max(1)) {
        dec.push(piece).unwrap();
        drain(&mut dec, &mut run);
    }
    dec.finish();
    drain(&mut dec, &mut run);
    assert!(dec.next_event().is_none());
    run
}

fn run(data: &[u8], opts: DecoderOptions) -> Run {
    let whole = run_chunks(data, opts, data.len());
    for chunk in [1, 7, 417] {
        let r = run_chunks(data, opts, chunk);
        assert_eq!(r.formats, whole.formats, "chunk {chunk}");
        assert_eq!(r.end, whole.end, "chunk {chunk}");
        assert!(
            r.pcm
                .iter()
                .zip(&whole.pcm)
                .all(|(a, b)| a.to_bits() == b.to_bits())
                && r.pcm.len() == whole.pcm.len(),
            "chunk {chunk}"
        );
    }
    whole
}

fn flags_of(r: &Run) -> Vec<FrameFlags> {
    r.batches.iter().map(|b| b.4).collect()
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

// ---- concealment table (design 07 §5), one test per row ----

#[test]
fn row_lost_sync_resets_reservoir_keeps_overlap() {
    // Frame 1 takes its (empty) main data 50 bytes back, inside frame 0's unused slots.
    let f0 = impulse(MONO);
    let f1 = frame(MONO, 50, &[&[Gc::SILENT], &[Gc::SILENT]], &[]);
    let clean = run(&cat(&[&f0, &f1]), RAW);
    assert_eq!(flags_of(&clean), [FrameFlags::default(); 2]);
    // The frame before the junk is only accepted once the synchroniser is locked (a
    // first frame needs the next header as look-ahead), so a silent frame leads.
    let junk = [0x12u8, 0x00, 0x55];
    let lead = silent(MONO);
    let clean = run(&cat(&[&lead, &f0, &f1]), RAW);
    let gap = run(&cat(&[&lead, &f0, &junk, &f1]), RAW);
    let fl = flags_of(&gap);
    assert_eq!(fl[..2], [FrameFlags::default(); 2]);
    assert!(fl[2].after_gap && fl[2].main_data_missing && fl[2].concealed && fl[2].unclean);
    assert_eq!(gap.end, Some((3, 3)));
    // Samples kept; frame 2 is silent either way, so the impulse tail (overlap and V
    // kept, D-0050 ③) gives the same PCM.
    assert_eq!(gap.pcm.len(), 3 * 1152);
    assert_eq!(gap.pcm, clean.pcm);
    assert!(gap.pcm[2 * 1152..].iter().any(|&v| v != 0.0));
}

#[test]
fn row_tag_between_frames_is_not_a_gap() {
    // An ID3v2 tag (10-byte header, empty body) between two frames: skipped, no gap.
    let f0 = impulse(MONO);
    let f1 = frame(MONO, 50, &[&[Gc::SILENT], &[Gc::SILENT]], &[]);
    let id3 = [b'I', b'D', b'3', 4, 0, 0, 0, 0, 0, 0];
    let r = run(&cat(&[&f0, &id3, &f1]), RAW);
    assert_eq!(flags_of(&r), [FrameFlags::default(); 2]);
    assert_eq!(r.end, Some((2, 0)));
}

#[test]
fn row_crc_mismatch_decodes_normally() {
    let good = impulse(MONO_CRC);
    let mut bad = good.clone();
    bad[5] ^= 1;
    let a = run(&cat(&[&good, &silent(MONO_CRC)]), RAW);
    let b = run(&cat(&[&bad, &silent(MONO_CRC)]), RAW);
    assert_eq!(flags_of(&a), [FrameFlags::default(); 2]);
    let fb = flags_of(&b);
    assert!(fb[0].crc_failed && !fb[0].concealed);
    assert!(!fb[1].crc_failed);
    assert_eq!(a.pcm, b.pcm);
    // Same samples as the unprotected stream.
    let u = run(&cat(&[&impulse(MONO), &silent(MONO)]), RAW);
    assert_eq!(u.pcm, a.pcm);
}

#[test]
fn row_side_info_rejected_is_silence() {
    // window_switching_flag = 1 with block_type 0 is forbidden (SideInfoError).
    let bad_gc = Gc {
        ws: Some((0, 0)),
        ..Gc::SILENT
    };
    let f1 = frame(MONO, 0, &[&[bad_gc], &[Gc::SILENT]], &[]);
    let r = run(&cat(&[&impulse(MONO), &f1]), RAW);
    let fl = flags_of(&r);
    assert!(fl[1].side_info_rejected && fl[1].concealed && !fl[1].main_data_missing);
    let s = run(&cat(&[&impulse(MONO), &silent(MONO)]), RAW);
    assert_eq!(r.pcm.len(), 2 * 1152);
    assert_eq!(r.pcm, s.pcm);
}

#[test]
fn row_reservoir_skipped_is_silence() {
    // main_data_begin 100 in the first frame: nothing to reach back to.
    let f0 = frame(MONO, 100, &[&[Gc::IMPULSE], &[Gc::SILENT]], &[]);
    let r = run(&cat(&[&f0, &silent(MONO)]), RAW);
    let fl = flags_of(&r);
    assert!(fl[0].main_data_missing && fl[0].concealed);
    assert!(!fl[0].unclean, "stream start is the reference decode");
    assert_eq!(fl[1], FrameFlags::default());
    assert_eq!(r.pcm.len(), 2 * 1152);
    assert!(r.pcm.iter().all(|&v| v == 0.0));
}

#[test]
fn row_reservoir_overrun_is_silence() {
    // part2_3_length 4000 bits > 396 bytes of main data in the frame.
    let g = Gc {
        part23: 4000,
        ..Gc::SILENT
    };
    let r = run(&frame(MONO, 0, &[&[g], &[Gc::SILENT]], &[]), RAW);
    let fl = flags_of(&r);
    assert!(fl[0].main_data_missing && fl[0].concealed);
    assert_eq!(r.pcm.len(), 1152);
    assert!(r.pcm.iter().all(|&v| v == 0.0));
}

#[test]
fn row_corrupt_granule_only_that_granule() {
    // Granule 1: its first table-1 pair reads `000` = (1, 1) + 2 sign bits from the zero
    // bits after granule 0, past its part2_3_length of 1.
    let g = Gc {
        part23: 1,
        big_values: 2,
        global_gain: 210,
        table0: 1,
        ws: None,
    };
    let f = frame(MONO, 0, &[&[Gc::IMPULSE], &[g]], IMPULSE_BITS);
    let r = run(&f, RAW);
    let fl = flags_of(&r);
    assert_eq!(fl[0].corrupt_granules, 0b0100); // gr 1, ch 0
    assert!(fl[0].concealed && !fl[0].main_data_missing);
    // Granule 0 still decodes: same first granule as the plain impulse frame.
    let ok = run(&impulse(MONO), RAW);
    assert_eq!(r.pcm[..576], ok.pcm[..576]);
}

#[test]
fn row_mpeg25_8k_mixed_block_is_unsupported_silence() {
    let g = Gc {
        ws: Some((2, 1)),
        ..Gc::SILENT
    };
    let f = frame(M25_8K_MONO, 0, &[&[g]], &[]);
    let r = run(&cat(&[&f, &silent(M25_8K_MONO)]), RAW);
    let fl = flags_of(&r);
    assert_eq!(fl[0].corrupt_granules, 0b0001);
    assert_eq!(fl[1].corrupt_granules, 0);
    assert_eq!(r.formats[0].samples_per_frame, 576);
    assert_eq!(r.pcm.len(), 2 * 576);
}

#[test]
fn row_joint_stereo_block_mismatch_is_flagged() {
    let short = Gc {
        ws: Some((2, 0)),
        ..Gc::SILENT
    };
    let f = frame(JOINT_MS, 0, &[&[Gc::SILENT, short], &[Gc::SILENT; 2]], &[]);
    let r = run(&f, RAW);
    let fl = flags_of(&r);
    assert!(fl[0].stereo_mismatch && !fl[0].concealed);
    assert_eq!(r.pcm.len(), 2 * 1152);
}

#[test]
fn row_format_change_starts_a_segment() {
    let data = cat(&[
        &impulse(MONO),
        &silent(MONO),
        &silent(LSF_MONO),
        &silent(LSF_MONO),
    ]);
    let r = run(&data, RAW);
    assert_eq!(r.formats.len(), 2);
    assert_eq!(
        (r.formats[0].sample_rate, r.formats[0].samples_per_frame),
        (44_100, 1152)
    );
    assert_eq!(
        (
            r.formats[1].version,
            r.formats[1].sample_rate,
            r.formats[1].samples_per_frame
        ),
        (Version::Mpeg2, 22_050, 576)
    );
    assert_eq!(r.pcm.len(), 2 * 1152 + 2 * 576);
    // Full reset: the new segment starts at sample 0, frame 0, from zero state.
    let b = &r.batches;
    assert_eq!((b[2].1, b[2].2), (0, 0));
    assert!(r.pcm[2 * 1152..].iter().all(|&v| v == 0.0));
    assert_eq!(r.end, Some((4, 0)));
}

#[test]
fn row_channel_change_is_mapped() {
    let st = silent(JOINT_MS);
    let data = cat(&[&impulse(MONO), &silent(MONO), &st, &st]);
    let r = run(&data, RAW);
    assert_eq!(r.formats.len(), 1);
    assert_eq!(r.formats[0].channels, 1);
    let fl = flags_of(&r);
    assert_eq!(
        fl.iter().map(|f| f.channel_mapped).collect::<Vec<_>>(),
        [false, false, true, true]
    );
    assert_eq!(r.pcm.len(), 4 * 1152);
    // Forced stereo output: the mono frames are mapped (channel 0 duplicated).
    let s = run(
        &data,
        DecoderOptions {
            trim: Trim::Raw,
            output_channels: Some(2),
        },
    );
    assert_eq!(s.formats[0].channels, 2);
    let fs = flags_of(&s);
    assert_eq!(
        fs.iter().map(|f| f.channel_mapped).collect::<Vec<_>>(),
        [true, true, false, false]
    );
    assert_eq!(s.pcm.len(), 2 * 4 * 1152);
    for (i, pair) in s.pcm[..2 * 1152].chunks_exact(2).enumerate() {
        assert_eq!(pair[0], pair[1]);
        assert_eq!(pair[0], r.pcm[i]);
    }
}

#[test]
fn row_layer2_frame_is_junk_and_a_gap() {
    let mut l2 = vec![0u8; 417];
    l2[..4].copy_from_slice(&LAYER2.to_be_bytes());
    let data = cat(&[&silent(MONO), &impulse(MONO), &l2, &silent(MONO)]);
    let r = run(&data, RAW);
    let fl = flags_of(&r);
    assert!(!fl[1].after_gap && fl[2].after_gap);
    assert_eq!(r.end, Some((3, 417)));
    assert_eq!(r.pcm.len(), 3 * 1152);
}

#[test]
fn row_no_audio_at_all_ends_with_zero_frames() {
    let mut l2 = vec![0u8; 3 * 417];
    for k in 0..3 {
        l2[417 * k..417 * k + 4].copy_from_slice(&LAYER2.to_be_bytes());
    }
    let r = run(&l2, DecoderOptions::default());
    assert!(r.formats.is_empty() && r.pcm.is_empty());
    assert_eq!(r.end, Some((0, 3 * 417)));
    let e = run(&[], DecoderOptions::default());
    assert_eq!(e.end, Some((0, 0)));
}

// ---- trimming, tags, pull, misuse ----

/// Info + LAME tag frame for `n` audio frames with the given delay and padding.
fn tag_frame(n: u32, delay: u16, padding: u16) -> Vec<u8> {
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
    let h = FrameHeader::parse(MONO).unwrap();
    let mut out = vec![0u8; 2000];
    let len = write_info_frame(&h, &plan, false, None, &mut out).unwrap();
    out.truncate(len);
    out
}

fn tagged_stream(n: u32, delay: u16, padding: u16) -> Vec<u8> {
    let mut data = tag_frame(n, delay, padding);
    for i in 0..n {
        data.extend(if i % 3 == 0 {
            impulse(MONO)
        } else {
            silent(MONO)
        });
    }
    data
}

#[test]
fn gapless_trim_follows_lame_delay_and_padding() {
    for (delay, padding) in [(576u16, 1000u16), (0, 0), (4000, 4095), (1105, 300)] {
        let data = tagged_stream(8, delay, padding);
        let raw = run(&data, RAW);
        assert_eq!(raw.tags, 1);
        assert_eq!(raw.pcm.len(), 8 * 1152);
        let g = run(&data, DecoderOptions::default());
        let d = usize::from(delay) + 529;
        let len = 8 * 1152 - usize::from(delay) - usize::from(padding).max(529);
        assert_eq!(g.pcm.len(), len, "delay {delay} padding {padding}");
        assert_eq!(g.pcm[..], raw.pcm[d..d + len]);
        // first_sample counts the gapless timeline without holes.
        let mut next = 0;
        for b in &g.batches {
            assert_eq!(b.1, next);
            next += b.0 as u64;
        }
        assert_eq!(g.end, Some((8, 0)));
    }
    // Without a LAME extension nothing is trimmed even in Gapless mode.
    let plain = cat(&[&impulse(MONO), &silent(MONO)]);
    assert_eq!(run(&plain, DecoderOptions::default()).pcm.len(), 2 * 1152);
}

#[test]
fn second_tag_in_a_segment_is_a_silent_audio_frame() {
    let a = tagged_stream(2, 576, 1000);
    let data = cat(&[&a, &a]);
    let r = run(&data, RAW);
    assert_eq!((r.tags, r.formats.len()), (1, 1));
    assert_eq!(r.end, Some((5, 0)));
    assert_eq!(r.pcm.len(), 5 * 1152);
}

/// MPEG-1 Layer III 32 kbps 44.1 kHz mono: 104-byte frames, side info ends at byte 21.
const CBR32_MONO: u32 = 0xFFFB_10C4;

/// T-14 ① repro (D-0082): an `Info` frame whose flags announce frames, bytes, TOC and
/// quality in a 104-byte mono frame — the TOC runs past the frame end, so the tag does not
/// parse.
fn unparsable_info_frame() -> Vec<u8> {
    let mut t = vec![0u8; 104];
    t[..4].copy_from_slice(&CBR32_MONO.to_be_bytes());
    t[21..25].copy_from_slice(b"Info");
    t[25..29].copy_from_slice(&0x0Fu32.to_be_bytes());
    t[29..33].copy_from_slice(&43u32.to_be_bytes());
    t[33..37].copy_from_slice(&4500u32.to_be_bytes());
    for (i, b) in t[37..].iter_mut().enumerate() {
        *b = (i * 2) as u8;
    }
    t
}

#[test]
fn unparsable_tag_frame_is_not_audio() {
    let tag = unparsable_info_frame();
    assert!(InfoTag::parse(&tag).is_err());
    let mut body = impulse(CBR32_MONO);
    for _ in 1..40 {
        body.extend(silent(CBR32_MONO));
    }
    let file = cat(&[&tag, &body]);
    for opts in [RAW, DecoderOptions::default()] {
        // `run` also checks chunk sizes 1, 7 and 417 against the whole input.
        let r = run(&file, opts);
        let plain = run(&body, opts);
        assert_eq!((r.tags, r.formats.len()), (0, 1));
        assert_eq!(r.end, Some((40, 0)));
        assert_eq!(r.pcm.len(), 46_080);
        // Same samples as without the tag frame; the timeline starts at the first audio
        // frame (byte offsets shifted by the 104 tag bytes).
        assert!(r
            .pcm
            .iter()
            .zip(&plain.pcm)
            .all(|(a, b)| a.to_bits() == b.to_bits()));
        assert_eq!(r.batches[0].1, 0);
        assert_eq!(r.batches[0].2, 0);
        assert_eq!(r.batches[0].3, 104);
        assert!(r.batches.iter().all(|b| b.4 == FrameFlags::default()));
    }
    let d = decode_all(&file, DecoderOptions::default());
    assert_eq!((d.audio_frames, d.pcm.len(), d.tag), (40, 46_080, None));
    let ds = crate::decode::decode_stream(&file);
    assert_eq!((ds.frames, ds.pcm.len(), ds.lame), (40, 46_080, None));
    // Alone it is no audio at all.
    let r = run(&tag, RAW);
    assert_eq!((r.end, r.pcm.len()), (Some((0, 0)), 0));
}

#[test]
fn unparsable_tag_frame_later_stays_audio() {
    // D-0082 covers the stream's first frame only. After an audio frame, or at the start
    // of a later segment (format change), the marked frame decodes as before: a silent
    // audio frame.
    let tag = unparsable_info_frame();
    let r = run(&cat(&[&silent(CBR32_MONO), &tag, &silent(CBR32_MONO)]), RAW);
    assert_eq!((r.tags, r.end), (0, Some((3, 0))));
    let r = run(
        &cat(&[
            &silent(LSF_MONO),
            &silent(LSF_MONO),
            &tag,
            &silent(CBR32_MONO),
        ]),
        RAW,
    );
    assert_eq!((r.tags, r.formats.len(), r.end), (0, 2, Some((4, 0))));
    assert_eq!(r.pcm.len(), 2 * 576 + 2 * 1152);
}

#[test]
fn pull_matches_push() {
    let data = tagged_stream(12, 576, 1000);
    for opts in [RAW, DecoderOptions::default()] {
        let push = run(&data, opts);
        let mut pull = PullDecoder::new(&data[..], opts);
        let mut pcm = Vec::new();
        let mut end = None;
        while let Some(ev) = pull.next_event().unwrap() {
            match ev {
                Event::Pcm(a) => pcm.extend_from_slice(a.pcm),
                Event::End {
                    audio_frames,
                    junk_bytes,
                } => end = Some((audio_frames, junk_bytes)),
                _ => {}
            }
        }
        assert_eq!(pcm, push.pcm);
        assert_eq!(end, push.end);
        assert!(pull.next_event().unwrap().is_none());
    }
}

#[test]
fn push_after_finish_is_the_only_error() {
    let mut dec = Decoder::default();
    dec.push(&impulse(MONO)).unwrap();
    dec.finish();
    assert_eq!(dec.push(&[1]), Err(DecodeError::PushAfterFinish));
    assert_eq!(dec.push(&[]), Ok(()));
    assert!(dec.misused());
    let mut r = Run::default();
    drain(&mut dec, &mut r);
    assert_eq!(r.end, Some((1, 0)));
}

#[test]
fn decode_all_collects_everything() {
    let data = tagged_stream(4, 576, 1000);
    let d = decode_all(&data, DecoderOptions::default());
    assert_eq!(d.format.unwrap().sample_rate, 44_100);
    assert_eq!(d.tag.unwrap().lame.unwrap().enc_delay, 576);
    assert_eq!(d.audio_frames, 4);
    assert_eq!(d.pcm.len(), 4 * 1152 - 576 - 1000);
    assert_eq!(d.flags.iter().map(|f| f.0).sum::<usize>(), d.pcm.len());
}

// ---- seeking ----

#[test]
fn seek_matches_decode_from_start_once_clean() {
    // Frames with a reservoir: frames 1, 4, 7, 10 take their (empty) main data 40 bytes
    // back; the others are impulses in both granules.
    let mut frames = vec![tag_frame(12, 576, 1000)];
    let two_impulses: Vec<(u32, u32)> = IMPULSE_BITS.iter().chain(IMPULSE_BITS).copied().collect();
    for i in 0..12u32 {
        frames.push(if i % 3 == 1 {
            frame(MONO, 40, &[&[Gc::SILENT], &[Gc::SILENT]], &[])
        } else {
            frame(MONO, 0, &[&[Gc::IMPULSE], &[Gc::IMPULSE]], &two_impulses)
        });
    }
    let data: Vec<u8> = frames.concat();
    let full = run(&data, DecoderOptions::default());
    let offsets: Vec<u64> = {
        let mut o = Vec::new();
        let mut pos = frames[0].len() as u64;
        for f in &frames[1..] {
            o.push(pos);
            pos += f.len() as u64;
        }
        o
    };
    let d = 576 + 529;
    for target in [2000u64, 4000, 5000, 7000, 9000] {
        let k = (target + d) / 1152;
        let first = k.saturating_sub(1);
        // Read the tag first, then seek.
        let mut dec = Decoder::default();
        dec.push(&frames[0]).unwrap();
        dec.push(&frames[1][..4]).unwrap(); // look-ahead for the tag frame
        let mut r = Run::default();
        drain(&mut dec, &mut r);
        assert_eq!(r.tags, 1);
        dec.seek(
            offsets[first as usize],
            SeekTarget::Sample {
                frame: first,
                sample: target,
            },
        );
        let mut r = Run::default();
        dec.push(&data[offsets[first as usize] as usize..]).unwrap();
        dec.finish();
        drain(&mut dec, &mut r);
        assert_eq!(r.batches[0].1, target);
        let t = target as usize;
        assert_eq!(r.pcm.len(), full.pcm.len() - t, "target {target}");
        // Clean samples equal the full decode.
        let mut at = 0;
        for b in &r.batches {
            if !b.4.unclean {
                assert_eq!(
                    r.pcm[at..at + b.0],
                    full.pcm[t + at..t + at + b.0],
                    "target {target}"
                );
            }
            at += b.0;
        }
        // Starting one frame early leaves frame k clean unless frame k − 1's data lies
        // further back (then preroll_first would have said k − 2).
        let reaches_back = (k % 3) == 2;
        assert_eq!(r.batches[0].4.unclean, reaches_back, "target {target}");
    }
}

#[test]
fn preroll_frames_bounds() {
    let h = |w: u32| FrameHeader::parse(w).unwrap();
    // 128 kbps mono 44.1 kHz: 417 − 21 = 396 slots → ⌈511/396⌉ + 1 = 3.
    assert_eq!(preroll_frames(&h(MONO)), 3);
    // MPEG-1 48 kHz 32 kbps stereo: 96 − 36 = 60 slots → 9 + 1 = 10 (design 07 §6.2).
    assert_eq!(preroll_frames(&h(0xFFFB_1404)), 10);
    // MPEG-2 24 kHz 8 kbps stereo with CRC: 24 − 23 = 1 slot → 255 + 2.
    assert_eq!(preroll_frames(&h(0xFFF2_1404)), 257);
    // MPEG-2.5 12 kHz 8 kbps stereo CRC: 48 − 23 = 25 → ⌈255/25⌉ + 2 = 13.
    assert_eq!(preroll_frames(&h(0xFFE2_1404)), 13);
    // Free format: no length → max_begin + 1.
    assert_eq!(preroll_frames(&h(0xFFFB_0004)), 512);
}

#[cfg(feature = "inspect")]
#[test]
fn spectrum_hook_sees_requantised_lines() {
    use alloc::rc::Rc;
    use core::cell::RefCell;
    let seen = Rc::new(RefCell::new(Vec::new()));
    let s2 = Rc::clone(&seen);
    let mut dec = Decoder::new(RAW);
    dec.on_spectrum(Box::new(move |gr, ch, xr| {
        s2.borrow_mut().push((gr, ch, xr[0]));
    }));
    dec.push(&impulse(MONO)).unwrap();
    dec.finish();
    while dec.next_event().is_some() {}
    assert_eq!(&*seen.borrow(), &[(0, 0, 1.0), (1, 0, 0.0)]);
}

#[test]
fn decoder_size_budget() {
    // Design 07 §3.4: the decoder is about 60 KB (78 KB since D-16), allocated once. Inline state (reservoir,
    // overlap, V) plus the three PCM buffers; the synchroniser buffer comes on top
    // (≈ one pushed piece + MAX_RETAINED).
    let inline = core::mem::size_of::<Decoder>();
    let d = Decoder::default();
    let heap = 4 * (d.st.hold.capacity() + d.st.frame_pcm.capacity());
    // Since D-16 the work areas of one frame (main data, spectrum, subband samples:
    // ≈ 14.4 KB) are part of the state instead of the stack, and the synthesis ring is
    // 2 × 16 × 64 floats.
    assert!(inline < 32 * 1024, "inline {inline}");
    assert!(inline + heap < 80 * 1024, "inline {inline} + heap {heap}");
    std::println!("Decoder: inline {inline} B, buffers {heap} B");
}
