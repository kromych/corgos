//! Unit tests for the spectrum stage (task D-04). The f64 reference comparison (design 03
//! §9.2 ②) is the integration test `tests/requant_reference.rs`.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::needless_range_loop,
    clippy::many_single_char_names,
    clippy::cast_possible_wrap,
    clippy::field_reassign_with_default,
    clippy::float_cmp // exact bits are the point (D-0012)
)]

use super::*;
use crate::granule::{decode_granule_channel, GranuleData, SegmentCtx};
use alloc::vec::Vec;
use sori_mp3_core::header::{ChannelMode, Emphasis, Version};
use sori_mp3_core::tables::{ISO_BIG_VALUE_TABLES, SFB_8K, SFB_TABLES};

#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    bits: usize,
}
impl BitWriter {
    fn put(&mut self, n: u32, v: u32) -> &mut Self {
        for i in (0..n).rev() {
            if self.bits % 8 == 0 {
                self.bytes.push(0);
            }
            if (v >> i) & 1 == 1 {
                let last = self.bytes.len() - 1;
                self.bytes[last] |= 0x80 >> (self.bits % 8);
            }
            self.bits += 1;
        }
        self
    }
}

fn header(version: Version, sri: u8, mode: ChannelMode, mode_extension: u8) -> FrameHeader {
    FrameHeader {
        version,
        crc_protected: false,
        bitrate_index: 9,
        sample_rate_index: sri,
        padding: false,
        private: false,
        mode,
        mode_extension,
        copyright: false,
        original: false,
        emphasis: Emphasis::None,
    }
}

fn short(mixed: bool) -> GranuleChannel {
    GranuleChannel {
        window_switching_flag: true,
        block_type: BlockType::Short,
        mixed_block_flag: mixed,
        global_gain: 210,
        ..GranuleChannel::default()
    }
}

fn long() -> GranuleChannel {
    GranuleChannel {
        global_gain: 210,
        ..GranuleChannel::default()
    }
}

/// Frame with one granule of two channels built from hand-made `GranuleData`.
fn frame(gcs: [GranuleChannel; 2], data: [GranuleData; 2]) -> (SideInfo, FrameMainData) {
    let mut si = SideInfo::default();
    si.gr[0] = gcs;
    let main = FrameMainData {
        granules: [data, Default::default()],
        num_granules: 1,
        num_channels: 2,
        corrupt: false,
    };
    (si, main)
}

/// Hand-made bit strings → `decode_granule_channel` → `decode_granule`, exact values.
///
/// MPEG-1 44.1 kHz joint stereo, M/S on. Both channels long, `scalefac_compress` 0 (no
/// part 2), `big_values` 0, count1 table B (codeword = `15 − q`, 4 bits, then sign bits of
/// the non-zero values in order v w x y):
/// - ch 0 (M): q = 1111 "0000", signs 0000 → is = [1, 1, 1, 1]
/// - ch 1 (S): q = 1010 "0101", signs 1 0 → is = [−1, 0, 1, 0]
///
/// `global_gain` 210, so xr = is. M/S: L = (M+S)/√2, R = (M−S)/√2.
#[test]
fn ms_hand_bits() {
    let h = header(Version::Mpeg1, 0, ChannelMode::JointStereo, 0b10);
    let mut w0 = BitWriter::default();
    w0.put(4, 0b0000).put(4, 0b0000);
    let mut w1 = BitWriter::default();
    w1.put(4, 0b0101).put(2, 0b10);
    let mut gcs = [long(), long()];
    for (gc, w) in gcs.iter_mut().zip([&w0, &w1]) {
        gc.part2_3_length = w.bits as u16;
        gc.count1table_select = true;
    }
    let mut data: [GranuleData; 2] = Default::default();
    for ch in 0..2 {
        let bytes = if ch == 0 { &w0.bytes } else { &w1.bytes };
        let ctx = SegmentCtx {
            header: &h,
            gr: 0,
            ch,
            scfsi: [false; 4],
        };
        data[ch] = decode_granule_channel(
            bytes,
            0,
            &gcs[ch],
            &ctx,
            &ISO_BIG_VALUE_TABLES,
            &Scalefactors::default(),
        );
        assert!(!data[ch].is_corrupt());
    }
    assert_eq!(&data[0].is[..4], &[1, 1, 1, 1]);
    assert_eq!(&data[1].is[..4], &[-1, 0, 1, 0]);
    let (si, main) = frame(gcs, data);
    let s = decode_granule(&h, &si, &main, 0);
    let c = INV_SQRT2;
    assert_eq!(&s.xr[0][..4], &[0.0, c, 2.0 * c, c]);
    assert_eq!(&s.xr[1][..4], &[2.0 * c, c, 0.0, c]);
    assert!(s.xr[0][4..]
        .iter()
        .chain(&s.xr[1][4..])
        .all(|&v| v.to_bits() == 0));
    assert!(!s.stereo_mismatch);
    assert_eq!(s.channels, 2);
    // Out-of-range granule → silence.
    assert_eq!(decode_granule(&h, &si, &main, 1).xr, [[0.0; 576]; 2]);
}

#[test]
fn reorder_map_is_a_permutation() {
    for row in 0..SFB_TABLES {
        let nl = if row < 3 { 8 } else { 6 };
        for layout in [
            Layout::Long,
            Layout::Short,
            Layout::Mixed { long_bands: nl },
        ] {
            if row == SFB_8K && matches!(layout, Layout::Mixed { .. }) {
                continue;
            }
            let m = reorder_map(layout, row);
            let mut seen = [false; 576];
            for &j in &m {
                assert!(!seen[usize::from(j)], "row {row} {layout:?}");
                seen[usize::from(j)] = true;
            }
            if layout.has_short() {
                // The long part of a mixed block stays in place.
                let keep = if layout == Layout::Short { 0 } else { 36 };
                assert!((0..keep).all(|i| usize::from(m[i]) == i));
            } else {
                assert!((0..576).all(|i| usize::from(m[i]) == i));
            }
        }
    }
}

/// Design 03 §8 by hand (44.1 kHz short: sfb 0 = lines 0..4, sfb 1 = 4..8 of each window).
#[test]
fn reorder_map_hand_values() {
    let m = reorder_map(Layout::Short, 0);
    let want: [(usize, u16); 12] = [
        (0, 0),     // sfb 0, w 0, f 0
        (3, 3),     // f 3
        (4, 6),     // sfb 0, w 1, f 0 → 6·1 + 0
        (8, 12),    // sfb 0, w 2, f 0
        (11, 15),   // f 3
        (12, 4),    // sfb 1, w 0, f 4 → sb 0, j 4
        (14, 18),   // sfb 1, w 0, f 6 → sb 1, j 0
        (16, 10),   // sfb 1, w 1, f 4
        (20, 16),   // sfb 1, w 2, f 4
        (23, 31),   // sfb 1, w 2, f 7 → 18 + 12 + 1
        (575, 575), // sfb 12, w 2, f 191 → 18·31 + 12 + 5
        (574, 574),
    ];
    for (i, j) in want {
        assert_eq!(m[i], j, "i = {i}");
    }
    // Mixed 44.1 kHz: first short line (Huffman 36, sfb 3 w 0 f 12) → sb 2, j 0 = 36.
    let mm = reorder_map(Layout::Mixed { long_bands: 8 }, 0);
    assert_eq!((mm[36], mm[40], mm[41]), (36, 42, 43)); // sfb 3 w 1 f 12 → 36 + 6
                                                        // reorder moves values accordingly.
    let mut xr = [0.0f32; 576];
    for (i, v) in xr.iter_mut().enumerate() {
        *v = i as f32;
    }
    reorder(&mut xr, Layout::Short, 0);
    for (i, j) in want {
        assert_eq!(xr[usize::from(j)], i as f32);
    }
}

fn data_with(is: &[(usize, i16)], sf: Scalefactors) -> GranuleData {
    let mut d = GranuleData {
        scalefac: sf,
        ..GranuleData::default()
    };
    for &(i, v) in is {
        d.is[i] = v;
    }
    d
}

#[test]
fn intensity_bounds_long_short_mixed() {
    let sf = Scalefactors::default();
    // Long, 44.1 kHz: last non-zero at line 100 (sfb 13 = 90..110) → bound 14.
    let d = data_with(&[(3, 1), (100, -2)], sf);
    let r = RightChannel {
        is: &d.is,
        sf: &sf,
        layout: Layout::Long,
    };
    assert_eq!(intensity_bounds(&r, 0).0, 14);
    // All zero → 0.
    let z = GranuleData::default();
    let rz = RightChannel {
        is: &z.is,
        sf: &sf,
        layout: Layout::Long,
    };
    assert_eq!(intensity_bounds(&rz, 0).0, 0);
    // Short, 44.1 kHz: sfb 4 (16..22, width 6) of window 1 = Huffman 3·16 + 6 = 54..60;
    // sfb 2 of window 0 = 24..28.
    let d = data_with(&[(55, 1), (25, 1)], sf);
    let r = RightChannel {
        is: &d.is,
        sf: &sf,
        layout: Layout::Short,
    };
    assert_eq!(intensity_bounds(&r, 0).1, [3, 5, 0]);
    // Mixed: no short value → long bound from the long part; any short value → all long.
    let d = data_with(&[(13, 1)], sf); // long sfb 3 (12..16)
    let r = RightChannel {
        is: &d.is,
        sf: &sf,
        layout: Layout::Mixed { long_bands: 8 },
    };
    assert_eq!(intensity_bounds(&r, 0), (4, [3, 3, 3]));
    let d = data_with(&[(13, 1), (36 + 4 + 1, 1)], sf); // sfb 3 window 1
    let r = RightChannel {
        is: &d.is,
        sf: &sf,
        layout: Layout::Mixed { long_bands: 8 },
    };
    assert_eq!(intensity_bounds(&r, 0), (8, [3, 4, 3]));
}

/// MPEG-1 intensity (long): zero part from sfb 14; positions 0..6 legal, 7 and 9 illegal
/// (D-0041 ⑤), sfb 21 uses sfb 20's position (D-0041 ①).
#[test]
fn mpeg1_intensity_long() {
    for ms in [false, true] {
        let ext = if ms { 0b11 } else { 0b01 };
        let h = header(Version::Mpeg1, 0, ChannelMode::JointStereo, ext);
        let mut sf1 = Scalefactors::default();
        sf1.l[14] = 6; // kL 1, kR 0
        sf1.l[15] = 7; // illegal
        sf1.l[16] = 9; // illegal (⑤)
        sf1.l[17] = 3; // 0.5 / 0.5
        sf1.l[20] = 1;
        let mut d0 = GranuleData::default();
        d0.is[1] = 1; // non-zero part
        d0.is[110] = 8; // sfb 14 → 16
        d0.is[140] = 8; // sfb 15 (134..162), illegal
        d0.is[170] = 8; // sfb 16 (162..196), illegal
        d0.is[200] = 8; // sfb 17 (196..238)
        d0.is[400] = 8; // sfb 20 (342..418)
        d0.is[500] = 8; // sfb 21 (418..576) → uses sfb 20
        let d1 = data_with(&[(1, 8), (100, 1)], sf1);
        let (si, main) = frame([long(), long()], [d0, d1]);
        let s = decode_granule(&h, &si, &main, 0);
        let c = INV_SQRT2;
        // Line 1: M/S or L/R.
        if ms {
            assert_eq!(
                (s.xr[0][1], s.xr[1][1]),
                ((1.0 + 16.0) * c, (1.0 - 16.0) * c)
            );
            assert_eq!(s.xr[0][100], c);
            assert_eq!(s.xr[1][100], -c);
        } else {
            assert_eq!((s.xr[0][1], s.xr[1][1]), (1.0, 16.0));
        }
        assert_eq!((s.xr[0][110], s.xr[1][110]), (16.0, 0.0));
        // Illegal bands: M/S (S = 0) or untouched.
        let ill = if ms { 16.0 * c } else { 16.0 };
        let ill_r = if ms { 16.0 * c } else { 0.0 };
        assert_eq!((s.xr[0][140], s.xr[1][140]), (ill, ill_r));
        assert_eq!((s.xr[0][170], s.xr[1][170]), (ill, ill_r));
        assert_eq!((s.xr[0][200], s.xr[1][200]), (8.0, 8.0));
        assert_eq!(
            (s.xr[0][400], s.xr[1][400]),
            (16.0 * IS_KL[1], 16.0 * IS_KR[1])
        );
        assert_eq!(
            (s.xr[0][500], s.xr[1][500]),
            (16.0 * IS_KL[1], 16.0 * IS_KR[1])
        );
    }
}

#[test]
fn lsf_factors_and_illegal() {
    assert_eq!(lsf_intensity_factors(0, 0), (1.0, 1.0));
    assert_eq!(lsf_intensity_factors(0, 1), (1.0, 1.0));
    // scale 1: i0 = 2^(−1/2): p 1 → kl = i0, p 2 → kr = i0, p 3 → kl = i0² = 0.5
    assert_eq!(lsf_intensity_factors(1, 1), (pow::gain(-2), 1.0));
    assert_eq!(lsf_intensity_factors(2, 1), (1.0, pow::gain(-2)));
    assert_eq!(lsf_intensity_factors(3, 1), (0.5, 1.0));
    assert_eq!(lsf_intensity_factors(4, 1), (1.0, 0.5));
    // scale 0: i0 = 2^(−1/4): p 4 → kr = i0² = 2^(−1/2); p 7 → kl = i0⁴ = 0.5
    assert_eq!(lsf_intensity_factors(4, 0), (1.0, INV_SQRT2));
    assert_eq!(lsf_intensity_factors(7, 0), (0.5, 1.0));
    assert_eq!(lsf_intensity_factors(30, 1), (1.0, pow::gain(-30)));
    assert!(!lsf_illegal(0, 0));
    assert!(lsf_illegal(1, 1));
    assert!(!lsf_illegal(0, 1));
    assert!(lsf_illegal(7, 3));
    assert!(lsf_illegal(31, 5));
    assert!(!lsf_illegal(30, 5));
}

/// LSF (22.05 kHz) short-block intensity per window, `slen = 0` band legal with position 0,
/// last band takes sfb 11 (illegal there → illegal, D-0041 ①).
#[test]
fn lsf_intensity_short_windows() {
    let h = header(Version::Mpeg2, 0, ChannelMode::JointStereo, 0b01);
    let mut sf1 = Scalefactors::default();
    sf1.intensity_scale = 1;
    // sfb 3..: slen 2 → illegal position 3
    for sfb in 3..12 {
        sf1.slen_s[sfb] = 2;
    }
    sf1.s[3] = [1, 3, 2]; // w0 kl = i0, w1 illegal, w2 kr = i0
    sf1.s[11] = [3, 0, 2];
    // sfb 0..3 have slen 0 → position 0 → (1, 1).
    // 22.05 kHz short: S = [0,4,8,12,18,...,174,192]; sfb 3 = 12..18 (W 6) → Huffman
    // 36..42 (w0), 42..48 (w1), 48..54 (w2). sfb 12 = 174..192 (W 18): 522..540 w0, ...
    let mut d0 = GranuleData::default();
    for i in [0, 37, 43, 49, 523, 541, 559] {
        d0.is[i] = 8;
    }
    // Right channel: window 1 non-zero at sfb 0 (lines 4..8) → bound_s[1] = 1;
    // windows 0, 2 all zero → bound 0.
    let d1 = data_with(&[(5, 1)], sf1);
    let (si, main) = frame([short(false), short(false)], [d0, d1]);
    let s = decode_granule(&h, &si, &main, 0);
    let row = sfb_table_index(&h);
    let m = reorder_map(Layout::Short, row);
    let at = |ch: usize, i: usize| s.xr[ch][usize::from(m[i])];
    let i0 = pow::gain(-2);
    assert_eq!((at(0, 0), at(1, 0)), (16.0, 16.0)); // sfb 0 w0: slen 0 → (1, 1)
    assert_eq!((at(0, 37), at(1, 37)), (16.0 * i0, 16.0)); // p 1
    assert_eq!((at(0, 43), at(1, 43)), (16.0, 0.0)); // illegal → L/R
    assert_eq!((at(0, 49), at(1, 49)), (16.0, 16.0 * i0)); // p 2
    assert_eq!((at(0, 523), at(1, 523)), (16.0, 0.0)); // sfb 12 w0 ← sfb 11 p 3 illegal
    assert_eq!((at(0, 541), at(1, 541)), (16.0, 16.0)); // w1 ← p 0
    assert_eq!((at(0, 559), at(1, 559)), (16.0, 16.0 * i0)); // w2 ← p 2
    assert_eq!(at(1, 5), 1.0); // right channel's own value (non-zero part)
}

/// D-0041 ③: long + short with M/S — reorder both, then M/S line by line in subband
/// order; flagged.
#[test]
fn mismatch_block_types_ms() {
    let h = header(Version::Mpeg1, 0, ChannelMode::JointStereo, 0b10);
    let mut d0 = GranuleData::default();
    let mut d1 = GranuleData::default();
    for i in 0..576 {
        d0.is[i] = (i % 7) as i16 - 3;
        d1.is[i] = (i % 5) as i16 - 2;
    }
    let (si, main) = frame([long(), short(false)], [d0.clone(), d1.clone()]);
    let s = decode_granule(&h, &si, &main, 0);
    assert!(s.stereo_mismatch);
    // Independent: requantise, reorder channel 1, M/S per subband-order line.
    let mut a = [0.0f32; 576];
    let mut b = [0.0f32; 576];
    requantize(&d0.is, &d0.scalefac, &long(), &h, &mut a);
    requantize(&d1.is, &d1.scalefac, &short(false), &h, &mut b);
    reorder(&mut b, Layout::Short, 0);
    for j in 0..576 {
        assert_eq!(s.xr[0][j], (a[j] + b[j]) * INV_SQRT2, "j = {j}");
        assert_eq!(s.xr[1][j], (a[j] - b[j]) * INV_SQRT2, "j = {j}");
    }
    // Start vs normal block: flagged, same layout.
    let start = GranuleChannel {
        window_switching_flag: true,
        block_type: BlockType::Start,
        ..long()
    };
    let (si, main) = frame([long(), start], [d0, d1]);
    assert!(decode_granule(&h, &si, &main, 0).stereo_mismatch);
}

/// Not joint stereo, or mono: no stereo processing even if `mode_extension` bits are set.
#[test]
fn no_stereo_outside_joint() {
    let mut d0 = GranuleData::default();
    let mut d1 = GranuleData::default();
    d0.is[0] = 1;
    d1.is[0] = 1;
    for mode in [ChannelMode::Stereo, ChannelMode::DualChannel] {
        let h = header(Version::Mpeg1, 0, mode, 0b11);
        let (si, main) = frame([long(), long()], [d0.clone(), d1.clone()]);
        let s = decode_granule(&h, &si, &main, 0);
        assert_eq!((s.xr[0][0], s.xr[1][0]), (1.0, 1.0));
    }
    let h = header(Version::Mpeg1, 0, ChannelMode::Mono, 0b11);
    let (si, mut main) = frame([short(false), long()], [d0, d1]);
    main.num_channels = 1;
    let s = decode_granule(&h, &si, &main, 0);
    assert_eq!(s.channels, 1);
    assert_eq!(s.xr[0][0], 1.0); // reorder keeps line 0
    assert!(s.xr[1].iter().all(|&v| v == 0.0));
}

/// Arbitrary (also out-of-spec) granules never panic and give finite values: every
/// header version / rate / mode, every block kind including the MPEG-2.5 8 kHz mixed
/// block, scalefactors up to 255, any `i16`.
#[test]
fn random_granules_never_panic() {
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let versions = [Version::Mpeg1, Version::Mpeg2, Version::Mpeg25];
    let modes = [
        ChannelMode::Stereo,
        ChannelMode::JointStereo,
        ChannelMode::DualChannel,
        ChannelMode::Mono,
    ];
    let types = [
        BlockType::Normal,
        BlockType::Start,
        BlockType::Short,
        BlockType::Stop,
    ];
    for _ in 0..3000 {
        let r = next();
        let h = header(
            versions[(r % 3) as usize],
            ((r >> 4) % 3) as u8,
            modes[((r >> 8) % 4) as usize],
            ((r >> 12) % 4) as u8,
        );
        let mut gcs = [GranuleChannel::default(); 2];
        let mut data: [GranuleData; 2] = Default::default();
        for ch in 0..2 {
            let r = next();
            gcs[ch] = GranuleChannel {
                global_gain: r as u8,
                window_switching_flag: (r >> 8) & 1 == 1,
                block_type: types[((r >> 9) % 4) as usize],
                mixed_block_flag: (r >> 11) & 1 == 1,
                subblock_gain: [
                    (r >> 12) as u8 & 7,
                    (r >> 15) as u8 & 7,
                    (r >> 18) as u8 & 7,
                ],
                scalefac_scale: (r >> 21) & 1 == 1,
                ..GranuleChannel::default()
            };
            let d = &mut data[ch];
            d.scalefac.preflag = (r >> 22) & 1 == 1;
            d.scalefac.intensity_scale = (r >> 23) as u8;
            for sfb in 0..22 {
                let v = next();
                d.scalefac.l[sfb] = v as u8;
                d.scalefac.slen_l[sfb] = (v >> 8) as u8;
            }
            for sfb in 0..13 {
                let v = next();
                d.scalefac.s[sfb] = [v as u8, (v >> 8) as u8, (v >> 16) as u8];
                d.scalefac.slen_s[sfb] = (v >> 24) as u8;
            }
            let density = next() % 4;
            for i in 0..576 {
                let v = next();
                if v % 4 < density {
                    d.is[i] = (v >> 16) as i16;
                }
            }
        }
        let (si, mut main) = frame(gcs, data);
        main.num_channels = if h.mode == ChannelMode::Mono { 1 } else { 2 };
        let s = decode_granule(&h, &si, &main, 0);
        for ch in 0..2 {
            assert!(s.xr[ch].iter().all(|v| v.is_finite()));
        }
    }
}
