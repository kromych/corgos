//! Unit tests for the hybrid stage (task D-05). The f64 IMDCT reference (design 04 §9.2 ②)
//! and the TDAC reconstruction (③) are the integration test `tests/imdct_reference.rs`.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::needless_range_loop,
    clippy::cast_possible_wrap,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::float_cmp // exact bits are the point (D-0012)
)]

extern crate std;

use super::*;
use crate::granule::{decode_granule_channel, FrameMainData, GranuleData, SegmentCtx};
use crate::spectrum::decode_granule;
use alloc::vec::Vec;
use sori_mp3_core::header::{ChannelMode, Emphasis, Version};
use sori_mp3_core::mdct::{CA, CS};
use sori_mp3_core::scalefac::Scalefactors;
use sori_mp3_core::tables::ISO_BIG_VALUE_TABLES;
use sori_mp3_core::FrameHeader;

/// Small xorshift generator for test inputs.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    /// Uniform in [-1, 1).
    fn f(&mut self) -> f32 {
        ((self.next() >> 40) as f32 / (1u64 << 23) as f32) - 1.0
    }
}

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

fn f64_cos(m: i64) -> f64 {
    (core::f64::consts::PI * m as f64 / 72.0).cos()
}

/// Hand-made bit strings → Huffman → requantise → hybrid, against hand formulas.
///
/// MPEG-1 44.1 kHz stereo (no joint stereo), `global_gain` 210 (xr = is), no part 2,
/// `big_values` 0, count1 table B (codeword `15 − q`, then sign bits):
/// - ch 0, long block: "0000" + signs 0000 → is = [1, 1, 1, 1] → X = [1, 1, 1, 1, 0, …]
///   in subband 0;
/// - ch 1, short block: "0101" + signs 1 0 → is = [−1, 0, 1, 0] in short band 0 of
///   window 0 → subband 0, window 0 coefficients [−1, 0, 1, 0, 0, 0].
///
/// Expected output (first granule, zero overlap): subband 0 only; ch 0
/// `sbs[0][t] = Σ_{k<4} cos(π/72 (2t+19)(2k+1)) · sin(π/36 (t+½))`, ch 1 zero for
/// `t < 6`, then `y(t−6) · sin(π/12 (t−6+½))` with the 12-point IMDCT `y`; the second
/// granule (all zero) outputs the stored tails.
#[test]
fn hand_bits_to_subband_samples() {
    let h = FrameHeader {
        version: Version::Mpeg1,
        crc_protected: false,
        bitrate_index: 9,
        sample_rate_index: 0,
        padding: false,
        private: false,
        mode: ChannelMode::Stereo,
        mode_extension: 0,
        copyright: false,
        original: false,
        emphasis: Emphasis::None,
    };
    let mut w0 = BitWriter::default();
    w0.put(4, 0b0000).put(4, 0b0000);
    let mut w1 = BitWriter::default();
    w1.put(4, 0b0101).put(2, 0b10);
    let mut gcs = [
        GranuleChannel {
            global_gain: 210,
            ..GranuleChannel::default()
        },
        GranuleChannel {
            global_gain: 210,
            window_switching_flag: true,
            block_type: BlockType::Short,
            ..GranuleChannel::default()
        },
    ];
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
    let mut si = SideInfo::default();
    si.gr[0] = gcs;
    si.gr[1] = gcs;
    let main = FrameMainData {
        granules: [data, Default::default()],
        num_granules: 2,
        num_channels: 2,
        corrupt: false,
    };
    let mut spec = decode_granule(&h, &si, &main, 0);
    assert_eq!(&spec.xr[0][..5], &[1.0, 1.0, 1.0, 1.0, 0.0]);
    assert_eq!(&spec.xr[1][..7], &[-1.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0]);

    let mut st = HybridState::new();
    let out = st.granule_spectrum(&si, 0, &mut spec);
    // Lines 0..4 are outside every alias butterfly (boundary 1 touches 10..26).
    assert_eq!(&spec.xr[0][..5], &[1.0, 1.0, 1.0, 1.0, 0.0]);
    let tol = 4.0 * f64::from(f32::EPSILON) * 4.0;
    let mut tail0 = [0.0f64; 18];
    let mut tail1 = [0.0f64; 18];
    for t in 0..36 {
        let win = (core::f64::consts::PI / 36.0 * (t as f64 + 0.5)).sin();
        let x: f64 = (0..4)
            .map(|k| f64_cos(((2 * t + 19) * (2 * k + 1)) as i64))
            .sum();
        let want0 = x * win;
        let want1 = if (6..18).contains(&t) {
            let i = t - 6;
            let y = -f64_cos((3 * (2 * i + 7)) as i64) + f64_cos((3 * (2 * i + 7) * 5) as i64);
            y * (core::f64::consts::PI / 12.0 * (i as f64 + 0.5)).sin()
        } else {
            0.0
        };
        if t < 18 {
            assert!((f64::from(out[0][0][t]) - want0).abs() <= tol, "ch0 t {t}");
            assert!((f64::from(out[1][0][t]) - want1).abs() <= tol, "ch1 t {t}");
        } else {
            tail0[t - 18] = want0;
            tail1[t - 18] = want1;
        }
    }
    assert_eq!(&out[1][0][..6], &[0.0; 6]);
    for ch in 0..2 {
        assert!(out[ch][1..].iter().flatten().all(|&v| v == 0.0), "ch {ch}");
    }
    // Granule 1 is silent: output = stored tails (subband 0 is even, no inversion).
    let mut spec1 = decode_granule(&h, &si, &main, 1);
    let out1 = st.granule_spectrum(&si, 1, &mut spec1);
    for t in 0..18 {
        assert!(
            (f64::from(out1[0][0][t]) - tail0[t]).abs() <= tol,
            "tail0 {t}"
        );
        assert!(
            (f64::from(out1[1][0][t]) - tail1[t]).abs() <= tol,
            "tail1 {t}"
        );
    }
    assert_eq!(&out1[1][0][12..], &[0.0; 6], "short tail ends at z[30]");
    assert_eq!(st.overlap(0), &[[0.0; 18]; 32]);
}

#[test]
fn block_of_side_info() {
    let mut gc = GranuleChannel::default();
    assert_eq!(HybridBlock::of(&gc), HybridBlock::Long(0));
    gc.block_type = BlockType::Short; // without window switching: long
    assert_eq!(HybridBlock::of(&gc), HybridBlock::Long(0));
    gc.window_switching_flag = true;
    assert_eq!(HybridBlock::of(&gc), HybridBlock::Short);
    gc.mixed_block_flag = true;
    assert_eq!(HybridBlock::of(&gc), HybridBlock::Mixed);
    // D-0057 ①: mixed start/stop blocks keep the flag (p.27); mixed normal is not a
    // distinct case (subbands 0, 1 already use type 0).
    for (bt, want) in [
        (BlockType::Normal, HybridBlock::Long(0)),
        (BlockType::Start, HybridBlock::MixedLong(1)),
        (BlockType::Stop, HybridBlock::MixedLong(3)),
    ] {
        gc.block_type = bt;
        assert_eq!(HybridBlock::of(&gc), want);
    }
    gc.mixed_block_flag = false;
    for (bt, want) in [
        (BlockType::Normal, 0),
        (BlockType::Start, 1),
        (BlockType::Stop, 3),
    ] {
        gc.block_type = bt;
        assert_eq!(HybridBlock::of(&gc), HybridBlock::Long(want));
    }
    assert!(HybridBlock::Mixed.is_short(2) && !HybridBlock::Mixed.is_short(1));
    assert_eq!(HybridBlock::Mixed.long_type(0), 0);
    assert_eq!(HybridBlock::Long(3).long_type(0), 3);
    for bt in [1, 3] {
        let b = HybridBlock::MixedLong(bt);
        assert!((0..32).all(|sb| !b.is_short(sb)));
        assert_eq!(b.long_type(0), 0);
        assert_eq!(b.long_type(1), 0);
        assert!((2..32).all(|sb| b.long_type(sb) == bt));
    }
}

/// Which lines alias reduction changes (design 04 §2.3, D-0045 ①).
#[test]
fn alias_reduction_scope() {
    let mut rng = Rng(0x1234_5678);
    let mut x = [0.0f32; 576];
    for v in &mut x {
        *v = rng.f() + 2.0; // never 0, so every touched line changes
    }
    let touched = |sb_set: &[usize], i: usize| {
        sb_set
            .iter()
            .any(|&sb| (18 * sb - 8..18 * sb + 8).contains(&i))
    };
    let all: Vec<usize> = (1..32).collect();
    for (block, set) in [
        (HybridBlock::Long(0), &all[..]),
        (HybridBlock::Long(1), &all[..]),
        (HybridBlock::Long(3), &all[..]),
        (HybridBlock::MixedLong(1), &all[..]),
        (HybridBlock::MixedLong(3), &all[..]),
        (HybridBlock::Short, &[][..]),
        (HybridBlock::Mixed, &[1][..]),
    ] {
        let mut y = x;
        alias_reduce(&mut y, block);
        for i in 0..576 {
            assert_eq!(y[i] != x[i], touched(set, i), "{block:?} line {i}");
        }
    }
    // The two middle lines of every subband never change.
    let mut y = x;
    alias_reduce(&mut y, HybridBlock::Long(0));
    for sb in 0..32 {
        assert_eq!(y[18 * sb + 8], x[18 * sb + 8]);
        assert_eq!(y[18 * sb + 9], x[18 * sb + 9]);
    }
}

/// Alias reduction vs f64 (design 04 §8.3): each element within `2^-22 (|a| + |b|)`; and
/// the hand values of one butterfly.
#[test]
fn alias_reduction_vs_f64() {
    let mut rng = Rng(42);
    for _ in 0..200 {
        let mut x = [0.0f32; 576];
        for v in &mut x {
            *v = rng.f();
        }
        let mut y = x;
        alias_reduce(&mut y, HybridBlock::Long(0));
        for sb in 1..32 {
            for i in 0..8 {
                let (lo, hi) = (18 * sb - 1 - i, 18 * sb + i);
                let (a, b) = (f64::from(x[lo]), f64::from(x[hi]));
                let c = sori_mp3_core::mdct::ALIAS_C[i];
                let n = (1.0 + c * c).sqrt();
                let (cs, ca) = (1.0 / n, c / n);
                let tol = (a.abs() + b.abs()) * 2f64.powi(-22);
                assert!((f64::from(y[lo]) - (a * cs - b * ca)).abs() <= tol);
                assert!((f64::from(y[hi]) - (b * cs + a * ca)).abs() <= tol);
            }
        }
    }
    // One butterfly by hand: (a, b) = (1, 0) at boundary 1, i = 0 → (cs0, ca0).
    let mut x = [0.0f32; 576];
    x[17] = 1.0;
    alias_boundary(&mut x, 1);
    assert_eq!(x[17], CS[0]);
    assert_eq!(x[18], CA[0]);
    // Out-of-range boundaries do nothing (no panic).
    let mut z = [1.0f32; 576];
    alias_boundary(&mut z, 0);
    alias_boundary(&mut z, 32);
    assert!(z.iter().all(|&v| v == 1.0));
}

/// Design 04 §9.2 ④: the encoder butterfly (transpose) followed by the decoder butterfly
/// is the identity within `2^-22 (|a| + |b|)` per element.
#[test]
fn alias_reduction_orthogonal() {
    let mut rng = Rng(7);
    let mut worst = 0.0f64;
    for _ in 0..500 {
        let mut x = [0.0f32; 576];
        for v in &mut x {
            *v = rng.f();
        }
        let mut y = x;
        // Encoder side: (a, b) → (a·cs + b·ca, b·cs − a·ca).
        for sb in 1..32 {
            for i in 0..8 {
                let (lo, hi) = (18 * sb - 1 - i, 18 * sb + i);
                let (a, b) = (y[lo], y[hi]);
                y[lo] = a * CS[i] + b * CA[i];
                y[hi] = b * CS[i] - a * CA[i];
            }
        }
        alias_reduce(&mut y, HybridBlock::Long(0));
        for sb in 1..32 {
            for i in 0..8 {
                let (lo, hi) = (18 * sb - 1 - i, 18 * sb + i);
                let tol = f64::from(x[lo].abs() + x[hi].abs()) * 2f64.powi(-22);
                for j in [lo, hi] {
                    let d = f64::from(y[j] - x[j]).abs();
                    worst = worst.max(d / tol.max(f64::MIN_POSITIVE));
                    assert!(d <= tol, "line {j}: {} vs {}", y[j], x[j]);
                }
            }
        }
        for sb in 0..32 {
            assert_eq!(y[18 * sb + 8], x[18 * sb + 8]);
            assert_eq!(y[18 * sb + 9], x[18 * sb + 9]);
        }
    }
    std::println!("alias orthogonality: worst |Δ| / (2^-22 (|a|+|b|)) = {worst:.3}");
}

#[test]
fn freq_inversion_odd_odd() {
    let mut s = [[0.0f32; 18]; 32];
    for (sb, row) in s.iter_mut().enumerate() {
        for (t, v) in row.iter_mut().enumerate() {
            *v = (sb * 18 + t) as f32 + 1.0;
        }
    }
    let orig = s;
    freq_inversion(&mut s);
    for sb in 0..32 {
        for t in 0..18 {
            let want = if sb % 2 == 1 && t % 2 == 1 {
                -orig[sb][t]
            } else {
                orig[sb][t]
            };
            assert_eq!(s[sb][t].to_bits(), want.to_bits(), "sb {sb} t {t}");
        }
    }
}

/// Overlap-add: output = this granule's first half + previous tail; the stored tail is
/// the second half before frequency inversion; zero subbands skip the IMDCT with the
/// same bits.
#[test]
fn overlap_and_inversion_order() {
    let mut rng = Rng(99);
    let blocks = [
        HybridBlock::Long(0),
        HybridBlock::Long(1),
        HybridBlock::Short,
        HybridBlock::Mixed,
        HybridBlock::Long(3),
        HybridBlock::Long(0),
        HybridBlock::MixedLong(1),
        HybridBlock::Mixed,
        HybridBlock::MixedLong(3),
    ];
    let mut st = HybridState::default();
    let mut prev_tail = [[0.0f32; 18]; 32];
    for (g, &block) in blocks.iter().enumerate() {
        let mut xr = [0.0f32; 576];
        for (i, v) in xr.iter_mut().enumerate() {
            // Leave some subbands all zero.
            if (i / 18) % 5 != 3 {
                *v = rng.f();
            }
        }
        let mut reduced = xr;
        alias_reduce(&mut reduced, block);
        let out = st.granule(1, &mut xr, block);
        assert_eq!(xr, reduced, "granule() alias-reduces xr in place");
        for sb in 0..32 {
            let mut x = [0.0f32; 18];
            x.copy_from_slice(&reduced[18 * sb..18 * sb + 18]);
            let z = if block.is_short(sb) {
                short_blocks(&x)
            } else {
                long_block(&x, block.long_type(sb))
            };
            for t in 0..18 {
                let mut want = z[t] + prev_tail[sb][t];
                if sb % 2 == 1 && t % 2 == 1 {
                    want = -want;
                }
                assert_eq!(out[sb][t].to_bits(), want.to_bits(), "g {g} sb {sb} t {t}");
                prev_tail[sb][t] = z[t + 18];
            }
        }
        assert_eq!(st.overlap(1), &prev_tail, "tail stored before inversion");
        assert_eq!(st.overlap(0), &[[0.0; 18]; 32], "other channel untouched");
    }
    st.reset();
    assert_eq!(st, HybridState::new());
}

/// Window placement of short blocks (design 04 §4.2): z[0..6] = z[30..36] = 0, windows
/// 0/1/2 land at 6..18, 12..24, 18..30.
#[test]
fn short_window_placement() {
    for j in 0..3 {
        let mut x = [0.0f32; 18];
        x[6 * j] = 1.0;
        let z = short_blocks(&x);
        let mut c = [0.0f32; 6];
        c[0] = 1.0;
        let y = imdct12(&c);
        for i in 0..36 {
            let want = if (6 + 6 * j..18 + 6 * j).contains(&i) {
                0.0 + y[i - 6 - 6 * j] * WIN_SHORT[i - 6 - 6 * j]
            } else {
                0.0
            };
            assert_eq!(z[i].to_bits(), want.to_bits(), "window {j} i {i}");
        }
    }
}

#[test]
fn random_inputs_finite() {
    let mut rng = Rng(5);
    let mut st = HybridState::new();
    for g in 0..300 {
        let mut xr = [0.0f32; 576];
        let scale = [1.0f32, 1e3, 1e6, 1e-30][g % 4];
        for v in &mut xr {
            *v = rng.f() * scale;
        }
        let block = match rng.next() % 7 {
            0 => HybridBlock::Long(0),
            1 => HybridBlock::Long(1),
            2 => HybridBlock::Long(3),
            3 => HybridBlock::Short,
            4 => HybridBlock::MixedLong(1),
            5 => HybridBlock::MixedLong(3),
            _ => HybridBlock::Mixed,
        };
        let out = st.granule(g % 3, &mut xr, block);
        assert!(out.iter().flatten().all(|v| v.is_finite()));
    }
}

/// Design 04 §8.3 "fast vs slow" (D-07): for each `block_type` 0..3, 10 000 random blocks,
/// every windowed output `|Δ| ≤ 2⁻¹⁸ · Σ|X|`.
#[test]
fn fast_vs_slow_reference() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for bt in 0u8..4 {
        let mut worst = 0.0f64;
        for b in 0..10_000 {
            let scale = [1.0f32, 1e-3, 1e4][b % 3];
            let x: [f32; 18] = core::array::from_fn(|_| rng.f() * scale);
            let (fast, slow) = if bt == 2 {
                (short_blocks(&x), short_blocks_ref(&x))
            } else {
                (long_block(&x, bt), long_block_ref(&x, bt))
            };
            let bound = x.iter().map(|v| f64::from(v.abs())).sum::<f64>() * 2f64.powi(-18);
            for i in 0..36 {
                let d = (f64::from(fast[i]) - f64::from(slow[i])).abs();
                assert!(d <= bound, "bt {bt} i {i}: {} vs {}", fast[i], slow[i]);
                worst = worst.max(d / bound);
            }
        }
        std::println!("bt {bt}: fast vs slow worst |Δ| / (2^-18 Σ|X|) = {worst:.3}");
    }
}

/// The fast IMDCT of a unit impulse is one column of the IMDCT matrix: grid cosines
/// `cos72((2i + 19)(2k + 1))` (long) / `cos72(3(2i + 7)(2k + 1))` (short), hand formula of
/// 11172-3 p.36.
#[test]
fn fast_imdct_impulse_columns() {
    for k in 0..18 {
        let mut x = [0.0f32; 18];
        x[k] = 1.0;
        let y = imdct36(&x);
        for i in 0..36 {
            let want = f64_cos(((2 * i + 19) * (2 * k + 1)) as i64);
            assert!((f64::from(y[i]) - want).abs() <= 3e-7, "36: k {k} i {i}");
        }
    }
    for k in 0..6 {
        let mut x = [0.0f32; 6];
        x[k] = 1.0;
        let y = imdct12(&x);
        for i in 0..12 {
            let want = f64_cos((3 * (2 * i + 7) * (2 * k + 1)) as i64);
            assert!((f64::from(y[i]) - want).abs() <= 3e-7, "12: k {k} i {i}");
        }
    }
}

/// D-16: the one-pass IMDCT/window/overlap gives the bits of the version assembled from
/// the public pieces — every block kind, over several granules so the overlap carries,
/// with dense, sparse, all-zero and signed-zero spectra.
#[test]
fn imdct_overlap_is_the_by_parts_form_bit_for_bit() {
    let mut seed = 0x0D16_4B1D_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let blocks = [
        HybridBlock::Long(0),
        HybridBlock::Long(1),
        HybridBlock::Short,
        HybridBlock::Long(3),
        HybridBlock::MixedLong(1),
        HybridBlock::Mixed,
        HybridBlock::MixedLong(3),
        HybridBlock::Long(0),
    ];
    let mut ov_a = [[0.0f32; 18]; 32];
    let mut ov_b = ov_a;
    for g in 0..400 {
        let kind = (g / 8) % 5;
        let mut xr = [0.0f32; 576];
        for (i, v) in xr.iter_mut().enumerate() {
            let r = next();
            #[allow(clippy::cast_precision_loss)]
            let x = ((r >> 40) as f32 / 8_388_608.0) - 1.0;
            *v = match kind {
                1 if i >= 18 * (g % 33) => 0.0,
                2 if r & 7 != 0 => -0.0,
                3 => x * 1.0e-35,
                4 if (i / 18) % 3 == 0 => 0.0,
                _ => x,
            };
        }
        let block = blocks[g % blocks.len()];
        let mut a = [[0.0f32; 18]; 32];
        let mut b = [[1.0f32; 18]; 32];
        imdct_overlap(&xr, block, &mut ov_a, &mut a);
        imdct_overlap_by_parts(&xr, block, &mut ov_b, &mut b);
        for sb in 0..32 {
            assert_eq!(
                a[sb].map(f32::to_bits),
                b[sb].map(f32::to_bits),
                "granule {g} {block:?} sb {sb}"
            );
            assert_eq!(
                ov_a[sb].map(f32::to_bits),
                ov_b[sb].map(f32::to_bits),
                "granule {g} {block:?} sb {sb}: overlap"
            );
        }
    }
}
