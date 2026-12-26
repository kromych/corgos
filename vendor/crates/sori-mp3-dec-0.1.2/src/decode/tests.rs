#![allow(clippy::float_cmp, clippy::cast_possible_truncation)]

use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::hybrid::{freq_inversion, long_block};
use crate::synth::SynthState;

/// MSB-first bit writer for hand-made frames.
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

/// MPEG-1 Layer III, 128 kbps, 44.1 kHz, mono, no CRC, no padding: 417 bytes.
const MONO128: u32 = 0xFFFB_90C4;
const FRAME_LEN: usize = 417;

/// One MPEG-1 mono granule of side info (59 bits, 11172-3 §2.4.1.7), long block.
fn granule_si(b: &mut Bits, part23: u32, big_values: u32, global_gain: u32, table0: u32) {
    b.put(12, part23);
    b.put(9, big_values);
    b.put(8, global_gain);
    b.put(4, 0); // scalefac_compress 0: slen1 = slen2 = 0
    b.put(1, 0); // window_switching_flag
    b.put(5, table0);
    b.put(5, 0);
    b.put(5, 0);
    b.put(4, 0); // region0_count
    b.put(3, 0); // region1_count
    b.put(1, 0); // preflag
    b.put(1, 0); // scalefac_scale
    b.put(1, 0); // count1table_select
}

/// A mono frame whose granule 0 holds one quantised value `is[0] = 1` (table 1, code
/// `01` for (x, y) = (1, 0), sign bit 0) at `global_gain` 210 (gain 1), granule 1 silent.
fn impulse_frame() -> Vec<u8> {
    let mut b = Bits::new(FRAME_LEN);
    b.put(32, MONO128);
    b.put(9, 0); // main_data_begin
    b.put(5, 0); // private bits
    b.put(4, 0); // scfsi
    granule_si(&mut b, 3, 1, 210, 1);
    granule_si(&mut b, 0, 0, 0, 0);
    assert_eq!(b.bit, (4 + 17) * 8);
    // Main data starts right after the 17 bytes of side info.
    b.put(2, 0b01); // (1, 0)
    b.put(1, 0); // sign of x: positive
    b.bytes
}

fn silent_frame() -> Vec<u8> {
    let mut v = vec![0u8; FRAME_LEN];
    v[..4].copy_from_slice(&MONO128.to_be_bytes());
    v
}

#[test]
fn silent_frames_give_zero_pcm() {
    let mut data = Vec::new();
    for _ in 0..3 {
        data.extend_from_slice(&silent_frame());
    }
    let d = decode_stream(&data);
    assert_eq!(d.channels, 1);
    assert_eq!(d.frames, 3);
    assert_eq!(d.sample_rate, 44_100);
    assert_eq!(d.pcm.len(), 3 * 1152);
    assert!(d.pcm.iter().all(|&x| x == 0.0));
    assert!(d.lame.is_none());
}

#[test]
fn hand_made_impulse_frame_matches_stage_by_stage() {
    let mut data = impulse_frame();
    data.extend_from_slice(&silent_frame());
    let d = decode_stream(&data);
    assert_eq!(d.frames, 2);
    assert_eq!(d.pcm.len(), 2 * 1152);

    // Expected by hand: xr[0] = 1^(4/3) · 2^((210 − 210)/4) = 1, everything else 0. Alias
    // reduction does not touch line 0; subband 0 is one long type-0 block whose second
    // half overlaps into granule 1; subband 0 is not frequency-inverted.
    let mut x = [0.0f32; 18];
    x[0] = 1.0;
    let z = long_block(&x, 0);
    let mut synth = SynthState::new();
    let mut expect = Vec::new();
    for half in 0..4 {
        let mut sbs = [[0.0f32; 18]; 32];
        if half < 2 {
            sbs[0].copy_from_slice(&z[18 * half..18 * half + 18]);
        }
        freq_inversion(&mut sbs);
        expect.extend_from_slice(&synth.granule(0, &sbs));
    }
    assert_eq!(d.pcm, expect);
    assert!(d.pcm[..576].iter().any(|&v| v != 0.0));
    // 36-sample IMDCT block + 512-tap window: nothing left after granule 2.
    assert!(d.pcm[576 * 3..].iter().all(|&v| v == 0.0));
}

#[test]
fn undecodable_frames_keep_the_timeline() {
    // Garbage after a valid header: the side info may parse or not, the main data may be
    // missing; either way the frame yields its 1152 samples and nothing is non-finite.
    let mut data = Vec::new();
    data.extend_from_slice(&impulse_frame());
    let mut bad = silent_frame();
    for (i, b) in bad.iter_mut().enumerate().skip(4) {
        *b = (i as u8).wrapping_mul(37) ^ 0xA5;
    }
    data.extend_from_slice(&bad);
    data.extend_from_slice(&silent_frame());
    let d = decode_stream(&data);
    assert_eq!(d.frames, 3);
    assert_eq!(d.pcm.len(), 3 * 1152);
    assert!(d.pcm.iter().all(|v| v.is_finite()));
}

#[test]
fn channel_count_change_maps_onto_first() {
    // Stereo frame (128 kbps joint stereo) followed by a mono frame of the same rate.
    let mut st = vec![0u8; FRAME_LEN];
    st[..4].copy_from_slice(&0xFFFB_9064u32.to_be_bytes());
    let mut data = st.clone();
    data.extend_from_slice(&silent_frame());
    data.extend_from_slice(&st);
    let d = decode_stream(&data);
    assert_eq!(d.channels, 2);
    assert_eq!(d.frames, 3);
    assert_eq!(d.pcm.len(), 3 * 2 * 1152);
}

#[test]
fn native_channels_follow_each_frame() {
    // D-08: impulse mono frame, silent stereo frame, silent mono frame — each appended in
    // its own channel count; the mono impulse's overlap tail continues in channel 0.
    use sori_mp3_core::FrameIter;
    let mut st = vec![0u8; FRAME_LEN];
    st[..4].copy_from_slice(&0xFFFB_9064u32.to_be_bytes());
    let mut data = impulse_frame();
    data.extend_from_slice(&st);
    data.extend_from_slice(&silent_frame());
    let mut dec = FrameDecoder::new();
    let mut pcm = Vec::new();
    let mut got = Vec::new();
    for f in FrameIter::new(&data) {
        got.push(dec.decode_frame_native(&f.header, f.bytes, &mut pcm));
    }
    assert_eq!(got, [(1152, 1, true), (1152, 2, true), (1152, 1, true)]);
    assert_eq!(pcm.len(), 1152 + 2 * 1152 + 1152);
    // `decode_frame` keeps mapping onto the first frame's count.
    assert_eq!(dec.channels(), Some(1));
    // Same mono samples as the mapped path for frame 0 and, in channel 0, frame 1.
    let mapped = decode_stream(&data).pcm;
    assert_eq!(pcm[..1152], mapped[..1152]);
    let ch0: Vec<f32> = pcm[1152..3 * 1152].iter().step_by(2).copied().collect();
    assert_eq!(ch0[..], mapped[1152..2 * 1152]);
    assert!(pcm[1152..3 * 1152]
        .iter()
        .skip(1)
        .step_by(2)
        .all(|&v| v == 0.0));
}

#[test]
fn native_reports_frames_without_main_data() {
    // main_data_begin = 100 in the first frame: nothing to reach back to → silence,
    // reported as not decoded (the ISO reference outputs omit such frames, D-08).
    use sori_mp3_core::FrameIter;
    let mut first = impulse_frame();
    // main_data_begin (9 bits) = 100 = 0b0_0110_0100: high 8 bits in byte 4, bit 0 = 0.
    first[4] = 0b0011_0010;
    first[5] &= 0x7F;
    let mut dec = FrameDecoder::new();
    let mut pcm = Vec::new();
    let f = FrameIter::new(&first).next().unwrap();
    assert_eq!(
        dec.decode_frame_native(&f.header, f.bytes, &mut pcm),
        (1152, 1, false)
    );
    assert!(pcm.iter().all(|&v| v == 0.0));
}

#[test]
fn planar_is_the_native_decode_bit_for_bit() {
    // D-17: impulse mono, silent stereo, impulse mono again, a broken frame — each frame's
    // channels land in their own slices with the samples of `decode_frame_native`.
    use sori_mp3_core::FrameIter;
    let mut st = vec![0u8; FRAME_LEN];
    st[..4].copy_from_slice(&0xFFFB_9064u32.to_be_bytes());
    let mut broken = silent_frame();
    broken[4] = 0xFF; // main_data_begin reaches before the stream
    broken[5] = 0x80;
    let mut data = impulse_frame();
    data.extend_from_slice(&st);
    data.extend_from_slice(&impulse_frame());
    data.extend_from_slice(&broken);
    let (mut a, mut b) = (FrameDecoder::new(), FrameDecoder::new());
    for f in FrameIter::new(&data) {
        let mut native = Vec::new();
        let want = a.decode_frame_native(&f.header, f.bytes, &mut native);
        let (mut left, mut right) = ([f32::NAN; 1152], [f32::NAN; 1152]);
        let got = b.decode_frame_planar(&f.header, f.bytes, &mut left, &mut right);
        assert_eq!(got, want);
        let ch = usize::from(want.1);
        for (i, frame) in native.chunks_exact(ch).enumerate() {
            assert_eq!(frame[0].to_bits(), left[i].to_bits());
            if ch == 2 {
                assert_eq!(frame[1].to_bits(), right[i].to_bits());
            }
        }
        // A mono frame leaves the second slice alone.
        assert_eq!(right.iter().all(|v| v.is_nan()), ch == 1);
    }
    // Slices that are too short: the state still advances, nothing is written past them.
    let (mut cut, mut whole) = (FrameDecoder::new(), FrameDecoder::new());
    let first = FrameIter::new(&data).next().unwrap();
    let mut short = [f32::NAN; 600];
    cut.decode_frame_planar(&first.header, first.bytes, &mut short, &mut []);
    let mut full = [0.0f32; 1152];
    whole.decode_frame_planar(&first.header, first.bytes, &mut full, &mut []);
    assert!(short
        .iter()
        .zip(&full)
        .all(|(got, want)| got.to_bits() == want.to_bits()));
    let (mut next_cut, mut next_whole) = (Vec::new(), Vec::new());
    cut.decode_frame_native(&first.header, first.bytes, &mut next_cut);
    whole.decode_frame_native(&first.header, first.bytes, &mut next_whole);
    assert_eq!(next_cut, next_whole);
}
