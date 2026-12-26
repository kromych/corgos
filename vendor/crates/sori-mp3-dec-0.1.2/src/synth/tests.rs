#![allow(clippy::float_cmp, clippy::cast_precision_loss)]

use super::*;
use sori_mp3_core::synth::{D_K, R};

#[test]
fn zero_in_zero_out() {
    let mut st = SynthState::new();
    let pcm = st.granule(0, &[[0.0; 18]; 32]);
    assert!(pcm.iter().all(|&x| x.to_bits() == 0));
}

#[test]
fn first_step_impulse_hand_computed() {
    // S = (1, 0, …): only V[0..64] is nonzero after the first step, V[i] = N_i0 =
    // cos((16 + i) π / 64). U[0..32] = V[0..32] are the only nonzero U, so
    // out[j] = N_j0 · D[j] with N_j0 = R[16 + j] (j ≤ 16) or −R[48 − j] (j > 16).
    let mut v = [0.0f32; V_LEN];
    let mut s = [0.0f32; 32];
    s[0] = 1.0;
    let out = synth_step(&s, &mut v);
    for j in 0..32 {
        let n = if j <= 16 { R[16 + j] } else { -R[48 - j] };
        assert_eq!(out[j], n * (D_K[j] as f32 / 65536.0), "j = {j}");
    }
    // V[16] = cos(π/2) is exactly 0, V[32 + i] mirrors as cos((48 + i)π/64).
    assert_eq!(v[16], 0.0);
}

#[test]
fn shift_moves_v_by_64() {
    let mut v = [0.0f32; V_LEN];
    let mut s = [0.0f32; 32];
    s[3] = 0.5;
    let _ = synth_step(&s, &mut v);
    let first: [f32; 64] = core::array::from_fn(|i| v[i]);
    let _ = synth_step(&[0.0; 32], &mut v);
    assert_eq!(&v[64..128], &first[..]);
    assert!(v[..64].iter().all(|&x| x == 0.0));
}

#[test]
fn channels_are_independent_and_reset_clears() {
    let mut st = SynthState::new();
    let mut sbs = [[0.0f32; 18]; 32];
    sbs[1][17] = 1.0; // last step: rings into the next granule
    let a = st.granule(0, &sbs);
    // Channel 1 has not seen anything: zero input stays zero.
    let b = st.granule(1, &[[0.0; 18]; 32]);
    assert!(b.iter().all(|&x| x == 0.0));
    // Channel 0 rings on into the next granule (512-tap window, design 05 §8.4).
    let c = st.granule(0, &[[0.0; 18]; 32]);
    assert!(a.iter().any(|&x| x != 0.0));
    assert!(c[..32].iter().any(|&x| x != 0.0));
    st.reset();
    assert_eq!(st, SynthState::new());
}

#[test]
fn delay_and_unit_gain_on_dc_subband() {
    // A constant input in subband 0 settles to a constant output after the 512-tap
    // window has filled (16 steps); gain ≈ Σ… is a property of the filterbank, here we
    // only check that it is finite, settles and is the same from step to step.
    let mut v = [0.0f32; V_LEN];
    let mut s = [0.0f32; 32];
    s[0] = 0.25;
    let mut last = [0.0f32; 32];
    for _ in 0..40 {
        last = synth_step(&s, &mut v);
    }
    let again = synth_step(&s, &mut v);
    assert_eq!(last, again);
    assert!(last.iter().all(|x| x.is_finite()));
}

/// Uniform `[-a, a]` from a small xorshift generator.
struct Rng(u64);
impl Rng {
    fn uniform(&mut self, a: f32) -> f32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 40) as f32 / (1u64 << 24) as f32 * 2.0 - 1.0) * a
    }
}

/// Design 05 §4.3 "fast vs slow": random subband input `|S| ≤ 1`, 10 000 steps, every
/// output sample `|Δ| ≤ 2⁻¹⁷` (D-07).
#[test]
fn fast_vs_slow_reference() {
    extern crate std;
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    let mut v = [0.0f32; V_LEN];
    let mut fast = SynthChannel::new();
    let mut worst = 0.0f32;
    for step in 0..10_000 {
        let a = [1.0f32, 0.1, 1e-3, 1.0][step / 2500];
        let s: [f32; 32] = core::array::from_fn(|_| rng.uniform(a));
        let want = synth_step(&s, &mut v);
        let got = fast.step(&s);
        for j in 0..32 {
            worst = worst.max((got[j] - want[j]).abs());
        }
    }
    std::println!("synth fast vs slow: max |Δ| {worst:.3e} (2^-17 = 7.63e-6)");
    assert!(worst <= 2f32.powi(-17), "max |Δ| {worst}");
}

/// The `V ← A` map: after any sequence of steps, the fast ring reproduces the reference
/// `V` exactly when the reference `V` is built from the same `A` (the map is pure index /
/// sign bookkeeping, design 05 §4.2 options 2, 3).
#[test]
fn ring_matches_v_built_from_dct() {
    let mut rng = Rng(3);
    let mut fast = SynthChannel::new();
    let mut v = [0.0f32; V_LEN];
    for _ in 0..40 {
        let s: [f32; 32] = core::array::from_fn(|_| rng.uniform(1.0));
        let got = fast.step(&s);
        // Reference V from the fast DCT-II.
        let a = dct2_32(&s);
        v.copy_within(0..V_LEN - 64, 64);
        for i in 0..64 {
            v[i] = match i {
                0..=15 => a[16 + i],
                16 => 0.0,
                17..=47 => -a[48 - i],
                _ => -a[i - 48],
            };
        }
        for j in 0..32 {
            let mut acc = 0.0f32;
            for i in 0..16 {
                let vi = 128 * (i / 2) + if i % 2 == 0 { j } else { 96 + j };
                acc += v[vi] * D[j + 32 * i];
            }
            assert_eq!(got[j].to_bits(), acc.to_bits(), "j {j}");
        }
    }
}

#[test]
fn fast_first_step_impulse_hand_computed() {
    // Same hand formula as the reference: out[j] = N_j0 · D[j], with A = DCT-II of the
    // impulse = cos(π n / 64) up to the DCT's rounding (one twiddle multiply chain).
    let mut st = SynthChannel::new();
    let mut s = [0.0f32; 32];
    s[0] = 1.0;
    let out = st.step(&s);
    for j in 0..32 {
        let n = if j <= 16 { R[16 + j] } else { -R[48 - j] };
        let want = n * (D_K[j] as f32 / 65536.0);
        assert!(
            (out[j] - want).abs() <= 1e-7,
            "j = {j}: {} vs {want}",
            out[j]
        );
    }
    assert_eq!(out[16].to_bits(), 0, "V[16] = 0 exactly");
}

/// D-16: the row-by-row window sum (and the straight-line DCT under it) gives the bits of
/// the sample-by-sample form, over a long run of steps so every ring position and both
/// parities are used, on dense, sparse, tiny and signed-zero input.
#[test]
fn step_is_the_sample_by_sample_form_bit_for_bit() {
    let mut seed = 0x0D16_0D16_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut fast = SynthChannel::new();
    let mut slow = SynthChannelRef::new();
    for t in 0..6000 {
        let kind = (t / 100) % 6;
        let s: [f32; 32] = core::array::from_fn(|k| {
            let r = next();
            #[allow(clippy::cast_precision_loss)]
            let v = ((r >> 40) as f32 / 8_388_608.0) - 1.0;
            match kind {
                1 => v * 1.0e-36,
                2 if r & 3 != 0 => 0.0,
                3 if r & 1 != 0 => -0.0,
                4 if k != t % 32 => 0.0,
                5 => 0.0,
                _ => v,
            }
        });
        let a = fast.step(&s).map(f32::to_bits);
        let b = slow.step(&s).map(f32::to_bits);
        assert_eq!(a, b, "step {t}");
    }
}
