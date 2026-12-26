//! The fast DCT kernels against direct `f64` sums with `std` `cos` (task D-07).
#![allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]

extern crate std;

use super::*;
use std::f64::consts::PI;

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

fn dct4_f64(x: &[f32]) -> std::vec::Vec<f64> {
    let l = x.len() as f64;
    (0..x.len())
        .map(|m| {
            x.iter()
                .enumerate()
                .map(|(k, &v)| f64::from(v) * (PI / l * (m as f64 + 0.5) * (k as f64 + 0.5)).cos())
                .sum()
        })
        .collect()
}

fn dct2_f64(x: &[f32]) -> std::vec::Vec<f64> {
    let l = x.len() as f64;
    (0..x.len())
        .map(|n| {
            x.iter()
                .enumerate()
                .map(|(k, &v)| {
                    f64::from(v) * (PI * n as f64 * (2 * k + 1) as f64 / (2.0 * l)).cos()
                })
                .sum()
        })
        .collect()
}

/// Max of `|Δ| / Σ|x|` over the outputs.
fn rel_err(got: &[f32], want: &[f64], x: &[f32]) -> f64 {
    let sum: f64 = x.iter().map(|v| f64::from(v.abs())).sum();
    got.iter()
        .zip(want)
        .map(|(&g, &w)| (f64::from(g) - w).abs() / sum)
        .fold(0.0, f64::max)
}

#[test]
fn dct4_18_and_6_vs_f64() {
    let mut rng = Rng(7);
    let (mut w18, mut w6) = (0.0f64, 0.0f64);
    for _ in 0..2000 {
        let x: [f32; 18] = core::array::from_fn(|_| rng.f());
        w18 = w18.max(rel_err(&dct4_18(&x), &dct4_f64(&x), &x));
        let x6: [f32; 6] = core::array::from_fn(|_| rng.f());
        w6 = w6.max(rel_err(&dct4_6(&x6), &dct4_f64(&x6), &x6));
    }
    std::println!("dct4_18 max |Δ|/Σ|x| {w18:.3e}, dct4_6 {w6:.3e}");
    assert!(w18 <= 2f64.powi(-20), "{w18}");
    assert!(w6 <= 2f64.powi(-20), "{w6}");
}

#[test]
fn dct2_32_and_dct4_pow2_vs_f64() {
    let mut rng = Rng(11);
    let mut worst = 0.0f64;
    for _ in 0..2000 {
        let x: [f32; 32] = core::array::from_fn(|_| rng.f());
        worst = worst.max(rel_err(&dct2_32(&x), &dct2_f64(&x), &x));
        for l in [1usize, 2, 4, 8, 16] {
            let mut y = [0.0f32; 16];
            dct4_pow2(&x[..l], &mut y[..l]);
            let e = rel_err(&y[..l], &dct4_f64(&x[..l]), &x[..l]);
            assert!(e <= 2f64.powi(-20), "dct4 L {l}: {e}");
            let mut a = [0.0f32; 32];
            dct2_pow2(&x[..l], &mut a[..l]);
            let e = rel_err(&a[..l], &dct2_f64(&x[..l]), &x[..l]);
            assert!(e <= 2f64.powi(-20), "dct2 L {l}: {e}");
        }
    }
    std::println!("dct2_32 max |Δ|/Σ|x| {worst:.3e}");
    assert!(worst <= 2f64.powi(-20), "{worst}");
}

/// Hand-checkable values: unit impulses give one column of the transform matrix, whose
/// entries are exactly (up to the single twiddle rounding) grid cosines.
#[test]
fn impulses_give_matrix_columns() {
    for k in 0..18 {
        let mut x = [0.0f32; 18];
        x[k] = 1.0;
        let y = dct4_18(&x);
        for (m, &v) in y.iter().enumerate() {
            let want = cos72(((2 * m + 1) * (2 * k + 1)) as i32);
            assert!((v - want).abs() <= 4e-7, "18: k {k} m {m}: {v} vs {want}");
        }
    }
    for k in 0..6 {
        let mut x = [0.0f32; 6];
        x[k] = 1.0;
        let y = dct4_6(&x);
        for (m, &v) in y.iter().enumerate() {
            let want = cos72((3 * (2 * m + 1) * (2 * k + 1)) as i32);
            assert!((v - want).abs() <= 4e-7, "6: k {k} m {m}: {v} vs {want}");
        }
    }
    // DC input of the DCT-II: A_0 = Σ s = 32 exactly, every other A_n = 0 up to rounding.
    let a = dct2_32(&[1.0; 32]);
    assert_eq!(a[0].to_bits(), 32.0f32.to_bits());
    assert!(a[1..].iter().all(|v| v.abs() <= 1e-5), "{a:?}");
    // s_0 = 1: A_n = cos(π n / 64) = R[n] (n ≤ 32).
    let mut s = [0.0f32; 32];
    s[0] = 1.0;
    let a = dct2_32(&s);
    for (n, &v) in a.iter().enumerate() {
        assert!((v - sori_mp3_core::synth::R[n]).abs() <= 4e-7, "n {n}: {v}");
    }
}

/// Inputs for bit-identity checks: random values of several magnitudes, exact zeros of
/// both signs, single impulses, denormals and large values.
fn identity_inputs<const N: usize>(rng: &mut Rng, round: usize) -> [f32; N] {
    core::array::from_fn(|k| {
        let v = rng.f();
        match round % 8 {
            0 => v,
            1 => v * 1.0e-30,
            2 => v * 1.0e30,
            3 => {
                if rng.f() > 0.0 {
                    0.0
                } else {
                    v
                }
            }
            4 => {
                if rng.f() > 0.3 {
                    -0.0
                } else {
                    v
                }
            }
            5 => {
                if k == round % N {
                    v
                } else {
                    0.0
                }
            }
            6 => v * f32::MIN_POSITIVE,
            _ => {
                if k % 2 == 0 {
                    -0.0
                } else {
                    0.0
                }
            }
        }
    })
}

/// D-16: the straight-line 32-point DCT-II is the loop form, bit for bit.
#[test]
fn dct2_32_is_the_loop_form_bit_for_bit() {
    let mut rng = Rng(0x0D16);
    for round in 0..40_000 {
        let x: [f32; 32] = identity_inputs(&mut rng, round);
        let fast = dct2_32(&x).map(f32::to_bits);
        let slow = dct2_32_loops(&x).map(f32::to_bits);
        assert_eq!(fast, slow, "round {round}: {x:?}");
    }
}
