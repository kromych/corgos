//! Deterministic math kernels of the encoder's psychoacoustic model (design 06 §5.1–5.2,
//! D-0051 ⑩): the cosine grid [`G`] `= cos(π m/1024)`, a correctly rounded
//! [`sqrt_f32`], and [`ln_f32`] / [`exp10_f32`] / [`exp10_f64`] built from `+ − × ÷` and
//! bit manipulation only — no libm, no FMA, a fixed operation order (D-0012), so every target
//! gives the same bits.

// Short names follow the formulas of design 06 §5.2; casts are exponent/bit arithmetic on
// values whose ranges are stated at each function.
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]

use crate::mdct::{cos_taylor, sin_taylor};

const PI: f64 = core::f64::consts::PI;
const LN2: f64 = core::f64::consts::LN_2;
const LOG2_10: f64 = core::f64::consts::LOG2_10;

/// `cos(π m / 1024)` for `m ∈ 0..=512`, rounded to `f32` once (design 06 §5.1): the cosine
/// series for `m ≤ 256`, else the sine series of `512 − m` (so `G[512]` is exactly 0).
#[must_use]
pub const fn g_f32(m: u32) -> f32 {
    let v = if m <= 256 {
        cos_taylor(PI * (m as f64) / 1024.0)
    } else {
        sin_taylor(PI * ((512 - m) as f64) / 1024.0)
    };
    #[allow(clippy::cast_possible_truncation)] // the single f64 → f32 rounding
    let r = v as f32;
    r
}

/// Number of grid points of [`G`].
pub const G_LEN: usize = 513;

/// `G[m] = cos(π m / 1024)`, `m = 0..=512` (quarter period), generated at compile time.
pub const G: [f32; G_LEN] = {
    let mut t = [0.0f32; G_LEN];
    let mut m = 0;
    while m < G_LEN {
        #[allow(clippy::cast_possible_truncation)] // m ≤ 512
        {
            t[m] = g_f32(m as u32);
        }
        m += 1;
    }
    t
};

/// `cos(π m / 1024)` for any `m`, by symmetry from [`G`] (exact: only signs and indices).
#[must_use]
#[allow(clippy::cast_sign_loss, clippy::cast_possible_wrap)] // rem_euclid ≥ 0, small values
pub fn cos_grid(m: i32) -> f32 {
    let mut r = m.rem_euclid(2048) as u32;
    if r > 1024 {
        r = 2048 - r;
    }
    if r <= 512 {
        G[r as usize]
    } else {
        -G[(1024 - r) as usize]
    }
}

/// `sin(π m / 1024)` for any `m`: `cos(π (512 − m) / 1024)`.
#[must_use]
pub fn sin_grid(m: i32) -> f32 {
    cos_grid(512 - m)
}

/// Neighbouring `f32` values of a positive finite `r` (`r` itself if at the ends).
fn prev_up(r: f32) -> (f32, f32) {
    let b = r.to_bits();
    let prev = if b > 0 { f32::from_bits(b - 1) } else { r };
    let next = if r < f32::MAX {
        f32::from_bits(b + 1)
    } else {
        r
    };
    (prev, next)
}

/// Correctly rounded `√x` (bit-identical to IEEE `sqrt`; design 06 §5.2): Newton in `f64`
/// from a power-of-two start (exponent halved) for a fixed 6 steps, round to `f32`, then
/// pick among `r` and its two neighbours the one whose rounding interval holds `x` — the
/// interval ends `(r ± ½ulp)²` are exact in `f64` (≤ 52 significant bits). Negative input
/// and NaN give NaN, `±0` and `+∞` themselves.
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // exponent arithmetic
pub fn sqrt_f32(x: f32) -> f32 {
    if x.is_nan() || x < 0.0 {
        return f32::NAN;
    }
    if x == 0.0 || x == f32::INFINITY {
        return x;
    }
    let xd = f64::from(x);
    let e = ((xd.to_bits() >> 52) & 0x7ff) as i64 - 1023;
    let mut y = f64::from_bits(((e / 2 + 1023) as u64) << 52);
    let mut i = 0;
    while i < 6 {
        y = 0.5 * (y + xd / y);
        i += 1;
    }
    let mut r = y as f32;
    let (p, n) = prev_up(r);
    let lo = 0.5 * (f64::from(p) + f64::from(r));
    if xd < lo * lo {
        r = p;
    } else {
        let hi = 0.5 * (f64::from(r) + f64::from(n));
        if xd > hi * hi {
            r = n;
        }
    }
    r
}

/// `ln x` in `f64` for finite `x > 0`: `x = m·2^e` with `m ∈ [√½, √2)`, `s = (m−1)/(m+1)`,
/// `ln x = e·ln2 + 2(s + s³/3 + … + s¹⁵/15)` — eight odd terms in Horner form (design 06
/// §5.2; `|s| ≤ 0.1716`, truncation `< 1e-13` relative).
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
fn ln_pos(x: f64) -> f64 {
    let bits = x.to_bits();
    let mut e = ((bits >> 52) & 0x7ff) as i64 - 1023;
    let mut m = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | (1023u64 << 52));
    if m > core::f64::consts::SQRT_2 {
        m *= 0.5;
        e += 1;
    }
    let s = (m - 1.0) / (m + 1.0);
    let s2 = s * s;
    let mut p = 1.0 / 15.0;
    let mut k = 13u32;
    while k >= 1 {
        p = 1.0 / (k as f64) + s2 * p;
        if k == 1 {
            break;
        }
        k -= 2;
    }
    (e as f64) * LN2 + 2.0 * s * p
}

/// Natural logarithm, `f32` result ≤ 1 ulp (design 06 §5.2). `ln 0 = −∞`, `ln ∞ = ∞`,
/// negative input or NaN → NaN. Subnormal `f32` input is normal in `f64`.
#[must_use]
#[allow(clippy::cast_possible_truncation)] // the single f64 → f32 rounding
pub fn ln_f32(x: f32) -> f32 {
    if x.is_nan() || x < 0.0 {
        return f32::NAN;
    }
    if x == 0.0 {
        return f32::NEG_INFINITY;
    }
    if x == f32::INFINITY {
        return x;
    }
    ln_pos(f64::from(x)) as f32
}

/// `10^x` in `f64` (design 06 §5.2): `y = x·log₂10`, `n = round(y)`, `f = y − n ∈ [−½, ½]`,
/// `2^f = Σ_{k=0}^{13} (f·ln2)^k / k!` (14 terms, Horner), then `·2^n` by building the power
/// of two from its bits (in two steps near the ends of the exponent range). NaN → NaN,
/// overflow → `+∞`, underflow → 0.
#[must_use]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
pub fn exp10_f64(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    let y = x * LOG2_10;
    if y > 1100.0 {
        return f64::INFINITY;
    }
    if y < -1200.0 {
        return 0.0;
    }
    let n = if y >= 0.0 {
        (y + 0.5) as i64
    } else {
        -((-y + 0.5) as i64)
    };
    let t = (y - n as f64) * LN2;
    let mut p = 1.0f64;
    let mut k = 13u32;
    while k >= 1 {
        p = 1.0 + t / (k as f64) * p;
        k -= 1;
    }
    let pow2 = |e: i64| f64::from_bits(((e + 1023) as u64) << 52);
    if n > 1023 {
        p * pow2(1023) * pow2(n - 1023)
    } else if n < -1022 {
        p * pow2(-1022) * pow2((n + 1022).max(-1022))
    } else {
        p * pow2(n)
    }
}

/// `10^x`, `f32` result ≤ 1 ulp: [`exp10_f64`] rounded once (design 06 §5.2).
#[must_use]
#[allow(clippy::cast_possible_truncation)] // the single f64 → f32 rounding
pub fn exp10_f32(x: f32) -> f32 {
    exp10_f64(f64::from(x)) as f32
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        clippy::float_cmp
    )]
    extern crate std;
    use super::*;

    /// Distance in ulps between two finite `f32` of the same sign.
    fn ulps(a: f32, b: f32) -> u32 {
        if a == b {
            return 0;
        }
        assert_eq!(a.is_sign_negative(), b.is_sign_negative(), "{a} vs {b}");
        a.to_bits().abs_diff(b.to_bits())
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// 06 §7 ②: `G` equals `f64` `cos` rounded to `f32`, bit for bit; `G[512] = 0` exactly
    /// (where `std` gives `cos(π/2) ≈ 6e-17`).
    #[test]
    fn grid_matches_cos() {
        for (m, &g) in G.iter().enumerate().take(512) {
            let want = (PI * m as f64 / 1024.0).cos() as f32;
            assert_eq!(g.to_bits(), want.to_bits(), "G[{m}]");
        }
        assert_eq!(G[512].to_bits(), 0);
        assert_eq!(G[0], 1.0);
        for m in -3000..3000 {
            let want = (PI * f64::from(m) / 1024.0).cos();
            assert!((f64::from(cos_grid(m)) - want).abs() < 1e-7, "cos {m}");
            let want = (PI * f64::from(m) / 1024.0).sin();
            assert!((f64::from(sin_grid(m)) - want).abs() < 1e-7, "sin {m}");
        }
    }

    /// 06 §7 ②: `sqrt_f32` is bit-identical to IEEE `sqrt` — 10 000 samples per exponent
    /// (subnormals included) and the edges.
    #[test]
    fn sqrt_is_correctly_rounded() {
        let mut rng = Rng(0x5eed_1234_abcd_0001);
        for exp in 0u32..255 {
            for _ in 0..10_000 {
                let mant = (rng.next() as u32) & 0x007f_ffff;
                let x = f32::from_bits((exp << 23) | mant);
                assert_eq!(sqrt_f32(x).to_bits(), x.sqrt().to_bits(), "sqrt {x:e}");
            }
        }
        for x in [
            f32::MIN_POSITIVE,
            f32::from_bits(1),
            f32::MAX,
            1.0,
            2.0,
            4.0,
            0.25,
            f32::EPSILON,
            1.0 - f32::EPSILON / 2.0,
        ] {
            assert_eq!(sqrt_f32(x).to_bits(), x.sqrt().to_bits(), "sqrt {x:e}");
        }
        assert_eq!(sqrt_f32(0.0).to_bits(), 0);
        assert_eq!(sqrt_f32(-0.0).to_bits(), (-0.0f32).to_bits());
        assert_eq!(sqrt_f32(f32::INFINITY), f32::INFINITY);
        assert!(sqrt_f32(-1.0).is_nan() && sqrt_f32(f32::NAN).is_nan());
    }

    /// 06 §7 ②: `ln_f32` within 1 ulp of `std` `f64::ln` rounded to `f32`.
    #[test]
    fn ln_within_one_ulp() {
        let mut rng = Rng(0x0dd_ba11);
        for exp in 0u32..255 {
            for _ in 0..2_000 {
                let mant = (rng.next() as u32) & 0x007f_ffff;
                let x = f32::from_bits((exp << 23) | mant);
                if x == 0.0 {
                    continue;
                }
                let want = f64::from(x).ln() as f32;
                assert!(
                    ulps(ln_f32(x), want) <= 1,
                    "ln {x:e}: {} vs {want}",
                    ln_f32(x)
                );
            }
        }
        assert_eq!(ln_f32(1.0), 0.0);
        assert_eq!(ln_f32(0.0), f32::NEG_INFINITY);
        assert!(ln_f32(-1.0).is_nan());
    }

    /// 06 §7 ②: `exp10_f32` within 1 ulp of `std` `10^x` rounded to `f32` over the whole
    /// range that has normal `f32` results; `exp10_f64` within `1e-13` relative on the model's
    /// range (the rounding of `x·log₂10` dominates; the `f64` form only builds init tables).
    #[test]
    fn exp10_within_one_ulp() {
        let mut rng = Rng(0xfeed_f00d);
        for i in 0..200_000 {
            let x = -37.5 + 75.5 * ((rng.next() >> 11) as f64 / (1u64 << 53) as f64);
            let x = x as f32;
            let want = 10f64.powf(f64::from(x)) as f32;
            assert!(
                ulps(exp10_f32(x), want) <= 1,
                "#{i} exp10 {x}: {} vs {want}",
                exp10_f32(x)
            );
        }
        for k in -30..=30 {
            let want = 10f64.powi(k) as f32;
            assert!(ulps(exp10_f32(k as f32), want) <= 1, "10^{k}");
        }
        assert_eq!(exp10_f32(0.0), 1.0);
        for i in 0..100_000 {
            let x = -40.0 + 80.0 * ((rng.next() >> 11) as f64 / (1u64 << 53) as f64);
            let want = 10f64.powf(x);
            let got = exp10_f64(x);
            assert!(
                ((got - want) / want).abs() <= 1e-13,
                "#{i} exp10_f64 {x}: {got:e} vs {want:e}"
            );
        }
        assert_eq!(exp10_f64(400.0), f64::INFINITY);
        assert_eq!(exp10_f64(-400.0), 0.0);
    }
}
