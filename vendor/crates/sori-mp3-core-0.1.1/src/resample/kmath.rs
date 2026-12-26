//! Private `no_std` maths for the resampler table (design 18 §3.5, D-0182 ④): `sin`, `sqrt`
//! and the modified Bessel function `I0` from `+ − × ÷`, comparisons and bit operations only —
//! no libm, no FMA, fixed operation order (D-0012).
//!
//! Accuracy is checked only over the table's arguments (|x| ≤ about 860 rad for `sin`,
//! `0 ≤ x ≤ 1` for `sqrt`, `I0` argument ≤ 9); these are not general-purpose functions.

// Casts are floor/exponent arithmetic on values whose range is stated at each function.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]

const PI: f64 = core::f64::consts::PI;
const TWO_PI: f64 = 2.0 * core::f64::consts::PI;

/// `⌊v⌋` for `|v| < 2^62` (an `as i64` cast truncates toward zero).
pub(crate) fn floor_i64(v: f64) -> i64 {
    let t = v as i64;
    if (t as f64) > v {
        t - 1
    } else {
        t
    }
}

/// `⌈v⌉` for `0 ≤ v < 2^62`.
pub(crate) fn ceil_usize(v: f64) -> usize {
    let t = v as usize;
    if (t as f64) < v {
        t + 1
    } else {
        t
    }
}

/// `|v|`.
pub(crate) fn abs(v: f64) -> f64 {
    if v < 0.0 {
        -v
    } else {
        v
    }
}

/// `sin x`: fold to `[−π, π]` with `k = ⌊x/2π + ½⌋`, reflect to `[−π/2, π/2]`, Taylor series
/// to `x^27` (18 §3.5; the folding error grows with `|x|`).
pub(crate) fn sin_f64(x: f64) -> f64 {
    let k = floor_i64(x / TWO_PI + 0.5);
    let mut y = x - (k as f64) * TWO_PI;
    if y > PI / 2.0 {
        y = PI - y;
    } else if y < -PI / 2.0 {
        y = -PI - y;
    }
    let y2 = y * y;
    let mut term = y;
    let mut s = y;
    for n in 1..14u32 {
        term *= -y2 / f64::from((2 * n) * (2 * n + 1));
        s += term;
    }
    s
}

/// `√x`: first guess from the exponent bits, then 6 Newton steps; `x ≤ 0` gives 0.
pub(crate) fn sqrt_f64(x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    let mut g = f64::from_bits((x.to_bits() >> 1) + (1023u64 << 51));
    for _ in 0..6 {
        g = 0.5 * (g + x / g);
    }
    g
}

/// `I0(x) = Σ ((x/2)^k / k!)²`, `k < 60`, stopping when a term is below `sum·10⁻¹⁷`.
pub(crate) fn bessel_i0(x: f64) -> f64 {
    let mut sum = 1.0;
    let mut term = 1.0;
    let q = x * x / 4.0;
    for k in 1..60u32 {
        let kf = f64::from(k);
        term *= q / (kf * kf);
        sum += term;
        if term < sum * 1e-17 {
            break;
        }
    }
    sum
}

#[cfg(test)]
#[allow(clippy::float_cmp, clippy::unreadable_literal)]
mod tests {
    extern crate std;
    use super::*;

    /// 18 §7 ⑫: `sin_f64` against the platform `sin` on a 10⁵-point grid over ±1000 rad.
    #[test]
    fn sin_matches_platform_on_grid() {
        let mut worst = 0.0f64;
        for i in 0..=100_000i32 {
            let x = -1000.0 + 2000.0 * f64::from(i) / 100_000.0;
            let d = abs(sin_f64(x) - std::primitive::f64::sin(x));
            worst = worst.max(d);
        }
        assert!(worst <= 1e-12, "max |sin_f64 − sin| = {worst:e}");
    }

    /// 18 §7 ⑫: `sqrt_f64` relative error ≤ 2⁻⁵² on `[0, 1]` (the table range) and beyond.
    #[test]
    fn sqrt_matches_platform() {
        let eps = f64::EPSILON / 2.0; // 2^-53 … the bound is 2^-52
        let mut x = 1e-30f64;
        while x < 1e30 {
            for m in [1.0, 1.1, 1.37, 1.5, 1.999, 2.5, 3.3, 7.1] {
                let v = x * m;
                let want = std::primitive::f64::sqrt(v);
                let rel = abs(sqrt_f64(v) - want) / want;
                assert!(rel <= 2.0 * eps, "sqrt({v:e}) rel {rel:e}");
            }
            x *= 3.7;
        }
        for i in 0..=10_000u32 {
            let v = f64::from(i) / 10_000.0;
            let want = std::primitive::f64::sqrt(v);
            let got = sqrt_f64(v);
            assert!(abs(got - want) <= 2.0 * eps * want, "sqrt({v})");
        }
        assert_eq!(sqrt_f64(0.0), 0.0);
        assert_eq!(sqrt_f64(-1.0), 0.0);
    }

    #[test]
    fn floor_ceil_helpers() {
        assert_eq!(floor_i64(-0.5), -1);
        assert_eq!(floor_i64(-1.0), -1);
        assert_eq!(floor_i64(2.7), 2);
        assert_eq!(ceil_usize(72.0), 72);
        assert_eq!(ceil_usize(72.000_000_000_000_01), 73);
        assert_eq!(ceil_usize(33.07), 34);
    }

    #[test]
    fn bessel_known_values() {
        // I0(0) = 1, I0(1) = 1.2660658777520082, I0(9) = 1093.5883545113745
        assert_eq!(bessel_i0(0.0), 1.0);
        assert!(abs(bessel_i0(1.0) - 1.266_065_877_752_008_2) < 1e-15);
        assert!(abs(bessel_i0(9.0) / 1_093.588_354_511_374_5 - 1.0) < 1e-14);
    }
}
