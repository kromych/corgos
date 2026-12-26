//! Power functions for requantisation, shared by the decoder and the encoder (task D-04,
//! `docs/design/03-requantize-stereo.md` §3, decisions D-0012, D-0013, D-0029, D-0041 ②).
//!
//! - [`pow43`]: `n^(4/3)` for the quantised magnitudes `n = |is| ∈ 0..=8206` (D-0044).
//!   Values below [`POW43_TABLE_LEN`] come from the const table [`POW43`]; larger values
//!   are computed at run time with the **same** `const fn` ([`pow43_f32`]), so both paths
//!   give identical bits (design 03 §3.5 option B).
//! - [`gain`]: `2^(q/4)` for the integer gain exponent `q ∈ [Q_MIN, Q_MAX]` (design 03 §2.2)
//!   from the const table [`GAIN`].
//!
//! Every value is the correctly rounded `f32` (round to nearest even) of the exact result
//! (design 03 §3.2): it is computed in `f64` with `+ − × ÷` only — no libm, no `mul_add` —
//! and rounded to `f32` once. IEEE 754 basic operations are correctly rounded on every
//! target, and Rust never contracts `a * b + c` into an FMA, so const evaluation and run
//! time give the same bits on x86-64, aarch64 and wasm32 (D-0012). The unit tests prove the
//! rounding of all 8207 `POW43` values with integer arithmetic only (design 03 §3.3).

/// Cube root of `x ≥ 0` by Newton's method with a fixed number of steps (design 03 §3.3).
///
/// The start value is the smallest power of two whose cube is at least `x`, then 8 Newton
/// steps `y ← (2y + x/y²)/3`. Six steps already give correctly rounded `n^(4/3)` for every
/// `n ∈ 1..=8206` (design 03 §3.3); 8 leaves a margin. Only meant for moderate `x` (the
/// doubling loop runs `log2(x)/3` times); non-finite or negative input returns 0.
#[must_use]
pub const fn cbrt_f64(x: f64) -> f64 {
    // Rejects 0, negatives, NaN and +∞.
    if x.is_nan() || x <= 0.0 || x == f64::INFINITY {
        return 0.0;
    }
    let mut y = 1.0f64;
    while y * y * y < x {
        y *= 2.0;
    }
    let mut i = 0;
    while i < 8 {
        y = (2.0 * y + x / (y * y)) / 3.0;
        i += 1;
    }
    y
}

/// Square root of `x > 0` by Newton's method with a fixed number of steps (design 04 §7.3,
/// same pattern as [`cbrt_f64`]): start at the smallest power of two whose square is at
/// least `x`, then 8 steps `y ← ½(y + x/y)`. Used for the alias-reduction coefficients
/// (Table B.9) whose arguments lie in `[1, 1.36]`; non-finite or non-positive input
/// returns 0.
#[must_use]
// Fixed operation order `0.5 · (y + x/y)` (D-0012); `f64::midpoint` gives the same bits
// here but needs a newer toolchain than `rust-version` in const context.
#[allow(unknown_lints, clippy::manual_midpoint)]
pub const fn sqrt_f64(x: f64) -> f64 {
    if x.is_nan() || x <= 0.0 || x == f64::INFINITY {
        return 0.0;
    }
    let mut y = 1.0f64;
    while y * y < x {
        y *= 2.0;
    }
    let mut i = 0;
    while i < 8 {
        y = 0.5 * (y + x / y);
        i += 1;
    }
    y
}

/// `n^(4/3)` rounded to `f32` once: `(n · ∛n)` in `f64`, then `as f32` (design 03 §3.3).
#[must_use]
pub const fn pow43_f32(n: u32) -> f32 {
    let x = n as f64;
    #[allow(clippy::cast_possible_truncation)] // the single f64 → f32 rounding (design 03 §3.3)
    let r = (x * cbrt_f64(x)) as f32;
    r
}

/// Number of entries of [`POW43`]; larger magnitudes are computed by [`pow43_f32`]
/// (D-0041 ②: 1024 const entries, 4 KB).
pub const POW43_TABLE_LEN: usize = 1024;

/// `POW43[n] = n^(4/3)` for `n < 1024`, generated at compile time by [`pow43_f32`].
pub static POW43: [f32; POW43_TABLE_LEN] = {
    let mut t = [0.0f32; POW43_TABLE_LEN];
    let mut n = 0;
    while n < POW43_TABLE_LEN {
        #[allow(clippy::cast_possible_truncation)] // n < 1024
        let v = pow43_f32(n as u32);
        t[n] = v;
        n += 1;
    }
    t
};

/// `n^(4/3)` as `f32` for any `n` (table for `n < 1024`, else [`pow43_f32`]; same bits).
#[must_use]
#[inline]
pub fn pow43(n: u16) -> f32 {
    match POW43.get(usize::from(n)) {
        Some(&v) => v,
        None => pow43_f32(u32::from(n)),
    }
}

/// `2^(k/4)` for `k = 0..4` as `f64` literals; each is the correctly rounded `f64` of the
/// exact value (design 03 §3.4; checked in the tests: `QUARTER[2] == SQRT_2` and
/// `QUARTER[k]^4 ≈ 2^k`).
pub const QUARTER: [f64; 4] = [
    1.0,
    1.189_207_115_002_721,
    core::f64::consts::SQRT_2,
    1.681_792_830_507_429,
];

/// `2^(q/4)` rounded to `f32` once: `QUARTER[q mod 4] · 2^⌊q/4⌋` in `f64` (multiplying by a
/// power of two is exact in the normal range), then `as f32` (design 03 §3.4).
#[must_use]
pub const fn gain_f32(q: i32) -> f32 {
    let exp2 = q.div_euclid(4);
    let frac = q.rem_euclid(4) as usize;
    let mut scale = 1.0f64;
    let mut step = 0;
    while step < exp2.unsigned_abs() {
        scale = if exp2 > 0 { scale * 2.0 } else { scale * 0.5 };
        step += 1;
    }
    #[allow(clippy::cast_possible_truncation)] // the single f64 → f32 rounding
    let r = (QUARTER[frac] * scale) as f32;
    r
}

/// Smallest gain exponent: `(0 − 210) − 8·7 − 4·(31 + 0)` (design 03 §2.2; LSF intensity
/// right channel with 5-bit scalefactors).
pub const Q_MIN: i32 = -390;
/// Largest gain exponent: `255 − 210`.
pub const Q_MAX: i32 = 45;
/// Number of entries of [`GAIN`] (436).
pub const GAIN_LEN: usize = (Q_MAX - Q_MIN + 1) as usize;

/// `GAIN[q − Q_MIN] = 2^(q/4)` for `q ∈ [Q_MIN, Q_MAX]`, generated by [`gain_f32`].
pub static GAIN: [f32; GAIN_LEN] = {
    let mut t = [0.0f32; GAIN_LEN];
    let mut i = 0;
    while i < GAIN_LEN {
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)] // i < 436
        let v = gain_f32(i as i32 + Q_MIN);
        t[i] = v;
        i += 1;
    }
    t
};

/// `2^(q/4)` as `f32`. Inside `[Q_MIN, Q_MAX]` (every exponent a valid stream can produce)
/// this is a table lookup; outside it falls back to [`gain_f32`] on the clamped exponent
/// (same bits as a larger table would hold; below `2^-150` the result is 0; above
/// `Q_MAX`, impossible for `global_gain ≤ 255`, it saturates at `GAIN[Q_MAX]`).
#[must_use]
#[inline]
pub fn gain(q: i32) -> f32 {
    let idx = q.wrapping_sub(Q_MIN);
    match usize::try_from(idx).ok().and_then(|i| GAIN.get(i)) {
        Some(&v) => v,
        None => gain_f32(q.clamp(-1024, Q_MAX)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        clippy::float_cmp,
        clippy::needless_range_loop
    )]
    use super::*;

    /// `x = m · 2^e` with `m` odd or zero — compares `x³` with `n⁴` exactly.
    /// Returns `m³·2^(3e)` vs `n⁴` as an ordering.
    fn cmp_cube(m: u128, e: i32, n4: u128) -> core::cmp::Ordering {
        let m3 = m * m * m; // m < 2^26 → m³ < 2^78
        if e >= 0 {
            let s = (3 * e) as u32;
            // m³·2^s vs n⁴; if the shift overflows the left side is huge.
            match m3.checked_shl(s) {
                Some(l) if l >> s == m3 => l.cmp(&n4),
                _ => core::cmp::Ordering::Greater,
            }
        } else {
            let s = (-3 * e) as u32;
            match n4.checked_shl(s) {
                Some(r) if r >> s == n4 => m3.cmp(&r),
                _ => core::cmp::Ordering::Less,
            }
        }
    }

    /// Decompose a positive normal `f32` into `(M, e)` with `r = M · 2^e`, `M` 24-bit.
    fn decompose(r: f32) -> (u128, i32) {
        let b = r.to_bits();
        let exp = ((b >> 23) & 0xFF) as i32;
        assert!(exp > 0 && exp < 255, "not a normal number");
        (u128::from((b & 0x7F_FFFF) | 0x80_0000), exp - 127 - 23)
    }

    /// Design 03 §3.3 / §9.2 ①: every `POW43` value for `n ∈ 0..=8206` (D-0044) is the
    /// correctly rounded `f32` of `n^(4/3)`, proved with integers only: the two midpoints
    /// `r⁻`, `r⁺` around `r` satisfy `(r⁻)³ ≤ n⁴ ≤ (r⁺)³`.
    #[test]
    fn pow43_correctly_rounded_0_to_8206() {
        assert_eq!(pow43(0).to_bits(), 0);
        for n in 1u16..=8206 {
            let r = pow43(n);
            assert_eq!(r.to_bits(), pow43_f32(u32::from(n)).to_bits());
            let n4 = u128::from(n).pow(4);
            let (m, e) = decompose(r);
            // Upper midpoint (2M+1)·2^(e−1).
            let up = cmp_cube(2 * m + 1, e - 1, n4);
            // Lower midpoint: at a power of two the lower neighbour is half as far.
            let lo = if m == 1 << 23 {
                cmp_cube(4 * m - 1, e - 2, n4)
            } else {
                cmp_cube(2 * m - 1, e - 1, n4)
            };
            assert!(
                up != core::cmp::Ordering::Less && lo != core::cmp::Ordering::Greater,
                "n = {n}: {r} is not correctly rounded"
            );
            // Exact cubes give exact integers: (k³)^(4/3) = k⁴.
            let k = (1u32..=21).find(|k| k * k * k == u32::from(n));
            if let Some(k) = k {
                assert_eq!(r, (k * k * k * k) as f32, "n = {n}");
            }
        }
    }

    #[test]
    fn pow43_table_and_runtime_paths_agree() {
        for n in 0..POW43_TABLE_LEN {
            assert_eq!(POW43[n].to_bits(), pow43_f32(n as u32).to_bits());
        }
        // Spot values.
        assert_eq!(pow43(1), 1.0);
        assert_eq!(pow43(8), 16.0);
        assert_eq!(pow43(27), 81.0);
        assert_eq!(pow43(1000), 10_000.0);
        assert_eq!(pow43(8000), 160_000.0);
    }

    #[test]
    fn cbrt_edge_inputs() {
        assert_eq!(cbrt_f64(0.0), 0.0);
        assert_eq!(cbrt_f64(-1.0), 0.0);
        assert_eq!(cbrt_f64(f64::NAN), 0.0);
        assert_eq!(cbrt_f64(f64::INFINITY), 0.0);
        assert_eq!(cbrt_f64(1.0), 1.0);
        assert_eq!(cbrt_f64(8.0), 2.0);
    }

    #[test]
    fn quarter_literals() {
        assert_eq!(QUARTER[2], core::f64::consts::SQRT_2);
        for (k, &q) in QUARTER.iter().enumerate() {
            let p4 = q * q * q * q;
            let want = f64::from(1u8 << k);
            // Rounding of the literal (½ ulp) times 4, plus three products: well under 8 ulp.
            assert!((p4 - want).abs() <= 8.0 * f64::EPSILON * want, "k = {k}");
        }
    }

    /// Design 03 §9.2 ①: `GAIN[q+4] == 2·GAIN[q]` exactly; `GAIN[q]·GAIN[−q]` within 1 ulp
    /// of 1.
    #[test]
    fn gain_table_properties() {
        assert_eq!(GAIN_LEN, 436);
        assert_eq!(gain(0), 1.0);
        assert_eq!(gain(4), 2.0);
        assert_eq!(gain(-8), 0.25);
        assert_eq!(gain(2), core::f32::consts::SQRT_2);
        for q in Q_MIN..=Q_MAX - 4 {
            assert_eq!(gain(q + 4), 2.0 * gain(q), "q = {q}");
        }
        let one_ulp_hi = 1.0f32.to_bits() + 1;
        let one_ulp_lo = 1.0f32.to_bits() - 1;
        for q in -Q_MAX..=Q_MAX {
            let p = (gain(q) * gain(-q)).to_bits();
            assert!(p >= one_ulp_lo && p <= one_ulp_hi, "q = {q}");
        }
        for (i, &g) in GAIN.iter().enumerate() {
            assert_eq!(g.to_bits(), gain_f32(i as i32 + Q_MIN).to_bits());
            assert!(g.is_normal());
        }
        // Outside the table: same function, clamped; tiny exponents flush to 0.
        assert_eq!(gain(-394), gain(-390) * 0.5);
        assert_eq!(gain(-2000), 0.0);
        assert_eq!(gain(i32::MIN), 0.0);
        assert!(gain(i32::MAX).is_finite());
    }
}
