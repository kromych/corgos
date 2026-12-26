//! Coefficients of the hybrid filterbank's MDCT stage, shared by the decoder (alias
//! reduction, IMDCT, windows — task D-05) and the encoder (MDCT analysis, alias butterfly).
//! Design: `docs/design/04-imdct.md` §2.2, §4, §7 (11172-3 §2.4.3.4.10.1–3, Table B.9).
//!
//! Every IMDCT and window coefficient of 11172-3 is `cos(π m / 72)` for an integer `m`
//! (design 04 §3, §7.1), so one quarter-period grid [`Q`] (`m = 0..=36`) holds them all:
//! [`cos72`] maps any `m` onto `±Q[r]` by symmetry, which is exact. The only rounding is
//! the single `f64 → f32` rounding of each `Q[m]`, computed at compile time with a fixed
//! 12-term Taylor polynomial (`+ − × ÷` only, no libm — D-0012). The alias-reduction
//! coefficients [`CS`], [`CA`] are computed the same way from the decimal `c_i` of
//! Table B.9 with [`sqrt_f64`].

use crate::pow::sqrt_f64;

/// `π` rounded to `f64` (design 04 §7.2: `3.141592653589793`).
const PI: f64 = core::f64::consts::PI;

/// `cos x` for `0 ≤ x ≤ π/4`: 12-term Taylor series in Horner form, fixed order
/// (design 04 §7.2). Truncation error `< (π/4)^26 / 26! ≈ 1e-29`.
pub(crate) const fn cos_taylor(x: f64) -> f64 {
    let x2 = x * x;
    let mut r = 1.0f64;
    let mut n = 12u32;
    while n >= 1 {
        r = 1.0 - x2 / (((2 * n - 1) * (2 * n)) as f64) * r;
        n -= 1;
    }
    r
}

/// `sin x` for `0 ≤ x ≤ π/4`: 12-term Taylor series in Horner form (design 04 §7.2).
pub(crate) const fn sin_taylor(x: f64) -> f64 {
    let x2 = x * x;
    let mut r = 1.0f64;
    let mut n = 12u32;
    while n >= 1 {
        r = 1.0 - x2 / (((2 * n) * (2 * n + 1)) as f64) * r;
        n -= 1;
    }
    x * r
}

/// `cos(π m / 72)` for `m ∈ 0..=36`, rounded to `f32` once (design 04 §7.2): the cosine
/// series for `m ≤ 18`, else the sine series of the complement `36 − m` (so `Q[36]` is
/// exactly 0, D-0045 ②).
#[must_use]
pub const fn q_f32(m: u32) -> f32 {
    let v = if m <= 18 {
        cos_taylor(PI * (m as f64) / 72.0)
    } else {
        sin_taylor(PI * ((36 - m) as f64) / 72.0)
    };
    #[allow(clippy::cast_possible_truncation)] // the single f64 → f32 rounding
    let r = v as f32;
    r
}

/// Number of grid points of [`Q`].
pub const Q_LEN: usize = 37;

/// `Q[m] = cos(π m / 72)`, `m = 0..=36` (design 04 §7.2 table; `Q[36] = 0`).
pub const Q: [f32; Q_LEN] = {
    let mut t = [0.0f32; Q_LEN];
    let mut m = 0;
    while m < Q_LEN {
        #[allow(clippy::cast_possible_truncation)] // m < 37
        let v = q_f32(m as u32);
        t[m] = v;
        m += 1;
    }
    t
};

/// `cos(π m / 72)` for any integer `m` from the grid [`Q`] (design 04 §7.1): period 144,
/// even, and `cos(π − θ) = −cos θ`. The result is `Q[r]` or `−Q[r]`, so it carries no
/// rounding of its own.
#[must_use]
#[allow(clippy::cast_sign_loss)] // 0 ≤ r ≤ 36 and 0 ≤ 72 − r ≤ 36 at the casts
pub const fn cos72(m: i32) -> f32 {
    let mut r = m.rem_euclid(144);
    if r > 72 {
        r = 144 - r;
    }
    if r > 36 {
        -Q[(72 - r) as usize]
    } else {
        Q[r as usize]
    }
}

/// The `c_i` of Table B.9 (11172-3 p.65), as printed.
pub const ALIAS_C: [f64; 8] = [
    -0.6, -0.535, -0.33, -0.185, -0.095, -0.041, -0.0142, -0.0037,
];

/// `(cs_i, ca_i) = (1, c_i) / √(1 + c_i²)` rounded to `f32` once each (design 04 §2.2, §7.3).
const fn alias_coef(c: f64) -> (f32, f32) {
    let s = sqrt_f64(1.0 + c * c);
    #[allow(clippy::cast_possible_truncation)] // the single f64 → f32 rounding
    let r = ((1.0 / s) as f32, (c / s) as f32);
    r
}

const fn alias_table(ca: bool) -> [f32; 8] {
    let mut t = [0.0f32; 8];
    let mut i = 0;
    while i < 8 {
        let (s, a) = alias_coef(ALIAS_C[i]);
        t[i] = if ca { a } else { s };
        i += 1;
    }
    t
}

/// Alias-reduction `cs_i` (Table B.9; bits in design 04 §2.2).
pub const CS: [f32; 8] = alias_table(false);
/// Alias-reduction `ca_i` (Table B.9; negative, bits in design 04 §2.2).
pub const CA: [f32; 8] = alias_table(true);

/// Which side of the codec runs the alias-reduction butterflies (D-0053 ⑦).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasDirection {
    /// Decoder alias reduction (11172-3 p.36): `(a, b) → (a·cs − b·ca, b·cs + a·ca)`.
    Decoder,
    /// Encoder alias "creation" (11172-3 Annex C, the inverse rotation):
    /// `(a, b) → (a·cs + b·ca, b·cs − a·ca)`.
    Encoder,
}

/// Alias butterflies of one subband boundary `sb ∈ 1..32` (11172-3 p.36, design 04 §2.1):
/// for `i = 0..8` the pair `(a, b) = (x[18sb − 1 − i], x[18sb + i])` is rotated by
/// `(CS[i], CA[i])` in the given direction, both outputs from the old values, `i`
/// ascending. Out-of-range indices (`sb = 0`, a short slice) are left alone; never panics.
pub fn alias_butterflies(x: &mut [f32], sb: usize, dir: AliasDirection) {
    for i in 0..8 {
        let (Some(lo), hi) = ((18 * sb).checked_sub(1 + i), 18 * sb + i) else {
            return;
        };
        let (Some(&a), Some(&b)) = (x.get(lo), x.get(hi)) else {
            return;
        };
        let (na, nb) = match dir {
            AliasDirection::Decoder => (a * CS[i] - b * CA[i], b * CS[i] + a * CA[i]),
            AliasDirection::Encoder => (a * CS[i] + b * CA[i], b * CS[i] - a * CA[i]),
        };
        x[lo] = na;
        x[hi] = nb;
    }
}

/// Short window `sin(π/12 (i + ½)) = cos72(33 − 6i)`, `i = 0..12` (11172-3 p.37,
/// design 04 §4.2, §7.1).
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)] // i < 12
pub const WIN_SHORT: [f32; 12] = {
    let mut t = [0.0f32; 12];
    let mut i = 0;
    while i < 12 {
        t[i] = cos72(33 - 6 * i as i32);
        i += 1;
    }
    t
};

/// Long windows (11172-3 p.37, design 04 §4.1) for `block_type` 0 (normal), 1 (start)
/// and 3 (stop), in that row order; see [`long_window`]. The long sine is
/// `sin(π/36 (i + ½)) = cos72(35 − 2i)`.
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)] // i < 36
pub const WIN_LONG: [[f32; 36]; 3] = {
    let mut t = [[0.0f32; 36]; 3];
    let mut i = 0;
    while i < 36 {
        let sine = cos72(35 - 2 * i as i32);
        // block_type 0: sine everywhere.
        t[0][i] = sine;
        // block_type 1: sine | 1 (18..24) | falling short half (24..30) | 0 (30..36).
        t[1][i] = if i < 18 {
            sine
        } else if i < 24 {
            1.0
        } else if i < 30 {
            WIN_SHORT[i - 18]
        } else {
            0.0
        };
        // block_type 3: 0 (0..6) | rising short half (6..12) | 1 (12..18) | sine.
        t[2][i] = if i < 6 {
            0.0
        } else if i < 12 {
            WIN_SHORT[i - 6]
        } else if i < 18 {
            1.0
        } else {
            sine
        };
        i += 1;
    }
    t
};

/// Long window row of [`WIN_LONG`] for `block_type` 0, 1 or 3 (`2`, short, has no long
/// window; the long subbands of a mixed block use type 0 — design 04 §5.1 — and any other
/// value maps to type 0 too).
#[must_use]
pub const fn long_window(block_type: u8) -> &'static [f32; 36] {
    match block_type {
        1 => &WIN_LONG[1],
        3 => &WIN_LONG[2],
        _ => &WIN_LONG[0],
    }
}

/// Argument index `m` of the long IMDCT coefficient `cos(π/72 (2i + 19)(2k + 1))`,
/// `i = 0..36`, `k = 0..18` (design 04 §3, §7.1).
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)] // i < 36, k < 18
pub const fn imdct36_m(i: usize, k: usize) -> i32 {
    ((2 * i + 19) * (2 * k + 1)) as i32
}

/// Argument index `m` of the short IMDCT coefficient `cos(π/24 (2i + 7)(2k + 1))`,
/// `i = 0..12`, `k = 0..6` (design 04 §3, §7.1).
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)] // i < 12, k < 6
pub const fn imdct12_m(i: usize, k: usize) -> i32 {
    (3 * (2 * i + 7) * (2 * k + 1)) as i32
}

#[cfg(test)]
mod tests;
