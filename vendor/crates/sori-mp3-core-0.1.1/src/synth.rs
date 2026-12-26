//! Coefficients of the polyphase synthesis filterbank (11172-3 §2.4.3.2.2, Figure A.2,
//! Table B.3; design `docs/design/05-synthesis-filterbank.md` §3), shared by the decoder
//! (synthesis, task D-06) and the encoder (analysis window `C = D / 32`, Annex C).
//!
//! - [`R`]: quarter-period grid `cos(π m / 64)`, `m = 0..=32`, computed at compile time
//!   with the same fixed Taylor kernels as [`mdct`](crate::mdct) (design 05 §3.1, no libm
//!   — D-0012); [`ncoef`] maps any `m` to `±R[r]`, so every matrixing coefficient
//!   `N_ik = cos((16 + i)(2k + 1) π / 64)` carries a single rounding. `R[32]` is exactly 0
//!   (D-0045 05 ②).
//! - [`D_K`] / [`D`]: the synthesis window of Table B.3 (p.50–52) as `k / 65536` exactly
//!   (D-0045 05 ①). The 2⁻¹⁶ grid and the symmetry of the printed table are observed
//!   properties, used in tests only (D-0045 05 ③).

use crate::mdct::{cos_taylor, sin_taylor};

/// `π` rounded to `f64`.
const PI: f64 = core::f64::consts::PI;

/// `cos(π m / 64)` for `m ∈ 0..=32`, rounded to `f32` once (design 05 §3.1): the cosine
/// series for `m ≤ 16`, else the sine series of `32 − m` (so `R[32]` is exactly 0).
#[must_use]
pub const fn r_f32(m: u32) -> f32 {
    let v = if m <= 16 {
        cos_taylor(PI * (m as f64) / 64.0)
    } else {
        sin_taylor(PI * ((32 - m) as f64) / 64.0)
    };
    #[allow(clippy::cast_possible_truncation)] // the single f64 → f32 rounding
    let r = v as f32;
    r
}

/// Number of grid points of [`R`].
pub const R_LEN: usize = 33;

/// `R[m] = cos(π m / 64)`, `m = 0..=32` (design 05 §3.1 bit table; `R[32] = 0`).
pub const R: [f32; R_LEN] = {
    let mut t = [0.0f32; R_LEN];
    let mut m = 0;
    while m < R_LEN {
        #[allow(clippy::cast_possible_truncation)] // m < 33
        let v = r_f32(m as u32);
        t[m] = v;
        m += 1;
    }
    t
};

/// `cos(π m / 64)` for any integer `m` from the grid [`R`] (design 05 §3.1): period 128,
/// even, `cos(π − θ) = −cos θ`. Exactly `R[r]` or `−R[r]`.
#[must_use]
#[allow(clippy::cast_sign_loss)] // 0 ≤ r ≤ 32 and 0 ≤ 64 − r ≤ 32 at the casts
pub const fn ncoef(m: i32) -> f32 {
    let mut r = m.rem_euclid(128);
    if r > 64 {
        r = 128 - r;
    }
    if r > 32 {
        -R[(64 - r) as usize]
    } else {
        R[r as usize]
    }
}

/// Grid index `m = (16 + i)(2k + 1)` of the matrixing coefficient `N_ik`, `i = 0..64`,
/// `k = 0..32` (11172-3 p.31): `N_ik = ncoef(n_m(i, k))`.
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)] // i < 64, k < 32
pub const fn n_m(i: usize, k: usize) -> i32 {
    ((16 + i) * (2 * k + 1)) as i32
}

/// Number of synthesis window coefficients.
pub const D_LEN: usize = 512;

/// Synthesis window of Table B.3 (11172-3 p.50–52) in units of 2⁻¹⁶: `D[i] = D_K[i] / 65536`
/// (D-0045 05 ①). Transcribed from `docs/design/tables/synth-window-d.txt` (page images);
/// `|D_K| ≤ 75038 < 2²⁴`, so every value is exact in `f32`.
pub const D_K: [i32; D_LEN] = [
    0, -1, -1, -1, -1, -1, -1, -2, -2, -2, -2, -3, -3, -4, -4, -5, -5, -6, -7, -7, -8, -9, -10,
    -11, -13, -14, -16, -17, -19, -21, -24, -26, -29, -31, -35, -38, -41, -45, -49, -53, -58, -63,
    -68, -73, -79, -85, -91, -97, -104, -111, -117, -125, -132, -139, -147, -154, -161, -169, -176,
    -183, -190, -196, -202, -208, 213, 218, 222, 225, 227, 228, 228, 227, 224, 221, 215, 208, 200,
    189, 177, 163, 146, 127, 106, 83, 57, 29, -2, -36, -72, -111, -153, -197, -244, -294, -347,
    -401, -459, -519, -581, -645, -711, -779, -848, -919, -991, -1064, -1137, -1210, -1283, -1356,
    -1428, -1498, -1567, -1634, -1698, -1759, -1817, -1870, -1919, -1962, -2001, -2032, -2057,
    -2075, -2085, -2087, -2080, -2063, 2037, 2000, 1952, 1893, 1822, 1739, 1644, 1535, 1414, 1280,
    1131, 970, 794, 605, 402, 185, -45, -288, -545, -814, -1095, -1388, -1692, -2006, -2330, -2663,
    -3004, -3351, -3705, -4063, -4425, -4788, -5153, -5517, -5879, -6237, -6589, -6935, -7271,
    -7597, -7910, -8209, -8491, -8755, -8998, -9219, -9416, -9585, -9727, -9838, -9916, -9959,
    -9966, -9935, -9863, -9750, -9592, -9389, -9139, -8840, -8492, -8092, -7640, -7134, 6574, 5959,
    5288, 4561, 3776, 2935, 2037, 1082, 70, -998, -2122, -3300, -4533, -5818, -7154, -8540, -9975,
    -11455, -12980, -14548, -16155, -17799, -19478, -21189, -22929, -24694, -26482, -28289, -30112,
    -31947, -33791, -35640, -37489, -39336, -41176, -43006, -44821, -46617, -48390, -50137, -51853,
    -53534, -55178, -56778, -58333, -59838, -61289, -62684, -64019, -65290, -66494, -67629, -68692,
    -69679, -70590, -71420, -72169, -72835, -73415, -73908, -74313, -74630, -74856, -74992, 75038,
    74992, 74856, 74630, 74313, 73908, 73415, 72835, 72169, 71420, 70590, 69679, 68692, 67629,
    66494, 65290, 64019, 62684, 61289, 59838, 58333, 56778, 55178, 53534, 51853, 50137, 48390,
    46617, 44821, 43006, 41176, 39336, 37489, 35640, 33791, 31947, 30112, 28289, 26482, 24694,
    22929, 21189, 19478, 17799, 16155, 14548, 12980, 11455, 9975, 8540, 7154, 5818, 4533, 3300,
    2122, 998, -70, -1082, -2037, -2935, -3776, -4561, -5288, -5959, 6574, 7134, 7640, 8092, 8492,
    8840, 9139, 9389, 9592, 9750, 9863, 9935, 9966, 9959, 9916, 9838, 9727, 9585, 9416, 9219, 8998,
    8755, 8491, 8209, 7910, 7597, 7271, 6935, 6589, 6237, 5879, 5517, 5153, 4788, 4425, 4063, 3705,
    3351, 3004, 2663, 2330, 2006, 1692, 1388, 1095, 814, 545, 288, 45, -185, -402, -605, -794,
    -970, -1131, -1280, -1414, -1535, -1644, -1739, -1822, -1893, -1952, -2000, 2037, 2063, 2080,
    2087, 2085, 2075, 2057, 2032, 2001, 1962, 1919, 1870, 1817, 1759, 1698, 1634, 1567, 1498, 1428,
    1356, 1283, 1210, 1137, 1064, 991, 919, 848, 779, 711, 645, 581, 519, 459, 401, 347, 294, 244,
    197, 153, 111, 72, 36, 2, -29, -57, -83, -106, -127, -146, -163, -177, -189, -200, -208, -215,
    -221, -224, -227, -228, -228, -227, -225, -222, -218, 213, 208, 202, 196, 190, 183, 176, 169,
    161, 154, 147, 139, 132, 125, 117, 111, 104, 97, 91, 85, 79, 73, 68, 63, 58, 53, 49, 45, 41,
    38, 35, 31, 29, 26, 24, 21, 19, 17, 16, 14, 13, 11, 10, 9, 8, 7, 7, 6, 5, 5, 4, 4, 3, 3, 2, 2,
    2, 2, 1, 1, 1, 1, 1, 1,
];

/// Synthesis window `D[i] = D_K[i] / 65536` in `f32` (exact: integer below 2²⁴ divided
/// by a power of two).
#[allow(clippy::cast_precision_loss)] // |D_K| < 2^24: exact
pub const D: [f32; D_LEN] = {
    let mut t = [0.0f32; D_LEN];
    let mut i = 0;
    while i < D_LEN {
        t[i] = D_K[i] as f32 / 65536.0;
        i += 1;
    }
    t
};

#[cfg(test)]
mod tests;
