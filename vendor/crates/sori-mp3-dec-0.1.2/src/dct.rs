//! Fast DCT kernels of the decoder (task D-07): the DCT-IV of the 36/12-point IMDCT
//! (design `docs/design/04-imdct.md` §8.2, option 1) and the 32-point DCT-II of the
//! synthesis matrixing (design `docs/design/05-synthesis-filterbank.md` §4.2, option 1).
//!
//! Method (textbook, derived here; no external code — D-0007):
//!
//! - **DCT-IV via a half-length complex DFT.** For even `L` and `M = L/2`,
//!   `y_m = Σ_k x_k cos(π/L (m + ½)(k + ½))` follows from
//!   `v_n = x_{2n} + i·x_{L−1−2n}`, `u_n = v_n·e^{−iπn/L}`, `U = DFT_M(u)`,
//!   `S_p = U_p·e^{−iπ(4p+1)/(4L)}`: then `y_{2p} = Re S_p` and `y_{L−1−2p} = −Im S_p`
//!   (expand `(4n+1)(4p+1) = 16np + 4n + 4p + 1`; the odd-index inputs/outputs pick up
//!   `cos(π/2·(4p+1) − θ) = sin θ`). See e.g. Britanak, Yip & Rao, *Discrete Cosine and
//!   Sine Transforms* (2007), §2 (DCT-IV via complex FFT).
//! - **DFT** of size 9 = 3 × 3 (Cooley–Tukey, index maps `n = 3n₁ + n₂`, `p = p₁ + 3p₂`)
//!   and 3 (direct) for the IMDCT; radix-2 decimation in time for sizes 1, 2, 4, 8 in the
//!   synthesis.
//! - **DCT-II by even/odd split.** `A_n = Σ_{k<L} x_k cos(π n (2k+1)/(2L))`: even outputs
//!   are the `L/2` DCT-II of `x_k + x_{L−1−k}`, odd outputs `A_{2r+1}` the `L/2` DCT-IV of
//!   `x_k − x_{L−1−k}`. No division by cosines (Lee's form is avoided for its
//!   `1/cos` growth).
//!
//! Every twiddle is a point of the existing coefficient grids, so it carries the single
//! `f64 → f32` rounding of [`Q`](sori_mp3_core::mdct::Q) / [`R`](sori_mp3_core::synth::R):
//! IMDCT angles are multiples of `π/72` ([`cos72`]), synthesis angles multiples of `π/64`
//! ([`ncoef`]); `sin(πm/G) = cos(π(G/2 − m)/G)`. Tables are `const`-evaluated (no libm,
//! D-0012). Arithmetic is plain `f32` in a fixed order, no `mul_add`, no SIMD (D-0012).

// Single-letter names follow the formulas above (x, y, u, v, s, p, …).
#![allow(clippy::many_single_char_names, clippy::needless_range_loop)]

use sori_mp3_core::mdct::cos72;
use sori_mp3_core::synth::ncoef;

/// Complex value `(re, im)`.
type C = (f32, f32);

/// `a · conj(w)` where `w = (cos θ, sin θ)`: multiplies by `e^{−iθ}`.
#[inline]
fn mul_conj(a: C, w: C) -> C {
    (a.0 * w.0 + a.1 * w.1, a.1 * w.0 - a.0 * w.1)
}

#[inline]
fn add(a: C, b: C) -> C {
    (a.0 + b.0, a.1 + b.1)
}

#[inline]
fn sub(a: C, b: C) -> C {
    (a.0 - b.0, a.1 - b.1)
}

// ---------------------------------------------------------------------------------------
// IMDCT side: grid π/72.

/// `(cos, sin)` of `π m / 72`.
const fn tw72(m: i32) -> C {
    (cos72(m), cos72(36 - m))
}

/// `√3 / 2 = cos(π/6) = cos(12π/72)`.
const SQRT3_2: f32 = cos72(12);

/// Pre-twiddles `e^{−iπn/18}` (`n = 0..9`) of the 18-point DCT-IV: `π n/18 = 4n·π/72`.
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)] // n < 9
const PRE18: [C; 9] = {
    let mut t = [(0.0, 0.0); 9];
    let mut n = 0;
    while n < 9 {
        t[n] = tw72(4 * n as i32);
        n += 1;
    }
    t
};

/// Post-twiddles `e^{−iπ(4p+1)/72}` (`p = 0..9`) of the 18-point DCT-IV.
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)] // p < 9
const POST18: [C; 9] = {
    let mut t = [(0.0, 0.0); 9];
    let mut p = 0;
    while p < 9 {
        t[p] = tw72(4 * p as i32 + 1);
        p += 1;
    }
    t
};

/// Inner twiddles `W₉^{n₂p₁} = e^{−2πi n₂p₁/9}` of the 3 × 3 DFT, `n₂, p₁ = 0..3`:
/// `2π q/9 = 16q·π/72`.
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)] // q < 9
const W9: [C; 9] = {
    let mut t = [(0.0, 0.0); 9];
    let mut q = 0;
    while q < 9 {
        t[q] = tw72(16 * q as i32);
        q += 1;
    }
    t
};

/// Pre-twiddles `e^{−iπn/6}` (`n = 0..3`) of the 6-point DCT-IV: `πn/6 = 12n·π/72`.
const PRE6: [C; 3] = [tw72(0), tw72(12), tw72(24)];

/// Post-twiddles `e^{−iπ(4p+1)/24}` (`p = 0..3`): `3(4p+1)·π/72`.
const POST6: [C; 3] = [tw72(3), tw72(15), tw72(27)];

/// 3-point DFT `X_p = Σ_n x_n e^{−2πi np/3}`:
/// `X₀ = a + s`, `X₁,₂ = (a − s/2) ∓ i(√3/2)(b − c)` with `s = b + c`.
#[inline]
fn dft3(a: C, b: C, c: C) -> [C; 3] {
    let s = add(b, c);
    let d = sub(b, c);
    let t = (a.0 - 0.5 * s.0, a.1 - 0.5 * s.1);
    let r = (SQRT3_2 * d.0, SQRT3_2 * d.1);
    // −i·r = (r.im, −r.re)
    [add(a, s), (t.0 + r.1, t.1 - r.0), (t.0 - r.1, t.1 + r.0)]
}

/// 18-point DCT-IV `y_m = Σ_k x_k cos(π/18 (m + ½)(k + ½)) = Σ_k x_k cos72((2m+1)(2k+1))`.
#[must_use]
#[allow(clippy::needless_range_loop)] // p1 indexes the columns of t
pub fn dct4_18(x: &[f32; 18]) -> [f32; 18] {
    // Fold and pre-twiddle.
    let mut u = [(0.0f32, 0.0f32); 9];
    for (n, un) in u.iter_mut().enumerate() {
        *un = mul_conj((x[2 * n], x[17 - 2 * n]), PRE18[n]);
    }
    // 9-point DFT as 3 × 3: inner DFTs over n₁ for each n₂, twiddle, outer over n₂.
    let mut t = [[(0.0f32, 0.0f32); 3]; 3]; // t[n2][p1]
    for (n2, row) in t.iter_mut().enumerate() {
        let d = dft3(u[n2], u[3 + n2], u[6 + n2]);
        for (p1, v) in row.iter_mut().enumerate() {
            *v = if n2 == 0 || p1 == 0 {
                d[p1]
            } else {
                mul_conj(d[p1], W9[n2 * p1])
            };
        }
    }
    let mut y = [0.0f32; 18];
    for p1 in 0..3 {
        let z = dft3(t[0][p1], t[1][p1], t[2][p1]);
        for (p2, &zp) in z.iter().enumerate() {
            let p = p1 + 3 * p2;
            let s = mul_conj(zp, POST18[p]);
            y[2 * p] = s.0;
            y[17 - 2 * p] = -s.1;
        }
    }
    y
}

/// 6-point DCT-IV `y_m = Σ_k x_k cos(π/6 (m + ½)(k + ½)) = Σ_k x_k cos72(3(2m+1)(2k+1))`.
#[must_use]
pub fn dct4_6(x: &[f32; 6]) -> [f32; 6] {
    let u0 = mul_conj((x[0], x[5]), PRE6[0]);
    let u1 = mul_conj((x[2], x[3]), PRE6[1]);
    let u2 = mul_conj((x[4], x[1]), PRE6[2]);
    let z = dft3(u0, u1, u2);
    let mut y = [0.0f32; 6];
    for (p, &zp) in z.iter().enumerate() {
        let s = mul_conj(zp, POST6[p]);
        y[2 * p] = s.0;
        y[5 - 2 * p] = -s.1;
    }
    y
}

// ---------------------------------------------------------------------------------------
// Synthesis side: grid π/64.

/// `(cos, sin)` of `π m / 64`.
const fn tw64(m: i32) -> C {
    (ncoef(m), ncoef(32 - m))
}

/// Pre- (`e^{−iπn/L}`, `64n/L` units) and post-twiddles (`e^{−iπ(4p+1)/(4L)}`,
/// `16(4p+1)/L` units) of the `L`-point DCT-IV, `L = 1 << lg` (`lg = 1..=4`), first
/// `L/2` entries used.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)] // small non-negative indices
const fn dct4_twiddles(post: bool) -> [[C; 8]; 5] {
    let mut t = [[(0.0f32, 0.0f32); 8]; 5];
    let mut lg = 1;
    while lg <= 4 {
        let l = 1i32 << lg;
        let mut n = 0;
        while n < l / 2 {
            t[lg][n as usize] = if post {
                tw64(16 * (4 * n + 1) / l)
            } else {
                tw64(64 * n / l)
            };
            n += 1;
        }
        lg += 1;
    }
    t
}

const PRE64: [[C; 8]; 5] = dct4_twiddles(false);
const POST64: [[C; 8]; 5] = dct4_twiddles(true);

/// `W₈^q = e^{−2πi q/8}` (`16q` units), `q = 0..4`; a size-`s` stage uses `W₈^{q·8/s}`.
const W8: [C; 4] = [tw64(0), tw64(16), tw64(32), tw64(48)];

/// `cos(π/4)`, the 1-point DCT-IV.
const COS_PI_4: f32 = ncoef(16);

// The straight-line form of the same transform (task D-16): every size is its own function
// over fixed-size arrays, so the compiler sees constant loop bounds and needs no bounds
// checks, no recursion and no run-time bit reversal. Each function performs exactly the
// operations of the loop form below (`dct2_32_loops`) in the same order — trivial twiddles
// (`1`, `−i`) are multiplied where the loop form multiplies them — so the results are
// identical bit for bit.

/// Radix-2 butterfly on `u[i]`, `u[j]` without a twiddle.
#[inline]
fn bf<const M: usize>(u: &mut [C; M], i: usize, j: usize) {
    let (a, b) = (u[i], u[j]);
    u[i] = add(a, b);
    u[j] = sub(a, b);
}

/// Radix-2 butterfly with `u[j]` first multiplied by `conj(w)`.
#[inline]
fn bft<const M: usize>(u: &mut [C; M], i: usize, j: usize, w: C) {
    let a = u[i];
    let t = mul_conj(u[j], w);
    u[i] = add(a, t);
    u[j] = sub(a, t);
}

#[inline]
fn dft1(_: &mut [C; 1]) {}

#[inline]
fn dft2(u: &mut [C; 2]) {
    bf(u, 0, 1);
}

#[inline]
fn dft4(u: &mut [C; 4]) {
    u.swap(1, 2);
    bf(u, 0, 1);
    bf(u, 2, 3);
    bf(u, 0, 2);
    bft(u, 1, 3, W8[2]);
}

#[inline]
fn dft8(u: &mut [C; 8]) {
    u.swap(1, 4);
    u.swap(3, 6);
    bf(u, 0, 1);
    bf(u, 2, 3);
    bf(u, 4, 5);
    bf(u, 6, 7);
    bf(u, 0, 2);
    bft(u, 1, 3, W8[2]);
    bf(u, 4, 6);
    bft(u, 5, 7, W8[2]);
    bf(u, 0, 4);
    bft(u, 1, 5, W8[1]);
    bft(u, 2, 6, W8[2]);
    bft(u, 3, 7, W8[3]);
}

/// `L`-point DCT-IV on the `π/64` grid (`L = 2^lg`, `M = L/2`), via the `M`-point DFT.
macro_rules! dct4_fn {
    ($name:ident, $l:literal, $m:literal, $lg:literal, $dft:ident) => {
        #[inline]
        fn $name(x: &[f32; $l]) -> [f32; $l] {
            let mut u = [(0.0f32, 0.0f32); $m];
            for n in 0..$m {
                u[n] = mul_conj((x[2 * n], x[$l - 1 - 2 * n]), PRE64[$lg][n]);
            }
            $dft(&mut u);
            let mut y = [0.0f32; $l];
            for p in 0..$m {
                let s = mul_conj(u[p], POST64[$lg][p]);
                y[2 * p] = s.0;
                y[$l - 1 - 2 * p] = -s.1;
            }
            y
        }
    };
}

dct4_fn!(dct4_2, 2, 1, 1, dft1);
dct4_fn!(dct4_4, 4, 2, 2, dft2);
dct4_fn!(dct4_8, 8, 4, 3, dft4);
dct4_fn!(dct4_16, 16, 8, 4, dft8);

#[inline]
#[allow(clippy::trivially_copy_pass_by_ref)] // same shape as the larger sizes (macro)
fn dct2_2(x: &[f32; 2]) -> [f32; 2] {
    [x[0] + x[1], (x[0] - x[1]) * COS_PI_4]
}

/// `L`-point DCT-II (`H = L/2`): even outputs from the `H`-point DCT-II of the sums, odd
/// outputs from the `H`-point DCT-IV of the differences.
macro_rules! dct2_fn {
    ($name:ident, $l:literal, $h:literal, $dct2:ident, $dct4:ident) => {
        #[inline]
        fn $name(x: &[f32; $l]) -> [f32; $l] {
            let mut sum = [0.0f32; $h];
            let mut dif = [0.0f32; $h];
            for k in 0..$h {
                sum[k] = x[k] + x[$l - 1 - k];
                dif[k] = x[k] - x[$l - 1 - k];
            }
            let even = $dct2(&sum);
            let odd = $dct4(&dif);
            let mut out = [0.0f32; $l];
            for r in 0..$h {
                out[2 * r] = even[r];
                out[2 * r + 1] = odd[r];
            }
            out
        }
    };
}

dct2_fn!(dct2_4, 4, 2, dct2_2, dct4_2);
dct2_fn!(dct2_8, 8, 4, dct2_4, dct4_4);
dct2_fn!(dct2_16, 16, 8, dct2_8, dct4_8);
dct2_fn!(dct2_32_inner, 32, 16, dct2_16, dct4_16);

/// 32-point DCT-II `A_n = Σ_{k=0}^{31} s_k cos(π n (2k+1)/64)`, `n = 0..32` (design 05
/// §4.2 option 1).
#[must_use]
pub fn dct2_32(s: &[f32; 32]) -> [f32; 32] {
    dct2_32_inner(s)
}

/// In-place radix-2 DIT DFT of `buf[..m]`, `m ∈ {1, 2, 4, 8}`.
#[cfg(any(test, feature = "reference"))]
fn dft_pow2(buf: &mut [C; 8], m: usize) {
    // Bit-reversal permutation.
    let mut j = 0;
    for i in 1..m {
        let mut bit = m >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j |= bit;
        if i < j {
            buf.swap(i, j);
        }
    }
    let mut s = 2;
    while s <= m {
        let half = s / 2;
        let stride = 8 / s;
        let mut start = 0;
        while start < m {
            for q in 0..half {
                let a = buf[start + q];
                let b = buf[start + q + half];
                let t = if q == 0 {
                    b
                } else {
                    mul_conj(b, W8[q * stride])
                };
                buf[start + q] = add(a, t);
                buf[start + q + half] = sub(a, t);
            }
            start += s;
        }
        s *= 2;
    }
}

/// `L`-point DCT-IV on the `π/64` grid, `L = x.len() ∈ {1, 2, 4, 8, 16}`:
/// `y_m = Σ_k x_k cos(π/L (m + ½)(k + ½))`.
#[cfg(any(test, feature = "reference"))]
fn dct4_pow2(x: &[f32], y: &mut [f32]) {
    let l = x.len();
    if l == 1 {
        y[0] = x[0] * COS_PI_4;
        return;
    }
    let lg = l.trailing_zeros() as usize;
    let m = l / 2;
    let mut u = [(0.0f32, 0.0f32); 8];
    for n in 0..m {
        u[n] = mul_conj((x[2 * n], x[l - 1 - 2 * n]), PRE64[lg][n]);
    }
    dft_pow2(&mut u, m);
    for p in 0..m {
        let s = mul_conj(u[p], POST64[lg][p]);
        y[2 * p] = s.0;
        y[l - 1 - 2 * p] = -s.1;
    }
}

/// `L`-point DCT-II `A_n = Σ_k x_k cos(π n (2k+1)/(2L))`, `L = x.len() ∈ {1, 2, …, 32}`
/// (even/odd split, recursive).
#[cfg(any(test, feature = "reference"))]
fn dct2_pow2(x: &[f32], out: &mut [f32]) {
    let l = x.len();
    if l == 1 {
        out[0] = x[0];
        return;
    }
    let h = l / 2;
    let mut sum = [0.0f32; 16];
    let mut dif = [0.0f32; 16];
    for k in 0..h {
        sum[k] = x[k] + x[l - 1 - k];
        dif[k] = x[k] - x[l - 1 - k];
    }
    let mut even = [0.0f32; 16];
    let mut odd = [0.0f32; 16];
    dct2_pow2(&sum[..h], &mut even[..h]);
    dct4_pow2(&dif[..h], &mut odd[..h]);
    for r in 0..h {
        out[2 * r] = even[r];
        out[2 * r + 1] = odd[r];
    }
}

/// 32-point DCT-II, the loop form: recursion over slices, the DFT with a run-time
/// bit-reversal. Kept as the reference [`dct2_32`] is tested against bit for bit (the
/// same operations in the same order; D-0006, task D-16).
#[cfg(any(test, feature = "reference"))]
#[must_use]
pub fn dct2_32_loops(s: &[f32; 32]) -> [f32; 32] {
    let mut a = [0.0f32; 32];
    dct2_pow2(s, &mut a);
    a
}

#[cfg(test)]
mod tests;
