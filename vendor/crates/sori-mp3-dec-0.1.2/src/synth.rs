//! Polyphase synthesis filterbank (tasks D-06, D-07; `docs/design/05-synthesis-filterbank.md`;
//! 11172-3 §2.4.3.2.2, Figure A.2 p.39): the subband samples `sbs[32][18]` of one channel
//! and granule (after frequency inversion, [`hybrid`](crate::hybrid)) become 576 PCM
//! samples, 32 per synthesis step.
//!
//! The default path is the **fast** one (D-07, design 05 §4.2):
//! - option 1: the 64×32 matrixing is a 32-point DCT-II `A_n = Σ_k S_k cos(π n (2k+1)/64)`
//!   (`crate::dct::dct2_32`) and `V` is its signed rearrangement
//!   `V_i = A_{16+i}` (`i ≤ 15`), `0` (`i = 16`), `−A_{48−i}` (`17 ≤ i ≤ 47`),
//!   `−A_{i−48}` (`48 ≤ i ≤ 63`);
//! - options 2 + 3: since `V` is determined by `A`, each channel keeps only the last 16
//!   `A` vectors in a ring (16 × 32 = 512 values instead of `V[1024]`, no 960-value shift)
//!   and the window stage reads `±A` through a fixed index/sign map. The sign is folded
//!   into the window table [`DS`] (a sign flip is exact), so the window stage is still
//!   `acc += v · d` for `i = 0..16` ascending — the same order as Figure A.2.
//!
//! The slow reference (D-06, D-0006) — matrixing as a straight `f32` dot product
//! (`k` ascending, one accumulator, no `mul_add`), each `N_ik` looked up on the
//! `cos(π m / 64)` grid of [`sori_mp3_core::synth`], then `U·D` summed for `i` ascending —
//! is `synth_step`, kept behind the `reference` feature (D-0013). Fast and slow differ
//! in the matrixing sums only (within design 05 §4.3).
//!
//! Output is not clipped (design 05 §6): `f32 → i16` saturates (D-0015).

#[cfg(any(test, feature = "reference"))]
use sori_mp3_core::synth::{n_m, ncoef};
use sori_mp3_core::synth::{D, D_LEN};

use crate::dct::dct2_32;
use crate::hybrid::SubbandSamples;

/// Length of the per-channel `V` vector of the reference (Figure A.2).
#[cfg(any(test, feature = "reference"))]
pub const V_LEN: usize = 1024;

/// One synthesis step of the slow reference (Figure A.2): shift `v` by 64, matrix the 32
/// subband samples `s` into `v[0..64]`, build `U` from `v`, window by `D`, and sum 16
/// terms per output sample. Only with the `reference` feature or in tests (D-0013).
#[cfg(any(test, feature = "reference"))]
#[must_use]
pub fn synth_step(s: &[f32; 32], v: &mut [f32; V_LEN]) -> [f32; 32] {
    // 1. Shifting: V[i] = V[i − 64] for i = 1023 down to 64 (a plain copy).
    v.copy_within(0..V_LEN - 64, 64);
    // 2. Matrixing: V[i] = Σ_k N_ik S_k, k ascending.
    for (i, vi) in v.iter_mut().take(64).enumerate() {
        let mut acc = 0.0f32;
        for (k, &sk) in s.iter().enumerate() {
            acc += ncoef(n_m(i, k)) * sk;
        }
        *vi = acc;
    }
    // 3.–5. U[64i + j] = V[128i + j], U[64i + 32 + j] = V[128i + 96 + j]; W = U·D;
    // out[j] = Σ_{i=0..16} W[j + 32i], i ascending.
    let mut out = [0.0f32; 32];
    for (j, o) in out.iter_mut().enumerate() {
        let mut acc = 0.0f32;
        for i in 0..16 {
            let n = j + 32 * i;
            // U index n = 64·(i/2) + 32·(i%2) + j.
            let vi = 128 * (i / 2) + if i % 2 == 0 { j } else { 96 + j };
            acc += v[vi] * D[n];
        }
        *o = acc;
    }
    out
}

/// Index into a ring row (`A[0..32]`, then a constant 0 at index 32) of the `V` value that
/// the window term `j + 32i` reads, for even `i` (`V[j]`, row `[0]`) and odd `i`
/// (`V[32 + j]`, row `[1]`); see the module docs for the `V ← A` map.
#[cfg(any(test, feature = "reference"))]
#[allow(clippy::cast_possible_truncation)] // j < 32
const A_INDEX: [[u8; 32]; 2] = {
    let mut t = [[0u8; 32]; 2];
    let mut j = 0;
    while j < 32 {
        // V[j]: j ≤ 15 → A[16 + j]; j = 16 → 0; j ≥ 17 → −A[48 − j].
        t[0][j] = if j <= 15 {
            16 + j as u8
        } else if j == 16 {
            32
        } else {
            48 - j as u8
        };
        // V[32 + j]: j ≤ 15 → −A[16 − j]; j ≥ 16 → −A[j − 16].
        t[1][j] = if j <= 15 { 16 - j as u8 } else { j as u8 - 16 };
        j += 1;
    }
    t
};

/// Synthesis window with the sign of the `V ← A` map folded in: `DS[j + 32i] = ±D[j + 32i]`
/// (`−` where `V` is `−A`, i.e. even `i` with `j ≥ 17`, and every odd `i`). Exact.
pub const DS: [f32; D_LEN] = {
    let mut t = [0.0f32; D_LEN];
    let mut n = 0;
    while n < D_LEN {
        let (i, j) = (n / 32, n % 32);
        let neg = i % 2 == 1 || j >= 17;
        t[n] = if neg { -D[n] } else { D[n] };
        n += 1;
    }
    t
};

/// Ring of the last 16 DCT-II outputs of one channel (design 05 §4.2 options 2, 3), each
/// stored already laid out the two ways the window reads it (task D-16).
///
/// A window term reads the 32 values `V[j]` (even `i`) or `V[32 + j]` (odd `i`) of an
/// earlier step, which are `A` entries in the index pattern of `A_INDEX` (partly reversed).
/// Row `r` keeps both: `v[r][..32]` for even `i` (`A[16..32]`, `0`, `A[31]` down to
/// `A[17]`) and `v[r][32..]` for odd `i` (`A[16]` down to `A[1]`, `A[0..16]`). The window
/// sum is then 16 plain passes over 32 adjacent values. The values and the order of every
/// addition are those of the sample-by-sample form ([`SynthChannelRef`]).
#[derive(Debug, Clone, PartialEq)]
pub struct SynthChannel {
    v: [[f32; 64]; 16],
    /// Row of the most recent step.
    pos: usize,
}

impl Default for SynthChannel {
    fn default() -> Self {
        Self::new()
    }
}

impl SynthChannel {
    /// Zero state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            v: [[0.0; 64]; 16],
            pos: 0,
        }
    }

    /// One synthesis step: DCT-II of `s` into the ring, then the window stage
    /// `out[j] = Σ_{i=0..16} V⁽ⁱ⁾ · D[j + 32i]` (`i` ascending), where term `i` reads the
    /// `A` of `i` steps ago.
    #[must_use]
    pub fn step(&mut self, s: &[f32; 32]) -> [f32; 32] {
        let mut out = [0.0f32; 32];
        self.step_into(s, &mut out);
        out
    }

    /// [`step`](Self::step) writing the 32 samples to `out`.
    ///
    /// The window sum runs term by term over all 32 outputs at once: each output still
    /// adds its 16 terms in the order `i = 0..16` starting from `0.0`, so the result is
    /// the one of the sample-by-sample loop bit for bit, but each pass is a straight run
    /// over 32 adjacent values that the compiler can vectorise.
    pub fn step_into(&mut self, s: &[f32; 32], out: &mut [f32; 32]) {
        self.pos = (self.pos + 15) % 16;
        let a = dct2_32(s);
        let (even, odd) = self.v[self.pos].split_at_mut(32);
        // Even terms: j = 0..16 reads A[16 + j]; j = 16 the constant 0; j = 17..32 A[48 − j].
        even[..16].copy_from_slice(&a[16..]);
        even[16] = 0.0;
        for (e, &x) in even[17..].iter_mut().zip(a[17..].iter().rev()) {
            *e = x;
        }
        // Odd terms: j = 0..16 reads A[16 − j]; j = 16..32 reads A[j − 16].
        for (o, &x) in odd[..16].iter_mut().zip(a[1..17].iter().rev()) {
            *o = x;
        }
        odd[16..].copy_from_slice(&a[..16]);
        let mut acc = [0.0f32; 32];
        for (i, d) in DS.chunks_exact(32).enumerate() {
            let row = &self.v[(self.pos + i) % 16];
            let v = if i % 2 == 0 { &row[..32] } else { &row[32..] };
            for ((o, &r), &c) in acc.iter_mut().zip(v).zip(d) {
                *o += r * c;
            }
        }
        *out = acc;
    }
}

/// The synthesis step in its plain form — loop-form DCT
/// (`dct2_32_loops`), a ring of the 16 last `A` vectors, and
/// the window sum written sample by sample through the index table: what
/// [`SynthChannel`] is tested against bit for bit (D-0006).
#[cfg(any(test, feature = "reference"))]
#[derive(Debug, Clone, PartialEq)]
pub struct SynthChannelRef {
    /// Row `[32]` is always 0 (`V[16]`).
    a: [[f32; 33]; 16],
    pos: usize,
}

#[cfg(any(test, feature = "reference"))]
impl Default for SynthChannelRef {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "reference"))]
impl SynthChannelRef {
    /// Zero state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            a: [[0.0; 33]; 16],
            pos: 0,
        }
    }

    /// One synthesis step (see [`SynthChannel::step`]).
    #[must_use]
    pub fn step(&mut self, s: &[f32; 32]) -> [f32; 32] {
        self.pos = (self.pos + 15) % 16;
        let a = crate::dct::dct2_32_loops(s);
        self.a[self.pos][..32].copy_from_slice(&a);
        let mut out = [0.0f32; 32];
        for (j, o) in out.iter_mut().enumerate() {
            let mut acc = 0.0f32;
            for i in 0..16 {
                let row = &self.a[(self.pos + i) % 16];
                acc += row[usize::from(A_INDEX[i % 2][j])] * DS[j + 32 * i];
            }
            *o = acc;
        }
        out
    }
}

/// Per-channel synthesis state: the `A` rings of both channels, zero at start, reset
/// and seek (design 05 §1, §6).
#[derive(Debug, Clone, PartialEq)]
pub struct SynthState {
    ch: [SynthChannel; 2],
}

impl Default for SynthState {
    fn default() -> Self {
        Self::new()
    }
}

impl SynthState {
    /// Zero state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ch: [SynthChannel::new(), SynthChannel::new()],
        }
    }

    /// Clear both channels (seek / stream restart).
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Clear channel `ch` only (0 or 1; other values give channel 1): a channel that
    /// (re)appears when a stream switches from mono to stereo (design 07 §2.2).
    pub fn reset_channel(&mut self, ch: usize) {
        self.ch[ch.min(1)] = SynthChannel::new();
    }

    /// One synthesis step of channel `ch` (0 or 1; other values give channel 1).
    #[must_use]
    pub fn step(&mut self, ch: usize, s: &[f32; 32]) -> [f32; 32] {
        self.ch[ch.min(1)].step(s)
    }

    /// One granule of channel `ch` (design 05 §1): 18 steps in time order, PCM sample
    /// `32·t + j` from step `t`.
    #[must_use]
    pub fn granule(&mut self, ch: usize, sbs: &SubbandSamples) -> [f32; 576] {
        let mut pcm = [0.0f32; 576];
        self.granule_into(ch, sbs, &mut pcm, 1, 0);
        pcm
    }

    /// [`granule`](Self::granule) writing sample `n` (`0..576`) to
    /// `dst[n * stride + offset]`: with `stride` 2 and `offset` 0 / 1 the two channels
    /// land interleaved without an intermediate buffer (task D-16). Samples whose index
    /// is outside `dst` are computed (the state advances as always) and not stored.
    /// `stride` 0 is treated as 1.
    pub fn granule_into(
        &mut self,
        ch: usize,
        sbs: &SubbandSamples,
        dst: &mut [f32],
        stride: usize,
        offset: usize,
    ) {
        let stride = stride.max(1);
        let chan = &mut self.ch[ch.min(1)];
        let mut out = [0.0f32; 32];
        for t in 0..18 {
            let mut s = [0.0f32; 32];
            for (sk, row) in s.iter_mut().zip(sbs.iter()) {
                *sk = row[t];
            }
            chan.step_into(&s, &mut out);
            let block = dst.get_mut(32 * t * stride..).unwrap_or(&mut []);
            for (frame, &v) in block.chunks_exact_mut(stride).zip(&out) {
                if let Some(d) = frame.get_mut(offset) {
                    *d = v;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
