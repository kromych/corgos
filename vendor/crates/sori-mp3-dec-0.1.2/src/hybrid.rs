//! Alias reduction, IMDCT (36 / 12 points), windowing, overlap-add and frequency inversion
//! of one granule (task D-05, `docs/design/04-imdct.md`; 11172-3 §2.4.3.4.10.1–5): the
//! subband-ordered spectrum `xr[576]` of [`spectrum`](crate::spectrum) becomes the subband
//! time samples `sbs[32][18]` for the synthesis filterbank (D-06), and each channel keeps
//! a 576-sample overlap state for the next granule.
//!
//! The IMDCT is the **fast** one (task D-07, design 04 §8.2 option 1): an 18- or 6-point
//! DCT-IV (`crate::dct`) followed by the signed rearrangement of §8.2. The slow
//! reference (D-05, D-0006) — every output a straight `f32` dot product, `k` ascending,
//! one accumulator, no `mul_add` (design 04 §8.1), coefficients on the `cos(π m / 72)`
//! grid of [`sori_mp3_core::mdct`] — is kept behind the `reference` feature (D-0013) as
//! `imdct36_ref` / `imdct12_ref` / `long_block_ref` / `short_blocks_ref`, and the
//! tests compare the two (design 04 §8.3). All-zero subbands skip the IMDCT, which gives
//! the same bits (design 04 §5.2, §8.2 option 2).
//!
//! Rules from D-0045: alias reduction of a mixed block only at the boundary between
//! subbands 0 and 1 (①); the short-window overlap formula of p.37 counts windows from 0
//! (③). The long subbands 0, 1 of a mixed block use the normal (type 0) window (p.27).
//! Rule from D-0057 ①: `mixed_block_flag` with `block_type` 1 or 3 is honoured as the
//! text of p.27 says — subbands 0, 1 use the type 0 window, subbands 2..32 the window of
//! the block type, and alias reduction runs at all 31 boundaries as for long blocks.

use sori_mp3_core::mdct::{alias_butterflies, long_window, AliasDirection, WIN_SHORT};
#[cfg(any(test, feature = "reference"))]
use sori_mp3_core::mdct::{cos72, imdct12_m, imdct36_m};
use sori_mp3_core::sideinfo::{BlockType, GranuleChannel};
use sori_mp3_core::SideInfo;

use crate::dct::{dct4_18, dct4_6};
use crate::spectrum::GranuleSpectrum;

/// Subband time samples of one channel and granule: `sbs[sb][t]`, `sb = 0..32`,
/// `t = 0..18`.
pub type SubbandSamples = [[f32; 18]; 32];

/// How the hybrid stage treats one granule of one channel (design 04 §5.1). Decided from
/// the current granule only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridBlock {
    /// Long block with the window of `block_type` 0, 1 or 3 (36-point IMDCT in every
    /// subband).
    Long(u8),
    /// Three short windows (12-point IMDCT) in every subband (`block_type` 2).
    Short,
    /// Mixed block: subbands 0, 1 long with the type 0 window, subbands 2..32 short.
    Mixed,
    /// Mixed start/stop block (`block_type` 1 or 3 with `mixed_block_flag`, 11172-3
    /// p.27, D-0057 ①): every subband long, subbands 0, 1 with the type 0 window and
    /// subbands 2..32 with the window of the given type.
    MixedLong(u8),
}

impl HybridBlock {
    /// Block of a granule/channel's side info. Without window switching the block is a
    /// normal long block; `block_type` 0 with window switching (forbidden) is treated as
    /// type 0. An MPEG-2.5 8 kHz mixed block (silenced by D-0039 ③) stays mixed here
    /// (design 04 §9.3).
    #[must_use]
    pub const fn of(gc: &GranuleChannel) -> Self {
        if !gc.window_switching_flag {
            return Self::Long(0);
        }
        match gc.block_type {
            BlockType::Normal => Self::Long(0),
            BlockType::Start if gc.mixed_block_flag => Self::MixedLong(1),
            BlockType::Stop if gc.mixed_block_flag => Self::MixedLong(3),
            BlockType::Start => Self::Long(1),
            BlockType::Stop => Self::Long(3),
            BlockType::Short if gc.mixed_block_flag => Self::Mixed,
            BlockType::Short => Self::Short,
        }
    }

    /// Whether subband `sb` is transformed as three short blocks.
    #[must_use]
    pub const fn is_short(self, sb: usize) -> bool {
        match self {
            Self::Long(_) | Self::MixedLong(_) => false,
            Self::Short => true,
            Self::Mixed => sb >= 2,
        }
    }

    /// Long window type (0, 1 or 3) of subband `sb` when it is long. The two lowest
    /// subbands of any mixed block use type 0 (p.27).
    #[must_use]
    pub const fn long_type(self, sb: usize) -> u8 {
        match self {
            Self::Long(bt) => bt,
            Self::MixedLong(bt) if sb >= 2 => bt,
            Self::Short | Self::Mixed | Self::MixedLong(_) => 0,
        }
    }

    /// Subband boundaries `sb` (between subbands `sb − 1` and `sb`) where alias reduction
    /// applies: all 31 for long blocks (mixed start/stop included, D-0057 ①), none for
    /// short blocks, only `sb = 1` for mixed short blocks (design 04 §2.3, D-0045 ①).
    #[must_use]
    pub const fn alias_boundaries(self) -> core::ops::Range<usize> {
        match self {
            Self::Long(_) | Self::MixedLong(_) => 1..32,
            Self::Short => 1..1,
            Self::Mixed => 1..2,
        }
    }
}

/// Alias-reduction butterflies of one subband boundary `sb ∈ 1..32` (11172-3 p.36,
/// design 04 §2.1): for `i = 0..8` the pair `(a, b) = (xr[18sb − 1 − i], xr[18sb + i])`
/// becomes `(a·cs − b·ca, b·cs + a·ca)`, both from the old values, in this order.
/// The butterfly itself lives in [`sori_mp3_core::mdct::alias_butterflies`] (shared with
/// the encoder, D-0053 ⑦).
pub fn alias_boundary(xr: &mut [f32; 576], sb: usize) {
    alias_butterflies(xr, sb, AliasDirection::Decoder);
}

/// Alias reduction of a granule (design 04 §2) at the boundaries of
/// [`HybridBlock::alias_boundaries`].
pub fn alias_reduce(xr: &mut [f32; 576], block: HybridBlock) {
    for sb in block.alias_boundaries() {
        alias_boundary(xr, sb);
    }
}

/// 36-point IMDCT `x_i = Σ_k X_k cos(π/72 (2i + 19)(2k + 1))` (11172-3 p.36), fast:
/// 18-point DCT-IV `y`, then (design 04 §8.2, `N = 18`, `q = 9`) `x_i = y_{i+9}` for
/// `i < 9`, `−y_{26−i}` for `9 ≤ i < 27`, `−y_{i−27}` for `27 ≤ i < 36`.
#[must_use]
pub fn imdct36(x: &[f32; 18]) -> [f32; 36] {
    let y = dct4_18(x);
    let mut out = [0.0f32; 36];
    for (i, o) in out.iter_mut().enumerate() {
        *o = match i {
            0..=8 => y[i + 9],
            9..=26 => -y[26 - i],
            _ => -y[i - 27],
        };
    }
    out
}

/// 12-point IMDCT `x_i = Σ_k X_k cos(π/24 (2i + 7)(2k + 1))` (11172-3 p.36), fast like
/// [`imdct36`] (`N = 6`, `q = 3`).
#[must_use]
pub fn imdct12(x: &[f32; 6]) -> [f32; 12] {
    let y = dct4_6(x);
    let mut out = [0.0f32; 12];
    for (i, o) in out.iter_mut().enumerate() {
        *o = match i {
            0..=2 => y[i + 3],
            3..=8 => -y[8 - i],
            _ => -y[i - 9],
        };
    }
    out
}

/// 36-point IMDCT, slow reference: one `f32` accumulator per output, `k` ascending
/// (design 04 §8.1). Only with the `reference` feature or in tests (D-0013).
#[cfg(any(test, feature = "reference"))]
#[must_use]
pub fn imdct36_ref(x: &[f32; 18]) -> [f32; 36] {
    let mut out = [0.0f32; 36];
    for (i, o) in out.iter_mut().enumerate() {
        let mut acc = 0.0f32;
        for (k, &v) in x.iter().enumerate() {
            acc += v * cos72(imdct36_m(i, k));
        }
        *o = acc;
    }
    out
}

/// 12-point IMDCT, slow reference like [`imdct36_ref`].
#[cfg(any(test, feature = "reference"))]
#[must_use]
pub fn imdct12_ref(x: &[f32; 6]) -> [f32; 12] {
    let mut out = [0.0f32; 12];
    for (i, o) in out.iter_mut().enumerate() {
        let mut acc = 0.0f32;
        for (k, &v) in x.iter().enumerate() {
            acc += v * cos72(imdct12_m(i, k));
        }
        *o = acc;
    }
    out
}

/// Window a 36-sample long IMDCT output (design 04 §4.1).
fn window_long(mut z: [f32; 36], block_type: u8) -> [f32; 36] {
    let w = long_window(block_type);
    for (v, &c) in z.iter_mut().zip(w.iter()) {
        *v *= c;
    }
    z
}

/// Place three windowed short IMDCTs in 36 samples (design 04 §4.2): window `j`
/// (coefficients `x[6j..6j + 6]`) covers `z[6 + 6j .. 18 + 6j]`; overlaps are summed as
/// "earlier window + later window"; `z[0..6]` and `z[30..36]` are 0.
fn place_short(x: &[f32; 18], imdct: fn(&[f32; 6]) -> [f32; 12]) -> [f32; 36] {
    let mut z = [0.0f32; 36];
    for (j, coefs) in x.chunks_exact(6).enumerate() {
        let mut c = [0.0f32; 6];
        c.copy_from_slice(coefs);
        let y = imdct(&c);
        for (dst, (&v, &w)) in z[6 + 6 * j..]
            .iter_mut()
            .zip(y.iter().zip(WIN_SHORT.iter()))
        {
            *dst += v * w;
        }
    }
    z
}

/// Windowed long block `z_i = x_i · w_i` of one subband (design 04 §4.1), `block_type`
/// 0, 1 or 3 — fast IMDCT.
#[must_use]
pub fn long_block(x: &[f32; 18], block_type: u8) -> [f32; 36] {
    window_long(imdct36(x), block_type)
}

/// Three windowed short blocks of one subband placed in 36 samples (design 04 §4.2) —
/// fast IMDCT.
#[must_use]
pub fn short_blocks(x: &[f32; 18]) -> [f32; 36] {
    place_short(x, imdct12)
}

/// [`long_block`] with the slow reference IMDCT (`reference` feature or tests).
#[cfg(any(test, feature = "reference"))]
#[must_use]
pub fn long_block_ref(x: &[f32; 18], block_type: u8) -> [f32; 36] {
    window_long(imdct36_ref(x), block_type)
}

/// [`short_blocks`] with the slow reference IMDCT (`reference` feature or tests).
#[cfg(any(test, feature = "reference"))]
#[must_use]
pub fn short_blocks_ref(x: &[f32; 18]) -> [f32; 36] {
    place_short(x, imdct12_ref)
}

/// IMDCT, windowing and overlap-add of all 32 subbands (design 04 §1, §5) — no alias
/// reduction, no frequency inversion. `overlap` holds the second halves of the previous
/// granule and is replaced by this granule's. Subbands whose 18 values are all zero skip
/// the IMDCT (`z = 0`, same bits).
pub fn imdct_overlap(
    xr: &[f32; 576],
    block: HybridBlock,
    overlap: &mut SubbandSamples,
    out: &mut SubbandSamples,
) {
    for (sb, ((o, s), x)) in out
        .iter_mut()
        .zip(overlap.iter_mut())
        .zip(xr.chunks_exact(18))
        .enumerate()
    {
        let Ok(x) = <&[f32; 18]>::try_from(x) else {
            continue;
        };
        if x.iter().all(|&v| v == 0.0) {
            // z = +0 everywhere: `0.0 + s` (not `s`: a −0 in the overlap becomes +0).
            for (ot, st) in o.iter_mut().zip(s.iter_mut()) {
                *ot = 0.0 + *st;
                *st = 0.0;
            }
        } else if block.is_short(sb) {
            let z = short_blocks(x);
            for t in 0..18 {
                o[t] = z[t] + s[t];
                s[t] = z[t + 18];
            }
        } else {
            long_overlap(x, long_window(block.long_type(sb)), o, s);
        }
    }
}

/// Long block of one subband in one pass (task D-16): 18-point DCT-IV, then the 36 IMDCT
/// outputs `z = out · w` are formed straight from its result — `out[i] = y[i + 9]`
/// (`i < 9`), `−y[26 − i]` (`9 ≤ i < 27`), `−y[i − 27]` (`i ≥ 27`), as in [`imdct36`] — and
/// go to the output (`z[t] + s[t]`) and the new overlap (`z[t + 18]`) without the
/// intermediate arrays. The same operations as [`long_block`] followed by the overlap-add,
/// so the same bits.
#[inline]
fn long_overlap(x: &[f32; 18], win: &[f32; 36], out: &mut [f32; 18], tail: &mut [f32; 18]) {
    let y = dct4_18(x);
    for t in 0..9 {
        out[t] = y[t + 9] * win[t] + tail[t];
        out[t + 9] = -y[17 - t] * win[t + 9] + tail[t + 9];
        tail[t] = -y[8 - t] * win[t + 18];
        tail[t + 9] = -y[t] * win[t + 27];
    }
}

/// [`imdct_overlap`] assembled from the public pieces ([`long_block`] / [`short_blocks`],
/// then the overlap-add), with copies of every intermediate array: the form the one-pass
/// version is tested against (D-0006).
#[cfg(any(test, feature = "reference"))]
pub fn imdct_overlap_by_parts(
    xr: &[f32; 576],
    block: HybridBlock,
    overlap: &mut SubbandSamples,
    out: &mut SubbandSamples,
) {
    for (sb, (o, s)) in out.iter_mut().zip(overlap.iter_mut()).enumerate() {
        let mut x = [0.0f32; 18];
        x.copy_from_slice(&xr[18 * sb..18 * sb + 18]);
        let z = if x.iter().all(|&v| v == 0.0) {
            [0.0f32; 36]
        } else if block.is_short(sb) {
            short_blocks(&x)
        } else {
            long_block(&x, block.long_type(sb))
        };
        for t in 0..18 {
            o[t] = z[t] + s[t];
            s[t] = z[t + 18];
        }
    }
}

/// Frequency inversion (11172-3 p.37, design 04 §6): negate the odd time samples of the
/// odd subbands. Exact (sign bit only).
pub fn freq_inversion(sbs: &mut SubbandSamples) {
    for row in sbs.iter_mut().skip(1).step_by(2) {
        for v in row.iter_mut().skip(1).step_by(2) {
            *v = -*v;
        }
    }
}

/// Per-channel state of the hybrid stage: the overlap tails (design 04 §5.2). Starts at
/// zero; [`reset`](Self::reset) after a seek.
#[derive(Debug, Clone, PartialEq)]
pub struct HybridState {
    overlap: [SubbandSamples; 2],
}

impl Default for HybridState {
    fn default() -> Self {
        Self::new()
    }
}

impl HybridState {
    /// Zero state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            overlap: [[[0.0; 18]; 32]; 2],
        }
    }

    /// Clear the overlap of both channels (seek / stream restart).
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Clear the overlap of channel `ch` only (0 or 1; other values give channel 1).
    pub fn reset_channel(&mut self, ch: usize) {
        self.overlap[ch.min(1)] = [[0.0; 18]; 32];
    }

    /// Overlap tail of channel `ch` (0 or 1; other values give channel 1).
    #[must_use]
    pub fn overlap(&self, ch: usize) -> &SubbandSamples {
        &self.overlap[ch.min(1)]
    }

    /// One granule of channel `ch` (design 04 §1): alias reduction (in place on `xr`),
    /// IMDCT + window + overlap, then frequency inversion of the output (the stored
    /// overlap is not inverted).
    pub fn granule(
        &mut self,
        ch: usize,
        xr: &mut [f32; 576],
        block: HybridBlock,
    ) -> SubbandSamples {
        let mut sbs = [[0.0f32; 18]; 32];
        self.granule_into(ch, xr, block, &mut sbs);
        sbs
    }

    /// [`granule`](Self::granule) into a caller-kept `sbs`; every sample of it is written
    /// (task D-16).
    pub fn granule_into(
        &mut self,
        ch: usize,
        xr: &mut [f32; 576],
        block: HybridBlock,
        sbs: &mut SubbandSamples,
    ) {
        alias_reduce(xr, block);
        imdct_overlap(xr, block, &mut self.overlap[ch.min(1)], sbs);
        freq_inversion(sbs);
    }

    /// Both channels of granule `gr` of a frame: `spec` from
    /// [`decode_granule`](crate::spectrum::decode_granule) (its `xr` is alias-reduced in
    /// place), block types from `si`. Each channel uses its own block type (also under
    /// `stereo_mismatch`, design 04 §9.3). Channel 1 of a mono granule is all zero and
    /// leaves the channel-1 state alone. A granule index beyond `si` uses long blocks.
    pub fn granule_spectrum(
        &mut self,
        si: &SideInfo,
        gr: usize,
        spec: &mut GranuleSpectrum,
    ) -> [SubbandSamples; 2] {
        let mut out = [[[0.0f32; 18]; 32]; 2];
        self.granule_spectrum_into(si, gr, spec, &mut out);
        out
    }

    /// [`granule_spectrum`](Self::granule_spectrum) into a caller-kept `out`. Channel 1 of
    /// a mono granule keeps whatever it held (task D-16).
    pub fn granule_spectrum_into(
        &mut self,
        si: &SideInfo,
        gr: usize,
        spec: &mut GranuleSpectrum,
        out: &mut [SubbandSamples; 2],
    ) {
        let nch = usize::from(spec.channels.clamp(1, 2));
        for (ch, (o, xr)) in out.iter_mut().zip(spec.xr.iter_mut()).enumerate().take(nch) {
            let block = si
                .gr
                .get(gr)
                .and_then(|g| g.get(ch))
                .map_or(HybridBlock::Long(0), HybridBlock::of);
            self.granule_into(ch, xr, block, o);
        }
    }
}

#[cfg(test)]
mod tests;
