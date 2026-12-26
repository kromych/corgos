//! Requantisation, stereo processing and short-block reordering of one granule (task D-04,
//! `docs/design/03-requantize-stereo.md` §1, §4–8): the quantised values of
//! [`granule`](crate::granule) become the spectrum `xr[ch][0..576)` in **subband order**,
//! before alias reduction (D-05).
//!
//! Order of operations (design 03 §1): requantise each channel in Huffman order
//! ([`sori_mp3_core::requant`]), apply M/S and intensity stereo still in Huffman order, then
//! reorder short blocks. Stereo is per line or per (band, window), and both channels share
//! one reorder permutation, so this gives the same bits as the ISO order
//! "reorder → stereo". When the two channels have different block layouts (D-0041 ③) the
//! permutations differ: then the ISO order is used — reorder each channel, then apply
//! stereo line by line in subband order, with the intensity bands and boundaries taken
//! from the right channel's block structure — and [`GranuleSpectrum::stereo_mismatch`] is
//! set.
//!
//! Rules not spelled out in the standard follow D-0041 (to be confirmed with the ISO
//! 11172-4 streams, D-08): the last band (long 21, short 12) takes the intensity position
//! of the band below (①); in a mixed block a non-zero value anywhere in the short part
//! puts the whole long part in the non-zero part (④); MPEG-1 `is_pos` 7..=15 is illegal
//! (⑤). Illegal-position bands are decoded as M/S when M/S is on, else left as L/R (§6.4).

use sori_mp3_core::requant::{bands, requantize, Band, Layout};
use sori_mp3_core::scalefac::Scalefactors;
use sori_mp3_core::sideinfo::{BlockType, GranuleChannel};
use sori_mp3_core::tables::{sfb_table_index, INV_SQRT2, IS_KL, IS_KR, SFB_SHORT};
use sori_mp3_core::{pow, FrameHeader, SideInfo};

use crate::granule::FrameMainData;

/// Spectrum of one granule, ready for alias reduction and the IMDCT (D-05).
#[derive(Debug, Clone, PartialEq)]
pub struct GranuleSpectrum {
    /// `xr[ch][0..576)` in subband order: long blocks `18·sb + k`; short blocks
    /// `18·sb + 6·w + j` (window `w`, line `j` of the subband; design 03 §8); mixed blocks
    /// long for lines 0..36. Channel 1 is all zero for mono.
    pub xr: [[f32; 576]; 2],
    /// Block layout of each channel.
    pub layout: [Layout; 2],
    /// Channels (1 or 2).
    pub channels: u8,
    /// Joint stereo (M/S or intensity) was on while the two channels had different block
    /// types (`block_type` / `mixed_block_flag`) — a stream the standard does not allow
    /// (11172-3 p.35); decoded in ISO order anyway (D-0041 ③).
    pub stereo_mismatch: bool,
}

impl Default for GranuleSpectrum {
    fn default() -> Self {
        Self::new()
    }
}

impl GranuleSpectrum {
    /// One silent long-block channel (the `Default`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            xr: [[0.0; 576]; 2],
            layout: [Layout::Long; 2],
            channels: 1,
            stereo_mismatch: false,
        }
    }
}

/// Requantise, apply stereo and reorder granule `gr` of a frame. `main` is the output of
/// [`decode_main_data`](crate::granule::decode_main_data) for the same frame. Never
/// panics; a granule index beyond the frame gives silence.
#[must_use]
pub fn decode_granule(
    header: &FrameHeader,
    si: &SideInfo,
    main: &FrameMainData,
    gr: usize,
) -> GranuleSpectrum {
    let mut out = GranuleSpectrum::new();
    decode_granule_into(header, si, main, gr, &mut out);
    out
}

/// [`decode_granule`] into a caller-kept `out`. `xr` and `layout` of the channels in use
/// are replaced; for a mono frame `xr[1]` and `layout[1]` keep whatever they held, so start
/// from [`GranuleSpectrum::new`] if channel 1 has to read as silence (task D-16).
pub fn decode_granule_into(
    header: &FrameHeader,
    si: &SideInfo,
    main: &FrameMainData,
    gr: usize,
    out: &mut GranuleSpectrum,
) {
    out.channels = main.num_channels.clamp(1, 2);
    out.stereo_mismatch = false;
    let nch = usize::from(out.channels);
    let (Some(gcs), Some(data)) = (
        si.gr.get(gr),
        main.granules
            .get(gr)
            .filter(|_| gr < usize::from(main.num_granules)),
    ) else {
        for ch in 0..nch {
            out.layout[ch] = Layout::Long;
            out.xr[ch].fill(0.0);
        }
        return;
    };
    for ch in 0..nch {
        out.layout[ch] = Layout::of(&gcs[ch], header);
        requantize(
            &data[ch].is,
            &data[ch].scalefac,
            &gcs[ch],
            header,
            &mut out.xr[ch],
        );
    }
    let joint = nch == 2 && (header.ms_stereo() || header.intensity_stereo());
    let row = sfb_table_index(header);
    if !joint {
        for ch in 0..nch {
            reorder(&mut out.xr[ch], out.layout[ch], row);
        }
        return;
    }
    out.stereo_mismatch = block_kind(&gcs[0]) != block_kind(&gcs[1]);
    let right = RightChannel {
        is: &data[1].is,
        sf: &data[1].scalefac,
        layout: out.layout[1],
    };
    if out.layout[0] == out.layout[1] {
        // Same permutation: stereo in Huffman order, then reorder (design 03 §1).
        let [x0, x1] = &mut out.xr;
        stereo(header, &right, x0, x1, |i| i);
        reorder(x0, out.layout[0], row);
        reorder(x1, out.layout[1], row);
    } else {
        // D-0041 ③: ISO order — reorder each channel, then stereo in subband order.
        let map = reorder_map(out.layout[1], row);
        let [x0, x1] = &mut out.xr;
        reorder(x0, out.layout[0], row);
        reorder(x1, out.layout[1], row);
        stereo(header, &right, x0, x1, |i| {
            map.get(i).map_or(i, |&j| usize::from(j))
        });
    }
}

/// `(block_type, mixed)` as signalled (long blocks without window switching are type 0).
fn block_kind(gc: &GranuleChannel) -> (BlockType, bool) {
    if gc.window_switching_flag {
        (gc.block_type, gc.mixed_block_flag)
    } else {
        (BlockType::Normal, false)
    }
}

/// What the stereo stage needs from the right (side / intensity) channel: its quantised
/// values (zero / non-zero), its scalefactors (intensity positions) and its block layout.
#[derive(Debug, Clone, Copy)]
pub struct RightChannel<'a> {
    /// Quantised values in Huffman order.
    pub is: &'a [i16; 576],
    /// Scalefactors; in intensity bands they are the intensity positions.
    pub sf: &'a Scalefactors,
    /// Block layout of the right channel.
    pub layout: Layout,
}

/// Intensity boundaries (design 03 §6.1): long bands `≥ bound_l` and short bands
/// `≥ bound_s[w]` of window `w` are in the zero part of the right channel. A band is in
/// the non-zero part if it holds any non-zero quantised value of the right channel; the
/// boundary is one past the highest such band. For a mixed block any non-zero short value
/// puts all long bands in the non-zero part (D-0041 ④).
#[must_use]
pub fn intensity_bounds(right: &RightChannel<'_>, sfb_row: usize) -> (usize, [usize; 3]) {
    let first_short = right.layout.first_short_band();
    let mut bound_l = 0;
    let mut bound_s = [first_short; 3];
    let mut any_short = false;
    for b in bands(right.layout, sfb_row).as_slice() {
        let nonzero = right
            .is
            .get(usize::from(b.start)..usize::from(b.end))
            .is_some_and(|r| r.iter().any(|&v| v != 0));
        if !nonzero {
            continue;
        }
        let next = usize::from(b.sfb) + 1;
        match b.window {
            None => bound_l = bound_l.max(next),
            Some(w) => {
                any_short = true;
                if let Some(s) = bound_s.get_mut(usize::from(w)) {
                    *s = (*s).max(next);
                }
            }
        }
    }
    if let Layout::Mixed { long_bands } = right.layout {
        if any_short {
            bound_l = usize::from(long_bands);
        }
    }
    (bound_l, bound_s)
}

/// Stereo operation of one band.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    /// Leave L/R as they are.
    Lr,
    /// M/S matrix.
    Ms,
    /// Intensity: `L := L·kl`, `R := L·kr` (with the unchanged `L`).
    Intensity(f32, f32),
}

/// `(is_pos, slen)` of a band of the right channel; the last band (long 21, short 12) has
/// no scalefactor and uses the band below (D-0041 ①).
fn is_pos(sf: &Scalefactors, b: Band) -> (u8, u8) {
    match b.window {
        None => {
            let sfb = usize::from(b.sfb).min(20);
            (sf.l[sfb], sf.slen_l[sfb])
        }
        Some(w) => {
            let sfb = usize::from(b.sfb).min(11);
            let w = usize::from(w).min(2);
            (sf.s[sfb][w], sf.slen_s[sfb])
        }
    }
}

/// LSF intensity factors (13818-3 §2.4.3.2 p.23, design 03 §6.3): `i0 = 2^(−1/4)`
/// (`intensity_scale` 0) or `2^(−1/2)` (1); odd `is_pos` scales L by `i0^((p+1)/2)`, even
/// `is_pos ≠ 0` scales R by `i0^(p/2)`, `is_pos` 0 keeps both.
#[must_use]
pub fn lsf_intensity_factors(is_pos: u8, intensity_scale: u8) -> (f32, f32) {
    if is_pos == 0 {
        return (1.0, 1.0);
    }
    let n = (i32::from(is_pos) + 1) / 2; // odd: (p+1)/2, even: p/2
    let g = pow::gain(-(n << (intensity_scale & 1)));
    if is_pos % 2 == 1 {
        (g, 1.0)
    } else {
        (1.0, g)
    }
}

/// LSF illegal intensity position: the largest value of the band's field, `2^slen − 1`;
/// a band with `slen = 0` has position 0 and is legal (13818-3 p.22, p.25; design 03 §6.3).
#[must_use]
pub const fn lsf_illegal(is_pos: u8, slen: u8) -> bool {
    slen > 0 && slen < 8 && is_pos as u16 == (1u16 << slen) - 1
}

fn band_op(
    header: &FrameHeader,
    right: &RightChannel<'_>,
    b: Band,
    bounds: &(usize, [usize; 3]),
) -> Op {
    let ms = if header.ms_stereo() { Op::Ms } else { Op::Lr };
    let sfb = usize::from(b.sfb);
    let in_zone = match b.window {
        None => sfb >= bounds.0,
        Some(w) => sfb >= bounds.1.get(usize::from(w)).copied().unwrap_or(13),
    };
    if !in_zone {
        return ms;
    }
    let (p, slen) = is_pos(right.sf, b);
    if header.version.is_lsf() {
        if lsf_illegal(p, slen) {
            return ms;
        }
        let (kl, kr) = lsf_intensity_factors(p, right.sf.intensity_scale);
        Op::Intensity(kl, kr)
    } else {
        // MPEG-1: 7 is illegal (11172-3 p.36); 8..=15 too (D-0041 ⑤).
        match (IS_KL.get(usize::from(p)), IS_KR.get(usize::from(p))) {
            (Some(&kl), Some(&kr)) => Op::Intensity(kl, kr),
            _ => ms,
        }
    }
}

/// M/S and intensity stereo (design 03 §5–6). `x0`, `x1` are the left (M) and right (S)
/// channels; `map` turns a line index of the right channel's Huffman order into the index
/// in `x0`/`x1` (identity before reordering; the right channel's reorder map after it).
/// Does nothing unless the header is joint stereo with M/S or intensity on.
pub fn stereo(
    header: &FrameHeader,
    right: &RightChannel<'_>,
    x0: &mut [f32; 576],
    x1: &mut [f32; 576],
    map: impl Fn(usize) -> usize,
) {
    let ms = header.ms_stereo();
    if !header.intensity_stereo() {
        if ms {
            for (l, r) in x0.iter_mut().zip(x1.iter_mut()) {
                ms_line(l, r);
            }
        }
        return;
    }
    let row = sfb_table_index(header);
    let bounds = intensity_bounds(right, row);
    for b in bands(right.layout, row).as_slice() {
        let op = band_op(header, right, *b, &bounds);
        if op == Op::Lr {
            continue;
        }
        for i in usize::from(b.start)..usize::from(b.end) {
            let j = map(i);
            let (Some(l), Some(r)) = (x0.get_mut(j), x1.get_mut(j)) else {
                continue;
            };
            match op {
                Op::Lr => {}
                Op::Ms => ms_line(l, r),
                Op::Intensity(kl, kr) => {
                    let v = *l;
                    *l = v * kl;
                    *r = v * kr;
                }
            }
        }
    }
}

/// `L = (M + S)/√2`, `R = (M − S)/√2` — sum first, then one product (design 03 §5; fixed
/// order, no `mul_add`, D-0012).
#[inline]
fn ms_line(l: &mut f32, r: &mut f32) {
    let m = *l;
    let s = *r;
    *l = (m + s) * INV_SQRT2;
    *r = (m - s) * INV_SQRT2;
}

/// Reorder map of a layout (11172-3 §2.4.3.4.8 p.35, design 03 §8): line `i` in Huffman
/// order goes to `map[i]` in subband order. Short line `f` of window `w` goes to
/// `18·(f/6) + 6·w + f%6`; long lines stay. A permutation of `0..576`.
#[must_use]
#[allow(clippy::cast_possible_truncation)] // indices < 576
pub fn reorder_map(layout: Layout, sfb_row: usize) -> [u16; 576] {
    let mut map = [0u16; 576];
    for (i, m) in map.iter_mut().enumerate() {
        *m = i as u16;
    }
    let s = &SFB_SHORT[sfb_row.min(SFB_SHORT.len() - 1)];
    for b in bands(layout, sfb_row).as_slice() {
        let Some(w) = b.window else { continue };
        let lo = s[usize::from(b.sfb)];
        for (k, i) in (usize::from(b.start)..usize::from(b.end)).enumerate() {
            let f = usize::from(lo) + k;
            if let Some(m) = map.get_mut(i) {
                *m = (18 * (f / 6) + 6 * usize::from(w) + f % 6) as u16;
            }
        }
    }
    map
}

/// Reorder a short or mixed block from Huffman order to subband order in place (long
/// blocks are unchanged). See [`reorder_map`].
pub fn reorder(xr: &mut [f32; 576], layout: Layout, sfb_row: usize) {
    if !layout.has_short() {
        return;
    }
    let map = reorder_map(layout, sfb_row);
    let src = *xr;
    for (&v, &j) in src.iter().zip(map.iter()) {
        if let Some(d) = xr.get_mut(usize::from(j)) {
            *d = v;
        }
    }
}

#[cfg(test)]
mod tests;
