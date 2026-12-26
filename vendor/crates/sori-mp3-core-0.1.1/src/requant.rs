//! Requantisation of one granule/channel (task D-04, `docs/design/03-requantize-stereo.md`
//! §2): quantised values `is[0..576)` in Huffman order → spectral values `xr[0..576)`, still
//! in Huffman order (short blocks are reordered after stereo processing, in the decoder).
//!
//! 11172-3 §2.4.3.4.7 (p.35), with every gain term folded into one integer exponent per
//! band (design 03 §2.2):
//!
//! ```text
//! xr[i] = sign(is[i]) · |is[i]|^(4/3) · 2^(q/4)
//! q = (global_gain − 210) − 8·subblock_gain[w] − m·(sf + preflag·pretab[sfb]),  m = 2 or 4
//! ```
//!
//! (long bands: no `subblock_gain` term; short bands: no `pretab` term). The scalefactor
//! band walk in Huffman order ([`bands`]) is shared with the decoder's stereo stage and
//! the encoder (D-0029).

use crate::header::FrameHeader;
use crate::pow::{self, gain, pow43};
use crate::scalefac::Scalefactors;
use crate::sideinfo::{BlockType, GranuleChannel};
use crate::tables::{sfb_table_index, PRETAB, SFB_8K, SFB_LONG, SFB_SHORT};

/// Block structure of a granule/channel as far as the spectrum layout is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// Long block (`block_type` 0, 1, 3): 22 long bands, Huffman order = subband order.
    Long,
    /// Pure short block: 13 short bands × 3 windows.
    Short,
    /// Mixed block: long bands `0..long_bands` (lines 0..36, subbands 0–1) then short
    /// bands `3..13` × 3 windows.
    Mixed {
        /// Long bands in the long part: 8 (MPEG-1) or 6 (LSF), design 02 §2.4.
        long_bands: u8,
    },
}

impl Layout {
    /// Layout of `gc` for a frame with this header. The MPEG-2.5 8 kHz mixed block has no
    /// defined layout (its long part does not end at line 36); the decoder outputs it as
    /// silence (D-0039 ③) and it is treated as a pure short block here so that every walk
    /// stays a valid permutation of 0..576.
    #[must_use]
    pub const fn of(gc: &GranuleChannel, header: &FrameHeader) -> Self {
        if !(gc.window_switching_flag && matches!(gc.block_type, BlockType::Short)) {
            return Self::Long;
        }
        if !gc.mixed_block_flag || sfb_table_index(header) == SFB_8K {
            return Self::Short;
        }
        Self::Mixed {
            long_bands: if header.version.is_lsf() { 6 } else { 8 },
        }
    }

    /// First short band (3 for mixed, 0 for short).
    #[must_use]
    pub const fn first_short_band(self) -> usize {
        match self {
            Self::Long => 13,
            Self::Short => 0,
            Self::Mixed { .. } => 3,
        }
    }

    /// `true` for short and mixed blocks (those reordered before the IMDCT).
    #[must_use]
    pub const fn has_short(self) -> bool {
        !matches!(self, Self::Long)
    }
}

/// One scalefactor band (long) or one (band, window) pair (short) in Huffman order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Band {
    /// First line (Huffman order index).
    pub start: u16,
    /// One past the last line.
    pub end: u16,
    /// Scalefactor band number (long 0..=21, short 0..=12).
    pub sfb: u8,
    /// Short window 0..=2, or `None` for a long band.
    pub window: Option<u8>,
}

/// The bands of a granule/channel in Huffman order (at most 13 × 3 = 39).
#[derive(Debug, Clone, Copy)]
pub struct Bands {
    list: [Band; 39],
    len: u8,
}

impl Bands {
    /// The bands as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[Band] {
        self.list.get(..usize::from(self.len)).unwrap_or(&[])
    }
}

/// Walk the bands of a granule/channel in Huffman order (design 03 §2.3 `bands()`).
/// The bands tile `0..576` exactly once.
#[must_use]
#[allow(clippy::cast_possible_truncation)] // band numbers < 22, windows < 3
pub fn bands(layout: Layout, sfb_row: usize) -> Bands {
    let row = sfb_row.min(SFB_LONG.len() - 1);
    let l = &SFB_LONG[row];
    let s = &SFB_SHORT[row];
    let mut out = Bands {
        list: [Band::default(); 39],
        len: 0,
    };
    let mut push = |b: Band| {
        if let Some(slot) = out.list.get_mut(usize::from(out.len)) {
            *slot = b;
            out.len += 1;
        }
    };
    let long_end = match layout {
        Layout::Long => 22,
        Layout::Short => 0,
        Layout::Mixed { long_bands } => usize::from(long_bands),
    };
    for sfb in 0..long_end {
        push(Band {
            start: l[sfb],
            end: l[sfb + 1],
            sfb: sfb as u8,
            window: None,
        });
    }
    if layout.has_short() {
        for sfb in layout.first_short_band()..13 {
            let w_len = s[sfb + 1] - s[sfb];
            let base = 3 * s[sfb];
            for w in 0..3u16 {
                push(Band {
                    start: base + w * w_len,
                    end: base + (w + 1) * w_len,
                    sfb: sfb as u8,
                    window: Some(w as u8),
                });
            }
        }
    }
    out
}

/// Gain exponent `q` of one band (design 03 §2.2). Always within
/// [`Q_MIN`](crate::pow::Q_MIN)`..=`[`Q_MAX`](crate::pow::Q_MAX) for decoded scalefactors.
#[must_use]
pub fn gain_exponent(gc: &GranuleChannel, sf: &Scalefactors, band: &Band) -> i32 {
    let g = i32::from(gc.global_gain) - 210;
    let m = if gc.scalefac_scale { 4 } else { 2 };
    let sfb = usize::from(band.sfb);
    match band.window {
        None => {
            let p = if sf.preflag {
                PRETAB.get(sfb).copied().unwrap_or(0)
            } else {
                0
            };
            g - m * (i32::from(sf.l.get(sfb).copied().unwrap_or(0)) + i32::from(p))
        }
        Some(w) => {
            let w = usize::from(w);
            let sbg = i32::from(gc.subblock_gain.get(w).copied().unwrap_or(0));
            let sfv = sf.s.get(sfb).and_then(|r| r.get(w)).copied().unwrap_or(0);
            g - 8 * sbg - m * i32::from(sfv)
        }
    }
}

/// Requantise one granule/channel (design 03 §2.3): `xr[i] = ±POW43[|is[i]|]·GAIN[q]`,
/// one `f32` product per line; `is[i] == 0` gives `+0.0` (by definition, not as a
/// shortcut). Input and output are in Huffman order.
pub fn requantize(
    is: &[i16; 576],
    sf: &Scalefactors,
    gc: &GranuleChannel,
    header: &FrameHeader,
    xr: &mut [f32; 576],
) {
    // Lines from the last non-zero value on are zero whatever their band's gain.
    let nz_end = is.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
    let layout = Layout::of(gc, header);
    // Next line not yet written: everything a band does not cover becomes 0.0 too (the
    // bands of a valid layout cover all 576 lines in ascending order), so `xr` need not
    // be zero on entry (task D-16).
    let mut next = 0usize;
    for band in bands(layout, sfb_table_index(header)).as_slice() {
        let start = usize::from(band.start);
        if start >= nz_end {
            break;
        }
        let end = usize::from(band.end).min(nz_end);
        let (Some(src), Some(dst)) = (is.get(start..end), xr.get_mut(start..end)) else {
            continue;
        };
        requantize_band(src, gain_exponent(gc, sf, band), dst);
        if start > next {
            xr[next..start].fill(0.0);
        }
        next = next.max(end);
    }
    xr[next..].fill(0.0);
}

/// [`pow43`] for a value past the table (≥ 1024, only with `linbits`), kept out of line so
/// the loop in [`requantize_band`] stays small.
#[cold]
#[inline(never)]
fn pow43_beyond_table(n: u16) -> f32 {
    pow43(n)
}

/// `dst[i] = sign(src[i]) · |src[i]|^(4/3) · 2^(q/4)` for one band; zero stays `+0.0`.
#[inline]
fn requantize_band(src: &[i16], q: i32, dst: &mut [f32]) {
    let table_gain = usize::try_from(q.wrapping_sub(pow::Q_MIN))
        .ok()
        .and_then(|i| pow::GAIN.get(i));
    if let Some(&g) = table_gain {
        // A table gain is finite and positive (checked in the tests), so `0^(4/3) · g`
        // is `+0.0` without a branch, and the sign is one bit.
        for (&v, out) in src.iter().zip(dst.iter_mut()) {
            let n = v.unsigned_abs();
            let p = match pow::POW43.get(usize::from(n)) {
                Some(&p) => p,
                None => pow43_beyond_table(n),
            };
            // No branch on zero or on the sign: both are hard to predict in the middle of
            // a spectrum, and a mispredicted branch costs more than the multiply it would
            // save. `p * g >= +0.0`, so setting the sign bit is the negation.
            let sign = u32::from(v < 0) << 31;
            *out = f32::from_bits((p * g).to_bits() | sign);
        }
    } else {
        let g = gain(q);
        for (&v, out) in src.iter().zip(dst.iter_mut()) {
            *out = if v == 0 {
                0.0
            } else {
                let a = pow43(v.unsigned_abs()) * g;
                if v < 0 {
                    -a
                } else {
                    a
                }
            };
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::cast_possible_truncation, clippy::float_cmp)]
    use super::*;
    use crate::header::{ChannelMode, Emphasis, Version};
    use crate::tables::SFB_TABLES;

    fn header(version: Version, sr: u8) -> FrameHeader {
        FrameHeader {
            version,
            crc_protected: false,
            bitrate_index: 9,
            sample_rate_index: sr,
            padding: false,
            private: false,
            mode: ChannelMode::JointStereo,
            mode_extension: 0,
            copyright: false,
            original: false,
            emphasis: Emphasis::None,
        }
    }

    fn gc_short(mixed: bool) -> GranuleChannel {
        GranuleChannel {
            window_switching_flag: true,
            block_type: BlockType::Short,
            mixed_block_flag: mixed,
            ..GranuleChannel::default()
        }
    }

    #[test]
    fn bands_tile_0_576_for_every_layout_and_rate() {
        for row in 0..SFB_TABLES {
            let lsf = row >= 3;
            let layouts = [
                Layout::Long,
                Layout::Short,
                Layout::Mixed {
                    long_bands: if lsf { 6 } else { 8 },
                },
            ];
            for layout in layouts {
                if row == SFB_8K && matches!(layout, Layout::Mixed { .. }) {
                    continue; // never produced by Layout::of
                }
                let b = bands(layout, row);
                let mut next = 0u16;
                for band in b.as_slice() {
                    assert_eq!(band.start, next, "row {row} {layout:?}");
                    assert!(band.end > band.start);
                    next = band.end;
                }
                assert_eq!(next, 576, "row {row} {layout:?}");
                let n = match layout {
                    Layout::Long => 22,
                    Layout::Short => 39,
                    Layout::Mixed { long_bands } => usize::from(long_bands) + 30,
                };
                assert_eq!(b.as_slice().len(), n);
            }
        }
    }

    #[test]
    fn layout_of() {
        let h1 = header(Version::Mpeg1, 0);
        let h2 = header(Version::Mpeg2, 0);
        let h8 = header(Version::Mpeg25, 2);
        assert_eq!(Layout::of(&GranuleChannel::default(), &h1), Layout::Long);
        assert_eq!(Layout::of(&gc_short(false), &h1), Layout::Short);
        assert_eq!(
            Layout::of(&gc_short(true), &h1),
            Layout::Mixed { long_bands: 8 }
        );
        assert_eq!(
            Layout::of(&gc_short(true), &h2),
            Layout::Mixed { long_bands: 6 }
        );
        assert_eq!(Layout::of(&gc_short(true), &h8), Layout::Short);
        // block_type 2 without window switching cannot be parsed, but stays long here.
        let odd = GranuleChannel {
            block_type: BlockType::Short,
            ..GranuleChannel::default()
        };
        assert_eq!(Layout::of(&odd, &h1), Layout::Long);
        // Start/stop blocks are long.
        let start = GranuleChannel {
            window_switching_flag: true,
            block_type: BlockType::Start,
            ..GranuleChannel::default()
        };
        assert_eq!(Layout::of(&start, &h1), Layout::Long);
    }

    /// Hand-computed exponents (design 03 §2.2).
    #[test]
    fn gain_exponents() {
        let mut sf = Scalefactors::default();
        sf.l[11] = 3;
        sf.l[0] = 15;
        sf.s[5][2] = 7;
        sf.preflag = true;
        let gc = GranuleChannel {
            global_gain: 200,
            scalefac_scale: false,
            subblock_gain: [0, 0, 5],
            ..gc_short(false)
        };
        let long = |sfb| Band {
            start: 0,
            end: 1,
            sfb,
            window: None,
        };
        // −10 − 2·(3 + pretab[11] = 1)
        assert_eq!(gain_exponent(&gc, &sf, &long(11)), -18);
        // −10 − 2·15 (pretab[0] = 0)
        assert_eq!(gain_exponent(&gc, &sf, &long(0)), -40);
        // sfb 17: pretab 3
        assert_eq!(gain_exponent(&gc, &sf, &long(17)), -16);
        let short = Band {
            start: 0,
            end: 1,
            sfb: 5,
            window: Some(2),
        };
        // −10 − 8·5 − 2·7 (no pretab for short)
        assert_eq!(gain_exponent(&gc, &sf, &short), -64);
        let gc4 = GranuleChannel {
            scalefac_scale: true,
            ..gc
        };
        assert_eq!(gain_exponent(&gc4, &sf, &short), -10 - 40 - 28);
        // Extremes: Q_MIN / Q_MAX.
        let mut sf31 = Scalefactors::default();
        sf31.s[0] = [31, 31, 31];
        let worst = GranuleChannel {
            global_gain: 0,
            scalefac_scale: true,
            subblock_gain: [7, 7, 7],
            ..gc_short(false)
        };
        let b0 = Band {
            start: 0,
            end: 1,
            sfb: 0,
            window: Some(0),
        };
        assert_eq!(gain_exponent(&worst, &sf31, &b0), crate::pow::Q_MIN);
        let best = GranuleChannel {
            global_gain: 255,
            ..GranuleChannel::default()
        };
        assert_eq!(
            gain_exponent(&best, &Scalefactors::default(), &long(0)),
            crate::pow::Q_MAX
        );
    }

    /// Exact values: `8^(4/3) = 16`, gains of whole powers of two.
    #[test]
    fn requantize_exact_values() {
        let h = header(Version::Mpeg1, 0);
        let mut is = [0i16; 576];
        is[0] = 8;
        is[1] = -8;
        is[2] = 1;
        is[575] = 27; // band 21 (no scalefactor)
        is[100] = -8206;
        let mut sf = Scalefactors::default();
        sf.l[0] = 2; // q = 4 − 2·2 = 0
        let gc = GranuleChannel {
            global_gain: 214,
            ..GranuleChannel::default()
        };
        let mut xr = [1.0f32; 576];
        requantize(&is, &sf, &gc, &h, &mut xr);
        assert_eq!(&xr[..4], &[16.0, -16.0, 1.0, 0.0]);
        assert_eq!(xr[3].to_bits(), 0, "zero is +0.0");
        assert_eq!(xr[575], 81.0 * 2.0);
        assert_eq!(xr[100], -pow43(8206) * 2.0);
        assert!(xr
            .iter()
            .enumerate()
            .all(|(i, &v)| is[i] != 0 || v.to_bits() == 0));
    }
}
