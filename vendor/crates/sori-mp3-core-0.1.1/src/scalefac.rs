//! Scalefactor reading — part 2 of a granule/channel's main data (task D-03,
//! `docs/design/02-scalefactor-huffman.md` §3–4).
//!
//! - MPEG-1: 11172-3 §2.4.1.7 `main_data` syntax (p.18) and §2.4.2.7 (p.25–26), including
//!   scalefactor sharing between granules (`scfsi`).
//! - MPEG-2/2.5 LSF: 13818-3 §2.4.3.2 — the three `scalefac_compress` branches (six with
//!   the intensity right channel) and `nr_of_sfb`, design 02 §4.
//!
//! The values are only read and laid out here; applying them (pretab, `scalefac_scale`,
//! intensity positions) is task D-04 (design S-03).

use crate::bitio::BitReader;
use crate::header::FrameHeader;
use crate::sideinfo::{BlockType, GranuleChannel};
use crate::tables::{NR_OF_SFB, SLEN_MPEG1};

/// Scalefactors of one granule/channel, plus what the later stages need to interpret them.
///
/// Long band 21 and short band 12 carry no scalefactor and stay 0 (design 02 §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Scalefactors {
    /// Long-block scalefactors `scalefac_l[sfb]` (used for long blocks and the long part of
    /// mixed blocks).
    pub l: [u8; 22],
    /// Short-block scalefactors `scalefac_s[sfb][window]`.
    pub s: [[u8; 3]; 13],
    /// Bit width each long value was transmitted with (0 = not transmitted). For the LSF
    /// intensity right channel the values are intensity positions and `2^slen − 1` marks an
    /// illegal position (design 02 §4.3); this keeps the per-band maximum.
    pub slen_l: [u8; 22],
    /// As `slen_l`, per short band (the same for all three windows).
    pub slen_s: [u8; 13],
    /// The field widths decoded from `scalefac_compress`: MPEG-1 `[slen1, slen2, 0, 0]`,
    /// LSF `slen[0..4]` of the four parts.
    pub slen: [u8; 4],
    /// Effective pre-emphasis: the side-info bit (MPEG-1) or derived from
    /// `scalefac_compress ≥ 500` (LSF, 13818-3 §2.4.3.2).
    pub preflag: bool,
    /// LSF intensity right channel only: `scalefac_compress & 1` (used by S-03 for the
    /// intensity ratio). 0 otherwise.
    pub intensity_scale: u8,
    /// Bits read from the stream for these scalefactors (part 2 length).
    pub part2_bits: u16,
}

impl Scalefactors {
    /// All zero (the `Default`), usable in `const` contexts.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            l: [0; 22],
            s: [[0; 3]; 13],
            slen_l: [0; 22],
            slen_s: [0; 13],
            slen: [0; 4],
            preflag: false,
            intensity_scale: 0,
            part2_bits: 0,
        }
    }
}

/// Which scalefactor layout a granule uses.
const fn block_kind(gc: &GranuleChannel) -> usize {
    if gc.window_switching_flag && matches!(gc.block_type, BlockType::Short) {
        if gc.mixed_block_flag {
            2
        } else {
            1
        }
    } else {
        0
    }
}

/// `(scfsi band, first sfb, end sfb)` for the four MPEG-1 long-block groups (p.25).
const SCFSI_BANDS: [(usize, usize); 4] = [(0, 6), (6, 11), (11, 16), (16, 21)];

/// MPEG-1 part 2 length in bits (design 02 §3.4). `gr` is 0 or 1; `scfsi` is the channel's
/// four flags (ignored for granule 0 and for short blocks).
pub fn mpeg1_part2_bits(gc: &GranuleChannel, gr: usize, scfsi: &[bool; 4]) -> u16 {
    let (s1, s2) = SLEN_MPEG1[usize::from(gc.scalefac_compress & 15)];
    let (s1, s2) = (u16::from(s1), u16::from(s2));
    match block_kind(gc) {
        1 => 18 * s1 + 18 * s2,
        2 => 17 * s1 + 18 * s2,
        _ => {
            let mut bits = 0;
            for (band, &(lo, hi)) in SCFSI_BANDS.iter().enumerate() {
                if gr == 0 || !scfsi[band] {
                    let slen = if band < 2 { s1 } else { s2 };
                    #[allow(clippy::cast_possible_truncation)] // hi − lo ≤ 6
                    let n = (hi - lo) as u16;
                    bits += n * slen;
                }
            }
            bits
        }
    }
}

/// Read MPEG-1 scalefactors (§2.4.1.7 p.18; design 02 §3.3). For granule 1, bands whose
/// `scfsi` flag is set are copied from `gr0` (granule 0 of the same channel) without
/// reading bits. `None` when the buffer ends first (the reader position is then
/// unspecified).
pub fn read_mpeg1(
    r: &mut BitReader<'_>,
    gc: &GranuleChannel,
    gr: usize,
    scfsi: &[bool; 4],
    gr0: &Scalefactors,
) -> Option<Scalefactors> {
    let (s1, s2) = SLEN_MPEG1[usize::from(gc.scalefac_compress & 15)];
    let mut sf = Scalefactors {
        slen: [s1, s2, 0, 0],
        preflag: gc.preflag,
        ..Scalefactors::default()
    };
    let start = r.position();
    match block_kind(gc) {
        kind @ (1 | 2) => {
            let first_short = if kind == 2 {
                for sfb in 0..8 {
                    sf.l[sfb] = read_u8(r, s1)?;
                    sf.slen_l[sfb] = s1;
                }
                3
            } else {
                0
            };
            for sfb in first_short..12 {
                let slen = if sfb < 6 { s1 } else { s2 };
                for w in 0..3 {
                    sf.s[sfb][w] = read_u8(r, slen)?;
                }
                sf.slen_s[sfb] = slen;
            }
        }
        _ => {
            for (band, &(lo, hi)) in SCFSI_BANDS.iter().enumerate() {
                if gr == 0 || !scfsi[band] {
                    let slen = if band < 2 { s1 } else { s2 };
                    for sfb in lo..hi {
                        sf.l[sfb] = read_u8(r, slen)?;
                        sf.slen_l[sfb] = slen;
                    }
                } else {
                    sf.l[lo..hi].copy_from_slice(&gr0.l[lo..hi]);
                    sf.slen_l[lo..hi].copy_from_slice(&gr0.slen_l[lo..hi]);
                }
            }
        }
    }
    sf.part2_bits = u16::try_from(r.position() - start).ok()?;
    Some(sf)
}

/// Decoded LSF `scalefac_compress` (13818-3 §2.4.3.2; design 02 §4.1–4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LsfLayout {
    /// Field width of each of the four parts.
    pub slen: [u8; 4],
    /// Number of scalefactors in each part (`nr_of_sfb[row][block]`).
    pub nr: [u8; 4],
    /// Row of `nr_of_sfb`: 0–2 normal, 3–5 intensity right channel.
    pub row: u8,
    /// `true` only for row 2 (`scalefac_compress ≥ 500`).
    pub preflag: bool,
    /// Intensity right channel: `scalefac_compress & 1`; else 0.
    pub intensity_scale: u8,
}

impl LsfLayout {
    /// Part 2 length in bits: `Σ nr[p]·slen[p]`.
    pub fn part2_bits(&self) -> u16 {
        self.slen
            .iter()
            .zip(self.nr.iter())
            .map(|(&s, &n)| u16::from(s) * u16::from(n))
            .sum()
    }
}

/// Interpret an LSF `scalefac_compress` (9 bits). `intensity_right` is
/// `header.intensity_stereo() && ch == 1`. Design 02 §4.1: for the intensity right channel
/// `scalefac_compress >> 1 = 255` lies outside the specified range and is decoded by
/// extending the same formula (deterministic, not rejected).
#[allow(clippy::cast_possible_truncation)] // every slen value is ≤ 5 by construction
pub fn lsf_layout(gc: &GranuleChannel, intensity_right: bool) -> LsfLayout {
    let sfc = u32::from(gc.scalefac_compress & 0x1FF);
    let (slen, row, preflag, intensity_scale) = if intensity_right {
        let i = sfc >> 1;
        let (slen, row) = if i < 180 {
            ([i / 36, (i % 36) / 6, (i % 36) % 6, 0], 3)
        } else if i < 244 {
            let s = i - 180;
            ([(s % 64) >> 4, (s % 16) >> 2, s % 4, 0], 4)
        } else {
            let s = i - 244;
            ([s / 3, s % 3, 0, 0], 5)
        };
        (slen, row, false, (sfc & 1) as u8)
    } else if sfc < 400 {
        (
            [(sfc >> 4) / 5, (sfc >> 4) % 5, (sfc % 16) >> 2, sfc % 4],
            0,
            false,
            0,
        )
    } else if sfc < 500 {
        let s = sfc - 400;
        ([(s >> 2) / 5, (s >> 2) % 5, s % 4, 0], 1, false, 0)
    } else {
        let s = sfc - 500;
        ([s / 3, s % 3, 0, 0], 2, true, 0)
    };
    LsfLayout {
        slen: [slen[0] as u8, slen[1] as u8, slen[2] as u8, slen[3] as u8],
        nr: NR_OF_SFB[row][block_kind(gc)],
        row: row as u8,
        preflag,
        intensity_scale,
    }
}

/// Read LSF scalefactors (design 02 §4.3): the four parts are read as one sequence and laid
/// out on the bands — long `0..21`, short `0..12 × 3`, or mixed long `0..6` then short
/// `3..12 × 3`. `None` when the buffer ends first.
pub fn read_lsf(
    r: &mut BitReader<'_>,
    gc: &GranuleChannel,
    intensity_right: bool,
) -> Option<Scalefactors> {
    let lay = lsf_layout(gc, intensity_right);
    let mut v = [0u8; 36];
    let mut vs = [0u8; 36];
    let mut k = 0;
    let start = r.position();
    for (&n, &slen) in lay.nr.iter().zip(lay.slen.iter()) {
        for _ in 0..n {
            // Every NR_OF_SFB row sums to at most 36 (checked in tables tests).
            let (Some(dst), Some(dst_s)) = (v.get_mut(k), vs.get_mut(k)) else {
                return None;
            };
            *dst = read_u8(r, slen)?;
            *dst_s = slen;
            k += 1;
        }
    }
    let mut sf = Scalefactors {
        slen: lay.slen,
        preflag: lay.preflag,
        intensity_scale: lay.intensity_scale,
        part2_bits: u16::try_from(r.position() - start).ok()?,
        ..Scalefactors::default()
    };
    match block_kind(gc) {
        0 => {
            sf.l[..21].copy_from_slice(&v[..21]);
            sf.slen_l[..21].copy_from_slice(&vs[..21]);
        }
        1 => {
            for sfb in 0..12 {
                sf.s[sfb].copy_from_slice(&v[3 * sfb..3 * sfb + 3]);
                sf.slen_s[sfb] = vs[3 * sfb];
            }
        }
        _ => {
            sf.l[..6].copy_from_slice(&v[..6]);
            sf.slen_l[..6].copy_from_slice(&vs[..6]);
            for sfb in 3..12 {
                let k = 6 + 3 * (sfb - 3);
                sf.s[sfb].copy_from_slice(&v[k..k + 3]);
                sf.slen_s[sfb] = vs[k];
            }
        }
    }
    Some(sf)
}

/// Part 2 length for any version (see [`mpeg1_part2_bits`], [`LsfLayout::part2_bits`]).
pub fn part2_bits(
    header: &FrameHeader,
    gc: &GranuleChannel,
    gr: usize,
    ch: usize,
    scfsi: &[bool; 4],
) -> u16 {
    if header.version.is_lsf() {
        lsf_layout(gc, header.intensity_stereo() && ch == 1).part2_bits()
    } else {
        mpeg1_part2_bits(gc, gr, scfsi)
    }
}

/// Read the scalefactors of granule `gr`, channel `ch` for any version. `gr0` is granule 0
/// of the same channel (MPEG-1 `scfsi` sharing; ignored for LSF).
pub fn read(
    r: &mut BitReader<'_>,
    header: &FrameHeader,
    gc: &GranuleChannel,
    gr: usize,
    ch: usize,
    scfsi: &[bool; 4],
    gr0: &Scalefactors,
) -> Option<Scalefactors> {
    if header.version.is_lsf() {
        read_lsf(r, gc, header.intensity_stereo() && ch == 1)
    } else {
        read_mpeg1(r, gc, gr, scfsi, gr0)
    }
}

/// Read `slen ≤ 8` bits as `u8` (`slen = 0` reads nothing and gives 0).
#[allow(clippy::cast_possible_truncation)] // ≤ 8 bits after the `min`
fn read_u8(r: &mut BitReader<'_>, slen: u8) -> Option<u8> {
    r.read(u32::from(slen.min(8))).map(|v| v as u8)
}

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::needless_range_loop,
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::identity_op
)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// MSB-first bit writer for hand-made streams.
    #[derive(Default)]
    pub(crate) struct BitWriter {
        bytes: Vec<u8>,
        bits: usize,
    }
    impl BitWriter {
        pub(crate) fn put(&mut self, n: u32, v: u32) -> &mut Self {
            for i in (0..n).rev() {
                if self.bits % 8 == 0 {
                    self.bytes.push(0);
                }
                if (v >> i) & 1 == 1 {
                    let last = self.bytes.len() - 1;
                    self.bytes[last] |= 0x80 >> (self.bits % 8);
                }
                self.bits += 1;
            }
            self
        }
        pub(crate) fn finish(&self) -> Vec<u8> {
            let mut b = self.bytes.clone();
            b.extend_from_slice(&[0; 8]);
            b
        }
    }

    fn long(sfc: u16) -> GranuleChannel {
        GranuleChannel {
            scalefac_compress: sfc,
            ..GranuleChannel::default()
        }
    }

    fn short(sfc: u16, mixed: bool) -> GranuleChannel {
        GranuleChannel {
            scalefac_compress: sfc,
            window_switching_flag: true,
            block_type: BlockType::Short,
            mixed_block_flag: mixed,
            ..GranuleChannel::default()
        }
    }

    #[test]
    fn mpeg1_long_gr0_hand_bits() {
        // scalefac_compress 15 → (slen1, slen2) = (4, 3): sfb 0..=10 4 bits, 11..=20 3 bits.
        let mut w = BitWriter::default();
        for sfb in 0..11 {
            w.put(4, sfb);
        }
        for sfb in 11..21 {
            w.put(3, sfb % 8);
        }
        w.put(8, 0xA5); // following data must stay unread
        let d = w.finish();
        let mut r = BitReader::new(&d);
        let g = long(15);
        let sf = read_mpeg1(&mut r, &g, 0, &[true; 4], &Scalefactors::default()).unwrap();
        assert_eq!(sf.part2_bits, 11 * 4 + 10 * 3);
        assert_eq!(sf.part2_bits, mpeg1_part2_bits(&g, 0, &[true; 4]));
        assert_eq!(r.position(), 74);
        for sfb in 0..11 {
            assert_eq!(sf.l[sfb], sfb as u8);
            assert_eq!(sf.slen_l[sfb], 4);
        }
        for sfb in 11..21 {
            assert_eq!(sf.l[sfb], (sfb % 8) as u8);
            assert_eq!(sf.slen_l[sfb], 3);
        }
        assert_eq!(sf.l[21], 0);
        assert_eq!(r.read(8), Some(0xA5));
    }

    #[test]
    fn mpeg1_scfsi_sharing() {
        // gr 1, scfsi = [1, 0, 1, 0] with (slen1, slen2) = (2, 3): only bands 6..11 (2 bits)
        // and 16..21 (3 bits) are read; 0..6 and 11..16 are copied from granule 0.
        let mut gr0 = Scalefactors::default();
        for sfb in 0..21 {
            gr0.l[sfb] = 10 + sfb as u8;
            gr0.slen_l[sfb] = 4;
        }
        let g = long(10); // (2, 3)
        let scfsi = [true, false, true, false];
        let mut w = BitWriter::default();
        for _ in 6..11 {
            w.put(2, 1);
        }
        for _ in 16..21 {
            w.put(3, 7);
        }
        let d = w.finish();
        let mut r = BitReader::new(&d);
        let sf = read_mpeg1(&mut r, &g, 1, &scfsi, &gr0).unwrap();
        assert_eq!(sf.part2_bits, 5 * 2 + 5 * 3);
        assert_eq!(mpeg1_part2_bits(&g, 1, &scfsi), 25);
        // granule 0 ignores scfsi
        assert_eq!(mpeg1_part2_bits(&g, 0, &scfsi), 11 * 2 + 10 * 3);
        for sfb in 0..21 {
            let want = match sfb {
                6..=10 => 1,
                16..=20 => 7,
                _ => 10 + sfb as u8,
            };
            assert_eq!(sf.l[sfb], want, "sfb {sfb}");
        }
        assert_eq!(sf.slen_l[0], 4); // copied with its width
        assert_eq!(sf.slen_l[6], 2);
    }

    #[test]
    fn mpeg1_short_and_mixed_hand_bits() {
        // short, (slen1, slen2) = (3, 1) [sfc 11]: 18×3 + 18×1 = 72 bits.
        let g = short(11, false);
        let mut w = BitWriter::default();
        for sfb in 0..12u32 {
            for win in 0..3u32 {
                if sfb < 6 {
                    w.put(3, (sfb + win) % 8);
                } else {
                    w.put(1, win & 1);
                }
            }
        }
        let d = w.finish();
        let mut r = BitReader::new(&d);
        let sf = read_mpeg1(&mut r, &g, 1, &[true; 4], &Scalefactors::default()).unwrap();
        assert_eq!(sf.part2_bits, 72);
        assert_eq!(mpeg1_part2_bits(&g, 1, &[true; 4]), 72);
        assert_eq!(sf.s[5], [5, 6, 7]);
        assert_eq!(sf.s[6], [0, 1, 0]);
        assert_eq!(sf.s[12], [0, 0, 0]);
        assert_eq!(sf.l, [0; 22]);

        // mixed, (4, 2) [sfc 14]: 17×4 + 18×2 = 104 bits.
        let g = short(14, true);
        let mut w = BitWriter::default();
        for sfb in 0..8 {
            w.put(4, 15 - sfb);
        }
        for sfb in 3..12u32 {
            for win in 0..3u32 {
                w.put(if sfb < 6 { 4 } else { 2 }, (sfb * 3 + win) % 4);
            }
        }
        let d = w.finish();
        let mut r = BitReader::new(&d);
        let sf = read_mpeg1(&mut r, &g, 0, &[false; 4], &Scalefactors::default()).unwrap();
        assert_eq!(sf.part2_bits, 104);
        assert_eq!(mpeg1_part2_bits(&g, 0, &[false; 4]), 104);
        assert_eq!(sf.l[..8], [15, 14, 13, 12, 11, 10, 9, 8]);
        assert_eq!(sf.s[0..3], [[0; 3]; 3]);
        assert_eq!(sf.s[3], [1, 2, 3]);
        assert_eq!(sf.slen_s[3], 4);
        assert_eq!(sf.slen_s[6], 2);
    }

    #[test]
    fn mpeg1_part2_maxima() {
        // design 02 §3.4: long 74, short 126, mixed 122.
        let max = |g: GranuleChannel| {
            (0..16)
                .map(|sfc| {
                    let mut g = g;
                    g.scalefac_compress = sfc;
                    mpeg1_part2_bits(&g, 0, &[false; 4])
                })
                .max()
                .unwrap()
        };
        assert_eq!(max(long(0)), 74);
        assert_eq!(max(short(0, false)), 126);
        assert_eq!(max(short(0, true)), 122);
    }

    #[test]
    fn lsf_layout_branches() {
        // row 0: sfc = 16·(5·a + b) + 4c + d
        let l = lsf_layout(&long(16 * (5 * 3 + 2) + 4 * 1 + 3), false);
        assert_eq!((l.slen, l.row, l.preflag), ([3, 2, 1, 3], 0, false));
        assert_eq!(l.nr, [6, 5, 5, 5]);
        assert_eq!(l.part2_bits(), 6 * 3 + 5 * 2 + 5 + 5 * 3);
        // row 1: sfc = 400 + 4·(5a + b) + c
        let l = lsf_layout(&short(400 + 4 * (5 * 4 + 1) + 2, false), false);
        assert_eq!((l.slen, l.row, l.preflag), ([4, 1, 2, 0], 1, false));
        assert_eq!(l.nr, [9, 9, 12, 6]);
        // row 2: sfc = 500 + 3a + b → preflag
        let l = lsf_layout(&short(500 + 3 * 3 + 2, true), false);
        assert_eq!((l.slen, l.row, l.preflag), ([3, 2, 0, 0], 2, true));
        assert_eq!(l.nr, [15, 18, 0, 0]);
        assert_eq!(l.part2_bits(), 15 * 3 + 18 * 2);
        // row 3 (intensity right): i = 36a + 6b + c, sfc = 2i + scale
        let l = lsf_layout(&long(2 * (36 * 4 + 6 * 5 + 3) + 1), true);
        assert_eq!((l.slen, l.row, l.intensity_scale), ([4, 5, 3, 0], 3, 1));
        assert_eq!(l.nr, [7, 7, 7, 0]);
        // row 4: i = 180 + 16a + 4b + c
        let l = lsf_layout(&short(2 * (180 + 16 * 3 + 4 * 2 + 1), false), true);
        assert_eq!((l.slen, l.row, l.intensity_scale), ([3, 2, 1, 0], 4, 0));
        assert_eq!(l.nr, [12, 9, 9, 6]);
        // row 5: i = 244 + 3a + b; i = 255 extends the formula to (3, 2)
        let l = lsf_layout(&short(2 * 255 + 1, true), true);
        assert_eq!((l.slen, l.row, l.preflag), ([3, 2, 0, 0], 5, false));
        assert_eq!(l.nr, [6, 18, 9, 0]);
        // every value of the 9-bit field gives slen ≤ 5 (row 3: (i % 36) / 6) and row counts as in §4.1
        let mut rows = [0u32; 6];
        for sfc in 0..512 {
            for ir in [false, true] {
                let l = lsf_layout(&long(sfc), ir);
                assert!(l.slen.iter().all(|&s| s <= 5));
                rows[usize::from(l.row)] += 1;
            }
        }
        assert_eq!(rows, [400, 100, 12, 360, 128, 24]);
    }

    #[test]
    fn lsf_mixed_hand_bits() {
        // row 0 mixed: nr = 6, 9, 9, 9; slen = [2, 1, 3, 0] (sfc = 16·(5·2+1) + 4·3 + 0)
        let g = short(16 * 11 + 12, true);
        let lay = lsf_layout(&g, false);
        assert_eq!(lay.slen, [2, 1, 3, 0]);
        let mut w = BitWriter::default();
        for k in 0..6 {
            w.put(2, k % 4);
        }
        for k in 0..9 {
            w.put(1, k % 2);
        }
        for k in 0..9 {
            w.put(3, k % 8);
        }
        // part 3 has slen 0: nothing
        w.put(6, 0b10_1101);
        let d = w.finish();
        let mut r = BitReader::new(&d);
        let sf = read_lsf(&mut r, &g, false).unwrap();
        assert_eq!(sf.part2_bits, 12 + 9 + 27);
        assert_eq!(sf.part2_bits, lay.part2_bits());
        assert_eq!(sf.l[..6], [0, 1, 2, 3, 0, 1]);
        assert_eq!(sf.l[6..], [0; 16]);
        assert_eq!(sf.s[3], [0, 1, 0]);
        assert_eq!(sf.s[5], [0, 1, 0]);
        assert_eq!(sf.s[6], [0, 1, 2]);
        assert_eq!(sf.s[8], [6, 7, 0]);
        assert_eq!(sf.s[9], [0; 3]);
        assert_eq!(sf.slen_s[6], 3);
        assert_eq!(sf.slen_s[9], 0);
        assert_eq!(r.read(6), Some(0b10_1101));
    }

    #[test]
    fn lsf_intensity_right_long_hand_bits() {
        // row 3 long: nr = 7, 7, 7; slen = [1, 2, 3, 0] (i = 36 + 12 + 3 = 51, sfc = 103)
        let g = long(103);
        let lay = lsf_layout(&g, true);
        assert_eq!((lay.slen, lay.intensity_scale), ([1, 2, 3, 0], 1));
        let mut w = BitWriter::default();
        for _ in 0..7 {
            w.put(1, 1);
        }
        for _ in 0..7 {
            w.put(2, 3);
        }
        for k in 0..7 {
            w.put(3, k);
        }
        let d = w.finish();
        let mut r = BitReader::new(&d);
        let sf = read_lsf(&mut r, &g, true).unwrap();
        assert_eq!(sf.part2_bits, 7 + 14 + 21);
        assert_eq!(
            sf.l[..21],
            [1, 1, 1, 1, 1, 1, 1, 3, 3, 3, 3, 3, 3, 3, 0, 1, 2, 3, 4, 5, 6]
        );
        assert_eq!(sf.slen_l[0], 1); // max is_pos 1 = illegal marker for these bands
        assert_eq!(sf.slen_l[20], 3);
        assert_eq!(sf.intensity_scale, 1);
        assert!(!sf.preflag);
    }

    #[test]
    fn truncated_buffer_is_none() {
        let d = [0xFFu8; 4]; // 32 bits < 74
        let mut r = BitReader::new(&d);
        assert_eq!(
            read_mpeg1(&mut r, &long(15), 0, &[false; 4], &Scalefactors::default()),
            None
        );
        let mut r = BitReader::new(&d);
        assert_eq!(read_lsf(&mut r, &long(399), false), None);
    }
}
