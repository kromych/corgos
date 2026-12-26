//! Part 2 + part 3 of the main data: scalefactors and the 576 quantised values of each
//! granule/channel (task D-03, `docs/design/02-scalefactor-huffman.md` §1, §6, §8).
//!
//! [`decode_granule_channel`] reads exactly one granule/channel segment:
//! scalefactors ([`sori_mp3_core::scalefac`]), the big-values pairs region by region
//! ([`sori_mp3_core::huffman::region_bounds`], [`decode_pair`]), then count1 quadruples until
//! `part2_3_length` is used up (§6.3–6.4). [`decode_main_data`] does this for every segment
//! of a frame assembled by the [bit reservoir](crate::reservoir).
//!
//! Damaged segments (D-0039 ①): when part 2 or the big values run past
//! `part2_3_length`, a codeword matches nothing, a value exceeds 8206 (D-0044; impossible
//! with the ISO tables), a needed table is
//! missing, the segment lies outside the buffer, or the block is an MPEG-2.5 8 kHz mixed
//! block (D-0039 ③), that granule/channel comes out silent (all values and scalefactors 0)
//! with [`GranuleStatus::Corrupt`], and the frame's `corrupt` flag is set. The next segment
//! always starts at its own offset, so one damaged segment never shifts the others. A
//! count1 quadruple that crosses the end of the segment is dropped and is **not** damage
//! (§6.5). Rejection or concealment is the caller's choice.
//!
//! The big-values Huffman tables are passed in as [`BigValueTables`]; the ISO set from
//! Table B.7 is [`sori_mp3_core::tables::ISO_BIG_VALUE_TABLES`] (task D-03b).
//!
//! Bit consumption (task D-03b) is reported per segment: [`GranuleData::bits_used`] is the
//! number of bits read up to the end of the last value kept, and
//! [`GranuleData::count1_dropped`] tells whether a final count1 quadruple crossed the end.
//! For a valid segment exactly one of these holds: `bits_used == part2_3_length`; a dropped
//! quadruple (`bits_used < part2_3_length`, the quadruple would end past it); or no further
//! quadruple fits below line 576 (`count1_end + 4 > 576`) and the remaining
//! `part2_3_length − bits_used` bits are stuffing (design 02 §6.4–6.5).

use sori_mp3_core::bitio::BitReader;
use sori_mp3_core::huffman::{
    decode_pair, decode_quad, region_bounds, BigValueTables, HuffError, RegionBounds,
};
#[cfg(feature = "huffman-lut")]
use sori_mp3_core::huffman::{decode_pairs_run, decode_quads_run};
use sori_mp3_core::scalefac::{self, Scalefactors};
use sori_mp3_core::sideinfo::{BlockType, GranuleChannel};
use sori_mp3_core::tables::{count1_decoder, sfb_table_index, SFB_8K};
use sori_mp3_core::{FrameHeader, SideInfo};

use crate::reservoir::MainData;

/// Why a granule/channel was decoded as silence (D-0039 ①, ③).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorruptKind {
    /// The segment `[offset, offset + part2_3_length)` does not fit in the buffer.
    Truncated,
    /// The scalefactors need more bits than `part2_3_length`.
    Part2Overflow,
    /// The big-values area ended past `part2_3_length`.
    BigValuesOverflow,
    /// A Huffman codeword in the big-values area was invalid or a value exceeded 8206.
    Huffman(HuffError),
    /// `table_select` names a table missing from the table set.
    MissingTable(u8),
    /// MPEG-2.5 8 kHz mixed block: scalefactor layout undefined (design 02 §2.4, D-0039 ③).
    UnsupportedMixed8k,
}

/// Outcome of decoding one granule/channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GranuleStatus {
    /// Decoded normally.
    #[default]
    Ok,
    /// Damaged; the output is silence (see [`CorruptKind`]).
    Corrupt(CorruptKind),
}

/// Scalefactors and quantised values of one granule/channel (design 02 §8 hand-over).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GranuleData {
    /// Scalefactors (`scalefac_l`, `scalefac_s`, LSF `slen`, `preflag`,
    /// `intensity_scale`).
    pub scalefac: Scalefactors,
    /// Quantised values `is[0..576)` in **Huffman order** (short blocks: sfb → window →
    /// line, §2.4.2.7 p.29; reordering is D-04). `|is[i]| ≤ 8206` (D-0044).
    pub is: [i16; 576],
    /// End of the big-values area, `2·big_values` (0 when corrupt).
    pub big_values_end: u16,
    /// End of the count1 area = first line of the all-zero part (rzero). Lines
    /// `count1_end..576` are 0; intensity stereo uses this boundary (p.30, §2.4.3.4).
    pub count1_end: u16,
    /// Bits of the segment actually used: from its start (part 2) to the end of the last
    /// big value or count1 quadruple kept. Excludes a dropped final quadruple and stuffing
    /// (module docs). 0 when corrupt.
    pub bits_used: u16,
    /// `true` when a final count1 quadruple ran past `part2_3_length` and was dropped
    /// (normal, design 02 §6.5).
    pub count1_dropped: bool,
    /// Normal or damaged.
    pub status: GranuleStatus,
}

impl Default for GranuleData {
    fn default() -> Self {
        Self::new()
    }
}

impl GranuleData {
    /// Silence, decoded normally (the `Default`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            scalefac: Scalefactors::new(),
            is: [0; 576],
            big_values_end: 0,
            count1_end: 0,
            bits_used: 0,
            count1_dropped: false,
            status: GranuleStatus::Ok,
        }
    }

    /// Back to silence, with `status`.
    fn clear(&mut self, status: GranuleStatus) {
        self.scalefac = Scalefactors::new();
        self.is.fill(0);
        self.big_values_end = 0;
        self.count1_end = 0;
        self.bits_used = 0;
        self.count1_dropped = false;
        self.status = status;
    }

    /// `true` when this granule/channel was damaged and is silent.
    pub const fn is_corrupt(&self) -> bool {
        matches!(self.status, GranuleStatus::Corrupt(_))
    }
}

/// Where a segment is and how to read it.
#[derive(Debug, Clone, Copy)]
pub struct SegmentCtx<'h> {
    /// Frame header (version, sample rate, intensity stereo).
    pub header: &'h FrameHeader,
    /// Granule index (0 or 1).
    pub gr: usize,
    /// Channel index (0 or 1).
    pub ch: usize,
    /// `scfsi` flags of the channel (MPEG-1; all `false` for LSF).
    pub scfsi: [bool; 4],
}

/// Decode one granule/channel whose segment starts at bit `bit_offset` of `data` and is
/// `gc.part2_3_length` bits long. `gr0` is granule 0 of the same channel (MPEG-1 `scfsi`
/// sharing). Never panics; damage gives silence (module docs).
pub fn decode_granule_channel(
    data: &[u8],
    bit_offset: usize,
    gc: &GranuleChannel,
    ctx: &SegmentCtx<'_>,
    tables: &BigValueTables<'_>,
    gr0: &Scalefactors,
) -> GranuleData {
    let mut out = GranuleData::new();
    decode_granule_channel_into(data, bit_offset, gc, ctx, tables, gr0, &mut out);
    out
}

/// [`decode_granule_channel`] into a caller-kept `out` (whatever it held is replaced), so a
/// decoder need not build and move a [`GranuleData`] per granule (task D-16).
pub fn decode_granule_channel_into(
    data: &[u8],
    bit_offset: usize,
    gc: &GranuleChannel,
    ctx: &SegmentCtx<'_>,
    tables: &BigValueTables<'_>,
    gr0: &Scalefactors,
    out: &mut GranuleData,
) {
    out.clear(GranuleStatus::Ok);
    if let Err(kind) = decode_inner(data, bit_offset, gc, ctx, tables, gr0, out) {
        out.clear(GranuleStatus::Corrupt(kind));
    }
}

/// `out` is silence on entry; on `Err` the caller clears it again.
fn decode_inner(
    data: &[u8],
    bit_offset: usize,
    gc: &GranuleChannel,
    ctx: &SegmentCtx<'_>,
    tables: &BigValueTables<'_>,
    gr0: &Scalefactors,
    out: &mut GranuleData,
) -> Result<(), CorruptKind> {
    let part3_end = bit_offset + usize::from(gc.part2_3_length);
    let mut r = BitReader::new(data);
    if part3_end > r.len_bits() {
        return Err(CorruptKind::Truncated);
    }
    r.seek(bit_offset).ok_or(CorruptKind::Truncated)?;

    let sfb_row = sfb_table_index(ctx.header);
    let short = gc.window_switching_flag && gc.block_type == BlockType::Short;
    if short && gc.mixed_block_flag && sfb_row == SFB_8K {
        return Err(CorruptKind::UnsupportedMixed8k);
    }

    // Part 2: the length is known before reading (design 02 §3.4, §4.3).
    let p2 = scalefac::part2_bits(ctx.header, gc, ctx.gr, ctx.ch, &ctx.scfsi);
    if p2 > gc.part2_3_length {
        return Err(CorruptKind::Part2Overflow);
    }
    out.scalefac = scalefac::read(&mut r, ctx.header, gc, ctx.gr, ctx.ch, &ctx.scfsi, gr0)
        .ok_or(CorruptKind::Part2Overflow)?;

    // Part 3a: big values, region by region (design 02 §6.2).
    let RegionBounds { r1, r2, end } = region_bounds(gc, sfb_row);
    let mut line = 0usize;
    for (region, region_end) in [(0usize, r1), (1, r2), (2, end)] {
        let region_end = usize::from(region_end);
        if line >= region_end {
            continue;
        }
        let sel = gc.table_select[region];
        if sel == 0 {
            // Table 0: all values 0, no bits (§6.1).
            line = region_end;
            continue;
        }
        let table = tables
            .get(usize::from(sel))
            .copied()
            .flatten()
            .ok_or(CorruptKind::MissingTable(sel))?;
        while line < region_end {
            // Whole runs of pairs at once while nothing can go wrong (task D-16); the
            // pair-by-pair path below takes over near the end of the segment and
            // reports the errors.
            #[cfg(feature = "huffman-lut")]
            if let Some(run) = out.is.get_mut(line..region_end) {
                let (n, pos) = decode_pairs_run(data, r.position(), part3_end, &table, run);
                line += n;
                let _ = r.seek(pos);
                if line >= region_end {
                    break;
                }
            }
            let (x, y) = decode_pair(&mut r, &table).map_err(CorruptKind::Huffman)?;
            if r.position() > part3_end {
                return Err(CorruptKind::BigValuesOverflow);
            }
            // `line` is even and `region_end` even (all sfb widths are even), so line + 1 < 576.
            if let Some(pair) = out.is.get_mut(line..line + 2) {
                pair[0] = x;
                pair[1] = y;
            }
            line += 2;
        }
    }
    let big_end = usize::from(end);
    out.big_values_end = end;

    // Part 3b: count1 quadruples until part2_3_length is used up (design 02 §6.3).
    let tree = count1_decoder(gc.count1table_select);
    let mut line = big_end;
    // Quadruples that cannot reach the end of the segment, in one run (task D-16).
    #[cfg(feature = "huffman-lut")]
    if let Some(run) = out.is.get_mut(line..) {
        let (n, pos) = decode_quads_run(data, r.position(), part3_end, tree, run);
        line += n;
        let _ = r.seek(pos);
    }
    let mut kept = r.position();
    while line + 4 <= 576 && r.position() < part3_end {
        match decode_quad(&mut r, tree) {
            Ok(q) if r.position() <= part3_end => {
                if let Some(dst) = out.is.get_mut(line..line + 4) {
                    dst.copy_from_slice(&q);
                }
                line += 4;
                kept = r.position();
            }
            // Crossed the end of the segment (or of the buffer, which lies past it): drop
            // this quadruple; normal in valid streams (§6.5).
            _ => {
                out.count1_dropped = true;
                break;
            }
        }
    }
    // kept ≤ part3_end, so the difference fits part2_3_length (u16).
    out.bits_used = u16::try_from(kept - bit_offset).unwrap_or(gc.part2_3_length);
    // line ≤ 576 by the loop condition.
    out.count1_end = u16::try_from(line).unwrap_or(576);
    Ok(())
}

/// Decoded part 2/3 of a whole frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameMainData {
    /// `[gr][ch]`; only the first `granules × channels` entries are meaningful.
    pub granules: [[GranuleData; 2]; 2],
    /// Granules in the frame (2 or 1).
    pub num_granules: u8,
    /// Channels in the frame (1 or 2).
    pub num_channels: u8,
    /// `true` if any granule/channel is [`GranuleStatus::Corrupt`] (D-0039 ①).
    pub corrupt: bool,
}

impl FrameMainData {
    /// An empty frame: no granules, no channels.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            granules: [
                [GranuleData::new(), GranuleData::new()],
                [GranuleData::new(), GranuleData::new()],
            ],
            num_granules: 0,
            num_channels: 0,
            corrupt: false,
        }
    }
}

impl Default for FrameMainData {
    fn default() -> Self {
        Self::new()
    }
}

/// Decode the scalefactors and quantised values of every granule/channel of a frame from
/// its assembled main data. Never panics.
pub fn decode_main_data(
    header: &FrameHeader,
    si: &SideInfo,
    main: &MainData<'_>,
    tables: &BigValueTables<'_>,
) -> FrameMainData {
    let mut out = FrameMainData::new();
    decode_main_data_into(header, si, main, tables, &mut out);
    out
}

/// [`decode_main_data`] into a caller-kept `out`. Entries beyond the frame's
/// `granules × channels` keep whatever they held (task D-16).
pub fn decode_main_data_into(
    header: &FrameHeader,
    si: &SideInfo,
    main: &MainData<'_>,
    tables: &BigValueTables<'_>,
    out: &mut FrameMainData,
) {
    out.num_granules = main.granules.min(2);
    out.num_channels = main.channels.min(2);
    out.corrupt = false;
    let zero = Scalefactors::new();
    for gr in 0..usize::from(out.num_granules) {
        for ch in 0..usize::from(out.num_channels) {
            let seg = main.segments[gr][ch];
            let ctx = SegmentCtx {
                header,
                gr,
                ch,
                scfsi: si.scfsi[ch],
            };
            let gr0 = if gr == 1 {
                out.granules[0][ch].scalefac
            } else {
                zero
            };
            let g = &mut out.granules[gr][ch];
            decode_granule_channel_into(
                main.bytes,
                seg.bit_offset as usize,
                &si.gr[gr][ch],
                &ctx,
                tables,
                &gr0,
                g,
            );
            out.corrupt |= g.is_corrupt();
        }
    }
}

#[cfg(test)]
mod tests;
