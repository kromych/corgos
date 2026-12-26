//! Side information (ISO/IEC 11172-3 §2.4.1.7, ISO/IEC 13818-3 §2.4.1.7).
//!
//! [`SideInfo::parse`] reads every field of the 17/32-byte (MPEG-1) or 9/17-byte (MPEG-2 / 2.5
//! LSF) block that follows the header and optional CRC, and rejects syntax violations
//! (docs/design/01-header-sideinfo.md §5). [`main_data_begin`] is the cheap accessor for the
//! first field only (task D-01c, used by cut planning).
//!
//! Interpretation of the fields beyond their bit layout (scalefactor lengths, region
//! boundaries in frequency lines, LSF `scalefac_compress`) belongs to D-03.

use core::fmt;

use crate::bitio::BitReader;
#[cfg(any(feature = "alloc", test))]
use crate::bitio::BitWriter;
use crate::header::FrameHeader;

/// Layer III block type (§2.4.2.7 `block_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BlockType {
    /// 0: normal long block (also implied by `window_switching_flag = 0`).
    #[default]
    Normal,
    /// 1: start block (long → short transition).
    Start,
    /// 2: three short windows.
    Short,
    /// 3: stop block (short → long transition).
    Stop,
}

impl BlockType {
    const fn from_bits(v: u32) -> Self {
        match v & 3 {
            0 => Self::Normal,
            1 => Self::Start,
            2 => Self::Short,
            _ => Self::Stop,
        }
    }

    /// The 2-bit code as written in the bitstream.
    pub const fn code(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::Start => 1,
            Self::Short => 2,
            Self::Stop => 3,
        }
    }
}

/// Side information of one granule of one channel (§2.4.1.7, field meanings §2.4.2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct GranuleChannel {
    /// Bits of main data for this granule/channel: scalefactors (part 2) + Huffman (part 3).
    pub part2_3_length: u16,
    /// Number of value pairs in the big-values region (≤ 288).
    pub big_values: u16,
    /// Quantiser step size exponent.
    pub global_gain: u8,
    /// 4 bits (MPEG-1) or 9 bits (LSF); interpreted in D-03.
    pub scalefac_compress: u16,
    /// `true`: the block type is read from the stream; `false`: [`BlockType::Normal`].
    pub window_switching_flag: bool,
    /// Block type; [`BlockType::Normal`] when `window_switching_flag` is clear.
    pub block_type: BlockType,
    /// Lower two subbands long, rest short (meaningful for [`BlockType::Short`]).
    pub mixed_block_flag: bool,
    /// Huffman table per region. `table_select[2]` is 0 (absent) when window switching.
    pub table_select: [u8; 3],
    /// Gain offset per short window; all 0 (absent) without window switching.
    pub subblock_gain: [u8; 3],
    /// Scalefactor bands in region 0, minus one. With window switching this is the implicit
    /// value of §2.4.2.7: 8 for pure short blocks, else 7.
    pub region0_count: u8,
    /// Scalefactor bands in region 1, minus one. Implicit 36 (region 2 empty) with window
    /// switching.
    pub region1_count: u8,
    /// MPEG-1 only. Always `false` for LSF, where pre-emphasis is derived from
    /// `scalefac_compress` (13818-3 §2.4.3.2, task D-03).
    pub preflag: bool,
    /// Scalefactor step: `false` = √2, `true` = 2.
    pub scalefac_scale: bool,
    /// Count1 Huffman table: `false` = table A, `true` = table B.
    pub count1table_select: bool,
}

/// Parsed side information of one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SideInfo {
    /// Bytes to go back in the main-data stream (headers, CRCs and side info excluded) for
    /// the start of this frame's main data. ≤ 511 (MPEG-1) / 255 (LSF).
    pub main_data_begin: u16,
    /// 5/3 bits (MPEG-1 mono/stereo) or 1/2 bits (LSF), right-aligned. Application defined.
    pub private_bits: u8,
    /// Scalefactor selection info `[ch][band group]`, MPEG-1 only (all `false` for LSF).
    pub scfsi: [[bool; 4]; 2],
    /// `[gr][ch]`. Only the first [`SideInfo::granules`] × [`SideInfo::channels`] entries
    /// are meaningful; the rest stay `Default`.
    pub gr: [[GranuleChannel; 2]; 2],
    granules: u8,
    channels: u8,
}

/// Why a side-information block cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SideInfoError {
    /// Fewer bytes than [`FrameHeader::side_info_len`].
    TooShort {
        /// Required bytes.
        need: usize,
        /// Bytes given.
        got: usize,
    },
    /// `big_values > 288` (576 frequency lines / 2).
    BigValuesTooLarge {
        /// Granule.
        gr: u8,
        /// Channel.
        ch: u8,
        /// Value read.
        value: u16,
    },
    /// `window_switching_flag = 1` with `block_type = 0` (forbidden, §2.4.2.7).
    WindowSwitchingNormalBlock {
        /// Granule.
        gr: u8,
        /// Channel.
        ch: u8,
    },
    /// `table_select` names Huffman table 4 or 14, which do not exist (§2.4.2.7, Table B.7).
    ReservedTableSelect {
        /// Granule.
        gr: u8,
        /// Channel.
        ch: u8,
        /// Region 0..=2.
        region: u8,
        /// Value read.
        value: u8,
    },
}

impl fmt::Display for SideInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TooShort { need, got } => {
                write!(f, "side info needs {need} bytes, got {got}")
            }
            Self::BigValuesTooLarge { gr, ch, value } => {
                write!(f, "big_values {value} > 288 (gr {gr}, ch {ch})")
            }
            Self::WindowSwitchingNormalBlock { gr, ch } => {
                write!(f, "window switching with block_type 0 (gr {gr}, ch {ch})")
            }
            Self::ReservedTableSelect {
                gr,
                ch,
                region,
                value,
            } => write!(
                f,
                "reserved Huffman table {value} in region {region} (gr {gr}, ch {ch})"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for SideInfoError {}

/// Largest legal `big_values` (§2.4.2.7: 576 lines / 2).
pub const MAX_BIG_VALUES: u16 = 288;

impl SideInfo {
    /// Parse the side information. `bytes` starts at the first side-info byte (i.e. at
    /// [`FrameHeader::side_info_offset`] in the frame) and must hold at least
    /// [`FrameHeader::side_info_len`] bytes; extra bytes are ignored.
    ///
    /// Layout: 11172-3 §2.4.1.7 (MPEG-1), 13818-3 §2.4.1.7 (LSF); docs/design/01 §5.1–5.2.
    ///
    /// # Errors
    /// [`SideInfoError`] for a short slice or a syntax violation. Never panics.
    // Every read is at most 12 bits wide and is stored in a field at least that wide.
    #[allow(clippy::cast_possible_truncation)]
    pub fn parse(header: &FrameHeader, bytes: &[u8]) -> Result<Self, SideInfoError> {
        let need = header.side_info_len();
        let Some(bytes) = bytes.get(..need) else {
            return Err(SideInfoError::TooShort {
                need,
                got: bytes.len(),
            });
        };
        let lsf = header.version.is_lsf();
        let nch = header.channels();
        let ngr = header.granules();
        let mut r = BitReader::new(bytes);
        // The slice length is exactly the side-info length, whose bit count the layout below
        // consumes exactly (136/256/72/136, design §5), so reads cannot run short; `rd`
        // still maps a short read to `TooShort` instead of panicking.
        let short = SideInfoError::TooShort {
            need,
            got: bytes.len(),
        };
        let mut rd = |n: u32| r.read(n).ok_or(short);

        let mut si = SideInfo {
            granules: ngr,
            channels: nch,
            ..SideInfo::default()
        };
        if lsf {
            si.main_data_begin = rd(8)? as u16;
            si.private_bits = rd(if nch == 1 { 1 } else { 2 })? as u8;
        } else {
            si.main_data_begin = rd(9)? as u16;
            si.private_bits = rd(if nch == 1 { 5 } else { 3 })? as u8;
            for ch in 0..usize::from(nch) {
                for band in 0..4 {
                    si.scfsi[ch][band] = rd(1)? == 1;
                }
            }
        }
        for gr in 0..ngr {
            for ch in 0..nch {
                let g = &mut si.gr[usize::from(gr)][usize::from(ch)];
                g.part2_3_length = rd(12)? as u16;
                g.big_values = rd(9)? as u16;
                g.global_gain = rd(8)? as u8;
                g.scalefac_compress = rd(if lsf { 9 } else { 4 })? as u16;
                g.window_switching_flag = rd(1)? == 1;
                if g.window_switching_flag {
                    g.block_type = BlockType::from_bits(rd(2)?);
                    g.mixed_block_flag = rd(1)? == 1;
                    g.table_select[0] = rd(5)? as u8;
                    g.table_select[1] = rd(5)? as u8;
                    for w in 0..3 {
                        g.subblock_gain[w] = rd(3)? as u8;
                    }
                    // Implicit region counts (§2.4.2.7).
                    g.region0_count = if g.block_type == BlockType::Short && !g.mixed_block_flag {
                        8
                    } else {
                        7
                    };
                    g.region1_count = 36;
                } else {
                    for t in 0..3 {
                        g.table_select[t] = rd(5)? as u8;
                    }
                    g.region0_count = rd(4)? as u8;
                    g.region1_count = rd(3)? as u8;
                }
                if !lsf {
                    g.preflag = rd(1)? == 1;
                }
                g.scalefac_scale = rd(1)? == 1;
                g.count1table_select = rd(1)? == 1;
            }
        }
        si.validate()?;
        Ok(si)
    }

    /// [`SideInfo::parse`] on a whole frame (starting at its header).
    ///
    /// # Errors
    /// As [`SideInfo::parse`]; a frame shorter than header + CRC is `TooShort`.
    pub fn parse_frame(header: &FrameHeader, frame: &[u8]) -> Result<Self, SideInfoError> {
        let at = header.side_info_offset();
        let rest = frame.get(at..).unwrap_or(&[]);
        Self::parse(header, rest)
    }

    fn validate(&self) -> Result<(), SideInfoError> {
        for gr in 0..self.granules {
            for ch in 0..self.channels {
                let g = &self.gr[usize::from(gr)][usize::from(ch)];
                if g.big_values > MAX_BIG_VALUES {
                    return Err(SideInfoError::BigValuesTooLarge {
                        gr,
                        ch,
                        value: g.big_values,
                    });
                }
                if g.window_switching_flag && g.block_type == BlockType::Normal {
                    return Err(SideInfoError::WindowSwitchingNormalBlock { gr, ch });
                }
                let regions: u8 = if g.window_switching_flag { 2 } else { 3 };
                for region in 0..regions {
                    let value = g.table_select[usize::from(region)];
                    if value == 4 || value == 14 {
                        return Err(SideInfoError::ReservedTableSelect {
                            gr,
                            ch,
                            region,
                            value,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// All-zero side information shaped for `header` (its granule and channel counts), to be
    /// filled in by an encoder and written with [`write`](Self::write).
    pub const fn new(header: &FrameHeader) -> Self {
        Self {
            main_data_begin: 0,
            private_bits: 0,
            scfsi: [[false; 4]; 2],
            gr: [[GranuleChannel {
                part2_3_length: 0,
                big_values: 0,
                global_gain: 0,
                scalefac_compress: 0,
                window_switching_flag: false,
                block_type: BlockType::Normal,
                mixed_block_flag: false,
                table_select: [0; 3],
                subblock_gain: [0; 3],
                region0_count: 0,
                region1_count: 0,
                preflag: false,
                scalefac_scale: false,
                count1table_select: false,
            }; 2]; 2],
            granules: header.granules(),
            channels: header.channels(),
        }
    }

    /// Write the side information for `header` (design 08 §6.4): exactly
    /// [`FrameHeader::side_info_len`] bytes' worth of bits in the field order of
    /// [`parse`](Self::parse). The layout (MPEG-1 / LSF, channel count) comes from `header`.
    ///
    /// Each field is cut to its bit width. Fields the syntax does not carry are not written:
    /// `region0/1_count` with window switching (implicit), `table_select[2]` and
    /// `subblock_gain` per block kind, `scfsi` and `preflag` for LSF. The caller supplies
    /// valid values (`big_values ≤ 288`, no table 4 or 14, `block_type ≠ 0` with window
    /// switching); a block written from a value [`parse`](Self::parse) accepted writes back
    /// to the same bits.
    #[cfg(any(feature = "alloc", test))]
    pub fn write(&self, header: &FrameHeader, w: &mut BitWriter) {
        let lsf = header.version.is_lsf();
        let nch = usize::from(header.channels());
        if lsf {
            w.write(u32::from(self.main_data_begin), 8);
            w.write(u32::from(self.private_bits), if nch == 1 { 1 } else { 2 });
        } else {
            w.write(u32::from(self.main_data_begin), 9);
            w.write(u32::from(self.private_bits), if nch == 1 { 5 } else { 3 });
            for ch in 0..nch {
                for band in 0..4 {
                    w.write_bool(self.scfsi[ch][band]);
                }
            }
        }
        for gr in 0..usize::from(header.granules()) {
            for ch in 0..nch {
                let g = &self.gr[gr][ch];
                w.write(u32::from(g.part2_3_length), 12);
                w.write(u32::from(g.big_values), 9);
                w.write(u32::from(g.global_gain), 8);
                w.write(u32::from(g.scalefac_compress), if lsf { 9 } else { 4 });
                w.write_bool(g.window_switching_flag);
                if g.window_switching_flag {
                    w.write(u32::from(g.block_type.code()), 2);
                    w.write_bool(g.mixed_block_flag);
                    w.write(u32::from(g.table_select[0]), 5);
                    w.write(u32::from(g.table_select[1]), 5);
                    for &sbg in &g.subblock_gain {
                        w.write(u32::from(sbg), 3);
                    }
                } else {
                    for &t in &g.table_select {
                        w.write(u32::from(t), 5);
                    }
                    w.write(u32::from(g.region0_count), 4);
                    w.write(u32::from(g.region1_count), 3);
                }
                if !lsf {
                    w.write_bool(g.preflag);
                }
                w.write_bool(g.scalefac_scale);
                w.write_bool(g.count1table_select);
            }
        }
    }

    /// Granules in this frame: 2 (MPEG-1) or 1 (LSF).
    pub const fn granules(&self) -> u8 {
        self.granules
    }

    /// Channels: 1 or 2.
    pub const fn channels(&self) -> u8 {
        self.channels
    }

    /// Side info of granule `gr`, channel `ch`; `None` outside the frame's granules/channels.
    pub fn granule(&self, gr: usize, ch: usize) -> Option<&GranuleChannel> {
        if gr < usize::from(self.granules) && ch < usize::from(self.channels) {
            Some(&self.gr[gr][ch])
        } else {
            None
        }
    }

    /// Sum of `part2_3_length` over all granules and channels of the frame, in bits.
    pub fn total_main_data_bits(&self) -> u32 {
        let mut sum = 0u32;
        for gr in 0..usize::from(self.granules) {
            for ch in 0..usize::from(self.channels) {
                sum += u32::from(self.gr[gr][ch].part2_3_length);
            }
        }
        sum
    }
}

/// Read `main_data_begin` without parsing the rest of the side information.
///
/// `frame` starts at the frame header. The field is the first one in the side info, which
/// begins after the header and the optional CRC ([`FrameHeader::side_info_offset`]):
/// 9 bits for MPEG-1 (§2.4.1.7 of 11172-3), 8 bits for MPEG-2 / 2.5 (§2.4.1.7 of 13818-3).
/// It counts bytes backwards in the main-data slot stream (reservoir), excluding headers,
/// CRCs and side info (docs/design/01 §6).
///
/// Returns `None` if `frame` is too short to contain the field. Never panics.
pub fn main_data_begin(frame: &[u8], header: &FrameHeader) -> Option<u16> {
    let at = header.side_info_offset();
    if header.version.is_lsf() {
        frame.get(at).map(|&b| u16::from(b))
    } else {
        let b = frame.get(at..at + 2)?;
        Some((u16::from(b[0]) << 1) | u16::from(b[1] >> 7))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mpeg1_nine_bits() {
        // MPEG-1 L3 128 kbps 44.1 kHz joint stereo, no CRC.
        let h = FrameHeader::parse(0xFFFB_9064).unwrap();
        // main_data_begin = 0b1_0110_1101 = 365, then the next side-info bit set to 1.
        let mut f = [0u8; 8];
        f[..4].copy_from_slice(&0xFFFB_9064u32.to_be_bytes());
        f[4] = 0b1011_0110;
        f[5] = 0b1100_0000;
        assert_eq!(main_data_begin(&f, &h), Some(365));
        f[4] = 0xFF;
        f[5] = 0xFF;
        assert_eq!(main_data_begin(&f, &h), Some(511));
    }

    #[test]
    fn mpeg1_with_crc_skips_two_bytes() {
        // Same header with protection_bit = 0 (CRC present).
        let word = 0xFFFA_9064u32;
        let h = FrameHeader::parse(word).unwrap();
        assert!(h.crc_protected);
        let mut f = [0u8; 8];
        f[..4].copy_from_slice(&word.to_be_bytes());
        f[4] = 0xFF; // CRC bytes, must be ignored
        f[5] = 0xFF;
        f[6] = 0x00;
        f[7] = 0x80; // begin = 0b0_0000_0001
        assert_eq!(main_data_begin(&f, &h), Some(1));
    }

    #[test]
    fn lsf_eight_bits() {
        // MPEG-2 L3 64 kbps 22.05 kHz joint stereo: 0xFFF3_8064.
        let word = 0xFFF3_8064u32;
        let h = FrameHeader::parse(word).unwrap();
        assert!(h.version.is_lsf());
        let mut f = [0u8; 6];
        f[..4].copy_from_slice(&word.to_be_bytes());
        f[4] = 0xC8;
        f[5] = 0xFF;
        assert_eq!(main_data_begin(&f, &h), Some(200));
    }

    #[test]
    fn short_input_is_none() {
        let h = FrameHeader::parse(0xFFFB_9064).unwrap();
        assert_eq!(main_data_begin(&[0xFF, 0xFB, 0x90, 0x64, 0x00], &h), None);
        assert_eq!(main_data_begin(&[], &h), None);
        let h = FrameHeader::parse(0xFFF3_8064).unwrap();
        assert_eq!(main_data_begin(&[0xFF, 0xF3, 0x80, 0x64], &h), None);
    }

    /// Test-only MSB-first bit writer to hand-build side-info blocks.
    struct W(alloc::vec::Vec<u8>, usize);
    impl W {
        fn new() -> Self {
            W(alloc::vec::Vec::new(), 0)
        }
        fn put(&mut self, n: u32, v: u32) -> &mut Self {
            for i in (0..n).rev() {
                if self.1 % 8 == 0 {
                    self.0.push(0);
                }
                let bit = ((v >> i) & 1) as u8;
                let last = self.0.len() - 1;
                self.0[last] |= bit << (7 - self.1 % 8);
                self.1 += 1;
            }
            self
        }
    }

    /// Write one long-block granule (`window_switching_flag = 0`) in bitstream order for
    /// MPEG-1 (`lsf = false`) or LSF.
    fn put_long(w: &mut W, lsf: bool, p23: u32, bv: u32, gain: u32, sfc: u32, ts: [u32; 3]) {
        w.put(12, p23).put(9, bv).put(8, gain);
        w.put(if lsf { 9 } else { 4 }, sfc).put(1, 0);
        w.put(5, ts[0]).put(5, ts[1]).put(5, ts[2]);
        w.put(4, 5).put(3, 2); // region0_count 5, region1_count 2
        if !lsf {
            w.put(1, 1); // preflag
        }
        w.put(1, 0).put(1, 1); // scalefac_scale 0, count1table_select 1
    }

    /// Short-block granule (window switching, `block_type` 2, not mixed).
    fn put_short(w: &mut W, lsf: bool, p23: u32, bt: u32, mixed: u32) {
        w.put(12, p23).put(9, 100).put(8, 150);
        w.put(if lsf { 9 } else { 4 }, 3).put(1, 1);
        w.put(2, bt).put(1, mixed).put(5, 1).put(5, 2);
        w.put(3, 1).put(3, 2).put(3, 7);
        if !lsf {
            w.put(1, 0);
        }
        w.put(1, 1).put(1, 0);
    }

    // Headers used below (all without CRC):
    /// MPEG-1 L3 128 kbps 44.1 kHz joint stereo.
    const H1_STEREO: u32 = 0xFFFB_9064;
    /// MPEG-1 L3 64 kbps 44.1 kHz mono (mode 11).
    const H1_MONO: u32 = 0xFFFB_50C4;
    /// MPEG-2 L3 64 kbps 22.05 kHz joint stereo.
    const H2_STEREO: u32 = 0xFFF3_8064;
    /// MPEG-2 L3 32 kbps 22.05 kHz mono.
    const H2_MONO: u32 = 0xFFF3_40C4;

    #[test]
    fn mpeg1_stereo_all_fields() {
        let h = FrameHeader::parse(H1_STEREO).unwrap();
        let mut w = W::new();
        w.put(9, 300).put(3, 0b101); // main_data_begin, private
        w.put(4, 0b1010).put(4, 0b0001); // scfsi ch0, ch1
        put_long(&mut w, false, 1000, 200, 170, 9, [1, 15, 31]); // gr0 ch0
        put_short(&mut w, false, 777, 2, 0); // gr0 ch1
        put_short(&mut w, false, 0, 1, 1); // gr1 ch0 (start, mixed flag set)
        put_long(&mut w, false, 4095, 288, 255, 15, [0, 0, 0]); // gr1 ch1
        assert_eq!(w.1, 256);
        let si = SideInfo::parse(&h, &w.0).unwrap();
        assert_eq!((si.granules(), si.channels()), (2, 2));
        assert_eq!(si.main_data_begin, 300);
        assert_eq!(si.private_bits, 0b101);
        assert_eq!(si.scfsi[0], [true, false, true, false]);
        assert_eq!(si.scfsi[1], [false, false, false, true]);
        let g = si.granule(0, 0).unwrap();
        assert_eq!(
            *g,
            GranuleChannel {
                part2_3_length: 1000,
                big_values: 200,
                global_gain: 170,
                scalefac_compress: 9,
                window_switching_flag: false,
                block_type: BlockType::Normal,
                mixed_block_flag: false,
                table_select: [1, 15, 31],
                subblock_gain: [0, 0, 0],
                region0_count: 5,
                region1_count: 2,
                preflag: true,
                scalefac_scale: false,
                count1table_select: true,
            }
        );
        let g = si.granule(0, 1).unwrap();
        assert_eq!(g.part2_3_length, 777);
        assert!(g.window_switching_flag);
        assert_eq!(g.block_type, BlockType::Short);
        assert_eq!(g.table_select, [1, 2, 0]);
        assert_eq!(g.subblock_gain, [1, 2, 7]);
        assert_eq!((g.region0_count, g.region1_count), (8, 36)); // pure short: 8
        assert!(!g.preflag && g.scalefac_scale && !g.count1table_select);
        let g = si.granule(1, 0).unwrap();
        assert_eq!(g.block_type, BlockType::Start);
        assert!(g.mixed_block_flag);
        assert_eq!((g.region0_count, g.region1_count), (7, 36));
        let g = si.granule(1, 1).unwrap();
        assert_eq!(
            (g.part2_3_length, g.big_values, g.global_gain),
            (4095, 288, 255)
        );
        assert_eq!(si.total_main_data_bits(), 1000 + 777 + 4095);
        assert!(si.granule(2, 0).is_none() && si.granule(0, 2).is_none());
    }

    #[test]
    fn mpeg1_mono_17_bytes() {
        let h = FrameHeader::parse(H1_MONO).unwrap();
        assert_eq!(h.side_info_len(), 17);
        let mut w = W::new();
        w.put(9, 0).put(5, 0b11111).put(4, 0b0110);
        put_long(&mut w, false, 50, 10, 100, 4, [7, 8, 9]);
        put_short(&mut w, false, 60, 3, 0); // stop block
        assert_eq!(w.1, 136);
        let si = SideInfo::parse(&h, &w.0).unwrap();
        assert_eq!((si.granules(), si.channels()), (2, 1));
        assert_eq!(si.private_bits, 31);
        assert_eq!(si.scfsi[0], [false, true, true, false]);
        assert_eq!(si.granule(1, 0).unwrap().block_type, BlockType::Stop);
        assert_eq!(si.total_main_data_bits(), 110);
        assert!(si.granule(0, 1).is_none());
        // One byte short.
        assert_eq!(
            SideInfo::parse(&h, &w.0[..16]),
            Err(SideInfoError::TooShort { need: 17, got: 16 })
        );
    }

    #[test]
    fn lsf_stereo_and_mono() {
        let h = FrameHeader::parse(H2_STEREO).unwrap();
        let mut w = W::new();
        w.put(8, 255).put(2, 0b10);
        put_long(&mut w, true, 2000, 287, 99, 0x1FF, [5, 6, 13]);
        put_short(&mut w, true, 30, 2, 1);
        assert_eq!(w.1, 136);
        let si = SideInfo::parse(&h, &w.0).unwrap();
        assert_eq!((si.granules(), si.channels()), (1, 2));
        assert_eq!(si.main_data_begin, 255);
        assert_eq!(si.private_bits, 2);
        assert_eq!(si.scfsi, [[false; 4]; 2]);
        let g = si.granule(0, 0).unwrap();
        assert_eq!(g.scalefac_compress, 0x1FF);
        assert!(!g.preflag); // no preflag bit in LSF
        assert!(g.count1table_select);
        let g = si.granule(0, 1).unwrap();
        assert!(g.mixed_block_flag);
        assert_eq!((g.region0_count, g.region1_count), (7, 36)); // mixed short: 7
        assert!(si.granule(1, 0).is_none());

        let h = FrameHeader::parse(H2_MONO).unwrap();
        let mut w = W::new();
        w.put(8, 17).put(1, 1);
        put_long(&mut w, true, 12, 1, 2, 3, [0, 0, 0]);
        assert_eq!(w.1, 72);
        let si = SideInfo::parse(&h, &w.0).unwrap();
        assert_eq!((si.main_data_begin, si.private_bits), (17, 1));
        assert_eq!(si.total_main_data_bits(), 12);
    }

    #[test]
    fn parse_frame_skips_header_and_crc() {
        let word = 0xFFF2_40C4u32; // H2_MONO with protection_bit = 0
        let h = FrameHeader::parse(word).unwrap();
        let mut f = word.to_be_bytes().to_vec();
        f.extend_from_slice(&[0xAB, 0xCD]); // CRC
        let mut w = W::new();
        w.put(8, 42).put(1, 0);
        put_long(&mut w, true, 64, 0, 0, 0, [0, 0, 0]);
        f.extend_from_slice(&w.0);
        let si = SideInfo::parse_frame(&h, &f).unwrap();
        assert_eq!(si.main_data_begin, 42);
        assert_eq!(main_data_begin(&f, &h), Some(42));
        assert!(matches!(
            SideInfo::parse_frame(&h, &f[..3]),
            Err(SideInfoError::TooShort { got: 0, .. })
        ));
    }

    #[test]
    fn rejects_big_values_over_288() {
        let h = FrameHeader::parse(H1_MONO).unwrap();
        let mut w = W::new();
        w.put(9, 0).put(5, 0).put(4, 0);
        put_long(&mut w, false, 0, 0, 0, 0, [0, 0, 0]);
        put_long(&mut w, false, 0, 289, 0, 0, [0, 0, 0]);
        assert_eq!(
            SideInfo::parse(&h, &w.0),
            Err(SideInfoError::BigValuesTooLarge {
                gr: 1,
                ch: 0,
                value: 289
            })
        );
    }

    #[test]
    fn rejects_window_switching_with_block_type_0() {
        let h = FrameHeader::parse(H2_STEREO).unwrap();
        let mut w = W::new();
        w.put(8, 0).put(2, 0);
        put_long(&mut w, true, 0, 0, 0, 0, [0, 0, 0]);
        put_short(&mut w, true, 0, 0, 0);
        assert_eq!(
            SideInfo::parse(&h, &w.0),
            Err(SideInfoError::WindowSwitchingNormalBlock { gr: 0, ch: 1 })
        );
    }

    #[test]
    fn rejects_reserved_tables_4_and_14() {
        let h = FrameHeader::parse(H1_MONO).unwrap();
        for (ts, region, value) in [([4, 0, 0], 0, 4), ([0, 14, 0], 1, 14), ([0, 0, 4], 2, 4)] {
            let mut w = W::new();
            w.put(9, 0).put(5, 0).put(4, 0);
            put_long(&mut w, false, 0, 0, 0, 0, ts);
            put_long(&mut w, false, 0, 0, 0, 0, [0, 0, 0]);
            assert_eq!(
                SideInfo::parse(&h, &w.0),
                Err(SideInfoError::ReservedTableSelect {
                    gr: 0,
                    ch: 0,
                    region,
                    value
                })
            );
        }
        // Tables 1..=3, 5..=13, 15..=31 and 0 are fine.
        for t in (0..32).filter(|&t| t != 4 && t != 14) {
            let mut w = W::new();
            w.put(9, 0).put(5, 0).put(4, 0);
            put_long(&mut w, false, 0, 0, 0, 0, [t, t, t]);
            put_long(&mut w, false, 0, 0, 0, 0, [0, 0, 0]);
            assert!(SideInfo::parse(&h, &w.0).is_ok(), "table {t}");
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let headers = [H1_STEREO, H1_MONO, H2_STEREO, H2_MONO, 0xFFE3_40C4];
        let mut buf = [0u8; 40];
        for i in 0..20_000 {
            for b in &mut buf {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = x.to_be_bytes()[3];
            }
            let h = FrameHeader::parse(headers[i % headers.len()]).unwrap();
            let len = usize::from(x.to_be_bytes()[0]) % buf.len();
            if let Ok(si) = SideInfo::parse(&h, &buf[..len]) {
                assert!(si.total_main_data_bits() <= 4 * 4095);
            }
        }
    }

    fn header_variants() -> [FrameHeader; 4] {
        [
            FrameHeader::parse(0xFFFB_9064).unwrap(), // MPEG-1 joint stereo
            FrameHeader::parse(0xFFFB_90C4).unwrap(), // MPEG-1 mono
            FrameHeader::parse(0xFFF3_8064).unwrap(), // MPEG-2 joint stereo
            FrameHeader::parse(0xFFF3_80C4).unwrap(), // MPEG-2 mono
        ]
    }

    #[test]
    #[allow(clippy::cast_possible_truncation)] // random fields cut on purpose
    fn write_reproduces_every_parsed_block() {
        // Every random block the parser accepts writes back to the same bytes: side info has
        // no unused bits, so this checks each field's width, order and presence rule.
        let mut st = 0x9e37_79b9_7f4a_7c15u64;
        let mut accepted = [0u32; 4];
        for (k, h) in header_variants().iter().enumerate() {
            let n = h.side_info_len();
            for _ in 0..20_000 {
                let bytes: alloc::vec::Vec<u8> = (0..n)
                    .map(|_| {
                        st ^= st << 13;
                        st ^= st >> 7;
                        st ^= st << 17;
                        (st >> 32) as u8
                    })
                    .collect();
                let Ok(si) = SideInfo::parse(h, &bytes) else {
                    continue;
                };
                accepted[k] += 1;
                let mut w = BitWriter::new();
                si.write(h, &mut w);
                assert_eq!(w.bit_len(), 8 * n);
                assert_eq!(w.as_bytes(), &bytes[..]);
            }
        }
        for a in accepted {
            assert!(a > 500, "too few accepted blocks: {accepted:?}");
        }
    }

    #[test]
    fn write_then_parse_boundary_values() {
        for h in header_variants() {
            let lsf = h.version.is_lsf();
            for case in 0..6 {
                let mut si = SideInfo::new(&h);
                si.main_data_begin = if lsf { 255 } else { 511 };
                si.private_bits = match (lsf, h.channels()) {
                    (false, 1) => 31,
                    (false, _) => 7,
                    (true, 1) => 1,
                    (true, _) => 3,
                };
                if !lsf {
                    si.scfsi = [[true, false, true, true], [false, true, false, true]];
                    if h.channels() == 1 {
                        si.scfsi[1] = [false; 4];
                    }
                }
                for gr in 0..usize::from(h.granules()) {
                    for ch in 0..usize::from(h.channels()) {
                        let g = &mut si.gr[gr][ch];
                        g.part2_3_length = 4095;
                        g.big_values = if case == 0 { 0 } else { 288 };
                        g.global_gain = 255;
                        g.scalefac_compress = if lsf { 511 } else { 15 };
                        g.scalefac_scale = case % 2 == 1;
                        g.count1table_select = true;
                        g.preflag = !lsf && case != 3;
                        if case < 2 {
                            g.table_select = [31, 1, 24];
                            g.region0_count = 15;
                            g.region1_count = 7;
                        } else {
                            let bt = [
                                BlockType::Start,
                                BlockType::Short,
                                BlockType::Stop,
                                BlockType::Short,
                            ][case - 2];
                            g.window_switching_flag = true;
                            g.block_type = bt;
                            g.mixed_block_flag = case == 5;
                            g.table_select = [31, 15, 0];
                            g.subblock_gain = [7, 0, 5];
                            g.region0_count = if bt == BlockType::Short && !g.mixed_block_flag {
                                8
                            } else {
                                7
                            };
                            g.region1_count = 36;
                        }
                    }
                }
                let mut w = BitWriter::new();
                si.write(&h, &mut w);
                assert_eq!(w.bit_len(), 8 * h.side_info_len());
                assert_eq!(
                    SideInfo::parse(&h, w.as_bytes()),
                    Ok(si),
                    "{h:?} case {case}"
                );
            }
        }
    }
}
