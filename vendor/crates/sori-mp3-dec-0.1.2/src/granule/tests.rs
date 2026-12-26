//! Hand-made granule bit strings and a random-bit fuzz test (task D-03).
//!
//! Most tests use ISO table 1 (2×2, Table B.7 p.54) and synthetic complete codes with
//! fixed-length codewords, so the bit strings stay short; `iso_tables_hand_bits` and the
//! fuzz test also run the ISO set (`ISO_BIG_VALUE_TABLES`, D-03b).
#![allow(
    clippy::cast_possible_truncation,
    clippy::needless_range_loop,
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::identity_op
)]

use super::*;
use crate::reservoir::Segment;
use alloc::vec::Vec;
use sori_mp3_core::header::{ChannelMode, Emphasis, Version};
use sori_mp3_core::huffman::{BigValueTable, HuffTree, MAX_QUANT};
use sori_mp3_core::tables::ISO_BIG_VALUE_TABLES;

// ---- test tables -------------------------------------------------------------------

/// ISO Table B.7 table 1 (x outer, y inner): (0,0) "1", (0,1) "001", (1,0) "01", (1,1) "000".
const TABLE1: [(u8, u32); 4] = [(1, 0b1), (3, 0b001), (2, 0b01), (3, 0b000)];

const fn flat<const L: usize>(bits: u8) -> [(u8, u32); L] {
    let mut t = [(0u8, 0u32); L];
    let mut i = 0;
    while i < L {
        t[i] = (bits, i as u32);
        i += 1;
    }
    t
}
const FLAT4: [(u8, u32); 16] = flat::<16>(4);
const FLAT16: [(u8, u32); 256] = flat::<256>(8);
/// Incomplete code: "1", "01" — "00" matches nothing.
const HOLEY: [(u8, u32); 2] = [(1, 1), (2, 1)];

const fn must<const N: usize>(codes: &[(u8, u32)]) -> HuffTree<N> {
    match HuffTree::try_build(codes) {
        Ok(t) => t,
        Err(_) => panic!("bad test table"),
    }
}
static T1: HuffTree<3> = must(&TABLE1);
static T4: HuffTree<15> = must(&FLAT4);
static T16: HuffTree<255> = must(&FLAT16);
static THOLE: HuffTree<2> = must(&HOLEY);

/// Test set: 1–3 table 1, 5–12 flat 4×4, 13/15 flat 16×16, 16–31 flat 16×16 with the
/// linbits of Table B.7's escape tables.
fn tables() -> BigValueTables<'static> {
    const LIN: [u8; 16] = [1, 2, 3, 4, 6, 8, 10, 13, 4, 5, 6, 7, 8, 9, 11, 13];
    let mut s: BigValueTables<'static> = [None; 32];
    for t in 1..=3 {
        s[t] = Some(BigValueTable {
            tree: T1.as_ref(),
            ylen: 2,
            linbits: 0,
        });
    }
    for t in 5..=12 {
        s[t] = Some(BigValueTable {
            tree: T4.as_ref(),
            ylen: 4,
            linbits: 0,
        });
    }
    for t in [13, 15] {
        s[t] = Some(BigValueTable {
            tree: T16.as_ref(),
            ylen: 16,
            linbits: 0,
        });
    }
    for (k, &lin) in LIN.iter().enumerate() {
        s[16 + k] = Some(BigValueTable {
            tree: T16.as_ref(),
            ylen: 16,
            linbits: lin,
        });
    }
    s
}

// ---- helpers -----------------------------------------------------------------------

#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    bits: usize,
}
impl BitWriter {
    fn put(&mut self, n: u32, v: u32) -> &mut Self {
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
    /// Bytes followed by `0xFF` filler, so bits read past the segment are visible.
    fn finish(&self) -> Vec<u8> {
        let mut b = self.bytes.clone();
        if self.bits % 8 != 0 {
            let last = b.len() - 1;
            b[last] |= 0xFF >> (self.bits % 8);
        }
        b.extend_from_slice(&[0xFF; 8]);
        b
    }
}

fn header(version: Version, sri: u8, mode: ChannelMode, mode_extension: u8) -> FrameHeader {
    FrameHeader {
        version,
        crc_protected: false,
        bitrate_index: 9,
        sample_rate_index: sri,
        padding: false,
        private: false,
        mode,
        mode_extension,
        copyright: false,
        original: false,
        emphasis: Emphasis::None,
    }
}

fn ctx(h: &FrameHeader, gr: usize, ch: usize) -> SegmentCtx<'_> {
    SegmentCtx {
        header: h,
        gr,
        ch,
        scfsi: [false; 4],
    }
}

fn expect_is(g: &GranuleData, want: &[(usize, i16)]) {
    let mut full = [0i16; 576];
    for &(i, v) in want {
        full[i] = v;
    }
    for i in 0..576 {
        assert_eq!(g.is[i], full[i], "is[{i}]");
    }
}

// ---- hand-made granules ------------------------------------------------------------

#[test]
fn long_block_hand_bits() {
    // MPEG-1 44.1 kHz mono, long block. scalefac_compress 5 → (1, 1): 21 bits.
    // region0_count 0 → r1 = SFB_LONG[1] = 4; region1_count 0 → r2 = SFB_LONG[2] = 8;
    // big_values 3 → end 6. Tables: region0 = 1, region1 = 16 (linbits 1).
    let h = header(Version::Mpeg1, 0, ChannelMode::Mono, 0);
    let mut w = BitWriter::default();
    for sfb in 0..21 {
        w.put(1, sfb % 2);
    }
    // region 0 (table 1): (1,0) "01" signx 1 → (−1, 0); (1,1) "000" signs 0 1 → (1, −1)
    w.put(2, 0b01).put(1, 1);
    w.put(3, 0b000).put(1, 0).put(1, 1);
    // region 1 (table 16, linbits 1): (15, 2) code 0xF2, linbitsx 1 → 16, signx 0;
    // y = 2, signy 1 → (16, −2)
    w.put(8, 0xF2).put(1, 1).put(1, 0).put(1, 1);
    // count1 table A: q=8 "0111" sign 1 → [−1,0,0,0]; q=0 "1"; q=3 "00101" signs 0 1
    w.put(4, 0b0111).put(1, 1);
    w.put(1, 0b1);
    w.put(5, 0b00101).put(1, 0).put(1, 1);
    let len = w.bits;
    let d = w.finish();
    let gc = GranuleChannel {
        part2_3_length: len as u16,
        big_values: 3,
        scalefac_compress: 5,
        table_select: [1, 16, 0],
        region0_count: 0,
        region1_count: 0,
        ..GranuleChannel::default()
    };
    let g = decode_granule_channel(
        &d,
        0,
        &gc,
        &ctx(&h, 0, 0),
        &tables(),
        &Scalefactors::default(),
    );
    assert_eq!(g.status, GranuleStatus::Ok);
    assert_eq!(g.scalefac.part2_bits, 21);
    assert_eq!(g.scalefac.l[..4], [0, 1, 0, 1]);
    assert_eq!(g.big_values_end, 6);
    assert_eq!(g.count1_end, 18);
    assert_eq!((g.bits_used, g.count1_dropped), (len as u16, false));
    expect_is(
        &g,
        &[
            (0, -1),
            (2, 1),
            (3, -1),
            (4, 16),
            (5, -2),
            (6, -1),
            (16, 1),
            (17, -1),
        ],
    );
}

#[test]
fn short_block_hand_bits() {
    // MPEG-1 48 kHz stereo, channel 1, pure short block, scalefac_compress 0 (no part 2).
    // r1 = 3·SFB_SHORT[3] = 36, no region 2; big_values 20 → end 40.
    // Region 0 uses table 0 (no bits), region 1 table 1. count1 table B.
    let h = header(Version::Mpeg1, 1, ChannelMode::Stereo, 0);
    let mut w = BitWriter::default();
    // (0,1) "001" signy 1 → (0, −1); (1,0) "01" signx 0 → (1, 0)
    w.put(3, 0b001).put(1, 1);
    w.put(2, 0b01).put(1, 0);
    // table B: q=15 "0000" signs 1111; q=5 (0101) "1010" signs 0 0
    w.put(4, 0b0000).put(4, 0b1111);
    w.put(4, 0b1010).put(2, 0b00);
    let len = w.bits;
    let d = w.finish();
    let gc = GranuleChannel {
        part2_3_length: len as u16,
        big_values: 20,
        window_switching_flag: true,
        block_type: BlockType::Short,
        table_select: [0, 1, 0],
        region0_count: 8,
        region1_count: 36,
        count1table_select: true,
        ..GranuleChannel::default()
    };
    let g = decode_granule_channel(
        &d,
        0,
        &gc,
        &ctx(&h, 1, 1),
        &tables(),
        &Scalefactors::default(),
    );
    assert_eq!(g.status, GranuleStatus::Ok);
    assert_eq!(g.scalefac.part2_bits, 0);
    assert_eq!((g.big_values_end, g.count1_end), (40, 48));
    expect_is(
        &g,
        &[
            (37, -1),
            (38, 1),
            (40, -1),
            (41, -1),
            (42, -1),
            (43, -1),
            (45, 1),
            (47, 1),
        ],
    );
}

#[test]
fn count1_overflow_and_next_granule_with_scfsi() {
    // MPEG-1 32 kHz mono, two granules via decode_main_data.
    // gr 0: long, scalefac_compress 15 → (4, 3) = 74 bits; big_values 0; count1 A:
    //   q=1 "0101" sign 0 → [0,0,0,1]; then "011" — the first 3 bits of a 4-bit codeword —
    //   ends the segment: that quadruple crosses part3_end and is dropped (§6.5).
    // gr 1: scfsi all set → no part 2; big_values 1, table 1: (1,1) "000" signs 1 1.
    let h = header(Version::Mpeg1, 2, ChannelMode::Mono, 0);
    let mut w = BitWriter::default();
    for sfb in 0..21u32 {
        w.put(if sfb < 11 { 4 } else { 3 }, sfb % 8);
    }
    w.put(4, 0b0101).put(1, 0);
    w.put(3, 0b011);
    let len0 = w.bits;
    w.put(3, 0b000).put(1, 1).put(1, 1);
    let len1 = w.bits - len0;
    let d = w.finish();

    let mut si = SideInfo::default();
    si.scfsi[0] = [true; 4];
    si.gr[0][0] = GranuleChannel {
        part2_3_length: len0 as u16,
        scalefac_compress: 15,
        ..GranuleChannel::default()
    };
    si.gr[1][0] = GranuleChannel {
        part2_3_length: len1 as u16,
        big_values: 1,
        scalefac_compress: 15,
        table_select: [1, 1, 1],
        ..GranuleChannel::default()
    };
    let mut segments = [[Segment::default(); 2]; 2];
    segments[0][0] = Segment {
        bit_offset: 0,
        bit_len: len0 as u32,
    };
    segments[1][0] = Segment {
        bit_offset: len0 as u32,
        bit_len: len1 as u32,
    };
    let main = MainData {
        bytes: &d,
        segments,
        granules: 2,
        channels: 1,
        stream_offset: 0,
        overlaps_previous: false,
    };
    let f = decode_main_data(&h, &si, &main, &tables());
    assert!(!f.corrupt);
    let g0 = &f.granules[0][0];
    assert_eq!(g0.status, GranuleStatus::Ok);
    assert_eq!(g0.scalefac.part2_bits, 74);
    assert_eq!(g0.count1_end, 4);
    // the dropped quadruple's 3 bits are not counted
    assert_eq!((g0.bits_used, g0.count1_dropped), (len0 as u16 - 3, true));
    expect_is(g0, &[(3, 1)]);
    let g1 = &f.granules[1][0];
    assert_eq!(g1.status, GranuleStatus::Ok);
    assert_eq!(g1.scalefac.part2_bits, 0);
    assert_eq!(g1.scalefac.l, g0.scalefac.l); // shared through scfsi
    assert_eq!((g1.big_values_end, g1.count1_end), (2, 2));
    assert_eq!((g1.bits_used, g1.count1_dropped), (len1 as u16, false));
    expect_is(g1, &[(0, -1), (1, -1)]);
}

#[test]
fn lsf_mixed_region_and_intensity_right() {
    // MPEG-2 22.05 kHz joint stereo with intensity, channel 1, mixed block:
    // r1 = 36 (D-0039 ③); intensity right scalefactors (row 3: sfc 2·(36·1+6·1+1)+1 = 87
    // → slen [1, 1, 1, 0], nr mixed [6, 15, 12, 0] = 33 bits).
    let h = header(Version::Mpeg2, 0, ChannelMode::JointStereo, 0b01);
    let mut w = BitWriter::default();
    for k in 0..33 {
        w.put(1, k % 2);
    }
    // big_values 19 → end 38: region 0 = [0,36) table 0, region 1 = [36,38) table 1:
    // (1,1) "000" signs 0 0
    w.put(3, 0b000).put(2, 0);
    let len = w.bits;
    let d = w.finish();
    let gc = GranuleChannel {
        part2_3_length: len as u16,
        big_values: 19,
        scalefac_compress: 87,
        window_switching_flag: true,
        block_type: BlockType::Short,
        mixed_block_flag: true,
        table_select: [0, 1, 0],
        region0_count: 7,
        region1_count: 36,
        ..GranuleChannel::default()
    };
    let g = decode_granule_channel(
        &d,
        0,
        &gc,
        &ctx(&h, 0, 1),
        &tables(),
        &Scalefactors::default(),
    );
    assert_eq!(g.status, GranuleStatus::Ok);
    assert_eq!(g.scalefac.part2_bits, 33);
    assert_eq!(g.scalefac.slen, [1, 1, 1, 0]);
    assert_eq!(g.scalefac.intensity_scale, 1);
    assert_eq!(g.scalefac.l[..6], [0, 1, 0, 1, 0, 1]);
    assert_eq!(g.scalefac.s[3], [0, 1, 0]);
    assert_eq!((g.big_values_end, g.count1_end), (38, 38));
    expect_is(&g, &[(36, 1), (37, 1)]);
}

// ---- damage ------------------------------------------------------------------------

fn decode1(d: &[u8], off: usize, gc: &GranuleChannel, h: &FrameHeader) -> GranuleData {
    decode_granule_channel(
        d,
        off,
        gc,
        &ctx(h, 0, 0),
        &tables(),
        &Scalefactors::default(),
    )
}

fn assert_silent(g: &GranuleData, kind: CorruptKind) {
    assert_eq!(g.status, GranuleStatus::Corrupt(kind));
    assert_eq!(g.is, [0; 576]);
    assert_eq!(g.scalefac, Scalefactors::default());
    assert_eq!((g.big_values_end, g.count1_end), (0, 0));
    assert_eq!((g.bits_used, g.count1_dropped), (0, false));
}

#[test]
fn damaged_granules_are_silent() {
    let h = header(Version::Mpeg1, 0, ChannelMode::Mono, 0);
    let d = [0u8; 64];
    // part 2 longer than part2_3_length
    let gc = GranuleChannel {
        part2_3_length: 73,
        scalefac_compress: 15,
        ..GranuleChannel::default()
    };
    assert_silent(&decode1(&d, 0, &gc, &h), CorruptKind::Part2Overflow);
    // segment outside the buffer
    let gc = GranuleChannel {
        part2_3_length: 100,
        ..GranuleChannel::default()
    };
    assert_silent(&decode1(&d, 500, &gc, &h), CorruptKind::Truncated);
    // big values past the end: 288 pairs of table 1 "000" … in 20 bits
    let gc = GranuleChannel {
        part2_3_length: 20,
        big_values: 288,
        table_select: [1, 1, 1],
        region0_count: 15,
        region1_count: 7,
        ..GranuleChannel::default()
    };
    assert_silent(&decode1(&d, 0, &gc, &h), CorruptKind::BigValuesOverflow);
    // the same running off the end of the buffer
    let gc = GranuleChannel {
        part2_3_length: 512,
        ..gc
    };
    assert_silent(
        &decode1(&d, 0, &gc, &h),
        CorruptKind::Huffman(HuffError::EndOfData),
    );
    // missing table
    let mut set = tables();
    set[7] = None;
    let gc = GranuleChannel {
        part2_3_length: 100,
        big_values: 2,
        table_select: [7, 1, 1],
        ..GranuleChannel::default()
    };
    let g = decode_granule_channel(&d, 0, &gc, &ctx(&h, 0, 0), &set, &Scalefactors::default());
    assert_silent(&g, CorruptKind::MissingTable(7));
    // no matching codeword
    set[7] = Some(BigValueTable {
        tree: THOLE.as_ref(),
        ylen: 2,
        linbits: 0,
    });
    let g = decode_granule_channel(&d, 0, &gc, &ctx(&h, 0, 0), &set, &Scalefactors::default());
    assert_silent(&g, CorruptKind::Huffman(HuffError::NoMatch));
}

#[test]
fn values_up_to_8206_are_valid() {
    // D-0044: table 23 (linbits 13) codes 15 + 8191 = 8206; 8192..=8206 are normal values.
    let h = header(Version::Mpeg1, 0, ChannelMode::Mono, 0);
    for (lin, want) in [(8176u32, 8191i16), (8177, 8192), (8191, 8206)] {
        let mut w = BitWriter::default();
        w.put(8, 0xF0).put(13, lin).put(1, 1);
        let d = w.finish();
        let gc = GranuleChannel {
            part2_3_length: 22,
            big_values: 1,
            table_select: [23, 23, 23],
            ..GranuleChannel::default()
        };
        let g = decode1(&d, 0, &gc, &h);
        assert_eq!(g.status, GranuleStatus::Ok);
        assert_eq!(g.bits_used, 22);
        expect_is(&g, &[(0, -want)]);
    }
    assert_eq!(MAX_QUANT, 8206);
    // Only a hand-made table with linbits 14 can go above: 15 + 8192 = 8207 is damage.
    let mut set = tables();
    set[23] = Some(BigValueTable {
        tree: T16.as_ref(),
        ylen: 16,
        linbits: 14,
    });
    let mut w = BitWriter::default();
    w.put(8, 0xF0).put(14, 8192).put(1, 0);
    let d = w.finish();
    let gc = GranuleChannel {
        part2_3_length: 23,
        big_values: 1,
        table_select: [23, 23, 23],
        ..GranuleChannel::default()
    };
    let g = decode_granule_channel(&d, 0, &gc, &ctx(&h, 0, 0), &set, &Scalefactors::default());
    assert_silent(&g, CorruptKind::Huffman(HuffError::ValueTooLarge));
}

#[test]
fn iso_tables_hand_bits() {
    // MPEG-1 44.1 kHz mono, long block, scalefac_compress 0 (no part 2). Codewords from
    // docs/design/tables/huffman-b7.txt (Table B.7):
    //   table 16 (15,15) "00000011" p.60, table 16 (0,0) "1" p.59,
    //   table 24 (1,1) "1100" p.60, table 24 (15,15) "0011" p.61.
    // region0_count 0 → r1 = 4, region1_count 0 → r2 = 8, big_values 4 → end 8.
    // Region 0 = table 23 (codes of 16, linbits 13), region 1 = table 31 (codes of 24,
    // linbits 13). count1 table B: q=0 "1111".
    let h = header(Version::Mpeg1, 0, ChannelMode::Mono, 0);
    let mut w = BitWriter::default();
    // (15,15): linbitsx 8191 → x = 8206, signx 1; linbitsy 0 → y = 15, signy 0
    w.put(8, 0b0000_0011)
        .put(13, 8191)
        .put(1, 1)
        .put(13, 0)
        .put(1, 0);
    // (0,0): no linbits, no signs
    w.put(1, 0b1);
    // table 31: (1,1) signs 0 1 → (1, −1)
    w.put(4, 0b1100).put(1, 0).put(1, 1);
    // table 31: (15,15) linbitsx 1 → 16, signx 0; linbitsy 2 → 17, signy 1
    w.put(4, 0b0011).put(13, 1).put(1, 0).put(13, 2).put(1, 1);
    // count1 B: q=0 "1111" (no signs)
    w.put(4, 0b1111);
    let len = w.bits;
    let d = w.finish();
    let gc = GranuleChannel {
        part2_3_length: len as u16,
        big_values: 4,
        table_select: [23, 31, 0],
        region0_count: 0,
        region1_count: 0,
        count1table_select: true,
        ..GranuleChannel::default()
    };
    let g = decode_granule_channel(
        &d,
        0,
        &gc,
        &ctx(&h, 0, 0),
        &ISO_BIG_VALUE_TABLES,
        &Scalefactors::default(),
    );
    assert_eq!(g.status, GranuleStatus::Ok);
    assert_eq!((g.big_values_end, g.count1_end), (8, 12));
    assert_eq!((g.bits_used, g.count1_dropped), (len as u16, false));
    expect_is(
        &g,
        &[(0, -8206), (1, 15), (4, 1), (5, -1), (6, 16), (7, -17)],
    );
}

#[test]
fn mixed_8k_is_unsupported_and_frame_flags_corrupt() {
    // MPEG-2.5 8 kHz mono (one granule): a mixed block is silent and flags the frame.
    let h = header(Version::Mpeg25, 2, ChannelMode::Mono, 0);
    let mut si = SideInfo::default();
    si.gr[0][0] = GranuleChannel {
        part2_3_length: 0,
        window_switching_flag: true,
        block_type: BlockType::Short,
        mixed_block_flag: true,
        ..GranuleChannel::default()
    };
    let d = [0u8; 8];
    let main = MainData {
        bytes: &d,
        segments: [[Segment::default(); 2]; 2],
        granules: 1,
        channels: 1,
        stream_offset: 0,
        overlaps_previous: false,
    };
    let f = decode_main_data(&h, &si, &main, &tables());
    assert!(f.corrupt);
    assert_silent(&f.granules[0][0], CorruptKind::UnsupportedMixed8k);
    // the same block without mixed decodes (empty)
    si.gr[0][0].mixed_block_flag = false;
    let f = decode_main_data(&h, &si, &main, &tables());
    assert!(!f.corrupt);
}

#[test]
fn damaged_granule_does_not_shift_the_next() {
    // MPEG-1 stereo, granule 0: ch 0 damaged (part 2 overflow), ch 1 normal at its own
    // offset with one table-1 pair (1,0) "01" sign 0.
    let h = header(Version::Mpeg1, 0, ChannelMode::Stereo, 0);
    let mut w = BitWriter::default();
    w.put(10, 0x3FF); // ch 0: 10 bits of garbage
    w.put(2, 0b01).put(1, 0); // ch 1
    let d = w.finish();
    let mut si = SideInfo::default();
    si.gr[0][0] = GranuleChannel {
        part2_3_length: 10,
        scalefac_compress: 15,
        ..GranuleChannel::default()
    };
    si.gr[0][1] = GranuleChannel {
        part2_3_length: 3,
        big_values: 1,
        table_select: [1, 1, 1],
        ..GranuleChannel::default()
    };
    let mut segments = [[Segment::default(); 2]; 2];
    segments[0][0] = Segment {
        bit_offset: 0,
        bit_len: 10,
    };
    segments[0][1] = Segment {
        bit_offset: 10,
        bit_len: 3,
    };
    let main = MainData {
        bytes: &d,
        segments,
        granules: 1,
        channels: 2,
        stream_offset: 0,
        overlaps_previous: false,
    };
    let f = decode_main_data(&h, &si, &main, &tables());
    assert!(f.corrupt);
    assert_silent(&f.granules[0][0], CorruptKind::Part2Overflow);
    assert_eq!(f.granules[0][1].status, GranuleStatus::Ok);
    expect_is(&f.granules[0][1], &[(0, 1)]);
}

// ---- fuzz --------------------------------------------------------------------------

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n
    }
}

fn random_gc(rng: &mut Rng, lsf: bool) -> GranuleChannel {
    const SEL: [u8; 30] = [
        0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
        27, 28, 29, 30, 31,
    ];
    let ws = rng.below(3) == 0;
    let block_type = if ws {
        [BlockType::Start, BlockType::Short, BlockType::Stop][rng.below(3) as usize]
    } else {
        BlockType::Normal
    };
    let mixed = ws && rng.below(2) == 0;
    let short = block_type == BlockType::Short;
    let mut ts = [0u8; 3];
    for t in &mut ts {
        *t = SEL[rng.below(30) as usize];
    }
    if ws {
        ts[2] = 0;
    }
    GranuleChannel {
        part2_3_length: rng.below(4096) as u16,
        big_values: rng.below(289) as u16,
        global_gain: 0,
        scalefac_compress: rng.below(if lsf { 512 } else { 16 }) as u16,
        window_switching_flag: ws,
        block_type,
        mixed_block_flag: mixed,
        table_select: ts,
        subblock_gain: [0; 3],
        region0_count: if ws {
            if short && !mixed {
                8
            } else {
                7
            }
        } else {
            rng.below(16) as u8
        },
        region1_count: if ws { 36 } else { rng.below(8) as u8 },
        preflag: !lsf && rng.below(2) == 0,
        scalefac_scale: false,
        count1table_select: rng.below(2) == 0,
    }
}

#[test]
fn fuzz_random_granules_never_panic() {
    // 120 000 granules of random side info over random bits (biased toward zeros half of
    // the time so long codes and long big-values runs are reached). Checks the output
    // invariants and that every outcome is deterministic.
    let sets = [tables(), ISO_BIG_VALUE_TABLES];
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    let mut buf = alloc::vec![0u8; 700];
    let (mut ok, mut corrupt) = (0u32, 0u32);
    for n in 0..120_000u32 {
        if n % 64 == 0 {
            let sparse = rng.below(2) == 0;
            for b in &mut buf {
                let mut v = rng.next() as u8;
                if sparse {
                    v &= rng.next() as u8;
                }
                *b = v;
            }
        }
        let (version, lsf) = match rng.below(3) {
            0 => (Version::Mpeg1, false),
            1 => (Version::Mpeg2, true),
            _ => (Version::Mpeg25, true),
        };
        let mode = [
            ChannelMode::Stereo,
            ChannelMode::JointStereo,
            ChannelMode::DualChannel,
            ChannelMode::Mono,
        ][rng.below(4) as usize];
        let h = header(version, rng.below(3) as u8, mode, rng.below(4) as u8);
        let gc = random_gc(&mut rng, lsf);
        let len = rng.below(buf.len() as u64 + 1) as usize;
        let data = &buf[..len];
        let off = rng.below(len as u64 * 8 + 64) as usize;
        let c = SegmentCtx {
            header: &h,
            gr: if lsf { 0 } else { rng.below(2) as usize },
            ch: rng.below(2) as usize,
            scfsi: [
                rng.below(2) == 0,
                rng.below(2) == 0,
                rng.below(2) == 0,
                rng.below(2) == 0,
            ],
        };
        let mut gr0 = Scalefactors::default();
        gr0.l[3] = 7;
        let set = &sets[(n % 2) as usize];
        let g = decode_granule_channel(data, off, &gc, &c, set, &gr0);
        if g.is_corrupt() {
            corrupt += 1;
            assert_eq!(g.is, [0; 576]);
            assert_eq!((g.count1_end, g.bits_used), (0, 0));
        } else {
            ok += 1;
            assert!(off + usize::from(gc.part2_3_length) <= len * 8);
            assert!(g.scalefac.part2_bits <= gc.part2_3_length);
            assert_eq!(g.big_values_end, 2 * gc.big_values);
            assert!(g.count1_end >= g.big_values_end && g.count1_end <= 576);
            assert_eq!((g.count1_end - g.big_values_end) % 4, 0);
            assert!(g.is.iter().all(|v| v.abs() <= MAX_QUANT));
            assert!(g.is[usize::from(g.count1_end)..].iter().all(|&v| v == 0));
            // bit consumption: exact, or a dropped final quadruple, or stuffing once no
            // further quadruple fits below 576
            assert!(g.bits_used >= g.scalefac.part2_bits);
            if g.count1_dropped {
                assert!(g.bits_used < gc.part2_3_length);
            } else if g.count1_end + 4 <= 576 {
                assert_eq!(g.bits_used, gc.part2_3_length);
            } else {
                assert!(g.bits_used <= gc.part2_3_length);
            }
            assert!(
                g.is[usize::from(g.big_values_end)..usize::from(g.count1_end)]
                    .iter()
                    .all(|v| v.abs() <= 1)
            );
        }
        if n % 997 == 0 {
            assert_eq!(decode_granule_channel(data, off, &gc, &c, set, &gr0), g);
        }
    }
    // Both paths are exercised.
    assert!(ok > 10_000, "ok {ok}");
    assert!(corrupt > 10_000, "corrupt {corrupt}");
}
