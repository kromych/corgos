//! Constant tables from ISO/IEC 11172-3 (MPEG-1) and 13818-3 (MPEG-2 LSF), plus the
//! unofficial MPEG-2.5 extension (task D-03, `docs/design/02-scalefactor-huffman.md`).
//!
//! - Scalefactor band boundaries ([`SFB_LONG`], [`SFB_SHORT`]): 11172-3 Table B.8
//!   (p.62–64) for MPEG-1, 13818-3 Table B.2 for MPEG-2, common practice for MPEG-2.5
//!   (design 02 §2.2–2.3; the 8 kHz row is to be confirmed against an oracle, D-0039 ②).
//! - MPEG-1 `scalefac_compress` → `(slen1, slen2)` ([`SLEN_MPEG1`]): 11172-3 Table B.5 /
//!   §2.4.2.7 (p.26).
//! - LSF `nr_of_sfb` ([`NR_OF_SFB`]): 13818-3 §2.4.3.2 (design 02 §4.2).
//! - Count1 Huffman tables A and B ([`COUNT1_A_CODES`], [`COUNT1_B_CODES`]): 11172-3
//!   Table B.7 (p.54), verified in design 02 §7.2.
//!
//! - Big-values Huffman tables 1–31 ([`ISO_BIG_VALUE_TABLES`], code arrays `HUFFnn_CODES`):
//!   11172-3 Table B.7 (p.54–61), transcribed by S-02b from the page images into
//!   `docs/design/tables/huffman-b7.txt` and generated into `tables/b7.rs` by
//!   `tools/gen_huffman_b7.py` (task D-03b). A unit test compares the constants with the
//!   text file entry by entry.

use crate::header::{FrameHeader, Version};
#[cfg(feature = "huffman-lut")]
use crate::huffman::{lut_len, HuffLut, LUT_ROOT_BITS};
use crate::huffman::{BigValueTable, BigValueTables, HuffTree};

mod b7;
pub use b7::{
    HUFF01_CODES, HUFF02_CODES, HUFF03_CODES, HUFF05_CODES, HUFF06_CODES, HUFF07_CODES,
    HUFF08_CODES, HUFF09_CODES, HUFF10_CODES, HUFF11_CODES, HUFF12_CODES, HUFF13_CODES,
    HUFF15_CODES, HUFF16_CODES, HUFF24_CODES,
};

/// Number of sample-rate rows in the scalefactor band tables (MPEG-1, -2, -2.5 × 3).
pub const SFB_TABLES: usize = 9;

/// Index into [`SFB_LONG`] / [`SFB_SHORT`] for a header: `3·version + sample_rate_index`,
/// i.e. 0 = 44.1k, 1 = 48k, 2 = 32k, 3 = 22.05k, 4 = 24k, 5 = 16k, 6 = 11.025k, 7 = 12k,
/// 8 = 8k (design 02 §2.1). Always `< SFB_TABLES` for a parsed header.
pub const fn sfb_table_index(header: &FrameHeader) -> usize {
    let v = match header.version {
        Version::Mpeg1 => 0,
        Version::Mpeg2 => 1,
        Version::Mpeg25 => 2,
    };
    // `FrameHeader::parse` rejects sample_rate_index 3; clamp anyway so the result is
    // always a valid index for a hand-built header.
    let sr = if header.sample_rate_index > 2 {
        2
    } else {
        header.sample_rate_index as usize
    };
    v * 3 + sr
}

/// Long-block scalefactor band boundaries: band `i` (0..=21) is lines
/// `[SFB_LONG[sr][i], SFB_LONG[sr][i + 1])`. The final 576 closes band 21, which carries no
/// scalefactor (§2.4.2.7 p.28; design 02 §2.1).
///
/// MPEG-1 rows: 11172-3 Table B.8 a–c "start" column (p.62–64). MPEG-2 rows: 13818-3
/// Table B.2. MPEG-2.5 rows: unofficial (11.025k/12k = 16k; 8k common practice, D-0039 ②).
pub const SFB_LONG: [[u16; 23]; SFB_TABLES] = [
    // 44.1 kHz
    [
        0, 4, 8, 12, 16, 20, 24, 30, 36, 44, 52, 62, 74, 90, 110, 134, 162, 196, 238, 288, 342,
        418, 576,
    ],
    // 48 kHz
    [
        0, 4, 8, 12, 16, 20, 24, 30, 36, 42, 50, 60, 72, 88, 106, 128, 156, 190, 230, 276, 330,
        384, 576,
    ],
    // 32 kHz
    [
        0, 4, 8, 12, 16, 20, 24, 30, 36, 44, 54, 66, 82, 102, 126, 156, 194, 240, 296, 364, 448,
        550, 576,
    ],
    // 22.05 kHz
    [
        0, 6, 12, 18, 24, 30, 36, 44, 54, 66, 80, 96, 116, 140, 168, 200, 238, 284, 336, 396, 464,
        522, 576,
    ],
    // 24 kHz
    [
        0, 6, 12, 18, 24, 30, 36, 44, 54, 66, 80, 96, 114, 136, 162, 194, 232, 278, 332, 394, 464,
        540, 576,
    ],
    // 16 kHz
    LONG_16K,
    // 11.025 kHz (= 16 kHz)
    LONG_16K,
    // 12 kHz (= 16 kHz)
    LONG_16K,
    // 8 kHz
    [
        0, 12, 24, 36, 48, 60, 72, 88, 108, 132, 160, 192, 232, 280, 336, 400, 476, 566, 568, 570,
        572, 574, 576,
    ],
];

const LONG_16K: [u16; 23] = [
    0, 6, 12, 18, 24, 30, 36, 44, 54, 66, 80, 96, 116, 140, 168, 200, 238, 284, 336, 396, 464, 522,
    576,
];

/// Short-block scalefactor band boundaries within one 192-line window: band `i` (0..=12) is
/// `[SFB_SHORT[sr][i], SFB_SHORT[sr][i + 1])`. The final 192 closes band 12 (no
/// scalefactor). Sources as for [`SFB_LONG`].
pub const SFB_SHORT: [[u16; 14]; SFB_TABLES] = [
    [0, 4, 8, 12, 16, 22, 30, 40, 52, 66, 84, 106, 136, 192], // 44.1 kHz
    [0, 4, 8, 12, 16, 22, 28, 38, 50, 64, 80, 100, 126, 192], // 48 kHz
    [0, 4, 8, 12, 16, 22, 30, 42, 58, 78, 104, 138, 180, 192], // 32 kHz
    [0, 4, 8, 12, 18, 24, 32, 42, 56, 74, 100, 132, 174, 192], // 22.05 kHz
    [0, 4, 8, 12, 18, 26, 36, 48, 62, 80, 104, 136, 180, 192], // 24 kHz
    SHORT_16K,                                                // 16 kHz
    SHORT_16K,                                                // 11.025 kHz (= 16 kHz)
    SHORT_16K,                                                // 12 kHz (= 16 kHz)
    [0, 8, 16, 24, 36, 52, 72, 96, 124, 160, 162, 164, 166, 192], // 8 kHz
];

const SHORT_16K: [u16; 14] = [0, 4, 8, 12, 18, 26, 36, 48, 62, 80, 104, 134, 174, 192];

/// Index of the MPEG-2.5 8 kHz row, whose mixed blocks are unsupported (D-0039 ③).
pub const SFB_8K: usize = 8;

/// MPEG-1 `scalefac_compress` (4 bits) → `(slen1, slen2)`. 11172-3 §2.4.2.7 (p.26),
/// design 01 §5.3.
pub const SLEN_MPEG1: [(u8, u8); 16] = [
    (0, 0),
    (0, 1),
    (0, 2),
    (0, 3),
    (3, 0),
    (1, 1),
    (1, 2),
    (1, 3),
    (2, 1),
    (2, 2),
    (2, 3),
    (3, 1),
    (3, 2),
    (3, 3),
    (4, 2),
    (4, 3),
];

/// LSF `nr_of_sfb[row][block][part]`: how many scalefactors part `part` holds, for the six
/// `scalefac_compress` rows (0–2 normal, 3–5 intensity right channel) and block kinds
/// 0 = long, 1 = short, 2 = mixed. 13818-3 §2.4.3.2 Table (design 02 §4.2).
pub const NR_OF_SFB: [[[u8; 4]; 3]; 6] = [
    [[6, 5, 5, 5], [9, 9, 9, 9], [6, 9, 9, 9]],
    [[6, 5, 7, 3], [9, 9, 12, 6], [6, 9, 12, 6]],
    [[11, 10, 0, 0], [18, 18, 0, 0], [15, 18, 0, 0]],
    [[7, 7, 7, 0], [12, 12, 12, 0], [6, 15, 12, 0]],
    [[6, 6, 6, 3], [12, 9, 9, 6], [6, 12, 9, 6]],
    [[8, 8, 5, 0], [15, 12, 9, 0], [6, 18, 9, 0]],
];

/// Count1 table A (`count1table_select = 0`): `(hlen, hcod)` indexed by `q = 8v+4w+2x+y`.
/// 11172-3 Table B.7 "Huffman code table A" (p.54); design 02 §7.2.
pub const COUNT1_A_CODES: [(u8, u32); 16] = [
    (1, 0b1),
    (4, 0b0101),
    (4, 0b0100),
    (5, 0b00101),
    (4, 0b0110),
    (6, 0b00_0101),
    (5, 0b00100),
    (6, 0b00_0100),
    (4, 0b0111),
    (5, 0b00011),
    (5, 0b00110),
    (6, 0b00_0000),
    (5, 0b00111),
    (6, 0b00_0010),
    (6, 0b00_0011),
    (6, 0b00_0001),
];

/// Count1 table B (`count1table_select = 1`): every 4-bit pattern inverted. 11172-3
/// Table B.7 "Huffman code table B" (p.54); design 02 §7.2.
pub const COUNT1_B_CODES: [(u8, u32); 16] = [
    (4, 0b1111),
    (4, 0b1110),
    (4, 0b1101),
    (4, 0b1100),
    (4, 0b1011),
    (4, 0b1010),
    (4, 0b1001),
    (4, 0b1000),
    (4, 0b0111),
    (4, 0b0110),
    (4, 0b0101),
    (4, 0b0100),
    (4, 0b0011),
    (4, 0b0010),
    (4, 0b0001),
    (4, 0b0000),
];

/// Decoding tree for count1 table A, built at compile time.
pub static COUNT1_A: HuffTree<15> = HuffTree::build(&COUNT1_A_CODES);
/// Decoding tree for count1 table B, built at compile time.
pub static COUNT1_B: HuffTree<15> = HuffTree::build(&COUNT1_B_CODES);

/// Decoder for a count1 table (`count1table_select`: `false` = A, `true` = B): the lookup
/// table with the `huffman-lut` feature, otherwise the tree ([`COUNT1_A`] / [`COUNT1_B`]).
pub fn count1_decoder(table_b: bool) -> crate::huffman::HuffTreeRef<'static> {
    #[cfg(feature = "huffman-lut")]
    {
        if table_b {
            C1B.const_ref()
        } else {
            C1A.const_ref()
        }
    }
    #[cfg(not(feature = "huffman-lut"))]
    {
        if table_b {
            COUNT1_B.as_ref()
        } else {
            COUNT1_A.as_ref()
        }
    }
}

/// One decoder per distinct code table, built at compile time from its `(hlen, hcod)`
/// array: a two-level lookup table with the `huffman-lut` feature (design 02 §7.5, D-14),
/// otherwise a decoding tree. A complete prefix code with L codewords has exactly L − 1
/// internal nodes, so the tree capacity is `xlen·ylen − 1`; a wrong count (or an invalid
/// table) is a compile error in either form.
macro_rules! code_decoder {
    ($name:ident, $codes:ident, $nodes:literal) => {
        #[cfg(not(feature = "huffman-lut"))]
        static $name: HuffTree<$nodes> = HuffTree::build(&$codes);
        #[cfg(feature = "huffman-lut")]
        static $name: HuffLut<{ lut_len(&$codes, LUT_ROOT_BITS) }> =
            HuffLut::build(&$codes, LUT_ROOT_BITS);
    };
}

#[cfg(feature = "huffman-lut")]
static C1A: HuffLut<{ lut_len(&COUNT1_A_CODES, LUT_ROOT_BITS) }> =
    HuffLut::build(&COUNT1_A_CODES, LUT_ROOT_BITS);
#[cfg(feature = "huffman-lut")]
static C1B: HuffLut<{ lut_len(&COUNT1_B_CODES, LUT_ROOT_BITS) }> =
    HuffLut::build(&COUNT1_B_CODES, LUT_ROOT_BITS);

code_decoder!(T01, HUFF01_CODES, 3);
code_decoder!(T02, HUFF02_CODES, 8);
code_decoder!(T03, HUFF03_CODES, 8);
code_decoder!(T05, HUFF05_CODES, 15);
code_decoder!(T06, HUFF06_CODES, 15);
code_decoder!(T07, HUFF07_CODES, 35);
code_decoder!(T08, HUFF08_CODES, 35);
code_decoder!(T09, HUFF09_CODES, 35);
code_decoder!(T10, HUFF10_CODES, 63);
code_decoder!(T11, HUFF11_CODES, 63);
code_decoder!(T12, HUFF12_CODES, 63);
code_decoder!(T13, HUFF13_CODES, 255);
code_decoder!(T15, HUFF15_CODES, 255);
code_decoder!(T16, HUFF16_CODES, 255);
code_decoder!(T24, HUFF24_CODES, 255);

/// Bytes of lookup-table data behind [`ISO_BIG_VALUE_TABLES`] and [`count1_decoder`]
/// (`huffman-lut` feature): the 15 big-values tables and the two count1 tables.
#[cfg(feature = "huffman-lut")]
pub const fn lut_table_bytes() -> usize {
    C1A.table_bytes()
        + C1B.table_bytes()
        + T01.table_bytes()
        + T02.table_bytes()
        + T03.table_bytes()
        + T05.table_bytes()
        + T06.table_bytes()
        + T07.table_bytes()
        + T08.table_bytes()
        + T09.table_bytes()
        + T10.table_bytes()
        + T11.table_bytes()
        + T12.table_bytes()
        + T13.table_bytes()
        + T15.table_bytes()
        + T16.table_bytes()
        + T24.table_bytes()
}

/// `linbits` per `table_select` (11172-3 Table B.7 headings, p.54–61; design 02 §6.1).
/// Entries 0, 4 and 14 have no table and are 0.
pub const LINBITS: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0..=15
    1, 2, 3, 4, 6, 8, 10, 13, // 16..=23 (codes of table 16)
    4, 5, 6, 7, 8, 9, 11, 13, // 24..=31 (codes of table 24)
];

/// `ylen` (= `xlen`) per `table_select`; 0 where there is no table (0, 4, 14).
pub const YLEN: [u8; 32] = [
    0, 2, 3, 3, 0, 4, 4, 6, 6, 6, 8, 8, 8, 16, 0, 16, // 0..=15
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, // 16..=31
];

/// The `(hlen, hcod)` source array of a `table_select` value: 17–23 share table 16's codes
/// and 25–31 table 24's (Table B.7, p.59–61). `None` for 0 (no bits), 4 and 14 (not used).
pub const fn big_value_codes(table_select: usize) -> Option<&'static [(u8, u32)]> {
    Some(match table_select {
        1 => &HUFF01_CODES,
        2 => &HUFF02_CODES,
        3 => &HUFF03_CODES,
        5 => &HUFF05_CODES,
        6 => &HUFF06_CODES,
        7 => &HUFF07_CODES,
        8 => &HUFF08_CODES,
        9 => &HUFF09_CODES,
        10 => &HUFF10_CODES,
        11 => &HUFF11_CODES,
        12 => &HUFF12_CODES,
        13 => &HUFF13_CODES,
        15 => &HUFF15_CODES,
        16..=23 => &HUFF16_CODES,
        24..=31 => &HUFF24_CODES,
        _ => return None,
    })
}

const fn bv(tree: crate::huffman::HuffTreeRef<'static>, sel: usize) -> BigValueTable<'static> {
    BigValueTable {
        tree,
        ylen: YLEN[sel],
        linbits: LINBITS[sel],
    }
}

/// The ISO big-values table set (Table B.7) indexed by `table_select`, ready for
/// [`crate::huffman::decode_pair`]. Entries 0, 4 and 14 are `None` (table 0 reads no bits;
/// 4 and 14 do not exist and are rejected by the side info parser).
pub static ISO_BIG_VALUE_TABLES: BigValueTables<'static> = [
    None,
    Some(bv(T01.const_ref(), 1)),
    Some(bv(T02.const_ref(), 2)),
    Some(bv(T03.const_ref(), 3)),
    None,
    Some(bv(T05.const_ref(), 5)),
    Some(bv(T06.const_ref(), 6)),
    Some(bv(T07.const_ref(), 7)),
    Some(bv(T08.const_ref(), 8)),
    Some(bv(T09.const_ref(), 9)),
    Some(bv(T10.const_ref(), 10)),
    Some(bv(T11.const_ref(), 11)),
    Some(bv(T12.const_ref(), 12)),
    Some(bv(T13.const_ref(), 13)),
    None,
    Some(bv(T15.const_ref(), 15)),
    Some(bv(T16.const_ref(), 16)),
    Some(bv(T16.const_ref(), 17)),
    Some(bv(T16.const_ref(), 18)),
    Some(bv(T16.const_ref(), 19)),
    Some(bv(T16.const_ref(), 20)),
    Some(bv(T16.const_ref(), 21)),
    Some(bv(T16.const_ref(), 22)),
    Some(bv(T16.const_ref(), 23)),
    Some(bv(T24.const_ref(), 24)),
    Some(bv(T24.const_ref(), 25)),
    Some(bv(T24.const_ref(), 26)),
    Some(bv(T24.const_ref(), 27)),
    Some(bv(T24.const_ref(), 28)),
    Some(bv(T24.const_ref(), 29)),
    Some(bv(T24.const_ref(), 30)),
    Some(bv(T24.const_ref(), 31)),
];

// ---- requantisation and stereo constants (task D-04, design 03) ------------------------

pub use crate::pow::{GAIN, POW43};

/// Pre-emphasis table `pretab[sfb]` for long blocks with `preflag` set: 11172-3 Table B.6
/// (p.53), sfb 0–20; sfb 21 carries no scalefactor and gets 0 (design 03 §2.4).
pub const PRETAB: [u8; 22] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 3, 2, 0,
];

/// `1/√2` correctly rounded to `f32` (bits `0x3F3504F3`), for M/S stereo: 11172-3
/// §2.4.3.4.9.2 (p.35), design 03 §5.
pub const INV_SQRT2: f32 = f32::from_bits(0x3F35_04F3);

/// MPEG-1 intensity stereo left factor `k_L[is_pos] = is_ratio/(1 + is_ratio)`,
/// `is_ratio = tan(is_pos·π/12)`, for `is_pos ∈ 0..=6` (11172-3 §2.4.3.4.9.3, p.36; 7 and
/// above are illegal positions). Written as `sin θ/(sin θ + cos θ)` so `is_pos = 6` is
/// finite; each value is the correctly rounded `f32`, stored as bits (design 03 §6.2 table,
/// no run-time trigonometry, D-0012).
pub const IS_KL: [f32; 7] = [
    f32::from_bits(0x0000_0000),
    f32::from_bits(0x3E58_658C),
    f32::from_bits(0x3EBB_67AF),
    f32::from_bits(0x3F00_0000),
    f32::from_bits(0x3F22_4C29),
    f32::from_bits(0x3F49_E69D),
    f32::from_bits(0x3F80_0000),
];

/// MPEG-1 intensity stereo right factor `k_R[is_pos] = 1/(1 + is_ratio)`
/// (`= k_L[6 − is_pos]`), design 03 §6.2.
pub const IS_KR: [f32; 7] = [
    f32::from_bits(0x3F80_0000),
    f32::from_bits(0x3F49_E69D),
    f32::from_bits(0x3F22_4C29),
    f32::from_bits(0x3F00_0000),
    f32::from_bits(0x3EBB_67AF),
    f32::from_bits(0x3E58_658C),
    f32::from_bits(0x0000_0000),
];

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::needless_range_loop,
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::identity_op,
    clippy::float_cmp
)]
mod tests {
    use super::*;
    use crate::huffman::check_code_table;

    #[test]
    fn sfb_tables_end_at_576_and_192_with_even_monotone_widths() {
        for sr in 0..SFB_TABLES {
            let l = &SFB_LONG[sr];
            let s = &SFB_SHORT[sr];
            assert_eq!(l[0], 0);
            assert_eq!(l[22], 576, "long end, row {sr}");
            assert_eq!(s[0], 0);
            assert_eq!(s[13], 192, "short end, row {sr}");
            for w in l.windows(2) {
                assert!(w[1] > w[0], "long monotone, row {sr}");
                assert_eq!((w[1] - w[0]) % 2, 0, "long width even, row {sr}");
            }
            for w in s.windows(2) {
                assert!(w[1] > w[0], "short monotone, row {sr}");
                assert_eq!((w[1] - w[0]) % 2, 0, "short width even, row {sr}");
            }
        }
    }

    #[test]
    fn mixed_block_boundary_is_line_36() {
        // design 02 §2.4: MPEG-1 long sfb 0..=7, LSF long sfb 0..=5 end at line 36, and the
        // short part starts at short sfb 3 = 3·SFB_SHORT[3] = 36 (except 8 kHz).
        for sr in 0..3 {
            assert_eq!(SFB_LONG[sr][8], 36);
        }
        for sr in 3..8 {
            assert_eq!(SFB_LONG[sr][6], 36);
        }
        for sr in 0..8 {
            assert_eq!(3 * SFB_SHORT[sr][3], 36);
        }
        assert_eq!(SFB_LONG[SFB_8K][3], 36);
        assert_eq!(3 * SFB_SHORT[SFB_8K][3], 72); // the mismatch behind D-0039 ③
    }

    #[test]
    fn table_index_follows_header_order() {
        let mk = |v, sri| FrameHeader {
            version: v,
            crc_protected: false,
            bitrate_index: 9,
            sample_rate_index: sri,
            padding: false,
            private: false,
            mode: crate::header::ChannelMode::Stereo,
            mode_extension: 0,
            copyright: false,
            original: false,
            emphasis: crate::header::Emphasis::None,
        };
        assert_eq!(sfb_table_index(&mk(Version::Mpeg1, 0)), 0);
        assert_eq!(sfb_table_index(&mk(Version::Mpeg1, 2)), 2);
        assert_eq!(sfb_table_index(&mk(Version::Mpeg2, 1)), 4);
        assert_eq!(sfb_table_index(&mk(Version::Mpeg25, 2)), SFB_8K);
        for sri in 0..3 {
            assert_eq!(SFB_LONG[sfb_table_index(&mk(Version::Mpeg2, sri))][22], 576);
        }
    }

    #[test]
    fn nr_of_sfb_sums() {
        // design 02 §4.2: long 21, short 36 (12 bands × 3 windows), mixed 33 (6 + 9·3).
        for (row, blocks) in NR_OF_SFB.iter().enumerate() {
            let sum = |b: &[u8; 4]| b.iter().map(|&n| u32::from(n)).sum::<u32>();
            assert_eq!(sum(&blocks[0]), 21, "long row {row}");
            assert_eq!(sum(&blocks[1]), 36, "short row {row}");
            assert_eq!(sum(&blocks[2]), 33, "mixed row {row}");
        }
    }

    #[test]
    fn slen_mpeg1_matches_design_01() {
        let s1: [u8; 16] = [0, 0, 0, 0, 3, 1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4];
        let s2: [u8; 16] = [0, 1, 2, 3, 0, 1, 2, 3, 1, 2, 3, 1, 2, 3, 2, 3];
        for i in 0..16 {
            assert_eq!(SLEN_MPEG1[i], (s1[i], s2[i]));
        }
    }

    #[test]
    fn count1_tables_pass_checks() {
        // design 02 §7.4 checks 1–4 (the same function runs on B.7 tables in D-03b).
        for (name, codes) in [("A", &COUNT1_A_CODES[..]), ("B", &COUNT1_B_CODES[..])] {
            assert_eq!(check_code_table(codes, 16), Ok(()), "count1 table {name}");
        }
        // Table B is the bitwise inverse of a 4-bit fixed-length code (p.28).
        for (q, &(hlen, hcod)) in COUNT1_B_CODES.iter().enumerate() {
            assert_eq!(hlen, 4);
            assert_eq!(hcod, 15 - q as u32);
        }
    }

    // ---- Table B.7 (D-03b) -------------------------------------------------------------

    /// The 15 distinct big-values code tables: (table number, codes, xlen = ylen).
    const B7: [(usize, &[(u8, u32)], usize); 15] = [
        (1, &HUFF01_CODES, 2),
        (2, &HUFF02_CODES, 3),
        (3, &HUFF03_CODES, 3),
        (5, &HUFF05_CODES, 4),
        (6, &HUFF06_CODES, 4),
        (7, &HUFF07_CODES, 6),
        (8, &HUFF08_CODES, 6),
        (9, &HUFF09_CODES, 6),
        (10, &HUFF10_CODES, 8),
        (11, &HUFF11_CODES, 8),
        (12, &HUFF12_CODES, 8),
        (13, &HUFF13_CODES, 16),
        (15, &HUFF15_CODES, 16),
        (16, &HUFF16_CODES, 16),
        (24, &HUFF24_CODES, 16),
    ];

    /// S-02b's transcription (`docs/design/tables/huffman-b7.txt`), the source of `b7.rs`.
    const B7_TEXT: &str = include_str!("../../../docs/design/tables/huffman-b7.txt");

    #[test]
    fn b7_matches_text_file() {
        // Re-parse the text file and compare entry by entry (x, y, hlen, hcod) with the
        // generated constants and with COUNT1_A/B, so a stale or hand-edited b7.rs fails.
        let mut seen = [0usize; 32];
        let (mut seen_a, mut seen_b) = (0usize, 0usize);
        for line in B7_TEXT.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: alloc::vec::Vec<&str> = line.split_whitespace().collect();
            assert_eq!(f.len(), 5, "{line}");
            let x: usize = f[1].parse().unwrap();
            let y: usize = f[2].parse().unwrap();
            let hlen: u8 = f[3].parse().unwrap();
            let hcod = u32::from_str_radix(f[4], 2).unwrap();
            assert_eq!(f[4].len(), usize::from(hlen), "{line}");
            let (codes, ylen, counter): (&[(u8, u32)], usize, &mut usize) = match f[0] {
                "A" => (&COUNT1_A_CODES, 1, &mut seen_a),
                "B" => (&COUNT1_B_CODES, 1, &mut seen_b),
                t => {
                    let t: usize = t.parse().unwrap();
                    let &(_, c, n) = B7.iter().find(|e| e.0 == t).expect("unknown table");
                    (c, n, &mut seen[t])
                }
            };
            let idx = x * ylen + y;
            assert_eq!(idx, *counter, "row order: {line}");
            assert_eq!(codes[idx], (hlen, hcod), "{line}");
            *counter += 1;
        }
        for &(t, codes, _) in &B7 {
            assert_eq!(seen[t], codes.len(), "table {t}: rows in text file");
        }
        assert_eq!((seen_a, seen_b), (16, 16));
    }

    #[test]
    fn b7_tables_pass_checks_1_to_4() {
        // design 02 §7.4: count, field ranges, prefix freedom, Kraft sum exactly 1 — on all
        // 15 big-values tables and count1 A/B.
        let mut total = 0;
        for &(t, codes, n) in &B7 {
            assert_eq!(check_code_table(codes, n * n), Ok(()), "table {t}");
            assert!(codes.iter().all(|&(hlen, _)| hlen <= 19));
            total += codes.len();
        }
        assert_eq!(total, 1378); // design 02 §6.1
        for (name, codes) in [("A", &COUNT1_A_CODES[..]), ("B", &COUNT1_B_CODES[..])] {
            assert_eq!(check_code_table(codes, 16), Ok(()), "count1 table {name}");
        }
    }

    // The tree statics exist only without the lookup tables (`huffman-lut` off).
    #[cfg(not(feature = "huffman-lut"))]
    #[test]
    fn b7_trees_have_l_minus_1_nodes() {
        // A complete code with L codewords has L − 1 internal nodes: the static capacities
        // are exact, so `const_ref` exposes no unused nodes.
        let trees: [(usize, usize); 15] = [
            (1, T01.node_count()),
            (2, T02.node_count()),
            (3, T03.node_count()),
            (5, T05.node_count()),
            (6, T06.node_count()),
            (7, T07.node_count()),
            (8, T08.node_count()),
            (9, T09.node_count()),
            (10, T10.node_count()),
            (11, T11.node_count()),
            (12, T12.node_count()),
            (13, T13.node_count()),
            (15, T15.node_count()),
            (16, T16.node_count()),
            (24, T24.node_count()),
        ];
        for (k, &(t, nodes)) in trees.iter().enumerate() {
            assert_eq!(t, B7[k].0);
            assert_eq!(nodes, B7[k].1.len() - 1, "table {t}");
        }
    }

    #[test]
    fn iso_set_mapping_and_linbits() {
        // design 02 §6.1 (Table B.7 headings p.54–61).
        const SPEC_LINBITS: [(usize, u8); 16] = [
            (16, 1),
            (17, 2),
            (18, 3),
            (19, 4),
            (20, 6),
            (21, 8),
            (22, 10),
            (23, 13),
            (24, 4),
            (25, 5),
            (26, 6),
            (27, 7),
            (28, 8),
            (29, 9),
            (30, 11),
            (31, 13),
        ];
        for sel in [0, 4, 14] {
            assert!(ISO_BIG_VALUE_TABLES[sel].is_none(), "table {sel}");
            assert!(big_value_codes(sel).is_none());
        }
        assert!(big_value_codes(32).is_none());
        for &(t, codes, n) in &B7 {
            let e = ISO_BIG_VALUE_TABLES[t].unwrap();
            assert_eq!(usize::from(e.ylen), n, "table {t}");
            assert_eq!(big_value_codes(t).unwrap(), codes);
            if t < 16 {
                assert_eq!(e.linbits, 0, "table {t}");
            }
        }
        for (sel, lin) in SPEC_LINBITS {
            let e = ISO_BIG_VALUE_TABLES[sel].unwrap();
            let base = if sel < 24 { 16 } else { 24 };
            assert_eq!(e.linbits, lin, "table {sel}");
            assert_eq!(e.ylen, 16);
            assert_eq!(
                e.tree,
                ISO_BIG_VALUE_TABLES[base].unwrap().tree,
                "table {sel}"
            );
            assert_eq!(
                big_value_codes(sel).unwrap(),
                big_value_codes(base).unwrap()
            );
        }
    }

    #[test]
    fn b7_trees_match_linear_reference_on_random_bits() {
        // Tree decoder vs the slow linear search over the source array (D-0006), every
        // table, dense and sparse random bits (sparse streams reach the long codes).
        use crate::bitio::BitReader;
        use crate::huffman::decode_linear;
        use crate::huffman::tests::Rng;
        let mut rng = Rng(0x5eed_b7b7_0d03_b0b0);
        for &(t, codes, _) in &B7 {
            let tree = ISO_BIG_VALUE_TABLES[t].unwrap().tree;
            for round in 0..40 {
                let mut d = rng.bytes(64);
                if round % 2 == 0 {
                    for b in &mut d {
                        *b &= (rng.next() >> 40) as u8;
                    }
                }
                let mut a = BitReader::new(&d);
                let mut b = BitReader::new(&d);
                loop {
                    let x = tree.decode(&mut a);
                    let y = decode_linear(codes, &mut b);
                    assert_eq!(x, y, "table {t}");
                    if x.is_err() {
                        break;
                    }
                    assert_eq!(a.position(), b.position());
                }
            }
        }
    }

    #[test]
    fn b7_every_codeword_decodes_to_its_index() {
        // Write each codeword MSB first and decode it with the static tree.
        use crate::bitio::BitReader;
        for &(t, codes, _) in &B7 {
            let tree = ISO_BIG_VALUE_TABLES[t].unwrap().tree;
            for (i, &(hlen, hcod)) in codes.iter().enumerate() {
                let v = hcod << (32 - u32::from(hlen));
                let d = v.to_be_bytes();
                let mut r = BitReader::new(&d);
                assert_eq!(tree.decode(&mut r), Ok(i as u16), "table {t} entry {i}");
                assert_eq!(r.position(), usize::from(hlen));
            }
        }
    }

    /// Design 03 §9.2 ①: stereo constants.
    #[test]
    fn stereo_constants() {
        assert_eq!(INV_SQRT2, 0.707_106_77_f32);
        let h = f64::from(INV_SQRT2) * f64::from(INV_SQRT2);
        // Half an f32 ulp of 1/√2 around 0.5 after squaring: |h − 0.5| ≤ 2^-24.
        assert!((h - 0.5).abs() <= 1.0 / 16_777_216.0);
        for p in 0..7 {
            assert_eq!(IS_KL[p].to_bits(), IS_KR[6 - p].to_bits(), "p = {p}");
            let s = IS_KL[p] + IS_KR[p];
            assert!(
                (s.to_bits() as i64 - 1.0f32.to_bits() as i64).abs() <= 1,
                "p = {p}: kL + kR = {s}"
            );
        }
        // k_L/k_R = tan(p·15°), closed forms with √3 only (design 03 §6.2).
        // √3 as the correctly rounded f64 literal (no libm in no_std tests).
        let r3 = 1.732_050_807_568_877_2_f64;
        assert!((r3 * r3 - 3.0).abs() <= 4.0 * f64::EPSILON);
        let tan = [0.0, 2.0 - r3, 1.0 / r3, 1.0, r3, 2.0 + r3];
        for p in 1..6 {
            let ratio = f64::from(IS_KL[p]) / f64::from(IS_KR[p]);
            assert!((ratio / tan[p] - 1.0).abs() <= 1.0 / 4_194_304.0, "p = {p}");
        }
        assert_eq!(
            (IS_KL[0], IS_KR[0], IS_KL[6], IS_KR[6]),
            (0.0, 1.0, 1.0, 0.0)
        );
        assert_eq!(IS_KL[3], 0.5);
        // Closed forms of k_L(1), k_L(2).
        assert_eq!(IS_KL[1], ((3.0 - r3) / 6.0) as f32);
        assert_eq!(IS_KL[2], ((r3 - 1.0) / 2.0) as f32);
    }

    #[test]
    fn pretab_b6() {
        assert_eq!(PRETAB.iter().map(|&p| u32::from(p)).sum::<u32>(), 19);
        assert_eq!(&PRETAB[11..21], &[1, 1, 1, 1, 2, 2, 3, 3, 3, 2]);
        assert!(PRETAB[..11].iter().all(|&p| p == 0) && PRETAB[21] == 0);
    }
}
