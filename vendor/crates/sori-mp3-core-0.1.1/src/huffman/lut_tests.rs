//! D-14: the lookup-table decoder ([`HuffLut`]) against the tree walk and the linear
//! reference — same symbols, same bits consumed, same errors at the same place.

use alloc::vec;
use alloc::vec::Vec;

use super::tests::{Rng, DEEP_CODES, FLAT16_CODES, TABLE1_CODES};
use super::*;
use crate::tables::{
    big_value_codes, count1_decoder, lut_table_bytes, COUNT1_A, COUNT1_A_CODES, COUNT1_B,
    COUNT1_B_CODES, ISO_BIG_VALUE_TABLES, LINBITS, YLEN,
};

/// "1" and "01": everything starting "00" matches nothing (dead after 2 bits).
const GAP2_CODES: [(u8, u32); 2] = [(1, 1), (2, 1)];
/// Both codewords start with 1: a leading 0 is dead after 1 bit.
const ONE_SIDED_CODES: [(u8, u32); 2] = [(2, 0b10), (2, 0b11)];
/// [`DEEP_CODES`] without "000001" (dead after 6 bits) and without the 19-zero codeword
/// (dead after 19 bits, in a second-level table).
const DEEP_GAPS_CODES: [(u8, u32); 18] = {
    let mut t = [(0u8, 0u32); 18];
    let mut i = 0;
    let mut n = 0;
    while i < 19 {
        if i != 5 {
            t[n] = DEEP_CODES[i];
            n += 1;
        }
        i += 1;
    }
    t
};

/// Lookup-table decoders of one code for several first-level widths.
macro_rules! luts {
    ($codes:expr; $($k:literal),+) => {
        vec![$({
            static L: HuffLut<{ lut_len(&$codes, $k) }> = HuffLut::build(&$codes, $k);
            L.const_ref()
        }),+]
    };
}

/// Tree decoder of `codes` (leaked: test only).
fn tree(codes: &'static [(u8, u32)]) -> HuffTreeRef<'static> {
    let t: &'static HuffTree<512> =
        alloc::boxed::Box::leak(alloc::boxed::Box::new(HuffTree::try_build(codes).unwrap()));
    t.as_ref()
}

/// Decode `data` to the first error with both decoders: results and reader positions must
/// agree after every call, the failing one included. For a complete code the linear
/// reference must agree too (on an incomplete code it reads on where the tree walk has
/// already found a dead end, so it is not compared there).
fn same_decodes(
    a: HuffTreeRef<'_>,
    b: HuffTreeRef<'_>,
    codes: &[(u8, u32)],
    data: &[u8],
    what: &str,
) {
    let mut ra = BitReader::new(data);
    let mut rb = BitReader::new(data);
    let mut rl = BitReader::new(data);
    loop {
        let x = a.decode(&mut ra);
        let y = b.decode(&mut rb);
        assert_eq!(x, y, "{what}: at bit {}", rl.position());
        assert_eq!(ra.position(), rb.position(), "{what}: position after {x:?}");
        let complete = check_code_table(codes, codes.len()).is_ok();
        if complete {
            assert_eq!(decode_linear(codes, &mut rl), x, "{what}: linear reference");
        }
        if x.is_err() {
            break;
        }
        if complete {
            assert_eq!(rl.position(), ra.position(), "{what}: linear position");
        }
    }
}

/// Random streams of several densities and every length from 0 to `max_len` bytes.
fn streams(rng: &mut Rng, max_len: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for len in 0..=max_len {
        for kind in 0..4 {
            let mut d = rng.bytes(len);
            for b in &mut d {
                let m = (rng.next() >> 40) as u8;
                match kind {
                    1 => *b &= m,            // sparse: long runs of zeros
                    2 => *b |= m,            // dense: long runs of ones
                    3 => *b &= m & (m >> 3), // very sparse
                    _ => {}
                }
            }
            out.push(d);
        }
    }
    out.push(vec![0; 16]);
    out.push(vec![0xFF; 16]);
    out
}

#[test]
fn every_width_matches_the_tree_on_test_tables() {
    let sets: Vec<(&str, &'static [(u8, u32)], Vec<HuffTreeRef<'static>>)> = vec![
        (
            "A",
            &COUNT1_A_CODES,
            luts!(COUNT1_A_CODES; 1, 2, 3, 4, 5, 6, 7, 8, 9, 10),
        ),
        (
            "B",
            &COUNT1_B_CODES,
            luts!(COUNT1_B_CODES; 1, 2, 3, 4, 5, 6, 7, 8, 9, 10),
        ),
        ("1", &TABLE1_CODES, luts!(TABLE1_CODES; 1, 2, 3, 4, 8, 10)),
        (
            "flat16",
            &FLAT16_CODES,
            luts!(FLAT16_CODES; 1, 2, 3, 4, 5, 6, 7, 8, 9, 10),
        ),
        ("deep", &DEEP_CODES, luts!(DEEP_CODES; 1, 6, 7, 8, 9, 10)),
        ("gap2", &GAP2_CODES, luts!(GAP2_CODES; 1, 2, 8)),
        (
            "one-sided",
            &ONE_SIDED_CODES,
            luts!(ONE_SIDED_CODES; 1, 2, 8),
        ),
        (
            "deep-gaps",
            &DEEP_GAPS_CODES,
            luts!(DEEP_GAPS_CODES; 1, 6, 7, 8, 9, 10),
        ),
    ];
    let mut rng = Rng(0x0D14_0D14_0D14_0D14);
    let data = streams(&mut rng, 24);
    for (name, codes, luts) in &sets {
        let t = tree(codes);
        for (i, lut) in luts.iter().enumerate() {
            for d in &data {
                same_decodes(t, *lut, codes, d, &alloc::format!("{name} lut #{i}"));
            }
        }
    }
}

#[test]
fn dead_ends_report_no_match_where_the_tree_does() {
    let luts = luts!(DEEP_GAPS_CODES; 8);
    let lut = luts[0];
    // "000001…": the tree gives up at the 6th bit.
    let mut r = BitReader::new(&[0b0000_0100, 0xFF, 0xFF]);
    assert_eq!(lut.decode(&mut r), Err(HuffError::NoMatch));
    assert_eq!(r.position(), 6);
    // 19 zeros: dead at the 19th bit (second-level table).
    let mut r = BitReader::new(&[0, 0, 0, 0xFF]);
    assert_eq!(lut.decode(&mut r), Err(HuffError::NoMatch));
    assert_eq!(r.position(), 19);
    // Only 16 zeros left: the data ends before the tree can tell.
    let mut r = BitReader::new(&[0, 0]);
    assert_eq!(lut.decode(&mut r), Err(HuffError::EndOfData));
    assert_eq!(r.position(), 16);
    // Dead after 1 bit even with nothing else to read.
    let one = luts!(ONE_SIDED_CODES; 8)[0];
    let mut r = BitReader::new(&[0b0111_1111]);
    assert_eq!(one.decode(&mut r), Err(HuffError::NoMatch));
    assert_eq!(r.position(), 1);
    let mut r = BitReader::new(&[]);
    assert_eq!(one.decode(&mut r), Err(HuffError::EndOfData));
    assert_eq!(r.position(), 0);
}

#[test]
fn build_errors() {
    assert_eq!(HuffLut::<8>::try_build(&[], 8), Err(TreeError::Empty));
    assert_eq!(
        HuffLut::<8>::try_build(&TABLE1_CODES, 0),
        Err(TreeError::Capacity)
    );
    assert_eq!(
        HuffLut::<8>::try_build(&TABLE1_CODES, LUT_MAX_ROOT_BITS + 1),
        Err(TreeError::Capacity)
    );
    // Wrong N (table 1 needs 2^3 entries).
    assert_eq!(
        HuffLut::<9>::try_build(&TABLE1_CODES, 8),
        Err(TreeError::Capacity)
    );
    assert!(HuffLut::<8>::try_build(&TABLE1_CODES, 8).is_ok());
    let mut t = TABLE1_CODES;
    t[3] = (2, 0b01); // duplicate of entry 2
    assert_eq!(
        HuffLut::<8>::try_build(&t, 8),
        Err(TreeError::NotPrefixFree { index: 3 })
    );
    t[3] = (3, 0b011); // entry 2 ("01") is its prefix
    assert_eq!(
        HuffLut::<8>::try_build(&t, 8),
        Err(TreeError::NotPrefixFree { index: 3 })
    );
    t[3] = (0, 0);
    assert_eq!(
        HuffLut::<8>::try_build(&t, 8),
        Err(TreeError::BadCode { index: 3 })
    );
    t[3] = (3, 0b1000);
    assert_eq!(
        HuffLut::<8>::try_build(&t, 8),
        Err(TreeError::BadCode { index: 3 })
    );
    // A long codeword below a short one: prefix conflict across the two levels.
    let cross: [(u8, u32); 2] = [(2, 0b00), (12, 0b0000_0000_0001)];
    assert_eq!(
        HuffLut::<{ 256 + 16 }>::try_build(&cross, 8),
        Err(TreeError::NotPrefixFree { index: 0 })
    );
}

#[test]
fn layout_of_the_iso_tables() {
    // First level 8 bits (or the longest codeword); design 02 §7.5 table.
    assert_eq!(LUT_ROOT_BITS, 8);
    let want: [(usize, usize); 15] = [
        (1, 8),
        (2, 64),
        (3, 64),
        (5, 256),
        (6, 128),
        (7, 268),
        (8, 274),
        (9, 260),
        (10, 306),
        (11, 286),
        (12, 272),
        (13, 2514),
        (15, 534),
        (16, 1058),
        (24, 470),
    ];
    let mut entries =
        lut_len(&COUNT1_A_CODES, LUT_ROOT_BITS) + lut_len(&COUNT1_B_CODES, LUT_ROOT_BITS);
    assert_eq!(entries, 64 + 16);
    for (sel, n) in want {
        let codes = big_value_codes(sel).unwrap();
        assert_eq!(lut_len(codes, LUT_ROOT_BITS), n, "table {sel}");
        entries += n;
    }
    assert_eq!(lut_table_bytes(), 2 * entries);
    assert_eq!(lut_table_bytes(), 13_684);
}

/// All 2^19 windows of every ISO table: the table lookup finds the codeword the tree finds,
/// with the same length; and every 1- and 2-byte buffer ends the same way.
#[test]
fn iso_tables_exhaustive() {
    let mut cases: Vec<(
        alloc::string::String,
        &'static [(u8, u32)],
        HuffTreeRef<'static>,
    )> = vec![
        ("A".into(), &COUNT1_A_CODES, count1_decoder(false)),
        ("B".into(), &COUNT1_B_CODES, count1_decoder(true)),
    ];
    for sel in [1usize, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 24] {
        let t = ISO_BIG_VALUE_TABLES[sel].unwrap();
        cases.push((
            alloc::format!("{sel}"),
            big_value_codes(sel).unwrap(),
            t.tree,
        ));
    }
    for (name, codes, lut) in cases {
        assert!(lut.lut.is_some(), "table {name} is not a lookup table");
        let t = tree(codes);
        for w in 0u32..(1 << 19) {
            let d = (w << 5).to_be_bytes(); // 19 bits, then 5 zero bits
            let mut ra = BitReader::new(&d[1..]);
            let mut rb = BitReader::new(&d[1..]);
            let x = t.decode(&mut ra);
            assert_eq!(lut.decode(&mut rb), x, "table {name} window {w:#x}");
            assert_eq!(ra.position(), rb.position(), "table {name} window {w:#x}");
            assert!(x.is_ok(), "ISO codes are complete");
        }
        for w in 0u32..(1 << 16) {
            let d = [(w >> 8) as u8, w as u8];
            for n in 0..=2 {
                let mut ra = BitReader::new(&d[..n]);
                let mut rb = BitReader::new(&d[..n]);
                loop {
                    let x = t.decode(&mut ra);
                    assert_eq!(lut.decode(&mut rb), x, "table {name} {n} bytes {w:#x}");
                    assert_eq!(
                        ra.position(),
                        rb.position(),
                        "table {name} {n} bytes {w:#x}"
                    );
                    if x.is_err() {
                        break;
                    }
                }
            }
        }
    }
}

/// `decode_pair` (codeword, linbits, signs) for every `table_select`: the lookup path
/// against the tree path, to the first error, positions included.
#[test]
fn pairs_match_the_tree_for_every_table_select() {
    let mut rng = Rng(0x7AB1_E5E1_EC70_0001);
    let data = streams(&mut rng, 40);
    for sel in 1usize..32 {
        let Some(lut_table) = ISO_BIG_VALUE_TABLES[sel] else {
            continue;
        };
        let tree_table = BigValueTable {
            tree: tree(big_value_codes(sel).unwrap()),
            ylen: YLEN[sel],
            linbits: LINBITS[sel],
        };
        assert_eq!(
            (lut_table.ylen, lut_table.linbits),
            (YLEN[sel], LINBITS[sel])
        );
        let mut pairs = 0usize;
        for d in &data {
            let mut ra = BitReader::new(d);
            let mut rb = BitReader::new(d);
            loop {
                let x = decode_pair(&mut ra, &tree_table);
                let y = decode_pair(&mut rb, &lut_table);
                assert_eq!(x, y, "table {sel}");
                if x.is_err() {
                    // After an error the position is unspecified for callers, but the two
                    // paths still agree whenever the error comes from the codeword itself.
                    break;
                }
                assert_eq!(ra.position(), rb.position(), "table {sel}");
                pairs += 1;
            }
        }
        assert!(pairs > 500, "table {sel}: only {pairs} pairs");
    }
}

#[test]
fn quads_match_the_tree() {
    let mut rng = Rng(0xC0DE_C0DE_0000_0001);
    let data = streams(&mut rng, 24);
    for (tree, lut) in [
        (COUNT1_A.as_ref(), count1_decoder(false)),
        (COUNT1_B.as_ref(), count1_decoder(true)),
    ] {
        let mut quads = 0usize;
        for d in &data {
            let mut ra = BitReader::new(d);
            let mut rb = BitReader::new(d);
            loop {
                let x = decode_quad(&mut ra, tree);
                let y = decode_quad(&mut rb, lut);
                assert_eq!(x, y);
                assert_eq!(ra.position(), rb.position());
                if x.is_err() {
                    break;
                }
                quads += 1;
            }
        }
        assert!(quads > 1000);
    }
}

#[test]
fn peek_padded_reads_zeros_past_the_end() {
    let d = [0b1010_0101, 0xFF, 0x00, 0x81];
    let mut r = BitReader::new(&d);
    assert_eq!(r.peek_padded(0), 0);
    assert_eq!(r.peek_padded(8), 0b1010_0101);
    assert_eq!(r.peek_padded(25), 0b1_0100_1011_1111_1110_0000_0001);
    assert_eq!(r.peek_padded(32), r.peek_padded(25)); // capped
    r.skip(7).unwrap();
    assert_eq!(r.peek_padded(25), 0b1_1111_1111_0000_0000_1000_0001);
    r.skip(17).unwrap(); // at bit 24: 8 bits left
    assert_eq!(r.peek_padded(8), 0x81);
    assert_eq!(r.peek_padded(12), 0x810);
    assert_eq!(r.peek_padded(25), 0x81 << 17);
    r.skip(8).unwrap();
    assert_eq!(r.peek_padded(25), 0);
    // Agrees with `peek` wherever `peek` can answer.
    let mut rng = Rng(0x5EED_5EED_5EED_5EED);
    let d = rng.bytes(9);
    for pos in 0..=72 {
        let mut r = BitReader::new(&d);
        r.skip(pos).unwrap();
        for n in 0..=25u32 {
            if let Some(v) = r.peek(n) {
                assert_eq!(r.peek_padded(n), v, "pos {pos} n {n}");
            }
        }
    }
}
