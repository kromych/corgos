//! Layer III Huffman decoding engine (task D-03, `docs/design/02-scalefactor-huffman.md`
//! §5–7).
//!
//! The source of truth for every code table is its `(hlen, hcod)` array in the order of
//! 11172-3 Table B.7 (index `x·ylen + y`, x outer). [`HuffTree::try_build`] turns such an array
//! into a binary decoding tree at compile time (design 02 §7.3 option (b)): no build script,
//! no runtime initialisation, deterministic (D-0012). [`check_code_table`] runs the table
//! checks of design 02 §7.4 (1–4) on any array, so the big-values tables transcribed by
//! S-02b go through exactly the same checks in D-03b.
//!
//! This module also holds the per-codeword steps shared by the decoder loops:
//! [`decode_pair`] (big values: `hcod`, `linbitsx`, `signx`, `linbitsy`, `signy`, §2.4.1.7
//! p.18) and [`decode_quad`] (count1), and [`region_bounds`] (§2.4.2.7 p.27), which the
//! encoder will share.
//!
//! With the `huffman-lut` feature (default, task D-14, design 02 §7.5) the decoder does not
//! walk the tree: [`HuffLut`] is a two-level lookup table generated from the same
//! `(hlen, hcod)` array, also at compile time. It looks at [`LUT_ROOT_BITS`] bits at once;
//! codewords longer than that continue in a second table. A [`HuffTreeRef`] made from a
//! [`HuffLut`] decodes through the table and gives the same symbols, consumes the same bits
//! and reports the same errors as the tree.
//!
//! The slow reference decoder [`decode_linear`] (linear search over the source array,
//! D-0006) is compiled for tests and the `reference` feature only (D-0013).

use core::fmt;

use crate::bitio::BitReader;
use crate::sideinfo::{BlockType, GranuleChannel};
use crate::tables::{SFB_LONG, SFB_SHORT, SFB_TABLES};

/// Longest Huffman codeword in Table B.7 (`hcod` field width "0..19", §2.4.1.7 p.18).
pub const MAX_HLEN: u8 = 19;

/// Largest quantised magnitude accepted: `15 + 2^13 − 1 = 8206`, the largest value the ISO
/// tables can code (linbits ≤ 13). D-0044 replaces the "constrained to 8191" rule of
/// §2.4.2.7 (p.25) because real encoders (libmp3lame) write 8192..=8206. With the ISO tables
/// the check below can never fire; it guards hand-made tables with `linbits > 13`.
pub const MAX_QUANT: i16 = 8206;

/// Child marker for leaves in a [`HuffTree`] node; the low 15 bits hold the table index.
const LEAF: u16 = 0x8000;

/// Errors from [`HuffTree::try_build`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeError {
    /// No codes.
    Empty,
    /// Entry `index` has `hlen` outside `1..=19` or `hcod ≥ 2^hlen`.
    BadCode {
        /// Index of the entry in the source array.
        index: usize,
    },
    /// Entry `index` is a prefix of, or has as prefix, an earlier entry (or duplicates it).
    NotPrefixFree {
        /// Index of the entry in the source array.
        index: usize,
    },
    /// The tree needs more internal nodes than the capacity `N` (or > 32767 entries).
    Capacity,
}

/// A binary decoding tree with capacity for `N` internal nodes. A complete prefix code with
/// `L` codewords needs exactly `L − 1` internal nodes.
///
/// Each node is `[child for bit 0, child for bit 1]`; a child is `0` (no codeword — only
/// possible for incomplete codes, since node 0 is the root and never a child), an internal
/// node index, or `0x8000 | index` for a leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HuffTree<const N: usize> {
    nodes: [[u16; 2]; N],
    used: usize,
}

impl<const N: usize> HuffTree<N> {
    /// Build the decoding tree of a `(hlen, hcod)` array. `const`, so tables are built at
    /// compile time.
    ///
    /// # Errors
    /// [`TreeError`] when an entry is malformed, the code is not prefix free, or `N` is too
    /// small. (Completeness — Kraft sum 1 — is checked separately by [`check_code_table`].)
    #[allow(clippy::cast_possible_truncation)] // indices are bounded by N / 0x8000 checks
    pub const fn try_build(codes: &[(u8, u32)]) -> Result<Self, TreeError> {
        if codes.is_empty() {
            return Err(TreeError::Empty);
        }
        if N == 0 || N > LEAF as usize || codes.len() > LEAF as usize {
            return Err(TreeError::Capacity);
        }
        let mut nodes = [[0u16; 2]; N];
        let mut used = 1usize; // the root
        let mut i = 0;
        while i < codes.len() {
            let (hlen, hcod) = codes[i];
            if hlen == 0 || hlen > MAX_HLEN || (hcod >> hlen) != 0 {
                return Err(TreeError::BadCode { index: i });
            }
            let mut node = 0usize;
            let mut b = hlen as u32;
            while b > 1 {
                b -= 1;
                let bit = ((hcod >> b) & 1) as usize;
                let c = nodes[node][bit];
                if c == 0 {
                    if used >= N {
                        return Err(TreeError::Capacity);
                    }
                    nodes[node][bit] = used as u16;
                    node = used;
                    used += 1;
                } else if c & LEAF != 0 {
                    return Err(TreeError::NotPrefixFree { index: i });
                } else {
                    node = c as usize;
                }
            }
            let bit = (hcod & 1) as usize;
            if nodes[node][bit] != 0 {
                return Err(TreeError::NotPrefixFree { index: i });
            }
            nodes[node][bit] = LEAF | i as u16;
            i += 1;
        }
        Ok(Self { nodes, used })
    }

    /// [`HuffTree::try_build`] for `const`/`static` items: an invalid table is a compile
    /// error there. Never called at run time inside the crate.
    pub(crate) const fn build(codes: &[(u8, u32)]) -> Self {
        match Self::try_build(codes) {
            Ok(t) => t,
            Err(_) => panic!("invalid Huffman code table"),
        }
    }

    /// Internal nodes in use.
    pub const fn node_count(&self) -> usize {
        self.used
    }

    /// Borrowed view over all `N` nodes, usable in `const`/`static` items (the unused tail,
    /// if any, is all zero and never reached).
    pub const fn const_ref(&self) -> HuffTreeRef<'_> {
        HuffTreeRef {
            nodes: &self.nodes,
            #[cfg(feature = "huffman-lut")]
            lut: None,
        }
    }

    /// Borrowed view used by the decoder.
    pub fn as_ref(&self) -> HuffTreeRef<'_> {
        HuffTreeRef {
            nodes: self.nodes.get(..self.used).unwrap_or(&self.nodes),
            #[cfg(feature = "huffman-lut")]
            lut: None,
        }
    }
}

/// Bits the first level of a [`HuffLut`] looks at for the ISO tables (design 02 §7.5:
/// 8 gives the smallest tables, 13.7 KB for all 17, and resolves all but the rarest
/// codewords in one lookup).
#[cfg(feature = "huffman-lut")]
pub const LUT_ROOT_BITS: u8 = 8;

/// Largest first-level width [`HuffLut`] can be built with.
#[cfg(feature = "huffman-lut")]
pub const LUT_MAX_ROOT_BITS: u8 = 10;

/// Largest second-level width (limits the entry format: tags 20..=31).
#[cfg(feature = "huffman-lut")]
const LUT_MAX_SUB_BITS: u8 = 12;

/// Entry layout of a [`HuffLut`]: `tag << 11 | payload`.
/// - tag `1..=19`: a codeword of that length; payload = its index in the source array.
/// - tag `20..=31`: continue in a second-level table of `tag − 19` bits; payload = which
///   table of that size (see [`HuffLut`]).
/// - tag `0`: no codeword starts with these bits; payload = how many bits the tree walk
///   reads before it finds that out (`1..=19`).
#[cfg(feature = "huffman-lut")]
const LUT_PAYLOAD_BITS: u32 = 11;
#[cfg(feature = "huffman-lut")]
const LUT_PAYLOAD_MASK: u16 = (1 << LUT_PAYLOAD_BITS) - 1;

/// Layout of a lookup table for one code: first-level width, second-level width per
/// first-level slot, and where the second-level tables of each width start.
#[cfg(feature = "huffman-lut")]
struct LutPlan {
    root_bits: u32,
    /// Second-level bits needed below each first-level slot (0: none).
    need: [u8; 1 << LUT_MAX_ROOT_BITS],
    /// `base[b]`: index of the first second-level table of `b` bits.
    base: [u16; LUT_MAX_SUB_BITS as usize + 1],
    /// Total entries.
    len: usize,
}

#[cfg(feature = "huffman-lut")]
#[allow(clippy::cast_possible_truncation)] // widths ≤ 19, lengths checked against u16
const fn lut_plan(codes: &[(u8, u32)], root_bits: u8) -> Result<LutPlan, TreeError> {
    if codes.is_empty() {
        return Err(TreeError::Empty);
    }
    if root_bits == 0 || root_bits > LUT_MAX_ROOT_BITS || codes.len() > LUT_PAYLOAD_MASK as usize {
        return Err(TreeError::Capacity);
    }
    let mut maxlen = 0u32;
    let mut i = 0;
    while i < codes.len() {
        let (hlen, hcod) = codes[i];
        if hlen == 0 || hlen > MAX_HLEN || (hcod >> hlen) != 0 {
            return Err(TreeError::BadCode { index: i });
        }
        if hlen as u32 > maxlen {
            maxlen = hlen as u32;
        }
        i += 1;
    }
    // No wider than the longest codeword; wide enough that the rest fits the second level.
    let mut rb = if (root_bits as u32) < maxlen {
        root_bits as u32
    } else {
        maxlen
    };
    if maxlen - rb > LUT_MAX_SUB_BITS as u32 {
        rb = maxlen - LUT_MAX_SUB_BITS as u32;
    }
    if rb > LUT_MAX_ROOT_BITS as u32 {
        return Err(TreeError::Capacity);
    }
    let mut need = [0u8; 1 << LUT_MAX_ROOT_BITS];
    let mut i = 0;
    while i < codes.len() {
        let (hlen, hcod) = codes[i];
        let hlen = hlen as u32;
        if hlen > rb {
            let slot = (hcod >> (hlen - rb)) as usize;
            if (hlen - rb) as u8 > need[slot] {
                need[slot] = (hlen - rb) as u8;
            }
        }
        i += 1;
    }
    // Second-level tables grouped by size, smallest first.
    let mut count = [0usize; LUT_MAX_SUB_BITS as usize + 1];
    let mut slot = 0;
    while slot < (1usize << rb) {
        count[need[slot] as usize] += 1;
        slot += 1;
    }
    let mut base = [0u16; LUT_MAX_SUB_BITS as usize + 1];
    let mut len = 1usize << rb;
    let mut b = 1;
    while b <= LUT_MAX_SUB_BITS as usize {
        if len > u16::MAX as usize || count[b] > LUT_PAYLOAD_MASK as usize + 1 {
            return Err(TreeError::Capacity);
        }
        base[b] = len as u16;
        len += count[b] << b;
        b += 1;
    }
    if len > u16::MAX as usize + 1 {
        return Err(TreeError::Capacity);
    }
    Ok(LutPlan {
        root_bits: rb,
        need,
        base,
        len,
    })
}

/// Number of entries of the [`HuffLut`] of `codes` with a first level of `root_bits` bits:
/// the `N` to declare it with. `const`, for `static L: HuffLut<{ lut_len(&CODES, K) }>`.
///
/// # Panics
/// At compile time (in a `const` context) when the table cannot be laid out; see
/// [`HuffLut::try_build`].
#[cfg(feature = "huffman-lut")]
pub const fn lut_len(codes: &[(u8, u32)], root_bits: u8) -> usize {
    match lut_plan(codes, root_bits) {
        Ok(p) => p.len,
        Err(_) => panic!("invalid Huffman code table"),
    }
}

/// Bits a tree walk over `codes` reads before it finds that no codeword starts with the
/// `bits`-bit pattern `pat`: one more than the longest common prefix with any codeword.
#[cfg(feature = "huffman-lut")]
#[allow(clippy::cast_possible_truncation)] // the result is at most 19
const fn dead_depth(codes: &[(u8, u32)], pat: u32, bits: u32) -> u16 {
    let mut best = 0u32;
    let mut i = 0;
    while i < codes.len() {
        let (hlen, hcod) = codes[i];
        let hlen = hlen as u32;
        let n = if hlen < bits { hlen } else { bits };
        let mut l = 0;
        while l < n && (hcod >> (hlen - 1 - l)) & 1 == (pat >> (bits - 1 - l)) & 1 {
            l += 1;
        }
        if l > best {
            best = l;
        }
        i += 1;
    }
    // `best < bits ≤ 19` for a slot no codeword covers.
    (best + 1) as u16
}

/// A two-level lookup table for one prefix code with `N` entries
/// (`N =` [`lut_len`]`(codes, root_bits)`), built at compile time from the same
/// `(hlen, hcod)` array as [`HuffTree`] (design 02 §7.5).
///
/// The first `2^r` entries are indexed by the next `r` bits of the stream (`r` = the
/// requested first-level width, or the longest codeword if that is shorter). An entry is
/// either a codeword of at most `r` bits (its length and its index in the source array),
/// or a pointer to a second-level table indexed by the following `b` bits, where `r + b`
/// is the longest codeword starting with those `r` bits. Second-level tables of the same
/// size are stored together, so a pointer is just "table number `j` of size `2^b`".
/// Slots that no codeword covers (incomplete codes only — the ISO tables have none)
/// record how many bits the tree walk would have read before giving up, so the errors
/// and the bits consumed are the same as with the tree.
#[cfg(feature = "huffman-lut")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HuffLut<const N: usize> {
    entries: [u16; N],
    base: [u16; LUT_MAX_SUB_BITS as usize + 1],
    root_bits: u8,
}

#[cfg(feature = "huffman-lut")]
impl<const N: usize> HuffLut<N> {
    /// Build the lookup table of a `(hlen, hcod)` array with a first level of `root_bits`
    /// bits (`1..=`[`LUT_MAX_ROOT_BITS`]). `const`, so tables are built at compile time.
    ///
    /// # Errors
    /// [`TreeError`] when an entry is malformed, the code is not prefix free, `N` differs
    /// from [`lut_len`], more than 2047 codewords, or a codeword is more than 12 bits
    /// longer than the widest first level allowed.
    #[allow(clippy::cast_possible_truncation)] // indices checked against the entry format
    pub const fn try_build(codes: &[(u8, u32)], root_bits: u8) -> Result<Self, TreeError> {
        let plan = match lut_plan(codes, root_bits) {
            Ok(p) => p,
            Err(e) => return Err(e),
        };
        if plan.len != N {
            return Err(TreeError::Capacity);
        }
        let rb = plan.root_bits;
        let mut entries = [0u16; N];
        // Number each second-level table within its size group, in first-level order.
        let mut next = [0u16; LUT_MAX_SUB_BITS as usize + 1];
        let mut ordinal = [0u16; 1 << LUT_MAX_ROOT_BITS];
        let mut slot = 0;
        while slot < (1usize << rb) {
            let b = plan.need[slot] as usize;
            if b > 0 {
                ordinal[slot] = next[b];
                entries[slot] = ((19 + b as u16) << LUT_PAYLOAD_BITS) | next[b];
                next[b] += 1;
            }
            slot += 1;
        }
        let mut i = 0;
        while i < codes.len() {
            let (hlen, hcod) = codes[i];
            let hlen = hlen as u32;
            let leaf = ((hlen as u16) << LUT_PAYLOAD_BITS) | i as u16;
            // First entry and number of entries this codeword fills.
            let (first, span) = if hlen <= rb {
                ((hcod << (rb - hlen)) as usize, 1usize << (rb - hlen))
            } else {
                let rest = hlen - rb;
                let slot = (hcod >> rest) as usize;
                let b = plan.need[slot] as u32;
                let table = plan.base[b as usize] as usize + ((ordinal[slot] as usize) << b);
                let low = (hcod & ((1 << rest) - 1)) << (b - rest);
                (table + low as usize, 1usize << (b - rest))
            };
            let mut j = 0;
            while j < span {
                // Occupied by another codeword, or (first level) by a pointer: one of the
                // two codes is a prefix of the other.
                if entries[first + j] != 0 {
                    return Err(TreeError::NotPrefixFree { index: i });
                }
                entries[first + j] = leaf;
                j += 1;
            }
            i += 1;
        }
        // What is still empty is covered by no codeword (incomplete code).
        let mut slot = 0;
        while slot < (1usize << rb) {
            if entries[slot] == 0 {
                entries[slot] = dead_depth(codes, slot as u32, rb);
            }
            let b = plan.need[slot] as u32;
            if b > 0 {
                let table = plan.base[b as usize] as usize + ((ordinal[slot] as usize) << b);
                let mut j = 0;
                while j < (1usize << b) {
                    if entries[table + j] == 0 {
                        let pat = ((slot as u32) << b) | j as u32;
                        entries[table + j] = dead_depth(codes, pat, rb + b);
                    }
                    j += 1;
                }
            }
            slot += 1;
        }
        Ok(Self {
            entries,
            base: plan.base,
            root_bits: rb as u8,
        })
    }

    /// [`HuffLut::try_build`] for `const`/`static` items: an invalid table is a compile
    /// error there. Never called at run time inside the crate.
    pub(crate) const fn build(codes: &[(u8, u32)], root_bits: u8) -> Self {
        match Self::try_build(codes, root_bits) {
            Ok(t) => t,
            Err(_) => panic!("invalid Huffman code table"),
        }
    }

    /// Width of the first level actually used (the requested width, or the longest
    /// codeword if that is shorter).
    pub const fn root_bits(&self) -> u8 {
        self.root_bits
    }

    /// Size of the table data in bytes (`2·N`).
    pub const fn table_bytes(&self) -> usize {
        2 * N
    }

    /// Decoder view of this table, usable in `const`/`static` items:
    /// [`HuffTreeRef::decode`] then looks codewords up here instead of walking a tree.
    pub const fn const_ref(&self) -> HuffTreeRef<'_> {
        HuffTreeRef {
            nodes: &[],
            lut: Some(HuffLutRef {
                entries: &self.entries,
                base: &self.base,
                root_bits: self.root_bits,
            }),
        }
    }
}

/// Borrowed [`HuffLut`].
#[cfg(feature = "huffman-lut")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HuffLutRef<'a> {
    entries: &'a [u16],
    base: &'a [u16; LUT_MAX_SUB_BITS as usize + 1],
    root_bits: u8,
}

#[cfg(feature = "huffman-lut")]
impl HuffLutRef<'_> {
    /// Look up the codeword at the top of `window` (the next 19 bits of the stream,
    /// zero padded): the entry it resolves to after at most two lookups. Returns
    /// `(payload, tag)`: tag `1..=19` = codeword length with its source index as payload;
    /// tag `0` = no codeword, payload = bits the tree walk reads to find out.
    #[inline]
    fn lookup(&self, window: u32) -> (u16, u32) {
        let rb = u32::from(self.root_bits);
        let top = u32::from(MAX_HLEN);
        // An index outside the table cannot happen for a built table; it reads as "no
        // codeword after one bit" instead of panicking.
        let mut e = self
            .entries
            .get((window >> (top - rb)) as usize)
            .copied()
            .unwrap_or(1);
        let mut tag = u32::from(e >> LUT_PAYLOAD_BITS);
        if tag > top {
            let b = tag - top;
            let table = usize::from(self.base.get(b as usize).copied().unwrap_or(0))
                + (usize::from(e & LUT_PAYLOAD_MASK) << b);
            let low = (window >> (top - rb - b)) & ((1 << b) - 1);
            e = self.entries.get(table + low as usize).copied().unwrap_or(1);
            tag = u32::from(e >> LUT_PAYLOAD_BITS);
            if tag > top {
                // Second-level entries are never pointers.
                return (1, 0);
            }
        }
        (e & LUT_PAYLOAD_MASK, tag)
    }

    /// Decode one codeword with at most two lookups. Symbol, bits consumed and errors are
    /// those of the tree walk ([`HuffTreeRef::decode`] without a table).
    #[inline]
    fn decode(&self, r: &mut BitReader<'_>) -> Result<u16, HuffError> {
        let (payload, tag) = self.lookup(r.peek_padded(u32::from(MAX_HLEN)));
        let remaining = r.remaining();
        // `tag == 0`: dead end after `payload` bits; otherwise a codeword of `tag` bits.
        let bits = if tag == 0 {
            usize::from(payload)
        } else {
            tag as usize
        };
        if bits > remaining {
            // The tree walk runs out of data first (the bits past the end were padding).
            let _ = r.skip(remaining);
            return Err(HuffError::EndOfData);
        }
        let _ = r.skip(bits);
        if tag == 0 {
            Err(HuffError::NoMatch)
        } else {
            Ok(payload)
        }
    }
}

/// `(x, y)` of the big-values index `x·ylen + y`. The ISO sizes divide by a constant.
#[cfg(feature = "huffman-lut")]
#[inline]
const fn split_pair(idx: u32, ylen: u32) -> (u32, u32) {
    match ylen {
        2 => (idx >> 1, idx & 1),
        3 => (idx / 3, idx % 3),
        4 => (idx >> 2, idx & 3),
        6 => (idx / 6, idx % 6),
        8 => (idx >> 3, idx & 7),
        16 => (idx >> 4, idx & 15),
        _ => (idx / ylen, idx % ylen),
    }
}

/// [`decode_pair`] through a lookup table when the codeword and both sign bits are in
/// one 25-bit window and no linbits escape is involved — the usual case. `None`: not that
/// case (escape, end of data, no codeword); nothing was consumed and the caller takes the
/// step-by-step path, which also produces the errors.
#[cfg(feature = "huffman-lut")]
#[inline]
fn decode_pair_fast(
    r: &mut BitReader<'_>,
    lut: &HuffLutRef<'_>,
    t: &BigValueTable<'_>,
) -> Option<(i16, i16)> {
    const WINDOW: u32 = 25;
    let window = r.peek_padded(WINDOW);
    let (idx, len) = lut.lookup(window >> (WINDOW - MAX_HLEN as u32));
    if len == 0 {
        return None;
    }
    let (x, y) = split_pair(u32::from(idx), u32::from(t.ylen));
    if t.linbits > 0 && (x == 15 || y == 15) {
        return None;
    }
    // Codeword (≤ 19 bits) and one sign bit per non-zero value: at most 21 bits.
    let mut used = len;
    let mut value = |v: u32| -> i16 {
        // `v ≤ 255` (an 11-bit index split by `ylen ≥ 2` is far below `i16::MAX`).
        let mag = i16::try_from(v).unwrap_or(0);
        if v == 0 {
            return 0;
        }
        let negative = (window >> (WINDOW - 1 - used)) & 1 == 1;
        used += 1;
        if negative {
            -mag
        } else {
            mag
        }
    };
    let x = value(x);
    let y = value(y);
    if x > MAX_QUANT || y > MAX_QUANT {
        return None;
    }
    r.skip(used as usize)?;
    Some((x, y))
}

/// [`decode_quad`] through a lookup table when the codeword and its sign bits are all
/// there. `None`: end of data or no codeword; nothing was consumed (see
/// [`decode_pair_fast`]).
#[cfg(feature = "huffman-lut")]
#[inline]
fn decode_quad_fast(r: &mut BitReader<'_>, lut: &HuffLutRef<'_>) -> Option<[i16; 4]> {
    const WINDOW: u32 = 25;
    let window = r.peek_padded(WINDOW);
    let (q, len) = lut.lookup(window >> (WINDOW - MAX_HLEN as u32));
    if len == 0 || q > 15 {
        return None;
    }
    // Codeword (≤ 19 bits) and at most four sign bits: at most 23 bits.
    let mut used = len;
    let mut out = [0i16; 4];
    for (k, o) in out.iter_mut().enumerate() {
        if (q >> (3 - k)) & 1 != 0 {
            *o = if (window >> (WINDOW - 1 - used)) & 1 == 1 {
                -1
            } else {
                1
            };
            used += 1;
        }
    }
    r.skip(used as usize)?;
    Some(out)
}

/// Errors while decoding one codeword (or pair / quad).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HuffError {
    /// The bit buffer ended inside a codeword, linbits field or sign bit.
    EndOfData,
    /// The bits match no codeword (incomplete table or damaged data).
    NoMatch,
    /// A big value decoded above [`MAX_QUANT`].
    ValueTooLarge,
}

impl fmt::Display for HuffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EndOfData => "bit buffer ended inside a Huffman codeword",
            Self::NoMatch => "bits match no Huffman codeword",
            Self::ValueTooLarge => "quantised value above 8206",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for HuffError {}

/// A borrowed decoder for one code: a decoding tree (see [`HuffTree`]) or, with the
/// `huffman-lut` feature, a lookup table (see [`HuffLut`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HuffTreeRef<'a> {
    nodes: &'a [[u16; 2]],
    /// Lookup table; when present the tree is not used.
    #[cfg(feature = "huffman-lut")]
    lut: Option<HuffLutRef<'a>>,
}

impl HuffTreeRef<'_> {
    /// Decode one codeword and return its index in the source array: by table lookup when
    /// this reference came from a [`HuffLut`], otherwise one bit at a time down the tree.
    /// Both give the same result. On error the reader has consumed the bits the tree walk
    /// looks at: up to and including the bit that matches no codeword
    /// ([`HuffError::NoMatch`]), or all that was left ([`HuffError::EndOfData`]).
    ///
    /// # Errors
    /// [`HuffError::EndOfData`] or [`HuffError::NoMatch`].
    #[inline]
    pub fn decode(&self, r: &mut BitReader<'_>) -> Result<u16, HuffError> {
        #[cfg(feature = "huffman-lut")]
        if let Some(lut) = &self.lut {
            return lut.decode(r);
        }
        let mut node = 0usize;
        for _ in 0..MAX_HLEN {
            let bit = r.read(1).ok_or(HuffError::EndOfData)? as usize;
            let child = self.nodes.get(node).map_or(0, |n| n[bit & 1]);
            if child == 0 {
                return Err(HuffError::NoMatch);
            }
            if child & LEAF != 0 {
                return Ok(child & !LEAF);
            }
            node = usize::from(child);
        }
        Err(HuffError::NoMatch)
    }
}

/// Slow reference decoder (D-0006): read bits one at a time and search the source array for
/// a `(hlen, hcod)` equal to the bits so far. Same results and bit consumption as
/// [`HuffTreeRef::decode`] for a valid table.
///
/// # Errors
/// As [`HuffTreeRef::decode`].
#[cfg(any(test, feature = "reference"))]
pub fn decode_linear(codes: &[(u8, u32)], r: &mut BitReader<'_>) -> Result<u16, HuffError> {
    let mut v = 0u32;
    for len in 1..=MAX_HLEN {
        v = (v << 1) | r.read(1).ok_or(HuffError::EndOfData)?;
        for (i, &(hlen, hcod)) in codes.iter().enumerate() {
            if hlen == len && hcod == v {
                return u16::try_from(i).map_err(|_| HuffError::NoMatch);
            }
        }
    }
    Err(HuffError::NoMatch)
}

/// Why a code table failed [`check_code_table`] (design 02 §7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableCheckError {
    /// Check 1: entry count differs from `xlen·ylen`.
    Count {
        /// Expected entries.
        expected: usize,
        /// Entries found.
        found: usize,
    },
    /// Check 2: `hlen ∉ 1..=19` or `hcod ≥ 2^hlen`.
    BadCode {
        /// Offending entry.
        index: usize,
    },
    /// Check 3: entry `a`'s code is a prefix of entry `b`'s (or equal).
    NotPrefixFree {
        /// Shorter (or equal) code.
        a: usize,
        /// Longer code.
        b: usize,
    },
    /// Check 4: Kraft sum ≠ 1, given as `Σ 2^(19−hlen)` (must be `2^19`).
    Kraft {
        /// The sum in units of `2^−19`.
        sum: u64,
    },
}

/// Design 02 §7.4 checks 1–4 for a `(hlen, hcod)` array: count, field ranges, prefix
/// freedom, Kraft sum exactly 1. Pass `entries = xlen·ylen` (16 for count1 tables).
///
/// # Errors
/// The first failed check.
pub fn check_code_table(codes: &[(u8, u32)], entries: usize) -> Result<(), TableCheckError> {
    if codes.len() != entries {
        return Err(TableCheckError::Count {
            expected: entries,
            found: codes.len(),
        });
    }
    for (index, &(hlen, hcod)) in codes.iter().enumerate() {
        if hlen == 0 || hlen > MAX_HLEN || hcod >> hlen != 0 {
            return Err(TableCheckError::BadCode { index });
        }
    }
    for (i, &(li, ci)) in codes.iter().enumerate() {
        for (j, &(lj, cj)) in codes.iter().enumerate() {
            if i != j && li <= lj && cj >> (lj - li) == ci {
                return Err(TableCheckError::NotPrefixFree { a: i, b: j });
            }
        }
    }
    let sum: u64 = codes
        .iter()
        .map(|&(hlen, _)| 1u64 << (MAX_HLEN - hlen))
        .sum();
    if sum != 1u64 << MAX_HLEN {
        return Err(TableCheckError::Kraft { sum });
    }
    Ok(())
}

/// One big-values Huffman table as the decoder uses it (Table B.7 tables 1–31).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BigValueTable<'a> {
    /// Decoding tree; leaf values are `x·ylen + y`.
    pub tree: HuffTreeRef<'a>,
    /// Number of y values (2, 3, 4, 6, 8 or 16).
    pub ylen: u8,
    /// Escape field width for value 15 (0 for tables without escape).
    pub linbits: u8,
}

/// The bits of `data` from bit `pos` on, left-aligned in a `u64` (at least 57 of them are
/// valid); `None` within 8 bytes of the end of `data`.
#[cfg(feature = "huffman-lut")]
#[inline]
fn window64(data: &[u8], pos: usize) -> Option<u64> {
    let bytes = data.get(pos >> 3..)?.first_chunk::<8>()?;
    Some(u64::from_be_bytes(*bytes) << (pos & 7))
}

/// Most bits one big-values pair can take in [`decode_pairs_run`]: a codeword
/// ([`MAX_HLEN`]) and twice 13 linbits and a sign.
#[cfg(feature = "huffman-lut")]
const RUN_PAIR_BITS: usize = MAX_HLEN as usize + 2 * (13 + 1);

/// Most bits one count1 quadruple can take in [`decode_quads_run`]: a codeword and four
/// signs.
#[cfg(feature = "huffman-lut")]
const RUN_QUAD_BITS: usize = MAX_HLEN as usize + 4;

/// Decode a run of big-values pairs straight from `data` (task D-16): the same pairs
/// [`decode_pair`] gives one at a time, for as long as nothing can go wrong.
///
/// Starting at bit `pos`, pairs are written to `out` (two values each) while a whole
/// worst-case pair (47 bits) still ends at or before bit `limit` and eight bytes can be
/// loaded — so no pair can cross `limit` or the end of `data` — and each decodes cleanly.
/// The run stops, without consuming anything of the pair it stops at, when `out` is full,
/// near `limit` or the end of `data`, or at a pair that is not a plain success (no
/// codeword, value above [`MAX_QUANT`]); the caller goes on with [`decode_pair`], which
/// also produces the errors. Returns `(values written, new bit position)`.
///
/// Every pair costs one 8-byte load, one or two table lookups and shifts: codeword,
/// linbits and signs all come from the same 64-bit window.
///
/// A table that is not a lookup table (no `huffman-lut` data), `ylen == 0` or
/// `linbits > 13` gives an empty run.
#[cfg(feature = "huffman-lut")]
#[inline]
#[allow(clippy::cast_possible_truncation)] // window slices of at most 19 / 13 bits
pub fn decode_pairs_run(
    data: &[u8],
    mut pos: usize,
    limit: usize,
    table: &BigValueTable<'_>,
    out: &mut [i16],
) -> (usize, usize) {
    let Some(lut) = &table.tree.lut else {
        return (0, pos);
    };
    if table.ylen == 0 || table.linbits > 13 {
        return (0, pos);
    }
    let ylen = u32::from(table.ylen);
    let linbits = u32::from(table.linbits);
    let top = u32::from(MAX_HLEN);
    let mut written = 0;
    for pair in out.chunks_exact_mut(2) {
        if pos + RUN_PAIR_BITS > limit {
            break;
        }
        let Some(window) = window64(data, pos) else {
            break;
        };
        let (idx, len) = lut.lookup((window >> (64 - top)) as u32);
        if len == 0 {
            break;
        }
        let (x, y) = split_pair(u32::from(idx), ylen);
        let mut used = len;
        let mut value = |mut v: u32| -> Option<i16> {
            if linbits > 0 && v == 15 {
                v += ((window << used) >> (64 - linbits)) as u32;
                used += linbits;
            }
            let mag = i16::try_from(v).ok().filter(|&m| m <= MAX_QUANT)?;
            if mag == 0 {
                return Some(0);
            }
            let negative = (window >> (63 - used)) & 1 == 1;
            used += 1;
            Some(if negative { -mag } else { mag })
        };
        let (Some(x), Some(y)) = (value(x), value(y)) else {
            break;
        };
        pair[0] = x;
        pair[1] = y;
        pos += used as usize;
        written += 2;
    }
    (written, pos)
}

/// Decode a run of count1 quadruples straight from `data` (task D-16): the quadruples
/// [`decode_quad`] gives one at a time, while a whole worst-case quadruple (23 bits) ends
/// at or before bit `limit`. Stops like [`decode_pairs_run`]; returns
/// `(values written, new bit position)`.
#[cfg(feature = "huffman-lut")]
#[inline]
#[allow(clippy::cast_possible_truncation)] // 19-bit window slice
pub fn decode_quads_run(
    data: &[u8],
    mut pos: usize,
    limit: usize,
    tree: HuffTreeRef<'_>,
    out: &mut [i16],
) -> (usize, usize) {
    let Some(lut) = &tree.lut else {
        return (0, pos);
    };
    let top = u32::from(MAX_HLEN);
    let mut n = 0;
    for quad in out.chunks_exact_mut(4) {
        if pos + RUN_QUAD_BITS > limit {
            break;
        }
        let Some(w) = window64(data, pos) else {
            break;
        };
        let (q, len) = lut.lookup((w >> (64 - top)) as u32);
        if len == 0 || q > 15 {
            break;
        }
        let mut used = len;
        for (k, o) in quad.iter_mut().enumerate() {
            *o = if (q >> (3 - k)) & 1 == 0 {
                0
            } else {
                let negative = (w >> (63 - used)) & 1 == 1;
                used += 1;
                if negative {
                    -1
                } else {
                    1
                }
            };
        }
        pos += used as usize;
        n += 4;
    }
    (n, pos)
}

/// Big-values tables indexed by `table_select` (0..=31). Entry 0 is never consulted (table
/// 0 means "all zero, no bits"); entries 4 and 14 do not exist (rejected by side info).
/// The ISO set is [`crate::tables::ISO_BIG_VALUE_TABLES`]; tests may use their own sets.
pub type BigValueTables<'a> = [Option<BigValueTable<'a>>; 32];

/// Read the linbits escape (if any) and sign of one big value of magnitude `v`.
fn finish_value(r: &mut BitReader<'_>, mut v: u32, linbits: u8) -> Result<i16, HuffError> {
    if v == 15 && linbits > 0 {
        v += r.read(u32::from(linbits)).ok_or(HuffError::EndOfData)?;
    }
    let mag = i16::try_from(v).map_err(|_| HuffError::ValueTooLarge)?;
    if mag > MAX_QUANT {
        return Err(HuffError::ValueTooLarge);
    }
    if mag != 0 && r.read(1).ok_or(HuffError::EndOfData)? == 1 {
        Ok(-mag)
    } else {
        Ok(mag)
    }
}

/// Decode one big-values pair: `hcod`, `linbitsx`, `signx`, `linbitsy`, `signy`
/// (§2.4.1.7 p.18; design 02 §6.2 — the sign follows its own linbits, and x's sign comes
/// before y's linbits). A sign bit is present only for a non-zero value; `1` = negative.
///
/// # Errors
/// [`HuffError`]; the reader position is then unspecified (the caller skips to the end of
/// the granule).
pub fn decode_pair(r: &mut BitReader<'_>, t: &BigValueTable<'_>) -> Result<(i16, i16), HuffError> {
    if t.ylen == 0 {
        return Err(HuffError::NoMatch);
    }
    #[cfg(feature = "huffman-lut")]
    if let Some(lut) = &t.tree.lut {
        if let Some(pair) = decode_pair_fast(r, lut, t) {
            return Ok(pair);
        }
    }
    let idx = u32::from(t.tree.decode(r)?);
    let ylen = u32::from(t.ylen);
    let x = finish_value(r, idx / ylen, t.linbits)?;
    let y = finish_value(r, idx % ylen, t.linbits)?;
    Ok((x, y))
}

/// Decode one count1 quadruple `v, w, x, y` (each 0 or ±1) with tree A or B: the codeword
/// (index `8v + 4w + 2x + y`), then one sign bit per non-zero value in order
/// (§2.4.1.7 p.18; design 02 §6.3).
///
/// # Errors
/// [`HuffError::EndOfData`] or [`HuffError::NoMatch`].
pub fn decode_quad(r: &mut BitReader<'_>, tree: HuffTreeRef<'_>) -> Result<[i16; 4], HuffError> {
    #[cfg(feature = "huffman-lut")]
    if let Some(lut) = &tree.lut {
        if let Some(quad) = decode_quad_fast(r, lut) {
            return Ok(quad);
        }
    }
    let q = tree.decode(r)?;
    let mut out = [0i16; 4];
    for (k, o) in out.iter_mut().enumerate() {
        if (q >> (3 - k)) & 1 != 0 {
            *o = if r.read(1).ok_or(HuffError::EndOfData)? == 1 {
                -1
            } else {
                1
            };
        }
    }
    Ok(out)
}

/// Big-values region boundaries in lines of the Huffman-ordered spectrum `is[]`: region 0
/// is `[0, r1)`, region 1 `[r1, r2)`, region 2 `[r2, end)`, with `end = 2·big_values`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegionBounds {
    /// End of region 0.
    pub r1: u16,
    /// End of region 1.
    pub r2: u16,
    /// End of the big-values area (`2·big_values`, ≤ 576).
    pub end: u16,
}

/// Region boundaries for granule/channel `gc` in the sample-rate row `sfb_row`
/// (see [`crate::tables::sfb_table_index`]), per §2.4.2.7 (p.27) and design 02 §5:
///
/// - no window switching: `r1 = SFB_LONG[region0_count + 1]`,
///   `r2 = SFB_LONG[region0_count + region1_count + 2]`, band indices capped at 22 (= 576);
/// - pure short blocks: `r1 = 3·SFB_SHORT[3]` (9 (band, window) pairs), no region 2;
/// - start/stop blocks: `r1 = SFB_LONG[8]`, no region 2;
/// - mixed blocks: `r1 = 36` (the long part; for LSF this is the practical definition of
///   D-0039 ③), no region 2.
///
/// Both bounds are clamped to `end`. An out-of-range `sfb_row` is treated as row 0.
pub fn region_bounds(gc: &GranuleChannel, sfb_row: usize) -> RegionBounds {
    let row = if sfb_row < SFB_TABLES { sfb_row } else { 0 };
    let long = &SFB_LONG[row];
    let end = (2 * gc.big_values).min(576);
    let (r1, r2) = if !gc.window_switching_flag {
        let a = (usize::from(gc.region0_count) + 1).min(22);
        let b = (usize::from(gc.region0_count) + usize::from(gc.region1_count) + 2).min(22);
        (long[a], long[b])
    } else if gc.block_type == BlockType::Short && !gc.mixed_block_flag {
        (3 * SFB_SHORT[row][3], 576)
    } else if gc.block_type == BlockType::Short {
        (36, 576)
    } else {
        (long[8], 576)
    };
    RegionBounds {
        r1: r1.min(end),
        r2: r2.min(end),
        end,
    }
}

#[cfg(all(test, feature = "huffman-lut"))]
#[allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::type_complexity
)]
mod lut_tests;

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::needless_range_loop,
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::identity_op
)]
pub(crate) mod tests {
    use super::*;
    use crate::tables::{COUNT1_A, COUNT1_A_CODES, COUNT1_B, COUNT1_B_CODES};

    /// 11172-3 Table B.7 table 1 (2×2, linbits 0), the smallest table; used here only as a
    /// test table (the full B.7 set arrives with S-02b / D-03b).
    pub(crate) const TABLE1_CODES: [(u8, u32); 4] = [(1, 0b1), (3, 0b001), (2, 0b01), (3, 0b000)];

    /// Synthetic 16×16 table: every entry an 8-bit code equal to its index (complete code).
    pub(crate) const FLAT16_CODES: [(u8, u32); 256] = {
        let mut t = [(0u8, 0u32); 256];
        let mut i = 0;
        while i < 256 {
            t[i] = (8, i as u32);
            i += 1;
        }
        t
    };

    /// Synthetic maximally deep code: "1", "01", …, "0…01" (19 bits), "0…0" (19 bits).
    pub(crate) const DEEP_CODES: [(u8, u32); 20] = {
        let mut t = [(0u8, 0u32); 20];
        let mut i = 0;
        while i < 19 {
            t[i] = ((i + 1) as u8, 1);
            i += 1;
        }
        t[19] = (19, 0);
        t
    };

    /// Minimal LCG-xorshift for deterministic test streams.
    pub(crate) struct Rng(pub u64);
    impl Rng {
        pub(crate) fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        pub(crate) fn bytes(&mut self, n: usize) -> alloc::vec::Vec<u8> {
            (0..n).map(|_| (self.next() >> 32) as u8).collect()
        }
    }

    fn all_test_tables() -> [(&'static str, &'static [(u8, u32)], usize); 5] {
        [
            ("A", &COUNT1_A_CODES, 16),
            ("B", &COUNT1_B_CODES, 16),
            ("1", &TABLE1_CODES, 4),
            ("flat16", &FLAT16_CODES, 256),
            ("deep", &DEEP_CODES, 20),
        ]
    }

    #[test]
    fn checks_1_to_4_pass_on_test_tables() {
        for (name, codes, n) in all_test_tables() {
            assert_eq!(check_code_table(codes, n), Ok(()), "table {name}");
        }
    }

    #[test]
    fn checks_catch_each_kind_of_error() {
        assert_eq!(
            check_code_table(&TABLE1_CODES, 9),
            Err(TableCheckError::Count {
                expected: 9,
                found: 4
            })
        );
        let mut t = TABLE1_CODES;
        t[1] = (0, 0);
        assert_eq!(
            check_code_table(&t, 4),
            Err(TableCheckError::BadCode { index: 1 })
        );
        t[1] = (20, 1);
        assert_eq!(
            check_code_table(&t, 4),
            Err(TableCheckError::BadCode { index: 1 })
        );
        t[1] = (3, 0b1001);
        assert_eq!(
            check_code_table(&t, 4),
            Err(TableCheckError::BadCode { index: 1 })
        );
        // "01" is a prefix of "010".
        t[1] = (3, 0b010);
        assert_eq!(
            check_code_table(&t, 4),
            Err(TableCheckError::NotPrefixFree { a: 2, b: 1 })
        );
        // Duplicate code.
        t[1] = (3, 0b000);
        assert!(matches!(
            check_code_table(&t, 4),
            Err(TableCheckError::NotPrefixFree { .. })
        ));
        // Missing codeword: Kraft < 1 ("001" lengthened to "0010").
        t[1] = (4, 0b0010);
        assert_eq!(
            check_code_table(&t, 4),
            Err(TableCheckError::Kraft {
                sum: (1 << 19) - (1 << 15)
            })
        );
    }

    #[test]
    fn tree_sizes_and_build_errors() {
        assert_eq!(COUNT1_A.node_count(), 15);
        assert_eq!(COUNT1_B.node_count(), 15);
        assert_eq!(
            HuffTree::<3>::try_build(&TABLE1_CODES)
                .unwrap()
                .node_count(),
            3
        );
        assert_eq!(
            HuffTree::<19>::try_build(&DEEP_CODES).unwrap().node_count(),
            19
        );
        assert_eq!(
            HuffTree::<2>::try_build(&TABLE1_CODES),
            Err(TreeError::Capacity)
        );
        assert_eq!(HuffTree::<4>::try_build(&[]), Err(TreeError::Empty));
        let mut t = TABLE1_CODES;
        t[3] = (2, 0b01); // duplicate of entry 2
        assert_eq!(
            HuffTree::<4>::try_build(&t),
            Err(TreeError::NotPrefixFree { index: 3 })
        );
        t[3] = (3, 0b011); // entry 2 ("01") is its prefix
        assert_eq!(
            HuffTree::<4>::try_build(&t),
            Err(TreeError::NotPrefixFree { index: 3 })
        );
        t[3] = (0, 0);
        assert_eq!(
            HuffTree::<4>::try_build(&t),
            Err(TreeError::BadCode { index: 3 })
        );
    }

    #[test]
    fn count1_a_hand_bits() {
        // q=0 "1", q=3 "00101", q=15 "000001", q=8 "0111" → 1 00101 000001 0111 (16 bits)
        let d = [0b1001_0100, 0b0001_0111];
        let mut r = BitReader::new(&d);
        let t = COUNT1_A.as_ref();
        assert_eq!(t.decode(&mut r), Ok(0));
        assert_eq!(t.decode(&mut r), Ok(3));
        assert_eq!(t.decode(&mut r), Ok(15));
        assert_eq!(t.decode(&mut r), Ok(8));
        assert_eq!(r.position(), 16);
        assert_eq!(t.decode(&mut r), Err(HuffError::EndOfData));
    }

    #[test]
    fn count1_b_is_inverted_nibble() {
        let mut rng = Rng(0x1234_5678_9abc_def1);
        let d = rng.bytes(64);
        let mut a = BitReader::new(&d);
        let mut b = BitReader::new(&d);
        while a.remaining() >= 4 {
            let q = COUNT1_B.as_ref().decode(&mut a).unwrap();
            assert_eq!(u32::from(q), 15 - b.read(4).unwrap());
        }
    }

    #[test]
    fn tree_matches_linear_reference_on_random_bits() {
        let t1 = HuffTree::<3>::try_build(&TABLE1_CODES).unwrap();
        let flat = HuffTree::<255>::try_build(&FLAT16_CODES).unwrap();
        let deep = HuffTree::<19>::try_build(&DEEP_CODES).unwrap();
        let trees: [(HuffTreeRef<'_>, &[(u8, u32)]); 5] = [
            (COUNT1_A.as_ref(), &COUNT1_A_CODES),
            (COUNT1_B.as_ref(), &COUNT1_B_CODES),
            (t1.as_ref(), &TABLE1_CODES),
            (flat.as_ref(), &FLAT16_CODES),
            (deep.as_ref(), &DEEP_CODES),
        ];
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for (tree, codes) in trees {
            for round in 0..50 {
                // Sparse streams too, so the deep table reaches its 19-bit codes.
                let mut d = rng.bytes(40);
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
                    assert_eq!(x, y);
                    if x.is_err() {
                        break;
                    }
                    assert_eq!(a.position(), b.position());
                }
            }
        }
    }

    #[test]
    fn deep_code_19_bits() {
        // 19 zero bits → entry 19; 18 zeros then 1 → entry 18.
        let d = [0, 0, 0, 0, 0b0000_0100];
        let deep = HuffTree::<19>::try_build(&DEEP_CODES).unwrap();
        let mut r = BitReader::new(&d);
        assert_eq!(deep.as_ref().decode(&mut r), Ok(19));
        assert_eq!(r.position(), 19);
        assert_eq!(deep.as_ref().decode(&mut r), Ok(18));
        assert_eq!(r.position(), 38);
    }

    #[test]
    fn incomplete_tree_reports_no_match() {
        // Only "1" and "01": "00" matches nothing.
        let t = HuffTree::<2>::try_build(&[(1, 1), (2, 1)]).unwrap();
        let mut r = BitReader::new(&[0b0000_0000]);
        assert_eq!(t.as_ref().decode(&mut r), Err(HuffError::NoMatch));
    }

    #[test]
    fn pair_bit_order_linbits_then_sign() {
        // flat16 with linbits 4: index 0xF3 (x=15, y=3) code 1111_0011, then linbitsx 1010
        // (x = 25), signx 1, signy 0 (y = +3). Then index 0x0F (x=0, y=15): code 0000_1111,
        // no signx (x = 0), linbitsy 0000 (y = 15), signy 1.
        // bits: 11110011 1010 1 0 00001111 0000 1 → padded
        let flat = HuffTree::<255>::try_build(&FLAT16_CODES).unwrap();
        let t = BigValueTable {
            tree: flat.as_ref(),
            ylen: 16,
            linbits: 4,
        };
        let d = [0b1111_0011, 0b1010_1000, 0b0011_1100, 0b0010_0000];
        let mut r = BitReader::new(&d);
        assert_eq!(decode_pair(&mut r, &t), Ok((-25, 3)));
        assert_eq!(r.position(), 14);
        assert_eq!(decode_pair(&mut r, &t), Ok((0, -15)));
        assert_eq!(r.position(), 27);
    }

    #[test]
    fn pair_value_limit() {
        // D-0044: linbits 13 reaches 15 + 8191 = 8206, which is valid (8192..=8206 included).
        // Only a hand-made table with linbits 14 can exceed the limit.
        let flat = HuffTree::<255>::try_build(&FLAT16_CODES).unwrap();
        let mut t = BigValueTable {
            tree: flat.as_ref(),
            ylen: 16,
            linbits: 13,
        };
        let enc = |lin: u32, nbits: u32| -> [u8; 4] {
            // code 0xF0 (x=15,y=0), `nbits` linbits, sign 0, left-aligned in 32 bits
            let v: u32 = (0xF0 << (nbits + 1)) | (lin << 1);
            (v << (32 - 9 - nbits)).to_be_bytes()
        };
        for (lin, want) in [(8176, 8191), (8177, 8192), (8191, 8206)] {
            let d = enc(lin, 13);
            assert_eq!(decode_pair(&mut BitReader::new(&d), &t), Ok((want, 0)));
        }
        t.linbits = 14;
        let d = enc(8191, 14);
        assert_eq!(decode_pair(&mut BitReader::new(&d), &t), Ok((8206, 0)));
        let d = enc(8192, 14);
        assert_eq!(
            decode_pair(&mut BitReader::new(&d), &t),
            Err(HuffError::ValueTooLarge)
        );
    }

    #[test]
    fn quad_signs_in_order() {
        // table B, q = 0b1011 → code 0100; signs for v, x, y: 1 0 1 → [-1, 0, 1, -1]
        let d = [0b0100_1010];
        let mut r = BitReader::new(&d);
        assert_eq!(decode_quad(&mut r, COUNT1_B.as_ref()), Ok([-1, 0, 1, -1]));
        assert_eq!(r.position(), 7);
    }

    fn gc() -> GranuleChannel {
        GranuleChannel {
            big_values: 288,
            ..GranuleChannel::default()
        }
    }

    #[test]
    fn region_bounds_long() {
        let mut g = gc();
        g.region0_count = 5;
        g.region1_count = 2;
        // 44.1k: L[6] = 24, L[9] = 44
        assert_eq!(
            region_bounds(&g, 0),
            RegionBounds {
                r1: 24,
                r2: 44,
                end: 576
            }
        );
        // indices capped at 22: 15 + 7 + 2 = 24 → 22
        g.region0_count = 15;
        g.region1_count = 7;
        assert_eq!(
            region_bounds(&g, 0),
            RegionBounds {
                r1: 162,
                r2: 576,
                end: 576
            }
        );
        // clamp to end
        g.big_values = 10;
        assert_eq!(
            region_bounds(&g, 0),
            RegionBounds {
                r1: 20,
                r2: 20,
                end: 20
            }
        );
    }

    #[test]
    fn region_bounds_window_switching() {
        let mut g = gc();
        g.window_switching_flag = true;
        // start / stop: SFB_LONG[8]
        for bt in [BlockType::Start, BlockType::Stop] {
            g.block_type = bt;
            assert_eq!(region_bounds(&g, 0).r1, 36);
            assert_eq!(region_bounds(&g, 3).r1, 54);
            assert_eq!(region_bounds(&g, 8).r1, 108);
            assert_eq!(region_bounds(&g, 0).r2, 576);
        }
        // pure short: 3·SFB_SHORT[3]
        g.block_type = BlockType::Short;
        assert_eq!(region_bounds(&g, 0).r1, 36);
        assert_eq!(region_bounds(&g, 4).r1, 36);
        assert_eq!(region_bounds(&g, 8).r1, 72);
        // mixed: 36 everywhere (LSF mixed r1 = 36, D-0039 ③)
        g.mixed_block_flag = true;
        for row in 0..8 {
            assert_eq!(region_bounds(&g, row).r1, 36);
            assert_eq!(region_bounds(&g, row).r2, 576);
        }
        // clamp
        g.big_values = 5;
        assert_eq!(
            region_bounds(&g, 0),
            RegionBounds {
                r1: 10,
                r2: 10,
                end: 10
            }
        );
    }
}
