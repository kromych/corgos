//! MSB-first bit reader over a byte slice and the matching writer (ISO/IEC 11172-3 §2.1:
//! bitstrings are written most significant bit first).
//!
//! [`BitReader`] is used for side information (task D-02), scalefactors and Huffman codes in
//! main data (D-03). No allocation, never panics: reads past the end return `None` and leave
//! the position unchanged. [`BitWriter`] is the encoder side (design 08 §6.1): it
//! appends to a `Vec<u8>` and never panics either (`alloc` feature).

#[cfg(any(feature = "alloc", test))]
use alloc::vec::Vec;

/// Reads bits most-significant-first from a byte slice.
#[derive(Debug, Clone)]
pub struct BitReader<'a> {
    data: &'a [u8],
    /// Position in bits from the start of `data`.
    pos: usize,
}

impl<'a> BitReader<'a> {
    /// A reader positioned at the first bit of `data`.
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Total number of bits in the underlying slice.
    pub const fn len_bits(&self) -> usize {
        self.data.len() * 8
    }

    /// Current position in bits (= bits consumed so far).
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Bits left until the end of the slice.
    pub const fn remaining(&self) -> usize {
        self.len_bits().saturating_sub(self.pos)
    }

    /// Read `n` bits (`n ≤ 32`) without advancing. `None` if `n > 32` or fewer than `n`
    /// bits remain.
    #[allow(clippy::cast_possible_truncation)]
    pub fn peek(&self, n: u32) -> Option<u32> {
        if n > 32 || n as usize > self.remaining() {
            return None;
        }
        let mut v: u64 = 0;
        let mut got = 0u32;
        let mut pos = self.pos;
        while got < n {
            let byte = self.data[pos / 8];
            let bit_in_byte = (pos & 7) as u32; // < 8, lossless
            let avail = 8 - bit_in_byte;
            let take = avail.min(n - got);
            // Bits [bit_in_byte, bit_in_byte + take) of `byte`, counted from the MSB.
            let chunk = (u32::from(byte) >> (avail - take)) & ((1u32 << take) - 1);
            v = (v << take) | u64::from(chunk);
            got += take;
            pos += take as usize;
        }
        // `v < 2^n ≤ 2^32`, so the cast is lossless.
        u32::try_from(v).ok()
    }

    /// The next `n` bits (`n ≤ 25`) without advancing, as if the slice were followed by
    /// zero bits: bits past the end read as 0. For table lookups that look further ahead
    /// than the codeword they find; the caller checks [`remaining`](Self::remaining) before
    /// consuming. `n > 25` is treated as 25.
    #[inline]
    pub fn peek_padded(&self, n: u32) -> u32 {
        let n = if n > 25 { 25 } else { n };
        if n == 0 {
            return 0;
        }
        let byte = self.pos >> 3;
        // Four bytes hold the 7 bits before the position in its byte plus 25 bits.
        let word = if let Some(b) = self.data.get(byte..byte + 4) {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        } else {
            // Near the end: the missing bytes read as zero.
            let mut w = 0u32;
            let mut i = 0;
            while i < 4 {
                w = (w << 8) | self.data.get(byte + i).map_or(0, |&b| u32::from(b));
                i += 1;
            }
            w
        };
        // `pos & 7 < 8` and `n ≥ 1`: both shifts are below 32.
        (word << (self.pos & 7)) >> (32 - n)
    }

    /// Read `n` bits (`n ≤ 32`) and advance. `None` (position unchanged) if not enough bits.
    pub fn read(&mut self, n: u32) -> Option<u32> {
        let v = self.peek(n)?;
        self.pos += n as usize;
        Some(v)
    }

    /// Read one bit as `bool`.
    pub fn read_bool(&mut self) -> Option<bool> {
        self.read(1).map(|b| b == 1)
    }

    /// Advance by `n` bits. `None` (position unchanged) if fewer than `n` bits remain.
    pub fn skip(&mut self, n: usize) -> Option<()> {
        if n > self.remaining() {
            return None;
        }
        self.pos += n;
        Some(())
    }

    /// Move to absolute bit position `pos`. `None` (position unchanged) if past the end.
    pub fn seek(&mut self, pos: usize) -> Option<()> {
        if pos > self.len_bits() {
            return None;
        }
        self.pos = pos;
        Some(())
    }
}

/// Writes bits most-significant-first into a growing byte vector (design 08 §6.1).
///
/// The last byte is padded with zero bits until more bits arrive; [`bit_len`](Self::bit_len)
/// counts only the bits actually written.
#[cfg(any(feature = "alloc", test))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BitWriter {
    bytes: Vec<u8>,
    /// Bits written so far.
    bits: usize,
}

#[cfg(any(feature = "alloc", test))]
impl BitWriter {
    /// An empty writer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            bits: 0,
        }
    }

    /// An empty writer with room for `bytes` bytes.
    #[must_use]
    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(bytes),
            bits: 0,
        }
    }

    /// Append the low `n` bits of `value`, most significant first. `n = 0` writes nothing;
    /// `n > 32` is a caller bug (debug assertion) and is treated as 32 in release builds.
    /// Bits of `value` above `n` are ignored.
    pub fn write(&mut self, value: u32, n: u32) {
        debug_assert!(n <= 32, "BitWriter::write: n = {n} > 32");
        let n = n.min(32);
        if n == 0 {
            return;
        }
        let v = u64::from(value) & ((1u64 << n) - 1);
        let mut left = n;
        while left > 0 {
            #[allow(clippy::cast_possible_truncation)] // < 8, lossless
            let used = (self.bits & 7) as u32;
            if used == 0 {
                self.bytes.push(0);
            }
            let free = 8 - used;
            let take = free.min(left);
            // Next `take` bits of `v` (from its top), placed right after the used bits.
            let chunk = (v >> (left - take)) & ((1u64 << take) - 1);
            #[allow(clippy::cast_possible_truncation)] // chunk < 2^8 after the shift
            let byte = (chunk << (free - take)) as u8;
            if let Some(last) = self.bytes.last_mut() {
                *last |= byte;
            }
            left -= take;
            self.bits += take as usize;
        }
    }

    /// Append one bit.
    pub fn write_bool(&mut self, bit: bool) {
        self.write(u32::from(bit), 1);
    }

    /// Append all bits of another writer (its exact [`bit_len`](Self::bit_len), no padding).
    pub fn append(&mut self, other: &Self) {
        let full = other.bits / 8;
        if self.bits % 8 == 0 {
            self.bytes.extend_from_slice(&other.bytes[..full]);
            self.bits += 8 * full;
        } else {
            for &b in &other.bytes[..full] {
                self.write(u32::from(b), 8);
            }
        }
        #[allow(clippy::cast_possible_truncation)] // < 8, lossless
        let rest = (other.bits % 8) as u32;
        if rest > 0 {
            self.write(u32::from(other.bytes[full] >> (8 - rest)), rest);
        }
    }

    /// Bits written so far.
    #[must_use]
    pub const fn bit_len(&self) -> usize {
        self.bits
    }

    /// Fill up to the next byte boundary with `fill` bits (nothing if already aligned).
    pub fn align_byte(&mut self, fill: bool) {
        #[allow(clippy::cast_possible_truncation)] // < 8, lossless
        let pad = ((8 - (self.bits & 7)) & 7) as u32;
        if pad > 0 {
            self.write(if fill { (1 << pad) - 1 } else { 0 }, pad);
        }
    }

    /// The bytes written so far; a partial last byte is zero-padded.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the writer and return its bytes (a partial last byte is zero-padded).
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_msb_first_across_bytes() {
        // 1010_1100 0011_1111 1000_0001
        let d = [0b1010_1100, 0b0011_1111, 0b1000_0001];
        let mut r = BitReader::new(&d);
        assert_eq!(r.read(1), Some(1));
        assert_eq!(r.read(3), Some(0b010));
        assert_eq!(r.read(6), Some(0b11_0000)); // 1100 | 00
        assert_eq!(r.position(), 10);
        assert_eq!(r.peek(14), Some(0b11_1111_1000_0001));
        assert_eq!(r.read(14), Some(0b11_1111_1000_0001));
        assert_eq!(r.remaining(), 0);
        assert_eq!(r.read(1), None);
        assert_eq!(r.read(0), Some(0));
    }

    #[test]
    fn read_32_and_out_of_range() {
        let d = [0xDE, 0xAD, 0xBE, 0xEF, 0x80];
        let mut r = BitReader::new(&d);
        assert_eq!(r.peek(33), None);
        assert_eq!(r.read(32), Some(0xDEAD_BEEF));
        assert_eq!(r.read(9), None);
        assert_eq!(r.position(), 32); // unchanged by the failed read
        assert_eq!(r.read_bool(), Some(true));
        assert_eq!(r.skip(8), None);
        assert_eq!(r.skip(7), Some(()));
        assert_eq!(r.seek(41), None);
        assert_eq!(r.seek(4), Some(()));
        assert_eq!(r.read(8), Some(0xEA));
    }

    #[test]
    fn empty_slice() {
        let mut r = BitReader::new(&[]);
        assert_eq!(r.remaining(), 0);
        assert_eq!(r.read(1), None);
        assert_eq!(r.read(0), Some(0));
    }

    #[test]
    #[allow(clippy::cast_possible_truncation)] // random fields cut on purpose
    fn writer_round_trips_random_fields() {
        // xorshift64; fields of every width 0..=32 with random values (high bits set too).
        let mut st = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        for _ in 0..200 {
            let mut w = BitWriter::new();
            let mut fields = Vec::new();
            let count = 1 + next() % 64;
            for _ in 0..count {
                let n = (next() % 33) as u32;
                let v = (next() >> 16) as u32;
                w.write(v, n);
                let masked = if n == 0 {
                    0
                } else {
                    u64::from(v) & ((1u64 << n) - 1)
                };
                fields.push((n, masked as u32));
            }
            let total: usize = fields.iter().map(|&(n, _)| n as usize).sum();
            assert_eq!(w.bit_len(), total);
            assert_eq!(w.as_bytes().len(), total.div_ceil(8));
            let mut r = BitReader::new(w.as_bytes());
            for &(n, v) in &fields {
                assert_eq!(r.read(n), Some(v));
            }
            // Padding of the last byte is zero.
            let tail = r.remaining();
            assert!(tail < 8);
            assert_eq!(r.read(tail as u32), Some(0));
        }
    }

    #[test]
    fn writer_align_and_append() {
        let mut w = BitWriter::new();
        w.write(0b101, 3);
        w.align_byte(true);
        assert_eq!(w.as_bytes(), &[0b1011_1111]);
        w.align_byte(true);
        assert_eq!(w.bit_len(), 8);
        w.write_bool(true);
        w.align_byte(false);
        assert_eq!(w.as_bytes(), &[0b1011_1111, 0b1000_0000]);

        let mut other = BitWriter::new();
        other.write(0x1_2345, 17);
        let mut a = BitWriter::new();
        a.write(0b11, 2);
        a.append(&other);
        let mut b = BitWriter::new();
        b.write(0b11, 2);
        b.write(0x1_2345, 17);
        assert_eq!(a, b);
        let mut c = BitWriter::with_capacity(4);
        c.append(&other);
        assert_eq!(c.bit_len(), 17);
        assert_eq!(BitReader::new(c.as_bytes()).read(17), Some(0x1_2345));
        assert_eq!(c.into_bytes().len(), 3);
    }
}
