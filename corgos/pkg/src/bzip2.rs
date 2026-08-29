//! `no_std + alloc` (`#![forbid(unsafe_code)]`) streaming BZip2 (`.bz2`) decoder.
//!
//! Implements the BZip2 stream format:
//! - Stream headers (`"BZh1"`..`"BZh9"`) and concatenated multi-stream `.bz2` files
//! - Canonical MSB-first Huffman prefix tables with MTF selector decoding
//! - Bijective base-2 zero-run RLE2 (`RUNA`/`RUNB`) and MTF symbol decoding
//! - O(N) inverse Burrows-Wheeler Transform via a 32-bit LF-mapping table
//! - RLE1 run-length expansion with per-block and combined CRC-32 verification
//!
//! Limitations: legacy randomized BZip2 blocks are rejected, and each active block holds its
//! inverse-BWT `tt` table in memory (up to 4 bytes per symbol for the block size).

#![forbid(unsafe_code)]

use crate::{ByteSource, PkgError};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const EOS_MAGIC: u64 = 0x1772_4538_5090;
const MAX_GROUPS: usize = 6;
const MAX_ALPHA: usize = 258;
const MAX_CODE_LEN: usize = 20;
const GROUP_SIZE: usize = 50;

/// MSB-first CRC-32 lookup table (`0x04C1_1DB7`, standard BZip2 polynomial).
const CRC32_TABLE: [u32; 256] = {
    let mut tbl = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut b = 0;
        while b < 8 {
            if (c & 0x8000_0000) != 0 {
                c = (c << 1) ^ 0x04C1_1DB7;
            } else {
                c <<= 1;
            }
            b += 1;
        }
        tbl[i] = c;
        i += 1;
    }
    tbl
};

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bits_in_buf: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bits_in_buf: 0,
        }
    }

    #[inline]
    fn fill(&mut self, want: u8) {
        while self.bits_in_buf < want && self.byte_pos < self.data.len() {
            self.bit_buf = (self.bit_buf << 8) | (self.data[self.byte_pos] as u64);
            self.byte_pos += 1;
            self.bits_in_buf += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u8) -> Result<u32, PkgError> {
        debug_assert!(n <= 32);
        if n == 0 {
            return Ok(0);
        }
        self.fill(n);
        if self.bits_in_buf < n {
            return Err(PkgError::DecompressError(String::from("truncated bzip2 bitstream")));
        }
        self.bits_in_buf -= n;
        let mask = if n == 32 { u32::MAX as u64 } else { (1u64 << n) - 1 };
        Ok(((self.bit_buf >> self.bits_in_buf) & mask) as u32)
    }

    #[inline]
    fn read_bit(&mut self) -> Result<u32, PkgError> {
        self.read_bits(1)
    }

    fn read_u48(&mut self) -> Result<u64, PkgError> {
        let hi = self.read_bits(24)? as u64;
        let lo = self.read_bits(24)? as u64;
        Ok((hi << 24) | lo)
    }

    fn align_byte(&mut self) {
        let drop_bits = self.bits_in_buf % 8;
        self.bits_in_buf -= drop_bits;
    }

    fn has_remaining_bytes(&self) -> bool {
        (self.bits_in_buf / 8) as usize + (self.data.len() - self.byte_pos) > 0
    }
}

struct HuffTable {
    min_len: usize,
    max_len: usize,
    limit: [i32; MAX_CODE_LEN + 2],
    base: [i32; MAX_CODE_LEN + 2],
    perm: [u16; MAX_ALPHA],
}

impl HuffTable {
    fn build(lengths: &[u8]) -> Result<Self, PkgError> {
        let alpha_size = lengths.len();
        let mut min_len = MAX_CODE_LEN;
        let mut max_len = 0usize;
        for &l in lengths {
            let lu = l as usize;
            if lu == 0 || lu > MAX_CODE_LEN {
                return Err(PkgError::DecompressError(String::from("invalid bzip2 huffman length")));
            }
            if lu < min_len {
                min_len = lu;
            }
            if lu > max_len {
                max_len = lu;
            }
        }
        let mut perm = [0u16; MAX_ALPHA];
        let mut pp = 0usize;
        for len in min_len..=max_len {
            for (sym, &l) in lengths.iter().enumerate().take(alpha_size) {
                if l as usize == len {
                    perm[pp] = sym as u16;
                    pp += 1;
                }
            }
        }
        let mut base = [0i32; MAX_CODE_LEN + 2];
        let mut limit = [0i32; MAX_CODE_LEN + 2];
        for &l in lengths {
            base[l as usize + 1] += 1;
        }
        for i in 1..=MAX_CODE_LEN + 1 {
            base[i] += base[i - 1];
        }
        let mut vec_code = 0i32;
        for i in min_len..=max_len {
            vec_code += base[i + 1] - base[i];
            limit[i] = vec_code - 1;
            vec_code <<= 1;
        }
        for i in (min_len + 1)..=max_len {
            base[i] = ((limit[i - 1] + 1) << 1) - base[i];
        }
        Ok(Self {
            min_len,
            max_len,
            limit,
            base,
            perm,
        })
    }

    #[inline]
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, PkgError> {
        let mut len = self.min_len;
        let mut code = br.read_bits(len as u8)? as i32;
        while code > self.limit[len] {
            len += 1;
            if len > self.max_len {
                return Err(PkgError::DecompressError(String::from("invalid bzip2 huffman code")));
            }
            code = (code << 1) | (br.read_bit()? as i32);
        }
        let idx = code - self.base[len];
        if idx < 0 || (idx as usize) >= MAX_ALPHA {
            return Err(PkgError::DecompressError(String::from("bzip2 huffman index OOB")));
        }
        Ok(self.perm[idx as usize])
    }
}

/// Active decoded BWT block streaming out through RLE1 expansion on demand.
struct DecodedBlock {
    tt: Vec<u32>,
    t_pos: u32,
    nblock_rem: usize,
    expected_crc: u32,
    running_crc: u32,
    last_byte: u8,
    run_count: u8,
    pending_repeats: u8,
}

impl DecodedBlock {
    #[inline]
    fn update_crc(&mut self, b: u8) {
        let idx = ((self.running_crc >> 24) as u8 ^ b) as usize;
        self.running_crc = (self.running_crc << 8) ^ CRC32_TABLE[idx];
    }

    #[inline]
    fn next_bwt_byte(&mut self) -> Option<u8> {
        if self.nblock_rem == 0 {
            return None;
        }
        self.nblock_rem -= 1;
        let b = (self.t_pos & 0xFF) as u8;
        self.t_pos = self.tt[(self.t_pos >> 8) as usize];
        Some(b)
    }

    fn read_into(&mut self, dst: &mut [u8]) -> Result<(usize, bool), PkgError> {
        let mut written = 0usize;
        while written < dst.len() {
            if self.pending_repeats > 0 {
                let b = self.last_byte;
                self.pending_repeats -= 1;
                dst[written] = b;
                self.update_crc(b);
                written += 1;
                continue;
            }
            let Some(b) = self.next_bwt_byte() else {
                let final_crc = !self.running_crc;
                if final_crc != self.expected_crc {
                    return Err(PkgError::DecompressError(format!(
                        "bzip2 block CRC mismatch: got {final_crc:#010x}, expected {:#010x}",
                        self.expected_crc
                    )));
                }
                return Ok((written, true));
            };
            if self.run_count == 4 {
                self.run_count = 0;
                self.pending_repeats = b;
                continue;
            }
            if self.run_count == 0 || b != self.last_byte {
                self.last_byte = b;
                self.run_count = 1;
            } else {
                self.run_count += 1;
            }
            dst[written] = b;
            self.update_crc(b);
            written += 1;
        }
        Ok((written, false))
    }
}

/// Streaming BZip2 decoder implementing [`ByteSource`].
pub struct Bzip2StreamReader<'a> {
    br: BitReader<'a>,
    block_size: usize,
    combined_crc: u32,
    in_stream: bool,
    eof: bool,
    cur_block: Option<DecodedBlock>,
}

impl<'a> Bzip2StreamReader<'a> {
    pub fn new(input: &'a [u8]) -> Result<Self, PkgError> {
        let mut r = Self {
            br: BitReader::new(input),
            block_size: 0,
            combined_crc: 0,
            in_stream: false,
            eof: false,
            cur_block: None,
        };
        r.start_member()?;
        Ok(r)
    }

    fn start_member(&mut self) -> Result<(), PkgError> {
        let b0 = self.br.read_bits(8)? as u8;
        let b1 = self.br.read_bits(8)? as u8;
        let b2 = self.br.read_bits(8)? as u8;
        let lvl = self.br.read_bits(8)? as u8;
        if b0 != b'B' || b1 != b'Z' || b2 != b'h' || !(b'1'..=b'9').contains(&lvl) {
            return Err(PkgError::DecompressError(String::from("invalid bzip2 stream header")));
        }
        self.block_size = ((lvl - b'0') as usize) * 100_000;
        self.combined_crc = 0;
        self.in_stream = true;
        Ok(())
    }

    fn decode_next_block(&mut self) -> Result<Option<DecodedBlock>, PkgError> {
        loop {
            if !self.in_stream {
                if !self.br.has_remaining_bytes() {
                    self.eof = true;
                    return Ok(None);
                }
                self.start_member()?;
            }
            let magic = self.br.read_u48()?;
            if magic == EOS_MAGIC {
                let stored_crc = self.br.read_bits(32)?;
                if stored_crc != self.combined_crc {
                    return Err(PkgError::DecompressError(format!(
                        "bzip2 stream CRC mismatch: got {:#010x}, expected {stored_crc:#010x}",
                        self.combined_crc
                    )));
                }
                self.br.align_byte();
                self.in_stream = false;
                continue;
            }
            if magic != BLOCK_MAGIC {
                return Err(PkgError::DecompressError(String::from("bad bzip2 block magic")));
            }

            let block_crc = self.br.read_bits(32)?;
            let randomized = self.br.read_bit()? != 0;
            if randomized {
                return Err(PkgError::DecompressError(String::from(
                    "legacy randomized bzip2 blocks unsupported",
                )));
            }
            let orig_ptr = self.br.read_bits(24)? as usize;

            // Symbol bitmap (16 groups of 16 symbols).
            let in_use_16 = self.br.read_bits(16)?;
            let mut seq_to_unseq = [0u8; 256];
            let mut n_in_use = 0usize;
            for i in 0..16 {
                if (in_use_16 & (1 << (15 - i))) != 0 {
                    let sub = self.br.read_bits(16)?;
                    for j in 0..16 {
                        if (sub & (1 << (15 - j))) != 0 {
                            seq_to_unseq[n_in_use] = (i * 16 + j) as u8;
                            n_in_use += 1;
                        }
                    }
                }
            }
            if n_in_use == 0 {
                return Err(PkgError::DecompressError(String::from("bzip2 empty symbol table")));
            }
            let alpha_size = n_in_use + 2;
            let eob = (alpha_size - 1) as u16;

            let n_groups = self.br.read_bits(3)? as usize;
            if !(2..=MAX_GROUPS).contains(&n_groups) {
                return Err(PkgError::DecompressError(String::from("invalid bzip2 n_groups")));
            }
            let n_selectors = self.br.read_bits(15)? as usize;
            if n_selectors == 0 {
                return Err(PkgError::DecompressError(String::from("zero bzip2 selectors")));
            }

            // Decode MTF selector list.
            let mut sel_mtf = [0u8, 1, 2, 3, 4, 5];
            let mut selectors = Vec::with_capacity(n_selectors);
            for _ in 0..n_selectors {
                let mut idx = 0usize;
                while self.br.read_bit()? != 0 {
                    idx += 1;
                    if idx >= n_groups {
                        return Err(PkgError::DecompressError(String::from("bzip2 selector OOB")));
                    }
                }
                let v = sel_mtf[idx];
                for j in (1..=idx).rev() {
                    sel_mtf[j] = sel_mtf[j - 1];
                }
                sel_mtf[0] = v;
                selectors.push(v);
            }

            // Decode delta-coded canonical Huffman lengths per group.
            let mut tables = Vec::with_capacity(n_groups);
            for _ in 0..n_groups {
                let mut curr = self.br.read_bits(5)? as i32;
                let mut lengths = vec![0u8; alpha_size];
                for slot in lengths.iter_mut() {
                    while self.br.read_bit()? != 0 {
                        if self.br.read_bit()? == 0 {
                            curr += 1;
                        } else {
                            curr -= 1;
                        }
                        if !(1..=MAX_CODE_LEN as i32).contains(&curr) {
                            return Err(PkgError::DecompressError(String::from(
                                "bzip2 huffman length out of range",
                            )));
                        }
                    }
                    *slot = curr as u8;
                }
                tables.push(HuffTable::build(&lengths)?);
            }

            // Decode RLE2 + MTF stream into BWT buffer.
            let mut mtf = [0u8; 256];
            for (i, slot) in mtf.iter_mut().enumerate().take(n_in_use) {
                *slot = i as u8;
            }
            let mut bwt = Vec::with_capacity(self.block_size.min(65536));
            let mut counts = [0usize; 256];
            let mut group_no = 0usize;
            let mut group_pos = 0usize;
            let mut cur_table = 0usize;

            let next_sym = |br: &mut BitReader<'_>,
                            gno: &mut usize,
                            gpos: &mut usize,
                            ct: &mut usize|
             -> Result<u16, PkgError> {
                if *gpos == 0 {
                    if *gno >= selectors.len() {
                        return Err(PkgError::DecompressError(String::from("bzip2 selector overrun")));
                    }
                    *ct = selectors[*gno] as usize;
                    *gno += 1;
                    *gpos = GROUP_SIZE;
                }
                *gpos -= 1;
                tables[*ct].decode(br)
            };

            let mut sym = next_sym(&mut self.br, &mut group_no, &mut group_pos, &mut cur_table)?;
            while sym != eob {
                if sym <= 1 {
                    let mut run = 0usize;
                    let mut shift = 0u32;
                    while sym <= 1 {
                        if shift >= 24 {
                            return Err(PkgError::DecompressError(String::from("bzip2 RLE2 overflow")));
                        }
                        run += ((sym as usize) + 1) << shift;
                        shift += 1;
                        sym = next_sym(&mut self.br, &mut group_no, &mut group_pos, &mut cur_table)?;
                    }
                    if bwt.len().saturating_add(run) > self.block_size {
                        return Err(PkgError::DecompressError(String::from("bzip2 block overflow")));
                    }
                    let ch = seq_to_unseq[mtf[0] as usize];
                    counts[ch as usize] += run;
                    bwt.resize(bwt.len() + run, ch);
                } else {
                    let idx = (sym - 1) as usize;
                    if idx >= n_in_use {
                        return Err(PkgError::DecompressError(String::from("bzip2 MTF index OOB")));
                    }
                    let mv = mtf[idx];
                    for j in (1..=idx).rev() {
                        mtf[j] = mtf[j - 1];
                    }
                    mtf[0] = mv;
                    let ch = seq_to_unseq[mv as usize];
                    if bwt.len() >= self.block_size {
                        return Err(PkgError::DecompressError(String::from("bzip2 block overflow")));
                    }
                    counts[ch as usize] += 1;
                    bwt.push(ch);
                    sym = next_sym(&mut self.br, &mut group_no, &mut group_pos, &mut cur_table)?;
                }
            }

            let nblock = bwt.len();
            if orig_ptr >= nblock && nblock > 0 {
                return Err(PkgError::DecompressError(String::from("bzip2 orig_ptr OOB")));
            }

            // Build compact O(N) inverse-BWT LF-mapping table `tt[pos] = (i << 8) | byte`.
            let mut cftab = [0usize; 256];
            let mut sum = 0usize;
            for i in 0..256 {
                cftab[i] = sum;
                sum += counts[i];
            }
            let mut tt = vec![0u32; nblock];
            for (i, &ch) in bwt.iter().enumerate() {
                let pos = cftab[ch as usize];
                cftab[ch as usize] = pos + 1;
                tt[pos] = ((i as u32) << 8) | (ch as u32);
            }
            let t_pos = if nblock > 0 { tt[orig_ptr] } else { 0 };
            self.combined_crc = self.combined_crc.rotate_left(1) ^ block_crc;

            return Ok(Some(DecodedBlock {
                tt,
                t_pos,
                nblock_rem: nblock,
                expected_crc: block_crc,
                running_crc: 0xFFFF_FFFF,
                last_byte: 0,
                run_count: 0,
                pending_repeats: 0,
            }));
        }
    }
}

impl ByteSource for Bzip2StreamReader<'_> {
    fn read(&mut self, dst: &mut [u8]) -> Result<usize, PkgError> {
        if dst.is_empty() || self.eof {
            return Ok(0);
        }
        let mut total = 0usize;
        while total < dst.len() {
            if self.cur_block.is_none() {
                match self.decode_next_block()? {
                    Some(blk) => self.cur_block = Some(blk),
                    None => break,
                }
            }
            let (n, done) = self.cur_block.as_mut().unwrap().read_into(&mut dst[total..])?;
            total += n;
            if done {
                self.cur_block = None;
            }
            if total > 0 && n == 0 && !done {
                break;
            }
        }
        Ok(total)
    }
}
