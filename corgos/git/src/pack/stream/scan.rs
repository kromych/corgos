//! Sequentially find zlib boundaries, then revisit only delta families.
//! One page per cache slot, independent of compressed repository size.
use super::super::{be32, Cursor, MAX_DISK_BYTES, MAX_DISK_OBJECTS, MAX_OBJECT};
use super::{Error, Kind, Oid, Result, DELTA, PACK};
use crate::PackReader;
use alloc::vec::Vec;
use corgos_sha1::Sha1;
use zlib_rs::{crc32::crc32, Inflate, InflateFlush, Status};

const PAGE: u64 = 64 * 1024;
const SLOTS: usize = 64;
const ZLIB: Error = Error::Invalid("zlib stream");

pub(super) enum Source {
    Plain(Kind),
    Offset(u64),
    Ref(Oid),
}

pub(super) struct Record {
    pub source: Source,
    pub end: u64,
    pub crc: u32,
    pub bytes: Vec<u8>,
}

struct Input<'a> {
    file: &'a mut dyn PackReader,
    pages: Vec<(u64, Vec<u8>)>,
    hashed: u64,
    digest: Sha1,
    end: u64,
}

impl Input<'_> {
    // The first pass reads aligned pages in order. Rereading a base
    // during delta resolution must not extend the pack digest.
    fn window(&mut self, at: u64) -> Result<&[u8]> {
        if at >= self.end {
            return Err(PACK);
        }
        let page = at / PAGE;
        let start = page * PAGE;
        let (slot, bytes) = &mut self.pages[page as usize % SLOTS];
        if *slot != start || bytes.is_empty() {
            let n = (self.end - start).min(PAGE) as usize;
            bytes.resize(n, 0);
            self.file.read_at(start, bytes)?;
            *slot = start;
            if self.hashed < start {
                return Err(PACK);
            }
            if self.hashed < start + n as u64 {
                self.digest.update(&bytes[(self.hashed - start) as usize..]);
                self.hashed = start + n as u64;
            }
        }
        Ok(&bytes[(at - start) as usize..])
    }
}

pub(super) struct Scan<'a> {
    input: Input<'a>,
    decoder: Inflate,
    pub count: usize,
    pub hash: Oid,
    remaining: u64,
    cache: Vec<u8>,
}

impl<'a> Scan<'a> {
    pub fn new(file: &'a mut dyn PackReader) -> Result<Self> {
        if file.len() > MAX_DISK_BYTES {
            return Err(Error::TooLarge);
        }
        let end = file.len().checked_sub(20).ok_or(PACK)?;
        if end < 12 {
            return Err(PACK);
        }
        let mut hash = Oid([0; 20]);
        file.read_at(end, &mut hash.0)?;
        let mut input = Input {
            file,
            end,
            hashed: 0,
            digest: Sha1::new(),
            pages: (0..SLOTS).map(|_| (0, Vec::new())).collect(),
        };
        let header = input.window(0)?;
        if &header[..4] != b"PACK" || !matches!(be32(header, 4)?, 2 | 3) {
            return Err(PACK);
        }
        let count = be32(header, 8)?;
        // A one-byte header and the shortest possible zlib stream.
        if count > MAX_DISK_OBJECTS || count as u64 > (end - 12) / 9 {
            return Err(PACK);
        }
        // Bound total output, including delta reconstruction and rereads.
        let remaining = (end * 128).clamp(512 << 20, 512 << 30);
        Ok(Self {
            input,
            decoder: Inflate::new(true, 15),
            count,
            hash,
            remaining,
            cache: Vec::new(),
        })
    }

    pub fn charge(&mut self, size: usize) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(size as u64)
            .ok_or(Error::TooLarge)?;
        Ok(())
    }

    pub fn recycle(&mut self, mut buf: Vec<u8>) {
        if buf.capacity() <= 1 << 20 && buf.capacity() > self.cache.capacity() {
            buf.clear();
            self.cache = buf;
        }
    }

    pub fn record(&mut self, offset: u64) -> Result<Record> {
        let mut header = [0; 32];
        let end = self.input.end;
        let bytes = self.input.window(offset)?;
        let bytes = if bytes.len() < header.len() && offset + (bytes.len() as u64) < end {
            let n = bytes.len();
            header[..n].copy_from_slice(bytes);
            let more = self.input.window(offset + n as u64)?;
            let end = header.len().min(n + more.len());
            header[n..end].copy_from_slice(&more[..end - n]);
            &header[..end]
        } else {
            bytes
        };
        let mut cursor = Cursor(bytes);
        let first = cursor.byte()?;
        let size = cursor.size(first, 4)?;
        let source = match (first >> 4) & 7 {
            1 => Source::Plain(Kind::Commit),
            2 => Source::Plain(Kind::Tree),
            3 => Source::Plain(Kind::Blob),
            4 => Source::Plain(Kind::Tag),
            6 => Source::Offset(offset.checked_sub(cursor.distance64()?).ok_or(DELTA)?),
            7 => Source::Ref(Oid(cursor.take(20)?.try_into().map_err(|_| DELTA)?)),
            _ => return Err(PACK),
        };
        let n = bytes.len() - cursor.0.len();
        let mut crc = crc32(0, &bytes[..n]);
        let mut at = offset + n as u64;
        self.charge(size)?;
        let mut out = core::mem::take(&mut self.cache);
        out.try_reserve_exact(size + 1)
            .map_err(|_| Error::OutOfMemory)?;
        out.resize(size + 1, 0);
        self.decoder.reset(true);
        loop {
            let input = self.input.window(at)?;
            let before = self.decoder.total_in();
            let pos = self.decoder.total_out() as usize;
            let status = self
                .decoder
                .decompress(input, &mut out[pos..], InflateFlush::NoFlush)
                .map_err(|_| ZLIB)?;
            let n = (self.decoder.total_in() - before) as usize;
            crc = crc32(crc, &input[..n]);
            at += n as u64;
            let produced = self.decoder.total_out() as usize;
            if produced > size || self.decoder.total_in() > (MAX_OBJECT + 65536) as u64 {
                return Err(Error::TooLarge);
            }
            match status {
                Status::StreamEnd if produced == size => {
                    out.truncate(size);
                    return Ok(Record {
                        source,
                        end: at,
                        crc,
                        bytes: out,
                    });
                }
                Status::Ok if n > 0 => (),
                _ => return Err(ZLIB),
            }
        }
    }

    pub fn check(&mut self, at: u64) -> Result<()> {
        if at != self.input.end
            || self.input.hashed != at
            || core::mem::take(&mut self.input.digest).finalize() != self.hash.0
        {
            return Err(PACK);
        }
        Ok(())
    }
}
