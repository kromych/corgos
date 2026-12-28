//! Sequentially find zlib boundaries, then revisit only delta families.
//! One page per cache slot, independent of compressed repository size.
use super::super::{be32, Cursor, MAX_DISK_BYTES, MAX_DISK_OBJECTS, MAX_OBJECT};
use super::{Error, Kind, Oid, Result, DELTA, PACK};
use crate::PackReader;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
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

pub(super) enum Reader<'a> {
    File(&'a mut dyn PackReader),
    #[cfg(any(
        target_os = "macos",
        all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
    ))]
    Receiving(&'a mut dyn super::Incoming),
}

struct Input<'a> {
    source: Reader<'a>,
    pages: Vec<(u64, Vec<u8>)>,
    hashed: u64,
    digest: Sha1,
    end: u64,
}

impl<'a> Input<'a> {
    fn new(source: Reader<'a>, end: u64, hashed: u64) -> Self {
        Self {
            source,
            end,
            hashed,
            digest: Sha1::new(),
            pages: (0..SLOTS).map(|_| (0, Vec::new())).collect(),
        }
    }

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
            match &mut self.source {
                Reader::File(file) => file.read_at(start, bytes)?,
                #[cfg(any(
                    target_os = "macos",
                    all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
                ))]
                Reader::Receiving(stream) => {
                    if self.hashed != start {
                        return Err(PACK);
                    }
                    let read = stream.next(bytes)?;
                    if read > n {
                        return Err(PACK);
                    }
                    if read < n {
                        self.end = start + read as u64;
                        bytes.truncate(read);
                        if at > self.end {
                            return Err(PACK);
                        }
                    }
                }
            }
            *slot = start;
            if self.hashed < start {
                return Err(PACK);
            }
            if self.hashed < start + bytes.len() as u64 {
                self.digest.update(&bytes[(self.hashed - start) as usize..]);
                self.hashed = start + bytes.len() as u64;
            }
        }
        Ok(&bytes[(at - start) as usize..])
    }
}

pub(super) struct Scan<'a> {
    input: Input<'a>,
    decoder: Inflate,
    pub count: usize,
    charged: u64,
    shared: Option<&'a AtomicU64>,
    cache: Vec<u8>,
}

// The exact input size is unknown during an overlapped scan. Enforce
// the absolute ceiling then recheck the ratio at the verified trailer.
fn allowance(end: u64) -> u64 {
    (end * 128).clamp(512 << 20, 512 << 30)
}

impl<'a> Scan<'a> {
    pub fn new(source: Reader<'a>) -> Result<Self> {
        let end = match &source {
            #[cfg(any(
                target_os = "macos",
                all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
            ))]
            Reader::Receiving(_) => MAX_DISK_BYTES - 20,
            Reader::File(file) => {
                if file.len() > MAX_DISK_BYTES {
                    return Err(Error::TooLarge);
                }
                file.len().checked_sub(20).ok_or(PACK)?
            }
        };
        let mut input = Input::new(source, end, 0);
        let header = input.window(0)?;
        if header.len() < 12 || &header[..4] != b"PACK" || !matches!(be32(header, 4)?, 2 | 3) {
            return Err(PACK);
        }
        let count = be32(header, 8)?;
        // A one-byte header and the shortest possible zlib stream.
        if count > MAX_DISK_OBJECTS || count as u64 > (input.end - 12) / 9 {
            return Err(PACK);
        }
        Ok(Self {
            input,
            decoder: Inflate::new(true, 15),
            count,
            charged: 0,
            shared: None,
            cache: Vec::new(),
        })
    }

    pub fn reread(file: &'a mut dyn PackReader, count: usize, remaining: &'a AtomicU64) -> Self {
        let end = file.len() - 20;
        Self {
            input: Input::new(Reader::File(file), end, end),
            decoder: Inflate::new(true, 15),
            count,
            charged: 0,
            shared: Some(remaining),
            cache: Vec::new(),
        }
    }

    pub fn charge(&mut self, size: usize) -> Result<()> {
        if let Some(remaining) = self.shared {
            remaining
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    n.checked_sub(size as u64)
                })
                .map_err(|_| Error::TooLarge)?;
        } else {
            self.charged += size as u64;
            if self.charged > allowance(self.input.end) {
                return Err(Error::TooLarge);
            }
        }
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
        let next = offset + bytes.len() as u64;
        let bytes = if bytes.len() < header.len() && next < end && next.is_multiple_of(PAGE) {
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

    pub fn check(&mut self, at: u64) -> Result<(Oid, u64)> {
        if self.input.hashed != at {
            return Err(PACK);
        }
        let hash = match &mut self.input.source {
            Reader::File(file) => {
                if at != self.input.end {
                    return Err(PACK);
                }
                let mut hash = Oid([0; 20]);
                file.read_at(at, &mut hash.0)?;
                hash
            }
            #[cfg(any(
                target_os = "macos",
                all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
            ))]
            Reader::Receiving(stream) => stream.finish()?,
        };
        if core::mem::take(&mut self.input.digest).finalize() != hash.0 {
            return Err(PACK);
        }
        let remaining = allowance(at)
            .checked_sub(self.charged)
            .ok_or(Error::TooLarge)?;
        Ok((hash, remaining))
    }
}
