//! Streaming `no_std + alloc` decompressors (`gzip`, `bzip2`, `xz` with LZMA2/`BCJ`, `zstd`)
//! and SHA-256 verification helpers.

use crate::bzip2::Bzip2StreamReader;
use crate::{ByteSource, PkgError};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use lzma_rust2::{Read as LzmaRead, XzReader};
use miniz_oxide::inflate::stream::{inflate, InflateState};
use miniz_oxide::{DataFormat, MZFlush, MZStatus};
use ruzstd::decoding::StreamingDecoder;
use ruzstd::io::Read as ZstdRead;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionKind {
    None,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
}

/// Auto-detect archive compression format from magic header bytes.
pub fn detect_compression(data: &[u8]) -> CompressionKind {
    if data.len() >= 2 && data[0] == 0x1F && data[1] == 0x8B {
        CompressionKind::Gzip
    } else if data.len() >= 4
        && data[0] == b'B'
        && data[1] == b'Z'
        && data[2] == b'h'
        && (b'1'..=b'9').contains(&data[3])
    {
        CompressionKind::Bzip2
    } else if data.len() >= 6 && data[..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        CompressionKind::Xz
    } else if data.len() >= 4 && data[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        CompressionKind::Zstd
    } else {
        CompressionKind::None
    }
}

/// Verify lowercase hex SHA-256 digest of `data` against `expected_hex`.
pub fn verify_sha256_hex(data: &[u8], expected_hex: &str) -> bool {
    let digest = Sha256::digest(data);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use core::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex.eq_ignore_ascii_case(expected_hex.trim())
}

/// Compute lowercase hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use core::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Streaming SHA-256 hasher for multi-gigabyte downloads and on-disk file verification.
pub struct Sha256Hasher {
    inner: Sha256,
}

impl Sha256Hasher {
    pub fn new() -> Self {
        Self {
            inner: Sha256::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finish_hex(self) -> String {
        let digest = self.inner.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use core::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Skip an RFC 1952 gzip header and return the offset of the raw deflate stream.
fn parse_gzip_header(data: &[u8]) -> Result<usize, PkgError> {
    if data.len() < 10 || data[0] != 0x1F || data[1] != 0x8B || data[2] != 8 {
        return Err(PkgError::DecompressError(String::from("invalid gzip header")));
    }
    let flg = data[3];
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        if pos + 2 > data.len() {
            return Err(PkgError::DecompressError(String::from("truncated gzip FEXTRA")));
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    if (flg & 0x08) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x10) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x02) != 0 {
        pos += 2;
    }
    if pos > data.len() {
        return Err(PkgError::DecompressError(String::from("truncated gzip header")));
    }
    Ok(pos)
}

/// Streaming RFC 1952 gzip decoder supporting concatenated multi-member streams.
///
/// Limitation: skips the 8-byte RFC 1952 trailer (`CRC32` + `ISIZE`) without validating it;
/// package integrity is verified separately via SHA-256.
pub struct GzipStreamReader<'a> {
    input: &'a [u8],
    pos: usize,
    decomp: Box<InflateState>,
    in_member: bool,
    eof: bool,
}

impl<'a> GzipStreamReader<'a> {
    pub fn new(input: &'a [u8]) -> Result<Self, PkgError> {
        let pos = parse_gzip_header(input)?;
        Ok(Self {
            input,
            pos,
            decomp: InflateState::new_boxed(DataFormat::Raw),
            in_member: true,
            eof: false,
        })
    }
}

impl ByteSource for GzipStreamReader<'_> {
    fn read(&mut self, dst: &mut [u8]) -> Result<usize, PkgError> {
        if dst.is_empty() || self.eof {
            return Ok(0);
        }
        loop {
            if !self.in_member {
                if self.pos >= self.input.len() {
                    self.eof = true;
                    return Ok(0);
                }
                let hdr_len = parse_gzip_header(&self.input[self.pos..])?;
                self.pos += hdr_len;
                self.decomp.reset(DataFormat::Raw);
                self.in_member = true;
            }
            let res = inflate(&mut self.decomp, &self.input[self.pos..], dst, MZFlush::None);
            self.pos += res.bytes_consumed;
            match res.status {
                Ok(MZStatus::Ok) => {
                    if res.bytes_written > 0 {
                        return Ok(res.bytes_written);
                    }
                    if res.bytes_consumed == 0 {
                        return Err(PkgError::DecompressError(String::from("truncated gzip stream")));
                    }
                }
                Ok(MZStatus::StreamEnd) => {
                    // Skip the 8-byte RFC 1952 trailer (`CRC32` + `ISIZE`); handle concatenated members.
                    self.pos = self.pos.saturating_add(8).min(self.input.len());
                    self.in_member = false;
                    if res.bytes_written > 0 {
                        return Ok(res.bytes_written);
                    }
                }
                Ok(MZStatus::NeedDict) => {
                    return Err(PkgError::DecompressError(String::from("unexpected deflate dict")));
                }
                Err(e) => {
                    return Err(PkgError::DecompressError(format!("gzip inflate error: {e:?}")));
                }
            }
        }
    }
}

/// Streaming auto-detecting decompressor (`None`, `Gzip`, `Bzip2`, `Xz`, `Zstd`).
pub enum AutoDecompressor<'a> {
    Raw(&'a [u8]),
    Gzip(GzipStreamReader<'a>),
    Bzip2(Box<Bzip2StreamReader<'a>>),
    Xz(Box<XzReader<&'a [u8]>>),
    Zstd(Box<StreamingDecoder<&'a [u8], ruzstd::decoding::FrameDecoder>>),
}

impl<'a> AutoDecompressor<'a> {
    pub fn new(input: &'a [u8]) -> Result<Self, PkgError> {
        match detect_compression(input) {
            CompressionKind::None => Ok(Self::Raw(input)),
            CompressionKind::Gzip => Ok(Self::Gzip(GzipStreamReader::new(input)?)),
            CompressionKind::Bzip2 => Ok(Self::Bzip2(Box::new(Bzip2StreamReader::new(input)?))),
            CompressionKind::Xz => Ok(Self::Xz(Box::new(XzReader::new(input, true)))),
            CompressionKind::Zstd => {
                let dec = StreamingDecoder::new(input)
                    .map_err(|e| PkgError::DecompressError(format!("zstd init: {e}")))?;
                Ok(Self::Zstd(Box::new(dec)))
            }
        }
    }
}

impl ByteSource for AutoDecompressor<'_> {
    fn read(&mut self, dst: &mut [u8]) -> Result<usize, PkgError> {
        match self {
            Self::Raw(slice) => {
                let n = dst.len().min(slice.len());
                dst[..n].copy_from_slice(&slice[..n]);
                *slice = &slice[n..];
                Ok(n)
            }
            Self::Gzip(gz) => gz.read(dst),
            Self::Bzip2(bz) => bz.read(dst),
            Self::Xz(xz) => xz
                .read(dst)
                .map_err(|e| PkgError::DecompressError(format!("xz decode: {e:?}"))),
            Self::Zstd(zs) => zs
                .read(dst)
                .map_err(|e| PkgError::DecompressError(format!("zstd decode: {e:?}"))),
        }
    }
}

/// Default upper bound (128 MiB) for [`decompress_all`] to block decompression bombs.
pub const MAX_DECOMPRESS_BYTES: usize = 128 * 1024 * 1024;

/// Decompress `input` into memory, aborting if uncompressed output exceeds `max_bytes`.
pub fn decompress_all_bounded(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, PkgError> {
    let mut reader = AutoDecompressor::new(input)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(PkgError::DecompressError(String::from(
                "decompression output limit exceeded",
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Convenience helper for small/medium buffers (e.g. `Packages.gz` tests), bounded to
/// [`MAX_DECOMPRESS_BYTES`].
pub fn decompress_all(input: &[u8]) -> Result<Vec<u8>, PkgError> {
    decompress_all_bounded(input, MAX_DECOMPRESS_BYTES)
}
