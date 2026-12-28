use super::{pack::Packs, text, Error, Fs, Repository, Result};
use alloc::{boxed::Box, format, vec, vec::Vec};
use core::{fmt, str::FromStr};
use corgos_sha1::{sha1, Sha1};
use miniz_oxide::{
    deflate::compress_to_vec_zlib,
    inflate::{
        core::{decompress, inflate_flags::*, DecompressorOxide},
        TINFLStatus,
    },
};

/// Bound individual files and every intermediate delta result independently.
// The pinned edk2-uefi repository includes 64 MiB pflash images.
pub const MAX_OBJECT: usize = 64 * 1024 * 1024;
const MAX_LOOSE: usize = MAX_OBJECT + 64 * 1024;

#[derive(Clone, Copy, Debug, PartialOrd, Ord, PartialEq, Eq)]
pub struct Oid(pub [u8; 20]);

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(core::str::from_utf8(&self.hex()).map_err(|_| fmt::Error)?)
    }
}

impl FromStr for Oid {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        fn digit(b: u8) -> Result<u8> {
            match b {
                b'0'..=b'9' => Ok(b - b'0'),
                b'a'..=b'f' => Ok(b - b'a' + 10),
                b'A'..=b'F' => Ok(b - b'A' + 10),
                _ => Err(Error::Invalid("object ID")),
            }
        }
        if s.len() != 40 {
            return Err(Error::Invalid("object ID"));
        }
        let mut id = [0; 20];
        for (byte, &[a, b]) in id.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
            *byte = (digit(a)? << 4) | digit(b)?;
        }
        Ok(Self(id))
    }
}

impl Oid {
    fn hex(self) -> [u8; 40] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0; 40];
        for (pair, b) in out.as_chunks_mut::<2>().0.iter_mut().zip(self.0) {
            *pair = [HEX[(b >> 4) as usize], HEX[(b & 15) as usize]];
        }
        out
    }

    pub(crate) fn path(self) -> alloc::string::String {
        let bytes = self.hex();
        let hex = core::str::from_utf8(&bytes).expect("ASCII hex");
        format!("objects/{}/{}", &hex[..2], &hex[2..])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Blob,
    Tree,
    Commit,
    Tag,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree => "tree",
            Self::Commit => "commit",
            Self::Tag => "tag",
        }
    }

    pub(crate) fn parse(name: &str) -> Result<Self> {
        match name {
            "blob" => Ok(Self::Blob),
            "tree" => Ok(Self::Tree),
            "commit" => Ok(Self::Commit),
            "tag" => Ok(Self::Tag),
            _ => Err(Error::Invalid("object type")),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Object {
    pub kind: Kind,
    pub data: Vec<u8>,
}

impl Object {
    fn header(&self) -> Result<alloc::string::String> {
        if self.data.len() > MAX_OBJECT {
            return Err(Error::TooLarge);
        }
        Ok(format!("{} {}\0", self.kind.name(), self.data.len()))
    }

    fn encode(&self) -> Result<Vec<u8>> {
        let header = self.header()?;
        let mut raw = Vec::with_capacity(header.len() + self.data.len());
        raw.extend_from_slice(header.as_bytes());
        raw.extend_from_slice(&self.data);
        Ok(raw)
    }

    pub fn id(&self) -> Result<Oid> {
        let mut hash = Sha1::new();
        hash.update(self.header()?.as_bytes());
        hash.update(&self.data);
        Ok(Oid(hash.finalize()))
    }

    fn decode(id: Oid, input: &[u8]) -> Result<Self> {
        let mut raw = inflate(input, MAX_OBJECT + 32)?;
        if Oid(sha1(&raw)) != id {
            return Err(Error::Invalid("object checksum"));
        }
        let end = raw
            .iter()
            .position(|&b| b == 0)
            .ok_or(Error::Invalid("object header"))?;
        let (name, size) = text(&raw[..end])?
            .split_once(' ')
            .ok_or(Error::Invalid("object header"))?;
        let kind = Kind::parse(name)?;
        let len = raw.len() - end - 1;
        if len > MAX_OBJECT || size != format!("{len}") {
            return Err(Error::Invalid("object size"));
        }
        raw.drain(..=end);
        Ok(Self { kind, data: raw })
    }
}

/// Decode one complete zlib stream. A second stream or trailing garbage
/// is corruption even when the hash of the first object matches.
fn inflate(input: &[u8], limit: usize) -> Result<Vec<u8>> {
    // Loose objects have no external size. Grow only as needed.
    let initial = (input.len() * 2).clamp(1, limit + 1);
    let (data, rest) = inflate_stream(input, limit, initial)?;
    if !rest.is_empty() {
        return Err(Error::Invalid("zlib stream"));
    }
    Ok(data)
}

/// Packet boundaries in an unindexed pack are defined by the zlib streams.
pub(crate) fn inflate_prefix(input: &[u8], size: usize) -> Result<(Vec<u8>, &[u8])> {
    if size > MAX_OBJECT {
        return Err(Error::TooLarge);
    }
    // Pack headers give the exact decoded size. Reserve one extra byte to
    // detect overflow without growing and copying the buffer mid-stream.
    inflate_stream(input, size, size + 1)
}

fn inflate_stream(mut input: &[u8], limit: usize, initial: usize) -> Result<(Vec<u8>, &[u8])> {
    let flags = TINFL_FLAG_PARSE_ZLIB_HEADER | TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let mut state = Box::<DecompressorOxide>::default();
    let mut out = vec![0; initial];
    let mut pos = 0;
    loop {
        let (status, used, wrote) = decompress(&mut state, input, &mut out, pos, flags);
        pos += wrote;
        input = &input[used..];
        if pos > limit {
            return Err(Error::TooLarge);
        }
        match status {
            TINFLStatus::Done => {
                out.truncate(pos);
                return Ok((out, input));
            }
            TINFLStatus::HasMoreOutput if out.len() <= limit => {
                out.resize((out.len() * 2).min(limit + 1), 0);
            }
            _ => return Err(Error::Invalid("zlib stream")),
        }
    }
}

impl<F: Fs> Repository<'_, F> {
    /// Only a newly copied, unpublished set of packs is known to have no
    /// loose objects. Reopening always restores loose-first lookup.
    pub(crate) fn load_fresh_packs(&self) -> Result<()> {
        self.packs
            .set(Packs::load(self, true)?)
            .map_err(|_| Error::Io)
    }

    pub fn object(&self, id: Oid) -> Result<Object> {
        if !self.packs.get().is_some_and(Packs::fresh) {
            if let Some(input) = self.optional(&id.path(), MAX_LOOSE)? {
                return Object::decode(id, &input);
            }
            if self.packs.get().is_none() {
                let packs = Packs::load(self, false)?;
                self.packs.set(packs).map_err(|_| Error::Io)?;
            }
        }
        self.packs.get().ok_or(Error::Io)?.object(id)
    }

    pub fn write_object(&self, object: &Object) -> Result<Oid> {
        let raw = object.encode()?;
        let id = Oid(sha1(&raw));
        match self.object(id) {
            Ok(existing) if &existing == object => (),
            Ok(_) => return Err(Error::Invalid("existing object")),
            Err(Error::NotFound) => self.publish(&id.path(), &compress_to_vec_zlib(&raw, 6))?,
            Err(e) => return Err(e),
        }
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_ids_round_trip_every_byte_and_reject_non_hex_pairs() {
        for b in 0..=255u8 {
            let id = Oid([b; 20]);
            let hex = format!("{b:02x}").repeat(20);
            assert_eq!(format!("{id}"), hex);
            assert_eq!(hex.parse(), Ok(id));
            assert_eq!(hex.to_ascii_uppercase().parse(), Ok(id));
        }
        for bad in ["+1", "g1", "0 ", "é", ""] {
            assert_eq!(
                format!("{}{bad}", "0".repeat(38)).parse::<Oid>(),
                Err(Error::Invalid("object ID"))
            );
        }
    }

    #[test]
    fn matching_hash_cannot_hide_a_bad_header_or_oversize_stream() {
        for raw in [&b"blob 01\0a"[..], b"blob 2\0a", b"bogus 1\0a", b"blob 0"] {
            assert!(Object::decode(Oid(sha1(raw)), &compress_to_vec_zlib(raw, 1)).is_err());
        }
        let input = compress_to_vec_zlib(&vec![0; 64 * 1024], 1);
        assert_eq!(inflate(&input, 1024), Err(Error::TooLarge));
        assert_eq!(inflate(&input, 64 * 1024).unwrap().len(), 64 * 1024);
        assert!("+000000000000000000000000000000000000000"
            .parse::<Oid>()
            .is_err());
    }
}
