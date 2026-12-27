//! Smart Git transfers carry a pack without a companion index. Learn record
//! boundaries from zlib, then resolve deltas against this pack only. We never
//! request thin packs. No remote offset or object ID is a local pathname.
use super::{
    be32, delta, sha1, BTreeMap, Cursor, Error, Fs, Kind, Object, Oid, Repository, Result, Vec,
    DELTA, MAX_DELTAS, MAX_OBJECTS, MAX_PACK_BYTES, PACK,
};
use crate::object::inflate_prefix;
use miniz_oxide::deflate::compress_to_vec_zlib;

const MAX_BYTES: usize = 512 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Base {
    Position(usize),
    Id(Oid),
}

struct Pending<'a> {
    offset: usize,
    compressed: &'a [u8],
    size: usize,
}

fn charge(left: &mut usize, n: usize) -> Result<()> {
    *left = left.checked_sub(n).ok_or(Error::TooLarge)?;
    Ok(())
}

/// Save validated objects, leaving all references and checkout paths to the
/// caller. Failed transfers may leave unreachable objects, as in a local push.
pub(crate) fn import(repo: &Repository<'_, impl Fs>, bytes: &[u8]) -> Result<BTreeMap<Oid, Kind>> {
    if bytes.len() > MAX_PACK_BYTES {
        return Err(Error::TooLarge);
    }
    if bytes.len() < 32 || &bytes[..4] != b"PACK" || !matches!(be32(bytes, 4)?, 2 | 3) {
        return Err(PACK);
    }
    let count = be32(bytes, 8)?;
    let end = bytes.len() - 20;
    if count > MAX_OBJECTS || sha1(&bytes[..end]) != bytes[end..] {
        return Err(PACK);
    }
    let mut entries = BTreeMap::new();
    let mut ready = Vec::new();
    let mut waiting: BTreeMap<Base, Vec<Pending<'_>>> = BTreeMap::new();
    let mut input = Cursor(&bytes[12..end]);
    let mut remaining = MAX_BYTES;
    let mut work = MAX_BYTES;
    for _ in 0..count {
        let offset = end - input.0.len();
        let first = input.byte()?;
        let size = input.size(first, 4)?;
        charge(&mut remaining, size)?;
        let kind = (first >> 4) & 7;
        let base = match kind {
            1..=4 => None,
            6 => Some(Base::Position(
                offset.checked_sub(input.distance()?).ok_or(DELTA)?,
            )),
            7 => Some(Base::Id(Oid(input
                .take(20)?
                .try_into()
                .map_err(|_| DELTA)?))),
            _ => return Err(PACK),
        };
        let (data, rest) = inflate_prefix(input.0, size)?;
        if data.len() != size {
            return Err(PACK);
        }
        if let Some(key) = base {
            let compressed = &input.0[..input.0.len() - rest.len()];
            waiting.entry(key).or_default().push(Pending {
                offset,
                compressed,
                size,
            });
        } else {
            let kind = match kind {
                1 => Kind::Commit,
                2 => Kind::Tree,
                3 => Kind::Blob,
                _ => Kind::Tag,
            };
            let id = repo.write_object(&Object { kind, data })?;
            if entries.insert(id, kind).is_some() {
                return Err(PACK);
            }
            ready.push((offset, id, 0));
        }
        input.0 = rest;
    }
    if !input.0.is_empty() {
        return Err(PACK);
    }
    // A REF_DELTA may precede its base. Visit each dependency at most once,
    // with separate budgets for expanded output and repeated base reads.
    while let Some((offset, id, depth)) = ready.pop() {
        for key in [Base::Position(offset), Base::Id(id)] {
            let Some(children) = waiting.remove(&key) else {
                continue;
            };
            if depth == MAX_DELTAS {
                return Err(Error::TooLarge);
            }
            let base = repo.object(id)?;
            charge(&mut work, base.data.len())?;
            for child in children {
                let instructions = Cursor(child.compressed).unpack(child.size)?;
                let data = delta(&base.data, &instructions)?;
                charge(&mut remaining, data.len())?;
                let kind = base.kind;
                let next = repo.write_object(&Object { kind, data })?;
                if entries.insert(next, kind).is_some() {
                    return Err(PACK);
                }
                ready.push((child.offset, next, depth + 1));
            }
        }
    }
    if !waiting.is_empty() || entries.len() != count {
        return Err(DELTA);
    }
    Ok(entries)
}

/// Emit ordinary non-delta pack entries. Never include objects merely
/// because they happen to share a local pack with the selected history.
pub(crate) struct Writer {
    bytes: Vec<u8>,
    count: usize,
    start: usize,
}

impl Writer {
    /// Append directly to the request. Large pushes need only one pack buffer.
    pub(crate) fn new(mut bytes: Vec<u8>) -> Self {
        let start = bytes.len();
        bytes.extend_from_slice(b"PACK\0\0\0\x02\0\0\0\0");
        Self {
            bytes,
            count: 0,
            start,
        }
    }

    pub(crate) fn push(&mut self, obj: &Object) -> Result<()> {
        if self.count >= MAX_OBJECTS {
            return Err(Error::TooLarge);
        }
        let kind = match obj.kind {
            Kind::Commit => 1,
            Kind::Tree => 2,
            Kind::Blob => 3,
            Kind::Tag => 4,
        };
        let mut n = obj.data.len();
        let mut b = kind << 4 | (n & 15) as u8;
        n >>= 4;
        while n != 0 {
            self.bytes.push(b | 128);
            b = (n & 127) as u8;
            n >>= 7;
        }
        self.bytes.push(b);
        let compressed = compress_to_vec_zlib(&obj.data, 6);
        if self.bytes.len() - self.start + compressed.len() + 20 > MAX_PACK_BYTES {
            return Err(Error::TooLarge);
        }
        self.bytes.extend_from_slice(&compressed);
        self.count += 1;
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Vec<u8> {
        self.bytes[self.start + 8..self.start + 12]
            .copy_from_slice(&(self.count as u32).to_be_bytes());
        self.bytes
            .extend_from_slice(&sha1(&self.bytes[self.start..]));
        self.bytes
    }
}
