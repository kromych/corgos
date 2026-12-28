//! Smart Git transfers carry a pack without a companion index. Learn record
//! boundaries from zlib, then resolve deltas against this pack only. We never
//! request thin packs. No remote offset or object ID is a local pathname.
use super::{
    be32, delta, sha1, BTreeMap, Cursor, Error, Fs, Kind, Object, Oid, Pack, Packs, Repository,
    Result, Vec, DELTA, MAX_DELTAS, MAX_OBJECTS, MAX_PACK_BYTES, PACK,
};
use crate::{object::inflate_prefix, PackWriter};
use alloc::format;
use corgos_abi::crash::{crc32_finalize, crc32_update};
use corgos_sha1::Sha1;
use miniz_oxide::deflate::compress_to_vec_zlib;

const MAX_BYTES: usize = 512 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Base {
    Position(usize),
    Id(Oid),
}

struct Pending<'a> {
    position: usize,
    compressed: &'a [u8],
    size: usize,
}

fn charge(left: &mut usize, n: usize) -> Result<()> {
    *left = left.checked_sub(n).ok_or(Error::TooLarge)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Storage {
    NewClone,
    Fetch,
}

impl Storage {
    fn record(self, repo: &Repository<'_, impl Fs>, object: &Object) -> Result<Oid> {
        match self {
            Self::NewClone => object.id(),
            Self::Fetch => repo.write_object(object),
        }
    }
}

/// Generate a Git v2 index from the validated record boundaries. The pack
/// size limit guarantees every offset fits the short (31-bit) offset table.
fn index(pack: &Pack, hash: Oid) -> Vec<u8> {
    let mut idx = Vec::with_capacity(1072 + 28 * pack.positions.len());
    idx.extend_from_slice(b"\xfftOc\0\0\0\x02");
    let mut fanout = [0u32; 256];
    for id in pack.positions.keys() {
        fanout[id.0[0] as usize] += 1;
    }
    let mut total = 0;
    for n in fanout {
        total += n;
        idx.extend_from_slice(&total.to_be_bytes());
    }
    for id in pack.positions.keys() {
        idx.extend_from_slice(&id.0);
    }
    for &pos in pack.positions.values() {
        let record = &pack.bytes[pack.offsets[pos]..pack.offsets[pos + 1]];
        idx.extend_from_slice(&crc32_finalize(crc32_update(!0, record)).to_be_bytes());
    }
    for &pos in pack.positions.values() {
        idx.extend_from_slice(&(pack.offsets[pos] as u32).to_be_bytes());
    }
    idx.extend_from_slice(&hash.0);
    idx.extend_from_slice(&sha1(&idx));
    idx
}

/// Save validated objects, leaving all references and checkout paths to the
/// caller. Failed transfers may leave unreachable objects, as in a local push.
pub(crate) fn import(
    repo: &Repository<'_, impl Fs>,
    bytes: Vec<u8>,
    storage: Storage,
    checkout: &mut crate::checkout::Ready,
) -> Result<BTreeMap<Oid, Kind>> {
    if bytes.len() > MAX_PACK_BYTES {
        return Err(Error::TooLarge);
    }
    if bytes.len() < 32 || &bytes[..4] != b"PACK" || !matches!(be32(&bytes, 4)?, 2 | 3) {
        return Err(PACK);
    }
    let count = be32(&bytes, 8)?;
    let end = bytes.len() - 20;
    let hash = Oid(sha1(&bytes[..end]));
    if count > MAX_OBJECTS || hash.0 != bytes[end..] {
        return Err(PACK);
    }
    let mut pack = Pack {
        bytes,
        offsets: Vec::with_capacity(count + 1),
        positions: BTreeMap::new(),
    };
    let mut entries = BTreeMap::new();
    let mut ready = Vec::new();
    let mut waiting: BTreeMap<Base, Vec<Pending<'_>>> = BTreeMap::new();
    let mut input = Cursor(&pack.bytes[12..end]);
    let mut remaining = MAX_BYTES;
    let mut work = MAX_BYTES;
    for position in 0..count {
        let offset = end - input.0.len();
        pack.offsets.push(offset);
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
                position,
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
            let obj = Object { kind, data };
            let id = storage.record(repo, &obj)?;
            checkout.record(id, &obj);
            if entries.insert(id, kind).is_some() {
                return Err(PACK);
            }
            if storage == Storage::NewClone {
                pack.positions.insert(id, position);
            }
            ready.push((position, id, 0));
        }
        input.0 = rest;
    }
    if !input.0.is_empty() {
        return Err(PACK);
    }
    pack.offsets.push(end);
    // A REF_DELTA may precede its base. Visit each dependency at most once,
    // with separate budgets for expanded output and repeated base reads.
    while let Some((position, id, depth)) = ready.pop() {
        let offset = pack.offsets[position];
        for key in [Base::Position(offset), Base::Id(id)] {
            let Some(children) = waiting.remove(&key) else {
                continue;
            };
            if depth == MAX_DELTAS {
                return Err(Error::TooLarge);
            }
            let base = match storage {
                // The chain to this base is resolved. Count the work of
                // replaying its ancestors without retaining expanded blobs.
                Storage::NewClone => pack.decode(position, |n| charge(&mut work, n))?,
                Storage::Fetch => {
                    let base = repo.object(id)?;
                    charge(&mut work, base.data.len())?;
                    base
                }
            };
            for child in children {
                let instructions = Cursor(child.compressed).unpack(child.size)?;
                let data = delta(&base.data, &instructions)?;
                charge(&mut remaining, data.len())?;
                let kind = base.kind;
                let obj = Object { kind, data };
                let next = storage.record(repo, &obj)?;
                checkout.record(next, &obj);
                if entries.insert(next, kind).is_some() {
                    return Err(PACK);
                }
                if storage == Storage::NewClone {
                    pack.positions.insert(next, child.position);
                }
                ready.push((child.position, next, depth + 1));
            }
        }
    }
    if !waiting.is_empty() || entries.len() != count {
        return Err(DELTA);
    }
    if storage == Storage::NewClone {
        // A fresh destination has no older packs to invalidate. Publish the
        // index last and reuse the received bytes for validation and checkout.
        let stem = format!("objects/pack/pack-{hash}");
        repo.io.received(pack.bytes.len() as u64);
        repo.publish(&format!("{stem}.pack"), &pack.bytes)?;
        repo.publish(&format!("{stem}.idx"), &index(&pack, hash))?;
        repo.packs
            .set(Packs::Received(pack))
            .map_err(|_| Error::Io)?;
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
    pub(crate) fn new(mut bytes: Vec<u8>) -> Self {
        let start = bytes.len();
        bytes.extend_from_slice(b"PACK\0\0\0\x02\0\0\0\0");
        Self {
            bytes,
            count: 0,
            start,
        }
    }

    pub(crate) fn fits_prefix(&self, obj: &Object) -> bool {
        self.bytes.len() + obj.data.len() <= 1024 * 1024
    }

    fn record(obj: &Object, write: &mut PackWriter<'_>) -> Result<()> {
        let kind = match obj.kind {
            Kind::Commit => 1,
            Kind::Tree => 2,
            Kind::Blob => 3,
            Kind::Tag => 4,
        };
        let mut header = [0u8; 12];
        let mut n = obj.data.len();
        let mut b = kind << 4 | (n & 15) as u8;
        n >>= 4;
        let mut i = 0;
        while n != 0 {
            header[i] = b | 128;
            i += 1;
            b = (n & 127) as u8;
            n >>= 7;
        }
        header[i] = b;
        write(&header[..=i])?;
        write(&compress_to_vec_zlib(&obj.data, 6))
    }

    pub(crate) fn push(&mut self, obj: &Object) -> Result<()> {
        if self.count >= MAX_OBJECTS {
            return Err(Error::TooLarge);
        }
        Self::record(obj, &mut |data| {
            if self.bytes.len() - self.start + data.len() + 20 > MAX_PACK_BYTES {
                return Err(Error::TooLarge);
            }
            self.bytes.extend_from_slice(data);
            Ok(())
        })?;
        self.count += 1;
        Ok(())
    }

    fn set_count(&mut self, count: usize) {
        self.bytes[self.start + 8..self.start + 12].copy_from_slice(&(count as u32).to_be_bytes());
    }

    pub(crate) fn finish(mut self) -> Vec<u8> {
        self.set_count(self.count);
        self.bytes
            .extend_from_slice(&sha1(&self.bytes[self.start..]));
        self.bytes
    }

    /// The walk already bounded and verified these IDs. Read them back
    /// individually so the full request never has to fit in memory.
    pub(crate) fn spool(
        mut self,
        repo: &Repository<'_, impl Fs>,
        rest: &[Oid],
        write: &mut PackWriter<'_>,
    ) -> Result<u64> {
        let count = self.count + rest.len();
        if count > MAX_OBJECTS {
            return Err(Error::TooLarge);
        }
        self.set_count(count);
        let mut digest = Sha1::new();
        digest.update(&self.bytes[self.start..]);
        let mut len = self.bytes.len() as u64;
        const BLOCK: usize = 256 * 1024;
        let mut buf = Vec::with_capacity(BLOCK);
        let mut append = |mut data: &[u8]| {
            while !data.is_empty() {
                let n = data.len().min(BLOCK - buf.len());
                buf.extend_from_slice(&data[..n]);
                data = &data[n..];
                if buf.len() == BLOCK {
                    write(&buf)?;
                    buf.clear();
                }
            }
            Ok(())
        };
        append(&self.bytes)?;
        for &id in rest {
            Self::record(&repo.object(id)?, &mut |data| {
                len += data.len() as u64;
                digest.update(data);
                append(data)
            })?;
        }
        append(&digest.finalize())?;
        if !buf.is_empty() {
            write(&buf)?;
        }
        Ok(len + 20)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn a_valid_index_checksum_does_not_verify_its_object_ids() {
        let mut writer = Writer::new(Vec::new());
        writer
            .push(&Object {
                kind: Kind::Blob,
                data: b"file".to_vec(),
            })
            .unwrap();
        let bytes = writer.finish();
        let end = bytes.len() - 20;
        let hash = Oid(sha1(&bytes[..end]));
        let wrong = Oid([1; 20]);
        let pack = Pack {
            bytes,
            offsets: vec![12, end],
            positions: BTreeMap::from([(wrong, 0)]),
        };
        let idx = index(&pack, hash);
        let indexed = Packs::Indexed {
            memory: vec![Pack::parse(hash, pack.bytes, &idx).unwrap()].into(),
            disk: Default::default(),
            fresh: false,
        };
        assert_eq!(
            indexed.object(wrong),
            Err(Error::Invalid("packed object checksum"))
        );
    }
}
