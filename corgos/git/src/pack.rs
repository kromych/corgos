//! Read SHA-1 packfiles using version 2 indexes. All input is bounded,
//! including delta reconstruction. Untrusted pack bytes never name a file.

use super::{
    join, object::inflate_prefix, Entry, Error, Fs, Kind, Object, Oid, Repository, Result,
    MAX_OBJECT,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    sync::Arc,
    vec::Vec,
};
use core::cell::RefCell;
use corgos_sha1::sha1;

mod disk;
pub(crate) use disk::check_pair;
pub(crate) mod stream;
pub(crate) mod wire;

pub(crate) const MAX_PACK_BYTES: usize = 64 * 1024 * 1024;
const MAX_OBJECTS: usize = 100_000;
pub(crate) const MAX_DISK_BYTES: u64 = 32 * 1024 * 1024 * 1024;
pub(crate) const MAX_DISK_OBJECTS: usize = 32 * 1024 * 1024;
pub(crate) const MAX_PACKS: usize = 64;
const MAX_DELTAS: usize = 64;
const TABLE: usize = 8 + 256 * 4;
const PACK: Error = Error::Invalid("pack");
const INDEX: Error = Error::Invalid("pack index");
const DELTA: Error = Error::Invalid("pack delta");

/// Which edges may leave this pack. Only a negotiated partial clone may
/// omit blobs or the parents of specific shallow commits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Graph {
    Complete,
    Incremental,
    Partial {
        shallow: Arc<BTreeSet<Oid>>,
        omit_blobs: bool,
    },
}

pub(crate) enum Packs {
    /// Only the unpublished clone holds this immutable, fully verified pack.
    Received(Pack),
    /// Keep small, fully verified packs alongside file-backed large packs.
    Indexed {
        memory: Arc<Vec<Pack>>,
        disk: RefCell<Vec<disk::DiskPack>>,
        fresh: bool,
    },
}

pub(crate) struct Pack {
    bytes: Vec<u8>,
    /// End sentinel points to the checksum at the end of the pack.
    offsets: Vec<usize>,
    positions: BTreeMap<Oid, usize>,
}

impl Packs {
    pub(crate) fn load<F: Fs>(repo: &Repository<'_, F>, fresh: bool) -> Result<Self> {
        let dir = join(&repo.dir, "objects/pack");
        let names = match repo.fs.kind(&dir)? {
            None => Vec::new(),
            Some(Entry::Directory) => repo.fs.list(&dir)?,
            _ => return Err(Error::Invalid("pack directory")),
        };
        let mut packs = Vec::new();
        let mut bytes_left = MAX_PACK_BYTES;
        let mut objects_left = MAX_OBJECTS;
        let mut large = Vec::new();
        let mut disk_bytes = MAX_DISK_BYTES;
        let mut disk_objects = MAX_DISK_OBJECTS;
        for name in names {
            let Some(stem) = name.strip_suffix(".idx") else {
                continue;
            };
            let id: Oid = stem.strip_prefix("pack-").ok_or(INDEX)?.parse()?;
            if packs.len() + large.len() >= MAX_PACKS {
                return Err(Error::TooLarge);
            }
            let idx_path = format!("objects/pack/{name}");
            let pack_path = format!("objects/pack/{stem}.pack");
            let read = || {
                let idx = repo.read(&idx_path, 1072 + 36 * objects_left)?;
                if idx.len() >= TABLE && be32(&idx, TABLE - 4)? > objects_left {
                    return Err(Error::TooLarge);
                }
                let bytes = repo.read(&pack_path, bytes_left)?;
                Pack::parse(id, bytes, &idx)
            };
            let (bytes, count) = match read() {
                Ok(pack) => {
                    bytes_left -= pack.bytes.len();
                    objects_left -= pack.positions.len();
                    let size = (pack.bytes.len() as u64, pack.positions.len());
                    packs.push(pack);
                    size
                }
                Err(Error::TooLarge) => {
                    let pack = disk::DiskPack::open(repo, id, &idx_path, &pack_path)?;
                    let size = (pack.bytes(), pack.count());
                    large.push(pack);
                    size
                }
                Err(Error::NotFound) => return Err(PACK),
                Err(e) => return Err(e),
            };
            disk_bytes = disk_bytes.checked_sub(bytes).ok_or(Error::TooLarge)?;
            disk_objects = disk_objects.checked_sub(count).ok_or(Error::TooLarge)?;
        }
        Ok(Self::Indexed {
            memory: Arc::new(packs),
            disk: RefCell::new(large),
            fresh,
        })
    }

    // A verified tip response contains every ID requested in this batch.
    // Open just that pair and share the verified offsets with its readers.
    pub(crate) fn tip(
        repo: &Repository<'_, impl Fs>,
        hash: Oid,
        offsets: &Arc<BTreeMap<Oid, u64>>,
    ) -> Result<Self> {
        let mut pack = Self::tip_reader(repo, hash)?;
        pack.tip = offsets.clone();
        Ok(Self::Indexed {
            memory: Arc::default(),
            disk: RefCell::new(alloc::vec![pack]),
            fresh: true,
        })
    }

    pub(crate) fn tip_reader(repo: &Repository<'_, impl Fs>, hash: Oid) -> Result<disk::DiskPack> {
        let stem = format!("objects/pack/pack-{hash}");
        disk::DiskPack::open(repo, hash, &format!("{stem}.idx"), &format!("{stem}.pack"))
    }

    pub(crate) fn fork(&self) -> Option<Self> {
        let Self::Indexed {
            memory,
            disk,
            fresh,
        } = self
        else {
            return None;
        };
        let disk = disk.borrow();
        // Each worker needs its own decoder and 256 KiB page cache per pack.
        if (disk.is_empty() && (!fresh || memory.is_empty())) || disk.len() > 4 {
            return None;
        }
        Some(Self::Indexed {
            memory: Arc::clone(memory),
            disk: RefCell::new(
                disk.iter()
                    .map(disk::DiskPack::fork)
                    .collect::<Option<_>>()?,
            ),
            fresh: *fresh,
        })
    }

    pub(crate) fn fresh(&self) -> bool {
        matches!(self, Self::Received(_) | Self::Indexed { fresh: true, .. })
    }

    pub(crate) fn count(&self) -> usize {
        match self {
            Self::Received(pack) => pack.positions.len(),
            Self::Indexed { memory, disk, .. } => {
                memory.iter().map(|p| p.positions.len()).sum::<usize>()
                    + disk
                        .borrow()
                        .iter()
                        .map(disk::DiskPack::count)
                        .sum::<usize>()
            }
        }
    }

    /// Identify missing checkout blobs without decoding any file contents.
    pub(crate) fn missing(
        &self,
        ids: BTreeSet<Oid>,
        progress: &mut crate::progress::Meter<'_>,
    ) -> Result<Vec<Oid>> {
        let mut ids: Vec<_> = ids.into_iter().collect();
        let packs = match self {
            Self::Received(pack) => core::slice::from_ref(pack),
            Self::Indexed { memory, disk, .. } => {
                for pack in disk.borrow_mut().iter_mut() {
                    pack.keep_missing(&mut ids, progress)?;
                }
                memory.as_slice()
            }
        };
        for pack in packs {
            ids.retain(|id| !pack.positions.contains_key(id));
        }
        Ok(ids)
    }

    /// Check every store, including possible copies of a single object in
    /// multiple packs. The caller rejects the first distinct second ID.
    pub(crate) fn prefix(
        &self,
        first: Oid,
        last: Oid,
        mut visit: impl FnMut(Oid) -> Result<()>,
    ) -> Result<()> {
        let packs = match self {
            Self::Received(pack) => core::slice::from_ref(pack),
            Self::Indexed { memory, disk, .. } => {
                for pack in disk.borrow_mut().iter_mut() {
                    pack.prefix(first, last, &mut visit)?;
                }
                memory.as_slice()
            }
        };
        for pack in packs {
            for (&id, _) in pack.positions.range(first..=last) {
                visit(id)?;
            }
        }
        Ok(())
    }

    pub(crate) fn object(&self, id: Oid) -> Result<Object> {
        let indexed = match self {
            Self::Received(pack) => {
                // Import derived each ID from the very same bytes and resolved
                // all delta chains. No disk index was involved in this lookup.
                let &position = pack.positions.get(&id).ok_or(Error::NotFound)?;
                return pack.decode(position, |_| Ok(()));
            }
            Self::Indexed { memory, disk, .. } => {
                for pack in disk.borrow_mut().iter_mut() {
                    if let Some(obj) = pack.object(id)? {
                        return Ok(obj);
                    }
                }
                memory.as_slice()
            }
        };
        for pack in indexed {
            if let Some(&position) = pack.positions.get(&id) {
                let obj = pack.decode(position, |_| Ok(()))?;
                if obj.id()? != id {
                    return Err(Error::Invalid("packed object checksum"));
                }
                return Ok(obj);
            }
        }
        Err(Error::NotFound)
    }
}

fn be32(bytes: &[u8], offset: usize) -> Result<usize> {
    let word = bytes.get(offset..offset + 4).ok_or(INDEX)?;
    Ok(u32::from_be_bytes(word.try_into().map_err(|_| INDEX)?) as usize)
}

// All index arithmetic is bounded by MAX_DISK_OBJECTS, even on 32-bit hosts.
fn wide_offsets(len: u64, count: usize) -> Result<usize> {
    let extra = len
        .checked_sub((TABLE + 28 * count + 40) as u64)
        .ok_or(INDEX)?;
    if extra % 8 != 0 || extra / 8 > count as u64 {
        return Err(INDEX);
    }
    Ok((extra / 8) as usize)
}

fn wide_position(count: usize, wide: usize, encoded: usize) -> Result<usize> {
    let slot = encoded & 0x7fff_ffff;
    if slot >= wide {
        return Err(INDEX);
    }
    Ok(TABLE + 28 * count + 8 * slot)
}

impl Pack {
    fn parse(hash: Oid, bytes: Vec<u8>, idx: &[u8]) -> Result<Self> {
        if bytes.len() < 32 || &bytes[..4] != b"PACK" || !matches!(be32(&bytes, 4)?, 2 | 3) {
            return Err(PACK);
        }
        let count = be32(&bytes, 8)?;
        let end = bytes.len() - 20;
        if count > MAX_OBJECTS || bytes[end..] != hash.0 || sha1(&bytes[..end]) != hash.0 {
            return Err(PACK);
        }
        let wide = wide_offsets(idx.len() as u64, count)?;
        if &idx[..8] != b"\xfftOc\x00\x00\x00\x02"
            || idx[idx.len() - 40..idx.len() - 20] != hash.0
            || sha1(&idx[..idx.len() - 20]) != idx[idx.len() - 20..]
        {
            return Err(INDEX);
        }
        let mut entries = Vec::with_capacity(count);
        let mut fanout = [0usize; 256];
        let mut prev = None;
        for i in 0..count {
            let start = TABLE + 20 * i;
            let id = Oid(idx[start..start + 20].try_into().map_err(|_| INDEX)?);
            let mut offset = be32(idx, TABLE + 24 * count + 4 * i)?;
            if offset & (1 << 31) != 0 {
                let at = wide_position(count, wide, offset)?;
                let raw = idx[at..at + 8].try_into().map_err(|_| INDEX)?;
                offset = usize::try_from(u64::from_be_bytes(raw)).map_err(|_| INDEX)?;
            }
            if prev.is_some_and(|old| old >= id) || !(12..end).contains(&offset) {
                return Err(INDEX);
            }
            prev = Some(id);
            fanout[id.0[0] as usize] += 1;
            entries.push((offset, id));
        }
        let mut total = 0;
        for (i, length) in fanout.iter().enumerate() {
            total += length;
            if be32(idx, 8 + i * 4)? != total {
                return Err(INDEX);
            }
        }
        entries.sort_unstable();
        let mut offsets = Vec::with_capacity(count + 1);
        let mut positions = BTreeMap::new();
        for (i, (off, id)) in entries.into_iter().enumerate() {
            if offsets.last() == Some(&off) {
                return Err(INDEX);
            }
            positions.insert(id, i);
            offsets.push(off);
        }
        offsets.push(end);
        if offsets[0] != 12 {
            return Err(INDEX);
        }
        Ok(Self {
            bytes,
            offsets,
            positions,
        })
    }

    /// Walk back to the base with a bounded stack of compressed spans.
    /// Inflate deltas one by one, never keeping a chain of expanded blobs.
    fn decode(
        &self,
        mut pos: usize,
        mut charge: impl FnMut(usize) -> Result<()>,
    ) -> Result<Object> {
        let mut deltas = Vec::new();
        let mut obj = loop {
            let start = self.offsets[pos];
            let mut cursor = Cursor(&self.bytes[start..self.offsets[pos + 1]]);
            let first = cursor.byte()?;
            let size = cursor.size(first, 4)?;
            let kind = match (first >> 4) & 7 {
                1 => Kind::Commit,
                2 => Kind::Tree,
                3 => Kind::Blob,
                4 => Kind::Tag,
                k @ (6 | 7) => {
                    if deltas.len() == MAX_DELTAS {
                        return Err(Error::TooLarge);
                    }
                    pos = if k == 6 {
                        let base = start.checked_sub(cursor.distance()?).ok_or(DELTA)?;
                        self.offsets.binary_search(&base).map_err(|_| DELTA)?
                    } else {
                        let id = Oid(cursor.take(20)?.try_into().map_err(|_| DELTA)?);
                        *self.positions.get(&id).ok_or(DELTA)?
                    };
                    deltas.push((cursor, size));
                    continue;
                }
                _ => return Err(PACK),
            };
            charge(size)?;
            break Object {
                kind,
                data: cursor.unpack(size)?,
            };
        };
        while let Some((cursor, size)) = deltas.pop() {
            charge(size)?;
            obj.data = delta(&obj.data, &cursor.unpack(size)?)?;
            charge(obj.data.len())?;
        }
        Ok(obj)
    }
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (data, rest) = self.0.split_at_checked(n).ok_or(PACK)?;
        self.0 = rest;
        Ok(data)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn unpack(self, size: usize) -> Result<Vec<u8>> {
        let (data, rest) = inflate_prefix(self.0, size)?;
        if !rest.is_empty() {
            return Err(Error::Invalid("zlib stream"));
        }
        if data.len() != size {
            return Err(PACK);
        }
        Ok(data)
    }

    /// Pack headers use four low bits, delta lengths seven.
    fn size(&mut self, mut b: u8, mut bits: usize) -> Result<usize> {
        let mut size = b as usize & ((1 << bits) - 1);
        while b & 0x80 != 0 {
            // The fifth header byte starts at bit 25 for packed sizes.
            if bits > MAX_OBJECT.ilog2() as usize {
                return Err(Error::TooLarge);
            }
            b = self.byte()?;
            size |= usize::from(b & 127) << bits;
            bits += 7;
        }
        if size > MAX_OBJECT {
            return Err(Error::TooLarge);
        }
        Ok(size)
    }

    /// Offset deltas use a different, big-endian encoding.
    fn distance(&mut self) -> Result<usize> {
        usize::try_from(self.distance64()?).map_err(|_| DELTA)
    }

    fn distance64(&mut self) -> Result<u64> {
        let mut b = self.byte()?;
        let mut n = (b & 127) as u64;
        while b & 128 != 0 {
            b = self.byte()?;
            n = n
                .checked_add(1)
                .and_then(|n| n.checked_mul(128))
                .and_then(|n| n.checked_add((b & 127) as u64))
                .ok_or(DELTA)?;
        }
        if n == 0 {
            return Err(DELTA);
        }
        Ok(n)
    }

    fn sparse(&mut self, mask: u8, count: usize) -> Result<usize> {
        let mut n = 0;
        for i in 0..count {
            if mask & (1 << i) != 0 {
                n |= (self.byte()? as usize) << (8 * i);
            }
        }
        Ok(n)
    }
}

fn delta(base: &[u8], instructions: &[u8]) -> Result<Vec<u8>> {
    let mut c = Cursor(instructions);
    let b = c.byte()?;
    if c.size(b, 7)? != base.len() {
        return Err(DELTA);
    }
    let b = c.byte()?;
    let size = c.size(b, 7)?;
    let mut data = Vec::new();
    data.try_reserve_exact(size)
        .map_err(|_| Error::OutOfMemory)?;
    while !c.0.is_empty() {
        let op = c.byte()?;
        let part = match op {
            0 => return Err(DELTA),
            1..=127 => c.take(op as usize)?,
            _ => {
                let start = c.sparse(op, 4)?;
                let n = c.sparse(op >> 4, 3)?;
                let length = if n == 0 { 65536 } else { n };
                base.get(start..)
                    .and_then(|tail| tail.get(..length))
                    .ok_or(DELTA)?
            }
        };
        if part.len() > size - data.len() {
            return Err(DELTA);
        }
        data.extend_from_slice(part);
    }
    if data.len() != size {
        return Err(DELTA);
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_stream_sizes_and_boundaries_are_exact() {
        use miniz_oxide::deflate::compress_to_vec_zlib;

        assert_eq!(Cursor(&[128, 128, 128, 2]).size(0xb0, 4), Ok(MAX_OBJECT));
        assert_eq!(
            Cursor(&[128, 128, 128, 2]).size(0xb1, 4),
            Err(Error::TooLarge)
        );
        assert_eq!(Cursor(&[128, 128, 32]).size(0x80, 7), Ok(MAX_OBJECT));
        assert_eq!(Cursor(&[128, 128, 32]).size(0x81, 7), Err(Error::TooLarge));
        let raw = alloc::vec![7; 65_536];
        let mut first = compress_to_vec_zlib(&raw, 1);
        let second = compress_to_vec_zlib(&[], 1);
        assert_eq!(Cursor(&first).unpack(raw.len()).unwrap(), raw);
        assert_eq!(Cursor(&first).unpack(raw.len() - 1), Err(Error::TooLarge));
        assert_eq!(Cursor(&first).unpack(raw.len() + 1), Err(PACK));
        assert_eq!(Cursor(&first).unpack(MAX_OBJECT + 1), Err(Error::TooLarge));
        assert!(Cursor(&second).unpack(0).unwrap().is_empty());
        first.extend_from_slice(&second);
        let (data, rest) = inflate_prefix(&first, raw.len()).unwrap();
        assert_eq!(data, raw);
        assert_eq!(rest, second);
        assert_eq!(
            Cursor(&first).unpack(raw.len()),
            Err(Error::Invalid("zlib stream"))
        );
    }

    #[test]
    fn delta_requires_exact_input_and_output_sizes_and_nonzero_opcodes() {
        assert_eq!(
            delta(b"abcd", &[4, 3, 0x91, 1, 2, 1, b'!']).unwrap(),
            b"bc!"
        );
        for bad in [
            &[4, 3, 0x91, 3, 2][..],
            &[5, 1, 1, b'x'],
            &[4, 0, 0],
            &[4, 1, 2, b'x', b'y'],
            &[4, 2, 1, b'x'],
            &[4, 1, 1],
            &[4, 1, 0x80],
            &[0xff; 16],
        ] {
            assert!(delta(b"abcd", bad).is_err());
        }
    }
}
