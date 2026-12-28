//! Random access to large pack/index pairs. Never map the whole pack or keep
//! a per-object table in RAM. Pack and index checksums are streamed on clone.
//! On reopen validate the headers, lengths and common pack ID, then verify the
//! Git object ID of every result before exposing it.
use super::{
    be32, delta, wide_offsets, wide_position, Cursor, Error, Fs, Kind, Object, Oid, Repository,
    Result, Vec, DELTA, INDEX, MAX_DELTAS, MAX_DISK_BYTES, MAX_DISK_OBJECTS, MAX_OBJECT, PACK,
    TABLE,
};
use crate::{require, Entry, PackReader};
use alloc::{boxed::Box, collections::BTreeMap, sync::Arc, vec};
use zlib_rs::{Inflate, InflateFlush, Status};
type Reader = Box<dyn PackReader>;

const STRIDE: usize = 128;
const PAGE: usize = 8 * 1024;
const ZLIB: Error = Error::Invalid("zlib stream");

pub(crate) struct DiskPack {
    pub(super) tip: Arc<BTreeMap<Oid, u64>>,
    index: Index,
    data: Data,
    decoder: Inflate,
}

struct Index {
    file: Reader,
    count: usize,
    wide: usize,
    fanout: [usize; 257],
    lookups: usize,
    samples: Arc<Vec<Oid>>,
    scratch: Vec<u8>,
}

struct Data {
    file: Reader,
    end: u64,
    windows: [Window; 16],
}

#[derive(Default)]
struct Window {
    start: u64,
    bytes: Vec<u8>,
}

fn read<const N: usize>(file: &mut dyn PackReader, at: usize) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    file.read_at(at as u64, &mut bytes)?;
    Ok(bytes)
}

pub(crate) fn check_pair(
    file: &mut dyn PackReader,
    index: &mut dyn PackReader,
    hash: Oid,
) -> Result<usize> {
    Ok(layout(file, index, hash)?.0)
}

fn layout(
    file: &mut dyn PackReader,
    index: &mut dyn PackReader,
    hash: Oid,
) -> Result<(usize, usize, [usize; 257])> {
    if file.len() > MAX_DISK_BYTES {
        return Err(Error::TooLarge);
    }
    if file.len() < 32 {
        return Err(PACK);
    }
    let end = file.len() - 20;
    let header = read::<12>(file, 0)?;
    let mut trailer = [0; 20];
    file.read_at(end, &mut trailer)?;
    if &header[..4] != b"PACK" || !matches!(be32(&header, 4)?, 2 | 3) || trailer != hash.0 {
        return Err(PACK);
    }
    let count = be32(&header, 8)?;
    if count > MAX_DISK_OBJECTS {
        return Err(Error::TooLarge);
    }
    if (count == 0) != (end == 12) || count as u64 > end - 12 {
        return Err(PACK);
    }
    let wide = wide_offsets(index.len(), count)?;
    let head = read::<TABLE>(index, 0)?;
    index.read_at(index.len() - 40, &mut trailer)?;
    if &head[..8] != b"\xfftOc\x00\x00\x00\x02" || trailer != hash.0 {
        return Err(INDEX);
    }
    let mut fanout = [0; 257];
    for i in 0..256 {
        fanout[i + 1] = be32(&head, 8 + 4 * i)?;
        if fanout[i + 1] < fanout[i] || fanout[i + 1] > count {
            return Err(INDEX);
        }
    }
    if fanout[256] != count {
        return Err(INDEX);
    }
    Ok((count, wide, fanout))
}

impl DiskPack {
    pub(super) fn open(
        repo: &Repository<'_, impl Fs>,
        hash: Oid,
        idx_path: &str,
        pack_path: &str,
    ) -> Result<Self> {
        let open = |path| {
            let path = repo.path(path, false)?;
            require(repo.fs, &path, Entry::File)?;
            repo.fs.open_pack(&path)
        };
        let pair = open(idx_path).and_then(|idx| Ok((idx, open(pack_path)?)));
        let (index, file) = pair.map_err(|err| match err {
            Error::Unsupported(_) => Error::TooLarge,
            Error::NotFound => PACK,
            _ => err,
        })?;
        Self::parse(hash, index, file)
    }

    fn parse(hash: Oid, mut index: Reader, mut file: Reader) -> Result<Self> {
        let header = layout(&mut *file, &mut *index, hash)?;
        Ok(Self::from_layout(index, file, header))
    }

    fn from_layout(
        index: Reader,
        file: Reader,
        (count, wide, fanout): (usize, usize, [usize; 257]),
    ) -> Self {
        let end = file.len() - 20;
        Self {
            tip: Arc::default(),
            index: Index {
                file: index,
                count,
                wide,
                fanout,
                lookups: 0,
                samples: Arc::default(),
                scratch: vec![0; STRIDE * 20],
            },
            data: Data {
                file,
                end,
                windows: Default::default(),
            },
            decoder: Inflate::new(true, 15),
        }
    }

    pub(super) fn fork(&self) -> Option<Self> {
        // Do not trigger multiple first-time scans of a cold index.
        if self.tip.is_empty() && self.index.count > STRIDE && self.index.samples.is_empty() {
            return None;
        }
        let mut pack = Self::from_layout(
            self.index.file.fork()?,
            self.data.file.fork()?,
            (self.index.count, self.index.wide, self.index.fanout),
        );
        pack.tip = self.tip.clone();
        pack.index.samples = Arc::clone(&self.index.samples);
        pack.index.lookups = self.index.lookups;
        Some(pack)
    }

    pub(super) fn count(&self) -> usize {
        self.index.count
    }

    pub(super) fn bytes(&self) -> u64 {
        self.data.file.len()
    }

    /// Both inputs are sorted. For a large checkout merge the wanted IDs
    /// with sequential index pages instead of issuing a read per path.
    pub(super) fn keep_missing(
        &mut self,
        ids: &mut Vec<Oid>,
        progress: &mut crate::progress::Meter<'_>,
    ) -> Result<()> {
        const PAGE_IDS: usize = STRIDE * 32;
        let mut kept = 0;
        if ids.len() < self.index.count.div_ceil(PAGE_IDS) {
            for i in 0..ids.len() {
                if self.index.lookup(ids[i])?.is_none() {
                    ids[kept] = ids[i];
                    kept += 1;
                }
                progress.count(i + 1, ids.len());
            }
        } else {
            let mut buf = vec![0; PAGE_IDS * 20];
            let mut next = 0;
            for first in (0..self.index.count).step_by(PAGE_IDS) {
                if next == ids.len() {
                    break;
                }
                let n = PAGE_IDS.min(self.index.count - first);
                let page = &mut buf[..n * 20];
                self.index.file.read_at((TABLE + 20 * first) as u64, page)?;
                let records = page.as_chunks::<20>().0;
                while next < ids.len() && ids[next].0 <= records[n - 1] {
                    if records.binary_search(&ids[next].0).is_err() {
                        ids[kept] = ids[next];
                        kept += 1;
                    }
                    next += 1;
                }
                progress.count(next, ids.len());
            }
            ids.copy_within(next.., kept);
            kept += ids.len() - next;
        }
        ids.truncate(kept);
        Ok(())
    }

    /// Abbreviations have at least one complete byte, so their lower and
    /// upper bounds are in the same fanout bucket.
    pub(super) fn prefix(
        &mut self,
        first: Oid,
        last: Oid,
        visit: &mut impl FnMut(Oid) -> Result<()>,
    ) -> Result<()> {
        let bucket = first.0[0] as usize;
        let mut lo = self.index.fanout[bucket];
        let end = self.index.fanout[bucket + 1];
        let mut hi = end;
        let mut id_at = |i| read(&mut *self.index.file, TABLE + 20 * i).map(Oid);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if id_at(mid)? < first {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        for i in lo..end {
            let id = id_at(i)?;
            if id > last {
                break;
            }
            if id < first || i - lo >= 2 {
                return Err(INDEX);
            }
            visit(id)?;
        }
        Ok(())
    }

    pub(crate) fn object(&mut self, id: Oid) -> Result<Option<Object>> {
        // Reuse a verified, exact position on first checkout. Every lookup
        // still checks the decoded content against the requested ID.
        let mut offset = if let Some(&offset) = self.tip.get(&id) {
            offset
        } else if let Some(offset) = self.index.lookup(id)? {
            offset
        } else {
            return Ok(None);
        };
        // Store only compressed stream positions until we have the base.
        // OFS_DELTA points backwards; REF_DELTA may point either way.
        let mut deltas = Vec::new();
        let mut obj = loop {
            let bytes = self.data.window(offset)?;
            let mut cursor = Cursor(bytes);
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
                    let base = if k == 6 {
                        offset.checked_sub(cursor.distance64()?).ok_or(DELTA)?
                    } else {
                        let base = Oid(cursor.take(20)?.try_into().map_err(|_| DELTA)?);
                        self.index.lookup(base)?.ok_or(DELTA)?
                    };
                    deltas.push((offset + (bytes.len() - cursor.0.len()) as u64, size));
                    offset = base;
                    continue;
                }
                _ => return Err(PACK),
            };
            let start = offset + (bytes.len() - cursor.0.len()) as u64;
            break Object {
                kind,
                data: self.data.inflate(&mut self.decoder, start, size)?,
            };
        };
        while let Some((start, size)) = deltas.pop() {
            let instructions = self.data.inflate(&mut self.decoder, start, size)?;
            obj.data = delta(&obj.data, &instructions)?;
        }
        if obj.id()? != id {
            return Err(Error::Invalid("packed object checksum"));
        }
        Ok(Some(obj))
    }
}

impl Index {
    // Small queries use the v2 fanout directly. A checkout needs one narrow
    // OID read per lookup, so amortize a sequential pass over the ID table.
    // Linux's 11.8M objects require less than 2 MiB of samples.
    fn sample(&mut self) -> Result<()> {
        let mut samples = Vec::with_capacity(self.count.div_ceil(STRIDE));
        let mut buf = vec![0; STRIDE * 32 * 20];
        let mut prev = None;
        for first in (0..self.count).step_by(STRIDE * 32) {
            let bytes = buf.len().min((self.count - first) * 20);
            self.file
                .read_at((TABLE + 20 * first) as u64, &mut buf[..bytes])?;
            for (i, &raw) in buf[..bytes].as_chunks::<20>().0.iter().enumerate() {
                let id = Oid(raw);
                let bucket = raw[0] as usize;
                if prev.is_some_and(|last| last >= id)
                    || !(self.fanout[bucket]..self.fanout[bucket + 1]).contains(&(first + i))
                {
                    return Err(INDEX);
                }
                if i % STRIDE == 0 {
                    samples.push(id);
                }
                prev = Some(id);
            }
        }
        self.samples = Arc::new(samples);
        Ok(())
    }

    fn lookup(&mut self, id: Oid) -> Result<Option<u64>> {
        let bucket = id.0[0] as usize;
        let mut lo = self.fanout[bucket];
        let mut hi = self.fanout[bucket + 1];
        if lo == hi {
            return Ok(None);
        }
        if self.lookups == 127 && self.count > STRIDE {
            self.sample()?;
        }
        self.lookups = self.lookups.saturating_add(1);
        if !self.samples.is_empty() {
            let n = self.samples.partition_point(|&sample| sample <= id);
            lo = lo.max(n.saturating_sub(1) * STRIDE);
            hi = hi.min(n * STRIDE);
        }
        while hi > lo + STRIDE {
            let mid = (lo + hi) / 2;
            let probe = Oid(read(&mut *self.file, TABLE + 20 * mid)?);
            if probe < id {
                lo = mid + 1;
            } else {
                hi = mid + 1;
            }
        }
        if lo >= hi {
            return Ok(None);
        }
        let buf = &mut self.scratch[..20 * (hi - lo)];
        self.file.read_at((TABLE + 20 * lo) as u64, buf)?;
        let Ok(i) = buf.as_chunks::<20>().0.binary_search(&id.0) else {
            return Ok(None);
        };
        let pos = TABLE + 24 * self.count + 4 * (lo + i);
        let word = u32::from_be_bytes(read(&mut *self.file, pos)?) as usize;
        let offset = if word & (1 << 31) == 0 {
            word as u64
        } else {
            let at = wide_position(self.count, self.wide, word)?;
            u64::from_be_bytes(read(&mut *self.file, at)?)
        };
        Ok(Some(offset))
    }
}

impl Data {
    // Overlap windows so a variable-length record header always fits, even
    // across a page boundary. Direct mapping keeps the cache strictly bounded.
    fn window(&mut self, offset: u64) -> Result<&[u8]> {
        if !(12..self.end).contains(&offset) {
            return Err(PACK);
        }
        let page = offset / PAGE as u64;
        let start = page * PAGE as u64;
        let slot = &mut self.windows[page as usize % self.windows.len()];
        if slot.start != start || slot.bytes.is_empty() {
            let n = (self.end - start).min((2 * PAGE) as u64) as usize;
            slot.bytes.resize(n, 0);
            if let Err(e) = self.file.read_at(start, &mut slot.bytes) {
                slot.bytes.clear();
                return Err(e);
            }
            slot.start = start;
        }
        Ok(&slot.bytes[(offset - start) as usize..])
    }

    fn inflate(&mut self, decoder: &mut Inflate, mut at: u64, size: usize) -> Result<Vec<u8>> {
        decoder.reset(true);
        let mut out = vec![0; size + 1];
        let mut pos = 0;
        let start = at;
        loop {
            let input = self.window(at)?;
            let before = decoder.total_in();
            let status = decoder
                .decompress(input, &mut out[pos..], InflateFlush::NoFlush)
                .map_err(|_| ZLIB)?;
            let used = decoder.total_in() - before;
            at += used;
            pos = decoder.total_out() as usize;
            if pos > size || at - start > (MAX_OBJECT + 64 * 1024) as u64 {
                return Err(Error::TooLarge);
            }
            match status {
                Status::StreamEnd if pos == size => {
                    out.truncate(size);
                    return Ok(out);
                }
                Status::Ok if used > 0 && at < self.end => {}
                _ => return Err(ZLIB),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::{wire::Writer, Pack};
    use corgos_sha1::sha1;
    use miniz_oxide::deflate::compress_to_vec_zlib;

    /// A sparse file exercises real 64-bit positions without a multi-GiB fixture.
    struct Sparse {
        head: Vec<u8>,
        tail: Vec<u8>,
        at: u64,
    }

    impl PackReader for Sparse {
        fn len(&self) -> u64 {
            self.at + self.tail.len() as u64
        }

        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
            if offset + buf.len() as u64 > self.len() {
                return Err(Error::Io);
            }
            for (i, b) in buf.iter_mut().enumerate() {
                let pos = offset + i as u64;
                *b = if pos >= self.at {
                    self.tail[(pos - self.at) as usize]
                } else {
                    self.head.get(pos as usize).copied().unwrap_or(0)
                };
            }
            Ok(())
        }
    }

    fn reader(bytes: Vec<u8>) -> Reader {
        Box::new(Sparse {
            head: Vec::new(),
            tail: bytes,
            at: 0,
        })
    }

    fn index(hash: Oid, mut records: Vec<(Oid, u64)>) -> Vec<u8> {
        records.sort_unstable();
        let mut idx = b"\xfftOc\0\0\0\x02".to_vec();
        for byte in 0..=255 {
            let n = records.partition_point(|(id, _)| id.0[0] <= byte) as u32;
            idx.extend(n.to_be_bytes());
        }
        for &(id, _) in &records {
            idx.extend(id.0);
        }
        idx.resize(idx.len() + 4 * records.len(), 0);
        for i in 0..records.len() {
            idx.extend((0x8000_0000u32 | i as u32).to_be_bytes());
        }
        for (_, at) in records {
            idx.extend(at.to_be_bytes());
        }
        idx.extend(hash.0);
        idx.extend(sha1(&idx));
        idx
    }

    fn blob(bytes: &[u8]) -> Object {
        Object {
            kind: Kind::Blob,
            data: bytes.to_vec(),
        }
    }

    #[test]
    fn offset_and_reference_chain_crosses_four_gib_and_a_window_boundary() {
        let hash = Oid([42; 20]);
        let mut head = b"PACK\0\0\0\x02\0\0\0\x03\x34".to_vec();
        head.extend(compress_to_vec_zlib(b"abcd", 1));
        let at = (1u64 << 32) + PAGE as u64 - 1;
        let mut distance = at - 12;
        let mut ofs = vec![distance as u8 & 127];
        while distance > 127 {
            distance = (distance >> 7) - 1;
            ofs.push((distance as u8) | 128);
        }
        let mut tail = vec![0x67];
        tail.extend(ofs.into_iter().rev());
        tail.extend(compress_to_vec_zlib(&[4, 3, 0x91, 1, 2, 1, b'!'], 1));
        let next = at + tail.len() as u64;
        let mid = blob(b"bc!").id().unwrap();
        let id = blob(b"bc").id().unwrap();
        tail.push(0x74);
        tail.extend(mid.0);
        tail.extend(compress_to_vec_zlib(&[3, 2, 0x90, 2], 1));
        tail.extend(hash.0);
        let idx = index(
            hash,
            vec![(blob(b"abcd").id().unwrap(), 12), (mid, at), (id, next)],
        );
        let file = Box::new(Sparse { head, tail, at });
        let mut pack = DiskPack::parse(hash, reader(idx), file).unwrap();
        assert_eq!(pack.object(id).unwrap(), Some(blob(b"bc")));
        assert_eq!(pack.object(mid).unwrap(), Some(blob(b"bc!")));
        assert_eq!(pack.object(hash).unwrap(), None);
        assert!(Cursor(&[255; 16]).distance64().is_err());
    }

    #[test]
    fn sampled_and_cold_lookups_agree_at_boundaries_and_in_gaps() {
        let hash = Oid([0; 20]);
        let count = STRIDE * 33 + 3;
        let records: Vec<_> = (0..count)
            .map(|i| {
                let mut id = [0u8; 20];
                id[1..5].copy_from_slice(&(2 * i as u32).to_be_bytes());
                (Oid(id), 12 + i as u64)
            })
            .collect();
        let idx = index(hash, records.clone());
        let mut bytes = b"PACK\0\0\0\x02".to_vec();
        bytes.extend((count as u32).to_be_bytes());
        bytes.resize(12 + count + 20, 0);
        let mut pack = DiskPack::parse(hash, reader(idx), reader(bytes)).unwrap();
        let mut progress = crate::progress::Meter::new(None, "Checking checkout blobs");
        let mut sparse = vec![records[0].0];
        pack.keep_missing(&mut sparse, &mut progress).unwrap();
        assert!(sparse.is_empty());
        let mut wanted = Vec::new();
        let mut omitted = Vec::new();
        for &(id, _) in &records {
            let mut gap = id;
            gap.0[19] = 1;
            wanted.extend([id, gap]);
            omitted.push(gap);
        }
        pack.keep_missing(&mut wanted, &mut progress).unwrap();
        assert_eq!(wanted, omitted);
        for (id, off) in records.into_iter().rev() {
            assert_eq!(pack.index.lookup(id), Ok(Some(off)));
            let mut missing = id;
            missing.0[19] = 1;
            assert_eq!(pack.index.lookup(missing), Ok(None));
        }
        assert_eq!(pack.index.samples.len(), count.div_ceil(STRIDE));
    }

    #[test]
    fn streamed_zlib_and_wide_index_verify_the_requested_object() {
        let mut x = 12345u32;
        let bytes: Vec<_> = (0..8 * PAGE)
            .map(|_| {
                x = x.wrapping_mul(1664525).wrapping_add(1013904223);
                (x >> 24) as u8
            })
            .collect();
        let object = blob(&bytes);
        let id = object.id().unwrap();
        let mut writer = Writer::new(Vec::new());
        writer.push(&object).unwrap();
        let bytes = writer.finish();
        assert!(bytes.len() > 2 * PAGE);
        let hash = Oid(sha1(&bytes[..bytes.len() - 20]));
        let idx = index(hash, vec![(id, 12)]);
        let open = |idx| DiskPack::parse(hash, reader(idx), reader(bytes.clone()));
        let mut large = open(idx.clone()).unwrap();
        assert_eq!(large.object(id).unwrap(), Some(object));
        assert!(Pack::parse(hash, bytes.clone(), &idx).is_ok());
        let wrong = Oid([3; 20]);
        // A verified tip offset bypasses index probing. It never bypasses
        // validation of the decoded bytes, even after the pack is reopened.
        let mut tip = open(idx.clone()).unwrap();
        tip.tip = Arc::new(BTreeMap::from([(id, 12), (wrong, 12)]));
        assert_eq!(tip.object(id).unwrap(), large.object(id).unwrap());
        assert_eq!(
            tip.object(wrong),
            Err(Error::Invalid("packed object checksum"))
        );
        assert_eq!(tip.index.lookups, 0);
        let mut invalid = open(index(hash, vec![(wrong, 12)])).unwrap();
        assert_eq!(
            invalid.object(wrong),
            Err(Error::Invalid("packed object checksum"))
        );
        for off in [11, bytes.len() as u64 - 20, u64::MAX] {
            let mut invalid = open(index(hash, vec![(id, off)])).unwrap();
            assert_eq!(invalid.object(id), Err(PACK));
        }
        let mut bad = idx.clone();
        bad[TABLE + 27] = 1;
        assert_eq!(open(bad).unwrap().object(id), Err(INDEX));
        let mut bad = idx.clone();
        bad[8] = 1;
        assert!(matches!(open(bad), Err(INDEX)));
        let mut bad = idx.clone();
        bad.pop();
        assert!(matches!(open(bad), Err(INDEX)));
        let mut damaged = bytes.clone();
        damaged[PAGE] ^= 1;
        let mut invalid = DiskPack::parse(hash, reader(idx), reader(damaged)).unwrap();
        assert!(invalid.object(id).is_err());
    }
}
