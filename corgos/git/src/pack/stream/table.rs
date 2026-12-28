//! Join object definitions with typed references as they arrive. Checking
//! every edge once avoids a second walk of millions of historical trees.
use super::{Error, Graph, Kind, Object, Oid, Result, MISSING, PACK};
use crate::{index::MAX_NODES, pack::MAX_DISK_OBJECTS, transfer, PackWriter};
use alloc::{collections::BTreeMap, vec::Vec};
use corgos_sha1::Sha1;

pub(super) struct Row {
    pub(super) id: Oid,
    crc: u32,
    low: u32,
    high: u8,
    pub(super) kind: Kind,
    defined: bool,
}

impl Row {
    pub fn mention(id: Oid, kind: Kind) -> Self {
        Self {
            id,
            kind,
            crc: 0,
            low: 0,
            high: 0,
            defined: false,
        }
    }

    // Workers can parse and hash an object independently. The table owner
    // still checks every definition and typed edge, including duplicates.
    pub fn definition(obj: &Object, offset: u64, crc: u32) -> Result<Self> {
        Ok(Self::decoded(obj.id()?, obj.kind, offset, crc))
    }

    pub fn decoded(id: Oid, kind: Kind, offset: u64, crc: u32) -> Self {
        Self {
            id,
            kind,
            crc,
            low: offset as u32,
            high: (offset >> 32) as u8,
            defined: true,
        }
    }

    pub fn shallow(&self, graph: &Graph) -> bool {
        self.kind == Kind::Commit
            && matches!(graph, Graph::Partial { shallow, .. } if shallow.contains(&self.id))
    }

    pub fn links(
        obj: &Object,
        shallow: bool,
        mut emit: impl FnMut(Self) -> Result<()>,
    ) -> Result<()> {
        if obj.kind == Kind::Blob {
            return Ok(());
        }
        transfer::links(obj, |id, kind| {
            if shallow && kind == Kind::Commit {
                return Ok(());
            }
            emit(Self::mention(id, kind))
        })
    }

    fn offset(&self) -> u64 {
        u64::from(self.high) << 32 | u64::from(self.low)
    }
}

pub(super) struct Table {
    rows: Vec<Row>,
    slots: Vec<u32>,
    limit: usize,
    pub graph: Graph,
    pub ready: crate::checkout::Ready,
}

impl Table {
    pub fn new(count: usize, graph: Graph) -> Result<Self> {
        let limit = match graph {
            Graph::Complete => count,
            Graph::Incremental => count + MAX_NODES,
            Graph::Partial { .. } => MAX_DISK_OBJECTS,
        };
        let mut rows = Vec::new();
        rows.try_reserve_exact(count)
            .map_err(|_| Error::OutOfMemory)?;
        let mut table = Self {
            rows,
            slots: Vec::new(),
            limit,
            graph,
            ready: Default::default(),
        };
        table.resize_slots(count)?;
        Ok(table)
    }

    fn resize_slots(&mut self, count: usize) -> Result<()> {
        let n = (count + count / 2 + 1).next_power_of_two();
        let mut slots = Vec::new();
        slots.try_reserve_exact(n).map_err(|_| Error::OutOfMemory)?;
        slots.resize(n, 0);
        self.slots = slots;
        for (at, row) in self.rows.iter().enumerate() {
            let slot = self.locate(row.id)?;
            self.slots[slot] = at as u32 + 1;
        }
        Ok(())
    }

    // A secondary odd stride traverses a power-of-two table. Bound probing
    // even if a remote deliberately supplies many colliding missing IDs.
    fn locate(&self, id: Oid) -> Result<usize> {
        let mask = self.slots.len() - 1;
        let mut pos = u32::from_le_bytes(id.0[..4].try_into().unwrap()) as usize & mask;
        let stride = u32::from_le_bytes(id.0[4..8].try_into().unwrap()) as usize | 1;
        for _ in 0..128 {
            let n = self.slots[pos];
            if n == 0 || self.rows[n as usize - 1].id == id {
                return Ok(pos);
            }
            pos = pos.wrapping_add(stride) & mask;
        }
        Err(Error::TooLarge)
    }

    pub fn apply(&mut self, row: Row) -> Result<u32> {
        let mut pos = self.locate(row.id)?;
        let n = self.slots[pos];
        if n != 0 {
            let existing = &mut self.rows[n as usize - 1];
            if existing.kind != row.kind {
                return Err(MISSING);
            }
            if row.defined {
                if existing.defined {
                    return Err(PACK);
                }
                *existing = row;
            }
            return Ok(n - 1);
        }
        let count = self.rows.len();
        if count == self.limit {
            return Err(MISSING);
        }
        // Extra references outside the pack are bounded, but most packs
        // only need space for their own objects.
        if count == self.rows.capacity() {
            let extra = count.max(64).min(self.limit - count);
            self.rows
                .try_reserve_exact(extra)
                .map_err(|_| Error::OutOfMemory)?;
        }
        let next = count + 1;
        if next + next / 2 >= self.slots.len() {
            self.resize_slots(next)?;
            pos = self.locate(row.id)?;
        }
        self.rows.push(row);
        self.slots[pos] = next as u32;
        Ok(count as u32)
    }

    pub fn define(&mut self, obj: &Object, offset: u64, crc: u32) -> Result<u32> {
        let row = Row::definition(obj, offset, crc)?;
        let shallow = row.shallow(&self.graph);
        let index = self.apply(row)?;
        self.ready.record(self.id(index), obj);
        Row::links(obj, shallow, |row| self.apply(row).map(drop))?;
        Ok(index)
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn id(&self, index: u32) -> Oid {
        self.rows[index as usize].id
    }

    pub fn finish(
        &mut self,
        roots: &[(Oid, Option<Kind>)],
        count: usize,
    ) -> Result<BTreeMap<Oid, Kind>> {
        for &(id, kind) in roots {
            if let Some(kind) = kind {
                let pos = self.apply(Row::mention(id, kind))?;
                if kind == Kind::Blob {
                    let row = &self.rows[pos as usize];
                    if !row.defined {
                        return Err(MISSING);
                    }
                    if self.ready.get(id).is_none()
                        && self.ready.offsets.len() < crate::checkout::MAX_BLOBS
                    {
                        alloc::sync::Arc::make_mut(&mut self.ready.offsets)
                            .insert(id, row.offset());
                    }
                }
            } else {
                let n = self.slots[self.locate(id)?];
                if n == 0 || !self.rows[n as usize - 1].defined {
                    return Err(MISSING);
                }
            }
        }
        self.slots = Vec::new();
        let omit_blobs = matches!(
            self.graph,
            Graph::Partial {
                omit_blobs: true,
                ..
            }
        );
        let mut missing = BTreeMap::new();
        for row in &self.rows {
            if !row.defined && !(omit_blobs && row.kind == Kind::Blob) {
                if missing.len() == MAX_NODES {
                    return Err(MISSING);
                }
                missing.insert(row.id, row.kind);
            }
        }
        self.rows.retain(|row| row.defined);
        if self.rows.len() != count {
            return Err(MISSING);
        }
        Ok(missing)
    }

    pub fn write(mut self, hash: Oid, write: &mut PackWriter<'_>) -> Result<()> {
        self.rows.sort_unstable_by_key(|r| r.id);
        let mut digest = Sha1::new();
        let mut buffer = Vec::with_capacity(256 * 1024);
        let mut push = |bytes: &[u8]| {
            if buffer.len() + bytes.len() > buffer.capacity() {
                digest.update(&buffer);
                write(&buffer)?;
                buffer.clear();
            }
            buffer.extend_from_slice(bytes);
            Ok(())
        };
        push(b"\xfftOc\0\0\0\x02")?;
        let mut counts = [0u32; 256];
        for row in &self.rows {
            counts[row.id.0[0] as usize] += 1;
        }
        let mut sum = 0u32;
        for n in counts {
            sum += n;
            push(&sum.to_be_bytes())?;
        }
        for row in &self.rows {
            push(&row.id.0)?;
        }
        for row in &self.rows {
            push(&row.crc.to_be_bytes())?;
        }
        let mut wide = 0u32;
        for row in &self.rows {
            let word = if row.offset() < 1 << 31 {
                row.low
            } else {
                wide += 1;
                0x8000_0000 | (wide - 1)
            };
            push(&word.to_be_bytes())?;
        }
        if wide > 0 {
            for row in &self.rows {
                if row.offset() >= 1 << 31 {
                    push(&row.offset().to_be_bytes())?;
                }
            }
        }
        push(&hash.0)?;
        digest.update(&buffer);
        write(&buffer)?;
        write(&digest.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::{be32, TABLE};
    use alloc::{format, vec};

    #[test]
    fn tip_offsets_follow_requested_ids_in_any_order() {
        let mut table = Table::new(2, Graph::Complete).unwrap();
        let a = Oid([1; 20]);
        let b = Oid([2; 20]);
        let wide = (1u64 << 32) + 20;
        table.apply(Row::decoded(a, Kind::Blob, 12, 1)).unwrap();
        table.apply(Row::decoded(b, Kind::Blob, wide, 2)).unwrap();
        let roots = [(b, Some(Kind::Blob)), (a, Some(Kind::Blob))];
        assert!(table.finish(&roots, 2).unwrap().is_empty());
        assert_eq!(table.ready.offsets.get(&b), Some(&wide));
        assert_eq!(table.ready.offsets.get(&a), Some(&12));
    }

    #[test]
    fn failed_index_reservation_reports_memory_not_storage() {
        // An impossible capacity fails deterministically without allocating.
        assert!(matches!(
            Table::new(usize::MAX, Graph::Complete),
            Err(Error::OutOfMemory)
        ));
        assert_eq!(format!("{}", Error::OutOfMemory), "cannot allocate memory");
    }

    #[test]
    fn index_preserves_wide_offsets_even_across_four_gib() {
        let mut table = Table::new(3, Graph::Complete).unwrap();
        let mut expected = Vec::new();
        for (n, offset) in [0x1_0000_0010u64, 0x7fff_ffff, 0x8000_0000]
            .into_iter()
            .enumerate()
        {
            let obj = Object {
                kind: Kind::Blob,
                data: vec![n as u8],
            };
            let id = obj.id().unwrap();
            table.define(&obj, offset, n as u32).unwrap();
            expected.push((id, offset, n as u32));
        }
        expected.sort_unstable();
        let sum = Oid([0x81; 20]);
        let mut output = Vec::new();
        table
            .write(sum, &mut |b| {
                output.extend_from_slice(b);
                Ok(())
            })
            .unwrap();
        assert_eq!(output.len(), TABLE + 3 * 28 + 16 + 40);
        for (i, (id, off, crc)) in expected.into_iter().enumerate() {
            let at = TABLE + 20 * i;
            assert_eq!(output[at..at + 20], id.0);
            assert_eq!(be32(&output, TABLE + 60 + 4 * i).unwrap(), crc as usize);
            let word = be32(&output, TABLE + 72 + 4 * i).unwrap();
            let actual = if word < 1 << 31 {
                word as u64
            } else {
                let pos = crate::pack::wide_position(3, 2, word).unwrap();
                u64::from_be_bytes(output[pos..pos + 8].try_into().unwrap())
            };
            assert_eq!(actual, off);
        }
        let end = output.len() - 20;
        assert_eq!(output[end - 20..end], sum.0);
        assert_eq!(output[end..], corgos_sha1::sha1(&output[..end]));
    }

    #[test]
    fn an_omitted_parent_tree_requires_exact_type_and_acknowledgment() {
        let obj = Object {
            kind: Kind::Blob,
            data: vec![],
        };
        let id = obj.id().unwrap();
        let commit = Object {
            kind: Kind::Commit,
            data: format!("tree {id}\n\n").into_bytes(),
        };
        let mut fresh = Table::new(1, Graph::Complete).unwrap();
        assert_eq!(fresh.define(&commit, 12, 0), Err(MISSING));
        let mut update = Table::new(1, Graph::Incremental).unwrap();
        update.define(&commit, 12, 0).unwrap();
        assert_eq!(update.define(&obj, 24, 0), Err(MISSING));
        assert_eq!(
            update
                .finish(&[(commit.id().unwrap(), Some(Kind::Commit))], 1)
                .unwrap(),
            BTreeMap::from([(id, Kind::Tree)])
        );
    }

    #[test]
    fn partial_clone_skips_only_named_parents_and_promised_blobs() {
        let mut tree = Object {
            kind: Kind::Tree,
            data: Vec::new(),
        };
        // Force several growth steps. Existing slot references must still
        // point at the same rows when new mentions exceed the pack size.
        for n in 1..=2048u32 {
            tree.data
                .extend_from_slice(format!("100644 f{n:04}\0").as_bytes());
            let mut id = [0; 20];
            id[..4].copy_from_slice(&n.to_le_bytes());
            tree.data.extend_from_slice(&id);
        }
        let parent = Oid([0xff; 20]);
        let commit = Object {
            kind: Kind::Commit,
            data: format!("tree {}\nparent {parent}\n\n", tree.id().unwrap()).into_bytes(),
        };
        let head = commit.id().unwrap();
        let roots = [(head, Some(Kind::Commit))];
        for (boundary, omit_blobs, missing) in
            [(head, true, 0), (parent, true, 1), (head, false, 2048)]
        {
            let graph = Graph::Partial {
                shallow: alloc::sync::Arc::new([boundary].into_iter().collect()),
                omit_blobs,
            };
            let mut table = Table::new(2, graph).unwrap();
            let pos = table.define(&commit, 12, 0).unwrap();
            table.define(&tree, 24, 0).unwrap();
            assert_eq!(table.id(pos), head);
            assert_eq!(table.finish(&roots, 2).unwrap().len(), missing);
            assert_eq!(table.len(), 2);
        }
    }

    #[test]
    fn index_writer_does_not_ignore_a_failed_flush() {
        let table = Table::new(0, Graph::Complete).unwrap();
        assert_eq!(
            table.write(Oid([1; 20]), &mut |_| Err(Error::NoSpace)),
            Err(Error::NoSpace)
        );
    }
}
