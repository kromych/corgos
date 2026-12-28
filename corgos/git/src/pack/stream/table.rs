//! Join object definitions with typed references as they arrive. Checking
//! every edge once avoids a second walk of millions of historical trees.
use super::{Error, Kind, Object, Oid, Result, MISSING, PACK};
use crate::{index::MAX_NODES, transfer, PackWriter};
use alloc::{collections::BTreeMap, vec::Vec};
use corgos_sha1::Sha1;

struct Row {
    id: Oid,
    crc: u32,
    low: u32,
    high: u8,
    kind: Kind,
    defined: bool,
}

impl Row {
    fn offset(&self) -> u64 {
        u64::from(self.high) << 32 | u64::from(self.low)
    }
}

pub(super) struct Table {
    rows: Vec<Row>,
    slots: Vec<u32>,
    limit: usize,
}

impl Table {
    pub fn new(count: usize, incremental: bool) -> Result<Self> {
        // Only an acknowledged fetch may name objects outside the pack.
        let limit = count + if incremental { MAX_NODES } else { 0 };
        let mut rows = Vec::new();
        rows.try_reserve_exact(limit)
            .map_err(|_| Error::OutOfMemory)?;
        let mut slots = Vec::new();
        let n = (limit + limit / 2 + 1).next_power_of_two();
        slots.try_reserve_exact(n).map_err(|_| Error::OutOfMemory)?;
        slots.resize(n, 0);
        Ok(Self { rows, slots, limit })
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

    fn mention(&mut self, id: Oid, kind: Kind) -> Result<usize> {
        let pos = self.locate(id)?;
        let n = self.slots[pos];
        if n != 0 {
            let at = n as usize - 1;
            return if self.rows[at].kind == kind {
                Ok(at)
            } else {
                Err(MISSING)
            };
        }
        if self.rows.len() == self.limit {
            return Err(MISSING);
        }
        self.rows.push(Row {
            id,
            kind,
            crc: 0,
            low: 0,
            high: 0,
            defined: false,
        });
        self.slots[pos] = self.rows.len() as u32;
        Ok(self.rows.len() - 1)
    }

    pub fn define(&mut self, obj: &Object, offset: u64, crc: u32) -> Result<u32> {
        let id = obj.id()?;
        let index = self.mention(id, obj.kind)?;
        let row = &mut self.rows[index];
        if row.defined {
            return Err(PACK);
        }
        row.defined = true;
        row.crc = crc;
        row.low = offset as u32;
        row.high = (offset >> 32) as u8;
        if obj.kind != Kind::Blob {
            transfer::links(obj, |id, kind| self.mention(id, kind).map(|_| ()))?;
        }
        Ok(index as u32)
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
                self.mention(id, kind)?;
            } else {
                let n = self.slots[self.locate(id)?];
                if n == 0 || !self.rows[n as usize - 1].defined {
                    return Err(MISSING);
                }
            }
        }
        self.slots = Vec::new();
        let mut missing = BTreeMap::new();
        self.rows.retain(|row| {
            if !row.defined {
                missing.insert(row.id, row.kind);
            }
            row.defined
        });
        if self.rows.len() != count || missing.len() > MAX_NODES {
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
    fn failed_index_reservation_reports_memory_not_storage() {
        // An impossible capacity fails deterministically without allocating.
        assert!(matches!(
            Table::new(usize::MAX, false),
            Err(Error::OutOfMemory)
        ));
        assert_eq!(format!("{}", Error::OutOfMemory), "cannot allocate memory");
    }

    #[test]
    fn index_preserves_wide_offsets_even_across_four_gib() {
        let mut table = Table::new(3, false).unwrap();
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
        let mut fresh = Table::new(1, false).unwrap();
        assert_eq!(fresh.define(&commit, 12, 0), Err(MISSING));
        let mut update = Table::new(1, true).unwrap();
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
    fn index_writer_does_not_ignore_a_failed_flush() {
        let table = Table::new(0, false).unwrap();
        assert_eq!(
            table.write(Oid([1; 20]), &mut |_| Err(Error::NoSpace)),
            Err(Error::NoSpace)
        );
    }
}
