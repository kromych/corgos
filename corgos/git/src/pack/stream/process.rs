//! Process workers inherit the immutable forest, never a writable shared
//! object table. Send only verified definitions and typed links. The parent
//! looks up offsets itself and applies the same graph checks as a serial scan.
use super::{
    roots, table::Row, AtomicU64, AtomicUsize, Families, Forest, Graph, Kind, Meter, Node, Object,
    Oid, Ordering, PackReader, Result, Scan, Table, Vec, DELTA, NONE, ROOT,
};
use crate::{DeltaJob, PackWriter};

#[cfg(test)]
mod tests;

// Leave four bytes for a length in the transport's 16 KiB pipe write.
const FRAME: usize = 16 * 1024 - 4;
const DEFINITION: u8 = 0x80;
const LINKS: usize = 16 * 1024;

struct Worker<'a, 'w> {
    nodes: &'a [Node],
    graph: &'a Graph,
    remaining: &'a AtomicU64,
    last: u64,
    send: &'a mut PackWriter<'w>,
    frame: Vec<u8>,
    recent: Vec<Option<(Oid, Kind)>>,
}

impl Worker<'_, '_> {
    fn flush(&mut self) -> Result<()> {
        if !self.frame.is_empty() {
            (self.send)(&self.frame)?;
            self.frame.clear();
            self.last = self.remaining.load(Ordering::Relaxed);
        }
        Ok(())
    }

    fn push(&mut self, row: Row, definition: Option<(usize, u32)>) -> Result<()> {
        if definition.is_none() {
            // Neighboring trees often repeat hundreds of unchanged links.
            // Only suppress exact (ID, type) repeats. A collision just
            // replaces the cache entry and causes another checked send.
            let slot = u32::from_le_bytes(row.id.0[..4].try_into().unwrap()) as usize % LINKS;
            let key = (row.id, row.kind);
            if self.recent[slot].replace(key) == Some(key) {
                return Ok(());
            }
        }
        // Kind + SHA-1, then the node number and CRC for a definition.
        if self.frame.len() + 29 > FRAME {
            self.flush()?;
        }
        let kind = match row.kind {
            Kind::Commit => 1,
            Kind::Tree => 2,
            Kind::Blob => 3,
            Kind::Tag => 4,
        };
        self.frame.push(if definition.is_some() {
            kind | DEFINITION
        } else {
            kind
        });
        self.frame.extend_from_slice(&row.id.0);
        if let Some((pos, crc)) = definition {
            self.frame.extend_from_slice(&(pos as u32).to_le_bytes());
            self.frame.extend_from_slice(&crc.to_le_bytes());
        }
        Ok(())
    }
}

impl Families for Worker<'_, '_> {
    fn node(&self, pos: usize) -> &Node {
        &self.nodes[pos]
    }

    fn define(&mut self, pos: usize, obj: &Object, crc: u32) -> Result<u32> {
        let row = Row::definition(obj, self.nodes[pos].offset, crc)?;
        let shallow = row.shallow(self.graph);
        self.push(row, Some((pos, crc)))?;
        Row::links(obj, shallow, |row| self.push(row, None))?;
        // A few large blobs can consume more time than a whole frame of
        // tiny trees. Return results regularly so the owner can tell a busy
        // decoder from a stalled process even with very little pipe data.
        if self.last - self.remaining.load(Ordering::Relaxed) >= 8 << 20 {
            self.flush()?;
        }
        Ok(self.nodes[pos].first)
    }
}

struct Job<'a, 't> {
    nodes: &'a [Node],
    size: u64,
    table: &'a mut Table,
    progress: &'a mut Meter<'t>,
    expected: usize,
    resolved: usize,
    seen: Vec<u8>,
}

impl DeltaJob for Job<'_, '_> {
    fn work(
        &self,
        file: &mut dyn PackReader,
        next: &AtomicUsize,
        remaining: &AtomicU64,
        send: &mut PackWriter<'_>,
    ) -> Result<()> {
        if file.len() != self.size {
            return Err(DELTA);
        }
        let mut worker = Worker {
            nodes: self.nodes,
            graph: &self.table.graph,
            remaining,
            last: remaining.load(Ordering::Relaxed),
            send,
            frame: Vec::with_capacity(FRAME),
            recent: alloc::vec![None; LINKS],
        };
        let mut input = Scan::reread(file, self.nodes.len(), remaining);
        let mut stack = Vec::new();
        for (pos, first) in roots(self.nodes, next) {
            if first != NONE {
                worker.family(&mut input, pos, first, &mut stack)?;
            }
        }
        worker.flush()
    }

    fn accept(&mut self, mut batch: &[u8]) -> Result<()> {
        if batch.is_empty() || batch.len() > FRAME {
            return Err(DELTA);
        }
        if self.expected == 0 {
            self.progress.stage("Resolving deltas in parallel");
            self.expected = self.nodes.iter().filter(|n| n.next & ROOT == 0).count();
            let bytes = self.nodes.len().div_ceil(8);
            self.seen
                .try_reserve_exact(bytes)
                .map_err(|_| crate::Error::OutOfMemory)?;
            self.seen.resize(bytes, 0);
        }
        while !batch.is_empty() {
            let (head, rest) = batch.split_first_chunk::<21>().ok_or(DELTA)?;
            batch = rest;
            let kind = match head[0] & !DEFINITION {
                1 => Kind::Commit,
                2 => Kind::Tree,
                3 => Kind::Blob,
                4 => Kind::Tag,
                _ => return Err(DELTA),
            };
            let id = Oid(head[1..].try_into().unwrap());
            let row = if head[0] & DEFINITION == 0 {
                Row::mention(id, kind)
            } else {
                let (fields, rest) = batch.split_first_chunk::<8>().ok_or(DELTA)?;
                batch = rest;
                let pos = u32::from_le_bytes(fields[..4].try_into().unwrap()) as usize;
                let crc = u32::from_le_bytes(fields[4..].try_into().unwrap());
                let node = self.nodes.get(pos).ok_or(DELTA)?;
                // Distinct IDs must never claim the same pack offset.
                let slot = &mut self.seen[pos / 8];
                let mask = 1 << (pos % 8);
                if node.next & ROOT != 0 || *slot & mask != 0 {
                    return Err(DELTA);
                }
                *slot |= mask;
                self.resolved += 1;
                Row::decoded(id, kind, node.offset, crc)
            };
            self.table.apply(row)?;
        }
        self.progress.count(self.resolved, self.expected);
        Ok(())
    }
}

pub(super) fn resolve(
    forest: &Forest,
    file: &mut dyn PackReader,
    table: &mut Table,
    progress: &mut Meter<'_>,
    remaining: &AtomicU64,
) -> Result<bool> {
    let mut job = Job {
        nodes: &forest.nodes,
        size: file.len(),
        table,
        progress,
        expected: 0,
        resolved: 0,
        seen: Vec::new(),
    };
    let used = file.resolve_deltas(&mut job, remaining.load(Ordering::Relaxed))?;
    // Falling back after accepting any frames would apply definitions twice.
    if used != (job.expected != 0) || job.resolved != job.expected {
        return Err(DELTA);
    }
    Ok(used)
}
