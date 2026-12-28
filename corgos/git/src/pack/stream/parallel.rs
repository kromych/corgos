//! Offset deltas have exactly one earlier parent. The initial scan has
//! already linked every sibling, so different roots can be read independently.
//! A reference delta can name a future result and stays on the serial path.
use super::{
    roots, table::Row, AtomicU64, Error, Families, Forest, Graph, Meter, Node, Object, PackReader,
    Result, Scan, Table, Vec, DELTA, NONE,
};
use core::sync::atomic::AtomicUsize;
use std::{
    sync::mpsc::{sync_channel, SyncSender},
    thread,
};

const MAX_WORKERS: usize = 4;
const BATCH: usize = 1024;

#[derive(Default)]
struct Batch {
    rows: Vec<Row>,
    blobs: Vec<(crate::Oid, Object)>,
    resolved: usize,
}

struct Worker<'a> {
    nodes: &'a [Node],
    graph: &'a Graph,
    send: SyncSender<Result<Batch>>,
    batch: Batch,
    budget: crate::checkout::Budget,
}

impl Worker<'_> {
    fn flush(&mut self) -> Result<()> {
        let batch = core::mem::take(&mut self.batch);
        self.send.send(Ok(batch)).map_err(|_| Error::Io)
    }

    fn push(&mut self, row: Row) -> Result<()> {
        self.batch.rows.push(row);
        if self.batch.rows.len() == BATCH {
            self.flush()?;
        }
        Ok(())
    }

    fn run(&mut self, input: &mut Scan<'_>, next: &AtomicUsize) -> Result<()> {
        let mut stack = Vec::new();
        for (pos, first) in roots(self.nodes, next) {
            self.batch.resolved += 1;
            if first != NONE {
                self.family(input, pos, first, &mut stack)?;
            }
            if self.batch.resolved >= BATCH {
                self.flush()?;
            }
        }
        self.flush()
    }
}

impl Families for Worker<'_> {
    fn node(&self, pos: usize) -> &Node {
        &self.nodes[pos]
    }

    fn define(&mut self, pos: usize, obj: &Object, crc: u32) -> Result<u32> {
        let row = Row::definition(obj, self.nodes[pos].offset, crc)?;
        let shallow = row.shallow(self.graph);
        self.batch.resolved += 1;
        if let Some(data) = self.budget.copy(obj) {
            self.batch.blobs.push((row.id, data));
        }
        self.push(row)?;
        Row::links(obj, shallow, |row| self.push(row))?;
        Ok(self.nodes[pos].first)
    }
}

pub(super) fn resolve(
    forest: &Forest,
    file: &dyn PackReader,
    table: &mut Table,
    progress: &mut Meter<'_>,
    remaining: &AtomicU64,
) -> Result<bool> {
    let count = thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(MAX_WORKERS);
    if count < 2 {
        return Ok(false);
    }
    workers(forest, file, table, progress, remaining, count)
}

fn workers(
    forest: &Forest,
    file: &dyn PackReader,
    table: &mut Table,
    progress: &mut Meter<'_>,
    remaining: &AtomicU64,
    count: usize,
) -> Result<bool> {
    let next = &AtomicUsize::new(0);
    let graph = &table.graph.clone();
    let nodes = &forest.nodes;
    // All workers charge a single decoding allowance. Only the owner
    // modifies the ID table, checks typed edges and updates the terminal.
    thread::scope(|scope| {
        let (send, replies) = sync_channel(0);
        let mut started = false;
        // Each worker spends its portion once, across all of its batches.
        // Queued blobs and accepted blobs share the same total allowance.
        let budget = table.ready.worker_budget(count);
        for _ in 0..count {
            let Some(mut reader) = file.fork() else { break };
            if reader.len() != file.len() {
                return Err(DELTA);
            }
            let mut worker = Worker {
                nodes,
                graph,
                send: send.clone(),
                batch: Batch::default(),
                budget,
            };
            let spawned = thread::Builder::new().spawn_scoped(scope, move || {
                let mut input = Scan::reread(&mut *reader, nodes.len(), remaining);
                if let Err(error) = worker.run(&mut input, next) {
                    let _ = worker.send.send(Err(error));
                }
            });
            if spawned.is_err() {
                break;
            }
            started = true;
        }
        drop(send);
        if !started {
            return Ok(false);
        }
        // Dropping the receiver on the first error releases blocked sends
        // before the scope joins every worker, including partial startup.
        let mut resolved = 0;
        for result in replies {
            let batch = result?;
            for row in batch.rows {
                table.apply(row)?;
            }
            table.ready.accept(batch.blobs);
            resolved += batch.resolved;
            progress.count(resolved, nodes.len());
        }
        if resolved != nodes.len() {
            return Err(DELTA);
        }
        Ok(true)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::stream::{index, scan_pack, Incoming, Oid, MIN_RECORDS, PACK};
    use alloc::{boxed::Box, sync::Arc};
    use core::sync::atomic::Ordering;
    use corgos_sha1::sha1;
    use miniz_oxide::deflate::compress_to_vec_zlib;

    fn plan() -> super::super::Plan {
        super::super::Plan {
            graph: Graph::Complete,
            checkout: true,
        }
    }

    #[derive(Clone)]
    struct Bytes {
        data: Arc<Vec<u8>>,
        forks: Option<Arc<AtomicUsize>>,
        limit: usize,
    }

    impl PackReader for Bytes {
        fn fork(&self) -> Option<Box<dyn PackReader>> {
            if self.forks.as_ref()?.fetch_add(1, Ordering::Relaxed) >= self.limit {
                return None;
            }
            Some(Box::new(self.clone()))
        }
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
            let at = offset as usize;
            buf.copy_from_slice(self.data.get(at..at + buf.len()).ok_or(PACK)?);
            Ok(())
        }
    }

    impl Incoming for &[u8] {
        fn next(&mut self, page: &mut [u8]) -> Result<usize> {
            let n = page.len().min(self.len().checked_sub(20).ok_or(PACK)?);
            page[..n].copy_from_slice(&self[..n]);
            *self = &self[n..];
            Ok(n)
        }
        fn finish(&mut self) -> Result<Oid> {
            Ok(Oid((*self).try_into().map_err(|_| PACK)?))
        }
    }

    // Each family has two siblings and a grandchild. A bad delta below
    // carries a valid checksum, so the error must come from resolution.
    fn fixture(bad: bool) -> Bytes {
        let mut bytes = b"PACK\0\0\0\x02".to_vec();
        bytes.extend_from_slice(&(MIN_RECORDS as u32).to_be_bytes());
        for n in (0..MIN_RECORDS as u32).step_by(4) {
            let root = bytes.len();
            bytes.push(0x34);
            bytes.extend(compress_to_vec_zlib(&n.to_le_bytes(), 1));
            let child = bytes.len();
            for (id, base) in [(n + 1, root), (n + 2, root), (n + 3, child)] {
                let mut delta = [4, 4, 4, 0, 0, 0, 0];
                delta[3..].copy_from_slice(&id.to_le_bytes());
                if bad && id == 3 {
                    delta[0] = 5;
                }
                let distance = bytes.len() - base;
                assert!(distance < 128);
                bytes.extend([0x67, distance as u8]);
                bytes.extend(compress_to_vec_zlib(&delta, 1));
            }
        }
        bytes.extend(sha1(&bytes));
        Bytes {
            data: Arc::new(bytes),
            forks: None,
            limit: usize::MAX,
        }
    }

    #[test]
    fn parallel_families_match_serial_index_and_share_one_work_limit() {
        let mut file = fixture(false);
        let mut progress = Meter::new(None, "test");
        let (hash, serial) = index(
            &mut file,
            &[],
            plan(),
            &mut progress,
            |missing| {
                assert!(missing.is_empty());
                Ok(())
            },
            None,
        )
        .unwrap();
        let encode = |table: Table| {
            let mut bytes = Vec::new();
            table
                .write(hash, &mut |chunk| {
                    bytes.extend_from_slice(chunk);
                    Ok(())
                })
                .unwrap();
            bytes
        };
        // 4 root bytes plus three 7-byte instructions and 4-byte results.
        let work = (MIN_RECORDS / 4 * (4 + 3 * (7 + 4))) as u64;
        let forks = Arc::new(AtomicUsize::new(0));
        file.forks = Some(forks.clone());
        for budget in [work - 1, work] {
            let mut scan = scan_pack(&mut file.data.as_slice(), plan(), &mut progress).unwrap();
            let remaining = AtomicU64::new(budget);
            let result = workers(
                &scan.forest,
                &file,
                &mut scan.table,
                &mut progress,
                &remaining,
                2,
            );
            if budget < work {
                assert_eq!(result, Err(Error::TooLarge));
            } else {
                assert_eq!(result, Ok(true));
                assert!(scan.table.finish(&[], MIN_RECORDS).unwrap().is_empty());
                assert_eq!(remaining.load(Ordering::Relaxed), 0);
                assert_eq!(encode(scan.table), encode(serial));
                break;
            }
        }
        assert_eq!(forks.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn partial_worker_start_keeps_one_quota_and_reuses_delta_results() {
        let mut file = fixture(false);
        file.forks = Some(Arc::new(AtomicUsize::new(0)));
        file.limit = 1;
        let mut progress = Meter::new(None, "test");
        let mut scan = scan_pack(&mut file.data.as_slice(), plan(), &mut progress).unwrap();
        // Only one of four requested workers starts. Its allocation is not
        // multiplied when the other forks fail, even across many batches.
        assert!(workers(
            &scan.forest,
            &file,
            &mut scan.table,
            &mut progress,
            &AtomicU64::new(scan.remaining),
            4,
        )
        .unwrap());
        assert!(scan.table.finish(&[], MIN_RECORDS).unwrap().is_empty());
        let mut hits = 0;
        for i in (0..MIN_RECORDS as u32).rev() {
            let obj = Object {
                kind: crate::Kind::Blob,
                data: i.to_le_bytes().to_vec(),
            };
            if let Some(got) = scan.table.ready.get(obj.id().unwrap()) {
                assert_eq!(got, &obj);
                hits += 1;
            }
        }
        let plain = MIN_RECORDS / 4;
        assert_eq!(hits, plain + (crate::checkout::MAX_BLOBS - plain) / 4);
    }

    #[test]
    fn corrupt_family_cancels_workers_and_stream_trailer_is_checked() {
        let mut file = fixture(true);
        file.forks = Some(Arc::new(AtomicUsize::new(0)));
        let mut progress = Meter::new(None, "test");
        let mut scan = scan_pack(&mut file.data.as_slice(), plan(), &mut progress).unwrap();
        assert_eq!(
            workers(
                &scan.forest,
                &file,
                &mut scan.table,
                &mut progress,
                &AtomicU64::new(scan.remaining),
                2
            ),
            Err(DELTA)
        );
        assert_eq!(Arc::strong_count(&file.data), 1);
        let bytes = Arc::make_mut(&mut file.data);
        *bytes.last_mut().unwrap() ^= 1;
        assert!(matches!(
            scan_pack(&mut bytes.as_slice(), plan(), &mut progress),
            Err(PACK)
        ));
    }
}
