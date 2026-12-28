//! Index a received, non-thin pack using space proportional to the number
//! of records, independent of the compressed or expanded file lengths.
#[cfg(any(
    target_os = "macos",
    all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
))]
mod parallel;
mod process;
mod scan;
mod table;

use super::{
    delta, Error, Fs, Graph, Kind, Object, Oid, Repository, Result, Vec, DELTA, MAX_DELTAS, PACK,
};
use crate::{checkout::Ready, progress::Meter, Entry, PackReader};
use alloc::{collections::BTreeMap, format};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use scan::{Reader, Scan, Source};
use table::Table;

const MISSING: Error = Error::Invalid("incomplete remote object graph");
const ROOT: u32 = 1 << 31;
const NONE: u32 = 0;
const MAX_ANCESTORS: usize = 128 << 20;
const MIN_RECORDS: usize = 4096;
const GROUP: usize = 128;

// Indices in the sibling list are one-based. Plain records have no
// siblings and use that word for the row containing the validated ID.
struct Node {
    offset: u64,
    first: u32,
    next: u32,
}

struct Forest {
    nodes: Vec<Node>,
    refs: Vec<(Oid, u32)>,
}

// The root of an offset-only family owns every descendant. Workers can
// claim groups without synchronizing individual delta or index updates.
fn roots<'a>(nodes: &'a [Node], next: &'a AtomicUsize) -> impl Iterator<Item = (usize, u32)> + 'a {
    core::iter::from_fn(move || {
        let start = next.fetch_add(GROUP, Ordering::Relaxed);
        (start < nodes.len()).then(|| start..(start + GROUP).min(nodes.len()))
    })
    .flatten()
    .filter_map(|pos| {
        let node = &nodes[pos];
        (node.next & ROOT != 0).then_some((pos, node.first))
    })
}

/// A single forward scan while the receiver writes the temporary file.
/// The source withholds the trailing 20 bytes and fills each page until EOF.
pub(crate) trait Incoming {
    fn next(&mut self, page: &mut [u8]) -> Result<usize>;
    /// Reject any additional body bytes and return the withheld checksum.
    fn finish(&mut self) -> Result<Oid>;
}

#[derive(Clone)]
pub(crate) struct Plan {
    pub graph: Graph,
    pub checkout: bool,
}

pub(crate) struct Scanned {
    forest: Forest,
    table: Table,
    size: u64,
    hash: Oid,
    remaining: u64,
}

pub(crate) fn scan_pack(
    input: &mut dyn Incoming,
    plan: Plan,
    progress: &mut Meter<'_>,
) -> Result<Scanned> {
    Scanned::read(Reader::Receiving(input), plan, progress)
}

impl Scanned {
    fn read(source: Reader<'_>, plan: Plan, progress: &mut Meter<'_>) -> Result<Self> {
        let mut input = Scan::new(source)?;
        let mut table = Table::new(input.count, plan.graph)?;
        table.ready = Ready::new(plan.checkout);
        let mut nodes: Vec<Node> = Vec::new();
        nodes
            .try_reserve_exact(input.count)
            .map_err(|_| Error::OutOfMemory)?;
        let mut refs = Vec::new();
        let mut offset = 12;
        for i in 0..input.count {
            // Sample large packs without a clock syscall on every object.
            if i.is_multiple_of(256) {
                progress.count(i, input.count);
            }
            let record = input.record(offset)?;
            let next = match record.source {
                Source::Plain(kind) => {
                    let obj = Object {
                        kind,
                        data: record.bytes,
                    };
                    let pos = table.define(&obj, offset, record.crc)?;
                    input.recycle(obj.data);
                    ROOT | pos
                }
                Source::Offset(base) => {
                    input.recycle(record.bytes);
                    let at = nodes
                        .binary_search_by_key(&base, |n| n.offset)
                        .map_err(|_| DELTA)?;
                    core::mem::replace(&mut nodes[at].first, i as u32 + 1)
                }
                Source::Ref(id) => {
                    input.recycle(record.bytes);
                    refs.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
                    refs.push((id, i as u32));
                    NONE
                }
            };
            nodes.push(Node {
                offset,
                first: NONE,
                next,
            });
            offset = record.end;
        }
        let (hash, remaining) = input.check(offset)?;
        refs.sort_unstable();
        Ok(Self {
            forest: Forest { nodes, refs },
            table,
            size: offset + 20,
            hash,
            remaining,
        })
    }
}

impl Forest {
    // Each ID is defined at most once. Join forward REF_DELTA children
    // only when the base has been decoded, regardless of record order.
    fn children(&mut self, pos: usize, id: Oid) -> u32 {
        let mut head = self.nodes[pos].first;
        if !self.refs.is_empty() {
            let start = self.refs.partition_point(|(key, _)| *key < id);
            for &(key, idx) in &self.refs[start..] {
                if key != id {
                    break;
                }
                self.nodes[idx as usize].next = head;
                head = idx + 1;
            }
        }
        head
    }

    fn resolve(
        self,
        file: &mut dyn PackReader,
        table: &mut Table,
        progress: &mut Meter<'_>,
        remaining: &AtomicU64,
    ) -> Result<()> {
        if self.refs.is_empty()
            && self.nodes.len() >= MIN_RECORDS
            && self
                .nodes
                .iter()
                .filter(|n| n.next & ROOT != 0 && n.first != NONE)
                .nth(1)
                .is_some()
        {
            #[cfg(any(
                target_os = "macos",
                all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
            ))]
            if parallel::resolve(&self, file, table, progress, remaining)? {
                return Ok(());
            }
            if process::resolve(&self, file, table, progress, remaining)? {
                return Ok(());
            }
        }
        let total = self.nodes.len();
        let mut input = Scan::reread(file, total, remaining);
        let mut resolved = 0usize;
        let mut advance = || {
            resolved += 1;
            if resolved.is_multiple_of(256) || resolved == total {
                progress.count(resolved, total);
            }
        };
        let mut serial = Serial {
            forest: self,
            table,
            advance: &mut advance,
        };
        let mut stack = Vec::new();
        for pos in 0..total {
            let n = serial.forest.nodes[pos].next;
            if n & ROOT == 0 {
                continue;
            }
            (serial.advance)();
            let first = serial.forest.children(pos, serial.table.id(n & !ROOT));
            if first != NONE {
                serial.family(&mut input, pos, first, &mut stack)?;
            }
        }
        if resolved != total {
            return Err(DELTA);
        }
        Ok(())
    }
}

struct Serial<'a> {
    forest: Forest,
    table: &'a mut Table,
    advance: &'a mut dyn FnMut(),
}

impl Families for Serial<'_> {
    fn node(&self, pos: usize) -> &Node {
        &self.forest.nodes[pos]
    }

    fn define(&mut self, pos: usize, obj: &Object, crc: u32) -> Result<u32> {
        let id = self.table.define(obj, self.node(pos).offset, crc)?;
        (self.advance)();
        Ok(self.forest.children(pos, self.table.id(id)))
    }
}

// Both paths enforce the same chain depth, work and live ancestor limits.
trait Families {
    fn node(&self, pos: usize) -> &Node;
    fn define(&mut self, pos: usize, obj: &Object, crc: u32) -> Result<u32>;

    fn family(
        &mut self,
        input: &mut Scan<'_>,
        pos: usize,
        first: u32,
        stack: &mut Vec<(Vec<u8>, u32, usize)>,
    ) -> Result<()> {
        let root = input.record(self.node(pos).offset)?;
        let Source::Plain(kind) = root.source else {
            return Err(DELTA);
        };
        let mut live = root.bytes.len();
        stack.push((root.bytes, first, 0));
        while let Some((base, child, depth)) = stack.pop() {
            if depth == MAX_DELTAS {
                return Err(Error::TooLarge);
            }
            let at = (child - 1) as usize;
            let node = self.node(at);
            let offset = node.offset;
            let record = input.record(offset)?;
            let data = delta(&base, &record.bytes)?;
            input.charge(data.len())?;
            input.recycle(record.bytes);
            let obj = Object { kind, data };
            if node.next != NONE {
                stack.push((base, node.next, depth));
            } else {
                live -= base.len();
                input.recycle(base);
            }
            let children = self.define(at, &obj, record.crc)?;
            if children != NONE {
                live += obj.data.len();
                if live > MAX_ANCESTORS {
                    return Err(Error::TooLarge);
                }
                stack.push((obj.data, children, depth + 1));
            } else {
                input.recycle(obj.data);
            }
        }
        Ok(())
    }
}

fn index(
    file: &mut dyn PackReader,
    roots: &[(Oid, Option<Kind>)],
    plan: Plan,
    progress: &mut Meter<'_>,
    verify: impl FnOnce(BTreeMap<Oid, Kind>) -> Result<()>,
    scanned: Option<Scanned>,
) -> Result<(Oid, Table)> {
    let Scanned {
        forest,
        mut table,
        hash,
        remaining,
        ..
    } = if let Some(scan) = scanned {
        if scan.size != file.len() || scan.table.graph != plan.graph {
            return Err(PACK);
        }
        let mut trailer = [0; 20];
        file.read_at(scan.size - 20, &mut trailer)?;
        if trailer != scan.hash.0 {
            return Err(PACK);
        }
        scan
    } else {
        progress.stage("Indexing objects");
        Scanned::read(Reader::File(file), plan, progress)?
    };
    progress.stage("Resolving objects");
    let count = forest.nodes.len();
    forest.resolve(file, &mut table, progress, &AtomicU64::new(remaining))?;
    progress.stage("Verifying object graph");
    verify(table.finish(roots, count)?)?;
    Ok((hash, table))
}

fn identical(fs: &impl Fs, left: &str, right: &str) -> Result<bool> {
    let mut a = fs.open_pack(left)?;
    let mut b = fs.open_pack(right)?;
    if a.len() != b.len() {
        return Ok(false);
    }
    let mut x = alloc::vec![0;256*1024];
    let mut y = alloc::vec![0;256*1024];
    let mut at = 0;
    while at < a.len() {
        let n = (a.len() - at).min(x.len() as u64) as usize;
        a.read_at(at, &mut x[..n])?;
        b.read_at(at, &mut y[..n])?;
        if x[..n] != y[..n] {
            return Ok(false);
        }
        at += n as u64;
    }
    Ok(true)
}

// Keep the pack set reopenable even after a sequence of large fetches.
// Ignore unrelated temporary files and count only committed index pairs.
fn capacity(repo: &Repository<'_, impl Fs>, size: u64, count: usize) -> Result<()> {
    let mut objects = count;
    let mut bytes = size;
    let dir = repo.path("objects/pack", false)?;
    let mut pairs = 0;
    for name in repo.fs.list(&dir)? {
        let Some(stem) = name.strip_suffix(".idx") else {
            continue;
        };
        let hash = stem.strip_prefix("pack-").ok_or(super::INDEX)?.parse()?;
        pairs += 1;
        let open = |ext: &str| {
            let path = repo.path(&format!("objects/pack/{stem}.{ext}"), false)?;
            crate::require(repo.fs, &path, Entry::File)?;
            repo.fs.open_pack(&path)
        };
        let mut file = open("pack")?;
        let mut idx = open("idx")?;
        objects += super::check_pair(&mut *file, &mut *idx, hash)?;
        bytes += file.len();
        if pairs >= super::MAX_PACKS
            || objects > super::MAX_DISK_OBJECTS
            || bytes > super::MAX_DISK_BYTES
        {
            return Err(Error::TooLarge);
        }
    }
    Ok(())
}

pub(crate) fn install(
    repo: &Repository<'_, impl Fs>,
    temp: &str,
    roots: &[(Oid, Option<Kind>)],
    plan: Plan,
    progress: &mut Meter<'_>,
    verify: impl FnOnce(BTreeMap<Oid, Kind>) -> Result<()>,
    scanned: Option<Scanned>,
) -> Result<Ready> {
    let mut own_temp = true;
    let result = (|| {
        let mut file = repo.fs.open_pack(temp)?;
        let (hash, mut table) = index(&mut *file, roots, plan, progress, verify, scanned)?;
        let mut ready = core::mem::take(&mut table.ready);
        ready.pack = Some(hash);
        let size = file.len();
        drop(file);
        let stem = format!("objects/pack/pack-{hash}");
        let path = repo.path(&format!("{stem}.pack"), false)?;
        let idx = repo.path(&format!("{stem}.idx"), false)?;
        let lock = format!("{idx}.lock");
        let count = table.len();
        let mut written = 0;
        progress.stage("Writing index");
        repo.fs
            .create_pack(&lock, |write| {
                table.write(hash, &mut |chunk| {
                    write(chunk)?;
                    written += chunk.len() as u64;
                    progress.bytes(written);
                    Ok(())
                })
            })
            .map_err(|e| e.during("writing the pack index"))?;
        let mut own_index = true;
        let publish = (|| {
            match (repo.fs.kind(&idx)?, repo.fs.kind(&path)?) {
                (None, None) => (),
                // A NAK or a second remote can send the same complete pack.
                // Never trust a pair merely because its filenames match.
                (Some(Entry::File), Some(Entry::File))
                    if identical(repo.fs, &idx, &lock)? && identical(repo.fs, &path, temp)? =>
                {
                    return Ok(())
                }
                _ => return Err(Error::Exists),
            }
            // After the first rename another transfer can acquire the
            // temporary filename, even for a different pack hash. Serialize
            // space accounting until the new pair is visible to readers.
            repo.locked("objects/pack/corgit-install", || {
                capacity(repo, size, count)?;
                repo.fs.rename(temp, &path)?;
                // Another receiver may immediately acquire the old temp name.
                own_temp = false;
                if let Err(err) = repo.fs.rename(&lock, &idx) {
                    repo.fs.remove_file(&path)?;
                    return Err(err);
                }
                own_index = false;
                Ok(())
            })
        })();
        if own_index {
            repo.fs.remove_file(&lock)?;
        }
        publish?;
        repo.io.received(size);
        repo.io.wrote(size + written);
        Ok(ready)
    })();
    if own_temp {
        repo.fs.remove_file(temp)?;
    }
    result
}
