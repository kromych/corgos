//! Keep ordinary small updates cheap. Larger transfers use an exclusive
//! staging file beside the destination, with no pack-sized allocation.
use super::Selection;
use super::{
    advertise, pack, verify_boundary, Error, Fs, Kind, Oid, Repository, Result, Storage, Transport,
    UPLOAD,
};
use crate::pack::Graph;
use crate::{progress::Meter, PackProducer, PackSplit, PackWriter};
use alloc::{boxed::Box, collections::BTreeMap, format, sync::Arc, vec::Vec};

mod process;

#[cfg(any(
    target_os = "macos",
    all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
))]
mod pipeline;

#[derive(Default)]
struct Pipeline {
    count: Option<usize>,
    receiver: Option<(Box<dyn PackProducer>, usize)>,
    scanned: Option<pack::stream::Scanned>,
    #[cfg(any(
        target_os = "macos",
        all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
    ))]
    job: Option<pipeline::Job>,
}

impl Pipeline {
    fn header(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() < 12 || &bytes[..4] != b"PACK" {
            return Err(Error::Invalid("pack"));
        }
        let count = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
        if count > pack::MAX_DISK_OBJECTS {
            return Err(Error::TooLarge);
        }
        self.count = Some(count);
        Ok(())
    }

    fn advance(
        &mut self,
        fs: &impl Fs,
        path: &str,
        written: &mut usize,
        plan: impl FnOnce() -> pack::stream::Plan,
        progress: &mut Meter<'_>,
    ) -> Result<()> {
        // Do not reserve for a forged object count before at least the
        // minimum possible number of bytes per record is actually on disk.
        if let Some(count) = self
            .count
            .filter(|n| *written >= (n * 9 + 32).max(4 * BLOCK))
        {
            self.count = None;
            let Some(file) = fs.growing_pack(path) else {
                return Ok(());
            };
            // At this point both processes have the same negotiated graph
            // (including v2 shallow boundaries and static pack identities).
            // Only the receiver continues the live transport.
            match fs.split_pack() {
                Some(PackSplit::Receiving(worker)) => {
                    progress.stage("Receiving and indexing");
                    self.receiver = Some((worker, count));
                }
                Some(PackSplit::Scanning(worker)) => {
                    let (scan, total) = process::scan(file, worker, plan(), count, progress)
                        .map_err(|e| e.during("indexing the incoming pack"))?;
                    *written = total;
                    self.scanned = Some(scan);
                    // Return through the suspended transport without reading
                    // another byte. receive() only ignores this callback error
                    // after a complete scan AND a successful receiver exit.
                    return Err(HANDOFF);
                }
                None => {
                    #[cfg(any(
                        target_os = "macos",
                        all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
                    ))]
                    {
                        self.job = pipeline::Job::start(file, count, plan());
                    }
                }
            }
        }
        if let Some((worker, _)) = &self.receiver {
            return worker.advance(*written);
        }
        #[cfg(any(
            target_os = "macos",
            all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
        ))]
        if let Some(job) = &self.job {
            job.advance(*written)?;
        }
        Ok(())
    }

    fn count(&self) -> Option<(usize, usize)> {
        #[cfg(any(
            target_os = "macos",
            all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
        ))]
        if let Some(job) = &self.job {
            return Some(job.count());
        }
        self.receiver
            .as_ref()
            .map(|(worker, n)| (worker.scanned(), *n))
    }

    fn finish(
        self,
        _written: usize,
        _progress: &mut Meter<'_>,
    ) -> Result<Option<pack::stream::Scanned>> {
        #[cfg(any(
            target_os = "macos",
            all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
        ))]
        if let Some(job) = self.job {
            return job.finish(_written, _progress).map(Some);
        }
        Ok(self.scanned)
    }
}

const BLOCK: usize = 256 * 1024;
const BAD: Error = Error::Invalid("upload-pack negotiation");
const HANDOFF: Error = Error::IoDuring("handing off the pack receiver");

fn begin(reply: &mut Vec<u8>, have: Option<Oid>) -> Result<Option<Oid>> {
    let mut body = reply.as_slice();
    let base = match (advertise::packet(&mut body)?, have) {
        (Some(b"NAK\n"), _) => None,
        (Some(ack), Some(id)) if ack == format!("ACK {id}\n").as_bytes() => Some(id),
        _ => return Err(BAD),
    };
    reply.drain(..reply.len() - body.len());
    Ok(base)
}

struct Spool {
    bytes: Vec<u8>,
    base: Option<Oid>,
    written: usize,
}

impl Spool {
    fn push(
        &mut self,
        mut bytes: &[u8],
        have: Option<Oid>,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        while !bytes.is_empty() {
            let first = self.written == 0;
            let target = if first { BLOCK + 49 } else { BLOCK };
            let n = bytes.len().min(target - self.bytes.len());
            self.bytes.extend_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            if self.bytes.len() == target {
                if self.written == 0 {
                    self.base = begin(&mut self.bytes, have)?;
                    let excess = self.bytes.split_off(BLOCK);
                    self.flush(write)?;
                    self.bytes.extend_from_slice(&excess);
                    continue;
                }
                self.flush(write)?;
            }
        }
        Ok(())
    }

    fn flush(&mut self, write: &mut PackWriter<'_>) -> Result<()> {
        self.written += self.bytes.len();
        if self.written as u64 > pack::MAX_DISK_BYTES {
            return Err(Error::TooLarge);
        }
        write(&self.bytes).map_err(|e| e.during("writing the incoming pack"))?;
        self.bytes.clear();
        Ok(())
    }
}

pub(super) type Small = (Option<Oid>, Vec<u8>);

fn plan(selection: &Selection, base: Option<Oid>) -> pack::stream::Plan {
    let graph = if selection.depth.is_some()
        || selection.blobs_omitted
        || !selection.packs.borrow().is_empty()
    {
        Graph::Partial {
            shallow: Arc::new(selection.shallow.borrow().clone()),
            omit_blobs: selection.blobs_omitted,
        }
    } else if base.is_some() {
        Graph::Incremental
    } else {
        Graph::Complete
    };
    pack::stream::Plan {
        graph,
        checkout: selection.checkout.is_some() && selection.packs.borrow().is_empty(),
    }
}

pub(super) fn receive(
    repo: &mut Repository<'_, impl Fs>,
    storage: Storage,
    have: Option<Oid>,
    roots: &[(Oid, Option<Kind>)],
    (url, request): (&str, &[u8]),
    peer: &mut impl Transport,
    selection: &Selection,
) -> Result<Option<Small>> {
    let path = repo.path("objects/pack/corgit-incoming.lock", true)?;
    let header = if have.is_some() { 49 } else { 8 };
    let mut spool = Spool {
        bytes: Vec::with_capacity(BLOCK + 49),
        base: None,
        written: 0,
    };
    let mut started = false;
    let mut progress = Meter::waiting(
        match storage {
            Storage::NewClone => repo.fs.clone_progress(),
            Storage::Fetch => None,
        },
        "Waiting for pack",
    );
    // A filtered checkout can request additional packs containing exactly
    // the tip's blobs. Never replace the existing store with a single pack.
    let extra = selection.tip_batch;
    let mut pipeline = Pipeline::default();
    let result = repo.fs.create_pack(&path, |write| {
        started = true;
        let limit = usize::try_from(pack::MAX_DISK_BYTES).unwrap_or(usize::MAX - header) + header;
        let mut received = 0;
        let transfer = peer
            .exchange_stream(url, UPLOAD, request, limit, &mut |data| {
                if pipeline.scanned.is_some() {
                    return Err(BAD);
                }
                if received <= header as u64 && received + data.len() as u64 > header as u64 {
                    progress.stage("Receiving pack");
                }
                let before = spool.written;
                let mut first = before == 0;
                spool.push(data, have, &mut |block| {
                    write(block)?;
                    if first {
                        first = false;
                        pipeline.header(block)?;
                    }
                    Ok(())
                })?;
                if spool.written != before {
                    pipeline.advance(
                        repo.fs,
                        &path,
                        &mut spool.written,
                        || plan(selection, spool.base),
                        &mut progress,
                    )?;
                }
                received += data.len() as u64;
                if received > header as u64 {
                    progress.transfer(received - header as u64, pipeline.count());
                }
                Ok(())
            })
            .map_err(|e| e.during("receiving the pack"));
        if let Some((worker, _)) = pipeline.receiver.take() {
            let result = transfer.and_then(|_| spool.flush(write));
            worker.finish(spool.written, result);
        }
        if pipeline.scanned.is_some() {
            // The receiver has flushed the tail. Never write the parent's
            // stale copy or resume its socket after the child exits.
            return match transfer {
                Err(HANDOFF) => Ok(()),
                Err(error) => Err(error),
                Ok(()) => Err(BAD),
            };
        }
        transfer?;
        progress.stage("Saving pack");
        if spool.written == 0 {
            spool.base = begin(&mut spool.bytes, have)?;
            if !extra
                && selection.depth.is_none()
                && !selection.blobs_omitted
                && selection.packs.borrow().is_empty()
            {
                return Ok(());
            }
        }
        spool.flush(write)
    });
    if !started && matches!(result, Err(Error::Unsupported(_))) {
        if selection.depth.is_some() || selection.blobs_omitted || extra || peer.packfile_uris() {
            return Err(Error::Unsupported("streaming pack storage"));
        }
        let mut reply = peer.exchange(url, UPLOAD, request, pack::MAX_PACK_BYTES + header)?;
        return Ok(Some((begin(&mut reply, have)?, reply)));
    }
    result.map_err(|e| {
        e.during(if started {
            "flushing the incoming pack"
        } else {
            "creating the incoming pack"
        })
    })?;
    if spool.written == 0 {
        repo.fs.remove_file(&path)?;
        return Ok(Some((spool.base, spool.bytes)));
    }
    let scanned = pipeline
        .finish(spool.written, &mut progress)
        .inspect_err(|_| {
            let _ = repo.fs.remove_file(&path);
        })?;
    let plan = plan(selection, spool.base);
    let packs = selection.packs.take();
    let split = !packs.is_empty();
    let mut edges = Edges::default();
    // A shallow boundary must itself be a real, received commit.
    let mut required = Vec::new();
    if !split {
        required.extend_from_slice(roots);
        required.extend(
            selection
                .shallow
                .borrow()
                .iter()
                .map(|&id| (id, Some(Kind::Commit))),
        );
    }
    if !selection.declared.is_empty() {
        super::deepen::require_parents(repo, selection, &mut required).inspect_err(|_| {
            let _ = repo.fs.remove_file(&path);
        })?;
    }
    let ready = pack::stream::install(
        repo,
        &path,
        &required,
        plan.clone(),
        &mut progress,
        |missing| {
            if split {
                edges.add(missing)
            } else if let Some(id) = spool.base {
                verify_boundary(repo, [id], missing)
            } else if !selection.declared.is_empty() {
                verify_boundary(repo, selection.declared.iter().copied(), missing)
            } else if missing.is_empty() {
                Ok(())
            } else {
                Err(super::MISSING)
            }
        },
        scanned,
    )
    .map_err(|e| e.during("indexing the incoming pack"))?;
    if split {
        if storage != Storage::NewClone
            || have.is_some()
            || extra
            || selection.depth.is_some()
            || selection.blobs_omitted
        {
            return Err(Error::Invalid("unexpected static pack"));
        }
        let mut remaining = pack::MAX_DISK_BYTES - spool.written as u64;
        for (expected, uri) in packs {
            progress.stage("Receiving static pack");
            let mut received = 0;
            repo.fs.create_pack(&path, |write| {
                crate::network::static_pack::download(url, &uri, peer, &mut |chunk| {
                    remaining = remaining
                        .checked_sub(chunk.len() as u64)
                        .ok_or(Error::TooLarge)?;
                    write(chunk).map_err(|e| e.during("writing the static pack"))?;
                    received += chunk.len() as u64;
                    progress.bytes(received);
                    Ok(())
                })
            })?;
            // Check the advertised identity as well as recomputing the pack
            // checksum during indexing. Never accept a different valid pack.
            check_trailer(repo.fs, &path, expected).inspect_err(|_| {
                let _ = repo.fs.remove_file(&path);
            })?;
            pack::stream::install(
                repo,
                &path,
                &[],
                plan.clone(),
                &mut progress,
                |missing| edges.add(missing),
                None,
            )?;
        }
    }
    // The filtered writer keeps the original store and opens each
    // additional pack privately, only if a path misses the decoded data.
    if !extra {
        repo.packs.take();
    }
    if storage == Storage::Fetch && selection.blobs_omitted {
        let hash = ready.pack.ok_or(super::MISSING)?;
        let marker = format!("objects/pack/pack-{hash}.promisor");
        if repo.optional(&marker, 0)?.is_none() {
            repo.publish(&marker, b"")?;
        }
    }
    if storage == Storage::NewClone && !extra {
        repo.load_fresh_packs()
            .map_err(|e| e.during("opening the new pack"))?;
    }
    if split {
        progress.stage("Checking static pack links");
        edges.verify(repo, roots)?;
    }
    if let Some(cache) = &selection.checkout {
        cache.replace(ready);
    }
    Ok(None)
}

/// URI packs and the in-band pack can reference each other. Only a fresh,
/// unpublished clone may verify the union rather than each pack in isolation.
#[derive(Default)]
struct Edges(BTreeMap<Oid, Kind>);

impl Edges {
    fn add(&mut self, missing: BTreeMap<Oid, Kind>) -> Result<()> {
        for (id, kind) in missing {
            if self.0.insert(id, kind).is_some_and(|old| old != kind) {
                return Err(super::MISSING);
            }
            if self.0.len() > crate::index::MAX_NODES {
                return Err(Error::TooLarge);
            }
        }
        Ok(())
    }

    fn verify(&self, repo: &Repository<'_, impl Fs>, roots: &[(Oid, Option<Kind>)]) -> Result<()> {
        let mut left = 512usize << 20;
        for (id, expected) in self
            .0
            .iter()
            .map(|(&id, &kind)| (id, Some(kind)))
            .chain(roots.iter().copied())
        {
            let object = repo.object(id)?;
            left = left.checked_sub(object.data.len()).ok_or(Error::TooLarge)?;
            if expected.is_some_and(|kind| kind != object.kind) {
                return Err(super::MISSING);
            }
        }
        Ok(())
    }
}

fn check_trailer(fs: &impl Fs, path: &str, expected: Oid) -> Result<()> {
    let mut input = fs.open_pack(path)?;
    let bad = Error::Invalid("static pack checksum");
    let mut hash = Oid([0; 20]);
    input.read_at(
        input.len().checked_sub(20).ok_or_else(|| bad.clone())?,
        &mut hash.0,
    )?;
    if hash != expected {
        return Err(bad);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_writes_keep_storage_errors_distinct_from_network_errors() {
        for (source, expected) in [
            (Error::Io, Error::IoDuring("writing the incoming pack")),
            (Error::NoSpace, Error::NoSpace),
            (Error::FileSizeLimit(1024), Error::FileSizeLimit(1024)),
        ] {
            let mut spool = Spool {
                bytes: alloc::vec![1],
                base: None,
                written: 0,
            };
            let error = spool.flush(&mut |_| Err(source.clone())).unwrap_err();
            assert_eq!(error.during("receiving the pack"), expected);
        }
    }
}
