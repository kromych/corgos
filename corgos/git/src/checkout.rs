//! Only an unpublished, non-bare clone has a use for decoded checkout blobs.
//! Keep a bounded sample in pack order. The server can put any object first,
//! so never infer a path, type or expected ID from this order.
use crate::{
    index::{self, MAX_CHECKOUT_BYTES},
    join,
    pack::Packs,
    progress::Meter,
    tree, BatchReader, Error, Fs, Kind, Object, Oid, Repository, Result,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec::Vec,
};

// Leave room for the active pack decoder and writer. A filtered clone
// can process many batches on different allocator arenas.
const MAX_BYTES: usize = 8 << 20;
pub(crate) const MAX_BLOBS: usize = 8192;
const READ_BATCH: usize = 256;

#[derive(Default)]
pub(crate) struct Ready {
    blobs: BTreeMap<Oid, Object>,
    budget: Budget,
    pub(crate) pack: Option<Oid>,
    pub(crate) offsets: Arc<BTreeMap<Oid, u64>>,
}

#[derive(Default, Clone, Copy)]
pub(crate) struct Budget {
    entries: usize,
    bytes: usize,
}

impl Budget {
    pub(crate) fn copy(&mut self, obj: &Object) -> Option<Object> {
        if self.entries == 0 || obj.kind != Kind::Blob || obj.data.len() > self.bytes {
            return None;
        }
        // Do not retain a scanner scratch allocation sized for an earlier,
        // larger object. A failed reservation just leaves an ordinary miss.
        let mut data = Vec::new();
        data.try_reserve_exact(obj.data.len()).ok()?;
        data.extend_from_slice(&obj.data);
        self.entries -= 1;
        self.bytes -= data.len();
        Some(Object {
            kind: Kind::Blob,
            data,
        })
    }
}

impl Ready {
    pub(crate) fn new(enabled: bool) -> Self {
        let budget = if enabled {
            Budget {
                entries: MAX_BLOBS,
                bytes: MAX_BYTES,
            }
        } else {
            Budget::default()
        };
        Self {
            budget,
            blobs: BTreeMap::new(),
            pack: None,
            offsets: Arc::default(),
        }
    }

    pub(crate) fn record(&mut self, id: Oid, obj: &Object) {
        if let Some(data) = self.budget.copy(obj) {
            self.blobs.insert(id, data);
        }
    }

    #[cfg(any(
        target_os = "macos",
        all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
    ))]
    pub(crate) fn worker_budget(&self, workers: usize) -> Budget {
        Budget {
            entries: self.budget.entries / workers,
            bytes: self.budget.bytes / workers,
        }
    }

    #[cfg(any(
        target_os = "macos",
        all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
    ))]
    pub(crate) fn accept(&mut self, blobs: Vec<(Oid, Object)>) {
        for (id, obj) in blobs {
            self.budget.bytes -= obj.data.len();
            self.budget.entries -= 1;
            self.blobs.insert(id, obj);
        }
    }

    pub(crate) fn get(&self, id: Oid) -> Option<&Object> {
        self.blobs.get(&id)
    }

    /// Pack order is independent of path order. Collect a batch of misses
    /// across cached paths, stopping before a different pack needs a cursor.
    fn read_batch<'a>(
        &self,
        reader: &mut dyn BatchReader,
        entries: &mut core::iter::Peekable<impl Iterator<Item = (&'a str, u32, Oid)> + Clone>,
        ids: &mut Vec<Oid>,
        current: impl Fn(&Oid) -> bool,
        visit: &mut impl FnMut(&'a str, u32, Option<&Object>) -> Result<()>,
    ) -> Result<()> {
        ids.clear();
        ids.extend(
            entries
                .clone()
                .filter_map(|(_, mode, id)| {
                    (mode != 0o160000 && self.get(id).is_none()).then_some(id)
                })
                .take_while(current)
                .take(READ_BATCH),
        );
        if ids.is_empty() {
            return Err(Error::Io);
        }
        let mut pending = ids.iter();
        reader.read(ids, &mut |blob| {
            let expected = *pending.next().ok_or(Error::Io)?;
            // Keep path validation, byte charges and writes in tree order.
            for (path, mode, id) in entries.by_ref() {
                if mode == 0o160000 {
                    visit(path, mode, None)?;
                } else if id == expected {
                    return visit(path, mode, Some(&blob?));
                } else {
                    visit(path, mode, Some(self.get(id).ok_or(Error::Io)?))?;
                }
            }
            Err(Error::Io)
        })?;
        if pending.next().is_some() {
            return Err(Error::Io);
        }
        Ok(())
    }
}

/// The regular-file suffix of a verified tip batch. Borrow the path list
/// and pack metadata, never a writable repository or a transport cursor.
pub struct CheckoutBatch<'a, 'b> {
    paths: &'b [(&'a str, u32, Oid)],
    dest: &'b str,
    dir: &'b str,
    ready: &'b Ready,
    source: &'b BTreeMap<Oid, Option<Oid>>,
    budget: usize,
    done: usize,
    total: usize,
}

/// Committed file bytes and any reliable index stamps from one writer.
#[derive(Default)]
pub struct CheckoutResult<'a> {
    stats: index::Stats<'a>,
    pub bytes: usize,
}

impl CheckoutResult<'_> {
    /// For a process worker on a filesystem without reliable timestamps.
    pub fn without_stamps(bytes: usize) -> Self {
        Self {
            bytes,
            ..Default::default()
        }
    }
}

impl<'a> CheckoutBatch<'a, '_> {
    pub fn file_count(&self) -> usize {
        self.paths.len()
    }

    /// Only the owner reports checkout counts, before a transfer or after
    /// its final update. Include paths handled in earlier batches.
    pub fn with_progress<T>(
        &self,
        fs: &impl Fs,
        run: impl FnOnce(&mut dyn FnMut(usize)) -> T,
    ) -> T {
        let mut meter = Meter::new(fs.clone_progress(), "Checking out files");
        run(&mut |completed| meter.count(self.done + completed, self.total))
    }

    pub fn write_serial(&self, fs: &impl Fs) -> Result<CheckoutResult<'a>> {
        self.with_progress(fs, |update| {
            self.write(fs, |completed| {
                update(completed);
                Ok(())
            })
        })
    }

    /// Open independent readers for previously verified packs. Decode,
    /// charge and create in order, with the normal adapter flush barrier.
    /// Report the number of files already written before each creation.
    pub fn write(
        &self,
        fs: &impl Fs,
        mut progress: impl FnMut(usize) -> Result<()>,
    ) -> Result<CheckoutResult<'a>> {
        let repo = Repository {
            fs,
            dir: self.dir.into(),
            packs: Default::default(),
            shallow: Default::default(),
            io: Default::default(),
        };
        let mut result = CheckoutResult::default();
        let mut left = self.budget;
        let mut completed = 0;
        fs.checkout_with_stats(&join(self.dir, "config"), |create| {
            repo.checkout_entries(
                self.paths.iter().copied(),
                self.ready,
                self.source,
                &mut |rel, mode, blob| {
                    let data = crate::worktree::checked_blob(blob.ok_or(Error::Io)?, &mut left)?;
                    progress(completed)?;
                    let path = join(self.dest, rel);
                    create_regular(fs, create, &mut result.stats, rel, &path, mode, data)?;
                    completed += 1;
                    Ok(())
                },
            )
        })?;
        result.bytes = self.budget - left;
        Ok(result)
    }
}

fn create_regular<'a>(
    fs: &impl Fs,
    create: &mut crate::IndexedWriter<'_>,
    stats: &mut index::Stats<'a>,
    rel: &'a str,
    path: &str,
    mode: u32,
    data: &[u8],
) -> Result<()> {
    let value = create(path, data, mode == 0o100755)?;
    // A path replacement must not stamp another file as matching the blob.
    if let Some(stamp) = value {
        if stamp[6] == mode
            && stamp[9] as usize == data.len()
            && fs.index_stat(path)? == Some(stamp)
        {
            stats.insert(rel, stamp);
        }
    }
    Ok(())
}

type Fetch<'a, R> = dyn FnMut(&mut R, &[Oid], &dyn Fn() -> bool) -> Result<Ready> + 'a;

impl<F: Fs> Repository<'_, F> {
    pub(crate) fn checkout(&mut self, dest: &str, id: Oid) -> Result<crate::clone::Outcome> {
        self.checkout_received(dest, id, Ready::default(), None)
    }

    // Decode the tree once and validate the complete path set before creating
    // any files. A filtered checkout can consume one verified pack at a time.
    pub(crate) fn checkout_received(
        &mut self,
        dest: &str,
        id: Oid,
        mut ready: Ready,
        mut fetch: Option<&mut Fetch<'_, Self>>,
    ) -> Result<crate::clone::Outcome> {
        let mut links = Vec::new();
        let mut link_count = 0;
        let mut progress = Meter::new(self.fs.clone_progress(), "Reading checkout tree");
        let files = self.files_at(id)?;
        let mut source = BTreeMap::new();
        if fetch.is_some() {
            let ids = files
                .values()
                .filter_map(|&(mode, id)| (mode != 0o160000).then_some(id))
                .collect();
            progress.stage("Checking checkout blobs");
            source = self
                .packs
                .get()
                .ok_or(Error::Invalid("missing clone pack"))?
                .missing(ids, &mut progress)?
                .into_iter()
                .map(|id| (id, None))
                .collect();
        }
        drop(progress);
        let mut stats = index::Stats::new();
        let mut pending = Vec::new();
        let dir = self.dir.clone();
        let fs = self.fs;
        let mut previous = "";
        let mut parents = |rel| -> Result<()> {
            for parent in tree::new_parents(rel, previous) {
                fs.mkdir(&join(dest, parent))?;
            }
            previous = rel;
            Ok(())
        };
        let mut bytes = MAX_CHECKOUT_BYTES;
        let mut done = 0;
        let encoded = self
            .fs
            .checkout_with_stats(&join(&self.dir, "config"), |create| {
                let mut remaining = files
                    .iter()
                    .map(|(path, &(mode, id))| (path.as_str(), mode, id));
                while remaining.len() > 0 {
                    let count = if fetch.is_some() {
                        remaining.len().min(MAX_BLOBS)
                    } else {
                        remaining.len()
                    };
                    let paths = remaining.clone().take(count);
                    remaining.nth(count - 1);
                    if let Some(request) = fetch.as_mut() {
                        let ids: Vec<_> = paths
                            .clone()
                            .filter_map(|(_, mode, id)| {
                                (mode != 0o160000 && source.get(&id) == Some(&None)).then_some(id)
                            })
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect();
                        let batch = CheckoutBatch {
                            paths: &pending,
                            dest,
                            dir: &dir,
                            ready: &ready,
                            source: &source,
                            budget: bytes,
                            done,
                            total: files.len(),
                        };
                        let mut next = |failed: &dyn Fn() -> bool| {
                            if ids.is_empty() {
                                Ok(None)
                            } else {
                                request(self, &ids, failed).map(Some)
                            }
                        };
                        let (new, written) = if pending.is_empty() {
                            (next(&|| false)?, CheckoutResult::default())
                        } else if ids.is_empty() {
                            (None, batch.write_serial(fs)?)
                        } else {
                            fs.checkout_during(&batch, next)?
                        };
                        done += pending.len();
                        pending.clear();
                        stats.extend(written.stats);
                        bytes = bytes.checked_sub(written.bytes).ok_or(Error::TooLarge)?;
                        if let Some(new) = new {
                            ready = new;
                            let pack = ready.pack.ok_or(Error::Invalid("missing tip pack"))?;
                            for id in ids {
                                source.insert(id, Some(pack));
                            }
                        }
                    }
                    // Only regular files from verified tip responses can
                    // run ahead. Links, submodules and objects from the
                    // original checkout store stay with the owner.
                    let defer = if remaining.len() > 0 && ready.pack.is_some() {
                        paths
                            .clone()
                            .rev()
                            .take_while(|(_, mode, id)| {
                                matches!(mode, 0o100644 | 0o100755)
                                    && matches!(source.get(id), Some(Some(_)))
                            })
                            .count()
                    } else {
                        0
                    };
                    let mut progress = Meter::new(self.fs.clone_progress(), "Checking out files");
                    self.checkout_entries(
                        paths.clone().take(count - defer),
                        &ready,
                        &source,
                        &mut |rel, mode, blob| {
                            progress.count(done, files.len());
                            done += 1;
                            parents(rel)?;
                            let path = join(dest, rel);
                            if mode == 0o160000 {
                                // Retain one excess entry to reject an oversized
                                // recursive clone without storing unbounded work.
                                if link_count <= crate::submodule::MAX_MODULES {
                                    links.push((rel.into(), files[rel].1));
                                }
                                link_count += 1;
                                return self.fs.mkdir(&path);
                            }
                            let data =
                                crate::worktree::checked_blob(blob.ok_or(Error::Io)?, &mut bytes)?;
                            if mode == 0o120000 {
                                self.create_link(dest, rel, &path, data, &files)?;
                            } else {
                                create_regular(
                                    self.fs, create, &mut stats, rel, &path, mode, data,
                                )?;
                            }
                            Ok(())
                        },
                    )?;
                    pending.try_reserve(defer).map_err(|_| Error::OutOfMemory)?;
                    for entry @ (rel, _, _) in paths.skip(count - defer) {
                        parents(rel)?;
                        pending.push(entry);
                    }
                }
                Ok(index::encode_cached(&files, &stats))
            })?;
        self.publish("index", &encoded)?;
        Ok(crate::clone::Outcome {
            files: files.len() - link_count,
            bytes: (MAX_CHECKOUT_BYTES - bytes) as u64,
            modules: files.get(".gitmodules").copied(),
            links,
            ..Default::default()
        })
    }

    /// Decode misses on the existing worker pool. A cached ID can appear
    /// at several paths, each with its own mode and checkout byte charge.
    fn checkout_entries<'a>(
        &self,
        paths: impl ExactSizeIterator<Item = (&'a str, u32, Oid)> + Clone,
        ready: &Ready,
        source: &BTreeMap<Oid, Option<Oid>>,
        visit: &mut impl FnMut(&'a str, u32, Option<&Object>) -> Result<()>,
    ) -> Result<()> {
        let mut latest = None;
        let mut previous = None;
        let mut pool = None;
        let origin = |id: &Oid| source.get(id).copied().flatten();
        let mut entries = paths.peekable();
        let mut ids = Vec::new();
        while let Some(&(rel, mode, id)) = entries.peek() {
            if mode == 0o160000 {
                visit(rel, mode, None)?;
                entries.next();
            } else if let Some(obj) = ready.get(id) {
                visit(rel, mode, Some(obj))?;
                entries.next();
            } else if ready.pack.is_some() && !source.is_empty() && origin(&id) != ready.pack {
                // A repeated ID can belong to an earlier batch. A server
                // may also have included a blob with the initial trees.
                let obj = match origin(&id) {
                    Some(pack) => {
                        if !matches!(&previous, Some((hash, _)) if *hash == pack) {
                            previous = Some((pack, Packs::tip_reader(self, pack)?));
                        }
                        previous
                            .as_mut()
                            .ok_or(Error::Io)?
                            .1
                            .object(id)?
                            .ok_or(Error::NotFound)?
                    }
                    None => self.object(id)?,
                };
                visit(rel, mode, Some(&obj))?;
                entries.next();
            } else {
                // Keep the cursor for one response local to this batch.
                // The original store is still available for unfiltered IDs.
                if latest.is_none() && !source.is_empty() {
                    if let Some(hash) = ready.pack {
                        latest = Some(Repository {
                            fs: self.fs,
                            dir: self.dir.clone(),
                            packs: Packs::tip(self, hash, &ready.offsets)?.into(),
                            shallow: Default::default(),
                            io: Default::default(),
                        });
                    }
                }
                let repo = latest.as_ref().unwrap_or(self);
                let reader = pool.get_or_insert_with(|| {
                    (entries.len() >= READ_BATCH)
                        .then(|| self.fs.batch_reader(repo))
                        .flatten()
                });
                let Some(reader) = reader else {
                    visit(rel, mode, Some(&repo.object(id)?))?;
                    entries.next();
                    continue;
                };
                ready.read_batch(
                    reader.as_mut(),
                    &mut entries,
                    &mut ids,
                    |id| latest.is_none() || origin(id) == ready.pack,
                    visit,
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_misses_together_and_visits_interleaved_paths_in_order() {
        fn blob(byte: u8) -> Object {
            Object {
                kind: Kind::Blob,
                data: [byte].to_vec(),
            }
        }
        let a = blob(b'a').id().unwrap();
        let b = blob(b'b').id().unwrap();
        let c = blob(b'c').id().unwrap();
        let older = blob(b'd').id().unwrap();
        let mut ready = Ready::new(true);
        ready.record(b, &blob(b'b'));

        struct Reader(Vec<usize>);
        impl BatchReader for Reader {
            fn read(
                &mut self,
                ids: &[Oid],
                emit: &mut dyn FnMut(Result<Object>) -> Result<()>,
            ) -> Result<()> {
                self.0.push(ids.len());
                for (i, id) in ids.iter().enumerate() {
                    let obj = blob(if i % 2 == 0 { b'a' } else { b'c' });
                    assert_eq!(obj.id()?, *id);
                    emit(Ok(obj))?;
                }
                Ok(())
            }
        }

        let pattern = [
            ("a", 0o100644, a),
            ("b", 0o100755, b),
            ("c", 0o160000, c),
            ("d", 0o120000, b),
            ("e", 0o100644, c),
        ];
        let barrier = ("f", 0o100644, older);
        let paths = pattern
            .into_iter()
            .cycle()
            .take(READ_BATCH / 2 * pattern.len() + 1);
        let mut entries = paths.clone().chain([barrier, pattern[0]]).peekable();
        let mut expected = paths;
        let mut reader = Reader(Vec::new());
        let mut ids = Vec::new();
        for _ in 0..2 {
            ready
                .read_batch(
                    &mut reader,
                    &mut entries,
                    &mut ids,
                    |id| *id != older,
                    &mut |path, mode, obj| {
                        let (rel, wanted, id) = expected.next().unwrap();
                        assert_eq!((path, mode), (rel, wanted));
                        assert_eq!(
                            obj.map(Object::id).transpose()?,
                            (mode != 0o160000).then_some(id)
                        );
                        Ok(())
                    },
                )
                .unwrap();
        }
        assert_eq!(reader.0, [READ_BATCH, 1]);
        assert_eq!(expected.next(), None);
        assert_eq!(entries.next(), Some(barrier));
    }

    #[test]
    fn decoded_results_charge_bytes_and_entries_only_for_blobs() {
        let mut ready = Ready::default();
        let blob = Object {
            kind: Kind::Blob,
            data: b"blob".to_vec(),
        };
        let id = blob.id().unwrap();
        ready.record(id, &blob);
        assert_eq!(ready.get(id), None);

        ready.budget = Budget {
            entries: 2,
            bytes: 4,
        };
        let tree = Object {
            kind: Kind::Tree,
            data: Vec::new(),
        };
        ready.record(tree.id().unwrap(), &tree);
        assert_eq!(ready.get(tree.id().unwrap()), None);
        ready.record(id, &blob);
        let other = Object {
            kind: Kind::Blob,
            data: b"x".to_vec(),
        };
        ready.record(other.id().unwrap(), &other);
        assert_eq!(ready.get(other.id().unwrap()), None);

        let empty = Object {
            kind: Kind::Blob,
            data: Vec::new(),
        };
        ready.record(empty.id().unwrap(), &empty);
        assert_eq!(ready.get(empty.id().unwrap()), Some(&empty));
        assert_eq!(ready.get(id), Some(&blob));
        assert_eq!(ready.budget.entries, 0);
        assert_eq!(ready.budget.bytes, 0);
    }
}
