//! Local Git object graph transfers. Metadata, hooks and filesystem entries
//! from the source checkout are never copied. Only the named objects travel.
use super::index::{self, MAX_CHECKOUT_BYTES, MAX_NODES};
use super::progress::Meter;
use super::{join, text, tree, Error, Fs, Head, Kind, Object, Oid, PushPolicy, Repository, Result};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec,
    vec::Vec,
};

const MAX_TRANSFER: usize = 512 * 1024 * 1024;
const INVALID_LINK: Error = Error::Invalid("object link");

fn linked_id(line: &[u8], prefix: &[u8]) -> Result<Oid> {
    text(line.strip_prefix(prefix).ok_or(INVALID_LINK)?)?.parse()
}

pub(crate) fn links(obj: &Object, mut visit: impl FnMut(Oid, Kind) -> Result<()>) -> Result<()> {
    if obj.kind == Kind::Tree {
        return tree::links(&obj.data, visit);
    }
    named_links(obj, |id, kind, _| visit(id, kind))
}

fn named_links(obj: &Object, mut visit: impl FnMut(Oid, Kind, &str) -> Result<()>) -> Result<()> {
    let mut lines = obj.data.split(|&b| b == b'\n');
    let first = lines.next().ok_or(INVALID_LINK)?;
    match obj.kind {
        Kind::Commit => {
            visit(linked_id(first, b"tree ")?, Kind::Tree, "")?;
            for line in lines.take_while(|s| s.starts_with(b"parent ")) {
                visit(linked_id(line, b"parent ")?, Kind::Commit, "")?;
            }
            Ok(())
        }
        Kind::Tag => {
            let name = lines
                .next()
                .and_then(|s| s.strip_prefix(b"type "))
                .ok_or(INVALID_LINK)?;
            visit(linked_id(first, b"object ")?, Kind::parse(text(name)?)?, "")
        }
        Kind::Tree => tree::entries(&obj.data, |entry| match entry.mode {
            "40000" => visit(entry.id, Kind::Tree, entry.name),
            // Gitlinks name a commit in another repository.
            "160000" => Ok(()),
            _ => visit(entry.id, Kind::Blob, entry.name),
        }),
        Kind::Blob => Ok(()),
    }
}

impl<F: Fs> Repository<'_, F> {
    /// Iterative traversal bounds the pending work even with deep history.
    /// Type-check repeated edges as well as each object's first occurrence.
    pub(crate) fn transfer(&self, dst: &Self, pending: Vec<(Oid, Option<Kind>)>) -> Result<()> {
        let mut progress = Meter::new(dst.fs.clone_progress(), "Copying objects");
        let mut copied = 0;
        self.walk_changes(
            dst,
            None,
            pending,
            |_| false,
            |_, obj| {
                dst.write_object(obj)?;
                copied += obj.data.len() as u64;
                progress.bytes(copied);
                Ok(())
            },
        )
    }

    /// Walk only changed paths below a known base. A large checkout can
    /// exceed the object-transfer budget even when a patch changes one
    /// file. Compare each changed directory to its old counterpart and
    /// avoid reading any trees or blobs below identical entries.
    pub(crate) fn walk_changes(
        &self,
        previous: &Self,
        base: Option<Oid>,
        roots: Vec<(Oid, Option<Kind>)>,
        advertised: impl Fn(Oid) -> bool,
        mut emit: impl FnMut(Oid, &Object) -> Result<()>,
    ) -> Result<()> {
        let old_root = base.map(|id| previous.current_tree(id)).transpose()?;
        let mut pending: Vec<_> = roots
            .into_iter()
            .map(|(id, kind)| (id, kind, None))
            .collect();
        let mut seen = BTreeMap::new();
        let mut remaining = MAX_TRANSFER;
        while let Some((id, expected, old_entry)) = pending.pop() {
            if advertised(id) || (expected == Some(Kind::Commit) && base == Some(id)) {
                continue;
            }
            let actual = if let Some(&kind) = seen.get(&id) {
                kind
            } else {
                if seen.len() == MAX_NODES {
                    return Err(Error::TooLarge);
                }
                let obj = self.object(id)?;
                remaining = remaining
                    .checked_sub(obj.data.len())
                    .ok_or(Error::TooLarge)?;
                let mut before = BTreeMap::new();
                if let (Kind::Tree, Some(old)) = (obj.kind, old_entry) {
                    let dir = previous.object(old)?;
                    if dir.kind != Kind::Tree {
                        return Err(INVALID_LINK);
                    }
                    remaining = remaining
                        .checked_sub(dir.data.len())
                        .ok_or(Error::TooLarge)?;
                    named_links(&dir, |child, kind, name| {
                        if before.len() >= MAX_NODES {
                            return Err(Error::TooLarge);
                        }
                        before.insert(String::from(name), (child, kind));
                        Ok(())
                    })?;
                }
                named_links(&obj, |child, kind, name| {
                    if pending.len() >= MAX_NODES {
                        return Err(Error::TooLarge);
                    }
                    let old = if obj.kind == Kind::Commit && kind == Kind::Tree {
                        old_root
                    } else {
                        before
                            .get(name)
                            .filter(|(_, prev)| *prev == kind)
                            .map(|(id, _)| *id)
                    };
                    if old != Some(child) {
                        pending.push((child, Some(kind), old));
                    }
                    Ok(())
                })?;
                emit(id, &obj)?;
                seen.insert(id, obj.kind);
                obj.kind
            };
            if expected.is_some_and(|kind| actual != kind) {
                return Err(INVALID_LINK);
            }
        }
        Ok(())
    }

    /// Clone local heads and tags into a *new* directory. A failed operation
    /// can leave an incomplete directory but never retries into that directory.
    /// Publish HEAD last, after checking the graph, checkout and index.
    pub fn clone_local(&self, dest: &str, bare: bool) -> Result<()> {
        let head = self.head()?;
        let refs = self.refs()?;
        let mut pending: Vec<_> = refs
            .iter()
            .map(|(key, &id)| (id, key.starts_with("refs/heads/").then_some(Kind::Commit)))
            .collect();
        let (current, head_line) = match &head {
            Head::Detached(id) => {
                pending.push((*id, Some(Kind::Commit)));
                (Some(*id), format!("{id}\n"))
            }
            Head::Branch(name) => {
                let key = format!("refs/heads/{name}");
                let current = refs.get(&key).copied();
                if current.is_none() && !refs.is_empty() {
                    return Err(Error::Invalid("unborn HEAD with other refs"));
                }
                (current, format!("ref: {key}\n"))
            }
        };
        self.fs.mkdir(dest)?;
        let dst = Self::prepare(self.fs, dest, bare)?;
        self.transfer(&dst, pending)?;
        if !bare {
            if let Some(id) = current {
                dst.checkout(dest, id)?;
            }
        }
        for (name, id) in refs {
            dst.publish(&name, format!("{id}\n").as_bytes())?;
        }
        if !bare {
            dst.remember_source(self, &head)?;
        }
        dst.publish("HEAD", head_line.as_bytes())
    }

    /// Fresh checkout only. Verify the tree and index before creating files.
    pub(crate) fn checkout(&self, dest: &str, id: Oid) -> Result<()> {
        let encoded = self
            .fs
            .checkout_with_stats(&join(&self.dir, "config"), |create| {
                self.populate(dest, id, create)
            })?;
        self.publish("index", &encoded)
    }

    fn populate(
        &self,
        dest: &str,
        id: Oid,
        create: &mut super::IndexedWriter<'_>,
    ) -> Result<Vec<u8>> {
        let mut progress = Meter::new(self.fs.clone_progress(), "Reading checkout tree");
        let files = self.files_at(id)?;
        progress.stage("Checking out files");
        let mut stats = index::Stats::new();
        let mut previous = "";
        let mut bytes = MAX_CHECKOUT_BYTES;
        let mut done = 0;
        self.checkout_entries(&files, &mut |rel, mode, blob| {
            progress.count(done, files.len());
            done += 1;
            for parent in tree::new_parents(rel, previous) {
                self.fs.mkdir(&join(dest, parent))?;
            }
            previous = rel;
            let path = join(dest, rel);
            if mode == 0o160000 {
                return self.fs.mkdir(&path);
            }
            let data = crate::worktree::checked_blob(blob.ok_or(Error::Io)?, &mut bytes)?;
            if mode == 0o120000 {
                self.create_link(dest, rel, &path, &data, &files)?;
            } else if let Some(stamp) = create(&path, &data, mode == 0o100755)? {
                // A path replacement between creation and this lookup
                // must not stamp another file as matching the blob.
                if stamp[6] == mode
                    && stamp[9] as usize == data.len()
                    && self.fs.index_stat(&path)? == Some(stamp)
                {
                    stats.insert(rel, stamp);
                }
            }
            Ok(())
        })?;
        Ok(index::encode_cached(&files, &stats))
    }

    /// Decode and verify independent blobs in bounded batches. Keep all path
    /// decisions and the single checkout byte budget in the caller's order.
    fn checkout_entries<'a>(
        &self,
        files: &'a index::Files,
        visit: &mut impl FnMut(&'a str, u32, Option<Object>) -> Result<()>,
    ) -> Result<()> {
        const BATCH: usize = 256;
        let mut pool = (files.len() >= BATCH)
            .then(|| self.fs.batch_reader(self))
            .flatten();
        let mut entries = files.iter().peekable();
        let mut ids = Vec::new();
        while let Some(&(rel, &(mode, id))) = entries.peek() {
            if mode == 0o160000 {
                visit(rel, mode, None)?;
                entries.next();
            } else if let Some(reader) = pool.as_mut() {
                ids.clear();
                ids.extend(
                    entries
                        .clone()
                        .take(BATCH)
                        .map_while(|(_, &(mode, id))| (mode != 0o160000).then_some(id)),
                );
                let mut pending = ids.iter();
                reader.read(&ids, &mut |blob| {
                    let (path, &(mode, id)) = entries.next().ok_or(Error::Io)?;
                    if pending.next() != Some(&id) {
                        return Err(Error::Io);
                    }
                    visit(path, mode, Some(blob?))
                })?;
                if pending.next().is_some() {
                    return Err(Error::Io);
                }
            } else {
                visit(rel, mode, Some(self.object(id)?))?;
                entries.next();
            }
        }
        Ok(())
    }
}

impl<F: Fs> Repository<'_, F> {
    /// Default to a fast-forward branch update or a new tag.
    pub fn push_local(&self, dest: &str, name: &str) -> Result<Oid> {
        self.push_local_with(dest, name, PushPolicy::FastForward)
            .map(|(_, id)| id)
    }

    /// Validate against the advertised destination, then compare the same
    /// observed value under its lock, even on an explicit force push.
    pub fn push_local_with(
        &self,
        dest: &str,
        name: &str,
        policy: PushPolicy,
    ) -> Result<(String, Oid)> {
        self.push_local_tracking(dest, name, policy, None)
    }

    pub(crate) fn push_local_tracking(
        &self,
        dest: &str,
        name: &str,
        policy: PushPolicy,
        remote: Option<&str>,
    ) -> Result<(String, Oid)> {
        self.push_tracking(name, remote, |key, id| {
            self.send_local(dest, policy, key, id)
        })
    }

    fn send_local(&self, dest: &str, policy: PushPolicy, key: &str, id: Oid) -> Result<()> {
        let branch = key.starts_with("refs/heads/");
        let dst = Self::open(self.fs, dest)?;
        if dst.dir != dest || !dst.configured_bare()? {
            return Err(Error::Unsupported("push to non-bare repository"));
        }
        let refs = dst.refs()?;
        let before = refs.get(key).copied();
        policy.check(before)?;
        if let Some(old) = before {
            if dst.object(old)?.kind != Kind::Commit && branch {
                return Err(Error::Invalid("destination branch"));
            }
            if old == id {
                if self.object(id)?.kind != Kind::Commit && branch {
                    return Err(INVALID_LINK);
                }
                return Ok(());
            }
            if policy == PushPolicy::FastForward {
                if !branch {
                    return Err(Error::Invalid("push (tag already exists)"));
                }
                self.require_ancestor(old, id)?;
            }
        }
        let base = match (branch, before) {
            (true, None) => self.topic_base(id, &refs.into_values().collect())?,
            (true, old) => old,
            _ => None,
        };
        self.walk_changes(
            &dst,
            base,
            vec![(id, branch.then_some(Kind::Commit))],
            |_| false,
            |_, obj| dst.write_object(obj).map(|_| ()),
        )?;
        dst.compare_and_set(key, before, id)
    }

    /// A new topic has no old tip of its own. Look for a recent published
    /// first-parent ancestor before falling back to an ordinary transfer.
    pub(crate) fn topic_base(&self, mut tip: Oid, known: &BTreeSet<Oid>) -> Result<Option<Oid>> {
        if known.is_empty() {
            return Ok(None);
        }
        let mut budget = 4usize * 1024 * 1024;
        for _ in 0..64 {
            if known.contains(&tip) {
                return Ok(Some(tip));
            }
            let obj = self.object(tip)?;
            if obj.kind != Kind::Commit || obj.data.len() > budget {
                break;
            }
            budget -= obj.data.len();
            if self.is_shallow(tip)? {
                break;
            }
            let mut first = None;
            links(&obj, |id, kind| {
                if kind == Kind::Commit && first.is_none() {
                    first = Some(id);
                }
                Ok(())
            })?;
            let Some(next) = first else {
                break;
            };
            tip = next;
        }
        Ok(None)
    }

    pub(crate) fn require_ancestor(&self, old: Oid, new: Oid) -> Result<()> {
        let mut pending = vec![new];
        let mut visited = alloc::collections::BTreeSet::new();
        let mut bytes = MAX_TRANSFER;
        while let Some(id) = pending.pop() {
            if id == old {
                return Ok(());
            }
            if !visited.insert(id) {
                continue;
            }
            if visited.len() > MAX_NODES {
                return Err(Error::TooLarge);
            }
            let obj = self.object(id)?;
            if obj.kind != Kind::Commit {
                return Err(INVALID_LINK);
            }
            bytes = bytes.checked_sub(obj.data.len()).ok_or(Error::TooLarge)?;
            if self.is_shallow(id)? {
                continue;
            }
            links(&obj, |child, kind| {
                if kind == Kind::Commit {
                    if pending.len() >= MAX_NODES {
                        return Err(Error::TooLarge);
                    }
                    pending.push(child);
                }
                Ok(())
            })?;
        }
        Err(Error::Invalid("push (non-fast-forward)"))
    }
}
