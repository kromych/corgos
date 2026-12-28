//! Checked worktree transitions. Only paths whose index entry changes
//! are touched. Back up originals beside their replacements for rollback.
use super::{
    index::{
        self, Files, MAX_CHECKOUT_BYTES, MAX_CHECKOUT_ENTRIES, MAX_CHECKOUT_NAMES, MAX_INDEX,
        MAX_PATH,
    },
    join, refs, text, tree, CheckoutWriter, Entry, Error, Fs, Head, Kind, Object, Oid, Repository,
    Result, MAX_OBJECT,
};
use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};

type File = (u32, Oid);
type Trees = BTreeMap<Oid, Vec<u8>>;

pub(crate) fn checked_blob<'a>(blob: &'a Object, budget: &mut usize) -> Result<&'a [u8]> {
    if blob.kind != Kind::Blob {
        return Err(Error::Invalid("blob link"));
    }
    *budget = budget.checked_sub(blob.data.len()).ok_or(Error::TooLarge)?;
    Ok(&blob.data)
}

pub(crate) struct Snapshot {
    pub head: Head,
    pub tip: Option<Oid>,
    pub tree: Option<Oid>,
    pub files: Files,
    pub raw: Option<Vec<u8>>,
    pub stamp: Option<[u32; 10]>,
    pub resolution: Option<Oid>,
}

pub(crate) enum Transition<'a> {
    Advance,
    Switch(&'a str, bool),
    Detach,
}

impl<F: Fs> Repository<'_, F> {
    pub(crate) fn snapshot(&self, root: &str) -> Result<Snapshot> {
        self.snapshot_with(root, None, Object::id)
    }

    pub(crate) fn snapshot_with(
        &self,
        root: &str,
        resolution: Option<Oid>,
        hash_tree: impl FnMut(&Object) -> Result<Oid>,
    ) -> Result<Snapshot> {
        let state = self.read_snapshot(root, resolution)?;
        let staged = match state.tree {
            Some(id) => id != index::tree_id(&state.files, hash_tree)?,
            None => !state.files.is_empty(),
        };
        if staged {
            return Err(Error::Unsupported("staged changes"));
        }
        Ok(state)
    }

    pub(crate) fn index_snapshot(&self, root: &str) -> Result<Snapshot> {
        self.read_snapshot(root, None)
    }

    fn read_snapshot(&self, root: &str, resolution: Option<Oid>) -> Result<Snapshot> {
        if join(root, ".git") != self.dir || self.configured_bare()? {
            return Err(Error::Unsupported("operation outside a working repository"));
        }
        self.ordinary_state()?;
        self.check_resolution(resolution)?;
        let head = self.head()?;
        let tip = match &head {
            Head::Detached(id) => Some(*id),
            Head::Branch(name) => self.refs()?.get(&format!("refs/heads/{name}")).copied(),
        };
        // Associate an index timestamp only with the bytes read from that
        // same file. A simultaneous replacement must invalidate stat hints.
        let path = join(&self.dir, "index");
        let stamp = self.fs.index_stat(&path)?;
        let raw = self.optional("index", MAX_INDEX)?;
        let stamp = if stamp.is_some() && self.fs.index_stat(&path)? == stamp {
            stamp
        } else {
            None
        };
        let files = match raw.as_deref() {
            Some(data) => index::decode(data)?,
            None if tip.is_none() => Files::new(),
            None => return Err(Error::Invalid("missing index")),
        };
        let tree = tip.map(|id| self.current_tree(id)).transpose()?;
        Ok(Snapshot {
            head,
            tip,
            tree,
            files,
            raw,
            stamp,
            resolution,
        })
    }

    pub(crate) fn recheck(&self, state: &Snapshot) -> Result<()> {
        self.ordinary_state()?;
        self.check_resolution(state.resolution)?;
        if self.head()? != state.head || self.optional("index", MAX_INDEX)? != state.raw {
            return Err(Error::Invalid("HEAD or index changed during commit"));
        }
        if let Head::Branch(name) = &state.head {
            if self.refs()?.get(&format!("refs/heads/{name}")).copied() != state.tip {
                return Err(Error::Invalid("branch changed during update"));
            }
        }
        Ok(())
    }

    /// Flatten into a bounded index. Round trip its tree ID to reject
    /// malformed, duplicate or unrepresentable entries before any edits.
    pub(crate) fn files_at(&self, commit: Oid) -> Result<Files> {
        self.files_at_with(commit, &Trees::new())
    }

    fn files_at_with(&self, commit: Oid, trees: &Trees) -> Result<Files> {
        self.tree_files(self.current_tree(commit)?, trees)
    }

    // Most index entries are unchanged. Reuse their tree bytes rather
    // than inflating every subtree in HEAD again after staging one path.
    pub(crate) fn head_files(&self, state: &Snapshot) -> Result<Files> {
        let Some(root) = state.tree else {
            return Ok(Files::new());
        };
        let mut trees = Trees::new();
        let id = index::tree_id(&state.files, |obj| {
            let id = obj.id()?;
            trees.entry(id).or_insert_with(|| obj.data.clone());
            Ok(id)
        })?;
        if id == root {
            return Ok(state.files.clone());
        }
        self.tree_files(root, &trees)
    }

    pub(crate) fn tree_files(&self, root: Oid, trees: &Trees) -> Result<Files> {
        let mut pending = vec![(String::new(), root)];
        let mut files = Files::new();
        let mut entries = MAX_CHECKOUT_ENTRIES;
        let mut names = MAX_CHECKOUT_NAMES;
        while let Some((prefix, id)) = pending.pop() {
            let object;
            let data = if let Some(data) = trees.get(&id) {
                data
            } else {
                object = self.object(id)?;
                if object.kind != Kind::Tree {
                    return Err(Error::Invalid("tree link"));
                }
                &object.data
            };
            tree::entries(data, |entry| {
                let rel = format!("{prefix}{}", entry.name);
                if rel.len() > MAX_PATH {
                    return Err(Error::TooLarge);
                }
                names = names.checked_sub(rel.len()).ok_or(Error::TooLarge)?;
                entries = entries.checked_sub(1).ok_or(Error::TooLarge)?;
                if entry.mode == "40000" {
                    pending.push((format!("{rel}/"), entry.id));
                } else {
                    let mode = u32::from_str_radix(entry.mode, 8)
                        .map_err(|_| Error::Invalid("tree mode"))?;
                    files.insert(rel, (mode, entry.id));
                }
                Ok(())
            })?;
        }
        if index::tree_id(&files, Object::id)? != root {
            return Err(Error::Invalid("tree not representable by the index"));
        }
        Ok(files)
    }

    pub(crate) fn checkout_blob(&self, id: Oid, budget: &mut usize) -> Result<Vec<u8>> {
        let obj = self.object(id)?;
        checked_blob(&obj, budget)?;
        Ok(obj.data)
    }

    pub(crate) fn checked_link(rel: &str, target: &str, files: &Files) -> Result<(String, Entry)> {
        let dest = tree::link_destination(rel, target)?;
        let expected = match files.get(&dest) {
            Some((0o100644 | 0o100755, _)) => Entry::File,
            None => {
                let prefix = format!("{dest}/");
                if !files
                    .range(prefix.clone()..)
                    .next()
                    .is_some_and(|(p, _)| p.starts_with(&prefix))
                {
                    return Err(Error::Invalid("untracked symbolic link target"));
                }
                Entry::Directory
            }
            _ => return Err(Error::Invalid("indirect symbolic link target")),
        };
        Ok((dest, expected))
    }

    /// Create only direct links to regular files or directories in this
    /// checkout. Check existing components one at a time with lstat so a
    /// locally substituted symlink cannot redirect a link outside the tree.
    pub(crate) fn create_link(
        &self,
        root: &str,
        rel: &str,
        path: &str,
        data: &[u8],
        files: &Files,
    ) -> Result<()> {
        let target = text(data)?;
        let (dest, expected) = Self::checked_link(rel, target, files)?;
        for part in tree::new_parents(&dest, "").chain(core::iter::once(dest.as_str())) {
            let kind = if part == dest {
                expected
            } else {
                Entry::Directory
            };
            match self.fs.kind(&join(root, part))? {
                None => break, // A later entry will be installed here.
                Some(actual) if actual == kind => (),
                _ => return Err(Error::Conflict(dest.clone())),
            }
        }
        self.fs.symlink(target, path)
    }

    pub fn fast_forward(&self, root: &str, rev: &str) -> Result<Oid> {
        self.integrate(root, rev, super::history::Operation::FastForward)
    }

    pub fn switch(
        &self,
        root: &str,
        branch: Option<&str>,
        create: bool,
        rev: Option<&str>,
    ) -> Result<Oid> {
        let (state, id, files, action) = self.prepare_switch(root, branch, create, rev)?;
        self.transition(root, &state, id, files, action)
    }

    pub(crate) fn prepare_switch<'a>(
        &self,
        root: &str,
        branch: Option<&'a str>,
        create: bool,
        rev: Option<&str>,
    ) -> Result<(Snapshot, Oid, Files, Transition<'a>)> {
        // The index must already hash to HEAD's tree. Reuse these verified
        // tree bytes so a small switch reads only changed subtrees from the
        // pack. Their total size is bounded by index paths and entry count.
        let mut trees = Trees::new();
        let state = self.snapshot_with(root, None, |object| {
            let id = object.id()?;
            trees.entry(id).or_insert_with(|| object.data.clone());
            Ok(id)
        })?;
        let (id, action) = if let Some(name) = branch {
            refs::valid(name)?;
            if self.fs.kind(&join(&self.dir, "worktrees"))?.is_some() {
                return Err(Error::Unsupported("switch with linked worktrees"));
            }
            let refs = self.refs()?;
            let target = refs.get(&format!("refs/heads/{name}")).copied();
            if create {
                if target.is_some() {
                    return Err(Error::Exists);
                }
                let id = self.resolve(rev.unwrap_or("HEAD"))?;
                let action = if state.tip.is_none()
                    && matches!(&state.head, Head::Branch(active) if active == name)
                {
                    // The first checkout of the unborn branch needs only a
                    // ref update. Do not re-publish its existing HEAD.
                    Transition::Advance
                } else {
                    Transition::Switch(name, true)
                };
                (self.commit_id(id)?, action)
            } else if let Some(id) = target {
                (id, Transition::Switch(name, false))
            } else {
                (self.commit_id(self.resolve(name)?)?, Transition::Detach)
            }
        } else {
            let id = self.resolve(rev.unwrap_or("HEAD"))?;
            (self.commit_id(id)?, Transition::Detach)
        };
        let files = self.files_at_with(id, &trees)?;
        Ok((state, id, files, action))
    }

    pub(crate) fn transition(
        &self,
        root: &str,
        state: &Snapshot,
        id: Oid,
        files: Files,
        action: Transition<'_>,
    ) -> Result<Oid> {
        let mut undo = self.plan(root, &state.files, &files)?;
        let head = match action {
            Transition::Advance => None,
            Transition::Switch(name, _) => Some(format!("ref: refs/heads/{name}\n")),
            Transition::Detach => Some(format!("{id}\n")),
        };
        let refresh = !undo.edits.is_empty() && self.can_cache(state);
        let index = if refresh {
            // Hold the lock continuously while the final working files
            // acquire their timestamps. Complete it before moving HEAD.
            Vec::new()
        } else if state.stamp.is_some() {
            index::encode_cached(&files, &self.retained_stats(state, &files))
        } else {
            index::encode(&files)
        };
        let install = || {
            let mut new_lock = None;
            let result = self.publish_index(&index, head.as_deref(), || {
                self.recheck(state)?;
                let outcome = (|| {
                    if !undo.edits.is_empty() {
                        self.fs
                            .checkout_files(&join(&self.dir, "index.lock"), |create| {
                                undo.prepare(self, &files, create)
                            })?;
                    }
                    undo.install(self.fs)?;
                    if refresh {
                        let prepared = self.index_with_stats(root, state, &files);
                        self.publish_if("index.lock", &prepared, |path| {
                            if self.fs.kind(path)? != Some(Entry::File)
                                || !self.fs.read(path, 0)?.is_empty()
                            {
                                return Err(Error::Invalid("index lock changed"));
                            }
                            Ok(())
                        })?;
                    }
                    match action {
                        Transition::Advance => {
                            let Head::Branch(name) = &state.head else {
                                return Err(Error::Unsupported("detached HEAD"));
                            };
                            if let Some(old) = state.tip {
                                self.replace_marker("ORIG_HEAD", format!("{old}\n").as_bytes())?;
                            }
                            self.compare_and_set(&format!("refs/heads/{name}"), state.tip, id)?;
                        }
                        _ => {
                            if let Transition::Switch(name, create) = action {
                                let key = format!("refs/heads/{name}");
                                if create {
                                    self.create_other_branch(name, id)?;
                                    // Creating a ref consumes its lock. Reacquire
                                    // and recheck it before attaching HEAD, then
                                    // hold it until index publication finishes.
                                    let lock = format!("{}.lock", self.path(&key, false)?);
                                    self.fs.create(&lock, &[], false)?;
                                    new_lock = Some(lock);
                                }
                                if self.refs()?.get(&key) != Some(&id) {
                                    return Err(Error::Invalid("target branch changed"));
                                }
                            }
                            let from = match &state.head {
                                Head::Branch(b) => b.clone(),
                                Head::Detached(old) => format!("{old}"),
                            };
                            let to = match action {
                                Transition::Switch(name, _) => String::from(name),
                                _ => format!("{id}"),
                            };
                            self.record_move(
                                "HEAD",
                                state.tip,
                                id,
                                None,
                                &format!("checkout: moving from {from} to {to}"),
                                || {
                                    self.fs.rename(
                                        &join(&self.dir, "HEAD.lock"),
                                        &join(&self.dir, "HEAD"),
                                    )
                                },
                            )?;
                        }
                    }
                    Ok(id)
                })();
                if outcome.is_err() {
                    undo.rollback(self.fs)?;
                }
                outcome
            });
            let unlock = new_lock.map(|path| self.fs.remove_file(&path)).transpose();
            let cleanup = if result.is_ok() || matches!(result, Err(Error::IndexPending(_))) {
                undo.cleanup(self.fs)
            } else {
                Ok(())
            };
            // Preserve the recovery instructions if HEAD moved but
            // index.lock could not be renamed.
            let id = result?;
            cleanup?;
            unlock?;
            Ok(id)
        };
        if let Transition::Switch(name, false) = action {
            self.locked(&format!("refs/heads/{name}"), install)
        } else {
            install()
        }
    }

    /// Apply a worktree edit and stage its index under one lock. A failed
    /// index rename must roll back even after a successful installation.
    pub(crate) fn edit_index(
        &self,
        root: &str,
        state: &Snapshot,
        before: &Files,
        after: &Files,
        data: Option<&[u8]>,
    ) -> Result<()> {
        let mut undo = self.plan(root, before, after)?;
        let lock = join(&self.dir, "index.lock");
        self.fs.create(&lock, data.unwrap_or_default(), false)?;
        let result = (|| {
            self.recheck(state)?;
            if !undo.edits.is_empty() {
                self.fs
                    .checkout_files(&lock, |create| undo.prepare(self, after, create))?;
                undo.install(self.fs)?;
            }
            if data.is_some() {
                self.fs.rename(&lock, &join(&self.dir, "index"))?;
            }
            Ok(())
        })();
        let unlock = result.is_err() || data.is_none();
        let cleanup = if result.is_err() {
            undo.rollback(self.fs)
        } else {
            undo.cleanup(self.fs)
        };
        if unlock {
            self.fs.remove_file(&lock)?;
        }
        cleanup?;
        result
    }

    /// In addition to the automatically merged changes, check the
    /// original contents of every conflict, even when the user chooses
    /// the current version and no final checkout write is needed.
    pub(crate) fn check_resolution_paths(
        &self,
        root: &str,
        old: &Files,
        next: &Files,
        touched: &alloc::collections::BTreeSet<String>,
    ) -> Result<()> {
        self.plan(root, old, next)?;
        for rel in touched {
            // The plan already checked every changing path. Also check
            // unchanged choices, including a deletion on both sides.
            if old.get(rel) == next.get(rel) {
                self.check_resolution_path(root, old, rel)?;
            }
        }
        Ok(())
    }

    pub(crate) fn check_resolution_path(&self, root: &str, old: &Files, rel: &str) -> Result<()> {
        let before = old.get(rel).copied();
        for parent in tree::new_parents(rel, "") {
            match self.fs.kind(&join(root, parent))? {
                Some(Entry::Directory) => (),
                None if before.is_none() => return Ok(()),
                _ => return Err(Error::Conflict(rel.into())),
            }
        }
        if !matches_file(self.fs, &join(root, rel), before)? {
            return Err(Error::Conflict(rel.into()));
        }
        Ok(())
    }

    fn plan<'a>(&self, root: &'a str, old: &'a Files, new: &'a Files) -> Result<Undo<'a>> {
        let mut changes = Vec::new();
        // Merge the two sorted indices directly, without a third set of paths.
        let (mut left, mut right) = (old.iter().peekable(), new.iter().peekable());
        let mut previous = "";
        loop {
            let rel = match (left.peek(), right.peek()) {
                (Some(&(a, _)), Some(&(b, _))) => a.min(b),
                (Some(&(p, _)), None) | (None, Some(&(p, _))) => p,
                (None, None) => break,
            };
            let before = left.next_if(|(p, _)| *p == rel).map(|(_, v)| v);
            let after = right.next_if(|(p, _)| *p == rel).map(|(_, v)| v);
            if before == after {
                continue;
            }
            if [before, after]
                .into_iter()
                .flatten()
                .any(|(mode, _)| !matches!(mode, 0o100644 | 0o100755 | 0o120000))
            {
                return Err(Error::Unsupported("changing a submodule"));
            }

            for parent in tree::new_parents(rel, previous) {
                let dir = join(root, parent);
                match self.fs.kind(&dir)? {
                    Some(Entry::Directory) => (),
                    None if before.is_none() => (),
                    _ => return Err(Error::Conflict(rel.clone())),
                }
            }
            previous = rel;
            let path = join(root, rel);
            if !matches_file(self.fs, &path, before.copied())? {
                return Err(Error::Conflict(rel.clone()));
            }
            changes.push(Change {
                rel,
                before,
                after,
                staged: false,
                backup: false,
                written: None,
            });
        }
        Ok(Undo {
            root,
            edits: changes,
            dirs: Vec::new(),
        })
    }
}

fn matches_file(fs: &impl Fs, path: &str, expected: Option<File>) -> Result<bool> {
    match (fs.kind(path)?, expected) {
        (None, None) => Ok(true),
        (Some(Entry::Other), Some((0o120000, id))) => {
            let obj = Object {
                kind: Kind::Blob,
                data: fs.read_link(path)?.into_bytes(),
            };
            Ok(obj.id()? == id)
        }
        (Some(Entry::File), Some((mode @ (0o100644 | 0o100755), id))) => {
            if fs.executable(path)? != (mode == 0o100755) {
                return Ok(false);
            }
            let obj = Object {
                kind: Kind::Blob,
                data: fs.read(path, MAX_OBJECT)?,
            };
            Ok(obj.id()? == id)
        }
        _ => Ok(false),
    }
}

// Borrow both indices and derive sibling names on demand. Even a switch
// replacing every file needs only one small undo record per changed path.
struct Change<'a> {
    rel: &'a str,
    before: Option<&'a File>,
    after: Option<&'a File>,
    staged: bool,
    backup: bool,
    written: Option<File>,
}

struct Undo<'a> {
    root: &'a str,
    edits: Vec<Change<'a>>,
    dirs: Vec<&'a str>,
}

fn sibling(path: &str, role: &str) -> String {
    let (base, name) = path.rsplit_once('/').unwrap_or((".", path));
    // Stay within the CorgOS directory entry limit. Make short names
    // recognizable if a process is killed during the final renames.
    let suffix = if name.len() <= 42 {
        String::from(name)
    } else {
        format!("id-{}", Oid(corgos_sha1::sha1(name.as_bytes())))
    };
    join(base, &format!(".corgit-{role}-{suffix}"))
}

impl Undo<'_> {
    /// Flush all new contents before moving the first original. An out-of-
    /// space error while writing a large blob cannot truncate a tracked path.
    fn prepare<F: Fs>(
        &mut self,
        repo: &Repository<'_, F>,
        files: &Files,
        create: &mut CheckoutWriter<'_>,
    ) -> Result<()> {
        let mut budget = MAX_CHECKOUT_BYTES;
        let mut previous = "";
        for edit in &mut self.edits {
            for parent in tree::new_parents(edit.rel, previous) {
                let dir = join(self.root, parent);
                match repo.fs.kind(&dir)? {
                    Some(Entry::Directory) => (),
                    None => {
                        repo.fs.mkdir(&dir)?;
                        self.dirs.push(parent);
                    }
                    _ => return Err(Error::Conflict(dir)),
                }
            }
            previous = edit.rel;
            if let Some(&(mode, id)) = edit.after {
                let data = repo.checkout_blob(id, &mut budget)?;
                let new = sibling(&join(self.root, edit.rel), "new");
                if mode == 0o120000 {
                    repo.create_link(self.root, edit.rel, &new, &data, files)?;
                } else {
                    create(&new, &data, mode == 0o100755)?;
                }
                edit.staged = true;
            }
        }
        Ok(())
    }

    fn install(&mut self, fs: &impl Fs) -> Result<()> {
        let empty = Oid(corgos_sha1::sha1(b"blob 0\0"));
        for edit in &mut self.edits {
            let path = join(self.root, edit.rel);
            if edit.before.is_some() {
                let backup = sibling(&path, "old");
                fs.reserve(&backup)?;
                if let Err(e) = fs.rename(&path, &backup) {
                    fs.remove_file(&backup)?;
                    return Err(e);
                }
                edit.backup = true;
                if !matches_file(fs, &backup, edit.before.copied())? {
                    return Err(Error::Conflict(path));
                }
            }
            if edit.staged {
                // Reserve a missing destination exclusively. Never rename
                // onto an untracked file that appeared since the preflight.
                fs.reserve(&path)?;
                edit.written = Some((0o100644, empty));
                fs.rename(&sibling(&path, "new"), &path)?;
                edit.staged = false;
                edit.written = edit.after.copied();
            }
        }
        Ok(())
    }

    fn rollback(&mut self, fs: &impl Fs) -> Result<()> {
        let mut failed = false;
        for edit in self.edits.drain(..).rev() {
            if !edit.staged && !edit.backup && edit.written.is_none() {
                continue;
            }
            let path = join(self.root, edit.rel);
            if edit.staged {
                failed |= fs.remove_file(&sibling(&path, "new")).is_err();
            }
            let restored = (|| {
                if edit.written.is_some() {
                    if !matches_file(fs, &path, edit.written)? {
                        return Err(Error::Io);
                    }
                    fs.remove_file(&path)?;
                }
                if edit.backup {
                    if fs.kind(&path)?.is_some() {
                        return Err(Error::Io);
                    }
                    fs.rename(&sibling(&path, "old"), &path)?;
                }
                Ok(())
            })();
            failed |= restored.is_err();
        }
        for dir in self.dirs.drain(..).rev() {
            let _ = fs.remove_dir(&join(self.root, dir));
        }
        if failed {
            Err(Error::Invalid(
                "rollback incomplete, inspect .corgit-* backups",
            ))
        } else {
            Ok(())
        }
    }

    fn cleanup(self, fs: &impl Fs) -> Result<()> {
        for edit in self.edits.into_iter().filter(|e| e.backup) {
            fs.remove_file(&sibling(&join(self.root, edit.rel), "old"))?;
        }
        Ok(())
    }
}
