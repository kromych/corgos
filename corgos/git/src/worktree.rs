//! Checked worktree transitions. Only paths whose index entry changes
//! are touched. Back up originals beside their replacements for rollback.
use super::{
    index::{self, Files, MAX_CHECKOUT_NAMES, MAX_INDEX, MAX_NODES, MAX_PATH},
    join, refs, tree, Entry, Error, Fs, Head, Kind, Object, Oid, Repository, Result, MAX_OBJECT,
};
use alloc::{collections::BTreeSet, format, string::String, vec, vec::Vec};

const LIMIT: usize = 512 * 1024 * 1024;
type File = (u32, Oid);

pub(crate) struct Snapshot {
    pub head: Head,
    pub tip: Option<Oid>,
    pub tree: Option<Oid>,
    pub files: Files,
    raw: Option<Vec<u8>>,
}

pub(crate) enum Transition<'a> {
    Advance,
    Switch(&'a str, bool),
    Detach,
}

impl<F: Fs> Repository<'_, F> {
    pub(crate) fn snapshot(&self, root: &str) -> Result<Snapshot> {
        if join(root, ".git") != self.dir || self.configured_bare()? {
            return Err(Error::Unsupported("operation outside a working repository"));
        }
        self.ordinary_state()?;
        let head = self.head()?;
        let tip = match &head {
            Head::Detached(id) => Some(*id),
            Head::Branch(name) => self.refs()?.get(&format!("refs/heads/{name}")).copied(),
        };
        let raw = self.optional("index", MAX_INDEX)?;
        let files = match raw.as_deref() {
            Some(data) => index::decode(data)?,
            None if tip.is_none() => Files::new(),
            None => return Err(Error::Invalid("missing index")),
        };
        let tree = tip.map(|id| self.current_tree(id)).transpose()?;
        let staged = match tree {
            Some(id) => id != index::tree_id(&files, Object::id)?,
            None => !files.is_empty(),
        };
        if staged {
            return Err(Error::Unsupported("staged changes"));
        }
        Ok(Snapshot {
            head,
            tip,
            tree,
            files,
            raw,
        })
    }

    pub(crate) fn recheck(&self, state: &Snapshot) -> Result<()> {
        self.ordinary_state()?;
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
        let root = self.current_tree(commit)?;
        let mut pending = vec![(String::new(), root)];
        let mut files = Files::new();
        let mut entries = MAX_NODES;
        let mut names = MAX_CHECKOUT_NAMES;
        while let Some((prefix, id)) = pending.pop() {
            let object = self.object(id)?;
            if object.kind != Kind::Tree {
                return Err(Error::Invalid("tree link"));
            }
            tree::entries(&object.data, |entry| {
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
        let state = self.snapshot(root)?;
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
        let files = self.files_at(id)?;
        self.transition(root, &state, id, files, action)
    }

    pub(crate) fn transition(
        &self,
        root: &str,
        state: &Snapshot,
        id: Oid,
        files: Files,
        action: Transition<'_>,
    ) -> Result<Oid> {
        let changes = self.plan(root, &state.files, &files)?;
        let head = match action {
            Transition::Advance => None,
            Transition::Switch(name, _) => Some(format!("ref: refs/heads/{name}\n")),
            Transition::Detach => Some(format!("{id}\n")),
        };
        let index = index::encode(files);
        let install = || {
            let mut undo = Undo::default();
            let result = self.publish_index(&index, head.as_deref(), || {
                self.recheck(state)?;
                let outcome = (|| {
                    undo.prepare(self, changes)?;
                    undo.install(self.fs)?;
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
                                if create {
                                    self.create_other_branch(name, id)?;
                                } else if self.refs()?.get(&format!("refs/heads/{name}"))
                                    != Some(&id)
                                {
                                    return Err(Error::Invalid("target branch changed"));
                                }
                            }
                            self.fs
                                .rename(&join(&self.dir, "HEAD.lock"), &join(&self.dir, "HEAD"))?;
                        }
                    }
                    Ok(id)
                })();
                if outcome.is_err() {
                    undo.rollback(self.fs)?;
                }
                outcome
            });
            if result.is_ok() || matches!(result, Err(Error::IndexPending(_))) {
                undo.cleanup(self.fs)?;
            }
            result
        };
        if let Transition::Switch(name, false) = action {
            self.locked(&format!("refs/heads/{name}"), install)
        } else {
            install()
        }
    }

    fn plan(&self, root: &str, old: &Files, new: &Files) -> Result<Vec<Change>> {
        let mut changes = Vec::new();
        for rel in old.keys().chain(new.keys()).collect::<BTreeSet<_>>() {
            let before = old.get(rel).copied();
            let after = new.get(rel).copied();
            if before == after {
                continue;
            }
            if [before, after]
                .into_iter()
                .flatten()
                .any(|(mode, _)| !matches!(mode, 0o100644 | 0o100755))
            {
                return Err(Error::Unsupported("changing a symlink or submodule"));
            }

            for (i, _) in rel.match_indices('/') {
                let dir = join(root, &rel[..i]);
                match self.fs.kind(&dir)? {
                    Some(Entry::Directory) => (),
                    None if before.is_none() => (),
                    _ => return Err(Error::Conflict(rel.clone())),
                }
            }
            let path = join(root, rel);
            if !matches_file(self.fs, &path, before)? {
                return Err(Error::Conflict(rel.clone()));
            }
            changes.push(Change {
                prefix: path.len() - rel.len(),
                path,
                before,
                after,
            });
        }
        Ok(changes)
    }
}

fn matches_file(fs: &impl Fs, path: &str, expected: Option<File>) -> Result<bool> {
    match (fs.kind(path)?, expected) {
        (None, None) => Ok(true),
        (Some(Entry::File), Some((mode, id))) => {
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

struct Change {
    path: String,
    prefix: usize,
    before: Option<File>,
    after: Option<File>,
}

struct Applied {
    change: Change,
    staged: Option<String>,
    backup: Option<String>,
    written: Option<File>,
}

#[derive(Default)]
struct Undo {
    edits: Vec<Applied>,
    dirs: Vec<String>,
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

impl Undo {
    /// Flush all new contents before moving the first original. An out-of-
    /// space error while writing a large blob cannot truncate a tracked path.
    fn prepare<F: Fs>(&mut self, repo: &Repository<'_, F>, changes: Vec<Change>) -> Result<()> {
        let mut budget = LIMIT;
        for change in changes {
            let path = &change.path;
            for (offset, _) in path[change.prefix..].match_indices('/') {
                let dir = &path[..change.prefix + offset];
                match repo.fs.kind(dir)? {
                    Some(Entry::Directory) => (),
                    None => {
                        repo.fs.mkdir(dir)?;
                        self.dirs.push(dir.into());
                    }
                    _ => return Err(Error::Conflict(dir.into())),
                }
            }
            let staged = if let Some((mode, id)) = change.after {
                let blob = repo.object(id)?;
                if blob.kind != Kind::Blob {
                    return Err(Error::Invalid("blob link"));
                }
                budget = budget.checked_sub(blob.data.len()).ok_or(Error::TooLarge)?;
                let new = sibling(path, "new");
                repo.fs.create(&new, &blob.data, mode == 0o100755)?;
                Some(new)
            } else {
                None
            };
            self.edits.push(Applied {
                change,
                staged,
                backup: None,
                written: None,
            });
        }
        Ok(())
    }

    fn install(&mut self, fs: &impl Fs) -> Result<()> {
        let empty = Oid(corgos_sha1::sha1(b"blob 0\0"));
        for edit in &mut self.edits {
            let Change {
                path,
                before,
                after,
                ..
            } = &edit.change;
            if before.is_some() {
                let backup = sibling(path, "old");
                fs.create(&backup, &[], false)?;
                if let Err(e) = fs.rename(path, &backup) {
                    fs.remove_file(&backup)?;
                    return Err(e);
                }
                edit.backup = Some(backup);
                if !matches_file(fs, edit.backup.as_deref().ok_or(Error::Io)?, *before)? {
                    return Err(Error::Conflict(path.clone()));
                }
            }
            if let Some(new) = &edit.staged {
                // Reserve a missing destination exclusively. Never rename
                // onto an untracked file that appeared since the preflight.
                fs.create(path, &[], false)?;
                edit.written = Some((0o100644, empty));
                fs.rename(new, path)?;
                edit.staged = None;
                edit.written = *after;
            }
        }
        Ok(())
    }

    fn rollback(&mut self, fs: &impl Fs) -> Result<()> {
        let mut failed = false;
        for edit in self.edits.drain(..).rev() {
            if let Some(new) = edit.staged {
                failed |= fs.remove_file(&new).is_err();
            }
            let restored = (|| {
                if edit.written.is_some() {
                    if !matches_file(fs, &edit.change.path, edit.written)? {
                        return Err(Error::Io);
                    }
                    fs.remove_file(&edit.change.path)?;
                }
                if let Some(backup) = edit.backup {
                    if fs.kind(&edit.change.path)?.is_some() {
                        return Err(Error::Io);
                    }
                    fs.rename(&backup, &edit.change.path)?;
                }
                Ok(())
            })();
            failed |= restored.is_err();
        }
        for dir in self.dirs.drain(..).rev() {
            let _ = fs.remove_dir(&dir);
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
        for path in self.edits.into_iter().filter_map(|e| e.backup) {
            fs.remove_file(&path)?;
        }
        Ok(())
    }
}
