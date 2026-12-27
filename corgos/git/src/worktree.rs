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
        let state = self.snapshot(root)?;
        if !matches!(state.head, Head::Branch(_)) {
            return Err(Error::Unsupported("detached HEAD"));
        }
        let id = self.commit_id(self.resolve(rev)?)?;
        if let Some(old) = state.tip {
            if id == old {
                return Ok(old);
            }
            self.require_ancestor(old, id)?;
        }
        self.transition(root, &state, id, self.files_at(id)?, Transition::Advance)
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
                (self.commit_id(id)?, Transition::Switch(name, true))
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
                    for change in changes {
                        undo.apply(self, change)?;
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
                                if create {
                                    self.create_ref(false, name, id)?;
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
        let mut budget = LIMIT;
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
            if let Some((_, oid)) = after {
                let blob = self.object(oid)?;
                if blob.kind != Kind::Blob {
                    return Err(Error::Invalid("blob link"));
                }
                budget = budget.checked_sub(blob.data.len()).ok_or(Error::TooLarge)?;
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
    path: String,
    backup: Option<String>,
    written: Option<File>,
}

#[derive(Default)]
struct Undo {
    edits: Vec<Applied>,
    dirs: Vec<String>,
}

impl Undo {
    fn apply<F: Fs>(&mut self, repo: &Repository<'_, F>, change: Change) -> Result<()> {
        let fs = repo.fs;
        let Change {
            path,
            prefix,
            before,
            after,
        } = change;
        for (offset, _) in path[prefix..].match_indices('/') {
            let dir = &path[..prefix + offset];
            match fs.kind(dir)? {
                Some(Entry::Directory) => (),
                None => {
                    fs.mkdir(dir)?;
                    self.dirs.push(dir.into());
                }
                _ => return Err(Error::Conflict(dir.into())),
            }
        }
        let backup = if before.is_some() {
            let base = path.rsplit_once('/').map_or(".", |(d, _)| d);
            let backup = join(
                base,
                &format!(".corgit-{}", Oid(corgos_sha1::sha1(path.as_bytes()))),
            );
            fs.create(&backup, &[], false)?;
            if let Err(e) = fs.rename(&path, &backup) {
                fs.remove_file(&backup)?;
                return Err(e);
            }
            Some(backup)
        } else {
            None
        };
        self.edits.push(Applied {
            path,
            backup,
            written: None,
        });
        let edit = self.edits.last_mut().ok_or(Error::Io)?;
        if let Some(original) = &edit.backup {
            if !matches_file(fs, original, before)? {
                return Err(Error::Conflict(edit.path.clone()));
            }
        }
        if let Some((mode, id)) = after {
            let blob = repo.object(id)?;
            fs.create(&edit.path, &blob.data, mode == 0o100755)?;
            edit.written = after;
        }
        Ok(())
    }

    fn rollback(&mut self, fs: &impl Fs) -> Result<()> {
        let mut failed = false;
        for edit in self.edits.drain(..).rev() {
            let restored = (|| {
                if edit.written.is_some() {
                    if !matches_file(fs, &edit.path, edit.written)? {
                        return Err(Error::Io);
                    }
                    fs.remove_file(&edit.path)?;
                }
                if let Some(backup) = edit.backup {
                    if fs.kind(&edit.path)?.is_some() {
                        return Err(Error::Io);
                    }
                    fs.rename(&backup, &edit.path)?;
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
