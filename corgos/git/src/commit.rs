//! Commit the index or a set of named regular files on the current branch.
use super::{
    index::{self, Files},
    join, require, Entry, Error, Fs, Head, Kind, Object, Oid, Repository, Result, MAX_OBJECT,
};
use alloc::{collections::BTreeSet, format, string::String};

const MAX_FILES: usize = 1024;
const MAX_SELECTED_BYTES: usize = 128 * 1024 * 1024;

pub(crate) fn validate_metadata(author: &str, message: &str) -> Result<()> {
    const INVALID: Error = Error::Invalid("author (expected Name <email>)");
    if author.len() > 512 || message.len() > 65_536 {
        return Err(Error::TooLarge);
    }
    let (name, email) = author
        .strip_suffix('>')
        .and_then(|s| s.split_once(" <"))
        .ok_or(INVALID)?;
    if name.is_empty()
        || name.trim() != name
        || name.contains(['<', '>'])
        || email.contains(['<', '>'])
        || email.chars().any(char::is_whitespace)
        || !email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        })
        || author.chars().any(char::is_control)
    {
        return Err(INVALID);
    }
    if message.trim().is_empty() || message.contains(['\0', '\r']) {
        return Err(Error::Invalid("commit message"));
    }
    Ok(())
}

fn validate_paths(paths: &[&str]) -> Result<()> {
    if paths.len() > MAX_FILES {
        return Err(Error::TooLarge);
    }
    let mut selected = BTreeSet::new();
    for &path in paths {
        index::valid_path(path)?;
        if !selected.insert(path) {
            return Err(Error::Invalid("duplicate commit path"));
        }
    }
    Ok(())
}

impl<F: Fs> Repository<'_, F> {
    pub(crate) fn identity(&self, author: &str) -> Result<String> {
        let timestamp = self.fs.unix_seconds()?;
        if timestamp > i64::MAX as u64 {
            return Err(Error::Invalid("clock"));
        }
        Ok(format!("{author} {timestamp} +0000"))
    }

    pub(crate) fn ordinary_state(&self) -> Result<()> {
        for name in [
            "MERGE_HEAD",
            "CHERRY_PICK_HEAD",
            "REVERT_HEAD",
            "REBASE_HEAD",
            "SQUASH_MSG",
            "rebase-merge",
            "rebase-apply",
            "sequencer",
            "BISECT_START",
        ] {
            if self.fs.kind(&join(&self.dir, name))?.is_some() {
                return Err(Error::Unsupported("repository operation in progress"));
            }
        }
        Ok(())
    }

    fn collect_files(&self, root: &str, files: &mut Files, paths: &[&str]) -> Result<()> {
        let mut remaining = MAX_SELECTED_BYTES;
        for &rel in paths {
            for (pos, _) in rel.match_indices('/') {
                if files.contains_key(&rel[..pos]) {
                    return Err(Error::Invalid("path inside a tracked file or submodule"));
                }
                require(self.fs, &join(root, &rel[..pos]), Entry::Directory)?;
            }
            if files
                .get(rel)
                .is_some_and(|&(mode, _)| !matches!(mode, 0o100644 | 0o100755))
            {
                return Err(Error::Unsupported("changing a symlink or submodule"));
            }
            let path = join(root, rel);
            require(self.fs, &path, Entry::File)?;
            let mode = if self.fs.executable(&path)? {
                0o100755
            } else {
                0o100644
            };
            let data = self.fs.read(&path, MAX_OBJECT.min(remaining))?;
            remaining = remaining.checked_sub(data.len()).ok_or(Error::TooLarge)?;
            let id = self.write_object(&Object {
                kind: Kind::Blob,
                data,
            })?;
            files.insert(String::from(rel), (mode, id));
        }
        Ok(())
    }

    /// Write a complete index.lock before advancing the ref. If only the last
    /// rename fails, keep that index for recovery and report the committed ID.
    /// A switch publishes HEAD.lock inside advance. Every other update
    /// holds that lock without renaming it, including a failed switch.
    pub(crate) fn publish_index(
        &self,
        index: &[u8],
        new_head: Option<&str>,
        advance: impl FnOnce() -> Result<Oid>,
    ) -> Result<Oid> {
        let index_lock = join(&self.dir, "index.lock");
        let head_lock = join(&self.dir, "HEAD.lock");
        self.fs.create(&index_lock, index, false)?;
        if let Err(e) = self
            .fs
            .create(&head_lock, new_head.unwrap_or("").as_bytes(), false)
        {
            self.fs.remove_file(&index_lock)?;
            return Err(e);
        }
        let advanced = advance();
        let consumed_head = new_head.is_some() && advanced.is_ok();
        let result = match advanced {
            Ok(id) => self
                .fs
                .rename(&index_lock, &join(&self.dir, "index"))
                .map(|()| id)
                .map_err(|_| Error::IndexPending(id)),
            Err(e) => self.fs.remove_file(&index_lock).and(Err(e)),
        };
        let unlock = if consumed_head {
            Ok(())
        } else {
            self.fs.remove_file(&head_lock)
        };
        let id = result?;
        unlock?;
        Ok(id)
    }

    /// Validate newly staged blobs before publishing a commit or tree.
    /// The index may have been prepared by another program. A valid
    /// checksum alone does not mean its objects are present or have the
    /// expected types. Unchanged HEAD subtrees already live in storage.
    pub(crate) fn write_staged_tree(&self, files: &Files, head: &Files) -> Result<Oid> {
        let mut budget = index::MAX_CHECKOUT_BYTES;
        for (path, &(mode, id)) in files {
            if head.get(path) != Some(&(mode, id)) && mode != 0o160000 {
                let data = self.checkout_blob(id, &mut budget)?;
                if mode == 0o120000 {
                    Self::checked_link(path, super::text(&data)?, files)?;
                }
            }
        }
        let mut known = BTreeSet::new();
        if !head.is_empty() {
            index::tree_id(head, |obj| {
                let id = obj.id()?;
                known.insert(id);
                Ok(id)
            })?;
        }
        index::tree_id(files, |obj| {
            let id = obj.id()?;
            if known.contains(&id) {
                Ok(id)
            } else {
                self.write_object(obj)
            }
        })
    }

    pub fn commit(&self, root: &str, author: &str, message: &str, paths: &[&str]) -> Result<Oid> {
        self.record(root, author, message, paths, None)
    }

    pub(crate) fn commit_amend(
        &self,
        root: &str,
        author: &str,
        message: &str,
        keep_author: bool,
    ) -> Result<Oid> {
        self.record(root, author, message, &[], Some(keep_author))
    }

    fn record(
        &self,
        root: &str,
        author: &str,
        message: &str,
        paths: &[&str],
        amend: Option<bool>,
    ) -> Result<Oid> {
        validate_metadata(author, message)?;
        validate_paths(paths)?;
        let state = self.index_snapshot(root)?;
        let Head::Branch(name) = &state.head else {
            return Err(Error::Unsupported("commit on detached HEAD"));
        };
        let key = format!("refs/heads/{name}");
        let parent = state.tip;
        let identity = self.identity(author)?;
        let mut files = self.head_files(&state)?;
        let mut staged = None;
        let tree = if paths.is_empty() {
            // The working copy may have changed again after 'add'.
            self.write_staged_tree(&state.files, &files)?
        } else {
            // A named commit starts at HEAD. Refresh just these paths in
            // the real index, preserving everything else already staged.
            self.collect_files(root, &mut files, paths)?;
            let mut next = state.files.clone();
            for &path in paths {
                next.insert(path.into(), files[path]);
            }
            index::tree_id(&next, Object::id)?;
            staged = Some(next);
            index::tree_id(&files, |obj| self.write_object(obj))?
        };
        if amend.is_none() && state.tree == Some(tree)
            || parent.is_none() && paths.is_empty() && state.files.is_empty()
        {
            return Err(Error::Invalid("commit (no changes)"));
        }
        let mut parent_line = String::new();
        let mut writer = identity.clone();
        if let Some(keep_author) = amend {
            let previous = parent.ok_or(Error::Invalid("amend without HEAD"))?;
            if self.is_shallow(previous)? {
                return Err(Error::Unsupported("amending a shallow boundary"));
            }
            let raw = self.object(previous)?;
            let headers = raw
                .data
                .split(|&b| b == b'\n')
                .take_while(|line| !line.is_empty());
            for line in headers.skip(1) {
                if let Some(value) = line.strip_prefix(b"parent ") {
                    let id = super::text(value)?.parse::<Oid>()?;
                    parent_line.push_str(&format!("parent {id}\n"));
                } else if let Some(value) = line.strip_prefix(b"author ") {
                    if keep_author {
                        let original = super::text(value)?;
                        if original.chars().any(char::is_control) {
                            return Err(Error::Invalid("original author"));
                        }
                        writer = original.into();
                    }
                } else if !line.starts_with(b"committer ") {
                    return Err(Error::Unsupported("amending additional commit headers"));
                }
            }
        } else if let Some(id) = parent {
            parent_line = format!("parent {id}\n");
        }

        let message = message.trim_end_matches('\n');
        let raw = format!(
            "tree {tree}\n{parent_line}author {writer}\ncommitter {identity}\n\n{message}\n"
        );
        let id = self.write_object(&Object {
            kind: Kind::Commit,
            data: raw.into_bytes(),
        })?;
        let index = match staged {
            Some(next) => self.index_with_stats(root, &state, &next),
            None => index::encode_cached(&state.files, &self.cached_stats(&state)),
        };
        self.publish_index(&index, None, || {
            self.recheck(&state)?;
            let action = if amend.is_some() {
                "commit (amend)"
            } else if parent.is_none() {
                "commit (initial)"
            } else {
                "commit"
            };
            self.update_ref(
                &key,
                parent,
                id,
                Some(&identity),
                &format!("{action}: {message}"),
            )?;
            Ok(id)
        })
    }

    /// Soft retains the original index bytes. Mixed resets only the index.
    /// Neither mode overwrites working files.
    pub(crate) fn reset(&self, root: &str, rev: &str, soft: bool) -> Result<Oid> {
        let state = self.index_snapshot(root)?;
        let Head::Branch(name) = &state.head else {
            return Err(Error::Unsupported("reset on detached HEAD"));
        };
        let id = self.commit_id(self.resolve(rev)?)?;
        let advance = || {
            self.recheck(&state)?;
            if let Some(old) = state.tip {
                self.replace_marker("ORIG_HEAD", format!("{old}\n").as_bytes())?;
            }
            self.update_ref(
                &format!("refs/heads/{name}"),
                state.tip,
                id,
                None,
                &format!("reset: moving to {rev}"),
            )?;
            Ok(id)
        };
        if soft && state.raw.is_some() {
            self.locked("index", || self.locked("HEAD", advance))
        } else {
            let files = if soft {
                Files::new()
            } else {
                self.files_at(id)?
            };
            self.publish_index(&self.index_with_stats(root, &state, &files), None, advance)
        }
    }

    /// Write a commit object, leaving every reference and the index alone.
    pub(crate) fn commit_tree(&self, tree: &str, mut args: &[&str]) -> Result<Oid> {
        let tree = self.resolve(tree)?;
        if self.object(tree)?.kind != Kind::Tree {
            return Err(Error::Invalid("commit-tree requires a tree"));
        }
        let mut raw = format!("tree {tree}\n");
        let mut parents = BTreeSet::new();
        let mut message = None;
        let mut author = None;
        while let [flag, arg, rest @ ..] = args {
            match *flag {
                "-p" => {
                    let parent = self.commit_id(self.resolve(arg)?)?;
                    if !parents.insert(parent) {
                        return Err(Error::Invalid("duplicate parent"));
                    }
                    raw.push_str(&format!("parent {parent}\n"));
                }
                "-m" if message.is_none() => message = Some(*arg),
                "--author" if author.is_none() => author = Some(String::from(*arg)),
                _ => return Err(Error::Invalid("commit-tree arguments")),
            }
            args = rest;
        }
        let message = message
            .filter(|_| args.is_empty())
            .ok_or(Error::Invalid("commit-tree arguments"))?;
        let author = match author {
            Some(a) => a,
            None => self.user()?,
        };
        validate_metadata(&author, message)?;
        let identity = self.identity(&author)?;
        raw.push_str(&format!(
            "author {identity}\ncommitter {identity}\n\n{}\n",
            message.trim_end_matches('\n')
        ));
        self.write_object(&Object {
            kind: Kind::Commit,
            data: raw.into_bytes(),
        })
    }
}
