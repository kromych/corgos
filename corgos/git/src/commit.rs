//! Commit named regular files on the current branch. No traversal of
//! untracked directories, config identity fallback, hooks or filters.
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
    if paths.is_empty() {
        return Err(Error::Invalid("commit (specify files)"));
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

    /// Commit only explicit workspace-relative regular files. The existing
    /// index must reproduce the exact HEAD tree, including untouched modes,
    /// symlinks and Gitlinks. A missing index is valid only before commit one.
    pub fn commit(&self, root: &str, author: &str, message: &str, paths: &[&str]) -> Result<Oid> {
        validate_metadata(author, message)?;
        validate_paths(paths)?;
        let mut state = self.snapshot(root)?;
        let Head::Branch(name) = &state.head else {
            return Err(Error::Unsupported("commit on detached HEAD"));
        };
        let key = format!("refs/heads/{name}");
        let parent = state.tip;
        let mut files = core::mem::take(&mut state.files);
        let identity = self.identity(author)?;
        self.collect_files(root, &mut files, paths)?;
        let tree = index::tree_id(&files, |obj| self.write_object(obj))?;
        if state.tree == Some(tree) {
            return Err(Error::Invalid("commit (no changes)"));
        }
        let parent_line = parent.map_or_else(String::new, |id| format!("parent {id}\n"));

        let message = message.trim_end_matches('\n');
        let raw = format!(
            "tree {tree}\n{parent_line}author {identity}\ncommitter {identity}\n\n{message}\n"
        );
        let id = self.write_object(&Object {
            kind: Kind::Commit,
            data: raw.into_bytes(),
        })?;
        self.publish_index(&index::encode(files), None, || {
            self.recheck(&state)?;
            self.compare_and_set(&key, parent, id)?;
            Ok(id)
        })
    }
}
