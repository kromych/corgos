//! Local ref management and single-ref fetch.
use super::{
    commit, join, refs, text, Entry, Error, Fs, Head, Kind, Object, Oid, Repository, Result,
};
use alloc::{format, string::String};

impl<F: Fs> Repository<'_, F> {
    /// A fetch updates FETCH_HEAD only. Keep both the index and local
    /// branches untouched until an explicit merge, rebase or checkout.
    pub fn fetch_local(&self, source: &str, name: &str) -> Result<Oid> {
        let src = Self::open(self.fs, source)?;
        let id = if name == "HEAD" {
            src.resolve(name)?
        } else {
            src.push_source(name)?.1
        };
        let previous = self.optional("FETCH_HEAD", 2 * 1024 * 1024)?;
        src.transfer(self, alloc::vec![(id, None)])?;
        self.publish_fetch_head(previous.as_deref(), id, &format!("local {name}"))?;
        Ok(id)
    }

    /// Do not replace a newer fetch that completed during a long transfer.
    pub(crate) fn publish_fetch_head(
        &self,
        previous: Option<&[u8]>,
        id: Oid,
        source: &str,
    ) -> Result<()> {
        self.publish_if(
            "FETCH_HEAD",
            format!("{id}\t\t{source}\n").as_bytes(),
            |_| {
                if self.optional("FETCH_HEAD", 2 * 1024 * 1024)?.as_deref() != previous {
                    return Err(Error::Invalid("concurrent FETCH_HEAD change"));
                }
                Ok(())
            },
        )
    }

    pub(crate) fn replace_marker(&self, name: &str, value: &[u8]) -> Result<()> {
        self.publish_if(name, value, |path| match self.fs.kind(path)? {
            Some(Entry::File) | None => Ok(()),
            _ => Err(Error::Invalid("repository marker")),
        })
    }

    pub(crate) fn commit_id(&self, mut id: Oid) -> Result<Oid> {
        for _ in 0..32 {
            let object = self.object(id)?;
            match object.kind {
                Kind::Commit => return Ok(id),
                Kind::Tag => {
                    let line = object
                        .data
                        .split(|b| *b == b'\n')
                        .next()
                        .and_then(|s| s.strip_prefix(b"object "))
                        .ok_or(Error::Invalid("tag target"))?;
                    id = text(line)?.parse()?;
                }
                _ => return Err(Error::Invalid("revision (expected commit)")),
            }
        }
        Err(Error::TooLarge)
    }

    pub fn annotate(&self, name: &str, target: Oid, author: &str, message: &str) -> Result<Oid> {
        refs::valid(name)?;
        commit::validate_metadata(author, message)?;
        let kind = self.object(target)?.kind.name();
        let identity = self.identity(author)?;
        let raw = format!(
            "object {target}\ntype {kind}\ntag {name}\ntagger {identity}\n\n{}\n",
            message.trim_end_matches('\n')
        );
        let id = self.write_object(&Object {
            kind: Kind::Tag,
            data: raw.into_bytes(),
        })?;
        self.create_ref(true, name, id)?;
        Ok(id)
    }

    /// Protect an exclusive operation without publishing its lock file.
    pub(crate) fn locked<T>(&self, name: &str, op: impl FnOnce() -> Result<T>) -> Result<T> {
        let lock = format!("{}.lock", self.path(name, true)?);
        self.fs.create(&lock, &[], false)?;
        let result = op();
        let unlock = self.fs.remove_file(&lock);
        let value = result?;
        unlock?;
        Ok(value)
    }

    /// Delete a named ref while holding HEAD, the ref and packed-refs locks.
    /// Remove any packed value before the loose file so an older target
    /// cannot reappear if the final unlink fails.
    pub fn delete_ref(&self, tag: bool, name: &str, force: bool) -> Result<()> {
        refs::valid(name)?;
        let key = format!("refs/{}/{name}", if tag { "tags" } else { "heads" });
        let id = *self.refs()?.get(&key).ok_or(Error::NotFound)?;
        self.locked("HEAD", || {
            if !tag {
                if self.fs.kind(&join(&self.dir, "worktrees"))?.is_some() {
                    return Err(Error::Unsupported("branches with linked worktrees"));
                }
                if matches!(self.head()?,Head::Branch(current) if current == name) {
                    return Err(Error::Invalid("cannot delete current branch"));
                }
                if !force {
                    self.require_ancestor(id, self.resolve("HEAD")?)?;
                }
            }
            self.locked(&key, || {
                self.locked("packed-refs", || {
                    let current = self.refs()?;
                    if current.get(&key) != Some(&id)
                        || current
                            .keys()
                            .any(|s| s != &key && s.eq_ignore_ascii_case(&key))
                    {
                        return Err(Error::Invalid("reference changed or ambiguous"));
                    }
                    let path = self.path(&key, false)?;
                    let loose = self.fs.kind(&path)? == Some(Entry::File);
                    if let Some(raw) = self.optional("packed-refs", 2 * 1024 * 1024)? {
                        let packed = text(&raw)?;
                        let mut filtered = String::new();
                        let mut skip_peeled = false;
                        for line in packed.split_inclusive('\n') {
                            if skip_peeled && line.starts_with('^') {
                                skip_peeled = false;
                                continue;
                            }
                            skip_peeled = line
                                .trim_end()
                                .split_once(' ')
                                .is_some_and(|(_, n)| n == key);
                            if !skip_peeled {
                                filtered.push_str(line);
                            }
                        }
                        if filtered != packed {
                            let tmp = join(&self.dir, "packed-refs.new");
                            self.fs.create(&tmp, filtered.as_bytes(), false)?;
                            if let Err(e) = self.fs.rename(&tmp, &join(&self.dir, "packed-refs")) {
                                self.fs.remove_file(&tmp)?;
                                return Err(e);
                            }
                        }
                    }
                    if loose {
                        self.fs.remove_file(&path)?;
                    }
                    Ok(())
                })
            })
        })
    }
}
