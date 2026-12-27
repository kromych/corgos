//! Local ref management and single-ref fetch.
use super::{
    commit, join, refs, text, Entry, Error, Fs, Head, Kind, Object, Oid, Repository, Result,
};
use alloc::{format, string::String};

struct Tracking {
    path: String,
    old: Option<Oid>,
}

/// Keep a single fetch tied to the exact branch that was advertised.
/// A named remote also has a tracking ref. Its previous value must
/// still match when the completed transfer is published.
pub(crate) struct Fetch {
    previous: Option<alloc::vec::Vec<u8>>,
    source: String,
    tracking: Option<Tracking>,
    pub(crate) base: Option<Oid>,
}

impl<F: Fs> Repository<'_, F> {
    fn tracking(&self, key: &str, remote: Option<&str>) -> Result<Option<Tracking>> {
        let (Some(name), Some(branch)) = (remote, key.strip_prefix("refs/heads/")) else {
            return Ok(None);
        };
        refs::valid(name)?;
        refs::valid(branch)?;
        let path = format!("refs/remotes/{name}/{branch}");
        let old = match self.resolve(&path) {
            Ok(id) => Some(id),
            Err(Error::NotFound) => None,
            Err(e) => return Err(e),
        };
        Ok(Some(Tracking { path, old }))
    }

    /// The server may have accepted our push even when the local tracking
    /// update loses a race. Do not roll back or repeat the remote write.
    pub(crate) fn push_tracking(
        &self,
        name: &str,
        remote: Option<&str>,
        send: impl FnOnce(&str, Oid) -> Result<()>,
    ) -> Result<(String, Oid)> {
        let (key, id) = self.push_source(name)?;
        let tracking = self.tracking(&key, remote)?;
        send(&key, id)?;
        if let Some(Tracking { path, old }) = tracking {
            self.compare_and_set(&path, old, id).map_err(|_| {
                Error::Invalid("push succeeded but tracking update failed (fetch before retrying)")
            })?;
        }
        Ok((key, id))
    }

    pub fn fetch_local(&self, source: &str, name: &str) -> Result<Oid> {
        self.fetch_local_tracking(source, name, None)
    }

    pub(crate) fn fetch_local_tracking(
        &self,
        source: &str,
        name: &str,
        remote: Option<&str>,
    ) -> Result<Oid> {
        let src = Self::open(self.fs, source)?;
        let (key, id) = if name == "HEAD" {
            match src.head()? {
                Head::Detached(id) => ("HEAD".into(), id),
                Head::Branch(branch) => src.push_source(&format!("refs/heads/{branch}"))?,
            }
        } else {
            src.push_source(name)?
        };
        let fetch = self.begin_fetch(&key, source, remote, false)?;
        let expected = (key == "HEAD" || key.starts_with("refs/heads/")).then_some(Kind::Commit);
        src.walk_changes(
            self,
            fetch.base,
            alloc::vec![(id, expected)],
            |_| false,
            |_, obj| self.write_object(obj).map(|_| ()),
        )?;
        self.finish_fetch(fetch, id)?;
        Ok(id)
    }

    pub(crate) fn begin_fetch(
        &self,
        key: &str,
        address: &str,
        remote: Option<&str>,
        network: bool,
    ) -> Result<Fetch> {
        // Bind a prior FETCH_HEAD to this source without persisting a
        // potentially private URL. Never volunteer private local heads to
        // the peer. Tags and detached tips keep the complete graph check.
        let source = format!("{key} of {}", Oid(corgos_sha1::sha1(address.as_bytes())));
        let previous = self.optional("FETCH_HEAD", 2 * 1024 * 1024)?;
        let mut tracking = None;
        let mut base = None;
        if let Some(branch) = key.strip_prefix("refs/heads/") {
            refs::valid(branch)?;
            let origin = remote.is_none()
                && network
                && matches!(self.remote_url("origin"), Ok(Some(url)) if url == address);
            let observed = self.tracking(key, remote.or(origin.then_some("origin")))?;
            base = observed.as_ref().and_then(|r| r.old);
            if remote.is_some() {
                tracking = observed;
            }
            // For explicit URLs the previous fetch may be newer than
            // origin's tracking ref. Require a single exact fetch record.
            let last = previous
                .as_deref()
                .and_then(|raw| text(raw).ok())
                .and_then(|s| s.strip_suffix('\n'))
                .and_then(|s| s.split_once("\t\t"))
                .filter(|(_, old)| *old == source)
                .and_then(|(hex, _)| hex.parse().ok());
            base = if remote.is_some() {
                base.or(last)
            } else {
                last.or(base)
            };
            if base.is_none() && !network {
                base = self.refs()?.get(key).copied();
            }
            if let Some(id) = base {
                // A stale marker whose tip was pruned cannot serve as
                // evidence for stopping the object walk.
                match self.object(id) {
                    Ok(obj) if obj.kind == Kind::Commit => (),
                    Err(Error::NotFound) => base = None,
                    Ok(_) => return Err(Error::Invalid("fetch base commit")),
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(Fetch {
            previous,
            source,
            tracking,
            base,
        })
    }

    /// Check both observations before advancing the tracking branch. A
    /// failed final rename may leave the tracking branch ahead of FETCH_HEAD.
    pub(crate) fn finish_fetch(&self, fetch: Fetch, id: Oid) -> Result<()> {
        self.publish_if(
            "FETCH_HEAD",
            format!("{id}\t\t{}\n", fetch.source).as_bytes(),
            |_| {
                if self.optional("FETCH_HEAD", 2 * 1024 * 1024)? != fetch.previous {
                    return Err(Error::Invalid("concurrent FETCH_HEAD change"));
                }
                if let Some(Tracking { path, old }) = fetch.tracking {
                    self.compare_and_set(&path, old, id)?;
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
                    let log = if tag {
                        None
                    } else {
                        match self.path(&format!("logs/{key}"), false) {
                            Err(Error::NotFound) => None,
                            Err(e) => return Err(e),
                            Ok(path) => match self.fs.kind(&path)? {
                                None => None,
                                Some(Entry::File) => Some(path),
                                Some(_) => return Err(Error::Invalid("branch log")),
                            },
                        }
                    };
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
                    if let Some(log) = log {
                        self.fs.remove_file(&log).map_err(|_| {
                            Error::Unsupported("branch removed but reflog cleanup failed")
                        })?;
                    }
                    Ok(())
                })
            })
        })
    }
}
