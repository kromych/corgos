//! Direct loose and packed refs with a symbolic or detached HEAD.
use super::{join, text, Entry, Error, Fs, Oid, Repository, Result};
use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

pub(crate) const MAX_REFS: usize = 16_384;
const HEADS: &str = "refs/heads/";
const REMOTES: &str = "refs/remotes/";
const TAGS: &str = "refs/tags/";

#[derive(Debug, PartialEq, Eq)]
pub enum Head {
    Branch(String),
    Detached(Oid),
}

pub(crate) fn valid(name: &str) -> Result<()> {
    if name.len() > 1024
        || name.starts_with('-')
        || name.ends_with('.')
        || name.contains("..")
        || name.contains("@{")
        || matches!(name, "@" | "HEAD")
        || name
            .bytes()
            .any(|b| b <= b' ' || b == 127 || b"~^:?*[\\".contains(&b))
        || name.split('/').any(|s| {
            s.is_empty()
                || s.len() > 250
                || s.starts_with('.')
                || s.to_ascii_lowercase().ends_with(".lock")
        })
    {
        return Err(Error::Invalid("reference name"));
    }
    Ok(())
}

fn direct(value: &str) -> Result<Oid> {
    let id: Oid = value.parse()?;
    if id.0 == [0; 20] {
        return Err(Error::Invalid("null reference"));
    }
    Ok(id)
}

impl<F: Fs> Repository<'_, F> {
    pub fn head(&self) -> Result<Head> {
        let raw = self.read("HEAD", 2048)?;
        let line = text(&raw)?.trim_end();
        if let Some(name) = line.strip_prefix("ref: refs/heads/") {
            valid(name)?;
            return Ok(Head::Branch(name.into()));
        }
        Ok(Head::Detached(direct(line)?))
    }

    /// Loose refs shadow packed refs. Only expose local branches and tags.
    pub fn refs(&self) -> Result<BTreeMap<String, Oid>> {
        self.collect_refs(&[HEADS, TAGS], |id| id, |_, line| direct(line))
    }

    /// Read only the requested namespaces. Packed refs always contain IDs,
    /// while a loose remote-tracking ref may be symbolic (e.g. origin/HEAD).
    fn collect_refs<T>(
        &self,
        prefixes: &[&str],
        packed: impl Fn(Oid) -> T,
        loose: impl Fn(&str, &str) -> Result<T>,
    ) -> Result<BTreeMap<String, T>> {
        let mut refs = BTreeMap::new();
        if let Some(raw) = self.optional("packed-refs", 2 * 1024 * 1024)? {
            for line in text(&raw)?.lines() {
                if line.starts_with(['#', '^']) {
                    continue;
                }
                let (hex, name) = line.split_once(' ').ok_or(Error::Invalid("packed ref"))?;
                if let Some(short) = prefixes.iter().find_map(|p| name.strip_prefix(*p)) {
                    valid(short)?;
                    if refs.insert(name.into(), packed(direct(hex)?)).is_some() {
                        return Err(Error::Invalid("duplicate packed ref"));
                    }
                    if refs.len() > MAX_REFS {
                        return Err(Error::TooLarge);
                    }
                }
            }
        }
        let mut dirs: Vec<String> = prefixes
            .iter()
            .map(|p| p.trim_end_matches('/').into())
            .collect();
        let mut remaining = MAX_REFS;
        while let Some(dir) = dirs.pop() {
            let path = join(&self.dir, &dir);
            match self.fs.kind(&path)? {
                None => continue,
                Some(Entry::Directory) => (),
                _ => return Err(Error::Invalid("reference directory")),
            }
            for name in self.fs.list(&path)? {
                if name.ends_with(".lock") {
                    continue;
                }
                remaining = remaining.checked_sub(1).ok_or(Error::TooLarge)?;
                let rel = join(&dir, &name);
                let short = prefixes
                    .iter()
                    .find_map(|p| rel.strip_prefix(*p))
                    .ok_or(Error::Invalid("reference path"))?;
                valid(short)?;
                match self.fs.kind(&join(&self.dir, &rel))? {
                    Some(Entry::Directory) => dirs.push(rel),
                    Some(Entry::File) => {
                        let limit = if rel.starts_with(REMOTES) { 2048 } else { 128 };
                        let raw = self.read(&rel, limit)?;
                        let value = loose(&rel, text(&raw)?.trim_end())?;
                        refs.insert(rel, value);
                    }
                    _ => return Err(Error::Invalid("reference file")),
                }
            }
        }
        Ok(refs)
    }

    pub(crate) fn list_branches(
        &self,
        flags: &[&str],
        colors: crate::Colors,
        output: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let prefixes: &[&str] = match flags {
            [] => &[HEADS],
            ["-a" | "--all"] => &[HEADS, REMOTES],
            ["-r" | "--remotes"] => &[REMOTES],
            _ => return Err(Error::Invalid("branch listing")),
        };
        let head = self.head()?;
        let branches = self.collect_refs(
            prefixes,
            |_| None,
            |name, line| {
                if name.starts_with(REMOTES) {
                    if let Some(target) = line.strip_prefix("ref: refs/remotes/") {
                        valid(target)?;
                        return Ok(Some(String::from(target)));
                    }
                }
                direct(line)?;
                Ok(None)
            },
        )?;
        let prefix = if prefixes.contains(&HEADS) {
            "remotes/"
        } else {
            ""
        };
        for (name, target) in &branches {
            if let Some(short) = name.strip_prefix(HEADS) {
                let current = matches!(&head, Head::Branch(cur) if cur == short);
                let mark = if current { '*' } else { ' ' };
                output(format!("{mark} {}\n", colors.when(current).green(short)).as_bytes())?;
            } else if let Some(short) = name.strip_prefix(REMOTES) {
                let name = format_args!("{prefix}{short}");
                let label = colors.red(name);
                if let Some(target) = target {
                    // Omit dangling aliases without following paths from ref contents.
                    if matches!(branches.get(&format!("{REMOTES}{target}")), Some(None)) {
                        output(format!("  {label} -> {target}\n").as_bytes())?;
                    }
                } else {
                    output(format!("  {label}\n").as_bytes())?;
                }
            }
        }
        Ok(())
    }

    fn tracking_tip(&self, key: &str) -> Result<Oid> {
        valid(
            key.strip_prefix(REMOTES)
                .ok_or(Error::Invalid("tracking reference"))?,
        )?;
        if let Some(raw) = self.optional(key, 128)? {
            return direct(text(&raw)?.trim_end());
        }
        if let Some(raw) = self.optional("packed-refs", 2 * 1024 * 1024)? {
            for line in text(&raw)?.lines() {
                if let Some((hex, k)) = line.split_once(' ') {
                    if k == key {
                        return direct(hex);
                    }
                }
            }
        }
        Err(Error::NotFound)
    }

    /// Resolve HEAD, a full object ID, a full ref, or an unambiguous short name.
    pub(crate) fn resolve_atom(&self, name: &str) -> Result<Oid> {
        if name.starts_with(REMOTES) {
            return self.tracking_tip(name);
        }
        if name == "@{u}" || name == "@{upstream}" {
            let (remote, branch) = self.upstream()?;
            return self.tracking_tip(&format!("{REMOTES}{remote}/{branch}"));
        }
        if let Some((key, n)) = name.strip_suffix('}').and_then(|s| s.rsplit_once("@{")) {
            if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) {
                return self.reflog_id(key, n.parse().map_err(|_| Error::Invalid("reflog index"))?);
            }
        }
        if matches!(name, "FETCH_HEAD" | "ORIG_HEAD") {
            let raw = self.read(name, 64 * 1024)?;
            return direct(
                text(&raw)?
                    .split_ascii_whitespace()
                    .next()
                    .ok_or(Error::Invalid("ref marker"))?,
            );
        }
        if name == "HEAD" {
            return match self.head()? {
                Head::Detached(id) => Ok(id),
                Head::Branch(branch) => self
                    .refs()?
                    .get(&format!("{HEADS}{branch}"))
                    .copied()
                    .ok_or(Error::NotFound),
            };
        }
        if let Ok(id) = direct(name) {
            return Ok(id);
        }
        let refs = self.refs()?;
        if name.starts_with("refs/") {
            return refs.get(name).copied().ok_or(Error::NotFound);
        }
        valid(name)?;
        match (
            refs.get(&format!("{HEADS}{name}")),
            refs.get(&format!("{TAGS}{name}")),
        ) {
            (Some(_), Some(_)) => Err(Error::Invalid("ambiguous revision")),
            (Some(id), None) | (None, Some(id)) => Ok(*id),
            _ if name.contains('/') => self.tracking_tip(&format!("{REMOTES}{name}")),
            _ => self.resolve_prefix(name),
        }
    }

    /// Create a branch or unannotated tag without replacing an existing ref.
    pub fn create_ref(&self, tag: bool, name: &str, id: Oid) -> Result<()> {
        valid(name)?;
        if tag {
            self.object(id)?;
            return self.compare_and_set(&format!("{TAGS}{name}"), None, id);
        }
        let id = self.commit_id(id)?;
        self.locked("HEAD", || self.create_other_branch(name, id))
    }

    /// Caller holds HEAD.lock and has validated the branch and commit. HEAD
    /// can already name an unborn branch. Creating its ref alone would
    /// strand the worktree without an index. Also reserve its namespace so
    /// a nested ref cannot block the first commit by creating a directory.
    pub(crate) fn create_other_branch(&self, name: &str, id: Oid) -> Result<()> {
        if let Head::Branch(active) = self.head()? {
            let overlaps = active
                .split('/')
                .zip(name.split('/'))
                .all(|(a, b)| a.eq_ignore_ascii_case(b));
            if overlaps && !self.configured_bare()? {
                return Err(Error::Invalid(
                    "current branch name (use checkout -b NAME REV or pull for an initial checkout)",
                ));
            }
        }
        self.compare_and_set(&format!("{HEADS}{name}"), None, id)
    }

    /// Cooperate with Git writers by checking loose *and* packed values
    /// under the same exclusive lock that will be renamed into place.
    pub(crate) fn compare_and_set(&self, rel: &str, old: Option<Oid>, new: Oid) -> Result<()> {
        self.update_ref(
            rel,
            old,
            new,
            None,
            if old.is_none() {
                "branch: created"
            } else {
                "update"
            },
        )
    }

    pub(crate) fn update_ref(
        &self,
        rel: &str,
        old: Option<Oid>,
        new: Oid,
        identity: Option<&str>,
        message: &str,
    ) -> Result<()> {
        if rel.starts_with(REMOTES) {
            valid(
                rel.strip_prefix(REMOTES)
                    .ok_or(Error::Invalid("tracking reference"))?,
            )?;
            if let Some(raw) = self.optional("packed-refs", 2 * 1024 * 1024)? {
                let lower = rel.to_ascii_lowercase();
                for key in text(&raw)?
                    .lines()
                    .filter_map(|s| s.split_once(' ').map(|(_, name)| name))
                {
                    if key == rel || !key.starts_with(REMOTES) {
                        continue;
                    }
                    let other = key.to_ascii_lowercase();
                    if lower == other
                        || lower
                            .strip_prefix(&other)
                            .is_some_and(|s| s.starts_with('/'))
                        || other
                            .strip_prefix(&lower)
                            .is_some_and(|s| s.starts_with('/'))
                    {
                        return Err(Error::Exists);
                    }
                }
            }
            return self.publish_if(rel, format!("{new}\n").as_bytes(), |_| {
                let actual = match self.tracking_tip(rel) {
                    Ok(id) => Some(id),
                    Err(Error::NotFound) => None,
                    Err(e) => return Err(e),
                };
                if actual != old {
                    return Err(Error::Invalid("tracking reference changed"));
                }
                Ok(())
            });
        }
        // Reject a packed parent before creating intermediate directories
        // that would block a later loose update to that parent.
        if old.is_none() && rel.matches('/').count() > 2 {
            let refs = self.refs()?;
            if rel
                .match_indices('/')
                .any(|(end, _)| refs.contains_key(&rel[..end]))
            {
                return Err(Error::Exists);
            }
        }
        self.publish_using(
            rel,
            format!("{new}\n").as_bytes(),
            |path| {
                let refs = self.refs()?;
                let actual = refs.get(rel).copied();
                if actual != old {
                    return Err(if old.is_none() {
                        Error::Exists
                    } else {
                        Error::Invalid("expected reference value")
                    });
                }
                if old.is_none() && self.fs.kind(path)?.is_some() {
                    return Err(Error::Exists);
                }
                if refs.keys().any(|key| {
                    key != rel
                        && (key.eq_ignore_ascii_case(rel)
                            || key.strip_prefix(rel).is_some_and(|s| s.starts_with('/'))
                            || rel.strip_prefix(key).is_some_and(|s| s.starts_with('/')))
                }) {
                    return Err(Error::Exists);
                }
                Ok(())
            },
            |lock, path| {
                self.record_move(rel, old, new, identity, message, || {
                    self.fs.rename(lock, path)
                })
            },
        )
    }
}
