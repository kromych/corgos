//! Local Git object graph transfers. Metadata, hooks and filesystem entries
//! from the source checkout are never copied. Only the named objects travel.
use super::index::{self, MAX_CHECKOUT_NAMES, MAX_NODES, MAX_PATH};
use super::{join, text, tree, Error, Fs, Head, Kind, Object, Oid, PushPolicy, Repository, Result};
use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};

const MAX_TRANSFER: usize = 512 * 1024 * 1024;
const INVALID_LINK: Error = Error::Invalid("object link");

fn linked_id(line: &[u8], prefix: &[u8]) -> Result<Oid> {
    text(line.strip_prefix(prefix).ok_or(INVALID_LINK)?)?.parse()
}

pub(crate) fn links(obj: &Object, mut visit: impl FnMut(Oid, Kind) -> Result<()>) -> Result<()> {
    let mut lines = obj.data.split(|&b| b == b'\n');
    let first = lines.next().ok_or(INVALID_LINK)?;
    match obj.kind {
        Kind::Commit => {
            visit(linked_id(first, b"tree ")?, Kind::Tree)?;
            for line in lines.take_while(|s| s.starts_with(b"parent ")) {
                visit(linked_id(line, b"parent ")?, Kind::Commit)?;
            }
            Ok(())
        }
        Kind::Tag => {
            let name = lines
                .next()
                .and_then(|s| s.strip_prefix(b"type "))
                .ok_or(INVALID_LINK)?;
            visit(linked_id(first, b"object ")?, Kind::parse(text(name)?)?)
        }
        Kind::Tree => tree::entries(&obj.data, |entry| match entry.mode {
            "40000" => visit(entry.id, Kind::Tree),
            // Gitlinks name a commit in another repository.
            "160000" => Ok(()),
            _ => visit(entry.id, Kind::Blob),
        }),
        Kind::Blob => Ok(()),
    }
}

impl<F: Fs> Repository<'_, F> {
    /// Iterative traversal bounds the pending work even with deep history.
    /// Type-check repeated edges as well as each object's first occurrence.
    pub(crate) fn transfer(&self, dst: &Self, mut pending: Vec<(Oid, Option<Kind>)>) -> Result<()> {
        let mut seen = BTreeMap::new();
        let mut remaining = MAX_TRANSFER;
        while let Some((id, expected)) = pending.pop() {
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
                links(&obj, |child, kind| {
                    if pending.len() >= MAX_NODES {
                        return Err(Error::TooLarge);
                    }
                    pending.push((child, Some(kind)));
                    Ok(())
                })?;
                dst.write_object(&obj)?;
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
        let (current, head_line) = match head {
            Head::Detached(id) => {
                pending.push((id, Some(Kind::Commit)));
                (Some(id), format!("{id}\n"))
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
        dst.publish("HEAD", head_line.as_bytes())
    }

    /// Fresh checkout only. No overlays, link creation or submodule fetches.
    pub(crate) fn checkout(&self, dest: &str, id: Oid) -> Result<()> {
        let files = self.fs.checkout_files(&join(&self.dir, "config"), |create| {
            self.populate(dest, id, create)
        })?;
        self.publish("index", &index::encode(files))
    }

    fn populate(
        &self,
        dest: &str,
        id: Oid,
        create: &mut super::CheckoutWriter<'_>,
    ) -> Result<index::Files> {
        let root = self.current_tree(id)?;
        let mut pending = vec![(String::new(), root)];
        let mut files = BTreeMap::new();
        let mut entries = MAX_NODES;
        let mut names = MAX_CHECKOUT_NAMES;
        let mut bytes = MAX_TRANSFER;
        while let Some((prefix, tree_id)) = pending.pop() {
            let tree = self.object(tree_id)?;
            tree::entries(&tree.data, |entry| {
                let rel = format!("{prefix}{}", entry.name);
                if rel.len() > MAX_PATH {
                    return Err(Error::TooLarge);
                }
                entries = entries.checked_sub(1).ok_or(Error::TooLarge)?;
                names = names.checked_sub(rel.len()).ok_or(Error::TooLarge)?;
                let path = join(dest, &rel);
                match entry.mode {
                    "40000" => {
                        self.fs.mkdir(&path)?;
                        pending.push((format!("{rel}/"), entry.id));
                    }
                    "160000" => {
                        self.fs.mkdir(&path)?;
                        files.insert(rel, (0o160000, entry.id));
                    }
                    "120000" => return Err(Error::Unsupported("checkout of symbolic link")),
                    _ => {
                        let data = self.object(entry.id)?.data;
                        bytes = bytes.checked_sub(data.len()).ok_or(Error::TooLarge)?;
                        let exec = entry.mode == "100755";
                        create(&path, &data, exec)?;
                        files.insert(rel, (if exec { 0o100755 } else { 0o100644 }, entry.id));
                    }
                }
                Ok(())
            })?;
        }
        Ok(files)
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
        let (key, id) = self.push_source(name)?;
        let branch = key.starts_with("refs/heads/");
        let dst = Self::open(self.fs, dest)?;
        if dst.dir != dest || !dst.configured_bare()? {
            return Err(Error::Unsupported("push to non-bare repository"));
        }
        let before = dst.refs()?.get(&key).copied();
        policy.check(before)?;
        if let Some(old) = before {
            if dst.object(old)?.kind != Kind::Commit && branch {
                return Err(Error::Invalid("destination branch"));
            }
            if old == id {
                if self.object(id)?.kind != Kind::Commit && branch {
                    return Err(INVALID_LINK);
                }
                return Ok((key, id));
            }
            if policy == PushPolicy::FastForward {
                if !branch {
                    return Err(Error::Invalid("push (tag already exists)"));
                }
                self.require_ancestor(old, id)?;
            }
        }
        self.transfer(&dst, vec![(id, branch.then_some(Kind::Commit))])?;
        dst.compare_and_set(&key, before, id)?;
        Ok((key, id))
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
