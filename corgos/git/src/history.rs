//! Compute a single merge base, merge trees or replay a linear suffix,
//! then publish once. Conflicts leave the index, files and branch intact.
use super::{
    commit,
    conflict::{Action, Pending},
    index::{self, Conflicts, Files, MAX_NODES},
    merge_lines,
    revision::WalkBudget,
    worktree::{Snapshot, Transition},
    Error, Fs, Head, Kind, Object, Oid, Repository, Result,
};
use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::String,
    vec::Vec,
};

pub(crate) enum Operation<'a> {
    FastForward,
    Merge {
        author: &'a str,
        message: &'a str,
        no_ff: bool,
    },
    Rebase(&'a str),
}

#[derive(Default)]
struct Node {
    parents: Vec<Oid>,
    reached: u8,
}

struct History {
    base: Oid,
    nodes: BTreeMap<Oid, Node>,
}

impl History {
    /// Walk both tips breadth-first. A direct fast-forward does not need to
    /// visit the older tip's entire history. Propagate a common mark through
    /// already read ancestors to cancel stale work on the other frontier.
    fn read<F: Fs>(repo: &Repository<'_, F>, left: Oid, right: Oid) -> Result<Self> {
        let mut nodes = BTreeMap::<Oid, Node>::new();
        let mut budget = WalkBudget::new();
        let mut pending = VecDeque::from([(right, 2), (left, 1)]);
        let mut deferred = Vec::new();
        let mut complete = false;
        loop {
            while let Some((id, side)) = pending.pop_front() {
                if (id == left && side & 2 != 0) || (id == right && side & 1 != 0) {
                    return Ok(Self { base: id, nodes });
                }
                if nodes.len() >= MAX_NODES && !nodes.contains_key(&id) {
                    return Err(Error::TooLarge);
                }
                let node = nodes.entry(id).or_default();
                if node.reached & side == side {
                    continue;
                }
                if node.reached == 0 {
                    if side == 3 && !complete {
                        deferred.push(id);
                    } else {
                        let object = budget.read(repo, id)?;
                        node.parents = budget.parents(repo, id, &object)?;
                    }
                }
                node.reached |= side;
                for &parent in &node.parents {
                    if node.reached == 3 {
                        pending.push_front((parent, 3));
                    } else {
                        pending.push_back((parent, side));
                    }
                }
            }
            let mut candidates: BTreeSet<_> = nodes
                .iter()
                .filter_map(|(&id, node)| (node.reached == 3).then_some(id))
                .collect();
            for node in nodes.values().filter(|n| n.reached == 3) {
                for parent in &node.parents {
                    candidates.remove(parent);
                }
            }
            let base = candidates
                .pop_first()
                .ok_or(Error::Unsupported("unrelated histories"))?;
            if candidates.is_empty() {
                return Ok(Self { base, nodes });
            }
            // Unread ancestry could still connect apparently separate
            // candidates. Expand that boundary to distinguish a redundant
            // ancestor from a genuinely ambiguous criss-cross merge.
            if deferred.is_empty() {
                return Err(Error::Unsupported("multiple merge bases"));
            }
            complete = true;
            for id in deferred.drain(..) {
                let object = budget.read(repo, id)?;
                let parents = budget.parents(repo, id, &object)?;
                pending.extend(parents.iter().map(|&p| (p, 3)));
                nodes
                    .get_mut(&id)
                    .ok_or(Error::Invalid("commit graph"))?
                    .parents = parents;
            }
        }
    }

    fn replay_order(&self, mut tip: Oid) -> Result<Vec<Oid>> {
        let mut result = Vec::new();
        while tip != self.base {
            if result.len() >= crate::conflict::MAX_REPLAY_COMMITS {
                return Err(Error::TooLarge);
            }
            let node = self.nodes.get(&tip).ok_or(Error::Invalid("commit graph"))?;
            let [parent] = node.parents.as_slice() else {
                return Err(Error::Unsupported("rebase of a merge commit"));
            };
            result.push(tip);
            tip = *parent;
        }
        result.reverse();
        Ok(result)
    }
}

fn choose<T: Eq + Copy>(base: T, left: T, right: T) -> Option<T> {
    if left == right || right == base {
        Some(left)
    } else if left == base {
        Some(right)
    } else {
        None
    }
}

struct Budget {
    cells: usize,
    entries: usize,
    bytes: usize,
}

impl Budget {
    fn new() -> Self {
        Self {
            cells: 16 * 1024 * 1024,
            entries: 2_000_000,
            bytes: 128 * 1024 * 1024,
        }
    }

    fn combine<F: Fs>(
        &mut self,
        repo: &Repository<'_, F>,
        base: Oid,
        left: Oid,
        right: Oid,
    ) -> Result<Option<Oid>> {
        if let Some(id) = choose(base, left, right) {
            return Ok(Some(id));
        }
        let mut load = |id| {
            let obj = repo.object(id)?;
            if obj.kind != Kind::Blob {
                return Err(Error::Invalid("merge blob"));
            }
            self.bytes = self
                .bytes
                .checked_sub(obj.data.len())
                .ok_or(Error::TooLarge)?;
            Ok(obj.data)
        };
        let (a, b, c) = (load(base)?, load(left)?, load(right)?);
        let Some(data) = merge_lines::combine(&a, &b, &c, &mut self.cells) else {
            return Ok(None);
        };
        repo.write_object(&Object {
            kind: Kind::Blob,
            data,
        })
        .map(Some)
    }

    fn merge<F: Fs>(
        &mut self,
        repo: &Repository<'_, F>,
        base: &Files,
        left: &Files,
        right: &Files,
        pause: bool,
    ) -> Result<(Files, Conflicts)> {
        self.entries = self
            .entries
            .checked_sub(base.len() + left.len() + right.len())
            .ok_or(Error::TooLarge)?;
        let mut result = Files::new();
        let mut conflicts = Conflicts::new();
        for path in base
            .keys()
            .chain(left.keys())
            .chain(right.keys())
            .collect::<BTreeSet<_>>()
        {
            let (a, b, c) = (
                base.get(path).copied(),
                left.get(path).copied(),
                right.get(path).copied(),
            );
            if let Some(entry) = choose(a, b, c) {
                if let Some(value) = entry {
                    result.insert(path.clone(), value);
                }
                continue;
            }
            let entries = [a, b, c];
            let regular = entries
                .iter()
                .flatten()
                .all(|(mode, _)| matches!(*mode, 0o100644 | 0o100755));
            if regular {
                if let [Some((am, ai)), Some((bm, bi)), Some((cm, ci))] = entries {
                    if let Some(mode) = choose(am, bm, cm) {
                        if let Some(id) = self.combine(repo, ai, bi, ci)? {
                            result.insert(path.clone(), (mode, id));
                            continue;
                        }
                    }
                }
            }
            if !pause || !regular {
                return Err(Error::Conflict(path.clone()));
            }
            conflicts.insert(path.clone(), entries);
        }
        Ok((result, conflicts))
    }
}

struct Replay {
    parent: Oid,
    todo: Vec<Oid>,
    resolved: Option<Files>,
    touched: BTreeSet<String>,
    pause: bool,
}

impl<F: Fs> Repository<'_, F> {
    pub(crate) fn merge_base(&self, left: Oid, right: Oid) -> Result<Oid> {
        Ok(History::read(self, left, right)?.base)
    }

    pub(crate) fn integrate(&self, root: &str, rev: &str, operation: Operation<'_>) -> Result<Oid> {
        self.integrate_with(root, rev, operation, false)
    }

    pub(crate) fn integrate_with(
        &self,
        root: &str,
        rev: &str,
        operation: Operation<'_>,
        pause: bool,
    ) -> Result<Oid> {
        let state = self.snapshot(root)?;
        if !matches!(state.head, Head::Branch(_)) {
            return Err(Error::Unsupported("integration on detached HEAD"));
        }
        let other = self.commit_id(self.resolve(rev)?)?;
        let Some(current) = state.tip else {
            if matches!(operation, Operation::Rebase(_)) {
                return Err(Error::Invalid("unborn branch"));
            }
            return self.transition(
                root,
                &state,
                other,
                self.files_at(other)?,
                Transition::Advance,
            );
        };
        if current == other {
            return Ok(current);
        }
        let history = History::read(self, current, other)?;
        if history.base == other {
            return Ok(current);
        }
        if history.base == current && !matches!(operation, Operation::Merge { no_ff: true, .. }) {
            return self.transition(
                root,
                &state,
                other,
                self.files_at(other)?,
                Transition::Advance,
            );
        }
        match operation {
            Operation::FastForward => Err(Error::Invalid(
                "divergent branches, merge with --author or rebase",
            )),
            Operation::Merge {
                author, message, ..
            } => {
                commit::validate_metadata(author, message)?;
                let (files, conflicts) = Budget::new().merge(
                    self,
                    &self.files_at(history.base)?,
                    &state.files,
                    &self.files_at(other)?,
                    pause,
                )?;
                if !conflicts.is_empty() {
                    let action = Action::Merge {
                        other,
                        message: message.into(),
                    };
                    let pending =
                        Pending::new(&state, author, action, files, conflicts, BTreeSet::new())?;
                    return self.pause_resolution(root, &state, pending);
                }
                self.finish_merge(root, &state, files, other, author, message)
            }
            Operation::Rebase(author) => {
                let replay = Replay {
                    parent: other,
                    todo: history.replay_order(current)?,
                    resolved: None,
                    touched: BTreeSet::new(),
                    pause,
                };
                self.replay(root, &state, author, replay)
            }
        }
    }

    pub(crate) fn resume_history(
        &self,
        root: &str,
        state: &Snapshot,
        pending: Pending,
    ) -> Result<Oid> {
        self.check_resolution_paths(root, &state.files, &pending.files, &pending.touched)?;
        match pending.action {
            Action::Merge { other, message } => {
                if self.object(other)?.kind != Kind::Commit {
                    return Err(Error::Invalid("merge parent"));
                }
                self.finish_merge(root, state, pending.files, other, &pending.author, &message)
            }
            Action::Rebase { parent, todo } => {
                let replay = Replay {
                    parent,
                    todo,
                    resolved: Some(pending.files),
                    touched: pending.touched,
                    pause: true,
                };
                self.replay(root, state, &pending.author, replay)
            }
        }
    }

    fn finish_merge(
        &self,
        root: &str,
        state: &Snapshot,
        files: Files,
        other: Oid,
        author: &str,
        message: &str,
    ) -> Result<Oid> {
        let current = state.tip.ok_or(Error::Invalid("unborn branch"))?;
        let identity = self.identity(author)?;
        let tree = if state.resolution.is_some() {
            self.write_staged_tree(&files, &state.files)?
        } else {
            index::tree_id(&files, |obj| self.write_object(obj))?
        };
        let message = message.trim_end_matches('\n');
        let raw = format!(
            "tree {tree}\nparent {current}\nparent {other}\n\
             author {identity}\ncommitter {identity}\n\n{message}\n"
        );
        let id = self.write_object(&Object {
            kind: Kind::Commit,
            data: raw.into_bytes(),
        })?;
        self.finish_resolution(root, state, id, files)
    }

    fn replay(&self, root: &str, state: &Snapshot, author: &str, replay: Replay) -> Result<Oid> {
        let Replay {
            mut parent,
            todo,
            mut resolved,
            touched,
            pause,
        } = replay;
        commit::validate_metadata(author, "rebase")?;
        let identity = self.identity(author)?;
        let mut budget = Budget::new();
        let mut onto = self.files_at(parent)?;
        let mut original = None;
        let mut walk = WalkBudget::new();
        for (i, &id) in todo.iter().enumerate() {
            let obj = walk.read(self, id)?;
            let parents = walk.parents(self, id, &obj)?;
            let [base] = parents.as_slice() else {
                return Err(Error::Unsupported("rebase of a merge commit"));
            };
            if i != 0 && todo[i - 1] != *base {
                return Err(Error::Invalid("rebase sequence"));
            }
            let (original_author, message) = replay_metadata(&obj.data)?;
            let before = match original.take() {
                Some(files) => files,
                None => self.files_at(*base)?,
            };
            let next = self.files_at(id)?;
            let (merged, checked_tree) = if let Some(files) = resolved.take() {
                let tree = self.write_staged_tree(&files, &onto)?;
                (files, Some(tree))
            } else {
                let (files, conflicts) = budget.merge(self, &before, &onto, &next, pause)?;
                if !conflicts.is_empty() {
                    let action = Action::Rebase {
                        parent,
                        todo: todo[i..].to_vec(),
                    };
                    let pending = Pending::new(state, author, action, files, conflicts, touched)?;
                    return self.pause_resolution(root, state, pending);
                }
                (files, None)
            };
            // Drop patches already present upstream. Preserve intentional
            // empty commits and the author's original name, date and message.
            if merged != onto || before == next {
                let tree = match checked_tree {
                    Some(id) => id,
                    None => index::tree_id(&merged, |obj| self.write_object(obj))?,
                };
                let mut raw = format!("tree {tree}\nparent {parent}\n").into_bytes();
                raw.extend_from_slice(original_author);
                raw.extend_from_slice(format!("\ncommitter {identity}\n\n").as_bytes());
                raw.extend_from_slice(message);
                parent = self.write_object(&Object {
                    kind: Kind::Commit,
                    data: raw,
                })?;
            }
            original = Some(next);
            onto = merged;
        }
        self.finish_resolution(root, state, parent, onto)
    }
}

/// Rewriting a signed commit would invalidate its signature. Accept
/// ordinary single-parent commits and refuse other headers explicitly.
fn replay_metadata(data: &[u8]) -> Result<(&[u8], &[u8])> {
    let mut parts = data.splitn(6, |b| *b == b'\n');
    let [tree, parent, author, committer, blank, message] = core::array::from_fn(|_| parts.next());
    if let (Some(tree), Some(parent), Some(author), Some(committer), Some([]), Some(message)) =
        (tree, parent, author, committer, blank, message)
    {
        if tree.starts_with(b"tree ")
            && parent.starts_with(b"parent ")
            && author.starts_with(b"author ")
            && committer.starts_with(b"committer ")
            && !data.contains(&0)
        {
            return Ok((author, message));
        }
    }
    Err(Error::Unsupported(
        "rebase of signed or nonstandard commits",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_preserves_author_and_message_and_refuses_extra_headers() {
        let ordinary = b"tree x\nparent y\nauthor A <a@b> 100 -0400\ncommitter C <c@d> 120 +0100\n\nfirst\n\nsecond";
        let (author, message) = replay_metadata(ordinary).unwrap();
        assert_eq!(author, b"author A <a@b> 100 -0400");
        assert_eq!(message, b"first\n\nsecond");
        for line in ["gpgsig signature", "encoding ISO-8859-1", "extra header"] {
            let raw=format!("tree x\nparent y\nauthor A <a@b> 1 +0000\ncommitter C <c@d> 1 +0000\n{line}\n\nmsg");
            assert!(replay_metadata(raw.as_bytes()).is_err());
        }
    }
}
