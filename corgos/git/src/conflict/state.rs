//! A single private v2 index contains all paused state. The checksum
//! covers the selected entries, conflict stages and continuation data.
use crate::{
    commit,
    index::{self, Conflicts, Files, MAX_CHECKOUT_ENTRIES, MAX_CHECKOUT_NAMES},
    refs, text,
    worktree::Snapshot,
    Error, Head, Object, Oid, Result,
};
use alloc::{collections::BTreeSet, format, string::String, vec::Vec};

const INVALID: Error = Error::Invalid("Corgit resolution state");
const VERSION: &str = "Corgit 1";
pub(crate) const MAX_REPLAY_COMMITS: usize = 512;

pub(crate) enum Action {
    Merge { other: Oid, message: String },
    Rebase { parent: Oid, todo: Vec<Oid> },
}

impl Action {
    pub(super) fn label(&self) -> &'static str {
        match self {
            Self::Merge { .. } => "merge",
            Self::Rebase { .. } => "rebase",
        }
    }
}

pub(crate) struct Pending {
    pub branch: String,
    pub original: Oid,
    pub author: String,
    pub action: Action,
    pub files: Files,
    pub conflicts: Conflicts,
    pub touched: BTreeSet<String>,
}

impl Pending {
    pub(crate) fn new(
        state: &Snapshot,
        author: &str,
        action: Action,
        files: Files,
        conflicts: Conflicts,
        mut touched: BTreeSet<String>,
    ) -> Result<Self> {
        let Head::Branch(name) = &state.head else {
            return Err(INVALID);
        };
        // Two independently added paths can also collide (a and a/b)
        // outside the set of ordinary file conflicts. Never pause with
        // an index that cannot produce a tree after resolution.
        index::tree_id(&files, Object::id)?;
        touched.extend(conflicts.keys().cloned());
        let pending = Self {
            branch: name.clone(),
            original: state.tip.ok_or(INVALID)?,
            author: author.into(),
            action,
            files,
            conflicts,
            touched,
        };
        pending.validate()?;
        Ok(pending)
    }

    fn validate(&self) -> Result<()> {
        refs::valid(&self.branch)?;
        if self.original.0 == [0; 20] || self.touched.is_empty() {
            return Err(INVALID);
        }
        let message = match &self.action {
            Action::Merge { other, message } if other.0 != [0; 20] => message.as_str(),
            Action::Rebase { parent, todo }
                if parent.0 != [0; 20]
                    && !todo.is_empty()
                    && todo.len() <= MAX_REPLAY_COMMITS
                    && todo.last() == Some(&self.original)
                    && todo.iter().all(|id| id.0 != [0; 20]) =>
            {
                "rebase"
            }
            _ => return Err(INVALID),
        };
        commit::validate_metadata(&self.author, message)?;
        if self.touched.len() > MAX_CHECKOUT_ENTRIES
            || self.touched.iter().map(String::len).sum::<usize>() > MAX_CHECKOUT_NAMES
        {
            return Err(Error::TooLarge);
        }
        for (name, stages) in &self.conflicts {
            if !self.touched.contains(name)
                || self.files.contains_key(name)
                || stages.iter().flatten().count() < 2
                || stages
                    .iter()
                    .flatten()
                    .any(|(m, _)| !matches!(*m, 0o100644 | 0o100755))
            {
                return Err(INVALID);
            }
            // A file/directory collision needs a separate rename policy.
            let prefix = format!("{name}/");
            if self
                .files
                .range(prefix.clone()..)
                .next()
                .is_some_and(|(p, _)| p.starts_with(&prefix))
                || crate::tree::new_parents(name, "")
                    .any(|p| self.files.contains_key(p) || self.conflicts.contains_key(p))
            {
                return Err(Error::Unsupported("file/directory conflict"));
            }
        }
        Ok(())
    }

    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let (target, todo, message) = match &self.action {
            Action::Merge { other, message } => (*other, &[][..], message.as_str()),
            Action::Rebase { parent, todo } => (*parent, todo.as_slice(), ""),
        };
        let mut metadata = format!(
            "{VERSION}\n{}\n{}\n{}\n{}\n{target}\n{}\n{}\n",
            self.action.label(),
            self.branch,
            self.original,
            self.author,
            todo.len(),
            self.touched.len()
        );
        for id in todo {
            metadata.push_str(&format!("{id}\n"));
        }
        for name in &self.touched {
            metadata.push_str(name);
            metadata.push('\n');
        }
        metadata.push_str(message);
        index::encode_conflicts(&self.files, &self.conflicts, metadata.as_bytes())
    }

    pub(super) fn decode(raw: &[u8]) -> Result<Self> {
        let (files, conflicts, data) = index::decode_conflicts(raw)?;
        let mut rest = text(data)?;
        let mut line = || {
            let (value, tail) = rest.split_once('\n').ok_or(INVALID)?;
            rest = tail;
            Ok::<_, Error>(value)
        };
        if line()? != VERSION {
            return Err(INVALID);
        }
        let command = line()?;
        let branch = String::from(line()?);
        let original = line()?.parse()?;
        let author = String::from(line()?);
        let target = line()?.parse()?;
        let n = line()?.parse::<usize>().map_err(|_| INVALID)?;
        let m = line()?.parse::<usize>().map_err(|_| INVALID)?;
        if n > MAX_REPLAY_COMMITS || m > MAX_CHECKOUT_ENTRIES {
            return Err(Error::TooLarge);
        }
        let mut todo = Vec::new();
        for _ in 0..n {
            todo.push(line()?.parse()?);
        }
        let mut touched = BTreeSet::new();
        for _ in 0..m {
            let path = line()?;
            index::valid_path(path)?;
            if !touched.insert(String::from(path)) {
                return Err(INVALID);
            }
        }
        let action = match command {
            "merge" if todo.is_empty() => Action::Merge {
                other: target,
                message: rest.into(),
            },
            "rebase" if rest.is_empty() => Action::Rebase {
                parent: target,
                todo,
            },
            _ => return Err(INVALID),
        };
        let pending = Self {
            branch,
            original,
            author,
            action,
            files,
            conflicts,
            touched,
        };
        pending.validate()?;
        Ok(pending)
    }
}
