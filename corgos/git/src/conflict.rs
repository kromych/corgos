//! Opt-in conflict resolution. The public index, working files and refs
//! are unchanged during a pause. Selection and replay progress live in a
//! private alternate index. Abort only removes that file.
mod commands;
mod state;

use super::{
    index::{Files, MAX_INDEX},
    join,
    worktree::{Snapshot, Transition},
    Error, Fs, Head, Object, Oid, Repository, Result,
};
use alloc::format;
pub(crate) use state::{Action, Pending, MAX_REPLAY_COMMITS};

const INDEX: &str = "CORGIT_RESOLVE";
const STALE: Error = Error::Invalid("resolution changed during operation");

impl<F: Fs> Repository<'_, F> {
    pub(crate) fn resolving(&self) -> Result<bool> {
        Ok(self.fs.kind(&join(&self.dir, INDEX))?.is_some())
    }

    /// Snapshots carry a digest of the exact private index. Recheck under
    /// the publication lock to avoid losing a competing resolution.
    pub(crate) fn check_resolution(&self, expected: Option<Oid>) -> Result<()> {
        if let Some(id) = expected {
            let raw = self.read(INDEX, MAX_INDEX)?;
            if Oid(corgos_sha1::sha1(&raw)) != id {
                return Err(STALE);
            }
        } else if self.resolving()? {
            return Err(Error::Unsupported(
                "resolution in progress (run corgit status)",
            ));
        }
        Ok(())
    }

    fn load_resolution(&self) -> Result<(Pending, Oid)> {
        let raw = self
            .optional(INDEX, MAX_INDEX)?
            .ok_or(Error::Invalid("no resolution in progress"))?;
        Ok((Pending::decode(&raw)?, Oid(corgos_sha1::sha1(&raw))))
    }

    fn resolution_snapshot(
        &self,
        root: &str,
        pending: &Pending,
        expected: Oid,
    ) -> Result<Snapshot> {
        let state = self.snapshot_with(root, Some(expected), Object::id)?;
        if !matches!(&state.head, Head::Branch(name) if name == &pending.branch)
            || state.tip != Some(pending.original)
        {
            return Err(Error::Invalid("branch changed during resolution"));
        }
        Ok(state)
    }

    fn save_resolution(&self, state: &Snapshot, pending: &Pending) -> Result<()> {
        let raw = pending.encode()?;
        self.locked("index", || {
            self.locked("HEAD", || {
                self.publish_if(INDEX, &raw, |_| self.recheck(state))
            })
        })
    }

    pub(crate) fn pause_resolution(
        &self,
        root: &str,
        state: &Snapshot,
        pending: Pending,
    ) -> Result<Oid> {
        let path = pending
            .conflicts
            .keys()
            .next()
            .ok_or(Error::Invalid("empty set of conflicts"))?;
        self.check_resolution_paths(root, &state.files, &pending.files, &pending.touched)?;
        self.save_resolution(state, &pending)?;
        Err(Error::Conflict(format!(
            "{path} ({} paused, run corgit status)",
            pending.action.label()
        )))
    }

    pub(crate) fn finish_resolution(
        &self,
        root: &str,
        state: &Snapshot,
        id: Oid,
        files: Files,
    ) -> Result<Oid> {
        let apply = || self.transition(root, state, id, files, Transition::Advance);
        if state.resolution.is_none() {
            return apply();
        }
        self.locked(INDEX, || {
            self.check_resolution(state.resolution)?;
            let id = apply()?;
            // A failed cleanup after publication must never invite the
            // caller to replay a second time. Abort is always private.
            self.fs.remove_file(&join(&self.dir, INDEX)).map_err(|_| {
                Error::Invalid("cleanup after successful update (use --abort for private state)")
            })?;
            Ok(id)
        })
    }

    pub(crate) fn finish_operation(
        &self,
        root: &str,
        command: &str,
        abort: bool,
    ) -> Result<Option<Oid>> {
        let (pending, expected) = self.load_resolution()?;
        if pending.action.label() != command || self.dir != join(root, ".git") {
            return Err(Error::Invalid("resolution operation"));
        }
        if abort {
            self.locked(INDEX, || {
                self.check_resolution(Some(expected))?;
                self.fs.remove_file(&join(&self.dir, INDEX))
            })?;
            return Ok(None);
        }
        if let Some(path) = pending.conflicts.keys().next() {
            return Err(Error::Conflict(format!(
                "{path} (run corgit resolve before continuing)"
            )));
        }
        let state = self.resolution_snapshot(root, &pending, expected)?;
        self.resume_history(root, &state, pending).map(Some)
    }
}
