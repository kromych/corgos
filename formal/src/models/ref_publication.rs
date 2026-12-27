//! Two Git writers race to create or replace the same reference. Each
//! discovered its expected tip before starting the transfer. Neither
//! can rely on that observation until it holds the lock. The VFS serves
//! other requests between RPCs but not while publishing or undoing the
//! staged blocks of one rename. A reader can hold the previous inode.
//! Assumes a recoverable I/O failure, not a reset or failed rollback.

use crate::model_checker::FormalModel;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Writer {
    Start,
    Writing,
    Flushed,
    Checked,
    Failed,
    Published,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Tip {
    Missing,
    Original,
    Stale,
    Published(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct State {
    initial: Tip,
    expected: [Tip; 2],
    writers: [Writer; 2],
    lock: Option<usize>,
    reference: Tip,
    reader: Option<Tip>,
    closed: bool,
}

pub struct RefPublication;

impl FormalModel for RefPublication {
    type State = State;
    fn name(&self) -> &'static str {
        "exclusive lock, complete reference and stable open reader"
    }

    fn initial_states(&self) -> Vec<State> {
        // Check two fresh leases, a stale lease, and a racing create
        // versus an update. A stale tip is never a published value.
        let mut states = Vec::new();
        for initial in [Tip::Missing, Tip::Original] {
            for left in [Tip::Missing, Tip::Original, Tip::Stale] {
                for right in [Tip::Missing, Tip::Original, Tip::Stale] {
                    states.push(State {
                        initial,
                        expected: [left, right],
                        writers: [Writer::Start; 2],
                        lock: None,
                        reference: initial,
                        reader: None,
                        closed: false,
                    });
                }
            }
        }
        states
    }

    fn next_states(&self, s: &State) -> Vec<(&'static str, State)> {
        use Writer::*;
        let mut next = Vec::new();
        for (id, phase) in s.writers.into_iter().enumerate() {
            let mut n = *s;
            match phase {
                Start if s.lock.is_none() => {
                    n.lock = Some(id);
                    n.writers[id] = Writing;
                    next.push(("create exclusive lock", n));
                }
                Start => {
                    n.writers[id] = Failed;
                    next.push(("occupied lock left untouched", n));
                }
                Writing | Flushed | Checked => {
                    n.lock = None;
                    n.writers[id] = Failed;
                    next.push(("write, validation or rename failed, remove own lock", n));
                    let mut n = *s;
                    match phase {
                        Writing => {
                            n.writers[id] = Flushed;
                            next.push(("complete and flush contents", n));
                        }
                        Flushed if s.reference == s.expected[id] => {
                            n.writers[id] = Checked;
                            next.push(("expected tip matches under lock", n));
                        }
                        Checked => {
                            n.reference = Tip::Published(id);
                            n.writers[id] = Published;
                            n.lock = None;
                            next.push(("rename lock into place", n));
                        }
                        _ => {}
                    }
                }
                Failed | Published => {}
            }
        }
        if !s.closed {
            let mut n = *s;
            if s.reader.is_none() {
                n.reader = Some(s.reference);
                next.push(("open reference", n));
            } else {
                n.closed = true;
                next.push(("finish read", n));
            }
        }
        next
    }

    fn check_invariants(&self, s: &State) -> Result<(), String> {
        for (id, phase) in s.writers.iter().enumerate() {
            let owns = matches!(phase, Writer::Writing | Writer::Flushed | Writer::Checked);
            if owns != (s.lock == Some(id)) {
                return Err("writer lost or stole the lock".into());
            }
            if (*phase == Writer::Published) != (s.reference == Tip::Published(id)) {
                return Err("partial, lost or overwritten reference".into());
            }
        }
        if let Tip::Published(id) = s.reference {
            if s.expected[id] != s.initial {
                return Err("stale lease changed the reference".into());
            }
        } else if s.reference != s.initial {
            return Err("failed writer damaged original tip".into());
        }
        if let Some(tip) = s.reader {
            if tip != s.initial && tip != s.reference {
                return Err("reader saw uncommitted contents".into());
            }
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &State) -> bool {
        s.closed
            && s.writers
                .iter()
                .all(|p| matches!(p, Writer::Failed | Writer::Published))
    }
}

#[test]
fn competing_writers_must_match_the_tip_under_lock() {
    let stats = crate::model_checker::check_progress(&RefPublication, 8192).unwrap();
    println!("{stats:?}");
    // The safety check would also accept a protocol that rejects every
    // write. Check that each matching lease has a successful execution.
    for start in RefPublication.initial_states() {
        let mut pending = vec![start];
        let mut visited = std::collections::HashSet::new();
        let mut can_publish = [false; 2];
        while let Some(state) = pending.pop() {
            if !visited.insert(state) {
                continue;
            }
            if let Tip::Published(id) = state.reference {
                can_publish[id] = true;
            }
            for (_, next) in RefPublication.next_states(&state) {
                pending.push(next);
            }
        }
        assert_eq!(can_publish, start.expected.map(|tip| tip == start.initial));
    }
}

/// An attached, non-bare commit through publish_index, update_ref and
/// record_move. Each successful create includes its flush. The branch
/// lock excludes other ref writers while the two logs are installed or
/// restored. Either log lock can already belong to someone else. As in
/// the single-ref model, cleanup and rollback I/O must succeed.
pub struct CommitPublication;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum CommitStep {
    PrepareIndex,
    LockHead,
    LockBranch,
    LockLog(usize),
    InstallLog(usize),
    RenameBranch,
    Unwind(usize),
    RenameIndex,
    Rejected,
    IndexPending(Tip),
    Complete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum LogLock {
    Free,
    Other,
    Ours,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct CommitState {
    step: CommitStep,
    // The tip identifies the transaction that prepared these index bytes.
    // The index can still contain unrelated staged changes.
    index_lock: Option<Tip>,
    head_lock: bool,
    branch_lock: bool,
    branch: Tip,
    index: Tip,
    // Slot zero is the branch log, slot one is logs/HEAD. The initial
    // contents distinguish restoring a file from unlinking a new one.
    before: [Tip; 2],
    logs: [Tip; 2],
    occupied: [bool; 2],
    log_locks: [LogLock; 2],
}

const NEW: Tip = Tip::Published(0);

impl FormalModel for CommitPublication {
    type State = CommitState;

    fn name(&self) -> &'static str {
        "attached commit with two reflogs and recoverable pending index"
    }

    fn initial_states(&self) -> Vec<CommitState> {
        let mut states = Vec::new();
        for originals in 0..4 {
            let before = [1, 2].map(|bit| {
                if originals & bit == 0 {
                    Tip::Missing
                } else {
                    Tip::Original
                }
            });
            for locks in 0..4 {
                let occupied = [1, 2].map(|bit| locks & bit != 0);
                states.push(CommitState {
                    step: CommitStep::PrepareIndex,
                    index_lock: None,
                    head_lock: false,
                    branch_lock: false,
                    branch: Tip::Original,
                    index: Tip::Original,
                    before,
                    logs: before,
                    occupied,
                    log_locks: occupied
                        .map(|busy| if busy { LogLock::Other } else { LogLock::Free }),
                });
            }
        }
        states
    }

    fn next_states(&self, s: &CommitState) -> Vec<(&'static str, CommitState)> {
        use CommitStep::*;
        let mut next = Vec::new();
        let mut add = |action, state: CommitState, step| {
            next.push((action, CommitState { step, ..state }));
        };
        let mut n = *s;
        match s.step {
            PrepareIndex => {
                add("index lock or write failed", n, Rejected);
                n.index_lock = Some(NEW);
                add("prepare complete index.lock", n, LockHead);
            }
            LockHead => {
                add("HEAD lock unavailable", n, Unwind(0));
                n.head_lock = true;
                add("hold HEAD.lock", n, LockBranch);
            }
            LockBranch => {
                add("snapshot changed or ref lock unavailable", n, Unwind(0));
                n.branch_lock = true;
                add("prepare ref lock after snapshot check", n, LockLog(0));
            }
            LockLog(i) => {
                add("validation or log creation failed", n, Unwind(i));
                if n.log_locks[i] == LogLock::Free {
                    n.log_locks[i] = LogLock::Ours;
                    add("prepare exclusive log replacement", n, InstallLog(i));
                }
            }
            InstallLog(i) => {
                n.log_locks[i] = LogLock::Free;
                add("log check or rename failed, remove own lock", n, Unwind(i));
                n.logs[i] = NEW;
                add(
                    "install a complete log",
                    n,
                    if i == 0 { LockLog(1) } else { RenameBranch },
                );
            }
            RenameBranch => {
                add("branch rename failed", n, Unwind(2));
                n.branch_lock = false;
                n.branch = NEW;
                add("commit the branch tip", n, RenameIndex);
            }
            Unwind(0) => {
                n.branch_lock = false;
                n.index_lock = None;
                n.head_lock = false;
                add("discard prepared files and release HEAD", n, Rejected);
            }
            Unwind(count) => {
                let i = count - 1;
                if n.log_locks[i] == LogLock::Free {
                    n.logs[i] = n.before[i];
                    add("restore or unlink a log in reverse order", n, Unwind(i));
                }
            }
            RenameIndex => {
                n.head_lock = false;
                add(
                    "index rename failed, keep prepared index",
                    n,
                    IndexPending(NEW),
                );
                n.index = n.index_lock.take().expect("prepared index");
                add("publish index and release HEAD", n, Complete);
            }
            Rejected | IndexPending(_) | Complete => {}
        }
        next
    }

    fn check_invariants(&self, s: &CommitState) -> Result<(), String> {
        use CommitStep::*;
        for (i, &lock) in s.log_locks.iter().enumerate() {
            if (lock == LogLock::Other) != s.occupied[i]
                || (lock == LogLock::Ours) != (s.step == InstallLog(i))
            {
                return Err("lost, stolen or leaked log lock".into());
            }
        }
        // Logs are a prefix during publication, then shrink in reverse
        // order on failure. Never erase a preexisting log when unwinding.
        let installed = match s.step {
            LockLog(i) | InstallLog(i) | Unwind(i) => i,
            RenameBranch | RenameIndex | IndexPending(_) | Complete => 2,
            _ => 0,
        };
        for i in 0..2 {
            let expected = if i < installed { NEW } else { s.before[i] };
            if s.logs[i] != expected {
                return Err("wrong log order or incorrect rollback contents".into());
            }
        }
        if s.branch == NEW {
            if s.branch_lock || !matches!(s.step, RenameIndex | IndexPending(_) | Complete) {
                return Err("committed branch lost its logs or entered rollback".into());
            }
        } else if s.logs != s.before && !(s.head_lock && s.branch_lock && s.index_lock == Some(NEW))
        {
            return Err("uncommitted log changes escaped their locks".into());
        }
        if s.step != Complete && s.index != Tip::Original {
            return Err("index changed before successful publication".into());
        }
        if s.head_lock && s.index_lock != Some(NEW) {
            return Err("HEAD held without the complete recovery index".into());
        }
        if self.is_valid_terminal(s) && (s.head_lock || s.branch_lock) {
            return Err("leaked HEAD or branch lock".into());
        }
        let valid = match s.step {
            Rejected => s.branch == Tip::Original && s.logs == s.before && s.index_lock.is_none(),
            Complete => s.branch == NEW && s.index == NEW && s.index_lock.is_none(),
            IndexPending(id) => {
                s.branch == NEW
                    && id == s.branch
                    && s.index == Tip::Original
                    && s.index_lock == Some(id)
            }
            RenameIndex => {
                s.branch == NEW
                    && s.head_lock
                    && s.index == Tip::Original
                    && s.index_lock == Some(NEW)
            }
            _ => true,
        };
        if !valid {
            return Err("commit outcome disagrees with visible files or recovery index".into());
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &CommitState) -> bool {
        use CommitStep::*;
        matches!(s.step, Rejected | IndexPending(_) | Complete)
    }
}

#[test]
fn commit_rolls_back_only_before_the_branch_rename() {
    use CommitStep::*;
    let model = CommitPublication;
    let stats = crate::model_checker::check_progress(&model, 1024).unwrap();
    println!("{stats:?}");
    for start in model.initial_states() {
        let mut pending = vec![start];
        let mut reached = std::collections::HashSet::new();
        while let Some(state) = pending.pop() {
            if reached.insert(state.step) {
                pending.extend(model.next_states(&state).into_iter().map(|(_, n)| n));
            }
        }
        // An occupied HEAD log can force rollback of the branch log.
        // With both locks free, exercise failure on each side of commit.
        let free = start.occupied == [false; 2];
        assert!(reached.contains(&Rejected));
        assert_eq!(reached.contains(&Unwind(1)), !start.occupied[0]);
        assert_eq!(reached.contains(&Unwind(2)), free);
        assert_eq!(reached.contains(&IndexPending(NEW)), free);
        assert_eq!(reached.contains(&Complete), free);
    }
}
