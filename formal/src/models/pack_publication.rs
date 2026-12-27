//! Two Corgit receivers target the same pack hash. The incoming name is
//! shared across transfers. Each successful rename releases its old name
//! immediately, before the publisher can clean up. The pack index is the
//! visibility boundary for readers.
//!
//! Model the exclusive creates and atomic renames in network/fetch/incoming
//! and pack/stream::install. A recoverable error runs cleanup, whose unlinks
//! are assumed to succeed. One writer can also stop between filesystem calls,
//! leaving its files in place. This does not model power loss, reclamation of
//! stale locks or the verification of pack contents.

use crate::model_checker::FormalModel;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum File {
    Partial(usize),
    Ready(usize),
}

impl File {
    fn owner(self) -> usize {
        match self {
            Self::Partial(i) | Self::Ready(i) => i,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Outcome {
    Rejected,
    RolledBack,
    Published,
    Reused,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Step {
    Start,
    Receive,
    LockIndex,
    WriteIndex,
    RenamePack,
    RenameIndex,
    RemovePack,
    CleanIndex(Outcome),
    CleanTemp(Outcome),
    Done(Outcome),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct State {
    steps: [Step; 2],
    stopped: Option<usize>,
    // Local ownership flags are independent of the directory entries.
    // An unlink acts on a name, even if a competitor just reclaimed it.
    own_temp: [bool; 2],
    own_index: [bool; 2],
    temp: Option<File>,
    lock: Option<File>,
    pack: Option<File>,
    index: Option<File>,
}

pub struct PackPublication;

impl FormalModel for PackPublication {
    type State = State;

    fn name(&self) -> &'static str {
        "verified Git pack, atomic index visibility and ownership after rename"
    }

    fn initial_states(&self) -> Vec<State> {
        vec![State {
            steps: [Step::Start; 2],
            stopped: None,
            own_temp: [false; 2],
            own_index: [false; 2],
            temp: None,
            lock: None,
            pack: None,
            index: None,
        }]
    }

    fn next_states(&self, s: &State) -> Vec<(&'static str, State)> {
        use Outcome::*;
        use Step::*;
        let mut next = Vec::new();
        for (i, step) in s.steps.into_iter().enumerate() {
            if s.stopped == Some(i) || matches!(step, Done(_)) {
                continue;
            }
            if s.stopped.is_none() && step != Start {
                next.push((
                    "writer stops without cleanup",
                    State {
                        stopped: Some(i),
                        ..*s
                    },
                ));
            }
            let mut add = |action, mut n: State, step| {
                n.steps[i] = step;
                next.push((action, n));
            };
            let mut n = *s;
            match step {
                Start if s.temp.is_none() => {
                    n.temp = Some(File::Partial(i));
                    n.own_temp[i] = true;
                    add("exclusive incoming create", n, Receive);
                }
                Start => add("incoming name occupied", n, Done(Rejected)),
                Receive => {
                    add(
                        "transfer, flush or validation failed",
                        n,
                        CleanTemp(Rejected),
                    );
                    n.temp = Some(File::Ready(i));
                    add("flush and verify full pack", n, LockIndex);
                }
                LockIndex if s.lock.is_none() => {
                    n.lock = Some(File::Partial(i));
                    n.own_index[i] = true;
                    add("exclusive index lock create", n, WriteIndex);
                }
                LockIndex => add("index lock occupied", n, CleanTemp(Rejected)),
                WriteIndex => {
                    add("index write failed", n, CleanIndex(Rejected));
                    n.lock = Some(File::Ready(i));
                    add("flush complete index", n, RenamePack);
                }
                RenamePack => {
                    add(
                        "pair check, capacity or rename failed",
                        n,
                        CleanIndex(Rejected),
                    );
                    if s.pack.is_none() && s.index.is_none() {
                        n.pack = n.temp.take();
                        n.own_temp[i] = false;
                        add("rename incoming pack", n, RenameIndex);
                    } else if s.pack.is_some() && s.index.is_some() {
                        add("existing pair byte-identical", n, CleanIndex(Reused));
                    }
                }
                RenameIndex => {
                    add("index rename failed", n, RemovePack);
                    n.index = n.lock.take();
                    n.own_index[i] = false;
                    add("publish index", n, CleanIndex(Published));
                }
                RemovePack => {
                    n.pack = None;
                    add(
                        "undo unpublished pack under index lock",
                        n,
                        CleanIndex(RolledBack),
                    );
                }
                CleanIndex(outcome) => {
                    if n.own_index[i] {
                        n.lock = None;
                        n.own_index[i] = false;
                    }
                    add("release owned index lock", n, CleanTemp(outcome));
                }
                CleanTemp(outcome) => {
                    if n.own_temp[i] {
                        n.temp = None;
                        n.own_temp[i] = false;
                    }
                    add("remove owned incoming file", n, Done(outcome));
                }
                Done(_) => unreachable!(),
            }
        }
        next
    }

    fn check_invariants(&self, s: &State) -> Result<(), String> {
        use Outcome::*;
        use Step::*;
        if let Some(index) = s.index {
            if !matches!(index, File::Ready(_)) || s.pack != Some(index) {
                return Err("visible index without its complete, matching pack".into());
            }
        } else if let Some(pack) = s.pack {
            let i = pack.owner();
            if !matches!(s.steps[i], RenameIndex | RemovePack)
                || pack != File::Ready(i)
                || s.lock != Some(File::Ready(i))
            {
                return Err("incomplete or unlocked pack awaiting publication".into());
            }
        }
        for (i, step) in s.steps.into_iter().enumerate() {
            if s.own_temp[i] != (s.temp.map(File::owner) == Some(i))
                || s.own_index[i] != (s.lock.map(File::owner) == Some(i))
            {
                return Err("lost or stolen staging name".into());
            }
            if matches!(step, Done(_)) && (s.own_temp[i] || s.own_index[i]) {
                return Err("finished writer leaked a staging name".into());
            }
            if let CleanIndex(result) | CleanTemp(result) | Done(result) = step {
                if (result == Published) != (s.index == Some(File::Ready(i)))
                    || (result == Reused && s.index.is_none())
                {
                    return Err("reported outcome disagrees with the published pair".into());
                }
            }
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &State) -> bool {
        s.steps
            .iter()
            .enumerate()
            .all(|(i, step)| s.stopped == Some(i) || matches!(step, Step::Done(_)))
    }
}

#[test]
fn publication_and_rollback_preserve_reclaimed_names() {
    use Outcome::*;
    use Step::*;
    let model = PackPublication;
    let stats = crate::model_checker::check_progress(&model, 4096).unwrap();
    println!("{stats:?}");
    // Require actual racing paths, including the window in which the first
    // receiver would have unlinked the second one's incoming file.
    let mut pending = model.initial_states();
    let mut visited = std::collections::HashSet::new();
    while let Some(s) = pending.pop() {
        if visited.insert(s) {
            pending.extend(model.next_states(&s).into_iter().map(|(_, n)| n));
        }
    }
    let reached = |steps| {
        visited
            .iter()
            .any(|s| s.stopped.is_none() && s.steps == steps)
    };
    assert!(reached([CleanTemp(RolledBack), WriteIndex]));
    assert!(reached([CleanIndex(Published), WriteIndex]));
    assert!(reached([Done(RolledBack), Done(Published)]));
    assert!(reached([Done(Published), Done(Reused)]));
    for step in [RenamePack, RenameIndex] {
        assert!(visited.iter().any(|s| {
            s.stopped == Some(0) && s.steps == [step, Done(Rejected)] && s.index.is_none()
        }));
    }
}
