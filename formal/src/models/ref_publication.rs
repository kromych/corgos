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
