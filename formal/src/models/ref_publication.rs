//! Two Git writers race to create the same reference. The VFS serves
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
pub struct State {
    writers: [Writer; 2],
    lock: Option<usize>,
    reference: Option<usize>,
    // None before open. Some(None) records a missing name.
    reader: Option<Option<usize>>,
    closed: bool,
}

pub struct RefPublication;

impl FormalModel for RefPublication {
    type State = State;
    fn name(&self) -> &'static str {
        "exclusive lock, complete reference and stable open reader"
    }

    fn initial_states(&self) -> Vec<State> {
        vec![State {
            writers: [Writer::Start; 2],
            lock: None,
            reference: None,
            reader: None,
            closed: false,
        }]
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
                        Flushed if s.reference.is_none() => {
                            n.writers[id] = Checked;
                            next.push(("destination absent under lock", n));
                        }
                        Checked => {
                            n.reference = Some(id);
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
            if (*phase == Writer::Published) != (s.reference == Some(id)) {
                return Err("partial, lost or overwritten reference".into());
            }
        }
        if let Some(Some(id)) = s.reader {
            if s.writers[id] != Writer::Published {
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
fn competing_creators_cannot_replace_a_published_ref() {
    let stats = crate::model_checker::check_progress(&RefPublication, 512).unwrap();
    assert!(stats.states_explored > 50);
}
