//! One native fork and one inherited descriptor. Each server action is
//! atomic. The child cannot enter user code until ForkReady succeeds.
//! As in posixd, a fault before registration waits for the parent's bind
//! or cleanup. Assume successful ForkBind, ForkAbort and Exit when the
//! sender survives. No timeout, PID reuse or kernel reclamation is modeled.
use crate::model_checker::FormalModel;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Parent { Reply, Spawn, Bind, Returned, Dead }
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Child { Absent, Ready, Running, Exiting, Faulted }
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Record { Pending, Bound, Zombie, Removed }

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct State {
    parent: Parent,
    child: Child,
    record: Record,
    refs: u8,
}

impl State {
    fn abort(mut self) -> Self {
        if self.record == Record::Pending {
            self.record = Record::Removed;
            self.refs -= 1;
            if self.child == Child::Faulted {
                self.child = Child::Absent;
            }
        }
        self
    }

    fn finish(mut self) -> Self {
        self.child = Child::Absent;
        if matches!(self.record, Record::Bound | Record::Pending) {
            self.refs -= 1;
            self.record = if self.parent == Parent::Dead { Record::Removed } else { Record::Zombie };
        }
        self
    }
}

pub struct Fork {
    allow_parent_exit: bool,
}

impl FormalModel for Fork {
    type State = State;

    fn name(&self) -> &'static str {
        "native fork reservation and inherited descriptor"
    }

    fn initial_states(&self) -> Vec<State> {
        // Fork duplicated the parent's FD before attempting the endpoint reply.
        vec![State { parent: Parent::Reply, child: Child::Absent, record: Record::Pending, refs: 2 }]
    }

    fn next_states(&self, s: &State) -> Vec<(&'static str, State)> {
        use Child::*;
        use Parent::*;
        use Record::*;
        let mut next = Vec::new();
        let returned = State { parent: Returned, ..*s };
        match s.parent {
            Reply => {
                next.push(("endpoint reply failed", returned.abort()));
                next.push(("delivered endpoint", State { parent: Spawn, ..*s }));
            }
            Spawn => {
                next.push(("clone failed, ForkAbort", returned.abort()));
                next.push(("clone succeeded", State { parent: Bind, child: Ready, ..*s }));
            }
            Bind => {
                let mut bound = returned;
                // Late parent bind cannot replace a confirmed child or resurrect a zombie.
                if bound.record == Pending {
                    bound.record = Bound;
                    if bound.child == Faulted {
                        bound = bound.finish();
                    }
                }
                next.push(("ForkBind", bound));
            }
            Returned if s.record == Zombie => next.push(("waitpid", State { record: Removed, ..*s })),
            _ => {}
        }

        if self.allow_parent_exit && s.parent != Dead {
            let mut dead = s.abort();
            dead.parent = Dead;
            dead.refs -= 1;
            if dead.record == Zombie {
                dead.record = Removed;
            }
            next.push(("parent killed or exits", dead));
        }

        match s.child {
            Ready if s.record == Removed => next.push(("late ForkReady gets ESRCH", s.finish())),
            Ready => {
                let confirmed = State { child: Running, record: Bound, ..*s };
                next.push(("ForkReady", confirmed));
                next.push(("ready rejected, call exit", State { child: Exiting, ..*s }));
                next.push(("ready reply lost, call exit", State { child: Exiting, ..confirmed }));
                if s.record == Pending {
                    next.push(("defer child fault", State { child: Faulted, ..*s }));
                } else {
                    next.push(("fault after parent bind", s.finish()));
                }
            }
            Running | Exiting => next.push(("exit or process fault", s.finish())),
            _ => {}
        }
        next
    }

    fn check_invariants(&self, s: &State) -> Result<(), String> {
        let live = matches!(s.record, Record::Bound | Record::Pending);
        if s.refs != u8::from(s.parent != Parent::Dead) + u8::from(live) {
            return Err("unbalanced descriptor references".into());
        }
        if s.child == Child::Running && s.record != Record::Bound {
            return Err("unregistered child can use inherited descriptors".into());
        }
        if s.record == Record::Pending && matches!(s.parent, Parent::Returned | Parent::Dead) {
            return Err("abandoned reservation".into());
        }
        if s.record == Record::Bound && matches!(s.child, Child::Absent | Child::Faulted) {
            return Err("bound a dead child or missed a deferred fault".into());
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &State) -> bool {
        s.record == Record::Removed && s.child == Child::Absent
            && matches!((s.parent, s.refs), (Parent::Returned, 1) | (Parent::Dead, 0))
    }
}

#[test]
fn formal_fork_reservations_can_always_drain() {
    // Check separately so killing the parent cannot mask a stuck waitpid.
    for (allow_parent_exit, min_states) in [(false, 13), (true, 19)] {
        let stats = crate::model_checker::check_progress(&Fork { allow_parent_exit }, 64).unwrap();
        println!("allow_parent_exit={allow_parent_exit} {stats:?}");
        assert!(stats.states_explored >= min_states);
    }
}
