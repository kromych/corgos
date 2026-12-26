//! One named session, two reusable pairs of pipes, two competing clients,
//! three denied identities and one shell between fork and exec. One unit of
//! refcount represents a read FD and a write FD on opposite pipes. The
//! posixd handoff is atomic, but detach may overlap a new attachment before
//! tmuxd closes the outgoing descriptors.

use crate::model_checker::FormalModel;
use corgos_abi::{perm::Credentials, posix::same_tmux_owner};

const OWNER: Credentials = Credentials::user(1000, 1000);
const CLIENTS: [(Credentials, u32); 5] = [
    (OWNER, 1),
    (OWNER, 1),
    (OWNER, 2),
    (Credentials::user(1001, 1001), 1),
    (Credentials { euid: 0, ..OWNER }, 1),
];

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct State {
    active: Option<usize>,
    pending: bool,
    closing: Option<usize>,
    clients: [Option<usize>; CLIENTS.len()],
    inherited: [u8; 2],
    refs: [u8; 2],
    exited: bool,
    reaped: bool,
}

impl State {
    fn release_shell(&mut self) {
        for i in 0..2 {
            self.refs[i] -= self.inherited[i];
        }
        self.inherited = [0; 2];
    }

    fn close_old(&mut self) {
        if let Some(i) = self.closing.take() {
            self.refs[i] -= 1;
        }
    }
}

pub struct Tmux {
    keep_alive: bool,
}

impl FormalModel for Tmux {
    type State = State;

    fn name(&self) -> &'static str {
        "tmux handoff, cancellation and reaping"
    }

    fn initial_states(&self) -> Vec<State> {
        vec![State::default()]
    }

    fn next_states(&self, s: &State) -> Vec<(&'static str, State)> {
        let mut next = Vec::new();
        for (id, &(creds, jail)) in CLIENTS.iter().enumerate() {
            if let Some(i) = s.clients[id] {
                let mut n = *s;
                n.clients[id] = None;
                n.refs[i] -= 1;
                next.push(("cancel before hello or drop after detach", n));
            } else if s.pending && same_tmux_owner(OWNER, 1, creds, jail) {
                next.push(("client FD table full, leave pending ends intact", *s));
                let mut n = *s;
                n.clients[id] = n.active;
                n.pending = false; // Move the handles without incrementing refs.
                next.push(("attach", n));
            }
        }
        if s.exited {
            if !s.reaped {
                next.push(("reap orphan daemon", State { reaped: true, ..*s }));
            }
            return next;
        }
        if s.inherited != [0; 2] {
            let mut n = *s;
            n.release_shell();
            next.push(("close-on-exec or shell launch failure", n));
        } else if let Some(i) = s.active {
            if s.closing.is_none() {
                let mut n = *s;
                n.inherited[i] = 1 + u8::from(s.pending);
                n.refs[i] += n.inherited[i];
                next.push(("fork shell", n));
            }
        }
        if s.closing.is_some() {
            let mut n = *s;
            n.close_old();
            next.push(("close previous server endpoints", n));
        } else if !s.pending {
            let mut n = *s;
            n.closing = n.active.take();
            next.push(("pipe quota exhausted, retry later", n));
            if let Some(i) = s.refs.iter().position(|&r| r == 0) {
                n.refs[i] = 2;
                n.active = Some(i);
                n.pending = true;
                next.push(("publish fresh pipes", n));
            }
        }

        if self.keep_alive {
            return next;
        }
        let mut n = *s;
        n.exited = true;
        n.release_shell();
        n.close_old();
        if let Some(i) = n.active.take() {
            n.refs[i] -= 1 + u8::from(n.pending);
            n.pending = false;
        }
        next.push(("kill session or last shell exits", n));
        next
    }

    fn check_invariants(&self, s: &State) -> Result<(), String> {
        if s.clients[2..].iter().any(Option::is_some) {
            return Err("client crossed a user or jail boundary".into());
        }
        if s.pending && s.active.is_none() {
            return Err("advertised a missing pair".into());
        }
        if s.exited && (s.active.is_some() || s.closing.is_some() || s.inherited != [0; 2]) {
            return Err("exited daemon or shell retained a descriptor".into());
        }
        for i in 0..2 {
            let peers = s.clients.iter().filter(|&&c| c == Some(i)).count() as u8;
            let active = s.active == Some(i);
            let closing = s.closing == Some(i);
            if peers > 1 || active && (closing || s.pending && peers != 0) {
                return Err("pipe reused while connected to a previous peer".into());
            }
            let daemon = u8::from(active || closing) + u8::from(active && s.pending);
            if s.refs[i] != daemon + peers + s.inherited[i] {
                return Err("descriptor leak or premature release".into());
            }
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &State) -> bool {
        if self.keep_alive {
            // A failed allocation must be recoverable without killing the
            // session, once clients close and the quota becomes available.
            s.pending && s.closing.is_none() && s.clients.iter().all(Option::is_none)
        } else {
            s.reaped && s.refs == [0; 2]
        }
    }
}

#[test]
fn formal_tmux_handoffs_can_always_drain_or_rearm() {
    for keep_alive in [true, false] {
        let stats = crate::model_checker::check_progress(&Tmux { keep_alive }, 4096).unwrap();
        println!("keep_alive={keep_alive} {stats:?}");
        assert!(stats.states_explored >= 100);
    }
}
