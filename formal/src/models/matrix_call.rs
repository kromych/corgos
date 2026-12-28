//! Two sequential consent attempts with delayed messages, independent local
//! and remote stop, lease renewal and a blocked parent. Check the production
//! playback gate. No camera or microphone authority is issued to this worker.
#[path = "../../../corgos/net/src/matrix/lease.rs"]
mod lease;
use crate::model_checker::{check_progress, FormalModel};
use lease::{Lease, MAX_LEASE_MS};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Phase {
    Idle,
    Joining,
    Watching,
    Leaving,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Reply {
    generation: u8,
    first: bool,
    expires: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct State {
    phase: Phase,
    generation: u8,
    device: bool,
    foreground: bool,
    // Model local monotonic time at four lease boundaries.
    tick: u8,
    media: [Lease; 2],
    pending: Option<Reply>,
    // The device can have a stale server-side entry until expiry.
    server: u8,
}

fn parent(generation: u8) -> u32 {
    10 + u32::from(generation)
}
impl State {
    fn now(&self) -> u64 {
        u64::from(self.tick) * MAX_LEASE_MS / 2
    }
    fn index(&self) -> usize {
        usize::from(self.generation - 1)
    }
    fn stop(&mut self) {
        self.media[self.index()].stop();
        self.phase = Phase::Leaving;
    }
}

struct Call;
impl FormalModel for Call {
    type State = State;
    fn name(&self) -> &'static str {
        "MatrixCallLease"
    }
    fn initial_states(&self) -> Vec<State> {
        vec![State {
            phase: Phase::Idle,
            generation: 0,
            device: true,
            foreground: true,
            tick: 0,
            media: [Lease::default(); 2],
            pending: None,
            server: 0,
        }]
    }
    fn next_states(&self, s: &State) -> Vec<(&'static str, State)> {
        use Phase::*;
        let mut out = vec![];
        let t = s.now();
        if s.phase == Idle && s.generation < 2 {
            let mut n = *s;
            n.generation += 1;
            n.foreground = true;
            n.device = true;
            n.phase = Joining;
            n.media[n.index()] = Lease::new(parent(n.generation));
            n.server = n.generation;
            out.push(("consent, bind fresh device owner and join", n));
        }
        if let Some(reply) = s.pending {
            let mut n = *s;
            n.pending = None;
            // A grant or roster update can arrive while leaving, waiting
            // for the next generation, or after a local lease expired.
            let accepted = n.media[n.index()].accept(
                parent(reply.generation),
                u64::from(reply.generation),
                reply.first,
                reply.expires,
                t,
            );
            if accepted && reply.first {
                n.phase = Watching;
            }
            assert!(
                !accepted
                    || (reply.generation == s.generation
                        && s.device
                        && s.foreground
                        && s.server == s.generation
                        && reply.expires > t
                        && (s.phase == Joining && reply.first
                            || s.phase == Watching
                                && !reply.first
                                && s.media[s.index()].active(t)))
            );
            out.push(("deliver grant or renewal", n));
            out.push((
                "lose reply",
                State {
                    pending: None,
                    ..*s
                },
            ));
        }
        if matches!(s.phase, Joining | Watching) {
            if s.pending.is_none() {
                let reply = Reply {
                    generation: s.generation,
                    first: s.phase == Joining,
                    expires: t + MAX_LEASE_MS,
                };
                out.push((
                    "authorize a scoped reply",
                    State {
                        pending: Some(reply),
                        ..*s
                    },
                ));
            }
            let mut n = *s;
            n.stop();
            out.push(("hang up or failed authorization", n));
            out.push((
                "device revocation or room leave observed",
                State { device: false, ..n },
            ));
            out.push((
                "seat locked, VT changed or foreground lost",
                State {
                    foreground: false,
                    ..n
                },
            ));
            out.push((
                "server state replaced by another owner",
                State { server: 3, ..n },
            ));
        }
        if s.phase == Leaving {
            let mut n = *s;
            n.phase = Idle;
            if n.server == s.generation {
                n.server = 0;
            }
            out.push(("guarded leave completes", n));
            out.push((
                "leave times out",
                State {
                    server: s.server,
                    ..n
                },
            ));
        }
        if s.tick < 4 {
            let mut n = State {
                tick: s.tick + 1,
                ..*s
            };
            if n.phase == Watching && !n.media[n.index()].active(n.now()) {
                n.stop();
            }
            out.push(("media deadline advances while parent may be blocked", n));
        }
        out
    }
    fn check_invariants(&self, s: &State) -> Result<(), String> {
        let mut active = 0;
        for (i, worker) in s.media.iter().enumerate() {
            if worker.active(s.now()) {
                active += 1;
                if !s.device
                    || !s.foreground
                    || s.phase != Phase::Watching
                    || s.server != s.generation
                    || s.generation as usize != i + 1
                    || !worker.owned_by(parent(s.generation))
                {
                    return Err("playback survived revocation or changed owner".into());
                }
            }
        }
        if active != usize::from(s.phase == Phase::Watching) {
            return Err("playback count differs from active generation".into());
        }
        Ok(())
    }
    fn is_valid_terminal(&self, s: &State) -> bool {
        s.phase == Phase::Idle && s.generation == 2 && s.pending.is_none() && s.tick == 4
    }
}

#[test]
fn matrix_playback_leases() {
    let checked = check_progress(&Call, 100_000).unwrap();
    println!("{checked:?}");
    assert!(checked.states_explored >= 1000);
}

#[test]
fn matrix_rejects_invalid_owner_or_deadline() {
    let mut gate = Lease::new(10);
    assert!(!gate.accept(1, 7, true, 120, 100));
    assert!(!gate.accept(10, 0, true, 120, 100));
    assert!(!gate.accept(10, 7, true, 101 + MAX_LEASE_MS, 100));
    assert!(gate.accept(10, 7, true, 120, 100));
    assert!(!gate.accept(10, 8, false, 130, 101));
    assert!(!gate.accept(11, 7, false, 130, 101));
    assert!(!gate.accept(10, 7, false, 130, 120));
    assert!(!gate.active(120));
}
