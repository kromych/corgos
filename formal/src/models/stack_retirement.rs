//! Deferred x86 stack retirement after finish_context_switch. Two TIDs,
//! two online CPUs, two concurrent reapers, and one reuse of the same TID
//! and slot. ARM completes a broadcast invalidation inside detach_stack.
//! Model acquire/release publication order, with no epoch wrap or CPU hotplug.

use crate::model_checker::{check_progress, FormalModel};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Stack {
    Mapped,
    Detached,    // RETIRED[tid] has epoch 0
    Issued(u8),  // fetch_add completed, still 0 under the retirement lock
    Pending(u8), // epoch published, counted
    Taken,       // removed under lock, awaiting free_detached
    Free,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct State {
    stack: [Stack; 2],
    cached: [u8; 2], // bit per CPU that can still use the old translation
    epoch: u8,
    flushed: [u8; 2],
    ack: [u8; 2],
    snapshot: [u8; 2],
    claim: [Option<(usize, u8)>; 2],
    count: u8,
    reused: bool,
}

struct Retirement;

impl FormalModel for Retirement {
    type State = State;

    fn name(&self) -> &'static str {
        "DeferredStackRetirement"
    }

    fn initial_states(&self) -> Vec<State> {
        vec![State {
            stack: [Stack::Mapped; 2],
            cached: [0b11; 2],
            epoch: 0,
            flushed: [0; 2],
            ack: [0; 2],
            snapshot: [0; 2],
            claim: [None; 2],
            count: 0,
            reused: false,
        }]
    }

    fn next_states(&self, s: &State) -> Vec<(&'static str, State)> {
        let mut out = Vec::new();
        for tid in 0..2 {
            let mut n = *s;
            n.stack[tid] = match s.stack[tid] {
                Stack::Mapped => Stack::Detached,
                Stack::Detached => {
                    n.epoch += 1;
                    Stack::Issued(n.epoch)
                }
                Stack::Issued(e) => {
                    n.count += 1;
                    Stack::Pending(e)
                }
                Stack::Free if tid == 0 && !s.reused => {
                    n.reused = true;
                    n.cached[tid] = 0b11;
                    Stack::Mapped
                }
                _ => continue,
            };
            out.push(("advance retirement or reuse", n));
        }
        for cpu in 0..2 {
            if s.ack[cpu] < s.flushed[cpu] {
                let mut n = *s;
                // Another retirement can race the flush. Only acknowledge
                // the epoch actually sampled by this CPU.
                n.ack[cpu] = s.flushed[cpu];
                out.push(("publish acknowledgment", n));
            } else if s.ack[cpu] < s.epoch {
                let mut n = *s;
                // The local flush may cover multiple published epochs.
                for tid in 0..2 {
                    if s.stack[tid] != Stack::Mapped {
                        n.cached[tid] &= !(1 << cpu);
                    }
                }
                n.flushed[cpu] = s.epoch;
                out.push(("sample epoch and flush local TLB", n));
            }
        }
        for r in 0..2 {
            if let Some((tid, _)) = s.claim[r] {
                let mut n = *s;
                n.claim[r] = None;
                n.count -= 1;
                n.stack[tid] = Stack::Free;
                out.push(("release frames, slot and TID outside lock", n));
                continue;
            }
            // A scan may pause before taking the lock. Both reapers can
            // observe the same minimum or use an older completed epoch.
            let completed = s.ack[0].min(s.ack[1]);
            if s.count != 0 && completed > s.snapshot[r] {
                let mut n = *s;
                n.snapshot[r] = completed;
                out.push(("sample completed epoch", n));
            }
            for tid in 0..2 {
                if let Stack::Pending(e) = s.stack[tid] {
                    if e > 0 && e <= s.snapshot[r] {
                        let mut n = *s;
                        n.stack[tid] = Stack::Taken;
                        n.claim[r] = Some((tid, e));
                        out.push(("take entry under retirement lock", n));
                    }
                }
            }
        }
        out
    }

    fn check_invariants(&self, s: &State) -> Result<(), String> {
        let mut counted = 0;
        for tid in 0..2 {
            let mut claims = 0;
            for &(owner, epoch) in s.claim.iter().flatten() {
                if owner == tid {
                    claims += 1;
                    if epoch == 0 || s.ack.iter().any(|&a| a < epoch) {
                        return Err("stack claimed before every CPU acknowledged its epoch".into());
                    }
                }
            }
            if claims != usize::from(s.stack[tid] == Stack::Taken) {
                return Err("stack lost or claimed by multiple reapers".into());
            }
            if matches!(s.stack[tid], Stack::Taken | Stack::Free) && s.cached[tid] != 0 {
                return Err("old TLB translation survives stack release".into());
            }
            counted += u8::from(matches!(s.stack[tid], Stack::Pending(_) | Stack::Taken));
        }
        if s.count != counted {
            return Err("retirement count diverged from published and claimed stacks".into());
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &State) -> bool {
        s.reused && s.stack == [Stack::Free; 2] && s.count == 0 && s.ack == [3, 3]
    }
}

#[test]
fn formal_deferred_stack_retirement() {
    // With finitely many retirements, each modeled transition advances a
    // phase or a watermark. Ignore idle polls and unfairly stalled CPUs.
    let stats = check_progress(&Retirement, 50_000).unwrap();
    assert!(stats.states_explored >= 100);
    eprintln!("{stats:?}");
}
