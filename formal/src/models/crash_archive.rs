//! Check the production append/rotate decision against lost replies, failed
//! barriers and retries while a FIFO of three distinct records drains.
//! A filesystem operation either commits in full or fails before mutation.
//! This does not model torn sectors or power loss.

use crate::model_checker::FormalModel;
use corgos_abi::crash::{crash_log_action, CrashLogAction, CRASH_LOG_BYTES};

pub struct Archive;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct State {
    size: usize,
    written: u8,
    synced: u8,
    acknowledged: u8,
    rotations: u8,
}

impl FormalModel for Archive {
    type State = State;

    fn name(&self) -> &'static str {
        "crash log retry and rotation"
    }

    fn initial_states(&self) -> Vec<State> {
        [0, CRASH_LOG_BYTES - 2, CRASH_LOG_BYTES - 1, CRASH_LOG_BYTES]
            .map(|size| State {
                size,
                written: 0,
                synced: 0,
                acknowledged: 0,
                rotations: 0,
            })
            .into()
    }

    fn next_states(&self, s: &State) -> Vec<(&'static str, State)> {
        if self.is_valid_terminal(s) {
            return vec![];
        }
        let mut next = vec![("temporary I/O failure", s.clone())];
        let record = [s.acknowledged + 1];
        let tail = [s.written];
        let action = crash_log_action(s.size, &tail[..s.size.min(1)], &record).unwrap();
        let mut n = s.clone();
        match action {
            CrashLogAction::Rotate => {
                n.size = 0;
                n.rotations += 1;
                next.push(("rename followed by interruption", n));
            }
            CrashLogAction::Append => {
                n.written += 1;
                n.size += 1;
                next.push(("write completed, barrier pending", n));
            }
            CrashLogAction::Sync => {
                n.synced = n.written;
                next.push(("barrier succeeded but reply lost", n.clone()));
                n.acknowledged += 1;
                next.push(("barrier acknowledged", n));
            }
        }
        next
    }

    fn check_invariants(&self, s: &State) -> Result<(), String> {
        if s.size > CRASH_LOG_BYTES || s.rotations > 1 {
            return Err("archive exceeded capacity or rotated twice".into());
        }
        if s.written > s.acknowledged + 1 || s.written < s.synced || s.synced < s.acknowledged {
            return Err("duplicate write or acknowledgement before persistence".into());
        }
        if s.size == 0 && s.written != s.acknowledged {
            return Err("rotated away an unacknowledged record".into());
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &State) -> bool {
        s.acknowledged == 3
    }
}

#[test]
fn formal_archive_possible_progress_despite_lost_replies() {
    let stats = crate::model_checker::check_progress(&Archive, 256).unwrap();
    assert!(stats.states_explored >= 20);
}
