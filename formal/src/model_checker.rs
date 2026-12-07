//! Explicit-state BFS model checker (`TLC`/`SPIN`-style state-space explorer).
//!
//! Explores reachable states under nondeterministic interleavings up to `max_states`,
//! checking safety invariants on every state and flagging unexpected deadlocks.

use std::collections::{HashSet, VecDeque};
use std::fmt::Debug;
use std::hash::Hash;

pub trait FormalModel {
    type State: Clone + Eq + Hash + Debug;

    fn name(&self) -> &'static str;
    fn initial_states(&self) -> Vec<Self::State>;
    fn next_states(&self, state: &Self::State) -> Vec<(&'static str, Self::State)>;
    fn check_invariants(&self, state: &Self::State) -> Result<(), String>;
    fn is_valid_terminal(&self, _state: &Self::State) -> bool {
        false
    }
}

#[derive(Debug)]
pub struct CheckStats {
    pub model_name: &'static str,
    pub states_explored: usize,
    pub transitions_checked: usize,
    pub max_depth: usize,
}

pub fn check_model<M: FormalModel>(model: &M, max_states: usize) -> Result<CheckStats, String> {
    let mut visited: HashSet<M::State> = HashSet::new();
    let mut queue: VecDeque<(M::State, usize)> = VecDeque::new();
    let mut transitions_checked = 0usize;
    let mut max_depth = 0usize;

    for init in model.initial_states() {
        model
            .check_invariants(&init)
            .map_err(|e| format!("[{}] Initial state invariant violated: {e}\n  state={init:?}", model.name()))?;
        if visited.insert(init.clone()) {
            queue.push_back((init, 0));
        }
    }

    while let Some((state, depth)) = queue.pop_front() {
        max_depth = max_depth.max(depth);
        let nexts = model.next_states(&state);
        if nexts.is_empty() && !model.is_valid_terminal(&state) {
            return Err(format!(
                "[{}] DEADLOCK at depth {depth}: no enabled actions!\n  state={state:?}",
                model.name()
            ));
        }
        for (action, next) in nexts {
            transitions_checked += 1;
            model.check_invariants(&next).map_err(|e| {
                format!(
                    "[{}] SAFETY VIOLATION after `{action}` at depth {}: {e}\n  prev={state:?}\n  next={next:?}",
                    model.name(),
                    depth + 1
                )
            })?;
            if visited.insert(next.clone()) {
                if visited.len() > max_states {
                    return Err(format!(
                        "[{}] State space exceeded bound {max_states}",
                        model.name()
                    ));
                }
                queue.push_back((next, depth + 1));
            }
        }
    }

    Ok(CheckStats {
        model_name: model.name(),
        states_explored: visited.len(),
        transitions_checked,
        max_depth,
    })
}
