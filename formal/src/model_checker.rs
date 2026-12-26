//! Explicit-state BFS model checker (`TLC`/`SPIN`-style state-space explorer).
//!
//! Explores reachable states under nondeterministic interleavings up to `max_states`,
//! checking safety invariants on every state and flagging unexpected deadlocks.

use std::collections::{HashMap, VecDeque};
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
    explore(model, max_states, false)
}

/// Check AG EF terminal. Every reachable state must have a path to a valid
/// completion, even when unrelated activity can mask a stuck protocol.
/// This permits unfair runs that choose to postpone progress indefinitely.
pub fn check_progress<M: FormalModel>(model: &M, max_states: usize) -> Result<CheckStats, String> {
    explore(model, max_states, true)
}

fn explore<M: FormalModel>(
    model: &M,
    max_states: usize,
    progress: bool,
) -> Result<CheckStats, String> {
    let mut visited = HashMap::new();
    let mut predecessors: Vec<Vec<usize>> = Vec::new();
    let mut terminals = Vec::new();
    let mut queue: VecDeque<(M::State, usize)> = VecDeque::new();
    let mut transitions_checked = 0usize;
    let mut max_depth = 0usize;

    for init in model.initial_states() {
        model.check_invariants(&init).map_err(|e| {
            format!(
                "[{}] Initial state invariant violated: {e}\n  state={init:?}",
                model.name()
            )
        })?;
        let id = visited.len();
        if *visited.entry(init.clone()).or_insert(id) == id {
            if id >= max_states {
                return Err(format!(
                    "[{}] State space exceeded bound {max_states}",
                    model.name()
                ));
            }
            queue.push_back((init, 0));
        }
    }

    if queue.is_empty() {
        return Err(format!("[{}] No initial states", model.name()));
    }
    while let Some((state, depth)) = queue.pop_front() {
        let from = visited[&state];
        if progress && model.is_valid_terminal(&state) {
            terminals.push(from);
        }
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
            let id = visited.len();
            let to = *visited.entry(next.clone()).or_insert(id);
            if progress {
                if to >= predecessors.len() {
                    predecessors.resize_with(to + 1, Vec::new);
                }
                predecessors[to].push(from);
            }
            if to == id {
                if id >= max_states {
                    return Err(format!(
                        "[{}] State space exceeded bound {max_states}",
                        model.name()
                    ));
                }
                queue.push_back((next, depth + 1));
            }
        }
    }

    if progress {
        predecessors.resize_with(visited.len(), Vec::new);
        let mut reachable = vec![false; visited.len()];
        while let Some(id) = terminals.pop() {
            if !reachable[id] {
                reachable[id] = true;
                terminals.extend_from_slice(&predecessors[id]);
            }
        }
        if let Some((state, _)) = visited
            .iter()
            .filter(|(_, i)| !reachable[**i])
            .min_by_key(|(_, i)| *i)
        {
            return Err(format!(
                "[{}] No path to a valid terminal from {state:?}",
                model.name()
            ));
        }
    }
    Ok(CheckStats {
        model_name: model.name(),
        states_explored: visited.len(),
        transitions_checked,
        max_depth,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Graph(Vec<u8>);
    impl FormalModel for Graph {
        type State = u8;
        fn name(&self) -> &'static str {
            "cycle"
        }
        fn initial_states(&self) -> Vec<u8> {
            self.0.clone()
        }
        fn next_states(&self, s: &u8) -> Vec<(&'static str, u8)> {
            match s {
                0 => vec![("finish", 1), ("stall", 2)],
                1 => vec![],
                2 => vec![("enter", 3)],
                3 => vec![("leave", 2)],
                _ => vec![("spin", 4), ("finish", 1)],
            }
        }
        fn is_valid_terminal(&self, s: &u8) -> bool {
            *s == 1
        }
        fn check_invariants(&self, _: &u8) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn progress_detects_a_trapped_cycle_even_with_another_successful_branch() {
        let g = Graph(vec![0]);
        assert!(check_model(&g, 4).is_ok());
        assert!(check_progress(&g, 4).unwrap_err().contains("No path"));
        assert!(check_progress(&Graph(vec![4]), 2).is_ok());
    }

    #[test]
    fn require_nonempty_bounded_initial_states() {
        assert!(check_model(&Graph(vec![]), 1).is_err());
        assert!(check_model(&Graph(vec![1]), 0).is_err());
        assert!(check_progress(&Graph(vec![1, 4]), 1).is_err());
        assert_eq!(
            check_progress(&Graph(vec![1, 1]), 1)
                .unwrap()
                .states_explored,
            1
        );
    }
}
