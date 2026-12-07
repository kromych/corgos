//! CorgOS formal verification suite:
//! 1. Bit-blasted CNF SAT proofs (unsatisfiability proofs over 64-bit, 32-bit, and reduced-width bitvectors)
//! 2. Explicit-state BFS protocol model checker (safety invariants and deadlock detection)
//! 3. Loom C11/Rust weak-memory-model concurrency checks

pub mod bitvector_proofs;
pub mod model_checker;
pub mod models;
pub mod sat_solver;

#[cfg(test)]
mod loom_concurrency;
