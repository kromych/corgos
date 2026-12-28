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

// Exercise production kernel code in the hosted test harness.
#[cfg(test)]
#[path = "../../corgos/kernel/start/src/mm/shared_refs.rs"]
mod shared_refs;
#[cfg(test)]
#[path = "../../corgos/kernel/start/src/boot_user/initrd.rs"]
mod initrd;
#[cfg(test)]
#[path = "../../corgos/kernel/start/src/debug_limit.rs"]
mod debug_limit;
#[cfg(test)]
#[path = "../../corgos/kernel/start/src/ipc_refs.rs"]
mod ipc_refs;
#[cfg(test)]
#[path = "../../corgos/kernel/start/src/cap.rs"]
mod cap;
#[cfg(test)]
mod ipc_tests;

#[cfg(test)]
extern crate alloc;
#[cfg(test)]
#[path = "../../corgos/user/servers/src/tmpfs.rs"]
mod tmpfs;

#[cfg(test)]
#[path = "../../corgos/user/servers/src/linux_jail/file_read.rs"]
mod file_read;

#[cfg(test)]
#[path = "../../corgos/user/servers/src/affinity.rs"]
mod affinity;

#[cfg(test)]
#[path = "../../corgos/user/servers/src/ahci_wait.rs"]
mod ahci_wait;

#[cfg(test)]
#[path = "../../corgos/user/servers/src/input_ring.rs"]
#[allow(dead_code)]
mod input_ring;
