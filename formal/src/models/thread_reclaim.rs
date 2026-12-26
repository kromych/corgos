//! Explicit-state model check of:
//! 1. `Arc`-backed thread and `AddressSpace` reclamation across 2 CPUs (`running_on_cpu` handoff
//!    via `finish_context_switch`, `Arc` strong count, `active_threads`, `external_refs`, `active_cpus`).
//! 2. Debug-mode read-only recursive page-table protection (`PtWriteGuard` RAII transitions).
//!
//! Checks via BFS across all reachable model interleavings:
//! - No kernel stack is unmapped or freed while a CPU is still executing on it.
//! - No `AddressSpace` page-table tree is reclaimed while any thread, external capability,
//!   active CPU CR3/TTBR0, or temporary `Arc` borrower still references it.
//! - Outside `PtWriteGuard` on CPU `c`, CPU `c`'s recursive slot 510 is `RO` and slot 509 is unmapped.
//! - Liveness: once the thread exits and the external cap is deleted, both thread and aspace reach `Reclaimed`.

use crate::model_checker::FormalModel;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum ThreadPhase {
    RunningOnCpu0,
    DeadOnCpu0Stack,      // Marked STATE_DEAD, about to switch_context
    DeadOffCpu0PendingFin, // switch_context done, finish_context_switch not yet called
    DeadReclaimable,      // `finish_context_switch` cleared `running_on_cpu = NONE`
    Reclaimed,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum PtMode {
    RoUnmappedForeign,
    RwGuardActive,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct ReclaimAndPtState {
    thread: ThreadPhase,
    cpu0_on_t_stack: bool,
    cpu0_aspace_active: bool,
    aspace_active_threads: u8,
    aspace_external_refs: u8,
    aspace_arc_borrowers: u8,
    aspace_reclaimed: bool,
    cpu0_pt: PtMode,
    cpu1_pt: PtMode,
    cpu0_mutating_pt: bool,
    cpu1_mutating_pt: bool,
}

pub struct ThreadReclaimAndPtModel;

impl FormalModel for ThreadReclaimAndPtModel {
    type State = ReclaimAndPtState;

    fn name(&self) -> &'static str {
        "ThreadReclaimAndPtRoGuard"
    }

    fn initial_states(&self) -> Vec<Self::State> {
        vec![ReclaimAndPtState {
            thread: ThreadPhase::RunningOnCpu0,
            cpu0_on_t_stack: true,
            cpu0_aspace_active: true,
            aspace_active_threads: 1,
            aspace_external_refs: 1, // e.g. posixd holds AddressSpace cap
            aspace_arc_borrowers: 0,
            aspace_reclaimed: false,
            cpu0_pt: PtMode::RoUnmappedForeign,
            cpu1_pt: PtMode::RoUnmappedForeign,
            cpu0_mutating_pt: false,
            cpu1_mutating_pt: false,
        }]
    }

    fn next_states(&self, s: &Self::State) -> Vec<(&'static str, Self::State)> {
        let mut out = Vec::new();

        // 1. Thread calls exit_current_thread() on CPU 0 (marks STATE_DEAD).
        if s.thread == ThreadPhase::RunningOnCpu0 {
            let mut n = s.clone();
            n.thread = ThreadPhase::DeadOnCpu0Stack;
            out.push(("cpu0:exit_mark_dead", n));
        }

        // 2. CPU 0 deactivates prev AddressSpace and executes switch_context off T's stack.
        if s.thread == ThreadPhase::DeadOnCpu0Stack && !s.cpu0_mutating_pt {
            let mut n = s.clone();
            n.cpu0_aspace_active = false;
            n.cpu0_on_t_stack = false;
            n.thread = ThreadPhase::DeadOffCpu0PendingFin;
            out.push(("cpu0:switch_context_off_dead", n));
        }

        // 3. CPU 0 executes `finish_context_switch()` on next thread's stack -> `running_on_cpu = NONE`.
        if s.thread == ThreadPhase::DeadOffCpu0PendingFin {
            let mut n = s.clone();
            n.thread = ThreadPhase::DeadReclaimable;
            out.push(("cpu0:finish_context_switch", n));
        }

        // 4. External holder (e.g. posixd) deletes its AddressSpace capability.
        if s.aspace_external_refs > 0 {
            let mut n = s.clone();
            n.aspace_external_refs -= 1;
            out.push(("cpu1:cap_delete_aspace", n));
        }

        // 5. Concurrent CPU 1 borrows Arc<ProcessAspace> via `with_aspace` (only while not yet removed from table).
        if !s.aspace_reclaimed && s.aspace_arc_borrowers == 0 {
            let mut n = s.clone();
            n.aspace_arc_borrowers = 1;
            out.push(("cpu1:with_aspace_borrow", n));
        }
        if s.aspace_arc_borrowers > 0 {
            let mut n = s.clone();
            n.aspace_arc_borrowers -= 1;
            out.push(("cpu1:with_aspace_release", n));
        }

        // 6. CPU 1 runs `reap_dead_resources()` for thread (only when `DeadReclaimable`).
        if s.thread == ThreadPhase::DeadReclaimable && !s.cpu1_mutating_pt {
            let mut n = s.clone();
            n.thread = ThreadPhase::Reclaimed;
            n.aspace_active_threads = n.aspace_active_threads.saturating_sub(1);
            out.push(("cpu1:reap_dead_thread", n));
        }

        // 7. CPU 1 runs `reap_dead_resources()` for `ProcessAspace` (only when all 4 guards hold).
        if !s.aspace_reclaimed
            && s.aspace_active_threads == 0
            && s.aspace_external_refs == 0
            && !s.cpu0_aspace_active
            && s.aspace_arc_borrowers == 0
            && !s.cpu1_mutating_pt
        {
            let mut n = s.clone();
            n.aspace_reclaimed = true;
            out.push(("cpu1:reap_dead_aspace", n));
        }

        // 8. Independent per-CPU PtWriteGuard R/O -> R/W -> R/O transitions on CPU 0 and CPU 1.
        if !s.cpu0_mutating_pt {
            let mut n = s.clone();
            n.cpu0_mutating_pt = true;
            n.cpu0_pt = PtMode::RwGuardActive;
            out.push(("cpu0:pt_guard_acquire", n));
        } else {
            let mut n = s.clone();
            n.cpu0_mutating_pt = false;
            n.cpu0_pt = PtMode::RoUnmappedForeign;
            out.push(("cpu0:pt_guard_drop", n));
        }
        if !s.cpu1_mutating_pt {
            let mut n = s.clone();
            n.cpu1_mutating_pt = true;
            n.cpu1_pt = PtMode::RwGuardActive;
            out.push(("cpu1:pt_guard_acquire", n));
        } else {
            let mut n = s.clone();
            n.cpu1_mutating_pt = false;
            n.cpu1_pt = PtMode::RoUnmappedForeign;
            out.push(("cpu1:pt_guard_drop", n));
        }

        out
    }

    fn check_invariants(&self, s: &Self::State) -> Result<(), String> {
        // Invariant 1: Never free a thread's guarded kernel stack while a CPU is executing on it.
        if s.thread == ThreadPhase::Reclaimed && s.cpu0_on_t_stack {
            return Err("USE-AFTER-FREE: thread kernel stack reclaimed while CPU 0 still on it!".into());
        }
        // Invariant 2: Never reclaim an `AddressSpace` while any thread, cap, CPU, or `Arc` borrower is live.
        if s.aspace_reclaimed
            && (s.aspace_active_threads != 0
                || s.aspace_external_refs != 0
                || s.cpu0_aspace_active
                || s.aspace_arc_borrowers != 0)
        {
            return Err(format!(
                "USE-AFTER-FREE: AddressSpace reclaimed while live refs exist: {s:?}"
            ));
        }
        // Invariant 3: Debug-mode RO page tables: outside `PtWriteGuard`, recursive slot must be RO.
        if !s.cpu0_mutating_pt && s.cpu0_pt != PtMode::RoUnmappedForeign {
            return Err("CPU 0 page tables left writable outside PtWriteGuard!".into());
        }
        if !s.cpu1_mutating_pt && s.cpu1_pt != PtMode::RoUnmappedForeign {
            return Err("CPU 1 page tables left writable outside PtWriteGuard!".into());
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &Self::State) -> bool {
        s.thread == ThreadPhase::Reclaimed && s.aspace_reclaimed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model_checker::check_progress;

    #[test]
    fn formal_thread_reclaim_and_pt_ro_guard_model() {
        let stats = check_progress(&ThreadReclaimAndPtModel, 100_000)
            .expect("Thread reclamation & PtWriteGuard formal verification FAILED");
        assert!(stats.states_explored >= 40);
    }
}
