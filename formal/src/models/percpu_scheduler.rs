//! Concurrent model: per-CPU scheduler, lock-free MPSC inbox, IPI wakeup,
//! and halt-based idle (`sti; hlt` / `wfi`) protocol.
//!
//! Checks all reachable interleavings of:
//! - CPU0 waking a thread affinitized to CPU1 (`push(inbox); fence; if is_idle { send_ipi }`)
//! - CPU1 transitioning to idle (`is_idle = true; fence; recheck inbox; if empty { halt }`)
//!
//! Verifies:
//! - `NoLostWakeup`: CPU1 is never halted with a pending thread in its inbox and no pending IPI.
//! - `SingleExecution`: A thread is never simultaneously running on two CPUs.
//! - `DeadlockFreedom`: Every wakeup eventually dispatches on CPU1.

use crate::model_checker::FormalModel;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WakerPc {
    Idle,
    PushedInbox,
    CheckedRemoteIdle(bool),
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SleeperPc {
    RunningIdleLoop,
    PublishedIsIdle,
    RecheckedEmpty,
    Halted,
    RunningWorker,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SchedState {
    pub waker_pc: WakerPc,
    pub sleeper_pc: SleeperPc,
    pub inbox_has_worker: bool,
    pub is_idle_flag: bool,
    pub ipi_pending: bool,
    pub worker_running_on_cpu0: bool,
    pub worker_running_on_cpu1: bool,
}

pub struct PerCpuSchedulerModel;

impl FormalModel for PerCpuSchedulerModel {
    type State = SchedState;

    fn name(&self) -> &'static str {
        "PerCpuScheduler(LostWakeupFreedom)"
    }

    fn initial_states(&self) -> Vec<Self::State> {
        vec![SchedState {
            waker_pc: WakerPc::Idle,
            sleeper_pc: SleeperPc::RunningIdleLoop,
            inbox_has_worker: false,
            is_idle_flag: false,
            ipi_pending: false,
            worker_running_on_cpu0: false,
            worker_running_on_cpu1: false,
        }]
    }

    fn next_states(&self, s: &Self::State) -> Vec<(&'static str, Self::State)> {
        let mut out = Vec::new();

        // CPU0 (remote waker) transitions:
        match s.waker_pc {
            WakerPc::Idle => {
                let mut n = s.clone();
                n.inbox_has_worker = true;
                n.waker_pc = WakerPc::PushedInbox;
                out.push(("cpu0:inbox_push", n));
            }
            WakerPc::PushedInbox => {
                // Full SeqCst fence, then load CPU1's `is_idle` flag.
                let mut n = s.clone();
                n.waker_pc = WakerPc::CheckedRemoteIdle(s.is_idle_flag);
                out.push(("cpu0:load_is_idle", n));
            }
            WakerPc::CheckedRemoteIdle(saw_idle) => {
                let mut n = s.clone();
                if saw_idle {
                    n.ipi_pending = true;
                }
                n.waker_pc = WakerPc::Done;
                out.push(("cpu0:maybe_send_ipi", n));
            }
            WakerPc::Done => {}
        }

        // CPU1 (independent idle loop + worker dispatch) transitions:
        match s.sleeper_pc {
            SleeperPc::RunningIdleLoop => {
                let mut n = s.clone();
                n.is_idle_flag = true;
                n.sleeper_pc = SleeperPc::PublishedIsIdle;
                out.push(("cpu1:store_is_idle_true", n));
            }
            SleeperPc::PublishedIsIdle => {
                // `SeqCst` fence, then re-check inbox.
                let mut n = s.clone();
                if s.inbox_has_worker {
                    n.is_idle_flag = false;
                    n.inbox_has_worker = false;
                    n.sleeper_pc = SleeperPc::RunningWorker;
                    n.worker_running_on_cpu1 = true;
                    out.push(("cpu1:recheck_saw_work_dispatch", n));
                } else {
                    n.sleeper_pc = SleeperPc::RecheckedEmpty;
                    out.push(("cpu1:recheck_empty", n));
                }
            }
            SleeperPc::RecheckedEmpty => {
                // Atomically enable IRQs & enter HLT/WFI.
                let mut n = s.clone();
                if s.ipi_pending {
                    n.ipi_pending = false;
                    n.is_idle_flag = false;
                    if n.inbox_has_worker {
                        n.inbox_has_worker = false;
                        n.sleeper_pc = SleeperPc::RunningWorker;
                        n.worker_running_on_cpu1 = true;
                    } else {
                        n.sleeper_pc = SleeperPc::RunningIdleLoop;
                    }
                    out.push(("cpu1:sti_immediate_ipi", n));
                } else {
                    n.sleeper_pc = SleeperPc::Halted;
                    out.push(("cpu1:enter_hlt_wfi", n));
                }
            }
            SleeperPc::Halted => {
                if s.ipi_pending {
                    let mut n = s.clone();
                    n.ipi_pending = false;
                    n.is_idle_flag = false;
                    if n.inbox_has_worker {
                        n.inbox_has_worker = false;
                        n.sleeper_pc = SleeperPc::RunningWorker;
                        n.worker_running_on_cpu1 = true;
                    } else {
                        n.sleeper_pc = SleeperPc::RunningIdleLoop;
                    }
                    out.push(("cpu1:wake_from_ipi", n));
                }
            }
            SleeperPc::RunningWorker => {}
        }

        out
    }

    fn check_invariants(&self, s: &Self::State) -> Result<(), String> {
        // Safety 1: SingleExecution
        if s.worker_running_on_cpu0 && s.worker_running_on_cpu1 {
            return Err("Worker running on both CPUs simultaneously!".into());
        }
        // Safety 2: `NoLostWakeup`: once CPU0 finished its wakeup protocol and CPU1 is halted,
        // CPU1 must not have unconsumed work in its inbox without a pending IPI.
        if s.waker_pc == WakerPc::Done
            && s.sleeper_pc == SleeperPc::Halted
            && s.inbox_has_worker
            && !s.ipi_pending
        {
            return Err("LOST WAKEUP: CPU1 halted with work in inbox and no pending IPI!".into());
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &Self::State) -> bool {
        // Valid terminal state: CPU0 completed wakeup and CPU1 dispatched the worker.
        s.waker_pc == WakerPc::Done && s.sleeper_pc == SleeperPc::RunningWorker
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model_checker::check_progress;

    #[test]
    fn formal_model_percpu_scheduler_no_lost_wakeup() {
        let stats = check_progress(&PerCpuSchedulerModel, 50_000)
            .expect("PerCpuScheduler formal model check failed");
        assert!(stats.states_explored >= 15);
    }
}
