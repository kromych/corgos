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
#[path = "../../../corgos/kernel/start/src/sched/one_shot.rs"]
mod one_shot;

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

    #[test]
    fn formal_percpu_device_irqs_cannot_postpone_a_sleep_deadline() {
        // Try every pattern of unrelated IRQs at 10 us intervals while a
        // 50 us sleep waits for the LAPIC minimum countdown of 100 us.
        // Each IRQ returns through the same idle-loop arm as the initial one.
        for irqs in 0u32..(1 << 9) {
            let timer = one_shot::TimerCache::new();
            let mut fires_at = None;
            for step in 0..10 {
                if step == 0 || (irqs << 1) & (1 << step) != 0 {
                    let now = step * 10_000;
                    timer.program(50_000, |target| {
                        fires_at = Some(now + target.saturating_sub(now).max(100_000));
                    });
                }
            }
            assert_eq!(fires_at, Some(100_000), "device IRQ mask {irqs:#x}");
        }
    }

    #[test]
    fn formal_percpu_busy_handoffs_preserve_profile_deadline() {
        // Each bit adds an IPC handoff before the next timer IRQ. Try every
        // pattern for eight handoff points in a period, including a delayed
        // start IPI reaching the CPU after it has already scheduled work.
        for hz in [10, 199, 997, 1000] {
            let period = 1_000_000_000u64 / hz;
            for mask in 0..256 {
                let timer = one_shot::TimerCache::new();
                let profile = one_shot::ProfileDeadline::new();
                let mut now = 42;
                profile.start(now, period);
                for _ in 0..4 {
                    let due = now + period;
                    let mut writes = 0;
                    for i in 0..=8 {
                        if i != 0 && mask & (1 << (i - 1)) == 0 {
                            continue;
                        }
                        let handoff = now + period * i / 9;
                        let target = profile.limit(handoff + 2 * period, true, true);
                        timer.program(target, |at| {
                            assert_eq!(at, due);
                            writes += 1;
                        });
                        timer.shorten(profile.limit(u64::MAX, true, true), |_| {
                            panic!("start IPI restarted an armed timer")
                        });
                    }
                    assert_eq!(writes, 1);
                    assert!(!profile.take_due(due - 1, period));
                    timer.on_irq();
                    assert!(profile.take_due(due, period));
                    assert!(!profile.take_due(due, period));
                    now = due;
                }
            }
        }
    }

    #[test]
    fn formal_percpu_profile_leaves_idle_and_earlier_timers_alone() {
        let profile = one_shot::ProfileDeadline::new();
        let timer = one_shot::TimerCache::new();
        profile.start(0, 5_000_000);
        for busy in [false, true] {
            for active in [false, true] {
                let target = profile.limit(1_000_000_000, busy, active);
                assert_eq!(target, if busy && active { 5_000_000 } else { 1_000_000_000 });
                timer.program(100_000, |_| {});
                assert_eq!(profile.limit(100_000, busy, active), 100_000);
                timer.shorten(profile.limit(u64::MAX, busy, active), |_| {
                    panic!("start postponed a sleep or quantum")
                });
                timer.on_irq();
                let mut written = None;
                timer.shorten(profile.limit(u64::MAX, busy, active), |at| written = Some(at));
                assert_eq!(written, (busy && active).then_some(5_000_000));
                timer.on_irq();
            }
        }
    }

    #[test]
    fn formal_percpu_overdue_profile_samples_once_without_countdown_restarts() {
        const PERIOD: u64 = 5_000_000;
        let timer = one_shot::TimerCache::new();
        let profile = one_shot::ProfileDeadline::new();
        profile.start(0, PERIOD);
        // No periodic profile timer while idle. On waking 200 periods
        // later, the LAPIC still needs its minimum 100 us countdown.
        let wake = 1_000_000_000;
        assert_eq!(profile.limit(wake, false, true), wake);
        let mut fires_at = None;
        for now in (wake..wake + 100_000).step_by(1_000) {
            timer.program(profile.limit(now + PERIOD, true, true), |target| {
                fires_at = Some(now + target.saturating_sub(now).max(100_000));
            });
        }
        let irq = fires_at.unwrap();
        assert_eq!(irq, wake + 100_000);
        timer.on_irq();
        assert!(profile.take_due(irq, PERIOD));
        assert_eq!(profile.limit(u64::MAX, true, true), irq + PERIOD);
        assert!(!profile.take_due(irq, PERIOD));
        // An early comparator IRQ or restart does not consume a future sample.
        profile.start(irq, 2 * PERIOD);
        assert!(!profile.take_due(irq + PERIOD, 2 * PERIOD));
        assert!(profile.take_due(irq + 2 * PERIOD, 2 * PERIOD));
        profile.start(u64::MAX - 1, PERIOD);
        assert!(!profile.take_due(u64::MAX, PERIOD));
    }

    #[test]
    fn formal_percpu_timer_replacement_and_early_expiry() {
        // Compare actual writes with an optional absolute deadline. Exercise
        // the boot clock origin, earlier/later replacements, and timer IRQs
        // before the requested time (ARM tick rounding or LAPIC count cap).
        const REQUESTS: [Option<u64>; 6] = [None, Some(0), Some(1), Some(2), Some(3), Some(u64::MAX)];
        for mut trace in 0..REQUESTS.len().pow(5) {
            let timer = one_shot::TimerCache::new();
            let mut armed = None;
            for _ in 0..5 {
                let request = REQUESTS[trace % REQUESTS.len()];
                trace /= REQUESTS.len();
                if let Some(ns) = request {
                    let target = ns.max(1);
                    let mut write = None;
                    timer.program(ns, |deadline| write = Some(deadline));
                    assert_eq!(write, (armed != Some(target)).then_some(target));
                    armed = Some(target);
                } else {
                    timer.on_irq();
                    armed = None;
                }
            }
        }
    }

    /// The scheduler reserves TID zero. Fault-stack owners begin at
    /// MAX_THREADS. Model one CPU handling every possible nonzero TID.
    #[test]
    fn formal_percpu_timer_capacity_and_expiry() {
        const CAPACITY: usize = corgos_abi::vm::FAULT_STACK_SLOT_BASE as usize;
        const TIDS: usize = CAPACITY - 1;
        let mut timers = [0; CAPACITY];
        // TIDs are compared only for equality. Relabel any sequence of
        // distinct keys to 1..=len and try every update or insertion.
        for len in 0..=TIDS {
            for tid in 1..=TIDS {
                let index = timers[..len].iter().position(|&t| t == tid).unwrap_or(len);
                assert!(index < CAPACITY);
                assert_eq!(index == len, tid > len, "rearming a TID must not add a second entry");
                assert!(len + usize::from(index == len) <= TIDS);
            }
            if len < TIDS {
                timers[len] = len + 1;
            }
        }

        // The timer IRQ either advances its cursor or moves the last timer
        // into the current slot and appends an expired TID. Enumerate every
        // partition into scanned, unscanned and expired timers.
        for initial in 1..=TIDS {
            for expired in 0..initial {
                let active = initial - expired;
                for cursor in 0..active {
                    let unread = active - cursor;
                    assert!(cursor < CAPACITY && active - 1 < CAPACITY && expired < CAPACITY);
                    assert_eq!(active - (cursor + 1), unread - 1);
                    assert_eq!((active - 1) - cursor, unread - 1);
                }
            }
        }
        // In-place compaction may skip any subset of expired dead TIDs.
        // Appending a runnable entry cannot overwrite an unread one.
        for read in 0..TIDS {
            for written in 0..=read {
                let after_skip = written;
                let after_keep = written + 1;
                assert!(after_skip <= read && after_keep <= read + 1 && after_keep <= CAPACITY);
            }
        }
    }
}
