//! Per-CPU one-shot timer state and the stack profiler's absolute deadline.

use core::sync::atomic::{AtomicU64, Ordering};

/// Profile start sets the first deadline on every CPU. Only a local timer
/// interrupt can advance it. Scheduling a new thread never restarts a period.
#[repr(transparent)]
pub(crate) struct ProfileDeadline(AtomicU64);

impl ProfileDeadline {
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(u64::MAX))
    }

    pub(crate) fn start(&self, now_ns: u64, period_ns: u64) {
        self.0
            .store(now_ns.saturating_add(period_ns), Ordering::Release);
    }

    /// Idle CPUs sample opportunistically on other interrupts. Leave their
    /// clocks alone until runnable work returns, even if a sample is overdue.
    #[inline]
    pub(crate) fn limit(&self, deadline_ns: u64, busy: bool, active: bool) -> u64 {
        if busy && active {
            deadline_ns.min(self.0.load(Ordering::Acquire))
        } else {
            deadline_ns
        }
    }

    /// Consume at most one sample after a long sleep or masked interrupts.
    /// A simultaneous restart supersedes the old deadline.
    #[inline]
    pub(crate) fn take_due(&self, now_ns: u64, period_ns: u64) -> bool {
        let due = self.0.load(Ordering::Acquire);
        due != u64::MAX
            && now_ns >= due
            && self
                .0
                .compare_exchange(
                    due,
                    now_ns.saturating_add(period_ns),
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_ok()
    }
}

/// Only the owning CPU accesses this cache, with local IRQs masked.
pub(crate) struct TimerCache(AtomicU64);

impl TimerCache {
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// Keep an armed deadline even after it is due. Rewriting an overdue
    /// LAPIC one-shot starts another minimum countdown on each idle entry.
    /// Frequent device IRQs can then keep the timer from ever firing.
    #[inline]
    pub(crate) fn program(&self, deadline_ns: u64, write: impl FnOnce(u64)) {
        // Reserve zero for disarmed. Even an immediate request gets a real
        // deadline, at least one nanosecond from the boot clock origin.
        let target = deadline_ns.max(1);
        if self.0.load(Ordering::Relaxed) != target {
            write(target);
            self.0.store(target, Ordering::Relaxed);
        }
    }

    /// A profile-start IPI cannot postpone an existing sleep or quantum.
    #[inline]
    pub(crate) fn shorten(&self, deadline_ns: u64, write: impl FnOnce(u64)) {
        let armed = self.0.load(Ordering::Relaxed);
        if deadline_ns != u64::MAX && (armed == 0 || deadline_ns < armed) {
            self.program(deadline_ns, write);
        }
    }

    #[inline]
    pub(crate) fn on_irq(&self) {
        // A clamped countdown or rounded comparator can fire early. Allow
        // the scheduler to arm the same absolute deadline again.
        self.0.store(0, Ordering::Relaxed);
    }
}
