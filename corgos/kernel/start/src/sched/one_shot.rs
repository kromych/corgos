//! One-shot timer state. Only the owning CPU accesses it, with local IRQs masked.

use core::sync::atomic::{AtomicU64, Ordering};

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

    #[inline]
    pub(crate) fn on_irq(&self) {
        // A clamped countdown or rounded comparator can fire early. Allow
        // the scheduler to arm the same absolute deadline again.
        self.0.store(0, Ordering::Relaxed);
    }
}
