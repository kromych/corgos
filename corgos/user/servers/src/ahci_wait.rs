//! Deadlines for a single issued AHCI command. No polling while the port is idle.

const RECHECK_NS: u64 = 250_000_000;

/// The slot owns its DMA buffer until completion. None means that the port
/// must be taken offline. A notification alone never proves completion.
pub fn wait_for_slot(
    timeout_ns: u64,
    mut poll: impl FnMut() -> Option<bool>,
    now: impl Fn() -> u64,
    mut wait: impl FnMut(u64),
) -> Option<bool> {
    let deadline = now().saturating_add(timeout_ns);
    loop {
        if let Some(ok) = poll() {
            return Some(ok);
        }
        let remaining = deadline.saturating_sub(now());
        if remaining == 0 {
            return None;
        }
        wait(remaining.min(RECHECK_NS));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn a_missing_irq_does_not_hide_completion_or_error() {
        let now = Cell::new(0);
        for ok in [false, true] {
            now.set(0);
            let result = wait_for_slot(
                2 * RECHECK_NS,
                || (now.get() >= 1).then_some(ok),
                || now.get(),
                |ns| now.set(now.get() + ns),
            );
            assert_eq!(result, Some(ok));
            assert_eq!(now.get(), RECHECK_NS);
        }
    }

    #[test]
    fn spurious_irqs_do_not_extend_the_deadline_of_a_stuck_command() {
        for wake in [1, 7, 100] {
            let now = Cell::new(0);
            let result = wait_for_slot(
                11,
                || None,
                || now.get(),
                |ns| {
                    assert!(ns > 0);
                    now.set(now.get() + ns.min(wake));
                },
            );
            assert_eq!(result, None);
            assert_eq!(now.get(), 11);
        }
    }

    #[test]
    fn check_slot_once_more_at_the_deadline() {
        let now = Cell::new(0);
        let result = wait_for_slot(
            RECHECK_NS + 1,
            || (now.get() > RECHECK_NS).then_some(true),
            || now.get(),
            |ns| now.set(now.get() + ns),
        );
        assert_eq!(result, Some(true));
        assert_eq!(now.get(), RECHECK_NS + 1);
    }
}
