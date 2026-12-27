//! Event queue and wakeup policy shared with the host-side xhcid tests.

use alloc::collections::VecDeque;
use corgos_usb::xhci_hcd::XhciEvent;

/// No consumer can remove an unknown event. Count it, reporting only at
/// powers of two so a noisy controller cannot grow the queue or flood the log.
pub(super) fn queue_event(
    pending: &mut VecDeque<XhciEvent>,
    ignored: &mut u64,
    event: XhciEvent,
) -> Option<(u32, u8, u64)> {
    if let XhciEvent::Other { trb_type, cc } = event {
        *ignored = ignored.saturating_add(1);
        return ignored
            .is_power_of_two()
            .then_some((trb_type, cc, *ignored));
    }
    pending.push_back(event);
    None
}

/// Yield to IPC and other controllers after four busy passes. A scan in
/// the last pass may itself consume the next IRQ, so request another batch.
pub(super) fn service_batch(mut pass: impl FnMut() -> bool) -> bool {
    for _ in 0..4 {
        if !pass() {
            return false;
        }
    }
    true
}

/// Zero means wait indefinitely. Keep any earlier Thunderbolt wakeup.
pub(super) fn wait_timeout(retry_in: Option<u64>, follow_up: bool) -> u64 {
    match (retry_in, follow_up) {
        (Some(ns), true) => ns.clamp(1, 1_000_000),
        (None, true) => 1_000_000,
        (Some(ns), false) => ns.max(1),
        (None, false) => 0,
    }
}
