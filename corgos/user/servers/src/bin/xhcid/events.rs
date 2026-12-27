//! Event queue and wakeup policy shared with the host-side xhcid tests.

use alloc::collections::VecDeque;
use corgos_usb::dbc::Trb;
use corgos_usb::xhci_hcd::{XhciEvent, CC_SHORT_PACKET, CC_SUCCESS};

/// A short control IN can generate two events. The Data Stage supplies the
/// residual, but the Status Stage must finish before the DMA page is reused.
pub(super) struct ControlCompletion {
    status_pa: u64,
    has_data: bool,
    short: Option<u32>,
}

impl ControlCompletion {
    pub(super) fn new(status_pa: u64, has_data: bool) -> Self {
        Self {
            status_pa,
            has_data,
            short: None,
        }
    }

    pub(super) fn observe(&mut self, trb_pa: u64, cc: u8, residual: u32) -> Option<(u8, u32)> {
        // submit_control reserves contiguous Setup, optional Data and Status
        // TRBs. Ignore late events from an earlier transfer on this EP0.
        const STRIDE: u64 = core::mem::size_of::<Trb>() as u64;
        let offset = self.status_pa.checked_sub(trb_pa)?;
        if offset == 0 {
            return Some((cc, self.short.unwrap_or(residual)));
        }
        if offset != STRIDE && !(self.has_data && offset == 2 * STRIDE) {
            return None;
        }
        if cc != CC_SUCCESS && cc != CC_SHORT_PACKET {
            return Some((cc, residual));
        }
        if self.has_data && offset == STRIDE && cc == CC_SHORT_PACKET {
            self.short = Some(residual);
        }
        None
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use corgos_usb::xhci_hcd::CC_STALL;

    #[test]
    fn control_short_keeps_data_residual_until_status() {
        let mut td = ControlCompletion::new(0x1020, true);
        assert_eq!(td.observe(0x0ff0, CC_STALL, 0), None);
        assert_eq!(td.observe(0x1030, CC_SHORT_PACKET, 20), None);
        assert_eq!(td.observe(0x1010, CC_SHORT_PACKET, 7), None);
        assert_eq!(td.observe(0x1020, CC_SUCCESS, 0), Some((CC_SUCCESS, 7)));
    }

    #[test]
    fn control_errors_terminate_only_the_current_transfer() {
        let mut td = ControlCompletion::new(0x1020, true);
        assert_eq!(td.observe(0x1010, CC_SHORT_PACKET, 3), None);
        assert_eq!(td.observe(0x1020, CC_STALL, 0).unwrap().0, CC_STALL);
        assert_eq!(
            ControlCompletion::new(0x1020, true).observe(0x1010, CC_STALL, 0),
            Some((CC_STALL, 0))
        );
        let mut empty = ControlCompletion::new(0x1020, false);
        assert_eq!(empty.observe(0x1000, CC_STALL, 0), None);
        assert_eq!(empty.observe(0x1010, CC_STALL, 0), Some((CC_STALL, 0)));
    }
}
