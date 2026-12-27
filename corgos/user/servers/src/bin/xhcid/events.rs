//! Event queue and wakeup policy shared with the host-side xhcid tests.

use alloc::{collections::VecDeque, vec::Vec};
use corgos_abi::posix::{EIO, ENOMEM};
use corgos_usb::dbc::Trb;
use corgos_usb::xhci_hcd::{DmaArena, DmaSlice, XhciEvent, CC_SHORT_PACKET, CC_SUCCESS};

pub(super) fn completed(slot: u8, result: Result<(u8, u8), i32>) -> bool {
    matches!(result, Ok((s, CC_SUCCESS)) if s == slot)
}

/// EP0 normally shares one page across all slots. Never reuse it or submit
/// another transfer on that slot if endpoint recovery was inconclusive.
#[derive(Default)]
pub(super) struct ControlPages {
    shared: Option<DmaSlice>,
    held: Vec<(u8, Option<DmaSlice>)>,
}

impl ControlPages {
    pub(super) fn get(&mut self, slot: u8, arena: &mut DmaArena) -> Result<DmaSlice, i32> {
        if self.held.iter().any(|(s, _)| *s == slot) {
            return Err(-EIO);
        }
        if self.shared.is_none() {
            self.shared = arena.alloc_pages(1);
        }
        self.shared.ok_or(-ENOMEM)
    }

    pub(super) fn quarantine(&mut self, slot: u8, has_data: bool) {
        // An asynchronous no-data TD can fail after another slot has
        // quarantined the staging page. This EP0 must still stay disabled.
        let page = if has_data { self.shared.take() } else { None };
        self.held.push((slot, page));
    }

    pub(super) fn disabled(&mut self, slot: u8, arena: &mut DmaArena) {
        if let Some(idx) = self.held.iter().position(|(s, _)| *s == slot) {
            if let Some(page) = self.held.swap_remove(idx).1 {
                arena.free_pages(page);
            }
        }
    }
}

/// Keep the deepest-first teardown order and only remember successfully
/// disabled slots. A sibling's success says nothing about outstanding DMA.
pub(super) fn disable_slots(slots: &mut Vec<(usize, u8)>, mut disable: impl FnMut(u8) -> bool) {
    slots.sort_by_key(|a| core::cmp::Reverse(a.0));
    slots.retain(|&(_, slot)| disable(slot));
}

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

    pub(super) fn take(
        &mut self,
        slot: u8,
        pending: &mut VecDeque<XhciEvent>,
    ) -> Option<(u8, u32)> {
        let mut matched = None;
        pending.retain(|ev| {
            if let XhciEvent::Transfer {
                trb_pa,
                slot_id,
                dci: 1,
                cc,
                residual,
            } = *ev
            {
                if matched.is_none() && slot_id == slot {
                    matched = self.observe(trb_pa, cc, residual);
                    return false;
                }
            }
            true
        });
        matched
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
    fn slot_dma_waits_for_matching_completion_and_ep0_failure_is_isolated() {
        let mut backing = alloc::vec![0u8; 3 * 4096];
        let va = (backing.as_mut_ptr() as usize + 4095) & !4095;
        // SAFETY: backing holds two complete pages following the aligned start.
        let mut arena = unsafe { DmaArena::new(va, 0x10000, 8192) };
        let mut pages = ControlPages::default();
        let old = pages.get(1, &mut arena).unwrap();
        pages.quarantine(1, true);
        assert_eq!(pages.get(1, &mut arena).unwrap_err(), -EIO);
        assert_ne!(pages.get(2, &mut arena).unwrap().pa, old.pa);
        let mut slots = alloc::vec![(1, 1), (3, 2), (3, 3), (3, 4)];
        disable_slots(&mut slots, |s| completed(s, match s {
            1 => Err(-EIO),
            2 => Ok((2, CC_SUCCESS)),
            3 => Ok((2, CC_SUCCESS)),
            _ => Ok((4, CC_STALL)),
        }));
        assert_eq!(slots, [(3, 2)]);
        pages.disabled(2, &mut arena);
        assert_eq!(arena.used_pages(), 2);
        pages.disabled(1, &mut arena);
        assert_eq!(arena.used_pages(), 1);
    }

    #[test]
    fn no_data_failure_quarantines_ep0_without_claiming_another_slots_dma() {
        let mut backing = alloc::vec![0u8; 3 * 4096];
        let va = (backing.as_mut_ptr() as usize + 4095) & !4095;
        // SAFETY: backing holds two complete pages following the aligned start.
        let mut arena = unsafe { DmaArena::new(va, 0x10000, 8192) };
        let mut pages = ControlPages::default();
        let shared = pages.get(1, &mut arena).unwrap();
        pages.quarantine(1, false);
        assert_eq!(pages.get(1, &mut arena).unwrap_err(), -EIO);
        assert_eq!(pages.get(2, &mut arena).unwrap().pa, shared.pa);
        pages.quarantine(2, true);
        pages.quarantine(3, false);
        assert_eq!(pages.get(3, &mut arena).unwrap_err(), -EIO);
        pages.disabled(1, &mut arena);
        pages.disabled(3, &mut arena);
        assert_eq!(arena.used_pages(), 1);
        pages.disabled(2, &mut arena);
        assert_eq!(arena.used_pages(), 0);
    }

    #[test]
    fn control_short_keeps_data_residual_until_status() {
        let mut td = ControlCompletion::new(0x1020, true);
        assert_eq!(td.observe(0x0ff0, CC_STALL, 0), None);
        assert_eq!(td.observe(0x1030, CC_SHORT_PACKET, 20), None);
        assert_eq!(td.observe(0x1010, CC_SHORT_PACKET, 7), None);
        assert_eq!(td.observe(0x1020, CC_SUCCESS, 0), Some((CC_SUCCESS, 7)));
    }

    #[test]
    fn short_uvc_probe_is_not_padded_by_successful_status() {
        for requested in [34, 48] {
            let mut td = ControlCompletion::new(0x1020, true);
            assert_eq!(td.observe(0x1010, CC_SHORT_PACKET, requested - 26), None);
            let (cc, residual) = td.observe(0x1020, CC_SUCCESS, 0).unwrap();
            assert_eq!((cc, requested - residual), (CC_SUCCESS, 26));
        }
    }

    #[test]
    fn delayed_status_matches_only_its_ep0_and_trb() {
        let event = |slot_id, dci, trb_pa| XhciEvent::Transfer {
            slot_id,
            dci,
            trb_pa,
            cc: CC_SUCCESS,
            residual: 0,
        };
        let hid = event(1, 5, 0x1020);
        let other = event(2, 1, 0x1020);
        let mut pending = VecDeque::from([event(1, 1, 0x1000), hid, other]);
        let mut completion = ControlCompletion::new(0x1020, false);
        assert_eq!(completion.take(1, &mut pending), None);
        assert_eq!(pending, [hid, other]);
        pending.push_back(event(1, 1, 0x1020));
        assert_eq!(completion.take(1, &mut pending), Some((CC_SUCCESS, 0)));
        assert_eq!(pending, [hid, other]);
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
