//! Emulate xHC command results using the real command and endpoint contexts.
use super::*;
use corgos_usb::xhci_hcd::{
    TRB_TYPE_CONFIGURE_EP, TRB_TYPE_RESET_EP, TRB_TYPE_SET_TR_DEQ, TRB_TYPE_STOP_EP,
};
use Command::*;
use Fault::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Command {
    Configure,
    Stop(u8),
    Reset(u8),
    Park(u8),
    Drop,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    Timeout,
    WrongSlot,
    Stuck,
    OtherRing,
    WrongCycle,
    HaltDuringStop,
    Delay(u64),
}

impl XhciHost {
    pub(super) fn set_ep(&self, slot: u8, dci: u8, state: u32, ring: u8) {
        let s = &self.hc.slots[slot as usize];
        let deq = s.rings[ring as usize].unwrap().pa | 1;
        self.set_ctx(slot, dci, state, deq);
    }

    fn set_ctx(&self, slot: u8, dci: u8, state: u32, deq: u64) {
        let s = &self.hc.slots[slot as usize];
        let off = self.hc.ctx_stride * usize::from(dci);
        assert!(off + 16 <= s.dev_ctx.len);
        let ctx = (s.dev_ctx.va + off) as *mut u32;
        // SAFETY: The mock owns the aligned, bounded output context.
        unsafe {
            *ctx = state;
            *ctx.add(2) = deq as u32;
            *ctx.add(3) = (deq >> 32) as u32;
        }
    }

    pub(super) fn wait_cmd(&mut self, pa: u64, ms: u64) -> Result<(u8, u8), i32> {
        assert!((1..=100).contains(&ms));
        let ring = self.hc.cmd_ring;
        let last = (ring.enq + PAGE_TRBS - 2) % (PAGE_TRBS - 1);
        assert_eq!(pa, ring.pa + 16 * last as u64);
        // SAFETY: The checked address is a TRB in the identity-mapped mock command ring.
        let trb = unsafe { std::ptr::read_volatile(pa as *const Trb) };
        assert_eq!(trb.cycle(), ring.cycle ^ (ring.enq == 0));
        let slot = (trb.control >> 24) as u8;
        let dci = ((trb.control >> 16) & 31) as u8;
        let op = match trb.trb_type() {
            TRB_TYPE_STOP_EP => Stop(dci),
            TRB_TYPE_RESET_EP => Reset(dci),
            TRB_TYPE_SET_TR_DEQ => Park(dci),
            TRB_TYPE_CONFIGURE_EP => {
                assert_eq!(trb.param, self.hc.input_ctx.pa);
                // SAFETY: The input context starts with the Drop and Add masks.
                let [drop, add] = unsafe { *(self.hc.input_ctx.va as *const [u32; 2]) };
                let mask = self.devices[slot as usize - 1].bt_ports.unwrap().mask();
                if drop != 0 {
                    assert_eq!((drop, add), (mask, 1));
                    Drop
                } else {
                    assert_eq!(add, mask | 1);
                    Configure
                }
            }
            _ => panic!("unexpected command"),
        };
        self.commands.push((op, ms));
        let fault = self.fault.filter(|(c, _)| *c == op).map(|(_, f)| f);
        match fault {
            Some(Timeout) => return Err(-ETIMEDOUT),
            Some(Delay(n)) => sys::TIME.set(sys::clock_ns() + n * 1_000_000),
            Some(HaltDuringStop) => {
                self.set_ep(slot, dci, 2, dci);
                return Ok((slot, 19)); // Context State Error
            }
            _ => {}
        }
        match op {
            Park(_) => {
                assert_eq!(self.hc.endpoint_state(slot, dci), 3);
                let ep = self.hc.slots[slot as usize].rings[dci as usize].unwrap();
                assert_eq!(trb.param, ep.pa + 16 * ep.enq as u64 + u64::from(ep.cycle));
                if fault != Some(Stuck) {
                    self.set_ctx(
                        slot,
                        dci,
                        3,
                        trb.param ^ u64::from(fault == Some(WrongCycle)),
                    );
                }
            }
            Configure | Drop => {
                for ep in self.devices[slot as usize - 1]
                    .bt_ports
                    .unwrap()
                    .endpoints()
                {
                    if op == Drop {
                        assert_eq!(self.hc.endpoint_state(slot, ep.dci), 3);
                    }
                    if fault != Some(Stuck) {
                        self.set_ep(slot, ep.dci, u32::from(op == Configure), ep.dci);
                    }
                }
            }
            Stop(_) | Reset(_) => {
                let state = self.hc.endpoint_state(slot, dci);
                assert!(matches!((op, state), (Stop(_), 1) | (Reset(_), 2)));
                if fault != Some(Stuck) {
                    let source = if fault == Some(OtherRing) { 1 } else { dci };
                    self.set_ep(slot, dci, 3, source);
                }
                if op == Stop(dci) {
                    self.pending.push_back(XhciEvent::Transfer {
                        slot_id: slot,
                        dci,
                        trb_pa: self.hc.slots[slot as usize].rings[dci as usize].unwrap().pa,
                        cc: 26, // A forced Stopped event can outlive the previous TD.
                        residual: 0,
                    });
                }
            }
        }
        Ok((slot + u8::from(fault == Some(WrongSlot)), CC_SUCCESS))
    }
}

#[test]
fn detach_stops_in_and_out_before_drop_and_shares_one_deadline() {
    let mut backing = alloc_aligned_dma_backing(64);
    let mut h = XhciHost::new(&mut backing, DONGLE);
    let base = h.arena.used_pages();
    let g = h.attach();
    h.page[..ACL.len()].copy_from_slice(ACL);
    assert_eq!(h.status(wire::send_acl(g, 9, ACL.len())), 0);
    h.fault = Some((Stop(3), Delay(37)));
    assert_eq!(h.status(wire::detach(g)), 0);
    assert_eq!(
        h.commands,
        [
            (Configure, 100),
            (Stop(3), 100),
            (Stop(5), 63),
            (Stop(4), 63),
            (Drop, 63)
        ]
    );
    assert!(h.pending.is_empty());
    assert_eq!(h.arena.used_pages(), base);
    for dci in [3, 4, 5] {
        assert!(h.hc.slots[1].rings[dci].is_none());
    }
}

#[test]
fn halted_and_already_stopped_endpoints_are_not_stopped_again() {
    let mut backing = alloc_aligned_dma_backing(64);
    let mut h = XhciHost::new(&mut backing, (0x33fa, 0x0010));
    let g = h.attach();
    h.set_ep(1, 5, 2, 5);
    h.set_ep(1, 4, 3, 4);
    h.fault = Some((Stop(3), HaltDuringStop));
    assert_eq!(h.status(wire::detach(g)), 0);
    assert_eq!(
        h.commands.iter().map(|(c, _)| *c).collect::<Vec<_>>(),
        [Configure, Stop(3), Reset(3), Reset(5), Drop]
    );
}

#[test]
fn composite_barrot_still_drops_and_resynchronizes() {
    let mut backing = alloc_aligned_dma_backing(64);
    let id = (0x33fa, 0x0010);
    let mut h = XhciHost::new(&mut backing, id);
    let (mut dev, raw) = descriptors(id);
    dev.b_device_class = 0xef;
    dev.b_device_sub_class = 2;
    h.devices[0].bt_ports = classify(&dev, &raw, 1);
    let base = h.arena.used_pages();
    let g = h.attach();
    assert_eq!(h.status(wire::detach(g)), 0);
    assert_eq!(h.arena.used_pages(), base);
    assert_eq!(h.commands.last().unwrap().0, Drop);
    h.attach();
    assert_eq!(h.clear_toggles(), wire::IDLE_NS);
}

#[test]
fn uncertain_stop_or_drop_preserves_dma_until_slot_disable() {
    for (op, fault) in [
        (Stop(3), Delay(100)),
        (Stop(5), Timeout),
        (Stop(5), WrongSlot),
        (Stop(4), Stuck),
        (Stop(4), OtherRing),
        (Reset(3), Timeout),
        (Park(3), WrongCycle),
        (Park(5), Stuck),
        (Park(4), Timeout),
        (Park(4), WrongSlot),
        (Drop, WrongSlot),
        (Drop, Stuck),
    ] {
        let mut backing = alloc_aligned_dma_backing(64);
        let id = if matches!(op, Park(_)) {
            (0x33fa, 0x0010)
        } else {
            DONGLE
        };
        let mut h = XhciHost::new(&mut backing, id);
        let base = h.arena.used_pages();
        let g = h.attach();
        if op == Reset(3) {
            h.set_ep(1, 3, 2, 3);
        }
        h.fault = Some((op, fault));
        assert_eq!(h.status(wire::detach(g)), -EIO);
        assert_eq!(h.commands.last().unwrap().0, op);
        assert_eq!(h.status(wire::recv(g, 9)), -ENODEV);
        assert_eq!(h.status(wire::attach(id.0, id.1)), -EBUSY);
        assert_eq!(h.arena.used_pages(), base + 4);
        bluetooth::disabled(&mut h, 1);
        h.hc.reclaim_slot_dma(1, &mut h.arena);
        assert!(h.arena.used_pages() < base);
    }
}

#[test]
fn parked_slot_revalidates_cursor_and_rejects_stale_input() {
    let mut backing = alloc_aligned_dma_backing(64);
    let id = (0x33fa, 0x0010);
    let mut h = XhciHost::new(&mut backing, id);
    let base = h.arena.used_pages();
    let old = h.attach();
    h.input(3, &[7, 0]);
    let late = *h.pending.front().unwrap();
    assert_eq!(h.status(wire::detach(old)), 0);
    assert!(h.pending.is_empty());
    assert!(h.bluetooth.is_empty());
    assert_eq!(h.arena.used_pages(), base + 3);
    h.pending.push_back(late);
    let g = h.attach();
    assert_ne!(g, old);
    assert!(h.pending.is_empty());
    h.set_ep(1, 3, 1, 3);
    h.set_ep(1, 5, 1, 5);
    assert_eq!(h.status(wire::recv(old, 9)), -ENODEV);
    assert_eq!(h.status(wire::recv(g, 9)), -EAGAIN);
    h.input(3, &[8, 0]);
    h.advance();
    assert_eq!(h.status(wire::recv(g, 9)), 0);
    assert_eq!(&h.page[..2], &[8, 0]);
    assert_eq!(h.status(wire::detach(g)), 0);
    h.set_ep(1, 3, 3, 5); // corrupt parked identity
    assert_eq!(h.status(wire::attach(id.0, id.1)), -EIO);
    assert_eq!(h.status(wire::attach(id.0, id.1)), -ENODEV);
    assert_eq!(h.arena.used_pages(), base + 3);
    bluetooth::disabled(&mut h, 1);
    h.hc.reclaim_slot_dma(1, &mut h.arena);
    assert!(h.arena.used_pages() < base);
}
