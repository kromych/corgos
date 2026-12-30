//! Reproduce the laptop USB routes. Descriptors, clock and interrupts are
//! synthetic. Use the same endpoint numbers on every controller.

use super::*;

const A: (u16, u16) = (0x33fa, 0x0010);
const B: (u16, u16) = (0x2357, 0x0604);

fn hub_port(root: u8, child: u8) -> SlotTopology {
    SlotTopology::root(root, 3)
        .child(8, false, child, 1)
        .unwrap()
}

fn x1(backing: &mut [u8]) -> XhciHost {
    let mut h = XhciHost::new_at(backing, X1, SlotTopology::root(7, 1));
    h.add(A, SlotTopology::root(1, 1));
    h.add(B, hub_port(3, 1));
    h
}

fn attach_three(hosts: &mut [XhciHost], serial: &mut u64, routes: [(u8, u8, u32); 3]) -> [u64; 3] {
    let rows = request(hosts, serial, wire::controllers(9)).1;
    assert_eq!(rows.len(), 3);
    let mut generations = [0; 3];
    for (i, row) in rows.iter().enumerate() {
        assert_eq!((row.bus, row.port, row.route), routes[i]);
        let attach = wire::attach_at(row.vid, row.pid, row.id);
        let reply = request(hosts, serial, attach).0;
        assert_eq!((reply.words[0], reply.words[4]), (0, row.id));
        let generation = reply.words[1];
        assert_ne!(generation, 0);
        assert!(!generations.contains(&generation));
        assert!(!rows.iter().any(|r| r.id == generation));
        generations[i] = generation;
        assert_eq!(request(hosts, serial, attach).0.words[0] as i32, -EBUSY);
    }
    assert_eq!(request(hosts, serial, wire::controllers(9)).1, rows);
    generations
}

fn x1_leases(h: &mut XhciHost) -> [u64; 3] {
    let mut serial = 0;
    let generations = attach_three(
        std::slice::from_mut(h),
        &mut serial,
        [(1, 7, 0), (1, 1, 0), (1, 3, 1)],
    );
    h.serial = serial;
    generations
}

#[test]
fn three_leases_on_one_bus_keep_in_and_out_transfers_separate() {
    let mut backing = alloc_aligned_dma_backing(64);
    let mut h = x1(&mut backing);
    let base = h.arena.used_pages();
    let generations = x1_leases(&mut h);
    assert_eq!(h.arena.used_pages(), base + 3 * 4);
    for (i, g) in generations.into_iter().enumerate() {
        h.page[..RESET.len()].copy_from_slice(RESET);
        assert_eq!(h.status(wire::send_command(g, 9, RESET.len())), 0);
        h.page[..ACL.len()].copy_from_slice(ACL);
        h.page[5] = i as u8;
        assert_eq!(h.status(wire::send_acl(g, 9, ACL.len())), 0);
    }
    for slot in [2, 3, 1] {
        let (_, trb) = h.trb_for(slot, 4, 0);
        assert_eq!(trb.status & 0x1ffff, ACL.len() as u32);
        // SAFETY: A live OUT TRB owns this payload in the identity-mapped mock arena.
        assert_eq!(unsafe { *((trb.param + 5) as *const u8) }, slot - 1);
        h.complete_for(slot, 1, CC_SUCCESS, 0);
        h.complete_for(slot, 4, CC_SUCCESS, 0);
        h.input_for(slot, 5, &[slot, 32, 1, 0, slot + 8]);
        h.input_for(slot, 3, &[0x0e, 4, 1, 3, 12, slot]);
    }
    assert_eq!(h.advance(), wire::IDLE_NS);
    assert!(h.pending.is_empty());
    for slot in [3, 1, 2] {
        let g = generations[(slot - 1) as usize];
        let read = wire::recv(g, 9);
        assert_eq!(h.call(read).words[..4], [0, g, wire::EVENT, 6]);
        assert_eq!(h.page[5], slot);
        assert_eq!(h.call(read).words[..4], [0, g, wire::ACL, 5]);
        assert_eq!(h.page[4], slot + 8);
        assert_eq!(h.status(read), -EAGAIN);
    }
    for g in generations {
        assert_eq!(h.status(wire::detach(g)), 0);
        assert_eq!(h.status(wire::recv(g, 9)), -ENODEV);
    }
    assert_eq!(h.arena.used_pages(), base + 3); // parked Barrot rings
}

#[test]
fn failed_toggle_reset_quarantines_only_its_own_lease() {
    for timeout in [false, true] {
        let mut backing = alloc_aligned_dma_backing(64);
        let mut h = x1(&mut backing);
        // The middle device uses generic reattachment, without Barrot parking.
        (h.devices[1].vid, h.devices[1].pid) = DONGLE;
        let base = h.arena.used_pages();
        let [left, victim, right] = x1_leases(&mut h);
        assert_eq!(h.status(wire::detach(victim)), 0);
        let attach = wire::attach(DONGLE.0, DONGLE.1);
        let reply = h.call(attach);
        assert_eq!(reply.words[0], 0);
        let next = reply.words[1];
        assert_ne!(next, victim);
        let first = h.trb_for(2, 1, 0).0;
        assert_eq!(h.status(wire::recv(next, 9)), -EAGAIN);
        h.page[..RESET.len()].copy_from_slice(RESET);
        assert_eq!(h.status(wire::send_command(next, 9, RESET.len())), -EBUSY);
        h.page[..ACL.len()].copy_from_slice(ACL);
        assert_eq!(h.status(wire::send_acl(next, 9, ACL.len())), -EBUSY);
        assert_eq!(h.status(wire::detach(next)), -EBUSY);
        h.complete_for(2, 1, CC_SUCCESS, 0);
        h.input_for(1, 3, &[1, 0]);
        h.input_for(3, 3, &[3, 0]);
        assert_eq!(h.advance(), 1_000_000_000);
        for (slot, g) in [(1, left), (3, right)] {
            assert_eq!(h.status(wire::recv(g, 9)), 0);
            assert_eq!(h.page[0], slot);
        }
        // The preceding Status Stage is two TRBs back. A no-data request
        // must not mistake that late event for its own Setup failure.
        assert_eq!(h.trb_for(2, 1, 0).0, first + 32);
        h.pending.push_back(XhciEvent::Transfer {
            trb_pa: first,
            slot_id: 2,
            dci: 1,
            cc: CC_STALL,
            residual: 0,
        });
        assert_eq!(h.advance(), 1_000_000_000);
        if timeout {
            sys::TIME.set(1 + 1_000_000_000);
        } else {
            h.complete_for(2, 1, CC_STALL, 0);
        }
        h.advance();
        assert_eq!(h.status(wire::recv(next, 9)), -ENODEV);
        assert_eq!(h.status(attach), -EBUSY);
        assert_eq!(h.arena.used_pages(), base + 12);
        for g in [left, right] {
            assert_eq!(h.status(wire::detach(g)), 0);
        }
        assert_eq!(h.arena.used_pages(), base + 4);
        bluetooth::disabled(&mut h, 2);
        h.hc.reclaim_slot_dma(2, &mut h.arena);
        assert!(h.arena.used_pages() < base);
    }
}

#[test]
fn unplug_or_write_timeout_in_middle_does_not_stall_neighbors() {
    for unplug in [false, true] {
        let mut backing = alloc_aligned_dma_backing(64);
        let mut h = x1(&mut backing);
        let base = h.arena.used_pages();
        let [left, victim, right] = x1_leases(&mut h);
        h.page[..ACL.len()].copy_from_slice(ACL);
        assert_eq!(h.status(wire::send_acl(victim, 9, ACL.len())), 0);
        assert_eq!(h.advance(), 1_000_000_000);
        if unplug {
            h.disconnected = Some(2);
        } else {
            sys::TIME.set(1 + 1_000_000_000);
        }
        h.input_for(1, 3, &[1, 0]);
        h.input_for(3, 3, &[3, 0]);
        assert_eq!(h.advance(), wire::IDLE_NS - (sys::clock_ns() - 1));
        assert_eq!(h.status(wire::recv(victim, 9)), -ENODEV);
        if unplug {
            assert_eq!(h.arena.used_pages(), base + 12);
            assert_eq!(h.devices[1].bt_id, 0);
            bluetooth::disabled(&mut h, 2);
            h.hc.reclaim_slot_dma(2, &mut h.arena);
            let topo = SlotTopology::root(1, 1);
            h.hc.submit_address_device_topo(2, topo, &mut h.arena)
                .unwrap();
        }
        assert_eq!(h.arena.used_pages(), base + 8);
        for (slot, g) in [(1, left), (3, right)] {
            assert_eq!(h.status(wire::recv(g, 9)), 0);
            assert_eq!(h.page[0], slot);
            h.input_for(slot, 5, ACL);
        }
        assert_eq!(h.advance(), wire::IDLE_NS);
        for g in [right, left] {
            assert_eq!(h.call(wire::recv(g, 9)).words[2], wire::ACL);
            assert_eq!(h.status(wire::detach(g)), 0);
        }
        assert_eq!(h.arena.used_pages(), base);
    }
}

#[test]
fn quarantined_ep0_counts_against_limit_but_only_locks_its_slot() {
    let mut backing = alloc_aligned_dma_backing(64);
    let mut h = x1(&mut backing);
    let [left, victim, right] = x1_leases(&mut h);
    h.add(DONGLE, SlotTopology::root(5, 1));
    let fourth = wire::attach(DONGLE.0, DONGLE.1);
    let full = h.arena.used_pages();
    assert_eq!(h.status(fourth), -EBUSY);
    assert_eq!(h.arena.used_pages(), full);
    h.page[..RESET.len()].copy_from_slice(RESET);
    assert_eq!(h.status(wire::send_command(victim, 9, RESET.len())), 0);
    assert_eq!(h.status(wire::detach(victim)), -EBUSY);
    sys::TIME.set(1 + h.advance());
    h.advance();
    assert_eq!(h.status(wire::recv(victim, 9)), -ENODEV);
    assert_eq!(h.status(fourth), -EBUSY);
    assert_eq!(h.status(wire::detach(left)), 0);
    assert_eq!(h.status(wire::attach(A.0, A.1)), -EBUSY);
    let next = h.call(fourth);
    assert_eq!(next.words[0], 0);
    assert_eq!(h.arena.used_pages(), full);
    h.input_for(4, 5, ACL);
    h.input_for(3, 3, &[3, 0]);
    h.advance();
    assert_eq!(h.call(wire::recv(right, 9)).words[2], wire::EVENT);
    assert_eq!(h.call(wire::recv(next.words[1], 9)).words[2], wire::ACL);
    assert_eq!(h.status(wire::detach(next.words[1])), 0);
    assert_eq!(h.status(wire::detach(right)), 0);
    assert_eq!(h.arena.used_pages(), full - 8);
    bluetooth::disabled(&mut h, 2);
    h.hc.reclaim_slot_dma(2, &mut h.arena);
    assert!(h.bluetooth.is_empty());
    assert!(h.arena.used_pages() < full - 12);
}

#[test]
fn overlapping_slot_numbers_across_buses_use_global_generation() {
    let mut internal = alloc_aligned_dma_backing(64);
    let mut external = alloc_aligned_dma_backing(64);
    let mut hosts = [
        XhciHost::new_at(&mut internal, DELL, SlotTopology::root(7, 1)),
        XhciHost::new_at(&mut external, A, hub_port(1, 1)),
    ];
    hosts[1].bus_num = 2;
    hosts[1].add(B, hub_port(1, 2));
    let base = hosts.each_ref().map(|h| h.arena.used_pages());
    let mut serial = 0;
    let [dell, a, b] = attach_three(&mut hosts, &mut serial, [(1, 7, 0), (2, 1, 1), (2, 1, 2)]);
    hosts[0].input_for(1, 3, &[1, 0]);
    hosts[1].input_for(1, 3, &[2, 1, 0]);
    hosts[1].input_for(2, 5, ACL);
    assert_eq!(bluetooth::advance(&mut hosts), Some(wire::IDLE_NS));
    for (g, kind, n) in [
        (a, wire::EVENT, 3),
        (dell, wire::EVENT, 2),
        (b, wire::ACL, 6),
    ] {
        let reply = request(&mut hosts, &mut serial, wire::recv(g, 9)).0;
        assert_eq!(reply.words[..4], [0, g, kind, n]);
    }
    assert_eq!(
        request(&mut hosts, &mut serial, wire::detach(a)).0.words[0],
        0
    );
    assert_eq!(hosts[1].arena.used_pages(), base[1] + 4 + 3);
    let old = wire::recv(a, 9);
    assert_eq!(
        request(&mut hosts, &mut serial, old).0.words[0] as i32,
        -ENODEV
    );
    hosts[0].input_for(1, 5, ACL);
    hosts[1].input_for(2, 3, &[1, 0]);
    bluetooth::advance(&mut hosts);
    for (g, kind) in [(dell, wire::ACL), (b, wire::EVENT)] {
        let reply = request(&mut hosts, &mut serial, wire::recv(g, 9)).0;
        assert_eq!((reply.words[0], reply.words[2]), (0, kind));
        assert_eq!(
            request(&mut hosts, &mut serial, wire::detach(g)).0.words[0],
            0
        );
    }
    assert_eq!(
        hosts.each_ref().map(|h| h.arena.used_pages()),
        [base[0], base[1] + 3]
    );
}
