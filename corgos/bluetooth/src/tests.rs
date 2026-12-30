use super::replay::*;
use super::*;
use alloc::vec;

#[test]
fn guest_transcript() {
    self_test().unwrap();
}

fn ready() -> (Host, u64) {
    let mut h = Host::new();
    let id = initialize(&mut h, 0).unwrap();
    (h, id)
}

#[test]
fn static_address_is_set_before_ready_and_used_in_both_roles() {
    let local = Address {
        bytes: [1, 2, 3, 4, 5, 0xc6],
        random: true,
    };
    let mut h = Host::new();
    for phase in 0..3 {
        let id = initialize_with_address(&mut h, 0, Some(local.bytes)).unwrap();
        assert_eq!(h.local_address(), local);
        assert_eq!(h.controller().address, [6, 5, 4, 3, 2, 1]);
        let (op, offset) = match phase {
            0 => {
                h.advertise(0, 5000).unwrap();
                (6, 5)
            }
            1 => {
                h.scan(0, 5000).unwrap();
                (11, 5)
            }
            _ => {
                h.connect(
                    0,
                    Address {
                        random: false,
                        bytes: [2; 6],
                    },
                )
                .unwrap();
                (13, 12)
            }
        };
        let Some(Tx::Command(packet)) = h.take_tx(0) else {
            panic!("missing address selection")
        };
        assert_eq!(packet[..2], [op, 32]);
        assert_eq!(packet[3 + offset], 1);
        h.detach(id).unwrap();
    }
    initialize(&mut h, 0).unwrap();
    assert!(!h.local_address().random);
}

fn live() -> (Host, u64) {
    let (mut host, id) = ready();
    connected(&mut host, id, 0).unwrap();
    (host, id)
}

#[test]
fn failed_reset_and_partial_headers_retire_the_generation() {
    let mut h = Host::new();
    assert_eq!(h.scan(0, 5), Err(Error::Detached));
    let id = h.attach(0).unwrap();
    assert_eq!(h.take_tx(0), Some(Tx::Command(vec![3, 12, 0])));
    assert_eq!(
        h.feed_event(id, 0, &[14, 4, 1, 3, 12, 1]),
        Err(Error::Controller(1))
    );
    assert_eq!(h.state(), State::Fault);
    assert_eq!(h.pop_event(), Some(Event::Error(Error::Controller(1))));
    assert_eq!(h.attach(0), Err(Error::Busy));
    h.detach(id).unwrap();
    let next = initialize(&mut h, 0).unwrap();
    assert_eq!(
        h.feed_event(id, 0, &[14, 4, 1, 3, 12, 0]),
        Err(Error::Stale)
    );
    h.feed_event(next, 1, &[14]).unwrap();
    assert_eq!(h.deadline_ms(), Some(1 + COMMAND_MS));
    h.tick(1 + COMMAND_MS);
    assert_eq!(h.state(), State::Fault);
    h.detach(next).unwrap();
    let next = initialize(&mut h, 5_000).unwrap();
    assert_eq!(
        h.feed_acl(next, 5_000, &[0, 0, 255, 255]),
        Err(Error::Overflow)
    );
}

#[test]
fn command_zero_credits_spurious_events_and_timeout() {
    let (mut h, id) = ready();
    h.feed_event(id, 0, &[14, 3, 0, 0, 0]).unwrap();
    h.scan(0, 100).unwrap();
    assert_eq!(h.take_tx(0), None);
    h.feed_event(id, 1, &[14, 4, 1, 11, 32, 0]).unwrap(); // unsent
    assert_eq!(h.take_tx(1), None);
    h.feed_event(id, 1, &[15, 4, 0, 1, 0, 0]).unwrap();
    assert!(matches!(h.take_tx(1), Some(Tx::Command(_))));
    h.feed_event(id, 2, &[14, 4, 1, 12, 32, 0]).unwrap(); // different command
    assert_eq!(h.take_tx(2), None);
    h.tick(COMMAND_MS);
    assert_eq!(h.state(), State::Fault);
    assert_eq!(h.pop_event(), Some(Event::Error(Error::Timeout)));
}

#[test]
fn le_only_uses_dedicated_buffers() {
    let mut h = Host::new();
    let id = h.attach(0).unwrap();
    for (cmd, reply) in [
        (&[3, 12, 0][..], &[][..]),
        (&[1, 16, 0], &[6, 0, 0, 6, 0, 0, 0, 0]),
        (&[3, 16, 0], &[0, 0, 0, 0, 0x60, 0, 0, 0]),
        (&[3, 32, 0], &[0; 8]),
        (&[9, 16, 0], &[1; 6]),
        (&[2, 32, 0], &[251, 0, 12]),
    ] {
        complete(&mut h, id, 0, cmd, reply).unwrap();
    }
    assert_eq!(h.controller().acl_length, 251);
    assert_eq!(h.controller().acl_packets, 12);
    assert_eq!(
        h.take_tx(0),
        Some(Tx::Command(vec![1, 12, 8, 0x90, 0x80, 0, 0, 0, 0, 0, 32]))
    );
}

#[test]
fn scan_cancel_before_and_after_enable() {
    for step in 0..=4 {
        let (mut h, id) = ready();
        assert_eq!(h.scan(0, 0), Err(Error::Invalid));
        assert_eq!(h.scan(0, MAX_SCAN_MS + 1), Err(Error::Invalid));
        h.scan(0, MAX_SCAN_MS).unwrap();
        assert_eq!(h.connect(0, PEER), Err(Error::Busy));
        for command in [11, 12].into_iter().take(step / 2) {
            assert!(h.take_tx(0).is_some());
            h.feed_event(id, 0, &[14, 4, 1, command, 32, 0]).unwrap();
        }
        if step % 2 == 1 {
            assert!(h.take_tx(0).is_some());
        }
        h.cancel(1).unwrap();
        if step % 2 == 1 {
            h.feed_event(id, 1, &[14, 4, 1, 11 + (step / 2) as u8, 32, 0])
                .unwrap();
        }
        if step >= 3 {
            complete(&mut h, id, 2, &[12, 32, 2, 0, 0], &[]).unwrap();
        }
        if step == 4 {
            assert_eq!(h.pop_event(), Some(Event::ScanStarted));
        }
        assert_eq!(h.pop_event(), Some(Event::ScanStopped));
        assert_eq!(h.state(), State::Ready);
        assert_eq!(h.take_tx(3), None);
    }
}

#[test]
fn scan_bounds_coalesced_reports_and_name_priority() {
    let (mut h, id) = ready();
    h.scan(0, 500).unwrap();
    complete(&mut h, id, 0, &[11, 32, 7, 1, 96, 0, 48, 0, 0, 0], &[]).unwrap();
    complete(&mut h, id, 0, &[12, 32, 2, 1, 1], &[]).unwrap();
    let mut reports = Vec::new();
    for n in 0..64 {
        reports.extend_from_slice(&[62, 12, 2, 1, 0, 0, n, 0, 0, 0, 0, 0, 0, 127]);
    }
    reports.extend_from_slice(&[
        62, 28, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 3, 2, 8, b'A', 200, 4, 0, 0, 0, 0, 0, 0, 0, 3, 2, 9,
        b'B', 202,
    ]);
    for chunk in reports.chunks(7) {
        h.feed_event(id, 1, chunk).unwrap();
    }
    assert_eq!(h.devices().len(), MAX_DEVICES);
    assert_eq!(h.devices()[0].name(), Some("B"));
    assert_eq!(h.devices()[0].rssi, Some(-54));
    assert_eq!(h.devices()[1].rssi, None);
    assert_eq!(
        h.feed_event(id, 2, &[62, 4, 2, 1, 0, 0]),
        Err(Error::Malformed)
    );
}

#[test]
fn cancel_races_never_publish_a_link() {
    for step in 0..3 {
        let (mut h, id) = ready();
        begin(&mut h, id, 0).unwrap();
        h.cancel(1).unwrap();
        if step >= 1 {
            assert_eq!(h.take_tx(1), Some(Tx::Command(vec![14, 32, 0])));
        }
        if step == 2 {
            h.feed_event(id, 1, &[14, 4, 1, 14, 32, 12]).unwrap();
        }
        h.feed_event(id, 1, &CONNECTION).unwrap();
        assert_eq!(h.peer(), None);
        assert_eq!(h.pop_event(), Some(Event::ConnectCancelled));
        if step == 1 {
            h.feed_event(id, 1, &[14, 4, 1, 14, 32, 12]).unwrap();
        }
        assert_eq!(h.take_tx(1), Some(Tx::Command(vec![6, 4, 3, 66, 0, 19])));
        h.feed_event(id, 1, &LOST).unwrap(); // remote beats command status
        assert_eq!(h.connect(1, PEER), Err(Error::Busy));
        h.feed_event(id, 1, &[15, 4, 2, 1, 6, 4]).unwrap();
        assert_eq!(h.state(), State::Ready);
    }
}

#[test]
fn failure_late_completion_and_wrong_peer() {
    let (mut h, id) = ready();
    h.connect(0, PEER).unwrap();
    h.take_tx(0).unwrap();
    h.feed_event(id, 0, &[15, 4, 12, 1, 13, 32]).unwrap();
    assert_eq!(h.pop_event(), Some(Event::Error(Error::Controller(12))));
    assert_eq!(h.state(), State::Ready);
    h.feed_event(id, 1, &CONNECTION).unwrap();
    assert!(h.peer().is_none());
    begin(&mut h, id, 1).unwrap();
    let mut wrong = CONNECTION;
    wrong[8] = 99;
    h.feed_event(id, 2, &wrong).unwrap();
    assert_eq!(h.state(), State::Disconnecting);
    assert_eq!(h.pop_event(), Some(Event::Error(Error::Invalid)));
    assert!(h.peer().is_none());
}

#[test]
fn mtu_write_fragments_and_credit_accounting() {
    let (mut h, id) = live();
    assert_eq!(h.exchange_mtu(0, 22), Err(Error::Invalid));
    assert_eq!(h.write(0, 3, &[0; 21]), Err(Error::Invalid));
    h.exchange_mtu(0, 121).unwrap();
    assert_eq!(h.read(0, 1), Err(Error::Busy));
    h.take_tx(0).unwrap();
    inbound(&mut h, id, 1, &[3, 64, 0]).unwrap();
    assert_eq!(h.mtu(), 64);
    assert_eq!(h.pop_event(), Some(Event::Gatt(GattEvent::Mtu(64))));
    assert_eq!(h.exchange_mtu(1, 64), Err(Error::Invalid));
    assert_eq!(h.write(1, 3, &[0; 62]), Err(Error::Invalid));
    h.write(1, 3, &[0xab; 61]).unwrap();
    h.feed_event(id, 1, &[19, 5, 1, 67, 0, 9, 0]).unwrap(); // old handle
    let mut body = Vec::new();
    for (header, n) in [(0, 27), (16, 27), (16, 14)] {
        assert!(h.take_tx(1).is_none());
        h.feed_event(id, 1, &COMPLETED).unwrap();
        // Refuse each fragment, including the last one, then compare
        // the actual submission byte-for-byte with its first attempt.
        let mut refused = None;
        assert_eq!(
            h.try_tx(|tx| {
                refused = Some(tx.clone());
                Err(())
            }),
            Err(())
        );
        let accepted = h.take_tx(1);
        assert_eq!(accepted, refused);
        let Some(Tx::Acl(pkt)) = accepted else {
            panic!()
        };
        assert_eq!(&pkt[..4], &[66, header, n, 0]);
        body.extend_from_slice(&pkt[4..]);
    }
    assert_eq!(&body[..7], &[64, 0, 4, 0, 18, 3, 0]);
    assert_eq!(&body[7..], &[0xab; 61]);
    inbound(&mut h, id, 2, &[19]).unwrap();
    assert_eq!(h.pop_event(), Some(Event::Gatt(GattEvent::Written(3))));
    h.feed_event(id, 2, &COMPLETED).unwrap();
    assert_eq!(h.feed_event(id, 2, &COMPLETED), Err(Error::Malformed));
}

#[test]
fn unsupported_pairing_and_signaling_are_explicit() {
    let (mut h, id) = live();
    for (cid, request, response) in [
        (
            5,
            &[18, 7, 8, 0, 24, 0, 48, 0, 0, 0, 200, 0][..],
            &[19, 7, 2, 0, 1, 0][..],
        ),
        (5, &[0xff, 8, 0, 0], &[1, 8, 2, 0, 0, 0]),
        (6, &[0x0b, 5], &[5, 5]),
    ] {
        let len = request.len() as u8;
        let mut packet = vec![66, 32, 4 + len, 0, len, 0, cid, 0];
        packet.extend_from_slice(request);
        h.feed_acl(id, 0, &packet).unwrap();
        let len = response.len() as u8;
        let mut expected = vec![66, 0, 4 + len, 0, len, 0, cid, 0];
        expected.extend_from_slice(response);
        assert_eq!(h.take_tx(0), Some(Tx::Acl(expected)));
        h.feed_event(id, 0, &COMPLETED).unwrap();
    }
    assert_eq!(h.pop_event(), Some(Event::Error(Error::PairingRequired)));
    h.read(1, 5).unwrap();
    h.take_tx(1).unwrap();
    inbound(&mut h, id, 2, &[1, 10, 5, 0, 5]).unwrap();
    assert_eq!(h.pop_event(), Some(Event::Error(Error::PairingRequired)));
}

#[test]
fn discovery_long_uuids_end_of_range_and_invalid_rows() {
    let (mut h, id) = live();
    assert_eq!(h.discover_services(0, 0, 65535), Err(Error::Invalid));
    assert_eq!(h.discover_characteristics(0, 2, 1), Err(Error::Invalid));
    h.discover_services(0, 1, 65535).unwrap();
    h.take_tx(0).unwrap();
    let mut pdu = vec![17, 20, 1, 0, 255, 255];
    pdu.extend_from_slice(&[42; 16]);
    inbound(&mut h, id, 0, &pdu).unwrap();
    assert_eq!(
        h.pop_event(),
        Some(Event::Gatt(GattEvent::Attributes {
            entries: vec![Attribute::Service {
                start: 1,
                end: 65535,
                uuid: Uuid::Long([42; 16])
            }],
            next: None,
        }))
    );
    h.feed_event(id, 0, &COMPLETED).unwrap();
    h.discover_descriptors(0, 2, 3).unwrap();
    h.take_tx(0).unwrap();
    inbound(&mut h, id, 0, &[1, 4, 2, 0, 10]).unwrap();
    assert_eq!(
        h.pop_event(),
        Some(Event::Gatt(GattEvent::Attributes {
            entries: Vec::new(),
            next: None
        }))
    );
    h.feed_event(id, 0, &COMPLETED).unwrap();
    h.discover_services(0, 1, 8).unwrap();
    h.take_tx(0).unwrap();
    assert_eq!(
        inbound(&mut h, id, 0, &[17, 6, 2, 0, 1, 0, 15, 24]),
        Err(Error::Malformed)
    );
}

#[test]
fn missing_fragments_and_unsolicited_responses() {
    for packet in [
        &[66, 16, 1, 0, 0][..],
        &[66, 32, 4, 0, 255, 255, 4, 0],
        &[66, 32, 5, 0, 0, 0, 4, 0, 0],
        &[66, 32, 5, 0, 1, 0, 4, 0, 0x0b],
    ] {
        let (mut h, id) = live();
        assert_eq!(h.feed_acl(id, 0, packet), Err(Error::Malformed));
    }
    let (mut h, id) = live();
    h.feed_acl(id, 0, &[66, 32, 2, 0, 5, 0]).unwrap();
    h.tick(h.deadline_ms().unwrap());
    assert_eq!(h.state(), State::Fault);
    let (mut h, _) = live();
    h.read(0, 2).unwrap();
    h.take_tx(0).unwrap();
    h.tick(30_000);
    assert_eq!(h.state(), State::Disconnecting);
    assert_eq!(h.pop_event(), Some(Event::Error(Error::Timeout)));
}

#[test]
fn require_cccd_confirmation_and_drop_subscriptions_on_reconnect() {
    let (mut h, id) = live();
    let notification = [0x1b, 3, 0, 95];
    h.subscribe(0, 3, 4, Subscription::Notify).unwrap();
    h.take_tx(0).unwrap();
    inbound(&mut h, id, 0, &notification).unwrap();
    assert_eq!(h.pop_event(), None);
    inbound(&mut h, id, 0, &[19]).unwrap();
    h.pop_event().unwrap();
    inbound(&mut h, id, 0, &notification).unwrap();
    assert!(matches!(
        h.pop_event(),
        Some(Event::Gatt(GattEvent::Notification { handle: 3, .. }))
    ));
    h.feed_event(id, 1, &LOST).unwrap();
    h.pop_event().unwrap();
    connected(&mut h, id, 2).unwrap();
    inbound(&mut h, id, 2, &notification).unwrap();
    assert_eq!(h.pop_event(), None);
    assert_eq!(h.mtu(), 23);
}

#[test]
fn event_and_outbound_queues_fault_instead_of_growing_or_losing_replies() {
    let (mut h, id) = live();
    for _ in 0..8 {
        inbound(&mut h, id, 0, &[0x1d, 3, 0, 1]).unwrap();
    }
    assert_eq!(
        inbound(&mut h, id, 0, &[0x1d, 3, 0, 1]),
        Err(Error::Overflow)
    );
    let (mut h, id) = live();
    h.subscribe(0, 3, 4, Subscription::Notify).unwrap();
    h.take_tx(0).unwrap();
    inbound(&mut h, id, 0, &[19]).unwrap();
    for i in 0..MAX_EVENTS - 1 {
        inbound(&mut h, id, 0, &[0x1b, 3, 0, i as u8]).unwrap();
    }
    assert_eq!(
        inbound(&mut h, id, 0, &[0x1b, 3, 0, 0]),
        Err(Error::Overflow)
    );
    assert_eq!(h.pop_event(), Some(Event::Error(Error::Overflow)));
    assert_eq!(h.pop_event(), None);
}

#[test]
fn old_partial_acl_cannot_satisfy_new_read_after_handle_reuse() {
    let (mut h, id) = live();
    let old = [66, 32, 6, 0, 2, 0, 4, 0, 11, 1];
    h.feed_acl(id, 0, &old[..9]).unwrap();
    h.feed_event(id, 0, &LOST).unwrap();
    h.pop_event().unwrap();
    connected(&mut h, id, 0).unwrap();
    h.read(0, 3).unwrap();
    h.take_tx(0).unwrap();
    h.feed_acl(id, 0, &old[9..]).unwrap();
    assert_eq!(h.pop_event(), None);
    inbound(&mut h, id, 0, &[11, 2]).unwrap();
    assert_eq!(
        h.pop_event(),
        Some(Event::Gatt(GattEvent::Read {
            handle: 3,
            value: vec![2]
        }))
    );
}

#[test]
fn disconnect_ack_and_termination_have_separate_bounded_deadlines() {
    for units in [10u16, 400, 3200] {
        let (mut h, id) = live();
        let [lo, hi] = units.to_le_bytes();
        // Successful Connection Update Complete for this handle only.
        h.feed_event(id, 1, &[62, 10, 3, 0, 66, 0, 32, 0, 0, 0, lo, hi])
            .unwrap();
        h.feed_event(id, 1, &[62, 10, 3, 0, 67, 0, 32, 0, 0, 0, 50, 0])
            .unwrap();
        h.feed_event(id, 1, &[62, 10, 3, 1, 66, 0, 32, 0, 0, 0, 50, 0])
            .unwrap();
        h.disconnect(2).unwrap();
        assert_eq!(h.take_tx(2), Some(Tx::Command(vec![6, 4, 3, 66, 0, 19])));
        assert_eq!(h.deadline_ms(), Some(2 + COMMAND_MS));
        h.feed_event(id, 5, &[15, 4, 0, 1, 6, 4]).unwrap();
        let due = 5 + COMMAND_MS + 10 * u64::from(units);
        assert_eq!(h.deadline_ms(), Some(due));
        h.feed_event(id, 6, &[62, 10, 3, 0, 66, 0, 32, 0, 0, 0, 40, 0])
            .unwrap();
        assert_eq!(h.deadline_ms(), Some(due));
        h.tick(due - 1);
        assert_eq!(h.state(), State::Disconnecting);
        assert!(h.peer().is_none());
        if units == 400 {
            h.feed_event(id, due - 1, &LOST).unwrap();
            assert_eq!(h.state(), State::Ready);
            assert_eq!(h.deadline_ms(), None);
        } else {
            h.tick(due);
            assert_eq!(h.state(), State::Fault);
        }
    }
}

#[test]
fn invalid_supervision_intervals_cannot_extend_a_link() {
    for units in [0u16, 9, 3201, u16::MAX] {
        let (mut h, id) = live();
        let [lo, hi] = units.to_le_bytes();
        assert_eq!(
            h.feed_event(id, 1, &[62, 10, 3, 0, 66, 0, 32, 0, 0, 0, lo, hi]),
            Err(Error::Malformed)
        );
        assert_eq!(h.state(), State::Fault);
    }
}
