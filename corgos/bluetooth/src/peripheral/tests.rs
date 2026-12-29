use crate::replay::{complete, connected, initialize, CONNECTION, LOST, PEER};
use crate::*;
use alloc::vec;

const PARAMS: &[u8] = &[6, 32, 15, 160, 0, 240, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0];
const ENABLE: &[u8] = &[10, 32, 1, 1];
const DISABLE: &[u8] = &[10, 32, 1, 0];
const ENABLE_COMPLETE: &[u8] = &[14, 4, 1, 10, 32, 0];

fn data() -> Vec<u8> {
    let mut cmd = vec![8, 32, 32, 11, 2, 1, 6, 7, 9];
    cmd.extend_from_slice(b"CorgOS");
    cmd.resize(35, 0);
    cmd
}

fn incoming() -> [u8; 21] {
    let mut packet = CONNECTION;
    packet[6] = 1;
    packet
}

fn setup() -> (Host, u64) {
    let mut h = Host::new();
    let id = initialize(&mut h, 0).unwrap();
    h.advertise(0, 1_000).unwrap();
    complete(&mut h, id, 0, PARAMS, &[]).unwrap();
    complete(&mut h, id, 0, &data(), &[]).unwrap();
    (h, id)
}

fn active() -> (Host, u64) {
    let (mut h, id) = setup();
    complete(&mut h, id, 5, ENABLE, &[]).unwrap();
    assert_eq!(h.pop_event(), Some(Event::AdvertisingStarted));
    (h, id)
}

#[test]
fn window_begins_at_enable_and_expires_only_once() {
    let mut h = Host::new();
    assert_eq!(h.advertise(0, 1_000), Err(Error::Detached));
    let id = initialize(&mut h, 0).unwrap();
    for invalid in [0, 999, 60_001, u32::MAX] {
        assert_eq!(h.advertise(0, invalid), Err(Error::Invalid));
        assert!(h.take_tx(0).is_none());
    }
    h.advertise(0, 60_000).unwrap();
    assert_eq!(h.state(), State::StartingAdvertising);
    assert_eq!(h.scan(0, 100), Err(Error::Busy));
    complete(&mut h, id, 100, PARAMS, &[]).unwrap();
    complete(&mut h, id, 200, &data(), &[]).unwrap();
    complete(&mut h, id, 300, ENABLE, &[]).unwrap();
    assert_eq!(h.pop_event(), Some(Event::AdvertisingStarted));
    assert_eq!(h.deadline_ms(), Some(60_300));
    assert_eq!(h.connect(300, PEER), Err(Error::Busy));
    assert_eq!(h.advertise(300, 1_000), Err(Error::Busy));
    assert_eq!(h.take_tx(60_299), None);
    assert_eq!(h.state(), State::Advertising);
    h.tick(60_300);
    assert_eq!(h.state(), State::StoppingAdvertising);
    complete(&mut h, id, 60_300, DISABLE, &[]).unwrap();
    assert_eq!(h.pop_event(), Some(Event::AdvertisingStopped));
    assert_eq!(h.pop_event(), None);
    assert_eq!(h.deadline_ms(), None);
    assert_eq!(h.state(), State::Ready);
    assert_eq!(h.take_tx(60_301), None);
}

#[test]
fn scan_reports_corgos_and_peripheral_role_is_link_scoped() {
    let (mut h, id) = active();
    let mut scanner = Host::new();
    let sid = initialize(&mut scanner, 0).unwrap();
    scanner.scan(0, 50).unwrap();
    complete(
        &mut scanner,
        sid,
        0,
        &[11, 32, 7, 1, 96, 0, 48, 0, 0, 0],
        &[],
    )
    .unwrap();
    complete(&mut scanner, sid, 0, &[12, 32, 2, 1, 1], &[]).unwrap();
    let mut report = vec![62, 23, 2, 1, 0, 0];
    report.extend_from_slice(&h.controller().address);
    report.extend_from_slice(&data()[3..15]);
    report.push(216);
    scanner.feed_event(sid, 6, &report).unwrap();
    assert_eq!(scanner.devices()[0].name(), Some("CorgOS"));
    assert!(scanner.devices()[0].connectable);

    let mut packet = incoming();
    packet[7] = 1; // random peer address
    for chunk in packet.chunks(4) {
        h.feed_event(id, 6, chunk).unwrap();
    }
    let peer = Address {
        random: true,
        ..PEER
    };
    assert_eq!(h.pop_event(), Some(Event::Connected(peer)));
    assert!(h.is_peripheral());
    let first = h.connection().unwrap();
    assert_eq!(first.peer, peer);
    assert_eq!(h.deadline_ms(), None);
    assert_eq!(h.take_tx(2_000), None);
    h.feed_event(id, 2_001, &LOST).unwrap();
    assert!(!h.is_peripheral());
    assert_eq!(h.pop_event(), Some(Event::Disconnected(0x16)));
    connected(&mut h, id, 2_002).unwrap();
    assert!(!h.is_peripheral());
    assert_ne!(h.connection(), Some(first));
}

#[test]
fn cancel_before_or_after_each_setup_command() {
    for step in 0..=6 {
        let mut h = Host::new();
        let id = initialize(&mut h, 0).unwrap();
        h.advertise(0, 1_000).unwrap();
        let data = data();
        let cmds = [PARAMS, data.as_slice(), ENABLE];
        for cmd in &cmds[..step / 2] {
            complete(&mut h, id, 0, cmd, &[]).unwrap();
        }
        if step % 2 == 1 {
            assert_eq!(h.take_tx(0), Some(Tx::Command(cmds[step / 2].to_vec())));
        }
        h.cancel(1).unwrap();
        if step % 2 == 1 {
            assert_eq!(h.take_tx(1), None);
            let op = cmds[step / 2][0];
            h.feed_event(id, 1, &[14, 4, 1, op, 32, 0]).unwrap();
        }
        if step >= 5 {
            complete(&mut h, id, 2, DISABLE, &[]).unwrap();
        }
        if step == 6 {
            assert_eq!(h.pop_event(), Some(Event::AdvertisingStarted));
        }
        assert_eq!(h.pop_event(), Some(Event::AdvertisingStopped));
        assert_eq!(h.state(), State::Ready);
        assert_eq!(h.take_tx(3), None);
        assert!(!h.is_peripheral());
    }
}

#[test]
fn incoming_connection_during_cancel_is_disconnected_in_either_event_order() {
    for step in 0..4 {
        let (mut h, id) = setup();
        if step == 3 {
            assert_eq!(h.take_tx(0), Some(Tx::Command(ENABLE.to_vec())));
        } else {
            complete(&mut h, id, 0, ENABLE, &[]).unwrap();
            assert_eq!(h.pop_event(), Some(Event::AdvertisingStarted));
        }
        if step == 0 {
            h.tick(1_000); // incoming at the deadline before disable is sent
        } else {
            h.cancel(1).unwrap();
        }
        if step == 1 || step == 2 {
            assert_eq!(h.take_tx(1), Some(Tx::Command(DISABLE.to_vec())));
        }
        if step == 2 {
            h.feed_event(id, 2, ENABLE_COMPLETE).unwrap();
            assert_eq!(h.state(), State::Ready);
        }
        h.feed_event(id, 1_000, &incoming()).unwrap();
        assert_eq!(h.pop_event(), Some(Event::AdvertisingStopped));
        assert_eq!(h.pop_event(), None);
        assert!(!h.is_peripheral());
        assert_eq!(h.peer(), None);
        if step == 1 || step == 3 {
            assert_eq!(h.take_tx(1_000), None);
            h.feed_event(id, 1_001, ENABLE_COMPLETE).unwrap();
        }
        assert_eq!(
            h.take_tx(1_002),
            Some(Tx::Command(vec![6, 4, 3, 66, 0, 19]))
        );
        h.feed_event(id, 1_003, &[15, 4, 0, 1, 6, 4]).unwrap();
        h.feed_event(id, 1_004, &LOST).unwrap();
        assert_eq!(h.state(), State::Ready);
        assert_eq!(h.pop_event(), Some(Event::Disconnected(0x16)));
    }
}

#[test]
fn setup_failure_is_recoverable_but_failed_disable_requires_reset() {
    for reject in [6, 8, 10] {
        let mut h = Host::new();
        let id = initialize(&mut h, 0).unwrap();
        h.advertise(0, 1_000).unwrap();
        for op in [6, 8, 10] {
            assert!(h.take_tx(0).is_some());
            let status = if op == reject { 12 } else { 0 };
            h.feed_event(id, 0, &[14, 4, 1, op, 32, status]).unwrap();
            if op == reject {
                break;
            }
        }
        assert_eq!(h.state(), State::Ready);
        assert_eq!(h.pop_event(), Some(Event::Error(Error::Controller(12))));
    }
    let (mut h, id) = active();
    h.cancel(6).unwrap();
    assert!(h.take_tx(6).is_some());
    assert_eq!(
        h.feed_event(id, 7, &[14, 4, 1, 10, 32, 12]),
        Err(Error::Controller(12))
    );
    assert_eq!(h.state(), State::Fault);
}

#[test]
fn invalid_or_failed_connections_never_expose_a_peer() {
    for (index, value) in [(5, 15), (6, 0), (7, 2)] {
        let (mut h, id) = active();
        let mut packet = incoming();
        packet[index] = value;
        assert_eq!(h.feed_event(id, 7, &packet), Err(Error::Malformed));
        assert_eq!(h.state(), State::Fault);
        assert_eq!(h.peer(), None);
        assert!(!h.is_peripheral());
    }
    let (mut h, id) = active();
    let mut failed = incoming();
    failed[3] = 0x3e;
    h.feed_event(id, 7, &failed).unwrap();
    assert_eq!(h.pop_event(), Some(Event::Error(Error::Controller(0x3e))));
    complete(&mut h, id, 8, DISABLE, &[]).unwrap();
    assert_eq!(h.pop_event(), Some(Event::AdvertisingStopped));
    assert_eq!(h.state(), State::Ready);
}

#[test]
fn link_loss_hides_peer_while_a_command_reply_is_pending() {
    for timeout in [false, true] {
        let (mut h, id) = active();
        h.feed_event(id, 6, &incoming()).unwrap();
        assert_eq!(h.pop_event(), Some(Event::Connected(PEER)));
        // The controller needs a negative reply for this unbonded link.
        h.feed_event(id, 7, &[62, 13, 5, 66, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(h.take_tx(7), Some(Tx::Command(vec![0x1b, 0x20, 2, 66, 0])));
        h.feed_event(id, 8, &LOST).unwrap();
        assert_eq!(h.pop_event(), Some(Event::Disconnected(0x16)));
        assert_eq!(h.peer(), None);
        assert_eq!(h.connection(), None);
        assert_eq!(h.read(8, 3), Err(Error::Busy));
        assert_eq!(h.connect(8, PEER), Err(Error::Busy));
        assert_eq!(h.deadline_ms(), Some(7 + COMMAND_MS));
        if timeout {
            h.tick(7 + COMMAND_MS);
            assert_eq!(h.state(), State::Fault);
        } else {
            h.feed_event(id, 9, &[14, 6, 1, 0x1b, 0x20, 2, 66, 0])
                .unwrap();
            assert_eq!(h.state(), State::Ready);
            assert_eq!(h.deadline_ms(), None);
            connected(&mut h, id, 10).unwrap();
        }
    }
}

#[test]
fn peer_can_leave_while_disable_reply_is_outstanding() {
    let (mut h, id) = active();
    h.cancel(10).unwrap();
    assert_eq!(h.take_tx(10), Some(Tx::Command(DISABLE.to_vec())));
    h.feed_event(id, 11, &incoming()).unwrap();
    h.feed_event(id, 12, &LOST).unwrap();
    assert_eq!(h.pop_event(), Some(Event::AdvertisingStopped));
    assert_eq!(h.pop_event(), Some(Event::Disconnected(0x16)));
    assert_eq!(h.advertise(12, 1_000), Err(Error::Busy));
    h.feed_event(id, 13, ENABLE_COMPLETE).unwrap();
    assert_eq!(h.state(), State::Ready);
    assert_eq!(h.take_tx(13), None);
    h.advertise(14, 1_000).unwrap();
    complete(&mut h, id, 15, PARAMS, &[]).unwrap();
}
