//! Extended HCI commands for a single, connectable legacy advertising set.
use crate::replay::{complete, initialize, CONNECTION, PEER};
use crate::*;

const PARAMS: &[u8] = &[
    0x36, 32, 25, 1, 0x13, 0, 160, 0, 0, 240, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 1, 0, 1, 0,
    0,
];
const DATA: &[u8] = b"\x37\x20\x0f\x01\x03\x01\x0b\x02\x01\x06\x07\x09CorgOS";
const ENABLE: &[u8] = &[0x39, 32, 6, 1, 1, 1, 0, 0, 0];
const DISABLE: &[u8] = &[0x39, 32, 6, 0, 1, 1, 0, 0, 0];

fn ready() -> (Host, u64) {
    let mut h = Host::new();
    let id = initialize(&mut h, 0).unwrap();
    h.controller.hci_version = 13;
    h.controller.manufacturer = 0x08e7;
    h.controller.revision = 0x0202;
    h.controller.subversion = 2;
    h.controller.le_features[1] |= 0x10;
    (h, id)
}

fn setup(h: &mut Host, id: u64, now: u64) {
    h.advertise(now, 1_000).unwrap();
    complete(h, id, now, PARAMS, &[0xfd]).unwrap(); // selected Tx power −3 dBm
    complete(h, id, now, DATA, &[]).unwrap();
}

#[test]
fn one_set_restarts_after_host_timeout_and_explicit_cancel() {
    let (mut h, id) = ready();
    for now in [0, 2_000] {
        setup(&mut h, id, now);
        complete(&mut h, id, now + 30, ENABLE, &[]).unwrap();
        assert_eq!(h.pop_event(), Some(Event::AdvertisingStarted));
        assert_eq!(h.deadline_ms(), Some(now + 1_030));
        assert_eq!(h.take_tx(now + 1_029), None);
        if now == 0 {
            h.tick(now + 1_030);
        } else {
            h.cancel(now + 1_029).unwrap();
        }
        assert_eq!(h.state(), State::StoppingAdvertising);
        complete(&mut h, id, now + 1_030, DISABLE, &[]).unwrap();
        assert_eq!(h.pop_event(), Some(Event::AdvertisingStopped));
        assert_eq!(h.pop_event(), None);
        assert_eq!(h.state(), State::Ready);
        assert_eq!(h.deadline_ms(), None);
    }
}

#[test]
fn cancelling_an_inflight_enable_waits_then_disables_only_set_one() {
    let (mut h, id) = ready();
    setup(&mut h, id, 0);
    assert_eq!(h.take_tx(1), Some(Tx::Command(ENABLE.to_vec())));
    h.cancel(2).unwrap();
    assert_eq!(h.take_tx(3), None);
    h.feed_event(id, 4, &[14, 4, 1, 0x39, 32, 0]).unwrap();
    assert_eq!(h.pop_event(), None);
    complete(&mut h, id, 5, DISABLE, &[]).unwrap();
    assert_eq!(h.pop_event(), Some(Event::AdvertisingStopped));
    assert_eq!(h.state(), State::Ready);
    assert_eq!(h.take_tx(6), None);
}

#[test]
fn disable_timeout_requires_reset_without_legacy_retry() {
    let (mut h, id) = ready();
    setup(&mut h, id, 0);
    complete(&mut h, id, 0, ENABLE, &[]).unwrap();
    assert_eq!(h.pop_event(), Some(Event::AdvertisingStarted));
    h.cancel(2).unwrap();
    assert_eq!(h.take_tx(2), Some(Tx::Command(DISABLE.to_vec())));
    assert_eq!(h.take_tx(2 + COMMAND_MS), None);
    assert_eq!(h.state(), State::Fault);
    assert_eq!(h.pop_event(), Some(Event::Error(Error::Timeout)));
}

#[test]
fn successful_parameters_require_selected_power() {
    let (mut h, id) = ready();
    h.advertise(0, 1_000).unwrap();
    assert_eq!(complete(&mut h, id, 0, PARAMS, &[]), Err(Error::Malformed));
    assert_eq!(h.state(), State::Fault);
}

#[test]
fn incoming_connection_stops_the_set_without_an_extra_command() {
    let (mut h, id) = ready();
    setup(&mut h, id, 0);
    complete(&mut h, id, 0, ENABLE, &[]).unwrap();
    assert_eq!(h.pop_event(), Some(Event::AdvertisingStarted));
    // Enhanced Connection Complete v1 inserts two six-byte private
    // addresses after the peer address. Resolution is disabled.
    let mut incoming = [0; 33];
    incoming[..14].copy_from_slice(&CONNECTION[..14]);
    incoming[1] = 31;
    incoming[2] = 0x0a;
    incoming[6] = 1; // peripheral
    incoming[26..].copy_from_slice(&CONNECTION[14..]);
    h.feed_event(id, 1, &incoming).unwrap();
    assert_eq!(h.pop_event(), Some(Event::Connected(PEER)));
    assert!(h.is_peripheral());
    assert_eq!(h.take_tx(1_001), None);
}
