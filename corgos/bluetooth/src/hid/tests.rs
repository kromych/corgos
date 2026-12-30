use super::*;
use crate::replay::{connected, inbound, initialize, COMPLETED, LOST};
use alloc::vec;
use corgos_abi::input::{INPUT_MOUSE_MOVE, KEY_LSHIFT};

const KEY_MAP: &[u8] = &[
    5, 1, 9, 6, 0xa1, 1, 0x85, 1, 5, 7, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0, 0x25, 1, 0x75, 1, 0x95, 8,
    0x81, 2, 0x95, 1, 0x75, 8, 0x81, 1, 0x95, 5, 0x75, 1, 5, 8, 0x19, 1, 0x29, 5, 0x91, 2, 0x95, 1,
    0x75, 3, 0x91, 1, 0x95, 6, 0x75, 8, 0x15, 0, 0x25, 0x65, 5, 7, 0x19, 0, 0x29, 0x65, 0x81, 0,
    0xc0,
];
const MOUSE_MAP: &[u8] = &[
    5, 1, 9, 2, 0xa1, 1, 0x85, 2, 9, 1, 0xa1, 0, 5, 9, 0x19, 1, 0x29, 3, 0x15, 0, 0x25, 1, 0x75, 1,
    0x95, 3, 0x81, 2, 0x75, 5, 0x95, 1, 0x81, 1, 5, 1, 9, 0x30, 9, 0x31, 9, 0x38, 0x15, 0x81, 0x25,
    0x7f, 0x75, 8, 0x95, 3, 0x81, 6, 0xc0, 0xc0,
];
const KEY: Report = Report {
    value: 10,
    cccd: 11,
    reference: [1, 1],
};
const MOUSE: Report = Report {
    value: 14,
    cccd: 15,
    reference: [2, 1],
};

fn live() -> (Host, u64, Consent) {
    let mut host = Host::new();
    let id = initialize(&mut host, 0).unwrap();
    connected(&mut host, id, 0).unwrap();
    let consent = Consent::LocalConsole(host.connection().unwrap());
    (host, id, consent)
}

// Only unit tests can simulate a successful, encrypted and authenticated bond.
fn trusted(host: &mut Host) {
    host.security = LinkSecurity {
        bonded: true,
        authenticated: true,
        encrypted: true,
    };
}

fn enable(host: &mut Host, id: u64, consent: Consent) -> Profile {
    let map = [KEY_MAP, MOUSE_MAP].concat();
    let mut p = Profile::bind(host, consent, &map, &[KEY, MOUSE]).unwrap();
    for report in [KEY, MOUSE] {
        assert!(!p.subscribe(host, 0).unwrap());
        assert_eq!(
            host.take_tx(0),
            Some(Tx::Acl(vec![
                66,
                0,
                9,
                0,
                5,
                0,
                4,
                0,
                18,
                report.cccd as u8,
                0,
                1,
                0
            ]))
        );
        host.feed_event(id, 0, &COMPLETED).unwrap();
        inbound(host, id, 0, &[19]).unwrap();
        let done = host.pop_event().unwrap();
        assert!(!p.on_event(host, &done, 0).revoked);
    }
    assert!(p.subscribe(host, 0).unwrap());
    p
}

#[test]
fn approvals_require_a_live_authenticated_encrypted_bond_and_local_consent() {
    let (mut h, id, consent) = live();
    for flags in 0..7 {
        h.security = LinkSecurity {
            encrypted: flags & 1 != 0,
            authenticated: flags & 2 != 0,
            bonded: flags & 4 != 0,
        };
        assert!(matches!(
            Profile::bind(&h, consent, KEY_MAP, &[KEY]),
            Err(Error::PairingRequired)
        ));
    }
    trusted(&mut h);
    for denied in [Consent::Denied, Consent::Wireless] {
        assert!(matches!(
            Profile::bind(&h, denied, KEY_MAP, &[KEY]),
            Err(Error::Denied)
        ));
    }
    assert!(Profile::bind(&h, consent, KEY_MAP, &[KEY]).is_ok());
    h.feed_event(id, 1, &LOST).unwrap();
    h.pop_event().unwrap();
    connected(&mut h, id, 2).unwrap();
    trusted(&mut h);
    assert!(matches!(
        Profile::bind(&h, consent, KEY_MAP, &[KEY]),
        Err(Error::Denied)
    ));
}

#[test]
fn gatt_to_hid_disconnect_releases_shift_key_and_mouse_once() {
    let (mut h, id, consent) = live();
    trusted(&mut h);
    let mut p = enable(&mut h, id, consent);
    let source = h.connection().unwrap();
    let key = [27, 10, 0, 2, 0, 4, 0, 0, 0, 0, 0];
    inbound(&mut h, id, 1, &key).unwrap();
    let event = h.pop_event().unwrap();
    let batch = p.on_event(&h, &event, 1);
    assert_eq!(batch.source, source);
    assert!(!batch.revoked);
    assert_eq!(batch.events.len(), 2);
    assert_eq!(batch.events[0].code, KEY_LSHIFT);
    assert_eq!(batch.events[1].code, b'A' as u16);
    assert!(batch
        .events
        .iter()
        .all(|e| e.is_pressed() && e.timestamp_ms == 1));
    assert!(p.on_event(&h, &event, 2).events.is_empty());
    inbound(&mut h, id, 3, &[27, 14, 0, 1, 254, 3, 255]).unwrap();
    let event = h.pop_event().unwrap();
    let batch = p.on_event(&h, &event, 3);
    assert_eq!(batch.events.len(), 2);
    let m = batch.events[0];
    assert_eq!((m.dx, m.dy, m.flags), (-2, 3, 1));
    assert_eq!(batch.events[1].dy, -1);
    h.feed_event(id, 4, &LOST).unwrap();
    let event = h.pop_event().unwrap();
    let end = p.on_event(&h, &event, 4);
    assert_eq!(end.source, source);
    assert!(end.revoked);
    assert_eq!(end.events.len(), 3);
    assert_eq!(end.events[0].code, KEY_LSHIFT);
    assert_eq!(end.events[1].code, b'A' as u16);
    assert!(end.events[..2].iter().all(|e| !e.is_pressed()));
    assert_eq!(
        (end.events[2].kind, end.events[2].flags),
        (INPUT_MOUSE_MOVE, 0)
    );
    assert!(p.revoke(5).events.is_empty());
    assert_eq!(p.subscribe(&mut h, 5), Err(Error::Denied));
}

#[test]
fn stale_report_at_reconnect_and_invalid_input_cannot_press_keys() {
    let (mut h, id, consent) = live();
    trusted(&mut h);
    let mut p = enable(&mut h, id, consent);
    inbound(&mut h, id, 0, &[27, 10, 0, 1, 0, 4, 0, 0, 0, 0, 0]).unwrap();
    let stale = h.pop_event().unwrap();
    assert_eq!(p.on_event(&h, &stale, 0).events.len(), 2);
    h.security.encrypted = false;
    let end = p.on_event(&h, &stale, 0);
    assert!(end.revoked && end.events.iter().all(|e| !e.is_pressed()));
    h.feed_event(id, 0, &LOST).unwrap();
    h.pop_event().unwrap();
    connected(&mut h, id, 0).unwrap();
    trusted(&mut h);
    let consent = Consent::LocalConsole(h.connection().unwrap());
    let mut new = enable(&mut h, id, consent);
    assert!(new.on_event(&h, &stale, 0).events.is_empty());
    inbound(&mut h, id, 0, &[27, 10, 0, 0, 0, 4, 4, 0, 0, 0, 0]).unwrap();
    let bad = h.pop_event().unwrap();
    let end = new.on_event(&h, &bad, 0);
    assert!(end.revoked && end.events.is_empty());
}

#[test]
fn report_maps_and_references_are_bounded_and_unambiguous() {
    let (mut h, _, consent) = live();
    trusted(&mut h);
    for map in [KEY_MAP, MOUSE_MAP] {
        for n in 0..map.len() {
            assert!(Profile::bind(
                &h,
                consent,
                &map[..n],
                &[if map == KEY_MAP { KEY } else { MOUSE }]
            )
            .is_err());
        }
    }
    let mut key_without_id = KEY_MAP.to_vec();
    key_without_id.drain(6..8);
    let unnumbered = Report {
        reference: [0, 1],
        ..KEY
    };
    assert!(Profile::bind(&h, consent, &key_without_id, &[unnumbered]).is_ok());
    assert!(Profile::bind(&h, consent, KEY_MAP, &[unnumbered]).is_err());
    assert!(Profile::bind(&h, consent, &[0; 513], &[KEY]).is_err());
    assert!(Profile::bind(&h, consent, KEY_MAP, &[KEY, KEY]).is_err());
    assert!(Profile::bind(
        &h,
        consent,
        KEY_MAP,
        &[Report {
            reference: [1, 2],
            ..KEY
        }]
    )
    .is_err());
    assert!(Profile::bind(&h, consent, KEY_MAP, &[MOUSE]).is_err());
}

#[test]
fn fragmented_map_can_be_read_past_the_mtu() {
    let (mut h, id, _) = live();
    let mut map = Vec::new();
    for (i, chunk) in KEY_MAP.chunks(22).enumerate() {
        let offset = map.len() as u16;
        if i == 0 {
            h.read(0, 2).unwrap()
        } else {
            h.read_blob(0, 2, offset).unwrap()
        }
        let Some(Tx::Acl(packet)) = h.take_tx(0) else {
            panic!()
        };
        if i != 0 {
            assert_eq!(&packet[8..], &[12, 2, 0, offset as u8, 0]);
        }
        h.feed_event(id, 0, &COMPLETED).unwrap();
        let mut reply = vec![if i == 0 { 11 } else { 13 }];
        reply.extend_from_slice(chunk);
        inbound(&mut h, id, 0, &reply).unwrap();
        match h.pop_event().unwrap() {
            Event::Gatt(GattEvent::Read { handle: 2, value }) if offset == 0 => map.extend(value),
            Event::Gatt(GattEvent::Blob {
                handle: 2,
                offset: start,
                value,
            }) if start == offset => map.extend(value),
            event => panic!("{event:?}"),
        }
    }
    assert_eq!(map, KEY_MAP);
    assert_eq!(h.read_blob(0, 2, 512), Err(Error::Invalid));
}

#[test]
fn key_release_after_modifier_change_on_disconnect() {
    let (mut h, id, consent) = live();
    trusted(&mut h);
    let mut p = enable(&mut h, id, consent);
    for modifier in [2, 0] {
        inbound(&mut h, id, 0, &[27, 10, 0, modifier, 0, 4, 0, 0, 0, 0, 0]).unwrap();
        let event = h.pop_event().unwrap();
        assert!(!p.on_event(&h, &event, 0).revoked);
    }
    let release = p.revoke(1);
    assert_eq!(release.events.len(), 1);
    assert_eq!(release.events[0].code, b'A' as u16);
    assert!(!release.events[0].is_pressed());
}
