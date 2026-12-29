use super::*;
use crate::replay::{connected, inbound, initialize, COMPLETED, LOST};
use alloc::vec;
use corgos_abi::input::INPUT_MOUSE_MOVE;

// Realistic report layouts with the report ID carried by the GATT reference.
// Exactly two default-MTU reads, requiring a final zero-length Read Blob.
const KEYBOARD: &[u8; 44] = &[
    5, 1, 9, 6, 0xa1, 1, 0x85, 1, 5, 7, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0, 0x25, 1, 0x75, 1, 0x95, 8,
    0x81, 2, 0x95, 1, 0x75, 8, 0x81, 1, 0x95, 6, 0x15, 0, 0x26, 0x65, 0, 0x19, 0, 0x29, 0x65, 0x81,
    0, 0xc0,
];
const MOUSE: &[u8] = &[
    5, 1, 9, 2, 0xa1, 1, 0x85, 2, 9, 1, 0xa1, 0, 5, 9, 0x19, 1, 0x29, 3, 0x15, 0, 0x25, 1, 0x75, 1,
    0x95, 3, 0x81, 2, 0x75, 5, 0x95, 1, 0x81, 1, 5, 1, 9, 0x30, 9, 0x31, 9, 0x38, 0x15, 0x81, 0x25,
    0x7f, 0x75, 8, 0x95, 3, 0x81, 6, 0xc0, 0xc0,
];
const SERVICES: &[u8] = &[16, 1, 0, 255, 255, 0, 0x28];
const CHARS: &[u8] = &[
    9, 7, 2, 0, 2, 3, 0, 0x4b, 0x2a, 4, 0, 0x12, 5, 0, 0x4d, 0x2a,
];
const PRESS: &[u8] = &[27, 5, 0, 0, 0, 4, 0, 0, 0, 0, 0];

fn live() -> (Host, u64, Consent) {
    let mut host = Host::new();
    let id = initialize(&mut host, 0).unwrap();
    connected(&mut host, id, 0).unwrap();
    let consent = Consent::LocalConsole(host.connection().unwrap());
    (host, id, consent)
}

struct Rig {
    host: Host,
    id: u64,
    remote: Remote,
}

impl Rig {
    fn new() -> Self {
        let (mut host, id, consent) = live();
        host.security = LinkSecurity::authenticated();
        let remote = Remote::start(&mut host, 0, consent).unwrap();
        Self { host, id, remote }
    }

    fn event(&mut self, now: u64) -> Result<Option<WirelessInput>, Error> {
        let event = self.host.pop_event().unwrap();
        self.remote.on_event(&mut self.host, &event, now)
    }

    fn receive(&mut self, pdu: &[u8]) -> Result<Option<WirelessInput>, Error> {
        inbound(&mut self.host, self.id, 1, pdu).unwrap();
        self.event(1)
    }

    fn exchange(&mut self, request: &[u8], response: &[u8]) -> Result<(), Error> {
        let Some(Tx::Acl(packet)) = self.host.take_tx(1) else {
            panic!("missing ATT request")
        };
        assert_eq!(&packet[8..], request);
        self.host.feed_event(self.id, 1, &COMPLETED).unwrap();
        assert!(self.receive(response)?.is_none());
        Ok(())
    }

    fn service(&mut self, end: u8) {
        self.exchange(SERVICES, &[17, 6, 1, 0, end, 0, 0x12, 0x18])
            .unwrap();
        self.exchange(
            &[16, end + 1, 0, 255, 255, 0, 0x28],
            &[1, 16, end + 1, 0, 10],
        )
        .unwrap();
    }

    fn map(&mut self, map: &[u8]) {
        for offset in (0..=map.len()).step_by(22) {
            let [lo, hi] = (offset as u16).to_le_bytes();
            let (request, response) = if offset == 0 {
                (vec![10, 3, 0], 11)
            } else {
                (vec![12, 3, 0, lo, hi], 13)
            };
            let mut reply = vec![response];
            reply.extend_from_slice(&map[offset..map.len().min(offset + 22)]);
            self.exchange(&request, &reply).unwrap();
        }
    }

    fn keyboard(&mut self, map: &[u8]) {
        self.service(7);
        self.exchange(&[8, 2, 0, 7, 0, 3, 0x28], CHARS).unwrap();
        self.exchange(&[8, 6, 0, 7, 0, 3, 0x28], &[1, 8, 6, 0, 10])
            .unwrap();
        self.map(map);
    }

    fn reference(&mut self, response: &[u8]) -> Result<(), Error> {
        self.exchange(&[4, 6, 0, 7, 0], &[5, 1, 6, 0, 2, 0x29, 7, 0, 8, 0x29])?;
        self.exchange(&[10, 7, 0], response)
    }

    fn enable(&mut self) {
        self.keyboard(KEYBOARD);
        self.reference(&[11, 1, 1]).unwrap();
        assert!(!self.remote.active());
        self.exchange(&[18, 6, 0, 1, 0], &[19]).unwrap();
        assert!(self.remote.active());
    }

    fn stopped(&mut self) {
        assert!(!self.remote.active());
        assert!(self.remote.revoke(2).is_none());
        assert!(self.host.take_tx(2).is_none());
    }
}

#[test]
fn start_checks_live_consent_authentication_and_exclusive_att() {
    let (mut host, id, consent) = live();
    for bits in 0..7 {
        host.security = LinkSecurity {
            encrypted: bits & 1 != 0,
            authenticated: bits & 2 != 0,
            bonded: bits & 4 != 0,
        };
        assert!(matches!(
            Remote::start(&mut host, 0, consent),
            Err(Error::PairingRequired)
        ));
    }
    host.security = LinkSecurity::authenticated();
    for rejected in [Consent::Denied, Consent::Wireless] {
        assert!(matches!(
            Remote::start(&mut host, 0, rejected),
            Err(Error::Denied)
        ));
    }
    assert!(host.take_tx(0).is_none());
    host.feed_event(id, 1, &LOST).unwrap();
    host.pop_event();
    connected(&mut host, id, 2).unwrap();
    host.security = LinkSecurity::authenticated();
    assert!(matches!(
        Remote::start(&mut host, 2, consent),
        Err(Error::Denied)
    ));
    let fresh = Consent::LocalConsole(host.connection().unwrap());
    host.read(2, 3).unwrap();
    assert!(matches!(
        Remote::start(&mut host, 2, fresh),
        Err(Error::Busy)
    ));
    host.take_tx(2).unwrap();
    inbound(&mut host, id, 2, &[11, 1]).unwrap();
    assert!(matches!(
        Remote::start(&mut host, 2, fresh),
        Err(Error::Busy)
    ));
}

#[test]
fn multi_page_keyboard_and_mouse_activate_only_after_both_cccd_writes() {
    let mut rig = Rig::new();
    rig.service(14);
    rig.exchange(&[8, 2, 0, 14, 0, 3, 0x28], CHARS).unwrap();
    // A writable output closes the keyboard range on the next page. Its
    // descriptor at 10 must never be treated as an input descriptor.
    rig.exchange(
        &[8, 6, 0, 14, 0, 3, 0x28],
        &[
            9, 7, 8, 0, 0x0e, 9, 0, 0x4d, 0x2a, 11, 0, 0x12, 12, 0, 0x4d, 0x2a,
        ],
    )
    .unwrap();
    rig.exchange(&[8, 13, 0, 14, 0, 3, 0x28], &[1, 8, 13, 0, 10])
        .unwrap();
    rig.map(&[&KEYBOARD[..], MOUSE].concat());
    rig.exchange(&[4, 6, 0, 7, 0], &[5, 1, 6, 0, 2, 0x29])
        .unwrap();
    rig.exchange(&[4, 7, 0, 7, 0], &[5, 1, 7, 0, 8, 0x29])
        .unwrap();
    rig.exchange(&[10, 7, 0], &[11, 1, 1]).unwrap();
    rig.exchange(&[4, 13, 0, 14, 0], &[5, 1, 13, 0, 8, 0x29, 14, 0, 2, 0x29])
        .unwrap();
    rig.exchange(&[10, 13, 0], &[11, 2, 1]).unwrap();
    rig.exchange(&[18, 6, 0, 1, 0], &[19]).unwrap();
    assert!(!rig.remote.active());
    assert!(rig.receive(PRESS).unwrap().is_none());
    rig.exchange(&[18, 14, 0, 1, 0], &[19]).unwrap();
    assert!(rig.remote.active());
    let key = rig.receive(PRESS).unwrap().unwrap();
    assert_eq!(key.events.len(), 1);
    assert!(key.events[0].is_pressed());
    assert!(rig.receive(PRESS).unwrap().is_none());
    let mouse = rig.receive(&[27, 12, 0, 1, 254, 3, 0]).unwrap().unwrap();
    assert_eq!((mouse.events[0].dx, mouse.events[0].dy), (-2, 3));
    rig.host.feed_event(rig.id, 10, &LOST).unwrap();
    let batch = rig.event(10).unwrap().unwrap();
    assert!(batch.revoked);
    assert_eq!(batch.source, key.source);
    assert_eq!(batch.events.len(), 2);
    assert!(!batch.events[0].is_pressed());
    assert_eq!(batch.events[1].kind, INPUT_MOUSE_MOVE);
    assert_eq!(batch.events[1].flags, 0);
    assert!(batch.events.iter().all(|e| e.timestamp_ms == 10));
    assert!(rig.remote.revoke(11).is_none());
}

#[test]
fn keyboard_exact_map_boundary_releases_once_on_revocation_or_bad_input() {
    for cause in 0..3 {
        let mut rig = Rig::new();
        rig.enable();
        let key = rig.receive(PRESS).unwrap().unwrap();
        let batch = match cause {
            0 => rig.remote.revoke(1).unwrap(),
            1 => rig.receive(&[27, 5, 0, 0, 0, 4]).unwrap().unwrap(),
            _ => {
                rig.host.security = LinkSecurity::default();
                rig.receive(PRESS).unwrap().unwrap()
            }
        };
        assert!(batch.revoked);
        assert_eq!(batch.source, key.source);
        assert_eq!(batch.events.len(), 1);
        assert!(!batch.events[0].is_pressed());
        assert!(rig.receive(PRESS).unwrap().is_none());
        rig.stopped();
    }
}

#[test]
fn reject_missing_or_duplicate_service_including_base_uuid_alias() {
    let mut rig = Rig::new();
    assert_eq!(
        rig.exchange(SERVICES, &[1, 16, 1, 0, 10]),
        Err(Error::Unsupported)
    );
    rig.stopped();
    let mut rig = Rig::new();
    rig.exchange(SERVICES, &[17, 6, 1, 0, 7, 0, 0x12, 0x18])
        .unwrap();
    let second = [
        17, 20, 8, 0, 20, 0, 0xfb, 0x34, 0x9b, 0x5f, 0x80, 0, 0, 0x80, 0, 0x10, 0, 0, 0x12, 0x18,
        0, 0,
    ];
    assert_eq!(
        rig.exchange(&[16, 8, 0, 255, 255, 0, 0x28], &second),
        Err(Error::Invalid)
    );
    rig.stopped();
}

#[test]
fn bad_properties_duplicate_maps_and_ambiguous_descriptors_never_subscribe() {
    for (index, value) in [(4, 0), (11, 0x10), (11, 0x22), (14, 0x4b)] {
        let mut rig = Rig::new();
        rig.service(7);
        let mut chars = CHARS.to_vec();
        chars[index] = value;
        assert!(rig.exchange(&[8, 2, 0, 7, 0, 3, 0x28], &chars).is_err());
        rig.stopped();
    }
    for (a, b) in [(2, 2), (8, 8), (2, 1), (1, 8)] {
        let mut rig = Rig::new();
        rig.keyboard(KEYBOARD);
        assert!(rig
            .exchange(&[4, 6, 0, 7, 0], &[5, 1, 6, 0, a, 0x29, 7, 0, b, 0x29])
            .is_err());
        rig.stopped();
    }
}

#[test]
fn reject_mismatched_reference_unsupported_maps_and_unconfirmed_subscription() {
    for reply in [&[11, 2, 1][..], &[11, 1, 2], &[11, 1], &[11, 1, 1, 0]] {
        let mut rig = Rig::new();
        rig.keyboard(KEYBOARD);
        assert!(rig.reference(reply).is_err());
        rig.stopped();
    }
    let mut rig = Rig::new();
    rig.keyboard(&KEYBOARD[..43]);
    assert!(rig.reference(&[11, 1, 1]).is_err());
    rig.stopped();

    let mut rig = Rig::new();
    rig.keyboard(KEYBOARD);
    rig.reference(&[11, 1, 1]).unwrap();
    assert_eq!(
        rig.exchange(&[18, 6, 0, 1, 0], &[1, 18, 6, 0, 5]),
        Err(Error::PairingRequired)
    );
    rig.stopped();
}

#[test]
fn bounded_discovery_and_trust_loss_stop_without_more_requests() {
    let mut rig = Rig::new();
    rig.host.security = LinkSecurity::default();
    assert_eq!(
        rig.exchange(SERVICES, &[17, 6, 1, 0, 7, 0, 0x12, 0x18]),
        Err(Error::PairingRequired)
    );
    rig.stopped();
    let mut rig = Rig::new();
    for start in 1..=MAX_REQUESTS {
        let result = rig.exchange(
            &[16, start, 0, 255, 255, 0, 0x28],
            &[17, 6, start, 0, start, 0, 0x0f, 0x18],
        );
        if start == MAX_REQUESTS {
            assert_eq!(result, Err(Error::Overflow));
        } else {
            result.unwrap();
        }
    }
    rig.stopped();
}

#[test]
fn full_length_map_uses_wide_offsets_and_never_requests_byte_513() {
    let mut map = KEYBOARD.to_vec();
    while map.len() < MAX_MAP {
        map.extend_from_slice(&[0x15, 0]); // Logical Minimum
    }
    let mut rig = Rig::new();
    rig.keyboard(&map);
    rig.reference(&[11, 1, 1]).unwrap();
    rig.exchange(&[18, 6, 0, 1, 0], &[19]).unwrap();
    assert!(rig.remote.active());
}

#[test]
fn setup_timeout_and_withdrawal_ignore_late_completions() {
    for cancelled in [false, true] {
        let mut rig = Rig::new();
        rig.host.take_tx(0).unwrap();
        rig.host.feed_event(rig.id, 0, &COMPLETED).unwrap();
        if cancelled {
            assert!(rig.remote.revoke(1).is_none());
        }
        inbound(&mut rig.host, rig.id, 1, &[17, 6, 1, 0, 7, 0, 0x12, 0x18]).unwrap();
        let result = rig.event(SETUP_MS);
        if cancelled {
            assert!(result.unwrap().is_none());
        } else {
            assert!(matches!(result, Err(Error::Timeout)));
        }
        rig.stopped();
    }
}
