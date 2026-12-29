use crate::{replay::*, *};
use alloc::vec;

fn ready() -> (Host, u64) {
    let mut h = Host::new();
    let id = h.attach(0).unwrap();
    for (cmd, reply) in [
        (&[3, 12, 0][..], &[][..]),
        (&[1, 16, 0], &[13, 2, 2, 13, 0xe7, 8, 2, 0]),
        (&[3, 16, 0], &[0, 0, 0, 0, 0x40, 0, 0, 0]),
        (&[0x6d, 12, 2, 1, 0], &[]),
        (&[3, 32, 0], &[1, 16, 0, 0, 0, 0, 0, 0]),
        (&[9, 16, 0], &[6, 5, 4, 3, 2, 1]),
        (&[2, 32, 0], &[27, 0, 1]),
        (&[1, 12, 8, 0x90, 0x80, 0, 0, 0, 0, 0, 0x20], &[]),
        (&[1, 32, 8, 0x14, 0x12, 0, 0, 0, 0, 0, 0], &[]),
    ] {
        complete(&mut h, id, 0, cmd, reply).unwrap();
    }
    assert_eq!(h.pop_event(), Some(Event::Ready));
    (h, id)
}

#[test]
fn barrot_mode_is_scoped_to_one_supported_revision_and_attachment() {
    let (mut h, id) = ready();
    assert!(h.extended());
    h.controller.le_features[1] = 0;
    assert!(!h.extended());
    h.controller.le_features[1] = 16;
    h.controller.subversion += 1;
    assert!(!h.extended());
    h.detach(id).unwrap();
    initialize(&mut h, 1).unwrap();
    assert!(!h.extended());
}

#[test]
fn scan_1m_only_and_cancel_with_enable_outstanding() {
    let (mut h, id) = ready();
    for early in [true, false] {
        h.scan(0, 500).unwrap();
        complete(&mut h, id, 0, &[0x41, 32, 8, 0, 0, 1, 1, 96, 0, 48, 0], &[]).unwrap();
        assert_eq!(
            h.take_tx(0),
            Some(Tx::Command(vec![0x42, 32, 6, 1, 1, 0, 0, 0, 0]))
        );
        if early {
            h.cancel(1).unwrap();
        }
        h.feed_event(id, 1, &[14, 4, 1, 0x42, 32, 0]).unwrap();
        if !early {
            assert_eq!(h.pop_event(), Some(Event::ScanStarted));
            h.feed_event(
                id,
                2,
                &[
                    62, 29, 13, 1, 19, 0, 0, 1, 2, 3, 4, 5, 6, 1, 0, 255, 127, 200, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 3, 2, 9, b'A',
                ],
            )
            .unwrap();
            assert_eq!(h.devices()[0].name(), Some("A"));
            h.cancel(2).unwrap();
        }
        complete(&mut h, id, 3, &[0x42, 32, 6, 0, 0, 0, 0, 0, 0], &[]).unwrap();
        assert_eq!(h.pop_event(), Some(Event::ScanStopped));
        assert_eq!(h.state(), State::Ready);
    }
}

#[test]
fn extended_initiation_binds_status_and_waits_for_final_cancel_event() {
    let (mut h, id) = ready();
    let mut event = [0; 33];
    event[..14].copy_from_slice(&[62, 31, 10, 0, 66, 0, 0, 0, 1, 2, 3, 4, 5, 6]);
    event[26..].copy_from_slice(&CONNECTION[14..]);
    for cancel in [true, false] {
        h.connect(0, PEER).unwrap();
        assert_eq!(
            h.take_tx(0),
            Some(Tx::Command(vec![
                0x43, 32, 26, 0, 0, 0, 1, 2, 3, 4, 5, 6, 1, 96, 0, 48, 0, 24, 0, 40, 0, 0, 0, 0x90,
                1, 0, 0, 0, 0
            ]))
        );
        h.feed_event(id, 1, &[15, 4, 0, 1, 13, 32]).unwrap();
        h.feed_event(id, 1, &event).unwrap();
        assert_eq!(h.state(), State::Connecting);
        h.feed_event(id, 1, &[15, 4, 0, 1, 0x43, 32]).unwrap();
        if cancel {
            h.cancel(1).unwrap();
            complete(&mut h, id, 2, &[14, 32, 0], &[]).unwrap();
            assert_eq!(h.state(), State::Cancelling);
            let mut failed = event;
            failed[3] = 2;
            h.feed_event(id, 3, &failed).unwrap();
            assert_eq!(h.pop_event(), Some(Event::ConnectCancelled));
            assert_eq!(h.state(), State::Ready);
        } else {
            h.feed_event(id, 2, &event).unwrap();
            assert_eq!(h.pop_event(), Some(Event::Connected(PEER)));
            assert!(!h.is_peripheral());
        }
    }
}
