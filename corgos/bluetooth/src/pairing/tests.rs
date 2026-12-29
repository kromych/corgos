use super::*;
use crate::replay::{connected, initialize, LOST, PEER};

#[test]
fn two_hosts_agree_and_resume() {
    two_hosts().unwrap();
}

#[test]
fn rejected_or_wrong_comparison_never_issues_a_key() {
    for wrong in [false, true] {
        let (mut a, mut b) = (Host::new(), Host::new());
        let n = loopback::prompt(&mut a, &mut b).unwrap();
        assert_eq!(a.bond(), None);
        let digits = wrong.then_some((n + 1) % 1_000_000);
        let res = a.compare(10, digits);
        if wrong {
            assert_eq!(res, Err(Error::Denied));
        } else {
            res.unwrap();
        }
        assert_eq!(a.pairing_status(), PairStatus::ReconnectRequired);
        assert!(a.compare(11, Some(n)).is_err());
        assert!(a.start_encryption(11).is_err());
        assert!(a.bond().is_none());
        assert_eq!(a.pair(11, [0x10; 48]), Err(Error::Busy));
        a.feed_event(1, 11, &LOST).unwrap();
        while a.pop_event().is_some() {}
        connected(&mut a, 1, 12).unwrap();
        assert_eq!(a.pair(12, [0x11; 48]), Err(Error::Busy));
        a.pair(1_011, [0x11; 48]).unwrap();
    }
}

#[test]
fn link_loss_or_timeout_invalidates_prompt() {
    for timeout in [false, true] {
        let (mut a, mut b) = (Host::new(), Host::new());
        let n = loopback::prompt(&mut a, &mut b).unwrap();
        if timeout {
            a.tick(30_000);
            assert_eq!(a.state(), State::Disconnecting);
        } else {
            a.feed_event(1, 1, &LOST).unwrap();
        }
        assert!(a.bond().is_none());
        assert!(a.compare(30_001, Some(n)).is_err());
    }
}

#[test]
fn key_requests_must_match_an_authorized_link() {
    let (mut a, mut b) = (Host::new(), Host::new());
    loopback::prompt(&mut a, &mut b).unwrap();
    b.feed_event(1, 1, &[62, 13, 5, 0x43, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    assert_eq!(b.take_tx(1), None);
    b.feed_event(1, 1, &[62, 13, 5, 66, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    assert_eq!(
        b.take_tx(1),
        Some(Tx::Command(alloc::vec![0x1b, 0x20, 2, 66, 0]))
    );
    assert!(b.bond().is_none());
}

#[test]
fn encryption_change_alone_never_grants_link_trust() {
    let mut a = Host::new();
    initialize(&mut a, 0).unwrap();
    connected(&mut a, 1, 0).unwrap();
    assert_eq!(a.peer(), Some(PEER));
    a.feed_event(1, 0, &[8, 4, 0, 0x43, 0, 1]).unwrap();
    assert_eq!(a.pairing_status(), PairStatus::Idle);
    assert_eq!(a.feed_event(1, 0, &[8, 4, 0, 66, 0, 1]), Err(Error::Denied));
    assert_eq!(a.state(), State::Fault);
    assert_eq!(a.bond(), None);
}
