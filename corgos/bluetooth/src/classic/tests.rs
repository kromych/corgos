use super::*;

mod stream;

const A: LinkId = LinkId(1);
const B: LinkId = LinkId(2);

fn pdu(cid: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u16).to_le_bytes().to_vec();
    out.extend_from_slice(&cid.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn signal(link: &mut Link, now: u64, bytes: &[u8]) {
    link.receive(now, A, &pdu(SIGNAL, bytes)).unwrap();
}

fn expect(link: &mut Link, now: u64, bytes: &[u8]) {
    assert_eq!(link.take_tx(now, A).unwrap().unwrap(), pdu(SIGNAL, bytes));
}

fn opened(link: &mut Link, inbound: bool, tx: u16, rx: u16) -> ChannelId {
    let Some(Event::Opened {
        channel,
        incoming,
        tx_mtu,
        rx_mtu,
    }) = link.pop_event()
    else {
        panic!("missing channel");
    };
    assert_eq!((incoming, tx_mtu, rx_mtu), (inbound, tx, rx));
    channel
}

fn pump(a: &mut Link, b: &mut Link) {
    for _ in 0..16 {
        let left = a.take_tx(0, A).unwrap();
        let right = b.take_tx(0, B).unwrap();
        if left.is_none() && right.is_none() {
            return;
        }
        if let Some(tx) = left {
            b.receive(0, B, &tx).unwrap();
        }
        if let Some(tx) = right {
            a.receive(0, A, &tx).unwrap();
        }
    }
    panic!("signaling loop");
}

#[test]
fn selected_link_only_and_no_surviving_data_after_loss() {
    assert_eq!(LinkId::new(0), Err(Error::Invalid));
    assert!(matches!(Link::new(A, false), Err(Error::Denied)));
    let mut a = Link::new(A, true).unwrap();
    let mut b = Link::new(B, true).unwrap();
    b.listen(B, Psm::Rfcomm, true).unwrap();
    let channel = a.connect(0, A, Psm::Rfcomm).unwrap();
    assert_eq!(a.take_tx(99_000, B), Err(Error::Stale));
    assert_eq!(a.link_lost(B), Err(Error::Stale));
    assert_eq!(a.receive(99_000, B, &[]), Err(Error::Stale));
    pump(&mut a, &mut b);
    assert_eq!(opened(&mut a, false, MAX_MTU, MAX_MTU), channel);
    let other = opened(&mut b, true, MAX_MTU, MAX_MTU);
    assert_eq!(b.send(0, channel, b"old"), Err(Error::Stale));
    a.send(0, channel, b"control").unwrap();
    pump(&mut a, &mut b);
    b.send(0, other, b"queued").unwrap();
    b.link_lost(B).unwrap();
    assert!(matches!(
        b.pop_event(),
        Some(Event::LinkLost(B, Error::Detached))
    ));
    assert!(b.pop_event().is_none());
    assert_eq!(b.take_tx(1, B), Err(Error::Detached));
    assert_eq!(b.send(1, other, b"x"), Err(Error::Detached));
    assert_eq!(b.deadline_ms(), None);
}

#[test]
fn four_simultaneous_channels_demultiplex_and_disconnect_independently() {
    let mut a = Link::new(A, true).unwrap();
    let mut b = Link::new(B, true).unwrap();
    let profiles = [Psm::Sdp, Psm::Rfcomm, Psm::Avdtp, Psm::Avdtp];
    let channels = profiles.map(|psm| {
        b.listen(B, psm, true).unwrap();
        a.connect(0, A, psm).unwrap()
    });
    assert_eq!(a.connect(0, A, Psm::Sdp), Err(Error::Busy));
    pump(&mut a, &mut b);
    for channel in channels {
        assert_eq!(opened(&mut a, false, MAX_MTU, MAX_MTU), channel);
        assert_eq!(opened(&mut b, true, MAX_MTU, MAX_MTU).psm(), channel.psm());
    }
    assert_eq!(a.deadline_ms(), None);
    a.send(0, channels[2], b"signaling").unwrap();
    a.send(0, channels[3], b"media").unwrap();
    a.disconnect(0, channels[3]).unwrap(); // discard unsent media only
    pump(&mut a, &mut b);
    assert!(matches!(b.pop_event(), Some(Event::Data(_, bytes)) if bytes == b"signaling"));
    assert!(matches!(
        b.pop_event(),
        Some(Event::Closed(_, CloseReason::Disconnected))
    ));
    assert!(matches!(a.pop_event(), Some(Event::Closed(id, _)) if id == channels[3]));
    assert_eq!(a.send(0, channels[3], b"old"), Err(Error::Stale));
    assert_ne!(a.connect(0, A, Psm::Avdtp).unwrap(), channels[3]);
}

#[test]
fn configuration_requires_both_directions_matching_id_and_cid() {
    let mut link = Link::new(A, true).unwrap();
    let ch = link.connect(0, A, Psm::Avdtp).unwrap();
    expect(&mut link, 0, &[2, 1, 4, 0, 0x19, 0, 0x40, 0]);
    signal(&mut link, 1, &[3, 1, 8, 0, 0x81, 0, 0x41, 0, 0, 0, 0, 0]);
    assert!(link.take_tx(1, A).unwrap().is_none());
    signal(&mut link, 1, &[3, 1, 8, 0, 0x81, 0, 0x40, 0, 0, 0, 0, 0]);
    expect(&mut link, 1, &[4, 2, 8, 0, 0x81, 0, 0, 0, 1, 2, 0, 4]);
    signal(&mut link, 2, &[5, 3, 6, 0, 0x40, 0, 0, 0, 0, 0]);
    signal(&mut link, 2, &[5, 2, 6, 0, 0x81, 0, 0, 0, 0, 0]);
    signal(&mut link, 2, &[4, 9, 8, 0, 0x40, 0, 0, 0, 1, 2, 60, 0]);
    expect(
        &mut link,
        2,
        &[5, 9, 10, 0, 0x81, 0, 0, 0, 0, 0, 1, 2, 60, 0],
    );
    assert_eq!(link.send(2, ch, b"early"), Err(Error::Busy));
    link.receive(2, A, &pdu(0x40, b"early")).unwrap();
    assert!(link.pop_event().is_none());
    signal(
        &mut link,
        3,
        &[5, 2, 10, 0, 0x40, 0, 0, 0, 0, 0, 1, 2, 80, 0],
    );
    assert_eq!(opened(&mut link, false, 60, 80), ch);
    assert_eq!(link.send(4, ch, &[0; 61]), Err(Error::Overflow));
    assert_eq!(
        link.receive(4, A, &pdu(0x40, &[0; 81])),
        Err(Error::Malformed)
    );
    link.send(4, ch, &[0; 60]).unwrap();
    assert_eq!(link.take_tx(4, A).unwrap().unwrap(), pdu(0x81, &[0; 60]));
    signal(&mut link, 4, &[6, 10, 4, 0, 0x40, 0, 0x82, 0]);
    assert!(link.pop_event().is_none());
    signal(&mut link, 4, &[6, 11, 4, 0, 0x40, 0, 0x81, 0]);
    expect(&mut link, 4, &[7, 11, 4, 0, 0x40, 0, 0x81, 0]);
    assert!(matches!(link.pop_event(), Some(Event::Closed(id, _)) if id == ch));
}

#[test]
fn incoming_policy_duplicate_commands_and_fragmented_configuration() {
    let mut link = Link::new(A, true).unwrap();
    signal(&mut link, 0, &[2, 1, 4, 0, 1, 0, 80, 0]);
    expect(&mut link, 0, &[3, 1, 8, 0, 0, 0, 80, 0, 2, 0, 0, 0]);
    link.listen(A, Psm::Sdp, true).unwrap();
    signal(&mut link, 0, &[2, 2, 4, 0, 1, 0, 63, 0]);
    expect(&mut link, 0, &[3, 2, 8, 0, 0, 0, 63, 0, 6, 0, 0, 0]);
    for n in 0..2 {
        signal(&mut link, 0, &[2, 3, 4, 0, 1, 0, 80, 0]);
        expect(&mut link, 0, &[3, 3, 8, 0, 64, 0, 80, 0, 0, 0, 0, 0]);
        if n == 0 {
            expect(&mut link, 0, &[4, 1, 8, 0, 80, 0, 0, 0, 1, 2, 0, 4]);
        }
    }
    signal(&mut link, 0, &[2, 4, 4, 0, 1, 0, 80, 0]);
    expect(&mut link, 0, &[3, 4, 8, 0, 0, 0, 80, 0, 7, 0, 0, 0]);
    signal(&mut link, 0, &[4, 5, 8, 0, 64, 0, 0, 0, 1, 2, 47, 0]);
    expect(&mut link, 0, &[5, 5, 10, 0, 80, 0, 0, 0, 1, 0, 1, 2, 48, 0]);
    signal(&mut link, 0, &[4, 6, 6, 0, 64, 0, 0, 0, 99, 0]);
    expect(&mut link, 0, &[5, 6, 8, 0, 80, 0, 0, 0, 3, 0, 99, 0]);
    signal(&mut link, 0, &[5, 1, 6, 0, 64, 0, 1, 0, 0, 0]);
    expect(&mut link, 0, &[4, 2, 4, 0, 80, 0, 0, 0]);
    signal(&mut link, 0, &[5, 2, 6, 0, 64, 0, 0, 0, 0, 0]);
    signal(&mut link, 0, &[4, 7, 8, 0, 64, 0, 1, 0, 1, 2, 100, 0]);
    expect(&mut link, 0, &[5, 7, 6, 0, 80, 0, 1, 0, 0, 0]);
    assert!(link.pop_event().is_none());
    signal(&mut link, 0, &[4, 8, 6, 0, 64, 0, 0, 0, 0xfe, 0]);
    expect(
        &mut link,
        0,
        &[5, 8, 10, 0, 80, 0, 0, 0, 0, 0, 1, 2, 100, 0],
    );
    assert_eq!(opened(&mut link, true, 100, MAX_MTU).psm(), Psm::Sdp);
}

#[test]
fn pending_does_not_extend_forever_and_expiry_is_per_channel() {
    let mut link = Link::new(A, true).unwrap();
    let ch = link.connect(0, A, Psm::Sdp).unwrap();
    let other = link.connect(0, A, Psm::Rfcomm).unwrap();
    link.take_tx(10, A).unwrap().unwrap();
    link.take_tx(10, A).unwrap().unwrap();
    let pending = [3, 1, 8, 0, 0, 0, 0, 0, 1, 0, 2, 0];
    signal(&mut link, 11, &pending);
    assert_eq!(link.deadline_ms(), Some(10 + RTX_MS));
    link.tick(10 + RTX_MS);
    assert!(
        matches!(link.pop_event(), Some(Event::Closed(id, CloseReason::Timeout)) if id == other)
    );
    signal(&mut link, 50_000, &pending);
    assert_eq!(link.deadline_ms(), Some(11 + ERTX_MS));
    signal(
        &mut link,
        11 + ERTX_MS,
        &[3, 1, 8, 0, 80, 0, 64, 0, 0, 0, 0, 0],
    );
    assert!(matches!(link.pop_event(), Some(Event::Closed(id, CloseReason::Timeout)) if id == ch));
    assert_eq!(link.deadline_ms(), None);
}

#[test]
fn refused_or_half_configured_channels_never_open_or_replay_stale_acceptance() {
    let mut link = Link::new(A, true).unwrap();
    let ch = link.connect(0, A, Psm::Sdp).unwrap();
    link.take_tx(0, A).unwrap().unwrap();
    signal(&mut link, 0, &[3, 1, 8, 0, 0, 0, 0, 0, 2, 0, 0, 0]);
    assert!(
        matches!(link.pop_event(), Some(Event::Closed(id, CloseReason::Refused(2))) if id == ch)
    );
    link.listen(A, Psm::Sdp, true).unwrap();
    let request = [2, 4, 4, 0, 1, 0, 80, 0];
    signal(&mut link, 0, &request);
    expect(&mut link, 0, &[3, 4, 8, 0, 65, 0, 80, 0, 0, 0, 0, 0]);
    expect(&mut link, 0, &[4, 2, 8, 0, 80, 0, 0, 0, 1, 2, 0, 4]);
    signal(&mut link, 1, &[4, 5, 6, 0, 65, 0, 0, 0, 1, 255]); // truncated MTU
    expect(&mut link, 1, &[5, 5, 6, 0, 80, 0, 0, 0, 2, 0]);
    signal(&mut link, 1, &[5, 2, 6, 0, 65, 0, 0, 0, 0, 0]);
    link.tick(1 + RTX_MS);
    assert!(matches!(
        link.pop_event(),
        Some(Event::Closed(_, CloseReason::Timeout))
    ));
    link.listen(A, Psm::Sdp, false).unwrap();
    signal(&mut link, 1 + RTX_MS, &request);
    expect(
        &mut link,
        1 + RTX_MS,
        &[3, 4, 8, 0, 0, 0, 80, 0, 2, 0, 0, 0],
    );
}

#[test]
fn configuration_refusal_disconnects_the_matched_pair_of_endpoints() {
    let mut link = Link::new(A, true).unwrap();
    let ch = link.connect(0, A, Psm::Rfcomm).unwrap();
    link.take_tx(0, A).unwrap().unwrap();
    signal(&mut link, 0, &[3, 1, 8, 0, 80, 0, 64, 0, 0, 0, 0, 0]);
    link.take_tx(0, A).unwrap().unwrap();
    signal(&mut link, 0, &[5, 2, 6, 0, 64, 0, 0, 0, 2, 0]);
    expect(&mut link, 0, &[6, 3, 4, 0, 80, 0, 64, 0]);
    signal(&mut link, 0, &[7, 3, 4, 0, 64, 0, 80, 0]);
    assert!(link.pop_event().is_none());
    signal(&mut link, 0, &[7, 3, 4, 0, 80, 0, 64, 0]);
    assert!(
        matches!(link.pop_event(), Some(Event::Closed(id, CloseReason::Configuration)) if id == ch)
    );
}

#[test]
fn compound_signals_reject_one_oversized_frame_and_ignore_stale_responses() {
    let mut link = Link::new(A, true).unwrap();
    assert_eq!(link.receive(0, A, &[1, 0, 1, 0]), Err(Error::Malformed));
    assert_eq!(
        link.receive(0, A, &pdu(1, &[8, 1, 0, 0, 8])),
        Err(Error::Malformed)
    );
    assert!(link.take_tx(0, A).unwrap().is_none());
    signal(
        &mut link,
        0,
        &[8, 0, 0, 0, 10, 2, 2, 0, 2, 0, 8, 3, 0, 0, 0xfe, 4, 0, 0],
    );
    expect(&mut link, 0, &[11, 2, 8, 0, 2, 0, 0, 0, 0x80, 0, 0, 0]);
    expect(&mut link, 0, &[9, 3, 0, 0]);
    expect(&mut link, 0, &[1, 4, 2, 0, 0, 0]);
    let mut big = [0; 49];
    big[..8].copy_from_slice(&[9, 5, 0, 0, 8, 6, 41, 0]);
    signal(&mut link, 0, &big);
    expect(&mut link, 0, &[1, 6, 4, 0, 1, 0, 48, 0]);
    signal(&mut link, 0, &[1, 7, 2, 0, 0, 0]);
    assert!(link.take_tx(0, A).unwrap().is_none());
}

#[test]
fn stalled_or_full_signaling_transport_retires_the_link() {
    let mut link = Link::new(A, true).unwrap();
    link.connect(0, A, Psm::Sdp).unwrap();
    link.tick(SEND_MS);
    assert!(matches!(
        link.pop_event(),
        Some(Event::LinkLost(A, Error::Timeout))
    ));
    let mut link = Link::new(A, true).unwrap();
    for _ in 0..MAX_TX {
        signal(&mut link, 0, &[8, 2, 0, 0]);
    }
    assert_eq!(
        link.receive(0, A, &pdu(1, &[8, 2, 0, 0])),
        Err(Error::Overflow)
    );
    assert!(matches!(
        link.pop_event(),
        Some(Event::LinkLost(A, Error::Overflow))
    ));
    assert_eq!(link.deadline_ms(), None);
}
