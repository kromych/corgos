use super::*;

const PEER: Peer = Peer {
    radio: 0,
    address: [1, 2, 3, 4, 5, 6],
    generation: 1,
};
const LOCAL: Binding = Binding {
    peer: PEER,
    owner: 11,
    console_generation: 3,
    route_generation: 5,
    token: 8,
};
const SLC: &[u8] = b"at+brsf=1023\r\nAT+CIND=?\rAT+CIND?\rAT+CMER=3,0,0,1\r";
const OK: &[u8] = b"\r\nOK\r\n";
const ERROR: &[u8] = b"\r\nERROR\r\n";

fn ready() -> Gateway {
    let mut g = Gateway::new(PEER, true, 0).unwrap();
    g.receive(PEER, SLC, 0).unwrap();
    assert!(g.ready());
    g
}

fn open(g: &mut Gateway, now: u64) -> Ticket {
    let ticket = g.ask(LOCAL, now).unwrap();
    g.approve(ticket, LOCAL, now).unwrap();
    g.connected(PEER, ticket, LOCAL, 7, now).unwrap();
    ticket
}

#[test]
fn cvsd_service_at_every_fragment_boundary() {
    let expected = b"\r\n+BRSF: 0\r\n\r\nOK\r\n\
        \r\n+CIND: (\"service\",(0,1)),(\"call\",(0,1)),(\"callsetup\",(0-3)),\
        (\"callheld\",(0-2)),(\"signal\",(0-5)),(\"roam\",(0,1)),(\"battchg\",(0-5))\r\n\r\nOK\r\n\
        \r\n+CIND: 0,0,0,0,0,0,0\r\n\r\nOK\r\n\r\nOK\r\n";
    for split in 0..=SLC.len() {
        let mut g = Gateway::new(PEER, true, 0).unwrap();
        let mut reply = g.receive(PEER, &SLC[..split], 1).unwrap();
        reply.extend(g.receive(PEER, &SLC[split..], 2).unwrap());
        assert_eq!(reply, expected);
        assert!(g.ready());
        assert_eq!(g.deadline_ns(), None);
    }
}

#[test]
fn reject_unselected_unordered_and_unsupported_commands() {
    assert!(matches!(
        Gateway::new(PEER, false, 0),
        Err(Error::PairingRequired)
    ));
    assert!(matches!(
        Gateway::new(
            Peer {
                generation: 0,
                ..PEER
            },
            true,
            0
        ),
        Err(Error::Invalid)
    ));
    let mut g = Gateway::new(PEER, true, 0).unwrap();
    assert!(matches!(g.ask(LOCAL, 0), Err(Error::Busy)));
    let bad = b"AT+CIND=?\rAT+BRSF=4294967296\rAT+BRSF=+1\rAT+CMER=3,,,1\r";
    assert_eq!(g.receive(PEER, bad, 1).unwrap(), ERROR.repeat(4));
    g.receive(PEER, b"AT+BRSF=0\rAT+CIND=?\rAT+CIND?\r", 2)
        .unwrap();
    assert_eq!(
        g.receive(PEER, b"AT+CMER=3,0,0,0\rAT+CMER=3,,,1,0,0\r", 3)
            .unwrap(),
        ERROR.repeat(2)
    );
    assert!(!g.ready());
    assert_eq!(g.receive(PEER, b"AT+CMER=3,,,1,0\r", 4).unwrap(), OK);
    let voice = b"AT+BAC=1,2\rAT+BCS=2\rAT+BCC\rAT+BVRA=1\rATA\r";
    assert_eq!(g.receive(PEER, voice, 5).unwrap(), ERROR.repeat(5));
    assert_eq!(g.deadline_ns(), None);
}

#[test]
fn drain_bad_lines_and_close_on_input_or_output_overflow() {
    let mut g = ready();
    g.receive(PEER, &[b'A'; 97], 0).unwrap();
    let data = b"AT+CHUP\r\x00AT+CHUP\rAT+VGS=16\rAT+VGM=-1\r";
    assert_eq!(g.receive(PEER, data, 1).unwrap(), ERROR.repeat(4));
    assert_eq!(g.take_button(), None);
    assert_eq!(g.gains(), Some((None, None)));
    assert_eq!(
        g.receive(PEER, b"AT+VGM=15\rAT+VGS=0\r", 2).unwrap(),
        OK.repeat(2)
    );
    assert_eq!(g.gains(), Some((Some(0), Some(15))));
    for data in [&[0; 513][..], &b"AT+CIND=?\r".repeat(10)] {
        let mut g = ready();
        let t = open(&mut g, 0);
        assert_eq!(g.receive(PEER, data, 0), Err(Error::Overflow));
        assert!(g.take_release() == Some((t, Some(7))));
        assert!(!g.ready());
    }
}

#[test]
fn call_buttons_are_requests_and_never_open_voice() {
    let mut g = ready();
    let mut state = Indicators {
        call: Call::Incoming,
        ..Indicators::default()
    };
    assert_eq!(g.set_indicators(state, 0).unwrap(), b"\r\n+CIEV: 3,1\r\n");
    assert_eq!(g.receive(PEER, b"ATA\r", 1).unwrap(), OK);
    assert_eq!(g.take_button(), Some(Button::Answer));
    assert_eq!(g.deadline_ns(), None);
    state.call = Call::Active;
    assert_eq!(
        g.set_indicators(state, 2).unwrap(),
        b"\r\n+CIEV: 2,1\r\n\r\n+CIEV: 3,0\r\n"
    );
    let t = open(&mut g, 3);
    assert_eq!(g.receive(PEER, b"AT+CHUP\r", 4).unwrap(), OK);
    assert_eq!(g.take_button(), Some(Button::HangUp));
    assert!(g.take_release() == Some((t, Some(7))));
    let t = open(&mut g, 5);
    assert_eq!(g.receive(PEER, b"AT+CMER=3,,,0\r", 6).unwrap(), OK);
    state.call = Call::Idle;
    state.battery = 6;
    assert_eq!(g.set_indicators(state, 7), Err(Error::Invalid));
    state.battery = 5;
    assert!(g.set_indicators(state, 8).unwrap().is_empty());
    assert!(g.take_release() == Some((t, Some(7))));
    assert_eq!(
        g.receive(PEER, b"AT+CIND?\r", 9).unwrap(),
        b"\r\n+CIND: 0,0,0,0,0,0,5\r\n\r\nOK\r\n"
    );
}

#[test]
fn deadlines_are_absolute_and_time_must_be_monotonic() {
    let mut g = Gateway::new(PEER, true, 0).unwrap();
    let due = crate::CONNECT_MS * 1_000_000;
    g.receive(PEER, b"AT+BRSF=1\r", due - 1).unwrap();
    assert_eq!(g.tick(Some(PEER), due), Err(Error::Timeout));
    assert_eq!(g.receive(PEER, SLC, due), Err(Error::Detached));
    let mut g = ready();
    let due = crate::COMMAND_MS * 1_000_000;
    g.receive(PEER, b"A", 0).unwrap();
    g.receive(PEER, b"T", due - 1).unwrap();
    assert_eq!(g.deadline_ns(), Some(due));
    assert_eq!(g.receive(PEER, b"\r", due), Err(Error::Timeout));
    assert!(!g.ready());
    let mut g = ready();
    let t = open(&mut g, 2);
    assert_eq!(g.tick(Some(PEER), 1), Err(Error::Timeout));
    assert!(g.take_release() == Some((t, Some(7))));
}

#[test]
fn setup_needs_fresh_local_consent_before_both_deadlines() {
    let mut g = ready();
    let t = g.ask(LOCAL, 0).unwrap();
    assert_eq!(g.connected(PEER, t, LOCAL, 7, 0), Err(Error::Denied));
    assert_eq!(g.approve(t, LOCAL, mic::PROMPT_NS), Err(Error::Timeout));
    assert!(g.take_release().is_none());
    let t = g.ask(LOCAL, mic::PROMPT_NS).unwrap();
    g.approve(t, LOCAL, mic::PROMPT_NS).unwrap();
    assert_eq!(g.approve(t, LOCAL, mic::PROMPT_NS), Err(Error::Busy));
    let due = mic::PROMPT_NS + mic::IDLE_NS;
    assert_eq!(g.connected(PEER, t, LOCAL, 7, due), Err(Error::Timeout));
    assert!(matches!(g.ask(LOCAL, due), Err(Error::Busy)));
    assert!(g.take_release() == Some((t, None)));
    let fresh = open(&mut g, due);
    assert_eq!(g.connected(PEER, t, LOCAL, 7, due), Err(Error::Stale));
    assert_eq!(g.check_frame(t, LOCAL, 7, due, due), Err(Error::Stale));
    g.check_frame(fresh, LOCAL, 7, due, due).unwrap();
}

#[test]
fn peer_or_generation_change_invalidates_the_link() {
    for selected in [
        None,
        Some(Peer {
            generation: 2,
            ..PEER
        }),
        Some(Peer { radio: 1, ..PEER }),
        Some(Peer {
            address: [1; 6],
            ..PEER
        }),
    ] {
        let mut g = ready();
        let t = open(&mut g, 0);
        if let Some(other) = selected {
            assert_eq!(g.receive(other, b"AT+CHUP\r", 0), Err(Error::Stale));
            assert!(g.take_release().is_none());
        }
        assert_eq!(g.tick(selected, 1), Err(Error::Detached));
        assert!(g.take_release() == Some((t, Some(7))));
        assert_eq!(g.tick(Some(PEER), 2), Err(Error::Detached));
        assert!(g.take_release().is_none());
    }
}

#[test]
fn changing_local_authority_cancels_setup_or_active_audio() {
    for current in [
        Binding { owner: 12, ..LOCAL },
        Binding {
            console_generation: 4,
            ..LOCAL
        },
        Binding {
            route_generation: 6,
            ..LOCAL
        },
        Binding { token: 9, ..LOCAL },
    ] {
        let mut g = ready();
        let t = g.ask(LOCAL, 0).unwrap();
        g.approve(t, LOCAL, 0).unwrap();
        assert_eq!(g.connected(PEER, t, current, 7, 1), Err(Error::Denied));
        assert!(g.take_release() == Some((t, None)));
        let t = open(&mut g, 2);
        assert_eq!(g.delivered(t, current, 7, 3, 3), Err(Error::Denied));
        assert!(g.take_release() == Some((t, Some(7))));
        assert_eq!(g.delivered(t, LOCAL, 7, 3, 3), Err(Error::Stale));
    }
}

#[test]
fn drop_pre_setup_stale_future_duplicate_or_wrong_handle_audio() {
    let mut g = ready();
    let t = open(&mut g, 2);
    for (handle, sampled) in [(7, 1), (7, 4), (8, 2)] {
        assert_eq!(g.delivered(t, LOCAL, handle, sampled, 3), Err(Error::Stale));
    }
    let now = 100_000_003;
    assert_eq!(g.delivered(t, LOCAL, 7, 2, now), Err(Error::Stale));
    g.delivered(t, LOCAL, 7, 3, now).unwrap();
    assert_eq!(g.delivered(t, LOCAL, 7, 3, now), Err(Error::Stale));
    let due = now + mic::IDLE_NS;
    g.check_frame(t, LOCAL, 7, due - 1, due - 1).unwrap();
    assert_eq!(g.deadline_ns(), Some(due));
    assert_eq!(g.receive(PEER, b"AT\r", due).unwrap(), OK);
    assert!(g.take_release() == Some((t, Some(7))));
    assert!(g.ready());
}

#[test]
fn completed_reads_renew_idle_only_until_hard_limit() {
    let mut g = ready();
    let t = open(&mut g, 0);
    for n in 1..mic::HARD_NS / mic::PERIOD_NS {
        let now = n * mic::PERIOD_NS;
        g.delivered(t, LOCAL, 7, now, now).unwrap();
    }
    assert_eq!(g.deadline_ns(), Some(mic::HARD_NS));
    assert_eq!(
        g.delivered(t, LOCAL, 7, mic::HARD_NS, mic::HARD_NS),
        Err(Error::Timeout)
    );
    assert!(g.take_release() == Some((t, Some(7))));
}
