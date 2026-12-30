use super::*;

fn signal(bytes: &[u8]) -> Result<Action, Error> {
    Ok(Action::Signal(bytes.to_vec()))
}

fn negotiating() -> Source {
    let mut source = Source::new(u16::MAX, 0xffff_ff00, 0x1020_3040);
    assert_eq!(source.discover(0), signal(&[0x10, 1]));
    // In-use sink, video sink, source, then two available audio sinks.
    let endpoints = [0x12, 1, 6, 8, 8, 24, 12, 0, 16, 8, 20, 8];
    assert_eq!(source.receive(1, &endpoints), signal(&[0x20, 12, 16]));
    source
}

fn connecting() -> Source {
    let mut s = negotiating();
    let caps = [0x22, 12, 1, 0, 7, 6, 0, 0, 0xff, 0xff, 2, 53, 8, 0];
    let config = [0x30, 3, 16, 4, 1, 0, 7, 6, 0, 0, 0x11, 0x15, 51, 51];
    assert_eq!(s.receive(2, &caps), signal(&config));
    assert_eq!(s.receive(3, &[0x32, 3]), signal(&[0x40, 6, 16]));
    assert_eq!(s.receive(4, &[0x42, 6]), Ok(Action::OpenMedia));
    assert_eq!(s.start(4), Err(Error::Busy));
    s
}

fn streaming(mtu: u16) -> Source {
    let mut s = connecting();
    s.media_connected(5, mtu).unwrap();
    assert_eq!(s.start(6), signal(&[0x50, 7, 16]));
    assert_eq!(s.packetize(&[], &mut []), Err(Error::Busy));
    assert_eq!(s.receive(7, &[0x52, 7]), Ok(Action::None));
    assert_eq!(s.state(), State::Streaming);
    s
}

// Synthetic frame with zero joint flags, scale factors and allocation data.
fn frame() -> [u8; 115] {
    let mut bytes = [0; 115];
    bytes[..4].copy_from_slice(&[0x9c, 0xfd, 51, 0x38]);
    bytes
}

#[test]
fn fallback_uses_next_sep_and_only_supported_parameters() {
    let mut s = negotiating();
    assert_eq!(s.receive(2, &[0x21, 12]), signal(&[0x30, 2, 16]));
    let other = [0x32, 2, 1, 0, 7, 3, 0, 0xff, 1];
    assert_eq!(s.receive(3, &other), signal(&[0x40, 2, 20]));
    let mono = [0x42, 2, 7, 6, 0, 0, 0x28, 0xff, 2, 19, 1, 0];
    let config = [0x50, 3, 20, 4, 1, 0, 7, 6, 0, 0, 0x28, 0x15, 19, 19];
    assert_eq!(s.receive(4, &mono), signal(&config));
    let codec = s.config().unwrap();
    assert_eq!(codec.sample_rate, 44_100);
    assert_eq!(codec.mode, Mode::Mono);
    assert_eq!(codec.frame_len(), 46);
    assert_eq!(s.receive(5, &[0x53, 3, 7, 0xc2]), Err(Error::Unsupported));
    assert_eq!(s.config(), None);
}

#[test]
fn malformed_or_unsupported_negotiation_never_opens_media() {
    for bad in [&[4][..], &[0, 8], &[252, 8], &[4, 0, 4, 8]] {
        assert_eq!(sinks(bad), Err(Error::Malformed));
    }
    let caps = [1, 0, 7, 6, 0, 0, 0x12, 0x15, 2, 53];
    for end in 0..caps.len() {
        assert_eq!(sbc::select(&caps[..end]), Err(Error::Malformed));
    }
    for tail in [&[8][..], &[8, 1], &[1, 0], &caps[2..]] {
        let mut data = caps.to_vec();
        data.extend_from_slice(tail);
        assert_eq!(sbc::select(&data), Err(Error::Malformed));
    }
    let mut data = caps;
    assert_eq!(sbc::select(&data).unwrap().unwrap().mode, Mode::Stereo);
    data[9] = 251;
    assert_eq!(sbc::select(&data), Err(Error::Malformed));
    data[9] = 1;
    assert_eq!(sbc::select(&data), Err(Error::Malformed));
    data[9] = 53;
    data[7] = 0x25;
    assert_eq!(sbc::select(&data), Ok(None));
    assert_eq!(
        negotiating().receive(2, &[0x26, 2, 12]),
        Err(Error::Unsupported)
    );
    assert_eq!(
        negotiating().receive(2, &[0; MAX_SIGNAL + 1]),
        Err(Error::Overflow)
    );
}

#[test]
fn mismatches_and_late_completions_never_revive_a_session() {
    let mut s = negotiating();
    let due = s.deadline_ms().unwrap();
    for stale in [[0x12, 12], [0x22, 6]] {
        assert_eq!(s.receive(due - 1, &stale), Ok(Action::None));
        assert_eq!(s.deadline_ms(), Some(due));
    }
    assert_eq!(s.receive(due, &[0x21, 12]), Err(Error::Timeout));
    assert_eq!(s.receive(due, &[0x21, 12]), Err(Error::Detached));
    assert_eq!(s.state(), State::Fault);
    let mut s = connecting();
    let due = s.deadline_ms().unwrap();
    assert_eq!(s.media_connected(due, 672), Err(Error::Timeout));
    assert_eq!(s.media_connected(due, 672), Err(Error::Detached));
    assert_eq!(
        connecting().media_connected(5, 334),
        Err(Error::Unsupported)
    );
}

#[test]
fn mtu_crc_and_frame_count_fail_atomically() {
    let mut s = streaming(335);
    let mut out = [0x55; 512];
    let good = &frame()[..];
    assert_eq!(s.frames_per_packet(), 2);
    assert_eq!(s.packetize(&[], &mut out), Err(Error::Invalid));
    assert_eq!(s.packetize(&[good; 3], &mut out), Err(Error::Overflow));
    assert_eq!(s.packetize(&[good], &mut out[..127]), Err(Error::Overflow));
    assert_eq!(
        s.packetize(&[&good[..114]], &mut out),
        Err(Error::Malformed)
    );
    for i in [0, 1, 2, 3, 4, 12] {
        let mut bad = frame();
        bad[i] ^= 1;
        assert_eq!(s.packetize(&[good, &bad], &mut out), Err(Error::Malformed));
    }
    assert_eq!(out, [0x55; 512]);
    assert_eq!(s.packetize(&[good; 2], &mut out), Ok(243));
    assert_eq!(
        &out[..13],
        &[128, 96, 255, 255, 255, 255, 255, 0, 16, 32, 48, 64, 2]
    );
    assert_eq!(&out[13..128], good);
    assert_eq!(&out[128..243], good);
    assert_eq!(s.packetize(&[good], &mut out), Ok(128));
    assert_eq!(&out[2..8], &[0; 6]);
    let mut wide = streaming(u16::MAX);
    let mut big = [0; 2048];
    assert_eq!(wide.packetize(&[good; 16], &mut big), Err(Error::Overflow));
    assert_eq!(wide.packetize(&[good; 15], &mut big), Ok(1738));
    assert_eq!(big[12], 15);
}

#[test]
fn suspend_reject_resume_and_close() {
    let mut s = streaming(672);
    assert_eq!(s.suspend(8), signal(&[0x60, 9, 16]));
    assert_eq!(s.packetize(&[], &mut []), Err(Error::Busy));
    assert_eq!(
        s.receive(9, &[0x63, 9, 16, 0x31]),
        Ok(Action::Rejected(0x31))
    );
    assert_eq!(s.state(), State::Streaming);
    assert_eq!(s.suspend(10), signal(&[0x70, 9, 16]));
    assert_eq!(s.receive(11, &[0x72, 9]), Ok(Action::None));
    assert_eq!(s.receive(12, &[0x80, 7, 4]), signal(&[0x83, 7, 4, 0x31]));
    assert_eq!(s.state(), State::Open);
    assert_eq!(s.start(13), signal(&[0x80, 7, 16]));
    assert_eq!(s.receive(14, &[0x82, 7]), Ok(Action::None));
    assert_eq!(s.close(15), signal(&[0x90, 8, 16]));
    assert_eq!(s.receive(16, &[0x92, 8]), Ok(Action::CloseMedia));
    assert_eq!(s.state(), State::Closed);
    assert_eq!(s.frames_per_packet(), 0);
}

#[test]
fn local_pause_wins_over_peer_resume() {
    let mut s = streaming(672);
    assert_eq!(s.receive(8, &[0xd0, 9, 4]), signal(&[0xd2, 9]));
    assert_eq!(s.suspend(9), Ok(Action::None));
    assert_eq!(s.receive(10, &[0xe0, 7, 4]), signal(&[0xe3, 7, 4, 0x31]));
    assert_eq!(s.start(11), signal(&[0x60, 7, 16]));
    assert_eq!(
        s.receive(12, &[0x63, 7, 16, 0x31]),
        Ok(Action::Rejected(0x31))
    );
    assert_eq!(s.state(), State::Open);
    assert_eq!(s.packetize(&[], &mut []), Err(Error::Busy));
}

#[test]
fn peer_suspend_and_abort_cancel_in_flight_start() {
    let mut s = streaming(672);
    assert_eq!(s.receive(8, &[0xd0, 9, 8]), signal(&[0xd3, 9, 8, 0x12]));
    assert_eq!(s.receive(9, &[0xe0, 9, 4]), signal(&[0xe2, 9]));
    assert_eq!(s.state(), State::PeerSuspended);
    assert_eq!(s.receive(10, &[0xf0, 7, 4]), signal(&[0xf2, 7]));
    assert_eq!(s.state(), State::Streaming);
    assert_eq!(s.receive(11, &[0, 9, 4]), signal(&[2, 9]));
    assert_eq!(s.start(12), signal(&[0x60, 7, 16]));
    assert_eq!(s.receive(13, &[0, 10, 4]), signal(&[2, 10]));
    assert_eq!(s.deadline_ms(), None);
    assert_eq!(s.receive(14, &[0x62, 7]), Err(Error::Detached));
    assert_eq!(s.state(), State::Closed);
}
