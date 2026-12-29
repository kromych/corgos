use super::*;
use crate::a2dp::{Action, Encoder, Mode, Source, State};

fn open(a: &mut Link, b: &mut Link) -> (ChannelId, ChannelId) {
    let local = a.connect(0, A, Psm::Avdtp).unwrap();
    pump(a, b);
    assert_eq!(opened(a, false, MAX_MTU, MAX_MTU), local);
    (local, opened(b, true, MAX_MTU, MAX_MTU))
}

fn data(link: &mut Link, channel: ChannelId) -> Vec<u8> {
    let Some(Event::Data(id, bytes)) = link.pop_event() else {
        panic!("missing AVDTP payload");
    };
    assert_eq!(id, channel);
    bytes
}

#[test]
fn stereo_stream_over_separate_signaling_and_media_channels() {
    let mut a = Link::new(A, true).unwrap();
    let mut b = Link::new(B, true).unwrap();
    b.listen(B, Psm::Avdtp, true).unwrap();
    let signal = open(&mut a, &mut b);
    let mut source = Source::new(0x1234, 0x0102_0304, 0x5678_9abc);

    // The synthetic sink accepts each expected command on its signaling CID.
    let accept = |a: &mut Link, b: &mut Link, action: Action, expected: &[u8], body: &[u8]| {
        let Action::Signal(command) = action else {
            panic!("expected AVDTP command");
        };
        a.send(0, signal.0, &command).unwrap();
        pump(a, b);
        let mut reply = data(b, signal.1);
        assert_eq!(reply, expected);
        reply.truncate(2);
        reply[0] |= 2;
        reply.extend_from_slice(body);
        b.send(0, signal.1, &reply).unwrap();
        pump(a, b);
        data(a, signal.0)
    };
    let negotiation: [(&[u8], &[u8]); 4] = [
        (&[0x10, 1], &[16, 8]),
        (&[0x20, 12, 16], &[1, 0, 7, 6, 0, 0, 0x12, 0x15, 2, 53]),
        (&[0x30, 3, 16, 4, 1, 0, 7, 6, 0, 0, 0x12, 0x15, 51, 51], &[]),
        (&[0x40, 6, 16], &[]),
    ];
    let mut action = source.discover(0).unwrap();
    for (command, body) in negotiation {
        let reply = accept(&mut a, &mut b, action, command, body);
        action = source.receive(0, &reply).unwrap();
    }
    assert_eq!(action, Action::OpenMedia);
    let media = open(&mut a, &mut b);
    assert_ne!(signal.0, media.0);
    assert_ne!(signal.1, media.1);
    source.media_connected(0, MAX_MTU).unwrap();
    let start = source.start(0).unwrap();
    let reply = accept(&mut a, &mut b, start, &[0x50, 7, 16], &[]);
    assert_eq!(source.receive(0, &reply), Ok(Action::None));
    assert_eq!(source.state(), State::Streaming);

    let config = source.config().unwrap();
    assert_eq!((config.sample_rate, config.mode), (48_000, Mode::Stereo));
    let mut encoder = Encoder::new(config).unwrap();
    let pcm =
        core::array::from_fn(|i| [i as i16 * 120 - 7000, if i % 8 < 4 { 3500 } else { -3500 }]);
    let mut frame = [0; 128];
    let len = encoder.encode(&pcm, &mut frame).unwrap();
    let mut packet = [0; MAX_MTU as usize];
    let size = source.packetize(&[&frame[..len]], &mut packet).unwrap();
    a.send(0, media.0, &packet[..size]).unwrap();
    pump(&mut a, &mut b);
    let delivered = data(&mut b, media.1);
    assert_eq!(
        &delivered[..13],
        &[0x80, 96, 0x12, 0x34, 1, 2, 3, 4, 0x56, 0x78, 0x9a, 0xbc, 1]
    );
    assert_eq!(&delivered[13..16], &[0x9c, 0xf9, 51]);
    assert_eq!(&delivered[13..], &frame[..len]);

    let close = source.close(0).unwrap();
    let reply = accept(&mut a, &mut b, close, &[0x60, 8, 16], &[]);
    assert_eq!(source.receive(0, &reply), Ok(Action::CloseMedia));
    assert_eq!(source.state(), State::Closed);
    assert_eq!(source.config(), None);
    for (local, remote) in [media, signal] {
        a.disconnect(0, local).unwrap();
        pump(&mut a, &mut b);
        assert!(matches!(a.pop_event(), Some(Event::Closed(id, _)) if id == local));
        assert!(matches!(b.pop_event(), Some(Event::Closed(id, _)) if id == remote));
        assert_eq!(a.send(0, local, &packet[..size]), Err(Error::Stale));
    }
    for link in [&mut a, &mut b] {
        assert!(link.pop_event().is_none());
        assert_eq!(link.deadline_ms(), None);
    }
}
