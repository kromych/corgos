//! Real TLS 1.3 between two in-process endpoints. No host network or camera.
#![cfg(all(feature = "tls", unix))]
use corgos_net::snout::{Call, Frame, Identity, Wire, LIMIT_MS, MAX_JPEG, VOICE_PACKET};
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    thread,
    time::Duration,
};

struct Socket(UnixStream);

impl Wire for Socket {
    fn read(&mut self, dst: &mut [u8]) -> Result<usize, &'static str> {
        // Split TLS headers and records across reads.
        let n = dst.len().min(331);
        self.0.read(&mut dst[..n]).map_err(|_| "read")
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), &'static str> {
        self.0.write_all(buf).map_err(|_| "write")
    }
}

fn pair() -> (Socket, Socket) {
    let (a, b) = UnixStream::pair().unwrap();
    let timeout = Some(Duration::from_secs(5));
    for socket in [&a, &b] {
        socket.set_read_timeout(timeout).unwrap();
        socket.set_write_timeout(timeout).unwrap();
    }
    (Socket(a), Socket(b))
}

fn id(n: u8) -> Identity {
    Identity::from_secret(&[n; 32]).unwrap()
}

fn frame(n: usize) -> Frame {
    Frame {
        elapsed_ms: 700,
        width: 640,
        height: 480,
        len: n,
    }
}

#[test]
fn authenticates_both_keys_and_pulls_bounded_frames() {
    let (tx, rx) = pair();
    let sizes = [4, 16_384, 16_385, MAX_JPEG];
    let sender = thread::spawn(move || {
        let mut c = Call::open(tx, false, id(1), id(2).fingerprint()).unwrap();
        assert!(c.send(frame(4), &[0; 4]).is_err());
        for n in sizes {
            c.await_request().unwrap();
            c.send(frame(n), &vec![n as u8; n]).unwrap();
        }
    });
    let mut c = Call::open(rx, true, id(2), id(1).fingerprint()).unwrap();
    let mut bytes = vec![0; MAX_JPEG];
    for n in sizes {
        assert_eq!(c.receive(&mut bytes).unwrap(), frame(n));
        assert!(bytes[..n].iter().all(|&b| b == n as u8));
    }
    sender.join().unwrap();
}

#[test]
fn neither_bad_pin_can_trigger_capture() {
    for (viewer_pin, sender_pin) in [(3, 1), (2, 3)] {
        let (tx, rx) = pair();
        let sender = thread::spawn(move || {
            Call::open(tx, false, id(1), id(viewer_pin).fingerprint())
                .and_then(|mut c| c.await_request())
        });
        assert!(Call::open(rx, true, id(2), id(sender_pin).fingerprint()).is_err());
        assert!(sender.join().unwrap().is_err());
    }
    assert!(Identity::from_secret(&[0; 32]).is_err());
    assert!(Call::open(pair().0, false, id(1), id(1).fingerprint()).is_err());
}

#[test]
fn rejects_inconsistent_headers_and_truncated_transfers() {
    let (tx, rx) = pair();
    let sender = thread::spawn(move || {
        let mut c = Call::open(tx, false, id(1), id(2).fingerprint()).unwrap();
        c.await_request().unwrap();
        let good = frame(4);
        for bad in [
            Frame { width: 0, ..good },
            Frame {
                width: 1281,
                ..good
            },
            Frame {
                height: 721,
                ..good
            },
            Frame {
                elapsed_ms: LIMIT_MS,
                ..good
            },
            frame(3),
        ] {
            assert!(c.send(bad, &vec![0; bad.len]).is_err());
        }
        assert!(c.send(good, &[0; 3]).is_err());
        assert!(c.send(frame(MAX_JPEG + 1), &vec![0; MAX_JPEG + 1]).is_err());
    });
    let mut c = Call::open(rx, true, id(2), id(1).fingerprint()).unwrap();
    assert!(c.receive(&mut [0; 4]).is_err());
    sender.join().unwrap();
}

#[test]
fn duplex_peers_exchange_independent_frames_across_record_boundaries() {
    let (tx, rx) = pair();
    let sizes = [4, 16_367, 16_368, 16_369, MAX_JPEG, 4096];
    let sender = thread::spawn(move || {
        let mut c = Call::open_duplex(tx, false, id(1), id(2).fingerprint()).unwrap();
        let mut buf = vec![0; MAX_JPEG];
        assert!(c.await_request().is_err());
        assert!(c.send(frame(4), &[1; 4]).is_err());
        assert!(c.exchange_voice(&[], &mut [0; VOICE_PACKET]).is_err());
        for (i, len) in sizes.into_iter().enumerate() {
            let f = Frame {
                elapsed_ms: i as u32 * 34,
                ..frame(len)
            };
            let remote = c.exchange(f, &vec![i as u8; len], &mut buf).unwrap();
            assert_eq!(remote, frame(MAX_JPEG));
            assert!(buf.iter().all(|&x| x == 99));
        }
    });
    let mut c = Call::open_duplex(rx, true, id(2), id(1).fingerprint()).unwrap();
    let mut buf = vec![0; MAX_JPEG];
    assert!(c.receive(&mut buf).is_err());
    for (i, len) in sizes.into_iter().enumerate() {
        let remote = c
            .exchange(frame(MAX_JPEG), &vec![99; MAX_JPEG], &mut buf)
            .unwrap();
        assert_eq!(
            remote,
            Frame {
                elapsed_ms: i as u32 * 34,
                ..frame(len)
            }
        );
        assert!(buf[..len].iter().all(|&x| x == i as u8));
    }
    sender.join().unwrap();
}

#[test]
fn duplex_requires_matching_roles_and_both_fingerprints() {
    for (legacy, viewer_pin, sender_pin) in [(true, 2, 1), (false, 3, 1), (false, 2, 3)] {
        let (tx, rx) = pair();
        let sender = thread::spawn(move || {
            Call::open_duplex(tx, false, id(1), id(viewer_pin).fingerprint()).is_err()
        });
        let accept = if legacy {
            Call::open
        } else {
            Call::open_duplex
        };
        assert!(accept(rx, true, id(2), id(sender_pin).fingerprint()).is_err());
        assert!(sender.join().unwrap());
    }
}

#[test]
fn synthetic_protocol_is_incompatible_with_camera_sessions_and_requires_matching_parameters() {
    for (mode, width, count) in [(0, 320, 4), (1, 320, 4), (2, 640, 4), (2, 320, 8)] {
        let (tx, rx) = pair();
        let caller = thread::spawn(move || {
            Call::open_benchmark(tx, false, id(1), id(2).fingerprint(), 320, 4).is_err()
        });
        let peer = id(1).fingerprint();
        let answer = match mode {
            0 => Call::open(rx, true, id(2), peer),
            1 => Call::open_duplex(rx, true, id(2), peer),
            _ => Call::open_benchmark(rx, true, id(2), peer, width, count),
        };
        assert!(answer.is_err());
        assert!(caller.join().unwrap());
    }
}

#[test]
fn voice_is_independent_of_video_and_mute_is_per_direction() {
    let (a, b) = pair();
    let server = thread::spawn(move || {
        let mut call = Call::open_voice(a, true, id(1), id(2).fingerprint()).unwrap();
        let mut buf = [0; VOICE_PACKET];
        assert_eq!(call.exchange_voice(&[17; VOICE_PACKET], &mut buf), Ok(0));
        assert_eq!(call.exchange_voice(&[9; 37], &mut buf), Ok(VOICE_PACKET));
        assert_eq!(buf, [42; VOICE_PACKET]);
        assert!(call
            .exchange_voice(&[0; VOICE_PACKET + 1], &mut buf)
            .is_err());
    });
    let mut call = Call::open_voice(b, false, id(2), id(1).fingerprint()).unwrap();
    let mut buf = [0; VOICE_PACKET];
    assert!(call.exchange(frame(5), &[0; 5], &mut buf).is_err());
    assert_eq!(call.exchange_voice(&[], &mut buf), Ok(VOICE_PACKET));
    assert_eq!(buf, [17; VOICE_PACKET]);
    assert_eq!(call.exchange_voice(&[42; VOICE_PACKET], &mut buf), Ok(37));
    assert_eq!(buf[..37], [9; 37]);
    server.join().unwrap();
    let (a, b) = pair();
    let server =
        thread::spawn(move || Call::open_duplex(a, true, id(1), id(2).fingerprint()).is_err());
    assert!(Call::open_voice(b, false, id(2), id(1).fingerprint()).is_err());
    assert!(server.join().unwrap());
}

#[test]
fn muted_voice_turns_still_count_toward_the_call_limit() {
    let (a, b) = pair();
    let run = |wire, answering, me, peer| {
        let mut call = Call::open_voice(wire, answering, id(me), id(peer).fingerprint()).unwrap();
        let mut buf = [0; VOICE_PACKET];
        for _ in 0..LIMIT_MS / 20 {
            assert_eq!(call.exchange_voice(&[], &mut buf), Ok(0));
        }
        assert_eq!(
            call.exchange_voice(&[], &mut buf),
            Err("invalid Snout frame or sequence")
        );
    };
    let server = thread::spawn(move || run(a, true, 1, 2));
    run(b, false, 2, 1);
    server.join().unwrap();
}
