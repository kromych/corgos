//! Exercise the actual duplex call loop on two threads, including JPEG
//! normalization, TLS, remote decode, camera teardown and ANSI rendering.
//! Only USB, console I/O, socket syscalls and the optional clock are simulated.

use super::{identity, lan, thread, Duration, Mode, UnixStream, CAMERA, LOCAL, MOCK};
use corgos_abi::posix::EAGAIN;
use std::time::Instant;

// Baseline grayscale, 8x8 blocks alternating in brightness. Each block
// encodes a DC delta of +/-64 (category 7), 24 nonzero ACs of magnitude
// one and EOB. Switch polarity every frame. Omit DHT like a UVC source.
fn jpeg(w: u16, h: u16, polarity: usize) -> Vec<u8> {
    let mut data = vec![0xff, 0xd8, 0xff, 0xdb, 0, 67, 0];
    data.extend_from_slice(&[8; 64]);
    data.extend_from_slice(&[0xff, 0xc0, 0, 11, 8]);
    data.extend_from_slice(&h.to_be_bytes());
    data.extend_from_slice(&w.to_be_bytes());
    data.extend_from_slice(&[1, 1, 0x11, 0, 0xff, 0xda, 0, 8, 1, 1, 0, 0, 63, 0]);
    for i in 0..(usize::from(w) * usize::from(h) / 64) {
        let mut bits: u128 = if (i + polarity) & 1 == 0 {
            0xf40
        } else {
            0xf3f
        };
        for k in 0..24 {
            bits = (bits << 3) | (((i + k + polarity) & 1) as u128);
        }
        bits = (bits << 4) | 0b1010;
        for &byte in &bits.to_be_bytes()[5..] {
            data.push(byte);
            if byte == 0xff {
                data.push(0);
            }
        }
    }
    data.extend_from_slice(&[0xff, 0xd9]);
    data
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scenario {
    Normal,
    Revoke,
    Stall,
    Benchmark,
}

pub(super) struct Camera {
    scenario: Scenario,
    frames: [Vec<u8>; 2],
    width: u16,
    height: u16,
    limit: usize,
    origin: Option<Instant>,
    opened: usize,
    stopped: usize,
    polls: usize,
    sent: usize,
}

impl Camera {
    pub(super) fn clock(&self) -> Option<u64> {
        Some(self.origin?.elapsed().as_nanos() as u64)
    }
}

pub struct MjpegStream;

impl MjpegStream {
    pub fn new(bus: u8, slot: u8) -> Result<Self, i32> {
        assert_eq!((bus, slot), CAMERA);
        LOCAL.with_borrow_mut(|d| d.video.as_mut().unwrap().opened += 1);
        Ok(Self)
    }

    pub fn poll(&mut self, out: &mut [u8]) -> Result<(usize, u32, u32), i32> {
        LOCAL.with_borrow_mut(|d| {
            let cam = d.video.as_mut().unwrap();
            cam.polls += 1;
            if cam.scenario == Scenario::Stall || cam.polls == 1 || cam.sent >= cam.limit {
                return Err(-EAGAIN);
            }
            let data = &cam.frames[cam.sent % 2];
            out[..data.len()].copy_from_slice(data);
            cam.sent += 1;
            d.revoked = !d.viewer && cam.scenario == Scenario::Revoke;
            MOCK.with_borrow_mut(|c| {
                assert!(c.output.iter().any(|s| s.contains("Camera sharing ON")));
                c.captures.push(c.ms);
                // Quit during the first pacing wait after the last frame.
                if cam.sent == cam.limit {
                    c.key = Some((c.ms + 1, b'q'));
                }
            });
            Ok((data.len(), cam.width.into(), cam.height.into()))
        })
    }
}

impl Drop for MjpegStream {
    fn drop(&mut self) {
        LOCAL.with_borrow_mut(|d| d.video.as_mut().unwrap().stopped += 1);
    }
}

fn endpoint(socket: UnixStream, answering: bool, pin: String, width: u16, scenario: Scenario) {
    let realtime = scenario == Scenario::Benchmark;
    let height = width * 3 / 4;
    let limit = if realtime { 90 } else { 4 };
    identity(answering);
    socket
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    let frames = [jpeg(width, height, 0), jpeg(width, height, 1)];
    let bytes = frames[0].len();
    LOCAL.with_borrow_mut(|d| {
        d.stream = Some(socket);
        d.video = Some(Camera {
            scenario,
            frames,
            width,
            height,
            limit,
            origin: realtime.then(Instant::now),
            opened: 0,
            stopped: 0,
            polls: 0,
            sent: 0,
        });
    });
    MOCK.with_borrow_mut(|c| {
        c.qhd = true;
        c.key = Some((10, b'y'));
    });
    let (mode, addr) = if answering {
        (Mode::Answer, "4433")
    } else {
        (Mode::Call, "192.168.1.2:4433")
    };
    let started = Instant::now();
    let result = lan::run(CAMERA, mode, addr, "snout.key", &pin);
    let fault = matches!(scenario, Scenario::Stall | Scenario::Revoke);
    assert_eq!(result.is_err(), fault, "{result:?}");
    if scenario == Scenario::Stall {
        assert_eq!(result, Err("camera stopped delivering video"));
    }
    let elapsed = started.elapsed().as_secs_f64();
    LOCAL.with_borrow(|d| {
        let cam = d.video.as_ref().unwrap();
        assert_eq!((cam.opened, cam.stopped), (1, 1));
        if scenario == Scenario::Stall {
            assert!((900..=1000).contains(&cam.polls));
        }
        assert!(d.stream.is_none());
    });
    MOCK.with_borrow(|c| {
        assert_eq!(c.modes, [(false, false), (true, true)]);
        assert!(c.saved.is_empty() && c.jpeg_requests == 0);
        let output = c.output.concat();
        if fault {
            assert!(!output.contains('▀'));
            assert_eq!(c.captures.len(), usize::from(scenario == Scenario::Revoke));
            return;
        }
        assert_eq!(c.captures.len(), limit);
        assert!(output.contains("CAM ON") && output.contains("fps   [Q] Hang up"));
        assert!(output.contains('▀') && !output.contains("[S] Save"));
        if realtime {
            println!("duplex {width}x{height} synthetic {bytes} bytes/frame, answering={answering}, {limit} frames in {elapsed:.3}s, {:.1} fps including setup", limit as f64 / elapsed);
        } else {
            assert!(c.captures.windows(2).all(|ms| ms[1] - ms[0] >= 25));
            assert!(c.ms >= (limit as u64 - 1) * 33);
        }
    });
}

fn pair(width: u16, scenario: Scenario) {
    let (tx, rx) = UnixStream::pair().unwrap();
    let answer_pin = identity(true);
    let caller_pin = thread::spawn(|| identity(false)).join().unwrap();
    let caller = thread::spawn(move || endpoint(tx, false, answer_pin, width, scenario));
    endpoint(rx, true, caller_pin, width, scenario);
    caller.join().unwrap();
}

#[test]
fn both_consoles_capture_display_and_release_one_stream() {
    pair(320, Scenario::Normal);
}

#[test]
fn foreground_loss_after_capture_never_sends_the_image() {
    pair(320, Scenario::Revoke);
}

#[test]
fn stalled_cameras_poll_with_sleep_and_close_both_streams() {
    pair(320, Scenario::Stall);
}

#[test]
#[ignore = "wall-clock pacing over local TLS, no camera or LAN"]
fn measure_duplex_fps() {
    for width in [320, 640] {
        thread::spawn(move || pair(width, Scenario::Benchmark))
            .join()
            .unwrap();
    }
}
