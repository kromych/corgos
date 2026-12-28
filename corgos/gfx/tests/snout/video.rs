//! Exercise the actual duplex call loop on two threads, including JPEG
//! normalization, TLS, remote decode, camera teardown and ANSI rendering.
//! Only USB, console I/O, socket syscalls and the optional clock are simulated.

use super::fixture::jpeg;
use super::{identity, lan, thread, Duration, Mode, UnixStream, CAMERA, LOCAL, MOCK};
use corgos_abi::posix::EAGAIN;
use std::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scenario {
    Normal,
    Unencrypted,
    Renumber,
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
            d.subnet_changed = !d.viewer && cam.scenario == Scenario::Renumber;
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
    let plain = matches!(scenario, Scenario::Unencrypted | Scenario::Renumber);
    let result = if plain {
        lan::unencrypted(
            CAMERA,
            answering,
            if answering { "192.168.1.1:4433" } else { addr },
        )
    } else {
        lan::run(CAMERA, mode, addr, "snout.key", &pin)
    };
    let fault = matches!(
        scenario,
        Scenario::Stall | Scenario::Revoke | Scenario::Renumber
    );
    assert_eq!(result.is_err(), fault, "{result:?}");
    if scenario == Scenario::Renumber && !answering {
        assert_eq!(result, Err("peer or local subnet changed"));
    }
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
            assert_eq!(c.captures.len(), usize::from(scenario != Scenario::Stall));
            return;
        }
        assert_eq!(c.captures.len(), limit);
        if plain {
            let prompt = output.split("[Y] Confirm").next().unwrap();
            assert!(prompt.contains("UNENCRYPTED") && prompt.contains("No identity verification"));
            assert!(output.matches("UNENCRYPTED").count() >= 3);
            assert!(!output.contains("TLS"));
        } else {
            assert!(!output.contains("UNENCRYPTED"));
            assert!(output.contains("TLS 1.3"));
        }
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
fn explicit_plain_mode_warns_before_consent_and_while_sharing() {
    pair(320, Scenario::Unencrypted);
}

#[test]
fn subnet_change_after_capture_discards_the_frame() {
    pair(320, Scenario::Renumber);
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
