//! Exercise both CLI call paths, the actual TLS provider and JPEG handling.
//! Replace only the OS boundary. Even a failed test never opens a TCP socket.
#[path = "../../../user/apps/examples/snoutbench/run.rs"]
mod bench;
#[path = "video.rs"]
mod video;
use super::{lan, Console, PollFd, RefCell, CAMERA, MOCK};
#[path = "../../../user/apps/examples/snoutbench/fixture.rs"]
mod fixture;
use corgos_abi::posix::ENOENT;
use lan::Mode;
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    thread,
    time::Duration,
};

#[derive(Default)]
struct Device {
    stream: Option<UnixStream>,
    key: Option<String>,
    viewer: bool,
    revoked: bool,
    revoke_on_capture: bool,
    subnet_changed: bool,
    opened: usize,
    closed: Vec<i32>,
    video: Option<video::Camera>,
}

thread_local! {
    static LOCAL: RefCell<Device> = RefCell::default();
}

pub fn active() -> bool {
    LOCAL.with_borrow(|d| d.stream.is_some())
}

pub(super) fn one_way() -> bool {
    LOCAL.with_borrow(|d| d.stream.is_some() && d.video.is_none())
}

pub(super) fn clock() -> Option<u64> {
    LOCAL.with_borrow(|d| d.video.as_ref()?.clock())
}

pub fn random_bytes(out: &mut [u8]) {
    out.fill(LOCAL.with_borrow(|d| if d.viewer { 1 } else { 2 }));
}

pub(super) fn check_destination(path: &str) -> Result<(), &'static str> {
    assert!(matches!(path, "snout.key" | "/tmp/bench.key"));
    Ok(())
}

pub(super) fn save_key(data: &[u8]) -> Result<(), &'static str> {
    LOCAL.with_borrow_mut(|d| {
        assert!(d.key.is_none());
        d.key = Some(String::from_utf8(data.to_vec()).unwrap());
    });
    Ok(())
}

pub(super) fn camera(c: &mut Console, out: &mut [u8]) -> Result<(usize, u32, u32), i32> {
    assert!(c
        .output
        .iter()
        .any(|line| line.contains("Camera sharing ON")));
    LOCAL.with_borrow_mut(|d| {
        assert!(!d.viewer);
        d.revoked = d.revoke_on_capture;
    });
    // One gray block without a DHT. The sender normalizes it before transport.
    let mut jpeg = vec![0xff, 0xd8, 0xff, 0xdb, 0, 67, 0];
    jpeg.extend_from_slice(&[1; 64]);
    jpeg.extend_from_slice(&[0xff, 0xc0, 0, 11, 8, 0, 8, 0, 8, 1, 1, 0x11, 0]);
    jpeg.extend_from_slice(&[0xff, 0xda, 0, 8, 1, 1, 0, 0, 63, 0, 0x2b, 0xff, 0xd9]);
    out[..jpeg.len()].copy_from_slice(&jpeg);
    Ok((jpeg.len(), 8, 8))
}

pub(super) fn poll(pfd: &mut PollFd, ms: i32) -> i32 {
    if active() {
        pfd.revents = pfd.events;
        1
    } else {
        assert!((1..=100).contains(&ms));
        MOCK.with_borrow_mut(|c| c.ms += ms as u64);
        0
    }
}

pub(super) fn read(buf: &mut [u8]) -> isize {
    LOCAL.with_borrow_mut(|d| d.stream.as_mut().unwrap().read(buf).unwrap_or(0) as isize)
}

pub mod posix {
    use super::*;
    pub use video::MjpegStream;

    pub fn nanosleep(ns: u64) {
        assert!((1..=34_000_000).contains(&ns));
        MOCK.with_borrow_mut(|c| c.ms += ns.div_ceil(1_000_000));
    }

    pub fn console_idle_timeout() -> Option<u32> {
        LOCAL.with_borrow(|d| (!d.revoked).then_some(0))
    }

    pub fn lstat(_: &str) -> Result<(), i32> {
        LOCAL.with_borrow(|d| d.key.as_ref().map(|_| ()).ok_or(-ENOENT))
    }

    pub fn read_private_text(_: &str) -> Result<String, i32> {
        LOCAL.with_borrow(|d| d.key.clone().ok_or(-ENOENT))
    }

    pub fn socket(_: u16, _: i32, _: i32) -> i32 {
        LOCAL.with_borrow_mut(|d| d.opened += 1);
        3
    }

    pub fn bind(fd: i32, addr: u32, port: u16) -> i32 {
        assert_eq!((fd, addr, port), (3, 0, 4433));
        0
    }

    pub fn connect(fd: i32, addr: u32, port: u16) -> i32 {
        assert_eq!((fd, addr, port), (3, 0xc0a80102, 4433));
        0
    }

    pub fn listen(_: i32, backlog: i32) -> i32 {
        assert_eq!(backlog, 1);
        0
    }

    pub fn accept(_: i32) -> i32 {
        4
    }

    pub fn net_stat(mode: u64) -> Result<String, i32> {
        assert_eq!(mode, 1);
        let addr = LOCAL.with_borrow(|d| if d.viewer { 2 } else { 1 });
        Ok(format!("IFACE eth0 UP mac 192.168.1.{addr}/25 dns"))
    }

    pub fn socket_ipv4(fd: i32) -> Result<(u32, u8, u32), i32> {
        let (a, b) = (0xc0a80101, 0xc0a80102);
        let prefix = LOCAL.with_borrow(|d| if d.subnet_changed { 24 } else { 25 });
        Ok(if fd == 4 {
            (b, prefix, a)
        } else {
            (a, prefix, b)
        })
    }

    pub fn close(fd: i32) {
        LOCAL.with_borrow_mut(|d| {
            d.closed.push(fd);
            if !d.viewer || fd == 4 {
                d.stream = None;
            }
        });
    }

    pub fn sendto(_: i32, buf: &[u8], _: u32, _: u16) -> isize {
        let n = if one_way() {
            buf.len().min(97)
        } else {
            buf.len()
        };
        LOCAL.with_borrow_mut(|d| d.stream.as_mut().unwrap().write(&buf[..n]).unwrap() as isize)
    }
}

fn identity(viewer: bool) -> String {
    LOCAL.with_borrow_mut(|d| d.viewer = viewer);
    lan::identity("snout.key").unwrap();
    MOCK.with_borrow_mut(|c| c.output.pop().unwrap().lines().last().unwrap().to_owned())
}

#[test]
fn off_subnet_never_dials_or_arms_a_camera() {
    for peer in ["192.168.1.128:4433", "192.168.1.200:4433", "10.0.0.2:4433"] {
        let msg = lan::unencrypted(CAMERA, false, peer).unwrap_err();
        assert!(msg.contains("same IPv4 subnet"), "{msg}");
    }
    LOCAL.with_borrow(|d| assert_eq!(d.opened, 0));
}

#[test]
fn wrong_source_on_the_correct_subnet_is_refused_before_sending() {
    let (mut other, stream) = UnixStream::pair().unwrap();
    LOCAL.with_borrow_mut(|d| {
        d.viewer = true;
        d.stream = Some(stream);
    });
    MOCK.with_borrow_mut(|c| c.key = Some((10, b'y')));
    let msg = lan::unencrypted(CAMERA, true, "192.168.1.3:4433").unwrap_err();
    assert!(msg.contains("same IPv4 subnet"), "{msg}");
    assert_eq!(other.read(&mut [0]).unwrap(), 0);
    LOCAL.with_borrow(|d| assert_eq!(d.closed, [3, 4]));
}

fn endpoint(stream: UnixStream, viewer: bool, peer: String, revoke: bool) {
    let timeout = Some(Duration::from_secs(5));
    stream.set_read_timeout(timeout).unwrap();
    stream.set_write_timeout(timeout).unwrap();
    identity(viewer);
    LOCAL.with_borrow_mut(|d| {
        d.stream = Some(stream);
        d.revoke_on_capture = revoke;
    });
    MOCK.with_borrow_mut(|c| c.key = Some((10, b'y')));
    let address = if viewer { "4433" } else { "192.168.1.2:4433" };
    let result = lan::run(
        CAMERA,
        if viewer { Mode::Receive } else { Mode::Send },
        address,
        "snout.key",
        &peer,
    );
    assert_eq!(result.is_err(), revoke, "{result:?}");
    MOCK.with_borrow(|c| {
        assert_eq!(c.modes, [(false, false), (true, true)]);
        assert_eq!(c.jpeg_requests, usize::from(!viewer));
        let text = c.output.concat();
        assert_eq!(text.contains('▀'), viewer && !revoke);
        assert!(text.contains("[Q] Hang up") && !text.contains("[S] Save"));
        assert!(c.saved.is_empty());
    });
    LOCAL.with_borrow(|d| assert_eq!(d.closed, if viewer { vec![3, 4] } else { vec![3] }));
}

fn video_pair(revoke: bool) {
    let viewer_pin = identity(true);
    let (tx, rx) = UnixStream::pair().unwrap();
    let t = thread::spawn(move || endpoint(tx, false, viewer_pin, revoke));
    let sender_pin = thread::spawn(|| identity(false)).join().unwrap();
    endpoint(rx, true, sender_pin, revoke);
    t.join().unwrap();
}

#[test]
fn pinned_camera_to_viewer_renders_without_saving() {
    video_pair(false);
}

#[test]
fn loss_of_foreground_during_capture_discards_frame() {
    video_pair(true);
}

#[test]
fn decline_or_bad_parameters_leave_camera_and_network_closed() {
    let own = identity(true);
    assert_eq!(identity(true), own);
    let run = |addr, pin| lan::run(CAMERA, Mode::Send, addr, "snout.key", pin);
    let peer = "ab".repeat(32);
    for address in ["192.168.1.2:22", "example.net:4433", "203.0.113.3:4433"] {
        assert!(run(address, &peer).is_err());
    }
    let addr = "192.168.1.2:4433";
    assert!(run(addr, &own).is_err());
    assert!(run(addr, &peer[1..]).is_err());
    MOCK.with_borrow_mut(|c| c.key = Some((10, b'n')));
    run(addr, &peer).unwrap();
    // A queued Y before the prompt does not constitute consent.
    MOCK.with_borrow_mut(|c| c.key = Some((10, b'y')));
    assert!(run(addr, &peer).is_err());
    LOCAL.with_borrow_mut(|d| d.revoked = true);
    assert!(run(addr, &peer).is_err());
    assert!(lan::identity("snout.key").is_err());
    LOCAL.with_borrow(|d| assert_eq!(d.opened, 0));
    MOCK.with_borrow(|c| {
        assert_eq!(c.modes, [(false, false), (true, true)].repeat(2));
        assert_eq!(c.jpeg_requests, 0);
    });
}

#[test]
fn unattended_listener_closes_on_deadline() {
    identity(true);
    MOCK.with_borrow_mut(|c| c.key = Some((1, b'y')));
    assert_eq!(
        lan::run(CAMERA, Mode::Receive, "4433", "snout.key", &"ab".repeat(32)),
        Err("call timed out")
    );
    MOCK.with_borrow(|c| assert_eq!(c.ms, 30_001));
    LOCAL.with_borrow(|d| assert_eq!(d.closed, [3]));
}

fn bench_key(answering: bool) -> String {
    LOCAL.with_borrow_mut(|d| d.viewer = answering);
    let pin = bench::run(
        &["--identity".into(), "/tmp/bench.key".into()],
        |_| panic!(),
    )
    .unwrap();
    assert!(LOCAL.with_borrow(|d| d.key.as_ref().unwrap().starts_with("snoutbench-key-v1 ")));
    assert!(lan::identity("snout.key").is_err());
    pin
}

fn synthetic_endpoint(stream: UnixStream, answering: bool, pin: String, width: &str) {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    bench_key(answering);
    LOCAL.with_borrow_mut(|d| d.stream = Some(stream));
    let (op, target) = if answering {
        ("--answer", "4433")
    } else {
        ("--call", "192.168.1.2:4433")
    };
    let args = [op, target, "/tmp/bench.key", &pin, width, "4"].map(String::from);
    let summary = bench::run(&args, |status| assert!(status.starts_with("snoutbench:"))).unwrap();
    assert!(
        summary.contains("4 pairs") && summary.contains("bytes rendered to memory"),
        "{summary}"
    );
    assert!(!summary.contains(", 0 bytes rendered"));
    MOCK.with_borrow(|c| {
        assert!(
            c.modes.is_empty()
                && c.output.is_empty()
                && c.captures.is_empty()
                && c.jpeg_requests == 0
        );
        assert!((133..=136).contains(&c.ms));
    });
    LOCAL.with_borrow(|d| assert!(d.stream.is_none()));
}

#[test]
fn synthetic_calls_exchange_exact_frames_without_console_or_camera() {
    for width in ["320", "640"] {
        let (tx, rx) = UnixStream::pair().unwrap();
        let answer_pin = thread::spawn(|| bench_key(true)).join().unwrap();
        let caller_pin = thread::spawn(|| bench_key(false)).join().unwrap();
        let c = thread::spawn(move || synthetic_endpoint(tx, false, answer_pin, width));
        thread::spawn(move || synthetic_endpoint(rx, true, caller_pin, width))
            .join()
            .unwrap();
        c.join().unwrap();
    }
}

#[test]
fn benchmark_rejects_camera_keys_bad_paths_and_unbounded_runs() {
    let pin = identity(true);
    for path in [
        "/tmp/.key",
        "/tmp/../user.key",
        "/home/user.key",
        "/tmp/file",
    ] {
        assert!(bench::run(&["--identity".into(), path.into()], |_| panic!()).is_err());
    }
    for (width, count) in [("640", "0"), ("320", "901"), ("321", "1"), ("320", "1")] {
        let args = ["--answer", "4433", "/tmp/bench.key", &pin, width, count].map(String::from);
        assert!(bench::run(&args, |_| panic!()).is_err());
    }
    LOCAL.with_borrow(|d| assert_eq!(d.opened, 0));
}
