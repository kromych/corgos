//! Drive the desktop controller through a simulated USB stream and private home.
extern crate alloc;

#[path = "../../user/apps/src/bin/desktop/snout.rs"]
mod camera;
#[path = "../../user/apps/examples/snoutbench/fixture.rs"]
mod fixture;

use corgos_abi::input::InputEvent;
use corgos_gfx::desktop::{join_path, DesktopAction, DesktopShell, FileEntry, WindowKind};
use std::cell::RefCell;

type Wait = (i32, Result<(u32, i32), i32>);

#[derive(Default)]
struct Session {
    ms: u64,
    polls: usize,
    closed: usize,
    revoked: bool,
    fail_sync: bool,
    saved: Option<Vec<u8>>,
    waits: std::collections::VecDeque<Wait>,
    kills: usize,
}

thread_local! {
    static LOCAL: RefCell<Session> = RefCell::default();
}

const PATH: &str = "/home/corgi/snout-500.jpg";

fn try_read_dir_entries(path: &str) -> Result<Vec<FileEntry>, i32> {
    assert_eq!(path, "/home/corgi");
    Ok(Vec::new())
}

mod sys {
    pub fn clock_ns() -> u64 {
        super::LOCAL.with_borrow(|s| s.ms * 1_000_000)
    }
    pub fn clock_realtime_ns() -> u64 {
        500_000_000
    }
}

mod posix {
    use super::{fixture, LOCAL, PATH};
    use corgos_abi::posix::{
        PosixStat, EAGAIN, ENOENT, EPERM, O_CREAT, O_EXCL, O_WRONLY, S_IFDIR, S_IFREG,
    };

    pub fn waitpid(pid: i32, options: i32) -> Result<(u32, i32), i32> {
        assert_eq!(pid, 17);
        LOCAL.with_borrow_mut(|s| {
            let (expected, result) = s.waits.pop_front().unwrap();
            assert_eq!(options, expected);
            result
        })
    }
    pub fn kill(pid: u32, sig: i32) -> i32 {
        assert_eq!((pid, sig), (17, corgos_abi::posix::SIGKILL));
        LOCAL.with_borrow_mut(|s| s.kills += 1);
        0
    }

    pub struct MjpegStream;
    impl MjpegStream {
        pub fn new(bus: u8, slot: u8) -> Result<Self, i32> {
            assert_eq!((bus, slot), (0, 0));
            Ok(Self)
        }

        pub fn poll(&mut self, raw: &mut [u8]) -> Result<(usize, u32, u32), i32> {
            LOCAL.with_borrow_mut(|s| {
                s.polls += 1;
                if s.revoked {
                    return Err(-EPERM);
                }
                if s.polls == 1 {
                    return Err(-EAGAIN);
                }
                let jpeg = fixture::jpeg(32, 24, s.polls);
                raw[..jpeg.len()].copy_from_slice(&jpeg);
                Ok((jpeg.len(), 32, 24))
            })
        }
    }

    impl Drop for MjpegStream {
        fn drop(&mut self) {
            LOCAL.with_borrow_mut(|s| s.closed += 1);
        }
    }

    pub fn console_idle_timeout() -> Option<u32> {
        LOCAL.with_borrow(|s| (!s.revoked).then_some(300))
    }
    pub fn getcwd() -> String {
        panic!("use an absolute path")
    }
    pub fn geteuid() -> u32 {
        1000
    }
    pub fn stat(path: &str) -> Result<PosixStat, i32> {
        assert_eq!(path, "/home/corgi/");
        Ok(PosixStat {
            st_mode: S_IFDIR | 0o700,
            st_uid: 1000,
            ..Default::default()
        })
    }
    pub fn lstat(path: &str) -> Result<PosixStat, i32> {
        assert_eq!(path, PATH);
        LOCAL.with_borrow(|s| {
            s.saved
                .as_ref()
                .map(|bytes| PosixStat {
                    st_mode: S_IFREG | 0o600,
                    st_uid: 1000,
                    st_size: bytes.len() as i64,
                    st_nlink: 1,
                    ..Default::default()
                })
                .ok_or(-ENOENT)
        })
    }
    pub fn open(path: &str, flags: u32, mode: u32) -> i32 {
        assert_eq!(
            (path, flags, mode),
            (PATH, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        );
        LOCAL.with_borrow_mut(|s| {
            assert_eq!(s.closed, 1);
            assert!(s.saved.replace(Vec::new()).is_none());
        });
        3
    }
    pub fn write_private(fd: i32, data: &[u8]) -> isize {
        assert_eq!(fd, 3);
        let n = data.len().min(50);
        LOCAL.with_borrow_mut(|s| s.saved.as_mut().unwrap().extend_from_slice(&data[..n]));
        n as isize
    }
    pub fn fsync(_: i32) -> i32 {
        LOCAL.with_borrow(|s| if s.fail_sync { -1 } else { 0 })
    }
    pub fn close(_: i32) -> i32 {
        0
    }
    pub fn unlink(path: &str) -> i32 {
        assert_eq!(path, PATH);
        LOCAL.with_borrow_mut(|s| s.saved = None);
        0
    }
}

fn live() -> (DesktopShell, camera::Camera) {
    LOCAL.with_borrow_mut(|s| *s = Session::default());
    let mut sh = DesktopShell::new(720, 420);
    sh.set_session("/home/corgi".into(), "corgi".into(), false);
    sh.focus_or_open(WindowKind::Snout);
    sh.handle_input(InputEvent::key(b'p' as u16, b'p', 0, true), 0);
    let mut cam = camera::Camera::open().unwrap();
    cam.poll(&mut sh).unwrap();
    assert!(sh.snout.jpeg().is_none());
    for _ in 0..50 {
        cam.poll(&mut sh).unwrap();
    }
    LOCAL.with_borrow_mut(|s| {
        assert_eq!(s.polls, 1);
        s.ms += 35;
    });
    cam.poll(&mut sh).unwrap();
    assert!(sh.snout.jpeg().is_some());
    (sh, cam)
}

#[test]
fn exact_frame_saved_privately_after_release_or_removed_on_failure() {
    for (revoked, fail_sync) in [(false, false), (true, false), (false, true)] {
        let (mut sh, cam) = live();
        let jpeg = sh.snout.jpeg().unwrap().to_vec();
        LOCAL.with_borrow_mut(|s| {
            s.revoked = revoked;
            s.fail_sync = fail_sync;
        });
        assert_eq!(
            sh.handle_input(InputEvent::key(b's' as u16, b's', 0, true), 40),
            [DesktopAction::SaveSnout]
        );
        drop(cam);
        camera::save(&mut sh);
        assert!(!sh.snout.active());
        let expected = (!revoked && !fail_sync).then_some(jpeg);
        LOCAL.with_borrow(|s| assert_eq!(s.saved, expected));
    }
}

#[test]
fn revocation_clears_the_display_and_releases_the_stream() {
    let (mut sh, mut cam) = live();
    LOCAL.with_borrow_mut(|s| {
        s.ms += 35;
        s.revoked = true;
    });
    let err = cam.poll(&mut sh).unwrap_err();
    camera::stop(&mut Some(cam), &mut sh, err);
    assert!(!sh.snout.active());
    assert!(sh.snout.jpeg().is_none());
    LOCAL.with_borrow(|s| assert_eq!(s.closed, 1));
}

#[test]
fn interrupted_call_wait_retries_and_lost_replies_never_signal_a_reused_pid() {
    use corgos_abi::posix::{
        make_stopped_status, ECHILD, EINTR, EIO, SIGKILL, SIGSTOP, WNOHANG, WUNTRACED,
    };

    let mut pending = None;
    let set = |events: &[Wait]| {
        LOCAL.with_borrow_mut(|s| {
            assert!(s.waits.is_empty());
            s.waits.extend(events);
        });
    };
    set(&[(WUNTRACED, Err(-EINTR)), (WUNTRACED, Ok((17, 0)))]);
    assert_eq!(camera::wait_call(17, &mut pending), "Call finished");
    assert_eq!(pending, None);
    set(&[(WUNTRACED, Err(-EIO)), (WNOHANG, Err(-ECHILD))]);
    camera::wait_call(17, &mut pending);
    assert_eq!(pending, None);
    LOCAL.with_borrow(|s| assert_eq!(s.kills, 0));
    set(&[
        (WUNTRACED, Ok((17, make_stopped_status(SIGSTOP)))),
        (WNOHANG, Ok((0, 0))),
        (WNOHANG, Err(-EINTR)),
        (WNOHANG, Err(-EIO)),
        (WNOHANG, Ok((17, SIGKILL))),
    ]);
    camera::wait_call(17, &mut pending);
    assert_eq!(pending, Some(17));
    camera::reap_call(&mut pending);
    assert_eq!(pending, None);
    LOCAL.with_borrow(|s| {
        assert!(s.waits.is_empty());
        assert_eq!(s.kills, 1);
    });
}
