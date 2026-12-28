//! Drive Snout's preview with a simulated clock, console and USB camera.
//! The real UVC request API is replaced here, never in the application.
extern crate alloc;

#[cfg(unix)]
#[path = "../../user/apps/src/bin/snout/lan.rs"]
mod lan;
#[cfg(unix)]
#[path = "snout/lan_test.rs"]
mod lan_test;
#[cfg(unix)]
#[path = "../../user/apps/src/bin/snout/peer.rs"]
mod peer;
#[path = "../../user/apps/src/bin/snout/photo.rs"]
mod photo;
#[path = "../../user/apps/src/bin/snout/preview.rs"]
mod preview;
#[path = "../../user/apps/src/bin/snout/screen.rs"]
mod screen;
#[cfg(unix)]
use photo::PrivateBytes;

use corgos_abi::posix::{PollFd, EOPNOTSUPP, EPERM, POLLHUP, POLLIN};
use corgos_gfx::picture::Picture;
#[cfg(unix)]
use lan_test::check_destination;
use photo::{Format, Photo};
use preview::Exit;
use std::cell::RefCell;

const CAMERA: (u8, u8) = (2, 7);

#[derive(Default)]
struct Console {
    ms: u64,
    key: Option<(u64, u8)>,
    captures: Vec<u64>,
    jpeg_requests: usize,
    revoke: bool,
    hangup: bool,
    fail_draw: bool,
    qhd: bool,
    modes: Vec<(bool, bool)>,
    output: Vec<String>,
    saved: Vec<u8>,
}

thread_local! {
    static MOCK: RefCell<Console> = RefCell::default();
}

mod sys {
    #[cfg(unix)]
    pub use super::lan_test::random_bytes;

    pub fn sysinfo() -> Result<corgos_abi::syscall::SysInfo, ()> {
        Ok(corgos_abi::syscall::SysInfo {
            fb_width: 2560,
            fb_height: 1440,
            ..Default::default()
        })
    }

    pub fn clock_ns() -> u64 {
        #[cfg(unix)]
        if let Some(now) = super::lan_test::clock() {
            return now;
        }
        super::MOCK.with_borrow(|c| c.ms * 1_000_000)
    }
}

mod posix {
    #[cfg(unix)]
    pub use super::lan_test::posix::*;
    use super::*;

    pub fn camera_capture(bus: u8, slot: u8, _out: &mut [u8]) -> Result<(usize, u32, u32), i32> {
        assert_eq!((bus, slot), CAMERA);
        MOCK.with_borrow_mut(|c| {
            c.jpeg_requests += 1;
            #[cfg(unix)]
            if lan_test::active() {
                return lan_test::camera(c, _out);
            }
            Err(if c.revoke { -EPERM } else { -EOPNOTSUPP })
        })
    }

    pub fn camera_capture_yuy2(
        bus: u8,
        slot: u8,
        out: &mut [u8],
    ) -> Result<(usize, u32, u32), i32> {
        assert_eq!((bus, slot), CAMERA);
        assert_eq!(out.len(), 256 * 1024);
        MOCK.with_borrow_mut(|c| {
            if c.revoke {
                return Err(-EPERM);
            }
            c.captures.push(c.ms);
            c.ms += 50;
            // Two identical frames, then a white frame.
            let luma = if c.captures.len() < 3 { 16 } else { 235 };
            for pair in out[..64].as_chunks_mut::<4>().0 {
                pair.copy_from_slice(&[luma, 128, luma, 128]);
            }
            Ok((64, 8, 4))
        })
    }

    pub fn set_tty_mode(fd: i32, canon: bool, echo: bool) -> i32 {
        assert_eq!(fd, 0);
        MOCK.with_borrow_mut(|c| c.modes.push((canon, echo)));
        0
    }

    pub fn tty_size(fd: i32) -> Option<(usize, usize)> {
        assert_eq!(fd, 1);
        Some(MOCK.with_borrow(|c| if c.qhd { (142, 53) } else { (41, 12) }))
    }

    pub fn poll_timeout(fds: &mut [PollFd], delay: i32) -> i32 {
        #[cfg(unix)]
        if fds[0].fd != 0 {
            return lan_test::poll(&mut fds[0], delay);
        }
        assert_eq!(fds[0].fd, 0);
        assert!((0..=500).contains(&delay));
        #[cfg(unix)]
        if delay > 0 && lan_test::clock().is_some() {
            std::thread::sleep(std::time::Duration::from_millis(delay as u64));
        }
        MOCK.with_borrow_mut(|c| {
            if c.hangup {
                fds[0].revents = POLLHUP;
                return 1;
            }
            let end = c.ms + delay as u64;
            if let Some((at, _)) = c.key.filter(|(at, _)| *at <= end) {
                c.ms = c.ms.max(at);
                fds[0].revents = POLLIN;
                return 1;
            }
            c.ms = end;
            0
        })
    }

    pub fn read(fd: i32, keys: &mut [u8]) -> isize {
        #[cfg(unix)]
        if fd != 0 {
            return lan_test::read(keys);
        }
        assert_eq!(fd, 0);
        keys[0] = MOCK.with_borrow_mut(|c| {
            let key = c.key.take().unwrap().1;
            #[cfg(unix)]
            if key == b'y' && lan_test::one_way() {
                c.key = Some((c.ms + 1, b'q'));
            }
            key
        });
        1
    }
}

fn write_frame(bytes: &[u8]) -> bool {
    MOCK.with_borrow_mut(|c| {
        if !bytes.is_empty() {
            c.output.push(String::from_utf8(bytes.to_vec()).unwrap());
        }
        !c.fail_draw || c.output.len() > 1
    })
}

fn capture_error(e: i32) -> &'static str {
    if e == -EPERM {
        "revoked"
    } else {
        "unsupported"
    }
}

fn save(path: &str, data: &[u8]) -> Result<(), &'static str> {
    #[cfg(unix)]
    if matches!(path, "snout.key" | "/tmp/bench.key") {
        return lan_test::save_key(data);
    }
    assert_eq!(path, "preview.png");
    MOCK.with_borrow_mut(|c| {
        assert_eq!(c.modes.last(), Some(&(true, true)));
        c.saved.extend_from_slice(data);
    });
    Ok(())
}

fn preview_with(key: Option<(u64, u8)>) -> Result<Exit, &'static str> {
    let mut photo = Photo::take(CAMERA, None)?;
    assert_eq!(photo.format().extension(), "png");
    MOCK.with_borrow_mut(|c| c.key = key);
    let result = preview::run(CAMERA, &mut photo);
    MOCK.with_borrow(|c| {
        assert_eq!(c.modes, [(false, false), (true, true)]);
        assert!(c
            .output
            .last()
            .unwrap()
            .ends_with("\x1b[0m\x1b[2J\x1b[H\x1b[?25h"));
        assert_eq!(c.jpeg_requests, 1);
        assert!(c.saved.is_empty());
    });
    if result == Ok(Exit::Save) {
        photo.write("preview.png")?;
    }
    result
}

#[test]
fn save_during_capture_keeps_displayed_pixels() {
    // Third capture spans 1100..1150 ms. The visible second frame is black.
    assert_eq!(preview_with(Some((1125, b's'))), Ok(Exit::Save));
    MOCK.with_borrow(|c| {
        assert_eq!(c.captures, [0, 550, 1100]);
        assert_eq!(c.output.len(), 2); // identical refresh emits nothing
        assert_eq!(Picture::decode(&c.saved).unwrap().pixels, [0xff000000; 32]);
    });
}

#[test]
fn preview_updates_only_changed_cells_and_quits_without_saving() {
    assert_eq!(preview_with(Some((1160, b'q'))), Ok(Exit::Quit));
    MOCK.with_borrow(|c| {
        let [first, changed, _] = c.output.as_slice() else {
            panic!("unexpected redraws")
        };
        assert!(first.contains("[S] Save") && first.contains("[Q] Quit"));
        assert_eq!(first.matches('▀').count(), 40 * 10); // 2:1 source, two samples per row
        assert!(first.contains("\x1b[2;1H") && first.contains("\x1b[11;1H"));
        assert!(!changed.contains("\x1b[2J") && !changed.contains('\n'));
        assert!(changed.contains('▀') && !changed.contains("Snout"));
    });
}

#[test]
fn qhd_cells_keep_the_native_pixel_aspect_ratio() {
    MOCK.with_borrow_mut(|c| c.qhd = true);
    assert_eq!(preview_with(Some((60, b'q'))), Ok(Exit::Quit));
    MOCK.with_borrow(|c| {
        // 141 cells across * 18px and 47 down * 27px are exactly 2:1.
        assert_eq!(
            c.output
                .iter()
                .map(|s| s.matches('▀').count())
                .sum::<usize>(),
            141 * 47
        );
    });
}

#[test]
fn camera_revocation_restores_the_console() {
    let mut photo = Photo::take(CAMERA, Some(Format::for_path("PICTURE.PNG").unwrap())).unwrap();
    MOCK.with_borrow_mut(|c| c.revoke = true);
    assert_eq!(preview::run(CAMERA, &mut photo), Err("revoked"));
    MOCK.with_borrow(|c| assert_eq!(c.modes, [(false, false), (true, true)]));
}

#[test]
fn permission_denial_never_retries_another_format_or_changes_tty() {
    MOCK.with_borrow_mut(|c| c.revoke = true);
    assert_eq!(preview_with(None), Err("revoked"));
    MOCK.with_borrow(|c| {
        assert_eq!(c.jpeg_requests, 1);
        assert!(c.captures.is_empty() && c.modes.is_empty() && c.output.is_empty());
    });
}

#[test]
fn ctrl_c_leaves_no_photo() {
    assert_eq!(preview_with(Some((70, 3))), Ok(Exit::Quit));
    MOCK.with_borrow(|c| assert!(c.saved.is_empty()));
}

#[test]
fn draw_error_restores_the_console() {
    MOCK.with_borrow_mut(|c| c.fail_draw = true);
    assert!(preview_with(None).is_err());
}

#[test]
fn hangup_restores_the_console() {
    MOCK.with_borrow_mut(|c| c.hangup = true);
    assert!(preview_with(None).is_err());
}

#[test]
fn preview_expires_without_saving_or_catching_up() {
    assert_eq!(preview_with(None), Ok(Exit::Timeout));
    MOCK.with_borrow(|c| {
        assert!((60_050..60_100).contains(&c.ms));
        assert!(c.captures.windows(2).all(|t| t[1] - t[0] >= 550));
        assert!(c.captures.len() <= 120);
    });
}

#[test]
fn matrix_video_keeps_transport_and_capture_status_visible() {
    let mut screen = screen::Screen::default();
    let picture = Picture {
        width: 4,
        height: 4,
        pixels: vec![0xd70000; 16],
    };
    let mut output = Vec::new();
    for size in [(80, 24), (56, 20)] {
        screen
            .draw(
                &picture,
                "Snout  Matrix  VP8",
                size,
                &Default::default(),
                screen::View::Matrix { chart: None },
                |bytes| {
                    output.extend_from_slice(bytes);
                    true
                },
            )
            .unwrap();
        let text = std::str::from_utf8(&output).unwrap();
        for label in [
            "Camera off",
            "Mic muted",
            "Media server can access this call",
            "[Q] Hang up",
        ] {
            assert!(text.contains(label));
        }
        assert!(!text.contains("CAM ON") && !text.contains("UNENCRYPTED"));
        output.clear();
    }
    assert!(screen
        .draw(
            &picture,
            "Snout  Matrix  VP8",
            (40, 12),
            &Default::default(),
            screen::View::Matrix { chart: None },
            |_| true
        )
        .is_err());
}

#[test]
fn matrix_opus_clears_previous_video_and_keeps_capture_status_visible() {
    let mut screen = screen::Screen::default();
    let frame = Picture {
        width: 2,
        height: 2,
        pixels: vec![0xff0000; 4],
    };
    let size = (56, 20);
    let public = screen::View::Matrix { chart: None };
    for view in [
        public,
        screen::View::Protected(screen::Controls {
            mic: true,
            voice: true,
            ready: true,
            ..Default::default()
        }),
    ] {
        let mut output = Vec::new();
        let mut collect = |bytes: &[u8]| {
            output.extend_from_slice(bytes);
            true
        };
        screen
            .draw(
                &frame,
                "Snout  Matrix  VP8",
                size,
                &Default::default(),
                view,
                &mut collect,
            )
            .unwrap();
        output.clear();
        screen
            .listen(size, view, |bytes| {
                output.extend_from_slice(bytes);
                true
            })
            .unwrap();
        let s = std::str::from_utf8(&output).unwrap();
        for label in [
            "\x1b[2J",
            "Snout  Matrix  Opus",
            "Camera off",
            "Audio only",
            "[Q]",
        ] {
            assert!(s.contains(label));
        }
        assert!(!s.contains("VP8") && !s.contains("\x1b[38;5;"));
        if view == public {
            assert!(s.contains("Media server can access this call") && s.contains("Mic muted"));
        } else {
            assert!(
                s.contains("End-to-end encrypted")
                    && s.contains("MIC ON")
                    && s.contains("Speaker paused")
            );
        }
        // A resumed keyframe of the same dimensions and colors still needs
        // a full repaint after the audio panel replaced it.
        output.clear();
        screen
            .draw(
                &frame,
                "Snout  Matrix  VP8",
                size,
                &Default::default(),
                view,
                |bytes| {
                    output.extend_from_slice(bytes);
                    true
                },
            )
            .unwrap();
        let s = std::str::from_utf8(&output).unwrap();
        assert!(s.contains("\x1b[2J") && s.contains("VP8") && s.contains("\x1b[38;5;"));
    }
    assert!(screen.listen((40, 20), public, |_| true).is_err());
    assert!(screen.listen(size, public, |_| false).is_err());
}

#[test]
fn protected_video_repaints_consent_and_capture_indicators() {
    let mut screen = screen::Screen::default();
    let picture = Picture {
        width: 4,
        height: 4,
        pixels: vec![0; 16],
    };
    let mut c = screen::Controls {
        ready: true,
        voice: true,
        ..Default::default()
    };
    for stage in 0..5 {
        c.prompt = stage == 1;
        c.camera = stage == 2;
        c.mic = stage == 3;
        let mut output = Vec::new();
        screen
            .draw(
                &picture,
                "Snout  Matrix  VP8",
                (56, 20),
                &Default::default(),
                screen::View::Protected(c),
                |bytes| {
                    output.extend_from_slice(bytes);
                    true
                },
            )
            .unwrap();
        let s = std::str::from_utf8(&output).unwrap();
        assert!(s.contains("End-to-end encrypted"));
        assert_eq!(s.contains("CAM ON"), c.camera);
        assert_eq!(s.contains("Camera off"), !c.camera);
        assert_eq!(s.contains("MIC ON"), c.mic);
        assert_eq!(s.contains("Mic muted"), !c.mic);
        assert_eq!(s.contains("Share camera for 60 s?"), c.prompt);
    }
}
