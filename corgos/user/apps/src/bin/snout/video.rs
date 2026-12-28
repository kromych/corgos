//! Both peers continuously acquire MJPEG. Keep at most one local snapshot
//! and one incoming snapshot in userspace. No recording or catch-up bursts.

use super::{check, console, display, Result, Socket, END, MS};
use crate::{capture_error, photo::PrivateBytes, posix, preview, sys, Photo};
use alloc::{boxed::Box, vec};
use corgos_abi::posix::EAGAIN;
use corgos_gfx::picture::Picture;
use corgos_net::snout::{Call, Frame, LIMIT_MS, MAX_JPEG, VIDEO_FPS, VIDEO_FRAMES};

const SECOND: u64 = 1_000 * MS;
const PERIOD: u64 = SECOND.div_ceil(VIDEO_FPS as u64);

fn wait_until(deadline: u64) -> Result<()> {
    loop {
        let left = deadline.saturating_sub(sys::clock_ns());
        if left == 0 {
            return Ok(());
        }
        console()?;
        if preview::key(left.div_ceil(MS).min(50) as i32)? == Some(b'q') {
            return Err(END);
        }
    }
}

fn capture(camera: &mut posix::MjpegStream, end: u64) -> Result<Photo> {
    let deadline = end.min(sys::clock_ns() + 3 * SECOND);
    let mut data = PrivateBytes(vec![0; MAX_JPEG + Picture::CAMERA_JPEG_EXTRA]);
    loop {
        check()?;
        let now = sys::clock_ns();
        if now >= end {
            return Err(END);
        }
        if now >= deadline {
            return Err("camera stopped delivering video");
        }
        match camera.poll(&mut data.0[..MAX_JPEG]) {
            Ok((len, width, height)) => return Photo::from_jpeg(data, len, width, height),
            Err(e) if e == -EAGAIN => wait_until(sys::clock_ns() + 3 * MS)?,
            Err(e) => return Err(capture_error(e)),
        }
    }
}

pub(super) enum Link {
    Encrypted(Box<Call<Socket>>),
    Unencrypted(super::plain::Plain),
}

impl Link {
    fn wire(&mut self) -> &mut Socket {
        match self {
            Self::Encrypted(call) => &mut call.wire,
            Self::Unencrypted(call) => &mut call.wire,
        }
    }

    fn exchange(&mut self, frame: Frame, jpeg: &[u8], buf: &mut [u8]) -> Result<Frame> {
        match self {
            Self::Encrypted(call) => call.exchange(frame, jpeg, buf),
            Self::Unencrypted(call) => call.exchange(frame, jpeg, buf),
        }
    }
}

pub(super) fn run(mut call: Link, selector: (u8, u8)) -> Result<()> {
    let mut screen = preview::Screen::default();
    let encrypted = matches!(call, Link::Encrypted(_));
    check()?;
    display(if encrypted {
        "\x1b[1;31mCamera sharing ON\x1b[0m   TLS 1.3   [Q] Hang up\n"
    } else {
        "\x1b[1;31mCamera sharing ON   UNENCRYPTED\x1b[0m   [Q] Hang up\n"
    })?;
    let mut camera = posix::MjpegStream::new(selector.0, selector.1).map_err(capture_error)?;
    let start = sys::clock_ns();
    let end = start + u64::from(LIMIT_MS) * MS;
    call.wire().expires = end;
    let mut next = start;
    let mut sample = start;
    let mut shown = 0u32;
    let mut fps = 0u32;
    for seq in 0..VIDEO_FRAMES {
        wait_until(next.min(end))?;
        let local = capture(&mut camera, end)?;
        check()?;
        let now = sys::clock_ns();
        if now >= end {
            break;
        }
        // Preserve the 30 Hz cadence across scheduler jitter rather than
        // accumulating timer rounding and decode time every frame. A late
        // turn skips missed slots, with at most 1/4 period of correction.
        next = (next + PERIOD).max(now + 3 * PERIOD / 4);
        call.wire().deadline = end.min(now + if seq == 0 { 3 * SECOND } else { SECOND });
        let bytes = local.jpeg().ok_or("expected MJPEG")?;
        if bytes.len() > MAX_JPEG {
            return Err("standalone JPEG exceeds the 256 KiB call limit");
        }
        let mut data = PrivateBytes(vec![0; MAX_JPEG + Picture::CAMERA_JPEG_EXTRA]);
        let remote = call.exchange(
            Frame {
                elapsed_ms: ((now - start) / MS) as u32,
                width: local.picture.width as u16,
                height: local.picture.height as u16,
                len: bytes.len(),
            },
            bytes,
            &mut data.0,
        )?;
        drop(local);
        check()?;
        let photo = Photo::from_jpeg(data, remote.len, remote.width.into(), remote.height.into())?;
        check()?;
        let now = sys::clock_ns();
        if now >= end {
            break;
        }
        let elapsed = now.saturating_sub(sample);
        if elapsed >= SECOND {
            fps = ((u64::from(shown) * SECOND + elapsed / 2) / elapsed) as u32;
            shown = 0;
            sample = now;
        }
        screen.draw(&photo, preview::View::Duplex { fps, encrypted })?;
        shown += 1;
    }
    Ok(())
}
