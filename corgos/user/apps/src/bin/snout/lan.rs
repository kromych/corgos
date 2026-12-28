//! A single, explicitly authorized point-to-point call.
mod plain;
mod video;
use super::peer::{self, hex, key, Socket, END, MS};

use super::{photo::PrivateBytes, posix, preview, sys, write_frame, Format, Photo};
use alloc::{boxed::Box, format, vec};
use core::net::Ipv4Addr;
use corgos_gfx::picture::Picture;
use corgos_net::snout::{Call, Frame, LIMIT_MS, MAX_FRAMES, MAX_JPEG};

type Result<T> = core::result::Result<T, &'static str>;

const LOCAL: &str = "calling requires the active local console in the foreground";
pub(super) const KEY_TAG: &[u8] = b"snout-key-v1 ";

pub(super) fn console() -> Result<()> {
    posix::console_idle_timeout().map(|_| ()).ok_or(LOCAL)
}

pub(super) fn display(text: &str) -> Result<()> {
    write_frame(text.as_bytes())
        .then_some(())
        .ok_or("cannot show call status")
}

pub(super) fn identity(path: &str) -> Result<()> {
    console()?;
    let pin = hex(&key(path, KEY_TAG, true)?.fingerprint());
    display(&format!(
        "Snout SHA-256 fingerprint (share only this value)\n{}\n",
        core::str::from_utf8(&pin).unwrap()
    ))
}

fn check() -> Result<()> {
    console()?;
    if preview::key(0)? == Some(b'q') {
        return Err(END);
    }
    Ok(())
}

fn stream(mut call: Call<Socket>, camera: (u8, u8), viewer: bool) -> Result<()> {
    let mut screen = preview::Screen::default();
    let start = sys::clock_ns();
    let end = start + u64::from(LIMIT_MS) * MS;
    call.wire.expires = end;
    if viewer {
        display("Peer verified. Waiting for video...   [Q] Hang up\n")?;
    }
    for seq in 0..MAX_FRAMES {
        check()?;
        let now = sys::clock_ns();
        if now >= end {
            break;
        }
        call.wire.deadline = end.min(now + 8_000 * MS);
        if viewer {
            let mut data = PrivateBytes(vec![0; MAX_JPEG + Picture::CAMERA_JPEG_EXTRA]);
            let f = call.receive(&mut data.0)?;
            let photo = Photo::from_jpeg(data, f.len, f.width.into(), f.height.into())?;
            check()?;
            screen.draw(&photo, preview::View::Receive)?;
        } else {
            call.await_request()?;
            check()?;
            if seq == 0 {
                display("\x1b[1;31mCamera sharing ON\x1b[0m   60 seconds   [Q] Hang up\n")?;
            }
            if sys::clock_ns() >= end {
                break;
            }
            let photo = Photo::take(camera, Some(Format::Mjpeg))?;
            check()?;
            let elapsed = sys::clock_ns().saturating_sub(start) / MS;
            if elapsed >= LIMIT_MS.into() {
                break;
            }
            let jpeg = photo.jpeg().ok_or("expected MJPEG")?;
            if jpeg.len() > MAX_JPEG {
                return Err("standalone JPEG exceeds the 256 KiB call limit");
            }
            call.send(
                Frame {
                    elapsed_ms: elapsed as u32,
                    width: photo.picture.width as u16,
                    height: photo.picture.height as u16,
                    len: jpeg.len(),
                },
                jpeg,
            )?;
        }
        // Independently pace both peers. A fast viewer cannot force a faster
        // capture cadence, nor can a fast sender flood the display.
        let next = end.min(sys::clock_ns() + 500 * MS);
        while sys::clock_ns() < next {
            console()?;
            let ms = next.saturating_sub(sys::clock_ns()).div_ceil(MS).min(100);
            if preview::key(ms as i32)? == Some(b'q') {
                return Ok(());
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Send,
    Receive,
    Call,
    Answer,
}

pub(super) fn run(
    camera: (u8, u8),
    mode: Mode,
    address: &str,
    path: &str,
    pin: &str,
) -> Result<()> {
    console()?;
    let viewer = matches!(mode, Mode::Receive | Mode::Answer);
    let duplex = matches!(mode, Mode::Call | Mode::Answer);
    let (ip, port, id, peer) = peer::setup(viewer, address, path, pin, KEY_TAG)?;
    let action = match (ip, duplex) {
        (Some(ip), true) => format!("Share your camera and receive video from {ip}:{port}"),
        (None, true) => {
            format!("Share your camera and receive video on port {port} (all interfaces)")
        }
        (Some(ip), false) => format!("Share your camera with {ip}:{port}"),
        (None, false) => format!("Receive video only on port {port} (all interfaces)"),
    };
    let prompt = format!("{action} for up to 60 seconds?\nTLS 1.3   Peer SHA-256\n{pin}");
    confirmed(ip, port, &prompt, |socket| {
        display("Verifying peer...   [Q] Cancel\n")?;
        if duplex {
            let call = Call::open_duplex(socket, viewer, id, peer)?;
            video::run(video::Link::Encrypted(Box::new(call)), camera)
        } else {
            stream(Call::open(socket, viewer, id, peer)?, camera, viewer)
        }
    })
}

pub(super) fn unencrypted(camera: (u8, u8), answering: bool, address: &str) -> Result<()> {
    console()?;
    let (peer, port) = plain::destination(address)?;
    let action = if answering { "Answer" } else { "Call" };
    let prompt = format!(
        "\x1b[1;31mUNENCRYPTED LAN VIDEO\x1b[0m   No identity verification. Others may see or alter video.\n\
        {action} {peer} on port {port} and share your camera for up to 60 seconds?"
    );
    confirmed((!answering).then_some(peer), port, &prompt, |socket| {
        let call = plain::Plain::open(socket, answering, peer)?;
        video::run(video::Link::Unencrypted(call), camera)
    })
}

pub(super) fn confirmed(
    ip: Option<Ipv4Addr>,
    port: u16,
    prompt: &str,
    start: impl FnOnce(Socket) -> Result<()>,
) -> Result<()> {
    let result = preview::with_console(|| {
        if preview::key(0)?.is_some() {
            return Err("pending console input, start the call again");
        }
        display(&format!("{prompt}\n[Y] Confirm   [Q] Cancel\n"))?;
        let until = sys::clock_ns() + 30_000 * MS;
        loop {
            console()?;
            if sys::clock_ns() >= until {
                return Err("confirmation timed out");
            }
            match preview::key(100)? {
                None => continue,
                Some(b'y') => break,
                _ => return Ok(()),
            }
        }
        check()?;
        let mut socket = Socket::open(ip, port, Some(check), |listening| {
            display(if listening {
                "Listening for one sender for 30 seconds...   [Q] Cancel\n"
            } else {
                "Connecting...   [Q] Cancel\n"
            })
        })?;
        check()?;
        socket.deadline = sys::clock_ns() + 10_000 * MS;
        start(socket)
    });
    if matches!(result, Ok(()) | Err(END)) {
        display("snout: call ended\n")
    } else {
        result
    }
}
