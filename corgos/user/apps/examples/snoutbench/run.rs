//! Both ends strictly verify the synthetic payload before measuring remote
//! decode and changed-cell rendering. No camera, console or recording API.
use super::fixture;
use crate::{
    peer::{self, Socket, MS},
    screen::{Screen, View},
    PrivateBytes,
};
use crate::{posix, sys};
use alloc::{format, string::String, vec};
use corgos_abi::syscall::SysInfo;
use corgos_gfx::picture::Picture;
use corgos_net::snout::{Call, Frame, LIMIT_MS, MAX_JPEG, VIDEO_FPS};

type Result<T> = core::result::Result<T, &'static str>;
const USAGE:&str="use --identity /tmp/NAME.key or (--answer PORT | --call IPv4:PORT) /tmp/NAME.key PEER_PIN WIDTH FRAMES";
const END: &str = "benchmark timed out";
const KEY_TAG: &[u8] = b"snoutbench-key-v1 ";
const SECOND: u64 = 1_000 * MS;
const PERIOD: u64 = SECOND.div_ceil(VIDEO_FPS as u64);

fn check_path(path: &str) -> Result<()> {
    if path
        .strip_prefix("/tmp/")
        .and_then(|s| s.strip_suffix(".key"))
        .is_some_and(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        })
    {
        Ok(())
    } else {
        Err("use a temporary /tmp/NAME.key")
    }
}

pub(super) fn run(args: &[String], status: impl FnOnce(&str)) -> Result<String> {
    if let [op, path] = args {
        if op == "--identity" {
            check_path(path)?;
            crate::check_destination(path)?;
            let pin = peer::hex(&peer::key(path, KEY_TAG, true)?.fingerprint());
            return Ok(core::str::from_utf8(&pin).unwrap().into());
        }
    }
    let [op, address, path, pin, width, frames] = args else {
        return Err(USAGE);
    };
    let answering = match op.as_str() {
        "--call" => false,
        "--answer" => true,
        _ => return Err(USAGE),
    };
    check_path(path)?;
    let width = width
        .parse::<u16>()
        .ok()
        .filter(|w| matches!(w, 320 | 640))
        .ok_or("expected width 320 or 640")?;
    let frames = frames
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=900).contains(n))
        .ok_or("expected 1-900 frames")?;
    let (ip, port, id, peer) = peer::setup(answering, address, path, pin, KEY_TAG)?;
    let mut socket = Socket::open(ip, port, None, |listening| {
        status(if listening {
            "snoutbench: listening (30 seconds)"
        } else {
            "snoutbench: connecting"
        });
        Ok(())
    })?;
    socket.deadline = sys::clock_ns() + 10 * SECOND;
    let call = Call::open_benchmark(socket, answering, id, peer, width, frames)?;
    measure(call, answering, width, frames)
}

fn measure(mut call: Call<Socket>, answering: bool, width: u16, frames: u32) -> Result<String> {
    let height = width * 3 / 4;
    let raw = [
        fixture::jpeg(width, height, 0),
        fixture::jpeg(width, height, 1),
    ];
    // Precompute the exact standalone JPEG expected from the other end,
    // using the opposite polarity to detect stale or echoed frames.
    let mut expected = raw.clone();
    for data in &mut expected {
        let len = data.len();
        data.resize(len + Picture::CAMERA_JPEG_EXTRA, 0);
        let n = Picture::decode_camera_jpeg(data, len, width.into(), height.into())?
            .1
            .len();
        data.truncate(n);
    }
    let mut screen = Screen::default();
    let mut rendered = 0u64;
    let mut bytes = 0u64;
    let start = sys::clock_ns();
    let end = start + u64::from(LIMIT_MS) * MS;
    call.wire.expires = end;
    let mut next = start;
    for seq in 0..frames {
        let idx = (seq as usize & 1) ^ usize::from(answering);
        let local = &raw[idx];
        let mut tx = PrivateBytes(vec![0; MAX_JPEG + Picture::CAMERA_JPEG_EXTRA]);
        tx.0[..local.len()].copy_from_slice(local);
        let (picture, bytes_out) =
            Picture::decode_camera_jpeg(&mut tx.0, local.len(), width.into(), height.into())?;
        let now = sys::clock_ns();
        if now >= end {
            return Err(END);
        }
        next = (next + PERIOD).max(now + 3 * PERIOD / 4);
        call.wire.deadline = end.min(now + if seq == 0 { 3 * SECOND } else { SECOND });
        let mut rx = PrivateBytes(vec![0; MAX_JPEG + Picture::CAMERA_JPEG_EXTRA]);
        let remote = call.exchange(
            Frame {
                elapsed_ms: ((now - start) / MS) as u32,
                width,
                height,
                len: bytes_out.len(),
            },
            bytes_out,
            &mut rx.0,
        )?;
        drop(picture);
        drop(tx);
        if (remote.width, remote.height) != (width, height)
            || rx.0[..remote.len] != expected[idx ^ 1]
        {
            return Err("wrong synthetic frame");
        }
        bytes += remote.len as u64;
        let (picture, _) =
            Picture::decode_camera_jpeg(&mut rx.0, remote.len, width.into(), height.into())?;
        screen.draw(
            &picture,
            "Snout   MJPEG",
            (120, 48),
            &SysInfo::default(),
            View::Duplex { fps: VIDEO_FPS, encrypted: true },
            |buf| {
                rendered += core::hint::black_box(buf).len() as u64;
                true
            },
        )?;
        // Include the final time slot too, even for a one-pair smoke test.
        let wait = next.min(end).saturating_sub(sys::clock_ns());
        if wait > 0 {
            posix::nanosleep(wait);
        }
    }
    call.wire.deadline = end.min(sys::clock_ns() + SECOND);
    call.finish_benchmark()?;
    let elapsed = sys::clock_ns().saturating_sub(start).max(1);
    if elapsed > u64::from(LIMIT_MS) * MS {
        return Err(END);
    }
    let fps = (u64::from(frames) * SECOND * 10 + elapsed / 2) / elapsed;
    Ok(format!("snoutbench: {width}x{height} {frames} pairs in {} ms, {}.{} fps, {bytes} JPEG bytes received, {rendered} bytes rendered to memory", elapsed.div_ceil(MS),fps/10,fps%10))
}
