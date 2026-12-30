//! Exercise leased PCM playback and the Opus decoder in a disposable guest.
#![no_std]
#![no_main]

extern crate alloc;

#[path = "../src/bin/snout/speaker.rs"]
mod speaker;

use alloc::vec;
use corgos_abi::{cap::CAP_AUDIO_ENDPOINT, ipc::IpcMsg, posix::*};
use corgos_audio::protocol::{AUDIO_OP_GET_INFO, AUDIO_OP_PROC_INFO, AUDIO_OP_WRITE_PCM};
use corgos_rtc::opus::{Decoder, MAX_FRAMES};
use libcorgo::sys;
use libposix::{self as posix, pprintln, AudioStream};

macro_rules! check {
    ($expr:expr) => {
        if !$expr {
            pprintln!("audiocheck line {} failed", line!());
            return Err(-EIO);
        }
    };
}

// Exercise the real Snout pump with synthetic packets and no signaling,
// camera, microphone or host audio device. Simulate three short talk spurts.
fn pauses(packet: &[u8]) -> Result<(), i32> {
    let rx = corgos_rtc::Receiver::new(Default::default(), (0, 0), 0, 0, sys::random_bytes)
        .map_err(|_| -ENOMEM)?;
    let mut sound = corgos_rtc::playout::Buffer::with_delay(80).map_err(|_| -ENOMEM)?;
    let mut sink = speaker::Speaker::default();
    let now = || sys::clock_ns() / 1_000_000;
    for (seq, timestamp) in [(0, 0), (6, 67_200), (13, 73_920)] {
        let time = now();
        for i in 0..6 {
            check!(sound.push(
                seq + i,
                timestamp + u32::from(i) * 960,
                packet,
                time.saturating_sub(100),
            ));
        }
        sink.update(Some(sound.reader(time)), time);
        if seq == 13 {
            // A missing sequence number indicates a real interruption.
            check!(sink.drains == 2 && sink.underruns == 1 && sink.dtx == 1);
            break;
        }
        if seq == 6 {
            // The sender advanced its timestamp without losing a packet.
            check!(sink.drains == 1 && sink.underruns == 0 && sink.dtx == 1);
        }
        sys::thread_sleep_ns(200_000_000);
        let time = now();
        sink.update(Some(sound.reader(time)), time);
        check!(AudioStream::open().is_ok());
        if seq == 0 {
            sys::thread_sleep_ns(PLAYBACK_IDLE_NS);
        } else {
            sys::thread_sleep_ns(10_000_000);
        }
    }
    check!(sink.frames == 18 * 960);
    check!(!sink.failed());
    sink.update(None, now());
    check!(sink.delay(&rx, now()) == 0 && AudioStream::open().is_ok());
    pprintln!("audiocheck idle resume, DTX and loss accounting passed");
    Ok(())
}

fn test() -> Result<(), i32> {
    check!(posix::getuid() != 0);
    let req = IpcMsg {
        tag: AUDIO_OP_GET_INFO,
        ..IpcMsg::default()
    };
    check!(sys::ipc_call_timeout(CAP_AUDIO_ENDPOINT, &req, 20_000_000).is_err());
    check!(posix::audio_output(req).is_ok());
    for tag in [AUDIO_OP_PROC_INFO, AUDIO_OP_WRITE_PCM, PosixOp::Microphone as u64] {
        check!(posix::audio_output(IpcMsg { tag, ..req }).err() == Some(-EINVAL));
    }
    // Two impulses, as in the host decoder test.
    let packet = [
        72, 131, 157, 125, 199, 162, 150, 126, 136, 189, 117, 178, 166, 15, 150, 231, 32,
    ];
    let mut decoder = Decoder::new().map_err(|_| -ENOMEM)?;
    let mut pcm = vec![0; MAX_FRAMES * 2];
    for chunk in pcm.as_chunks_mut::<1920>().0 {
        check!(decoder.decode(&packet, chunk) == Ok(960));
    }
    check!(pcm.iter().any(|v| v.unsigned_abs() > 64));

    pauses(&packet)?;
    let mut old = AudioStream::open()?;
    check!(AudioStream::open().err() == Some(-EBUSY));
    check!(old.try_write(&pcm[..3]) == Err(-EINVAL));
    let queued = old.try_write(&pcm)?;
    check!(queued.queued_frames == MAX_FRAMES && queued.played_frames == 0);
    check!(old.try_write(&pcm) == Err(-EAGAIN));
    sys::thread_sleep_ns(240_000_000);
    let done = old.status()?;
    check!(done.played_frames == MAX_FRAMES as u64 && done.queued_frames == 0);
    check!(done.underruns == 1 && done.sample_ns >= queued.sample_ns + 120_000_000);
    pprintln!(
        "audiocheck {} frames, {} underrun",
        done.played_frames,
        done.underruns
    );
    sys::thread_sleep_ns(PLAYBACK_IDLE_NS);
    check!(old.status() == Err(-ETIMEDOUT));
    let mut current = AudioStream::open()?;
    check!(old.try_write(&pcm) == Err(-EPERM));
    drop(old);
    current.try_write(&pcm)?;
    drop(current);
    let mut next = AudioStream::open()?;
    let status = next.status()?;
    check!(status.queued_frames == 0 && status.played_frames == 0);
    check!(sys::ipc_call_timeout(CAP_AUDIO_ENDPOINT, &req, 20_000_000).is_err());
    // Leave an active stream behind to exercise process-exit revocation.
    next.try_write(&pcm)?;
    core::mem::forget(next);
    Ok(())
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_sp: u64) -> ! {
    match test() {
        Ok(()) => {
            pprintln!("audiocheck passed");
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("audiocheck failed {e}");
            posix::exit(1);
        }
    }
}
