//! Exercise leased PCM playback and the Opus decoder in a disposable guest.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use corgos_abi::{cap::CAP_AUDIO_ENDPOINT, ipc::IpcMsg, posix::*};
use corgos_audio::protocol::AUDIO_OP_GET_INFO;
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

fn test() -> Result<(), i32> {
    check!(posix::getuid() != 0);
    let req = IpcMsg {
        tag: AUDIO_OP_GET_INFO,
        ..IpcMsg::default()
    };
    check!(sys::ipc_call_timeout(CAP_AUDIO_ENDPOINT, &req, 20_000_000).is_err());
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
