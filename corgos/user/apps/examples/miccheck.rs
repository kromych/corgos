//! Run only via tools/test_mic.py with QEMU's synthetic silence input.
#![no_std]
#![no_main]

use corgos_abi::{cap::CAP_AUDIO_ENDPOINT, ipc::IpcMsg, microphone as mic, posix::*};
use corgos_rtc::opus::{Decoder, Encoder};
use libcorgo::sys;
use libposix::{self as posix, pprintln, Microphone};

macro_rules! check {
    ($expr:expr) => {
        if !$expr {
            pprintln!("miccheck line {} failed", line!());
            return Err(-EIO);
        }
    };
}

fn test(mode: &str) -> Result<(), i32> {
    check!(posix::getuid() != 0);
    let mut samples = [42i16; mic::FRAMES];
    let req = IpcMsg {
        tag: PosixOp::Microphone as u64,
        ..IpcMsg::default()
    };
    check!(sys::ipc_call_timeout(CAP_AUDIO_ENDPOINT, &req, 20_000_000).is_err());
    if mode == "cancel" {
        check!(Microphone::open().err() == Some(-EINTR));
        return Ok(());
    }
    if mode == "deny" {
        check!(Microphone::open().err() == Some(-EACCES));
        return Ok(());
    }
    check!(matches!(mode, "idle" | "exit" | "switch"));
    // A live call must keep its incoming PCM lease even while the prompt
    // and the independent input stream are active.
    let mut speaker = posix::AudioStream::open()?;
    let mut input = Microphone::request()?;
    check!(input.try_read(&mut samples) == Err(-EPERM));
    check!(samples == [42; mic::FRAMES]);
    loop {
        match input.try_start() {
            Err(e) if e == -EAGAIN => sys::thread_sleep_ns(15_000_000),
            result => {
                result?;
                break;
            }
        }
    }
    check!(Microphone::request().err() == Some(-EBUSY));
    let until = sys::clock_ns().saturating_add(800_000_000);
    let mut previous = 0;
    let mut blocks = 0;
    let mut encoder = Encoder::new().map_err(|_| -ENOMEM)?;
    let mut decoder = Decoder::new().map_err(|_| -ENOMEM)?;
    let mut packet = [0u8; 1200];
    let mut stereo = [0i16; 1920];
    while blocks < 5 && sys::clock_ns() < until {
        let status = match input.try_read(&mut samples) {
            Err(e) if e == -EAGAIN => {
                sys::thread_sleep_ns(3_000_000);
                continue;
            }
            other => other?,
        };
        check!(samples == [0; mic::FRAMES]);
        check!(status.sample_ns > previous);
        previous = status.sample_ns;
        let n = encoder.encode(&samples, &mut packet).map_err(|_| -EIO)?;
        check!(decoder.decode(&packet[..n], &mut stereo) == Ok(960));
        speaker.try_write(&stereo)?;
        blocks += 1;
    }
    check!(blocks == 5);
    // DMA completion may lag the fifth capture block. Keep both streams
    // active and require playback to advance before the input closes.
    while speaker.status()?.played_frames == 0 && sys::clock_ns() < until {
        sys::thread_sleep_ns(3_000_000);
    }
    check!(speaker.status()?.played_frames > 0);
    let next = input.try_read(&mut samples);
    check!(next.is_ok() || next == Err(-EAGAIN));
    drop(speaker);
    pprintln!("miccheck five synthetic blocks");
    if mode == "exit" {
        core::mem::forget(input);
    } else if mode == "switch" {
        sys::thread_sleep_ns(600_000_000);
        let result = input.try_read(&mut samples);
        check!(matches!(result, Err(e) if e == -EPERM || e == -ETIMEDOUT));
    } else {
        sys::thread_sleep_ns(mic::IDLE_NS + 100_000_000);
        check!(input.try_read(&mut samples) == Err(-ETIMEDOUT));
    }
    Ok(())
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(sp: u64) -> ! {
    let args = posix::read_args(sp);
    match test(args.get(1).map(|s| s.as_str()).unwrap_or("")) {
        Ok(()) => {
            pprintln!("miccheck passed");
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("miccheck failed {e}");
            posix::exit(1);
        }
    }
}
