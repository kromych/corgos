//! Howl records short voice notes in the foreground with an explicit microphone grant.
#![no_std]
#![no_main]

extern crate alloc;

#[path = "snout/bytes.rs"]
mod bytes;
#[path = "snout/private.rs"]
mod private;

use alloc::vec::Vec;
use bytes::PrivateBytes;
use corgos_abi::{microphone as mic, posix::*};
use corgos_audio::record::{wav_header, VoiceEncoder, MP3_BYTES, MP3_SAMPLES, RATE};
use libcorgo::sys;
use libposix::{self as posix, pprintln, Microphone};

fn usage() {
    pprintln!("Usage: howl [--seconds 1..59] FILE.wav|FILE.mp3");
    pprintln!("Howl records a private 48 kHz mono file on the active console (default 10 s).");
    pprintln!("Enter the four digits shown by the console to start, or Q to cancel.");
}

fn capture(samples: &mut [i16]) -> Result<usize, &'static str> {
    let mut mic = Microphone::open().map_err(|e| match -e {
        ENODEV | EOPNOTSUPP => "no supported microphone",
        EACCES | EPERM | EINTR => "microphone access declined or unavailable on this console",
        EBUSY => "microphone in use",
        ETIMEDOUT => "microphone request timed out",
        _ => "cannot open microphone",
    })?;
    let mut offset = 0;
    let mut dropped = 0;
    let mut block = [0i16; mic::FRAMES];
    while offset < samples.len() {
        let deadline = sys::clock_ns().saturating_add(mic::IDLE_NS);
        let status = loop {
            match mic.try_read(&mut block) {
                Ok(status) => break status,
                Err(e) if e == -EAGAIN && sys::clock_ns() < deadline => {
                    sys::thread_sleep_ns(3_000_000);
                }
                Err(_) => return Err("microphone stopped, recording discarded"),
            }
        };
        // HDA supplies the newest completed block. Leave missed samples
        // zeroed so a scheduling stall cannot speed up the recording.
        let gap = (status.dropped_frames as usize).saturating_sub(dropped);
        let skipped = gap.min(samples.len() - offset);
        dropped += skipped;
        offset += skipped;
        if let Some(dst) = samples.get_mut(offset..offset + mic::FRAMES) {
            dst.copy_from_slice(&block);
        }
        block.fill(0);
        core::hint::black_box(&block);
        offset += mic::FRAMES;
    }
    Ok(dropped)
}

fn record(path: &str, seconds: usize) -> Result<(), &'static str> {
    let mp3 = match path.rsplit_once('.') {
        Some((_, ext)) if ext.eq_ignore_ascii_case("mp3") => true,
        Some((_, ext)) if ext.eq_ignore_ascii_case("wav") => false,
        _ => return Err("use .wav or .mp3"),
    };
    private::check_destination(path)?;
    // Reserve everything before the prompt. Stop DMA before encoding or
    // touching the output so a slow disk cannot extend the capture window.
    let count = RATE * seconds;
    let frames = count.div_ceil(MP3_SAMPLES) + 1;
    let mut pcm = Vec::new();
    let mut file = PrivateBytes(Vec::new());
    let size = if mp3 {
        frames * MP3_BYTES
    } else {
        44 + count * 2
    };
    file.0
        .try_reserve_exact(size)
        .map_err(|_| "not enough memory")?;
    pcm.try_reserve_exact(frames * MP3_SAMPLES)
        .map_err(|_| "not enough memory")?;
    pcm.resize(frames * MP3_SAMPLES, 0i16);
    pprintln!("howl: requesting {seconds} s of microphone input");
    let result = capture(&mut pcm[..count]);
    if result.is_ok() {
        if mp3 {
            let mut encoder = VoiceEncoder::default();
            for frame in pcm.as_chunks::<MP3_SAMPLES>().0 {
                file.0.extend_from_slice(&encoder.encode(frame));
            }
        } else {
            file.0.extend_from_slice(&wav_header(count).unwrap());
            for sample in &pcm[..count] {
                file.0.extend_from_slice(&sample.to_le_bytes());
            }
        }
    }
    pcm.fill(0);
    core::hint::black_box(&pcm);
    let missed = result?;
    if missed != 0 {
        pprintln!("howl: {} ms of missing input replaced with silence", missed / (RATE / 1000));
    }
    private::save(path, &file.0)?;
    pprintln!("howl: saved {path} ({seconds} s, {} bytes)", file.0.len());
    Ok(())
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(sp: u64) -> ! {
    let args = posix::read_args(sp);
    let (path, seconds) = match args.get(1..).unwrap_or_default() {
        [opt] if matches!(opt.as_str(), "-h" | "--help") => {
            usage();
            posix::exit(0);
        }
        [path] => (path, 10),
        [opt, seconds, path] if opt == "--seconds" => (path, seconds.parse().unwrap_or(0)),
        _ => {
            usage();
            posix::exit(2);
        }
    };
    if !(1..=59).contains(&seconds) {
        usage();
        posix::exit(2);
    }
    if let Err(e) = record(path, seconds) {
        pprintln!("howl: {e}");
        posix::exit(1);
    }
    posix::exit(0);
}
