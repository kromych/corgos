//! Audio volume control and test-tone utility (`/bin/volume`).
//!
//! Usage:
//!   volume          Show current audio hardware status and master volume
//!   volume <0..100> Set master volume percentage (defaults to 10% at boot)
//!   volume beep     Play a brief gentle 440 Hz test chime at the current volume

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::vec;
use corgos_abi::cap::CAP_SELF_ASPACE;
use corgos_abi::ipc::IpcMsg;
use corgos_abi::vm::VmPerms;
use corgos_audio::protocol::*;
use libcorgo::{heap, sys};
use libposix::{self as posix, pprintln};

fn query_info() -> Option<AudioInfo> {
    let req = IpcMsg {
        tag: AUDIO_OP_GET_INFO,
        ..IpcMsg::default()
    };
    let rep = posix::audio_output(req).ok()?;
    Some(AudioInfo::unpack_words(rep.words))
}

fn set_volume(pct: u32) -> Option<(u32, bool)> {
    let mut req = IpcMsg {
        tag: AUDIO_OP_SET_VOLUME,
        ..IpcMsg::default()
    };
    req.words[0] = pct.min(100) as u64;
    let rep = posix::audio_output(req).ok()?;
    Some((rep.words[0] as u32, rep.words[1] != 0))
}

fn adjust_volume(delta: i32) -> Option<(u32, bool)> {
    let mut req = IpcMsg {
        tag: AUDIO_OP_ADJUST_VOLUME,
        ..IpcMsg::default()
    };
    req.words[0] = (delta.clamp(-100, 100) as i64) as u64;
    let rep = posix::audio_output(req).ok()?;
    Some((rep.words[0] as u32, rep.words[1] != 0))
}

fn set_mute(op: u64) -> Option<(u32, bool)> {
    let mut req = IpcMsg {
        tag: AUDIO_OP_TOGGLE_MUTE,
        ..IpcMsg::default()
    };
    req.words[0] = op;
    let rep = posix::audio_output(req).ok()?;
    Some((rep.words[0] as u32, rep.words[1] != 0))
}

fn play_test_beep() -> bool {
    // Generate 250 ms of a gentle 440 Hz triangle wave @ 22,050 Hz stereo (5,512 frames = 22,048 bytes).
    let rate = 22_050u32;
    let frames = 5_512usize;
    let byte_len = frames * 4;
    let pages = byte_len.div_ceil(4096);
    let Ok((shm_cap, _)) = sys::frame_alloc(pages) else {
        pprintln!("volume: failed to allocate PCM SHM");
        return false;
    };
    let va = heap::reserve_va_range((pages * 4096) as u64);
    if sys::vm_map(
        CAP_SELF_ASPACE,
        shm_cap,
        va,
        VmPerms::READ | VmPerms::WRITE,
        pages as u64,
    )
    .is_err()
    {
        let _ = sys::cap_delete(shm_cap);
        return false;
    }

    let mut pcm = vec![0u8; byte_len];
    let period = (rate / 440) as usize;
    let half = period / 2;
    for i in 0..frames {
        let pos = i % period;
        let tri = if pos < half {
            ((pos as i32 * 2) - half as i32) * 18_000 / (half as i32)
        } else {
            (((period - pos) as i32 * 2) - half as i32) * 18_000 / (half as i32)
        };
        // Smooth 20 ms fade-in / fade-out envelope so the chime never clicks.
        let env = if i < 440 {
            i as i32
        } else if frames - i < 440 {
            (frames - i) as i32
        } else {
            440
        };
        let s = ((tri * env) / 440) as i16;
        let b = s.to_le_bytes();
        let off = i * 4;
        pcm[off..off + 2].copy_from_slice(&b);
        pcm[off + 2..off + 4].copy_from_slice(&b);
    }

    // SAFETY: `va` maps `pages * 4096 >= byte_len` RW bytes exclusively in `/bin/volume`.
    unsafe {
        core::ptr::copy_nonoverlapping(pcm.as_ptr(), va as *mut u8, byte_len);
    }

    let mut req = IpcMsg {
        tag: AUDIO_OP_WRITE_PCM,
        ..IpcMsg::default()
    };
    req.words[0] = byte_len as u64;
    req.words[1] = rate as u64;
    req.words[2] = 2;
    req.caps[0] = shm_cap;
    req.cap_count = 1;
    let sent = posix::audio_output(req)
        .is_ok_and(|r| r.words[0] == byte_len as u64);
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, va, pages as u64);
    let _ = sys::cap_delete(shm_cap);
    sent
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    if let Some(arg) = args.get(1) {
        if arg == "beep" {
            let Some(info) = query_info() else {
                pprintln!("volume: audio unavailable or session not authorized");
                posix::exit(1);
            };
            pprintln!(
                "Playing 440 Hz chime (hw={}, volume={}%)",
                info.hw_present,
                info.volume_pct
            );
            if !play_test_beep() {
                pprintln!("volume: cannot play test tone, mixer busy or unavailable");
                posix::exit(1);
            }
            posix::nanosleep(300_000_000);
            if let Some(after) = query_info() {
                pprintln!(
                    "Done: frames_played={}, irqs={}, underruns={}",
                    after.frames_played,
                    after.irq_count,
                    after.underruns
                );
            }
            posix::exit(0);
        }
        if arg == "mute" || arg == "unmute" || arg == "toggle" {
            let op = match arg.as_str() {
                "mute" => 1,
                "unmute" => 2,
                _ => 0,
            };
            if let Some((vol, muted)) = set_mute(op) {
                pprintln!(
                    "volume: {vol}%{}",
                    if muted { " (muted)" } else { "" }
                );
                posix::exit(0);
            } else {
                pprintln!("volume: audio unavailable or session not authorized");
                posix::exit(1);
            }
        }
        if arg.starts_with('+') || arg.starts_with('-') {
            if let Ok(delta) = arg.parse::<i32>() {
                if let Some((vol, muted)) = adjust_volume(delta) {
                    pprintln!(
                        "volume: {vol}%{}",
                        if muted { " (muted)" } else { "" }
                    );
                    posix::exit(0);
                } else {
                    pprintln!("volume: audio unavailable or session not authorized");
                    posix::exit(1);
                }
            }
        }
        if let Ok(pct) = arg.parse::<u32>() {
            if let Some((applied, muted)) = set_volume(pct) {
                pprintln!(
                    "volume: set to {applied}%{}",
                    if muted { " (muted)" } else { "" }
                );
                posix::exit(0);
            } else {
                pprintln!("volume: audio unavailable or session not authorized");
                posix::exit(1);
            }
        }
        pprintln!("usage: volume [0..100 | +N | -N | mute | unmute | toggle | beep]");
        posix::exit(2);
    }

    match query_info() {
        Some(info) => {
            pprintln!(
                "Audio: driver={} rate={}Hz {}ch volume={}%{} running={} queued={} played={} irqs={} underruns={}",
                if info.hw_present { "intel_hda" } else { "virtual" },
                info.sample_rate,
                info.channels,
                info.volume_pct,
                if info.muted { " (muted)" } else { "" },
                info.stream_running,
                info.queued_frames,
                info.frames_played,
                info.irq_count,
                info.underruns,
            );
        }
        None => {
            pprintln!("volume: audio unavailable or session not authorized");
            posix::exit(1);
        }
    }
    posix::exit(0);
}
