//! Pinned direct calls. No camera or raw audio capability is needed.
use super::{
    lan::{confirmed, console, display, KEY_TAG},
    peer::{self, Socket, END, MS},
    posix, preview,
    speaker::Speaker,
    sys,
};
use alloc::format;
use corgos_abi::{
    microphone as mic,
    posix::{EACCES, EAGAIN, EBUSY, EINTR, ENODEV, EOPNOTSUPP, ETIMEDOUT},
};
use corgos_net::snout::{Call, LIMIT_MS, VOICE_PACKET};
use corgos_rtc::{opus, playout::Buffer};

type Result<T> = core::result::Result<T, &'static str>;
const MUTED: &str = "Mic muted. [M] Request microphone   [Q] Hang up\n";

struct Input {
    microphone: posix::Microphone,
    encoder: opus::Encoder,
    active: bool,
}

fn mic_error(error: i32) -> Result<()> {
    match -error {
        EINTR => return Err(END),
        EACCES | ETIMEDOUT => {}
        ENODEV | EOPNOTSUPP | EBUSY => display("Microphone unavailable. ")?,
        _ => return Err("cannot start microphone"),
    }
    display(MUTED)
}

fn outgoing(input: &mut Option<Input>, packet: &mut [u8; VOICE_PACKET]) -> Result<usize> {
    // seriald owns all console input during the physical challenge.
    if let Some(v) = input.as_mut().filter(|v| !v.active) {
        match v.microphone.try_start() {
            Ok(()) => v.active = true,
            Err(e) if e == -EAGAIN => {}
            Err(e) => {
                *input = None;
                mic_error(e)?;
            }
        }
        return Ok(0);
    }
    match preview::call_key(0, None)?.map(|k| k.command(input.is_some())) {
        Some(b'q') => return Err(END),
        Some(b'm') => {
            if input.take().is_some() {
                display(MUTED)?;
            } else {
                let encoder = opus::Encoder::new()?;
                match posix::Microphone::request() {
                    Ok(microphone) => {
                        *input = Some(Input {
                            microphone,
                            encoder,
                            active: false,
                        })
                    }
                    Err(e) => mic_error(e)?,
                }
            }
            return Ok(0);
        }
        _ => {}
    }
    let Some(v) = input else { return Ok(0) };
    let mut mono = [0; mic::FRAMES];
    let result = match v.microphone.try_read(&mut mono) {
        Ok(_) => v.encoder.encode(&mono, packet),
        Err(e) if e == -EAGAIN => Ok(0),
        Err(_) => Err("microphone lease ended"),
    };
    mono.fill(0);
    core::hint::black_box(&mono);
    result
}

#[derive(Default)]
struct Stats {
    sent: u16,
    received: u16,
    simultaneous: u16,
    played: u64,
}

pub(super) fn start(answer: bool, address: &str, path: &str, pin: &str) -> Result<()> {
    console()?;
    let (ip, port, id, peer) = peer::setup(answer, address, path, pin, KEY_TAG)?;
    let target = ip.map_or_else(
        || format!("on port {port} (all interfaces)"),
        |ip| format!("to {ip}:{port}"),
    );
    let prompt = format!(
        "Start a voice call {target} for up to 60 seconds? Mic starts muted.\nTLS 1.3   Peer SHA-256\n{pin}"
    );
    let mut summary = None;
    let result = confirmed(ip, port, &prompt, |socket| {
        display("Verifying peer...   [Q] Cancel\n")?;
        let call = Call::open_voice(socket, answer, id, peer)?;
        run(call, summary.insert(Stats::default()))
    });
    // confirmed() restores and clears the console on both normal and early exit.
    if let Some(s) = summary {
        display(&format!(
            "Voice blocks sent={} received={} simultaneous={} audio_frames={}\n",
            s.sent, s.received, s.simultaneous, s.played
        ))?;
    }
    result
}

fn run(mut call: Call<Socket>, stats: &mut Stats) -> Result<()> {
    let mut speaker = Speaker::default();
    let mut sound = Buffer::new()?;
    let mut input = None;
    let mut timestamp = 0u32;
    // Only outgoing() consumes keys, never the TCP wait while a prompt is active.
    call.wire.interrupt = Some(console);
    let mut next = sys::clock_ns();
    let end = next + u64::from(LIMIT_MS) * MS;
    call.wire.expires = end;
    display("Verified voice call. Use headphones. Mic muted. [M] Speak or mute   [Q] Hang up\n")?;
    while sys::clock_ns() < end {
        console()?;
        let mut packet = [0; VOICE_PACKET];
        let mut remote = [0; VOICE_PACKET];
        let exchange = outgoing(&mut input, &mut packet).and_then(|n| {
            call.wire.deadline = (sys::clock_ns() + 500 * MS).min(end);
            let size = call.exchange_voice(&packet[..n], &mut remote)?;
            stats.sent += u16::from(n > 0);
            // Reuse the Matrix playback clock. Missing and muted turns advance
            // time without enqueuing synthetic silence or holding the speaker.
            if size != 0 {
                let bytes = &remote[..size];
                if opus::packet_frames(bytes) != Ok(mic::FRAMES)
                    || !sound.push(stats.received, timestamp, bytes, sys::clock_ns() / MS)
                {
                    return Err("invalid Opus voice block");
                }
                stats.received += 1;
                stats.simultaneous += u16::from(n > 0);
            }
            Ok(())
        });
        packet.fill(0);
        remote.fill(0);
        core::hint::black_box((&packet, &remote));
        exchange?;
        timestamp += mic::FRAMES as u32;
        let ms = sys::clock_ns() / MS;
        speaker.update(Some(sound.reader(ms)), ms);
        if speaker.failed() {
            return Err("speaker unavailable");
        }
        stats.played = speaker.frames;
        let now = sys::clock_ns();
        next = (next + mic::PERIOD_NS).max(now);
        if now < next {
            sys::thread_sleep_ns(next - now);
        }
    }
    Ok(())
}
