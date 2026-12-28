//! Guest side of tools/test_framecheck.py. Synthetic codec data and fresh
//! test-only grants arrive over an isolated QEMU console. Never installed.
#![no_std]
#![no_main]
extern crate alloc;
use alloc::{format, vec, vec::Vec};
use corgos_net::pki::{decode_base64, encode_base64};
use corgos_rtc::{
    encode, opus,
    protected::{
        bridge::{self, Authority},
        Codec, Keys,
    },
    Decoder, Result,
};
use libposix::{self as posix, pprintln};
const ALICE: &str = "@synthetic:test:CAM";
const BOB: &str = "@test:test:BOB";

fn input(limit: usize) -> Result<Vec<u8>> {
    pprintln!("WAIT");
    let mut line = Vec::with_capacity(limit);
    loop {
        let mut bytes = [0u8; 128];
        let n = posix::read(0, &mut bytes);
        if n <= 0 {
            return Err("read");
        }
        for &value in &bytes[..n as usize] {
            if value == b'\n' || value == b'\r' {
                return Ok(line);
            }
            if line.len() == limit || !value.is_ascii_graphic() {
                return Err("invalid test input");
            }
            line.push(value);
        }
    }
}

fn keys() -> Result<(Keys, Keys)> {
    let mut seed = input(87)?;
    let base = core::str::from_utf8(&seed).map_err(|_| "invalid input")?;
    let (key, curve) = base.split_once(',').ok_or("bad input")?;
    let mut tx = Keys::default();
    let mut rx = Keys::default();
    let peers = [ALICE.into()];
    for (keys, direction) in [(&mut tx, "tx"), (&mut rx, "rx")] {
        let local = if direction == "tx" { ALICE } else { BOB };
        let auth = Authority {
            owner: 42,
            generation: 9,
            expires_ms: 15_000,
            room: "!test:test",
            local,
            peers: if local == BOB { &peers } else { &[] },
        };
        let mut grant = format!(
            "key-v1\0{}\0{}\0{}\0{direction}\0!test:test\0CAM\0@synthetic:test\0CAM\0{curve}\0{ALICE}\0{}\0{key}",
            auth.owner, auth.generation, auth.expires_ms, 255
        ).into_bytes();
        keys.install(bridge::parse(&grant, &auth, 1000)?, 1000)?;
        grant.fill(0);
        core::hint::black_box(&grant);
    }
    seed.fill(0);
    core::hint::black_box(&seed);
    Ok((tx, rx))
}

fn check() -> Result<()> {
    let (mut tx, mut rx) = keys()?;
    let mut pcm = [0; 960];
    pcm[200] = 25000;
    pcm[540] = -25000;
    let mut audio = vec![0; 1200];
    let len = opus::Encoder::new()?.encode(&pcm, &mut audio)?;
    audio.truncate(len);
    let mut vp8 = encode::Encoder::new(320, 240, 30, 450)?;
    let mut key = Vec::new();
    let mut delta = Vec::new();
    let mut image = vec![0x183868; 320 * 240];
    vp8.encode(&image, true, &mut key)?;
    for row in image.as_chunks_mut::<320>().0.iter_mut().skip(60).take(100) {
        row[30..126].fill(0xf06020);
    }
    vp8.encode(&image, false, &mut delta)?;
    if key.first().is_none_or(|b| b & 1 != 0) || delta.first().is_none_or(|b| b & 1 != 1) {
        return Err("not key + delta");
    }
    let frames = [
        (Codec::Opus, audio.as_slice(), 10, 1000, "opus"),
        (Codec::Vp8, key.as_slice(), 11, 2000, "key"),
        (Codec::Vp8, delta.as_slice(), 11, 5000, "delta"),
    ];
    for (codec, frame, id, timestamp, kind) in frames {
        let encrypted = tx.encrypt(codec, id, timestamp, frame, 1001)?;
        pprintln!(
            "FRAME {kind} {} {}",
            encode_base64(frame),
            encode_base64(&encrypted)
        );
    }
    let mut video = Decoder::new()?;
    let mut out = Vec::new();
    for (codec, expected, _, _, _) in frames {
        let packet = decode_base64(core::str::from_utf8(&input(8192)?).map_err(|_| "format")?)
            .ok_or("decode")?;
        let plain = rx.decrypt(codec, &packet, 1100)?;
        if plain != expected || rx.decrypt(codec, &packet, 1101).is_ok() {
            return Err("mismatch or replay");
        }
        if codec == Codec::Vp8 {
            if video.decode(&plain, &mut out)? != Some((320, 240)) {
                return Err("no vp8");
            }
        } else {
            let mut pulse = [0; 1920];
            if opus::Decoder::new()?.decode(&plain, &mut pulse)? != 960
                || !pulse.iter().any(|v| v.unsigned_abs() > 64)
            {
                return Err("bad pulse");
            }
        }
    }
    if (out[96 * 320 + 48] >> 16) & 255 < 210 {
        return Err("wrong video");
    }
    rx.revoke();
    if rx.active(1102) || tx.active(15_000) {
        return Err("revocation");
    }
    Ok(())
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_: u64) -> ! {
    if posix::set_tty_mode(0, false, false) < 0 {
        posix::exit(1);
    }
    let result = check();
    posix::set_tty_mode(0, true, true);
    if let Err(err) = result {
        pprintln!("FAILED {err}");
        posix::exit(1);
    }
    pprintln!("framecheck passed");
    posix::exit(0);
}
