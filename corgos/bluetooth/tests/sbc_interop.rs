//! Offline check with a local FFmpeg installation. No devices or files.
//! cargo test --release --frozen -p corgos_bluetooth --test sbc_interop -- --ignored --nocapture

use corgos_bluetooth::a2dp::{Encoder, Mode, Sbc};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const SAMPLES: usize = 16 * 128;

fn decode(encoded: Vec<u8>, rate: u32) -> Vec<i16> {
    // Keep the decoder's channel count. A wrong rate in the SBC header
    // causes resampling and fails the decoded sample count as well.
    let mut child = Command::new("ffmpeg")
        .args([
            "-nostdin", "-v", "error", "-xerror", "-f", "sbc", "-i", "pipe:0",
        ])
        .args(["-ar", &rate.to_string(), "-f", "s16le", "pipe:1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("install FFmpeg with SBC decoding support to run this test");
    // Neither a full pipe nor a stalled decoder may block the timeout.
    let mut input = child.stdin.take().unwrap();
    let output = child.stdout.take().unwrap();
    let writer = thread::spawn(move || input.write_all(&encoded));
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        output
            .take((SAMPLES * 4 + 1) as u64)
            .read_to_end(&mut bytes)
            .unwrap();
        bytes
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "FFmpeg failed with {status}");
            if writer.is_finished() && reader.is_finished() {
                break;
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("FFmpeg decode timed out");
        }
        thread::sleep(Duration::from_millis(10));
    }
    writer.join().unwrap().unwrap();
    let bytes = reader.join().unwrap();
    assert_eq!(bytes.len() % 2, 0);
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&b| i16::from_le_bytes(b))
        .collect()
}

fn check_channel(cfg: Sbc, reference: &[f64], actual: &[f64]) {
    // Find the analysis+synthesis delay independently for each channel.
    let x = &reference[..SAMPLES - 96];
    let energy: f64 = x.iter().map(|s| s * s).sum();
    let (delay, correlation, gain) = actual
        .windows(x.len())
        .enumerate()
        .map(|(delay, y)| {
            let cross: f64 = x.iter().zip(y).map(|(a, b)| a * b).sum();
            let power: f64 = y.iter().map(|s| s * s).sum();
            (
                delay,
                cross / (energy * power).sqrt(),
                (power / energy).sqrt(),
            )
        })
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .unwrap();
    eprintln!("{cfg:?} delay={delay} correlation={correlation:.4} gain={gain:.4}");
    assert_eq!(delay, 73);
    assert!(correlation > 0.93);
    assert!((0.9..=1.1).contains(&gain));
}

#[test]
#[ignore = "requires the local ffmpeg executable with the raw SBC demuxer and decoder"]
fn decode_source_with_ffmpeg() {
    // Repeatable noise. A shared prefix exercises joint coding, followed by
    // independent channels so a swap, inversion or collapsed stereo fails.
    let mut seed = 31u32;
    let mut previous = [0i16; 2];
    let mut pcm = [[0i16; 2]; SAMPLES];
    for (i, pair) in pcm.iter_mut().enumerate() {
        for (sample, last) in pair.iter_mut().zip(&mut previous) {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let noise = (seed >> 18) as i16 - 8192;
            *sample = noise + *last;
            *last = noise;
        }
        if i < 256 {
            pair[1] = pair[0];
        }
    }
    for sample_rate in [44_100, 48_000] {
        for mode in [Mode::Mono, Mode::Stereo, Mode::JointStereo] {
            let mono = mode == Mode::Mono;
            let base = if mono { 29 } else { 51 };
            let bitpool = base + if sample_rate == 44_100 { 2 } else { 0 };
            let cfg = Sbc {
                sample_rate,
                mode,
                bitpool,
            };
            let mut encoder = Encoder::new(cfg).unwrap();
            let mut encoded = Vec::new();
            for block in pcm.as_chunks::<128>().0 {
                let mut frame = [0; 119];
                let n = encoder.encode(block, &mut frame).unwrap();
                assert_eq!(n, cfg.frame_len());
                encoded.extend_from_slice(&frame[..n]);
            }
            if mode == Mode::JointStereo {
                assert_ne!(encoded[4] & 0xfe, 0);
            }
            let decoded = decode(encoded, sample_rate);
            let channels = if mono { 1 } else { 2 };
            assert_eq!(decoded.len(), SAMPLES * channels);
            for ch in 0..channels {
                let x: Vec<_> = pcm
                    .iter()
                    .map(|p| {
                        if mono {
                            f64::from((p[0] + p[1]) / 2)
                        } else {
                            f64::from(p[ch])
                        }
                    })
                    .collect();
                let y: Vec<_> = decoded
                    .chunks_exact(channels)
                    .map(|p| f64::from(p[ch]))
                    .collect();
                check_channel(cfg, &x, &y);
            }
        }
    }
}
