//! Voice recording formats for the console microphone (48 kHz, mono).
use sori_mp3_core::{
    bitio::BitWriter,
    fmath::sqrt_f32,
    mdct::{alias_butterflies, cos72, imdct36_m, AliasDirection, WIN_LONG},
    pow::gain,
    synth::{ncoef, D},
    tables::{big_value_codes, LINBITS},
};

pub const RATE: usize = 48_000;

/// WAVE_FORMAT_PCM, signed little endian, one 16-bit channel.
pub fn wav_header(samples: usize) -> Option<[u8; 44]> {
    let len = u32::try_from(samples).ok()?.checked_mul(2)?;
    let mut h = [0; 44];
    h[..4].copy_from_slice(b"RIFF");
    h[4..8].copy_from_slice(&len.checked_add(36)?.to_le_bytes());
    h[8..16].copy_from_slice(b"WAVEfmt ");
    h[16..20].copy_from_slice(&16u32.to_le_bytes());
    h[20..22].copy_from_slice(&1u16.to_le_bytes());
    h[22..24].copy_from_slice(&1u16.to_le_bytes());
    h[24..28].copy_from_slice(&(RATE as u32).to_le_bytes());
    h[28..32].copy_from_slice(&(RATE as u32 * 2).to_le_bytes());
    h[32..34].copy_from_slice(&2u16.to_le_bytes());
    h[34..36].copy_from_slice(&16u16.to_le_bytes());
    h[36..40].copy_from_slice(b"data");
    h[40..].copy_from_slice(&len.to_le_bytes());
    Some(h)
}

pub const MP3_SAMPLES: usize = 1152;
pub const MP3_BYTES: usize = 576; // 192 kbit/s * 24 ms
const SUBBANDS: usize = 16; // retain 0..12 kHz
const LINES: usize = 18 * SUBBANDS;
const MAX_BITS: usize = (MP3_BYTES - 4 - 17) * 4;

/// MPEG-1 Layer III speech encoder. Two independent long-block granules
/// per frame, no reservoir, no inter-frame dependencies in the bitstream.
/// The analysis filter and MDCT overlap do span input blocks.
pub struct VoiceEncoder {
    history: [f32; 512],
    overlap: [[f32; 18]; SUBBANDS],
}

impl Default for VoiceEncoder {
    fn default() -> Self {
        Self {
            history: [0.; 512],
            overlap: [[0.; 18]; SUBBANDS],
        }
    }
}

impl VoiceEncoder {
    /// Encode one 24 ms frame. Pad the last frame and feed an extra silent
    /// frame to drain both analysis filters at the end of a recording.
    pub fn encode(&mut self, pcm: &[i16; MP3_SAMPLES]) -> [u8; MP3_BYTES] {
        let mut side = BitWriter::with_capacity(17);
        let mut data = BitWriter::with_capacity(MP3_BYTES);
        side.write(0, 18); // main_data_begin, private, scfsi
        for block in pcm.as_chunks::<576>().0 {
            let spectrum = self.analyze(block);
            encode_granule(spectrum, &mut side, &mut data);
        }
        let mut frame = [0; MP3_BYTES];
        frame[..4].copy_from_slice(&[0xff, 0xfb, 0xb4, 0xc0]);
        frame[4..21].copy_from_slice(side.as_bytes());
        data.align_byte(false);
        frame[21..21 + data.as_bytes().len()].copy_from_slice(data.as_bytes());
        frame
    }

    fn analyze(&mut self, pcm: &[i16]) -> [f32; LINES] {
        let mut bands = [[0.; 36]; SUBBANDS];
        for (slot, chunk) in pcm.as_chunks::<32>().0.iter().enumerate() {
            self.history.copy_within(..480, 32);
            for (v, &s) in self.history.iter_mut().zip(chunk.iter().rev()) {
                *v = s as f32 / (32768. * 32.);
            }
            // ISO 11172-3 analysis window and cosine modulation. The
            // synthesis table is scaled by 32 relative to analysis.
            let mut y = [0.; 64];
            for (i, sample) in self.history.iter().enumerate() {
                y[i % 64] += sample * D[i];
            }
            for (sb, band) in bands.iter_mut().enumerate() {
                let mut sum = 0.;
                for (i, sample) in y.iter().enumerate() {
                    sum += sample * ncoef((2 * sb as i32 + 1) * (i as i32 - 16));
                }
                band[18 + slot] = if sb & slot & 1 != 0 { -sum } else { sum };
            }
        }
        let mut spectrum = [0.; LINES];
        for (sb, band) in bands.iter_mut().enumerate() {
            band[..18].copy_from_slice(&self.overlap[sb]);
            self.overlap[sb].copy_from_slice(&band[18..]);
            for (i, sample) in band.iter().enumerate() {
                let windowed = sample * WIN_LONG[0][i] / 9.;
                for k in 0..18 {
                    spectrum[18 * sb + k] += windowed * cos72(imdct36_m(i, k));
                }
            }
            if sb != 0 {
                alias_butterflies(&mut spectrum, sb, AliasDirection::Encoder);
            }
        }
        spectrum
    }
}

fn three_quarters(value: f32) -> f32 {
    sqrt_f32(value * sqrt_f32(value))
}

fn encode_granule(spectrum: [f32; LINES], side: &mut BitWriter, data: &mut BitWriter) {
    let magnitudes = spectrum.map(|s| three_quarters(s.abs()));
    // All three regions use the same escape table. Choose the smallest
    // global step which fits this granule's budget, without borrowing bits.
    let quantize = |g: u32| {
        let scale = 1. / three_quarters(gain(g as i32 - 210));
        magnitudes.map(|v| (v * scale + 0.4054) as u16)
    };
    let (mut lo, mut hi) = (0, 255);
    while lo < hi {
        let g = (lo + hi) / 2;
        if pairs(&quantize(g), &spectrum, None).0 > MAX_BITS {
            lo = g + 1;
        } else {
            hi = g;
        }
    }
    let (bits, count, table) = pairs(&quantize(lo), &spectrum, Some(data));
    debug_assert!(bits <= MAX_BITS);
    side.write(bits as u32, 12);
    side.write(count as u32, 9);
    side.write(lo, 8);
    side.write(0, 5); // no scalefactors, no window switching
    for _ in 0..3 {
        side.write(table as u32, 5);
    }
    side.write(7, 4);
    side.write(5, 3);
    side.write(0, 3); // preflag, scalefac_scale, count1table_select
}

/// Count or write Huffman big_values and their escape and sign bits.
/// All tables from 24 through 31 share one codebook and differ in linbits.
fn pairs(
    q: &[u16; LINES],
    spectrum: &[f32; LINES],
    mut out: Option<&mut BitWriter>,
) -> (usize, usize, usize) {
    let max = q.iter().copied().max().unwrap_or(0);
    let Some(table) = (24..=31).find(|&i| max < 15 + (1 << LINBITS[i])) else {
        return (usize::MAX, 0, 0);
    };
    let codes = big_value_codes(table).unwrap();
    let extra = LINBITS[table] as u32;
    let count = q.iter().rposition(|&v| v != 0).map_or(0, |i| i / 2 + 1);
    let mut bits = 0;
    let mut emit = |v, n| {
        bits += n as usize;
        if let Some(w) = out.as_mut() {
            w.write(v, n);
        }
    };
    for i in (0..2 * count).step_by(2) {
        let index = q[i].min(15) * 16 + q[i + 1].min(15);
        let (len, code) = codes[index as usize];
        emit(code, len as u32);
        for j in i..i + 2 {
            if q[j] >= 15 {
                emit((q[j] - 15) as u32, extra);
            }
            if q[j] != 0 {
                emit((spectrum[j] < 0.) as u32, 1);
            }
        }
    }
    (bits, count, table)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mp3::Mp3StreamDecoder;

    #[test]
    fn wave_lengths() {
        let h = wav_header(RATE).unwrap();
        assert_eq!(u32::from_le_bytes(h[4..8].try_into().unwrap()), 96_036);
        assert_eq!(&h[8..16], b"WAVEfmt ");
        assert_eq!(u32::from_le_bytes(h[40..].try_into().unwrap()), 96_000);
        assert_eq!(wav_header(usize::MAX), None);
    }

    fn round_trip(input: &[i16]) -> Vec<i16> {
        let mut enc = VoiceEncoder::default();
        let mut file = Vec::new();
        for frame in input.as_chunks::<MP3_SAMPLES>().0 {
            file.extend_from_slice(&enc.encode(frame));
        }
        file.extend_from_slice(&enc.encode(&[0; MP3_SAMPLES]));
        let mut dec = Mp3StreamDecoder::from_bytes(file).unwrap();
        assert_eq!(dec.sample_rate(), RATE as u32);
        let mut pcm = Vec::new();
        let mut mono = Vec::new();
        while dec.decode_chunk(&mut pcm, 4608).is_some() {
            mono.extend(
                pcm.as_chunks::<4>()
                    .0
                    .iter()
                    .map(|s| i16::from_le_bytes([s[0], s[1]])),
            );
        }
        assert_eq!(mono.len(), input.len() + MP3_SAMPLES);
        mono
    }

    #[test]
    fn mp3_silence_and_full_scale_noise() {
        assert!(round_trip(&[0; 4608]).iter().all(|&v| v == 0));
        let mut seed = 123u32;
        let noise: Vec<_> = (0..4608)
            .map(|_| {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                (seed >> 16) as i16
            })
            .collect();
        assert!(round_trip(&noise).iter().any(|v| v.unsigned_abs() > 5000));
    }

    #[test]
    fn mp3_retains_voice_band() {
        let input: Vec<_> = (0..11520)
            .map(|i| {
                let t = i as f32 / RATE as f32;
                (13000. * (core::f32::consts::TAU * t * (200. + 9000. * t)).sin()) as i16
            })
            .collect();
        let decoded = round_trip(&input);
        let error = |delay: usize| {
            input
                .iter()
                .zip(&decoded[delay..])
                .map(|(&a, &b)| (a as f64 - b as f64).powi(2))
                .sum::<f64>()
                / input.len() as f64
        };
        assert!(error(1057).sqrt() < 150.); // analysis and synthesis filter delay
    }
}
