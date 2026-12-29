//! SBC source for the negotiated A2DP formats. See Bluetooth SIG
//! [A2DP 1.4.1](https://www.bluetooth.com/specifications/specs/advanced-audio-distribution-profile/)
//! Appendix B, especially B.4 (bitstream), B.6.3 (allocation) and B.7 (encoding).

use super::{sbc, Error, Mode, Sbc};
use filter::{analyze, FRACTION};

mod filter;
#[cfg(test)]
mod tests;

type Bands = [[[i32; 16]; 8]; 2]; // channel, subband, block
type Factors = [[u8; 8]; 2];

/// One encoder per stream. Preserve the filter history across consecutive frames.
pub struct Encoder {
    config: Sbc,
    history: [[i16; 80]; 2],
}

impl Encoder {
    pub fn new(config: Sbc) -> Result<Self, Error> {
        // Share the negotiation limits even for manually constructed configs.
        if sbc::select(&config.services()) != Ok(Some(config)) {
            return Err(Error::Unsupported);
        }
        Ok(Self {
            config,
            history: [[0; 80]; 2],
        })
    }

    /// Input is left/right signed PCM at the configured sample rate. A mono
    /// stream averages the two channels. A short output does not consume PCM.
    pub fn encode(&mut self, pcm: &[[i16; 2]; 128], out: &mut [u8]) -> Result<usize, Error> {
        let cfg = self.config;
        let frame = out.get_mut(..cfg.frame_len()).ok_or(Error::Overflow)?;
        let channels = if cfg.mode == Mode::Mono { 1 } else { 2 };
        let mut bands: Bands = [[[0; 16]; 8]; 2];
        for (ch, lane) in bands[..channels].iter_mut().enumerate() {
            for (block, pairs) in pcm.as_chunks::<8>().0.iter().enumerate() {
                let input = pairs.map(|pair| {
                    if channels == 1 {
                        ((i32::from(pair[0]) + i32::from(pair[1])) / 2) as i16
                    } else {
                        pair[ch]
                    }
                });
                for (band, value) in lane.iter_mut().zip(analyze(&mut self.history[ch], input)) {
                    band[block] = value;
                }
            }
        }
        let mut factors =
            core::array::from_fn(|ch| core::array::from_fn(|band| scale(&bands[ch][band])));
        frame[..3].copy_from_slice(&[0x9c, cfg.header(), cfg.bitpool]);
        let mut pos = 4;
        if cfg.mode == Mode::JointStereo {
            frame[pos] = join(&mut bands, &mut factors);
            pos += 1;
        }
        for channel in &factors[..channels] {
            for pair in channel.as_chunks::<2>().0 {
                frame[pos] = (pair[0] << 4) | pair[1];
                pos += 1;
            }
        }
        frame[3] = cfg.crc(frame);
        let bits = allocate(&factors, channels, cfg.bitpool);
        // Wire order is block, channel, subband. Fewer than eight bits carry
        // over and a quantized sample needs at most 16, so a u32 suffices.
        let mut pending = 0u32;
        let mut held = 0;
        for block in 0..16 {
            for (ch, lane) in bands[..channels].iter().enumerate() {
                for (sb, band) in lane.iter().enumerate() {
                    let width = bits[sb * channels + ch];
                    if width != 0 {
                        pending =
                            (pending << width) | quantize(band[block], factors[ch][sb], width);
                        held += width;
                        while held >= 8 {
                            held -= 8;
                            frame[pos] = (pending >> held) as u8;
                            pos += 1;
                        }
                    }
                }
            }
        }
        debug_assert_eq!((pos, held), (frame.len(), 0));
        Ok(pos)
    }
}

fn scale(samples: &[i32; 16]) -> u8 {
    let peak = samples.iter().map(|x| x.unsigned_abs()).max().unwrap_or(0);
    // The quantizer range is 2^(scale+1), strictly above the peak.
    (peak >> FRACTION).max(1).ilog2() as u8
}

fn join([left, right]: &mut Bands, factors: &mut Factors) -> u8 {
    let mut mask = 0;
    // SBC reserves the last flag, so band 7 always remains independent.
    for (sb, (l, r)) in left.iter_mut().zip(right).take(7).enumerate() {
        let mid = core::array::from_fn(|i| (l[i] + r[i]) / 2);
        let side = core::array::from_fn(|i| (l[i] - r[i]) / 2);
        let (m, s) = (scale(&mid), scale(&side));
        if m + s < factors[0][sb] + factors[1][sb] {
            *l = mid;
            *r = side;
            factors[0][sb] = m;
            factors[1][sb] = s;
            mask |= 0x80 >> sb;
        }
    }
    mask
}

fn quantize(value: i32, scale: u8, width: u8) -> u32 {
    let shift = FRACTION + u32::from(scale) + 1;
    let biased = i64::from(value) + (1 << shift);
    let levels = (1i64 << width) - 1;
    ((biased * levels) >> (shift + 1)) as u32
}

/// Widths in allocation order (band, then channel). Mono uses the first eight.
fn allocate(factors: &Factors, channels: usize, pool: u8) -> [u8; 16] {
    // Table 8.22 has identical offsets for 44.1 and 48 kHz.
    const OFFSET: [i8; 8] = [-4, 0, 0, 0, 0, 0, 1, 2];
    let mut need = [0i8; 16];
    let need = &mut need[..channels * 8];
    for (i, n) in need.iter_mut().enumerate() {
        let sb = i / channels;
        let scale = factors[i % channels][sb] as i8;
        let loud = scale - OFFSET[sb];
        *n = if scale == 0 {
            -5
        } else if loud > 0 {
            loud / 2
        } else {
            loud
        };
    }

    // Find the lowest complete slice that fits. Costs decrease monotonically
    // from 16 bits per band to zero over the full need range (-5 through 9).
    let width = |n: i8, cut: i8| {
        if n - cut < 2 {
            0
        } else {
            (n - cut).min(16) as u8
        }
    };
    let (mut low, mut high) = (-21, 9);
    while high - low > 1 {
        let cut = low + (high - low) / 2;
        let cost: u16 = need.iter().map(|&n| u16::from(width(n, cut))).sum();
        if cost > u16::from(pool) {
            low = cut;
        } else {
            high = cut;
        }
    }
    let mut bits = [0; 16];
    let mut left = pool;
    for (b, &n) in bits.iter_mut().zip(need.iter()) {
        *b = width(n, high);
        left -= *b;
    }
    // The partial slice gives priority to already active bands and bands
    // entering with two bits. A single leftover bit goes to the first fit.
    for (b, &n) in bits.iter_mut().zip(need.iter()) {
        if left > 0 && (2..16).contains(b) {
            *b += 1;
            left -= 1;
        } else if left >= 2 && n == high + 1 {
            *b = 2;
            left -= 2;
        }
    }
    if left != 0 {
        debug_assert_eq!(left, 1);
        if let Some(b) = bits[..need.len()].iter_mut().find(|b| **b < 16) {
            *b += 1;
        }
    }
    bits
}
