use alloc::{vec, vec::Vec};

// Baseline grayscale, 8x8 blocks alternating in brightness. Each block
// encodes a DC delta of +/-64 (category 7), 24 nonzero ACs of magnitude
// one and EOB. Switch polarity every frame. Omit DHT like a UVC source.
pub(super) fn jpeg(w: u16, h: u16, polarity: usize) -> Vec<u8> {
    let mut data = vec![0xff, 0xd8, 0xff, 0xdb, 0, 67, 0];
    data.extend_from_slice(&[8; 64]);
    data.extend_from_slice(&[0xff, 0xc0, 0, 11, 8]);
    data.extend_from_slice(&h.to_be_bytes());
    data.extend_from_slice(&w.to_be_bytes());
    data.extend_from_slice(&[1, 1, 0x11, 0, 0xff, 0xda, 0, 8, 1, 1, 0, 0, 63, 0]);
    for i in 0..(usize::from(w) * usize::from(h) / 64) {
        let mut bits: u128 = if (i + polarity) & 1 == 0 {
            0xf40
        } else {
            0xf3f
        };
        for k in 0..24 {
            bits = (bits << 3) | (((i + k + polarity) & 1) as u128);
        }
        bits = (bits << 4) | 0b1010;
        for &byte in &bits.to_be_bytes()[5..] {
            data.push(byte);
            if byte == 0xff {
                data.push(0);
            }
        }
    }
    data.extend_from_slice(&[0xff, 0xd9]);
    data
}
