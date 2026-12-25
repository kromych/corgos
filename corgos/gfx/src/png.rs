//! Minimal 24-bit RGB PNG encoder (`#![forbid(unsafe_code)]`) backed by `miniz_oxide`
//! zlib compression for live compositor and hardware VRAM screenshot capture.

#![forbid(unsafe_code)]

use alloc::vec::Vec;

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(tag);
    out.extend_from_slice(payload);
    let crc = crc32_ieee(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Encode a `width x height` packed `0xAARRGGBB` pixel slice into a valid 8-bit RGB PNG.
pub fn encode_argb_png(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || pixels.len() < w.saturating_mul(h) {
        return Vec::new();
    }
    // Build raw scanlines with PNG filter type 1 (Sub) for high UI compression ratios.
    let stride_bytes = 1 + w * 3;
    let mut raw = Vec::with_capacity(h * stride_bytes);
    for y in 0..h {
        raw.push(1u8); // Filter type 1 = Sub
        let row = &pixels[y * w..y * w + w];
        let mut prev_r = 0u8;
        let mut prev_g = 0u8;
        let mut prev_b = 0u8;
        for &px in row {
            let r = ((px >> 16) & 0xFF) as u8;
            let g = ((px >> 8) & 0xFF) as u8;
            let b = (px & 0xFF) as u8;
            raw.push(r.wrapping_sub(prev_r));
            raw.push(g.wrapping_sub(prev_g));
            raw.push(b.wrapping_sub(prev_b));
            prev_r = r;
            prev_g = g;
            prev_b = b;
        }
    }
    let idat = miniz_oxide::deflate::compress_to_vec_zlib(&raw, 4);
    let mut out = Vec::with_capacity(64 + idat.len());
    out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 2; // truecolor RGB
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;
    push_chunk(&mut out, b"IHDR", &ihdr);
    push_chunk(&mut out, b"IDAT", &idat);
    push_chunk(&mut out, b"IEND", &[]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blit::rgb;
    use alloc::vec;

    #[test]
    fn test_encode_argb_png_roundtrip() {
        let pixels = vec![
            rgb(0x11, 0x22, 0x33),
            rgb(0x44, 0x55, 0x66),
            rgb(0xAA, 0xBB, 0xCC),
            rgb(0xFF, 0x00, 0x80),
        ];
        let png = encode_argb_png(&pixels, 2, 2);
        assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 2);
        assert_eq!(u32::from_be_bytes(png[20..24].try_into().unwrap()), 2);

        // Locate IDAT chunk and verify zlib decompression matches Sub-filtered RGB bytes.
        let idat_len = u32::from_be_bytes(png[33..37].try_into().unwrap()) as usize;
        assert_eq!(&png[37..41], b"IDAT");
        let inflated =
            miniz_oxide::inflate::decompress_to_vec_zlib(&png[41..41 + idat_len]).unwrap();
        assert_eq!(inflated.len(), 2 * (1 + 6));
        assert_eq!(inflated[0], 1); // Sub filter
        assert_eq!(&inflated[1..4], &[0x11, 0x22, 0x33]);
        assert_eq!(
            &inflated[4..7],
            &[
                0x44u8.wrapping_sub(0x11),
                0x55u8.wrapping_sub(0x22),
                0x66u8.wrapping_sub(0x33),
            ]
        );
    }
}
