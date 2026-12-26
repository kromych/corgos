//! PNG screenshot encoder and bounded 8-bit noninterlaced picture decoder.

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

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = i16::from(a) + i16::from(b) - i16::from(c);
    let (da, db, dc) = (
        (p - i16::from(a)).abs(),
        (p - i16::from(b)).abs(),
        (p - i16::from(c)).abs(),
    );
    if da <= db && da <= dc {
        a
    } else if db <= dc {
        b
    } else {
        c
    }
}

fn next_chunk<'a>(src: &mut &'a [u8]) -> crate::picture::Result<(&'a [u8], &'a [u8])> {
    use crate::picture::INVALID;
    if src.len() < 12 {
        return Err(INVALID);
    }
    let n = u32::from_be_bytes(src[..4].try_into().unwrap()) as usize;
    if n > src.len() - 12 || crc32_ieee(&src[4..8 + n]).to_be_bytes() != src[8 + n..12 + n] {
        return Err(INVALID);
    }
    let (chunk, tail) = src.split_at(n + 12);
    *src = tail;
    Ok((&chunk[4..8], &chunk[8..8 + n]))
}

pub(crate) fn decode_png(mut src: &[u8]) -> crate::picture::Result<crate::picture::Picture> {
    use crate::picture::{buffer, dimensions, Picture, INVALID};
    let (tag, hdr) = next_chunk(&mut src)?;
    if tag != b"IHDR" || hdr.len() != 13 {
        return Err(INVALID);
    }
    let width = u32::from_be_bytes(hdr[..4].try_into().unwrap()) as usize;
    let height = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
    dimensions(width, height)?;
    if hdr[8] != 8 || hdr[10..] != [0, 0, 0] {
        return Err("requires an 8-bit noninterlaced PNG");
    }
    let kind = hdr[9];
    let bpp = match kind {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return Err(INVALID),
    };

    // Borrow consecutive IDAT payloads. This avoids a second copy of up to
    // 16 MiB and a series of reallocations while inflating large screenshots.
    let mut data = Vec::new();
    let mut ended = false;
    let mut palette = &[][..];
    let mut alpha = &[][..];
    let mut chunks = 1;
    loop {
        chunks += 1;
        if chunks > 8192 {
            return Err(INVALID);
        }
        let (tag, body) = next_chunk(&mut src)?;
        let n = body.len();
        match tag {
            b"PLTE" if data.is_empty() && palette.is_empty() && alpha.is_empty() => {
                if !matches!(kind, 2 | 3 | 6) || !(3..=768).contains(&n) || !n.is_multiple_of(3) {
                    return Err(INVALID);
                }
                palette = body;
            }
            b"tRNS" if data.is_empty() && alpha.is_empty() => {
                match kind {
                    0 if n == 2 && body[0] == 0 => (),
                    2 if n == 6 && body[0] | body[2] | body[4] == 0 => (),
                    3 if n > 0 && n <= palette.len() / 3 => (),
                    _ => return Err(INVALID),
                }
                alpha = body;
            }
            b"IDAT" if !ended && (kind != 3 || !palette.is_empty()) => {
                data.try_reserve(1)
                    .map_err(|_| "not enough memory for image")?;
                data.push(body);
            }
            b"IEND" if n == 0 && src.is_empty() && !data.is_empty() => break,
            _ if tag[0].is_ascii_lowercase() => ended = !data.is_empty(),
            _ => return Err(INVALID),
        }
    }
    if data.iter().all(|chunk| chunk.is_empty()) {
        return Err(INVALID);
    }
    let pitch = 1 + width * bpp;
    let limit = pitch * height;
    // Leave one spare byte so an IDAT split immediately before the end
    // marker returns NeedsMoreInput rather than HasMoreOutput. The exact
    // size check below still rejects even one extra decoded byte.
    let mut raw = buffer(limit + 1)?;
    raw.resize(limit + 1, 0);
    let written = miniz_oxide::inflate::decompress_slice_iter_to_slice(
        &mut raw,
        data.into_iter(),
        true,
        false,
    )
    .map_err(|_| INVALID)?;
    if written != limit {
        return Err(INVALID);
    }
    let mut pixels = buffer(width * height)?;
    for y in 0..height {
        let base = y * pitch;
        let filter = raw[base];
        for offset in 1..pitch {
            let i = base + offset;
            let a = if offset > bpp { raw[i - bpp] } else { 0 };
            let b = if y > 0 { raw[i - pitch] } else { 0 };
            let c = if offset > bpp && y > 0 {
                raw[i - pitch - bpp]
            } else {
                0
            };
            let predictor = match filter {
                0 => 0,
                1 => a,
                2 => b,
                3 => ((u16::from(a) + u16::from(b)) / 2) as u8,
                4 => paeth(a, b, c),
                _ => return Err(INVALID),
            };
            raw[i] = raw[i].wrapping_add(predictor);
        }
        for p in raw[base + 1..base + pitch].chunks_exact(bpp) {
            let argb = match kind {
                0 => [if alpha == [0, p[0]] { 0 } else { 255 }, p[0], p[0], p[0]],
                2 => [
                    if alpha == [0, p[0], 0, p[1], 0, p[2]] {
                        0
                    } else {
                        255
                    },
                    p[0],
                    p[1],
                    p[2],
                ],
                3 => {
                    let i = p[0] as usize;
                    let rgb = palette.get(i * 3..i * 3 + 3).ok_or(INVALID)?;
                    [*alpha.get(i).unwrap_or(&255), rgb[0], rgb[1], rgb[2]]
                }
                4 => [p[1], p[0], p[0], p[0]],
                _ => [p[3], p[0], p[1], p[2]],
            };
            pixels.push(u32::from_be_bytes(argb));
        }
    }
    Ok(Picture {
        width,
        height,
        pixels,
    })
}

#[cfg(test)]
mod decoder_tests {
    use super::*;
    use crate::picture::Picture;
    use miniz_oxide::deflate::compress_to_vec_zlib;

    fn start(w: u32, h: u32, kind: u8) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut header = [0; 13];
        header[..4].copy_from_slice(&w.to_be_bytes());
        header[4..8].copy_from_slice(&h.to_be_bytes());
        header[8] = 8;
        header[9] = kind;
        push_chunk(&mut png, b"IHDR", &header);
        png
    }

    #[test]
    fn any_idat_split_preserves_paeth_and_transparency() {
        let bytes =
            compress_to_vec_zlib(&[0, 2, 12, 22, 4, 17, 19, 4, 10, 250, 62, 44, 255, 171], 2);
        for i in 0..=bytes.len() {
            let mut png = start(2, 2, 2);
            push_chunk(&mut png, b"tRNS", &[0, 12, 0, 6, 0, 84]);
            push_chunk(&mut png, b"IDAT", &bytes[..i]);
            push_chunk(&mut png, b"IDAT", &bytes[i..]);
            push_chunk(&mut png, b"IEND", &[]);
            assert_eq!(
                Picture::decode(&png)
                    .unwrap_or_else(|e| panic!("split at {i} of {}: {e}", bytes.len()))
                    .pixels,
                [0xff020c16, 0xff041113, 0x000c0654, 0xff380bff],
                "split at {i}"
            );
        }
    }

    #[test]
    fn reject_invalid_chunk_order_lengths_and_expansion() {
        let invalid = |mut png: Vec<u8>, bytes: &[u8]| {
            push_chunk(&mut png, b"IDAT", &compress_to_vec_zlib(bytes, 2));
            push_chunk(&mut png, b"IEND", &[]);
            assert!(Picture::decode(&png).is_err());
        };
        invalid(start(1, 1, 0), &[0; 1024]);
        invalid(start(2, 1, 0), &[0, 0]);
        invalid(start(8192, 1025, 0), &[0, 0]);
        let mut png = start(1, 1, 0);
        push_chunk(&mut png, b"tRNS", &[1]);
        invalid(png, &[0, 0]);
        let mut png = start(1, 1, 3);
        push_chunk(&mut png, b"PLTE", &[1, 2, 3]);
        invalid(png.clone(), &[0, 1]); // index past the palette
        push_chunk(&mut png, b"tRNS", &[0, 255]);
        invalid(png, &[0, 0]);
        let mut png = start(1, 1, 0);
        push_chunk(&mut png, b"IDAT", &[]);
        push_chunk(&mut png, b"tEXt", b"key\0text");
        invalid(png, &[0, 0]);
    }

    #[test]
    fn screenshot_roundtrip_and_truncation() {
        let colors = [0xff123456, 0xffab0023, 0xffaaff33, 0xffbb1907];
        let bytes = encode_argb_png(&colors, 2, 2);
        let pic = Picture::decode(&bytes).unwrap();
        assert_eq!(pic.pixels, colors);
        assert_eq!(pic.fit(400, 180), (180, 180));
        for len in 0..bytes.len() {
            assert!(Picture::decode(&bytes[..len]).is_err());
        }
        for i in 0..bytes.len() {
            let mut broken = bytes.clone();
            broken[i] ^= 1;
            assert!(Picture::decode(&broken).is_err());
        }
    }

    #[test]
    fn bounded_filters_alpha_and_palette() {
        for filter in 0..=5 {
            let mut png = start(1, 1, 3);
            push_chunk(&mut png, b"PLTE", &[90, 30, 40]);
            push_chunk(&mut png, b"tRNS", &[0]);
            push_chunk(
                &mut png,
                b"IDAT",
                &miniz_oxide::deflate::compress_to_vec_zlib(&[filter, 0], 2),
            );
            push_chunk(&mut png, b"IEND", &[]);
            if filter == 5 {
                assert!(Picture::decode(&png).is_err());
            } else {
                assert_eq!(
                    Picture::decode(&png).unwrap().sample(0, 0, 1, 1),
                    0xffb4b4b4
                );
            }
        }
    }
}
