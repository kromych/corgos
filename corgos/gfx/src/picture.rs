//! Image decoding shared by the console and desktop viewers. All sizes
//! are checked before expanding compressed data or allocating the surface.
use alloc::vec::Vec;
use zune_core::{bytestream::ZCursor, colorspace::ColorSpace, options::DecoderOptions};
use zune_jpeg::JpegDecoder;

mod mjpeg;

pub const FILE_LIMIT: usize = 16 * 1024 * 1024;
pub(crate) const DIM_LIMIT: usize = 8192;
pub(crate) const INVALID: &str = "invalid or unsupported image";
pub(crate) type Result<T> = core::result::Result<T, &'static str>;

#[derive(Debug)]
pub struct Picture {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u32>,
}

pub(crate) fn dimensions(w: usize, h: usize) -> Result<()> {
    if w == 0 || h == 0 || w > DIM_LIMIT || h > DIM_LIMIT || w * h > 8_388_608 {
        return Err("image exceeds dimension or pixel limit");
    }
    Ok(())
}

/// Fail a large image allocation without aborting the desktop process.
pub(crate) fn buffer<T>(len: usize) -> Result<Vec<T>> {
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|_| "not enough memory for image")?;
    Ok(out)
}

impl Picture {
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() > FILE_LIMIT {
            return Err("image exceeds 16 MiB");
        }
        if data.starts_with(b"\x89PNG\r\n\x1a\n") {
            return crate::png::decode_png(&data[8..]);
        }
        Self::decode_jpeg(data, None)
    }

    /// Reserve this much extra space after the raw camera transfer window.
    pub const CAMERA_JPEG_EXTRA: usize = mjpeg::DHT.len();

    /// Decode the exact standalone JPEG to be saved. Return both the preview
    /// and the normalized bytes so displaying a photo needs no second decode.
    pub fn decode_camera_jpeg(
        frame: &mut [u8],
        len: usize,
        width: u32,
        height: u32,
    ) -> Result<(Self, &[u8])> {
        if len > corgos_abi::posix::BLK_PROC_MAX_BYTES {
            return Err(INVALID);
        }
        let jpeg = mjpeg::standalone(frame, len)?;
        let picture = Self::decode_jpeg(jpeg, Some((width as usize, height as usize)))?;
        Ok((picture, jpeg))
    }

    /// Convert one packed YUY2 frame. Each pair of pixels shares Cb and Cr.
    /// Use limited-range BT.601 for these standard-definition USB sources.
    pub fn decode_camera_yuy2(data: &[u8], width: u32, height: u32) -> Result<Self> {
        if corgos_abi::posix::camera_yuy2_len(width, height) != Some(data.len()) {
            return Err(INVALID);
        }
        let mut pixels = buffer(data.len() / 2)?;
        let channel = |n: i32| ((n + 128) >> 8).clamp(0, 255) as u8;
        for &[y0, cb, y1, cr] in data.as_chunks::<4>().0 {
            let u = i32::from(cb) - 128;
            let v = i32::from(cr) - 128;
            for y in [y0, y1] {
                let luma = 298 * (i32::from(y) - 16);
                pixels.push(crate::blit::rgb(
                    channel(luma + 409 * v),
                    channel(luma - 100 * u - 208 * v),
                    channel(luma + 516 * u),
                ));
            }
        }
        Ok(Self {
            width: width as usize,
            height: height as usize,
            pixels,
        })
    }

    fn decode_jpeg(data: &[u8], expected: Option<(usize, usize)>) -> Result<Self> {
        if !data.starts_with(&[255, 216]) {
            return Err(INVALID);
        }
        let options = DecoderOptions::default()
            .set_max_width(DIM_LIMIT)
            .set_max_height(DIM_LIMIT)
            .set_strict_mode(true)
            .jpeg_set_max_scans(64)
            .jpeg_set_out_colorspace(ColorSpace::RGB);
        let mut jpeg = JpegDecoder::new_with_options(ZCursor::new(data), options);
        jpeg.decode_headers().map_err(|_| INVALID)?;
        let (width, height) = jpeg.dimensions().ok_or(INVALID)?;
        dimensions(width, height)?;
        if expected.is_some_and(|size| size != (width, height)) {
            return Err(INVALID);
        }
        let size = jpeg.output_buffer_size().ok_or(INVALID)?;
        let mut decoded = buffer(size)?;
        decoded.resize(size, 0);
        jpeg.decode_into(&mut decoded).map_err(|_| INVALID)?;
        let color = jpeg.output_colorspace();
        drop(jpeg);
        let mut pixels = buffer(width * height)?;
        match color {
            Some(ColorSpace::Luma) => {
                pixels.extend(
                    decoded
                        .iter()
                        .map(|&l| 0xff00_0000 | (u32::from(l) * 0x010101)),
                );
            }
            Some(ColorSpace::RGB) => {
                for &[r, g, b] in decoded.as_chunks::<3>().0 {
                    pixels.push(u32::from_be_bytes([255, r, g, b]));
                }
            }
            _ => return Err(INVALID),
        }
        if pixels.len() != width * height {
            return Err(INVALID);
        }
        Ok(Self {
            width,
            height,
            pixels,
        })
    }

    /// Aspect-preserving destination size, rounded down within the viewport.
    pub fn fit(&self, w: usize, h: usize) -> (usize, usize) {
        let w = w.clamp(1, DIM_LIMIT);
        let h = h.clamp(1, DIM_LIMIT);
        if w * self.height < h * self.width {
            (w, (w * self.height / self.width).max(1))
        } else {
            ((h * self.width / self.height).max(1), h)
        }
    }

    /// Nearest sample over a neutral checkerboard. Use a common matte for
    /// alpha in the terminal and the compositor.
    pub fn sample(&self, x: usize, y: usize, w: usize, h: usize) -> u32 {
        let ix = x * self.width / w;
        let iy = y * self.height / h;
        let px = self.pixels[iy * self.width + ix];
        let a = px >> 24;
        if a == 255 {
            return px;
        }
        let bg = if (x / 8 + y / 8).is_multiple_of(2) {
            180
        } else {
            220
        };
        let channel = |shift: u32| (((px >> shift) & 255) * a + bg * (255 - a) + 127) / 255;
        0xff00_0000 | channel(16) << 16 | channel(8) << 8 | channel(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn camera_yuy2_pairs_and_png_roundtrip() {
        let pair = [16, 128, 235, 128, 81, 90, 81, 240];
        let picture = Picture::decode_camera_yuy2(&pair, 2, 2).unwrap();
        assert_eq!(
            picture.pixels,
            [0xff000000, 0xffffffff, 0xffff0000, 0xffff0000]
        );
        let png = crate::png::encode_argb_png(&picture.pixels, 2, 2);
        let decoded = Picture::decode(&png).unwrap();
        assert_eq!(decoded.pixels, picture.pixels);
        for (data, w, h) in [(&pair[..7], 2, 2), (&pair[..], 1, 4), (&pair[..], 2, 1)] {
            assert!(Picture::decode_camera_yuy2(data, w, h).is_err());
        }
    }

    #[test]
    fn baseline_gray_jpeg_and_dimension_limits() {
        // Minimal one-block grayscale image. Both Huffman alphabets have
        // only a zero symbol, yielding a flat middle-gray block.
        let mut jpeg = alloc::vec![0xff, 0xd8, 0xff, 0xdb, 0, 67, 0];
        jpeg.extend_from_slice(&[1; 64]);
        jpeg.extend_from_slice(&[0xff, 0xc0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0]);
        for table in [0, 0x10] {
            jpeg.extend_from_slice(&[0xff, 0xc4, 0, 20, table, 1]);
            jpeg.extend_from_slice(&[0; 16]);
        }
        jpeg.extend_from_slice(&[0xff, 0xda, 0, 8, 1, 1, 0, 0, 63, 0, 0x3f, 0xff, 0xd9]);
        let img = Picture::decode(&jpeg).unwrap();
        let original = jpeg.clone();
        let len = jpeg.len();
        assert_eq!(
            Picture::decode_camera_jpeg(&mut jpeg, len, 1, 1).unwrap().1,
            original
        );
        assert!(Picture::decode_camera_jpeg(&mut jpeg, len, 1, 2).is_err());
        assert!(Picture::decode_camera_jpeg(&mut jpeg, len - 1, 1, 1).is_err());
        assert!(Picture::decode_camera_jpeg(&mut [0xff, 0xd8, 0xff, 0xd9], 4, 1, 1).is_err());
        assert_eq!(img.pixels, [0xff808080]);
        assert_eq!(img.fit(0, 0), (1, 1));
        assert_eq!(img.fit(usize::MAX, usize::MAX), (DIM_LIMIT, DIM_LIMIT));
        assert!(Picture::decode(&jpeg[..jpeg.len() / 2]).is_err());
        assert!(dimensions(0, 1).is_err());
        assert!(dimensions(usize::MAX, usize::MAX).is_err());
        assert!(dimensions(8192, 1024).is_ok());
        assert!(dimensions(8192, 1025).is_err());
    }
}
