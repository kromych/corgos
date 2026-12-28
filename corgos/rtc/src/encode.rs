//! Single-owner, one-pass VP8 for a bounded live video stream.
use crate::Result;
use alloc::vec::Vec;
use core::{ffi::c_void, ptr::NonNull};

const LIMIT: usize = 524_288;

extern "C" {
    fn rtc_encoder_new(width: u32, height: u32, fps: u32, kbps: u32) -> *mut c_void;
    fn rtc_encoder_free(encoder: *mut c_void);
    fn rtc_encode(
        encoder: *mut c_void,
        pixels: *const u32,
        force: i32,
        output: *mut u8,
        limit: usize,
    ) -> i32;
}

pub struct Encoder {
    inner: NonNull<c_void>,
    pixels: usize,
}

impl Encoder {
    /// Input is an even-sized 0x00RRGGBB image. One frame is one tick
    /// in the configured timebase. The target bitrate is in kilobits/sec.
    pub fn new(width: usize, height: usize, fps: u32, kbps: u32) -> Result<Self> {
        if !(16..=1280).contains(&width)
            || !(16..=720).contains(&height)
            || (width | height) & 1 != 0
            || !(1..=60).contains(&fps)
            || !(1..=10_000).contains(&kbps)
        {
            return Err("invalid VP8 encoder settings");
        }
        // SAFETY: Bounded even dimensions fit the C encoder and its 2x2
        // conversion. A non-null return is the sole owner of a live encoder.
        let inner =
            NonNull::new(unsafe { rtc_encoder_new(width as u32, height as u32, fps, kbps) })
                .ok_or("VP8 encoder initialization failed")?;
        Ok(Self {
            inner,
            pixels: width * height,
        })
    }

    /// Return at most one complete VP8 frame. The output is empty on a
    /// skipped frame or an error. Request a keyframe after lost references.
    pub fn encode(&mut self, pixels: &[u32], keyframe: bool, output: &mut Vec<u8>) -> Result<()> {
        output.clear();
        if pixels.len() != self.pixels {
            return Err("wrong VP8 input dimensions");
        }
        output
            .try_reserve_exact(LIMIT)
            .map_err(|_| "not enough memory for VP8 output")?;
        // SAFETY: The exclusive encoder consumes exactly width*height pixels.
        // The output owns LIMIT spare bytes. No slice is retained by the shim.
        let n = unsafe {
            rtc_encode(
                self.inner.as_ptr(),
                pixels.as_ptr(),
                i32::from(keyframe),
                output.as_mut_ptr(),
                LIMIT,
            )
        };
        if !(0..=LIMIT as i32).contains(&n) {
            return Err("VP8 encoding failed");
        }
        // SAFETY: rtc_encode initialized the first n bytes by copying one
        // complete packet. n is checked against the reserved capacity.
        unsafe {
            output.set_len(n as usize);
        }
        Ok(())
    }
}
impl Drop for Encoder {
    fn drop(&mut self) {
        // SAFETY: Exactly one owner releases the native context and image.
        unsafe {
            rtc_encoder_free(self.inner.as_ptr());
        }
    }
}

// Only the freestanding targets lack a system math library.
#[cfg(any(target_os = "none", all(target_os = "linux", target_env = "")))]
mod math {
    #[no_mangle]
    extern "C" fn log(x: f64) -> f64 {
        libm::log(x)
    }
    #[no_mangle]
    extern "C" fn log10(x: f64) -> f64 {
        libm::log10(x)
    }
    #[no_mangle]
    extern "C" fn pow(x: f64, y: f64) -> f64 {
        libm::pow(x, y)
    }
    #[no_mangle]
    extern "C" fn round(x: f64) -> f64 {
        libm::round(x)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Decoder;
    use alloc::vec;

    #[test]
    fn encode_decode_moving_color_and_requested_keyframe() {
        let (w, h) = (320, 240);
        let mut encoder = Encoder::new(w, h, 30, 450).unwrap();
        let mut decoder = Decoder::new().unwrap();
        let mut image = vec![0; w * h];
        let mut frame = Vec::new();
        let mut decoded = Vec::new();
        let mut capacity = 0;
        let mut delta = 0;
        for i in 0..24 {
            image.fill(0x183868);
            let x0 = i * 8;
            for row in image.chunks_exact_mut(w).skip(60).take(100) {
                row[x0..x0 + 96].fill(0xf06020);
            }
            let force = i == 12;
            encoder.encode(&image, force, &mut frame).unwrap();
            assert!((10..=LIMIT).contains(&frame.len()));
            if i == 0 {
                capacity = frame.capacity();
            }
            assert_eq!(frame.capacity(), capacity);
            if force || i == 0 {
                assert_eq!(frame[0] & 1, 0);
                decoder = Decoder::new().unwrap();
            }
            delta += usize::from(frame[0] & 1);
            assert_eq!(decoder.decode(&frame, &mut decoded).unwrap(), Some((w, h)));
            for (at, color) in [(96 * w + x0 + 48, 0xf06020u32), (15 * w + 100, 0x183868u32)] {
                for shift in [0, 8, 16] {
                    let expected = (color >> shift) & 255;
                    let actual = (decoded[at] >> shift) & 255;
                    assert!(
                        actual.abs_diff(expected) < 20,
                        "frame {i}, got {:x}",
                        decoded[at]
                    );
                }
            }
        }
        assert!(delta > 0);
        assert!(encoder
            .encode(&image[..image.len() - 1], false, &mut frame)
            .is_err());
        assert!(frame.is_empty());
    }

    #[test]
    fn invalid_configuration_does_not_allocate() {
        for (w, h, fps, rate) in [
            (0, 240, 30, 450),
            (319, 240, 30, 450),
            (320, 241, 30, 450),
            (usize::MAX, 240, 30, 450),
            (320, 240, 0, 450),
            (320, 240, 30, u32::MAX),
        ] {
            assert!(Encoder::new(w, h, fps, rate).is_err());
        }
    }
}
