//! PCM sample conversion with a fixed rule, so that every user of sori-mp3 produces the same
//! 16-bit output bit for bit (DECISIONS D-0015, D-0012).
//!
//! Rule: `x * 32768`, rounded to the nearest integer with ties to even, clipped to
//! `[-32768, 32767]`; NaN maps to 0. No dither. Only exact float operations are used
//! (a multiply by a power of two, truncation and an exact subtraction), so the result does
//! not depend on the platform or on FMA contraction.

/// Convert one `f32` sample (nominal range [-1, 1]) to `i16` by the fixed rule above.
///
/// ```
/// use sori_mp3_core::pcm::f32_to_i16;
/// assert_eq!(f32_to_i16(0.5), 16384);
/// assert_eq!(f32_to_i16(1.0), 32767); // clipped
/// assert_eq!(f32_to_i16(-1.0), -32768);
/// assert_eq!(f32_to_i16(f32::NAN), 0);
/// ```
pub fn f32_to_i16(x: f32) -> i16 {
    if x.is_nan() {
        return 0;
    }
    // Exact: multiplication by 2^15 (overflow goes to ±inf, which the clip below handles).
    let y = x * 32768.0;
    // Everything in [32767, 32767.5] rounds to 32767 or (tie, even) 32768 → clip to 32767.
    if y >= 32767.0 {
        return i16::MAX;
    }
    if y <= -32768.0 {
        return i16::MIN;
    }
    // Here -32768 < y < 32767, so the truncation fits in i32 and the result fits in i16.
    #[allow(clippy::cast_possible_truncation)]
    let t = y as i32; // toward zero
    #[allow(clippy::cast_precision_loss)]
    let frac = y - t as f32; // exact (Sterbenz, or t == 0)
    let odd = t & 1 != 0;
    // Exact comparisons are intended: `frac` is exact, and only an exact half is a tie.
    #[allow(clippy::float_cmp)]
    let r = if frac > 0.5 || (frac == 0.5 && odd) {
        t + 1
    } else if frac < -0.5 || (frac == -0.5 && odd) {
        t - 1
    } else {
        t
    };
    // r is in [-32768, 32767]: y > -32768 gives t >= -32767, and t - 1 >= -32768;
    // y < 32767 gives t <= 32766, and t + 1 <= 32767.
    i16::try_from(r).unwrap_or(if r < 0 { i16::MIN } else { i16::MAX })
}

/// Convert `src` into `dst` element by element with [`f32_to_i16`].
///
/// Converts `min(src.len(), dst.len())` samples and returns that count; never panics on a
/// length mismatch.
pub fn f32_to_i16_slice(src: &[f32], dst: &mut [i16]) -> usize {
    let n = src.len().min(dst.len());
    for (d, &s) in dst[..n].iter_mut().zip(&src[..n]) {
        *d = f32_to_i16(s);
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: f32 = 1.0 / 32768.0;

    #[test]
    fn exact_values() {
        assert_eq!(f32_to_i16(0.0), 0);
        assert_eq!(f32_to_i16(-0.0), 0);
        assert_eq!(f32_to_i16(0.5), 16384);
        assert_eq!(f32_to_i16(-0.5), -16384);
        assert_eq!(f32_to_i16(100.0 * S), 100);
        assert_eq!(f32_to_i16(-100.0 * S), -100);
    }

    #[test]
    fn ties_go_to_even() {
        assert_eq!(f32_to_i16(0.5 * S), 0);
        assert_eq!(f32_to_i16(1.5 * S), 2);
        assert_eq!(f32_to_i16(2.5 * S), 2);
        assert_eq!(f32_to_i16(3.5 * S), 4);
        assert_eq!(f32_to_i16(-0.5 * S), 0);
        assert_eq!(f32_to_i16(-1.5 * S), -2);
        assert_eq!(f32_to_i16(-2.5 * S), -2);
        assert_eq!(f32_to_i16(32766.5 * S), 32766);
        assert_eq!(f32_to_i16(-32767.5 * S), -32768);
    }

    #[test]
    fn nearest_when_not_a_tie() {
        assert_eq!(f32_to_i16(0.49 * S), 0);
        assert_eq!(f32_to_i16(0.51 * S), 1);
        assert_eq!(f32_to_i16(-0.51 * S), -1);
        assert_eq!(f32_to_i16(2.75 * S), 3);
        assert_eq!(f32_to_i16(-2.25 * S), -2);
    }

    #[test]
    fn clipping_and_specials() {
        assert_eq!(f32_to_i16(1.0), 32767);
        assert_eq!(f32_to_i16(32767.0 * S), 32767);
        assert_eq!(f32_to_i16(32767.5 * S), 32767);
        assert_eq!(f32_to_i16(-1.0), -32768);
        assert_eq!(f32_to_i16(-1.5), -32768);
        assert_eq!(f32_to_i16(7.0), 32767);
        assert_eq!(f32_to_i16(f32::INFINITY), 32767);
        assert_eq!(f32_to_i16(f32::NEG_INFINITY), -32768);
        assert_eq!(f32_to_i16(f32::MAX), 32767);
        assert_eq!(f32_to_i16(f32::NAN), 0);
        assert_eq!(f32_to_i16(-f32::NAN), 0);
        assert_eq!(f32_to_i16(f32::MIN_POSITIVE), 0);
    }

    #[test]
    fn every_i16_round_trips() {
        for v in i16::MIN..=i16::MAX {
            assert_eq!(f32_to_i16(f32::from(v) * S), v);
        }
    }

    #[test]
    fn slice_converts_min_len() {
        let src = [0.0, 0.5, -1.0, 2.0];
        let mut dst = [7i16; 3];
        assert_eq!(f32_to_i16_slice(&src, &mut dst), 3);
        assert_eq!(dst, [0, 16384, -32768]);
        let mut dst = [7i16; 6];
        assert_eq!(f32_to_i16_slice(&src, &mut dst), 4);
        assert_eq!(dst, [0, 16384, -32768, 32767, 7, 7]);
        assert_eq!(f32_to_i16_slice(&[], &mut dst), 0);
    }
}
