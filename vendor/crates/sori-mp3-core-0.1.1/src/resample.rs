//! Sample-rate conversion (design 18): a polyphase Kaiser-windowed sinc
//! resampler with rational (integer) output times, zero delay and exact output length
//! `⌈n·out/in⌉`.
//!
//! Ported from the resampler of Gopang (gopang.app), the same author's converter site
//! (moved here under the core licence by D-0177·D-0182).
//! Table, output arithmetic and length are the same as the original; the differences
//! (18 §5) do not change any output: a `Result` constructor, partial interleaved samples
//! carried to the next push, `channels: u8`, own `sin`/`sqrt` (`kmath`, 18 §3.5) and a
//! ratio limit `in/out ≤ 12`.
//!
//! - 256 phases (+1 row for interpolation), half length 24 input samples widened by
//!   `in/out` when lowering the rate, Kaiser β 9, cutoff at 95 % of the lower Nyquist
//!   (the −6 dB point, 18 §4.1), every phase row normalised to DC gain 1, rounded to `f32`.
//! - Output frame `k` sits at input time `k·down/up`; adjacent phase rows are linearly
//!   interpolated; `f32` accumulation in tap order (18 §3.3).
//! - Same input → same bits whatever the chunk sizes and the platform (D-0012).

// Casts are index/time arithmetic within the ranges stated in 18 §5 (rates ≤ 384 kHz,
// `k·down < 2^64`, tables ≤ 289·576 entries).
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]

mod kmath;

use alloc::vec;
use alloc::vec::Vec;

/// Phases of the polyphase table (the table has `PHASES + 1` rows).
const PHASES: usize = 256;
/// One-sided filter length in input samples (widened by `in/out` when lowering).
const HALF_TAPS: usize = 24;
/// Kaiser window β.
const KAISER_BETA: f64 = 9.0;
/// Cutoff = lower Nyquist × this (−6 dB point).
const PASSBAND: f64 = 0.95;
/// Lowest and highest accepted rate, Hz.
const RATE_MIN: u32 = 4_000;
const RATE_MAX: u32 = 384_000;
/// Largest accepted `in/out` (table ≤ 0.6 MB, 18 §5).
const MAX_DOWN_RATIO: u32 = 12;
/// Largest speed cache, `f32` values (256 KB).
const ROW_CACHE: usize = 1 << 16;
/// Most channels.
const MAX_CHANNELS: u8 = 8;

/// Invalid [`Resampler::new`] arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResampleError {
    /// A rate outside `4000..=384000` Hz, or `in_rate / out_rate > 12` (the `out_rate`
    /// is reported then).
    InvalidRate(u32),
    /// `channels == 0` or `> 8`.
    InvalidChannels(u8),
}

impl core::fmt::Display for ResampleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidRate(r) => write!(
                f,
                "invalid resampling rate {r} Hz (4–384 kHz, input/output ratio ≤ 12)"
            ),
            Self::InvalidChannels(c) => write!(f, "invalid channel count {c} (1–8)"),
        }
    }
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

/// `(half, fc)` of a conversion (18 §3.1): `s = min(out/in, 1)`, `half = max(1, ⌈24/s⌉)`,
/// `fc = ½·0.95·s` cycles per input sample. The `f64` expressions are those of the Gopang
/// file (`24/s` may round above an integer, and then `⌈·⌉` takes the next one).
fn filter_params(in_rate: u32, out_rate: u32) -> (usize, f64) {
    let ratio = f64::from(out_rate) / f64::from(in_rate);
    let scale = if ratio < 1.0 { ratio } else { 1.0 };
    let half = kmath::ceil_usize(HALF_TAPS as f64 / scale).max(1);
    (half, 0.5 * PASSBAND * scale)
}

/// The polyphase table (18 §3.2): `(PHASES + 1) × 2·half` values, row `p`, tap `j` =
/// `h(j − (half − 1) − p/PHASES)` normalised per row and rounded to `f32`.
fn build_table(half: usize, fc: f64, sin: fn(f64) -> f64, sqrt: fn(f64) -> f64) -> Vec<f32> {
    use core::f64::consts::PI;
    let width = 2 * half;
    let mut table = vec![0f32; (PHASES + 1) * width];
    let mut tmp = vec![0f64; width];
    let i0b = kmath::bessel_i0(KAISER_BETA);
    for p in 0..=PHASES {
        let frac = p as f64 / PHASES as f64;
        let mut sum = 0.0;
        for (j, t) in tmp.iter_mut().enumerate() {
            let x = j as f64 - (half as f64 - 1.0) - frac;
            let sinc = if kmath::abs(x) < 1e-12 {
                2.0 * fc
            } else {
                sin(2.0 * PI * fc * x) / (PI * x)
            };
            let r = x / (half as f64 + 1.0);
            let w = if kmath::abs(r) >= 1.0 {
                0.0
            } else {
                kmath::bessel_i0(KAISER_BETA * sqrt(1.0 - r * r)) / i0b
            };
            *t = sinc * w;
            sum += *t;
        }
        for (o, t) in table[p * width..(p + 1) * width].iter_mut().zip(&tmp) {
            *o = (t / sum) as f32;
        }
    }
    table
}

/// `N` outputs with rows already spread per channel: `rows[f][j·C + c]` = coefficient `j`
/// of frame `f` (the same value for every `c`). Each (frame, channel) lane is its own `f32`
/// sum in tap order (18 §3.3); lanes read their input and coefficient side by side.
#[inline]
fn dotnx<const C: usize, const N: usize>(
    buf: &[f32],
    bases: &[usize; N],
    rows: &[&[f32]; N],
    out: &mut Vec<f32>,
) {
    let n = rows[0].len();
    let xs: [&[f32]; N] = core::array::from_fn(|f| &buf[bases[f]..bases[f] + n]);
    let ks: [&[f32]; N] = core::array::from_fn(|f| &rows[f][..n]);
    let mut a = [[0f32; C]; N];
    for i in (0..n).step_by(C) {
        for f in 0..N {
            for c in 0..C {
                a[f][c] += xs[f][i + c] * ks[f][i + c];
            }
        }
    }
    for v in &a {
        out.extend_from_slice(v);
    }
}

/// Where output frame `k` reads (18 §3.3): `(q, r, p0, a, first)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct FramePos {
    /// `⌊k·down/up⌋`, the input frame at or before the output time.
    pub q: u64,
    /// `k·down mod up`.
    pub r: u64,
    /// Lower phase row.
    pub p0: usize,
    /// Interpolation weight toward row `p0 + 1`.
    pub a: f32,
    /// Input frame of the first tap (may be negative: reads 0).
    pub first: i64,
}

/// Interleaved `f32` sample-rate converter: [`Resampler::push`] chunks, then
/// [`Resampler::finish`].
#[derive(Clone)]
pub struct Resampler {
    channels: usize,
    /// Output and input rates divided by their gcd.
    up: u64,
    down: u64,
    /// One-sided filter length, input frames.
    half: usize,
    /// `(PHASES + 1) × 2·half`.
    table: Vec<f32>,
    /// Interpolated coefficient row of the current output frame (`2·half`).
    coef: Vec<f32>,
    /// Speed cache (1–2 channels, `up·2·half·channels ≤ ROW_CACHE`): the interpolated row of
    /// every output phase `r = k·down mod up`, spread per channel — the same `f32` values the
    /// per-frame interpolation gives. Empty otherwise.
    rows: Vec<f32>,
    /// Input still needed (interleaved); `buf[0]` is input frame `buf_start`.
    buf: Vec<f32>,
    buf_start: u64,
    /// Whole input frames received.
    fed: u64,
    /// Next output frame.
    next_out: u64,
    /// Values of an incomplete interleaved frame (`< channels`).
    pending: [f32; MAX_CHANNELS as usize],
    pending_len: usize,
    finished: bool,
    /// Tests: one frame at a time (the reference path of 18 §3.3).
    single_only: bool,
}

impl core::fmt::Debug for Resampler {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Resampler")
            .field("channels", &self.channels)
            .field("up", &self.up)
            .field("down", &self.down)
            .field("half", &self.half)
            .field("frames_in", &self.fed)
            .field("frames_out", &self.frames_out())
            .finish_non_exhaustive()
    }
}

impl Resampler {
    /// A converter from `in_rate` to `out_rate` Hz for `channels` interleaved channels.
    ///
    /// # Errors
    /// [`ResampleError::InvalidRate`] for a rate outside `4000..=384000` or
    /// `in_rate > 12·out_rate`; [`ResampleError::InvalidChannels`] for 0 or more than 8.
    pub fn new(in_rate: u32, out_rate: u32, channels: u8) -> Result<Self, ResampleError> {
        for r in [in_rate, out_rate] {
            if !(RATE_MIN..=RATE_MAX).contains(&r) {
                return Err(ResampleError::InvalidRate(r));
            }
        }
        if u64::from(in_rate) > u64::from(MAX_DOWN_RATIO) * u64::from(out_rate) {
            return Err(ResampleError::InvalidRate(out_rate));
        }
        if channels == 0 || channels > MAX_CHANNELS {
            return Err(ResampleError::InvalidChannels(channels));
        }
        let g = gcd(u64::from(in_rate), u64::from(out_rate));
        let (up, down) = (u64::from(out_rate) / g, u64::from(in_rate) / g);
        let (half, fc) = filter_params(in_rate, out_rate);
        let table = if up == down {
            Vec::new()
        } else {
            build_table(half, fc, kmath::sin_f64, kmath::sqrt_f64)
        };
        let mut r = Self {
            channels: usize::from(channels),
            up,
            down,
            half,
            table,
            coef: vec![0.0; 2 * half],
            rows: Vec::new(),
            buf: Vec::new(),
            buf_start: 0,
            fed: 0,
            next_out: 0,
            pending: [0.0; MAX_CHANNELS as usize],
            pending_len: 0,
            finished: false,
            single_only: false,
        };
        r.fill_rows();
        Ok(r)
    }

    /// Build [`Resampler::rows`] when it is small enough.
    fn fill_rows(&mut self) {
        let width = 2 * self.half;
        let ch = self.channels;
        let up = self.up as usize;
        if self.is_identity() || ch > 2 || up * width * ch > ROW_CACHE {
            return;
        }
        let mut rows = vec![0f32; up * width * ch];
        for (r, dst) in rows.chunks_exact_mut(width * ch).enumerate() {
            // Output frame `k` with `k·down mod up = r` has this position (18 §3.3 `pos`).
            let pos = r as f64 * PHASES as f64 / self.up as f64;
            let p0 = (pos as usize).min(PHASES - 1);
            let a = (pos - p0 as f64) as f32;
            let t0 = &self.table[p0 * width..(p0 + 1) * width];
            let t1 = &self.table[(p0 + 1) * width..(p0 + 2) * width];
            for ((d, &u), &v) in dst.chunks_exact_mut(ch).zip(t0).zip(t1) {
                d.fill(u + a * (v - u));
            }
        }
        self.rows = rows;
    }

    /// Same input and output rate: samples pass through unchanged.
    pub fn is_identity(&self) -> bool {
        self.up == self.down
    }

    /// Output frames from `total` input frames: `⌈total·out/in⌉`.
    pub fn output_len(&self, total: u64) -> u64 {
        (total * self.up).div_ceil(self.down)
    }

    /// Input frames received so far (a completed trailing partial frame counts after
    /// [`Resampler::finish`]).
    pub fn frames_in(&self) -> u64 {
        self.fed
    }

    /// Output frames produced so far.
    pub fn frames_out(&self) -> u64 {
        if self.is_identity() {
            self.fed
        } else {
            self.next_out
        }
    }

    /// Push interleaved samples (any length: values past the last whole frame wait for the
    /// next push) and append the output that is ready to `out`.
    pub fn push(&mut self, input: &[f32], out: &mut Vec<f32>) {
        debug_assert!(!self.finished, "Resampler::push after finish");
        let ch = self.channels;
        let mut rest = input;
        let start = if self.is_identity() {
            out.len()
        } else {
            self.buf.len()
        };
        let dst = if self.is_identity() {
            &mut *out
        } else {
            &mut self.buf
        };
        if self.pending_len > 0 {
            let take = (ch - self.pending_len).min(rest.len());
            self.pending[self.pending_len..self.pending_len + take].copy_from_slice(&rest[..take]);
            self.pending_len += take;
            rest = &rest[take..];
            if self.pending_len == ch {
                dst.extend_from_slice(&self.pending[..ch]);
                self.pending_len = 0;
            }
        }
        let whole = rest.len() / ch * ch;
        dst.extend_from_slice(&rest[..whole]);
        let tail = &rest[whole..];
        self.pending[self.pending_len..self.pending_len + tail.len()].copy_from_slice(tail);
        self.pending_len += tail.len();
        let added = dst.len() - start;
        self.fed += (added / ch) as u64;
        if !self.is_identity() {
            self.run(false, out);
        }
    }

    /// Emit every remaining output frame (the input continues with zeros); an incomplete
    /// trailing frame is completed with zeros first. A second call does nothing.
    pub fn finish(&mut self, out: &mut Vec<f32>) {
        if self.finished {
            return;
        }
        self.finished = true;
        let ch = self.channels;
        if self.pending_len > 0 {
            self.pending[self.pending_len..ch].fill(0.0);
            self.pending_len = 0;
            if self.is_identity() {
                out.extend_from_slice(&self.pending[..ch]);
            } else {
                self.buf.extend_from_slice(&self.pending[..ch]);
            }
            self.fed += 1;
        }
        if !self.is_identity() {
            self.run(true, out);
        }
    }

    /// Read position of output frame `k` (18 §3.3).
    pub(crate) fn frame_pos(&self, k: u64) -> FramePos {
        let num = k * self.down;
        let q = num / self.up;
        let r = num % self.up;
        let pos = r as f64 * PHASES as f64 / self.up as f64;
        let p0 = (pos as usize).min(PHASES - 1);
        let a = (pos - p0 as f64) as f32;
        let first = q as i64 - self.half as i64 + 1;
        FramePos { q, r, p0, a, first }
    }

    fn sample(&self, frame: i64, ch: usize) -> f32 {
        if frame < self.buf_start as i64 {
            return 0.0;
        }
        let i = (frame as u64 - self.buf_start) as usize;
        self.buf.get(i * self.channels + ch).copied().unwrap_or(0.0)
    }

    /// `N` frames from `k` with the row cache (the caller checked that they fit).
    fn cached<const N: usize>(&mut self, k: u64, out: &mut Vec<f32>) {
        let ch = self.channels;
        let span = 2 * self.half * ch;
        let mut bases = [0usize; N];
        let mut rows: [&[f32]; N] = [&[]; N];
        for f in 0..N {
            let FramePos { r, first, .. } = self.frame_pos(k + f as u64);
            bases[f] = (first as u64 - self.buf_start) as usize * ch;
            rows[f] = &self.rows[r as usize * span..(r as usize + 1) * span];
        }
        if ch == 1 {
            dotnx::<1, N>(&self.buf, &bases, &rows, out);
        } else {
            dotnx::<2, N>(&self.buf, &bases, &rows, out);
        }
        self.next_out += N as u64;
    }

    /// Four output frames at once from the row cache when all four read inside the buffer.
    /// Each output is still its own `f32` sum in tap order — the same bits as one at a time
    /// (18 §3.3); four independent sums only give the CPU parallel work (18 §4.2 speed).
    fn block4(&mut self, flush: bool, total_out: u64, have_end: u64, out: &mut Vec<f32>) -> bool {
        let k = self.next_out;
        if k + 4 > total_out {
            return false;
        }
        let width = 2 * self.half;
        let last = self.frame_pos(k + 3);
        // Frames are in time order: the last one needs the most input, the first the earliest.
        if !flush && last.q + self.half as u64 >= have_end {
            return false;
        }
        let first0 = self.frame_pos(k).first;
        if first0 < self.buf_start as i64 || last.first as u64 + width as u64 > have_end {
            return false;
        }
        self.cached::<4>(k, out);
        true
    }

    fn run(&mut self, flush: bool, out: &mut Vec<f32>) {
        let total_out = if flush {
            self.output_len(self.fed)
        } else {
            u64::MAX
        };
        let width = 2 * self.half;
        let ch = self.channels;
        let have_end = self.buf_start + (self.buf.len() / ch) as u64;
        while self.next_out < total_out {
            if !self.rows.is_empty()
                && !self.single_only
                && self.block4(flush, total_out, have_end, out)
            {
                continue;
            }
            let FramePos {
                q, p0, a, first, ..
            } = self.frame_pos(self.next_out);
            // Needed input: q − half + 1 ..= q + half.
            if !flush && q + self.half as u64 >= have_end {
                break;
            }
            // Interpolated row (18 §3.3 order `t0 + a·(t1 − t0)`), shared by the channels.
            let t0 = &self.table[p0 * width..(p0 + 1) * width];
            let t1 = &self.table[(p0 + 1) * width..(p0 + 2) * width];
            for ((c, &u), &v) in self.coef[..width].iter_mut().zip(t0).zip(t1) {
                *c = u + a * (v - u);
            }
            let inside =
                first >= self.buf_start as i64 && (first as u64 + width as u64) <= have_end;
            // One accumulator per channel, each summed in tap order (18 §3.3); the channels
            // run side by side only for instruction-level parallelism.
            let mut acc = [0f32; MAX_CHANNELS as usize];
            let acc = &mut acc[..ch];
            if inside {
                let base = (first as u64 - self.buf_start) as usize * ch;
                let xs = &self.buf[base..base + width * ch];
                for (fr, &k) in xs.chunks_exact(ch).zip(&self.coef[..width]) {
                    for (s, &x) in acc.iter_mut().zip(fr) {
                        *s += x * k;
                    }
                }
            } else {
                for (j, &k) in self.coef[..width].iter().enumerate() {
                    for (c, s) in acc.iter_mut().enumerate() {
                        *s += self.sample(first + j as i64, c) * k;
                    }
                }
            }
            out.extend_from_slice(acc);
            self.next_out += 1;
        }
        // Input before the next output's first tap is no longer needed.
        let need_from = (self.next_out * self.down / self.up).saturating_sub(self.half as u64);
        if need_from > self.buf_start {
            let drop = ((need_from - self.buf_start) as usize).min(self.buf.len() / ch);
            self.buf.drain(..drop * ch);
            self.buf_start += drop as u64;
        }
    }
}

#[cfg(test)]
#[allow(clippy::float_cmp, clippy::unreadable_literal)]
mod tests {
    extern crate std;
    use super::*;

    fn platform_sin(x: f64) -> f64 {
        x.sin()
    }
    fn platform_sqrt(x: f64) -> f64 {
        x.sqrt()
    }

    /// 18 §7 ①: the hand example 32 → 48 kHz (18 §3.3 table).
    #[test]
    fn hand_example_32k_to_48k() {
        let r = Resampler::new(32_000, 48_000, 1).unwrap();
        assert_eq!((r.up, r.down, r.half), (3, 2, 24));
        assert_eq!(2 * r.half, 48);
        let (_, fc) = filter_params(32_000, 48_000);
        assert!((fc - 0.475).abs() < 1e-15);
        let want: [(u64, u64, usize, f32, i64); 6] = [
            (0, 0, 0, 0.0, -23),
            (0, 2, 170, 2.0 / 3.0, -23),
            (1, 1, 85, 1.0 / 3.0, -22),
            (2, 0, 0, 0.0, -21),
            (2, 2, 170, 2.0 / 3.0, -21),
            (3, 1, 85, 1.0 / 3.0, -20),
        ];
        for (k, &(q, rr, p0, a, first)) in want.iter().enumerate() {
            let p = r.frame_pos(k as u64);
            assert_eq!((p.q, p.r, p.p0, p.first), (q, rr, p0, first), "k = {k}");
            assert!((p.a - a).abs() < 1e-6, "k = {k}: a = {}", p.a);
        }
        // Worked examples of 18 §3.1.
        let r = Resampler::new(44_100, 48_000, 1).unwrap();
        assert_eq!((r.up, r.down, r.half), (160, 147, 24));
        let r = Resampler::new(48_000, 22_050, 1).unwrap();
        assert_eq!((r.up, r.down, r.half), (147, 320, 53));
    }

    /// Every rate pair the encoder may meet (nine MP3 rates + 88.2/96 kHz → the six sori
    /// rates): their distinct `(half, fc)` tables.
    fn distinct_params() -> Vec<(usize, f64)> {
        let ins = [
            48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025, 8_000, 88_200, 96_000,
        ];
        let outs = [48_000, 44_100, 32_000, 24_000, 22_050, 16_000];
        let mut v: Vec<(usize, f64)> = Vec::new();
        for &i in &ins {
            for &o in &outs {
                if i == o {
                    continue;
                }
                let p = filter_params(i, o);
                if !v
                    .iter()
                    .any(|q| q.0 == p.0 && q.1.to_bits() == p.1.to_bits())
                {
                    v.push(p);
                }
            }
        }
        v
    }

    /// 18 §7 ⑫: the 16 distinct tables built with `kmath` equal the platform-maths tables
    /// within 2⁻²⁵, and every phase row sums to 1 within `W·2⁻²⁴` (18 §4.2).
    #[test]
    fn tables_match_platform_maths() {
        let ps = distinct_params();
        assert_eq!(ps.len(), 16, "distinct tables (18 §3.1)");
        let mut differing = 0usize;
        let mut worst = 0.0f64;
        for &(half, fc) in &ps {
            let a = build_table(half, fc, kmath::sin_f64, kmath::sqrt_f64);
            let b = build_table(half, fc, platform_sin, platform_sqrt);
            for (x, y) in a.iter().zip(&b) {
                if x.to_bits() != y.to_bits() {
                    differing += 1;
                }
                worst = worst.max((f64::from(*x) - f64::from(*y)).abs());
            }
            let w = 2 * half;
            for row in a.chunks(w) {
                let s: f64 = row.iter().map(|&v| f64::from(v)).sum();
                assert!(
                    (s - 1.0).abs() <= w as f64 * f64::from(f32::EPSILON) / 2.0,
                    "row sum {s}"
                );
            }
        }
        assert!(worst <= 2f64.powi(-25), "max table difference {worst:e}");
        std::println!("tables: {differing} differing f32 entries, max diff {worst:e}");
    }

    /// The speed paths (row cache, four frames at once) give the bits of the one-frame
    /// reference path, cached and uncached, mono and stereo, odd chunks.
    #[test]
    fn speed_paths_equal_reference_path() {
        let pairs = [
            (44_100u32, 32_000u32),
            (48_000, 22_050),
            (44_100, 48_000),
            (44_100, 47_999), // up·W too large for the cache
            (96_000, 16_000),
        ];
        for (fr, to) in pairs {
            for ch in [1u8, 2] {
                let n = 9_001 * usize::from(ch);
                let mut s: u32 = 7;
                let x: Vec<f32> = (0..n)
                    .map(|_| {
                        s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                        (s >> 8) as f32 / 16_777_216.0 - 0.5
                    })
                    .collect();
                let go = |mode: u8| {
                    let mut r = Resampler::new(fr, to, ch).unwrap();
                    if mode >= 1 {
                        r.rows.clear();
                    }
                    r.single_only = mode == 2;
                    let mut out = Vec::new();
                    for c in x.chunks(1_001) {
                        r.push(c, &mut out);
                    }
                    r.finish(&mut out);
                    out
                };
                let reference = go(2);
                for mode in [0u8, 1] {
                    let y = go(mode);
                    assert_eq!(y.len(), reference.len());
                    assert!(
                        y.iter()
                            .zip(&reference)
                            .all(|(a, b)| a.to_bits() == b.to_bits()),
                        "{fr}→{to} {ch}ch mode {mode}"
                    );
                }
            }
        }
        let r = Resampler::new(44_100, 32_000, 2).unwrap();
        assert!(!r.rows.is_empty());
        let r = Resampler::new(44_100, 47_999, 2).unwrap();
        assert!(r.rows.is_empty());
    }

    #[test]
    fn identity_passes_through_with_pending() {
        let mut r = Resampler::new(44_100, 44_100, 2).unwrap();
        assert!(r.is_identity());
        let mut out = Vec::new();
        r.push(&[1.0, 2.0, 3.0], &mut out);
        assert_eq!(out, [1.0, 2.0]);
        r.push(&[4.0], &mut out);
        r.push(&[5.0], &mut out);
        r.finish(&mut out);
        r.finish(&mut out);
        assert_eq!(out, [1.0, 2.0, 3.0, 4.0, 5.0, 0.0]);
        assert_eq!((r.frames_in(), r.frames_out()), (3, 3));
    }
}
