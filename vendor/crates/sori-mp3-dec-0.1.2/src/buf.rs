//! PCM sample buffer of a fixed maximum length (task D-13).
//!
//! `N` samples of storage, all of it initialised once, and a length. With the `alloc`
//! feature the storage is a `Vec<f32>` allocated once at construction (as the stream
//! decoder always did); without it, an `[f32; N]` array inside the decoder, so the decoder
//! needs no heap. The stream decoder never holds more than `N` samples, so both forms hold
//! the same samples in the same order.
//!
//! Since D-16 the samples are not pushed one at a time: [`PcmBuf::grow`] hands out the next
//! `n` slots as a slice, which the synthesis filterbank writes in place.

/// Up to `N` samples.
pub struct PcmBuf<const N: usize> {
    #[cfg(feature = "alloc")]
    data: alloc::vec::Vec<f32>,
    #[cfg(not(feature = "alloc"))]
    data: [f32; N],
    len: usize,
}

impl<const N: usize> PcmBuf<N> {
    /// Empty buffer; allocates (and zeroes) room for `N` samples.
    #[cfg(feature = "alloc")]
    pub fn new() -> Self {
        Self {
            data: alloc::vec![0.0; N],
            len: 0,
        }
    }

    /// Empty buffer.
    #[cfg(not(feature = "alloc"))]
    pub const fn new() -> Self {
        Self {
            data: [0.0; N],
            len: 0,
        }
    }

    pub fn as_slice(&self) -> &[f32] {
        self.data.get(..self.len).unwrap_or(&[])
    }

    /// Heap capacity in samples (the size test of the stream decoder).
    #[cfg(all(test, feature = "alloc"))]
    pub fn capacity(&self) -> usize {
        self.data.capacity()
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Append `n` samples and return them for writing (their old content is unspecified:
    /// the caller writes every one). The decoder never exceeds `N`; if `n` does not fit,
    /// the slice is shorter (what fits) rather than a panic.
    pub fn grow(&mut self, n: usize) -> &mut [f32] {
        let start = self.len.min(N);
        let end = start.saturating_add(n).min(N).min(self.data.len());
        self.len = end;
        self.data.get_mut(start..end).unwrap_or(&mut [])
    }

    /// Append `s`; samples that would not fit are dropped rather than panicking.
    pub fn extend_from_slice(&mut self, s: &[f32]) {
        let dst = self.grow(s.len());
        let n = dst.len();
        dst.copy_from_slice(&s[..n]);
    }

    /// Remove the first `n` samples (all of them if `n` is larger).
    pub fn drop_front(&mut self, n: usize) {
        let n = n.min(self.len);
        self.data.copy_within(n..self.len, 0);
        self.len -= n;
    }
}
