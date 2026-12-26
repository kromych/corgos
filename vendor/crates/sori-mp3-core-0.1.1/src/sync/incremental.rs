//! Incremental (push) frame synchroniser (task D-01b).
//!
//! [`FrameSync`] accepts the input in arbitrary pieces and hands out complete frames one by one,
//! each tagged with its absolute byte offset in the input. It drives the same
//! [`probe_frame_at`] as [`FrameIter`](super::FrameIter), so for any split of the input it
//! reports exactly the frames `FrameIter` reports over the whole input (DECISIONS D-0014).
//!
//! Why the results agree: `probe_frame_at` only looks at the bytes from the probed position on.
//! With `eof == false` it answers [`Probe::NeedMore`] whenever the bytes at hand could still
//! change the answer (look-ahead word, free-format search window, tag prefix), and otherwise gives
//! the answer it would give over the full remainder. After [`FrameSync::finish`] the buffered
//! remainder *is* the full remainder, so probing with `eof == true` matches `FrameIter` exactly.
//!
//! Memory: between calls the synchroniser keeps only the bytes the pending probe still needs,
//! which is less than the largest `need` the probe can ask for (see [`MAX_RETAINED`]). A tag whose
//! length runs past the buffered bytes (an `ID3v2` with album art) is not buffered: the rest of
//! its length is dropped from later pushes as it arrives.
//!
//! Without the `alloc` feature (task D-13) the buffer is a fixed array of [`SYNC_CAPACITY`]
//! bytes inside the synchroniser and input is fed with [`FrameSync::push_some`], which takes
//! as much of a piece as fits. The frames found are the same: they do not depend on how the
//! input is split.

#[cfg(any(feature = "alloc", test))]
use alloc::vec::Vec;
use core::fmt;

use super::{probe_frame_at, Probe, ProbeOptions, ID3V2_HEADER_LEN, MAX_FREE_FORMAT_LEN};
use crate::header::FrameHeader;

/// Upper bound on the bytes [`FrameSync`] retains after [`FrameSync::next_frame`] has returned
/// `Ok(None)`: twice the largest frame plus an `ID3v2` header. (The tightest bound from the probe
/// is `MAX_FREE_FORMAT_LEN + 3`, the free-format search window; this is the documented budget.)
/// Bytes pushed but not yet drained come on top of this.
pub const MAX_RETAINED: usize = 2 * MAX_FREE_FORMAT_LEN + ID3V2_HEADER_LEN;

/// Size of the fixed buffer [`FrameSync`] uses without the `alloc` feature: the most input
/// it can hold between two calls. It must cover the largest `need` the probe can ask for —
/// the free-format search window, `MAX_FREE_FORMAT_LEN + 4` = 2885 bytes; a frame of known
/// length needs at most its 1441 bytes plus an 8-byte look-ahead — so that a piece of input
/// can always be taken once the frames found so far have been drained.
pub const SYNC_CAPACITY: usize = 4096;
const _: () = assert!(SYNC_CAPACITY >= MAX_FREE_FORMAT_LEN + 4);

/// Input buffer: a growing `Vec` with `alloc`, otherwise a fixed array.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, Default)]
struct Buf(Vec<u8>);

#[cfg(feature = "alloc")]
impl Buf {
    const fn new() -> Self {
        Self(Vec::new())
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    fn drop_front(&mut self, n: usize) {
        self.0.drain(..n);
    }

    fn clear(&mut self) {
        self.0.clear();
    }

    /// Append all of `bytes`; returns how many were taken (always all).
    fn append(&mut self, bytes: &[u8]) -> usize {
        // Grow once to "retained bytes + this piece" so that pieces of a steady size never
        // reallocate again (no per-frame allocation, design 07 §3.4).
        if self.0.len() + bytes.len() > self.0.capacity() {
            self.0.reserve(bytes.len() + MAX_RETAINED);
        }
        self.0.extend_from_slice(bytes);
        bytes.len()
    }
}

#[cfg(not(feature = "alloc"))]
#[derive(Clone)]
struct Buf {
    data: [u8; SYNC_CAPACITY],
    len: usize,
}

#[cfg(not(feature = "alloc"))]
impl Buf {
    const fn new() -> Self {
        Self {
            data: [0; SYNC_CAPACITY],
            len: 0,
        }
    }

    fn as_slice(&self) -> &[u8] {
        self.data.get(..self.len).unwrap_or(&[])
    }

    fn drop_front(&mut self, n: usize) {
        let n = n.min(self.len);
        self.data.copy_within(n..self.len, 0);
        self.len -= n;
    }

    fn clear(&mut self) {
        self.len = 0;
    }

    /// Append as much of `bytes` as fits; returns how many were taken.
    fn append(&mut self, bytes: &[u8]) -> usize {
        let n = bytes.len().min(SYNC_CAPACITY - self.len);
        self.data[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        n
    }
}

#[cfg(not(feature = "alloc"))]
impl Default for Buf {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(feature = "alloc"))]
impl fmt::Debug for Buf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Buf")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// A frame found by [`FrameSync`], owning its bytes (`alloc` feature).
#[cfg(any(feature = "alloc", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedFrame {
    /// Absolute byte offset of the frame header in the whole input (tags and junk included).
    pub offset: u64,
    /// The parsed header.
    pub header: FrameHeader,
    /// The whole frame: header, optional CRC, side info and main-data slots.
    pub bytes: Vec<u8>,
}

#[cfg(any(feature = "alloc", test))]
impl OwnedFrame {
    /// `true` when this frame carries a Xing/Info or VBRI tag instead of audio.
    pub fn is_info_tag(&self) -> bool {
        super::is_info_tag(&self.bytes, &self.header)
    }
}

/// A frame found by [`FrameSync::next_frame_ref`], borrowing the synchroniser's buffer
/// (valid until the next call that takes `&mut FrameSync`). No allocation (design 07 §3.4,
/// change proposal 2). The offset is `u64` like [`OwnedFrame::offset`]: a stream can be
/// longer than `usize` on 32-bit targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameRef<'a> {
    /// Absolute byte offset of the frame header in the whole input (tags and junk included).
    pub offset: u64,
    /// The parsed header.
    pub header: FrameHeader,
    /// The whole frame: header, optional CRC, side info and main-data slots.
    pub bytes: &'a [u8],
    /// Junk bytes (neither frame nor tag) skipped between the previous frame (or the
    /// start / [`FrameSync::at_offset`]) and this one. Tags (`ID3v2`, `ID3v1`, APE) do not
    /// count (design 07 §2.2, change proposal 1b).
    pub junk_before: u64,
}

impl FrameRef<'_> {
    /// `true` when this frame carries a Xing/Info or VBRI tag instead of audio.
    pub fn is_info_tag(&self) -> bool {
        super::is_info_tag(self.bytes, &self.header)
    }

    /// Copy into an [`OwnedFrame`] (`alloc` feature).
    #[cfg(any(feature = "alloc", test))]
    pub fn to_owned_frame(&self) -> OwnedFrame {
        OwnedFrame {
            offset: self.offset,
            header: self.header,
            bytes: self.bytes.to_vec(),
        }
    }
}

/// Misuse of [`FrameSync`]. Malformed input is never an error: it is skipped as junk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncError {
    /// [`FrameSync::push`] was called after [`FrameSync::finish`]; those bytes were ignored.
    PushAfterFinish,
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PushAfterFinish => f.write_str("bytes pushed after finish()"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for SyncError {}

/// Push-style frame synchroniser: [`push`](Self::push) bytes, pull frames with
/// [`next_frame`](Self::next_frame), call [`finish`](Self::finish) at the end of input and drain.
///
#[cfg_attr(feature = "alloc", doc = "```")]
#[cfg_attr(not(feature = "alloc"), doc = "```ignore")]
/// use sori_mp3_core::sync::FrameSync;
/// let mut sync = FrameSync::new();
/// let input: &[u8] = &[]; // the stream, arriving in pieces
/// for piece in input.chunks(4096) {
///     sync.push(piece);
///     while let Some(frame) = sync.next_frame().unwrap() {
///         let _ = (frame.offset, frame.bytes.len());
///     }
/// }
/// sync.finish();
/// while let Some(_frame) = sync.next_frame().unwrap() {}
/// ```
///
/// Without the `alloc` feature there is no `push` and no `next_frame`: the buffer is a fixed
/// [`SYNC_CAPACITY`]-byte array, [`push_some`](Self::push_some) takes what fits and
/// [`next_frame_ref`](Self::next_frame_ref) lends each frame. This form works in every build:
///
/// ```
/// use sori_mp3_core::sync::FrameSync;
/// let mut sync = FrameSync::new();
/// let mut input: &[u8] = &[]; // the stream, arriving in pieces
/// while !input.is_empty() {
///     let taken = sync.push_some(input);
///     input = &input[taken..];
///     while let Some(frame) = sync.next_frame_ref().unwrap() {
///         let _ = (frame.offset, frame.bytes.len());
///     }
/// }
/// sync.finish();
/// while let Some(_frame) = sync.next_frame_ref().unwrap() {}
/// ```
#[derive(Debug, Clone, Default)]
pub struct FrameSync {
    /// Buffered input; `buf[start..]` is not yet examined.
    buf: Buf,
    start: usize,
    /// Absolute offset of `buf[start]` (or, while skipping, of the first byte after the skip).
    pos: u64,
    /// Bytes of a tag still to be dropped from future pushes.
    skip_remaining: u64,
    /// Header of the frame that ended exactly at `pos` (locked mode).
    prev: Option<FrameHeader>,
    finished: bool,
    misuse: Option<SyncError>,
    /// Junk bytes skipped since the last frame was returned.
    junk_pending: u64,
    /// Junk bytes skipped in total (frames and tags excluded).
    junk_total: u64,
}

impl FrameSync {
    /// A synchroniser at offset 0 with an empty buffer.
    pub const fn new() -> Self {
        Self {
            buf: Buf::new(),
            start: 0,
            pos: 0,
            skip_remaining: 0,
            prev: None,
            finished: false,
            misuse: None,
            junk_pending: 0,
            junk_total: 0,
        }
    }

    /// A synchroniser whose first pushed byte is at absolute offset `offset` (resuming after a
    /// seek: push the input from that byte on). Offsets of returned frames are absolute.
    pub const fn at_offset(offset: u64) -> Self {
        let mut s = Self::new();
        s.pos = offset;
        s
    }

    /// Junk bytes (neither frames nor tags) skipped so far, including a truncated tail after
    /// [`finish`](Self::finish).
    pub const fn junk_bytes(&self) -> u64 {
        self.junk_total
    }

    /// Append the next piece of input (`alloc` feature; the buffer grows as needed). An
    /// empty piece is allowed and does nothing.
    /// After [`finish`](Self::finish) the bytes are ignored and the next
    /// [`next_frame`](Self::next_frame) reports [`SyncError::PushAfterFinish`].
    #[cfg(feature = "alloc")]
    pub fn push(&mut self, bytes: &[u8]) {
        let _ = self.push_some(bytes);
    }

    /// Append as much of the next piece of input as the buffer can take and return that
    /// count; give the rest again after draining the frames
    /// ([`next_frame_ref`](Self::next_frame_ref) until `Ok(None)`). With the `alloc` feature
    /// the buffer grows and the whole piece is always taken. Without it the buffer holds
    /// [`SYNC_CAPACITY`] bytes; once the frames have been drained there is always room for
    /// at least one more byte, so alternating the two calls always makes progress.
    ///
    /// After [`finish`](Self::finish) nothing is taken (0) and, for a non-empty piece, the
    /// next frame call reports [`SyncError::PushAfterFinish`].
    pub fn push_some(&mut self, bytes: &[u8]) -> usize {
        if self.finished {
            if !bytes.is_empty() {
                self.misuse = Some(SyncError::PushAfterFinish);
            }
            return 0;
        }
        let mut skipped = 0;
        if self.skip_remaining > 0 {
            skipped = usize::try_from(self.skip_remaining)
                .unwrap_or(usize::MAX)
                .min(bytes.len());
            self.skip_remaining -= skipped as u64;
        }
        let bytes = &bytes[skipped..];
        if bytes.is_empty() {
            return skipped;
        }
        // Drop the examined prefix first, so the buffer holds only live bytes.
        if self.start > 0 {
            self.buf.drop_front(self.start);
            self.start = 0;
        }
        skipped + self.buf.append(bytes)
    }

    /// Declare the end of input. The last frame is then accepted without look-ahead, as
    /// [`FrameIter`](super::FrameIter) does. Calling it twice is harmless.
    pub fn finish(&mut self) {
        self.finished = true;
    }

    /// Bytes currently buffered and not yet examined.
    pub fn buffered_len(&self) -> usize {
        self.buf.as_slice().len().saturating_sub(self.start)
    }

    /// Absolute offset of the next byte to examine.
    pub const fn position(&self) -> u64 {
        self.pos
    }

    /// The next complete frame as an [`OwnedFrame`] (`alloc` feature), `Ok(None)` when more input (or [`finish`](Self::finish)) is
    /// needed, or — after `finish` — when the input is exhausted. Never panics; every loop
    /// iteration consumes at least one buffered byte or returns.
    ///
    /// # Errors
    /// [`SyncError::PushAfterFinish`] once, if bytes were pushed after [`finish`](Self::finish).
    #[cfg(any(feature = "alloc", test))]
    pub fn next_frame(&mut self) -> Result<Option<OwnedFrame>, SyncError> {
        Ok(self.next_frame_ref()?.map(|f| f.to_owned_frame()))
    }

    /// [`next_frame`](Self::next_frame) without copying: the frame borrows the internal
    /// buffer until the next `&mut self` call (design 07 §3.4, change proposal 2). Once the
    /// buffer has grown to its working size this does not allocate.
    ///
    /// # Errors
    /// [`SyncError::PushAfterFinish`] once, if bytes were pushed after [`finish`](Self::finish).
    pub fn next_frame_ref(&mut self) -> Result<Option<FrameRef<'_>>, SyncError> {
        if let Some(e) = self.misuse.take() {
            return Err(e);
        }
        loop {
            let avail = self.buffered_len();
            if avail == 0 {
                return Ok(None);
            }
            let opts = ProbeOptions {
                eof: self.finished,
                prev: self.prev,
            };
            match probe_frame_at(self.buf.as_slice(), self.start, opts) {
                Probe::Frame { header, len } => {
                    let begin = self.start;
                    let end = begin + len;
                    if end > self.buf.as_slice().len() {
                        // The probe guarantees the frame is inside the window; treat a
                        // violation as junk rather than panic.
                        self.advance_junk(1);
                        continue;
                    }
                    let offset = self.pos;
                    self.start = end;
                    self.pos += len as u64;
                    self.prev = Some(header);
                    let junk_before = core::mem::take(&mut self.junk_pending);
                    return Ok(Some(FrameRef {
                        offset,
                        header,
                        bytes: &self.buf.as_slice()[begin..end],
                        junk_before,
                    }));
                }
                Probe::Skip(n) => {
                    let n = n.max(1);
                    self.prev = None;
                    if n <= avail {
                        self.start += n;
                        self.pos += n as u64;
                    } else {
                        // Tag runs past the buffer: drop what we have, skip the rest on push.
                        self.skip_remaining = (n - avail) as u64;
                        self.pos = self.pos.saturating_add(n as u64);
                        self.clear();
                    }
                }
                Probe::NotSync => self.advance_junk(1),
                Probe::NeedMore { need } => {
                    if self.finished {
                        // End of stream inside a frame or a too-short tail: stop, as FrameIter does.
                        self.pos += avail as u64;
                        self.junk_total += avail as u64;
                        self.junk_pending += avail as u64;
                        self.clear();
                        return Ok(None);
                    }
                    // A fixed buffer cannot wait for more than it holds (the probe never
                    // asks for that much — see `SYNC_CAPACITY` — so this is only a guard
                    // against waiting forever).
                    #[cfg(not(feature = "alloc"))]
                    let waitable = need <= SYNC_CAPACITY;
                    #[cfg(feature = "alloc")]
                    let waitable = true;
                    if need > avail && waitable {
                        return Ok(None);
                    }
                    // The probe never asks for bytes it already has; if it did, waiting could
                    // grow the buffer without bound, so move on instead.
                    self.advance_junk(1);
                }
            }
        }
    }

    fn advance_junk(&mut self, n: usize) {
        self.start += n;
        self.pos += n as u64;
        self.prev = None;
        self.junk_pending += n as u64;
        self.junk_total += n as u64;
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.start = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{ape, frame, id3v1, id3v2, H128, H320, HFREE};
    use super::super::FrameIter;
    use super::*;
    use alloc::vec;

    /// Push all of `piece`, calling `take` (which drains the frames) after every partial
    /// push. With `alloc` one push takes everything; with the fixed buffer it may take
    /// several rounds.
    fn feed(sync: &mut FrameSync, mut piece: &[u8], mut take: impl FnMut(&mut FrameSync)) {
        let mut stalled = 0;
        loop {
            let n = sync.push_some(piece);
            piece = &piece[n..];
            take(sync);
            if piece.is_empty() {
                break;
            }
            stalled = if n == 0 { stalled + 1 } else { 0 };
            assert!(stalled < 2, "push_some made no progress after a drain");
        }
    }

    /// Reference list from the whole-buffer iterator.
    fn reference(input: &[u8]) -> Vec<(u64, usize)> {
        FrameIter::new(input)
            .map(|f| (f.offset as u64, f.bytes.len()))
            .collect()
    }

    /// Feed `input` in pieces of `chunk` bytes, draining after every push; also checks the
    /// retention bound and that every frame's bytes equal the input at its offset.
    fn incremental(input: &[u8], chunk: usize) -> Vec<(u64, usize)> {
        let mut sync = FrameSync::new();
        let mut out = Vec::new();
        let take = |sync: &mut FrameSync, out: &mut Vec<(u64, usize)>| {
            while let Some(f) = sync.next_frame().unwrap() {
                let off = usize::try_from(f.offset).unwrap();
                assert_eq!(&input[off..off + f.bytes.len()], &f.bytes[..]);
                out.push((f.offset, f.bytes.len()));
            }
            assert!(
                sync.buffered_len() <= MAX_RETAINED,
                "retained {}",
                sync.buffered_len()
            );
        };
        for piece in input.chunks(chunk.max(1)) {
            feed(&mut sync, piece, |s| take(s, &mut out));
        }
        sync.finish();
        take(&mut sync, &mut out);
        assert_eq!(sync.buffered_len(), 0);
        out
    }

    fn check_all_splits(input: &[u8]) {
        let want = reference(input);
        for chunk in [1, 7, 413, 4096, input.len()] {
            assert_eq!(incremental(input, chunk), want, "chunk size {chunk}");
        }
    }

    #[test]
    fn hand_built_stream_with_tags_junk_and_free_format() {
        let mut s = id3v2(20, false); // 30 bytes
        s.extend(frame(H128, 417, 0)); // @30
        s.extend(frame(H128, 417, 0)); // @447
        s.extend_from_slice(&[0x12, 0xFF, 0xFB, 0x90, 0x64, 0x00, 0x55, 0xAA, 0xFF]); // junk
        s.extend(frame(H320, 1044, 0)); // @873
        s.extend(frame(H128 | (1 << 9), 418, 0)); // @1917, padded
        s.extend(ape(40)); // @2335, 104 bytes
        s.extend(id3v2(5, true)); // @2439, 25 bytes: tag in the middle
        s.extend(frame(HFREE, 500, 0)); // @2464, free format
        s.extend(frame(HFREE | (1 << 9), 501, 0)); // @2964
        s.extend(frame(HFREE, 500, 0)); // @3465
        s.extend_from_slice(b"AP"); // junk that looks like the start of a tag
        s.extend(frame(H128, 417, 0)); // after junk: 44.1k CBR again
        s.extend(frame(H128, 417, 0));
        s.extend(id3v1());
        let want = reference(&s);
        assert_eq!(
            &want[..4],
            &[(30, 417), (447, 417), (873, 1044), (1917, 418)]
        );
        check_all_splits(&s);
    }

    #[test]
    fn existing_frame_iter_cases_agree() {
        let mut tags = id3v2(5, true);
        tags.extend(frame(H128, 417, 0));
        tags.extend(frame(H128, 417, 0));
        tags.extend(ape(40));
        tags.extend(id3v1());
        check_all_splits(&tags);

        let mut ape_footer = frame(H128, 417, 0);
        ape_footer.extend(frame(H128, 417, 0));
        ape_footer.extend_from_slice(&ape(16)[32..]); // footer-only APE
        ape_footer.extend(frame(H128, 417, 0));
        check_all_splits(&ape_footer);

        let mut late = vec![0x00, 0xFF, 0xFB, 0x90, 0x64];
        late.extend(frame(H128, 417, 0));
        check_all_splits(&late);

        let mut junk_after = frame(H128, 417, 0);
        junk_after.extend_from_slice(&[0u8; 50]);
        check_all_splits(&junk_after);

        let mut truncated = frame(H128, 417, 0);
        truncated.extend(frame(H128, 417, 0));
        truncated.extend(frame(H128, 200, 0)); // truncated last frame
        check_all_splits(&truncated);

        let mut rate_change = frame(H128, 417, 0);
        rate_change.extend(frame(H128 | (1 << 10), 384, 0)); // 44.1k then 48k
        check_all_splits(&rate_change);

        let mut free = id3v2(0, false);
        free.extend(frame(HFREE, 500, 0));
        free.extend(frame(HFREE | (1 << 9), 501, 0));
        free.extend(frame(HFREE, 500, 0));
        free.extend(id3v1()); // swallowed by the free-format tail
        check_all_splits(&free);
    }

    #[test]
    fn random_streams_agree_with_frame_iter() {
        // Deterministic pseudo-random streams built from frames of several streams, junk and
        // tags. Fill bytes are random, so false sync words inside frames occur too.
        let mut x: u32 = 0x9E37_79B9;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        // (header word, length) pairs: MPEG-1 44.1k, MPEG-1 48k, MPEG-2 22.05k, MPEG-2.5 8k mono.
        let kinds: [(u32, usize); 6] = [
            (H128, 417),
            (H320, 1044),
            (H128 | (1 << 10), 384),
            (0xFFF3_9064, 0), // MPEG-2 L3 22.05 kHz 80 kbit/s joint stereo
            (0xFFE3_80C4, 0), // MPEG-2.5 L3 11.025 kHz 64 kbit/s mono
            (HFREE, 600),
        ];
        let mut total = 0;
        for round in 0..40 {
            let mut s = Vec::new();
            let pieces = 4 + rnd() % 12;
            for _ in 0..pieces {
                match rnd() % 10 {
                    0 => {
                        let n = (rnd() % 40) as usize;
                        s.extend((0..n).map(|_| rnd().to_le_bytes()[0]));
                    }
                    1 => s.extend(id3v2((rnd() % 300) as usize, rnd() % 2 == 0)),
                    2 => s.extend(ape((rnd() % 64) as usize)),
                    3 => s.extend(id3v1()),
                    _ => {
                        let (word, fixed) = kinds[usize::try_from(rnd()).unwrap() % kinds.len()];
                        let hdr = FrameHeader::parse(word).unwrap();
                        let len = hdr.frame_len().unwrap_or(fixed);
                        let start = s.len();
                        s.extend(frame(word, len, 0));
                        for b in &mut s[start + 4..] {
                            // Mostly zero with occasional 0xFF to plant false syncs.
                            *b = if rnd() % 97 == 0 {
                                0xFF
                            } else {
                                rnd().to_le_bytes()[0] & 0x7F
                            };
                        }
                    }
                }
            }
            let want = reference(&s);
            total += want.len();
            for chunk in [1, 7, 413, 4096, s.len()] {
                assert_eq!(incremental(&s, chunk), want, "round {round} chunk {chunk}");
            }
        }
        // The generator must actually produce frames, or the comparison proves nothing.
        assert!(total > 100, "only {total} frames");
    }

    #[test]
    fn large_id3v2_is_skipped_without_buffering() {
        let art = 1 << 20; // 1 MiB of "album art"
        let mut s = id3v2(art, false);
        s.extend(frame(H128, 417, 0));
        s.extend(frame(H128, 417, 0));
        let mut sync = FrameSync::new();
        let mut got = Vec::new();
        for (i, piece) in s.chunks(4096).enumerate() {
            feed(&mut sync, piece, |sync| {
                // While inside the tag (after the first piece revealed it) nothing is buffered.
                if i > 0 && (i + 1) * 4096 <= 10 + art {
                    assert_eq!(sync.buffered_len(), 0);
                }
                while let Some(f) = sync.next_frame().unwrap() {
                    got.push((f.offset, f.bytes.len()));
                }
                assert!(sync.buffered_len() <= MAX_RETAINED);
            });
        }
        sync.finish();
        while let Some(f) = sync.next_frame().unwrap() {
            got.push((f.offset, f.bytes.len()));
        }
        let o = (10 + art) as u64;
        assert_eq!(got, [(o, 417), (o + 417, 417)]);
        assert_eq!(got, reference(&s));
    }

    #[test]
    fn hostile_and_degenerate_inputs() {
        // Empty pushes and an empty finish.
        let mut sync = FrameSync::new();
        assert_eq!(sync.push_some(&[]), 0);
        assert_eq!(sync.next_frame(), Ok(None));
        sync.finish();
        sync.finish();
        assert_eq!(sync.next_frame(), Ok(None));
        assert_eq!(sync.next_frame(), Ok(None));
        assert_eq!(sync.position(), 0);

        // All 0xFF: no frames, bounded buffer, terminates.
        check_all_splits(&[0xFF; 9000]);
        assert_eq!(incremental(&[0xFF; 9000], 1), []);

        // All header-like free-format words.
        let mut s = Vec::new();
        for _ in 0..2000 {
            s.extend_from_slice(&HFREE.to_be_bytes());
        }
        check_all_splits(&s);

        // Tag prefixes cut at the end, huge APE size.
        check_all_splits(b"ID3");
        check_all_splits(b"ID3\x04\x00\x00\x7F\x7F\x7F\x7F");
        check_all_splits(b"APETAGEX");
        let mut huge_ape = ape(0);
        huge_ape[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        huge_ape[20..24].copy_from_slice(&(1u32 << 29).to_le_bytes());
        huge_ape.extend(frame(H128, 417, 0));
        check_all_splits(&huge_ape);
    }

    #[test]
    fn push_after_finish_is_reported_once() {
        let mut sync = FrameSync::new();
        assert_eq!(sync.push_some(&frame(H128, 417, 0)), 417);
        sync.finish();
        assert_eq!(sync.push_some(&[1, 2, 3]), 0);
        assert_eq!(sync.next_frame(), Err(SyncError::PushAfterFinish));
        let f = sync.next_frame().unwrap().unwrap();
        assert_eq!((f.offset, f.bytes.len()), (0, 417));
        assert_eq!(sync.next_frame(), Ok(None));
    }

    #[test]
    fn unparsable_tag_frame_is_flagged_for_every_split() {
        // D-0082 / T-14 ①: an `Info` frame whose TOC runs past the frame end (the tag does
        // not parse) in front of 40 CBR 32 kbps frames. The marker alone decides
        // `is_info_tag`, in one piece or in any split, and the frames are those of FrameIter.
        const H32: u32 = 0xFFFB_1064; // 104 bytes
        let mut tag = frame(H32, 104, 0);
        tag[36..40].copy_from_slice(b"Info");
        tag[40..44].copy_from_slice(&0x0Fu32.to_be_bytes());
        assert!(crate::info::InfoTag::parse(&tag).is_err());
        let mut input = tag;
        for _ in 0..40 {
            input.extend(frame(H32, 104, 0));
        }
        check_all_splits(&input);
        let whole: Vec<bool> = FrameIter::new(&input).map(|f| f.is_info_tag()).collect();
        assert_eq!(whole.len(), 41);
        assert!(whole[0] && whole[1..].iter().all(|&t| !t));
        for chunk in [1, 7, 103, 104, 105, 4096] {
            let mut sync = FrameSync::new();
            let mut flags = Vec::new();
            for piece in input.chunks(chunk) {
                feed(&mut sync, piece, |sync| {
                    while let Some(f) = sync.next_frame_ref().unwrap() {
                        flags.push(f.is_info_tag());
                    }
                });
            }
            sync.finish();
            while let Some(f) = sync.next_frame().unwrap() {
                flags.push(f.is_info_tag());
            }
            assert_eq!(flags, whole, "chunk {chunk}");
        }
    }

    #[test]
    fn frames_wait_for_look_ahead_until_finish() {
        // One complete frame: without finish the look-ahead word is missing, so no frame yet.
        let mut sync = FrameSync::new();
        assert_eq!(sync.push_some(&frame(H128, 417, 0)), 417);
        assert_eq!(sync.next_frame(), Ok(None));
        assert_eq!(sync.buffered_len(), 417);
        // A second frame header arrives: the first frame is confirmed.
        assert_eq!(sync.push_some(&H128.to_be_bytes()), 4);
        let f = sync.next_frame().unwrap().unwrap();
        assert_eq!((f.offset, f.bytes.len()), (0, 417));
        assert!(!f.is_info_tag());
        assert_eq!(sync.next_frame(), Ok(None));
        sync.finish();
        // The 4-byte stub of the second frame is a truncated frame: dropped.
        assert_eq!(sync.next_frame(), Ok(None));
        assert_eq!(sync.position(), 421);
    }

    /// `(offset, len, junk_before)` of every frame, fed in pieces of `chunk` bytes.
    fn junk_list(input: &[u8], chunk: usize) -> (Vec<(u64, usize, u64)>, u64) {
        let mut sync = FrameSync::new();
        let mut out = Vec::new();
        for piece in input.chunks(chunk.max(1)) {
            feed(&mut sync, piece, |sync| {
                while let Some(f) = sync.next_frame_ref().unwrap() {
                    out.push((f.offset, f.bytes.len(), f.junk_before));
                }
            });
        }
        sync.finish();
        while let Some(f) = sync.next_frame_ref().unwrap() {
            out.push((f.offset, f.bytes.len(), f.junk_before));
        }
        (out, sync.junk_bytes())
    }

    #[test]
    fn junk_is_counted_but_tags_are_not() {
        // Hand-built: tag, frame, frame, 9 junk bytes, frame, APE + ID3v2 tags, frame, 3-byte tail.
        let mut s = id3v2(20, false); // 30 bytes
        s.extend(frame(H128, 417, 0)); // @30
        s.extend(frame(H128, 417, 0)); // @447
        s.extend_from_slice(&[0x12, 0xFF, 0xFB, 0x90, 0x64, 0x00, 0x55, 0xAA, 0xFF]); // 9 junk
        s.extend(frame(H128, 417, 0)); // @873
        s.extend(ape(40)); // 104 bytes, tag
        s.extend(id3v2(5, true)); // 25 bytes, tag
        s.extend(frame(H128, 417, 0)); // @1419
        s.extend_from_slice(&[1, 2, 3]); // truncated tail: junk after finish
        let want = vec![(30, 417, 0), (447, 417, 0), (873, 417, 9), (1419, 417, 0)];
        for chunk in [1, 7, 413, 4096, s.len()] {
            assert_eq!(junk_list(&s, chunk), (want.clone(), 12), "chunk {chunk}");
        }
    }

    #[test]
    fn push_some_takes_what_fits() {
        // Three free-format frames need the widest window (MAX_FREE_FORMAT_LEN + 4): the
        // buffer must be able to take that much after a drain, in every build.
        let mut s = Vec::new();
        for _ in 0..3 {
            s.extend(frame(HFREE, MAX_FREE_FORMAT_LEN, 0));
        }
        check_all_splits(&s);
        let mut sync = FrameSync::new();
        let n = sync.push_some(&s);
        #[cfg(feature = "alloc")]
        assert_eq!(n, s.len());
        #[cfg(not(feature = "alloc"))]
        assert_eq!((n, sync.push_some(&s[n..])), (SYNC_CAPACITY, 0));
        assert!(n >= MAX_FREE_FORMAT_LEN + 4);
    }

    #[test]
    fn at_offset_reports_absolute_offsets() {
        let mut s = frame(H128, 417, 0);
        s.extend(frame(H128, 417, 0));
        let mut sync = FrameSync::at_offset(10_000);
        assert_eq!(sync.push_some(&s), s.len());
        sync.finish();
        let a = sync.next_frame_ref().unwrap().unwrap().offset;
        let b = sync.next_frame_ref().unwrap().unwrap().offset;
        assert_eq!((a, b), (10_000, 10_417));
    }
}
