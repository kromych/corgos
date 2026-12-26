//! Frame synchronisation: find successive Layer III frames in a byte stream, skipping
//! `ID3v2` / `ID3v1` / `APEv2` tags and junk bytes (task D-01).
//!
//! The decision "is there a frame at this position?" lives in [`probe_frame_at`], which looks
//! only at the bytes it is given and reports [`Probe::NeedMore`] when they are not enough.
//! [`FrameIter`] drives it over a complete slice; the incremental synchroniser (D-01b) drives the
//! same function over a sliding buffer ([`FrameSync`]), so both produce the same frame list (DECISIONS D-0014).
//!
//! Validation rule (ISO/IEC 11172-3 §2.4.1.3 gives only the 11-bit sync word, which also occurs
//! inside audio data, so a second check is needed):
//! - **Unlocked** (first frame, or after lost sync): a candidate header is accepted only if the
//!   word right after the frame is a header with the same version, layer and sample rate
//!   (one-frame look-ahead), or the start of a tag. If the input ends before the look-ahead word,
//!   the candidate is accepted.
//! - **Locked** (the candidate starts exactly where the previous accepted frame ended): the
//!   header only has to be compatible with the previous one. This is what keeps the last frame
//!   before a run of junk.
//!
//! Free format (`bitrate_index == 0`, §2.4.2.3): the length is the distance to the next free-format
//! header of the same version / sample rate / channel count, searched up to
//! [`MAX_FREE_FORMAT_LEN`] bytes. This can be fooled by sync-like patterns in main data; it never
//! panics or loops.

use crate::header::FrameHeader;

mod incremental;
#[cfg(any(feature = "alloc", test))]
pub use incremental::OwnedFrame;
pub use incremental::{FrameRef, FrameSync, SyncError, MAX_RETAINED, SYNC_CAPACITY};

/// Upper bound on a free-format frame length that the searcher will consider: 640 kbit/s at
/// 32 kHz MPEG-1 is `144 * 640000 / 32000 + 1 = 2881` bytes. Larger free-format frames are
/// not found.
pub const MAX_FREE_FORMAT_LEN: usize = 2881;

/// Size of an `ID3v2` header (and footer).
const ID3V2_HEADER_LEN: usize = 10;
/// Size of an `ID3v1` tag (always at the end of a file).
const ID3V1_LEN: usize = 128;
/// Size of an `APEv2` header or footer.
const APE_HEADER_LEN: usize = 32;
const APE_PREAMBLE: &[u8; 8] = b"APETAGEX";

/// Inputs to [`probe_frame_at`] beyond the bytes themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProbeOptions {
    /// `true` when no bytes exist beyond the given buffer (end of stream).
    pub eof: bool,
    /// Header of the frame that ended exactly at the probed position, if any (locked mode).
    pub prev: Option<FrameHeader>,
}

/// Result of probing one position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// A frame of `len` bytes starts here. The whole frame is inside the buffer.
    Frame {
        /// The parsed header.
        header: FrameHeader,
        /// Frame length in bytes (estimated for free format).
        len: usize,
    },
    /// A tag (`ID3v2`, `ID3v1` or `APEv2`) of this many bytes starts here; skip it. Always `>= 1`.
    /// The count may run past the end of the buffer (e.g. a large `ID3v2` with album art).
    Skip(usize),
    /// No frame or tag starts here; advance by one byte and probe again.
    NotSync,
    /// Cannot decide with the bytes at hand. With `eof == false`, supply at least `need` bytes
    /// counted from the probed position. With `eof == true` this means the stream ends inside
    /// a frame that was already locked onto (a truncated final frame), or there are fewer than
    /// four bytes left.
    NeedMore {
        /// Bytes needed from the probed position.
        need: usize,
    },
}

/// Decide what starts at `buf[pos..]`.
///
/// Looks only at `buf[pos..]` and `opts`; never at bytes before `pos`. Does not allocate or panic.
pub fn probe_frame_at(buf: &[u8], pos: usize, opts: ProbeOptions) -> Probe {
    let win = buf.get(pos..).unwrap_or(&[]);
    let eof = opts.eof;

    if let Some(p) = probe_tag(win, eof) {
        return p;
    }
    if win.len() < 4 {
        return if eof || is_sync_prefix(win) {
            Probe::NeedMore { need: 4 }
        } else {
            Probe::NotSync
        };
    }
    let Ok(header) = FrameHeader::parse_bytes(win) else {
        return Probe::NotSync;
    };
    if let Some(prev) = opts.prev {
        if !same_stream(&prev, &header) {
            return probe_unlocked(win, header, eof);
        }
        // Locked: no look-ahead needed, only the frame body.
        let len = match header.frame_len() {
            Some(len) => len,
            None => match free_format_len(win, &header, eof) {
                FreeLen::Found(len) => len,
                FreeLen::NeedMore(need) => return Probe::NeedMore { need },
                FreeLen::None => return Probe::NotSync,
            },
        };
        return if win.len() >= len {
            Probe::Frame { header, len }
        } else {
            Probe::NeedMore { need: len }
        };
    }
    probe_unlocked(win, header, eof)
}

/// Unlocked candidate: requires the look-ahead check.
fn probe_unlocked(win: &[u8], header: FrameHeader, eof: bool) -> Probe {
    let Some(len) = header.frame_len() else {
        // For free format the length search already found a matching next header (or the end).
        return match free_format_len(win, &header, eof) {
            FreeLen::Found(len) => Probe::Frame { header, len },
            FreeLen::NeedMore(need) => Probe::NeedMore { need },
            FreeLen::None => Probe::NotSync,
        };
    };
    if win.len() < len {
        return if eof {
            Probe::NotSync
        } else {
            Probe::NeedMore { need: len + 4 }
        };
    }
    let rest = &win[len..];
    if rest.len() < 4 {
        return if eof {
            Probe::Frame { header, len }
        } else {
            Probe::NeedMore { need: len + 4 }
        };
    }
    if let Ok(next) = FrameHeader::parse_bytes(rest) {
        if same_stream(&header, &next) {
            return Probe::Frame { header, len };
        }
    }
    match tag_start(rest, eof) {
        TagStart::Yes => Probe::Frame { header, len },
        TagStart::Maybe => Probe::NeedMore {
            need: len + APE_PREAMBLE.len(),
        },
        TagStart::No => Probe::NotSync,
    }
}

/// Same version, layer (always III here) and sample rate. Bitrate may differ (VBR).
fn same_stream(a: &FrameHeader, b: &FrameHeader) -> bool {
    a.version == b.version && a.sample_rate_index == b.sample_rate_index
}

/// `true` if `win` (shorter than 4 bytes) could still grow into a sync word.
fn is_sync_prefix(win: &[u8]) -> bool {
    match win {
        [] => true,
        [a] => *a == 0xFF,
        [a, b, ..] => *a == 0xFF && (*b & 0xE0) == 0xE0,
    }
}

enum FreeLen {
    Found(usize),
    NeedMore(usize),
    None,
}

/// Length of a free-format frame: distance to the next free-format header of the same stream.
fn free_format_len(win: &[u8], header: &FrameHeader, eof: bool) -> FreeLen {
    let start = header.main_data_offset().max(4);
    let limit = MAX_FREE_FORMAT_LEN.min(win.len().saturating_sub(4));
    let mut j = start;
    while j <= limit {
        if win[j] == 0xFF {
            if let Ok(next) = FrameHeader::parse_bytes(&win[j..]) {
                if next.is_free_format()
                    && same_stream(header, &next)
                    && next.channels() == header.channels()
                {
                    return FreeLen::Found(j);
                }
            }
        }
        j += 1;
    }
    if eof {
        // Last frame of the stream: whatever is left, if plausible.
        if win.len() > start && win.len() <= MAX_FREE_FORMAT_LEN {
            FreeLen::Found(win.len())
        } else {
            FreeLen::None
        }
    } else if win.len() < MAX_FREE_FORMAT_LEN + 4 {
        FreeLen::NeedMore(MAX_FREE_FORMAT_LEN + 4)
    } else {
        FreeLen::None
    }
}

enum TagStart {
    Yes,
    Maybe,
    No,
}

/// Does a tag start at `win`? Used for the look-ahead after a frame.
fn tag_start(win: &[u8], eof: bool) -> TagStart {
    if win.starts_with(b"TAG") || win.starts_with(b"ID3") || win.starts_with(APE_PREAMBLE) {
        return TagStart::Yes;
    }
    if !eof && win.len() < APE_PREAMBLE.len() && APE_PREAMBLE.starts_with(win) {
        return TagStart::Maybe;
    }
    TagStart::No
}

/// Recognise a tag at the start of `win` and return how many bytes to skip.
fn probe_tag(win: &[u8], eof: bool) -> Option<Probe> {
    // A window that is a strict prefix of a tag signature cannot be decided yet.
    if !eof {
        for sig in [&b"ID3"[..], &b"TAG"[..], &APE_PREAMBLE[..]] {
            if win.len() < sig.len() && !win.is_empty() && sig.starts_with(win) {
                return Some(Probe::NeedMore { need: sig.len() });
            }
        }
    }
    if win.starts_with(b"ID3") {
        return probe_id3v2(win, eof);
    }
    if win.starts_with(APE_PREAMBLE) {
        return Some(probe_ape(win, eof));
    }
    if win.starts_with(b"TAG") {
        // ID3v1: fixed 128 bytes.
        return Some(Probe::Skip(ID3V1_LEN));
    }
    None
}

/// `ID3v2`: `"ID3"`, major, minor, flags, 4-byte syncsafe size (size excludes the 10-byte header,
/// and the 10-byte footer present when flag bit 4 is set). A malformed header is not a tag.
fn probe_id3v2(win: &[u8], eof: bool) -> Option<Probe> {
    if win.len() < ID3V2_HEADER_LEN {
        return if eof {
            None
        } else {
            Some(Probe::NeedMore {
                need: ID3V2_HEADER_LEN,
            })
        };
    }
    let major = win[3];
    let minor = win[4];
    let flags = win[5];
    let size_bytes = &win[6..10];
    if major == 0xFF || minor == 0xFF || size_bytes.iter().any(|&b| b & 0x80 != 0) {
        return None;
    }
    let size = size_bytes
        .iter()
        .fold(0usize, |acc, &b| (acc << 7) | usize::from(b));
    let footer = if flags & 0x10 != 0 {
        ID3V2_HEADER_LEN
    } else {
        0
    };
    Some(Probe::Skip(ID3V2_HEADER_LEN + size + footer))
}

/// `APEv2` header/footer: `"APETAGEX"`, version (LE u32), size (LE u32: items + footer, without
/// header), item count, flags (bit 29 = this is the header), 8 reserved bytes.
/// A footer is skipped by itself (the items before it were already passed over as junk).
fn probe_ape(win: &[u8], eof: bool) -> Probe {
    if win.len() < APE_HEADER_LEN {
        return if eof {
            Probe::Skip(win.len().max(1))
        } else {
            Probe::NeedMore {
                need: APE_HEADER_LEN,
            }
        };
    }
    let size = u32::from_le_bytes([win[12], win[13], win[14], win[15]]);
    let flags = u32::from_le_bytes([win[20], win[21], win[22], win[23]]);
    if flags & (1 << 29) != 0 {
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        Probe::Skip(APE_HEADER_LEN.saturating_add(size))
    } else {
        Probe::Skip(APE_HEADER_LEN)
    }
}

/// One frame found by [`FrameIter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Byte offset of the frame header in the input.
    pub offset: usize,
    /// The parsed header.
    pub header: FrameHeader,
    /// The whole frame: header, optional CRC, side info and main-data slots.
    pub bytes: &'a [u8],
}

impl Frame<'_> {
    /// `true` when this frame carries a Xing/Info or VBRI tag instead of audio.
    /// Whether to drop its (silent) PCM is up to the caller.
    pub fn is_info_tag(&self) -> bool {
        is_info_tag(self.bytes, &self.header)
    }
}

/// Xing/Info sits where main data would start (after side info); VBRI sits 32 bytes after the
/// 4-byte header regardless of version or channel mode.
pub fn is_info_tag(frame: &[u8], header: &FrameHeader) -> bool {
    let xing = header.main_data_offset();
    let at = |off: usize, sig: &[u8; 4]| frame.get(off..off + 4) == Some(&sig[..]);
    at(xing, b"Xing") || at(xing, b"Info") || at(4 + 32, b"VBRI")
}

/// Iterator over the frames of a complete in-memory stream. Holds only the slice.
#[derive(Debug, Clone)]
pub struct FrameIter<'a> {
    buf: &'a [u8],
    pos: usize,
    prev: Option<FrameHeader>,
}

impl<'a> FrameIter<'a> {
    /// Start iterating over `buf` from its first byte.
    pub const fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            prev: None,
        }
    }
}

impl<'a> Iterator for FrameIter<'a> {
    type Item = Frame<'a>;

    fn next(&mut self) -> Option<Frame<'a>> {
        while self.pos < self.buf.len() {
            let opts = ProbeOptions {
                eof: true,
                prev: self.prev,
            };
            match probe_frame_at(self.buf, self.pos, opts) {
                Probe::Frame { header, len } => {
                    let offset = self.pos;
                    let end = offset.checked_add(len)?;
                    let bytes = self.buf.get(offset..end)?;
                    self.pos = end;
                    self.prev = Some(header);
                    return Some(Frame {
                        offset,
                        header,
                        bytes,
                    });
                }
                Probe::Skip(n) => {
                    self.pos = self.pos.saturating_add(n.max(1));
                    self.prev = None;
                }
                Probe::NotSync => {
                    self.pos += 1;
                    self.prev = None;
                }
                Probe::NeedMore { .. } => {
                    self.pos = self.buf.len();
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec::Vec;

    /// MPEG-1 L3 128 kbps 44.1 kHz joint stereo, no padding: 417 bytes.
    pub(super) const H128: u32 = 0xFFFB_9064;
    /// Same stream at 320 kbps: 1044 bytes.
    pub(super) const H320: u32 = 0xFFFB_E064;
    /// MPEG-1 L3 free format 44.1 kHz joint stereo.
    pub(super) const HFREE: u32 = 0xFFFB_0064;

    pub(super) fn frame(word: u32, len: usize, fill: u8) -> Vec<u8> {
        let mut v = word.to_be_bytes().to_vec();
        v.resize(len, fill);
        v
    }

    pub(super) fn id3v2(body: usize, footer: bool) -> Vec<u8> {
        let mut v = b"ID3".to_vec();
        v.extend_from_slice(&[4, 0, if footer { 0x10 } else { 0 }]);
        let s = u32::try_from(body).unwrap();
        v.extend_from_slice(&[
            ((s >> 21) & 0x7F) as u8,
            ((s >> 14) & 0x7F) as u8,
            ((s >> 7) & 0x7F) as u8,
            (s & 0x7F) as u8,
        ]);
        v.resize(10 + body, 0);
        if footer {
            v.extend_from_slice(b"3DI");
            v.extend_from_slice(&[4, 0, 0x10, 0, 0, 0, 0]);
        }
        v
    }

    pub(super) fn id3v1() -> Vec<u8> {
        let mut v = b"TAG".to_vec();
        v.resize(128, b' ');
        v
    }

    pub(super) fn ape(items: usize) -> Vec<u8> {
        let mut hdr = APE_PREAMBLE.to_vec();
        hdr.extend_from_slice(&2000u32.to_le_bytes());
        hdr.extend_from_slice(&u32::try_from(items + 32).unwrap().to_le_bytes());
        hdr.extend_from_slice(&0u32.to_le_bytes());
        let mut foot = hdr.clone();
        hdr.extend_from_slice(&((1u32 << 31) | (1 << 29)).to_le_bytes());
        hdr.extend_from_slice(&[0; 8]);
        foot.extend_from_slice(&(1u32 << 31).to_le_bytes());
        foot.extend_from_slice(&[0; 8]);
        let mut v = hdr;
        v.resize(v.len() + items, b'x');
        v.extend_from_slice(&foot);
        v
    }

    fn offsets(buf: &[u8]) -> Vec<(usize, usize)> {
        FrameIter::new(buf)
            .map(|f| (f.offset, f.bytes.len()))
            .collect()
    }

    #[test]
    fn hand_built_stream_with_tags_and_junk() {
        let mut s = id3v2(20, false); // 30 bytes
        s.extend(frame(H128, 417, 0)); // @30
        s.extend(frame(H128, 417, 0)); // @447
                                       // Junk, including a false sync word that has no valid follower.
        s.extend_from_slice(&[0x12, 0xFF, 0xFB, 0x90, 0x64, 0x00, 0x55, 0xAA, 0xFF]);
        s.extend(frame(H320, 1044, 0)); // @873
        s.extend(frame(H128 | (1 << 9), 418, 0)); // @1917, padded
        s.extend(id3v1()); // @2335
        assert_eq!(
            offsets(&s),
            [(30, 417), (447, 417), (873, 1044), (1917, 418)]
        );
    }

    #[test]
    fn id3v2_with_footer_and_ape_are_skipped() {
        let mut s = id3v2(5, true); // 10 + 5 + 10 = 25
        s.extend(frame(H128, 417, 0)); // @25
        s.extend(frame(H128, 417, 0)); // @442
        s.extend(ape(40)); // 32 + 40 + 32
        s.extend(id3v1());
        assert_eq!(offsets(&s), [(25, 417), (442, 417)]);
    }

    #[test]
    fn ape_footer_only_is_skipped_as_junk_plus_footer() {
        let mut s = frame(H128, 417, 0);
        s.extend(frame(H128, 417, 0));
        let a = ape(16);
        s.extend_from_slice(&a[32..]); // items + footer, no header
        s.extend(frame(H128, 417, 0)); // after junk: unlocked, last frame, accepted
        assert_eq!(offsets(&s), [(0, 417), (417, 417), (834 + 48, 417)]);
    }

    #[test]
    fn lone_false_sync_is_rejected_but_last_frame_accepted() {
        // Junk then a single frame at the end of input: no look-ahead possible, accepted.
        let mut s = alloc::vec![0x00, 0xFF, 0xFB, 0x90, 0x64];
        s.extend(frame(H128, 417, 0));
        assert_eq!(offsets(&s), [(5, 417)]);
        // A header candidate whose follower is junk is rejected.
        let mut s = frame(H128, 417, 0);
        s.extend_from_slice(&[0u8; 50]);
        assert_eq!(offsets(&s), []);
    }

    #[test]
    fn truncated_last_frame_is_not_returned() {
        let mut s = frame(H128, 417, 0);
        s.extend(frame(H128, 417, 0));
        s.extend(frame(H128, 200, 0));
        assert_eq!(offsets(&s), [(0, 417), (417, 417)]);
    }

    #[test]
    fn info_tags_are_flagged() {
        // Xing in a MPEG-1 joint stereo frame: after 4 + 32.
        let mut x = frame(H128, 417, 0);
        x[36..40].copy_from_slice(b"Xing");
        let mut i = frame(H128, 417, 0);
        i[36..40].copy_from_slice(b"Info");
        // VBRI: always 4 + 32.
        let mut v = frame(H128 | 0xC0, 417, 0); // mono: side info 17, Xing would be at 21
        v[36..40].copy_from_slice(b"VBRI");
        let mut xm = frame(H128 | 0xC0, 417, 0);
        xm[21..25].copy_from_slice(b"Xing");
        let mut s = x;
        s.extend(i);
        s.extend(frame(H128, 417, 0));
        let flags: Vec<bool> = FrameIter::new(&s).map(|f| f.is_info_tag()).collect();
        assert_eq!(flags, [true, true, false]);
        let mut s = v;
        s.extend(xm);
        s.extend(frame(H128 | 0xC0, 417, 0));
        let flags: Vec<bool> = FrameIter::new(&s).map(|f| f.is_info_tag()).collect();
        assert_eq!(flags, [true, true, false]);
    }

    #[test]
    fn free_format_lengths_from_next_sync() {
        let mut s = id3v2(0, false);
        s.extend(frame(HFREE, 500, 0)); // @10
        s.extend(frame(HFREE | (1 << 9), 501, 0)); // @510
        s.extend(frame(HFREE, 500, 0)); // @1011, last: rest of input
        assert_eq!(offsets(&s), [(10, 500), (510, 501), (1011, 500)]);
        // With an ID3v1 after it, the last frame swallows the tag: documented limitation is
        // acceptable only if it does not panic.
        s.extend(id3v1());
        let _ = offsets(&s);
    }

    #[test]
    fn mixed_streams_do_not_lock_together() {
        // 44.1 kHz frame followed by a 48 kHz frame: first fails look-ahead, second accepted at end.
        let mut s = frame(H128, 417, 0);
        s.extend(frame(H128 | (1 << 10), 384, 0)); // 48 kHz 128k = 384
        assert_eq!(offsets(&s), [(417, 384)]);
    }

    #[test]
    fn hostile_inputs_terminate() {
        assert_eq!(offsets(&[]), []);
        assert_eq!(offsets(&[0xFF; 5000]), []);
        assert_eq!(offsets(b"ID3"), []);
        assert_eq!(offsets(b"ID3\x04\x00\x00\x7F\x7F\x7F\x7F"), []);
        assert_eq!(offsets(b"APETAGEX"), []);
        let mut huge_ape = ape(0);
        huge_ape[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        huge_ape[20..24].copy_from_slice(&(1u32 << 29).to_le_bytes());
        assert_eq!(offsets(&huge_ape), []);
        // Pseudo-random bytes.
        let mut x: u32 = 0x1234_5678;
        let junk: Vec<u8> = (0..20_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 24) as u8
            })
            .collect();
        let _ = offsets(&junk);
        // All header-like words.
        let mut s = Vec::new();
        for _ in 0..2000 {
            s.extend_from_slice(&HFREE.to_be_bytes());
        }
        let _ = offsets(&s);
    }

    #[test]
    fn probe_reports_need_more_when_not_eof() {
        let s = frame(H128, 417, 0);
        let opts = ProbeOptions::default();
        assert_eq!(probe_frame_at(&s, 0, opts), Probe::NeedMore { need: 421 });
        assert_eq!(
            probe_frame_at(&s[..2], 0, opts),
            Probe::NeedMore { need: 4 }
        );
        assert_eq!(probe_frame_at(b"ID", 0, opts), Probe::NeedMore { need: 3 });
        assert_eq!(
            probe_frame_at(b"ID3\x04", 0, opts),
            Probe::NeedMore { need: 10 }
        );
        assert_eq!(probe_frame_at(&[0x00, 0x01], 0, opts), Probe::NotSync);
        // Locked mode needs only the frame itself.
        let locked = ProbeOptions {
            eof: false,
            prev: Some(FrameHeader::parse(H128).unwrap()),
        };
        assert_eq!(
            probe_frame_at(&s, 0, locked),
            Probe::Frame {
                header: FrameHeader::parse(H128).unwrap(),
                len: 417
            }
        );
        assert_eq!(
            probe_frame_at(&s, 10_000, opts),
            Probe::NeedMore { need: 4 }
        );
    }
}
