//! Bit reservoir: assembles each frame's main data from the main-data slot stream
//! (ISO/IEC 11172-3 §2.4.2.7 `main_data_begin`, §2.4.3.4; docs/design/01-header-sideinfo.md §6).
//!
//! Think of the stream `M` made of only the main-data slot bytes of every frame (headers,
//! CRCs and side info removed). Frame `n` owns `M[p_n .. p_{n+1})`; its main data starts at
//! `p_n − main_data_begin` and runs for `Σ part2_3_length` bits, granule by granule and
//! channel by channel. [`BitReservoir`] keeps the tail of `M` that a later frame may point
//! back into — at most 511 bytes (MPEG-1) / 255 bytes (LSF) — plus the current frame's
//! slots, in a fixed buffer: no allocation, no panics.
//!
//! Usage: push frames in stream order with [`BitReservoir::push`] — or, when the header is
//! valid but the side info is rejected, [`BitReservoir::push_slots_only`] (D-0035); call
//! [`BitReservoir::reset`] after a seek. After a reset (or at stream start) the first frames
//! may come back [`Assembled::Skipped`] — that is normal (design §6.4).

use core::fmt;

use sori_mp3_core::sync::MAX_FREE_FORMAT_LEN;
use sori_mp3_core::{FrameHeader, SideInfo};

/// Largest `main_data_begin` for MPEG-1 (9 bits).
pub const MAX_BEGIN_MPEG1: usize = 511;
/// Largest `main_data_begin` for MPEG-2 / 2.5 (8 bits).
pub const MAX_BEGIN_LSF: usize = 255;
/// Most main-data slot bytes one frame can carry: the longest frame (free format bound,
/// ≥ the 1441-byte maximum of the bitrate tables) minus the 4-byte header.
pub const MAX_SLOTS: usize = MAX_FREE_FORMAT_LEN - 4;
/// Buffer size: reservoir tail plus one frame of slots.
const CAP: usize = MAX_BEGIN_MPEG1 + MAX_SLOTS;

/// One granule/channel's piece of main data, in bits from the start of
/// [`MainData::bytes`]. Granule boundaries are not byte aligned in general.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Segment {
    /// First bit (part 2: scalefactors, then part 3: Huffman).
    pub bit_offset: u32,
    /// `part2_3_length` of this granule/channel.
    pub bit_len: u32,
}

impl Segment {
    /// One past the last bit.
    pub const fn bit_end(&self) -> u32 {
        self.bit_offset + self.bit_len
    }
}

/// The main data of one frame, ready for scalefactor and Huffman decoding (D-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainData<'a> {
    /// From the first main-data byte of this frame to the end of its own slots. The bits
    /// after the last segment are ancillary data or the next frames' reservoir.
    pub bytes: &'a [u8],
    /// `[gr][ch]`; only the side info's granules × channels are meaningful.
    pub segments: [[Segment; 2]; 2],
    /// Granules (2 or 1) and channels (1 or 2) of the frame.
    pub granules: u8,
    /// See `granules`.
    pub channels: u8,
    /// Position of `bytes[0]` in the main-data stream `M` (bytes of slots since the last
    /// [`BitReservoir::reset`]): `p_n − main_data_begin`. For reference dumps (T-05).
    pub stream_offset: u64,
    /// `true` when this frame's main data starts before the end of the previous frame's main
    /// data (`main_data_begin` larger than the bytes the previous frame left unused). That
    /// is a stream error the decoder tolerates; reported for diagnostics.
    pub overlaps_previous: bool,
}

impl MainData<'_> {
    /// Segment of granule `gr`, channel `ch`; `None` outside the frame.
    pub fn segment(&self, gr: usize, ch: usize) -> Option<Segment> {
        if gr < usize::from(self.granules) && ch < usize::from(self.channels) {
            Some(self.segments[gr][ch])
        } else {
            None
        }
    }
}

/// Result of pushing one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assembled<'a> {
    /// All of the frame's main data is available.
    Ready(MainData<'a>),
    /// `main_data_begin` points before the bytes the reservoir holds (stream start, after a
    /// seek or a lost frame). The frame cannot be decoded; its slots were still kept, so the
    /// following frames can recover.
    Skipped {
        /// `main_data_begin` of the frame.
        needed: u16,
        /// Reservoir bytes that were available before this frame.
        available: usize,
    },
}

/// Result of [`BitReservoir::push_slots_only`]: the frame is **not decodable** (its side
/// info was rejected), but its main-data slots were kept in the reservoir (D-0035).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotsKept {
    /// Slot bytes of the frame appended to the reservoir.
    pub slots: usize,
}

/// Frames the reservoir cannot accept. The reservoir state stays consistent after any error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservoirError {
    /// The frame is shorter than its header, CRC and side info.
    FrameTooShort {
        /// Bytes needed up to the first slot.
        need: usize,
        /// Frame length given.
        got: usize,
    },
    /// More slot bytes than any legal frame has. The reservoir is reset.
    FrameTooLong {
        /// Slot bytes in the frame.
        slots: usize,
    },
    /// `Σ part2_3_length` exceeds the main data available from `main_data_begin` to the end
    /// of the frame (corrupt frame, design §6.3). The frame's slots were kept.
    Overrun {
        /// Bits the side info asks for.
        needed_bits: u32,
        /// Bits from the main-data start to the end of the frame.
        available_bits: u32,
    },
}

impl fmt::Display for ReservoirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::FrameTooShort { need, got } => {
                write!(
                    f,
                    "frame of {got} bytes is shorter than its side info ({need})"
                )
            }
            Self::FrameTooLong { slots } => write!(f, "frame has {slots} slot bytes"),
            Self::Overrun {
                needed_bits,
                available_bits,
            } => write!(
                f,
                "part2_3_length sum {needed_bits} bits > {available_bits} bits of main data"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ReservoirError {}

/// Main-data reassembly across frames. Fixed-size state (about 3.3 KiB), no allocation.
#[derive(Clone)]
pub struct BitReservoir {
    buf: [u8; CAP],
    /// Valid bytes in `buf`: `buf[..len]` is the tail of `M`. After `push` returns this
    /// includes the frame just pushed; the trim to the reservoir limit happens on the next
    /// `push`, so the returned [`MainData`] can borrow `buf`.
    len: usize,
    /// Bytes of `M` pushed since the last reset (= `p_{n+1}` after frame `n`).
    stream_len: u64,
    /// End (exclusive, in `M`) of the last assembled frame's main data, rounded up to bytes.
    /// `None` after a reset or a skipped/corrupt frame.
    prev_main_end: Option<u64>,
}

impl fmt::Debug for BitReservoir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitReservoir")
            .field("len", &self.len)
            .field("stream_len", &self.stream_len)
            .field("prev_main_end", &self.prev_main_end)
            .finish_non_exhaustive()
    }
}

impl Default for BitReservoir {
    fn default() -> Self {
        Self::new()
    }
}

impl BitReservoir {
    /// An empty reservoir.
    pub const fn new() -> Self {
        Self {
            buf: [0; CAP],
            len: 0,
            stream_len: 0,
            prev_main_end: None,
        }
    }

    /// Forget all past main data (call after seeking).
    pub fn reset(&mut self) {
        self.len = 0;
        self.stream_len = 0;
        self.prev_main_end = None;
    }

    /// Bytes of past main data a new frame could point back into (≤ 511).
    pub const fn available(&self) -> usize {
        self.len
    }

    /// Feed the next frame in stream order. `frame` is the whole frame starting at its header
    /// (e.g. [`sori_mp3_core::Frame::bytes`]) and `si` its parsed side info.
    ///
    /// # Errors
    /// [`ReservoirError`]; never panics. The frame's slots are kept in the reservoir after an
    /// `Overrun` (the next frame may still be fine), as after [`Assembled::Skipped`].
    pub fn push<'s>(
        &'s mut self,
        header: &FrameHeader,
        frame: &[u8],
        si: &SideInfo,
    ) -> Result<Assembled<'s>, ReservoirError> {
        let (before, p_n) = self.append_slots(header, frame)?;

        let begin = usize::from(si.main_data_begin);
        if begin > before {
            self.prev_main_end = None;
            return Ok(Assembled::Skipped {
                needed: si.main_data_begin,
                available: before,
            });
        }

        let start = before - begin;
        // ≤ (511 + 2877) · 8, fits in u32.
        let available_bits = u32::try_from((self.len - start) * 8).unwrap_or(u32::MAX);
        let needed_bits = si.total_main_data_bits();
        if needed_bits > available_bits {
            self.prev_main_end = None;
            return Err(ReservoirError::Overrun {
                needed_bits,
                available_bits,
            });
        }

        let mut segments = [[Segment::default(); 2]; 2];
        let mut bit = 0u32;
        for (gr, row) in segments
            .iter_mut()
            .enumerate()
            .take(usize::from(si.granules()))
        {
            for (ch, seg) in row.iter_mut().enumerate().take(usize::from(si.channels())) {
                let bit_len = u32::from(si.gr[gr][ch].part2_3_length);
                *seg = Segment {
                    bit_offset: bit,
                    bit_len,
                };
                bit += bit_len;
            }
        }

        let stream_offset = p_n - begin as u64;
        let overlaps_previous = self.prev_main_end.is_some_and(|end| stream_offset < end);
        self.prev_main_end = Some(stream_offset + u64::from(needed_bits.div_ceil(8)));
        Ok(Assembled::Ready(MainData {
            bytes: &self.buf[start..self.len],
            segments,
            granules: si.granules(),
            channels: si.channels(),
            stream_offset,
            overlaps_previous,
        }))
    }

    /// Feed a frame whose header is valid but whose side info was rejected
    /// ([`sori_mp3_core::SideInfoError`]); D-0035. The frame itself cannot be decoded, but
    /// its main-data slots are a defined part of the stream `M` (the header fixes the side
    /// info length), so they are kept: a later frame's `main_data_begin` may point into
    /// them. Trimming to the 511/255-byte limit follows the same rule as [`Self::push`].
    ///
    /// Overlap detection restarts after such a frame (its main data extent is unknown).
    ///
    /// # Errors
    /// [`ReservoirError::FrameTooShort`] (nothing is kept) or
    /// [`ReservoirError::FrameTooLong`] (the reservoir is reset), as for [`Self::push`].
    pub fn push_slots_only(
        &mut self,
        header: &FrameHeader,
        frame: &[u8],
    ) -> Result<SlotsKept, ReservoirError> {
        let (before, _) = self.append_slots(header, frame)?;
        self.prev_main_end = None;
        Ok(SlotsKept {
            slots: self.len - before,
        })
    }

    /// Trim the reservoir to the pointer limit of `header`'s version, then append the
    /// frame's slot bytes. Returns the reservoir length before the append and `p_n`.
    fn append_slots(
        &mut self,
        header: &FrameHeader,
        frame: &[u8],
    ) -> Result<(usize, u64), ReservoirError> {
        let max_begin = if header.version.is_lsf() {
            MAX_BEGIN_LSF
        } else {
            MAX_BEGIN_MPEG1
        };
        // Trim the previous frame's leftover to what a pointer can reach.
        if self.len > max_begin {
            self.buf.copy_within(self.len - max_begin..self.len, 0);
            self.len = max_begin;
        }

        let slot_start = header.main_data_offset();
        let Some(slots) = frame.get(slot_start..) else {
            return Err(ReservoirError::FrameTooShort {
                need: slot_start,
                got: frame.len(),
            });
        };
        if slots.len() > MAX_SLOTS {
            self.reset();
            return Err(ReservoirError::FrameTooLong { slots: slots.len() });
        }

        let before = self.len;
        let p_n = self.stream_len;
        self.buf[before..before + slots.len()].copy_from_slice(slots);
        self.len = before + slots.len();
        self.stream_len += slots.len() as u64;
        Ok((before, p_n))
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec::Vec;

    /// MSB-first bit writer for hand-built side info.
    fn put(bits: &mut Vec<bool>, n: u32, v: u32) {
        for i in (0..n).rev() {
            bits.push(i < 32 && (v >> i) & 1 == 1);
        }
    }

    fn pack(bits: &[bool]) -> Vec<u8> {
        bits.chunks(8)
            .map(|c| {
                c.iter()
                    .enumerate()
                    .fold(0u8, |b, (i, &x)| b | (u8::from(x) << (7 - i)))
            })
            .collect()
    }

    /// MPEG-1 L3, 32 kbps, 32 kHz, mono, no CRC: frame 144 bytes = 4 header + 17 side info
    /// + 123 slot bytes.
    const MONO: u32 = 0xFFFB_18C0;
    const MONO_SLOTS: usize = 123;

    /// A mono MPEG-1 frame whose two long-block granules carry `p23` bits; every other
    /// side-info field is 0. Slot byte `i` is `tag + i` so tests can tell frames apart.
    fn mono_frame(begin: u32, p23: [u32; 2], tag: u8) -> (FrameHeader, Vec<u8>, SideInfo) {
        let (h, f) = mono_frame_raw(begin, p23, 0, tag);
        let si = SideInfo::parse_frame(&h, &f).unwrap();
        (h, f, si)
    }

    /// Like [`mono_frame`] with `big_values` = `bv` in both granules; the side info is not
    /// parsed (so `bv > 288` builds a frame the parser rejects).
    fn mono_frame_raw(begin: u32, p23: [u32; 2], bv: u32, tag: u8) -> (FrameHeader, Vec<u8>) {
        let h = FrameHeader::parse(MONO).unwrap();
        assert_eq!(h.frame_len(), Some(144));
        let mut bits = Vec::new();
        put(&mut bits, 9, begin);
        put(&mut bits, 5 + 4, 0); // private_bits, scfsi
        for p in p23 {
            put(&mut bits, 12, p); // part2_3_length
            put(&mut bits, 9, bv); // big_values
            put(&mut bits, 59 - 12 - 9, 0);
        }
        assert_eq!(bits.len(), 136);
        let mut f = MONO.to_be_bytes().to_vec();
        f.extend_from_slice(&pack(&bits));
        f.extend((0..MONO_SLOTS).map(|i| tag.wrapping_add(u8::try_from(i).unwrap())));
        assert_eq!(f.len(), 144);
        (h, f)
    }

    /// D-02b / D-0035: frame 2's side info is rejected (`big_values` 289 > 288), frame 3's
    /// `main_data_begin` points into frame 2's slots.
    #[test]
    fn rejected_side_info_keeps_slots() {
        // Frame 1 (tag 0): begin 0, 400 + 300 bits → 88 bytes used. M = [0, 123).
        let f1 = mono_frame(0, [400, 300], 0);
        // Frame 2 (tag 100): side info rejected. Slots M = [123, 246), M[123 + i] = 100 + i.
        let (h2, f2) = mono_frame_raw(0, [0, 0], 289, 100);
        assert!(matches!(
            SideInfo::parse_frame(&h2, &f2),
            Err(sori_mp3_core::SideInfoError::BigValuesTooLarge { value: 289, .. })
        ));
        // Frame 3 (tag 50): begin 100, gr0 500 bits, gr1 700 bits.
        let f3 = mono_frame(100, [500, 700], 50);

        // With slots-only for frame 2: p_3 = 246, start = 246 − 100 = 146 = frame 2 slot
        // index 23 (value 100 + 23 = 123). Available 100 + 123 = 223 bytes = 1784 bits
        // ≥ 1200. gr0 bits [0, 500), gr1 bits [500, 1200).
        let mut r = BitReservoir::new();
        assert!(matches!(
            r.push(&f1.0, &f1.1, &f1.2),
            Ok(Assembled::Ready(_))
        ));
        assert_eq!(r.push_slots_only(&h2, &f2), Ok(SlotsKept { slots: 123 }));
        assert_eq!(r.available(), 246);
        let Ok(Assembled::Ready(md)) = r.push(&f3.0, &f3.1, &f3.2) else {
            panic!("frame 3 not ready")
        };
        assert_eq!(md.stream_offset, 146);
        assert_eq!(md.bytes.len(), 223);
        assert_eq!(md.bytes[0], 123); // frame 2 slot 23
        assert_eq!(md.bytes[99], 222); // frame 2 last slot (100 + 122)
        assert_eq!(md.bytes[100], 50); // frame 3 first slot
        assert_eq!(
            md.segment(0, 0),
            Some(Segment {
                bit_offset: 0,
                bit_len: 500
            })
        );
        assert_eq!(
            md.segment(1, 0),
            Some(Segment {
                bit_offset: 500,
                bit_len: 700
            })
        );
        assert!(!md.overlaps_previous);
        let with = (md.stream_offset, md.bytes[0], md.overlaps_previous);

        // Contrast: dropping frame 2 instead. p_3 = 123, start = 23 = frame 1 slot 23
        // (value 23), inside frame 1's main data → a different, overlapping position.
        let mut r = BitReservoir::new();
        assert!(matches!(
            r.push(&f1.0, &f1.1, &f1.2),
            Ok(Assembled::Ready(_))
        ));
        let Ok(Assembled::Ready(md)) = r.push(&f3.0, &f3.1, &f3.2) else {
            panic!("frame 3 not ready without frame 2")
        };
        let without = (md.stream_offset, md.bytes[0], md.overlaps_previous);
        assert_eq!(without, (23, 23, true));
        assert_ne!(with, without);

        // And a pointer reaching past frame 1 (begin 150 > 123) is only satisfiable with
        // frame 2's slots kept.
        let f3b = mono_frame(150, [0, 0], 50);
        let mut r = BitReservoir::new();
        r.push(&f1.0, &f1.1, &f1.2).unwrap();
        r.push_slots_only(&h2, &f2).unwrap();
        let Ok(Assembled::Ready(md)) = r.push(&f3b.0, &f3b.1, &f3b.2) else {
            panic!()
        };
        assert_eq!(md.stream_offset, 246 - 150);
        let mut r = BitReservoir::new();
        r.push(&f1.0, &f1.1, &f1.2).unwrap();
        assert_eq!(
            r.push(&f3b.0, &f3b.1, &f3b.2),
            Ok(Assembled::Skipped {
                needed: 150,
                available: 123
            })
        );
    }

    #[test]
    fn slots_only_trims_and_errors_like_push() {
        let mut r = BitReservoir::new();
        let (h, f) = mono_frame_raw(0, [0, 0], 289, 0);
        for _ in 0..10 {
            assert_eq!(r.push_slots_only(&h, &f), Ok(SlotsKept { slots: 123 }));
        }
        // Trimmed to 511 at the start of the last call, then its 123 slots appended.
        assert_eq!(r.available(), 511 + 123);
        let (h3, f3, si3) = mono_frame(511, [0, 0], 0);
        let Ok(Assembled::Ready(md)) = r.push(&h3, &f3, &si3) else {
            panic!()
        };
        assert_eq!(md.stream_offset, 1230 - 511);
        assert_eq!(
            r.push_slots_only(&h, &f[..10]),
            Err(ReservoirError::FrameTooShort { need: 21, got: 10 })
        );
        let mut big = f;
        big.resize(21 + MAX_SLOTS + 1, 0);
        assert_eq!(
            r.push_slots_only(&h, &big),
            Err(ReservoirError::FrameTooLong {
                slots: MAX_SLOTS + 1
            })
        );
        assert_eq!(r.available(), 0);
    }

    #[test]
    fn three_frames_short_unused_used() {
        let mut r = BitReservoir::new();

        // Frame 0: main_data_begin = 5 at stream start, reservoir empty → insufficient.
        // Its 123 slots still enter the reservoir: M = [0, 123).
        let (h, f, si) = mono_frame(5, [8, 8], 0);
        assert_eq!(
            r.push(&h, &f, &si),
            Ok(Assembled::Skipped {
                needed: 5,
                available: 0
            })
        );
        assert_eq!(r.available(), 123);

        // Frame 1: main_data_begin = 0 → reservoir not used. p_1 = 123, main data starts at
        // M[123] = this frame's first slot. gr0: bits [0, 400), gr1: bits [400, 700).
        // 700 bits = 87.5 → 88 bytes used, 123 − 88 = 35 bytes left over. M = [0, 246).
        let (h, f, si) = mono_frame(0, [400, 300], 100);
        let Ok(Assembled::Ready(md)) = r.push(&h, &f, &si) else {
            panic!("frame 1 not ready")
        };
        assert_eq!(md.stream_offset, 123);
        assert_eq!(md.bytes.len(), 123);
        assert_eq!(md.bytes[0], 100); // first slot byte of frame 1
        assert_eq!(
            md.segment(0, 0),
            Some(Segment {
                bit_offset: 0,
                bit_len: 400
            })
        );
        assert_eq!(
            md.segment(1, 0),
            Some(Segment {
                bit_offset: 400,
                bit_len: 300
            })
        );
        assert_eq!(md.segment(0, 1), None);
        assert!(!md.overlaps_previous);

        // Frame 2: main_data_begin = 35 → uses exactly frame 1's leftover. p_2 = 246, start
        // = 246 − 35 = 211 = 123 + 88 (frame 1 slot index 88, value 100 + 88 = 188).
        // Available: 35 + 123 = 158 bytes = 1264 bits ≥ 600 + 584 = 1184.
        let (h, f, si) = mono_frame(35, [600, 584], 50);
        let Ok(Assembled::Ready(md)) = r.push(&h, &f, &si) else {
            panic!("frame 2 not ready")
        };
        assert_eq!(md.stream_offset, 211);
        assert_eq!(md.bytes.len(), 158);
        assert_eq!(md.bytes[0], 188);
        assert_eq!(md.bytes[34], 222); // last leftover byte of frame 1 (100 + 122)
        assert_eq!(md.bytes[35], 50); // first slot of frame 2
        assert_eq!(
            md.segment(0, 0),
            Some(Segment {
                bit_offset: 0,
                bit_len: 600
            })
        );
        assert_eq!(
            md.segment(1, 0),
            Some(Segment {
                bit_offset: 600,
                bit_len: 584
            })
        );
        assert_eq!(md.segment(1, 0).unwrap().bit_end(), 1184);
        assert!(!md.overlaps_previous);
    }

    #[test]
    fn overlap_with_previous_main_data_is_flagged() {
        let mut r = BitReservoir::new();
        let (h, f, si) = mono_frame(0, [400, 300], 0); // leaves 35 bytes
        assert!(matches!(r.push(&h, &f, &si), Ok(Assembled::Ready(_))));
        let (h, f, si) = mono_frame(36, [0, 0], 0); // one byte into frame 0's main data
        let Ok(Assembled::Ready(md)) = r.push(&h, &f, &si) else {
            panic!()
        };
        assert!(md.overlaps_previous);
    }

    #[test]
    fn overrun_is_an_error_and_keeps_slots() {
        let mut r = BitReservoir::new();
        // 123 bytes = 984 bits available, ask for 985.
        let (h, f, si) = mono_frame(0, [985, 0], 0);
        assert_eq!(
            r.push(&h, &f, &si),
            Err(ReservoirError::Overrun {
                needed_bits: 985,
                available_bits: 984
            })
        );
        assert_eq!(r.available(), 123);
        // Exactly 984 is fine.
        let (h, f, si) = mono_frame(0, [984, 0], 0);
        assert!(matches!(r.push(&h, &f, &si), Ok(Assembled::Ready(_))));
    }

    #[test]
    fn reservoir_is_trimmed_to_511_and_reset_works() {
        let mut r = BitReservoir::new();
        for i in 0..10u8 {
            let (h, f, si) = mono_frame(0, [0, 0], i);
            assert!(r.push(&h, &f, &si).is_ok());
        }
        // 10 frames × 123 bytes pushed; next push trims to 511 before appending.
        let (h, f, si) = mono_frame(511, [0, 0], 0);
        let Ok(Assembled::Ready(md)) = r.push(&h, &f, &si) else {
            panic!()
        };
        assert_eq!(md.stream_offset, 1230 - 511);
        assert_eq!(md.bytes.len(), 511 + 123);
        let (h, f, si) = mono_frame(511, [0, 0], 0);
        assert!(matches!(r.push(&h, &f, &si), Ok(Assembled::Ready(_))));
        r.reset();
        assert_eq!(r.available(), 0);
        let (h, f, si) = mono_frame(1, [0, 0], 0);
        assert!(matches!(
            r.push(&h, &f, &si),
            Ok(Assembled::Skipped {
                needed: 1,
                available: 0
            })
        ));
    }

    #[test]
    fn lsf_stereo_single_granule() {
        // MPEG-2 L3 8 kbps 16 kHz stereo (mode 00): 72·8000/16000 = 36 bytes,
        // 4 + 17 side info + 15 slots.
        let word = 0xFFF3_1800u32;
        let h = FrameHeader::parse(word).unwrap();
        assert_eq!(h.frame_len(), Some(36));
        let mut bits = Vec::new();
        put(&mut bits, 8, 0);
        put(&mut bits, 2, 0);
        for p in [70u32, 50] {
            put(&mut bits, 12, p);
            put(&mut bits, 63 - 12, 0);
        }
        let mut f = word.to_be_bytes().to_vec();
        f.extend_from_slice(&pack(&bits));
        f.resize(36, 0xAA);
        let si = SideInfo::parse_frame(&h, &f).unwrap();
        let mut r = BitReservoir::new();
        let Ok(Assembled::Ready(md)) = r.push(&h, &f, &si) else {
            panic!()
        };
        assert_eq!((md.granules, md.channels), (1, 2));
        assert_eq!(
            md.segment(0, 1),
            Some(Segment {
                bit_offset: 70,
                bit_len: 50
            })
        );
        assert_eq!(md.segment(1, 0), None);
        // LSF reservoir limit is 255: after 21 frames (315 bytes pushed) the reservoir holds
        // 255 (trimmed at the start of the last push) + 15 (that frame's slots).
        for _ in 0..20 {
            assert!(r.push(&h, &f, &si).is_ok());
        }
        assert_eq!(r.available(), 255 + 15);
        let mut si2 = si;
        si2.main_data_begin = 255;
        si2.gr[0] = [sori_mp3_core::GranuleChannel::default(); 2];
        let Ok(Assembled::Ready(md)) = r.push(&h, &f, &si2) else {
            panic!()
        };
        assert_eq!(md.bytes.len(), 255 + 15);
    }

    #[test]
    fn short_and_long_frames_are_errors() {
        let mut r = BitReservoir::new();
        let (h, f, si) = mono_frame(0, [0, 0], 0);
        assert_eq!(
            r.push(&h, &f[..10], &si),
            Err(ReservoirError::FrameTooShort { need: 21, got: 10 })
        );
        let mut big = f.clone();
        big.resize(21 + MAX_SLOTS + 1, 0);
        assert_eq!(
            r.push(&h, &big, &si),
            Err(ReservoirError::FrameTooLong {
                slots: MAX_SLOTS + 1
            })
        );
        let mut max = f;
        max.resize(21 + MAX_SLOTS, 0);
        for _ in 0..3 {
            assert!(r.push(&h, &max, &si).is_ok());
        }
    }
}
