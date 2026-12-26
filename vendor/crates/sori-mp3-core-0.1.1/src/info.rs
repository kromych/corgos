//! Xing / Info / VBRI header frames and the LAME extension (task D-01c).
//!
//! These are not part of ISO/IEC 11172-3; they are de-facto conventions carried inside the
//! main-data slots of a valid (silent) Layer III frame at the start of a file. The layouts
//! below are the commonly documented ones (Xing SDK description, LAME "Mp3 Info Tag rev 1"
//! specification, Fraunhofer VBRI description). All integers are big-endian.
//!
//! Xing / Info, starting at the main-data offset `X` ([`FrameHeader::main_data_offset`], i.e.
//! after header, optional CRC and side info):
//!
//! | offset | size | field |
//! |---|---|---|
//! | X+0 | 4 | `"Xing"` (VBR) or `"Info"` (CBR) |
//! | X+4 | 4 | flags: bit 0 frames, bit 1 bytes, bit 2 TOC, bit 3 quality |
//! | … | 4 | frame count (if bit 0) |
//! | … | 4 | byte count (if bit 1) |
//! | … | 100 | seek TOC (if bit 2) |
//! | … | 4 | quality 0..100 (if bit 3) |
//!
//! The optional fields are packed in this order, so their positions depend on the flags.
//! The LAME extension (36 bytes) follows immediately after the last present field; with all
//! four flags set it starts at `X+120` and the delay/padding bytes are at `X+141..X+144`.
//! Unknown flag bits are ignored.
//!
//! LAME extension, starting at `L`:
//!
//! | offset | size | field |
//! |---|---|---|
//! | L+0 | 9 | encoder version string (`"LAME3.100"`, `"Lavc58.13"`, …) |
//! | L+9 | 1 | tag revision (high nibble), VBR method (low nibble) |
//! | L+10 | 1 | lowpass / 100 Hz |
//! | L+11 | 4 | peak amplitude (f32) |
//! | L+15 | 2 | radio replay gain |
//! | L+17 | 2 | audiophile replay gain |
//! | L+19 | 1 | encoding flags / ATH type |
//! | L+20 | 1 | ABR or minimal bitrate |
//! | L+21 | 3 | encoder delay (12 bits), end padding (12 bits) |
//! | L+24 | 1 | misc |
//! | L+25 | 1 | MP3 gain |
//! | L+26 | 2 | preset and surround info |
//! | L+28 | 4 | music length in bytes |
//! | L+32 | 2 | CRC-16 of the music data |
//! | L+34 | 2 | CRC-16 of the frame bytes `[0, L+34)` (this is the "tag CRC") |
//!
//! Both CRCs are CRC-16 with polynomial `x^16 + x^15 + x^2 + 1` processed LSB-first
//! (reflected `0xA001`), initial value 0 — the same polynomial as the Layer III frame CRC
//! (§2.4.3.1) but reflected and with a different initial value.
//!
//! Two writers disagree on which bytes the tag CRC covers (DECISIONS D-0018), so reading
//! accepts either:
//! - [`LameCrcMethod::Lame`]: LAME 3.100 — frame bytes `[0, L+34)`.
//! - [`LameCrcMethod::Ffmpeg`]: the ffmpeg mp3 muxer — always the first 190 bytes of the
//!   frame, with the two tag-CRC bytes taken as 0 and bytes past the end of the frame taken
//!   as 0. Both ranges coincide only for MPEG-1 stereo without CRC.
//!
//! [`write_info_frame`] always writes the LAME form.
//!
//! VBRI, always at frame offset 36 (4-byte header + 32), whatever the version or mode:
//!
//! | offset | size | field |
//! |---|---|---|
//! | V+0 | 4 | `"VBRI"` |
//! | V+4 | 2 | version |
//! | V+6 | 2 | delay |
//! | V+8 | 2 | quality |
//! | V+10 | 4 | byte count |
//! | V+14 | 4 | frame count |
//! | V+18 | 2 | TOC entry count |
//! | V+20 | 2 | TOC scale factor |
//! | V+22 | 2 | TOC entry size in bytes (1..=4) |
//! | V+24 | 2 | frames per TOC entry |
//! | V+26 | … | TOC entries |
//!
//! All values are reported as stored; no interpretation (for instance whether the frame count
//! includes the tag frame) is applied here.

use core::fmt;

use crate::cut::{carrier_frame_header, CutPlan, FrameSummary};
use crate::header::FrameHeader;

/// Offset of the VBRI header from the start of the frame.
const VBRI_OFFSET: usize = 4 + 32;
/// Size of the fixed VBRI header (before the TOC entries).
const VBRI_HEADER_LEN: usize = 26;
/// Size of the LAME extension.
const LAME_EXT_LEN: usize = 36;
/// Size of the Xing seek table.
pub const XING_TOC_LEN: usize = 100;

const XING_FLAG_FRAMES: u32 = 1 << 0;
const XING_FLAG_BYTES: u32 = 1 << 1;
const XING_FLAG_TOC: u32 = 1 << 2;
const XING_FLAG_QUALITY: u32 = 1 << 3;

/// Which kind of header frame was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfoKind {
    /// `"Xing"`: written by VBR encoders.
    Xing,
    /// `"Info"`: same layout as Xing, written for CBR streams.
    Info,
    /// `"VBRI"`: Fraunhofer encoder header.
    Vbri,
}

/// Why [`InfoTag::parse`] did not return a tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfoTagError {
    /// The first four bytes are not a valid Layer III header.
    BadHeader,
    /// No Xing / Info / VBRI signature at the expected position.
    NotATag,
    /// A signature was found but the fields it announces run past the end of the frame.
    Truncated,
}

impl fmt::Display for InfoTagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadHeader => "invalid frame header",
            Self::NotATag => "no Xing/Info/VBRI tag in this frame",
            Self::Truncated => "Xing/Info/VBRI tag truncated",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for InfoTagError {}

/// The LAME extension that follows a Xing/Info header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LameTag {
    /// Encoder version string, 9 bytes as stored (e.g. `b"LAME3.100"`).
    pub encoder: [u8; 9],
    /// Tag revision (high nibble of byte 9).
    pub revision: u8,
    /// VBR method (low nibble of byte 9).
    pub vbr_method: u8,
    /// Lowpass frequency in units of 100 Hz (0 = unknown).
    pub lowpass: u8,
    /// Encoder delay in samples (12 bits): samples to drop from the decoder output start,
    /// not counting the decoder's own delay.
    pub enc_delay: u16,
    /// Padding in samples (12 bits) to drop from the end.
    pub enc_padding: u16,
    /// Music length in bytes as stored.
    pub music_length: u32,
    /// CRC-16 of the music data as stored (not verified here: needs the whole file).
    pub music_crc: u16,
    /// Tag CRC as stored.
    pub tag_crc: u16,
    /// `true` when the stored tag CRC matches under either accepted byte range
    /// (`crc_method.is_some()`, D-0018). Gapless values are used whatever this says.
    pub crc_ok: bool,
    /// Which byte range the stored tag CRC matched; `None` if neither.
    /// When both match (MPEG-1 stereo), [`LameCrcMethod::Lame`] is reported.
    pub crc_method: Option<LameCrcMethod>,
}

/// Byte range that a LAME tag CRC was computed over (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LameCrcMethod {
    /// LAME 3.100: frame bytes `[0, L+34)`.
    Lame,
    /// ffmpeg mp3 muxer: first 190 bytes, CRC field and bytes past the frame end as 0.
    Ffmpeg,
}

/// VBRI header fields (seek table described, entries read with [`VbriInfo::toc_entry`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VbriInfo {
    /// VBRI version.
    pub version: u16,
    /// Delay field as stored.
    pub delay: u16,
    /// Number of TOC entries.
    pub toc_entries: u16,
    /// Scale factor applied to each entry.
    pub toc_scale: u16,
    /// Size of one entry in bytes (1..=4 in valid files).
    pub toc_entry_size: u16,
    /// Frames covered by one entry.
    pub frames_per_entry: u16,
}

impl VbriInfo {
    /// Raw (unscaled) TOC entry `i` from the same frame the header was parsed from.
    ///
    /// Returns `None` if `i` is out of range, the entry size is not 1..=4, or the frame is
    /// too short.
    pub fn toc_entry(&self, frame: &[u8], i: u16) -> Option<u32> {
        if i >= self.toc_entries || !(1..=4).contains(&self.toc_entry_size) {
            return None;
        }
        let size = usize::from(self.toc_entry_size);
        let at = VBRI_OFFSET + VBRI_HEADER_LEN + usize::from(i) * size;
        let bytes = frame.get(at..at + size)?;
        Some(bytes.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b)))
    }
}

/// A parsed Xing / Info / VBRI header frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InfoTag {
    /// Which header this is.
    pub kind: InfoKind,
    /// Frame count, if present.
    pub frames: Option<u32>,
    /// Byte count, if present.
    pub bytes: Option<u32>,
    /// Xing seek table (100 entries), if present. `None` for VBRI (see [`InfoTag::vbri`]).
    pub toc: Option<[u8; XING_TOC_LEN]>,
    /// Quality indicator, if present (Xing: 0..100; VBRI: as stored).
    pub quality: Option<u32>,
    /// LAME extension (Xing/Info only), if present and complete.
    pub lame: Option<LameTag>,
    /// VBRI-specific fields (VBRI only).
    pub vbri: Option<VbriInfo>,
}

impl InfoTag {
    /// Parse a whole frame (starting at its header) as an info tag frame.
    ///
    /// # Errors
    /// [`InfoTagError::BadHeader`] if the first four bytes are not a Layer III header,
    /// otherwise as [`InfoTag::parse_with_header`].
    pub fn parse(frame: &[u8]) -> Result<Self, InfoTagError> {
        let header = FrameHeader::parse_bytes(frame).map_err(|_| InfoTagError::BadHeader)?;
        Self::parse_with_header(frame, &header)
    }

    /// Same as [`InfoTag::parse`] with the header already parsed. Never panics.
    ///
    /// # Errors
    /// [`InfoTagError::NotATag`] if no signature is at the expected place;
    /// [`InfoTagError::Truncated`] if the Xing flags or VBRI header announce fields beyond
    /// the end of `frame`. A truncated LAME extension is not an error: `lame` is `None`.
    pub fn parse_with_header(frame: &[u8], header: &FrameHeader) -> Result<Self, InfoTagError> {
        let x = header.main_data_offset();
        match frame.get(x..x + 4) {
            Some(b"Xing") => return parse_xing(frame, x, InfoKind::Xing),
            Some(b"Info") => return parse_xing(frame, x, InfoKind::Info),
            _ => {}
        }
        if frame.get(VBRI_OFFSET..VBRI_OFFSET + 4) == Some(b"VBRI") {
            return parse_vbri(frame);
        }
        Err(InfoTagError::NotATag)
    }
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn parse_xing(frame: &[u8], x: usize, kind: InfoKind) -> Result<InfoTag, InfoTagError> {
    let flags = be32(frame, x + 4).ok_or(InfoTagError::Truncated)?;
    let mut at = x + 8;
    let mut field = |flag: u32| -> Result<Option<u32>, InfoTagError> {
        if flags & flag == 0 {
            return Ok(None);
        }
        let v = be32(frame, at).ok_or(InfoTagError::Truncated)?;
        at += 4;
        Ok(Some(v))
    };
    let frames = field(XING_FLAG_FRAMES)?;
    let bytes = field(XING_FLAG_BYTES)?;
    let toc = if flags & XING_FLAG_TOC != 0 {
        let s = frame
            .get(at..at + XING_TOC_LEN)
            .ok_or(InfoTagError::Truncated)?;
        at += XING_TOC_LEN;
        let mut t = [0u8; XING_TOC_LEN];
        t.copy_from_slice(s);
        Some(t)
    } else {
        None
    };
    let quality = if flags & XING_FLAG_QUALITY != 0 {
        let v = be32(frame, at).ok_or(InfoTagError::Truncated)?;
        at += 4;
        Some(v)
    } else {
        None
    };
    Ok(InfoTag {
        kind,
        frames,
        bytes,
        toc,
        quality,
        lame: parse_lame(frame, at),
        vbri: None,
    })
}

/// Encoder strings after which the LAME extension layout is used. What
/// [`write_info_frame`] writes for a source without a LAME extension (`"LAMEsori1"`,
/// D-0025) is covered by the `"LAME"` prefix.
fn is_lame_encoder(s: &[u8]) -> bool {
    [&b"LAME"[..], b"Lavc", b"Lavf", b"L3.9"]
        .iter()
        .any(|p| s.starts_with(p))
}

fn parse_lame(frame: &[u8], l: usize) -> Option<LameTag> {
    let ext = frame.get(l..l + LAME_EXT_LEN)?;
    if !is_lame_encoder(ext) {
        return None;
    }
    let mut encoder = [0u8; 9];
    encoder.copy_from_slice(&ext[..9]);
    let d = &ext[21..24];
    let enc_delay = (u16::from(d[0]) << 4) | u16::from(d[1] >> 4);
    let enc_padding = (u16::from(d[1] & 0x0F) << 8) | u16::from(d[2]);
    let tag_crc = be16(ext, 34)?;
    let crc_method = if crc16_lame(&frame[..l + 34]) == tag_crc {
        Some(LameCrcMethod::Lame)
    } else if crc16_ffmpeg(frame, l + 34) == tag_crc {
        Some(LameCrcMethod::Ffmpeg)
    } else {
        None
    };
    Some(LameTag {
        encoder,
        revision: ext[9] >> 4,
        vbr_method: ext[9] & 0x0F,
        lowpass: ext[10],
        enc_delay,
        enc_padding,
        music_length: be32(ext, 28)?,
        music_crc: be16(ext, 32)?,
        tag_crc,
        crc_ok: crc_method.is_some(),
        crc_method,
    })
}

/// Number of frame bytes the ffmpeg muxer feeds to the tag CRC.
const FFMPEG_CRC_LEN: usize = 190;

/// Tag CRC as the ffmpeg mp3 muxer computes it: over the first 190 bytes of the frame, with
/// the two bytes at `crc_at` (the tag CRC field) and anything past the frame end read as 0.
fn crc16_ffmpeg(frame: &[u8], crc_at: usize) -> u16 {
    let mut crc: u16 = 0;
    for i in 0..FFMPEG_CRC_LEN {
        let b = if i == crc_at || i == crc_at + 1 {
            0
        } else {
            frame.get(i).copied().unwrap_or(0)
        };
        crc = crc16_lame_byte(crc, b);
    }
    crc
}

fn parse_vbri(frame: &[u8]) -> Result<InfoTag, InfoTagError> {
    let v = VBRI_OFFSET;
    if frame.len() < v + VBRI_HEADER_LEN {
        return Err(InfoTagError::Truncated);
    }
    let r16 = |o: usize| be16(frame, v + o).ok_or(InfoTagError::Truncated);
    let r32 = |o: usize| be32(frame, v + o).ok_or(InfoTagError::Truncated);
    Ok(InfoTag {
        kind: InfoKind::Vbri,
        frames: Some(r32(14)?),
        bytes: Some(r32(10)?),
        toc: None,
        quality: Some(u32::from(r16(8)?)),
        lame: None,
        vbri: Some(VbriInfo {
            version: r16(4)?,
            delay: r16(6)?,
            toc_entries: r16(18)?,
            toc_scale: r16(20)?,
            toc_entry_size: r16(22)?,
            frames_per_entry: r16(24)?,
        }),
    })
}

/// CRC-16 used by the LAME tag: polynomial 0x8005 reflected (0xA001), LSB first, initial 0.
/// Bit-serial form (slow reference; the tag is at most a few hundred bytes).
pub fn crc16_lame(data: &[u8]) -> u16 {
    crc16_lame_update(0, data)
}

/// Continue [`crc16_lame`] over `data` from register `crc` (`crc16_lame(a ++ b)` =
/// `crc16_lame_update(crc16_lame(a), b)`). The encoder accumulates the LAME music CRC with
/// it frame by frame.
#[must_use]
pub fn crc16_lame_update(crc: u16, data: &[u8]) -> u16 {
    data.iter().fold(crc, |crc, &b| crc16_lame_byte(crc, b))
}

fn crc16_lame_byte(mut crc: u16, b: u8) -> u16 {
    crc ^= u16::from(b);
    for _ in 0..8 {
        crc = if crc & 1 != 0 {
            (crc >> 1) ^ 0xA001
        } else {
            crc >> 1
        };
    }
    crc
}

/// Prefix of the encoder string [`write_info_frame`] writes when the source had no LAME
/// extension (DECISIONS D-0025). It starts with `"LAME"` because ffmpeg and other decoders
/// only read the delay/padding fields after an encoder string starting with
/// `"LAME"`, `"Lavf"` or `"Lavc"`.
pub const SORI_ENCODER_PREFIX: &[u8; 8] = b"LAMEsori";

/// Version byte after [`SORI_ENCODER_PREFIX`] (ASCII; bumped when the tag layout sori writes
/// changes).
pub const SORI_ENCODER_VERSION: u8 = b'1';

/// The 9-byte encoder string sori writes: [`SORI_ENCODER_PREFIX`] + [`SORI_ENCODER_VERSION`]
/// (`"LAMEsori1"`, D-0025).
pub const fn sori_encoder_string() -> [u8; 9] {
    let p = SORI_ENCODER_PREFIX;
    [
        p[0],
        p[1],
        p[2],
        p[3],
        p[4],
        p[5],
        p[6],
        p[7],
        SORI_ENCODER_VERSION,
    ]
}

/// Why [`write_info_frame`] could not write a tag frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteInfoError {
    /// `out` is shorter than the frame; `needed` bytes are required.
    BufferTooSmall {
        /// Length of the tag frame that would have been written.
        needed: usize,
    },
    /// No standard bitrate of this version / sample rate gives a frame large enough.
    NoFittingBitrate,
    /// `toc_frames` does not cover `plan.first_frame..=plan.last_frame`.
    TocFramesMismatch,
    /// The total byte count does not fit the 32-bit Xing field.
    TooLarge,
    /// [`crate::cut::write_carrier_frame`]: the source bytes given do not cover the bytes the
    /// carrier frame must hold (task D-10b).
    CarrierSourceMissing,
}

impl fmt::Display for WriteInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall { needed } => {
                write!(f, "output buffer too small ({needed} bytes needed)")
            }
            Self::NoFittingBitrate => {
                f.write_str("no bitrate gives a frame large enough for the tag")
            }
            Self::TocFramesMismatch => f.write_str("TOC frame list does not cover the cut"),
            Self::TooLarge => f.write_str("byte count does not fit 32 bits"),
            Self::CarrierSourceMissing => {
                f.write_str("source bytes do not cover the carrier frame's reservoir bytes")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for WriteInfoError {}

/// Header that [`write_info_frame`] uses for the tag frame, and the frame length.
///
/// Version, sample rate, channel mode, mode extension, copyright, original and emphasis are
/// copied from `template`; CRC protection, padding and the private bit are cleared. The
/// bitrate is the template's when it is not free format, `vbr` is `false` and the tag fits;
/// otherwise the lowest standard bitrate whose frame holds the tag.
///
/// # Errors
/// [`WriteInfoError::NoFittingBitrate`] if no bitrate is large enough.
pub fn info_frame_header(
    template: &FrameHeader,
    vbr: bool,
    with_toc: bool,
) -> Result<(FrameHeader, usize), WriteInfoError> {
    let mut h = FrameHeader {
        crc_protected: false,
        padding: false,
        private: false,
        ..*template
    };
    let need = h.main_data_offset() + xing_body_len(with_toc) + LAME_EXT_LEN;
    let fits = |h: &FrameHeader| h.frame_len().filter(|&n| n >= need);
    if !vbr && !h.is_free_format() {
        if let Some(n) = fits(&h) {
            return Ok((h, n));
        }
    }
    for idx in 1..15 {
        h.bitrate_index = idx;
        if let Some(n) = fits(&h) {
            return Ok((h, n));
        }
    }
    Err(WriteInfoError::NoFittingBitrate)
}

/// Bytes from the Xing signature to the end of the fields this writer emits
/// (signature, flags, frames, bytes, optional TOC; no quality field).
const fn xing_body_len(with_toc: bool) -> usize {
    4 + 4 + 4 + 4 + if with_toc { XING_TOC_LEN } else { 0 }
}

/// Field values of a Xing/Info + LAME tag frame (design 10 §5.1), for
/// [`write_info_frame_fields`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InfoFields {
    /// `"Xing"` (VBR/ABR) instead of `"Info"` (CBR); also picks the tag frame bitrate
    /// (see [`info_frame_header`]).
    pub vbr: bool,
    /// Audio frames (the tag frame not counted).
    pub frames: u32,
    /// Audio bytes after the tag frame; the Xing byte count and the LAME music length are
    /// this plus the tag frame length.
    pub audio_bytes: u32,
    /// Xing TOC (100 entries), or `None` for no TOC flag.
    pub toc: Option<[u8; XING_TOC_LEN]>,
    /// 9-byte encoder string ([`sori_encoder_string`] for sori's own output, D-0025).
    pub encoder: [u8; 9],
    /// LAME tag revision (high nibble of byte 9).
    pub revision: u8,
    /// VBR method (low nibble of byte 9): 1 CBR, 2 ABR, 3+ VBR.
    pub vbr_method: u8,
    /// Lowpass in units of 100 Hz (0 = unknown / none).
    pub lowpass: u8,
    /// Encoder delay (12 bits).
    pub enc_delay: u16,
    /// Encoder padding (12 bits).
    pub enc_padding: u16,
    /// CRC-16 ([`crc16_lame`]) of the audio bytes, 0 if unknown.
    pub music_crc: u16,
}

/// Write one Xing/Info + LAME tag frame with the given field values (design 10 §5.1).
///
/// The result is a valid silent Layer III frame (side info all zero) whose header comes from
/// [`info_frame_header`]`(header_template, fields.vbr, fields.toc.is_some())`. It carries the
/// signature, flags frames + bytes (+ TOC), the counts, the LAME extension (encoder string,
/// revision/method, lowpass, delay/padding, music length = byte count, music CRC) and the tag
/// CRC over `[0, L+34)` (LAME method, D-0018). Returns the number of bytes written to the
/// front of `out`. Never panics.
///
/// # Errors
/// See [`WriteInfoError`] (`TocFramesMismatch` does not occur here).
pub fn write_info_frame_fields(
    header_template: &FrameHeader,
    fields: &InfoFields,
    out: &mut [u8],
) -> Result<usize, WriteInfoError> {
    let (header, len) = info_frame_header(header_template, fields.vbr, fields.toc.is_some())?;
    let total = u32::try_from(len)
        .ok()
        .and_then(|n| n.checked_add(fields.audio_bytes))
        .ok_or(WriteInfoError::TooLarge)?;
    let frame = out
        .get_mut(..len)
        .ok_or(WriteInfoError::BufferTooSmall { needed: len })?;
    frame.fill(0);
    frame[..4].copy_from_slice(&header.to_word().to_be_bytes());
    let x = header.main_data_offset();
    frame[x..x + 4].copy_from_slice(if fields.vbr { b"Xing" } else { b"Info" });
    let flags = XING_FLAG_FRAMES
        | XING_FLAG_BYTES
        | if fields.toc.is_some() {
            XING_FLAG_TOC
        } else {
            0
        };
    frame[x + 4..x + 8].copy_from_slice(&flags.to_be_bytes());
    frame[x + 8..x + 12].copy_from_slice(&fields.frames.to_be_bytes());
    frame[x + 12..x + 16].copy_from_slice(&total.to_be_bytes());
    let mut l = x + 16;
    if let Some(t) = fields.toc {
        frame[l..l + XING_TOC_LEN].copy_from_slice(&t);
        l += XING_TOC_LEN;
    }
    frame[l..l + 9].copy_from_slice(&fields.encoder);
    frame[l + 9] = (fields.revision << 4) | (fields.vbr_method & 0x0F);
    frame[l + 10] = fields.lowpass;
    let gap = (u32::from(fields.enc_delay & 0xFFF) << 12) | u32::from(fields.enc_padding & 0xFFF);
    frame[l + 21..l + 24].copy_from_slice(&gap.to_be_bytes()[1..]);
    frame[l + 28..l + 32].copy_from_slice(&total.to_be_bytes());
    frame[l + 32..l + 34].copy_from_slice(&fields.music_crc.to_be_bytes());
    let crc = crc16_lame(&frame[..l + 34]);
    frame[l + 34..l + 36].copy_from_slice(&crc.to_be_bytes());
    Ok(len)
}

/// Write one Xing/Info + LAME tag frame describing the cut `plan` (task D-01d).
///
/// The result is a valid silent Layer III frame (side info all zero) of the template's
/// version, sample rate and channel mode (header chosen by [`info_frame_header`]), carrying:
/// - `"Xing"` if `vbr`, else `"Info"`; flags frames + bytes, + TOC when `toc_frames` is given;
/// - frame count = `plan.frame_count` (audio frames, the tag frame not counted);
/// - byte count = tag frame length + `plan.byte_count` (the audio bytes);
/// - TOC entry `i` = `floor(256 · pos / total)`, `pos` being the offset in the new stream
///   (tag frame first) of kept frame `floor(i · frame_count / 100)`; `toc_frames` must be the
///   same slice that was given to [`crate::cut::plan_cut`];
/// - LAME extension: encoder string, revision, VBR method and lowpass from the source tag
///   when it had one (else [`sori_encoder_string`], 0, `vbr ? 0 : 1`, 0), the plan's delay
///   and padding, music length = byte count, music CRC 0 (the audio bytes are not seen here),
///   and the tag CRC over `[0, L+34)` (LAME method, D-0018).
///
/// With a reservoir carrier frame ([`CutPlan::carrier`], task D-10b) the carrier counts as
/// the first audio frame: frame count = `plan.frame_count + 1`, byte count = tag frame +
/// carrier frame ([`crate::cut::carrier_frame_header`] of the same template) +
/// `plan.byte_count`, and the TOC indexes the frames carrier, kept frames…
///
/// Delegates to [`write_info_frame_fields`]. Returns the number of bytes written to the
/// front of `out`. Never panics.
///
/// # Errors
/// See [`WriteInfoError`].
pub fn write_info_frame(
    header_template: &FrameHeader,
    plan: &CutPlan,
    vbr: bool,
    toc_frames: Option<&[FrameSummary]>,
    out: &mut [u8],
) -> Result<usize, WriteInfoError> {
    let (_, len) = info_frame_header(header_template, vbr, toc_frames.is_some())?;
    let carrier_len = match plan.carrier {
        Some(c) => carrier_frame_header(header_template, c.bytes)?.1,
        None => 0,
    };
    let audio_bytes = u32::try_from(carrier_len)
        .ok()
        .and_then(|n| n.checked_add(plan.byte_count))
        .ok_or(WriteInfoError::TooLarge)?;
    let total = u32::try_from(len)
        .ok()
        .and_then(|n| n.checked_add(audio_bytes))
        .ok_or(WriteInfoError::TooLarge)?;
    let toc = match toc_frames {
        Some(frames) => Some(build_toc(
            frames,
            plan,
            len as u64,
            carrier_len as u64,
            u64::from(total),
        )?),
        None => None,
    };
    let (encoder, revision, vbr_method, lowpass) = match plan.src_lame {
        Some(s) => (s.encoder, s.revision, s.vbr_method, s.lowpass),
        None => (sori_encoder_string(), 0, u8::from(!vbr), 0),
    };
    let fields = InfoFields {
        vbr,
        frames: plan.output_frames(),
        audio_bytes,
        toc,
        encoder,
        revision,
        vbr_method,
        lowpass,
        enc_delay: plan.enc_delay,
        enc_padding: plan.enc_padding,
        music_crc: 0,
    };
    write_info_frame_fields(header_template, &fields, out)
}

/// TOC of a cut file: entry `i` points at audio frame `floor(i · n / 100)` of the new file,
/// `n` audio frames being the carrier (when `carrier_len > 0`) and the kept frames.
fn build_toc(
    frames: &[FrameSummary],
    plan: &CutPlan,
    tag_len: u64,
    carrier_len: u64,
    total: u64,
) -> Result<[u8; XING_TOC_LEN], WriteInfoError> {
    let first = usize::try_from(plan.first_frame).map_err(|_| WriteInfoError::TocFramesMismatch)?;
    let last = usize::try_from(plan.last_frame).map_err(|_| WriteInfoError::TocFramesMismatch)?;
    let kept = frames
        .get(first..=last)
        .filter(|k| !k.is_empty() && k[0].offset == plan.byte_start)
        .ok_or(WriteInfoError::TocFramesMismatch)?;
    let pre = usize::from(plan.carrier.is_some());
    let mut toc = [0u8; XING_TOC_LEN];
    for (i, t) in toc.iter_mut().enumerate() {
        let j = i * (kept.len() + pre) / XING_TOC_LEN;
        let pos = match j.checked_sub(pre) {
            Some(k) => tag_len + carrier_len + kept[k].offset.saturating_sub(plan.byte_start),
            None => tag_len, // the carrier frame
        };
        // pos < total, so the quotient is < 256; min() keeps it obviously in range.
        *t = u8::try_from((pos * 256 / total.max(1)).min(255)).unwrap_or(255);
    }
    Ok(toc)
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec::Vec;

    /// MPEG-1 L3 128 kbps 44.1 kHz joint stereo: 417 bytes, Xing at 36.
    const H128: u32 = 0xFFFB_9064;
    /// Same, mono: side info 17, Xing at 21.
    const H128_MONO: u32 = 0xFFFB_90C4;
    /// MPEG-2 L3 64 kbps 22.05 kHz joint stereo: side info 17, Xing at 21; 208 bytes.
    const H_LSF: u32 = 0xFFF3_8064;

    fn blank(word: u32, len: usize) -> Vec<u8> {
        let mut v = word.to_be_bytes().to_vec();
        v.resize(len, 0);
        v
    }

    /// Build a Xing/Info frame with the given flags; returns (frame, LAME start).
    fn xing_frame(word: u32, len: usize, sig: [u8; 4], flags: u32) -> (Vec<u8>, usize) {
        let mut f = blank(word, len);
        let x = FrameHeader::parse(word).unwrap().main_data_offset();
        f[x..x + 4].copy_from_slice(&sig);
        f[x + 4..x + 8].copy_from_slice(&flags.to_be_bytes());
        let mut at = x + 8;
        if flags & 1 != 0 {
            f[at..at + 4].copy_from_slice(&1234u32.to_be_bytes());
            at += 4;
        }
        if flags & 2 != 0 {
            f[at..at + 4].copy_from_slice(&5_678_901u32.to_be_bytes());
            at += 4;
        }
        if flags & 4 != 0 {
            for i in 0..100u8 {
                f[at + usize::from(i)] = i * 2;
            }
            at += 100;
        }
        if flags & 8 != 0 {
            f[at..at + 4].copy_from_slice(&57u32.to_be_bytes());
            at += 4;
        }
        (f, at)
    }

    fn put_lame(f: &mut [u8], l: usize, delay: u16, padding: u16) {
        f[l..l + 9].copy_from_slice(b"LAME3.100");
        f[l + 9] = 0x13; // revision 1, VBR method 3
        f[l + 10] = 160; // 16 kHz lowpass
        f[l + 21] = (delay >> 4) as u8;
        f[l + 22] = (((delay & 0xF) << 4) | (padding >> 8)) as u8;
        f[l + 23] = (padding & 0xFF) as u8;
        f[l + 28..l + 32].copy_from_slice(&5_678_901u32.to_be_bytes());
        f[l + 32..l + 34].copy_from_slice(&0xBEEFu16.to_be_bytes());
        let crc = crc16_lame(&f[..l + 34]);
        f[l + 34..l + 36].copy_from_slice(&crc.to_be_bytes());
    }

    #[test]
    fn crc16_lame_update_continues() {
        let data: Vec<u8> = (0..300u32).map(|i| (i * 37 % 251) as u8).collect();
        for cut in [0, 1, 7, 150, 299, 300] {
            let (a, b) = data.split_at(cut);
            assert_eq!(crc16_lame_update(crc16_lame(a), b), crc16_lame(&data));
        }
    }

    /// Design 10 §5.1: every field written by `write_info_frame_fields` parses back, with a
    /// valid LAME tag CRC; a TOC moves the LAME extension by 100 bytes.
    #[test]
    fn info_fields_round_trip() {
        let template = FrameHeader::parse(H128).unwrap();
        for toc in [None, Some(core::array::from_fn(|i| (i * 2) as u8))] {
            let fields = InfoFields {
                vbr: toc.is_some(),
                frames: 4321,
                audio_bytes: 1_800_000,
                toc,
                encoder: sori_encoder_string(),
                revision: 0,
                vbr_method: if toc.is_some() { 3 } else { 1 },
                lowpass: 160,
                enc_delay: 528,
                enc_padding: 1234,
                music_crc: 0xC0DE,
            };
            let mut out = [0u8; 2000];
            let n = write_info_frame_fields(&template, &fields, &mut out).unwrap();
            let want = info_frame_header(&template, fields.vbr, toc.is_some()).unwrap();
            assert_eq!(n, want.1);
            assert_eq!(n, if toc.is_some() { 208 } else { 417 });
            let t = InfoTag::parse(&out[..n]).unwrap();
            assert_eq!(
                t.kind,
                if toc.is_some() {
                    InfoKind::Xing
                } else {
                    InfoKind::Info
                }
            );
            let total = 1_800_000 + n as u32;
            assert_eq!((t.frames, t.bytes), (Some(4321), Some(total)));
            assert_eq!(t.toc, toc);
            let l = t.lame.unwrap();
            assert_eq!(&l.encoder, b"LAMEsori1");
            assert_eq!((l.vbr_method, l.lowpass), (fields.vbr_method, 160));
            assert_eq!((l.enc_delay, l.enc_padding), (528, 1234));
            assert_eq!((l.music_length, l.music_crc), (total, 0xC0DE));
            assert!(l.crc_ok);
        }
        let mut small = [0u8; 10];
        let f = InfoFields {
            vbr: false,
            frames: 1,
            audio_bytes: 0,
            toc: None,
            encoder: sori_encoder_string(),
            revision: 0,
            vbr_method: 1,
            lowpass: 0,
            enc_delay: 0,
            enc_padding: 0,
            music_crc: 0,
        };
        assert_eq!(
            write_info_frame_fields(&template, &f, &mut small),
            Err(WriteInfoError::BufferTooSmall { needed: 417 })
        );
        let big = InfoFields {
            audio_bytes: u32::MAX,
            ..f
        };
        assert_eq!(
            write_info_frame_fields(&template, &big, &mut [0u8; 500]),
            Err(WriteInfoError::TooLarge)
        );
    }

    #[test]
    fn crc16_check_value() {
        // CRC-16/ARC check value for "123456789".
        assert_eq!(crc16_lame(b"123456789"), 0xBB3D);
        assert_eq!(crc16_lame(&[]), 0);
    }

    #[test]
    fn xing_with_lame_all_fields() {
        let (mut f, l) = xing_frame(H128, 417, *b"Xing", 0xF);
        assert_eq!(l, 36 + 120);
        put_lame(&mut f, l, 576, 1234);
        // Delay/padding bytes are at Xing start + 141..144 as documented.
        assert_eq!(&f[36 + 141..36 + 144], &[0x24, 0x04, 0xD2]);
        let t = InfoTag::parse(&f).unwrap();
        assert_eq!(t.kind, InfoKind::Xing);
        assert_eq!(t.frames, Some(1234));
        assert_eq!(t.bytes, Some(5_678_901));
        assert_eq!(t.quality, Some(57));
        let toc = t.toc.unwrap();
        assert_eq!((toc[0], toc[1], toc[99]), (0, 2, 198));
        let lame = t.lame.unwrap();
        assert_eq!(&lame.encoder, b"LAME3.100");
        assert_eq!((lame.revision, lame.vbr_method, lame.lowpass), (1, 3, 160));
        assert_eq!(lame.enc_delay, 576);
        assert_eq!(lame.enc_padding, 1234);
        assert_eq!(lame.music_length, 5_678_901);
        assert_eq!(lame.music_crc, 0xBEEF);
        assert!(lame.crc_ok);
        assert!(t.vbri.is_none());
    }

    #[test]
    fn lame_crc_mismatch_is_reported() {
        let (mut f, l) = xing_frame(H128, 417, *b"Info", 0xF);
        put_lame(&mut f, l, 576, 1234);
        f[l + 10] ^= 1; // corrupt a covered byte
        let t = InfoTag::parse(&f).unwrap();
        assert_eq!(t.kind, InfoKind::Info);
        let lame = t.lame.unwrap();
        assert!(!lame.crc_ok);
        assert_eq!((lame.enc_delay, lame.enc_padding), (576, 1234));
    }

    /// Store a tag CRC computed the way the ffmpeg muxer does: first 190 bytes of the frame,
    /// CRC field as 0, zero fill past the frame end. Independent of `crc16_ffmpeg`.
    fn put_ffmpeg_crc(f: &mut [u8], l: usize) {
        let mut buf = [0u8; 190];
        let n = f.len().min(190);
        buf[..n].copy_from_slice(&f[..n]);
        for i in [l + 34, l + 35] {
            if i < 190 {
                buf[i] = 0;
            }
        }
        let crc = crc16_lame(&buf);
        f[l + 34..l + 36].copy_from_slice(&crc.to_be_bytes());
    }

    #[test]
    fn ffmpeg_crc_range_accepted_mono_and_lsf() {
        // MPEG-1 mono 128 kbps: Xing at 21, LAME at 141, CRC field at 175 (inside the 190).
        let (mut f, l) = xing_frame(H128_MONO, 417, *b"Info", 0xF);
        assert_eq!(l, 141);
        put_lame(&mut f, l, 576, 1234);
        f[180] = 0x5A; // a byte after the tag: covered by ffmpeg's range only
        put_ffmpeg_crc(&mut f, l);
        let lame = InfoTag::parse(&f).unwrap().lame.unwrap();
        assert!(lame.crc_ok);
        assert_eq!(lame.crc_method, Some(LameCrcMethod::Ffmpeg));
        assert_eq!((lame.enc_delay, lame.enc_padding), (576, 1234));
        // MPEG-2 22.05 kHz mono 56 kbps: 182-byte frame, shorter than 190 (zero fill);
        // Xing at 13, LAME at 133.
        let (mut f, l) = xing_frame(0xFFF3_70C4, 182, *b"Xing", 0xF);
        assert_eq!(l, 133);
        put_lame(&mut f, l, 1105, 300);
        put_ffmpeg_crc(&mut f, l);
        let lame = InfoTag::parse(&f).unwrap().lame.unwrap();
        assert_eq!(lame.crc_method, Some(LameCrcMethod::Ffmpeg));
        // Corrupting a covered byte fails both methods, but delay/padding are still read.
        f[l + 10] ^= 1;
        let lame = InfoTag::parse(&f).unwrap().lame.unwrap();
        assert_eq!((lame.crc_ok, lame.crc_method), (false, None));
        assert_eq!((lame.enc_delay, lame.enc_padding), (1105, 300));
    }

    #[test]
    fn both_methods_agree_for_mpeg1_stereo() {
        // L + 34 = 190: the two ranges coincide; LAME is reported.
        let (mut f, l) = xing_frame(H128, 417, *b"Info", 0xF);
        put_lame(&mut f, l, 576, 1234);
        assert_eq!(l + 34, 190);
        let stored = u16::from_be_bytes([f[l + 34], f[l + 35]]);
        put_ffmpeg_crc(&mut f, l);
        assert_eq!(u16::from_be_bytes([f[l + 34], f[l + 35]]), stored);
        let lame = InfoTag::parse(&f).unwrap().lame.unwrap();
        assert_eq!(lame.crc_method, Some(LameCrcMethod::Lame));
    }

    #[test]
    fn sori_encoder_string_is_nine_bytes_and_parsed() {
        let s = sori_encoder_string();
        assert_eq!(&s, b"LAMEsori1");
        assert!(is_lame_encoder(&s));
        // The pre-D-0025 string is no longer treated as a LAME extension.
        assert!(!is_lame_encoder(b"sori0.1.0"));
    }

    #[test]
    fn delay_padding_extremes() {
        let (mut f, l) = xing_frame(H128, 417, *b"Info", 0xF);
        put_lame(&mut f, l, 0xFFF, 0);
        let lame = InfoTag::parse(&f).unwrap().lame.unwrap();
        assert_eq!((lame.enc_delay, lame.enc_padding), (4095, 0));
        put_lame(&mut f, l, 0, 0xFFF);
        let lame = InfoTag::parse(&f).unwrap().lame.unwrap();
        assert_eq!((lame.enc_delay, lame.enc_padding), (0, 4095));
    }

    #[test]
    fn xing_without_toc_moves_lame_up() {
        // Frames + bytes only, mono MPEG-1: Xing at 21, LAME at 21 + 16.
        let (mut f, l) = xing_frame(H128_MONO, 417, *b"Xing", 0x3);
        assert_eq!(l, 21 + 16);
        put_lame(&mut f, l, 1105, 300);
        let t = InfoTag::parse(&f).unwrap();
        assert_eq!(t.frames, Some(1234));
        assert_eq!(t.bytes, Some(5_678_901));
        assert!(t.toc.is_none());
        assert!(t.quality.is_none());
        let lame = t.lame.unwrap();
        assert_eq!((lame.enc_delay, lame.enc_padding), (1105, 300));
        assert!(lame.crc_ok);
    }

    #[test]
    fn xing_lsf_without_lame() {
        let (f, _) = xing_frame(H_LSF, 208, *b"Xing", 0x1);
        let t = InfoTag::parse(&f).unwrap();
        assert_eq!(t.frames, Some(1234));
        assert_eq!(
            (t.bytes, t.toc, t.quality, t.lame),
            (None, None, None, None)
        );
    }

    #[test]
    fn unknown_flag_bits_are_ignored() {
        let (f, _) = xing_frame(H128, 417, *b"Xing", 0xFFFF_FFF1);
        let t = InfoTag::parse(&f).unwrap();
        assert_eq!(t.frames, Some(1234));
    }

    #[test]
    fn vbri_fields() {
        let mut f = blank(H128, 417);
        let v = 36;
        f[v..v + 4].copy_from_slice(b"VBRI");
        f[v + 4..v + 6].copy_from_slice(&1u16.to_be_bytes());
        f[v + 6..v + 8].copy_from_slice(&0x1234u16.to_be_bytes());
        f[v + 8..v + 10].copy_from_slice(&75u16.to_be_bytes());
        f[v + 10..v + 14].copy_from_slice(&3_000_000u32.to_be_bytes());
        f[v + 14..v + 18].copy_from_slice(&7000u32.to_be_bytes());
        f[v + 18..v + 20].copy_from_slice(&3u16.to_be_bytes());
        f[v + 20..v + 22].copy_from_slice(&1u16.to_be_bytes());
        f[v + 22..v + 24].copy_from_slice(&2u16.to_be_bytes());
        f[v + 24..v + 26].copy_from_slice(&100u16.to_be_bytes());
        f[v + 26..v + 32].copy_from_slice(&[0x01, 0x00, 0x02, 0x10, 0xFF, 0xFF]);
        let t = InfoTag::parse(&f).unwrap();
        assert_eq!(t.kind, InfoKind::Vbri);
        assert_eq!(t.frames, Some(7000));
        assert_eq!(t.bytes, Some(3_000_000));
        assert_eq!(t.quality, Some(75));
        assert!(t.toc.is_none() && t.lame.is_none());
        let vb = t.vbri.unwrap();
        assert_eq!(
            vb,
            VbriInfo {
                version: 1,
                delay: 0x1234,
                toc_entries: 3,
                toc_scale: 1,
                toc_entry_size: 2,
                frames_per_entry: 100
            }
        );
        assert_eq!(vb.toc_entry(&f, 0), Some(0x0100));
        assert_eq!(vb.toc_entry(&f, 1), Some(0x0210));
        assert_eq!(vb.toc_entry(&f, 2), Some(0xFFFF));
        assert_eq!(vb.toc_entry(&f, 3), None);
        assert_eq!(vb.toc_entry(&f[..60], 2), None);
        let bad = VbriInfo {
            toc_entry_size: 5,
            ..vb
        };
        assert_eq!(bad.toc_entry(&f, 0), None);
    }

    #[test]
    fn not_a_tag_and_bad_header() {
        assert_eq!(
            InfoTag::parse(&blank(H128, 417)),
            Err(InfoTagError::NotATag)
        );
        assert_eq!(InfoTag::parse(&[0u8; 400]), Err(InfoTagError::BadHeader));
        assert_eq!(InfoTag::parse(&[]), Err(InfoTagError::BadHeader));
        // Signature in the wrong place (MPEG-1 stereo Xing at 21 instead of 36).
        let mut f = blank(H128, 417);
        f[21..25].copy_from_slice(b"Xing");
        assert_eq!(InfoTag::parse(&f), Err(InfoTagError::NotATag));
    }

    #[test]
    fn truncated_tags_do_not_panic() {
        let (mut full, l) = xing_frame(H128, 417, *b"Xing", 0xF);
        put_lame(&mut full, l, 576, 1234);
        for cut in 0..full.len() {
            let r = InfoTag::parse(&full[..cut]);
            if cut < 40 {
                assert!(r.is_err(), "cut {cut}");
            } else if cut < l {
                assert_eq!(r, Err(InfoTagError::Truncated), "cut {cut}");
            } else if cut < l + LAME_EXT_LEN {
                assert!(r.unwrap().lame.is_none(), "cut {cut}");
            } else {
                assert!(r.unwrap().lame.unwrap().crc_ok);
            }
        }
        let mut f = blank(H128, 417);
        f[36..40].copy_from_slice(b"VBRI");
        for cut in 0..62 {
            assert!(InfoTag::parse(&f[..cut]).is_err(), "cut {cut}");
        }
        assert!(InfoTag::parse(&f[..62]).is_ok());
    }

    #[test]
    fn hostile_bytes_after_signature() {
        let mut x: u32 = 0x9E37_79B9;
        for sig in [b"Xing", b"Info", b"VBRI"] {
            for _ in 0..200 {
                let mut f = blank(H128, 417);
                for b in &mut f[4..] {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    *b = (x >> 24) as u8;
                }
                // MPEG-1 stereo: Xing/Info and VBRI both sit at 36.
                f[36..40].copy_from_slice(sig);
                if let Ok(t) = InfoTag::parse(&f) {
                    if let Some(v) = t.vbri {
                        for i in 0..v.toc_entries.min(300) {
                            let _ = v.toc_entry(&f, i);
                        }
                    }
                }
            }
        }
    }
}
