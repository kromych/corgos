//! MP3 frame header — ISO/IEC 11172-3 §2.4.1.3 (MPEG-1) and ISO/IEC 13818-3 §2.4.1.3 (MPEG-2 LSF).
//! MPEG-2.5 is the unofficial Fraunhofer extension (sample rates 8/11.025/12 kHz), signalled
//! by the first sync bit being clear in the `version` field.
//!
//! Bit layout of the 32-bit header (MSB first):
//!
//! ```text
//! AAAAAAAA AAABBCCD EEEEFFGH IIJJKLMM
//! A (11) frame sync, all ones          F (2) sample-rate index
//! B (2)  version id                    G (1) padding
//! C (2)  layer                         H (1) private
//! D (1)  protection (0 = CRC present)  I (2) channel mode
//! E (4)  bitrate index                 J (2) mode extension
//!                                      K (1) copyright
//!                                      L (1) original
//!                                      M (2) emphasis
//! ```
//!
//! Only Layer III is accepted; Layer I/II headers parse as [`HeaderError::UnsupportedLayer`].

use core::fmt;

/// MPEG audio version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Version {
    /// MPEG-1 (ISO/IEC 11172-3): 32/44.1/48 kHz, 1152 samples per frame.
    Mpeg1,
    /// MPEG-2 LSF (ISO/IEC 13818-3): 16/22.05/24 kHz, 576 samples per frame.
    Mpeg2,
    /// MPEG-2.5 (unofficial): 8/11.025/12 kHz, 576 samples per frame.
    Mpeg25,
}

impl Version {
    /// `true` for MPEG-2 and MPEG-2.5 (the low-sampling-frequency variants).
    #[inline]
    pub const fn is_lsf(self) -> bool {
        !matches!(self, Version::Mpeg1)
    }
}

/// MPEG audio layer. Only [`Layer::III`] is supported by sori-mp3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Layer {
    /// Layer I.
    I,
    /// Layer II.
    II,
    /// Layer III (MP3).
    III,
}

/// Channel mode (header field `mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChannelMode {
    /// Two independent channels.
    Stereo,
    /// Joint stereo; see [`FrameHeader::ms_stereo`] / [`FrameHeader::intensity_stereo`].
    JointStereo,
    /// Two independent mono programmes.
    DualChannel,
    /// Single channel.
    Mono,
}

/// De-emphasis (header field `emphasis`). Practically always [`Emphasis::None`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Emphasis {
    /// No emphasis.
    None,
    /// 50/15 µs.
    Ms5015,
    /// CCITT J.17.
    CcittJ17,
}

/// Why a 32-bit word is not a usable Layer III frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// The 11 sync bits are not all ones.
    NoSync,
    /// Version id `01` is reserved.
    ReservedVersion,
    /// Layer id `00` is reserved.
    ReservedLayer,
    /// Layer I or II: valid MPEG audio, but sori-mp3 only handles Layer III.
    UnsupportedLayer(Layer),
    /// Bitrate index `1111` is forbidden.
    BadBitrate,
    /// Sample-rate index `11` is reserved.
    BadSampleRate,
    /// Emphasis `10` is reserved.
    ReservedEmphasis,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSync => f.write_str("no frame sync"),
            Self::ReservedVersion => f.write_str("reserved version id"),
            Self::ReservedLayer => f.write_str("reserved layer id"),
            Self::UnsupportedLayer(l) => write!(f, "unsupported layer {l:?}"),
            Self::BadBitrate => f.write_str("forbidden bitrate index 15"),
            Self::BadSampleRate => f.write_str("reserved sample-rate index"),
            Self::ReservedEmphasis => f.write_str("reserved emphasis"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for HeaderError {}

/// Layer III bitrates in kbit/s, indexed by the 4-bit `bitrate_index`.
/// Index 0 is "free format", index 15 is forbidden (ISO/IEC 11172-3 Table 3-B.1 / 13818-3 Table B.1).
const BITRATE_KBPS_V1: [u16; 16] = [
    0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
];
const BITRATE_KBPS_V2: [u16; 16] = [
    0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0,
];

/// Sample rates in Hz, indexed by `[version][sampling_frequency_index]`. Index 3 is reserved.
const SAMPLE_RATE_HZ: [[u32; 3]; 3] = [
    [44_100, 48_000, 32_000], // MPEG-1
    [22_050, 24_000, 16_000], // MPEG-2
    [11_025, 12_000, 8_000],  // MPEG-2.5
];

/// A parsed Layer III frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameHeader {
    /// MPEG version.
    pub version: Version,
    /// `true` when a 16-bit CRC follows the header (protection bit == 0).
    pub crc_protected: bool,
    /// Raw 4-bit bitrate index; 0 means free format.
    pub bitrate_index: u8,
    /// Raw 2-bit sampling-frequency index (0..=2).
    pub sample_rate_index: u8,
    /// Padding slot present (one extra byte in this frame).
    pub padding: bool,
    /// Private bit, application-defined.
    pub private: bool,
    /// Channel mode.
    pub mode: ChannelMode,
    /// Raw 2-bit mode extension (meaningful only for joint stereo).
    pub mode_extension: u8,
    /// Copyright bit.
    pub copyright: bool,
    /// Original/copy bit.
    pub original: bool,
    /// De-emphasis.
    pub emphasis: Emphasis,
}

impl FrameHeader {
    /// Parse a header from its big-endian 32-bit value.
    ///
    /// # Errors
    /// Returns a [`HeaderError`] when the word is not a valid Layer III header.
    pub const fn parse(word: u32) -> Result<Self, HeaderError> {
        if word >> 21 != 0x7FF {
            return Err(HeaderError::NoSync);
        }
        let version = match (word >> 19) & 0b11 {
            0b00 => Version::Mpeg25,
            0b01 => return Err(HeaderError::ReservedVersion),
            0b10 => Version::Mpeg2,
            _ => Version::Mpeg1,
        };
        match (word >> 17) & 0b11 {
            0b00 => return Err(HeaderError::ReservedLayer),
            0b01 => {} // Layer III
            0b10 => return Err(HeaderError::UnsupportedLayer(Layer::II)),
            _ => return Err(HeaderError::UnsupportedLayer(Layer::I)),
        }
        let crc_protected = (word >> 16) & 1 == 0;
        let bitrate_index = ((word >> 12) & 0xF) as u8;
        if bitrate_index == 15 {
            return Err(HeaderError::BadBitrate);
        }
        let sample_rate_index = ((word >> 10) & 0b11) as u8;
        if sample_rate_index == 3 {
            return Err(HeaderError::BadSampleRate);
        }
        let padding = (word >> 9) & 1 == 1;
        let private = (word >> 8) & 1 == 1;
        let mode = match (word >> 6) & 0b11 {
            0b00 => ChannelMode::Stereo,
            0b01 => ChannelMode::JointStereo,
            0b10 => ChannelMode::DualChannel,
            _ => ChannelMode::Mono,
        };
        let mode_extension = ((word >> 4) & 0b11) as u8;
        let copyright = (word >> 3) & 1 == 1;
        let original = (word >> 2) & 1 == 1;
        let emphasis = match word & 0b11 {
            0b00 => Emphasis::None,
            0b01 => Emphasis::Ms5015,
            0b10 => return Err(HeaderError::ReservedEmphasis),
            _ => Emphasis::CcittJ17,
        };
        Ok(Self {
            version,
            crc_protected,
            bitrate_index,
            sample_rate_index,
            padding,
            private,
            mode,
            mode_extension,
            copyright,
            original,
            emphasis,
        })
    }

    /// Parse a header from the first four bytes of `bytes`.
    ///
    /// # Errors
    /// [`HeaderError::NoSync`] if fewer than four bytes are given, otherwise as [`Self::parse`].
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, HeaderError> {
        match bytes {
            [a, b, c, d, ..] => Self::parse(u32::from_be_bytes([*a, *b, *c, *d])),
            _ => Err(HeaderError::NoSync),
        }
    }

    /// Re-encode this header as its big-endian 32-bit value (used by the encoder and by tests).
    pub const fn to_word(&self) -> u32 {
        let version_bits: u32 = match self.version {
            Version::Mpeg25 => 0b00,
            Version::Mpeg2 => 0b10,
            Version::Mpeg1 => 0b11,
        };
        let mode_bits: u32 = match self.mode {
            ChannelMode::Stereo => 0b00,
            ChannelMode::JointStereo => 0b01,
            ChannelMode::DualChannel => 0b10,
            ChannelMode::Mono => 0b11,
        };
        let emphasis_bits: u32 = match self.emphasis {
            Emphasis::None => 0b00,
            Emphasis::Ms5015 => 0b01,
            Emphasis::CcittJ17 => 0b11,
        };
        (0x7FF << 21)
            | (version_bits << 19)
            | (0b01 << 17) // Layer III
            | ((!self.crc_protected as u32) << 16)
            | ((self.bitrate_index as u32) << 12)
            | ((self.sample_rate_index as u32) << 10)
            | ((self.padding as u32) << 9)
            | ((self.private as u32) << 8)
            | (mode_bits << 6)
            | ((self.mode_extension as u32) << 4)
            | ((self.copyright as u32) << 3)
            | ((self.original as u32) << 2)
            | emphasis_bits
    }

    /// The four header bytes in stream order (big-endian [`to_word`](Self::to_word);
    /// design 08 §6.2).
    pub const fn to_bytes(&self) -> [u8; 4] {
        self.to_word().to_be_bytes()
    }

    /// `bitrate_index` of `kbps` for `version` (Table of §2.4.2.3 / 13818-3), or `None` if
    /// the bitrate does not exist for that version. Free format (index 0) is never returned.
    pub const fn bitrate_index_of(version: Version, kbps: u16) -> Option<u8> {
        let table = match version {
            Version::Mpeg1 => &BITRATE_KBPS_V1,
            Version::Mpeg2 | Version::Mpeg25 => &BITRATE_KBPS_V2,
        };
        let mut i = 1;
        while i < 15 {
            if table[i] == kbps {
                #[allow(clippy::cast_possible_truncation)] // i < 15
                return Some(i as u8);
            }
            i += 1;
        }
        None
    }

    /// `(version, sample_rate_index)` of a sample rate in Hz, or `None` if no MPEG version
    /// has it.
    pub const fn sample_rate_index_of(hz: u32) -> Option<(Version, u8)> {
        let versions = [Version::Mpeg1, Version::Mpeg2, Version::Mpeg25];
        let mut v = 0;
        while v < 3 {
            let mut i = 0;
            while i < 3 {
                if SAMPLE_RATE_HZ[v][i] == hz {
                    #[allow(clippy::cast_possible_truncation)] // i < 3
                    return Some((versions[v], i as u8));
                }
                i += 1;
            }
            v += 1;
        }
        None
    }

    /// Bitrate in kbit/s, or `None` for free format (`bitrate_index == 0`).
    pub const fn bitrate_kbps(&self) -> Option<u16> {
        let kbps = match self.version {
            Version::Mpeg1 => BITRATE_KBPS_V1[self.bitrate_index as usize],
            Version::Mpeg2 | Version::Mpeg25 => BITRATE_KBPS_V2[self.bitrate_index as usize],
        };
        if kbps == 0 {
            None
        } else {
            Some(kbps)
        }
    }

    /// `true` when the frame uses free-format bitrate (length must be found from the next sync).
    #[inline]
    pub const fn is_free_format(&self) -> bool {
        self.bitrate_index == 0
    }

    /// Sample rate in Hz.
    pub const fn sample_rate_hz(&self) -> u32 {
        let v = match self.version {
            Version::Mpeg1 => 0,
            Version::Mpeg2 => 1,
            Version::Mpeg25 => 2,
        };
        SAMPLE_RATE_HZ[v][self.sample_rate_index as usize]
    }

    /// Number of channels (1 or 2).
    #[inline]
    pub const fn channels(&self) -> u8 {
        match self.mode {
            ChannelMode::Mono => 1,
            _ => 2,
        }
    }

    /// PCM samples per channel in one frame: 1152 for MPEG-1, 576 for MPEG-2/2.5.
    #[inline]
    pub const fn samples_per_frame(&self) -> u16 {
        if self.version.is_lsf() {
            576
        } else {
            1152
        }
    }

    /// Granules per frame: 2 for MPEG-1, 1 for MPEG-2/2.5.
    #[inline]
    pub const fn granules(&self) -> u8 {
        if self.version.is_lsf() {
            1
        } else {
            2
        }
    }

    /// Total frame length in bytes including header, CRC, side info and main data slots,
    /// or `None` for free format.
    ///
    /// ISO/IEC 11172-3 §2.4.3.1: `N = 144 * bitrate / sample_rate + padding` for Layer III;
    /// for LSF (13818-3) the 144 becomes 72 because a frame holds one granule.
    pub const fn frame_len(&self) -> Option<usize> {
        let Some(kbps) = self.bitrate_kbps() else {
            return None;
        };
        let coeff: u32 = if self.version.is_lsf() { 72 } else { 144 };
        let len = coeff * kbps as u32 * 1000 / self.sample_rate_hz();
        Some(len as usize + self.padding as usize)
    }

    /// Size in bytes of the side information block that follows the header (and CRC).
    pub const fn side_info_len(&self) -> usize {
        match (self.version.is_lsf(), self.channels()) {
            (false, 1) => 17,
            (false, _) => 32,
            (true, 1) => 9,
            (true, _) => 17,
        }
    }

    /// Byte offset of the side info from the start of the frame: 4 for the header, +2 if CRC.
    #[inline]
    pub const fn side_info_offset(&self) -> usize {
        4 + if self.crc_protected { 2 } else { 0 }
    }

    /// Byte offset where this frame's own main-data slots begin (reservoir not applied).
    #[inline]
    pub const fn main_data_offset(&self) -> usize {
        self.side_info_offset() + self.side_info_len()
    }

    /// Mid/side stereo flag (joint stereo only, mode extension bit 1).
    #[inline]
    pub const fn ms_stereo(&self) -> bool {
        matches!(self.mode, ChannelMode::JointStereo) && (self.mode_extension & 0b10) != 0
    }

    /// Intensity stereo flag (joint stereo only, mode extension bit 0).
    #[inline]
    pub const fn intensity_stereo(&self) -> bool {
        matches!(self.mode, ChannelMode::JointStereo) && (self.mode_extension & 0b01) != 0
    }

    /// `true` if `other` could be the next frame of the same stream: same version, sample rate
    /// and (approximately) the same channel layout. Bitrate may differ (VBR).
    pub const fn is_compatible_with(&self, other: &Self) -> bool {
        matches!(
            (self.version, other.version),
            (Version::Mpeg1, Version::Mpeg1)
                | (Version::Mpeg2, Version::Mpeg2)
                | (Version::Mpeg25, Version::Mpeg25)
        ) && self.sample_rate_index == other.sample_rate_index
            && self.channels() == other.channels()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0xFFFB9064: MPEG-1 Layer III, no CRC, 128 kbps, 44.1 kHz, no padding, joint stereo (ext 01).
    const H_V1_128_441_JS: u32 = 0xFFFB_9064;
    /// `0xFFF3_5000`: MPEG-2 Layer III, no CRC, 40 kbps, 22.05 kHz, stereo.
    const H_V2_40_2205_ST: u32 = 0xFFF3_5000;
    /// `0xFFE3_12C0`: MPEG-2.5 Layer III, no CRC, 8 kbps, 11.025 kHz, padding, mono.
    const H_V25_8_11025_MONO: u32 = 0xFFE3_12C0;

    #[test]
    fn parses_mpeg1_joint_stereo() {
        let h = FrameHeader::parse(H_V1_128_441_JS).unwrap();
        assert_eq!(h.version, Version::Mpeg1);
        assert!(!h.crc_protected);
        assert_eq!(h.bitrate_kbps(), Some(128));
        assert_eq!(h.sample_rate_hz(), 44_100);
        assert!(!h.padding);
        assert_eq!(h.mode, ChannelMode::JointStereo);
        assert_eq!(h.mode_extension, 0b10);
        assert!(h.ms_stereo());
        assert!(!h.intensity_stereo());
        assert_eq!(h.frame_len(), Some(417));
        assert_eq!(h.samples_per_frame(), 1152);
        assert_eq!(h.granules(), 2);
        assert_eq!(h.side_info_len(), 32);
        assert_eq!(h.main_data_offset(), 36);
        assert_eq!(h.emphasis, Emphasis::None);
    }

    #[test]
    fn parses_mpeg2_stereo() {
        let h = FrameHeader::parse(H_V2_40_2205_ST).unwrap();
        assert_eq!(h.version, Version::Mpeg2);
        assert_eq!(h.bitrate_kbps(), Some(40));
        assert_eq!(h.sample_rate_hz(), 22_050);
        assert_eq!(h.mode, ChannelMode::Stereo);
        assert_eq!(h.frame_len(), Some(130)); // 72*40000/22050 = 130.6 -> 130
        assert_eq!(h.samples_per_frame(), 576);
        assert_eq!(h.side_info_len(), 17);
    }

    #[test]
    fn parses_mpeg25_mono_with_padding() {
        let h = FrameHeader::parse(H_V25_8_11025_MONO).unwrap();
        assert_eq!(h.version, Version::Mpeg25);
        assert_eq!(h.bitrate_kbps(), Some(8));
        assert_eq!(h.sample_rate_hz(), 11_025);
        assert!(h.padding);
        assert_eq!(h.mode, ChannelMode::Mono);
        assert_eq!(h.channels(), 1);
        assert_eq!(h.frame_len(), Some(53)); // 72*8000/11025 = 52.2 -> 52, +1 padding
        assert_eq!(h.side_info_len(), 9);
        assert_eq!(h.main_data_offset(), 13);
    }

    #[test]
    fn crc_flag_moves_side_info() {
        // Same as H_V1 but protection bit cleared (CRC present).
        let h = FrameHeader::parse(H_V1_128_441_JS & !(1 << 16)).unwrap();
        assert!(h.crc_protected);
        assert_eq!(h.side_info_offset(), 6);
        assert_eq!(h.main_data_offset(), 38);
        assert_eq!(h.frame_len(), Some(417)); // CRC is inside the frame length
    }

    #[test]
    fn free_format_has_no_length() {
        let h = FrameHeader::parse(H_V1_128_441_JS & !(0xF << 12)).unwrap();
        assert!(h.is_free_format());
        assert_eq!(h.bitrate_kbps(), None);
        assert_eq!(h.frame_len(), None);
    }

    #[test]
    fn frame_lengths_match_iso_table_for_all_mpeg1_bitrates() {
        // Known 44.1 kHz MPEG-1 frame sizes without padding.
        let expected = [
            104, 130, 156, 182, 208, 261, 313, 365, 417, 522, 626, 731, 835, 1044,
        ];
        for (i, want) in expected.iter().enumerate() {
            let word = (H_V1_128_441_JS & !(0xF << 12)) | ((u32::try_from(i + 1).unwrap()) << 12);
            let h = FrameHeader::parse(word).unwrap();
            assert_eq!(h.frame_len(), Some(*want), "bitrate index {}", i + 1);
        }
    }

    #[test]
    fn rejects_invalid_words() {
        assert_eq!(FrameHeader::parse(0x0000_0000), Err(HeaderError::NoSync));
        assert_eq!(FrameHeader::parse(0xFFD0_0000), Err(HeaderError::NoSync)); // 10 sync bits only
                                                                               // version 01 reserved
        assert_eq!(
            FrameHeader::parse(0xFFEB_9064),
            Err(HeaderError::ReservedVersion)
        );
        // layer 00 reserved
        assert_eq!(
            FrameHeader::parse(0xFFF9_9064),
            Err(HeaderError::ReservedLayer)
        );
        // Layer II
        assert_eq!(
            FrameHeader::parse(0xFFFD_9064),
            Err(HeaderError::UnsupportedLayer(Layer::II))
        );
        // Layer I
        assert_eq!(
            FrameHeader::parse(0xFFFF_9064),
            Err(HeaderError::UnsupportedLayer(Layer::I))
        );
        // bitrate 15
        assert_eq!(
            FrameHeader::parse(0xFFFB_F064),
            Err(HeaderError::BadBitrate)
        );
        // sample rate index 3
        assert_eq!(
            FrameHeader::parse(0xFFFB_9C64),
            Err(HeaderError::BadSampleRate)
        );
        // emphasis 10
        assert_eq!(
            FrameHeader::parse(0xFFFB_9066),
            Err(HeaderError::ReservedEmphasis)
        );
    }

    #[test]
    fn parse_bytes_needs_four_bytes() {
        assert_eq!(
            FrameHeader::parse_bytes(&[0xFF, 0xFB]),
            Err(HeaderError::NoSync)
        );
        assert!(FrameHeader::parse_bytes(&H_V1_128_441_JS.to_be_bytes()).is_ok());
    }

    #[test]
    fn round_trips_through_to_word() {
        for word in [
            H_V1_128_441_JS,
            H_V2_40_2205_ST,
            H_V25_8_11025_MONO,
            0xFFFA_9064,
        ] {
            let h = FrameHeader::parse(word).unwrap();
            assert_eq!(h.to_word(), word, "{word:#010x}");
            assert_eq!(FrameHeader::parse(h.to_word()).unwrap(), h);
        }
    }

    #[test]
    fn compatibility_ignores_bitrate_but_not_sample_rate() {
        let a = FrameHeader::parse(H_V1_128_441_JS).unwrap();
        let b = FrameHeader::parse((H_V1_128_441_JS & !(0xF << 12)) | (0xE << 12)).unwrap(); // 320k
        let c = FrameHeader::parse(H_V1_128_441_JS | (1 << 10)).unwrap(); // 48 kHz
        assert!(a.is_compatible_with(&b));
        assert!(!a.is_compatible_with(&c));
        assert!(!a.is_compatible_with(&FrameHeader::parse(H_V2_40_2205_ST).unwrap()));
    }

    #[test]
    fn every_layer3_word_round_trips_or_is_rejected() {
        // All 2^17 field combinations of each of the four version codes (sync and the Layer III
        // code fixed): a word either parses and writes back to itself, or names a reserved
        // value (version 01, bitrate 1111, sample rate 11, emphasis 10).
        let mut ok = 0u32;
        for version in 0..4u32 {
            for low in 0..(1u32 << 17) {
                let word = (0x7FF << 21) | (version << 19) | (0b01 << 17) | low;
                if let Ok(h) = FrameHeader::parse(word) {
                    assert_eq!(h.to_word(), word, "{word:#010x}");
                    assert_eq!(h.to_bytes(), word.to_be_bytes());
                    assert_eq!(FrameHeader::parse_bytes(&h.to_bytes()), Ok(h));
                    ok += 1;
                } else {
                    let reserved = version == 0b01
                        || (word >> 12) & 0xF == 0xF
                        || (word >> 10) & 3 == 3
                        || word & 3 == 2;
                    assert!(reserved, "{word:#010x} rejected");
                }
            }
        }
        // 3 versions × 2 protection × 15 bitrates (free format included) × 3 rates
        // × 2^8 (padding .. original) × 3 emphases.
        assert_eq!(ok, 3 * 2 * 15 * 3 * 256 * 3);
    }

    #[test]
    fn index_lookups_invert_the_tables() {
        for version in [Version::Mpeg1, Version::Mpeg2, Version::Mpeg25] {
            for idx in 1..15u8 {
                let h = FrameHeader {
                    version,
                    crc_protected: false,
                    bitrate_index: idx,
                    sample_rate_index: 0,
                    padding: false,
                    private: false,
                    mode: ChannelMode::Mono,
                    mode_extension: 0,
                    copyright: false,
                    original: true,
                    emphasis: Emphasis::None,
                };
                let kbps = h.bitrate_kbps().unwrap();
                assert_eq!(FrameHeader::bitrate_index_of(version, kbps), Some(idx));
            }
        }
        assert_eq!(FrameHeader::bitrate_index_of(Version::Mpeg1, 144), None);
        assert_eq!(FrameHeader::bitrate_index_of(Version::Mpeg1, 0), None);
        assert_eq!(
            FrameHeader::sample_rate_index_of(44_100),
            Some((Version::Mpeg1, 0))
        );
        assert_eq!(
            FrameHeader::sample_rate_index_of(16_000),
            Some((Version::Mpeg2, 2))
        );
        assert_eq!(
            FrameHeader::sample_rate_index_of(11_025),
            Some((Version::Mpeg25, 0))
        );
        assert_eq!(FrameHeader::sample_rate_index_of(44_000), None);
    }
}
