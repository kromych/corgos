//! A2DP §4.3 and Appendix B. The encoder supplies complete frames.
use super::{Error, Source, State};

const HEADER: usize = 12 + 1; // RTP without extensions, then the SBC frame count
const LOUDNESS_16_8: u8 = 0x15;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    JointStereo,
    Stereo,
    Mono,
}

/// Fixed bitpool, loudness, 16 blocks and 8 subbands (128 samples per channel).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sbc {
    pub sample_rate: u32,
    pub mode: Mode,
    pub bitpool: u8,
}

/// Walk the complete service list, even after seeing SBC. A truncated tail
/// or duplicate mandatory category makes the entire response ambiguous.
pub(super) fn select(mut data: &[u8]) -> Result<Option<Sbc>, Error> {
    let mut transport = false;
    let mut codec = None;
    while let [category, size, rest @ ..] = data {
        let (value, tail) = rest
            .split_at_checked(*size as usize)
            .ok_or(Error::Malformed)?;
        data = tail;
        match *category {
            1 if !transport && value.is_empty() => transport = true,
            7 if codec.is_none() && value.len() >= 2 => codec = Some(value),
            1 | 7 => return Err(Error::Malformed),
            _ => {} // optional services are never selected
        }
    }
    if !data.is_empty() || !transport {
        return Err(Error::Malformed);
    }
    let codec = codec.ok_or(Error::Malformed)?;
    if codec[0] >> 4 != 0 || codec[1] != 0 {
        return Ok(None);
    }
    let &[_, _, format, options, min, max] = codec else {
        return Err(Error::Malformed);
    };
    if !(2..=250).contains(&min) || !(min..=250).contains(&max) {
        return Err(Error::Malformed);
    }
    if options & LOUDNESS_16_8 != LOUDNESS_16_8 {
        return Ok(None);
    }
    // Table 4.7. Prefer the mixer rate. Respect a lower sink ceiling.
    for (hz, flag, stereo, mono) in [(48_000, 0x10, 51, 29), (44_100, 0x20, 53, 31)] {
        if format & flag == 0 {
            continue;
        }
        for (mask, mode, limit) in [
            (1, Mode::JointStereo, stereo),
            (2, Mode::Stereo, stereo),
            (8, Mode::Mono, mono),
        ] {
            if format & mask != 0 && min <= limit {
                return Ok(Some(Sbc {
                    sample_rate: hz,
                    mode,
                    bitpool: max.min(limit),
                }));
            }
        }
    }
    Ok(None)
}

impl Sbc {
    pub(super) fn services(self) -> [u8; 10] {
        let rate = if self.sample_rate == 48_000 {
            0x10
        } else {
            0x20
        };
        let mode = match self.mode {
            Mode::JointStereo => 1,
            Mode::Stereo => 2,
            Mode::Mono => 8,
        };
        [
            1,
            0,
            7,
            6,
            0,
            0,
            rate | mode,
            LOUDNESS_16_8,
            self.bitpool,
            self.bitpool,
        ]
    }

    fn prefix(self) -> usize {
        // Four header bytes, optional joint bits and four scale bytes per channel.
        match self.mode {
            Mode::JointStereo => 13,
            Mode::Stereo => 12,
            Mode::Mono => 8,
        }
    }

    pub fn frame_len(self) -> usize {
        self.prefix() + 2 * usize::from(self.bitpool)
    }

    pub(super) fn header(self) -> u8 {
        let mode = match self.mode {
            Mode::JointStereo => 0x0c,
            Mode::Stereo => 0x08,
            Mode::Mono => 0,
        };
        mode | if self.sample_rate == 48_000 {
            0xf1
        } else {
            0xb1
        }
    }

    pub(super) fn crc(self, frame: &[u8]) -> u8 {
        // B.6.1.1 covers the configuration, joint bits and scale factors.
        let mut crc = 0x0fu8;
        for byte in frame[1..3].iter().chain(&frame[4..self.prefix()]) {
            crc ^= byte;
            for _ in 0..8 {
                crc = (crc << 1) ^ if crc & 0x80 != 0 { 0x1d } else { 0 };
            }
        }
        crc
    }

    pub(super) fn valid(self, frame: &[u8]) -> bool {
        frame.len() == self.frame_len()
            && frame[..3] == [0x9c, self.header(), self.bitpool]
            && self.crc(frame) == frame[3]
    }
}

impl Source {
    pub fn frames_per_packet(&self) -> usize {
        let Some(config) = self.config else { return 0 };
        (usize::from(self.mtu).saturating_sub(HEADER) / config.frame_len()).min(15)
    }

    /// Write one complete media SDU. Reserve transport capacity before calling.
    /// Failures leave both the output buffer and the RTP counters untouched.
    pub fn packetize(&mut self, frames: &[&[u8]], out: &mut [u8]) -> Result<usize, Error> {
        if self.state != State::Streaming {
            return Err(Error::Busy);
        }
        let config = self.config.ok_or(Error::Detached)?;
        if frames.is_empty() {
            return Err(Error::Invalid);
        }
        if frames.len() > self.frames_per_packet() {
            return Err(Error::Overflow);
        }
        let len = HEADER + frames.len() * config.frame_len();
        let packet = out.get_mut(..len).ok_or(Error::Overflow)?;
        if !frames.iter().all(|frame| config.valid(frame)) {
            return Err(Error::Malformed);
        }
        packet[..2].copy_from_slice(&[0x80, 96]);
        packet[2..4].copy_from_slice(&self.sequence.to_be_bytes());
        packet[4..8].copy_from_slice(&self.timestamp.to_be_bytes());
        packet[8..12].copy_from_slice(&self.ssrc.to_be_bytes());
        packet[12] = frames.len() as u8;
        for (dst, frame) in packet[HEADER..]
            .chunks_exact_mut(config.frame_len())
            .zip(frames)
        {
            dst.copy_from_slice(frame);
        }
        self.sequence = self.sequence.wrapping_add(1);
        self.timestamp = self.timestamp.wrapping_add(128 * frames.len() as u32);
        Ok(len)
    }
}
