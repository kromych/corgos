//! RFC 3550 and RFC 7741. Assemble a single complete VP8 picture, discarding
//! all dependent frames after a sequence gap until a fresh keyframe arrives.
use crate::sdp::Stream;
use alloc::vec::Vec;

pub struct Packet<'a> {
    pub timestamp: u32,
    pub seq: u16,
    marker: bool,
    pub payload: &'a [u8],
}

pub fn matches(data: &[u8], stream: Stream) -> bool {
    data.len() >= 12
        && data[0] >> 6 == 2
        && data[1] & 127 == stream.pt
        && data[8..12] == stream.ssrc.to_be_bytes()
}

impl<'a> Packet<'a> {
    pub fn parse(b: &'a [u8]) -> Option<Self> {
        if b.len() < 12 || b[0] >> 6 != 2 {
            return None;
        }
        let mut off = 12 + usize::from(b[0] & 15) * 4;
        if b[0] & 16 != 0 {
            let n = u16::from_be_bytes(b.get(off + 2..off + 4)?.try_into().ok()?);
            off += 4 + 4 * usize::from(n);
        }
        let mut end = b.len();
        if b[0] & 32 != 0 {
            let padding = *b.last()? as usize;
            if padding == 0 {
                return None;
            }
            end = end.checked_sub(padding)?;
        }
        if off >= end {
            return None;
        }
        Some(Self {
            timestamp: u32::from_be_bytes(b[4..8].try_into().ok()?),
            seq: u16::from_be_bytes(b[2..4].try_into().ok()?),
            marker: b[1] & 128 != 0,
            payload: &b[off..end],
        })
    }
    fn vp8(&self) -> Option<(bool, &'a [u8])> {
        let data = self.payload;
        let header = *data.first()?;
        let mut off = 1;
        if header & 128 != 0 {
            let flags = *data.get(off)?;
            off += 1;
            if flags & 128 != 0 {
                off += if *data.get(off)? & 128 != 0 { 2 } else { 1 };
            }
            off += usize::from(flags & 64 != 0) + usize::from(flags & 48 != 0);
        }
        let payload = data.get(off..).filter(|v| !v.is_empty())?;
        Some((header & 0x1f == 0x10, payload))
    }
}

#[derive(Default)]
pub struct Frames {
    bytes: Vec<u8>,
    current: Option<(u32, u64)>,
    next: Option<u16>,
    last: Option<u32>,
    valid: bool,
    pub dropped: u32,
    pub duplicates: u32,
    next_pli: u64,
}

impl Frames {
    pub(crate) fn pause(&mut self) {
        self.valid = false;
        self.current = None;
        self.bytes.clear();
    }
    pub fn lost(&mut self) {
        self.pause();
        self.dropped = self.dropped.saturating_add(1);
    }
    pub fn push(&mut self, data: &[u8], now: u64) -> Option<&[u8]> {
        let pkt = Packet::parse(data)?;
        let (start, payload) = pkt.vp8()?;
        if let Some(seq) = self.next {
            let gap = pkt.seq.wrapping_sub(seq);
            if gap >= 32768 {
                self.duplicates = self.duplicates.saturating_add(1);
                return None;
            }
            if gap != 0 {
                self.lost();
            }
        }
        self.next = Some(pkt.seq.wrapping_add(1));
        if start {
            if let Some(last) = self.last {
                let delta = pkt.timestamp.wrapping_sub(last);
                if delta == 0 || delta >= 0x80000000 {
                    return None;
                }
            }
            if self.current.is_some() {
                self.lost();
            }
            if !self.valid && payload[0] & 1 != 0 {
                return None;
            }
            self.current = Some((pkt.timestamp, now));
            self.bytes.clear();
        }
        let (ts, first) = self.current?;
        if pkt.timestamp != ts
            || now.saturating_sub(first) > 250
            || self.bytes.len() + payload.len() > 524288
            || self.bytes.try_reserve(payload.len()).is_err()
        {
            self.lost();
            return None;
        }
        self.bytes.extend_from_slice(payload);
        if !pkt.marker {
            return None;
        }
        self.last = Some(ts);
        self.current = None;
        self.valid = true;
        Some(&self.bytes)
    }
    pub fn feedback(&mut self, now: u64, us: u32, ssrc: u32) -> Option<[u8; 12]> {
        if self
            .current
            .is_some_and(|(_, start)| now.saturating_sub(start) > 250)
        {
            self.lost();
        }
        if self.valid || now < self.next_pli {
            return None;
        }
        self.next_pli = now + 750;
        let mut pli = [0u8; 12];
        pli[..4].copy_from_slice(&[0x81, 206, 0, 2]);
        pli[4..8].copy_from_slice(&us.to_be_bytes());
        pli[8..].copy_from_slice(&ssrc.to_be_bytes());
        Some(pli)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loss_wrap_and_recovery() {
        let mut f = Frames::default();
        let mut p = [128, 96, 255, 255, 0, 0, 0, 1, 2, 3, 4, 5, 16, 0, 2];
        assert!(f.push(&p, 1).is_none());
        p[1] |= 128;
        p[2] = 0;
        p[3] = 0;
        p[12] = 0;
        assert_eq!(f.push(&p, 2), Some(&[0, 2, 0, 2][..]));
        assert!(f.push(&p, 3).is_none());
        p[7] = 2;
        p[3] = 2;
        p[12] = 16;
        p[13] = 1;
        assert!(f.push(&p, 4).is_none());
        assert!(f.feedback(4, 1, 2).is_some());
        assert!(f.feedback(5, 1, 2).is_none());
        p[7] = 3;
        p[3] = 3;
        p[13] = 0;
        assert_eq!(f.push(&p, 6), Some(&[0, 2][..]));
        assert_eq!((f.dropped, f.duplicates), (1, 1));
    }
    #[test]
    fn invalid_extensions_and_padding() {
        for len in 0..80 {
            let p = [0xbf; 80];
            assert!(Packet::parse(&p[..len]).is_none());
        }
    }
}
