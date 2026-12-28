//! Compare sender timestamps in one NTP era, relative to the playback head.
//! The wall clock at the receiver is irrelevant. Never let skew stall video.
#[derive(Copy, Clone, Default)]
struct Anchor {
    ntp: u32, // middle 32 bits, as used by RTCP receiver reports
    rtp: u32,
    time: Option<u64>,
}

impl Anchor {
    fn project(&self, timestamp: u32, rate: i64, now: u64) -> Option<u32> {
        if now.saturating_sub(self.time?) > 15_000 {
            return None;
        }
        let ticks = i64::from(timestamp.wrapping_sub(self.rtp) as i32);
        if ticks.abs() > 20 * rate {
            return None;
        }
        Some(self.ntp.wrapping_add_signed((ticks * 65_536 / rate) as i32))
    }
}

#[derive(Default)]
pub struct Timeline {
    audio: Anchor,
    video: Anchor,
    pub picture: u32,
}

impl Timeline {
    /// Only authenticated compound RTCP packets from a negotiated SSRC.
    pub fn report(&mut self, packet: &[u8], audio: bool, now: u64) {
        if packet.len() < 28 || packet[1] != 200 || packet[0] >> 6 != 2 {
            return;
        }
        let n = (usize::from(u16::from_be_bytes([packet[2], packet[3]])) + 1) * 4;
        if !(28..=packet.len()).contains(&n) {
            return;
        }
        let anchor = if audio {
            &mut self.audio
        } else {
            &mut self.video
        };
        *anchor = Anchor {
            ntp: u32::from_be_bytes(packet[10..14].try_into().unwrap()),
            rtp: u32::from_be_bytes(packet[16..20].try_into().unwrap()),
            time: Some(now),
        };
    }

    pub fn delay(&self, next: u32, queued: u32, now: u64) -> Option<i32> {
        let video = self.video.project(self.picture, 90_000, now)?;
        let audio = self.audio.project(next.wrapping_sub(queued), 48_000, now)?;
        let skew = i64::from(video.wrapping_sub(audio) as i32) * 1000 / 65_536;
        (skew.abs() <= 500).then_some(skew as i32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn match_reports_across_both_clock_wraps() {
        let mut t = Timeline::default();
        assert_eq!(t.delay(0, 0, 1), None);
        let mut sr = [0u8; 28];
        sr[..4].copy_from_slice(&[128, 200, 0, 6]);
        sr[10..14].copy_from_slice(&0xffff_f000u32.to_be_bytes());
        sr[16..20].copy_from_slice(&0xffff_ff00u32.to_be_bytes());
        t.report(&sr, true, 2);
        t.report(&sr, false, 2);
        t.picture = 9000 - 256;
        assert_eq!(t.delay(4800 - 256, 960, 3), Some(20));
        assert_eq!(t.delay(4800 - 256, 960, 16_000), None);
        t.picture = 90000;
        assert_eq!(t.delay(4800 - 256, 960, 3), None);
    }
}
