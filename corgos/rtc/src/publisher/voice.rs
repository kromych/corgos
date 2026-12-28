//! One pre-negotiated, initially muted mono Opus source. Never buffer a
//! capture block across mute. Use the capture clock to align video and voice.
use crate::{
    protected::{Codec, Keys},
    Datagram, Output, Result,
};
use alloc::string::String;

pub(super) struct Voice {
    pub sid: Option<String>,
    pub ssrc: u32,
    pub muted: bool,
    seq: u16,
    base: u32,
    elapsed: Option<u64>,
    sent: u32,
    bytes: u32,
    next_sr: u64,
}

impl Voice {
    pub fn new(video: u32, random: fn(&mut [u8])) -> Self {
        let mut seed = [0; 10];
        random(&mut seed);
        let mut ssrc = u32::from_be_bytes(seed[..4].try_into().unwrap()).max(1);
        if ssrc == video {
            ssrc = video.wrapping_add(1).max(1);
        }
        Self {
            sid: None,
            ssrc,
            muted: true,
            seq: u16::from_be_bytes(seed[4..6].try_into().unwrap()),
            base: u32::from_be_bytes(seed[6..].try_into().unwrap()),
            elapsed: None,
            sent: 0,
            bytes: 0,
            next_sr: 0,
        }
    }
}
impl super::Publisher {
    pub(crate) fn voice(
        &mut self,
        data: &[u8],
        captured: u64,
        ms: u64,
        keys: Option<&mut Keys>,
        out: &mut impl Output,
    ) -> Result<()> {
        let v = self.voice.as_mut().ok_or("no voice source")?;
        if v.muted
            || !self.dtls.ready()
            || v.sid.is_none()
            || data.len() > 1000
            || crate::opus::packet_frames(data)? != 960
            || captured > ms
            || ms - captured > 120
        {
            return Err("invalid outgoing voice block");
        }
        let port = self.port.ok_or("missing publisher address")?;
        let sample = captured.saturating_sub(self.start);
        let elapsed = match v.elapsed {
            Some(old) if sample.abs_diff(old + 20) <= 10 => old + 20,
            Some(old) if sample <= old => return Ok(()),
            _ => sample,
        };
        let marker = v.elapsed.is_none_or(|prev| prev + 20 != elapsed);
        v.elapsed = Some(elapsed);
        let ts = v.base.wrapping_add((elapsed * 48) as u32);
        let encrypted;
        let payload = if let Some(keys) = keys {
            encrypted = keys.encrypt(Codec::Opus, v.ssrc, ts, data, ms)?;
            &encrypted[..]
        } else {
            data
        };
        let mut buf = Datagram([0; 4096]);
        let mut pkt = zeroize::Zeroizing::new([0u8; 1100]);
        pkt[0] = 128;
        pkt[1] = 111 | if marker { 128 } else { 0 };
        pkt[2..4].copy_from_slice(&v.seq.to_be_bytes());
        pkt[4..8].copy_from_slice(&ts.to_be_bytes());
        pkt[8..12].copy_from_slice(&v.ssrc.to_be_bytes());
        pkt[12..12 + payload.len()].copy_from_slice(payload);
        let n = self
            .dtls
            .protect(false, &pkt[..12 + payload.len()], &mut buf.0)?;
        v.seq = v.seq.wrapping_add(1);
        v.sent = v.sent.wrapping_add(1);
        v.bytes = v.bytes.wrapping_add(payload.len() as u32);
        out.publish(self.peer, port, &buf.0[..n])?;
        if ms >= v.next_sr {
            v.next_sr = ms + 1000;
            let mut sr = [0u8; 28];
            sr[..4].copy_from_slice(&[128, 200, 0, 6]);
            sr[4..8].copy_from_slice(&v.ssrc.to_be_bytes());
            let ntp = (u128::from(elapsed) << 32) / 1000;
            sr[8..16].copy_from_slice(&(ntp as u64).to_be_bytes());
            sr[16..20].copy_from_slice(&ts.to_be_bytes());
            sr[20..24].copy_from_slice(&v.sent.to_be_bytes());
            sr[24..].copy_from_slice(&v.bytes.to_be_bytes());
            let n = self.dtls.protect_control(&sr, &mut buf.0)?;
            out.publish(self.peer, port, &buf.0[..n])?;
        }
        Ok(())
    }
}
