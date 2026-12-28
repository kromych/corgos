//! A separate LiveKit publisher peer connection for local VP8 and Opus.
//! Reuse the approved WSS destination, never subscriber keys or ICE credentials.
//! No capture device is accessible to this crate.
use crate::{
    ice::{candidate, Ice},
    sdp::{Local, Remote},
    signal, Datagram, Output, Result, Transport,
};
use alloc::{string::String, vec::Vec};
const BAD: &str = "unexpected LiveKit publisher negotiation";
const PAYLOAD: usize = 1090;
const LIMIT: usize = 524288;
mod voice;

pub(crate) struct Publisher {
    local: Local,
    dtls: Transport,
    ice: Option<Ice>,
    peer: u32,
    port: Option<u16>,
    sid: Option<String>,
    voice: Option<voice::Voice>,
    reporters: Vec<[u8; 4]>,
    start: u64,
    next: u64,
    ssrc: u32,
    seq: u16,
    timestamp: u32,
    timestamp_base: u32,
    keyframe: bool,
    paused: bool,
    frame: Vec<u8>,
    offset: usize,
    next_burst: u64,
    sent: u32,
    bytes: u32,
    next_report: u64,
}

impl Publisher {
    pub(crate) fn new(
        dtls: &Transport,
        peer: u32,
        local: (u32, u16),
        ms: u64,
        random: fn(&mut [u8]),
    ) -> Result<Self> {
        let mut seed = [0; 64];
        random(&mut seed);
        let dtls = dtls.publisher(&mut seed)?;
        let mut initial = [0; 10];
        random(&mut initial);
        Ok(Self {
            local: Local::new(local, random),
            dtls,
            peer,
            ice: None,
            port: None,
            sid: None,
            voice: None,
            reporters: Vec::new(),
            start: ms,
            next: 0,
            ssrc: u32::from_be_bytes(initial[0..4].try_into().unwrap()).max(1),
            seq: u16::from_be_bytes(initial[4..6].try_into().unwrap()),
            timestamp: 0,
            timestamp_base: u32::from_be_bytes(initial[6..].try_into().unwrap()),
            keyframe: true,
            paused: false,
            frame: Vec::new(),
            offset: 0,
            next_burst: 0,
            sent: 0,
            bytes: 0,
            next_report: 0,
        })
    }
    pub(crate) fn prepare(&mut self, voice: bool, paused: bool, random: fn(&mut [u8])) {
        self.paused = paused;
        self.voice = voice.then(|| voice::Voice::new(self.ssrc, random));
    }
    pub(crate) fn offers_voice(&self) -> bool {
        self.voice.is_some()
    }
    pub(crate) fn ready(&self) -> bool {
        self.dtls.ready()
    }
    pub(crate) fn mute_voice(&mut self, muted: bool) -> Result<Vec<u8>> {
        let v = self.voice.as_mut().ok_or(BAD)?;
        let sid = v.sid.as_deref().ok_or(BAD)?;
        v.muted = muted;
        Ok(signal::mute(sid, muted))
    }
    pub(crate) fn offer(&mut self, sid: &str, voice: bool) -> Result<Option<Vec<u8>>> {
        if self.sid.as_deref() == Some(sid)
            || self.voice.as_ref().and_then(|v| v.sid.as_deref()) == Some(sid)
        {
            return Err(BAD);
        }
        let slot = if voice {
            &mut self.voice.as_mut().ok_or(BAD)?.sid
        } else {
            &mut self.sid
        };
        if slot.is_some() {
            return Err(BAD);
        }
        *slot = Some(sid.into());
        if !self.approved() {
            return Ok(None);
        }
        let voice_ssrc = self.voice.as_ref().map(|v| v.ssrc);
        Ok(Some(signal::offer(&self.local.publish(
            &self.dtls.local,
            self.ssrc,
            voice_ssrc,
        ))))
    }
    pub(crate) fn answer(&mut self, sdp: &str, id: u64, ms: u64) -> Result<()> {
        if self.ice.is_some() || !self.approved() || (id != 0 && id != 1) {
            return Err(BAD);
        }
        let remote = Remote::subscriber(sdp, self.voice.is_some())?;
        self.dtls.pin(&remote.pin)?;
        self.ice = Some(Ice::new(
            &remote.user,
            &self.local.user,
            &remote.password,
            self.local.tie,
            ms,
        ));
        for line in sdp.lines().filter_map(|l| l.strip_prefix("a=")) {
            self.candidate(line);
        }
        Ok(())
    }
    pub(crate) fn candidate(&mut self, s: &str) {
        self.port = self.port.or_else(|| candidate(s, self.peer));
    }
    pub(crate) fn input(
        &mut self,
        src: (u32, u16),
        data: &mut [u8],
        ms: u64,
        out: &mut impl Output,
    ) -> Result<()> {
        if src.0 != self.peer || Some(src.1) != self.port || data.len() < 2 {
            return Ok(());
        }
        let Some(ice) = &mut self.ice else {
            return Ok(());
        };
        match data[0] {
            0..=3 => {
                if data[0] == 0 {
                    if let Some(check) = ice.response(src, data, &self.local.password) {
                        out.publish(src.0, src.1, &check)?;
                    }
                } else if ice.reply(ms, data) {
                    self.next = 0;
                }
            }
            20..=63 if ice.connected && !self.dtls.ready() => {
                self.dtls
                    .handshake(ms, data, |p| out.publish(src.0, src.1, p))?;
            }
            128..=191 if self.dtls.ready() && (192..=223).contains(&data[1]) => {
                // libsrtp retains replay state per authenticated sender. Bound
                // the number of spaces even if a server rotates its SSRCs.
                let Some(id) = data.get(4..8) else {
                    return Ok(());
                };
                let id: [u8; 4] = id.try_into().unwrap();
                let fresh = !self.reporters.contains(&id);
                if fresh && self.reporters.len() >= 8 {
                    return Ok(());
                }
                if let Some(n) = self.dtls.open(true, data) {
                    if fresh {
                        self.reporters.push(id);
                    }
                    let mut parts = &data[..n];
                    while parts.len() >= 4 {
                        let size = (usize::from(u16::from_be_bytes([parts[2], parts[3]])) + 1) * 4;
                        if size > parts.len() {
                            break;
                        }
                        if size >= 12
                            && parts[1] == 206
                            && matches!(parts[0] & 31, 1 | 4)
                            && parts[8..12] == self.ssrc.to_be_bytes()
                        {
                            self.keyframe = true;
                        }
                        parts = &parts[size..];
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
    pub(crate) fn stage(&self) -> &'static str {
        if !self.approved() {
            return "waiting for track approval";
        }
        if self.ice.is_none() {
            return "waiting for publisher answer";
        }
        if self.port.is_none() {
            return "no matching publisher ICE candidate";
        }
        if !self.ice.as_ref().unwrap().connected {
            return "checking publisher ICE";
        }
        if !self.dtls.ready() {
            return "verifying publisher DTLS";
        }
        "sending VP8"
    }
    pub(crate) fn approved(&self) -> bool {
        self.sid.is_some() && self.voice.as_ref().is_none_or(|v| v.sid.is_some())
    }
    pub(crate) fn pause(&mut self, paused: bool) -> Result<Vec<u8>> {
        let sid = self.sid.as_deref().ok_or(BAD)?;
        self.paused = paused;
        self.frame.clear();
        self.offset = 0;
        self.keyframe = true;
        Ok(signal::mute(sid, paused))
    }

    pub(crate) fn requested(&self) -> Option<bool> {
        (!self.paused && self.dtls.ready() && self.offset == self.frame.len())
            .then_some(self.keyframe)
    }
    pub(crate) fn queue(
        &mut self,
        encoded: &[u8],
        ms: u64,
        keys: Option<&mut crate::protected::Keys>,
    ) -> Result<()> {
        if self.requested().is_none() || !(3..=LIMIT).contains(&encoded.len()) {
            return Err("invalid outgoing video frame");
        }
        if encoded[0] & 1 == 0 {
            self.keyframe = false;
        }
        if self.keyframe {
            return Ok(());
        }
        self.timestamp = self
            .timestamp_base
            .wrapping_add((ms.saturating_sub(self.start) * 90) as u32);
        self.offset = 0;
        if let Some(keys) = keys {
            self.frame = keys.encrypt(
                crate::protected::Codec::Vp8,
                self.ssrc,
                self.timestamp,
                encoded,
                ms,
            )?;
        } else {
            self.frame.clear();
            self.frame
                .try_reserve_exact(encoded.len())
                .map_err(|_| "not enough memory for video")?;
            self.frame.extend_from_slice(encoded);
        }
        self.next_burst = ms;
        Ok(())
    }

    pub(crate) fn tick(
        &mut self,
        ms: u64,
        random: fn(&mut [u8]),
        out: &mut impl Output,
    ) -> Result<()> {
        if !self.dtls.ready() && ms.saturating_sub(self.start) > 10000 {
            return Err(self.stage());
        }
        let (Some(ice), Some(port)) = (&mut self.ice, self.port) else {
            return Ok(());
        };
        if let Some(check) = ice.check(ms, random)? {
            out.publish(self.peer, port, &check)?;
        }
        if !ice.connected {
            return Ok(());
        }
        if !self.dtls.ready() {
            if ms >= self.next {
                self.next = ms + 50;
                self.dtls
                    .handshake(ms, &[], |packet| out.publish(self.peer, port, packet))?;
            }
            return Ok(());
        }
        if ms < self.next_burst {
            return Ok(());
        }
        let mut buf = Datagram([0; 4096]);
        for _ in 0..4 {
            if self.offset == self.frame.len() {
                break;
            }
            let end = (self.offset + PAYLOAD).min(self.frame.len());
            let len = end - self.offset;
            let mut packet = [0u8; PAYLOAD + 13];
            packet[0] = 128;
            packet[1] = 96 | if end == self.frame.len() { 128 } else { 0 };
            packet[2..4].copy_from_slice(&self.seq.to_be_bytes());
            packet[4..8].copy_from_slice(&self.timestamp.to_be_bytes());
            packet[8..12].copy_from_slice(&self.ssrc.to_be_bytes());
            packet[12] = if self.offset == 0 { 16 } else { 0 };
            packet[13..13 + len].copy_from_slice(&self.frame[self.offset..end]);
            let n = self.dtls.protect(false, &packet[..13 + len], &mut buf.0)?;
            self.seq = self.seq.wrapping_add(1);
            self.sent = self.sent.wrapping_add(1);
            self.bytes = self.bytes.wrapping_add(len as u32 + 1);
            self.offset = end;
            out.publish(self.peer, port, &buf.0[..n])?;
        }
        self.next_burst = ms + 2;
        if self.sent > 0 && ms >= self.next_report {
            self.next_report = ms + 1000;
            let mut sr = [0u8; 28];
            sr[..4].copy_from_slice(&[128, 200, 0, 6]);
            sr[4..8].copy_from_slice(&self.ssrc.to_be_bytes());
            // RFC 3550 relative NTP clock. No disclosure of absolute wall time.
            let elapsed = ms.saturating_sub(self.start);
            let ntp = (u128::from(elapsed) << 32) / 1000;
            sr[8..16].copy_from_slice(&(ntp as u64).to_be_bytes());
            sr[16..20].copy_from_slice(
                &self
                    .timestamp_base
                    .wrapping_add((elapsed * 90) as u32)
                    .to_be_bytes(),
            );
            sr[20..24].copy_from_slice(&self.sent.to_be_bytes());
            sr[24..].copy_from_slice(&self.bytes.to_be_bytes());
            let n = self.dtls.protect_control(&sr, &mut buf.0)?;
            out.publish(self.peer, port, &buf.0[..n])?;
        }
        Ok(())
    }
}
