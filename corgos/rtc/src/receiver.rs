use crate::{
    ice::{candidate, Ice},
    protected::{Codec, Keys, VerifiedKey},
    rtp,
    sdp::{Local, Offer, Remote, Stream},
    signal::{self, Action, Signal},
    ws::{self, Event, WebSocket},
    Decoder, Result, Transport,
};
use alloc::{string::String, vec::Vec};

const START_MS: u64 = 15_000;
const STALL_MS: u64 = 5_000;
const PICTURE_MS: u64 = 1_500;

pub trait Output {
    fn publish(&mut self, _ip: u32, _port: u16, _data: &[u8]) -> Result<()> {
        Err("no publisher socket")
    }
    fn signal(&mut self, data: &[u8]) -> Result<()>;
    fn media(&mut self, ip: u32, port: u16, data: &[u8]) -> Result<()>;
}

#[repr(align(8))]
pub struct Datagram(pub [u8; 4096]);

pub struct Receiver {
    ws: WebSocket,
    publisher: Option<crate::publisher::Publisher>,
    signal: Signal,
    protection: Option<Protection>,
    random: fn(&mut [u8]),
    local: Local,
    peer: u32,
    port: Option<u16>,
    secure: Option<Link>,
    start: u64,
    next_dtls: u64,
    video: Option<Stream>,
    audio: Option<Stream>,
    last_video: Option<u64>,
    last_media: Option<u64>,
    sound: Option<crate::playout::Buffer>,
    decoder: Decoder,
    frames: rtp::Frames,
    pub decoded: u32,
    pub rejected: u32,
    pub last_size: Option<(usize, usize)>,
    pub pixels: Vec<u32>,
    report_at: u64,
    timeline: crate::sync::Timeline,
}
struct Protection {
    local: String,
    peer: String,
    send: Keys,
    receive: Keys,
    received: bool,
    provisioned: bool,
}
struct Link {
    remote: Remote,
    ice: Ice,
    dtls: Transport,
}

impl Receiver {
    pub fn new(
        ws: WebSocket,
        local: (u32, u16),
        peer: u32,
        now: u64,
        random: fn(&mut [u8]),
    ) -> Result<Self> {
        Ok(Self {
            ws,
            publisher: None,
            signal: Signal::default(),
            protection: None,
            random,
            local: Local::new(local, random),
            peer,
            port: None,
            secure: None,
            start: now,
            next_dtls: 0,
            video: None,
            audio: None,
            last_video: None,
            last_media: None,
            sound: None,
            decoder: Decoder::new()?,
            frames: rtp::Frames::default(),
            decoded: 0,
            rejected: 0,
            last_size: None,
            pixels: Vec::new(),
            report_at: 0,
            timeline: Default::default(),
        })
    }
    /// Bind the call before consuming any signaling. The control pipe
    /// carries only keys already authenticated by the Matrix device.
    pub fn protect(&mut self, local: &str, peer: &str) -> Result<()> {
        if self.signal.joined
            || self.protection.is_some()
            || local == peer
            || peer.is_empty()
            || local.is_empty()
        {
            return Err("invalid protected session");
        }
        self.signal.protected = true;
        self.protection = Some(Protection {
            local: local.into(),
            peer: peer.into(),
            send: Keys::default(),
            receive: Keys::default(),
            received: false,
            provisioned: false,
        });
        Ok(())
    }
    pub fn install(&mut self, key: VerifiedKey, ms: u64) -> Result<()> {
        let p = self.protection.as_mut().ok_or("unexpected media key")?;
        if key.sending() && key.participant() == p.local {
            p.send.install(key, ms)?;
            p.provisioned = true;
        } else if !key.sending() && key.participant() == p.peer {
            p.receive.install(key, ms)?;
            p.received = true;
        } else {
            return Err("media key for another participant");
        }
        Ok(())
    }
    pub fn protected(&self) -> bool {
        self.protection.is_some()
    }
    pub fn verified(&self, ms: u64) -> bool {
        self.protection
            .as_ref()
            .is_some_and(|p| p.send.active(ms) && p.receive.active(ms))
            && self.receiving(ms)
    }
    fn last_audio(&self) -> Option<u64> {
        self.sound.as_ref()?.last_decoded
    }
    pub fn playout(&mut self, ms: u64) -> Option<crate::playout::Reader<'_>> {
        if self
            .protection
            .as_ref()
            .is_some_and(|p| !p.receive.active(ms))
        {
            return None;
        }
        Some(crate::playout::Reader {
            source: self.sound.as_mut()?,
            ms,
        })
    }
    /// Only decoded media from the selected participant counts. A track
    /// announcement, a sender report or a queued Opus packet is insufficient.
    pub fn receiving(&self, ms: u64) -> bool {
        self.selected().is_some()
            && self
                .last_video
                .max(self.last_audio())
                .is_some_and(|t| (t..=t.saturating_add(STALL_MS)).contains(&ms))
            && self
                .protection
                .as_ref()
                .is_none_or(|p| p.receive.active(ms))
    }
    pub fn selected(&self) -> Option<&str> {
        self.signal.selected().map(|t| t.identity.as_str())
    }
    pub fn awaiting_video(&self) -> bool {
        self.decoded == 0 && self.signal.track.is_some() && !self.signal.video_paused
    }
    pub fn unrecognized(&self) -> bool {
        self.signal.unrecognized
    }
    pub fn drops(&self) -> (u32, u32) {
        (self.frames.dropped, self.frames.duplicates)
    }
    pub fn stage(&self) -> &'static str {
        if !self.signal.joined {
            return "waiting for LiveKit join";
        }
        let Some(link) = &self.secure else {
            return "waiting for LiveKit offer";
        };
        if self.port.is_none() {
            return "no supported ICE candidate on this media server";
        }
        if !link.ice.connected {
            return "checking ICE connectivity";
        }
        if !link.dtls.ready() {
            return "verifying DTLS";
        }
        if self.selected().is_none() {
            return "no matching VP8 or Opus track";
        }
        if self.last_size.is_some() {
            return "receiving VP8";
        }
        if self.last_audio().is_some() {
            return "receiving Opus";
        }
        if self.sound.is_some() {
            return "waiting for Opus audio";
        }
        if self.signal.track.is_none() || self.signal.video_paused {
            return "waiting for audio offer";
        }
        if self.video.is_none() {
            return "waiting for video offer";
        }
        "waiting for VP8 keyframe"
    }
    fn write(&self, op: u8, data: &[u8], out: &mut impl Output) -> Result<()> {
        let mut mask = [0; 4];
        (self.random)(&mut mask);
        out.signal(&ws::frame(op, data, mask)?)
    }
    fn offer(&mut self, sdp: &str, now: u64) -> Result<String> {
        let offer = Offer::parse(sdp, self.signal.track.as_ref(), self.signal.audio.as_ref())?;
        for line in sdp.lines().filter_map(|l| l.strip_prefix("a=candidate:")) {
            self.port = self
                .port
                .or_else(|| candidate(&alloc::format!("candidate:{line}"), self.peer));
        }
        if self.video.is_some() && self.video != offer.video {
            return Err("video track changed");
        }
        if self.audio.is_some() && self.audio != offer.audio {
            return Err("audio track changed");
        }
        self.video = offer.video;
        self.audio = offer.audio;
        if let Some(link) = &self.secure {
            if link.remote != offer.remote {
                return Err("LiveKit transport changed");
            }
            return Ok(self.local.answer(&offer, &link.dtls.local));
        }
        let mut seed = [0; 64];
        (self.random)(&mut seed);
        let dtls = Transport::new(&mut seed, &offer.remote.pin)?;
        let ice = Ice::new(
            &offer.remote.user,
            &self.local.user,
            &offer.remote.password,
            self.local.tie,
            now,
        );
        let answer = self.local.answer(&offer, &dtls.local);
        self.secure = Some(Link {
            remote: offer.remote,
            dtls,
            ice,
        });
        Ok(answer)
    }
    pub fn signaling(
        &mut self,
        bytes: &[u8],
        ms: u64,
        identity: &str,
        allowed: &[String],
        out: &mut impl Output,
    ) -> Result<()> {
        if let Some(p) = &self.protection {
            if identity != p.local || allowed != core::slice::from_ref(&p.peer) {
                return Err("protected roster changed");
            }
        }
        self.ws.feed(bytes)?;
        while let Some(event) = self.ws.event()? {
            match event {
                Event::Ping(b) => self.write(10, &b, out)?,
                Event::Data(mut b) => {
                    let result = (|| {
                        match self.signal.receive(&b, ms, identity, allowed)? {
                            Action::Offer(sdp, id) => {
                                let answer = self.offer(sdp, ms)?;
                                self.write(2, &signal::answer(&answer, id), out)?;
                            }
                            Action::Candidate(s) => {
                                self.port = self.port.or_else(|| candidate(&s, self.peer))
                            }
                            Action::Published(sid, voice) => {
                                let offer = self
                                    .publisher
                                    .as_mut()
                                    .ok_or("unsolicited publication")?
                                    .offer(sid, voice)?;
                                if let Some(offer) = offer {
                                    self.write(2, &offer, out)?;
                                }
                            }
                            Action::Answer(sdp, id) => {
                                self.publisher
                                    .as_mut()
                                    .ok_or("unsolicited answer")?
                                    .answer(sdp, id, ms)?;
                            }
                            Action::PublishCandidate(s) => {
                                if let Some(tx) = &mut self.publisher {
                                    tx.candidate(&s);
                                }
                            }
                            Action::Send(m) => self.write(2, &m, out)?,
                            Action::None => {}
                        }
                        Ok(())
                    })();
                    b.fill(0);
                    core::hint::black_box(&b);
                    result?;
                    self.refresh_subscriptions()?;
                }
            }
        }
        Ok(())
    }
    fn clear_video(&mut self) {
        self.frames.pause();
        self.last_video = None;
        self.last_size = None;
        self.pixels.fill(0);
        core::hint::black_box(&self.pixels);
        self.pixels.clear();
    }
    fn refresh_subscriptions(&mut self) -> Result<()> {
        if self.signal.video_paused {
            self.clear_video();
        }
        if self.signal.audio_paused {
            self.sound = None;
        } else if self.audio.is_some() && self.sound.is_none() {
            self.sound = Some(crate::playout::Buffer::with_delay(80)?);
        }
        Ok(())
    }
    fn check_media(&mut self, ms: u64) -> Result<()> {
        self.last_media = self.last_media.max(self.last_video).max(self.last_audio());
        if let Some(last) = self.last_media {
            if ms.saturating_sub(last) > STALL_MS {
                return Err("media stalled");
            }
        } else if ms.saturating_sub(self.start) > START_MS {
            return Err(self.stage());
        }
        // Video can stop without a mute notification. Drop its pixels
        // and wait for a new keyframe while the peer keeps speaking.
        if self
            .last_video
            .is_some_and(|t| ms.saturating_sub(t) > PICTURE_MS)
            && self
                .last_audio()
                .is_some_and(|t| ms.saturating_sub(t) <= PICTURE_MS)
        {
            self.clear_video();
        }
        Ok(())
    }
    pub fn tick(&mut self, ms: u64, out: &mut impl Output) -> Result<()> {
        if let Some(p) = &mut self.protection {
            p.send.expire(ms);
            p.receive.expire(ms);
            if (p.received && !p.receive.active(ms)) || (p.provisioned && !p.send.active(ms)) {
                return Err("verified media keys expired");
            }
        }
        self.check_media(ms)?;
        if let Some(tx) = &mut self.publisher {
            if !self.signal.can_publish || (tx.offers_voice() && !self.signal.can_speak) {
                return Err("publication permission revoked");
            }
            tx.tick(ms, self.random, out)?;
        }
        if let Some(ping) = self.signal.heartbeat(ms)? {
            self.write(2, &ping, out)?;
        }
        let (Some(link), Some(port)) = (&mut self.secure, self.port) else {
            return Ok(());
        };
        if let Some(check) = link.ice.check(ms, self.random)? {
            out.media(self.peer, port, &check)?;
        }
        if !link.ice.connected {
            return Ok(());
        }
        if !link.dtls.ready() {
            if ms >= self.next_dtls {
                self.next_dtls = ms + 50;
                link.dtls
                    .handshake(ms, &[], |data| out.media(self.peer, port, data))?;
            }
            return Ok(());
        }
        let us = u32::from_be_bytes(self.local.tie[..4].try_into().unwrap());
        let video = self.video.filter(|_| !self.signal.video_paused);
        if let Some(pli) = video.and_then(|s| self.frames.feedback(ms, us, s.ssrc)) {
            let mut buf = Datagram([0; 4096]);
            let n = link.dtls.protect_control(&pli, &mut buf.0)?;
            out.media(self.peer, port, &buf.0[..n])?;
        }
        if (video.is_some() || self.sound.is_some()) && ms >= self.report_at {
            self.report_at = ms + 2000;
            let mut rr = [0x80, 201, 0, 1, 0, 0, 0, 0];
            rr[4..].copy_from_slice(&us.to_be_bytes());
            let mut buf = Datagram([0; 4096]);
            let n = link.dtls.protect_control(&rr, &mut buf.0)?;
            out.media(self.peer, port, &buf.0[..n])?;
        }
        Ok(())
    }

    /// Only reached after source matching and SRTP authentication.
    fn audio_packet(&mut self, data: &[u8], ms: u64) {
        let (Some(sound), Some(pkt)) = (&mut self.sound, rtp::Packet::parse(data)) else {
            return;
        };
        let clear;
        let payload = if let Some(p) = &mut self.protection {
            let Ok(bytes) = p.receive.decrypt(Codec::Opus, pkt.payload, ms) else {
                self.rejected = self.rejected.saturating_add(1);
                return;
            };
            clear = zeroize::Zeroizing::new(bytes);
            &clear[..]
        } else {
            pkt.payload
        };
        sound.push(pkt.seq, pkt.timestamp, payload, ms);
    }

    pub fn packet(
        &mut self,
        src: (u32, u16),
        data: &mut [u8],
        ms: u64,
        out: &mut impl Output,
    ) -> Result<bool> {
        if src.0 != self.peer || self.port != Some(src.1) || data.len() < 2 {
            return Ok(false);
        }
        let Some(link) = &mut self.secure else {
            return Ok(false);
        };
        match data[0] {
            0..=3 => {
                if link.ice.reply(ms, data) {
                    self.next_dtls = 0;
                }
            }
            20..=63 if link.ice.connected && !link.dtls.ready() => {
                link.dtls
                    .handshake(ms, data, |p| out.media(src.0, src.1, p))?;
            }
            128..=191 if link.dtls.ready() => {
                let audio_stream = self.audio.filter(|_| !self.signal.audio_paused);
                let video = self.video.filter(|_| !self.signal.video_paused);
                let audio = audio_stream.is_some_and(|stream| rtp::matches(data, stream));
                let control = (192..=223).contains(&data[1]);
                if control {
                    if ![video, audio_stream]
                        .into_iter()
                        .flatten()
                        .any(|st| data.get(4..8) == Some(&st.ssrc.to_be_bytes()))
                    {
                        return Ok(false);
                    }
                } else if !audio && !video.is_some_and(|st| rtp::matches(data, st)) {
                    return Ok(false);
                }
                let Some(n) = link.dtls.open(control, data) else {
                    self.rejected = self.rejected.saturating_add(1);
                    return Ok(false);
                };
                if control {
                    let sound = self
                        .audio
                        .is_some_and(|stream| data[4..8] == stream.ssrc.to_be_bytes());
                    self.timeline.report(&data[..n], sound, ms);
                    return Ok(false);
                }
                if audio {
                    self.audio_packet(&data[..n], ms);
                    return Ok(false);
                }
                if let Some(frame) = self.frames.push(&data[..n], ms) {
                    let clear;
                    let frame = if let Some(p) = &mut self.protection {
                        match p.receive.decrypt(Codec::Vp8, frame, ms) {
                            Ok(bytes) => {
                                clear = zeroize::Zeroizing::new(bytes);
                                &clear[..]
                            }
                            Err(_) => {
                                self.frames.lost();
                                self.rejected = self.rejected.saturating_add(1);
                                return Ok(false);
                            }
                        }
                    } else {
                        frame
                    };
                    match self.decoder.decode(frame, &mut self.pixels) {
                        Ok(Some(size)) => {
                            self.timeline.picture =
                                u32::from_be_bytes(data[4..8].try_into().unwrap());
                            self.last_size = Some(size);
                            self.last_video = Some(ms);
                            self.decoded = self.decoded.saturating_add(1);
                            return Ok(true);
                        }
                        Ok(None) => {}
                        Err(_) => self.frames.lost(),
                    }
                }
            }
            _ => {}
        }
        Ok(false)
    }

    /// Advance presentation against the audio clock once both sender reports
    /// have arrived. During startup prefer immediate video to an empty screen.
    pub fn video_delay(&self, queued_frames: usize, ms: u64) -> u64 {
        self.sound
            .as_ref()
            .and_then(|s| s.next_timestamp())
            .and_then(|t| self.timeline.delay(t, queued_frames as u32, ms))
            .unwrap_or(0)
            .clamp(0, 60) as u64
    }

    /// Only after a deliberate test-pattern request. The media server's
    /// publication permission alone never starts an outgoing track.
    pub fn start_chart(&mut self, local: (u32, u16), ms: u64, out: &mut impl Output) -> Result<()> {
        self.start_publishing(local, ms, false, false, out)
    }
    pub fn start_publishing(
        &mut self,
        local: (u32, u16),
        ms: u64,
        voice: bool,
        paused: bool,
        out: &mut impl Output,
    ) -> Result<()> {
        if voice && !self.signal.can_speak {
            return Err("voice not allowed by server");
        }
        let link = self.secure.as_ref().ok_or("no subscriber transport")?;
        if !link.dtls.ready()
            || !self.receiving(ms)
            || (self.protected() && !self.verified(ms))
            || !self.signal.can_publish
            || self.publisher.is_some()
            || self.selected().is_none()
            || local.0 != self.local.addr.0
            || local.1 == 0
            || local.1 == self.local.addr.1
        {
            return Err("publisher needs its own socket on the active interface");
        }
        self.publisher = Some(crate::publisher::Publisher::new(
            &link.dtls,
            self.peer,
            local,
            ms,
            self.random,
        )?);
        self.publisher
            .as_mut()
            .unwrap()
            .prepare(voice, paused, self.random);
        self.write(2, &signal::add_chart(self.protected(), paused), out)?;
        if voice {
            self.write(2, &signal::add_voice(self.protected()), out)?;
        }
        Ok(())
    }
    pub fn can_speak(&self) -> bool {
        self.signal.can_speak
    }
    pub fn publisher_ready(&self) -> bool {
        self.publisher.as_ref().is_some_and(|p| p.ready())
    }
    pub fn mute_voice(&mut self, muted: bool, out: &mut impl Output) -> Result<()> {
        let msg = self
            .publisher
            .as_mut()
            .ok_or("no publisher")?
            .mute_voice(muted)?;
        self.write(2, &msg, out)
    }
    pub fn voice(
        &mut self,
        encoded: &[u8],
        captured: u64,
        ms: u64,
        out: &mut impl Output,
    ) -> Result<()> {
        if !self.signal.can_speak || (self.protected() && !self.verified(ms)) {
            return Err("voice permission expired");
        }
        self.publisher.as_mut().ok_or("no publisher")?.voice(
            encoded,
            captured,
            ms,
            self.protection.as_mut().map(|p| &mut p.send),
            out,
        )
    }
    pub fn can_pause(&self) -> bool {
        self.publisher.as_ref().is_some_and(|tx| tx.approved())
    }
    pub fn can_publish(&self) -> bool {
        self.signal.can_publish
    }
    pub fn pause_chart(&mut self, paused: bool, out: &mut impl Output) -> Result<()> {
        let mute = self
            .publisher
            .as_mut()
            .ok_or("no publisher")?
            .pause(paused)?;
        self.write(2, &mute, out)
    }
    pub fn publisher_stage(&self) -> Option<&'static str> {
        self.publisher.as_ref().map(|p| p.stage())
    }
    pub fn publisher_packet(
        &mut self,
        src: (u32, u16),
        data: &mut [u8],
        ms: u64,
        out: &mut impl Output,
    ) -> Result<()> {
        if let Some(tx) = &mut self.publisher {
            tx.input(src, data, ms, out)?;
        }
        Ok(())
    }
    pub fn request_frame(&self) -> Option<bool> {
        self.publisher.as_ref()?.requested()
    }
    pub fn queue_chart(&mut self, data: &[u8], ms: u64) -> Result<()> {
        self.publisher.as_mut().ok_or("no publisher")?.queue(
            data,
            ms,
            self.protection.as_mut().map(|p| &mut p.send),
        )
    }

    pub fn leave(&self, out: &mut impl Output) -> Result<()> {
        if self.signal.joined {
            self.write(2, &signal::leave(), out)?;
            self.write(8, &1000u16.to_be_bytes(), out)?;
        }
        Ok(())
    }
}
impl Drop for Receiver {
    fn drop(&mut self) {
        self.pixels.fill(0);
        core::hint::black_box(&self.pixels);
    }
}

#[cfg(test)]
mod tests;
