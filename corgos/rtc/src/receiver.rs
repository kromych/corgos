use crate::{
    ice::{candidate, Ice},
    rtp,
    sdp::{Local, Offer, Remote, Stream},
    signal::{self, Action, Signal},
    ws::{self, Event, WebSocket},
    Decoder, Result, Transport,
};
use alloc::{string::String, vec::Vec};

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
    random: fn(&mut [u8]),
    local: Local,
    peer: u32,
    port: Option<u16>,
    secure: Option<Link>,
    start: u64,
    next_dtls: u64,
    video: Option<Stream>,
    audio: Option<Stream>,
    pub sound: Option<crate::playout::Buffer>,
    decoder: Decoder,
    frames: rtp::Frames,
    pub decoded: u32,
    pub rejected: u32,
    pub last_size: Option<(usize, usize)>,
    pub pixels: Vec<u32>,
    report_at: u64,
    timeline: crate::sync::Timeline,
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
            random,
            local: Local::new(local, random),
            peer,
            port: None,
            secure: None,
            start: now,
            next_dtls: 0,
            video: None,
            audio: None,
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
    pub fn selected(&self) -> Option<&str> {
        self.signal.track.as_ref().map(|t| t.identity.as_str())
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
        if self.signal.track.is_none() {
            return "no matching VP8 camera track";
        }
        if self.video.is_none() {
            return "waiting for video offer";
        }
        if self.decoded == 0 {
            return "waiting for VP8 keyframe";
        }
        "receiving VP8"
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
        self.video = offer.video;
        if self.audio != offer.audio {
            self.sound = offer
                .audio
                .map(|_| crate::playout::Buffer::with_delay(80))
                .transpose()?;
            self.audio = offer.audio;
        }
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
                            Action::Published(sid) => {
                                let offer = self
                                    .publisher
                                    .as_mut()
                                    .ok_or("unsolicited publication")?
                                    .offer(sid)?;
                                self.write(2, &offer, out)?;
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
                    if self.signal.audio.is_none() {
                        self.sound = None;
                        self.audio = None;
                    }
                }
            }
        }
        Ok(())
    }
    pub fn tick(&mut self, ms: u64, out: &mut impl Output) -> Result<()> {
        if self.decoded == 0 && ms.saturating_sub(self.start) > 15000 {
            return Err(self.stage());
        }
        if let Some(tx) = &mut self.publisher {
            if !self.signal.can_publish {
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
        let Some(stream) = self.video else {
            return Ok(());
        };
        let us = u32::from_be_bytes(self.local.tie[..4].try_into().unwrap());
        if let Some(pli) = self.frames.feedback(ms, us, stream.ssrc) {
            let mut buf = Datagram([0; 4096]);
            let n = link.dtls.protect_control(&pli, &mut buf.0)?;
            out.media(self.peer, port, &buf.0[..n])?;
        }
        if ms >= self.report_at {
            self.report_at = ms + 2000;
            let mut rr = [0x80, 201, 0, 1, 0, 0, 0, 0];
            rr[4..].copy_from_slice(&us.to_be_bytes());
            let mut buf = Datagram([0; 4096]);
            let n = link.dtls.protect_control(&rr, &mut buf.0)?;
            out.media(self.peer, port, &buf.0[..n])?;
        }
        Ok(())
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
                let audio = self.audio.is_some_and(|stream| rtp::matches(data, stream));
                let control = (192..=223).contains(&data[1]);
                if control {
                    if ![self.video, self.audio]
                        .into_iter()
                        .flatten()
                        .any(|st| data.get(4..8) == Some(&st.ssrc.to_be_bytes()))
                    {
                        return Ok(false);
                    }
                } else if !audio && !self.video.is_some_and(|st| rtp::matches(data, st)) {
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
                    if let (Some(sound), Some(pkt)) =
                        (&mut self.sound, rtp::Packet::parse(&data[..n]))
                    {
                        sound.push(pkt.seq, pkt.timestamp, pkt.payload, ms);
                    }
                    return Ok(false);
                }
                if let Some(frame) = self.frames.push(&data[..n], ms) {
                    match self.decoder.decode(frame, &mut self.pixels) {
                        Ok(Some(size)) => {
                            self.timeline.picture =
                                u32::from_be_bytes(data[4..8].try_into().unwrap());
                            self.last_size = Some(size);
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
        let link = self.secure.as_ref().ok_or("no subscriber transport")?;
        if !link.dtls.ready()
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
        self.write(2, &signal::add_chart(), out)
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
        self.publisher
            .as_mut()
            .ok_or("no publisher")?
            .queue(data, ms)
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
