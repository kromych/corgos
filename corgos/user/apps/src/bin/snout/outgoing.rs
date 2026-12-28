//! Only the synthetic chart is available on transport-only calls. Keep
//! physical grants independent and discard captured data on every stop.
use super::{
    now, posix, Datagram, Pipes, PrivateBytes, Receiver, Result, Session, EAGAIN, EMSGSIZE,
};
use crate::{capture_error, photo::Photo, screen::Controls};
use alloc::{vec, vec::Vec};
use corgos_gfx::picture::Picture;
use corgos_net::{
    matrix::consent::{mic_deadline, CallKey, Camera, MicAction},
    snout::MAX_JPEG,
};
use corgos_rtc::{encode, opus};

#[derive(Default)]
pub(super) struct Outgoing {
    video: Option<Video>,
    camera: Option<posix::MjpegStream>,
    consent: Camera,
    voice: Option<Voice>,
    starting_voice: bool,
    pub sent: u32,
    pub blocks: u32,
}

struct Video {
    encoder: encode::Encoder,
    pixels: Vec<u32>,
    data: PrivateBytes,
    due: u64,
    count: usize,
    last: u64,
}

impl Drop for Video {
    fn drop(&mut self) {
        self.pixels.fill(0);
        core::hint::black_box(&self.pixels);
    }
}

struct Voice {
    microphone: posix::Microphone,
    encoder: opus::Encoder,
    active: bool,
    end: u64,
}

impl Outgoing {
    pub(super) fn controls(&self, rx: &Receiver) -> Controls {
        let ready = rx.can_publish() && rx.verified(now());
        Controls {
            chart: self.video.is_some() && self.camera.is_none(),
            camera: self.camera.is_some(),
            mic: self.mic_active(),
            prompt: self.consent.waiting(),
            ready,
            voice: ready && rx.can_speak(),
        }
    }
    pub(super) fn mic_active(&self) -> bool {
        self.voice.as_ref().is_some_and(|v| v.active)
    }
    pub(super) fn prompting(&self) -> bool {
        self.voice.as_ref().is_some_and(|v| !v.active)
    }
    fn voice_requested(&self) -> bool {
        self.voice.is_some() || self.starting_voice
    }

    fn prepare(&mut self, rx: &mut Receiver, pipes: &mut Pipes, video: bool) -> Result<()> {
        if pipes.publisher.is_none() {
            let sock = posix::UdpSocket::bind_for_tcp(pipes.tls.inner().tcp.fd(), 0)
                .map_err(|_| "cannot bind publisher socket")?;
            let local = sock
                .local_addr()
                .map_err(|_| "cannot query publisher address")?;
            pipes.publisher = Some(sock);
            rx.start_publishing(
                local,
                now(),
                rx.protected() && rx.can_speak(),
                !video,
                pipes,
            )?;
        } else if video {
            rx.pause_chart(false, pipes)?;
        }
        Ok(())
    }
    fn stop_video(&mut self, rx: &mut Receiver, pipes: &mut Pipes) -> Result<()> {
        self.camera = None;
        self.video = None;
        self.consent = Camera::Off;
        rx.pause_chart(true, pipes)
    }

    fn stop_voice(&mut self, rx: &mut Receiver, pipes: &mut Pipes) -> Result<()> {
        self.starting_voice = false;
        // Release local input before any signaling write can block.
        if self.voice.take().is_some_and(|v| v.active) {
            rx.mute_voice(true, pipes)?;
        }
        Ok(())
    }

    pub(super) fn input(
        &mut self,
        key: Option<CallKey>,
        rx: &mut Receiver,
        pipes: &mut Pipes,
    ) -> Result<()> {
        let ms = now();
        let key = key.map(|k| k.command(self.voice_requested()));
        self.consent.refresh(rx.verified(ms), ms);
        if self.camera.is_some() && !self.consent.allows(rx.verified(ms), ms) {
            self.stop_video(rx, pipes)?;
        }
        if key == Some(b'm') {
            let allowed = rx.verified(ms)
                && rx.can_publish()
                && rx.can_speak()
                && (pipes.publisher.is_none() || rx.can_pause());
            let engaged = self.voice_requested();
            match self.consent.microphone(engaged, allowed) {
                MicAction::Ignore => {}
                MicAction::Mute => self.stop_voice(rx, pipes)?,
                MicAction::Request { stop_camera } => {
                    // The trusted console owns input for up to 10 s. Do
                    // not leave an idle camera lease behind the prompt.
                    if stop_camera {
                        self.stop_video(rx, pipes)?;
                    }
                    self.prepare(rx, pipes, false)?;
                    self.starting_voice = true;
                }
            }
            return Ok(());
        }
        if self.voice.as_ref().is_some_and(|v| ms >= v.end) {
            self.stop_voice(rx, pipes)?;
        }
        if self.starting_voice && rx.publisher_ready() {
            self.starting_voice = false;
            if rx.verified(ms) && rx.can_speak() {
                let encoder = opus::Encoder::new()?;
                let microphone = posix::Microphone::request()
                    .map_err(|_| "microphone permission prompt unavailable")?;
                self.voice = Some(Voice {
                    microphone,
                    encoder,
                    active: false,
                    end: ms + 10_000,
                });
            }
        }
        let Some(key) = key else {
            return Ok(());
        };
        if !rx.receiving(ms) || !rx.can_publish() || (rx.protected() && !rx.verified(ms)) {
            return Ok(());
        }
        if self.consent.waiting() {
            if self.consent.reply(key == b'y', rx.verified(ms), ms) {
                self.prepare(rx, pipes, true)?;
                self.video = Some(Video::new()?);
                // Allocation only. The console must show CAM ON before poll.
                self.camera = Some(posix::MjpegStream::new(0, 0).map_err(capture_error)?);
            }
            return Ok(());
        }
        if key == b'c' && self.camera.is_some() {
            return self.stop_video(rx, pipes);
        }
        if self.starting_voice || self.prompting() || (pipes.publisher.is_some() && !rx.can_pause())
        {
            return Ok(());
        }
        match key {
            b't' if self.camera.is_none() => {
                if self.video.is_some() {
                    self.stop_video(rx, pipes)?;
                } else {
                    self.prepare(rx, pipes, true)?;
                    self.video = Some(Video::new()?);
                }
            }
            b'c' if rx.verified(ms) => self.consent.prompt(rx.verified(ms), ms),
            _ => {}
        }
        Ok(())
    }

    pub(super) fn drive(
        &mut self,
        session: &mut Session,
        rx: &mut Receiver,
        pipes: &mut Pipes,
        packet: &mut Datagram,
    ) -> Result<()> {
        if pipes.publisher.is_none() {
            return Ok(());
        }
        for _ in 0..8 {
            let sock = pipes.publisher.as_mut().unwrap();
            match sock.try_recv_from(&mut packet.0) {
                Ok((n, ip, port)) => {
                    rx.publisher_packet((ip, port), &mut packet.0[..n], now(), pipes)?
                }
                Err(e) if super::transient(e) => break,
                Err(e) if e == -EMSGSIZE => continue,
                Err(e) => return Err(super::udp_error(e, "publisher receive failed")),
            }
        }
        if !rx.publisher_ready() {
            return Ok(());
        }
        if (self.voice.is_some() || self.camera.is_some()) && !rx.verified(now()) {
            return Err("capture requires current verified media keys");
        }
        if let Some(v) = self.voice.as_mut() {
            if !v.active {
                let before_start = now();
                match v.microphone.try_start() {
                    Ok(()) => {
                        v.active = true;
                        v.end = mic_deadline(before_start);
                        rx.mute_voice(false, pipes)?;
                    }
                    Err(e) if e == -EAGAIN => {}
                    Err(e) if e == -corgos_abi::posix::EINTR => return Err("call cancelled"),
                    Err(_) => self.voice = None,
                }
                return Ok(());
            }
            for _ in 0..3 {
                if now() >= v.end {
                    return self.stop_voice(rx, pipes);
                }
                let mut pcm = [0; 960];
                let block = match v.microphone.try_read(&mut pcm) {
                    Ok(s) => s,
                    Err(e) if e == -EAGAIN => break,
                    Err(e) if e == -corgos_abi::posix::ETIMEDOUT => {
                        return self.stop_voice(rx, pipes);
                    }
                    Err(_) => return Err("microphone lease ended"),
                };
                let mut encoded = [0; 512];
                let size = v.encoder.encode(&pcm, &mut encoded);
                pcm.fill(0);
                core::hint::black_box(&pcm);
                let ms = now();
                let sample = block.sample_ns / 1_000_000;
                let result = (|| {
                    if ms < v.end && session.active() && !session.stop_requested() {
                        session.deliver_keys(rx)?;
                        let send = now();
                        if sample <= send && send - sample <= 100 && send < v.end {
                            rx.voice(&encoded[..size?], sample, send, pipes)?;
                            self.blocks = self.blocks.saturating_add(1);
                        }
                    }
                    Ok(())
                })();
                encoded.fill(0);
                core::hint::black_box(&encoded);
                result?;
            }
        }
        let Some(video) = self.video.as_mut() else {
            return Ok(());
        };
        let ms = now();
        if ms < video.due {
            return Ok(());
        }
        let Some(force) = rx.request_frame() else {
            return Ok(());
        };
        if let Some(camera) = &mut self.camera {
            if !self.consent.allows(rx.verified(ms), ms) {
                return Ok(());
            }
            if !video.capture(camera)? {
                return Ok(());
            }
        } else {
            video.pattern();
        }
        video.encoder.encode(
            &video.pixels,
            force || video.count.is_multiple_of(30),
            &mut video.data.0,
        )?;
        video.pixels.fill(0);
        if !video.data.0.is_empty() {
            if self.camera.is_some() {
                if !session.active()
                    || session.stop_requested()
                    || !self.consent.allows(rx.verified(now()), now())
                {
                    return Ok(());
                }
                session.deliver_keys(rx)?;
                if !rx.verified(now()) {
                    return Err("video grant expired");
                }
            }
            rx.queue_chart(&video.data.0, now())?;
            video.data.0.fill(0);
            self.sent = self.sent.saturating_add(1);
        }
        video.count = video.count.wrapping_add(1);
        video.due = ms + 67;
        Ok(())
    }
}
impl Video {
    fn new() -> Result<Self> {
        Ok(Self {
            encoder: encode::Encoder::new(320, 240, 15, 240)?,
            pixels: vec![0; 320 * 240],
            data: PrivateBytes(Vec::new()),
            due: 0,
            count: 0,
            last: now(),
        })
    }
    fn capture(&mut self, camera: &mut posix::MjpegStream) -> Result<bool> {
        let mut raw = PrivateBytes(vec![0; MAX_JPEG + Picture::CAMERA_JPEG_EXTRA]);
        let (n, w, h) = match camera.poll(&mut raw.0[..MAX_JPEG]) {
            Ok(result) => result,
            Err(e) if e == -EAGAIN && now() < self.last + 3000 => {
                self.due = now() + 5;
                return Ok(false);
            }
            Err(e) => return Err(capture_error(e)),
        };
        self.last = now();
        let photo = Photo::from_jpeg(raw, n, w, h)?;
        let pic = &photo.picture;
        let (w, h) = pic.fit(320, 240);
        let origin = (240 - h) / 2 * 320 + (320 - w) / 2;
        self.pixels.fill(0);
        for y in 0..h {
            for x in 0..w {
                self.pixels[origin + 320 * y + x] = pic.sample(x, y, w, h);
            }
        }
        Ok(true)
    }
    fn pattern(&mut self) {
        let phase = (self.count / 6) % 3;
        self.pixels.fill([0xdd0000, 0x00dd00, 0x0000dd][phase]);
        let x = self.count.wrapping_mul(4) % 300;
        for row in self.pixels.as_chunks_mut::<320>().0.iter_mut().skip(192) {
            row[x..x + 16].fill(0x00ffffff);
        }
    }
}
