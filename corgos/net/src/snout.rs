//! Mutually authenticated MJPEG or Opus calls. The selected media protocol
//! is pinned during negotiation. Never negotiate a fallback.
mod auth;
mod voice;
pub use voice::VOICE_PACKET;
use alloc::{vec, vec::Vec};
pub use auth::Identity;
use auth::Tls;
use rustls::unbuffered::{ConnectionState, UnbufferedStatus};

pub const MAX_JPEG: usize = corgos_abi::posix::BLK_PROC_MAX_BYTES;
pub const MAX_FRAMES: u32 = 120;
pub const VIDEO_FPS: u32 = 30;
pub const VIDEO_FRAMES: u32 = VIDEO_FPS * LIMIT_MS / 1000;
pub const LIMIT_MS: u32 = 60_000;
const TLS_ERROR: &str = "TLS failed, check both peer fingerprints";
const INVALID: &str = "invalid Snout frame or sequence";
const RECORD: usize = 16_384;

type Result<T> = core::result::Result<T, &'static str>;

/// I/O must enforce a deadline, including partial transfers.
pub trait Wire {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize>;
    fn write_all(&mut self, buf: &[u8]) -> Result<()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub elapsed_ms: u32,
    pub width: u16,
    pub height: u16,
    pub len: usize,
}

impl Frame {
    fn validate(self, last: u32) -> Result<()> {
        if self.elapsed_ms < last
            || self.elapsed_ms >= LIMIT_MS
            || !(1..=1280).contains(&self.width)
            || !(1..=720).contains(&self.height)
            || !(4..=MAX_JPEG).contains(&self.len)
        {
            return Err(INVALID);
        }
        Ok(())
    }

    /// Bound lengths and time before placing an image on either video transport.
    pub fn header(self, seq: u32, last: u32, len: usize) -> Result<[u8; 16]> {
        if self.len != len {
            return Err(INVALID);
        }
        self.validate(last)?;
        let mut h = [0; 16];
        h[..4].copy_from_slice(&seq.to_be_bytes());
        h[4..8].copy_from_slice(&self.elapsed_ms.to_be_bytes());
        h[8..10].copy_from_slice(&self.width.to_be_bytes());
        h[10..12].copy_from_slice(&self.height.to_be_bytes());
        h[12..].copy_from_slice(&(self.len as u32).to_be_bytes());
        Ok(h)
    }

    /// Check the entire fixed header before accepting any JPEG data.
    pub fn from_header(h: &[u8; 16], seq: u32, last: u32) -> Result<Self> {
        if h[..4] != seq.to_be_bytes() {
            return Err(INVALID);
        }
        let frame = Frame {
            elapsed_ms: u32::from_be_bytes(h[4..8].try_into().unwrap()),
            width: u16::from_be_bytes(h[8..10].try_into().unwrap()),
            height: u16::from_be_bytes(h[10..12].try_into().unwrap()),
            len: u32::from_be_bytes(h[12..].try_into().unwrap()) as usize,
        };
        frame.validate(last)?;
        Ok(frame)
    }
}

pub struct Call<W> {
    pub wire: W,
    tls: Tls,
    input: Vec<u8>,
    used: usize,
    output: Vec<u8>,
    plain: Vec<u8>,
    pos: usize,
    seq: u32,
    last: u32,
    requested: bool,
    protocol: &'static [u8],
    received_ms: u32,
}

impl<W> Drop for Call<W> {
    fn drop(&mut self) {
        // rustls decrypts in place.
        self.input.fill(0);
        self.plain.fill(0);
        core::hint::black_box((&self.input, &self.plain));
    }
}

enum Step {
    Again,
    Read,
    Done,
}

fn step<D>(
    status: UnbufferedStatus<'_, '_, D>,
    wire: &mut impl Wire,
    output: &mut [u8],
    plain: &mut Vec<u8>,
    send: Option<&[u8]>,
) -> Result<(usize, Step)> {
    let UnbufferedStatus { mut discard, state } = status;
    let next = match state.map_err(|_| TLS_ERROR)? {
        ConnectionState::EncodeTlsData(mut enc) => {
            let len = enc.encode(output).map_err(|_| TLS_ERROR)?;
            wire.write_all(&output[..len])?;
            Step::Again
        }
        ConnectionState::TransmitTlsData(st) => {
            st.done();
            Step::Again
        }
        ConnectionState::BlockedHandshake => Step::Read,
        ConnectionState::WriteTraffic(mut traffic) => match send {
            Some([]) => Step::Done, // handshake only
            Some(data) => {
                let n = traffic.encrypt(data, output).map_err(|_| TLS_ERROR)?;
                wire.write_all(&output[..n])?;
                Step::Done
            }
            None => Step::Read,
        },
        ConnectionState::ReadTraffic(mut records) => {
            if send.is_some() {
                return Err(INVALID);
            }
            while let Some(record) = records.next_record() {
                let r = record.map_err(|_| TLS_ERROR)?;
                discard += r.discard;
                if plain.len() + r.payload.len() > RECORD * 2 {
                    return Err(INVALID);
                }
                plain.extend_from_slice(r.payload);
            }
            if plain.is_empty() {
                Step::Again
            } else {
                Step::Done
            }
        }
        ConnectionState::PeerClosed | ConnectionState::Closed => return Err("peer disconnected"),
        _ => return Err(TLS_ERROR),
    };
    Ok((discard, next))
}

impl<W: Wire> Call<W> {
    /// Seed the provider with fresh system entropy before calling. Any error
    /// terminates the call. Drop the connection instead of retrying a record.
    pub fn open(wire: W, viewer: bool, id: Identity, peer: [u8; 32]) -> Result<Self> {
        Self::connect(wire, viewer, id, peer, auth::PROTOCOL)
    }

    /// The answerer is the TLS server. Both users must have explicitly
    /// consented to sending as well as receiving before this handshake.
    pub fn open_duplex(wire: W, answering: bool, id: Identity, peer: [u8; 32]) -> Result<Self> {
        let mut call = Self::connect(wire, answering, id, peer, auth::DUPLEX)?;
        call.agree(b"ANSWER", b"CALLER")?;
        Ok(call)
    }

    /// Synthetic frames only. A distinct ALPN prevents a test peer from
    /// negotiating a camera session even when a fingerprint is reused.
    pub fn open_benchmark(
        wire: W,
        answering: bool,
        id: Identity,
        peer: [u8; 32],
        width: u16,
        frames: u32,
    ) -> Result<Self> {
        if !matches!(width, 320 | 640) || !(1..=900).contains(&frames) {
            return Err("expected width 320 or 640 and 1-900 frames");
        }
        let mut call = Self::connect(wire, answering, id, peer, auth::BENCHMARK)?;
        let mut params = [0; 6];
        params[..2].copy_from_slice(&width.to_be_bytes());
        params[2..].copy_from_slice(&frames.to_be_bytes());
        call.agree(&params, &params)?;
        Ok(call)
    }

    /// Wait for confirmation that both peers finished rendering the last frame.
    pub fn finish_benchmark(mut self) -> Result<()> {
        if self.protocol != auth::BENCHMARK {
            return Err(INVALID);
        }
        self.agree(b"FINISH", b"ACKEND")
    }

    fn agree(&mut self, answer: &[u8; 6], caller: &[u8; 6]) -> Result<()> {
        // A TLS client can write before the server verifies the client's
        // signature. Wait for the authenticated peer in both directions
        // before the caller can arm a camera.
        let answering = matches!(self.tls, Tls::Viewer(_));
        if answering {
            self.drive(Some(answer))?;
        }
        let mut ready = [0; 6];
        self.read_exact(&mut ready)?;
        if &ready != if answering { caller } else { answer } || self.pos != self.plain.len() {
            return Err(INVALID);
        }
        if !answering {
            self.drive(Some(caller))?;
        }
        Ok(())
    }

    fn connect(
        wire: W,
        viewer: bool,
        id: Identity,
        peer: [u8; 32],
        protocol: &'static [u8],
    ) -> Result<Self> {
        if id.fingerprint() == peer {
            return Err("supply the other device's fingerprint");
        }
        let mut call = Self {
            wire,
            tls: Tls::new(viewer, id, peer, protocol).map_err(|_| TLS_ERROR)?,
            input: vec![0; RECORD * 2],
            used: 0,
            output: vec![0; RECORD * 2],
            plain: Vec::with_capacity(RECORD * 2),
            pos: 0,
            seq: 0,
            last: 0,
            requested: false,
            protocol,
            received_ms: 0,
        };
        call.drive(Some(&[]))?;
        let alpn = match &call.tls {
            Tls::Sender(t) => t.alpn_protocol(),
            Tls::Viewer(t) => t.alpn_protocol(),
        };
        if alpn != Some(protocol) {
            return Err("peer does not support Snout calls");
        }
        Ok(call)
    }

    // Process one application record at a time. Bound both staging buffers and
    // the number of non-progress TLS state changes before another network wait.
    fn drive(&mut self, send: Option<&[u8]>) -> Result<()> {
        let mut steps = 0;
        loop {
            steps += 1;
            if steps > 128 {
                return Err(TLS_ERROR);
            }
            let input = &mut self.input[..self.used];
            let (discard, next) = match &mut self.tls {
                Tls::Viewer(t) => step(
                    t.process_tls_records(input),
                    &mut self.wire,
                    &mut self.output,
                    &mut self.plain,
                    send,
                )?,
                Tls::Sender(t) => step(
                    t.process_tls_records(input),
                    &mut self.wire,
                    &mut self.output,
                    &mut self.plain,
                    send,
                )?,
            };
            if discard != 0 {
                input.copy_within(discard.., 0);
                self.used -= discard;
            }
            match next {
                Step::Done => return Ok(()),
                Step::Again => {}
                Step::Read => {
                    let space = &mut self.input[self.used..];
                    if space.is_empty() {
                        return Err(TLS_ERROR);
                    }
                    let n = self.wire.read(space)?;
                    if n == 0 || n > space.len() {
                        return Err("peer disconnected");
                    }
                    self.used += n;
                    steps = 0;
                }
            }
        }
    }

    fn read_exact(&mut self, mut buf: &mut [u8]) -> Result<()> {
        while !buf.is_empty() {
            if self.pos == self.plain.len() {
                self.plain.fill(0);
                self.plain.clear();
                self.pos = 0;
                self.drive(None)?;
            }
            let n = buf.len().min(self.plain.len() - self.pos);
            buf[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
            self.pos += n;
            buf = &mut buf[n..];
        }
        Ok(())
    }

    fn request(&self) -> Result<[u8; 8]> {
        if self.protocol != auth::PROTOCOL || self.seq >= MAX_FRAMES || self.requested {
            return Err(INVALID);
        }
        let mut req = *b"NEXT\0\0\0\0";
        req[4..].copy_from_slice(&self.seq.to_be_bytes());
        Ok(req)
    }

    /// Only the sender may capture, and only after the authenticated viewer
    /// has explicitly requested this frame.
    pub fn await_request(&mut self) -> Result<()> {
        let expected = self.request()?;
        if !matches!(self.tls, Tls::Sender(_)) {
            return Err(INVALID);
        }
        let mut req = [0; 8];
        self.read_exact(&mut req)?;
        if req != expected || self.pos != self.plain.len() {
            return Err(INVALID);
        }
        self.requested = true;
        Ok(())
    }

    pub fn send(&mut self, frame: Frame, jpeg: &[u8]) -> Result<()> {
        if self.protocol != auth::PROTOCOL || !self.requested {
            return Err(INVALID);
        }
        self.write_frame(frame, jpeg)?;
        self.seq += 1;
        self.requested = false;
        Ok(())
    }

    fn write_frame(&mut self, frame: Frame, jpeg: &[u8]) -> Result<()> {
        let h = frame.header(self.seq, self.last, jpeg.len())?;
        // Put the header in the first image record too. A separate tiny
        // TCP segment can otherwise wait for a delayed ACK on every turn.
        let (head, rest) = jpeg.split_at(jpeg.len().min(RECORD - h.len()));
        let mut first = Vec::with_capacity(h.len() + head.len());
        first.extend_from_slice(&h);
        first.extend_from_slice(head);
        let result = self.drive(Some(&first));
        first.fill(0);
        core::hint::black_box(&first);
        result?;
        for chunk in rest.chunks(RECORD) {
            self.drive(Some(chunk))?;
        }
        self.last = frame.elapsed_ms;
        Ok(())
    }

    /// Request one image and validate metadata before reading its body.
    /// The application must also decode the JPEG and check both dimensions.
    pub fn receive(&mut self, buf: &mut [u8]) -> Result<Frame> {
        if !matches!(self.tls, Tls::Viewer(_)) {
            return Err(INVALID);
        }
        self.drive(Some(&self.request()?))?;
        let frame = self.read_frame(buf)?;
        self.seq += 1;
        Ok(frame)
    }

    /// One pair of images per turn, with independent monotonic timestamps.
    /// Both cameras stay active. Write the caller's image first, so even
    /// two maximum-sized JPEGs over small TCP windows cannot deadlock.
    pub fn exchange(&mut self, frame: Frame, jpeg: &[u8], buf: &mut [u8]) -> Result<Frame> {
        if (self.protocol != auth::DUPLEX && self.protocol != auth::BENCHMARK) || self.seq >= VIDEO_FRAMES {
            return Err(INVALID);
        }
        let remote = match self.tls {
            Tls::Sender(_) => {
                self.write_frame(frame, jpeg)?;
                self.read_frame(buf)?
            }
            Tls::Viewer(_) => {
                let image = self.read_frame(buf)?;
                self.write_frame(frame, jpeg)?;
                image
            }
        };
        self.seq += 1;
        Ok(remote)
    }

    fn read_frame(&mut self, buf: &mut [u8]) -> Result<Frame> {
        let mut h = [0; 16];
        self.read_exact(&mut h)?;
        let frame = Frame::from_header(&h, self.seq, self.received_ms)?;
        self.read_exact(buf.get_mut(..frame.len).ok_or(INVALID)?)?;
        if self.pos != self.plain.len() {
            return Err(INVALID);
        }
        self.received_ms = frame.elapsed_ms;
        Ok(frame)
    }
}
