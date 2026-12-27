//! One-way, pull-paced MJPEG calls. A viewer requests a single numbered
//! snapshot over mutually authenticated TLS. No background reader or queue.
mod auth;
use alloc::{vec, vec::Vec};
pub use auth::Identity;
use auth::Tls;
use rustls::unbuffered::{ConnectionState, UnbufferedStatus};

pub const MAX_JPEG: usize = corgos_abi::posix::BLK_PROC_MAX_BYTES;
pub const MAX_FRAMES: u32 = 120;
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
        if id.fingerprint() == peer {
            return Err("supply the other device's fingerprint");
        }
        let mut call = Self {
            wire,
            tls: Tls::new(viewer, id, peer).map_err(|_| TLS_ERROR)?,
            input: vec![0; RECORD * 2],
            used: 0,
            output: vec![0; RECORD * 2],
            plain: Vec::with_capacity(RECORD * 2),
            pos: 0,
            seq: 0,
            last: 0,
            requested: false,
        };
        call.drive(Some(&[]))?;
        let alpn = match &call.tls {
            Tls::Sender(t) => t.alpn_protocol(),
            Tls::Viewer(t) => t.alpn_protocol(),
        };
        if alpn != Some(auth::PROTOCOL) {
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
        if self.seq >= MAX_FRAMES || self.requested {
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
        if !self.requested || frame.len != jpeg.len() {
            return Err(INVALID);
        }
        frame.validate(self.last)?;
        let mut h = [0; 16];
        h[..4].copy_from_slice(&self.seq.to_be_bytes());
        h[4..8].copy_from_slice(&frame.elapsed_ms.to_be_bytes());
        h[8..10].copy_from_slice(&frame.width.to_be_bytes());
        h[10..12].copy_from_slice(&frame.height.to_be_bytes());
        h[12..].copy_from_slice(&(frame.len as u32).to_be_bytes());
        self.drive(Some(&h))?;
        for chunk in jpeg.chunks(RECORD) {
            self.drive(Some(chunk))?;
        }
        self.last = frame.elapsed_ms;
        self.seq += 1;
        self.requested = false;
        Ok(())
    }

    /// Request one image and validate metadata before reading its body.
    /// The application must also decode the JPEG and check both dimensions.
    pub fn receive(&mut self, buf: &mut [u8]) -> Result<Frame> {
        if !matches!(self.tls, Tls::Viewer(_)) {
            return Err(INVALID);
        }
        self.drive(Some(&self.request()?))?;
        let mut h = [0; 16];
        self.read_exact(&mut h)?;
        if h[..4] != self.seq.to_be_bytes() {
            return Err(INVALID);
        }
        let frame = Frame {
            elapsed_ms: u32::from_be_bytes(h[4..8].try_into().unwrap()),
            width: u16::from_be_bytes(h[8..10].try_into().unwrap()),
            height: u16::from_be_bytes(h[10..12].try_into().unwrap()),
            len: u32::from_be_bytes(h[12..].try_into().unwrap()) as usize,
        };
        frame.validate(self.last)?;
        self.read_exact(buf.get_mut(..frame.len).ok_or(INVALID)?)?;
        if self.pos != self.plain.len() {
            return Err(INVALID);
        }
        self.seq += 1;
        self.last = frame.elapsed_ms;
        Ok(frame)
    }
}
