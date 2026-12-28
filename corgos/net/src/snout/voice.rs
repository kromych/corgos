//! One pair of 20 ms mono Opus packets per exchange over pinned TLS.
//! A zero length signals a muted or unavailable block. No video fallback.
use super::{auth, Call, Identity, Result, Tls, Wire, INVALID, LIMIT_MS};

pub const VOICE_PACKET: usize = 512;

impl<W: Wire> Call<W> {
    pub fn open_voice(wire: W, answering: bool, id: Identity, peer: [u8; 32]) -> Result<Self> {
        let mut call = Self::connect(wire, answering, id, peer, auth::VOICE)?;
        call.agree(b"ANSWER", b"CALLER")?;
        Ok(call)
    }

    pub fn exchange_voice(
        &mut self,
        packet: &[u8],
        remote: &mut [u8; VOICE_PACKET],
    ) -> Result<usize> {
        if self.protocol != auth::VOICE || packet.len() > VOICE_PACKET || self.seq >= LIMIT_MS / 20
        {
            return Err(INVALID);
        }
        let answer = matches!(self.tls, Tls::Viewer(_));
        if !answer {
            self.send_voice(packet)?;
        }
        let mut header = [0; 6];
        self.read_exact(&mut header)?;
        let n = u16::from_be_bytes([header[4], header[5]]) as usize;
        if header[..4] != self.seq.to_be_bytes() || n > remote.len() {
            return Err(INVALID);
        }
        self.read_exact(&mut remote[..n])?;
        if self.pos != self.plain.len() {
            return Err(INVALID);
        }
        if answer {
            self.send_voice(packet)?;
        }
        self.seq += 1;
        Ok(n)
    }

    fn send_voice(&mut self, packet: &[u8]) -> Result<()> {
        let mut buf = [0; 6 + VOICE_PACKET];
        buf[..4].copy_from_slice(&self.seq.to_be_bytes());
        buf[4..6].copy_from_slice(&(packet.len() as u16).to_be_bytes());
        buf[6..6 + packet.len()].copy_from_slice(packet);
        let result = self.drive(Some(&buf[..6 + packet.len()]));
        buf.fill(0);
        core::hint::black_box(&buf);
        result
    }
}
