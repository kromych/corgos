//! Element Call's per-member LiveKit frame profile. Transform complete
//! encoded pictures and Opus packets, before RTP packetization or after
//! reassembly. The transport and the Matrix device trust checks are separate.
//!
//! Reference: Element Call 0.30.2 MatrixKeyProvider and livekit-client 2.23.0
//! src/e2ee/{constants.ts,utils.ts,worker/FrameCryptor.ts}. The independent
//! worker interoperability test uses the pinned release, unchanged.
use crate::Result;
use alloc::{string::String, vec::Vec};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub mod bridge;
#[cfg(all(test, unix))]
mod tests;

const TAG: usize = 16;
const IV: usize = 12;
const OVERHEAD: usize = TAG + IV + 2;
const NO_KEY: &str = "no active verified media key";
const BAD_KEY: &str = "invalid media key rotation";
const BAD_FRAME: &str = "invalid encrypted media frame";
const MAX_SOURCES: usize = 8;
const REKEY_OVERLAP_MS: u64 = 3_000;

#[derive(PartialEq, Eq)]
struct Binding {
    owner: u32,
    generation: u64,
    sending: bool,
    room: String,
    member: String,
    user: String,
    device: String,
    curve: [u8; 32],
    participant: String,
}

/// Constructed only by the Matrix control bridge. Never log or clone raw
/// grants. Each authenticated sender and our own publisher need separate Keys.
pub struct VerifiedKey {
    binding: Binding,
    key: Zeroizing<[u8; 32]>,
    index: u8,
    expires: u64,
}

impl VerifiedKey {
    pub fn participant(&self) -> &str {
        &self.binding.participant
    }
    pub fn sending(&self) -> bool {
        self.binding.sending
    }
    pub fn index(&self) -> u8 {
        self.index
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    Opus,
    Vp8,
}

impl Codec {
    fn prefix(self, frame: &[u8], plain: usize) -> Result<usize> {
        let first = *frame.first().ok_or(BAD_FRAME)?;
        let (clear, limit) = match self {
            Self::Opus => (1, 1472),
            Self::Vp8 => (if first & 1 == 0 { 10 } else { 3 }, 524288),
        };
        if plain < clear || plain > limit - OVERHEAD {
            return Err(BAD_FRAME);
        }
        Ok(clear)
    }
}

extern "C" {
    fn rtc_frame_gcm(
        seal: i32,
        key: *const u8,
        iv: *const u8,
        header: *const u8,
        clear: usize,
        src: *const u8,
        len: usize,
        dst: *mut u8,
        tag: *mut u8,
    ) -> i32;
}

/// LiveKit encrypts all bytes after the clear codec header. This header is
/// authenticated as additional data. No unauthenticated output leaves here.
fn transform(
    key: &[u8; 16],
    iv: &[u8; IV],
    input: &[u8],
    clear: usize,
    tag: &mut [u8; TAG],
    seal: bool,
) -> Result<Vec<u8>> {
    let (header, body) = input.split_at(clear);
    let mut output = Vec::new();
    output
        .try_reserve_exact(input.len() + if seal { OVERHEAD } else { 0 })
        .map_err(|_| "media allocation failed")?;
    output.extend_from_slice(header);
    output.resize(input.len(), 0);
    // SAFETY: Fixed key, IV and tag lengths match the C wrapper. The header
    // and payload slices are disjoint from the writable destination and tag.
    // The GCM context is destroyed before the call returns.
    let status = unsafe {
        rtc_frame_gcm(
            seal.into(),
            key.as_ptr(),
            iv.as_ptr(),
            header.as_ptr(),
            clear,
            body.as_ptr(),
            body.len(),
            output[clear..].as_mut_ptr(),
            tag.as_mut_ptr(),
        )
    };
    if status != 0 {
        output.as_mut_slice().zeroize();
        return Err(BAD_FRAME);
    }
    Ok(output)
}

struct Key {
    index: u8,
    expires: u64,
    aes: Zeroizing<[u8; 16]>,
    sources: Vec<Source>,
}

#[derive(Clone, Copy)]
struct Source {
    ssrc: u32,
    codec: Codec,
    timestamp: u32,
    counter: u32,
    seen: u128,
    elapsed: u64,
}

const MODULUS: u32 = 0xffff;

impl Source {
    fn first(ssrc: u32, codec: Codec, timestamp: u32, counter: u32) -> Self {
        Self {
            ssrc,
            codec,
            timestamp,
            counter,
            seen: 1,
            elapsed: 0,
        }
    }

    fn iv(&self) -> [u8; IV] {
        let mut iv = [0; IV];
        iv[..4].copy_from_slice(&self.ssrc.to_be_bytes());
        iv[4..8].copy_from_slice(&self.timestamp.to_be_bytes());
        iv[8..].copy_from_slice(&self.timestamp.wrapping_sub(self.counter).to_be_bytes());
        iv
    }

    /// The first two IV words describe the original sender. An SFU can
    /// legitimately rewrite the *outer* SSRC and timestamp. The worker uses
    /// timestamp minus (per-SSRC send count modulo 65535) in the final word.
    fn parse(codec: Codec, iv: &[u8; IV]) -> Result<Self> {
        let word = |i| u32::from_be_bytes([iv[i], iv[i + 1], iv[i + 2], iv[i + 3]]);
        let timestamp = word(4);
        let counter = timestamp.wrapping_sub(word(8));
        if counter >= MODULUS {
            return Err(BAD_FRAME);
        }
        Ok(Self::first(word(0), codec, timestamp, counter))
    }

    /// Enforce a sliding window of 128 sender frames. Compare timestamps
    /// as well as the wrapping counter so a prior counter cycle cannot
    /// become current again. Require key rotation before a full clock cycle.
    fn accept(&mut self, packet: Self) -> Result<()> {
        let dt = packet.timestamp.wrapping_sub(self.timestamp);
        if packet.codec != self.codec || dt == 0 {
            return Err(BAD_FRAME);
        }
        if dt < 1 << 31 {
            let step = (packet.counter + MODULUS - self.counter) % MODULUS;
            let elapsed = self.elapsed + u64::from(dt);
            if step == 0 || step > MODULUS / 2 || elapsed > u32::MAX as u64 {
                return Err(BAD_FRAME);
            }
            self.seen = self.seen.checked_shl(step).unwrap_or(0) | 1;
            self.timestamp = packet.timestamp;
            self.counter = packet.counter;
            self.elapsed = elapsed;
        } else {
            let behind = (self.counter + MODULUS - packet.counter) % MODULUS;
            let age = self.timestamp.wrapping_sub(packet.timestamp);
            let max_age = if self.codec == Codec::Opus {
                96_000
            } else {
                180_000
            };
            if age > max_age || behind >= 128 || self.seen & (1 << behind) != 0 {
                return Err(BAD_FRAME);
            }
            self.seen |= 1 << behind;
        }
        Ok(())
    }
}

impl Key {
    fn sending_iv(&mut self, codec: Codec, ssrc: u32, timestamp: u32) -> Result<[u8; IV]> {
        if let Some(source) = self.sources.iter_mut().find(|s| s.ssrc == ssrc) {
            let next = (source.counter + 1) % MODULUS;
            if timestamp.wrapping_sub(source.timestamp) >= 1 << 31 {
                return Err(BAD_FRAME);
            }
            source.accept(Source::first(ssrc, codec, timestamp, next))?;
            return Ok(source.iv());
        }
        if self.sources.len() >= MAX_SOURCES {
            return Err(BAD_FRAME);
        }
        // Every outgoing generation requires a fresh random Matrix key.
        // A single counter per SSRC lives for that key's entire lifetime.
        let source = Source::first(ssrc, codec, timestamp, 0);
        self.sources.push(source);
        Ok(source.iv())
    }

    fn received(&mut self, incoming: Source) -> Result<()> {
        if let Some(source) = self.sources.iter_mut().find(|s| s.ssrc == incoming.ssrc) {
            source.accept(incoming)
        } else if self.sources.len() < MAX_SOURCES {
            self.sources.push(incoming);
            Ok(())
        } else {
            Err(BAD_FRAME)
        }
    }
}

/// Bound to one verified participant and direction for a single call.
/// Keep exactly one current key plus a short receive-only reordering grace.
/// On a roster removal revoke immediately, including the grace key.
#[derive(Default)]
pub struct Keys {
    binding: Option<Binding>,
    current: Option<Key>,
    previous: Option<Key>,
    used: Vec<[u8; 32]>,
    revoked: bool,
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.revoke();
    }
}

impl Keys {
    pub fn active(&self, now_ms: u64) -> bool {
        self.current.as_ref().is_some_and(|k| now_ms < k.expires)
    }

    pub fn revoke(&mut self) {
        self.current = None;
        self.previous = None;
        self.binding = None;
        self.used.as_flattened_mut().zeroize();
        self.used.clear();
        self.revoked = true;
    }

    pub fn expire(&mut self, now_ms: u64) {
        if self.previous.as_ref().is_some_and(|k| now_ms >= k.expires) {
            self.previous = None;
        }
        if self.current.as_ref().is_some_and(|k| now_ms >= k.expires) {
            self.revoke();
        }
    }

    pub fn install(&mut self, grant: VerifiedKey, now_ms: u64) -> Result<()> {
        self.expire(now_ms);
        if self.revoked
            || grant.expires <= now_ms
            || self.binding.as_ref().is_some_and(|b| *b != grant.binding)
        {
            return Err(NO_KEY);
        }
        let id = grant.index;
        let fingerprint: [u8; 32] = Sha256::digest(grant.key.as_slice()).into();
        if let Some(old) = &mut self.current {
            if id == old.index {
                // Roster refreshes must not reset send counters or replay state.
                if self.used.last() != Some(&fingerprint) || grant.expires < old.expires {
                    return Err(BAD_KEY);
                }
                old.expires = grant.expires;
                return Ok(());
            }
            if id != old.index.wrapping_add(1) {
                return Err(BAD_KEY);
            }
        }
        if self.used.len() >= 256 || self.used.contains(&fingerprint) {
            return Err(BAD_KEY);
        }
        let mut aes = Zeroizing::new([0u8; 16]);
        Hkdf::<Sha256>::new(Some(b"LKFrameEncryptionKey"), grant.key.as_slice())
            .expand(&[0; 128], aes.as_mut_slice())
            .map_err(|_| BAD_KEY)?;
        self.used.push(fingerprint);
        self.previous = if grant.binding.sending {
            None
        } else {
            self.current.take().map(|mut old| {
                old.expires = old.expires.min(now_ms.saturating_add(REKEY_OVERLAP_MS));
                old
            })
        };
        self.binding = Some(grant.binding);
        self.current = Some(Key {
            index: id,
            expires: grant.expires,
            aes,
            sources: Vec::new(),
        });
        Ok(())
    }

    pub fn encrypt(
        &mut self,
        codec: Codec,
        ssrc: u32,
        timestamp: u32,
        frame: &[u8],
        now_ms: u64,
    ) -> Result<Vec<u8>> {
        self.expire(now_ms);
        if !self.binding.as_ref().is_some_and(|b| b.sending) {
            return Err(NO_KEY);
        }
        let clear = codec.prefix(frame, frame.len())?;
        let key = self.current.as_mut().ok_or(NO_KEY)?;
        let iv = key.sending_iv(codec, ssrc, timestamp)?;
        let mut tag = [0u8; TAG];
        let mut encoded = transform(&key.aes, &iv, frame, clear, &mut tag, true)?;
        encoded.extend_from_slice(&tag);
        encoded.extend_from_slice(&iv);
        encoded.extend_from_slice(&[IV as u8, key.index]);
        Ok(encoded)
    }

    pub fn decrypt(&mut self, codec: Codec, frame: &[u8], now_ms: u64) -> Result<Vec<u8>> {
        self.expire(now_ms);
        if self.binding.as_ref().is_none_or(|b| b.sending) {
            return Err(NO_KEY);
        }
        let end = frame.len().checked_sub(OVERHEAD).ok_or(BAD_FRAME)?;
        let clear = codec.prefix(frame, end)?;
        if frame[frame.len() - 2] != IV as u8 {
            return Err(BAD_FRAME);
        }
        let id = frame[frame.len() - 1];
        let key = self
            .current
            .iter_mut()
            .chain(self.previous.iter_mut())
            .find(|k| k.index == id)
            .ok_or(NO_KEY)?;
        let iv = frame[end + TAG..frame.len() - 2]
            .try_into()
            .map_err(|_| BAD_FRAME)?;
        let incoming = Source::parse(codec, &iv)?;
        let mut tag = frame[end..end + TAG].try_into().map_err(|_| BAD_FRAME)?;
        let mut packet = transform(&key.aes, &iv, &frame[..end], clear, &mut tag, false)?;
        if let Err(e) = key.received(incoming) {
            packet.as_mut_slice().zeroize();
            return Err(e);
        }
        Ok(packet)
    }
}
