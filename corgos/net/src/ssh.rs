//! `no_std + alloc` OpenSSH-compatible SSH-2 server protocol state machine
//! (RFC 4251, RFC 4252, RFC 4253, RFC 4254, RFC 5656, `chacha20-poly1305@openssh.com`).
//!
//! Cryptographic suite (reusing `corgos_net::tls` and `corgos_net::poly1305`):
//! - Key Exchange: `ecdh-sha2-nistp256` (RFC 5656)
//! - Host Key:     `ecdsa-sha2-nistp256` (RFC 5656)
//! - AEAD Cipher:  `chacha20-poly1305@openssh.com`
//! - Auth:         `publickey` (ECDSA P-256) and `password` (constant-time `subtle` compare)
//! - Channels:     `session` (`pty-req`, `env`, `exec`, `shell`, `subsystem`, `window-adjust`, `data`, `eof`, `close`)
//!
//! Supports key re-exchange and a single `session` channel per connection.
//! No port forwarding or Ed25519/RSA host/user keys.

#![forbid(unsafe_code)]

pub(crate) mod kex;
use kex::{Exchange, Role};
use crate::poly1305;
use crate::tls::{fill_random, verify_ecdsa_p256_sha256_rs, P256TlsSigningKey};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const SERVER_BANNER: &str = "SSH-2.0-CorgOS_1.0";

pub(crate) const SSH_MSG_DISCONNECT: u8 = 1;
pub(crate) const SSH_MSG_IGNORE: u8 = 2;
pub(crate) const SSH_MSG_UNIMPLEMENTED: u8 = 3;
pub(crate) const SSH_MSG_DEBUG: u8 = 4;
pub(crate) const SSH_MSG_SERVICE_REQUEST: u8 = 5;
pub(crate) const SSH_MSG_SERVICE_ACCEPT: u8 = 6;
pub(crate) const SSH_MSG_EXT_INFO: u8 = 7;
pub(crate) const SSH_MSG_KEXINIT: u8 = 20;
pub(crate) const SSH_MSG_NEWKEYS: u8 = 21;
pub(crate) const SSH_MSG_KEX_ECDH_INIT: u8 = 30;
pub(crate) const SSH_MSG_KEX_ECDH_REPLY: u8 = 31;
pub(crate) const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
pub(crate) const SSH_MSG_USERAUTH_FAILURE: u8 = 51;
pub(crate) const SSH_MSG_USERAUTH_SUCCESS: u8 = 52;
pub(crate) const SSH_MSG_USERAUTH_PK_OK: u8 = 60;
pub(crate) const SSH_MSG_GLOBAL_REQUEST: u8 = 80;
pub(crate) const SSH_MSG_REQUEST_FAILURE: u8 = 82;
pub(crate) const SSH_MSG_CHANNEL_OPEN: u8 = 90;
pub(crate) const SSH_MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
pub(crate) const SSH_MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
pub(crate) const SSH_MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
pub(crate) const SSH_MSG_CHANNEL_DATA: u8 = 94;
pub(crate) const SSH_MSG_CHANNEL_EXTENDED_DATA: u8 = 95;
pub(crate) const SSH_MSG_CHANNEL_EOF: u8 = 96;
pub(crate) const SSH_MSG_CHANNEL_CLOSE: u8 = 97;
pub(crate) const SSH_MSG_CHANNEL_REQUEST: u8 = 98;
pub(crate) const SSH_MSG_CHANNEL_SUCCESS: u8 = 99;
pub(crate) const SSH_MSG_CHANNEL_FAILURE: u8 = 100;

pub(crate) const MAX_PACKET_LEN: usize = 262_144;
pub(crate) const DEFAULT_WINDOW: u32 = 4 * 1024 * 1024;
pub(crate) const WINDOW_ADJUST_THRESHOLD: u32 = 512 * 1024;
pub(crate) const MAX_CHANNEL_PACKET: u32 = 32768;
pub(crate) const RX_COMPACT_THRESHOLD: usize = 65536;

/// High-level events emitted by [`SshServerSession`] to the daemon (`/bin/sshd` or host tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshEvent {
    Authenticated { username: String },
    AuthResult { username: String, method: &'static str, success: bool },
    PtyReq {
        channel_id: u32,
        term: String,
        cols: u32,
        rows: u32,
    },
    WindowChange {
        channel_id: u32,
        cols: u32,
        rows: u32,
    },
    Exec { channel_id: u32, command: String },
    Shell { channel_id: u32 },
    Subsystem { channel_id: u32, name: String },
    Signal { channel_id: u32, signal_name: String },
    ChannelData { channel_id: u32, data: Vec<u8> },
    ChannelEof { channel_id: u32 },
    ChannelClose { channel_id: u32 },
    Disconnected,
}

/// Per-user SSH account record for multi-user `publickey` authentication.
#[derive(Clone)]
pub struct SshUserAccount {
    pub username: String,
    pub authorized_p256_keys: Vec<Vec<u8>>,
}

/// Configuration for authenticating SSH users and identifying the server host key.
#[derive(Clone)]
pub struct SshServerConfig {
    pub host_key: P256TlsSigningKey,
    pub allowed_user: String,
    pub password: String,
    /// Optional list of authorized ECDSA P-256 uncompressed SEC1 public keys (65 bytes each).
    pub authorized_p256_keys: Vec<Vec<u8>>,
    /// Multi-user account list (when non-empty, supersedes single-user `allowed_user`).
    pub users: Vec<SshUserAccount>,
    /// Optional external password verifier (e.g. `posix::auth_verify` against `/etc/shadow`).
    pub password_verifier: Option<fn(&str, &str) -> bool>,
}

impl SshServerConfig {
    pub fn default_dev(host_seed: [u8; 32]) -> Self {
        let host_key = P256TlsSigningKey::from_raw_bytes(&host_seed)
            .expect("valid non-zero P-256 host key seed");
        Self {
            host_key,
            allowed_user: String::from("root"),
            password: String::from("corgos"),
            authorized_p256_keys: Vec::new(),
            users: Vec::new(),
            password_verifier: None,
        }
    }

    pub fn has_any_authorized_keys(&self) -> bool {
        !self.authorized_p256_keys.is_empty()
            || self.users.iter().any(|u| !u.authorized_p256_keys.is_empty())
    }

    fn key_authorized_for(&self, user: &str, q_bytes: &[u8]) -> bool {
        if !self.users.is_empty() {
            self.users
                .iter()
                .find(|u| u.username == user)
                .is_some_and(|u| u.authorized_p256_keys.iter().any(|k| k.as_slice() == q_bytes))
        } else {
            user == self.allowed_user
                && self
                    .authorized_p256_keys
                    .iter()
                    .any(|k| k.as_slice() == q_bytes)
        }
    }

    /// Parse and append all `ecdsa-sha2-nistp256` entries from an OpenSSH `authorized_keys` file.
    pub fn load_authorized_keys(&mut self, text: &str) -> usize {
        let mut loaded = 0usize;
        for line in text.lines() {
            if let Some(sec1) = parse_openssh_authorized_p256_line(line) {
                self.authorized_p256_keys.push(sec1);
                loaded += 1;
            }
        }
        loaded
    }
}

/// Parse a single OpenSSH `authorized_keys` line (`ecdsa-sha2-nistp256 <base64> [comment]`)
/// into its 65-byte uncompressed SEC1 P-256 public key.
pub fn parse_openssh_authorized_p256_line(line: &str) -> Option<Vec<u8>> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let kind = parts.next()?;
    let b64 = parts.next()?;
    if kind != "ecdsa-sha2-nistp256" {
        return None;
    }
    let blob = crate::pki::decode_base64(b64)?;
    let mut r = WireReader::new(&blob);
    let alg = r.read_str()?;
    let curve = r.read_str()?;
    let q = r.read_bytes()?;
    if alg == "ecdsa-sha2-nistp256" && curve == "nistp256" && q.len() == 65 && q[0] == 0x04 {
        Some(q.to_vec())
    } else {
        None
    }
}

// --- Wire encoding/decoding helpers (RFC 4251 §5) ---

pub(crate) fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub(crate) fn put_str(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

pub(crate) fn put_mpint(out: &mut Vec<u8>, be_bytes: &[u8]) {
    let mut start = 0usize;
    while start < be_bytes.len() && be_bytes[start] == 0 {
        start += 1;
    }
    let slice = &be_bytes[start..];
    if slice.is_empty() {
        put_u32(out, 0);
        return;
    }
    if (slice[0] & 0x80) != 0 {
        put_u32(out, (slice.len() + 1) as u32);
        out.push(0);
        out.extend_from_slice(slice);
    } else {
        put_u32(out, slice.len() as u32);
        out.extend_from_slice(slice);
    }
}

pub(crate) struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn read_u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    pub(crate) fn read_u32(&mut self) -> Option<u32> {
        if self.pos + 4 > self.buf.len() {
            return None;
        }
        let v = u32::from_be_bytes(self.buf[self.pos..self.pos + 4].try_into().ok()?);
        self.pos += 4;
        Some(v)
    }

    pub(crate) fn read_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.read_u32()? as usize;
        if self.pos.checked_add(len)? > self.buf.len() {
            return None;
        }
        let s = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Some(s)
    }

    pub(crate) fn read_str(&mut self) -> Option<&'a str> {
        core::str::from_utf8(self.read_bytes()?).ok()
    }
}

/// Convert a positive SSH mpint byte slice into a fixed 32-byte big-endian integer.
pub(crate) fn mpint_to_fixed32(mp: &[u8]) -> Option<[u8; 32]> {
    let stripped = if !mp.is_empty() && mp[0] == 0 {
        &mp[1..]
    } else {
        mp
    };
    if stripped.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - stripped.len()..].copy_from_slice(stripped);
    Some(out)
}

// --- OpenSSH `chacha20-poly1305@openssh.com` AEAD Cipher ---

#[derive(Clone)]
pub(crate) struct OpenSshChaChaPoly {
    k_main: [u8; 32], // K_2: payload cipher + Poly1305 one-time key
    k_hdr: [u8; 32],  // K_1: 4-byte packet length header cipher
}

impl OpenSshChaChaPoly {
    pub(crate) fn from_64(key64: &[u8; 64]) -> Self {
        let mut k_main = [0u8; 32];
        let mut k_hdr = [0u8; 32];
        // Per OpenSSH `PROTOCOL.chacha20poly1305` / `cipher-chachapoly-libcrypto.c`:
        // bytes 0..32 = K_2 (main/poly1305), bytes 32..64 = K_1 (packet_length header).
        k_main.copy_from_slice(&key64[0..32]);
        k_hdr.copy_from_slice(&key64[32..64]);
        Self { k_main, k_hdr }
    }

    #[inline]
    fn ietf_nonce(seqno: u32) -> [u8; 12] {
        // Place the 32-bit BE sequence number in ChaCha20 words 14..15 (word 13 = 0) to match OpenSSH.
        let s = seqno.to_be_bytes();
        [0, 0, 0, 0, 0, 0, 0, 0, s[0], s[1], s[2], s[3]]
    }

    pub(crate) fn decrypt_len(&self, seqno: u32, enc_len: [u8; 4]) -> u32 {
        let nonce = Self::ietf_nonce(seqno);
        let mut c = ChaCha20::new((&self.k_hdr).into(), (&nonce).into());
        let mut plain = enc_len;
        c.apply_keystream(&mut plain);
        u32::from_be_bytes(plain)
    }

    /// Seal a multi-slice SSH packet directly into `out` in-place with zero intermediate heap allocations.
    pub(crate) fn seal_packet_parts_into(&self, seqno: u32, parts: &[&[u8]], out: &mut Vec<u8>, pad_rng: &mut u64) {
        let payload_len: usize = parts.iter().map(|s| s.len()).sum();
        let block_align = 8usize;
        let mut pad_len = block_align - ((1 + payload_len) % block_align);
        if pad_len < 4 {
            pad_len += block_align;
        }
        let pkt_len = (1 + payload_len + pad_len) as u32;
        let nonce = Self::ietf_nonce(seqno);

        // Encrypt 4-byte length with K_1 at block counter 0.
        let mut enc_len = pkt_len.to_be_bytes();
        let mut hdr_cipher = ChaCha20::new((&self.k_hdr).into(), (&nonce).into());
        hdr_cipher.apply_keystream(&mut enc_len);

        // Derive Poly1305 one-time key from K_2 block counter 0, then encrypt body at counter 1.
        let mut main_cipher = ChaCha20::new((&self.k_main).into(), (&nonce).into());
        let mut poly_key = [0u8; 32];
        main_cipher.apply_keystream(&mut poly_key);
        main_cipher.seek(64u32);

        let hdr_start = out.len();
        out.reserve(4 + pkt_len as usize + 16);
        out.extend_from_slice(&enc_len);
        let body_start = out.len();
        out.push(pad_len as u8);
        for p in parts {
            out.extend_from_slice(p);
        }
        // Fast xorshift64* padding seeded from CSPRNG (avoids SHA-256 per 32 KiB packet).
        let mut x = *pad_rng;
        for _ in 0..pad_len {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            out.push((x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8);
        }
        *pad_rng = x;
        let body_end = out.len();
        main_cipher.apply_keystream(&mut out[body_start..body_end]);
        let tag = poly1305::mac_raw(&poly_key, &out[hdr_start..body_end]);
        out.extend_from_slice(&tag);
    }

    /// Authenticate and decrypt `wire` in-place inside `wire`, returning the unpadded payload range
    /// `(start, end)` relative to `wire` with zero extra allocations or copies.
    pub(crate) fn open_packet_in_place(&self, seqno: u32, wire: &mut [u8]) -> Option<(usize, usize)> {
        if wire.len() < 4 + 16 {
            return None;
        }
        let nonce = Self::ietf_nonce(seqno);
        let mut main_cipher = ChaCha20::new((&self.k_main).into(), (&nonce).into());
        let mut poly_key = [0u8; 32];
        main_cipher.apply_keystream(&mut poly_key);

        let ct_len = wire.len() - 16;
        let expected_tag = poly1305::mac_raw(&poly_key, &wire[..ct_len]);
        let got_tag: [u8; 16] = wire[ct_len..].try_into().ok()?;
        if !poly1305::ct_eq_16(&expected_tag, &got_tag) {
            return None;
        }

        main_cipher.seek(64u32);
        main_cipher.apply_keystream(&mut wire[4..ct_len]);
        let pad_len = *wire.get(4)? as usize;
        let body_len = ct_len - 4;
        if pad_len < 4 || 1 + pad_len > body_len {
            return None;
        }
        Some((5, ct_len - pad_len))
    }
}

/// Derive `out_len` bytes of RFC 4253 §7.2 SSH-2 key material using SHA-256.
pub(crate) fn derive_ssh_key(k_mpint: &[u8], h: &[u8; 32], letter: u8, session_id: &[u8; 32], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + 32);
    let mut d = Sha256::new();
    d.update(k_mpint);
    d.update(h);
    d.update([letter]);
    d.update(session_id);
    out.extend_from_slice(&d.finalize());
    while out.len() < out_len {
        let mut d2 = Sha256::new();
        d2.update(k_mpint);
        d2.update(h);
        d2.update(&out);
        out.extend_from_slice(&d2.finalize());
    }
    out.truncate(out_len);
    out
}

pub(crate) fn encode_host_key_blob(host_key: &P256TlsSigningKey) -> Vec<u8> {
    let pub_sec1 = host_key.verifying_key_sec1();
    let mut blob = Vec::with_capacity(128);
    put_str(&mut blob, b"ecdsa-sha2-nistp256");
    put_str(&mut blob, b"nistp256");
    put_str(&mut blob, &pub_sec1);
    blob
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    AwaitBanner,
    BeforeAuth,
    Authenticated,
    Closed,
}

const MAX_SSH_RX_BUF: usize = 512 * 1024;
const MAX_SSH_EVENTS: usize = 256;
const MAX_AUTH_ATTEMPTS: u32 = 5;

/// Sans-I/O SSH-2 server session state machine (`no_std`, `#![forbid(unsafe_code)]`).
pub struct SshServerSession {
    cfg: SshServerConfig,
    phase: Phase,
    rx_buf: Vec<u8>,
    rx_off: usize,
    tx_buf: Vec<u8>,
    tx_off: usize,
    events: Vec<SshEvent>,
    client_banner: String,
    client_kexinit: Vec<u8>,
    server_kexinit: Vec<u8>,
    session_id: Option<[u8; 32]>,
    pending_c2s: Option<OpenSshChaChaPoly>,
    rx_cipher: Option<OpenSshChaChaPoly>,
    tx_cipher: Option<OpenSshChaChaPoly>,
    rx_seq: u32,
    tx_seq: u32,
    authed: bool,
    auth_failures: u32,
    kex: Exchange,
    peer_channel_id: Option<u32>,
    local_win_consumed: u32,
    peer_window: u32,
    peer_max_pkt: u32,
    tx_channel_queue: VecDeque<u8>,
    pending_exit_code: Option<u32>,
    rx_pkt_scratch: Vec<u8>,
    pad_rng: u64,
}

impl SshServerSession {
    /// Start a new SSH-2 server session; immediately queues the `SSH-2.0-CorgOS_1.0\r\n` banner.
    pub fn new(cfg: SshServerConfig) -> Self {
        let mut seed = [0u8; 8];
        fill_random(&mut seed);
        let pad_rng = u64::from_le_bytes(seed) | 1;
        let mut s = Self {
            cfg,
            phase: Phase::AwaitBanner,
            rx_buf: Vec::with_capacity(65536),
            rx_off: 0,
            tx_buf: Vec::with_capacity(65536),
            tx_off: 0,
            events: Vec::new(),
            client_banner: String::new(),
            client_kexinit: Vec::new(),
            server_kexinit: Vec::new(),
            session_id: None,
            pending_c2s: None,
            rx_cipher: None,
            tx_cipher: None,
            rx_seq: 0,
            tx_seq: 0,
            authed: false,
            auth_failures: 0,
            kex: Exchange::default(),
            peer_channel_id: None,
            local_win_consumed: 0,
            peer_window: 0,
            peer_max_pkt: MAX_CHANNEL_PACKET,
            tx_channel_queue: VecDeque::with_capacity(65536),
            pending_exit_code: None,
            rx_pkt_scratch: Vec::with_capacity(36864),
            pad_rng,
        };
        s.tx_buf.extend_from_slice(SERVER_BANNER.as_bytes());
        s.tx_buf.extend_from_slice(b"\r\n");
        s
    }

    pub fn is_closed(&self) -> bool {
        self.phase == Phase::Closed
    }

    pub fn is_authenticated(&self) -> bool {
        self.authed
    }

    /// Drive the SSH rekey timer with monotonic nanoseconds before polling I/O.
    pub fn poll_rekey(&mut self, now: u64) -> Result<(), &'static str> {
        if self.kex.poll(now, self.peer_channel_id.is_some() && !self.is_closed())? {
            self.send_kexinit();
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn replace_test_host_key(&mut self, key: P256TlsSigningKey) {
        self.cfg.host_key = key;
    }

    fn send_kexinit(&mut self) {
        let init = Role::Server.proposal();
        self.send_packet(&init);
        self.server_kexinit = init;
    }

    /// Keep reading the transport while channel output is paused. A peer
    /// may have sent one full window before seeing our KEXINIT. No new
    /// window credit is transmitted until the exchange completes.
    pub fn rekey_input_reserve(&self) -> usize {
        if !self.kex.ready() && self.peer_channel_id.is_some() {
            DEFAULT_WINDOW as usize
        } else {
            0
        }
    }

    /// Returns true when the outbound channel queue has room for more application bytes.
    pub fn can_send_channel_data(&self) -> bool {
        self.kex.ready() && self.tx_channel_queue.len() < 512 * 1024
    }

    /// Take all pending encrypted/raw bytes queued to transmit to the TCP socket.
    pub fn take_tx(&mut self) -> Vec<u8> {
        let out = if self.tx_off == 0 {
            core::mem::take(&mut self.tx_buf)
        } else {
            let v = self.tx_buf[self.tx_off..].to_vec();
            self.tx_buf.clear();
            self.tx_off = 0;
            v
        };
        self.tx_buf.reserve(65536);
        out
    }

    /// Borrow pending outbound encrypted bytes directly without allocating a replacement buffer.
    pub fn tx_pending(&self) -> &[u8] {
        &self.tx_buf[self.tx_off..]
    }

    /// Consume `n` transmitted bytes from the front of `tx_buf` in O(1) amortized time.
    pub fn consume_tx(&mut self, n: usize) {
        self.tx_off = self.tx_off.saturating_add(n);
        if self.tx_off >= self.tx_buf.len() {
            self.tx_buf.clear();
            self.tx_off = 0;
        } else if self.tx_off >= RX_COMPACT_THRESHOLD && self.tx_off * 2 >= self.tx_buf.len() {
            self.tx_buf.drain(..self.tx_off);
            self.tx_off = 0;
        }
    }

    /// Drain all decoded SSH events generated by incoming TCP bytes.
    pub fn take_events(&mut self) -> Vec<SshEvent> {
        core::mem::take(&mut self.events)
    }

    fn compact_rx(&mut self) {
        if self.rx_off >= self.rx_buf.len() {
            self.rx_buf.clear();
            self.rx_off = 0;
        } else if self.rx_off >= RX_COMPACT_THRESHOLD {
            self.rx_buf.drain(..self.rx_off);
            self.rx_off = 0;
        }
    }

    /// Feed incoming TCP bytes from the SSH client into the protocol engine, passing
    /// `SSH_MSG_CHANNEL_DATA` payload slices directly to `on_channel_data`.
    pub fn feed_rx_with<F: FnMut(u32, &[u8])>(&mut self, data: &[u8], on_channel_data: F) {
        self.feed_rx_inner(data, Some(on_channel_data));
    }

    /// Feed incoming TCP bytes from the SSH client into the protocol engine, queuing
    /// all events (including `ChannelData` and `ChannelEof`) in strict wire arrival order.
    pub fn feed_rx(&mut self, data: &[u8]) {
        self.feed_rx_inner(data, None::<fn(u32, &[u8])>);
    }

    fn feed_rx_inner<F: FnMut(u32, &[u8])>(
        &mut self,
        data: &[u8],
        mut on_channel_data: Option<F>,
    ) {
        if self.phase == Phase::Closed || data.is_empty() {
            return;
        }
        let unread_len = self.rx_buf.len().saturating_sub(self.rx_off);
        if unread_len.saturating_add(data.len()) > MAX_SSH_RX_BUF {
            self.disconnect(2, "receive buffer limit exceeded");
            return;
        }
        self.rx_buf.extend_from_slice(data);
        if self.phase == Phase::AwaitBanner {
            let unread = &self.rx_buf[self.rx_off..];
            if let Some(pos) = unread.iter().position(|&b| b == b'\n') {
                let mut line = unread[..pos].to_vec();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.rx_off += pos + 1;
                self.compact_rx();
                let Ok(banner) = core::str::from_utf8(&line) else {
                    self.disconnect(2, "invalid banner");
                    return;
                };
                if !banner.starts_with("SSH-2.0-") {
                    self.disconnect(8, "SSH-2.0 required");
                    return;
                }
                self.client_banner = String::from(banner);
                self.phase = Phase::BeforeAuth;
                self.send_kexinit();
            } else if unread.len() > 256 {
                self.disconnect(2, "banner too long");
                return;
            }
        }
        while self.phase != Phase::AwaitBanner && self.phase != Phase::Closed {
            let Some((abs_start, abs_end)) = self.try_pop_packet_in_place() else {
                break;
            };
            if self.kex.skip_guess() {
                continue;
            }
            let Some(&msg) = self.rx_buf[abs_start..abs_end].first() else {
                self.disconnect(2, "empty SSH message");
                break;
            };
            if !self.kex.permits(Role::Server, msg, self.rx_cipher.is_some()) {
                self.disconnect(2, "unexpected SSH packet during key exchange");
                break;
            }
            // Fast path: handle `SSH_MSG_CHANNEL_DATA` directly from `self.rx_buf` without copying.
            if msg == SSH_MSG_CHANNEL_DATA {
                if !self.authed || self.peer_channel_id.is_none() {
                    self.disconnect(2, "channel data before authentication");
                    break;
                }
                let mut r = WireReader::new(&self.rx_buf[abs_start + 1..abs_end]);
                if let (Some(ch), Some(payload_data)) = (r.read_u32(), r.read_bytes()) {
                    let len = payload_data.len() as u32;
                    if len > 0 {
                        self.kex.channel_progress();
                    }
                    if let Some(ref mut cb) = on_channel_data {
                        cb(ch, payload_data);
                    } else if self.events.len() < MAX_SSH_EVENTS {
                        self.events.push(SshEvent::ChannelData {
                            channel_id: ch,
                            data: payload_data.to_vec(),
                        });
                    }
                    self.local_win_consumed = self.local_win_consumed.saturating_add(len);
                    if self.local_win_consumed >= WINDOW_ADJUST_THRESHOLD {
                        if let Some(peer_ch) = self.peer_channel_id {
                            let adj = self.local_win_consumed;
                            self.local_win_consumed = 0;
                            let mut win = [0u8; 9];
                            win[0] = SSH_MSG_CHANNEL_WINDOW_ADJUST;
                            win[1..5].copy_from_slice(&peer_ch.to_be_bytes());
                            win[5..9].copy_from_slice(&adj.to_be_bytes());
                            self.send_packet(&win);
                        }
                    }
                }
                continue;
            }
            if self.events.len() >= MAX_SSH_EVENTS {
                self.disconnect(2, "event queue limit exceeded");
                break;
            }
            // Control/handshake packets: copy small payload into reusable scratch buffer.
            let mut pkt_buf = core::mem::take(&mut self.rx_pkt_scratch);
            pkt_buf.clear();
            pkt_buf.extend_from_slice(&self.rx_buf[abs_start..abs_end]);
            self.handle_packet(&pkt_buf);
            self.rx_pkt_scratch = pkt_buf;
        }
        self.compact_rx();
    }

    /// Send application output (`stdout`/`stderr`) on the active SSH session channel,
    /// respecting the peer's advertised SSH channel flow-control window.
    pub fn send_channel_data(&mut self, data: &[u8]) {
        if self.peer_channel_id.is_none() || data.is_empty() {
            return;
        }
        // Fast path: when queue is empty and peer window covers data, seal directly from `data`
        // without staging through `tx_channel_queue`.
        if self.kex.ready() && self.tx_channel_queue.is_empty() && self.peer_window > 0 {
            let Some(peer_ch) = self.peer_channel_id else {
                return;
            };
            let pkt_cap = self.peer_max_pkt.clamp(1024, MAX_CHANNEL_PACKET) as usize;
            let max_chunk = pkt_cap.saturating_sub(64).max(512);
            let mut off = 0usize;
            while off < data.len() && self.peer_window > 0 {
                let chunk = (data.len() - off)
                    .min(max_chunk)
                    .min(self.peer_window as usize);
                let mut hdr = [0u8; 9];
                hdr[0] = SSH_MSG_CHANNEL_DATA;
                hdr[1..5].copy_from_slice(&peer_ch.to_be_bytes());
                hdr[5..9].copy_from_slice(&(chunk as u32).to_be_bytes());
                self.peer_window = self.peer_window.saturating_sub(chunk as u32);
                self.send_packet_parts(&[&hdr, &data[off..off + chunk]]);
                self.kex.channel_progress();
                off += chunk;
            }
            if off < data.len() {
                self.tx_channel_queue.extend(&data[off..]);
            }
            return;
        }
        self.tx_channel_queue.extend(data);
        self.flush_channel_tx();
    }

    fn flush_channel_tx(&mut self) {
        if !self.kex.ready() {
            return;
        }
        let Some(peer_ch) = self.peer_channel_id else {
            return;
        };
        let pkt_cap = self.peer_max_pkt.clamp(1024, MAX_CHANNEL_PACKET) as usize;
        let max_chunk = pkt_cap.saturating_sub(64).max(512);
        while !self.tx_channel_queue.is_empty() && self.peer_window > 0 {
            let chunk = self
                .tx_channel_queue
                .len()
                .min(max_chunk)
                .min(self.peer_window as usize);
            let mut hdr = [0u8; 9];
            hdr[0] = SSH_MSG_CHANNEL_DATA;
            hdr[1..5].copy_from_slice(&peer_ch.to_be_bytes());
            hdr[5..9].copy_from_slice(&(chunk as u32).to_be_bytes());
            let (s1, s2) = self.tx_channel_queue.as_slices();
            let n1 = chunk.min(s1.len());
            let n2 = chunk - n1;
            let before = self.tx_buf.len();
            let seq = self.tx_seq;
            self.tx_seq = self.tx_seq.wrapping_add(1);
            self.peer_window = self.peer_window.saturating_sub(chunk as u32);
            if let Some(ref cipher) = self.tx_cipher {
                if n2 == 0 {
                    cipher.seal_packet_parts_into(seq, &[&hdr, &s1[..n1]], &mut self.tx_buf, &mut self.pad_rng);
                } else {
                    cipher.seal_packet_parts_into(
                        seq,
                        &[&hdr, &s1[..n1], &s2[..n2]],
                        &mut self.tx_buf,
                        &mut self.pad_rng,
                    );
                }
            } else {
                let mut plain = Vec::with_capacity(9 + chunk);
                plain.extend_from_slice(&hdr);
                plain.extend_from_slice(&s1[..n1]);
                if n2 > 0 {
                    plain.extend_from_slice(&s2[..n2]);
                }
                self.tx_seq = self.tx_seq.wrapping_sub(1);
                self.send_packet(&plain);
            }
            self.kex.account(self.tx_buf.len() - before);
            self.kex.channel_progress();
            self.tx_channel_queue.drain(..chunk);
        }
        if self.tx_channel_queue.is_empty() {
            if let Some(code) = self.pending_exit_code.take() {
                self.emit_exit_and_close(code);
            }
        }
    }

    /// Send `"exit-status"`, `SSH_MSG_CHANNEL_EOF`, and `SSH_MSG_CHANNEL_CLOSE` once all
    /// queued channel data has been sent within the peer's flow-control window.
    pub fn send_exit_and_close(&mut self, exit_code: u32) {
        self.flush_channel_tx();
        if !self.kex.ready() || !self.tx_channel_queue.is_empty() {
            self.pending_exit_code = Some(exit_code);
            return;
        }
        self.emit_exit_and_close(exit_code);
    }

    fn emit_exit_and_close(&mut self, exit_code: u32) {
        let Some(peer_ch) = self.peer_channel_id.take() else {
            return;
        };
        let mut exit_req = Vec::with_capacity(32);
        exit_req.push(SSH_MSG_CHANNEL_REQUEST);
        put_u32(&mut exit_req, peer_ch);
        put_str(&mut exit_req, b"exit-status");
        exit_req.push(0); // want_reply = false
        put_u32(&mut exit_req, exit_code);
        self.send_packet(&exit_req);

        let mut eof = Vec::with_capacity(5);
        eof.push(SSH_MSG_CHANNEL_EOF);
        put_u32(&mut eof, peer_ch);
        self.send_packet(&eof);

        let mut close = Vec::with_capacity(5);
        close.push(SSH_MSG_CHANNEL_CLOSE);
        put_u32(&mut close, peer_ch);
        self.send_packet(&close);
    }

    /// Send an explicit `SSH_MSG_DISCONNECT` and mark the session closed.
    pub fn send_disconnect(&mut self, reason: u32, desc: &str) {
        self.disconnect(reason, desc);
    }

    fn disconnect(&mut self, reason: u32, desc: &str) {
        let mut p = Vec::with_capacity(16 + desc.len());
        p.push(SSH_MSG_DISCONNECT);
        put_u32(&mut p, reason);
        put_str(&mut p, desc.as_bytes());
        put_str(&mut p, b"");
        self.send_packet(&p);
        self.phase = Phase::Closed;
        self.events.push(SshEvent::Disconnected);
    }

    fn send_packet_parts(&mut self, parts: &[&[u8]]) {
        let before = self.tx_buf.len();
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        if let Some(ref cipher) = self.tx_cipher {
            cipher.seal_packet_parts_into(seq, parts, &mut self.tx_buf, &mut self.pad_rng);
        } else {
            let payload_len: usize = parts.iter().map(|s| s.len()).sum();
            let mut pad_len = 8 - ((4 + 1 + payload_len) % 8);
            if pad_len < 4 {
                pad_len += 8;
            }
            let pkt_len = (1 + payload_len + pad_len) as u32;
            self.tx_buf.extend_from_slice(&pkt_len.to_be_bytes());
            self.tx_buf.push(pad_len as u8);
            for p in parts {
                self.tx_buf.extend_from_slice(p);
            }
            let start = self.tx_buf.len();
            self.tx_buf.resize(start + pad_len, 0);
            fill_random(&mut self.tx_buf[start..]);
        }
        self.kex.account(self.tx_buf.len() - before);
    }

    fn send_packet(&mut self, payload: &[u8]) {
        if !self.kex.ready() && payload[0] >= SSH_MSG_USERAUTH_REQUEST {
            if !self.kex.defer(payload) {
                self.disconnect(2, "SSH key exchange reply queue full");
            }
            return;
        }
        self.send_packet_parts(&[payload]);
    }

    fn try_pop_packet_in_place(&mut self) -> Option<(usize, usize)> {
        let off = self.rx_off;
        let avail = self.rx_buf.len().saturating_sub(off);
        if avail < 4 {
            return None;
        }
        let seq = self.rx_seq;
        if let Some(ref cipher) = self.rx_cipher {
            let enc_len: [u8; 4] = self.rx_buf[off..off + 4].try_into().ok()?;
            let pkt_len = cipher.decrypt_len(seq, enc_len) as usize;
            if !(5..=MAX_PACKET_LEN).contains(&pkt_len) {
                self.disconnect(2, "bad encrypted packet length");
                return None;
            }
            let total = 4 + pkt_len + 16;
            if avail < total {
                return None;
            }
            self.kex.account(total);
            let opened = cipher.open_packet_in_place(seq, &mut self.rx_buf[off..off + total]);
            self.rx_off = off + total;
            self.rx_seq = self.rx_seq.wrapping_add(1);
            match opened {
                Some((s, e)) => Some((off + s, off + e)),
                None => {
                    self.disconnect(2, "MAC verification failed");
                    None
                }
            }
        } else {
            let pkt_len = u32::from_be_bytes(self.rx_buf[off..off + 4].try_into().ok()?) as usize;
            if !(5..=MAX_PACKET_LEN).contains(&pkt_len) {
                self.disconnect(2, "bad plaintext packet length");
                return None;
            }
            let total = 4 + pkt_len;
            if avail < total {
                return None;
            }
            let pad_len = self.rx_buf[off + 4] as usize;
            if pad_len < 4 || 1 + pad_len > pkt_len {
                self.disconnect(2, "bad padding length");
                return None;
            }
            self.rx_off = off + total;
            self.rx_seq = self.rx_seq.wrapping_add(1);
            Some((off + 5, off + 4 + pkt_len - pad_len))
        }
    }

    fn handle_packet(&mut self, payload: &[u8]) {
        let Some(&msg_type) = payload.first() else {
            return;
        };
        match msg_type {
            SSH_MSG_IGNORE | SSH_MSG_DEBUG | SSH_MSG_EXT_INFO | SSH_MSG_UNIMPLEMENTED => {}
            SSH_MSG_DISCONNECT => {
                self.phase = Phase::Closed;
                self.events.push(SshEvent::Disconnected);
            }
            SSH_MSG_KEXINIT => {
                match self.kex.receive_init(Role::Server, payload) {
                    Ok(true) => self.send_kexinit(),
                    Ok(false) => {}
                    Err(msg) => return self.disconnect(3, msg),
                }
                self.client_kexinit = payload.to_vec();
            }
            SSH_MSG_KEX_ECDH_INIT => self.handle_kex_ecdh_init(&payload[1..]),
            SSH_MSG_NEWKEYS => {
                let Some(c2s) = self.pending_c2s.take().filter(|_| payload.len() == 1) else {
                    return self.disconnect(2, "unexpected SSH NEWKEYS");
                };
                self.rx_cipher = Some(c2s);
                for reply in self.kex.received_newkeys() {
                    self.send_packet(&reply);
                }
                self.flush_channel_tx();
            }
            SSH_MSG_SERVICE_REQUEST => {
                let mut r = WireReader::new(&payload[1..]);
                if let Some(svc) = r.read_str() {
                    if svc == "ssh-userauth" {
                        let mut rep = Vec::with_capacity(24);
                        rep.push(SSH_MSG_SERVICE_ACCEPT);
                        put_str(&mut rep, b"ssh-userauth");
                        self.send_packet(&rep);
                    } else {
                        self.disconnect(7, "unsupported service");
                    }
                }
            }
            SSH_MSG_USERAUTH_REQUEST => self.handle_userauth(&payload[1..]),
            SSH_MSG_GLOBAL_REQUEST => {
                let mut r = WireReader::new(&payload[1..]);
                let _ = r.read_str();
                if r.read_u8() == Some(1) {
                    self.send_packet(&[SSH_MSG_REQUEST_FAILURE]);
                }
            }
            SSH_MSG_CHANNEL_OPEN => self.handle_channel_open(&payload[1..]),
            SSH_MSG_CHANNEL_WINDOW_ADJUST => {
                if !self.authed {
                    self.disconnect(2, "channel window adjust before auth");
                    return;
                }
                if self.peer_channel_id.is_none() {
                    return;
                }
                let mut r = WireReader::new(&payload[1..]);
                if let (Some(_ch), Some(add)) = (r.read_u32(), r.read_u32()) {
                    self.peer_window = self.peer_window.saturating_add(add);
                    self.flush_channel_tx();
                }
            }
            SSH_MSG_CHANNEL_REQUEST => self.handle_channel_request(&payload[1..]),
            SSH_MSG_CHANNEL_DATA => {
                if !self.authed {
                    self.disconnect(2, "channel data before auth");
                    return;
                }
                if self.peer_channel_id.is_none() {
                    return;
                }
                let mut r = WireReader::new(&payload[1..]);
                if let (Some(ch), Some(data)) = (r.read_u32(), r.read_bytes()) {
                    let len = data.len() as u32;
                    self.events.push(SshEvent::ChannelData {
                        channel_id: ch,
                        data: data.to_vec(),
                    });
                    self.local_win_consumed = self.local_win_consumed.saturating_add(len);
                    if self.local_win_consumed >= WINDOW_ADJUST_THRESHOLD {
                        if let Some(peer_ch) = self.peer_channel_id {
                            let adj = self.local_win_consumed;
                            self.local_win_consumed = 0;
                            let mut win = Vec::with_capacity(9);
                            win.push(SSH_MSG_CHANNEL_WINDOW_ADJUST);
                            put_u32(&mut win, peer_ch);
                            put_u32(&mut win, adj);
                            self.send_packet(&win);
                        }
                    }
                }
            }
            SSH_MSG_CHANNEL_EOF => {
                if !self.authed {
                    self.disconnect(2, "channel eof before auth");
                    return;
                }
                if self.peer_channel_id.is_none() {
                    return;
                }
                let mut r = WireReader::new(&payload[1..]);
                if let Some(ch) = r.read_u32() {
                    self.events.push(SshEvent::ChannelEof { channel_id: ch });
                }
            }
            SSH_MSG_CHANNEL_CLOSE => {
                if !self.authed {
                    self.disconnect(2, "channel close before auth");
                    return;
                }
                if self.peer_channel_id.is_none() {
                    return;
                }
                let mut r = WireReader::new(&payload[1..]);
                if let Some(ch) = r.read_u32() {
                    self.events.push(SshEvent::ChannelClose { channel_id: ch });
                    if let Some(peer_ch) = self.peer_channel_id.take() {
                        let mut rep = Vec::with_capacity(5);
                        rep.push(SSH_MSG_CHANNEL_CLOSE);
                        put_u32(&mut rep, peer_ch);
                        self.send_packet(&rep);
                    }
                }
            }
            _ => {
                let mut rep = Vec::with_capacity(5);
                rep.push(SSH_MSG_UNIMPLEMENTED);
                put_u32(&mut rep, self.rx_seq.wrapping_sub(1));
                self.send_packet(&rep);
            }
        }
    }

    fn handle_kex_ecdh_init(&mut self, body: &[u8]) {
        let mut r = WireReader::new(body);
        let Some(q_c) = r.read_bytes() else {
            self.disconnect(2, "bad KEX_ECDH_INIT");
            return;
        };
        let Ok(client_pub) = PublicKey::from_sec1_bytes(q_c) else {
            self.disconnect(3, "invalid P-256 client key");
            return;
        };

        // Generate ephemeral P-256 server keypair using CSPRNG.
        let mut eph_seed = [0u8; 32];
        let server_eph = loop {
            fill_random(&mut eph_seed);
            if let Ok(sk) = SecretKey::from_bytes((&eph_seed).into()) {
                break sk;
            }
        };
        let q_s = server_eph.public_key().to_sec1_point(false).as_bytes().to_vec();
        let shared = diffie_hellman(server_eph.to_nonzero_scalar(), client_pub.as_affine());
        let mut k_mpint = Vec::with_capacity(40);
        put_mpint(&mut k_mpint, shared.raw_secret_bytes().as_slice());

        let k_s = encode_host_key_blob(&self.cfg.host_key);

        // Exchange hash H = SHA-256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K).
        let mut hash_in = Vec::with_capacity(1024);
        put_str(&mut hash_in, self.client_banner.as_bytes());
        put_str(&mut hash_in, SERVER_BANNER.as_bytes());
        put_str(&mut hash_in, &self.client_kexinit);
        put_str(&mut hash_in, &self.server_kexinit);
        put_str(&mut hash_in, &k_s);
        put_str(&mut hash_in, q_c);
        put_str(&mut hash_in, &q_s);
        hash_in.extend_from_slice(&k_mpint);
        let h_bytes: [u8; 32] = Sha256::digest(&hash_in).into();
        let sid = *self.session_id.get_or_insert(h_bytes);

        let Ok((r_be, s_be)) = self.cfg.host_key.sign_sha256_rs(&h_bytes) else {
            self.disconnect(3, "host key sign failed");
            return;
        };
        let mut rs_blob = Vec::with_capacity(80);
        put_mpint(&mut rs_blob, &r_be);
        put_mpint(&mut rs_blob, &s_be);
        let mut sig_blob = Vec::with_capacity(128);
        put_str(&mut sig_blob, b"ecdsa-sha2-nistp256");
        put_str(&mut sig_blob, &rs_blob);

        let mut reply = Vec::with_capacity(k_s.len() + q_s.len() + sig_blob.len() + 16);
        reply.push(SSH_MSG_KEX_ECDH_REPLY);
        put_str(&mut reply, &k_s);
        put_str(&mut reply, &q_s);
        put_str(&mut reply, &sig_blob);
        self.send_packet(&reply);
        self.send_packet(&[SSH_MSG_NEWKEYS]);

        let c2s_raw = derive_ssh_key(&k_mpint, &h_bytes, b'C', &sid, 64);
        let s2c_raw = derive_ssh_key(&k_mpint, &h_bytes, b'D', &sid, 64);
        let c2s_arr: [u8; 64] = c2s_raw.try_into().unwrap();
        let s2c_arr: [u8; 64] = s2c_raw.try_into().unwrap();
        self.pending_c2s = Some(OpenSshChaChaPoly::from_64(&c2s_arr));
        self.tx_cipher = Some(OpenSshChaChaPoly::from_64(&s2c_arr));
        self.kex.sent_newkeys();
    }

    fn handle_userauth(&mut self, body: &[u8]) {
        // RFC 4252: reject plaintext authentication before encrypted key exchange completes.
        if self.rx_cipher.is_none() || self.session_id.is_none() {
            self.disconnect(2, "userauth requires completed KEX and NEWKEYS");
            return;
        }
        if self.authed {
            return;
        }
        let mut r = WireReader::new(body);
        let (Some(user), Some(service), Some(method)) = (r.read_str(), r.read_str(), r.read_str())
        else {
            self.reject_auth("", "other");
            return;
        };
        if service != "ssh-connection" {
            self.reject_auth(user, method);
            return;
        }
        let multi_user = !self.cfg.users.is_empty() || self.cfg.password_verifier.is_some();
        if !multi_user && user != self.cfg.allowed_user {
            self.reject_auth(user, method);
            return;
        }
        match method {
            "password" => {
                let _change = r.read_u8();
                let Some(pw) = r.read_bytes() else {
                    self.reject_auth(user, method);
                    return;
                };
                let ok = if let Some(verifier) = self.cfg.password_verifier {
                    core::str::from_utf8(pw).is_ok_and(|pw_s| verifier(user, pw_s))
                } else {
                    let expected = self.cfg.password.as_bytes();
                    user == self.cfg.allowed_user
                        && pw.len() == expected.len()
                        && bool::from(pw.ct_eq(expected))
                };
                if ok {
                    self.accept_auth(user, method);
                } else {
                    self.reject_auth(user, method);
                }
            }
            "publickey" => {
                let Some(flag) = r.read_u8() else {
                    self.reject_auth(user, method);
                    return;
                };
                let has_sig = flag != 0;
                // A client may offer several agent keys before presenting
                // credentials. Keep declined offers separate from logins.
                let method = if has_sig { method } else { "key-offer" };
                let (Some(alg), Some(pk_blob)) = (r.read_str(), r.read_bytes()) else {
                    self.reject_auth(user, method);
                    return;
                };
                if alg != "ecdsa-sha2-nistp256" {
                    self.reject_auth(user, method);
                    return;
                }
                let mut pr = WireReader::new(pk_blob);
                let (Some(kalg), Some(curve), Some(q_bytes)) =
                    (pr.read_str(), pr.read_str(), pr.read_bytes())
                else {
                    self.reject_auth(user, method);
                    return;
                };
                if kalg != "ecdsa-sha2-nistp256"
                    || curve != "nistp256"
                    || !self.cfg.key_authorized_for(user, q_bytes)
                {
                    self.reject_auth(user, method);
                    return;
                }
                if !has_sig {
                    let mut pk_ok = Vec::with_capacity(64 + pk_blob.len());
                    pk_ok.push(SSH_MSG_USERAUTH_PK_OK);
                    put_str(&mut pk_ok, alg.as_bytes());
                    put_str(&mut pk_ok, pk_blob);
                    self.send_packet(&pk_ok);
                    return;
                }
                let Some(sig_outer) = r.read_bytes() else {
                    self.reject_auth(user, method);
                    return;
                };
                let Some(sid) = self.session_id else {
                    self.reject_auth(user, method);
                    return;
                };
                let mut sr = WireReader::new(sig_outer);
                let (Some(salg), Some(rs_bytes)) = (sr.read_str(), sr.read_bytes()) else {
                    self.reject_auth(user, method);
                    return;
                };
                if salg != "ecdsa-sha2-nistp256" {
                    self.reject_auth(user, method);
                    return;
                }
                let mut rsr = WireReader::new(rs_bytes);
                let (Some(r_mp), Some(s_mp)) = (rsr.read_bytes(), rsr.read_bytes()) else {
                    self.reject_auth(user, method);
                    return;
                };
                let (Some(r_be), Some(s_be)) = (mpint_to_fixed32(r_mp), mpint_to_fixed32(s_mp))
                else {
                    self.reject_auth(user, method);
                    return;
                };
                // Signed payload per RFC 4252 §7: string(session_id) || byte(50) || user || svc || "publickey" || true || alg || pk_blob
                let mut signed = Vec::with_capacity(256 + pk_blob.len());
                put_str(&mut signed, &sid);
                signed.push(SSH_MSG_USERAUTH_REQUEST);
                put_str(&mut signed, user.as_bytes());
                put_str(&mut signed, service.as_bytes());
                put_str(&mut signed, b"publickey");
                signed.push(1);
                put_str(&mut signed, alg.as_bytes());
                put_str(&mut signed, pk_blob);
                if verify_ecdsa_p256_sha256_rs(q_bytes, &signed, &r_be, &s_be) {
                    self.accept_auth(user, method);
                } else {
                    self.reject_auth(user, method);
                }
            }
            _ => self.reject_auth(user, method),
        }
    }

    fn auth_result(&mut self, user: &str, method: &str, success: bool) {
        let method = match method {
            "publickey" => "publickey",
            "key-offer" => "key-offer",
            "password" => "password",
            _ => "other",
        };
        let username = if user.len() <= 32 && !user.contains('\0') { String::from(user) } else { String::new() };
        self.events.push(SshEvent::AuthResult { username, method, success });
    }

    fn reject_auth(&mut self, user: &str, method: &str) {
        // OpenSSH initially asks which methods are available, with no credentials.
        if method != "none" {
            self.auth_result(user, method, false);
        }
        self.send_auth_failure();
    }

    fn accept_auth(&mut self, user: &str, method: &str) {
        self.auth_result(user, method, true);
        self.authed = true;
        self.phase = Phase::Authenticated;
        self.send_packet(&[SSH_MSG_USERAUTH_SUCCESS]);
        self.events.push(SshEvent::Authenticated {
            username: String::from(user),
        });
    }

    fn send_auth_failure(&mut self) {
        self.auth_failures = self.auth_failures.saturating_add(1);
        if self.auth_failures >= MAX_AUTH_ATTEMPTS {
            self.disconnect(14, "too many authentication failures");
            return;
        }
        let mut rep = Vec::with_capacity(32);
        rep.push(SSH_MSG_USERAUTH_FAILURE);
        let methods: &[u8] = if self.cfg.has_any_authorized_keys() {
            b"publickey,password"
        } else {
            b"password"
        };
        put_str(&mut rep, methods);
        rep.push(0); // partial_success = false
        self.send_packet(&rep);
    }

    fn handle_channel_open(&mut self, body: &[u8]) {
        if !self.authed {
            self.disconnect(2, "channel open before auth");
            return;
        }
        let mut r = WireReader::new(body);
        let (Some(kind), Some(sender_ch), Some(init_win), Some(max_pkt)) =
            (r.read_str(), r.read_u32(), r.read_u32(), r.read_u32())
        else {
            return;
        };
        if kind != "session" || self.peer_channel_id.is_some() {
            let mut fail = Vec::with_capacity(32);
            fail.push(SSH_MSG_CHANNEL_OPEN_FAILURE);
            put_u32(&mut fail, sender_ch);
            put_u32(&mut fail, 3); // SSH_OPEN_UNKNOWN_CHANNEL_TYPE
            put_str(&mut fail, b"only single session channel supported");
            put_str(&mut fail, b"");
            self.send_packet(&fail);
            return;
        }
        self.peer_channel_id = Some(sender_ch);
        self.local_win_consumed = 0;
        self.peer_window = init_win;
        self.peer_max_pkt = max_pkt.clamp(1024, MAX_CHANNEL_PACKET);
        self.tx_channel_queue.clear();
        self.pending_exit_code = None;
        let mut ok = Vec::with_capacity(17);
        ok.push(SSH_MSG_CHANNEL_OPEN_CONFIRMATION);
        put_u32(&mut ok, sender_ch);
        put_u32(&mut ok, 0); // local channel id = 0
        put_u32(&mut ok, DEFAULT_WINDOW);
        put_u32(&mut ok, MAX_CHANNEL_PACKET);
        self.send_packet(&ok);
    }

    fn handle_channel_request(&mut self, body: &[u8]) {
        if !self.authed {
            self.disconnect(2, "channel request before auth");
            return;
        }
        let mut r = WireReader::new(body);
        let (Some(ch), Some(req_type), Some(want_reply)) = (r.read_u32(), r.read_str(), r.read_u8())
        else {
            return;
        };
        let Some(peer_ch) = self.peer_channel_id else {
            return;
        };
        let ok = match req_type {
            "pty-req" => {
                let term = r.read_str().unwrap_or("xterm");
                let cols = r.read_u32().unwrap_or(80);
                let rows = r.read_u32().unwrap_or(24);
                self.events.push(SshEvent::PtyReq {
                    channel_id: ch,
                    term: String::from(term),
                    cols,
                    rows,
                });
                true
            }
            "window-change" => {
                let cols = r.read_u32().unwrap_or(80);
                let rows = r.read_u32().unwrap_or(24);
                self.events.push(SshEvent::WindowChange {
                    channel_id: ch,
                    cols,
                    rows,
                });
                true
            }
            "env" => true,
            "exec" => {
                if let Some(cmd) = r.read_str() {
                    self.events.push(SshEvent::Exec {
                        channel_id: ch,
                        command: String::from(cmd),
                    });
                    true
                } else {
                    false
                }
            }
            "shell" => {
                self.events.push(SshEvent::Shell { channel_id: ch });
                true
            }
            "signal" => {
                if let Some(sig) = r.read_str() {
                    self.events.push(SshEvent::Signal {
                        channel_id: ch,
                        signal_name: String::from(sig),
                    });
                    true
                } else {
                    false
                }
            }
            "subsystem" => {
                if let Some(name) = r.read_str() {
                    if name == "sftp" {
                        self.events.push(SshEvent::Subsystem {
                            channel_id: ch,
                            name: String::from(name),
                        });
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            _ => false,
        };
        if want_reply != 0 {
            let mut rep = Vec::with_capacity(5);
            rep.push(if ok {
                SSH_MSG_CHANNEL_SUCCESS
            } else {
                SSH_MSG_CHANNEL_FAILURE
            });
            put_u32(&mut rep, peer_ch);
            self.send_packet(&rep);
        }
    }
}
