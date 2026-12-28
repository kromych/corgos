//! `no_std + alloc` OpenSSH-compatible SSH-2 client state machine
//! (RFC 4251, RFC 4252, RFC 4253, RFC 4254, RFC 5656, `chacha20-poly1305@openssh.com`).
//!
//! Cryptographic suite:
//! - Key Exchange: `ecdh-sha2-nistp256`
//! - Server Host Keys: `ecdsa-sha2-nistp256`, `rsa-sha2-256`, `rsa-sha2-512`
//! - AEAD Cipher: `chacha20-poly1305@openssh.com`
//! - User Auth: `publickey` (ECDSA P-256, OpenSSH private key PEM) and `password`
//! - Channels: `session` (`pty-req` + `shell` for interactive terminals, or `exec` for remote commands)
//!
//! Opens one `session` channel per connection. Supports rekeying while the
//! channel is open. No agent forwarding or encrypted private-key passphrases.

#![forbid(unsafe_code)]

use crate::ssh::{
    kex::{Exchange, Role},
    derive_ssh_key, encode_host_key_blob, mpint_to_fixed32, put_mpint, put_str, put_u32,
    OpenSshChaChaPoly, WireReader, DEFAULT_WINDOW, MAX_CHANNEL_PACKET, MAX_PACKET_LEN,
    RX_COMPACT_THRESHOLD, SSH_MSG_CHANNEL_CLOSE, SSH_MSG_CHANNEL_DATA,
    SSH_MSG_CHANNEL_EXTENDED_DATA, SSH_MSG_CHANNEL_EOF, SSH_MSG_CHANNEL_FAILURE,
    SSH_MSG_CHANNEL_OPEN, SSH_MSG_CHANNEL_OPEN_CONFIRMATION, SSH_MSG_CHANNEL_OPEN_FAILURE,
    SSH_MSG_CHANNEL_REQUEST, SSH_MSG_CHANNEL_SUCCESS, SSH_MSG_CHANNEL_WINDOW_ADJUST,
    SSH_MSG_DEBUG, SSH_MSG_DISCONNECT, SSH_MSG_EXT_INFO, SSH_MSG_GLOBAL_REQUEST, SSH_MSG_IGNORE,
    SSH_MSG_KEXINIT, SSH_MSG_KEX_ECDH_INIT, SSH_MSG_KEX_ECDH_REPLY, SSH_MSG_NEWKEYS,
    SSH_MSG_REQUEST_FAILURE, SSH_MSG_SERVICE_ACCEPT, SSH_MSG_SERVICE_REQUEST,
    SSH_MSG_UNIMPLEMENTED, SSH_MSG_USERAUTH_FAILURE, SSH_MSG_USERAUTH_PK_OK,
    SSH_MSG_USERAUTH_REQUEST, SSH_MSG_USERAUTH_SUCCESS, WINDOW_ADJUST_THRESHOLD,
};
use crate::tls::{fill_random, verify_ecdsa_p256_sha256_rs, P256TlsSigningKey};
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::PublicKey as RsaPublicKey;
use sha2::{Digest, Sha256, Sha512};

pub const CLIENT_BANNER: &str = "SSH-2.0-CorgOS_1.0";

/// Client authentication strategy.
#[derive(Clone)]
pub enum SshClientAuth {
    Password(String),
    PublicKeyP256(P256TlsSigningKey),
    PublicKeyOrPassword(P256TlsSigningKey, String),
}

/// Configuration for [`SshClientSession`].
#[derive(Clone)]
pub struct SshClientConfig {
    pub username: String,
    pub auth: SshClientAuth,
    /// `Some(cmd)` runs remote `exec`; `None` allocates a PTY (when `request_pty`) and opens `shell`.
    pub command: Option<String>,
    pub request_pty: bool,
    pub term: String,
    pub cols: u32,
    pub rows: u32,
    /// Optional expected SHA-256 fingerprint of the server host-key blob.
    pub expected_host_sha256: Option<[u8; 32]>,
}

/// Events emitted by [`SshClientSession`] to `/bin/ssh` or host tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshClientEvent {
    HostKey { algorithm: String, sha256: [u8; 32] },
    SessionReady,
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    ExitStatus(u32),
    Eof,
    Closed,
    Error(String),
}

/// Parse an unencrypted OpenSSH private key (`-----BEGIN OPENSSH PRIVATE KEY-----`)
/// carrying an `ecdsa-sha2-nistp256` keypair into [`P256TlsSigningKey`].
pub fn parse_openssh_p256_private_key(pem: &str) -> Option<P256TlsSigningKey> {
    let mut b64 = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let t = line.trim();
        if t == "-----BEGIN OPENSSH PRIVATE KEY-----" {
            inside = true;
            continue;
        }
        if t == "-----END OPENSSH PRIVATE KEY-----" {
            break;
        }
        if inside {
            b64.push_str(t);
        }
    }
    if b64.is_empty() {
        return None;
    }
    let raw = crate::pki::decode_base64(&b64)?;
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    if !raw.starts_with(MAGIC) {
        return None;
    }
    let mut r = WireReader::new(&raw[MAGIC.len()..]);
    let cipher = r.read_str()?;
    let kdf = r.read_str()?;
    let _kdf_opts = r.read_bytes()?;
    let nkeys = r.read_u32()?;
    if cipher != "none" || kdf != "none" || nkeys == 0 {
        return None;
    }
    let _pub_blob = r.read_bytes()?;
    let priv_section = r.read_bytes()?;
    let mut pr = WireReader::new(priv_section);
    let check1 = pr.read_u32()?;
    let check2 = pr.read_u32()?;
    if check1 != check2 {
        return None;
    }
    let keytype = pr.read_str()?;
    if keytype != "ecdsa-sha2-nistp256" {
        return None;
    }
    let curve = pr.read_str()?;
    if curve != "nistp256" {
        return None;
    }
    let _q = pr.read_bytes()?;
    let priv_mp = pr.read_bytes()?;
    let scalar = mpint_to_fixed32(priv_mp)?;
    P256TlsSigningKey::from_raw_bytes(&scalar).ok()
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
}

fn push_der_pos_int(out: &mut Vec<u8>, be: &[u8]) {
    let mut i = 0usize;
    while i < be.len() && be[i] == 0 {
        i += 1;
    }
    let slice = &be[i..];
    out.push(0x02);
    if slice.is_empty() {
        out.push(1);
        out.push(0);
    } else if (slice[0] & 0x80) != 0 {
        push_der_len(out, slice.len() + 1);
        out.push(0);
        out.extend_from_slice(slice);
    } else {
        push_der_len(out, slice.len());
        out.extend_from_slice(slice);
    }
}

fn encode_rsa_pkcs1_der(n_be: &[u8], e_be: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(n_be.len() + e_be.len() + 16);
    push_der_pos_int(&mut body, n_be);
    push_der_pos_int(&mut body, e_be);
    let mut seq = Vec::with_capacity(body.len() + 8);
    seq.push(0x30);
    push_der_len(&mut seq, body.len());
    seq.extend_from_slice(&body);
    seq
}

fn verify_host_key_signature(k_s: &[u8], sig_outer: &[u8], hash: &[u8; 32]) -> Result<String, &'static str> {
    let mut kr = WireReader::new(k_s);
    let key_alg = kr.read_str().ok_or("malformed host key blob")?;
    let mut sr = WireReader::new(sig_outer);
    let sig_alg = sr.read_str().ok_or("malformed host signature blob")?;
    let sig_data = sr.read_bytes().ok_or("missing host signature bytes")?;

    match (key_alg, sig_alg) {
        ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256") => {
            let curve = kr.read_str().ok_or("missing ECDSA curve")?;
            let q_bytes = kr.read_bytes().ok_or("missing ECDSA point")?;
            if curve != "nistp256" {
                return Err("unsupported ECDSA curve");
            }
            let mut rsr = WireReader::new(sig_data);
            let r_mp = rsr.read_bytes().ok_or("missing ECDSA r")?;
            let s_mp = rsr.read_bytes().ok_or("missing ECDSA s")?;
            let r_be = mpint_to_fixed32(r_mp).ok_or("invalid ECDSA r")?;
            let s_be = mpint_to_fixed32(s_mp).ok_or("invalid ECDSA s")?;
            if verify_ecdsa_p256_sha256_rs(q_bytes, hash, &r_be, &s_be) {
                Ok(String::from("ecdsa-sha2-nistp256"))
            } else {
                Err("ECDSA P-256 host key signature invalid")
            }
        }
        ("ssh-rsa", "rsa-sha2-256" | "rsa-sha2-512") => {
            let e_bytes = kr.read_bytes().ok_or("missing RSA e")?;
            let n_bytes = kr.read_bytes().ok_or("missing RSA n")?;
            let der = encode_rsa_pkcs1_der(n_bytes, e_bytes);
            let pubkey =
                RsaPublicKey::from_pkcs1_der(&der).map_err(|_| "invalid RSA host public key")?;
            let ok = if sig_alg == "rsa-sha2-256" {
                pubkey.pkcs1v15_verify::<Sha256>(hash, sig_data).is_ok()
            } else {
                pubkey.pkcs1v15_verify::<Sha512>(hash, sig_data).is_ok()
            };
            if ok {
                Ok(String::from(sig_alg))
            } else {
                Err("RSA host key signature invalid")
            }
        }
        _ => Err("unsupported host key / signature algorithm"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientPhase {
    AwaitBanner,
    InitialKex,
    AwaitServiceAccept,
    AwaitUserAuth,
    AwaitChannelOpen,
    Active,
    Closed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthStep {
    None,
    PubKeyProbe,
    PubKeySign,
    Password,
}

/// Sans-I/O SSH-2 client state machine (`no_std`, `#![forbid(unsafe_code)]`).
pub struct SshClientSession {
    cfg: SshClientConfig,
    phase: ClientPhase,
    kex: Exchange,
    auth_step: AuthStep,
    rx_buf: Vec<u8>,
    rx_off: usize,
    tx_buf: Vec<u8>,
    events: Vec<SshClientEvent>,
    server_banner: String,
    client_kexinit: Vec<u8>,
    server_kexinit: Vec<u8>,
    eph_secret: Option<SecretKey>,
    eph_pub_sec1: Vec<u8>,
    session_id: Option<[u8; 32]>,
    pending_s2c: Option<OpenSshChaChaPoly>,
    rx_cipher: Option<OpenSshChaChaPoly>,
    tx_cipher: Option<OpenSshChaChaPoly>,
    rx_seq: u32,
    tx_seq: u32,
    peer_channel_id: Option<u32>,
    local_win_consumed: u32,
    peer_window: u32,
    peer_max_pkt: u32,
    tx_channel_queue: VecDeque<u8>,
    eof_pending: bool,
    eof_sent: bool,
    rx_pkt_scratch: Vec<u8>,
    pad_rng: u64,
}

impl SshClientSession {
    /// Start a new SSH-2 client session; queues the client banner immediately.
    pub fn new(cfg: SshClientConfig) -> Self {
        let mut seed = [0u8; 8];
        fill_random(&mut seed);
        let pad_rng = u64::from_le_bytes(seed) | 1;
        let mut s = Self {
            cfg,
            phase: ClientPhase::AwaitBanner,
            kex: Exchange::default(),
            auth_step: AuthStep::None,
            rx_buf: Vec::with_capacity(65536),
            rx_off: 0,
            tx_buf: Vec::with_capacity(65536),
            events: Vec::new(),
            server_banner: String::new(),
            client_kexinit: Vec::new(),
            server_kexinit: Vec::new(),
            eph_secret: None,
            eph_pub_sec1: Vec::new(),
            session_id: None,
            pending_s2c: None,
            rx_cipher: None,
            tx_cipher: None,
            rx_seq: 0,
            tx_seq: 0,
            peer_channel_id: None,
            local_win_consumed: 0,
            peer_window: 0,
            peer_max_pkt: MAX_CHANNEL_PACKET,
            tx_channel_queue: VecDeque::with_capacity(65536),
            eof_pending: false,
            eof_sent: false,
            rx_pkt_scratch: Vec::with_capacity(36864),
            pad_rng,
        };
        s.tx_buf.extend_from_slice(CLIENT_BANNER.as_bytes());
        s.tx_buf.extend_from_slice(b"\r\n");
        s
    }

    pub fn is_closed(&self) -> bool {
        self.phase == ClientPhase::Closed
    }

    pub fn is_session_active(&self) -> bool {
        self.phase == ClientPhase::Active && self.peer_channel_id.is_some()
    }

    /// Drive the SSH rekey timer with monotonic nanoseconds before polling I/O.
    pub fn poll_rekey(&mut self, now: u64) -> Result<(), &'static str> {
        if self.kex.poll(now, self.is_session_active())? {
            self.send_kexinit();
        }
        Ok(())
    }

    fn send_kexinit(&mut self) {
        let init = Role::Client.proposal();
        self.send_packet(&init);
        self.client_kexinit = init;
    }

    pub fn tx_pending(&self) -> &[u8] {
        &self.tx_buf
    }

    pub fn consume_tx(&mut self, n: usize) {
        if n >= self.tx_buf.len() {
            self.tx_buf.clear();
        } else if n > 0 {
            self.tx_buf.drain(..n);
        }
    }

    pub fn take_tx(&mut self) -> Vec<u8> {
        let out = core::mem::take(&mut self.tx_buf);
        self.tx_buf.reserve(65536);
        out
    }

    pub fn take_events(&mut self) -> Vec<SshClientEvent> {
        core::mem::take(&mut self.events)
    }

    /// Amount that can be packetized immediately without adding to the
    /// plaintext queue. Bulk transfers should also drain pending ciphertext.
    pub fn send_capacity(&self) -> usize {
        if !self.is_session_active() || !self.kex.ready() || self.eof_pending || self.eof_sent {
            return 0;
        }
        (self.peer_window as usize).saturating_sub(self.tx_channel_queue.len())
    }

    /// Queue stdin bytes to send over the active SSH session channel.
    pub fn send_channel_data(&mut self, data: &[u8]) {
        if self.peer_channel_id.is_none() || data.is_empty() || self.eof_pending || self.eof_sent {
            return;
        }
        self.tx_channel_queue.extend(data);
        self.flush_channel_tx();
    }

    /// Signal EOF on client stdin once queued channel data drains.
    pub fn send_eof(&mut self) {
        self.eof_pending = true;
        self.flush_channel_tx();
    }

    /// Notify remote PTY of a terminal resize (`window-change`).
    pub fn send_window_change(&mut self, cols: u32, rows: u32) {
        let Some(peer_ch) = self.peer_channel_id else {
            return;
        };
        let mut p = Vec::with_capacity(48);
        p.push(SSH_MSG_CHANNEL_REQUEST);
        put_u32(&mut p, peer_ch);
        put_str(&mut p, b"window-change");
        p.push(0); // want_reply = false
        put_u32(&mut p, cols);
        put_u32(&mut p, rows);
        put_u32(&mut p, 0);
        put_u32(&mut p, 0);
        self.send_packet(&p);
    }

    /// Close the channel and send an SSH disconnect message.
    pub fn close_session(&mut self) {
        if let Some(peer_ch) = self.peer_channel_id.take() {
            let mut close = Vec::with_capacity(5);
            close.push(SSH_MSG_CHANNEL_CLOSE);
            put_u32(&mut close, peer_ch);
            self.send_packet(&close);
        }
        self.disconnect(11, "closed by client");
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
                    cipher.seal_packet_parts_into(
                        seq,
                        &[&hdr, &s1[..n1]],
                        &mut self.tx_buf,
                        &mut self.pad_rng,
                    );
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
        if self.eof_pending && !self.eof_sent && self.tx_channel_queue.is_empty() {
            self.eof_sent = true;
            let mut eof = [0u8; 5];
            eof[0] = SSH_MSG_CHANNEL_EOF;
            eof[1..5].copy_from_slice(&peer_ch.to_be_bytes());
            self.send_packet(&eof);
        }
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

    /// Feed incoming TCP bytes from the SSH server.
    pub fn feed_rx(&mut self, data: &[u8]) {
        if self.phase == ClientPhase::Closed || data.is_empty() {
            return;
        }
        self.rx_buf.extend_from_slice(data);

        while self.phase == ClientPhase::AwaitBanner {
            let unread = &self.rx_buf[self.rx_off..];
            let Some(pos) = unread.iter().position(|&b| b == b'\n') else {
                if unread.len() > 512 {
                    self.fail("server banner too long");
                }
                return;
            };
            let mut line = unread[..pos].to_vec();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            self.rx_off += pos + 1;
            self.compact_rx();
            let Ok(text) = core::str::from_utf8(&line) else {
                self.fail("non-UTF8 server banner");
                return;
            };
            if text.starts_with("SSH-2.0-") {
                self.server_banner = String::from(text);
                self.phase = ClientPhase::InitialKex;
                self.send_kexinit();
            } else if text.starts_with("SSH-") {
                self.fail("server does not support SSH-2.0");
                return;
            }
            // RFC 4253 §4.2 allows arbitrary banner preamble lines before `SSH-2.0-...`.
        }

        while self.phase != ClientPhase::AwaitBanner && self.phase != ClientPhase::Closed {
            let Some((abs_start, abs_end)) = self.try_pop_packet_in_place() else {
                break;
            };
            if self.kex.skip_guess() {
                continue;
            }
            let mut pkt = core::mem::take(&mut self.rx_pkt_scratch);
            pkt.clear();
            pkt.extend_from_slice(&self.rx_buf[abs_start..abs_end]);
            self.handle_packet(&pkt);
            self.rx_pkt_scratch = pkt;
        }
        self.compact_rx();
    }

    fn handle_packet(&mut self, payload: &[u8]) {
        let Some(&msg_type) = payload.first() else {
            return self.fail("empty SSH message");
        };
        if !self.kex.permits(Role::Client, msg_type, self.rx_cipher.is_some()) {
            self.fail("unexpected SSH packet during key exchange");
            return;
        }
        match msg_type {
            SSH_MSG_IGNORE | SSH_MSG_DEBUG | SSH_MSG_EXT_INFO | SSH_MSG_UNIMPLEMENTED => {}
            SSH_MSG_DISCONNECT => {
                let mut r = WireReader::new(&payload[1..]);
                let _reason = r.read_u32();
                let desc = r.read_str().unwrap_or("disconnected by server");
                if !desc.is_empty() && self.phase != ClientPhase::Active {
                    self.events.push(SshClientEvent::Error(String::from(desc)));
                }
                self.phase = ClientPhase::Closed;
                self.events.push(SshClientEvent::Closed);
            }
            SSH_MSG_GLOBAL_REQUEST => {
                let mut r = WireReader::new(&payload[1..]);
                let _ = r.read_str();
                if r.read_u8() == Some(1) {
                    self.send_packet(&[SSH_MSG_REQUEST_FAILURE]);
                }
            }
            SSH_MSG_KEXINIT => self.handle_kexinit(payload),
            SSH_MSG_KEX_ECDH_REPLY => self.handle_ecdh_reply(&payload[1..]),
            SSH_MSG_NEWKEYS if payload.len() == 1 => self.handle_newkeys(),
            SSH_MSG_NEWKEYS => self.fail("malformed SSH NEWKEYS"),
            SSH_MSG_SERVICE_ACCEPT => self.handle_service_accept(),
            SSH_MSG_USERAUTH_PK_OK => self.handle_pk_ok(),
            SSH_MSG_USERAUTH_FAILURE => self.handle_auth_failure(&payload[1..]),
            SSH_MSG_USERAUTH_SUCCESS => self.handle_auth_success(),
            SSH_MSG_CHANNEL_OPEN_CONFIRMATION => self.handle_channel_open_ok(&payload[1..]),
            SSH_MSG_CHANNEL_OPEN_FAILURE => {
                self.fail("server rejected session channel open");
            }
            SSH_MSG_CHANNEL_WINDOW_ADJUST => {
                let mut r = WireReader::new(&payload[1..]);
                if let (Some(_ch), Some(add)) = (r.read_u32(), r.read_u32()) {
                    self.peer_window = self.peer_window.saturating_add(add);
                    self.flush_channel_tx();
                }
            }
            SSH_MSG_CHANNEL_DATA => {
                let mut r = WireReader::new(&payload[1..]);
                if let (Some(_ch), Some(data)) = (r.read_u32(), r.read_bytes()) {
                    let len = data.len() as u32;
                    self.events.push(SshClientEvent::Stdout(data.to_vec()));
                    self.replenish_local_window(len);
                }
            }
            SSH_MSG_CHANNEL_EXTENDED_DATA => {
                let mut r = WireReader::new(&payload[1..]);
                if let (Some(_ch), Some(_dtype), Some(data)) =
                    (r.read_u32(), r.read_u32(), r.read_bytes())
                {
                    let len = data.len() as u32;
                    self.events.push(SshClientEvent::Stderr(data.to_vec()));
                    self.replenish_local_window(len);
                }
            }
            SSH_MSG_CHANNEL_REQUEST => self.handle_channel_request(&payload[1..]),
            SSH_MSG_CHANNEL_SUCCESS => {}
            SSH_MSG_CHANNEL_FAILURE => {
                if self.phase == ClientPhase::Active {
                    self.events
                        .push(SshClientEvent::Error(String::from("channel request rejected")));
                }
            }
            SSH_MSG_CHANNEL_EOF => {
                self.events.push(SshClientEvent::Eof);
            }
            SSH_MSG_CHANNEL_CLOSE => {
                if let Some(peer_ch) = self.peer_channel_id.take() {
                    let mut rep = [0u8; 5];
                    rep[0] = SSH_MSG_CHANNEL_CLOSE;
                    rep[1..5].copy_from_slice(&peer_ch.to_be_bytes());
                    self.send_packet(&rep);
                }
                self.phase = ClientPhase::Closed;
                self.events.push(SshClientEvent::Closed);
            }
            _ => {
                let mut rep = [0u8; 5];
                rep[0] = SSH_MSG_UNIMPLEMENTED;
                rep[1..5].copy_from_slice(&self.rx_seq.wrapping_sub(1).to_be_bytes());
                self.send_packet(&rep);
            }
        }
    }

    fn replenish_local_window(&mut self, consumed: u32) {
        if consumed > 0 {
            self.kex.channel_progress();
        }
        self.local_win_consumed = self.local_win_consumed.saturating_add(consumed);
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

    fn handle_kexinit(&mut self, payload: &[u8]) {
        match self.kex.receive_init(Role::Client, payload) {
            Ok(true) => self.send_kexinit(),
            Ok(false) => {}
            Err(msg) => return self.fail(msg),
        }
        self.server_kexinit = payload.to_vec();

        // Generate fresh ephemeral P-256 client keypair.
        let mut eph_seed = [0u8; 32];
        let sk = loop {
            fill_random(&mut eph_seed);
            if let Ok(k) = SecretKey::from_bytes((&eph_seed).into()) {
                break k;
            }
        };
        let q_c = sk.public_key().to_sec1_point(false).as_bytes().to_vec();
        self.eph_secret = Some(sk);
        self.eph_pub_sec1 = q_c.clone();

        let mut init = Vec::with_capacity(q_c.len() + 8);
        init.push(SSH_MSG_KEX_ECDH_INIT);
        put_str(&mut init, &q_c);
        self.send_packet(&init);
    }

    fn handle_ecdh_reply(&mut self, body: &[u8]) {
        let mut r = WireReader::new(body);
        let (Some(k_s), Some(q_s), Some(sig_blob)) = (r.read_bytes(), r.read_bytes(), r.read_bytes())
        else {
            self.fail("malformed KEX_ECDH_REPLY");
            return;
        };
        let Ok(srv_pub) = PublicKey::from_sec1_bytes(q_s) else {
            self.fail("invalid server P-256 ephemeral key");
            return;
        };
        let Some(sk) = self.eph_secret.take() else {
            self.fail("missing client ephemeral key");
            return;
        };
        let shared = diffie_hellman(sk.to_nonzero_scalar(), srv_pub.as_affine());
        let mut k_mpint = Vec::with_capacity(40);
        put_mpint(&mut k_mpint, shared.raw_secret_bytes().as_slice());

        // Exchange hash H = SHA-256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K).
        let mut hash_in = Vec::with_capacity(1024);
        put_str(&mut hash_in, CLIENT_BANNER.as_bytes());
        put_str(&mut hash_in, self.server_banner.as_bytes());
        put_str(&mut hash_in, &self.client_kexinit);
        put_str(&mut hash_in, &self.server_kexinit);
        put_str(&mut hash_in, k_s);
        put_str(&mut hash_in, &self.eph_pub_sec1);
        put_str(&mut hash_in, q_s);
        hash_in.extend_from_slice(&k_mpint);
        let h_bytes: [u8; 32] = Sha256::digest(&hash_in).into();

        let alg = match verify_host_key_signature(k_s, sig_blob, &h_bytes) {
            Ok(a) => a,
            Err(msg) => {
                self.fail(msg);
                return;
            }
        };
        if alg != self.kex.host_algorithm() {
            return self.fail("unexpected SSH host key algorithm");
        }
        let host_fp: [u8; 32] = Sha256::digest(k_s).into();
        // Even an interactive session without a configured pin must keep
        // the exact key that authenticated the first exchange.
        if *self.cfg.expected_host_sha256.get_or_insert(host_fp) != host_fp {
            return self.fail("server host key SHA-256 fingerprint mismatch");
        }
        if self.session_id.is_none() {
            self.events.push(SshClientEvent::HostKey {
                algorithm: alg,
                sha256: host_fp,
            });
        }

        let sid = *self.session_id.get_or_insert(h_bytes);
        self.send_packet(&[SSH_MSG_NEWKEYS]);

        let c2s_raw = derive_ssh_key(&k_mpint, &h_bytes, b'C', &sid, 64);
        let s2c_raw = derive_ssh_key(&k_mpint, &h_bytes, b'D', &sid, 64);
        let c2s_arr: [u8; 64] = c2s_raw.try_into().unwrap();
        let s2c_arr: [u8; 64] = s2c_raw.try_into().unwrap();
        self.tx_cipher = Some(OpenSshChaChaPoly::from_64(&c2s_arr));
        self.pending_s2c = Some(OpenSshChaChaPoly::from_64(&s2c_arr));
        self.kex.sent_newkeys();
    }

    fn handle_newkeys(&mut self) {
        let Some(s2c) = self.pending_s2c.take() else {
            return self.fail("SSH NEWKEYS without a pending cipher");
        };
        self.rx_cipher = Some(s2c);
        for reply in self.kex.received_newkeys() {
            self.send_packet(&reply);
        }
        if self.phase != ClientPhase::InitialKex {
            self.flush_channel_tx();
            return;
        }
        let mut req = Vec::with_capacity(24);
        req.push(SSH_MSG_SERVICE_REQUEST);
        put_str(&mut req, b"ssh-userauth");
        self.send_packet(&req);
        self.phase = ClientPhase::AwaitServiceAccept;
    }

    fn handle_service_accept(&mut self) {
        if self.phase != ClientPhase::AwaitServiceAccept {
            return;
        }
        self.phase = ClientPhase::AwaitUserAuth;
        match self.cfg.auth.clone() {
            SshClientAuth::PublicKeyP256(key) | SshClientAuth::PublicKeyOrPassword(key, _) => {
                self.auth_step = AuthStep::PubKeyProbe;
                self.send_pubkey_auth(&key, false);
            }
            SshClientAuth::Password(pw) => {
                self.auth_step = AuthStep::Password;
                self.send_password_auth(&pw);
            }
        }
    }

    fn send_pubkey_auth(&mut self, key: &P256TlsSigningKey, sign: bool) {
        let pk_blob = encode_host_key_blob(key);
        let mut req = Vec::with_capacity(256 + pk_blob.len());
        req.push(SSH_MSG_USERAUTH_REQUEST);
        put_str(&mut req, self.cfg.username.as_bytes());
        put_str(&mut req, b"ssh-connection");
        put_str(&mut req, b"publickey");
        req.push(u8::from(sign));
        put_str(&mut req, b"ecdsa-sha2-nistp256");
        put_str(&mut req, &pk_blob);
        if sign {
            let Some(sid) = self.session_id else {
                self.fail("missing session id for publickey sign");
                return;
            };
            let mut to_sign = Vec::with_capacity(4 + 32 + req.len());
            put_str(&mut to_sign, &sid);
            to_sign.extend_from_slice(&req);
            let Ok((r_be, s_be)) = key.sign_sha256_rs(&to_sign) else {
                self.fail("ECDSA P-256 publickey sign failed");
                return;
            };
            let mut rs_blob = Vec::with_capacity(80);
            put_mpint(&mut rs_blob, &r_be);
            put_mpint(&mut rs_blob, &s_be);
            let mut sig_outer = Vec::with_capacity(128);
            put_str(&mut sig_outer, b"ecdsa-sha2-nistp256");
            put_str(&mut sig_outer, &rs_blob);
            put_str(&mut req, &sig_outer);
        }
        self.send_packet(&req);
    }

    fn send_password_auth(&mut self, pw: &str) {
        let mut req = Vec::with_capacity(64 + self.cfg.username.len() + pw.len());
        req.push(SSH_MSG_USERAUTH_REQUEST);
        put_str(&mut req, self.cfg.username.as_bytes());
        put_str(&mut req, b"ssh-connection");
        put_str(&mut req, b"password");
        req.push(0); // FALSE
        put_str(&mut req, pw.as_bytes());
        self.send_packet(&req);
    }

    fn handle_pk_ok(&mut self) {
        if self.phase != ClientPhase::AwaitUserAuth || self.auth_step != AuthStep::PubKeyProbe {
            return;
        }
        let key = match self.cfg.auth.clone() {
            SshClientAuth::PublicKeyP256(k) | SshClientAuth::PublicKeyOrPassword(k, _) => k,
            SshClientAuth::Password(_) => return,
        };
        self.auth_step = AuthStep::PubKeySign;
        self.send_pubkey_auth(&key, true);
    }

    fn handle_auth_failure(&mut self, body: &[u8]) {
        let mut r = WireReader::new(body);
        let methods = r.read_str().unwrap_or("");
        if matches!(self.auth_step, AuthStep::PubKeyProbe | AuthStep::PubKeySign) {
            if let SshClientAuth::PublicKeyOrPassword(_, pw) = self.cfg.auth.clone() {
                if methods.split(',').any(|m| m == "password") {
                    self.auth_step = AuthStep::Password;
                    self.send_password_auth(&pw);
                    return;
                }
            }
        }
        self.fail(&format!("authentication failed (server accepts: {methods})"));
    }

    fn handle_auth_success(&mut self) {
        if self.phase != ClientPhase::AwaitUserAuth {
            return;
        }
        let mut open = Vec::with_capacity(32);
        open.push(SSH_MSG_CHANNEL_OPEN);
        put_str(&mut open, b"session");
        put_u32(&mut open, 0); // sender_channel = 0
        put_u32(&mut open, DEFAULT_WINDOW);
        put_u32(&mut open, MAX_CHANNEL_PACKET);
        self.send_packet(&open);
        self.phase = ClientPhase::AwaitChannelOpen;
    }

    fn handle_channel_open_ok(&mut self, body: &[u8]) {
        if self.phase != ClientPhase::AwaitChannelOpen {
            return;
        }
        let mut r = WireReader::new(body);
        let (Some(_recipient), Some(sender_ch), Some(init_win), Some(max_pkt)) =
            (r.read_u32(), r.read_u32(), r.read_u32(), r.read_u32())
        else {
            self.fail("malformed CHANNEL_OPEN_CONFIRMATION");
            return;
        };
        self.peer_channel_id = Some(sender_ch);
        self.local_win_consumed = 0;
        self.peer_window = init_win;
        self.peer_max_pkt = max_pkt.clamp(1024, MAX_CHANNEL_PACKET);
        self.phase = ClientPhase::Active;

        if self.cfg.request_pty && self.cfg.command.is_none() {
            let mut pty = Vec::with_capacity(64 + self.cfg.term.len());
            pty.push(SSH_MSG_CHANNEL_REQUEST);
            put_u32(&mut pty, sender_ch);
            put_str(&mut pty, b"pty-req");
            pty.push(0); // want_reply = false
            put_str(&mut pty, self.cfg.term.as_bytes());
            put_u32(&mut pty, self.cfg.cols);
            put_u32(&mut pty, self.cfg.rows);
            put_u32(&mut pty, 0);
            put_u32(&mut pty, 0);
            put_str(&mut pty, &[0u8]); // TTY_OP_END
            self.send_packet(&pty);
        }

        if let Some(cmd) = self.cfg.command.clone() {
            let mut req = Vec::with_capacity(32 + cmd.len());
            req.push(SSH_MSG_CHANNEL_REQUEST);
            put_u32(&mut req, sender_ch);
            put_str(&mut req, b"exec");
            req.push(1); // want_reply = true
            put_str(&mut req, cmd.as_bytes());
            self.send_packet(&req);
        } else {
            let mut req = Vec::with_capacity(32);
            req.push(SSH_MSG_CHANNEL_REQUEST);
            put_u32(&mut req, sender_ch);
            put_str(&mut req, b"shell");
            req.push(1); // want_reply = true
            self.send_packet(&req);
        }
        self.events.push(SshClientEvent::SessionReady);
    }

    fn handle_channel_request(&mut self, body: &[u8]) {
        let mut r = WireReader::new(body);
        let (Some(_ch), Some(kind), Some(want_reply)) = (r.read_u32(), r.read_str(), r.read_u8())
        else {
            return;
        };
        if kind == "exit-status" {
            if let Some(code) = r.read_u32() {
                self.events.push(SshClientEvent::ExitStatus(code));
            }
        }
        if want_reply != 0 {
            if let Some(peer_ch) = self.peer_channel_id {
                let mut rep = [0u8; 5];
                rep[0] = SSH_MSG_CHANNEL_SUCCESS;
                rep[1..5].copy_from_slice(&peer_ch.to_be_bytes());
                self.send_packet(&rep);
            }
        }
    }

    fn fail(&mut self, msg: &str) {
        self.events.push(SshClientEvent::Error(String::from(msg)));
        self.disconnect(2, msg);
    }

    fn disconnect(&mut self, reason: u32, desc: &str) {
        if self.phase != ClientPhase::Closed {
            let mut p = Vec::with_capacity(16 + desc.len());
            p.push(SSH_MSG_DISCONNECT);
            put_u32(&mut p, reason);
            put_str(&mut p, desc.as_bytes());
            put_str(&mut p, b"");
            self.send_packet(&p);
            self.phase = ClientPhase::Closed;
            self.events.push(SshClientEvent::Closed);
        }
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
                self.fail("SSH key exchange reply queue full");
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
                self.fail("bad encrypted packet length");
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
                    self.fail("MAC verification failed");
                    None
                }
            }
        } else {
            let pkt_len = u32::from_be_bytes(self.rx_buf[off..off + 4].try_into().ok()?) as usize;
            if !(5..=MAX_PACKET_LEN).contains(&pkt_len) {
                self.fail("bad plaintext packet length");
                return None;
            }
            let total = 4 + pkt_len;
            if avail < total {
                return None;
            }
            let pad_len = self.rx_buf[off + 4] as usize;
            if pad_len < 4 || 1 + pad_len > pkt_len {
                self.fail("bad padding length");
                return None;
            }
            self.rx_off = off + total;
            self.rx_seq = self.rx_seq.wrapping_add(1);
            Some((off + 5, off + 4 + pkt_len - pad_len))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::{SshEvent, SshServerConfig, SshServerSession};

    fn pump(cli: &mut SshClientSession, srv: &mut SshServerSession) -> (Vec<SshClientEvent>, Vec<SshEvent>) {
        let mut cevs = Vec::new();
        let mut sevs = Vec::new();
        for _ in 0..16 {
            let c2s = cli.take_tx();
            let s2c = srv.take_tx();
            if c2s.is_empty() && s2c.is_empty() {
                break;
            }
            if !c2s.is_empty() {
                srv.feed_rx(&c2s);
            }
            if !s2c.is_empty() {
                cli.feed_rx(&s2c);
            }
            cevs.extend(cli.take_events());
            sevs.extend(srv.take_events());
        }
        (cevs, sevs)
    }

    fn open_exec() -> (SshClientSession, SshServerSession) {
        let srv_cfg = SshServerConfig::default_dev([0x42; 32]);
        let mut srv = SshServerSession::new(srv_cfg);
        let cli_cfg = SshClientConfig {
            username: String::from("root"),
            auth: SshClientAuth::Password(String::from("corgos")),
            command: Some(String::from("uname -a")),
            request_pty: false,
            term: String::from("xterm-256color"),
            cols: 80,
            rows: 24,
            expected_host_sha256: None,
        };
        let mut cli = SshClientSession::new(cli_cfg);
        let (cevs, sevs) = pump(&mut cli, &mut srv);
        assert!(cli.is_session_active());
        assert!(cevs.iter().any(|e| matches!(e, SshClientEvent::HostKey { algorithm, .. } if algorithm == "ecdsa-sha2-nistp256")));
        assert!(sevs.iter().any(|e| matches!(e, SshEvent::Exec { command, .. } if command == "uname -a")));
        (cli, srv)
    }

    #[test]
    fn test_ssh_client_server_password_exec_roundtrip() {
        let (mut cli, mut srv) = open_exec();
        srv.send_channel_data(b"CorgOS SSH test\n");
        srv.send_exit_and_close(0);
        let (cevs2, _) = pump(&mut cli, &mut srv);
        let mut stdout = Vec::new();
        let mut exit_code = None;
        for ev in cevs2 {
            match ev {
                SshClientEvent::Stdout(b) => stdout.extend_from_slice(&b),
                SshClientEvent::ExitStatus(c) => exit_code = Some(c),
                _ => {}
            }
        }
        assert_eq!(stdout, b"CorgOS SSH test\n");
        assert_eq!(exit_code, Some(0));
    }

    #[test]
    fn rekey_both_directions_and_simultaneously_preserves_the_session() {
        let (mut cli, mut srv) = open_exec();
        let sid = cli.session_id.unwrap();
        let window = cli.send_capacity();
        for i in 0..21u64 {
            let now = i * 4_000_000_000_000;
            cli.poll_rekey(now).unwrap();
            srv.poll_rekey(now).unwrap();
            let prev_client = cli.client_kexinit.clone();
            let prev_server = cli.server_kexinit.clone();
            let seq = (cli.rx_seq, cli.tx_seq);
            if i % 3 != 1 {
                cli.poll_rekey(now + 3_600_000_000_000).unwrap();
                assert_eq!(cli.send_capacity(), 0);
            }
            if i % 3 != 0 {
                srv.poll_rekey(now + 3_600_000_000_000).unwrap();
                assert!(!srv.can_send_channel_data());
                assert_eq!(srv.rekey_input_reserve(), DEFAULT_WINDOW as usize);
            }
            cli.send_channel_data(b"input");
            srv.send_channel_data(b"output");
            let (ce, se) = pump(&mut cli, &mut srv);
            assert_eq!(ce, [SshClientEvent::Stdout(b"output".to_vec())]);
            assert_eq!(se, [SshEvent::ChannelData { channel_id: 0, data: b"input".to_vec() }]);
            assert_eq!(srv.rekey_input_reserve(), 0);
            assert_eq!(cli.session_id, Some(sid));
            assert_ne!(prev_client, cli.client_kexinit);
            assert_ne!(prev_server, cli.server_kexinit);
            // KEXINIT, ECDH, NEWKEYS, and one channel packet in each direction.
            assert_eq!((cli.rx_seq, cli.tx_seq), (seq.0 + 4, seq.1 + 4));
            assert_eq!(cli.send_capacity(), window - (i as usize + 1) * 5);
        }
    }

    #[test]
    fn rekey_drains_old_packets_before_queued_resize_data_and_eof() {
        let (mut cli, mut srv) = open_exec();
        // An entire old-key window update can arrive after our KEXINIT.
        let bytes = vec![0x5a; WINDOW_ADJUST_THRESHOLD as usize];
        srv.send_channel_data(&bytes);
        cli.kex.account(1 << 30);
        cli.poll_rekey(0).unwrap();
        let init = cli.take_tx();
        for chunk in srv.take_tx().chunks(137) {
            cli.feed_rx(chunk);
        }
        let received: Vec<u8> = cli.take_events().into_iter().flat_map(|ev| match ev {
            SshClientEvent::Stdout(data) => data,
            _ => panic!("unexpected event"),
        }).collect();
        assert_eq!(received, bytes);
        cli.send_window_change(132, 41);
        cli.send_channel_data(b"tail");
        cli.send_eof();
        assert!(cli.tx_pending().is_empty());
        srv.feed_rx(&init);
        let (ce, se) = pump(&mut cli, &mut srv);
        assert!(ce.is_empty());
        assert_eq!(se, [
            SshEvent::WindowChange { channel_id: 0, cols: 132, rows: 41 },
            SshEvent::ChannelData { channel_id: 0, data: b"tail".to_vec() },
            SshEvent::ChannelEof { channel_id: 0 },
        ]);
        assert_eq!(cli.send_capacity(), 0);

        srv.poll_rekey(0).unwrap();
        srv.poll_rekey(3_600_000_000_000).unwrap();
        srv.send_channel_data(b"done");
        srv.send_exit_and_close(3);
        let (ce, _) = pump(&mut cli, &mut srv);
        assert_eq!(ce, [
            SshClientEvent::Stdout(b"done".to_vec()),
            SshClientEvent::ExitStatus(3), SshClientEvent::Eof, SshClientEvent::Closed,
        ]);
    }

    #[test]
    fn rekey_requires_the_original_host_key_even_without_an_initial_pin() {
        let (mut cli, mut srv) = open_exec();
        assert!(cli.cfg.expected_host_sha256.is_some());
        srv.replace_test_host_key(SshServerConfig::default_dev([0x43; 32]).host_key);
        cli.kex.account(1 << 30);
        cli.poll_rekey(0).unwrap();
        cli.send_channel_data(b"queued");
        let (ce, se) = pump(&mut cli, &mut srv);
        assert!(cli.is_closed());
        assert!(ce.iter().any(|ev| matches!(ev, SshClientEvent::Error(s) if s.contains("fingerprint mismatch"))));
        assert!(!se.iter().any(|ev| matches!(ev, SshEvent::ChannelData { .. })));
    }

    #[test]
    fn test_ssh_client_server_publickey_shell_and_pin_reject() {
        let user_key = P256TlsSigningKey::from_raw_bytes(&[0x77; 32]).unwrap();
        let mut srv_cfg = SshServerConfig::default_dev([0x55; 32]);
        srv_cfg
            .authorized_p256_keys
            .push(user_key.verifying_key_sec1());
        let mut srv = SshServerSession::new(srv_cfg.clone());
        let cli_cfg = SshClientConfig {
            username: String::from("root"),
            auth: SshClientAuth::PublicKeyP256(user_key.clone()),
            command: None,
            request_pty: true,
            term: String::from("xterm-256color"),
            cols: 120,
            rows: 40,
            expected_host_sha256: None,
        };
        let mut cli = SshClientSession::new(cli_cfg);
        let (_, sevs) = pump(&mut cli, &mut srv);
        assert!(cli.is_session_active());
        assert!(sevs.iter().any(|e| matches!(e, SshEvent::Shell { .. })));

        cli.send_channel_data(b"echo hi\n");
        let (_, sevs2) = pump(&mut cli, &mut srv);
        assert!(sevs2.iter().any(|e| matches!(e, SshEvent::ChannelData { data, .. } if data == b"echo hi\n")));

        // Verify host key SHA-256 mismatch aborts handshake before authentication.
        let mut srv2 = SshServerSession::new(srv_cfg);
        let bad_pin = SshClientConfig {
            username: String::from("root"),
            auth: SshClientAuth::PublicKeyP256(user_key),
            command: None,
            request_pty: false,
            term: String::from("vt100"),
            cols: 80,
            rows: 24,
            expected_host_sha256: Some([0xAA; 32]),
        };
        let mut cli2 = SshClientSession::new(bad_pin);
        let (cevs_bad, _) = pump(&mut cli2, &mut srv2);
        assert!(cli2.is_closed());
        assert!(cevs_bad.iter().any(|e| matches!(e, SshClientEvent::Error(m) if m.contains("fingerprint mismatch"))));
    }
}
