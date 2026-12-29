//! One LE Secure Connections Numeric Comparison exchange on SMP CID 0x0006.
//!
//! Bluetooth Core v7.0, Vol 3 Part H §§2.3.5.6, 3.4, 3.5. This profile
//! requires two DisplayYesNo devices, bonding, MITM protection, Secure
//! Connections, a 128-bit LTK and stable addresses. No key distribution,
//! legacy fallback, OOB, Just Works or cross-transport key derivation.
//!
//! Bind one session to one physical link. Drain [Session::take_tx] after
//! construction and every operation, including failures. Disconnect on
//! timeout or transport failure. The host owns retry backoff across links
//! (§2.3.6), UI binding to the current prompt, HCI encryption and storage.
//! A successful exchange alone does not mean the link is encrypted.

mod functions;
#[cfg(test)]
mod tests;

use crate::Address;
use alloc::{collections::VecDeque, vec, vec::Vec};
use functions::{f4, f6, g2, Addr, Block, Secret, F5, X};
use p256::ecdh::{diffie_hellman, SharedSecret};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const REQUEST: u8 = 0x01;
const RESPONSE: u8 = 0x02;
const CONFIRM: u8 = 0x03;
const RANDOM: u8 = 0x04;
const FAILED: u8 = 0x05;
const PUBLIC_KEY: u8 = 0x0c;
const DHKEY_CHECK: u8 = 0x0d;
const TIMEOUT_MS: u64 = 30_000;

const AUTH: u8 = 0x01 | 0x04 | 0x08; // Bonding, MITM, SC
const FEATURES: [u8; 6] = [0x01, 0, AUTH, 16, 0, 0];
const IO: [u8; 3] = [AUTH, 0, 0x01]; // AuthReq || OOB flag || IO capability
const ZERO: Block = [0; 16];

// Never use or accept a controller's Secure Connections debug key (§2.3.5.6.1).
const DEBUG_X: X = [
    0x20, 0xb0, 0x03, 0xd2, 0xf2, 0x97, 0xbe, 0x2c, 0x5e, 0x2c, 0x83, 0xa7, 0xe9, 0xf9, 0xa5, 0xb9,
    0xef, 0xf4, 0x91, 0x11, 0xac, 0xf4, 0xfd, 0xdb, 0xcc, 0x03, 0x01, 0x48, 0x0e, 0x35, 0x9d, 0xe6,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Initiator,
    Responder,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Address,
    Entropy,
    Authentication,
    Confirm,
    KeySize,
    Unsupported,
    Invalid,
    Unexpected,
    DhKeyCheck,
    Rejected,
    Peer(u8),
    Timeout,
    Closed,
}

impl Error {
    // Core, Vol 3 Part H, Table 3.7.
    fn reason(self) -> Option<u8> {
        Some(match self {
            Self::Authentication => 0x03,
            Self::Confirm => 0x04,
            Self::KeySize => 0x06,
            Self::Unsupported => 0x07,
            Self::Unexpected => 0x08,
            Self::Invalid => 0x0a,
            Self::DhKeyCheck => 0x0b,
            Self::Rejected => 0x0c,
            Self::Address | Self::Entropy | Self::Peer(_) | Self::Timeout | Self::Closed => {
                return None
            }
        })
    }
}

/// An authenticated LTK for the two addresses bound into this exchange.
/// Only retain a bond after the controller confirms link encryption.
pub struct Key(Secret);

impl Key {
    /// HCI LE Enable Encryption and Long Term Key Request Reply byte order.
    pub fn as_le_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

fn address(addr: Address) -> Result<Addr, Error> {
    let [a, b, c, d, e, f] = addr.bytes;
    if addr.bytes == [0; 6] || addr.bytes == [0xff; 6] {
        return Err(Error::Address);
    }
    // No IRK exchange. Accept public and static random addresses only.
    if addr.random && (f & 0xc0 != 0xc0 || addr.bytes == [0, 0, 0, 0, 0, 0xc0]) {
        return Err(Error::Address);
    }
    Ok([addr.random as u8, f, e, d, c, b, a])
}

struct Start {
    secret: SecretKey,
    public: [u8; 64],
    nonce: Secret,
}

impl Start {
    fn new(entropy: &[u8; 48]) -> Result<Self, Error> {
        let secret = SecretKey::from_slice(&entropy[..32]).map_err(|_| Error::Entropy)?;
        let mut nonce = Secret::default();
        nonce.copy_from_slice(&entropy[32..]);
        let point = secret.public_key().to_sec1_point(false);
        let mut public = [0u8; 64];
        public.copy_from_slice(&point.as_bytes()[1..]);
        if public[..32] == DEBUG_X || bool::from(nonce.ct_eq(&ZERO)) {
            return Err(Error::Entropy);
        }
        Ok(Self {
            secret,
            public,
            nonce,
        })
    }

    fn packet(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(65);
        out.push(PUBLIC_KEY);
        out.extend(self.public[..32].iter().rev());
        out.extend(self.public[32..].iter().rev());
        out
    }

    fn exchange(&self, data: &[u8], role: Role) -> Result<Exchange, Error> {
        // Length was checked before dispatch. SEC1 validates the point on
        // P-256, including both coordinates. SMP sends each coordinate LE.
        let mut point = [0u8; 65];
        point[0] = 4;
        point[1..].copy_from_slice(data);
        point[1..33].reverse();
        point[33..].reverse();
        let peer = PublicKey::from_sec1_bytes(&point).map_err(|_| Error::Invalid)?;
        let mut remote = [0u8; 32];
        remote.copy_from_slice(&point[1..33]);
        if remote == DEBUG_X {
            return Err(Error::Invalid);
        }
        let mut local = [0u8; 32];
        local.copy_from_slice(&self.public[..32]);
        if local == remote {
            return Err(Error::DhKeyCheck);
        }
        let (xa, xb) = match role {
            Role::Initiator => (local, remote),
            Role::Responder => (remote, local),
        };
        let dh = diffie_hellman(self.secret.to_nonzero_scalar(), peer.as_affine());
        Ok(Exchange {
            dh,
            xa,
            xb,
            nonce: self.nonce.clone(),
        })
    }
}

struct Exchange {
    dh: SharedSecret,
    xa: X,
    xb: X,
    nonce: Secret,
}

struct Comparison {
    number: u32,
    schedule: F5,
    local_check: Secret,
    peer_check: Secret,
    approved: bool,
    checked: bool,
}

impl Exchange {
    fn compare(&self, role: Role, peer_nonce: &Block, a: &Addr, b: &Addr) -> Comparison {
        let (na, nb) = match role {
            Role::Initiator => (&*self.nonce, peer_nonce),
            Role::Responder => (peer_nonce, &*self.nonce),
        };
        let number = g2(&self.xa, &self.xb, na, nb) % 1_000_000;
        let schedule = F5::new(self.dh.raw_secret_bytes().into(), na, nb, a, b);
        let mac = schedule.mac_key();
        let ea = f6(&mac, na, nb, &ZERO, &IO, a, b);
        let eb = f6(&mac, nb, na, &ZERO, &IO, b, a);
        let (local_check, peer_check) = match role {
            Role::Initiator => (ea, eb),
            Role::Responder => (eb, ea),
        };
        Comparison {
            number,
            schedule,
            local_check,
            peer_check,
            approved: false,
            checked: false,
        }
    }
}

enum Step {
    Features(Start),
    Public(Start),
    Confirm(Exchange),
    Random(Exchange, Option<Secret>),
    Compare(Comparison),
    Complete(Option<Key>),
    Failed,
}

/// Single-use SMP state. Dropping the session also drops the private key,
/// ECDH shared secret, nonces, confirmation material and any unclaimed LTK.
pub struct Session {
    role: Role,
    a: Addr,
    b: Addr,
    step: Step,
    now: u64,
    deadline: Option<u64>,
    tx: VecDeque<Vec<u8>>,
}

fn block(data: &[u8]) -> Secret {
    let mut value = Secret::default();
    value.copy_from_slice(data);
    value.reverse();
    value
}

impl Session {
    /// Supply a fresh 48-byte CSPRNG sample for each attempt. The first
    /// 32 bytes are a big-endian P-256 scalar candidate, the rest a nonce.
    /// On Error::Entropy discard the whole sample and retry with fresh bytes.
    /// The caller must also wipe its own copy. A responder waits for a
    /// Pairing Request. An initiator queues one immediately.
    pub fn new(
        role: Role,
        local: Address,
        peer: Address,
        entropy: [u8; 48],
        now_ms: u64,
    ) -> Result<Self, Error> {
        let entropy = Zeroizing::new(entropy);
        if local == peer {
            return Err(Error::Address);
        }
        let (a, b) = match role {
            Role::Initiator => (address(local)?, address(peer)?),
            Role::Responder => (address(peer)?, address(local)?),
        };
        let mut session = Self {
            role,
            a,
            b,
            step: Step::Features(Start::new(&entropy)?),
            now: now_ms,
            // Also bound how long a responder can wait for the first PDU.
            deadline: Some(now_ms.saturating_add(TIMEOUT_MS)),
            tx: VecDeque::new(),
        };
        if role == Role::Initiator {
            session.send_features(REQUEST);
        }
        Ok(session)
    }

    /// Drain immediately in FIFO order. A public key and confirm can be queued together.
    pub fn take_tx(&mut self) -> Option<Vec<u8>> {
        self.tx.pop_front()
    }

    /// Display as exactly six decimal digits, including any leading zeroes.
    pub fn prompt(&self) -> Option<u32> {
        match &self.step {
            Step::Compare(check) if !check.approved => Some(check.number),
            _ => None,
        }
    }

    /// Available once after both checks and after draining any final reply.
    pub fn take_key(&mut self) -> Option<Key> {
        match &mut self.step {
            Step::Complete(key) if self.tx.is_empty() => key.take(),
            _ => None,
        }
    }

    pub fn deadline_ms(&self) -> Option<u64> {
        self.deadline
    }

    /// Advance monotonic time. A timeout terminates SMP on this link without
    /// sending any further packets (§3.4). No additional PDUs extend the
    /// deadline just by being received.
    pub fn tick(&mut self, now_ms: u64) -> Result<(), Error> {
        if let Some(deadline) = self.deadline {
            if now_ms < self.now || now_ms >= deadline {
                return self.fail(Error::Timeout);
            }
            self.now = now_ms;
        }
        Ok(())
    }

    /// Abort the exchange and discard pending frames and secrets.
    pub fn cancel(&mut self) -> Result<(), Error> {
        if self.deadline.is_none() {
            return self.fail(Error::Closed);
        }
        self.clear();
        self.tx.push_back(vec![FAILED, 0x08]);
        Ok(())
    }

    /// Accept only a decision on the current numeric prompt. A negative
    /// answer queues Numeric Comparison Failed and ends the exchange.
    pub fn approve(&mut self, now_ms: u64, yes: bool) -> Result<(), Error> {
        self.tick(now_ms)?;
        if self.deadline.is_none() {
            return self.fail(Error::Closed);
        }
        if self.prompt().is_none() {
            return self.fail(Error::Unexpected);
        }
        if !yes {
            return self.fail(Error::Rejected);
        }
        let Step::Compare(mut check) = self.take_step() else {
            return self.fail(Error::Unexpected);
        };
        check.approved = true;
        if self.role == Role::Initiator {
            self.send_block(DHKEY_CHECK, &check.local_check);
        }
        self.step = self.finish_or_wait(check);
        Ok(())
    }

    /// Process one complete, unprefixed SMP PDU. Any error is terminal.
    pub fn receive(&mut self, now_ms: u64, pdu: &[u8]) -> Result<(), Error> {
        self.tick(now_ms)?;
        if self.deadline.is_none() {
            return self.fail(Error::Closed);
        }
        let Some((&opcode, data)) = pdu.split_first() else {
            return self.fail(Error::Invalid);
        };
        let expected = match opcode {
            REQUEST | RESPONSE => 6,
            CONFIRM | RANDOM | DHKEY_CHECK => 16,
            FAILED => 1,
            PUBLIC_KEY => 64,
            _ => return self.fail(Error::Unsupported),
        };
        if data.len() != expected {
            return self.fail(Error::Invalid);
        }
        if opcode == FAILED {
            let reason = match data[0] {
                r @ 1..=0x10 => r,
                _ => 0x08,
            };
            return self.fail(Error::Peer(reason));
        }
        // Each expected peer message depends on transmission of any queued
        // local response. Do not allow a peer to advance the exchange early.
        if !self.tx.is_empty() {
            return self.fail(Error::Unexpected);
        }
        match self.advance(opcode, data) {
            Ok(next) => {
                self.step = next;
                Ok(())
            }
            Err(error) => self.fail(error),
        }
    }

    fn advance(&mut self, opcode: u8, data: &[u8]) -> Result<Step, Error> {
        use Role::*;
        match (self.take_step(), self.role, opcode) {
            (Step::Features(start), Initiator, RESPONSE)
            | (Step::Features(start), Responder, REQUEST) => {
                if !(7..=16).contains(&data[3]) {
                    return Err(Error::Invalid);
                }
                if data[3] != 16 {
                    return Err(Error::KeySize);
                }
                if data != FEATURES {
                    return Err(Error::Authentication);
                }
                match self.role {
                    Initiator => self.send(start.packet()),
                    Responder => self.send_features(RESPONSE),
                }
                Ok(Step::Public(start))
            }
            (Step::Public(start), role, PUBLIC_KEY) => {
                let exchange = start.exchange(data, role)?;
                if role == Initiator {
                    return Ok(Step::Confirm(exchange));
                }
                self.send(start.packet());
                self.send_block(CONFIRM, &f4(&exchange.xb, &exchange.xa, &exchange.nonce));
                Ok(Step::Random(exchange, None))
            }
            (Step::Confirm(exchange), Initiator, CONFIRM) => {
                self.send_block(RANDOM, &exchange.nonce);
                Ok(Step::Random(exchange, Some(block(data))))
            }
            (Step::Random(exchange, confirm), role, RANDOM) => {
                let remote = block(data);
                if let Some(cb) = confirm {
                    let expected = f4(&exchange.xb, &exchange.xa, &remote);
                    if !bool::from(expected.ct_eq(&*cb)) {
                        return Err(Error::Confirm);
                    }
                } else {
                    self.send_block(RANDOM, &exchange.nonce);
                }
                Ok(Step::Compare(
                    exchange.compare(role, &remote, &self.a, &self.b),
                ))
            }
            (Step::Compare(mut check), role, DHKEY_CHECK) => {
                // The initiator can approve before the responder. Validate
                // Ea, but withhold Eb and the key until local consent.
                if check.checked || (role == Initiator && !check.approved) {
                    return Err(Error::Unexpected);
                }
                if !bool::from(check.peer_check.ct_eq(&*block(data))) {
                    return Err(Error::DhKeyCheck);
                }
                check.checked = true;
                Ok(self.finish_or_wait(check))
            }
            _ => Err(Error::Unexpected),
        }
    }

    fn finish_or_wait(&mut self, check: Comparison) -> Step {
        if !check.approved || !check.checked {
            return Step::Compare(check);
        }
        if self.role == Role::Responder {
            self.send_block(DHKEY_CHECK, &check.local_check);
        }
        let mut key = check.schedule.ltk();
        key.reverse();
        self.deadline = None;
        Step::Complete(Some(Key(key)))
    }

    fn send_features(&mut self, opcode: u8) {
        let mut out = Vec::with_capacity(7);
        out.push(opcode);
        out.extend_from_slice(&FEATURES);
        self.send(out);
    }

    fn send_block(&mut self, opcode: u8, value: &Block) {
        let mut out = Vec::with_capacity(17);
        out.push(opcode);
        out.extend(value.iter().rev());
        self.send(out);
    }

    fn send(&mut self, out: Vec<u8>) {
        debug_assert!(self.tx.len() < 2);
        self.tx.push_back(out);
        self.deadline = Some(self.now.saturating_add(TIMEOUT_MS));
    }

    fn take_step(&mut self) -> Step {
        core::mem::replace(&mut self.step, Step::Failed)
    }

    fn clear(&mut self) {
        self.step = Step::Failed;
        self.deadline = None;
        for mut packet in self.tx.drain(..) {
            packet.as_mut_slice().zeroize();
        }
    }

    fn fail(&mut self, error: Error) -> Result<(), Error> {
        self.clear();
        if let Some(code) = error.reason() {
            self.tx.push_back(vec![FAILED, code]);
        }
        Err(error)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.clear();
    }
}
