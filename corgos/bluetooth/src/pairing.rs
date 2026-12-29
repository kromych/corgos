//! Single-controller LE Secure Connections, Core Vol 3 Part H and Vol 4 Part E.
//! A bond lives only as long as this controller attachment. Peers use public
//! or static random addresses. No identity resolution or persistent key store.
use super::*;
use alloc::boxed::Box;
use smp::{Key, Role, Session};
use zeroize::Zeroizing;
mod loopback;
pub(super) use loopback::two_hosts;

pub(super) const ENABLE: u16 = 0x2019;
pub(super) const REPLY: u16 = 0x201a;
pub(super) const NEGATIVE: u16 = 0x201b;
const WAIT_MS: u64 = 30_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairStatus {
    Idle,
    Exchanging,
    Compare(u32),
    Encrypting,
    Authenticated,
    ReconnectRequired,
}

struct Bond {
    peer: Address,
    key: Key,
}

#[derive(Default)]
enum Phase {
    #[default]
    Idle,
    Negotiating(Box<Session>),
    WaitingForKey,
    Command,
    Encryption,
    Encrypted,
    Failed,
}

#[derive(Default)]
pub(super) struct Pairing {
    phase: Phase,
    // Keep a new key separate from a usable bond until Encryption Change.
    new_key: Option<Key>,
    bond: Option<Bond>,
    due: Option<u64>,
    retry_at: u64,
    delay_ms: u64,
}

impl Pairing {
    pub(super) fn clear_link(&mut self) {
        self.phase = Phase::Idle;
        self.new_key = None;
        self.due = None;
    }

    pub(super) fn deadline(&self) -> Option<u64> {
        match &self.phase {
            Phase::Negotiating(session) => session.deadline_ms(),
            _ => self.due,
        }
    }

    fn key(&self, peer: Address) -> Option<&Key> {
        self.new_key.as_ref().or_else(|| {
            self.bond
                .as_ref()
                .filter(|b| b.peer == peer)
                .map(|b| &b.key)
        })
    }

    fn fail(&mut self, now: u64) {
        self.clear_link();
        self.phase = Phase::Failed;
        // One adapter-wide limiter, including across a disconnect and a
        // change of peer address. Decay after a quiet interval.
        let quiet = now.saturating_sub(self.retry_at) / 60_000;
        self.delay_ms = ((self.delay_ms >> quiet.min(16)) * 2).clamp(1_000, 60_000);
        self.retry_at = now.saturating_add(self.delay_ms);
    }
}

impl Host {
    pub fn bond(&self) -> Option<Address> {
        Some(self.pairing.bond.as_ref()?.peer)
    }

    pub fn pairing_status(&self) -> PairStatus {
        match &self.pairing.phase {
            Phase::Idle => PairStatus::Idle,
            Phase::Failed => PairStatus::ReconnectRequired,
            Phase::Negotiating(s) => s
                .prompt()
                .map_or(PairStatus::Exchanging, PairStatus::Compare),
            Phase::WaitingForKey | Phase::Command | Phase::Encryption => PairStatus::Encrypting,
            Phase::Encrypted => PairStatus::Authenticated,
        }
    }

    /// Start on the peripheral first, then on the central. The caller
    /// supplies fresh entropy from the OS when explicitly requested.
    pub fn pair(&mut self, now: u64, entropy: [u8; 48]) -> Result<(), Error> {
        let entropy = Zeroizing::new(entropy);
        self.expect(State::Connected)?;
        if self.command.is_some()
            || !matches!(self.pairing.phase, Phase::Idle)
            || self.bond().is_some()
            || now < self.pairing.retry_at
        {
            return Err(Error::Busy);
        }
        if self.controller.le_features[0] & 1 == 0 {
            return Err(Error::Unsupported);
        }
        let role = if self.is_peripheral() {
            Role::Responder
        } else {
            Role::Initiator
        };
        let local = Address {
            random: false,
            bytes: self.controller.address,
        };
        let session = Session::new(role, local, self.peer, *entropy, now).map_err(|e| {
            if e == smp::Error::Entropy {
                Error::Busy
            } else {
                Error::Invalid
            }
        })?;
        self.pairing.phase = Phase::Negotiating(Box::new(session));
        self.flush_pairing(now, true)
    }

    /// A mismatched comparison or an explicit rejection ends the attempt.
    pub fn compare(&mut self, now: u64, digits: Option<u32>) -> Result<(), Error> {
        self.expect(State::Connected)?;
        let Phase::Negotiating(session) = &mut self.pairing.phase else {
            return Err(Error::Invalid);
        };
        let matched = digits.is_some() && digits == session.prompt();
        let ok = if digits.is_none() {
            let _ = session.cancel();
            false
        } else {
            if session.prompt().is_none() {
                return Err(Error::Invalid);
            }
            session.approve(now, matched).is_ok() && matched
        };
        self.flush_pairing(now, ok)?;
        if digits.is_some() && !ok {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub fn forget(&mut self, now: u64) -> Result<(), Error> {
        if self.command.is_some() || !matches!(self.state, State::Ready | State::Connected) {
            return Err(Error::Busy);
        }
        if self.bond().is_none() {
            return Err(Error::Invalid);
        }
        self.pairing.bond = None;
        self.pairing.clear_link();
        self.security = hid::LinkSecurity::default();
        if self.state == State::Connected {
            self.disconnect(now)?;
        }
        Ok(())
    }

    pub(super) fn receive_smp(&mut self, now: u64, payload: &[u8]) -> Result<(), Error> {
        if let Phase::Negotiating(session) = &mut self.pairing.phase {
            let ok = session.receive(now, payload).is_ok();
            return self.flush_pairing(now, ok);
        }
        if matches!(payload.first(), Some(0x01 | 0x0b)) {
            self.link.security(now, &[5, 5])?;
            self.emit(Event::Error(Error::PairingRequired))?;
        }
        Ok(())
    }

    fn flush_pairing(&mut self, now: u64, ok: bool) -> Result<(), Error> {
        let Phase::Negotiating(session) = &mut self.pairing.phase else {
            return Err(Error::Invalid);
        };
        while let Some(packet) = session.take_tx() {
            if let Err(error) = self.link.security(now, &packet) {
                self.pairing.fail(now);
                return Err(error);
            }
        }
        if !ok {
            self.pairing.fail(now);
            return self.emit(Event::Error(Error::Denied));
        }
        if let Some(key) = session.take_key() {
            self.pairing.new_key = Some(key);
            self.pairing.phase = Phase::WaitingForKey;
            self.pairing.due = Some(now.saturating_add(WAIT_MS));
            if !self.is_peripheral() {
                return self.start_encryption(now);
            }
        }
        Ok(())
    }

    pub(super) fn pair_timeout(&mut self, now: u64) -> Result<(), Error> {
        if let Phase::Negotiating(session) = &mut self.pairing.phase {
            let _ = session.tick(now);
        }
        self.pairing.fail(now);
        self.emit(Event::Error(Error::Timeout))?;
        self.disconnect(now)
    }

    /// Central-initiated encryption for a new key or an existing bond.
    pub fn start_encryption(&mut self, now: u64) -> Result<(), Error> {
        self.expect(State::Connected)?;
        if self.is_peripheral()
            || self.command.is_some()
            || !matches!(self.pairing.phase, Phase::Idle | Phase::WaitingForKey)
        {
            return Err(Error::Busy);
        }
        let key = self.pairing.key(self.peer).ok_or(Error::PairingRequired)?;
        let mut args = Zeroizing::new([0u8; 28]);
        args[..2].copy_from_slice(&self.handle.ok_or(Error::Detached)?.to_le_bytes());
        args[12..].copy_from_slice(key.as_le_bytes());
        self.issue(now, ENABLE, &args[..]);
        self.pairing.phase = Phase::Command;
        self.pairing.due = Some(now.saturating_add(WAIT_MS));
        Ok(())
    }

    pub(super) fn request_key(&mut self, now: u64, data: &[u8]) -> Result<(), Error> {
        if data.len() != 12 {
            return Err(Error::Malformed);
        }
        if self.handle != Some(word(data)) || self.state != State::Connected {
            return Ok(());
        }
        if self.command.is_some() {
            return Err(Error::Busy);
        }
        if self.is_peripheral()
            && data[2..] == [0; 10]
            && matches!(self.pairing.phase, Phase::Idle | Phase::WaitingForKey)
        {
            if let Some(key) = self.pairing.key(self.peer) {
                let mut args = Zeroizing::new([0; 18]);
                args[..2].copy_from_slice(&data[..2]);
                args[2..].copy_from_slice(key.as_le_bytes());
                self.issue(now, REPLY, &args[..]);
                self.pairing.phase = Phase::Command;
                self.pairing.due = Some(now.saturating_add(WAIT_MS));
                return Ok(());
            }
        }
        self.issue(now, NEGATIVE, &data[..2]);
        Ok(())
    }

    pub(super) fn encryption_ack(&mut self, op: u16, body: &[u8]) -> Result<(), Error> {
        match op {
            ENABLE if body.is_empty() => {}
            REPLY | NEGATIVE if body.len() == 2 && self.handle == Some(word(body)) => {}
            _ => return Err(Error::Malformed),
        }
        if op != NEGATIVE {
            if !matches!(self.pairing.phase, Phase::Command) {
                return Err(Error::Malformed);
            }
            self.pairing.phase = Phase::Encryption;
        }
        Ok(())
    }

    pub(super) fn encryption_change(&mut self, now: u64, data: &[u8]) -> Result<(), Error> {
        if data.len() != 4 {
            return Err(Error::Malformed);
        }
        if self.state != State::Connected || Some(word(&data[1..])) != self.handle {
            return Ok(());
        }
        if !matches!(self.pairing.phase, Phase::Encryption) || data[0] != 0 || data[3] != 1 {
            self.security = hid::LinkSecurity::default();
            self.pairing.fail(now);
            return Err(Error::Denied);
        }
        if let Some(key) = self.pairing.new_key.take() {
            self.pairing.bond = Some(Bond {
                peer: self.peer,
                key,
            });
        }
        if self.bond() != Some(self.peer) {
            return Err(Error::Denied);
        }
        self.pairing.phase = Phase::Encrypted;
        self.pairing.due = None;
        self.pairing.retry_at = 0;
        self.pairing.delay_ms = 0;
        self.security = hid::LinkSecurity::authenticated();
        Ok(())
    }
}
#[cfg(test)]
mod tests;
