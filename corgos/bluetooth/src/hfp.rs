//! Hands-Free Profile 1.10 Audio Gateway, CVSD only (§§4.2, 4.11 and 5).
//! One authenticated, selected RFCOMM channel. Feed its ordered payload and
//! send the returned bytes in order before acting on readiness. Disconnect
//! on transport failure. The voice link can exist without a telephone call.
//!
//! Times are monotonic nanoseconds, as in the microphone broker. Drive tick
//! at deadline_ns and on changes of selection or trust. Drain take_release
//! after every operation, cancelling pending SCO/eSCO setup or disconnecting
//! the live handle and discarding queued PCM before allowing another grant.

use crate::Error;
use corgos_abi::microphone as mic;

mod at;
pub use at::{Button, Call, Indicators};
#[cfg(test)]
mod tests;

/// The Classic host supplies a fresh generation on every RFCOMM connection,
/// including a reconnect to the same address on the same radio.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Peer {
    pub radio: u64,
    pub address: [u8; 6],
    pub generation: u64,
}

/// Supplied by the local audio service. Owner identifies the foreground job
/// and its address space, not just its PID. Never transferred over RFCOMM.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub peer: Peer,
    pub owner: u64,
    pub console_generation: u64,
    pub route_generation: u64,
    pub token: u64,
}

/// Preserve this identity through setup, PCM delivery, cancellation and close.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Ticket {
    binding: Binding,
    sequence: u64,
}

enum Voice {
    Prompt(u64),
    Opening(mic::Lease),
    Open {
        lease: mic::Lease,
        handle: u16,
        earliest: u64,
    },
}

impl Voice {
    fn deadline(&self) -> u64 {
        match self {
            Self::Prompt(deadline) => *deadline,
            Self::Opening(lease) | Self::Open { lease, .. } => lease.deadline,
        }
    }
}

pub struct Gateway {
    peer: Peer,
    now: u64,
    control: Option<at::Control>,
    sequence: u64,
    voice: Option<(Ticket, Voice)>,
    release: Option<(Ticket, Option<u16>)>,
}

impl Gateway {
    /// Authentication and encryption must be established by the Classic host.
    pub fn new(peer: Peer, authenticated: bool, now_ns: u64) -> Result<Self, Error> {
        if !authenticated {
            return Err(Error::PairingRequired);
        }
        if peer.generation == 0 || peer.address == [0; 6] || peer.address == [0xff; 6] {
            return Err(Error::Invalid);
        }
        Ok(Self {
            peer,
            now: now_ns,
            control: Some(at::Control::new(now_ns)),
            sequence: 0,
            voice: None,
            release: None,
        })
    }

    pub fn ready(&self) -> bool {
        self.control.as_ref().is_some_and(at::Control::ready)
    }

    pub fn deadline_ns(&self) -> Option<u64> {
        self.control
            .as_ref()?
            .deadline()
            .into_iter()
            .chain(self.voice.as_ref().map(|(_, voice)| voice.deadline()))
            .min()
    }

    /// Pass None on loss of authentication, selection or transport.
    pub fn tick(&mut self, selected: Option<Peer>, now_ns: u64) -> Result<(), Error> {
        if selected != Some(self.peer) {
            self.disconnect();
            return Err(Error::Detached);
        }
        self.advance(now_ns)
    }

    fn advance(&mut self, now: u64) -> Result<(), Error> {
        if self.maintain(now)? {
            return Err(Error::Timeout);
        }
        Ok(())
    }

    /// Expiry of a voice grant must not discard a simultaneous AT command.
    /// Return true if only voice expired and control is still usable.
    fn maintain(&mut self, now: u64) -> Result<bool, Error> {
        let control = self.control.as_ref().ok_or(Error::Detached)?;
        if now < self.now || control.deadline().is_some_and(|d| now >= d) {
            self.disconnect();
            return Err(Error::Timeout);
        }
        self.now = now;
        let expired = self
            .voice
            .as_ref()
            .is_some_and(|(_, v)| now >= v.deadline());
        if expired {
            self.revoke();
        }
        Ok(expired)
    }

    pub fn disconnect(&mut self) {
        self.revoke();
        self.control = None;
    }

    /// Stop immediately on lock, mute, failed setup, cancellation, stop,
    /// owner/route loss or synchronous disconnect. RFCOMM may stay connected.
    pub fn revoke(&mut self) {
        if let Some((ticket, voice)) = self.voice.take() {
            let handle = match voice {
                Voice::Prompt(_) => return,
                Voice::Opening(_) => None,
                Voice::Open { handle, .. } => Some(handle),
            };
            self.release = Some((ticket, handle));
        }
    }

    pub fn take_release(&mut self) -> Option<(Ticket, Option<u16>)> {
        self.release.take()
    }

    /// Start the console challenge. Never opens the headset microphone.
    pub fn ask(&mut self, binding: Binding, now_ns: u64) -> Result<Ticket, Error> {
        self.advance(now_ns)?;
        if binding.peer != self.peer
            || binding.token == 0
            || binding.owner == 0
            || binding.route_generation == 0
        {
            return Err(Error::Denied);
        }
        if !self.ready() || self.voice.is_some() || self.release.is_some() {
            return Err(Error::Busy);
        }
        let deadline = now_ns.checked_add(mic::PROMPT_NS).ok_or(Error::Timeout)?;
        self.sequence = self.sequence.checked_add(1).ok_or(Error::Overflow)?;
        let ticket = Ticket {
            binding,
            sequence: self.sequence,
        };
        self.voice = Some((ticket, Voice::Prompt(deadline)));
        Ok(ticket)
    }

    fn check(&mut self, ticket: Ticket, current: Binding, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        if self.voice.as_ref().map(|v| v.0) != Some(ticket) {
            return Err(Error::Stale);
        }
        if ticket.binding != current {
            self.revoke();
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// Only after the broker consumed the local four-digit confirmation.
    /// Ok authorizes one asynchronous, AG-initiated CVSD setup. The setup
    /// must finish within the existing idle limit. Status never renews it.
    pub fn approve(&mut self, ticket: Ticket, current: Binding, now_ns: u64) -> Result<(), Error> {
        self.check(ticket, current, now_ns)?;
        if !matches!(self.voice, Some((_, Voice::Prompt(_)))) {
            return Err(Error::Busy);
        }
        self.voice = Some((
            ticket,
            Voice::Opening(mic::Lease::new(current.token, now_ns)),
        ));
        Ok(())
    }

    /// Reject unsolicited links. The transport must release any rejected
    /// synchronous connection, including a completion arriving after revoke.
    pub fn connected(
        &mut self,
        peer: Peer,
        ticket: Ticket,
        current: Binding,
        handle: u16,
        now_ns: u64,
    ) -> Result<(), Error> {
        if peer != self.peer {
            return Err(Error::Stale);
        }
        self.check(ticket, current, now_ns)?;
        let Some((_, Voice::Opening(lease))) = &self.voice else {
            return Err(Error::Denied);
        };
        if handle > 0xeff {
            self.revoke();
            return Err(Error::Invalid);
        }
        self.voice = Some((
            ticket,
            Voice::Open {
                lease: *lease,
                handle,
                earliest: now_ns,
            },
        ));
        Ok(())
    }

    /// Check immediately before copying a capture block. Polls and dropped
    /// blocks cannot keep a microphone active.
    pub fn check_frame(
        &mut self,
        ticket: Ticket,
        current: Binding,
        handle: u16,
        sampled_ns: u64,
        now_ns: u64,
    ) -> Result<(), Error> {
        self.check(ticket, current, now_ns)?;
        match &self.voice {
            Some((
                _,
                Voice::Open {
                    handle: active,
                    earliest,
                    ..
                },
            )) if *active == handle
                && (*earliest..=now_ns).contains(&sampled_ns)
                && now_ns - sampled_ns <= 100_000_000 =>
            {
                Ok(())
            }
            _ => Err(Error::Stale),
        }
    }

    /// Only the owner completing a read may acknowledge a timestamp once.
    pub fn delivered(
        &mut self,
        ticket: Ticket,
        current: Binding,
        handle: u16,
        sampled_ns: u64,
        now_ns: u64,
    ) -> Result<(), Error> {
        self.check_frame(ticket, current, handle, sampled_ns, now_ns)?;
        let Some((
            _,
            Voice::Open {
                lease, earliest, ..
            },
        )) = &mut self.voice
        else {
            return Err(Error::Stale);
        };
        if !lease.delivered(now_ns) {
            self.revoke();
            return Err(Error::Timeout);
        }
        *earliest = sampled_ns.saturating_add(1);
        Ok(())
    }
}
