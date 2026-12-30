//! Classic SDP client for one authenticated, selected peer. Bluetooth Core
//! v7.0, Vol 3, Part B §§3–5, Service Search Attribute procedure (§4.7).
//!
//! Create one client per opened SDP channel. Send each returned request as
//! one L2CAP SDU, in order. Drive tick at deadline_ms even without traffic.
//! Discard the client and results on channel loss or a change of selection.
//! Discovery does not authorize connection, playback or microphone access.

use crate::classic::{ChannelId, Psm, MAX_MTU};
use crate::Error;
use alloc::vec::Vec;

mod record;
#[cfg(test)]
mod tests;

const MAX_BYTES: usize = 4096;
const MAX_PARTS: u8 = 16;
const MAX_STATE: usize = 16;
// Header, byte count, continuation length and largest continuation state.
const OVERHEAD: u16 = 5 + 2 + 1 + MAX_STATE as u16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Profile {
    AudioSink = 0x110b,
    HandsFree = 0x111e,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Endpoint {
    /// The advertised L2CAP PSM matched Psm::Avdtp.
    AudioSink {
        avdtp_version: u16,
    },
    HandsFree {
        channel: u8,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Service {
    pub handle: u32,
    pub profile_version: u16,
    /// SupportedFeatures is optional on an Audio Sink.
    pub features: Option<u16>,
    pub endpoint: Endpoint,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum Reply {
    Continue(Vec<u8>),
    Found(Service),
    Missing,
    Rejected(u16),
}

struct Query {
    profile: Profile,
    deadline: u64,
    parts: u8,
    attributes: Vec<u8>,
}

pub struct Client {
    channel: ChannelId,
    rx_mtu: u16,
    transaction: u16,
    pending: Option<Query>,
}

impl Client {
    /// Use the channel and receive MTU from classic::Event::Opened. Even
    /// with 16 continuation bytes the request fits the 48-byte minimum MTU.
    pub fn new(channel: ChannelId, rx_mtu: u16) -> Result<Self, Error> {
        if channel.psm() != Psm::Sdp || !(48..=MAX_MTU).contains(&rx_mtu) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            channel,
            rx_mtu,
            transaction: 0,
            pending: None,
        })
    }

    pub fn deadline_ms(&self) -> Option<u64> {
        self.pending.as_ref().map(|q| q.deadline)
    }

    pub fn tick(&mut self, now_ms: u64) -> Result<(), Error> {
        if self.deadline_ms().is_some_and(|due| now_ms >= due) {
            self.cancel();
            return Err(Error::Timeout);
        }
        Ok(())
    }

    pub fn cancel(&mut self) {
        self.pending = None;
    }

    pub fn start(&mut self, now_ms: u64, profile: Profile) -> Result<Vec<u8>, Error> {
        self.tick(now_ms)?;
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        let query = Query {
            profile,
            deadline: now_ms
                .checked_add(crate::CONNECT_MS)
                .ok_or(Error::Timeout)?,
            parts: 0,
            attributes: Vec::new(),
        };
        self.request(query, &[])
    }

    fn request(&mut self, query: Query, state: &[u8]) -> Result<Vec<u8>, Error> {
        // Never reuse a transaction ID on this channel, even after cancellation.
        self.transaction = self.transaction.checked_add(1).ok_or(Error::Overflow)?;
        let mut pdu = Vec::with_capacity(46);
        pdu.push(0x06);
        pdu.extend_from_slice(&self.transaction.to_be_bytes());
        pdu.extend_from_slice(&[0, 0, 0x35, 3, 0x19]);
        pdu.extend_from_slice(&(query.profile as u16).to_be_bytes());
        pdu.extend_from_slice(&(self.rx_mtu - OVERHEAD).to_be_bytes());
        // Handle, service classes, protocols, profile descriptors, features.
        pdu.extend_from_slice(&[0x35, 15]);
        for id in [0u16, 1, 4, 9, 0x0311] {
            pdu.push(0x09);
            pdu.extend_from_slice(&id.to_be_bytes());
        }
        pdu.push(state.len() as u8);
        pdu.extend_from_slice(state);
        let size = (pdu.len() - 5) as u16;
        pdu[3..5].copy_from_slice(&size.to_be_bytes());
        self.pending = Some(query);
        Ok(pdu)
    }

    /// Ignore stale channel/transaction responses. All other errors on this
    /// channel retire the query, including malformed continuation metadata.
    pub fn receive(&mut self, now_ms: u64, channel: ChannelId, pdu: &[u8]) -> Result<Reply, Error> {
        if channel != self.channel {
            return Err(Error::Stale);
        }
        self.tick(now_ms)?;
        if let [_, hi, lo, ..] = pdu {
            if u16::from_be_bytes([*hi, *lo]) != self.transaction {
                return Err(Error::Stale);
            }
        }
        let mut query = self.pending.take().ok_or(Error::Stale)?;
        let [kind, _, _, hi, lo, params @ ..] = pdu else {
            return Err(Error::Malformed);
        };
        if pdu.len() > usize::from(self.rx_mtu)
            || usize::from(u16::from_be_bytes([*hi, *lo])) != params.len()
        {
            return Err(Error::Malformed);
        }
        let [hi, lo, rest @ ..] = params else {
            return Err(Error::Malformed);
        };
        let count = u16::from_be_bytes([*hi, *lo]);
        if *kind == 1 && count != 0 {
            return Ok(Reply::Rejected(count));
        }
        if *kind != 7 || !(2..=self.rx_mtu - OVERHEAD).contains(&count) {
            return Err(Error::Malformed);
        }
        let (fragment, tail) = rest
            .split_at_checked(count.into())
            .ok_or(Error::Malformed)?;
        let (&n, state) = tail.split_first().ok_or(Error::Malformed)?;
        if usize::from(n) != state.len() || state.len() > MAX_STATE {
            return Err(Error::Malformed);
        }
        query.parts += 1;
        if query.attributes.len() + fragment.len() > MAX_BYTES
            || (query.parts == MAX_PARTS && !state.is_empty())
        {
            return Err(Error::Overflow);
        }
        // A split can fall in the middle of any data element, even its header.
        query.attributes.extend_from_slice(fragment);
        if !state.is_empty() {
            return self.request(query, state).map(Reply::Continue);
        }
        Ok(record::find(query.profile, &query.attributes)?.map_or(Reply::Missing, Reply::Found))
    }
}
