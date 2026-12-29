//! BR/EDR L2CAP Basic Mode on one selected, authenticated ACL.
//!
//! The caller owns HCI framing, credits and authentication. Supply complete
//! L2CAP PDUs (including length and CID), drain events after each call, and
//! call tick at deadline_ms even without traffic. On loss of selection,
//! authentication or transport call link_lost and discard transport buffers.
//! Use a fresh link ID even when the controller recycles an HCI handle.
//!
//! Bluetooth Core v7.0, Vol 3, Part A §§2–7. Fixed LE bearers are separate.

use crate::{word, Error, MAX_EVENTS};
use alloc::{collections::VecDeque, vec::Vec};

mod signaling;
#[cfg(test)]
mod tests;

const SIGNAL: u16 = 1;
const FIRST_CID: u16 = 0x0040;
const MAX_CHANNELS: usize = 4; // SDP, RFCOMM, AVDTP signaling and media.
const MAX_TX: usize = 24;
const MAX_DATA: usize = 8;
const SEND_MS: u64 = 10_000;
const RTX_MS: u64 = 10_000;
const ERTX_MS: u64 = 60_000;
pub const MAX_MTU: u16 = 1024;

/// SIG Assigned Numbers, Protocol/Service Multiplexers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Psm {
    Sdp = 0x0001,
    Rfcomm = 0x0003,
    Avdtp = 0x0019,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkId(u64);

impl LinkId {
    pub fn new(generation: u64) -> Result<Self, Error> {
        if generation == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self(generation))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelId {
    link: LinkId,
    local: u16,
    psm: Psm,
}

impl ChannelId {
    pub fn psm(self) -> Psm {
        self.psm
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CloseReason {
    Disconnected,
    Refused(u16),
    Rejected(u16),
    Configuration,
    Timeout,
}

#[derive(Eq, PartialEq)]
pub enum Event {
    Opened {
        channel: ChannelId,
        incoming: bool,
        tx_mtu: u16,
        rx_mtu: u16,
    },
    Data(ChannelId, Vec<u8>),
    Closed(ChannelId, CloseReason),
    /// Terminal. Drop the ACL and every profile on it, including queued data.
    LinkLost(LinkId, Error),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Connecting,
    Configuring,
    Open,
    Closing(CloseReason),
}

struct Channel {
    id: ChannelId,
    peer: u16,
    incoming: bool,
    phase: Phase,
    // Zero means no outstanding local command. Start RTX only on dequeue.
    request: u8,
    due: Option<u64>,
    extended: bool,
    tx_mtu: u16,
    rx_mtu: u16,
    config: signaling::Config,
}

struct Outbound {
    owner: Option<ChannelId>, // Responses survive closure, requests and data do not.
    pdu: Vec<u8>,
    due: u64,
}

pub struct Link {
    id: LinkId,
    active: bool,
    listeners: u32,
    next_cid: u16,
    sequence: u8,
    channels: Vec<Channel>,
    tx: VecDeque<Outbound>,
    events: VecDeque<Event>,
    replies: VecDeque<signaling::Reply>,
}

impl Link {
    pub fn new(id: LinkId, authenticated_selection: bool) -> Result<Self, Error> {
        if !authenticated_selection {
            return Err(Error::Denied);
        }
        Ok(Self {
            id,
            active: true,
            listeners: 0,
            next_cid: FIRST_CID,
            sequence: 0,
            channels: Vec::new(),
            tx: VecDeque::new(),
            events: VecDeque::new(),
            replies: VecDeque::new(),
        })
    }

    fn check(&self, id: LinkId) -> Result<(), Error> {
        if id != self.id {
            Err(Error::Stale)
        } else if !self.active {
            Err(Error::Detached)
        } else {
            Ok(())
        }
    }

    fn advance(&mut self, now: u64, id: LinkId) -> Result<(), Error> {
        self.check(id)?;
        self.tick(now);
        self.check(id)
    }

    /// Incoming channels are refused unless their profile has opted in.
    pub fn listen(&mut self, id: LinkId, psm: Psm, enabled: bool) -> Result<(), Error> {
        self.check(id)?;
        let bit = 1 << psm as u16;
        if enabled {
            self.listeners |= bit;
        } else {
            self.listeners &= !bit;
        }
        Ok(())
    }

    fn allocate(&mut self, psm: Psm, peer: u16) -> Result<usize, Error> {
        // No CID reuse within an ACL generation, even after a timeout.
        if self.channels.len() == MAX_CHANNELS || self.next_cid == 0 {
            return Err(Error::Busy);
        }
        let id = ChannelId {
            link: self.id,
            local: self.next_cid,
            psm,
        };
        self.next_cid = self.next_cid.wrapping_add(1);
        self.channels.push(Channel {
            id,
            peer,
            incoming: peer != 0,
            phase: Phase::Connecting,
            request: 0,
            due: None,
            extended: false,
            tx_mtu: 0,
            rx_mtu: 0,
            config: signaling::Config::default(),
        });
        Ok(self.channels.len() - 1)
    }

    fn index(&self, channel: ChannelId) -> Result<usize, Error> {
        self.check(channel.link)?;
        self.channels
            .iter()
            .position(|c| c.id == channel)
            .ok_or(Error::Stale)
    }

    pub fn connect(&mut self, now: u64, id: LinkId, psm: Psm) -> Result<ChannelId, Error> {
        self.advance(now, id)?;
        if self.tx.len() == MAX_TX {
            return Err(Error::Busy);
        }
        let i = self.allocate(psm, 0)?;
        let channel = self.channels[i].id;
        self.request(now, i, 2, &[psm as u16, channel.local])?;
        Ok(channel)
    }

    pub fn disconnect(&mut self, now: u64, channel: ChannelId) -> Result<(), Error> {
        self.advance(now, channel.link)?;
        let i = self.index(channel)?;
        if self.channels[i].phase != Phase::Open || self.tx.len() == MAX_TX {
            return Err(Error::Busy);
        }
        self.close(now, i, CloseReason::Disconnected)
    }

    fn close(&mut self, now: u64, i: usize, reason: CloseReason) -> Result<(), Error> {
        let ch = &mut self.channels[i];
        ch.phase = Phase::Closing(reason);
        self.tx.retain(|p| p.owner != Some(ch.id));
        let endpoints = [ch.peer, ch.id.local];
        self.request(now, i, 6, &endpoints)
    }

    fn finish(&mut self, i: usize, reason: CloseReason) {
        let channel = self.channels.swap_remove(i).id;
        self.tx.retain(|p| p.owner != Some(channel));
        self.replies.retain(|r| !r.establishes(channel.local));
        self.emit(Event::Closed(channel, reason));
    }

    pub fn send(&mut self, now: u64, channel: ChannelId, data: &[u8]) -> Result<(), Error> {
        self.advance(now, channel.link)?;
        let ch = &self.channels[self.index(channel)?];
        if ch.phase != Phase::Open || self.tx.len() >= MAX_DATA {
            return Err(Error::Busy);
        }
        if data.len() > usize::from(ch.tx_mtu) {
            return Err(Error::Overflow);
        }
        self.queue(now, Some(channel), ch.peer, data)
    }

    fn queue(
        &mut self,
        now: u64,
        owner: Option<ChannelId>,
        cid: u16,
        data: &[u8],
    ) -> Result<(), Error> {
        if self.tx.len() == MAX_TX {
            return Err(Error::Overflow);
        }
        let mut pdu = Vec::with_capacity(data.len() + 4);
        pdu.extend_from_slice(&(data.len() as u16).to_le_bytes());
        pdu.extend_from_slice(&cid.to_le_bytes());
        pdu.extend_from_slice(data);
        self.tx.push_back(Outbound {
            owner,
            pdu,
            due: now.saturating_add(SEND_MS),
        });
        Ok(())
    }

    /// Reserve transport capacity first. Send the returned PDU in order or
    /// retire the link. A signaling timeout starts only when its PDU leaves.
    pub fn take_tx(&mut self, now: u64, id: LinkId) -> Result<Option<Vec<u8>>, Error> {
        self.advance(now, id)?;
        let Some(tx) = self.tx.pop_front() else {
            return Ok(None);
        };
        if let Some(channel) = tx.owner {
            if word(&tx.pdu[2..]) == SIGNAL {
                let i = self.index(channel)?;
                self.channels[i].due = Some(now.saturating_add(RTX_MS));
            }
        }
        Ok(Some(tx.pdu))
    }

    pub fn receive(&mut self, now: u64, id: LinkId, pdu: &[u8]) -> Result<(), Error> {
        self.advance(now, id)?;
        if pdu.len() < 4 || word(pdu) as usize != pdu.len() - 4 {
            return Err(Error::Malformed);
        }
        let cid = word(&pdu[2..]);
        let data = &pdu[4..];
        if cid == SIGNAL {
            let result = self.signal(now, data);
            if result == Err(Error::Overflow) {
                self.retire(Error::Overflow);
            }
            return result;
        }
        let Some(ch) = self.channels.iter().find(|c| c.id.local == cid) else {
            return Ok(());
        };
        if ch.phase == Phase::Open {
            if data.len() > usize::from(ch.rx_mtu) {
                return Err(Error::Malformed);
            }
            self.emit(Event::Data(ch.id, data.to_vec()));
            if !self.active {
                return Err(Error::Overflow);
            }
        }
        Ok(())
    }

    pub fn pop_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    fn emit(&mut self, event: Event) {
        if self.events.len() == MAX_EVENTS {
            self.retire(Error::Overflow);
        } else {
            self.events.push_back(event);
        }
    }

    pub fn deadline_ms(&self) -> Option<u64> {
        self.channels
            .iter()
            .filter_map(|c| c.due)
            .chain(self.tx.front().map(|p| p.due))
            .min()
    }

    pub fn tick(&mut self, now: u64) {
        if self.tx.front().is_some_and(|p| now >= p.due) {
            self.retire(Error::Timeout);
        }
        while let Some(i) = self
            .channels
            .iter()
            .position(|c| c.due.is_some_and(|due| now >= due))
        {
            // Core §6.2.1 permits direct closure, without retransmission, on
            // reliable (non-flushable) ACL traffic.
            self.finish(i, CloseReason::Timeout);
        }
    }

    pub fn link_lost(&mut self, id: LinkId) -> Result<(), Error> {
        self.check(id)?;
        self.retire(Error::Detached);
        Ok(())
    }

    fn retire(&mut self, reason: Error) {
        self.active = false;
        self.channels.clear();
        self.tx.clear();
        self.replies.clear();
        self.events.clear();
        self.events.push_back(Event::LinkLost(self.id, reason));
    }
}
