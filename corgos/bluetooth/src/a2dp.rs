//! One A2DP source SEP, driven by a BR/EDR L2CAP owner. See Bluetooth SIG
//! [AVDTP 1.3](https://www.bluetooth.com/specifications/specs/a-v-distribution-transport-protocol-1-3/)
//! §§6–8 and [A2DP 1.4.1](https://www.bluetooth.com/specifications/specs/advanced-audio-distribution-profile/)
//! §§4.3, 5.2 and Appendix C. This is the initiator subset, single-packet
//! signaling and whole SBC frames only. No multiplexing or content protection.
//!
//! Bind one Source to a fresh signaling channel. Submit each action in order
//! before delivering more input. Drive tick even without traffic. On transport
//! failure or Fault, retire both channels and discard their callbacks before
//! rediscovery with a new Source. Transaction labels are only four bits.

use crate::Error;
use alloc::{vec, vec::Vec};

mod encoder;
mod sbc;
pub use encoder::Encoder;
pub use sbc::{Mode, Sbc};
#[cfg(test)]
mod tests;

pub const PSM: u16 = 0x0019;
pub const MIN_MEDIA_MTU: u16 = 335;
pub const MAX_SIGNAL: usize = 672;
const RESPONSE_MS: u64 = 3_000;
const MEDIA_OPEN_MS: u64 = 10_000;
const LOCAL: u8 = 1 << 2;

const DISCOVER: u8 = 1;
const GET_CAPABILITIES: u8 = 2;
const SET_CONFIGURATION: u8 = 3;
const OPEN: u8 = 6;
const START: u8 = 7;
const CLOSE: u8 = 8;
const SUSPEND: u8 = 9;
const ABORT: u8 = 10;
const GET_ALL_CAPABILITIES: u8 = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Idle,
    Negotiating,
    Connecting,
    Open,
    PeerSuspended,
    Starting,
    Streaming,
    Suspending,
    Closing,
    Closed,
    Fault,
}

#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub enum Action {
    /// One signaling SDU. If the peer closed or aborted, send its ACK
    /// before releasing channels (state is then Closed).
    Signal(Vec<u8>),
    /// Open a separate media channel on PSM and call media_connected.
    OpenMedia,
    CloseMedia,
    /// Start or Suspend failed. The previous stream state is still valid.
    Rejected(u8),
    None,
}

pub struct Source {
    state: State,
    due: Option<u64>,
    label: u8,
    pending: Option<u8>,
    sinks: u64,
    remote: u8,
    config: Option<Sbc>,
    mtu: u16,
    sequence: u16,
    timestamp: u32,
    ssrc: u32,
}

impl Source {
    /// The caller supplies fresh random RTP initial values for this stream.
    pub fn new(sequence: u16, timestamp: u32, ssrc: u32) -> Self {
        Self {
            state: State::Idle,
            due: None,
            label: 0,
            pending: None,
            sinks: 0,
            remote: 0,
            config: None,
            mtu: 0,
            sequence,
            timestamp,
            ssrc,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn config(&self) -> Option<Sbc> {
        self.config
    }

    pub fn deadline_ms(&self) -> Option<u64> {
        self.due
    }

    fn retire(&mut self, state: State) {
        *self = Self::new(0, 0, 0);
        self.state = state;
    }

    pub fn tick(&mut self, now_ms: u64) -> Result<(), Error> {
        if self.due.is_some_and(|due| now_ms >= due) {
            self.retire(State::Fault);
            return Err(Error::Timeout);
        }
        if matches!(self.state, State::Fault | State::Closed) {
            return Err(Error::Detached);
        }
        Ok(())
    }

    pub fn discover(&mut self, now_ms: u64) -> Result<Action, Error> {
        self.tick(now_ms)?;
        if self.state != State::Idle {
            return Err(Error::Busy);
        }
        self.state = State::Negotiating;
        Ok(self.issue(now_ms, DISCOVER))
    }

    pub fn media_connected(&mut self, now_ms: u64, mtu: u16) -> Result<(), Error> {
        self.tick(now_ms)?;
        if self.state != State::Connecting {
            return Err(Error::Stale);
        }
        if mtu < MIN_MEDIA_MTU {
            self.retire(State::Fault);
            return Err(Error::Unsupported);
        }
        self.mtu = mtu;
        self.due = None;
        self.state = State::Open;
        Ok(())
    }

    pub fn start(&mut self, now_ms: u64) -> Result<Action, Error> {
        self.tick(now_ms)?;
        if !matches!(self.state, State::Open | State::PeerSuspended) {
            return Err(Error::Busy);
        }
        self.state = State::Starting;
        Ok(self.issue(now_ms, START))
    }

    pub fn suspend(&mut self, now_ms: u64) -> Result<Action, Error> {
        self.tick(now_ms)?;
        // Already open at the peer. A local pause must still revoke its
        // ability to resume without issuing a second Suspend on the wire.
        if self.state == State::PeerSuspended {
            self.state = State::Open;
            return Ok(Action::None);
        }
        if self.state != State::Streaming {
            return Err(Error::Busy);
        }
        self.state = State::Suspending;
        Ok(self.issue(now_ms, SUSPEND))
    }

    pub fn close(&mut self, now_ms: u64) -> Result<Action, Error> {
        self.tick(now_ms)?;
        if !matches!(
            self.state,
            State::Streaming | State::Open | State::PeerSuspended
        ) {
            return Err(Error::Busy);
        }
        self.state = State::Closing;
        Ok(self.issue(now_ms, CLOSE))
    }

    fn issue(&mut self, now: u64, id: u8) -> Action {
        self.label = self.label.wrapping_add(0x10);
        self.pending = Some(id);
        self.due = Some(now.saturating_add(RESPONSE_MS));
        let mut bytes = Vec::with_capacity(14);
        bytes.extend_from_slice(&[self.label, id]);
        if id != DISCOVER {
            bytes.push(self.remote);
        }
        if let (SET_CONFIGURATION, Some(config)) = (id, self.config) {
            bytes.push(LOCAL);
            bytes.extend_from_slice(&config.services());
        }
        Action::Signal(bytes)
    }

    /// Consume exactly one signaling SDU. Late or unrelated responses never
    /// extend a deadline. An ambiguous exchange retires this channel pair.
    pub fn receive(&mut self, now_ms: u64, sdu: &[u8]) -> Result<Action, Error> {
        self.tick(now_ms)?;
        let result = self.signal(now_ms, sdu);
        if result.is_err() {
            self.retire(State::Fault);
        }
        result
    }

    fn signal(&mut self, now: u64, sdu: &[u8]) -> Result<Action, Error> {
        if sdu.len() > MAX_SIGNAL {
            return Err(Error::Overflow);
        }
        let [header, signal, payload @ ..] = sdu else {
            return Err(Error::Malformed);
        };
        if header & 0x0c != 0 {
            return Err(Error::Unsupported); // fragmented signaling
        }
        let label = header & 0xf0;
        let id = signal & 0x3f;
        let kind = header & 3;
        if kind == 0 {
            return self.peer_command(label, id, payload);
        }
        if self.label != label || self.pending != Some(id) {
            return Ok(Action::None);
        }
        self.pending = None;
        self.due = None;
        if kind != 2 {
            return match (kind, id, payload) {
                (1, GET_ALL_CAPABILITIES, []) => Ok(self.issue(now, GET_CAPABILITIES)),
                (3, GET_ALL_CAPABILITIES | GET_CAPABILITIES, [_]) => self.next_sink(now, id),
                (3, SET_CONFIGURATION, [_, _]) => self.next_sink(now, GET_ALL_CAPABILITIES),
                (3, START | SUSPEND, [seid, code]) if seid & 0xfc == self.remote => {
                    self.state = if id == START {
                        State::Open
                    } else {
                        State::Streaming
                    };
                    Ok(Action::Rejected(*code))
                }
                (1, _, []) | (3, DISCOVER | OPEN | CLOSE, [_]) => Err(Error::Denied),
                _ => Err(Error::Malformed),
            };
        }
        match id {
            DISCOVER => {
                self.sinks = sinks(payload)?;
                return self.next_sink(now, GET_ALL_CAPABILITIES);
            }
            GET_CAPABILITIES | GET_ALL_CAPABILITIES => {
                self.config = sbc::select(payload)?;
                return if self.config.is_some() {
                    Ok(self.issue(now, SET_CONFIGURATION))
                } else {
                    self.next_sink(now, id)
                };
            }
            _ if !payload.is_empty() => return Err(Error::Malformed),
            SET_CONFIGURATION => return Ok(self.issue(now, OPEN)),
            OPEN => {
                self.state = State::Connecting;
                self.due = Some(now.saturating_add(MEDIA_OPEN_MS));
                return Ok(Action::OpenMedia);
            }
            START => self.state = State::Streaming,
            SUSPEND => self.state = State::Open,
            CLOSE => {
                self.retire(State::Closed);
                return Ok(Action::CloseMedia);
            }
            _ => return Err(Error::Malformed),
        }
        Ok(Action::None)
    }

    fn next_sink(&mut self, now: u64, query: u8) -> Result<Action, Error> {
        if self.sinks == 0 {
            return Err(Error::Unsupported);
        }
        self.remote = (self.sinks.trailing_zeros() as u8) << 2;
        self.sinks &= self.sinks - 1;
        self.config = None;
        Ok(self.issue(now, query))
    }

    fn peer_command(&mut self, label: u8, id: u8, payload: &[u8]) -> Result<Action, Error> {
        if !matches!(id, START | SUSPEND | CLOSE | ABORT) {
            return Ok(Action::Signal(vec![label | 1, id]));
        }
        let [seid] = payload else {
            return Err(Error::Malformed);
        };
        let seid = seid & 0xfc;
        if seid == LOCAL {
            match (id, self.state) {
                (ABORT, _) | (CLOSE, State::Streaming | State::Open | State::PeerSuspended) => {
                    self.retire(State::Closed)
                }
                (SUSPEND, State::Streaming) => self.state = State::PeerSuspended,
                // The peer cannot initiate playback or override a local pause.
                (START, State::PeerSuspended) => self.state = State::Streaming,
                _ => return Ok(reject(label, id, seid, 0x31)), // bad state
            }
            return Ok(Action::Signal(vec![label | 2, id]));
        }
        Ok(reject(label, id, seid, 0x12)) // bad ACP SEID
    }
}

fn reject(label: u8, id: u8, seid: u8, reason: u8) -> Action {
    let mut packet = vec![label | 3, id];
    if matches!(id, START | SUSPEND) {
        packet.push(seid);
    }
    packet.push(reason);
    Action::Signal(packet)
}

fn sinks(entries: &[u8]) -> Result<u64, Error> {
    let mut seen = 0;
    let mut available = 0;
    if !entries.len().is_multiple_of(2) {
        return Err(Error::Malformed);
    }
    for entry in entries.as_chunks::<2>().0 {
        let seid = entry[0] >> 2;
        let bit = 1u64 << seid;
        if !(1..=62).contains(&seid) || seen & bit != 0 {
            return Err(Error::Malformed);
        }
        seen |= bit;
        if entry[0] & 2 == 0 && entry[1] & 0xf8 == 8 {
            available |= bit; // available audio sink
        }
    }
    Ok(available)
}
