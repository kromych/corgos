//! Bluetooth LE central and peripheral, plus Classic audio protocol components.
//! The LE host uses monotonic milliseconds. The Classic modules require an
//! authenticated link from their caller and do not activate any radio or route.
//!
//! Use a new generation on every attach, including recovery after a transport
//! failure. Pass it back with every completion. The transport owns the USB
//! buffers. It reserves an output slot before take_tx and either sends the
//! returned bytes in order or detaches. Packet type is implicit in the endpoint.
//! Drive tick at deadline_ms even if no endpoint receives data. Drain events
//! after every call. A fault requires transport reset and reattachment.
//!
//! The host uses bounded queues and the default fixed ATT bearer. Secure
//! Connections supports Numeric Comparison with one volatile bond.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

pub mod a2dp;
mod acl;
pub mod classic;
pub mod control;
mod gap;
mod gatt;
mod hci;
pub mod hfp;
pub mod hid;
mod pairing;
mod peripheral;
pub use pairing::PairStatus;
mod replay;
pub mod sdp;
pub mod smp;

pub use gatt::{Attribute, GattEvent, Subscription, Uuid, MAX_MTU};
pub use replay::self_test;

pub const MAX_DEVICES: usize = 32;
pub const MAX_EVENTS: usize = 32;
pub const MAX_SCAN_MS: u32 = 60_000;
pub const MAX_ACL_DATA: usize = 1024;
pub const COMMAND_MS: u64 = 2_000;
pub const CONNECT_MS: u64 = 10_000;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum State {
    #[default]
    Detached,
    Initializing,
    Ready,
    StartingScan,
    Scanning,
    StoppingScan,
    StartingAdvertising,
    Advertising,
    StoppingAdvertising,
    Connecting,
    Cancelling,
    Connected,
    Disconnecting,
    Resetting,
    Fault,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Detached,
    Stale,
    Busy,
    Invalid,
    Unsupported,
    PairingRequired,
    Denied,
    Timeout,
    Controller(u8),
    Att(u8),
    Malformed,
    Overflow,
    Replay,
}

impl core::fmt::Debug for Tx {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // HCI encryption commands carry the long-term key.
        match self {
            Self::Command(packet) => write!(f, "Command({} bytes)", packet.len()),
            Self::Acl(packet) => write!(f, "Acl({} bytes)", packet.len()),
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub enum Tx {
    Command(Vec<u8>),
    Acl(Vec<u8>),
}

/// The first element of bytes is the least significant octet on the wire.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Address {
    pub random: bool,
    pub bytes: [u8; 6],
}

/// Unique within a host lifetime, including reuse of an HCI handle or address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionId {
    generation: u64,
    sequence: u64,
    pub peer: Address,
}

/// Legacy advertising and scan response data in length/type/value format.
/// A name is untrusted remote data, including terminal control characters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Device {
    pub address: Address,
    pub connectable: bool,
    pub rssi: Option<i8>,
    pub advertising: Vec<u8>,
    pub response: Vec<u8>,
}

impl Device {
    /// Prefer the complete name and reject fields extending past their report.
    pub fn name(&self) -> Option<&str> {
        let mut short = None;
        for mut data in [self.response.as_slice(), self.advertising.as_slice()] {
            while let Some((&size, fields)) = data.split_first() {
                if size == 0 || size as usize > fields.len() {
                    break;
                }
                let (field, tail) = fields.split_at(size as usize);
                if let Ok(name) = core::str::from_utf8(&field[1..]) {
                    match field[0] {
                        9 => return Some(name),
                        8 => short = Some(name),
                        _ => {}
                    }
                }
                data = tail;
            }
        }
        short
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Controller {
    pub hci_version: u8,
    pub revision: u16,
    pub manufacturer: u16,
    pub subversion: u16,
    pub le_features: [u8; 8],
    pub address: [u8; 6],
    pub acl_length: u16,
    pub acl_packets: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Event {
    Ready,
    ScanStarted,
    ScanStopped,
    AdvertisingStarted,
    AdvertisingStopped,
    Connected(Address),
    ConnectCancelled,
    Disconnected(u8),
    Gatt(GattEvent),
    Error(Error),
}

/// Metadata retained after retiring a stalled stream. Never retain payloads.
#[derive(Debug)]
struct Timeout {
    phase: State,
    command: Option<(u16, bool)>,
    credits: u8,
    event: (usize, Option<usize>),
    acl: (usize, Option<usize>),
}

#[derive(Default)]
pub struct Host {
    timeout: Option<Timeout>,
    generation: u64,
    sequence: u64,
    security: hid::LinkSecurity,
    pairing: pairing::Pairing,
    state: State,
    controller: Controller,
    static_address: Option<[u8; 6]>,
    command: Option<hci::Command>,
    credits: u8,
    procedure_due: Option<u64>,
    supervision_ms: u64,
    // Scanning and advertising are mutually exclusive. A nonzero duration
    // tracks setup until enable completes, then procedure_due owns the timer.
    window_ms: u32,
    peripheral: bool,
    peer: Address,
    handle: Option<u16>,
    devices: Vec<Device>,
    events: VecDeque<Event>,
    event_rx: Frame,
    acl_rx: Frame,
    link: acl::Link,
    att: gatt::Client,
}

impl Host {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn controller(&self) -> &Controller {
        &self.controller
    }

    pub fn devices(&self) -> &[Device] {
        &self.devices
    }

    pub fn peer(&self) -> Option<Address> {
        (self.state == State::Connected).then_some(self.peer)
    }

    /// True only while the active link was accepted as an LE peripheral.
    pub fn is_peripheral(&self) -> bool {
        self.state == State::Connected && self.peripheral
    }

    pub fn connection(&self) -> Option<ConnectionId> {
        Some(ConnectionId {
            generation: self.generation,
            sequence: self.sequence,
            peer: self.peer()?,
        })
    }

    pub fn pop_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    fn local_address(&self) -> Address {
        Address {
            random: self.static_address.is_some(),
            bytes: self.static_address.unwrap_or(self.controller.address),
        }
    }

    pub fn attach(&mut self, now_ms: u64) -> Result<u64, Error> {
        self.attach_with_address(now_ms, None)
    }

    fn attach_with_address(
        &mut self,
        now_ms: u64,
        address: Option<[u8; 6]>,
    ) -> Result<u64, Error> {
        if self.state != State::Detached {
            return Err(Error::Busy);
        }
        self.generation = self.generation.checked_add(1).ok_or(Error::Overflow)?;
        self.static_address = address;
        self.state = State::Initializing;
        self.credits = 1;
        self.issue(now_ms, hci::RESET, &[]);
        Ok(self.generation)
    }

    pub fn detach(&mut self, generation: u64) -> Result<(), Error> {
        self.check(generation)?;
        *self = Self {
            generation,
            ..Self::default()
        };
        Ok(())
    }

    fn check(&self, generation: u64) -> Result<(), Error> {
        if self.generation != generation {
            Err(Error::Stale)
        } else if self.state == State::Detached {
            Err(Error::Detached)
        } else {
            Ok(())
        }
    }

    fn expect(&self, state: State) -> Result<(), Error> {
        if self.state == state {
            Ok(())
        } else if self.state == State::Detached || self.state == State::Fault {
            Err(Error::Detached)
        } else {
            Err(Error::Busy)
        }
    }

    fn emit(&mut self, event: Event) -> Result<(), Error> {
        if self.events.len() == MAX_EVENTS {
            return Err(Error::Overflow);
        }
        self.events.push_back(event);
        Ok(())
    }

    fn fault(&mut self, error: Error) {
        // Only a synchronized event stream and an unambiguous command slot
        // can carry an emergency Reset. Never speculate about lost credits.
        let allow_reset =
            self.event_rx.data.is_empty() && self.command.as_ref().is_none_or(|cmd| !cmd.sent());
        let timeout = (error == Error::Timeout).then(|| Timeout {
            phase: self.state,
            command: self.command.as_ref().map(|cmd| (cmd.opcode, cmd.sent())),
            credits: self.credits,
            event: (self.event_rx.data.len(), self.event_rx.data.get(1).map(|n| 2 + *n as usize)),
            acl: (self.acl_rx.data.len(), self.acl_rx.data.get(2..4).map(|n| 4 + word(n) as usize)),
        });
        *self = Self {
            timeout,
            generation: self.generation,
            state: State::Fault,
            credits: if allow_reset { self.credits } else { 0 },
            ..Self::default()
        };
        self.events.push_back(Event::Error(error));
    }

    pub fn deadline_ms(&self) -> Option<u64> {
        [
            self.command.as_ref().map(|c| c.due),
            self.procedure_due,
            self.event_rx.due,
            self.acl_rx.due,
            self.link.deadline(),
            self.att.deadline(),
            self.pairing.deadline(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub fn tick(&mut self, now_ms: u64) {
        if self
            .command
            .as_ref()
            .is_some_and(|command| command.due <= now_ms)
            || [self.event_rx.due, self.acl_rx.due, self.link.deadline()]
                .into_iter()
                .flatten()
                .any(|d| d <= now_ms)
        {
            self.fault(Error::Timeout);
        } else if self.procedure_due.is_some_and(|due| due <= now_ms) {
            let result = match self.state {
                State::Scanning | State::Advertising => self.cancel(now_ms),
                State::Connecting => self
                    .cancel(now_ms)
                    .and_then(|()| self.emit(Event::Error(Error::Timeout))),
                _ => Err(Error::Timeout),
            };
            if let Err(e) = result {
                self.fault(e);
            }
        } else if self.pairing.deadline().is_some_and(|due| due <= now_ms) {
            if let Err(error) = self.pair_timeout(now_ms) {
                self.fault(error);
            }
        } else if self.att.deadline().is_some_and(|due| due <= now_ms) {
            // A timed-out transaction retires this ATT bearer.
            if let Err(e) = self
                .disconnect(now_ms)
                .and_then(|()| self.emit(Event::Error(Error::Timeout)))
            {
                self.fault(e);
            }
        }
    }

    pub fn take_tx(&mut self, now_ms: u64) -> Option<Tx> {
        self.tick(now_ms);
        self.try_tx(|_| Ok::<_, core::convert::Infallible>(()))
            .unwrap()
    }

    /// After tick, offer one packet to the transport. Commit the credit
    /// and response state only on acceptance, before processing any input.
    fn try_tx<E>(&mut self, submit: impl FnOnce(&Tx) -> Result<(), E>) -> Result<Option<Tx>, E> {
        if let Some(cmd) = self.command.as_mut().filter(|_| self.credits != 0) {
            if let Some(packet) = &cmd.queued {
                submit(packet)?;
                self.credits -= 1;
                return Ok(cmd.queued.take());
            }
        }
        let (State::Connected, Some(handle)) = (self.state, self.handle) else {
            return Ok(None);
        };
        let Some((packet, request_done)) = self.link.transmit(handle, &self.controller, submit)?
        else {
            return Ok(None);
        };
        if request_done {
            self.att.sent();
        }
        Ok(Some(packet))
    }

    pub fn feed_event(&mut self, generation: u64, now_ms: u64, bytes: &[u8]) -> Result<(), Error> {
        self.feed(generation, now_ms, bytes, false)
    }

    pub fn feed_acl(&mut self, generation: u64, now_ms: u64, bytes: &[u8]) -> Result<(), Error> {
        self.feed(generation, now_ms, bytes, true)
    }

    fn feed(
        &mut self,
        generation: u64,
        now: u64,
        mut bytes: &[u8],
        acl: bool,
    ) -> Result<(), Error> {
        self.check(generation)?;
        self.tick(now);
        if self.state == State::Fault {
            return Err(Error::Detached);
        }
        while !bytes.is_empty() {
            let rx = if acl {
                &mut self.acl_rx
            } else {
                &mut self.event_rx
            };
            let result = match rx.next(&mut bytes, now, acl) {
                Ok(None) => break,
                Ok(Some(_)) if core::mem::take(&mut rx.discard) => continue,
                Ok(Some(frame)) if acl => self.on_acl(now, &frame),
                Ok(Some(frame)) => self.on_event(now, frame[0], &frame[2..]),
                Err(e) => Err(e),
            };
            if let Err(error) = result {
                self.fault(error);
                return Err(error);
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Frame {
    discard: bool,
    data: Vec<u8>,
    due: Option<u64>,
}

impl Frame {
    fn next(&mut self, bytes: &mut &[u8], now: u64, acl: bool) -> Result<Option<Vec<u8>>, Error> {
        self.due.get_or_insert(now.saturating_add(COMMAND_MS));
        let header = if acl { 4 } else { 2 };
        if self.data.len() < header && !self.fill(bytes, header) {
            return Ok(None);
        }
        let len = if acl {
            word(&self.data[2..]) as usize
        } else {
            self.data[1] as usize
        };
        if len > MAX_ACL_DATA {
            return Err(Error::Overflow);
        }
        if !self.fill(bytes, header + len) {
            return Ok(None);
        }
        self.due = None;
        Ok(Some(core::mem::take(&mut self.data)))
    }

    fn fill(&mut self, input: &mut &[u8], target: usize) -> bool {
        let n = (target - self.data.len()).min(input.len());
        self.data.extend_from_slice(&input[..n]);
        *input = &input[n..];
        self.data.len() == target
    }
}

fn word(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}
#[cfg(test)]
mod tests;
