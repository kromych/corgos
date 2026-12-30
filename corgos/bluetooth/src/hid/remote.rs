//! Authenticated HID over GATT Report Host discovery.
//!
//! Drain existing host events before starting and give discovery exclusive
//! use of the ATT client. Continue driving the host's normal deadlines.
//! Input stays disabled until the entire map, report references and all
//! notification subscriptions have been verified.

use super::*;
use core::mem;

const HID: u16 = 0x1812;
const REPORT_MAP: u16 = 0x2a4b;
const REPORT: u16 = 0x2a4d;
const CCCD: u16 = 0x2902;
const REFERENCE: u16 = 0x2908;
const READ: u8 = 0x02;
const WRITE: u8 = 0x08;
const NOTIFY: u8 = 0x10;
const INDICATE: u8 = 0x20;
const MAX_MAP: usize = 512;
const MAX_REQUESTS: u8 = 96;
const SETUP_MS: u64 = 60_000;

// Treat aliases in the Bluetooth base UUID as the same assigned number,
// including when checking for duplicate services and descriptors.
fn assigned(uuid: Uuid) -> Option<u16> {
    match uuid {
        Uuid::Short(id) => Some(id),
        Uuid::Long([0xfb, 0x34, 0x9b, 0x5f, 0x80, 0, 0, 0x80, 0, 0x10, 0, 0, lo, hi, 0, 0]) => {
            Some(u16::from_le_bytes([lo, hi]))
        }
        _ => None,
    }
}

enum Session {
    Discover(Discovery),
    Subscribe(Profile),
    Active(Profile),
    Ended,
}

/// One local approval for one authenticated, encrypted, bonded connection.
pub struct Remote {
    connection: ConnectionId,
    session: Session,
    deadline: u64,
    remaining: u8,
}

impl Remote {
    pub fn start(host: &mut Host, now: u64, consent: Consent) -> Result<Self, Error> {
        let connection = host.connection().ok_or(Error::Detached)?;
        if consent != Consent::LocalConsole(connection) {
            return Err(Error::Denied);
        }
        if !host.security.allows_input() {
            return Err(Error::PairingRequired);
        }
        if !host.events.is_empty() {
            return Err(Error::Busy);
        }
        host.discover_services(now, 1, u16::MAX)?;
        Ok(Self {
            connection,
            session: Session::Discover(Discovery::default()),
            deadline: now.saturating_add(SETUP_MS),
            // The first discovery request has already been issued.
            remaining: MAX_REQUESTS - 1,
        })
    }

    pub fn active(&self) -> bool {
        matches!(self.session, Session::Active(_))
    }

    /// Deliver every host event, including errors and disconnects. A setup
    /// error terminates this session. A live profile returns its final batch
    /// of synthetic releases with revoked set, even when that batch is empty.
    pub fn on_event(
        &mut self,
        host: &mut Host,
        event: &Event,
        now: u64,
    ) -> Result<Option<WirelessInput>, Error> {
        if let Session::Active(profile) = &mut self.session {
            let batch = profile.on_event(host, event, now);
            if batch.revoked {
                self.session = Session::Ended;
            }
            return Ok((batch.revoked || !batch.events.is_empty()).then_some(batch));
        }
        if matches!(self.session, Session::Ended) {
            return Ok(None);
        }
        self.advance(host, event, now)
            .inspect_err(|_| self.session = Session::Ended)?;
        Ok(None)
    }

    fn advance(&mut self, host: &mut Host, event: &Event, now: u64) -> Result<(), Error> {
        if let Event::Error(error) = event {
            return Err(*error);
        }
        if host.connection() != Some(self.connection) || matches!(event, Event::Disconnected(_)) {
            return Err(Error::Stale);
        }
        if !host.security.allows_input() {
            return Err(Error::PairingRequired);
        }
        if now >= self.deadline {
            return Err(Error::Timeout);
        }
        let Event::Gatt(gatt) = event else {
            return Err(Error::Malformed);
        };
        // An earlier CCCD can deliver a notification before the last write
        // completes. It cannot advance discovery or inject partial input.
        if matches!(gatt, GattEvent::Notification { .. }) {
            return Ok(());
        }
        self.remaining = self.remaining.checked_sub(1).ok_or(Error::Overflow)?;
        let profile = match mem::replace(&mut self.session, Session::Ended) {
            Session::Discover(mut discovery) => {
                if !discovery.advance(host, gatt, now)? {
                    self.session = Session::Discover(discovery);
                    return Ok(());
                }
                let reports: Vec<_> = discovery.inputs.iter().map(|i| i.report).collect();
                Profile::bind(
                    host,
                    Consent::LocalConsole(self.connection),
                    &discovery.map,
                    &reports,
                )?
            }
            Session::Subscribe(profile) => {
                let GattEvent::Subscribed {
                    handle,
                    mode: Subscription::Notify,
                } = gatt
                else {
                    return Err(Error::Malformed);
                };
                if !profile.reports.iter().any(|b| {
                    b.report.value == *handle && host.att.notifying(*handle, b.report.cccd)
                }) {
                    return Err(Error::Malformed);
                }
                profile
            }
            _ => return Err(Error::Stale),
        };
        self.session = if profile.subscribe(host, now)? {
            Session::Active(profile)
        } else {
            Session::Subscribe(profile)
        };
        Ok(())
    }

    /// Withdraw local consent immediately. No ATT writes or further events
    /// are needed, including after adapter removal or bond deletion.
    pub fn revoke(&mut self, now: u64) -> Option<WirelessInput> {
        match mem::replace(&mut self.session, Session::Ended) {
            Session::Active(mut profile) => Some(profile.revoke(now)),
            _ => None,
        }
    }
}

#[derive(Default, Clone, Copy)]
enum Stage {
    #[default]
    Services,
    Characteristics,
    Map,
    Descriptors(usize),
    Reference(usize),
}

struct Input {
    report: Report,
    end: u16,
    reference: u16,
}

#[derive(Default)]
struct Discovery {
    stage: Stage,
    service: Option<(u16, u16)>,
    map_handle: u16,
    map: Vec<u8>,
    inputs: Vec<Input>,
}

impl Discovery {
    // ATT validates page ordering, bounds and continuation handles. Retain
    // only a single service range, a complete map and up to two input reports.
    fn advance(&mut self, host: &mut Host, event: &GattEvent, now: u64) -> Result<bool, Error> {
        match (self.stage, event) {
            (Stage::Services, GattEvent::Attributes { entries, next }) => {
                for &entry in entries {
                    let Attribute::Service { start, end, uuid } = entry else {
                        return Err(Error::Malformed);
                    };
                    if assigned(uuid) == Some(HID) {
                        if start >= end || self.service.is_some() {
                            return Err(Error::Invalid);
                        }
                        self.service = Some((start, end));
                    }
                }
                if let Some(start) = next {
                    host.discover_services(now, *start, u16::MAX)?;
                } else {
                    let (start, end) = self.service.ok_or(Error::Unsupported)?;
                    self.stage = Stage::Characteristics;
                    host.discover_characteristics(now, start + 1, end)?;
                }
            }
            (Stage::Characteristics, GattEvent::Attributes { entries, next }) => {
                let (start, end) = self.service.ok_or(Error::Invalid)?;
                for &entry in entries {
                    self.characteristic(entry, start, end)?;
                }
                if let Some(start) = next {
                    host.discover_characteristics(now, *start, end)?;
                } else {
                    if self.map_handle == 0 || self.inputs.is_empty() {
                        return Err(Error::Unsupported);
                    }
                    self.stage = Stage::Map;
                    host.read(now, self.map_handle)?;
                }
            }
            (Stage::Map, GattEvent::Read { handle, value })
                if *handle == self.map_handle && self.map.is_empty() =>
            {
                self.map_chunk(host, now, value)?;
            }
            (
                Stage::Map,
                GattEvent::Blob {
                    handle,
                    offset,
                    value,
                },
            ) if *handle == self.map_handle
                && *offset != 0
                && usize::from(*offset) == self.map.len() =>
            {
                self.map_chunk(host, now, value)?;
            }
            (Stage::Descriptors(i), GattEvent::Attributes { entries, next }) => {
                let input = &mut self.inputs[i];
                for &entry in entries {
                    input.descriptor(entry)?;
                }
                if let Some(start) = next {
                    host.discover_descriptors(now, *start, input.end)?;
                } else {
                    if input.reference == 0 || input.report.cccd == 0 {
                        return Err(Error::Unsupported);
                    }
                    self.stage = Stage::Reference(i);
                    host.read(now, input.reference)?;
                }
            }
            (Stage::Reference(i), GattEvent::Read { handle, value }) => {
                let input = &mut self.inputs[i];
                let &[id, 1] = value.as_slice() else {
                    return Err(Error::Unsupported);
                };
                if *handle != input.reference {
                    return Err(Error::Malformed);
                }
                input.report.reference = [id, 1];
                if i + 1 == self.inputs.len() {
                    return Ok(true);
                }
                self.descriptors(host, now, i + 1)?;
            }
            _ => return Err(Error::Malformed),
        }
        Ok(false)
    }

    fn characteristic(&mut self, entry: Attribute, start: u16, end: u16) -> Result<(), Error> {
        let Attribute::Characteristic {
            declaration,
            properties,
            value,
            uuid,
        } = entry
        else {
            return Err(Error::Malformed);
        };
        if declaration <= start || declaration >= value || value > end {
            return Err(Error::Malformed);
        }
        // Even an unrelated characteristic on the next page closes the
        // preceding descriptor range. Never borrow another report's CCCD.
        if let Some(last) = self.inputs.last_mut() {
            last.end = last.end.min(declaration - 1);
        }
        match assigned(uuid) {
            Some(REPORT_MAP) => {
                if self.map_handle != 0 || properties & READ == 0 {
                    return Err(Error::Invalid);
                }
                self.map_handle = value;
            }
            Some(REPORT) => {
                if properties & READ == 0 || properties & INDICATE != 0 {
                    return Err(Error::Unsupported);
                }
                // Output and feature reports are writable, not notifiable.
                if properties & NOTIFY == 0 {
                    return if properties & WRITE != 0 {
                        Ok(())
                    } else {
                        Err(Error::Unsupported)
                    };
                }
                if self.inputs.len() == 2 {
                    return Err(Error::Unsupported);
                }
                self.inputs.push(Input {
                    report: Report {
                        value,
                        cccd: 0,
                        reference: [0; 2],
                    },
                    end,
                    reference: 0,
                });
            }
            _ => {}
        }
        Ok(())
    }

    fn map_chunk(&mut self, host: &mut Host, now: u64, value: &[u8]) -> Result<(), Error> {
        let full = usize::from(host.mtu()) - 1;
        if value.len() > full || value.len() > MAX_MAP - self.map.len() {
            return Err(Error::Overflow);
        }
        self.map.extend_from_slice(value);
        if value.len() == full && self.map.len() < MAX_MAP {
            host.read_blob(now, self.map_handle, self.map.len() as u16)
        } else if self.map.is_empty() {
            Err(Error::Malformed)
        } else {
            self.descriptors(host, now, 0)
        }
    }

    fn descriptors(&mut self, host: &mut Host, now: u64, i: usize) -> Result<(), Error> {
        let input = &self.inputs[i];
        if input.end.saturating_sub(input.report.value) < 2 {
            return Err(Error::Invalid);
        }
        self.stage = Stage::Descriptors(i);
        host.discover_descriptors(now, input.report.value + 1, input.end)
    }
}

impl Input {
    fn descriptor(&mut self, entry: Attribute) -> Result<(), Error> {
        let Attribute::Descriptor { handle, uuid } = entry else {
            return Err(Error::Malformed);
        };
        if handle <= self.report.value
            || handle > self.end
            || handle == self.report.cccd
            || handle == self.reference
        {
            return Err(Error::Malformed);
        }
        match assigned(uuid) {
            Some(CCCD) if self.report.cccd == 0 => self.report.cccd = handle,
            Some(REFERENCE) if self.reference == 0 => self.reference = handle,
            Some(CCCD | REFERENCE | 0x2800..=0x2803) => return Err(Error::Invalid),
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
