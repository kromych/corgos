//! HID over GATT Report Host, one keyboard and one relative mouse.
//!
//! Keep the connection identity with every event all the way to the input
//! service. Wireless input cannot supply local consent. Only the security
//! manager grants link trust after the controller confirms encryption.
use super::*;
use corgos_abi::input::InputEvent;
use corgos_usb::hid::{HidKbdState, HidMouseLayout};

mod map;
pub mod remote;
#[cfg(test)]
mod tests;

/// Only the host security manager may set these properties. Neither a device
/// name nor a completed ATT write establishes any of them.
#[derive(Default)]
pub(super) struct LinkSecurity {
    encrypted: bool,
    authenticated: bool,
    bonded: bool,
}

impl LinkSecurity {
    pub(super) fn authenticated() -> Self {
        Self {
            encrypted: true,
            authenticated: true,
            bonded: true,
        }
    }

    fn allows_input(&self) -> bool {
        self.encrypted && self.authenticated && self.bonded
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Consent {
    LocalConsole(ConnectionId),
    Wireless,
    Denied,
}

/// Report value and Client Characteristic Configuration handles with the
/// two-byte Report Reference descriptor value, report ID then report type.
#[derive(Clone, Copy, Debug)]
pub struct Report {
    pub value: u16,
    pub cccd: u16,
    pub reference: [u8; 2],
}

enum Decoder {
    Keyboard(HidKbdState),
    Mouse(HidMouseLayout, u8),
}

struct Binding {
    report: Report,
    len: usize,
    decoder: Decoder,
}

impl Binding {
    fn input(&mut self, data: &[u8], output: &mut Vec<InputEvent>) -> bool {
        if data.len() != self.len {
            return false;
        }
        match &mut self.decoder {
            Decoder::Keyboard(state) => {
                // Reserved byte, rollover codes, modifier usages in the key
                // array and repeated usages cannot form a valid transition.
                if data[1] != 0
                    || data[2..].iter().enumerate().any(|(i, &usage)| {
                        usage != 0
                            && (!(4..0xe0).contains(&usage) || data[2..i + 2].contains(&usage))
                    })
                {
                    return false;
                }
                state.feed_report(data, output);
            }
            Decoder::Mouse(layout, buttons) => {
                // HOGP carries the report ID in the descriptor. Restore the
                // prefix expected by the USB HID parser only when numbered.
                if let Some(id) = layout.report_id {
                    let mut report = [0; 65];
                    report[0] = id;
                    report[1..=self.len].copy_from_slice(data);
                    layout.decode(&report[..=self.len], output);
                } else {
                    layout.decode(data, output);
                }
                let Some(motion) = output.first() else {
                    return false;
                };
                *buttons = motion.flags;
            }
        }
        true
    }

    fn release(&mut self, out: &mut Vec<InputEvent>) {
        match &mut self.decoder {
            Decoder::Keyboard(state) => state.feed_report(&[0; 8], out),
            Decoder::Mouse(_, buttons) if *buttons != 0 => {
                out.push(InputEvent::mouse_move(0, 0, 0));
                *buttons = 0;
            }
            _ => {}
        }
    }
}

/// Keep source attribution even for synthetic releases during teardown.
#[derive(Debug)]
pub struct WirelessInput {
    pub source: ConnectionId,
    pub events: Vec<InputEvent>,
    pub revoked: bool,
}

pub struct Profile {
    connection: ConnectionId,
    reports: Vec<Binding>,
}

impl Profile {
    /// Use a complete Report Map from a single HID service. Supply only
    /// input reports. Output and feature reports are unsupported.
    pub fn bind(
        host: &Host,
        consent: Consent,
        report_map: &[u8],
        reports: &[Report],
    ) -> Result<Self, Error> {
        let connection = host.connection().ok_or(Error::Detached)?;
        if consent != Consent::LocalConsole(connection) {
            return Err(Error::Denied);
        }
        if !host.security.allows_input() {
            return Err(Error::PairingRequired);
        }
        if !(1..=2).contains(&reports.len()) {
            return Err(Error::Invalid);
        }
        let mut bindings: Vec<Binding> = Vec::new();
        for &report in reports {
            if report.value == 0 || report.cccd <= report.value || report.reference[1] != 1 {
                return Err(Error::Invalid);
            }
            let (decoder, len) = map::decode(report_map, report.reference[0])?;
            if len > host.mtu() as usize - 3
                || bindings.iter().any(|b| {
                    let r = b.report;
                    [r.value, r.cccd]
                        .iter()
                        .any(|&h| h == report.value || h == report.cccd)
                        || r.reference == report.reference
                        || core::mem::discriminant(&b.decoder) == core::mem::discriminant(&decoder)
                })
            {
                return Err(Error::Invalid);
            }
            bindings.push(Binding {
                report,
                len,
                decoder,
            });
        }
        Ok(Self {
            connection,
            reports: bindings,
        })
    }

    fn current(&self, host: &Host) -> bool {
        host.connection() == Some(self.connection)
            && host.security.allows_input()
            && !self.reports.is_empty()
    }

    /// Schedule one CCCD write. Repeat after each success until true.
    pub fn subscribe(&self, host: &mut Host, now_ms: u64) -> Result<bool, Error> {
        if !self.current(host) {
            return Err(Error::Denied);
        }
        for binding in &self.reports {
            let Report { value, cccd, .. } = binding.report;
            if !host.att.notifying(value, cccd) {
                host.subscribe(now_ms, value, cccd, Subscription::Notify)?;
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Process each host event before starting another connection. A malformed
    /// report revokes the profile and releases held input exactly once.
    pub fn on_event(&mut self, host: &Host, event: &Event, now_ms: u64) -> WirelessInput {
        if !self.current(host) || matches!(event, Event::Disconnected(_) | Event::Error(_)) {
            return self.revoke(now_ms);
        }
        let mut events = Vec::new();
        if let Event::Gatt(GattEvent::Notification {
            connection,
            handle,
            value,
        }) = event
        {
            if *connection == self.connection {
                if let Some(binding) = self.reports.iter_mut().find(|b| b.report.value == *handle) {
                    if !host.att.notifying(*handle, binding.report.cccd)
                        || !binding.input(value, &mut events)
                    {
                        return self.revoke(now_ms);
                    }
                }
            }
        } else if let Event::Gatt(GattEvent::Subscribed { handle, mode }) = event {
            if *mode != Subscription::Notify
                && self.reports.iter().any(|b| b.report.value == *handle)
            {
                return self.revoke(now_ms);
            }
        }
        self.output(events, now_ms)
    }

    /// Call on consent withdrawal, logout, bond deletion or adapter detach,
    /// even when the transport can deliver no final disconnection event.
    pub fn revoke(&mut self, now_ms: u64) -> WirelessInput {
        let mut events = Vec::new();
        for mut binding in self.reports.drain(..) {
            binding.release(&mut events);
        }
        self.output(events, now_ms)
    }

    fn output(&self, mut events: Vec<InputEvent>, now_ms: u64) -> WirelessInput {
        for event in &mut events {
            event.timestamp_ms = now_ms as u32;
        }
        WirelessInput {
            source: self.connection,
            events,
            revoked: self.reports.is_empty(),
        }
    }
}
