//! Single-client control snapshots and bounded transport scheduling.
//! The owner serializes calls and sleeps for wait_ms() between wakeups.
use crate::{Address, Error, Event, GattEvent, Host, State, Subscription, Tx};
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;
use corgos_abi::{bt_control as ctl, bt_usb, ipc::IpcMsg, posix::*};

mod input;
mod radios;
pub use radios::Radios;

pub enum Rx {
    Event(Vec<u8>),
    Acl(Vec<u8>),
}

pub trait Transport {
    fn static_address(&self) -> Option<[u8; 6]> {
        None
    }
    fn bind_input(&mut self, _source: crate::ConnectionId) -> Result<(), i32> {
        Err(-EOPNOTSUPP)
    }
    fn input(&mut self, _update: &crate::hid::WirelessInput) -> Result<(), i32> {
        Err(-EOPNOTSUPP)
    }
    fn unbind_input(&mut self) {}
    /// Only real transports with OS entropy may initiate pairing.
    fn entropy(&mut self, _bytes: &mut [u8; 48]) -> Result<(), i32> {
        Err(-EOPNOTSUPP)
    }

    /// Cached descriptors only. The boolean signals a bounded, truncated list.
    fn controllers(&self) -> Result<(Vec<bt_usb::Controller>, bool), i32>;
    /// Return the physical enumeration ID actually leased, never a fallback.
    fn attach(&mut self, vid: u16, pid: u16, id: u64) -> Result<u64, i32>;
    fn boot(&mut self, _vid: u16, _pid: u16, _id: u64, _program: bool) -> Result<u64, i32> {
        Err(-EOPNOTSUPP)
    }
    fn boot_status(&mut self) -> Result<(u64, String), i32> {
        Err(-EOPNOTSUPP)
    }
    fn detach(&mut self) -> Result<(), i32>;
    /// EBUSY and EAGAIN are safe only for packets never submitted.
    fn send(&mut self, packet: &Tx) -> Result<(), i32>;
    fn recv(&mut self) -> Result<Option<Rx>, i32>;
}

struct Adapter {
    generation: u64,
    id: u64,
    vid: u16,
    pid: u16,
}

struct Preparing {
    program: bool,
    deadline: u64,
}

struct Cleanup {
    deadline: u64,
    reason: String,
    reset: Reset,
}

enum Reset {
    NotNeeded,
    Waiting,
    Confirmed,
    Unknown,
}

pub struct Control<T> {
    usb: T,
    adapter: Option<Adapter>,
    cleanup: Option<Cleanup>,
    preparing: Option<Preparing>,
    firmware: String,
    input: Option<crate::hid::remote::Remote>,
    private_link: bool,
    host: Host,
    pending: Option<Tx>,
    last: String,
    result: String,
    snapshot: String,
    serial: u64,
    stats: radios::Stats,
}

fn errno(e: Error) -> i32 {
    -match e {
        Error::Busy => EBUSY,
        Error::Detached | Error::Stale => ENODEV,
        Error::Invalid => EINVAL,
        Error::Overflow => ENOSPC,
        Error::PairingRequired | Error::Denied => EACCES,
        Error::Unsupported => EOPNOTSUPP,
        Error::Timeout => ETIMEDOUT,
        _ => EIO,
    }
}

fn address(out: &mut String, peer: Address) {
    let [f, e, d, c, b, a] = peer.bytes;
    let kind = if peer.random { "random" } else { "public" };
    let _ = write!(
        out,
        "{a:02X}:{b:02X}:{c:02X}:{d:02X}:{e:02X}:{f:02X} {kind}"
    );
}

fn describe(event: GattEvent) -> String {
    let mut out = String::new();
    match event {
        GattEvent::Attributes { entries, next } => {
            for entry in entries {
                let _ = writeln!(out, "{entry:?}");
            }
            if let Some(start) = next {
                let _ = write!(out, "continue from {start}");
            } else {
                out.push_str("end of range");
            }
        }
        GattEvent::Read { handle, value } | GattEvent::Notification { handle, value, .. } => {
            let _ = write!(out, "handle {handle}");
            for byte in value {
                let _ = write!(out, " {byte:02x}");
            }
        }
        event => {
            let _ = write!(out, "{event:?}");
        }
    }
    out
}

impl<T: Transport> Control<T> {
    pub fn new(usb: T) -> Self {
        Self {
            usb,
            adapter: None,
            cleanup: None,
            preparing: None,
            firmware: String::new(),
            input: None,
            private_link: false,
            host: Host::new(),
            pending: None,
            last: String::new(),
            result: String::new(),
            snapshot: String::new(),
            serial: 0,
            stats: radios::Stats::default(),
        }
    }

    /// Detached daemons sleep indefinitely. An idle attachment checks for
    /// unplug once per second, comfortably below the USB lease deadline.
    pub fn wait_ms(&self, now: u64) -> u64 {
        if let Some(cleanup) = self.cleanup.as_ref() {
            return cleanup.deadline.saturating_sub(now).clamp(1, 5);
        }
        if self.preparing.is_some() {
            return 50;
        }
        let interval = match self.host.state() {
            State::Detached => return 0,
            State::Ready => 1_000,
            State::Connected | State::Scanning | State::Advertising => 10,
            _ => 5,
        };
        self.host
            .deadline_ms()
            .map_or(interval, |d| d.saturating_sub(now).clamp(1, interval))
    }

    fn attach(&mut self, now: u64, vid: u16, pid: u16, id: u64, op: u64) -> Result<(), i32> {
        if self.adapter.is_some() {
            return Err(-EBUSY);
        }
        let selected = if op == ctl::ATTACH {
            self.usb.attach(vid, pid, id)?
        } else {
            self.usb.boot(vid, pid, id, op == ctl::INITIALIZE)?
        };
        if selected == 0 || (id != 0 && selected != id) {
            let _ = self.usb.detach();
            return Err(-EIO);
        }
        self.firmware.clear();
        let generation = if op != ctl::ATTACH {
            self.preparing = Some(Preparing {
                program: op == ctl::INITIALIZE,
                deadline: now.saturating_add(95_000),
            });
            0
        } else {
            match self
                .host
                .attach_with_address(now, self.usb.static_address())
            {
                Ok(id) => id,
                Err(e) => {
                    let _ = self.usb.detach();
                    return Err(errno(e));
                }
            }
        };
        self.stats = radios::Stats::default();
        self.adapter = Some(Adapter {
            generation,
            id: selected,
            vid,
            pid,
        });
        self.last.clear();
        self.result.clear();
        Ok(())
    }

    fn check_firmware(&mut self, now: u64, clock: &impl Fn() -> u64) {
        let Some(prep) = self.preparing.take() else {
            return;
        };
        let result = if now >= prep.deadline {
            Err(-ETIMEDOUT)
        } else {
            self.usb.boot_status()
        };
        let now = clock();
        let probe_ok = !prep.program && matches!(result, Ok((bt_usb::COMPLETE, _)));
        let reason = match result {
            Ok((state, info)) => {
                self.firmware = info;
                match state {
                    bt_usb::PENDING => {
                        self.preparing = Some(prep);
                        return;
                    }
                    bt_usb::COMPLETE if prep.program => match self
                        .host
                        .attach_with_address(now, self.usb.static_address())
                    {
                        Ok(generation) => {
                            if let Some(a) = &mut self.adapter {
                                a.generation = generation;
                            }
                            return;
                        }
                        Err(e) => format!("Host start failed {e:?}"),
                    },
                    bt_usb::COMPLETE => "Probe complete".into(),
                    _ => "Firmware failed".into(),
                }
            }
            Err(code) => format!("Firmware USB error {code}"),
        };
        if !probe_ok {
            self.stats.errors += 1;
        }
        self.cleanup = Some(Cleanup {
            deadline: now.saturating_add(crate::COMMAND_MS),
            reason,
            reset: Reset::NotNeeded,
        });
    }

    fn forget_transport(&mut self) {
        self.private_link = false;
        debug_assert!(self.input.is_none());
        if let Some(adapter) = self.adapter.take() {
            if adapter.generation != 0 {
                let _ = self.host.detach(adapter.generation);
            }
        }
        self.pending = None;
        self.result.clear();
        self.snapshot.clear();
    }

    fn detach(&mut self) -> Result<(), i32> {
        if self.adapter.is_none() {
            return Err(-ENODEV);
        }
        if self.host.state() != State::Ready {
            return Err(-EBUSY);
        }
        let released = self.usb.detach();
        if released == Err(-EBUSY) {
            return released;
        }
        self.forget_transport();
        self.last = match released {
            Ok(()) => String::new(),
            Err(err) => format!("USB release error {err}"),
        };
        released
    }

    fn drain(&mut self, now: u64) {
        while let Some(event) = self.host.pop_event() {
            if self.private_link {
                self.input_event(&event, now);
                // HID values and notifications are never a command result.
                // Suppress them until disconnection even after revocation.
                if matches!(event, Event::Gatt(_)) {
                    continue;
                }
                if matches!(event, Event::Disconnected(_)) {
                    self.private_link = false;
                }
            }
            match event {
                Event::Gatt(gatt) => self.result = describe(gatt),
                Event::Disconnected(reason) => {
                    self.result.clear();
                    self.last = format!("disconnect reason 0x{reason:02x}");
                }
                Event::Error(e) => {
                    self.last = format!("{e:?}");
                    if let Some(t) = self.host.timeout.as_ref().filter(|_| e == Error::Timeout) {
                        let _ = write!(self.last, " in {:?} credits={}", t.phase, t.credits);
                        if let Some((op, sent)) = t.command {
                            let _ = write!(self.last, " command=0x{op:04x} sent={sent}");
                        }
                        for (kind, (received, expected)) in [("event", t.event), ("acl", t.acl)] {
                            if received != 0 {
                                let _ = write!(self.last, " {kind}={received}/{}", expected.unwrap_or(0));
                            }
                        }
                    }
                    self.result = self.last.clone();
                }
                event => self.last = format!("{event:?}"),
            }
        }
    }

    // On 33fa:0010 a legacy advertising report or Read Local Extended
    // Features reply ending on a 16-byte USB packet boundary can have a
    // one-byte zero trailer. Only inspect the start of a whole transfer
    // while the event stream is aligned. Never search for a header.
    fn usb_event<'a>(&self, transfer: &'a [u8]) -> &'a [u8] {
        let ([0x3e, len, 0x02, .., 0] | [0x0e, len @ 14, _, 0x04, 0x10, 0, .., 0]) = transfer
        else {
            return transfer;
        };
        let size = 2 + usize::from(*len);
        if size.is_multiple_of(16)
            && transfer.len() == size + 1
            && self.host.event_rx.data.is_empty()
            && self
                .adapter
                .as_ref()
                .is_some_and(|a| (a.vid, a.pid) == (0x33fa, 0x0010))
        {
            &transfer[..size]
        } else {
            transfer
        }
    }

    fn step(&mut self, id: u64, now: u64, clock: &impl Fn() -> u64) -> Result<bool, i32> {
        self.host.tick(now);
        self.drain(now);
        if self.private_link && self.host.state() == State::Connected {
            if self.host.pairing_status() != crate::PairStatus::Authenticated {
                self.stop_input(now);
            }
            if self.input.is_none() && self.host.command.is_none() {
                self.host.disconnect(now).map_err(errno)?;
            }
        }
        if self.host.state() == State::Fault {
            return Err(-EIO);
        }
        if self.host.state() != State::Connected && matches!(self.pending, Some(Tx::Acl(_))) {
            self.pending = None;
        }
        if self.pending.is_none() {
            self.pending = self.host.take_tx(now);
        }
        let mut sent = false;
        if let Some(tx) = self.pending.as_ref() {
            match self.usb.send(tx) {
                Ok(()) => {
                    self.stats.tx += 1;
                    self.stats.last_progress = Some(now);
                    if matches!(tx, Tx::Command(_)) {
                        self.stats.command_since = Some(now);
                        self.stats.commands += 1;
                    }
                    self.pending = None;
                    sent = true;
                }
                Err(e) if e == -EBUSY || e == -EAGAIN => {
                    self.stats.busy += 1;
                    if let Some(Tx::Command(bytes)) = self.pending.as_mut() {
                        self.host
                            .retry_command(core::mem::take(bytes))
                            .map_err(errno)?;
                        self.pending = None;
                    }
                }
                Err(e) => return Err(e),
            }
        }
        let rx = self.usb.recv()?;
        let now = clock();
        let result = match rx {
            None => return Ok(sent),
            Some(Rx::Event(frame)) => {
                let event = self.usb_event(&frame);
                self.host.feed_event(id, now, event)
            }
            Some(Rx::Acl(frame)) => self.host.feed_acl(id, now, &frame),
        };
        self.drain(now);
        result.map_err(errno)?;
        self.stats.rx += 1;
        self.stats.last_progress = Some(now);
        if self.host.command.as_ref().is_none_or(|cmd| !cmd.sent) {
            if let Some(start) = self.stats.command_since.take() {
                self.stats.max_ack = self.stats.max_ack.max(now.saturating_sub(start));
            }
        }
        Ok(true)
    }

    /// Dropping USB pipes alone does not stop a radio. If the HCI stream
    /// is still usable, reset once and wait for its Command Complete before
    /// giving up the lease. A failed IPC call may already have had effects.
    fn close_after_fault(&mut self, previous: State, code: i32, now: u64) {
        self.stop_input(now);
        let reason = if self.host.state() == State::Fault {
            core::mem::take(&mut self.last)
        } else {
            format!("USB error {code}")
        };
        self.pending = None;
        let reset = if matches!(previous, State::Ready | State::Initializing) {
            Reset::NotNeeded
        } else if self.host.state() == State::Fault && self.host.credits != 0 {
            self.host.state = State::Resetting;
            self.host.issue(now, crate::hci::RESET, &[]);
            Reset::Waiting
        } else {
            Reset::Unknown
        };
        self.cleanup = Some(Cleanup {
            deadline: now.saturating_add(crate::COMMAND_MS),
            reason,
            reset,
        });
    }

    fn cleanup(&mut self, id: u64, now: u64, clock: &impl Fn() -> u64) {
        let Some(mut close) = self.cleanup.take() else {
            return;
        };
        if matches!(close.reset, Reset::Waiting) {
            if now >= close.deadline || self.step(id, now, clock).is_err() {
                close.reset = Reset::Unknown;
            } else if self.host.state() == State::Ready {
                close.reset = Reset::Confirmed;
            } else {
                self.cleanup = Some(close);
                return;
            }
        }
        // A completed HCI event may arrive before the USB Status Stage.
        let released = self.usb.detach();
        if released == Err(-EBUSY) && now < close.deadline {
            self.cleanup = Some(close);
            return;
        }
        self.last = close.reason;
        match close.reset {
            Reset::Confirmed => self.last.push_str(", controller reset confirmed"),
            Reset::NotNeeded => {}
            _ => self.last.push_str(", radio state unconfirmed"),
        }
        if let Err(err) = released {
            let _ = write!(self.last, ", USB release error {err}");
        }
        self.forget_transport();
    }

    /// Limit each turn so a controller producing continuous events leaves
    /// time for client cancellation and other USB endpoints.
    pub fn pump(&mut self, now: u64) {
        self.pump_until(now, u64::MAX, &|| now)
    }

    fn pump_until(&mut self, start: u64, stop: u64, clock: &impl Fn() -> u64) {
        let Some(id) = self.adapter.as_ref().map(|a| a.generation) else {
            return;
        };
        if self.preparing.is_some() {
            self.check_firmware(start, clock);
            return;
        }
        if self.cleanup.is_some() {
            self.cleanup(id, start, clock);
            return;
        }
        for turn in 0..4 {
            let now = if turn == 0 { start } else { clock() };
            if now >= stop {
                break;
            }
            let previous = self.host.state();
            match self.step(id, now, clock) {
                Ok(true) => {}
                Ok(false) => break,
                Err(code) => {
                    self.stats.errors += 1;
                    self.stats.command_since = None;
                    let end = clock();
                    self.close_after_fault(previous, code, end);
                    if end < stop {
                        self.cleanup(id, end, clock);
                    }
                    break;
                }
            }
        }
    }

    fn status(&self) -> String {
        if let Some(close) = self.cleanup.as_ref() {
            return format!("Releasing adapter after {}", close.reason);
        }
        let mut out = match &self.preparing {
            Some(p) if p.program => "Loading".into(),
            Some(_) => "Probing".into(),
            None => format!("{:?}", self.host.state()),
        };
        if let Some(a) = &self.adapter {
            let _ = write!(out, " {:04x}:{:04x}", a.vid, a.pid);
            let c = self.host.controller();
            if c.hci_version != 0 {
                let _ = write!(
                    out,
                    " HCI {} revision 0x{:04x} manufacturer 0x{:04x} subversion 0x{:04x}",
                    c.hci_version, c.revision, c.manufacturer, c.subversion
                );
            }
            let _ = write!(out, " ID {}", a.id);
            if c.address != [0; 6] {
                out.push_str(" local ");
                address(&mut out, self.host.local_address());
            }
            if let Some(peer) = self.host.peer() {
                out.push('\n');
                address(&mut out, peer);
                let _ = write!(out, " ATT MTU {}", self.host.mtu());
                out.push_str(if self.host.is_peripheral() {
                    " peripheral"
                } else {
                    " central"
                });
                match self.host.pairing_status() {
                    crate::PairStatus::Compare(n) => {
                        let _=write!(out,"\nCompare {n:06} on both devices. Confirm only if equal, otherwise reject.");
                    }
                    phase => {
                        let _ = write!(out, "\nSecurity {phase:?}");
                    }
                }
            }
            if let Some(input) = &self.input {
                out.push_str(if input.active() {
                    "\nDesktop input enabled"
                } else {
                    "\nDiscovering HID reports"
                });
            }
            if let Some(peer) = self.host.bond() {
                out.push_str("\nVolatile bond ");
                address(&mut out, peer);
            }
        }
        if !self.firmware.is_empty() {
            let _ = write!(out, "\nfirmware {}", self.firmware);
        }
        if !self.last.is_empty() {
            let _ = write!(out, "\nlast event {}", self.last);
        }
        out
    }

    fn controllers(&self) -> Result<String, i32> {
        let (rows, truncated) = self.usb.controllers()?;
        if rows.len() > bt_usb::MAX_CONTROLLERS {
            return Err(-EIO);
        }
        if rows.is_empty() {
            return Ok("no compatible USB Bluetooth controllers".into());
        }
        let mut out = String::new();
        for row in rows {
            let _ = write!(
                out,
                "ID {} {:04x}:{:04x} bus {} slot {} port {}",
                row.id, row.vid, row.pid, row.bus, row.slot, row.port,
            );
            let mut route = row.route;
            while route != 0 {
                let _ = write!(out, ".{}", route & 15);
                route >>= 4;
            }
            if self.adapter.as_ref().is_some_and(|a| a.id == row.id) {
                out.push_str(" [attached]");
            }
            out.push('\n');
        }
        if truncated {
            out.push_str("controller list truncated");
        }
        Ok(out)
    }

    fn devices(&self) -> String {
        let mut out = String::new();
        for d in self.host.devices() {
            address(&mut out, d.address);
            if let Some(power) = d.rssi {
                let _ = write!(out, " {power} dBm");
            }
            if d.connectable {
                out.push_str(" connectable");
            }
            if let Some(name) = d.name() {
                out.push(' ');
                for c in name.chars() {
                    out.push(if c.is_ascii_graphic() || c == ' ' {
                        c
                    } else {
                        '?'
                    });
                }
            }
            out.push('\n');
        }
        if out.is_empty() {
            out.push_str("no devices");
        }
        out
    }

    fn execute(&mut self, msg: &IpcMsg, now: u64) -> Result<String, i32> {
        let [op, a, b, c, _, _] = msg.words;
        match op {
            ctl::SELFTEST => {
                crate::self_test().map_err(errno)?;
                return Ok("bluetoothd selftest passed (software controller)".into());
            }
            ctl::STATUS => return Ok(self.status()),
            ctl::STATS => return Ok(self.stats.report(now)),
            ctl::CONTROLLERS => return self.controllers(),
            _ if self.cleanup.is_some() || self.preparing.is_some() => return Err(-EBUSY),
            ctl::ATTACH | ctl::PROBE | ctl::INITIALIZE => {
                self.attach(now, a as u16, b as u16, c, op)?
            }
            ctl::DETACH => self.detach()?,
            _ if self.adapter.is_none() => return Err(-ENODEV),
            ctl::DEVICES => return Ok(self.devices()),
            ctl::HID_OFF if self.input.is_some() => self.stop_input(now),
            ctl::HID_OFF => return Err(-ENODATA),
            ctl::DISCONNECT if self.private_link => self.stop_input(now),
            ctl::FORGET if self.private_link => {
                self.stop_input(now);
                self.host.forget(now).map_err(errno)?;
            }
            _ if self.private_link => return Err(-EBUSY),
            ctl::HID_ON => self.start_input(a, b, now)?,
            ctl::ADVERTISE => self.host.advertise(now, a as u32 * 1000).map_err(errno)?,
            ctl::PAIR => {
                let mut entropy = zeroize::Zeroizing::new([0u8; 48]);
                self.usb.entropy(&mut entropy)?;
                self.host.pair(now, *entropy).map_err(errno)?;
            }
            ctl::CONFIRM => self.host.compare(now, Some(a as u32)).map_err(errno)?,
            ctl::REJECT => self.host.compare(now, None).map_err(errno)?,
            ctl::FORGET => self.host.forget(now).map_err(errno)?,
            ctl::ENCRYPT => self.host.start_encryption(now).map_err(errno)?,
            ctl::CANCEL if self.host.state() == State::Connected => {
                self.host.compare(now, None).map_err(errno)?
            }
            ctl::SCAN => self.host.scan(now, a as u32 * 1000).map_err(errno)?,
            ctl::CANCEL => self.host.cancel(now).map_err(errno)?,
            ctl::CONNECT => {
                self.result.clear();
                let mut bytes = [0; 6];
                bytes.copy_from_slice(&a.to_le_bytes()[..6]);
                self.host
                    .connect(
                        now,
                        Address {
                            bytes,
                            random: b != 0,
                        },
                    )
                    .map_err(errno)?;
            }
            ctl::DISCONNECT => self.host.disconnect(now).map_err(errno)?,
            ctl::RESULT if !self.result.is_empty() => return Ok(self.result.clone()),
            ctl::RESULT => return Err(-ENODATA),
            _ if self.host.state() != State::Connected => return Err(-ENOTCONN),
            _ => {
                let start = a as u16;
                let end = b as u16;
                match op {
                    ctl::SERVICES => self.host.discover_services(now, start, end),
                    ctl::CHARACTERISTICS => self.host.discover_characteristics(now, start, end),
                    ctl::DESCRIPTORS => self.host.discover_descriptors(now, start, end),
                    ctl::READ => self.host.read(now, start),
                    ctl::SUBSCRIBE => self.host.subscribe(
                        now,
                        start,
                        end,
                        match c {
                            1 => Subscription::Notify,
                            2 => Subscription::Indicate,
                            _ => Subscription::Off,
                        },
                    ),
                    _ => return Err(-EINVAL),
                }
                .map_err(errno)?;
                self.result = String::from("pending");
                return Ok("GATT request queued. Run btctl result to inspect the reply.".into());
            }
        }
        Ok(self.status())
    }

    pub fn handle(&mut self, msg: &IpcMsg, now: u64) -> Result<IpcMsg, i32> {
        ctl::validate(msg)?;
        if msg.words[0] == ctl::MORE {
            return ctl::page(
                msg.words[1],
                self.serial,
                msg.words[2] as usize,
                self.snapshot.as_bytes(),
            );
        }
        let text = self.execute(msg, now)?;
        self.serial = self.serial.checked_add(1).ok_or(-EIO)?.max(now);
        self.snapshot = text;
        ctl::page(self.serial, self.serial, 0, self.snapshot.as_bytes())
    }
}

#[cfg(test)]
mod tests;
