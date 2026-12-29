//! Bluetooth Core Vol 4, Part E. Serialize commands even when the controller
//! offers several credits. Never retry an ambiguous command in the same epoch.
mod extended_reports;
#[cfg(test)]
mod extended_tests;
use super::peripheral::{
    ADV_DATA, ADV_ENABLE, ADV_PARAMS, EXT_ADV_DATA, EXT_ADV_ENABLE, EXT_ADV_PARAMS,
};
use super::*;
use alloc::vec;

pub(super) const RESET: u16 = 0x0c03;
const VERSION: u16 = 0x1001;
const FEATURES: u16 = 0x1003;
const HOST_LE: u16 = 0x0c6d;
const MASK: u16 = 0x0c01;
const LE_MASK: u16 = 0x2001;
const LE_FEATURES: u16 = 0x2003;
const ADDRESS: u16 = 0x1009;
const SET_RANDOM_ADDRESS: u16 = 0x2005;
const LE_BUFFER: u16 = 0x2002;
const SHARED_BUFFER: u16 = 0x1005;
const SCAN_PARAMS: u16 = 0x200b;
const SCAN_ENABLE: u16 = 0x200c;
const CREATE: u16 = 0x200d;
const EXT_SCAN_PARAMS: u16 = 0x2041;
const EXT_SCAN_ENABLE: u16 = 0x2042;
const EXT_CREATE: u16 = 0x2043;
const CANCEL: u16 = 0x200e;
const DISCONNECT: u16 = 0x0406;

pub(super) struct Command {
    pub(super) opcode: u16,
    pub queued: Option<Tx>,
    pub due: u64,
}

impl Command {
    pub(super) fn sent(&self) -> bool {
        self.queued.is_none()
    }
}

// Vol 6 Part B §4.5.2. The field is in 10 ms units.
pub(super) fn supervision_ms(bytes: &[u8]) -> Result<u64, Error> {
    let units = word(bytes);
    if !(10..=3200).contains(&units) {
        return Err(Error::Malformed);
    }
    Ok(u64::from(units) * 10)
}

impl Host {
    // Vol 4 Part E §3.1.1, Table 3.2 forbids mixing command families between
    // resets. The tested Barrot accepts legacy ADV_IND setup but stays
    // silent. Use extended commands for all three procedures on this
    // revision, only on LE 1M. No address changes during an attachment.
    pub(super) fn extended(&self) -> bool {
        let c = &self.controller;
        (c.manufacturer, c.revision, c.subversion) == (0x08e7, 0x0202, 0x0002)
            && c.le_features[1] & 0x10 != 0
            && self.static_address.is_none()
    }

    pub(super) fn issue(&mut self, now: u64, opcode: u16, params: &[u8]) {
        debug_assert!(self.command.is_none());
        let [lo, hi] = opcode.to_le_bytes();
        let mut bytes = vec![lo, hi, params.len() as u8];
        bytes.extend_from_slice(params);
        self.command = Some(Command {
            opcode,
            queued: Some(Tx::Command(bytes)),
            due: now.saturating_add(COMMAND_MS),
        });
    }

    /// Start a timed active scan. Duplicate addresses update the bounded
    /// inventory in place. The timer starts once scanning actually begins.
    pub fn scan(&mut self, now_ms: u64, duration_ms: u32) -> Result<(), Error> {
        self.expect(State::Ready)?;
        if !(1..=MAX_SCAN_MS).contains(&duration_ms) {
            return Err(Error::Invalid);
        }
        self.devices.clear();
        self.window_ms = duration_ms;
        self.state = State::StartingScan;
        // Active scan for 30 ms every 60 ms, no filter list.
        if self.extended() {
            self.issue(now_ms, EXT_SCAN_PARAMS, &[0, 0, 1, 1, 96, 0, 48, 0]);
        } else {
            let own = u8::from(self.static_address.is_some());
            self.issue(now_ms, SCAN_PARAMS, &[1, 96, 0, 48, 0, own, 0]);
        }
        Ok(())
    }

    fn scan_enable(&mut self, now: u64, enable: bool) {
        let flag = u8::from(enable);
        if self.extended() {
            self.issue(now, EXT_SCAN_ENABLE, &[flag, flag, 0, 0, 0, 0]);
        } else {
            self.issue(now, SCAN_ENABLE, &[flag, flag]);
        }
    }

    /// Initiate a connection to one peer using an explicit public or random address.
    pub fn connect(&mut self, now_ms: u64, address: Address) -> Result<(), Error> {
        self.expect(State::Ready)?;
        self.state = State::Connecting;
        self.peer = address;
        // 30–50 ms interval, zero latency, 4 s supervision.
        let link = [24, 0, 40, 0, 0, 0, 0x90, 1];
        if self.extended() {
            let mut params = [0; 26];
            params[2] = u8::from(address.random);
            params[3..9].copy_from_slice(&address.bytes);
            params[9..14].copy_from_slice(&[1, 96, 0, 48, 0]);
            params[14..22].copy_from_slice(&link);
            self.issue(now_ms, EXT_CREATE, &params);
        } else {
            let mut params = [0; 25];
            params[..6].copy_from_slice(&[96, 0, 48, 0, 0, u8::from(address.random)]);
            params[6..12].copy_from_slice(&address.bytes);
            params[12] = u8::from(self.static_address.is_some());
            params[13..21].copy_from_slice(&link);
            self.issue(now_ms, CREATE, &params);
        }
        Ok(())
    }

    pub fn cancel(&mut self, now_ms: u64) -> Result<(), Error> {
        let connecting = match self.state {
            State::StartingAdvertising | State::Advertising => {
                return self.stop_advertising(now_ms)
            }
            State::StartingScan | State::Scanning => false,
            State::Connecting => true,
            _ => return Err(Error::Busy),
        };
        self.procedure_due = None;
        if self.command.as_ref().is_some_and(|cmd| !cmd.sent()) {
            self.command = None;
            self.state = State::Ready;
            return self.emit(if connecting {
                Event::ConnectCancelled
            } else {
                Event::ScanStopped
            });
        }
        // An in-flight command must first consume its own event.
        self.state = if connecting {
            State::Cancelling
        } else {
            State::StoppingScan
        };
        if self.command.is_none() {
            if connecting {
                self.issue(now_ms, CANCEL, &[]);
            } else {
                self.scan_enable(now_ms, false);
            }
        }
        Ok(())
    }

    pub fn disconnect(&mut self, now_ms: u64) -> Result<(), Error> {
        self.expect(State::Connected)?;
        if self.command.is_some() {
            return Err(Error::Busy);
        }
        self.drop_link(now_ms);
        Ok(())
    }

    pub(super) fn drop_link(&mut self, now: u64) {
        self.pairing.clear_link();
        self.security = hid::LinkSecurity::default();
        self.state = State::Disconnecting;
        self.procedure_due = None;
        self.link = acl::Link::default();
        self.att = gatt::Client::default();
        if self.command.is_none() {
            let [lo, hi] = self.handle.expect("active connection").to_le_bytes();
            self.issue(now, DISCONNECT, &[lo, hi, 0x13]);
        }
    }

    pub(super) fn on_event(&mut self, now: u64, code: u8, data: &[u8]) -> Result<(), Error> {
        match code {
            0x0e if data.len() >= 3 => {
                self.completion(now, data[0], word(&data[1..]), false, &data[3..])
            }
            0x0f if data.len() == 4 => {
                self.completion(now, data[1], word(&data[2..]), true, &data[..1])
            }
            0x10 if data.len() == 1 => Err(Error::Controller(data[0])),
            0x08 => self.encryption_change(now, data),
            0x13 => self.on_completed(data),
            0x3e if !data.is_empty() => match data[0] {
                // Enhanced v1 shares the status, handle, role and peer prefix.
                // This host never enables controller address resolution.
                1 if !self.extended() && data.len() == 19 => {
                    self.connection_complete(now, &data[1..])
                }
                0x0a if self.extended() && data.len() == 31 => {
                    self.connection_complete(now, &data[1..])
                }
                1 | 0x0a => Err(Error::Malformed),
                3 if data.len() == 10 => {
                    if data[1] == 0 && self.handle == Some(word(&data[2..])) {
                        self.supervision_ms = supervision_ms(&data[8..])?;
                    }
                    Ok(())
                }
                3 => Err(Error::Malformed),
                5 => self.request_key(now, &data[1..]),
                2 if self.state == State::Scanning && !self.extended() => self.reports(&data[1..]),
                0x0d if self.state == State::Scanning && self.extended() => {
                    self.extended_reports(&data[1..])
                }
                _ => Ok(()),
            },
            0x05 if data.len() == 4 => {
                if self.handle != Some(word(&data[1..])) {
                    return Ok(());
                }
                if data[0] != 0 {
                    return Err(Error::Controller(data[0]));
                }
                self.handle = None;
                self.supervision_ms = 0;
                self.peripheral = false;
                self.pairing.clear_link();
                self.security = hid::LinkSecurity::default();
                self.procedure_due = None;
                self.link = acl::Link::default();
                self.att = gatt::Client::default();
                if self.command.as_ref().is_some_and(|cmd| cmd.sent()) {
                    // Retire the peer now. Only the command slot and its
                    // deadline survive until the outstanding reply arrives.
                    self.state = State::Disconnecting;
                } else {
                    self.command = None;
                    self.state = State::Ready;
                }
                self.emit(Event::Disconnected(data[3]))
            }
            0x05 | 0x0e | 0x0f | 0x10 | 0x3e => Err(Error::Malformed),
            _ => Ok(()),
        }
    }

    fn completion(
        &mut self,
        now: u64,
        credits: u8,
        op: u16,
        status_event: bool,
        data: &[u8],
    ) -> Result<(), Error> {
        if op == 0 {
            // HCI permits an unsolicited credit update with opcode zero.
            self.credits = credits;
            return Ok(());
        }
        if !self
            .command
            .as_ref()
            .is_some_and(|cmd| cmd.sent() && op == cmd.opcode)
        {
            return Ok(());
        }
        self.command = None;
        self.credits = credits;
        let (&status, body) = data.split_first().ok_or(Error::Malformed)?;
        if status == 0
            && status_event != matches!(op, CREATE | EXT_CREATE | DISCONNECT | pairing::ENABLE)
        {
            return Err(Error::Malformed);
        }
        if self.state == State::Resetting {
            if status != 0 {
                return Err(Error::Controller(status));
            }
            if op != RESET || !body.is_empty() {
                return Err(Error::Malformed);
            }
            self.state = State::Ready;
            return Ok(());
        }
        if self.state == State::Initializing {
            if status != 0 {
                return Err(Error::Controller(status));
            }
            return self.init_step(now, op, body);
        }

        // Peer disconnect or connection establishment can race a local request.
        if self.state == State::Disconnecting && self.handle.is_none() {
            self.state = State::Ready;
            return Ok(());
        }
        if matches!(
            op,
            ADV_PARAMS | ADV_DATA | ADV_ENABLE | EXT_ADV_PARAMS | EXT_ADV_DATA | EXT_ADV_ENABLE
        ) {
            // Set Extended Advertising Parameters returns selected TX power.
            if body.len() != usize::from(op == EXT_ADV_PARAMS) && !(status != 0 && body.is_empty())
            {
                return Err(Error::Malformed);
            }
            return self.advertising_complete(now, op, status);
        }
        if matches!(op, pairing::ENABLE | pairing::REPLY | pairing::NEGATIVE) {
            if status != 0 {
                return Err(Error::Controller(status));
            }
            return self.encryption_ack(op, body);
        }
        if op == CANCEL && self.handle.is_some() {
            self.drop_link(now);
            return Ok(());
        }
        // Match the actual wire opcode first. The two families then share
        // cancellation, error and deadline logic.
        let op = match op {
            EXT_SCAN_PARAMS => SCAN_PARAMS,
            EXT_SCAN_ENABLE => SCAN_ENABLE,
            EXT_CREATE => CREATE,
            _ => op,
        };
        if status != 0 {
            match op {
                CANCEL if status == 0x0c => {
                    // Creation is already complete. Its event still owns this attempt.
                    self.procedure_due = Some(now.saturating_add(COMMAND_MS));
                    return Ok(());
                }
                SCAN_PARAMS | CREATE => {}
                SCAN_ENABLE if self.state == State::StartingScan => {}
                _ => return Err(Error::Controller(status)),
            }
            self.state = State::Ready;
            return self.emit(Event::Error(Error::Controller(status)));
        }
        if !body.is_empty() {
            return Err(Error::Malformed);
        }
        match op {
            SCAN_PARAMS if self.state == State::StoppingScan => return self.scan_stopped(),
            SCAN_PARAMS => self.scan_enable(now, true),
            SCAN_ENABLE if self.state == State::StoppingScan && self.window_ms == 0 => {
                return self.scan_stopped()
            }
            SCAN_ENABLE if self.state == State::StoppingScan => {
                self.window_ms = 0;
                self.scan_enable(now, false);
            }
            SCAN_ENABLE => {
                self.state = State::Scanning;
                self.procedure_due = Some(now.saturating_add(self.window_ms as u64));
                self.window_ms = 0;
                self.emit(Event::ScanStarted)?;
            }
            CREATE if self.state == State::Cancelling => self.issue(now, CANCEL, &[]),
            CREATE => self.procedure_due = Some(now.saturating_add(CONNECT_MS)),
            // Core Vol 6 Part B §5.1.6. After successful Command Status,
            // LL termination can still take the active supervision timeout.
            // Allow one command budget for delivery without rearming on updates.
            DISCONNECT => {
                self.procedure_due = Some(now.saturating_add(self.supervision_ms + COMMAND_MS));
            }
            CANCEL => self.procedure_due = Some(now.saturating_add(COMMAND_MS)),
            _ => return Err(Error::Malformed),
        }
        Ok(())
    }

    fn scan_stopped(&mut self) -> Result<(), Error> {
        self.state = State::Ready;
        self.emit(Event::ScanStopped)
    }

    fn init_step(&mut self, now: u64, opcode: u16, data: &[u8]) -> Result<(), Error> {
        let ctrl = &mut self.controller;
        match (opcode, data.len()) {
            (RESET, 0) => self.issue(now, VERSION, &[]),
            (VERSION, 8) => {
                if data[0] < 6 {
                    return Err(Error::Unsupported);
                }
                ctrl.hci_version = data[0];
                ctrl.revision = word(&data[1..]);
                ctrl.manufacturer = word(&data[4..]);
                ctrl.subversion = word(&data[6..]);
                self.issue(now, FEATURES, &[]);
            }
            (FEATURES, 8) => {
                if data[4] & 0x40 == 0 {
                    return Err(Error::Unsupported);
                }
                // Advertise LE host support on dual-mode controllers only.
                if data[4] & 0x20 == 0 {
                    self.issue(now, HOST_LE, &[1, 0]);
                } else {
                    self.issue(now, LE_FEATURES, &[]);
                }
            }
            (HOST_LE, 0) => self.issue(now, LE_FEATURES, &[]),
            (LE_FEATURES, 8) => {
                ctrl.le_features.copy_from_slice(data);
                self.issue(now, ADDRESS, &[]);
            }
            (ADDRESS, 6) => {
                if data == [0; 6] || data == [0xff; 6] {
                    return Err(Error::Unsupported);
                }
                ctrl.address.copy_from_slice(data);
                if let Some(address) = self.static_address {
                    self.issue(now, SET_RANDOM_ADDRESS, &address);
                } else {
                    self.issue(now, LE_BUFFER, &[]);
                }
            }
            (SET_RANDOM_ADDRESS, 0) => self.issue(now, LE_BUFFER, &[]),
            (LE_BUFFER, 3) if word(data) == 0 => self.issue(now, SHARED_BUFFER, &[]),
            (LE_BUFFER, 3) | (SHARED_BUFFER, 7) => {
                ctrl.acl_length = word(data);
                ctrl.acl_packets = if opcode == LE_BUFFER {
                    data[2] as u16
                } else {
                    word(&data[3..])
                };
                if ctrl.acl_length == 0 || ctrl.acl_packets == 0 {
                    return Err(Error::Unsupported);
                }
                // Disconnection complete, encryption change, hardware error, LE meta event.
                self.issue(now, MASK, &[0x90, 0x80, 0, 0, 0, 0, 0, 0x20]);
            }
            // Link updates, LTK requests and one connection and report format.
            (MASK, 0) if self.extended() => {
                self.issue(now, LE_MASK, &[0x14, 0x12, 0, 0, 0, 0, 0, 0])
            }
            (MASK, 0) => self.issue(now, LE_MASK, &[0x17, 0, 0, 0, 0, 0, 0, 0]),
            (LE_MASK, 0) => {
                self.state = State::Ready;
                self.emit(Event::Ready)?;
            }
            _ => return Err(Error::Malformed),
        }
        Ok(())
    }

    fn connection_complete(&mut self, now: u64, data: &[u8]) -> Result<(), Error> {
        if !matches!(self.state, State::Connecting | State::Cancelling) {
            if matches!(self.state, State::Advertising | State::StoppingAdvertising)
                || (data[0] == 0 && data[3] == 1 && self.handle.is_none())
            {
                return self.incoming_connection(now, data);
            }
            return Ok(());
        }
        if self
            .command
            .as_ref()
            .is_some_and(|c| matches!(c.opcode, CREATE | EXT_CREATE))
        {
            // The mandatory Command Status must precede connection complete.
            return Ok(());
        }
        let cancelled = self.state == State::Cancelling;
        self.procedure_due = None;
        if self.command.as_ref().is_some_and(|c| !c.sent()) {
            self.command = None;
        }
        if data[0] != 0 {
            self.state = if self.command.is_some() {
                State::Disconnecting
            } else {
                State::Ready
            };
            return self.emit(if cancelled {
                Event::ConnectCancelled
            } else {
                Event::Error(Error::Controller(data[0]))
            });
        }
        let handle = word(&data[1..]);
        if handle > 0xeff {
            return Err(Error::Malformed);
        }
        self.supervision_ms = supervision_ms(&data[data.len() - 3..])?;
        self.handle = Some(handle);
        if cancelled
            || data[3] != 0
            || data[4] != self.peer.random as u8
            || data[5..11] != self.peer.bytes
        {
            self.drop_link(now);
            return self.emit(if cancelled {
                Event::ConnectCancelled
            } else {
                Event::Error(Error::Invalid)
            });
        }
        self.publish_link(false)
    }

    pub(super) fn publish_link(&mut self, peripheral: bool) -> Result<(), Error> {
        self.peripheral = peripheral;
        // An ACL completion can span a disconnect on the event endpoint.
        // Drain the rest of that frame even if the handle has been reused.
        self.acl_rx.discard = !self.acl_rx.data.is_empty();
        self.security = hid::LinkSecurity::default();
        self.sequence = self.sequence.checked_add(1).ok_or(Error::Overflow)?;
        self.state = State::Connected;
        self.emit(Event::Connected(self.peer))
    }

    fn reports(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let (&count, mut data) = bytes.split_first().ok_or(Error::Malformed)?;
        if !(1..=25).contains(&count) {
            return Err(Error::Malformed);
        }
        for _ in 0..count {
            if data.len() < 10 || data[0] > 4 || data[1] > 1 || data[8] > 31 {
                return Err(Error::Malformed);
            }
            let len = data[8] as usize;
            if data.len() < 10 + len {
                return Err(Error::Malformed);
            }
            let mut address = Address {
                random: data[1] == 1,
                ..Address::default()
            };
            address.bytes.copy_from_slice(&data[2..8]);
            self.report(
                address,
                data[9 + len] as i8,
                data[0] <= 1,
                data[0] == 4,
                &data[9..9 + len],
            );
            data = &data[10 + len..];
        }
        if data.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    fn report(
        &mut self,
        address: Address,
        rssi: i8,
        connectable: bool,
        response: bool,
        data: &[u8],
    ) {
        let dev = match self.devices.iter_mut().find(|d| d.address == address) {
            Some(d) => d,
            None => {
                if self.devices.len() >= MAX_DEVICES {
                    return;
                }
                self.devices.push(Device {
                    address,
                    connectable: false,
                    rssi: None,
                    advertising: Vec::new(),
                    response: Vec::new(),
                });
                self.devices.last_mut().unwrap()
            }
        };
        dev.rssi = (rssi != 127).then_some(rssi);
        if response {
            dev.response = data.to_vec();
        } else {
            dev.advertising = data.to_vec();
            dev.connectable = connectable;
        }
    }
}
