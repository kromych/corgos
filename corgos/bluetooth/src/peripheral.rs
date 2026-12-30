//! Connectable ADV_IND with legacy or extended HCI commands.
//! GAP flags follow Core Vol 3, Part C §9.2.4.
use super::*;

pub(super) const ADV_PARAMS: u16 = 0x2006;
pub(super) const ADV_DATA: u16 = 0x2008;
pub(super) const ADV_ENABLE: u16 = 0x200a;
pub(super) const EXT_ADV_PARAMS: u16 = 0x2036;
pub(super) const EXT_ADV_DATA: u16 = 0x2037;
pub(super) const EXT_ADV_ENABLE: u16 = 0x2039;

const SET: u8 = 1;
// General Discoverable, LE only, complete local name.
const AD: &[u8] = b"\x02\x01\x06\x07\x09CorgOS";

impl Host {
    /// Advertise as CorgOS for 1–60 seconds, starting at controller enable.
    /// Any initiator may connect. A connection establishes no trust.
    pub fn advertise(&mut self, now_ms: u64, duration_ms: u32) -> Result<(), Error> {
        self.expect(State::Ready)?;
        if !(1_000..=60_000).contains(&duration_ms) {
            return Err(Error::Invalid);
        }
        self.window_ms = duration_ms;
        self.state = State::StartingAdvertising;
        // 100–150 ms, ADV_IND, selected local address, all three channels,
        // no directed peer or filter list.
        if self.extended() {
            // v1, connectable + scannable + legacy PDUs, public address.
            let mut params = [0; 25];
            params[0] = SET;
            params[1] = 0x13;
            params[3] = 160;
            params[6] = 240;
            params[9] = 7;
            params[19] = 0x7f; // no transmit power preference
            params[20] = 1; // primary LE 1M
            params[22] = 1; // secondary LE 1M
            self.issue(now_ms, EXT_ADV_PARAMS, &params);
            return Ok(());
        }
        let mut params = [0; 15];
        params[..4].copy_from_slice(&[160, 0, 240, 0]);
        params[5] = u8::from(self.static_address.is_some());
        params[13] = 7;
        self.issue(now_ms, ADV_PARAMS, &params);
        Ok(())
    }

    fn advertising_enable(&mut self, now: u64, enable: bool) {
        let value = u8::from(enable);
        if self.extended() {
            // One set, no controller duration or event cap. The host owns
            // the deadline and explicitly disables the same set.
            self.issue(now, EXT_ADV_ENABLE, &[value, 1, SET, 0, 0, 0]);
        } else {
            self.issue(now, ADV_ENABLE, &[value]);
        }
    }

    pub(super) fn stop_advertising(&mut self, now: u64) -> Result<(), Error> {
        self.procedure_due = None;
        self.state = State::StoppingAdvertising;
        match &self.command {
            // Discard a queued setup command before transmission.
            Some(cmd) if !cmd.sent() => {
                self.command = None;
                return self.advertising_stopped();
            }
            Some(_) => {} // Consume the in-flight completion first.
            None => self.advertising_enable(now, false),
        }
        Ok(())
    }

    fn advertising_stopped(&mut self) -> Result<(), Error> {
        self.window_ms = 0;
        self.state = State::Ready;
        self.emit(Event::AdvertisingStopped)
    }

    pub(super) fn advertising_complete(
        &mut self,
        now: u64,
        op: u16,
        status: u8,
    ) -> Result<(), Error> {
        if self.state == State::Disconnecting {
            // Connection Complete won the race. Advertising stopped as a
            // side effect and the command slot is now free for Disconnect.
            self.drop_link(now);
            return Ok(());
        }
        if status != 0 {
            if self.window_ms == 0 {
                // A failed disable leaves the radio in an unknown state.
                return Err(Error::Controller(status));
            }
            self.window_ms = 0;
            self.state = State::Ready;
            return self.emit(Event::Error(Error::Controller(status)));
        }
        if self.state == State::StoppingAdvertising {
            if matches!(op, ADV_ENABLE | EXT_ADV_ENABLE) && self.window_ms != 0 {
                // Cancelled while the enable command was in flight.
                self.window_ms = 0;
                self.advertising_enable(now, false);
                return Ok(());
            }
            return self.advertising_stopped();
        }
        match op {
            ADV_PARAMS => {
                let mut data = [0; 32];
                data[0] = AD.len() as u8;
                data[1..1 + AD.len()].copy_from_slice(AD);
                self.issue(now, ADV_DATA, &data);
            }
            EXT_ADV_PARAMS => {
                // Complete data, no fragmentation, no legacy padding.
                let mut data = [0; 4 + AD.len()];
                data[..4].copy_from_slice(&[SET, 3, 1, AD.len() as u8]);
                data[4..].copy_from_slice(AD);
                self.issue(now, EXT_ADV_DATA, &data);
            }
            ADV_DATA | EXT_ADV_DATA => self.advertising_enable(now, true),
            ADV_ENABLE | EXT_ADV_ENABLE => {
                self.state = State::Advertising;
                self.procedure_due = Some(now.saturating_add(self.window_ms as u64));
                self.window_ms = 0;
                self.emit(Event::AdvertisingStarted)?;
            }
            _ => return Err(Error::Malformed),
        }
        Ok(())
    }

    pub(super) fn incoming_connection(&mut self, now: u64, data: &[u8]) -> Result<(), Error> {
        if data[0] != 0 {
            // Only a successful connection implicitly disables ADV_IND.
            if self.state == State::Advertising {
                self.stop_advertising(now)?;
                self.emit(Event::Error(Error::Controller(data[0])))?;
            }
            return Ok(());
        }
        let handle = word(&data[1..]);
        if handle > 0xeff || data[3] != 1 || data[4] > 1 {
            return Err(Error::Malformed);
        }
        self.supervision_ms = hci::supervision_ms(&data[data.len() - 3..])?;
        self.handle = Some(handle);
        self.procedure_due = None;
        if self.state == State::Advertising {
            self.peer.random = data[4] == 1;
            self.peer.bytes.copy_from_slice(&data[5..11]);
            return self.publish_link(true);
        }

        // Disable completion and Connection Complete can arrive in either
        // order. Retire the raced link even after returning to Ready.
        let already_stopped = self.state == State::Ready;
        if !already_stopped
            && !matches!(
                self.state,
                State::StartingAdvertising | State::StoppingAdvertising
            )
        {
            return Err(Error::Malformed);
        }
        self.window_ms = 0;
        if self.command.as_ref().is_some_and(|cmd| !cmd.sent()) {
            self.command = None;
        }
        self.drop_link(now);
        if !already_stopped {
            self.emit(Event::AdvertisingStopped)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod extended;
