//! Connectable legacy advertising. Core Vol 4, Part E §§7.8.5, 7.8.7,
//! 7.8.9 and 7.7.65.1. GAP flags follow Vol 3, Part C §9.2.4.
use super::*;

pub(super) const ADV_PARAMS: u16 = 0x2006;
pub(super) const ADV_DATA: u16 = 0x2008;
pub(super) const ADV_ENABLE: u16 = 0x200a;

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
        let mut params = [0; 15];
        params[..4].copy_from_slice(&[160, 0, 240, 0]);
        params[5] = u8::from(self.static_address.is_some());
        params[13] = 7;
        self.issue(now_ms, ADV_PARAMS, &params);
        Ok(())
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
            None => self.issue(now, ADV_ENABLE, &[0]),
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
            if op == ADV_ENABLE && self.window_ms != 0 {
                // Cancelled while the enable command was in flight.
                self.window_ms = 0;
                self.issue(now, ADV_ENABLE, &[0]);
                return Ok(());
            }
            return self.advertising_stopped();
        }
        match op {
            ADV_PARAMS => {
                // General Discoverable, LE only, complete local name.
                let mut data = [0; 32];
                data[..6].copy_from_slice(&[11, 2, 1, 6, 7, 9]);
                data[6..12].copy_from_slice(b"CorgOS");
                self.issue(now, ADV_DATA, &data);
            }
            ADV_DATA => self.issue(now, ADV_ENABLE, &[1]),
            ADV_ENABLE => {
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
