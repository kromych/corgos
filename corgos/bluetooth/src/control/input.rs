//! Drive one local consent and GATT discovery session. Only a trusted
//! broker forwards HID_ON. Never expose input reports via the text client.
use super::*;
use crate::hid::{remote::Remote, Consent};

impl<T: Transport> Control<T> {
    pub(super) fn start_input(&mut self, address: u64, kind: u64, now: u64) -> Result<(), i32> {
        let source = self.host.connection().ok_or(-ENOTCONN)?;
        if source.peer.bytes != address.to_le_bytes()[..6]
            || source.peer.random != (kind != 0)
            || self.host.pairing_status() != crate::PairStatus::Authenticated
            || self.host.bond() != Some(source.peer)
        {
            return Err(-EACCES);
        }
        if self.input.is_some() || self.private_link {
            return Err(-EBUSY);
        }
        self.usb.bind_input(source)?;
        match Remote::start(&mut self.host, now, Consent::LocalConsole(source)) {
            Ok(input) => {
                self.input = Some(input);
                self.private_link = true;
                self.result.clear();
                Ok(())
            }
            Err(e) => {
                self.usb.unbind_input();
                Err(errno(e))
            }
        }
    }

    pub(super) fn stop_input(&mut self, now: u64) {
        if let Some(mut input) = self.input.take() {
            if let Some(release) = input.revoke(now) {
                let _ = self.usb.input(&release);
            }
            self.usb.unbind_input();
            self.last = "Desktop input revoked".into();
        }
    }

    pub(super) fn input_event(&mut self, event: &Event, now: u64) {
        let Some(input) = &mut self.input else {
            return;
        };
        let result = input.on_event(&mut self.host, event, now);
        match result {
            Ok(Some(output)) => {
                if self.usb.input(&output).is_err() || output.revoked {
                    self.stop_input(now);
                }
            }
            Ok(None) => {}
            Err(e) => {
                self.stop_input(now);
                self.last = format!("HID report setup failed {e:?}");
            }
        }
        if matches!(event, Event::Disconnected(_) | Event::Error(_)) {
            self.stop_input(now);
        }
    }
}
