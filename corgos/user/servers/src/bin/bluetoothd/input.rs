//! Single authenticated HID source, bound to a specific radio, link and
//! one-time console grant. No access to seriald or the shared input page.
use corgos_abi::{
    bt_control::MAX_RADIOS,
    ipc::IpcMsg,
    posix::{EBUSY, EINVAL, EIO, EPERM},
};
use corgos_bluetooth::{hid::WirelessInput, ConnectionId};
use corgos_servers::desktop_hid as hid;
use libcorgo::sys;

struct Link {
    radio: usize,
    source: ConnectionId,
    grant: u64,
    ping_at: u64,
}

#[derive(Default)]
pub struct Input {
    link: Option<Link>,
}

fn send(tag: u64, id: u64, events: &[corgos_abi::input::InputEvent]) -> Result<u64, i32> {
    let mut request = IpcMsg {
        tag,
        ..IpcMsg::default()
    };
    request.words[0] = id;
    for (dst, event) in request.words[1..].iter_mut().zip(events) {
        // gfxd supplies its own timestamp. No sender-defined provenance.
        *dst = event.to_u64s().0;
    }
    let reply = sys::ipc_call_timeout(hid::SLOT, &request, hid::IPC_NS).map_err(|_| -EIO)?;
    if reply.cap_count != 0 {
        for &cap in reply.caps.iter().take(reply.cap_count as usize) {
            let _ = sys::cap_delete(cap);
        }
        return Err(-EIO);
    }
    if reply.words[0] != 0 {
        return Err(reply.words[0] as i32);
    }
    Ok(reply.words[1])
}

impl Input {
    pub fn new() -> Self {
        Self { link: None }
    }

    pub fn bind(&mut self, radio: usize, source: ConnectionId) -> Result<(), i32> {
        if radio >= MAX_RADIOS {
            return Err(-EINVAL);
        }
        if self.link.is_some() {
            return Err(-EBUSY);
        }
        let grant = send(hid::BIND, radio as u64, &[])?;
        if grant == 0 {
            return Err(-EIO);
        }
        self.link = Some(Link {
            radio,
            source,
            grant,
            ping_at: sys::clock_ns().saturating_add(hid::PING_NS),
        });
        Ok(())
    }

    pub fn feed(&mut self, radio: usize, update: &WirelessInput) -> Result<(), i32> {
        let link = self.link.as_mut().ok_or(-EPERM)?;
        if radio != link.radio {
            return Err(-EBUSY);
        }
        if update.source != link.source {
            self.revoke(radio);
            return Err(-EPERM);
        }
        if update.revoked {
            // The compositor knows which presses actually reached its client.
            self.revoke(radio);
            return Ok(());
        }
        // A keyboard report changes at most eight modifiers and six keys
        // in each direction. Bound service time even on malformed input.
        if update.events.len() > 20 {
            self.revoke(radio);
            return Err(-EINVAL);
        }
        for batch in update.events.chunks(5) {
            if let Err(err) = send(hid::EVENTS, link.grant, batch) {
                self.revoke(radio);
                return Err(err);
            }
            link.ping_at = sys::clock_ns().saturating_add(hid::PING_NS);
        }
        Ok(())
    }

    pub fn revoke(&mut self, radio: usize) {
        if let Some(link) = self.link.take_if(|link| link.radio == radio) {
            let _ = send(hid::CLOSE, link.grant, &[]);
        }
    }

    pub fn poll(&mut self) -> Option<usize> {
        let link = self.link.as_mut()?;
        if sys::clock_ns() >= link.ping_at {
            if send(hid::PING, link.grant, &[]).is_err() {
                let radio = link.radio;
                self.revoke(radio);
                return Some(radio);
            }
            link.ping_at = sys::clock_ns().saturating_add(hid::PING_NS);
        }
        None
    }

    pub fn wait_ms(&self) -> u64 {
        self.link.as_ref().map_or(u64::MAX, |link| {
            link.ping_at
                .saturating_sub(sys::clock_ns())
                .div_ceil(1_000_000)
                .max(1)
        })
    }
}
