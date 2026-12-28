//! One Matrix device and its local trust decisions. All network I/O stays with
//! the account owner. This library has no access to the homeserver token.
#![no_std]

extern crate alloc;

use alloc::{format, string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use vodozemac::olm::{Account, Session};

mod keys;
mod message;
mod ring;
#[cfg(any(feature = "corgos", test))]
mod snapshot;
#[cfg(feature = "corgos")]
mod store;
#[cfg(test)]
mod tests;

pub use keys::VerifiedDevice;
pub use message::VerifiedMessage;
pub use ring::VerifiedRoomEvent;
#[cfg(feature = "corgos")]
pub use store::Store;

const OLM: &str = "m.olm.v1.curve25519-aes-sha2";
const MEGOLM: &str = "m.megolm.v1.aes-sha2";
const MAX_PEERS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Identity,
    Signature,
    Trust,
    Limit,
    Message,
    MissingSession,
    Replay,
    Unsupported,
    Storage,
    Busy,
    Corrupt,
}

impl Error {
    pub const fn message(self) -> &'static str {
        match self {
            Self::Identity => "invalid Matrix device identity",
            Self::Signature => "invalid Matrix device signature",
            Self::Trust => "untrusted or changed Matrix device",
            Self::Limit => "Matrix device store limit exceeded",
            Self::Message => "invalid encrypted Matrix event",
            Self::MissingSession => "missing verified Matrix room key",
            Self::Replay => "repeated or outdated Matrix call event",
            Self::Unsupported => "unsupported Matrix encrypted event",
            Self::Storage => "private Matrix device storage unavailable",
            Self::Busy => "Matrix device storage is busy",
            Self::Corrupt => "Matrix device storage invalid or belongs to another device",
        }
    }
}

type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Serialize, Deserialize, Eq, PartialEq)]
struct Identity {
    user: String,
    device: String,
    ed: String,
    curve: String,
}

fn validate(user: &str, device: &str) -> Result<()> {
    let valid = |s: &str| (1..=255).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic());
    if !valid(user)
        || !valid(device)
        || device.contains(':')
        || !user
            .strip_prefix('@')
            .and_then(|s| s.split_once(':'))
            .is_some_and(|(name, domain)| !name.is_empty() && !domain.is_empty())
    {
        return Err(Error::Identity);
    }
    Ok(())
}

pub struct Device {
    user: String,
    device: String,
    account: Account,
    // Local trust is pinned to the complete tuple, never a device ID alone.
    trusted: Vec<Identity>,
    sessions: Vec<(String, Session)>,
    cursor: Option<(String, String)>,
    rooms: Vec<ring::Incoming>,
}

impl Device {
    pub fn new(user: &str, device: &str) -> Result<Self> {
        validate(user, device)?;
        Ok(Self {
            user: user.into(),
            device: device.into(),
            account: Account::new(),
            trusted: Vec::new(),
            sessions: Vec::new(),
            cursor: None,
            rooms: Vec::new(),
        })
    }

    pub fn user_id(&self) -> &str {
        &self.user
    }
    pub fn device_id(&self) -> &str {
        &self.device
    }
    pub fn ed25519(&self) -> String {
        self.account.ed25519_key().to_base64()
    }
    pub fn curve25519(&self) -> String {
        self.account.curve25519_key().to_base64()
    }

    /// The cursor advances in the same checkpoint as the Olm ratchet.
    /// Only one active room can use this dedicated device at a time.
    pub fn set_cursor(&mut self, room: &str, cursor: &str) -> Result<()> {
        if !room.starts_with('!')
            || !(2..=255).contains(&room.len())
            || !(1..=4096).contains(&cursor.len())
            || !room
                .bytes()
                .chain(cursor.bytes())
                .all(|b| b.is_ascii_graphic())
        {
            return Err(Error::Message);
        }
        self.cursor = Some((room.into(), cursor.into()));
        Ok(())
    }

    pub fn cursor(&self, room: &str) -> Option<&str> {
        self.cursor
            .as_ref()
            .filter(|(r, _)| r == room)
            .map(|(_, c)| c.as_str())
    }

    pub fn is_trusted(&self, peer: &VerifiedDevice) -> bool {
        self.trusted.contains(&peer.0)
    }

    /// The caller must have confirmed the complete signing fingerprint over
    /// an authenticated channel. A valid self-signature alone proves no trust.
    pub fn trust(&mut self, peer: &VerifiedDevice) -> Result<()> {
        if self.is_trusted(peer) {
            return Ok(());
        }
        let p = &peer.0;
        if p.curve == self.curve25519()
            || p.ed == self.ed25519()
            || (p.user == self.user && p.device == self.device)
            || self.trusted.iter().any(|v| {
                (v.user == p.user && v.device == p.device) || v.curve == p.curve || v.ed == p.ed
            })
        {
            return Err(Error::Trust);
        }
        if self.trusted.len() >= MAX_PEERS {
            return Err(Error::Limit);
        }
        self.trusted.push(p.clone());
        Ok(())
    }

    /// Drop the pin and its Olm and Megolm sessions after a device-list change.
    pub fn revoke(&mut self, user: &str, device: &str) {
        self.trusted
            .retain(|p| p.user != user || p.device != device);
        self.rooms
            .retain(|r| self.trusted.iter().any(|p| p.curve == r.curve));
        self.sessions
            .retain(|(k, _)| self.trusted.iter().any(|p| p.curve == *k));
    }
}

// SAFETY: The custom backend ABI is defined by getrandom. The caller owns a
// writable buffer of length len, exclusive for the duration of this call.
#[cfg(feature = "corgos")]
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> core::result::Result<(), getrandom::Error> {
    if len > 0 {
        // SAFETY: getrandom supplies writable storage for len bytes.
        unsafe {
            core::ptr::write_bytes(dest, 0, len);
        }
        // SAFETY: initialized above, exclusive until this callback returns.
        let bytes = unsafe { core::slice::from_raw_parts_mut(dest, len) };
        libcorgo::sys::random_bytes(bytes);
    }
    Ok(())
}
