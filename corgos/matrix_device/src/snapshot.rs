//! An authenticated checkpoint of the account, pins, sessions and sync cursor.
//! The new key lives only in the private commit record. Local file permissions
//! protect this record, so this does not protect against theft of the disk.
use super::*;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305,
};
use vodozemac::{
    base64_decode, base64_encode,
    megolm::{InboundGroupSession, InboundGroupSessionPickle},
    olm::{AccountPickle, SessionPickle},
};
use zeroize::Zeroizing;

pub(super) const MAX_TEXT: usize = 256 * 1024;

#[derive(Serialize, Deserialize)]
struct Snapshot {
    version: u8,
    user: String,
    device: String,
    account: AccountPickle,
    trusted: Vec<Identity>,
    sessions: Vec<(String, SessionPickle)>,
    cursor: Option<(String, String)>,
    #[serde(default)]
    rooms: Vec<(String, String, InboundGroupSessionPickle)>,
}

pub(super) struct Sealed {
    pub key: Zeroizing<String>,
    pub text: String,
}

impl Device {
    pub(super) fn seal(&self) -> Result<Sealed> {
        let state = Snapshot {
            version: 1,
            user: self.user.clone(),
            device: self.device.clone(),
            account: self.account.pickle(),
            trusted: self.trusted.clone(),
            sessions: self
                .sessions
                .iter()
                .map(|(k, s)| (k.clone(), s.pickle()))
                .collect(),
            cursor: self.cursor.clone(),
            rooms: self
                .rooms
                .iter()
                .map(|r| (r.room.clone(), r.curve.clone(), r.session.pickle()))
                .collect(),
        };
        let plain = Zeroizing::new(serde_json::to_vec(&state).map_err(|_| Error::Storage)?);
        if plain.len() > MAX_TEXT * 3 / 4 - 40 {
            return Err(Error::Limit);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *key).map_err(|_| Error::Storage)?;
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut nonce).map_err(|_| Error::Storage)?;
        let cipher = XChaCha20Poly1305::new((&*key).into());
        let mut bytes = nonce.to_vec();
        bytes.extend(
            cipher
                .encrypt((&nonce).into(), plain.as_slice())
                .map_err(|_| Error::Storage)?,
        );
        let text = base64_encode(bytes);
        if text.len() > MAX_TEXT {
            return Err(Error::Limit);
        }
        Ok(Sealed {
            key: Zeroizing::new(base64_encode(key.as_slice())),
            text,
        })
    }

    pub(super) fn restore(user: &str, device: &str, key: &str, text: &str) -> Result<Self> {
        if key.len() != 43 || text.len() > MAX_TEXT {
            return Err(Error::Corrupt);
        }
        let key = Zeroizing::new(base64_decode(key).map_err(|_| Error::Corrupt)?);
        let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|_| Error::Corrupt)?;
        let bytes = base64_decode(text).map_err(|_| Error::Corrupt)?;
        let (nonce, ciphertext) = bytes.split_first_chunk::<24>().ok_or(Error::Corrupt)?;
        let plain = Zeroizing::new(
            cipher
                .decrypt(nonce.into(), ciphertext)
                .map_err(|_| Error::Corrupt)?,
        );
        let state: Snapshot = serde_json::from_slice(&plain).map_err(|_| Error::Corrupt)?;
        if state.version != 1
            || state.user != user
            || state.device != device
            || state.trusted.len() > MAX_PEERS
            || state.rooms.len() > ring::MAX_SESSIONS
            || state.rooms.iter().any(|(id, curve, _)| {
                !ring::room_id(id) || !state.trusted.iter().any(|p| p.curve == *curve)
            })
            || state.sessions.len() > state.trusted.len()
            || state
                .sessions
                .iter()
                .any(|(curve, _)| !state.trusted.iter().any(|p| p.curve == *curve))
        {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            user: state.user,
            device: state.device,
            account: Account::from_pickle(state.account),
            trusted: state.trusted,
            sessions: state
                .sessions
                .into_iter()
                .map(|(k, s)| (k, Session::from_pickle(s)))
                .collect(),
            cursor: state.cursor,
            rooms: state
                .rooms
                .into_iter()
                .map(|(room, curve, p)| ring::Incoming {
                    room,
                    curve,
                    session: InboundGroupSession::from_pickle(p),
                })
                .collect(),
        })
    }
}
