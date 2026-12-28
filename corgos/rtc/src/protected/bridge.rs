//! Parse one key frame from the private Matrix control pipe. Only the Matrix
//! parent authenticates membership and Olm devices. This parser must never
//! be called on a WebSocket, room event, user-provided key or untrusted file.
use super::{Binding, Result, VerifiedKey};
use alloc::string::String;
use base64ct::{Base64Unpadded, Encoding};
use zeroize::Zeroizing;

const BAD: &str = "invalid verified media key grant";

/// Caller-supplied authority from the authenticated start and live roster.
/// The key frame has no authority to establish or refresh that roster.
pub struct Authority<'a> {
    pub owner: u32,
    pub generation: u64,
    pub expires_ms: u64,
    pub room: &'a str,
    pub local: &'a str,
    pub peers: &'a [String],
}

fn decimal(s: &str) -> Result<u64> {
    if !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return Err(BAD);
    }
    s.parse().map_err(|_| BAD)
}

fn decode(s: &str, dst: &mut [u8]) -> Result<()> {
    let len = dst.len();
    if Base64Unpadded::decode(s, dst).map_err(|_| BAD)?.len() != len {
        return Err(BAD);
    }
    Ok(())
}

/// One ASCII frame without the terminating LF. Fields are NUL-separated:
/// key-v1, owner, generation, expiry, rx/tx, room, member, user, device,
/// Curve25519 identity, SFU participant, index, key. Wipe the input after use.
pub fn parse(frame: &[u8], auth: &Authority<'_>, now_ms: u64) -> Result<VerifiedKey> {
    parse_inner(frame, auth, now_ms, false)
}

/// Only for a session explicitly using Element's legacy membership format.
/// Older senders may use a 16-byte key. Local grants always require 32.
pub fn parse_element(frame: &[u8], auth: &Authority<'_>, now_ms: u64) -> Result<VerifiedKey> {
    parse_inner(frame, auth, now_ms, true)
}

fn parse_inner(
    frame: &[u8],
    auth: &Authority<'_>,
    now_ms: u64,
    legacy: bool,
) -> Result<VerifiedKey> {
    if frame.len() > 2048
        || auth.owner <= 1
        || auth.generation == 0
        || auth.local.is_empty()
        || auth.expires_ms <= now_ms
        || auth.expires_ms - now_ms > 15_000
        || auth.peers.len() > 32
    {
        return Err(BAD);
    }
    let mut fields = core::str::from_utf8(frame).map_err(|_| BAD)?.split('\0');
    let mut field = |max: usize| {
        fields
            .next()
            .filter(|s| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or(BAD)
    };
    if field(6)? != "key-v1"
        || decimal(field(10)?)? != u64::from(auth.owner)
        || decimal(field(20)?)? != auth.generation
    {
        return Err(BAD);
    }
    let expires = decimal(field(20)?)?;
    if expires <= now_ms || expires > auth.expires_ms {
        return Err(BAD);
    }
    let sending = match field(2)? {
        "rx" => false,
        "tx" => true,
        _ => return Err(BAD),
    };
    let room = field(255)?;
    let member = field(255)?;
    let user = field(255)?;
    let device = field(255)?;
    let mut curve = [0; 32];
    decode(field(43)?, &mut curve)?;
    let participant = field(512)?;
    let index = u8::try_from(decimal(field(3)?)?).map_err(|_| BAD)?;
    let encoded = field(43)?;
    let valid_user = user
        .strip_prefix('@')
        .and_then(|s| s.split_once(':'))
        .is_some_and(|(name, server)| !name.is_empty() && !server.is_empty());
    if fields.next().is_some()
        || !valid_user
        || room != auth.room
        || !room.starts_with('!')
        || room.len() < 2
        || curve == [0; 32]
        || (sending && participant != auth.local)
        || (!sending
            && (participant == auth.local
                || auth
                    .peers
                    .iter()
                    .filter(|p| p.as_str() == participant)
                    .count()
                    != 1))
    {
        return Err(BAD);
    }
    let mut key = Zeroizing::new([0; 32]);
    let key_len = if !sending && legacy && encoded.len() == 22 { 16 } else { 32 };
    decode(encoded, &mut key[..key_len])?;
    if key.iter().all(|&v| v == 0) {
        return Err(BAD);
    }
    Ok(VerifiedKey {
        binding: Binding {
            owner: auth.owner,
            generation: auth.generation,
            sending,
            room: room.into(),
            member: member.into(),
            user: user.into(),
            device: device.into(),
            curve,
            participant: participant.into(),
        },
        key,
        key_len,
        index,
        expires,
    })
}
