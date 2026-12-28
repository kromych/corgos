//! Bare MatrixRTC wire values shared by the Matrix controller and Snout.
//! No account credentials belong in media signaling.
use crate::pki::{decode_base64, encode_base64};
use alloc::{string::String, vec::Vec};
use sha2::{Digest, Sha256};

pub const MAX_FRAME: usize = 16 * 1024;
pub const MAX_GRANT: usize = 8192;
pub const MAX_PEERS: usize = 32;
pub mod consent;
mod lease;
pub use lease::{Lease, MAX_LEASE_MS};
pub const SLOT: &str = "m.call#room";

/// MSC4195 hashes the canonical JSON array [user,member] or [room,slot].
/// RTC identifiers in this client are limited to visible ASCII.
pub fn mapping(first: &str, second: &str) -> Option<String> {
    let mut hash = Sha256::new();
    hash.update(b"[\"");
    for (i, field) in [first, second].iter().enumerate() {
        if field.is_empty() || field.len() > 512 {
            return None;
        }
        if i != 0 {
            hash.update(b"\",\"");
        }
        for b in field.bytes() {
            if !b.is_ascii_graphic() {
                return None;
            }
            if matches!(b, b'"' | b'\\') {
                hash.update(b"\\");
            }
            hash.update([b]);
        }
    }
    hash.update(b"\"]");
    let mut result = encode_base64(&hash.finalize());
    result.truncate(result.trim_end_matches('=').len());
    Some(result)
}

/// Parse a bounded compact JWT from a trusted, authenticated issuer. These
/// fields are for rejecting a mismatched grant. The SFU verifies the signature.
pub fn grant_fields(jwt: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    fn decode(field: &str) -> Option<Vec<u8>> {
        let mut b64 = field.replace('-', "+").replace('_', "/");
        match b64.len() % 4 {
            1 => return None,
            2 => b64.push_str("=="),
            3 => b64.push('='),
            _ => {}
        }
        decode_base64(&b64)
    }
    if jwt.len() > MAX_GRANT
        || !jwt
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return None;
    }
    let mut fields = jwt.split('.');
    let header = fields.next()?;
    let claims = fields.next()?;
    if header.is_empty()
        || claims.is_empty()
        || fields.next()?.is_empty()
        || fields.next().is_some()
    {
        return None;
    }
    Some((decode(header)?, decode(claims)?))
}
