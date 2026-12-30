//! Session-authorized Bluetooth control forwarded by the process server. No client
//! capabilities, USB transfers or raw commands are accepted. Queries return
//! bounded text in 24-byte chunks. A new query invalidates the old cursor.
use crate::{
    ipc::IpcMsg,
    posix::{EAGAIN, EINVAL},
};

pub const TAG: u64 = 0x4254;
pub const STATUS: u64 = 1;
pub const ATTACH: u64 = 2;
pub const DETACH: u64 = 3;
pub const SCAN: u64 = 4;
pub const CANCEL: u64 = 5;
pub const DEVICES: u64 = 6;
pub const CONNECT: u64 = 7;
pub const DISCONNECT: u64 = 8;
pub const SERVICES: u64 = 9;
pub const CHARACTERISTICS: u64 = 10;
pub const DESCRIPTORS: u64 = 11;
pub const READ: u64 = 12;
pub const SUBSCRIBE: u64 = 13;
pub const RESULT: u64 = 14;
pub const MORE: u64 = 15;
pub const SELFTEST: u64 = 16;
pub const CONTROLLERS: u64 = 17;
pub const PROBE: u64 = 18;
pub const INITIALIZE: u64 = 19;
pub const ADVERTISE: u64 = 20;
pub const PAIR: u64 = 21;
pub const CONFIRM: u64 = 22;
pub const REJECT: u64 = 23;
pub const FORGET: u64 = 24;
pub const ENCRYPT: u64 = 25;
pub const STATS: u64 = 26;
/// Only posixd may forward a local, physical-console grant for this peer.
pub const HID_ON: u64 = 27;
pub const HID_OFF: u64 = 28;
/// Logical adapter index in word 4, independent of the USB enumeration ID.
pub const MAX_RADIOS: usize = 3;
pub const CHUNK: usize = 24;
pub const MAX_RESPONSE: usize = 8192;

pub fn request(op: u64, a: u64, b: u64, c: u64) -> IpcMsg {
    IpcMsg {
        tag: TAG,
        words: [op, a, b, c, 0, 0],
        ..IpcMsg::default()
    }
}

pub fn validate(message: &IpcMsg) -> Result<(), i32> {
    let [op, a, b, c, d, e] = message.words;
    if message.tag != TAG || message.cap_count != 0 || d >= MAX_RADIOS as u64 || e != 0 {
        return Err(-EINVAL);
    }
    let valid = match op {
        STATUS | STATS | DETACH | CANCEL | DEVICES | DISCONNECT | RESULT | SELFTEST
        | CONTROLLERS => [a, b, c] == [0; 3],
        // c is the exact enumeration ID, or zero for an unambiguous VID/PID.
        ATTACH | PROBE | INITIALIZE => {
            (op == ATTACH || c != 0) && (1..=65535).contains(&a) && (1..=65535).contains(&b)
        }
        PAIR | REJECT | FORGET | ENCRYPT | HID_OFF => [a, b, c] == [0; 3],
        CONFIRM => a <= 999_999 && b == 0 && c == 0,
        SCAN | ADVERTISE => (1..=60).contains(&a) && b == 0 && c == 0,
        CONNECT | HID_ON => (1..0xffff_ffff_ffff).contains(&a) && b <= 1 && c == 0,
        SERVICES | CHARACTERISTICS | DESCRIPTORS => {
            (1..=65535).contains(&a) && (a..=65535).contains(&b) && c == 0
        }
        READ => (1..=65535).contains(&a) && b == 0 && c == 0,
        SUBSCRIBE => (1..=65534).contains(&a) && b > a && b <= 65535 && c <= 2,
        MORE => {
            a != 0 && b > 0 && b < MAX_RESPONSE as u64 && b.is_multiple_of(CHUNK as u64) && c == 0
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(-EINVAL)
    }
}

pub fn page(cursor: u64, snapshot: u64, offset: usize, text: &[u8]) -> Result<IpcMsg, i32> {
    if cursor == 0
        || cursor != snapshot
        || text.len() > MAX_RESPONSE
        || offset >= text.len()
        || !offset.is_multiple_of(CHUNK)
    {
        return Err(-EAGAIN);
    }
    let mut msg = IpcMsg {
        words: [0, cursor, text.len() as u64, 0, 0, 0],
        ..IpcMsg::default()
    };
    for (word, part) in msg.words[3..].iter_mut().zip(text[offset..].chunks(8)) {
        let mut buf = [0; 8];
        buf[..part.len()].copy_from_slice(part);
        *word = u64::from_le_bytes(buf);
    }
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn commands_are_exact_and_pages_expire() {
        for m in [
            request(CONTROLLERS, 0, 0, 0),
            request(PAIR, 0, 0, 0),
            request(HID_ON, 0xaabbccddeeff, 0, 0),
            request(HID_OFF, 0, 0, 0),
            request(CONFIRM, 0, 0, 0),
            request(CONFIRM, 999_999, 0, 0),
            request(ADVERTISE, 60, 0, 0),
            request(ATTACH, 0x1234, 0xabcd, 123),
            request(PROBE, 1, 2, 3),
            request(INITIALIZE, 1, 2, 3),
            request(ATTACH, 0x8087, 0x0a2b, 0),
            request(SCAN, 60, 0, 0),
            request(CONNECT, 0x0123456789ab, 1, 0),
            request(SUBSCRIBE, 1, 2, 2),
        ] {
            assert_eq!(validate(&m), Ok(()));
            assert_eq!(validate(&IpcMsg { cap_count: 1, ..m }), Err(-EINVAL));
            let mut third = m;
            third.words[4] = 2;
            assert_eq!(validate(&third), Ok(()));
            third.words[4] = 3;
            assert_eq!(validate(&third), Err(-EINVAL));
            let mut dirty = m;
            dirty.words[5] = 1;
            assert_eq!(validate(&dirty), Err(-EINVAL));
        }
        for m in [
            request(CONTROLLERS, 0, 0, 1),
            request(FORGET, 1, 0, 0),
            request(HID_ON, 0, 0, 0),
            request(HID_ON, 42, 2, 0),
            request(HID_OFF, 1, 0, 0),
            request(CONFIRM, 1_000_000, 0, 0),
            request(ADVERTISE, 61, 0, 0),
            request(ATTACH, 0, 1, 0),
            request(PROBE, 1, 2, 0),
            request(INITIALIZE, 1, 2, 0),
            request(SCAN, 61, 0, 0),
            request(READ, 65536, 0, 0),
            request(SERVICES, 2, 1, 0),
            request(MORE, 1, 25, 0),
        ] {
            assert_eq!(validate(&m), Err(-EINVAL));
        }
        let text = b"0123456789abcdefghijabcdefghijk";
        assert_eq!(page(2, 3, 24, text).unwrap_err(), -EAGAIN);
        assert_eq!(
            page(2, 2, 24, text).unwrap().words[3].to_le_bytes(),
            *b"efghijk\0"
        );
        assert_eq!(page(2, 2, 48, text).unwrap_err(), -EAGAIN);
    }
}
