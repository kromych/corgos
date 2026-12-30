//! Private bluetoothd ↔ xhcid endpoint. Only init grants access. Each transfer
//! copies one raw HCI command, event fragment or ACL fragment via one page.
//! No H4 prefix and no DMA capability crosses this boundary.
//!
//! Reply words are `[status, generation, vid, pid, id, static_addr]` on attach,
//! where static_addr is zero for the controller's public address.
//! `[status, count, truncated, 0, 0, 0]` on a passive inventory request and
//! `[status, generation, kind, length, 0, 0]` on receive. Status is zero or
//! a negative errno. EAGAIN means no input and EBUSY means retry later.

use crate::{cap::CapId, ipc::IpcMsg, posix::EINVAL};

/// The two lab UB500s have the same factory address. Use a random static
/// LE address for that model. This never changes the controller's OTP.
pub fn needs_static(vid: u16, pid: u16) -> bool {
    (vid, pid) == (0x2357, 0x0604)
}

/// Core Vol 6, Part B, §1.3.2.1. Bits 47–46 must be set and the
/// remaining bits must contain both a zero and a one.
pub fn valid_static(addr: u64) -> bool {
    ((3 << 46) + 1..(1 << 48) - 1).contains(&addr)
}

pub const SLOT: CapId = 52;
pub const PRESENT: u32 = 1 << 6;
pub const ATTACH: u64 = 1;
pub const DETACH: u64 = 2;
pub const RECV: u64 = 3;
pub const SEND_COMMAND: u64 = 4;
pub const SEND_ACL: u64 = 5;
pub const CONTROLLERS: u64 = 6;
/// Alternate open modes, both require the exact inventory ID. BOOT_STATUS
/// returns [0, generation, PENDING/COMPLETE/FAILED, text_length, 0, 0].
pub const PROBE: u64 = 7;
pub const INITIALIZE: u64 = 8;
pub const BOOT_STATUS: u64 = 9;
pub const PENDING: u64 = 1;
pub const COMPLETE: u64 = 2;
pub const FAILED: u64 = 3;
pub const MAX_REPORT: usize = 512;
pub const EVENT: u64 = 4;
pub const ACL: u64 = 2;
pub const MAX_COMMAND: usize = 3 + 255;
pub const MAX_ACL: usize = 4 + 1024;
/// Each private IN staging region must accommodate the ACL header too.
pub const MAX_FRAGMENT: usize = MAX_ACL;
pub const IDLE_NS: u64 = 30_000_000_000;

/// Validate a received transfer before copying from the shared IPC page.
/// A high-speed interrupt endpoint can advertise up to 1024 bytes.
pub fn recv_length(kind: u64, len: u64) -> Option<usize> {
    let limit = match kind {
        EVENT => 1024,
        ACL => MAX_ACL,
        _ => return None,
    };
    (1..=limit as u64).contains(&len).then_some(len as usize)
}

/// A single inventory reply fits one page and its text fits btctl's snapshot.
pub const MAX_CONTROLLERS: usize = 96;
pub const RECORD_BYTES: usize = 20;
const _: () = assert!(MAX_CONTROLLERS * RECORD_BYTES <= crate::vm::PAGE_SIZE);

/// One physically enumerated HCI function. The ID survives logical detach,
/// unlike a lease generation, and is never reused on slot replacement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Controller {
    pub id: u64,
    pub vid: u16,
    pub pid: u16,
    pub bus: u8,
    pub slot: u8,
    pub port: u8,
    /// xHCI Route String, lowest nibble first.
    pub route: u32,
}

impl Controller {
    pub fn encode(self) -> [u8; RECORD_BYTES] {
        let mut row = [0; RECORD_BYTES];
        row[..8].copy_from_slice(&self.id.to_le_bytes());
        row[8..10].copy_from_slice(&self.vid.to_le_bytes());
        row[10..12].copy_from_slice(&self.pid.to_le_bytes());
        row[12..15].copy_from_slice(&[self.bus, self.slot, self.port]);
        row[16..].copy_from_slice(&self.route.to_le_bytes());
        row
    }

    pub fn decode(row: &[u8]) -> Option<Self> {
        if row.len() != RECORD_BYTES || row[15] != 0 {
            return None;
        }
        let c = Self {
            id: u64::from_le_bytes(row[..8].try_into().ok()?),
            vid: u16::from_le_bytes(row[8..10].try_into().ok()?),
            pid: u16::from_le_bytes(row[10..12].try_into().ok()?),
            bus: row[12],
            slot: row[13],
            port: row[14],
            route: u32::from_le_bytes(row[16..].try_into().ok()?),
        };
        let mut route = c.route;
        while route != 0 {
            if route & 15 == 0 {
                return None;
            }
            route >>= 4;
        }
        (c.id != 0
            && c.vid != 0
            && c.pid != 0
            && c.bus != 0
            && c.slot != 0
            && c.port != 0
            && c.route <= 0xfffff)
            .then_some(c)
    }
}

pub fn controllers(frame: CapId) -> IpcMsg {
    transfer(CONTROLLERS, 0, frame, 0)
}

pub fn attach(vid: u16, pid: u16) -> IpcMsg {
    attach_at(vid, pid, 0)
}

pub fn attach_at(vid: u16, pid: u16, id: u64) -> IpcMsg {
    IpcMsg {
        tag: ATTACH,
        words: [0, vid.into(), pid.into(), id, 0, 0],
        ..IpcMsg::default()
    }
}

pub fn boot(vid: u16, pid: u16, id: u64, program: bool) -> IpcMsg {
    IpcMsg {
        tag: if program { INITIALIZE } else { PROBE },
        ..attach_at(vid, pid, id)
    }
}
pub fn boot_status(generation: u64, frame: CapId) -> IpcMsg {
    transfer(BOOT_STATUS, generation, frame, 0)
}

pub fn detach(generation: u64) -> IpcMsg {
    IpcMsg {
        tag: DETACH,
        words: [generation, 0, 0, 0, 0, 0],
        ..IpcMsg::default()
    }
}

fn transfer(tag: u64, generation: u64, frame: CapId, len: usize) -> IpcMsg {
    IpcMsg {
        tag,
        words: [generation, len as u64, 0, 0, 0, 0],
        cap_count: 1,
        caps: [frame, 0, 0, 0],
        ..IpcMsg::default()
    }
}

pub fn recv(generation: u64, frame: CapId) -> IpcMsg {
    transfer(RECV, generation, frame, 0)
}

pub fn send_command(generation: u64, frame: CapId, len: usize) -> IpcMsg {
    transfer(SEND_COMMAND, generation, frame, len)
}

pub fn send_acl(generation: u64, frame: CapId, len: usize) -> IpcMsg {
    transfer(SEND_ACL, generation, frame, len)
}

pub fn validate(msg: &IpcMsg) -> Result<(), i32> {
    let [generation, a, b, c, d, e] = msg.words;
    let open = matches!(msg.tag, ATTACH | PROBE | INITIALIZE);
    let page = matches!(
        msg.tag,
        CONTROLLERS | RECV | SEND_COMMAND | SEND_ACL | BOOT_STATUS
    );
    if msg.cap_count != u8::from(page)
        || (page && msg.caps[0] == 0)
        || [d, e] != [0; 2]
        || (msg.tag == CONTROLLERS || open) != (generation == 0)
        || (!open && [b, c] != [0; 2])
    {
        return Err(-EINVAL);
    }
    match msg.tag {
        ATTACH | PROBE | INITIALIZE
            if (msg.tag == ATTACH || c != 0)
                && (1..=65535).contains(&a)
                && (1..=65535).contains(&b) =>
        {
            Ok(())
        }
        CONTROLLERS | DETACH | RECV | BOOT_STATUS if a == 0 => Ok(()),
        SEND_COMMAND if (3..=MAX_COMMAND as u64).contains(&a) => Ok(()),
        SEND_ACL if (4..=MAX_ACL as u64).contains(&a) => Ok(()),
        _ => Err(-EINVAL),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_limits_include_the_acl_header_only_on_bulk() {
        for (kind, limit) in [(EVENT, 1024), (ACL, 1028)] {
            assert_eq!(recv_length(kind, 0), None);
            assert_eq!(recv_length(kind, 1), Some(1));
            assert_eq!(recv_length(kind, limit), Some(limit as usize));
            assert_eq!(recv_length(kind, limit + 1), None);
            assert_eq!(recv_length(kind, u64::MAX), None);
        }
        assert_eq!(recv_length(0, 1), None);
    }

    #[test]
    fn static_address_requires_two_high_bits_and_mixed_low_bits() {
        for address in [0, 0x8000_0000_0001, 0xc000_0000_0000, 0xffff_ffff_ffff, 1 << 48] {
            assert!(!valid_static(address));
        }
        assert!(valid_static(0xc000_0000_0001));
        assert!(valid_static(0xffff_ffff_fffe));
    }

    #[test]
    fn exact_argument_and_frame_counts() {
        for m in [
            boot(1, 2, 0, true),
            boot(1, 2, 0, false),
            boot_status(0, 42),
            boot_status(1, 0),
        ] {
            assert_eq!(validate(&m), Err(-EINVAL));
        }
        for m in [
            controllers(42),
            boot(1, 2, 3, true),
            boot(1, 2, 3, false),
            boot_status(1, 42),
            attach_at(0x1234, 0x5555, 1024),
            attach(0x8087, 0xa2b),
            detach(1),
            recv(1, 42),
            send_command(8, 42, MAX_COMMAND),
            send_acl(8, 42, MAX_ACL),
        ] {
            assert_eq!(validate(&m), Ok(()));
            assert_eq!(
                validate(&IpcMsg {
                    cap_count: m.cap_count + 1,
                    ..m
                }),
                Err(-EINVAL)
            );
            let mut excess = m;
            excess.words[5] = 1;
            assert_eq!(validate(&excess), Err(-EINVAL));
        }
        for m in [
            controllers(0),
            attach(0, 1),
            attach(1, 0),
            detach(0),
            recv(0, 1),
            recv(1, 0),
            send_command(1, 2, 2),
            send_command(1, 2, MAX_COMMAND + 1),
            send_acl(1, 2, 3),
            send_acl(1, 2, usize::MAX),
        ] {
            assert_eq!(validate(&m), Err(-EINVAL));
        }
    }

    #[test]
    fn inventory_is_exact_and_never_borrows_a_lease() {
        let record = Controller {
            id: 33,
            vid: 0x1234,
            pid: 7,
            bus: 1,
            slot: 3,
            port: 8,
            route: 0x2f1,
        };
        let row = record.encode();
        assert_eq!(Controller::decode(&row), Some(record));
        assert_eq!(Controller::decode(&row[..19]), None);
        for invalid in [
            Controller { id: 0, ..record },
            Controller {
                route: 0x10,
                ..record
            },
            Controller {
                route: 0x111111,
                ..record
            },
        ] {
            assert_eq!(Controller::decode(&invalid.encode()), None);
        }
        for word in 0..6 {
            let mut request = controllers(42);
            request.words[word] = 1;
            assert_eq!(validate(&request), Err(-EINVAL));
        }
    }
}
