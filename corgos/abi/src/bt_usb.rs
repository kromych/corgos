//! Private bluetoothd ↔ xhcid endpoint. Only init grants access. Each transfer
//! copies one raw HCI command, event fragment or ACL fragment via one page.
//! No H4 prefix and no DMA capability crosses this boundary.
//!
//! Reply words are `[status, generation, vid, pid, bus, slot]` on attach,
//! `[status, generation, kind, length, 0, 0]` on receive. Status is zero or
//! a negative errno. EAGAIN means no input and EBUSY means retry later.

use crate::{cap::CapId, ipc::IpcMsg, posix::EINVAL};

pub const SLOT: CapId = 52;
pub const PRESENT: u32 = 1 << 6;
pub const ATTACH: u64 = 1;
pub const DETACH: u64 = 2;
pub const RECV: u64 = 3;
pub const SEND_COMMAND: u64 = 4;
pub const SEND_ACL: u64 = 5;
pub const EVENT: u64 = 4;
pub const ACL: u64 = 2;
pub const MAX_COMMAND: usize = 3 + 255;
pub const MAX_ACL: usize = 4 + 1024;
pub const MAX_FRAGMENT: usize = 1024;
pub const IDLE_NS: u64 = 30_000_000_000;

pub fn attach(vid: u16, pid: u16) -> IpcMsg {
    IpcMsg {
        tag: ATTACH,
        words: [0, vid.into(), pid.into(), 0, 0, 0],
        ..IpcMsg::default()
    }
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
    let page = matches!(msg.tag, RECV | SEND_COMMAND | SEND_ACL);
    if msg.cap_count != u8::from(page)
        || (page && msg.caps[0] == 0)
        || [c, d, e] != [0; 3]
        || (msg.tag == ATTACH) != (generation == 0)
        || (msg.tag != ATTACH && b != 0)
    {
        return Err(-EINVAL);
    }
    match msg.tag {
        ATTACH if (1..=65535).contains(&a) && (1..=65535).contains(&b) => Ok(()),
        DETACH | RECV if a == 0 => Ok(()),
        SEND_COMMAND if (3..=MAX_COMMAND as u64).contains(&a) => Ok(()),
        SEND_ACL if (4..=MAX_ACL as u64).contains(&a) => Ok(()),
        _ => Err(-EINVAL),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_argument_and_frame_counts() {
        for m in [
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
}
