//! Local Bluetooth control. Only selftest and help bypass the privileged relay.
#![no_std]
#![no_main]
extern crate alloc;

use alloc::{string::String, vec::Vec};
use corgos_abi::{bt_control as ctl, cap::CAP_POSIX_ENDPOINT, ipc::IpcMsg, posix::*};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn selftest() -> i32 {
    match corgos_bluetooth::self_test() {
        Ok(()) => {
            pprintln!("btctl selftest passed (software controller)");
            pprintln!("LE scan, timeout, cancellation and 100 connect/disconnect cycles");
            pprintln!("ACL credits, fragmentation, GATT discovery, read and write");
            pprintln!("Battery Level 86%, then 85% by notification");
            pprintln!("LE Numeric Comparison, encryption commands, reconnect and forget");
            0
        }
        Err(error) => {
            pprintln!("btctl selftest failed ({error:?})");
            1
        }
    }
}

fn usage() {
    pprintln!("Use btctl [-a 1|2|3] COMMAND to select a radio slot. The default is 1.");
    pprintln!("Use stats to inspect transfer counts and scheduling delays.");
    pprintln!("Usage: btctl selftest | status | daemon-selftest | controllers");
    pprintln!("       btctl attach VID PID [ID] | detach");
    pprintln!("       btctl scan [1..60 seconds] | devices | cancel");
    pprintln!("       btctl connect AA:BB:CC:DD:EE:FF [public|random] | disconnect");
    pprintln!("       btctl services [START END] | characteristics START END");
    pprintln!("       btctl descriptors START END | read HANDLE | result");
    pprintln!("       btctl subscribe VALUE CCCD notify|indicate|off");
    pprintln!("VID and PID are hexadecimal. Use the decimal ID from btctl controllers.");
    pprintln!("Listing is passive. Attach initializes one controller. Handles are decimal or 0x-prefixed.");
    pprintln!("       btctl advertise [1..60 seconds] | pair | confirm NNNNNN | reject");
    pprintln!("       btctl encrypt | forget");
    pprintln!("Host root required. Compare both displays before confirming.");
    pprintln!("One in-memory bond per adapter. Detaching or rebooting clears it.");
}

fn mac(s: &str) -> Option<u64> {
    let mut parts = s.split(':');
    let mut n = 0;
    for _ in 0..6 {
        let byte = parts.next()?;
        if byte.len() != 2 || !byte.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        n = n << 8 | u8::from_str_radix(byte, 16).ok()? as u64;
    }
    parts.next().is_none().then_some(n)
}

fn hex(s: &str) -> Option<u64> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.is_empty() || s.len() > 4 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

fn handle(s: &str) -> Option<u64> {
    if s.starts_with("0x") {
        hex(s)
    } else {
        s.parse().ok()
    }
}

fn parse(args: &[String]) -> Option<IpcMsg> {
    let (name, rest) = args.split_first()?;
    let (op, a, b, c) = match (name.as_str(), rest) {
        ("stats", []) => (ctl::STATS, 0, 0, 0),
        ("status", []) => (ctl::STATUS, 0, 0, 0),
        ("daemon-selftest", []) => (ctl::SELFTEST, 0, 0, 0),
        ("controllers", []) => (ctl::CONTROLLERS, 0, 0, 0),
        ("attach", [vid, pid]) => (ctl::ATTACH, hex(vid)?, hex(pid)?, 0),
        ("attach", [vid, pid, id]) if id.bytes().all(|b| b.is_ascii_digit()) => {
            let id = id.parse::<u64>().ok().filter(|n| *n != 0)?;
            (ctl::ATTACH, hex(vid)?, hex(pid)?, id)
        }
        ("detach", []) => (ctl::DETACH, 0, 0, 0),
        ("advertise", []) => (ctl::ADVERTISE, 30, 0, 0),
        ("advertise", [secs]) => (ctl::ADVERTISE, secs.parse().ok()?, 0, 0),
        ("pair", []) => (ctl::PAIR, 0, 0, 0),
        ("confirm", [n]) if n.len() == 6 && n.bytes().all(|v| v.is_ascii_digit()) => {
            (ctl::CONFIRM, n.parse().ok()?, 0, 0)
        }
        ("reject", []) => (ctl::REJECT, 0, 0, 0),
        ("forget", []) => (ctl::FORGET, 0, 0, 0),
        ("encrypt", []) => (ctl::ENCRYPT, 0, 0, 0),
        ("scan", []) => (ctl::SCAN, 10, 0, 0),
        ("scan", [seconds]) => (ctl::SCAN, seconds.parse().ok()?, 0, 0),
        ("cancel", []) => (ctl::CANCEL, 0, 0, 0),
        ("devices", []) => (ctl::DEVICES, 0, 0, 0),
        ("connect", [addr]) => (ctl::CONNECT, mac(addr)?, 0, 0),
        ("connect", [addr, kind]) => (
            ctl::CONNECT,
            mac(addr)?,
            match kind.as_str() {
                "public" => 0,
                "random" => 1,
                _ => return None,
            },
            0,
        ),
        ("disconnect", []) => (ctl::DISCONNECT, 0, 0, 0),
        ("services", []) => (ctl::SERVICES, 1, 65535, 0),
        ("services", [a, b]) => (ctl::SERVICES, handle(a)?, handle(b)?, 0),
        ("characteristics", [a, b]) => (ctl::CHARACTERISTICS, handle(a)?, handle(b)?, 0),
        ("descriptors", [a, b]) => (ctl::DESCRIPTORS, handle(a)?, handle(b)?, 0),
        ("read", [a]) => (ctl::READ, handle(a)?, 0, 0),
        ("subscribe", [a, b, mode]) => (
            ctl::SUBSCRIBE,
            handle(a)?,
            handle(b)?,
            match mode.as_str() {
                "notify" => 1,
                "indicate" => 2,
                "off" => 0,
                _ => return None,
            },
        ),
        ("result", []) => (ctl::RESULT, 0, 0, 0),
        _ => return None,
    };
    let msg = ctl::request(op, a, b, c);
    ctl::validate(&msg).ok()?;
    Some(msg)
}

fn call(mut request: IpcMsg) -> Result<String, i32> {
    let slot = request.words[4];
    let mut bytes = Vec::new();
    let mut expected = None;
    loop {
        let reply = sys::ipc_call_timeout(CAP_POSIX_ENDPOINT, &request, 2_500_000_000)
            .map_err(|_| -ETIMEDOUT)?;
        if reply.cap_count != 0 {
            for &cap in reply.caps.iter().take(reply.cap_count as usize) {
                let _ = sys::cap_delete(cap);
            }
            return Err(-EIO);
        }
        let [status, serial, count, _, _, _] = reply.words;
        if status != 0 {
            return Err(i32::try_from(status as i64).unwrap_or(-EIO));
        }
        let len = count as usize;
        if serial == 0
            || !(1..=ctl::MAX_RESPONSE).contains(&len)
            || expected.is_some_and(|prev| prev != (serial, count))
        {
            return Err(-EIO);
        }
        expected = Some((serial, count));
        for word in &reply.words[3..] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        if bytes.len() >= len {
            bytes.truncate(len);
            return String::from_utf8(bytes).map_err(|_| -EIO);
        }
        request = ctl::request(ctl::MORE, serial, bytes.len() as u64, 0);
        request.words[4] = slot;
    }
}

fn run(args: &[String]) -> i32 {
    let (slot, args) = match args {
        [option, slot, tail @ ..] if option == "-a" => {
            let Some(index) = slot
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=ctl::MAX_RADIOS).contains(n))
            else {
                usage();
                return 2;
            };
            (index - 1, tail)
        }
        _ => (0, args),
    };
    match args {
        [cmd] if cmd == "selftest" => return selftest(),
        [cmd] if cmd == "--help" || cmd == "-h" => {
            usage();
            return 0;
        }
        _ => {}
    }
    let Some(mut msg) = parse(args) else {
        usage();
        return 2;
    };
    msg.words[4] = slot as u64;
    match call(msg) {
        Ok(text) => {
            pprintln!("{}", text.trim_end());
            0
        }
        Err(e) => {
            let why = match e.saturating_neg() {
                EPERM => "host root required",
                EACCES => "operation denied or comparison rejected",
                ENODEV => "no matching adapter or Bluetooth service",
                EEXIST => {
                    "multiple matching adapters. Run btctl controllers, then attach VID PID ID"
                }
                EBUSY => "busy. Check status and cancel or disconnect before detaching",
                EAGAIN => "response expired. Repeat the query",
                ETIMEDOUT => "service timed out",
                ENOTCONN => "no LE connection",
                ENODATA => "no GATT result",
                EOPNOTSUPP => "unsupported controller or operation",
                EINVAL => "invalid request or handle range",
                _ => "operation failed",
            };
            pprintln!("btctl: {why} ({e})");
            1
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(sp: u64) -> ! {
    let args = posix::read_args(sp);
    posix::exit(run(args.get(1..).unwrap_or_default()))
}
