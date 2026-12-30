//! Local Bluetooth control. Only selftest and help bypass the console relay.
#![no_std]
#![no_main]
extern crate alloc;

#[path = "btctl/client.rs"]
mod client;
use alloc::string::String;
use corgos_abi::{bt_control as ctl, ipc::IpcMsg, posix::*};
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
    pprintln!("       btctl probe VID PID ID | initialize VID PID ID");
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
    pprintln!("       btctl input on ADDRESS [public|random] | input off");
    pprintln!("Run in the foreground of the active local console. Compare both displays before confirming.");
    pprintln!("Enable input from an authenticated device before starting desktop.");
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
        ("attach" | "probe" | "initialize", [vid, pid, id])
            if id.bytes().all(|b| b.is_ascii_digit()) =>
        {
            let id = id.parse::<u64>().ok().filter(|n| *n != 0)?;
            let op = match name.as_str() {
                "probe" => ctl::PROBE,
                "initialize" => ctl::INITIALIZE,
                _ => ctl::ATTACH,
            };
            (op, hex(vid)?, hex(pid)?, id)
        }
        ("detach", []) => (ctl::DETACH, 0, 0, 0),
        ("advertise", []) => (ctl::ADVERTISE, 30, 0, 0),
        ("advertise", [secs]) => (ctl::ADVERTISE, secs.parse().ok()?, 0, 0),
        ("input", [mode]) if mode == "off" => (ctl::HID_OFF, 0, 0, 0),
        ("input", [mode, addr]) if mode == "on" => (ctl::HID_ON, mac(addr)?, 0, 0),
        ("input", [mode, addr, kind]) if mode == "on" => (
            ctl::HID_ON,
            mac(addr)?,
            match kind.as_str() {
                "public" => 0,
                "random" => 1,
                _ => return None,
            },
            0,
        ),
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
    match client::call(msg) {
        Ok(text) => {
            pprintln!("{}", text.trim_end());
            0
        }
        Err(e) => {
            let why = match e.saturating_neg() {
                EPERM if msg.words[0] == ctl::HID_ON => {
                    "input requires the active local console in the foreground with desktop closed"
                }
                EPERM => "requires the active local console in the foreground",
                EACCES if msg.words[0] == ctl::HID_ON => {
                    "input requires an authenticated matching peer"
                }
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
