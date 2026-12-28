//! Exercise the Bluetooth LE host without opening a hardware endpoint.
#![no_std]
#![no_main]

use libposix::{self as posix, pprintln};

fn selftest() -> i32 {
    match corgos_bluetooth::self_test() {
        Ok(()) => {
            pprintln!("btctl selftest passed (software controller)");
            pprintln!("LE scan, timeout, cancellation and 100 connect/disconnect cycles");
            pprintln!("ACL credits, fragmentation, GATT discovery, read and write");
            pprintln!("Battery Level 86%, then 85% by notification");
            0
        }
        Err(error) => {
            pprintln!("btctl selftest failed ({error:?})");
            1
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(sp: u64) -> ! {
    let args = posix::read_args(sp);
    let status = match args.get(1..).unwrap_or_default() {
        [cmd] if cmd == "selftest" => selftest(),
        rest => {
            pprintln!("Usage: btctl selftest");
            if matches!(rest, [cmd] if cmd == "--help" || cmd == "-h") {
                0
            } else {
                2
            }
        }
    };
    posix::exit(status)
}
