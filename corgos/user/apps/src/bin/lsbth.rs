//! Passive Bluetooth inventory and optional local-console radio details.
#![no_std]
#![no_main]
extern crate alloc;

#[path = "btctl/client.rs"]
mod client;

use corgos_abi::bt_control as ctl;
use libposix::{self as posix, pprintln};

fn inventory() -> Result<(), i32> {
    let usb = match posix::read_file_to_string("/proc/usb") {
        Err(e) if e == -corgos_abi::posix::ENOENT => alloc::string::String::new(),
        result => result?,
    };
    let mut found = false;
    for line in usb.lines() {
        // Match the class column only. A product string can also contain
        // the word Bluetooth on an unrelated USB device.
        let mut fields = line.trim().splitn(6, ' ');
        let (Some(bus), Some(device), Some(ids), Some(speed), Some("Bluetooth"), Some(description)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        pprintln!(
            "Bus {bus:0>3} Device {device:0>3}  {ids}  {speed}  {}",
            description.trim()
        );
        found = true;
    }
    if !found {
        pprintln!("lsbth: no USB Bluetooth devices");
    }
    Ok(())
}

fn details() -> Result<(), i32> {
    let controllers = client::call(ctl::request(ctl::CONTROLLERS, 0, 0, 0))?;
    pprintln!("{}", controllers.trim_end());
    if controllers.starts_with("no compatible") {
        return Ok(());
    }
    for slot in 0..ctl::MAX_RADIOS {
        let query = |op| {
            let mut request = ctl::request(op, 0, 0, 0);
            request.words[4] = slot as u64;
            client::call(request)
        };
        let status = query(ctl::STATUS)?;
        // Omit remote addresses, comparison prompts and bond data. Only
        // the first line describes the local controller.
        let first = status.lines().next().unwrap_or("unknown");
        pprintln!("Slot {}  {first}", slot + 1);
        if let Some(report) = status.lines().find(|l| l.starts_with("firmware ")) {
            if first == "Detached" {
                pprintln!("  Last {report}");
            } else {
                pprintln!("  {report}");
            }
        }
        if first != "Detached" {
            pprintln!("  {}", query(ctl::STATS)?.trim_end());
        }
    }
    Ok(())
}

fn run(verbose: bool) -> i32 {
    if let Err(e) = inventory() {
        pprintln!("lsbth: cannot read /proc/usb ({e})");
        return 1;
    }
    if verbose {
        if let Err(e) = details() {
            if e == -corgos_abi::posix::EPERM {
                pprintln!("lsbth: -v requires the active local console in the foreground ({e})");
            } else {
                pprintln!("lsbth: controller details unavailable ({e})");
            }
            return 1;
        }
    }
    0
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(sp: u64) -> ! {
    let args = posix::read_args(sp);
    let status = match args.get(1..).unwrap_or_default() {
        [] => run(false),
        [opt] if opt == "-v" => run(true),
        options => {
            pprintln!("Usage: lsbth [-v]");
            pprintln!("List USB Bluetooth devices. Use -v at the local console for controller parameters and timing.");
            if matches!(options,[s] if s=="-h" || s=="--help") {
                0
            } else {
                2
            }
        }
    };
    posix::exit(status)
}
