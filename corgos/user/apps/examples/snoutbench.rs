//! Developer-only synthetic duplex benchmark. No terminal or camera interface.
#![no_std]
#![no_main]

extern crate alloc;

#[path = "snoutbench/run.rs"]
mod bench;
#[path = "../src/bin/snout/bytes.rs"]
mod bytes;
#[path = "snoutbench/fixture.rs"]
mod fixture;
#[path = "../src/bin/snout/peer.rs"]
mod peer;
#[path = "../src/bin/snout/private.rs"]
mod private;
#[path = "../src/bin/snout/screen.rs"]
#[allow(dead_code)] // Only the duplex layout is needed for the benchmark.
mod screen;

use bytes::PrivateBytes;
use libcorgo::sys;
use libposix::{self as posix, pprintln};
use private::{check_destination, save};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(sp: u64) -> ! {
    let args = posix::read_args(sp);
    match bench::run(args.get(1..).unwrap_or_default(), |status| {
        pprintln!("{status}")
    }) {
        Ok(text) => {
            pprintln!("{text}");
            posix::exit(0);
        }
        Err(err) => {
            pprintln!("snoutbench: {err}");
            posix::exit(1);
        }
    }
}
