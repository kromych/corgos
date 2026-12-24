//! Filesystem unmount utility (`/bin/umount`).
//!
//! Detaches an active loop-mounted filesystem at the given mountpoint via `vfsd`.

#![no_std]
#![no_main]

extern crate alloc;

use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let Some(target) = args.get(1) else {
        pprintln!("Usage: umount <mountpoint>");
        posix::exit(1);
    };
    let rc = posix::umount(target);
    if rc < 0 {
        pprintln!("umount: failed to unmount '{target}' (err={rc})");
        posix::exit(1);
    }
    posix::exit(0);
}
