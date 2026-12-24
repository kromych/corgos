//! System identification utility (`/bin/uname`).
//!
//! Prints the CorgOS version, target architecture (`x86_64-v3` or `aarch64-v8.4`),
//! and online CPU count. Known limitation: ignores command-line flags.

#![no_std]
#![no_main]
extern crate alloc;
use corgos_abi::boot::{ARCH_X86_64_V2, ARCH_X86_64_V3};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_arg0: u64) -> ! {
    let info = sys::sysinfo().unwrap_or_default();
    let arch = if info.arch == ARCH_X86_64_V3 {
        "x86_64-v3"
    } else if info.arch == ARCH_X86_64_V2 {
        "x86_64-v2"
    } else {
        "aarch64-v8.4"
    };
    pprintln!("CorgOS 0.1.0 microkernel {arch} SMP ({} CPUs)", info.online_cpus);
    posix::exit(0);
}
