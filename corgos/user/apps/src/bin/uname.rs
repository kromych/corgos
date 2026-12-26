//! System identification utility (`/bin/uname`).
//!
//! Supports `-s` (kernel name), `-n` (hostname/nodename), `-r` (release),
//! `-v` (Git revision), `-m` (machine architecture), and `-a` (all fields).
//! With no flags, print a concise CorgOS summary including the CPU count.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::build_info::{arch_name, GIT_REV, VERSION};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let info = sys::sysinfo().unwrap_or_default();
    let arch = arch_name(info.arch);
    if args.len() <= 1 {
        pprintln!("CorgOS {VERSION} {GIT_REV} {arch} ({} CPUs)", info.online_cpus);
        posix::exit(0);
    }

    let mut show_s = false;
    let mut show_n = false;
    let mut show_r = false;
    let mut show_v = false;
    let mut show_m = false;
    for arg in &args[1..] {
        if let Some(flags) = arg.strip_prefix('-') {
            for ch in flags.chars() {
                match ch {
                    'a' => {
                        show_s = true;
                        show_n = true;
                        show_r = true;
                        show_v = true;
                        show_m = true;
                    }
                    's' => show_s = true,
                    'n' => show_n = true,
                    'r' => show_r = true,
                    'v' => show_v = true,
                    'm' => show_m = true,
                    _ => {}
                }
            }
        }
    }
    if !show_s && !show_n && !show_r && !show_v && !show_m {
        show_s = true;
    }

    let host = if show_n {
        posix::gethostname()
    } else {
        String::new()
    };
    let mut parts: Vec<&str> = Vec::new();
    if show_s {
        parts.push("CorgOS");
    }
    if show_n {
        parts.push(&host);
    }
    if show_r {
        parts.push(VERSION);
    }
    if show_v {
        parts.push(GIT_REV);
    }
    if show_m {
        parts.push(arch);
    }
    pprintln!("{}", parts.join(" "));
    posix::exit(0);
}
