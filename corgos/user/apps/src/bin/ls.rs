//! Directory listing utility (`/bin/ls`).
//!
//! Lists entries in the given directory (or `.` if omitted), appending `/` to
//! subdirectories. Known limitation: option flags (`-l`, `-a`, etc.) and
//! multiple path arguments are not supported.

#![no_std]
#![no_main]
extern crate alloc;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let path = args.get(1).map_or(".", |s| s.as_str());
    match posix::getdents(path) {
        Ok(ents) => {
            for e in ents {
                let name = core::str::from_utf8(&e.d_name[..e.d_namlen as usize]).unwrap_or("?");
                let tag = if e.d_type == 2 { "/" } else { "" };
                pprintln!("{name}{tag}");
            }
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("ls: cannot list '{path}' (err={e})");
            posix::exit(1);
        }
    }
}
