//! Change file permission bits (`/bin/chmod <octal-mode> <path>...`).

#![no_std]
#![no_main]

extern crate alloc;

use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    if args.len() < 3 {
        pprintln!("usage: chmod <octal-mode> <path>...");
        posix::exit(1);
    }
    let Ok(mode) = u32::from_str_radix(&args[1], 8) else {
        pprintln!("chmod: invalid octal mode '{}'", args[1]);
        posix::exit(1);
    };
    if mode > 0o7777 {
        pprintln!("chmod: mode out of range '{}'", args[1]);
        posix::exit(1);
    }
    let mut exit_code = 0;
    for path in &args[2..] {
        let rc = posix::chmod(path, mode);
        if rc < 0 {
            pprintln!("chmod: cannot change mode of '{path}' (err={rc})");
            exit_code = 1;
        }
    }
    posix::exit(exit_code);
}
