//! File metadata inspection utility (`/bin/stat`).
//!
//! Prints `ino`, `mode`, `size`, `links`, and `blksize` for each path argument.
//! Known limitation: formatting options and symlink-specific flags are not
//! implemented.

#![no_std]
#![no_main]
extern crate alloc;
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    for p in args.iter().skip(1) {
        match posix::stat(p) {
            Ok(st) => pprintln!(
                "path={p} ino={} mode={:#o} uid={} gid={} size={} links={} blksize={}",
                st.st_ino,
                st.st_mode,
                st.st_uid,
                st.st_gid,
                st.st_size,
                st.st_nlink,
                st.st_blksize
            ),
            Err(e) => {
                pprintln!("stat: cannot stat '{p}' (err={e})");
                posix::exit(1);
            }
        }
    }
    posix::exit(0);
}
