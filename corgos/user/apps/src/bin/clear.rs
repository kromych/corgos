//! Terminal screen clear utility (`/bin/clear`).
//!
//! Emits standard ANSI CSI Erase-in-Display (`ESC[2J`) and Cursor-Home (`ESC[H`)
//! sequences, handled by serial/SSH terminals and the UEFI GOP framebuffer console.

#![no_std]
#![no_main]

use libposix as posix;

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(_arg0: u64) -> ! {
    let _ = posix::write(1, b"\x1b[2J\x1b[H");
    posix::exit(0);
}
