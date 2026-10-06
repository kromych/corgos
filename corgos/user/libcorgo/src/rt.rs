//! Minimal userspace runtime helpers: debug console printing (`uprint!`/`uprintln!`) and panic handler.

use crate::sys;
use core::fmt::{self, Write};

pub struct DebugWriter;

impl Write for DebugWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        sys::debug_write(s.as_bytes());
        Ok(())
    }
}

pub fn _uprint(args: fmt::Arguments<'_>) {
    let _ = DebugWriter.write_fmt(args);
}

#[macro_export]
macro_rules! uprint {
    ($($arg:tt)*) => ($crate::rt::_uprint(format_args!($($arg)*)));
}

#[macro_export]
macro_rules! uprintln {
    () => ($crate::uprint!("\n"));
    ($($arg:tt)*) => ($crate::uprint!("{}\n", format_args!($($arg)*)));
}

#[panic_handler]
fn user_panic(info: &core::panic::PanicInfo<'_>) -> ! {
    uprintln!("[USER PANIC tid={}] {info}", sys::thread_self());
    sys::thread_exit(-1)
}
