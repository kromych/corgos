//! Minimal userspace runtime helpers: debug console printing (`uprint!`/`uprintln!`) and panic handler.

use crate::sys;
use core::fmt::{self, Write};

pub struct DebugWriter {
    buf: [u8; 512],
    len: usize,
}

impl DebugWriter {
    const fn new() -> Self {
        Self {
            buf: [0; 512],
            len: 0,
        }
    }

    fn flush(&mut self) {
        if self.len > 0 {
            sys::debug_write(&self.buf[..self.len]);
            self.len = 0;
        }
    }
}

impl Write for DebugWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut rem = s.as_bytes();
        while !rem.is_empty() {
            let space = self.buf.len() - self.len;
            if space == 0 {
                self.flush();
                continue;
            }
            let take = space.min(rem.len());
            self.buf[self.len..self.len + take].copy_from_slice(&rem[..take]);
            self.len += take;
            rem = &rem[take..];
        }
        Ok(())
    }
}

pub fn _uprint(args: fmt::Arguments<'_>) {
    let mut w = DebugWriter::new();
    let _ = w.write_fmt(args);
    w.flush();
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
