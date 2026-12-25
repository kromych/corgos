//! Minimal userspace runtime helpers: debug console printing (`uprint!`/`uprintln!`) and panic handler.

use crate::{heap, sys};
use core::fmt::{self, Write};
use corgos_abi::cap::{CAP_POSIX_ENDPOINT, CAP_SELF_ASPACE};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::PosixOp;
use corgos_abi::vm::VmPerms;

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

struct StackBuf {
    buf: [u8; 512],
    len: usize,
}

impl Write for StackBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let take = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
        self.len += take;
        Ok(())
    }
}

#[panic_handler]
fn user_panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let mut sb = StackBuf {
        buf: [0u8; 512],
        len: 0,
    };
    let _ = writeln!(sb, "[USER PANIC tid={}] {info}", sys::thread_self());
    let msg = &sb.buf[..sb.len];
    // Report to kernel debug console (succeeds for microkernel servers holding `CAP_DEBUG_LOG`).
    sys::debug_write(msg);
    // Also report to POSIX stderr and notify `posixd` (`PosixOp::Exit`) for POSIX processes so
    // panicking user apps print their message and never leave parent `waitpid()` hanging.
    if let Ok((shm, _)) = sys::frame_alloc(1) {
        let va = heap::reserve_va_range(4096);
        if sys::vm_map(CAP_SELF_ASPACE, shm, va, VmPerms::READ | VmPerms::WRITE, 1).is_ok() {
            // SAFETY: `va` maps 4096 RW bytes exclusively allocated here (`msg.len() <= 512`).
            unsafe {
                core::ptr::copy_nonoverlapping(msg.as_ptr(), va as *mut u8, msg.len());
            }
            let mut wreq = IpcMsg {
                tag: PosixOp::Write as u64,
                ..IpcMsg::default()
            };
            wreq.words[0] = 2; // stderr
            wreq.words[1] = msg.len() as u64;
            wreq.caps[0] = shm;
            wreq.cap_count = 1;
            let _ = sys::ipc_call(CAP_POSIX_ENDPOINT, &wreq);
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, va, 1);
        }
        let _ = sys::cap_delete(shm);
    }
    let mut ereq = IpcMsg {
        tag: PosixOp::Exit as u64,
        ..IpcMsg::default()
    };
    ereq.words[0] = 101;
    let _ = sys::ipc_call(CAP_POSIX_ENDPOINT, &ereq);
    sys::thread_exit(-1)
}
