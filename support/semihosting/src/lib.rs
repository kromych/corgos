//! Host semihosting helpers for QEMU and compatible debuggers.
//!
//! - On AArch64, uses ARM semihosting (`hlt #0xF000`) for host exit and debug
//!   console output.
//! - On x86_64, writes to QEMU's `isa-debug-exit` I/O port (`0x501`) for host
//!   exit only.
//!
//! Known limitation: issuing semihosting traps outside a supporting emulator
//! or debugger causes a hardware fault (AArch64) or has no effect (x86_64).

#![no_std]

pub struct Semihosting;

/// Semihosting for AArch64.
///
/// See the [ARM Semihosting Specification](https://github.com/ARM-software/abi-aa/blob/main/semihosting/semihosting.rst)
/// for further details.
#[cfg(target_arch = "aarch64")]
pub mod aarch64 {
    use crate::Semihosting;
    use core::arch::asm;

    macro_rules! host_trap {
        () => {
            "hlt #0xF000"
        };
    }

    macro_rules! semi_call {
    // Base case for no additional parameters (just the number).
    ($number:expr) => {{
        let r: u64;
        // SAFETY: ARM AArch64 semihosting `hlt #0xF000` follows the ARM semihosting ABI
        // and only clobbers `x0` as declared in the `asm!` constraints.
        unsafe {
            asm!(
                host_trap!(),
                in("w0") $number,
                lateout("x0") r,
                options(nostack, preserves_flags),
            );
        }
        r
    }};

    // For 1 parameter.
    ($number:expr, $p1:expr) => {{
        let r: u64;
        // SAFETY: ARM semihosting call with 1 parameter; pointer/value validity is upheld by caller.
        unsafe {
            asm!(
                host_trap!(),
                in("w0") $number,
                in("x1") $p1 as u64,
                lateout("x0") r,
                options(nostack, preserves_flags),
            );
        }
        r
    }};

    // For 2 parameters.
    ($number:expr, $p1:expr, $p2:expr) => {{
        let r: u64;
        // SAFETY: ARM semihosting call with 2 parameters; ABI constraints match `hlt #0xF000`.
        unsafe {
            asm!(
                host_trap!(),
                in("w0") $number,
                in("x1") $p1 as u64,
                in("x2") $p2 as u64,
                lateout("x0") r,
                options(nostack, preserves_flags),
            );
        }
        r
    }};

    // For 3 parameters.
    ($number:expr, $p1:expr, $p2:expr, $p3:expr) => {{
        let r: u64;
        // SAFETY: ARM semihosting call with 3 parameters; ABI constraints match `hlt #0xF000`.
        unsafe {
            asm!(
                host_trap!(),
                in("w0") $number,
                in("x1") $p1 as u64,
                in("x2") $p2 as u64,
                in("x3") $p3 as u64,
                lateout("x0") r,
                options(nostack, preserves_flags),
            );
        }
        r
    }};

    // For 4 parameters.
    ($number:expr, $p1:expr, $p2:expr, $p3:expr, $p4:expr) => {{
        let r: u64;
        // SAFETY: ARM semihosting call with 4 parameters; ABI constraints match `hlt #0xF000`.
        unsafe {
            asm!(
                host_trap!(),
                in("w0") $number,
                in("x1") $p1 as u64,
                in("x2") $p2 as u64,
                in("x3") $p3 as u64,
                in("x4") $p4 as u64,
                lateout("x0") r,
                options(nostack, preserves_flags),
            );
        }
        r
    }};
}

    const _SYS_OPEN: u32 = 0x01; // Special file ":semihosting-features" is used to communicate features.
    const _SYS_CLOSE: u32 = 0x02;
    const SYS_WRITEC: u32 = 0x03;
    const SYS_WRITE0: u32 = 0x04;
    const _SYS_WRITE: u32 = 0x05;
    const _SYS_READ: u32 = 0x06;
    const _SYS_READC: u32 = 0x07;
    const _SYS_FLEN: u32 = 0x0c;
    const SYS_EXIT: u32 = 0x18;
    const _SYS_ERRNO: u32 = 0x13;

    impl Semihosting {
        /// Might be divergent if semihosting is present,
        /// or cause a hardware fault. Neither of that impacts
        /// memory-safety, hence not marking as unsafe.
        pub fn exit_host(&self, code: u64) {
            const APPLICATION_EXIT: u64 = 0x20026;

            let data = [APPLICATION_EXIT, code];
            semi_call!(SYS_EXIT, data.as_ptr());
        }

        pub fn exit_host_success(&self) {
            self.exit_host(0)
        }

        pub fn exit_host_failure(&self) {
            self.exit_host(1)
        }

        pub fn write_dbg_char(&self, c: char) {
            let data = [c as u64];
            semi_call!(SYS_WRITEC, data.as_ptr());
        }

        pub fn write_dbg_str0(&self, s: &[u8]) {
            semi_call!(SYS_WRITE0, s.as_ptr());
        }

        pub fn write_dbg_hex(&self, h: u64) {
            let mut hs = [0u8; 19];
            hs[0] = b'0';
            hs[1] = b'x';

            let hexn = |nibble| match nibble {
                0..=9 => nibble + b'0',
                10..=15 => nibble - 10 + b'a',
                _ => panic!("Nibble out of range"),
            };
            for (n, &b) in h.to_be_bytes().iter().enumerate() {
                hs[2 + n * 2] = hexn(b >> 4);
                hs[2 + n * 2 + 1] = hexn(b & 0xf);
            }
            self.write_dbg_str0(&hs);
        }
    }

    impl core::fmt::Write for Semihosting {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let mut buf = [0u8; 512];

            let mut printed = 0;
            while printed < bytes.len() {
                let available = core::cmp::min(buf.len() - 1, bytes.len() - printed);
                buf[0..available].copy_from_slice(&bytes[printed..printed + available]);
                buf[available] = 0;

                self.write_dbg_str0(&buf);

                printed += available;
            }

            Ok(())
        }
    }
}

/// Semihosting for x86_64 via QEMU's `isa-debug-exit` device.
///
/// Only host exits are supported. Uses QEMU's default I/O base (`0x501`);
/// custom `-device isa-debug-exit,iobase=...,iosize=...` configurations are
/// not currently parameterized.
#[cfg(target_arch = "x86_64")]
mod x86_64 {
    use crate::Semihosting;

    pub const IO_BASE: u16 = 0x501;
    pub const SUCCESS_CODE: u8 = 0xf;
    const _CHECK_SUCCESS_CODE_ODD: () = assert!((SUCCESS_CODE & 1) == 1);

    macro_rules! host_trap {
        ($code:expr) => {
            // SAFETY: Port `IO_BASE` (0x501) is QEMU's `isa-debug-exit` I/O port; writing a byte
            // cleanly terminates the VM in QEMU without touching guest RAM or stack state.
            unsafe {
                core::arch::asm!(
                    "out dx, al",
                    in("dx") IO_BASE,
                    in("al") $code,
                    options(nomem, nostack)
                );
            }
        };
    }

    impl Semihosting {
        pub fn exit_host(&self, code: u8) {
            // qemu exits with `(code << 1) | 1`.
            host_trap!(code);
        }

        pub fn exit_host_success(&self) {
            // Shift as qemu does `(code << 1) | 1`.
            self.exit_host(SUCCESS_CODE >> 1)
        }

        pub fn exit_host_failure(&self) {
            self.exit_host(0)
        }
    }
}
