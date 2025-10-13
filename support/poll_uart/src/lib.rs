//! Polling-only serial UART drivers (`Pl011` and `ComPort`) for early boot and
//! panic output where interrupts are disabled.
//!
//! Runtime kernel and userspace code should use interrupt-driven drivers
//! instead of this crate.

#![no_std]

mod pl011;
mod uart16550;

pub use pl011::Pl011;
pub use uart16550::BaudDivisor;
pub use uart16550::ComPort;
pub use uart16550::ComPortIo;
