//! Polling-only 16550-compatible x86 COM port UART driver.
//!
//! Intended for single-threaded, interrupt-free early boot environments.
//! On AArch64 targets, port I/O helpers compile as no-ops.
//!
//! Register map:
//!
//! COM1 COM2 COM3 COM4 Offs. `DLAB` Register
//! ------------------------------------------------------------------------------
//! 3F8h 2F8h 3E8h 2E8h  +0     0    `RBR` Receive Buffer Register (read-only) or
//!                                  `THR` Transmitter Holding Register (write-only)
//! 3F9h 2F9h 3E9h 2E9h  +1     0    `IER` Interrupt Enable Register
//! 3F8h 2F8h 3E8h 2E8h  +0     1    `DL`  Divisor Latch (LSB); +0/+1 can be
//! 3F9h 2F9h 3E9h 2E9h  +1     1    `DL`  accessed together as a 16-bit word (MSB)
//! 3FAh 2FAh 3EAh 2EAh  +2     x    `IIR` Interrupt Identification Register (r/o) or
//!                                  `FCR` FIFO Control Register (w/o, 16550+ only)
//! 3FBh 2FBh 3EBh 2EBh  +3     x    `LCR` Line Control Register
//! 3FCh 2FCh 3ECh 2ECh  +4     x    `MCR` Modem Control Register
//! 3FDh 2FDh 3EDh 2EDh  +5     x    `LSR` Line Status Register
//! 3FEh 2FEh 3EEh 2EEh  +6     x    `MSR` Modem Status Register
//! 3FFh 2FFh 3EFh 2EFh  +7     x    `SCR` Scratch Register (16450+ and some 8250s)
//!
//! Bit layout:
//!
//! Register    Bit 7    Bit 6    Bit 5    Bit 4    Bit 3    Bit 2    Bit 1    Bit 0
//! ---------------------------------------------------------------------------------
//! `IER`       0        0        0        0        `EDSSI`  `ELSI`   `ETBEI`  `ERBFI`
//! `IIR` (r/o) FIFO en  FIFO en  0        0        `IID2`   `IID1`   `IID0`   pending
//! `FCR` (w/o) - RX trigger -    0        0        DMA sel  XFres    RFres    enable
//! `LCR`       `DLAB`   `SBR`    stick    even sel Par en   stopbits - word length -
//! `MCR`       0        0        0        Loop     `OUT2`   `OUT1`   `RTS`    `DTR`
//! `LSR`       FIFOerr  `TEMT`   `THRE`   Break    `FE`     `PE`     `OE`     `RBF`
//! `MSR`       `DCD`    `RI`     `DSR`    `CTS`    `DDCD`   `TERI`   `DDSR`   `DCTS`
//!
//! Bit definitions:
//! - `EDSSI`: Enable Delta Status Signals Interrupt
//! - `ELSI`: Enable Line Status Interrupt
//! - `ETBEI`: Enable Transmitter Buffer Empty Interrupt
//! - `ERBFI`: Enable Receiver Buffer Full Interrupt
//! - `IID#`: Interrupt identification bits; `pending` is 0 when an interrupt is pending
//! - `DLAB`: Divisor Latch Access Bit
//! - `SBR`: Set Break
//! - `TEMT`: Transmitter Empty (shift register and holding register empty)
//! - `THRE`: Transmitter Holding Register Empty (ready for next write to `THR`)
//! - `FE` / `PE` / `OE`: Framing / Parity / Overrun Error
//! - `RBF`: Receiver Buffer Full (data available)
//! - `DCD` / `RI` / `DSR` / `CTS`: Data Carrier Detect / Ring Indicator / Data Set Ready / Clear To Send
//! - `DDCD` / `TERI` / `DDSR` / `DCTS`: Delta status flags for `DCD`, trailing-edge `RI`, `DSR`, and `CTS`

#[cfg(target_arch = "x86_64")]
use core::arch::asm;

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComPortIo {
    Com1 = 0x3F8,
    Com2 = 0x2F8,
    Com3 = 0x3E8,
    Com4 = 0x2E8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UartKind {
    None,
    Uart8250,
    Uart16450, // 8250 with scratch reg.
    Uart16550,
    Uart16550a,
}

#[repr(u16)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum BaudDivisor {
    Baud9600 = 0xC,
    Baud19200 = 0x6,
    Baud38400 = 0x3,
    Baud57600 = 0x2,
    Baud115200 = 0x1,
}

#[inline]
fn outp8(port: u16, val: u8) {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: Bootloader/early-boot runs in Ring 0 with direct 16550A COM port I/O privileges.
        unsafe {
            asm!("outb %al, %dx", in("al") val, in("dx") port, options(att_syntax, nostack, nomem));
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = (port, val);
    }
}

#[inline]
fn inp8(port: u16) -> u8 {
    #[cfg(target_arch = "x86_64")]
    {
        let mut val;
        // SAFETY: Bootloader/early-boot runs in Ring 0 with direct 16550A COM port I/O privileges.
        unsafe {
            asm!("inb %dx, %al", out("al") val, in("dx") port, options(att_syntax, nostack, nomem));
        }
        val
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = port;
        0
    }
}

#[inline]
#[allow(dead_code)]
fn inp16(port: u16) -> u16 {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: Bootloader/early-boot runs in Ring 0 with direct 16550A COM port I/O privileges.
        unsafe {
            let mut val;
            asm!("inw %dx, %ax", out("ax") val, in("dx") port, options(att_syntax, nostack, nomem));
            val
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = port;
        0
    }
}

fn detect(port: ComPortIo) -> UartKind {
    let base_addr = port as u16;
    let iir = base_addr + 2; // Interrupt Id Register: +2
    let lsr = base_addr + 5; // Line Status Register:  +5
    let scr = base_addr + 7; // Scratch Register:      +7

    // An unpopulated x86 I/O port floats high (`0xFF`) across all registers.
    if inp8(lsr) == 0xFF && inp8(iir) == 0xFF {
        return UartKind::None;
    }

    // Probe the 16450+ scratch register (`+7`) non-destructively.
    let old_scr = inp8(scr);
    outp8(scr, 0x55);
    let has_scr = inp8(scr) == 0x55 && {
        outp8(scr, 0xAA);
        inp8(scr) == 0xAA
    };
    outp8(scr, old_scr);
    if !has_scr {
        return UartKind::Uart8250;
    }

    // Enable FIFO briefly and read `IIR[7:6]` to distinguish 16450 / 16550 / 16550A.
    outp8(iir, 0x01);
    let data = inp8(iir);
    outp8(iir, 0x00);
    if (data & 0x80) == 0 {
        return UartKind::Uart16450;
    }
    if (data & 0x40) == 0 {
        return UartKind::Uart16550;
    }
    UartKind::Uart16550a
}

fn init(port: ComPortIo, kind: UartKind, baud: BaudDivisor) {
    let base_addr = port as u16;
    let ier = base_addr + 1; // Interrupt Enable Register
    let fcr = base_addr + 2; // FIFO Control Register
    let lcr = base_addr + 3; // Line Control Register
    let mcr = base_addr + 4; // Modem Control Register

    // Disable interrupts and set 8N1 with DLAB clear.
    outp8(ier, 0x00);
    outp8(lcr, 0x03);
    outp8(fcr, 0x00);
    if kind > UartKind::Uart8250 {
        outp8(fcr, 0x06);
    }

    // Program 16-bit baud divisor using two 8-bit I/O writes for LPC/SuperIO compatibility.
    let div = baud as u16;
    outp8(lcr, 0x83);
    outp8(base_addr, (div & 0xFF) as u8);
    outp8(ier, ((div >> 8) & 0xFF) as u8);

    // Clear DLAB (8N1), keep interrupts masked, enable FIFO if available, assert DTR | RTS.
    outp8(lcr, 0x03);
    outp8(ier, 0x00);
    if kind > UartKind::Uart8250 {
        outp8(fcr, 0x07);
    }
    outp8(mcr, 0x03);
}

fn send_byte(port: ComPortIo, byte: u8) {
    let base_addr = port as u16;
    let lsr = base_addr + 5; // Line Status Register

    // Bounded wait for Transmitter Holding Register Empty (`THRE`, bit 5).
    for _ in 0..100_000u32 {
        if (inp8(lsr) & 0x20) != 0 {
            break;
        }
        core::hint::spin_loop();
    }

    outp8(base_addr, byte);
}

fn receive_byte(port: ComPortIo) -> u8 {
    let base_addr = port as u16;
    let lsr = base_addr + 5; // Line Status Register

    // Wait until `RBF` (receiver buffer full) is set; line errors in `LSR` are not inspected.
    while (inp8(lsr) & 0x1) == 0 {
        core::hint::spin_loop();
    }

    inp8(base_addr)
}

/// Serial port configured for 8 data bits, 1 stop bit, and no parity (8N1).
#[derive(Debug, Clone, Copy)]
pub struct ComPort {
    port: ComPortIo,
    kind: UartKind,
}

impl ComPort {
    pub fn new(port: ComPortIo, baud: BaudDivisor) -> Self {
        let kind = detect(port);
        if kind > UartKind::None {
            init(port, kind, baud);
        }

        Self { port, kind }
    }

    pub fn kind(&self) -> UartKind {
        self.kind
    }

    pub fn send_byte(&self, byte: u8) {
        if self.kind != UartKind::None {
            send_byte(self.port, byte);
        }
    }

    pub fn receive_byte(&self) -> u8 {
        if self.kind != UartKind::None {
            receive_byte(self.port)
        } else {
            0xff
        }
    }
}

impl core::fmt::Write for ComPort {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for byte in s.bytes() {
            self.send_byte(byte);
        }
        Ok(())
    }
}
