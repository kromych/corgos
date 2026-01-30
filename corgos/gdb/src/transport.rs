//! Byte transport adapters bridging `gdbstub::conn::Connection` to serial UARTs
//! (16550A / PL011) and Synopsys/Intel xHCI USB3 Debug Capability (`XhciDbc`).

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use corgos_usb::dbc::XhciDbc;
use corgos_usb::xhci::MmioSpace;
use gdbstub::conn::Connection;

/// Error returned by a [`DebugByteTransport`] write or flush operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportError;

/// Minimal hardware/virtual byte-stream transport for the GDB Remote Serial Protocol.
pub trait DebugByteTransport {
    fn write_byte(&mut self, byte: u8) -> Result<(), TransportError>;
    fn flush(&mut self) -> Result<(), TransportError>;
    fn try_read_byte(&mut self) -> Option<u8>;
    /// Optional architecture wait hint (e.g. `hlt`/`wfi`/short pause) when stopped in debugger.
    fn wait_hint(&mut self) {}
}

impl<T: DebugByteTransport + ?Sized> DebugByteTransport for &mut T {
    fn write_byte(&mut self, byte: u8) -> Result<(), TransportError> {
        (**self).write_byte(byte)
    }
    fn flush(&mut self) -> Result<(), TransportError> {
        (**self).flush()
    }
    fn try_read_byte(&mut self) -> Option<u8> {
        (**self).try_read_byte()
    }
    fn wait_hint(&mut self) {
        (**self).wait_hint()
    }
}

/// Wrapper implementing `gdbstub::conn::Connection` for any `DebugByteTransport`.
pub struct GdbTransportConn<Tr: DebugByteTransport> {
    inner: Tr,
}

impl<Tr: DebugByteTransport> GdbTransportConn<Tr> {
    pub fn new(inner: Tr) -> Self {
        Self { inner }
    }

    pub fn inner_mut(&mut self) -> &mut Tr {
        &mut self.inner
    }

    pub fn into_inner(self) -> Tr {
        self.inner
    }
}

impl<Tr: DebugByteTransport> Connection for GdbTransportConn<Tr> {
    type Error = TransportError;

    fn write(&mut self, byte: u8) -> Result<(), Self::Error> {
        self.inner.write_byte(byte)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.inner.flush()
    }
}

/// `gdbstub` transport over Synopsys/Intel xHCI USB3 Debug Capability (`XhciDbc`),
/// enabling GDB debugging over USB3 on machines without legacy COM ports.
pub struct XhciDbcTransport<'a, M: MmioSpace> {
    dbc: &'a mut XhciDbc,
    mmio: &'a M,
    tx_buf: Vec<u8>,
    rx_fifo: VecDeque<u8>,
    rx_armed: bool,
}

impl<'a, M: MmioSpace> XhciDbcTransport<'a, M> {
    pub fn new(dbc: &'a mut XhciDbc, mmio: &'a M) -> Self {
        let mut t = Self {
            dbc,
            mmio,
            tx_buf: Vec::with_capacity(256),
            rx_fifo: VecDeque::with_capacity(512),
            rx_armed: false,
        };
        t.ensure_rx_armed();
        t
    }

    fn ensure_rx_armed(&mut self) {
        if !self.rx_armed {
            self.dbc.post_rx_buffer(self.mmio, 0, 512);
            self.rx_armed = true;
        }
    }

    fn poll_dbc_rx(&mut self) {
        self.ensure_rx_armed();
        let rx_fifo = &mut self.rx_fifo;
        let mut got_rx = false;
        let _ = self.dbc.drain_events(self.mmio, |bytes| {
            for &b in bytes {
                rx_fifo.push_back(b);
            }
            got_rx = true;
        });
        if got_rx {
            self.rx_armed = false;
            self.ensure_rx_armed();
        }
    }
}

impl<M: MmioSpace> DebugByteTransport for XhciDbcTransport<'_, M> {
    fn write_byte(&mut self, byte: u8) -> Result<(), TransportError> {
        self.tx_buf.push(byte);
        if self.tx_buf.len() >= 256 {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), TransportError> {
        if !self.tx_buf.is_empty() {
            let mut off = 0usize;
            while off < self.tx_buf.len() {
                let n = self.dbc.write_bytes(self.mmio, &self.tx_buf[off..]);
                if n == 0 {
                    break;
                }
                off += n;
            }
            self.tx_buf.clear();
            let _ = self.dbc.drain_events(self.mmio, |bytes| {
                for &b in bytes {
                    self.rx_fifo.push_back(b);
                }
            });
        }
        Ok(())
    }

    fn try_read_byte(&mut self) -> Option<u8> {
        if self.rx_fifo.is_empty() {
            self.poll_dbc_rx();
        }
        self.rx_fifo.pop_front()
    }
}
