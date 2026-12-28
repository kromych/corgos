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
}

impl<'a, M: MmioSpace> XhciDbcTransport<'a, M> {
    pub fn new(dbc: &'a mut XhciDbc, mmio: &'a M) -> Self {
        dbc.post_rx_buffer(mmio, 0, 512);
        Self {
            dbc,
            mmio,
            tx_buf: Vec::with_capacity(256),
            rx_fifo: VecDeque::with_capacity(512),
        }
    }

    fn poll_dbc_rx(&mut self) {
        let fifo = &mut self.rx_fifo;
        self.dbc.drain_events(self.mmio, |bytes| fifo.extend(bytes));
        self.dbc.post_rx_buffer(self.mmio, 0, 512);
    }
}

impl<M: MmioSpace> DebugByteTransport for XhciDbcTransport<'_, M> {
    fn write_byte(&mut self, byte: u8) -> Result<(), TransportError> {
        if self.tx_buf.len() >= 256 {
            self.flush()?;
        }
        self.tx_buf.push(byte);
        if self.tx_buf.len() >= 256 {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), TransportError> {
        self.poll_dbc_rx();
        if !self.tx_buf.is_empty() {
            let n = self.dbc.write_bytes(self.mmio, &self.tx_buf);
            self.tx_buf.drain(..n);
            if !self.tx_buf.is_empty() {
                return Err(TransportError);
            }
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
