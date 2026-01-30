//! `no_std + alloc` GDB Remote Serial Protocol (RSP) stub built on `gdbstub 0.7.10`
//! and `gdbstub_arch 0.3.3` for `x86-64-v3` and `ARMv8.4-A`, operating over:
//! - 16550A COM1/COM2 or PrimeCell PL011 serial UARTs
//! - Synopsys/Intel xHCI USB3 Debug Capability (`DbC`) via `corgos_usb::dbc::XhciDbc`
//!
//! Uses a single-threaded target model supporting register/memory access, software
//! breakpoints, and single-stepping; hardware watchpoints and multi-thread debugging
//! are not implemented.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod target;
pub mod transport;

use gdbstub::common::Signal;
use gdbstub::stub::state_machine::GdbStubStateMachine;
use gdbstub::stub::{DisconnectReason, GdbStubBuilder, SingleThreadStopReason};
use gdbstub::target::Target;
use target::ResumeAction;
use transport::{DebugByteTransport, GdbTransportConn};

/// Outcome returned to the microkernel trap handler when GDB resumes or detaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GdbSessionOutcome {
    Resume(ResumeAction),
    Disconnected(DisconnectReason),
    Error,
}

/// Trait unifying `CorgosX64Target` and `CorgosArm64Target` for the generic session driver.
pub trait ResumableTarget: Target {
    fn take_resume_action(&mut self) -> ResumeAction;
}

/// Drive a single `gdbstub 0.7` RSP stop-session over any `DebugByteTransport`
/// (Serial UART, Synopsys/Intel xHCI USB3 DbC, or in-memory test pipe) until GDB
/// issues `c` (Continue), `s` (SingleStep), or `D` / `k` (Disconnect).
pub fn run_stop_session<T, Tr>(
    target: &mut T,
    transport: &mut Tr,
    packet_buf: &mut [u8],
    stop_reason: Option<SingleThreadStopReason<u64>>,
) -> GdbSessionOutcome
where
    T: ResumableTarget,
    T::Arch: gdbstub::arch::Arch<Usize = u64>,
    Tr: DebugByteTransport,
{
    let Ok(mut sess) = PersistentGdbSession::start(target, transport, packet_buf) else {
        return GdbSessionOutcome::Error;
    };
    sess.handle_stop(target, stop_reason)
}

/// Error returned when initializing a `PersistentGdbSession` fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GdbStartError;

/// Stateful multi-stop GDB session keeping `GdbStubStateMachine` alive across stops
/// for host RSP wire tests and persistent kernel debug sessions.
pub struct PersistentGdbSession<'a, T, Tr>
where
    T: ResumableTarget,
    T::Arch: gdbstub::arch::Arch<Usize = u64>,
    Tr: DebugByteTransport,
{
    state: Option<GdbStubStateMachine<'a, T, GdbTransportConn<Tr>>>,
}

impl<'a, T, Tr> PersistentGdbSession<'a, T, Tr>
where
    T: ResumableTarget,
    T::Arch: gdbstub::arch::Arch<Usize = u64>,
    Tr: DebugByteTransport,
{
    pub fn start(
        target: &mut T,
        transport: Tr,
        packet_buf: &'a mut [u8],
    ) -> Result<Self, GdbStartError> {
        let conn = GdbTransportConn::new(transport);
        let stub = GdbStubBuilder::new(conn)
            .with_packet_buffer(packet_buf)
            .build()
            .map_err(|_| GdbStartError)?;
        let state = stub.run_state_machine(target).map_err(|_| GdbStartError)?;
        Ok(Self { state: Some(state) })
    }

    /// Report a hardware stop (breakpoint, single-step, fault, or Ctrl-C) and process GDB
    /// commands until GDB sends `c`, `s`, or detaches (`D`/`k`).
    pub fn handle_stop(
        &mut self,
        target: &mut T,
        stop_reason: Option<SingleThreadStopReason<u64>>,
    ) -> GdbSessionOutcome {
        let mut state = match self.state.take() {
            Some(s) => s,
            None => return GdbSessionOutcome::Error,
        };

        if let GdbStubStateMachine::Running(r) = state {
            let reason = stop_reason.unwrap_or(SingleThreadStopReason::Signal(Signal::SIGTRAP));
            state = match r.report_stop(target, reason) {
                Ok(st) => st,
                Err(_) => return GdbSessionOutcome::Error,
            };
        }

        loop {
            match state {
                GdbStubStateMachine::Idle(mut gdb) => {
                    let byte = loop {
                        if let Some(b) = gdb.borrow_conn().inner_mut().try_read_byte() {
                            break b;
                        }
                        gdb.borrow_conn().inner_mut().wait_hint();
                    };
                    match gdb.incoming_data(target, byte) {
                        Ok(next) => state = next,
                        Err(_) => return GdbSessionOutcome::Error,
                    }
                }
                GdbStubStateMachine::Running(gdb) => {
                    let action = target.take_resume_action();
                    self.state = Some(GdbStubStateMachine::Running(gdb));
                    return GdbSessionOutcome::Resume(action);
                }
                GdbStubStateMachine::CtrlCInterrupt(gdb) => {
                    match gdb.interrupt_handled(
                        target,
                        Some(SingleThreadStopReason::Signal(Signal::SIGINT)),
                    ) {
                        Ok(next) => state = next,
                        Err(_) => return GdbSessionOutcome::Error,
                    }
                }
                GdbStubStateMachine::Disconnected(gdb) => {
                    let reason = gdb.get_reason();
                    self.state = None;
                    return GdbSessionOutcome::Disconnected(reason);
                }
            }
        }
    }

    pub fn borrow_transport_mut(&mut self) -> Option<&mut Tr> {
        match self.state.as_mut()? {
            GdbStubStateMachine::Idle(g) => Some(g.borrow_conn().inner_mut()),
            GdbStubStateMachine::Running(g) => Some(g.borrow_conn().inner_mut()),
            GdbStubStateMachine::CtrlCInterrupt(g) => Some(g.borrow_conn().inner_mut()),
            GdbStubStateMachine::Disconnected(_) => None,
        }
    }
}
