//! `no_std` USB 3.x / xHCI capability probing and Debug Capability (DbC) driver for CorgOS.
//!
//! Built for systems without legacy serial ports (such as the Dell XPS 8970 Intel/Synopsys xHCI):
//! - Walks xHCI Extended Capabilities (`HCCPARAMS1.xECP`) to locate `ID = 0x0A` (USB3 DbC)
//! - Initializes 64-byte-aligned DbC Context, ERST, Event Ring, and Bulk `OUT` / Bulk `IN` TRB rings
//! - Abstracts register I/O behind [`xhci::MmioSpace`] so the state machine, TRB ring wraparound,
//!   and descriptor encoding can be tested on the host via `cargo test -p corgos_usb`
//!
//! Limitation: currently implements capability probing, descriptor encoding, and DbC transport;
//! full xHCI host-mode device enumeration and transfer scheduling are not implemented yet.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod dbc;
pub mod descriptors;
pub mod xhci;
