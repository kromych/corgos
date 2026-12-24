//! `no_std + alloc` USB 2.0/3.2 host stack, xHCI 1.2 HCD, USB3 Debug Capability (DbC),
//! USB Mass Storage Bulk-Only Transport (SCSI), and USB Ethernet (CDC-ECM / CDC-NCM / RTL8152).
//!
//! Hardware MMIO register accesses are abstracted behind [`xhci::MmioSpace`] and DMA memory
//! behind [`xhci_hcd::DmaArena`] so the xHCI state machine, TRB rings, descriptor parsers,
//! SCSI BOT transactions, and USB NIC framing can be tested on the host via
//! `cargo test -p corgos_usb`.
//!
//! Limitations: root-hub ports only (external USB hub cascading is not implemented yet),
//! and isochronous endpoints are not scheduled.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod dbc;
pub mod descriptors;
pub mod msc_scsi;
pub mod usb_net;
pub mod xhci;
pub mod xhci_hcd;
