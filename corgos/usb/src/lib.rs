//! `no_std + alloc` USB 2.0/3.2 host stack, xHCI 1.2 HCD, USB Hub Class cascading,
//! USB3 Debug Capability (DbC), USB Mass Storage Bulk-Only Transport (SCSI), and
//! USB Ethernet (CDC-ECM / CDC-NCM / RTL8152).
//!
//! Hardware MMIO register accesses are abstracted behind [`xhci::MmioSpace`] and DMA memory
//! behind [`xhci_hcd::DmaArena`] so the xHCI state machine, TRB rings, hub topology,
//! descriptor parsers, SCSI BOT transactions, and USB NIC framing can be tested on the
//! host via `cargo test -p corgos_usb`.
//!
//! Isochronous scheduling is limited to high-speed IN endpoints for single-frame
//! MJPEG capture. SuperSpeed bulk streams are not scheduled.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod bt_intel;
pub mod dbc;
pub mod descriptors;
pub mod hid;
pub mod hub;
pub mod msc_scsi;
pub mod rtl8152;
pub mod bt_realtek;
pub mod usb_net;
pub mod uvc;
pub mod bt_qca;
pub mod xhci;
pub mod xhci_hcd;
pub mod bt_firmware;
pub mod bt_hci;
