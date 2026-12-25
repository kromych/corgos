//! Core userspace support library for CorgOS (`libcorgo`).
//!
//! Provides raw microkernel syscall bindings (`sys`), a demand-zero slab/page global
//! allocator (`heap`), debug printing and panic handling (`rt`), PCIe ECAM VirtIO
//! discovery (`pci`), and a VirtIO 1.0 PCI Modern split virtqueue transport (`virtio`).

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod cap_ring;
pub mod heap;
pub mod pci;
pub mod rt;
pub mod sys;
pub mod virtio;
