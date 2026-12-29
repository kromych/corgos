#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

//! Shared ABI between the UEFI bootloader, upper-half microkernel,
//! userspace servers/drivers, POSIX runtime, and formal verification suite.

pub mod acpi;
pub mod boot;
pub mod bt_control;
pub mod bt_usb;
pub mod build_info;
pub mod calendar;
pub mod cap;
pub mod crash;
pub mod daemon;
pub mod efi;
pub mod elf64;
pub mod fbcon;
pub mod fbcon_glyphs;
pub mod fbcon_unicode;
pub mod input;
pub mod ipc;
pub mod jail;
pub mod kernel_image;
pub mod microphone;
pub mod perf;
pub mod perm;
pub mod posix;
pub mod previous;
pub mod smbios;
pub mod syscall;
pub mod sysctl;
pub mod tar;
pub mod time;
pub mod toposort;
pub mod tz;
pub mod layout;
pub mod vm;
