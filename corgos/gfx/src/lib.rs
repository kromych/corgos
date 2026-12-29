//! Hardware-specific 2D graphics drivers, rotation/HiDPI blitter, and
//! Wayland-style compositor protocol (`#![forbid(unsafe_code)]`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod blit;
pub mod browser;
pub mod desktop;
pub mod edid;
pub mod intel_ext;
pub mod intel_gen9;
pub mod mail;
pub mod picture;
pub mod png;
pub mod wayland;
