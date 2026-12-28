//! Bounded, single-owner MatrixRTC receiver. No sockets, credentials or clock
//! sources live here. The caller owns polling, foreground and identity policy.
#![no_std]
extern crate alloc;
#[cfg(any(target_os = "none", all(target_os = "linux", target_env = "")))]
mod heap;
mod native;
pub use native::{Decoder, Transport};
pub type Result<T> = core::result::Result<T, &'static str>;
pub mod encode;
mod ice;
pub mod opus;
pub mod playout;
pub mod protected;
mod receiver;
mod rtp;
mod sdp;
pub mod signal;
mod sync;
pub mod ws;
pub use receiver::{Datagram, Output, Receiver};
mod publisher;
