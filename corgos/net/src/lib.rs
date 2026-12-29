//! `no_std + alloc` TCP/IP (`smoltcp 0.14`) and TLS 1.3 (`rustls 0.23` + RustCrypto)
//! networking library for CorgOS.
//!
//! Provides the IPv4 socket stack, SNTP client, HTTP/1.1 + HTTPS client, X.509 trust store,
//! ChaCha20-Poly1305 AEAD, and an SSH-2 server state machine. Runs inside userspace `netd`
//! and in host tests via `cargo test -p corgos_net`.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod ddns;
pub mod geoip;
pub mod lookup;
pub mod mdns;
pub mod ntp;
pub mod pcap;
pub mod router;
pub mod stack;
#[cfg(feature = "tls")]
pub mod http;
#[cfg(feature = "tls")]
pub mod mail;
#[cfg(feature = "tls")]
pub mod matrix;
#[cfg(feature = "tls")]
pub mod pki;
#[cfg(feature = "tls")]
pub mod poly1305;
#[cfg(feature = "tls")]
pub mod snout;
#[cfg(feature = "tls")]
pub mod ssh;
#[cfg(feature = "tls")]
pub mod ssh_client;
#[cfg(feature = "tls")]
pub mod tls;
