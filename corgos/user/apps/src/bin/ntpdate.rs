//! SNTP time synchronization utility (`/bin/ntpdate`).
//!
//! Sends an IPC request to `netd` (which holds `CapKind::ClockControl`) to
//! perform an RFC 4330/5905 UDP/123 exchange and discipline the kernel's
//! `CLOCK_REALTIME` anchor.
//!
//! Usage:
//! - `ntpdate`                     : query default pool (`time.cloudflare.com`, `time.google.com`, `pool.ntp.org`)
//! - `ntpdate time.cloudflare.com` : sync against a specific hostname or IPv4 address
//!
//! Known limitation: performs a single IPv4 unauthenticated SNTPv4 query.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use corgos_abi::time::{CivilTime, ClockSource};
use libposix::{self as posix, pprintln};

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let server = args.get(1).map(|s| s.as_str()).unwrap_or("");
    let label = if server.is_empty() {
        "default NTP pool"
    } else {
        server
    };
    pprintln!("[ntpdate] Synchronizing clock via {label} (RFC 4330 SNTPv4 UDP/123)...");
    match posix::ntp_sync(server) {
        Ok(snap) => {
            let c = CivilTime::from_unix(snap.unix_sec, snap.unix_nsec);
            let src = ClockSource::from_u32(snap.source).as_str();
            pprintln!(
                "[ntpdate] Synced: {c} (source={src}, stratum={}, offset={}us, rtt={}us, freq_ppb={})",
                snap.stratum,
                snap.last_offset_ns / 1000,
                snap.last_rtt_ns / 1000,
                snap.freq_ppb
            );
            posix::exit(0);
        }
        Err(e) => {
            pprintln!("[ntpdate] Synchronization failed (errno={e})");
            posix::exit(1);
        }
    }
}
