//! `no_std` (`#![forbid(unsafe_code)]`) RFC 4330 / RFC 5905 SNTP (NTPv4) client protocol.
//!
//! Runs over UDP port 123 with:
//! - Fixed-point `u128` 64-bit NTP timestamp conversion (no floating point, <= 1 ns rounding error)
//! - RFC 4330 §5 `Originate Timestamp` matching for basic anti-spoofing
//! - Kiss-o'-Death (Stratum 0) and unsynchronized alarm (`LI == 3`) rejection
//! - 4-timestamp offset `theta = ((T2 - T1) + (T3 - T4)) / 2` and delay `delta = (T4 - T1) - (T3 - T2)`
//!
//! Limitations: unauthenticated SNTPv4 client over IPv4/UDP; does not verify NTP symmetric MACs
//! or Network Time Security (`NTS`) extensions, and ignores trailing bytes beyond the 48-byte header.

#![forbid(unsafe_code)]

/// Standard UDP port for NTP/SNTP (RFC 5905).
pub const NTP_PORT: u16 = 123;

/// Standard NTPv4 packet length in bytes (without optional extension fields / MAC).
pub const NTP_PACKET_LEN: usize = 48;

/// Seconds between NTP epoch (`1900-01-01T00:00:00Z`) and Unix epoch (`1970-01-01T00:00:00Z`).
pub const NTP_UNIX_EPOCH_DELTA: u64 = 2_208_988_800;

/// Maximum acceptable SNTP round-trip delay (10 seconds) before rejecting an outlier sample.
pub const MAX_ACCEPTABLE_RTT_NS: i128 = 10_000_000_000;

/// Default public Internet NTPv4 servers tried in order.
pub const DEFAULT_NTP_SERVERS: &[&str] = &[
    "time.cloudflare.com",
    "time.google.com",
    "pool.ntp.org",
];

/// Well-known anycast NTPv4 IPv4 fallbacks (Cloudflare `162.159.200.1`, Google `216.239.35.0`)
/// used only if DNS resolution fails.
pub const FALLBACK_NTP_IPS: &[[u8; 4]] = &[
    [162, 159, 200, 1],
    [216, 239, 35, 0],
];

/// Errors produced when validating an incoming NTPv4 server packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtpError {
    PacketTooShort,
    InvalidVersion(u8),
    InvalidMode(u8),
    UnsynchronizedAlarm,
    KissOfDeath([u8; 4]),
    InvalidStratum(u8),
    OriginateMismatch,
    ZeroTimestamp,
    ExcessiveDelay,
}

/// Validated RFC 5905 SNTP timing sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtpSample {
    /// Estimated clock offset (`server_time - local_time`) in signed nanoseconds.
    pub offset_ns: i64,
    /// Estimated round-trip network delay in nanoseconds.
    pub rtt_ns: u64,
    /// Authoritative server UTC Unix time in nanoseconds (midpoint `T3 + rtt / 2`).
    pub server_unix_ns: u64,
    /// Server stratum (`1..=15`).
    pub stratum: u8,
    /// Leap Indicator (`0..=2`).
    pub leap_indicator: u8,
    /// 4-byte ASCII/IPv4 Reference Identifier (e.g. `b"GPS\0"`, `b"PPS\0"`, or IPv4).
    pub ref_id: [u8; 4],
}

/// Convert Unix nanoseconds to 64-bit NTP timestamp (`secs_since_1900 << 32 | frac`).
///
/// Uses NTP Era 0/1 wrap-around arithmetic (`u32` seconds modulo `2^32`) as specified by RFC 5905 §6.
#[inline]
pub const fn unix_ns_to_ntp64(unix_ns: u64) -> u64 {
    let unix_secs = unix_ns / 1_000_000_000;
    let nsec = unix_ns % 1_000_000_000;
    let ntp_secs = unix_secs.wrapping_add(NTP_UNIX_EPOCH_DELTA) as u32;
    let frac = (((nsec as u128) << 32) / 1_000_000_000u128) as u32;
    ((ntp_secs as u64) << 32) | (frac as u64)
}

/// Convert a 64-bit NTP timestamp (`secs_since_1900 << 32 | frac`) to Unix nanoseconds.
///
/// Handles both NTP Era 0 (`1970..2036`, `ntp_secs >= NTP_UNIX_EPOCH_DELTA`) and Era 1
/// (`2036..2104`, `ntp_secs < 0x8000_0000`) across the 2036 rollover.
#[inline]
pub const fn ntp64_to_unix_ns(ntp64: u64) -> i128 {
    let secs_u32 = (ntp64 >> 32) as u32;
    let frac_u32 = (ntp64 & 0xFFFF_FFFF) as u32;
    let secs_u64 = if (secs_u32 as u64) >= NTP_UNIX_EPOCH_DELTA {
        (secs_u32 as u64) - NTP_UNIX_EPOCH_DELTA
    } else {
        // NTP Era 1 (post-2036-02-07T06:28:16Z): add 2^32 seconds before subtracting epoch delta.
        ((secs_u32 as u64) + (1u64 << 32)) - NTP_UNIX_EPOCH_DELTA
    };
    let nsec = (((frac_u32 as u128) * 1_000_000_000u128) + (1u128 << 31)) >> 32;
    (secs_u64 as i128) * 1_000_000_000i128 + (nsec as i128)
}

/// Build a 48-byte RFC 4330 SNTPv4 client request packet (`LI=0, VN=4, Mode=3`).
///
/// `tx_ntp64` is written into the Transmit Timestamp field (bytes 40..48) and echoed back
/// by the server in `Originate Timestamp` (bytes 24..32) for anti-spoofing verification.
pub fn build_sntp_request(tx_ntp64: u64) -> [u8; NTP_PACKET_LEN] {
    let mut pkt = [0u8; NTP_PACKET_LEN];
    pkt[0] = (4 << 3) | 3; // LI = 0, VN = 4, Mode = 3 (Client)
    pkt[40..48].copy_from_slice(&tx_ntp64.to_be_bytes());
    pkt
}

/// Build an RFC 4330 SNTPv4 server reply packet (used by host tests and local NTP servers).
pub fn build_sntp_server_reply(
    originate_ntp64: u64,
    rx_ntp64: u64,
    tx_ntp64: u64,
    stratum: u8,
    ref_id: [u8; 4],
) -> [u8; NTP_PACKET_LEN] {
    let mut pkt = [0u8; NTP_PACKET_LEN];
    pkt[0] = (4 << 3) | 4; // LI = 0, VN = 4, Mode = 4 (Server)
    pkt[1] = stratum;
    pkt[2] = 6; // Poll = 2^6 = 64s
    pkt[3] = (-20i8) as u8; // Precision ~1 us
    pkt[12..16].copy_from_slice(&ref_id);
    pkt[16..24].copy_from_slice(&rx_ntp64.to_be_bytes()); // Reference Timestamp
    pkt[24..32].copy_from_slice(&originate_ntp64.to_be_bytes()); // Originate Timestamp (T1)
    pkt[32..40].copy_from_slice(&rx_ntp64.to_be_bytes()); // Receive Timestamp (T2)
    pkt[40..48].copy_from_slice(&tx_ntp64.to_be_bytes()); // Transmit Timestamp (T3)
    pkt
}

#[inline]
fn read_be_u64(pkt: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        pkt[off],
        pkt[off + 1],
        pkt[off + 2],
        pkt[off + 3],
        pkt[off + 4],
        pkt[off + 5],
        pkt[off + 6],
        pkt[off + 7],
    ])
}

/// Parse and validate a 48+ byte NTPv4 reply packet and compute clock offset and round-trip delay.
///
/// - `expected_originate_ntp64`: the exact 64-bit Transmit Timestamp sent in the request
/// - `t1_unix_ns`: client local `CLOCK_REALTIME` (ns) when request was transmitted
/// - `t4_unix_ns`: client local `CLOCK_REALTIME` (ns) when reply was received
pub fn parse_and_validate_sntp_reply(
    pkt: &[u8],
    expected_originate_ntp64: u64,
    t1_unix_ns: i128,
    t4_unix_ns: i128,
) -> Result<NtpSample, NtpError> {
    if pkt.len() < NTP_PACKET_LEN {
        return Err(NtpError::PacketTooShort);
    }
    let li = (pkt[0] >> 6) & 0x3;
    let version = (pkt[0] >> 3) & 0x7;
    let mode = pkt[0] & 0x7;
    let stratum = pkt[1];
    let ref_id = [pkt[12], pkt[13], pkt[14], pkt[15]];

    if !(3..=4).contains(&version) {
        return Err(NtpError::InvalidVersion(version));
    }
    if mode != 4 && mode != 5 {
        return Err(NtpError::InvalidMode(mode));
    }
    if li == 3 {
        return Err(NtpError::UnsynchronizedAlarm);
    }
    if stratum == 0 {
        return Err(NtpError::KissOfDeath(ref_id));
    }
    if stratum > 15 {
        return Err(NtpError::InvalidStratum(stratum));
    }

    let orig_ntp = read_be_u64(pkt, 24);
    let rx_ntp = read_be_u64(pkt, 32);
    let tx_ntp = read_be_u64(pkt, 40);

    if orig_ntp != expected_originate_ntp64 {
        return Err(NtpError::OriginateMismatch);
    }
    if rx_ntp == 0 || tx_ntp == 0 {
        return Err(NtpError::ZeroTimestamp);
    }

    let t2 = ntp64_to_unix_ns(rx_ntp);
    let t3 = ntp64_to_unix_ns(tx_ntp);

    // RFC 5905 §8 4-timestamp clock offset and round-trip delay:
    //   theta = ((T2 - T1) + (T3 - T4)) / 2
    //   delta = (T4 - T1) - (T3 - T2)
    let rtt = (t4_unix_ns - t1_unix_ns) - (t3 - t2);
    if !(-1_000_000_000..=MAX_ACCEPTABLE_RTT_NS).contains(&rtt) {
        return Err(NtpError::ExcessiveDelay);
    }
    let rtt_clamped = rtt.max(0) as u64;
    let offset = ((t2 - t1_unix_ns) + (t3 - t4_unix_ns)) / 2;
    let offset_i64 = offset.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    let server_unix_ns = (t3 + (rtt_clamped as i128) / 2).clamp(0, u64::MAX as i128) as u64;

    Ok(NtpSample {
        offset_ns: offset_i64,
        rtt_ns: rtt_clamped,
        server_unix_ns,
        stratum,
        leap_indicator: li,
        ref_id,
    })
}
