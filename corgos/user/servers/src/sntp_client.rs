//! RFC 4330 / RFC 5905 SNTP (NTPv4) client state machine for `netd`.
//!
//! Driven by `netd`'s `SYS_EVENT_WAIT` loop (on RX interrupts and timer wakeups):
//! - Automatically synchronizes kernel `CLOCK_REALTIME` via `SLOT_CLOCK_CTRL` once
//!   DHCPv4 completes, then re-syncs every 1024 s (or retries after 120 s on failure).
//! - Services on-demand `PosixOp::NtpSync` requests (such as `/bin/ntpdate [server]`),
//!   stepping through `DEFAULT_NTP_SERVERS` and `FALLBACK_NTP_IPS` if no host is specified.
//!
//! Limitations: queries one server at a time (no multi-server clock selection or
//! intersection filter) and uses unauthenticated UDP/123 SNTP packets.

#![forbid(unsafe_code)]

use crate::SLOT_CLOCK_CTRL;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{ENOENT, ETIMEDOUT, SOCK_DGRAM};
use corgos_abi::time::{CivilTime, ClockSource};
use corgos_net::ntp::{
    build_sntp_request, parse_and_validate_sntp_reply, unix_ns_to_ntp64, NtpSample,
    DEFAULT_NTP_SERVERS, FALLBACK_NTP_IPS, NTP_PORT,
};
use corgos_net::stack::{parse_ipv4_literal, CorgosNetStack, DnsQueryHandle};
use libcorgo::{sys, uprintln};

const DNS_TIMEOUT_NS: u64 = 2_000_000_000;
const UDP_RETRY_NS: u64 = 1_000_000_000;
const MAX_UDP_ATTEMPTS: u8 = 3;
const AUTO_RESYNC_INTERVAL_NS: u64 = 1_024_000_000_000; // 1024 s (RFC 5905 max poll)
const AUTO_RETRY_ON_FAIL_NS: u64 = 120_000_000_000; // 120 s retry if offline

enum Phase {
    Idle,
    Resolving {
        host: String,
        qh: DnsQueryHandle,
        started_ns: u64,
    },
    WaitingReply {
        host: String,
        server_ip: u32,
        sock_id: u32,
        originate_ntp64: u64,
        t1_unix_ns: i128,
        sent_ns: u64,
        attempts: u8,
    },
}

/// Asynchronous SNTP state machine driven by `netd`.
pub struct SntpClient {
    phase: Phase,
    candidates: Vec<String>,
    cand_idx: usize,
    active_gen: u64,
    next_gen: u64,
    completed_gen: u64,
    completed_rc: i32,
    auto_started: bool,
    next_auto_sync_ns: u64,
}

impl Default for SntpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl SntpClient {
    pub fn new() -> Self {
        Self {
            phase: Phase::Idle,
            candidates: Vec::new(),
            cand_idx: 0,
            active_gen: 0,
            next_gen: 1,
            completed_gen: 0,
            completed_rc: 0,
            auto_started: false,
            next_auto_sync_ns: 0,
        }
    }

    pub fn is_active(&self) -> bool {
        !matches!(self.phase, Phase::Idle)
    }

    /// Trigger automatic boot-time SNTP sync once DHCPv4 acquires a lease, and periodic re-syncs.
    pub fn maybe_start_auto(&mut self, stack: &mut CorgosNetStack, now_ns: u64) {
        if self.is_active() {
            return;
        }
        if !self.auto_started || (self.next_auto_sync_ns != 0 && now_ns >= self.next_auto_sync_ns) {
            self.auto_started = true;
            let _ = self.start_sync(stack, "", now_ns);
        }
    }

    /// Start an on-demand or automatic SNTP sync; returns the request generation ID.
    pub fn start_sync(
        &mut self,
        stack: &mut CorgosNetStack,
        custom_server: &str,
        now_ns: u64,
    ) -> u64 {
        self.abort_current(stack, now_ns);
        self.candidates.clear();
        let trimmed = custom_server.trim();
        if !trimmed.is_empty() {
            self.candidates.push(String::from(trimmed));
        } else {
            for &s in DEFAULT_NTP_SERVERS {
                self.candidates.push(String::from(s));
            }
            for &[a, b, c, d] in FALLBACK_NTP_IPS {
                self.candidates.push(alloc::format!("{a}.{b}.{c}.{d}"));
            }
        }
        self.cand_idx = 0;
        let gen = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.active_gen = gen;
        self.begin_next_candidate(stack, now_ns);
        gen
    }

    /// Check whether request `req_gen` has completed (`Some(0)` on success, `Some(-err)` on failure).
    pub fn poll_result(&self, req_gen: u64) -> Option<i32> {
        if self.completed_gen >= req_gen {
            Some(self.completed_rc)
        } else {
            None
        }
    }

    fn abort_current(&mut self, stack: &mut CorgosNetStack, now_ns: u64) {
        match self.phase {
            Phase::WaitingReply { sock_id, .. } => stack.close_socket(sock_id, now_ns),
            Phase::Resolving { qh, .. } => stack.dns_cancel(qh),
            Phase::Idle => {}
        }
        self.phase = Phase::Idle;
    }

    fn finish(&mut self, stack: &mut CorgosNetStack, now_ns: u64, rc: i32) {
        self.abort_current(stack, now_ns);
        self.completed_gen = self.active_gen;
        self.completed_rc = rc;
        self.next_auto_sync_ns = if rc == 0 {
            now_ns.saturating_add(AUTO_RESYNC_INTERVAL_NS)
        } else {
            now_ns.saturating_add(AUTO_RETRY_ON_FAIL_NS)
        };
    }

    fn begin_next_candidate(&mut self, stack: &mut CorgosNetStack, now_ns: u64) {
        while self.cand_idx < self.candidates.len() {
            let host = self.candidates[self.cand_idx].clone();
            self.cand_idx += 1;

            if let Some(ip) = parse_ipv4_literal(&host)
                .or_else(|| stack.dns_lookup_cached(&host, now_ns))
            {
                if self.send_sntp_probe(stack, host, ip, now_ns) {
                    return;
                }
                continue;
            }
            if let Ok(qh) = stack.dns_start(&host, now_ns) {
                self.phase = Phase::Resolving {
                    host,
                    qh,
                    started_ns: now_ns,
                };
                return;
            }
        }
        self.finish(
            stack,
            now_ns,
            if self.candidates.is_empty() { -ENOENT } else { -ETIMEDOUT },
        );
    }

    fn send_sntp_probe(
        &mut self,
        stack: &mut CorgosNetStack,
        host: String,
        server_ip: u32,
        now_ns: u64,
    ) -> bool {
        let Ok(sock_id) = stack.create_socket(SOCK_DGRAM) else {
            return false;
        };
        let t1_unix_ns = sys::clock_realtime_ns() as i128;
        let orig_ntp = unix_ns_to_ntp64(t1_unix_ns as u64);
        let pkt = build_sntp_request(orig_ntp);
        if stack.send_data(sock_id, server_ip, NTP_PORT, &pkt, now_ns).is_err() {
            stack.close_socket(sock_id, now_ns);
            return false;
        }
        self.phase = Phase::WaitingReply {
            host,
            server_ip,
            sock_id,
            originate_ntp64: orig_ntp,
            t1_unix_ns,
            sent_ns: now_ns,
            attempts: 1,
        };
        true
    }

    fn apply_sample(
        &mut self,
        stack: &mut CorgosNetStack,
        host: &str,
        server_ip: u32,
        sample: NtpSample,
        now_ns: u64,
    ) {
        let _ = sys::clock_adjust_offset(
            SLOT_CLOCK_CTRL,
            sample.offset_ns,
            ClockSource::NtpSntp,
            sample.stratum as u32,
            sample.rtt_ns,
        );
        let snap = sys::clock_realtime_snapshot();
        let civil = CivilTime::from_unix(snap.unix_sec, snap.unix_nsec);
        let ip = server_ip.to_be_bytes();
        let off_ms = sample.offset_ns / 1_000_000;
        let rtt_ms = sample.rtt_ns / 1_000_000;
        uprintln!(
            "[netd] SNTP synced via {host} ({}.{}.{}.{}): {civil} (offset={off_ms}ms, rtt={rtt_ms}ms, stratum={})",
            ip[0], ip[1], ip[2], ip[3], sample.stratum
        );
        self.finish(stack, now_ns, 0);
    }

    /// Advance the SNTP state machine on RX IRQ or timer wakeup. Returns `true` if a sync
    /// completed (signaling `posixd` waiters) or emitted new TX packets.
    pub fn step(&mut self, stack: &mut CorgosNetStack, now_ns: u64) -> bool {
        match core::mem::replace(&mut self.phase, Phase::Idle) {
            Phase::Idle => false,
            Phase::Resolving { host, qh, started_ns } => match stack.dns_poll(qh, now_ns) {
                Ok(Some(ip)) => {
                    stack.dns_cache_insert(&host, ip, now_ns);
                    if !self.send_sntp_probe(stack, host, ip, now_ns) {
                        self.begin_next_candidate(stack, now_ns);
                    }
                    true
                }
                Ok(None) if now_ns.saturating_sub(started_ns) < DNS_TIMEOUT_NS => {
                    self.phase = Phase::Resolving { host, qh, started_ns };
                    false
                }
                failed => {
                    if let Ok(None) = failed {
                        stack.dns_cancel(qh);
                    }
                    self.begin_next_candidate(stack, now_ns);
                    true
                }
            },
            Phase::WaitingReply {
                host,
                server_ip,
                sock_id,
                originate_ntp64,
                t1_unix_ns,
                sent_ns,
                attempts,
            } => {
                if let Ok(Some((pkt, _, sport))) = stack.try_recv_now(sock_id, 128, now_ns) {
                    if sport == NTP_PORT {
                        let t4_unix_ns = sys::clock_realtime_ns() as i128;
                        if let Ok(sample) = parse_and_validate_sntp_reply(
                            &pkt,
                            originate_ntp64,
                            t1_unix_ns,
                            t4_unix_ns,
                        ) {
                            stack.close_socket(sock_id, now_ns);
                            self.apply_sample(stack, &host, server_ip, sample, now_ns);
                            return true;
                        }
                    }
                }

                if now_ns.saturating_sub(sent_ns) >= UDP_RETRY_NS {
                    if attempts < MAX_UDP_ATTEMPTS {
                        let new_t1 = sys::clock_realtime_ns() as i128;
                        let new_orig = unix_ns_to_ntp64(new_t1 as u64);
                        let req = build_sntp_request(new_orig);
                        let _ = stack.send_data(sock_id, server_ip, NTP_PORT, &req, now_ns);
                        self.phase = Phase::WaitingReply {
                            host,
                            server_ip,
                            sock_id,
                            originate_ntp64: new_orig,
                            t1_unix_ns: new_t1,
                            sent_ns: now_ns,
                            attempts: attempts + 1,
                        };
                        return true;
                    }
                    stack.close_socket(sock_id, now_ns);
                    self.begin_next_candidate(stack, now_ns);
                    return true;
                }

                self.phase = Phase::WaitingReply {
                    host,
                    server_ip,
                    sock_id,
                    originate_ntp64,
                    t1_unix_ns,
                    sent_ns,
                    attempts,
                };
                false
            }
        }
    }
}
