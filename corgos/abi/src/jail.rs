//! Shared jail resource-limit (`rlimit`) ABI, token-bucket network bandwidth shaper,
//! CPU quota/time window, IPv4 traffic filter, and overflow-safe resource budgets
//! (`#![forbid(unsafe_code)]`).
//!
//! Shared across the upper-half microkernel (CPU and memory enforcement), `posixd` (disk,
//! network bandwidth, aggregate memory, and `prlimit64` enforcement), `/bin/jail`, and
//! `corgos_formal` SAT proofs. Fixed-size tables bound jails to `MAX_JAILS` and
//! filter policies to `MAX_JAIL_FILTER_RULES` IPv4 rules (IPv6 filtering is not implemented).

#![forbid(unsafe_code)]

/// Personality binding option. The low 32 bits still identify the process.
pub const ERROR_CARRY: u64 = 1 << 63;

/// FreeBSD returns positive errno with carry set. The common process server
/// replies in CorgOS/Linux convention even when a socket operation is deferred.
pub fn carry_result(raw: u64) -> (u64, bool) {
    let err = raw.wrapping_neg();
    if !(1..=4095).contains(&err) {
        return (raw, false);
    }
    let value = match err {
        11 => 35,
        36 => 63,
        38 => 78,
        39 => 66,
        40 => 62,
        61 => 87,
        88..=111 => err - 50, // ENOTSOCK through ECONNREFUSED
        112 => 64,
        113 => 65,
        114 => 37,
        115 => 36,
        122 => 69,
        1..=34 => err,
        _ => 5,
    };
    (value, true)
}

/// Maximum number of concurrent kernel/POSIX jails (slot 0 = unconfined host).
pub const MAX_JAILS: usize = 32;

/// Default CPU bandwidth period (100 ms in nanoseconds, matching Linux `CFS` quota period).
pub const DEFAULT_CPU_PERIOD_NS: u64 = 100_000_000;

/// Minimum token-bucket burst size when `max_net_bps > 0` and `max_net_burst_bytes == 0`.
pub const MIN_NET_BURST_BYTES: u64 = 4096;

/// `SYS_JAIL_CONFIG` sub-operations.
pub const JAIL_OP_SET: u64 = 0;
pub const JAIL_OP_STAT: u64 = 1;
/// Return a single maximum charged byte count. Preserve the original STAT record layout.
pub const JAIL_OP_PEAK_MEM: u64 = 2;

/// Resource limits configured for a confined Linux jail (`0` = unlimited for each field).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JailRlimits {
    /// Maximum aggregate mapped virtual/resident memory bytes across all processes in the jail.
    pub max_mem_bytes: u64,
    /// Hard cumulative CPU time limit in nanoseconds (`RLIMIT_CPU`); exceeding kills with `SIGXCPU`.
    pub max_cpu_ns: u64,
    /// CPU bandwidth quota per `cpu_period_ns` window (e.g. 20ms / 100ms = 20% of 1 CPU).
    pub cpu_quota_ns: u64,
    /// CPU bandwidth window period in nanoseconds (defaults to `DEFAULT_CPU_PERIOD_NS` when 0).
    pub cpu_period_ns: u64,
    /// Maximum cumulative disk space bytes stored under the jail root directory.
    pub max_disk_bytes: u64,
    /// Maximum sustained network bandwidth (TX + RX combined) in bytes per second.
    pub max_net_bps: u64,
    /// Token-bucket burst capacity in bytes (`0` => `max(max_net_bps / 4, MIN_NET_BURST_BYTES)`).
    pub max_net_burst_bytes: u64,
    /// Maximum concurrent processes/threads inside the jail (`0` = unlimited).
    pub max_procs: u32,
    pub _pad: u32,
}

impl JailRlimits {
    pub const UNLIMITED: Self = Self {
        max_mem_bytes: 0,
        max_cpu_ns: 0,
        cpu_quota_ns: 0,
        cpu_period_ns: 0,
        max_disk_bytes: 0,
        max_net_bps: 0,
        max_net_burst_bytes: 0,
        max_procs: 0,
        _pad: 0,
    };

    #[inline]
    pub const fn effective_cpu_period_ns(&self) -> u64 {
        if self.cpu_period_ns == 0 {
            DEFAULT_CPU_PERIOD_NS
        } else {
            self.cpu_period_ns
        }
    }

    #[inline]
    pub const fn effective_net_burst(&self) -> u64 {
        if self.max_net_bps == 0 {
            0
        } else if self.max_net_burst_bytes > 0 {
            self.max_net_burst_bytes
        } else {
            let quarter = self.max_net_bps / 4;
            if quarter < MIN_NET_BURST_BYTES {
                MIN_NET_BURST_BYTES
            } else {
                quarter
            }
        }
    }
}

/// Live resource usage & enforcement counters for a jail.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JailUsage {
    pub jail_id: u32,
    pub proc_count: u32,
    pub mem_bytes: u64,
    pub cpu_ns: u64,
    pub disk_bytes: u64,
    pub net_tx_bytes: u64,
    pub net_rx_bytes: u64,
    pub net_throttled_ns: u64,
    pub net_filtered_count: u64,
    pub cpu_throttled_count: u64,
    pub mem_denied_count: u64,
    pub disk_denied_count: u64,
}

/// Combined `(limits, usage)` record transferred across `PosixOp::JailStat` / `JailList`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct JailInfo {
    pub name: [u8; 32],
    pub root_path: [u8; 96],
    pub limits: JailRlimits,
    pub usage: JailUsage,
}

impl Default for JailInfo {
    fn default() -> Self {
        Self {
            name: [0; 32],
            root_path: [0; 96],
            limits: JailRlimits::UNLIMITED,
            usage: JailUsage::default(),
        }
    }
}

/// Kernel-side subset of jail limits passed via `SYS_JAIL_CONFIG(JAIL_OP_SET)`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct JailKernelConfig {
    pub max_mem_bytes: u64,
    pub max_cpu_ns: u64,
    pub cpu_quota_ns: u64,
    pub cpu_period_ns: u64,
}

/// Kernel-side live counters returned via `SYS_JAIL_CONFIG(JAIL_OP_STAT)`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct JailKernelUsage {
    pub mem_bytes: u64,
    pub cpu_ns: u64,
    pub cpu_throttled_count: u64,
    pub mem_denied_count: u64,
}

/// Overflow-safe resource budget tracker (memory & disk space).
///
/// Verified in `corgos_formal`: `try_charge` cannot overflow `u64` and never allows
/// `used > limit` when `limit > 0`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceBudget {
    pub used: u64,
    pub denied: u64,
}

impl ResourceBudget {
    pub const fn new(initial_used: u64) -> Self {
        Self {
            used: initial_used,
            denied: 0,
        }
    }

    /// Attempt to charge `delta` bytes against `limit` (`0` = unlimited).
    /// Returns `true` and updates `self.used` if allowed; returns `false` and increments
    /// `self.denied` without modifying `self.used` if `used + delta` would overflow or exceed `limit`.
    #[inline]
    pub fn try_charge(&mut self, delta: u64, limit: u64) -> bool {
        let Some(next) = self.used.checked_add(delta) else {
            self.denied = self.denied.saturating_add(1);
            return false;
        };
        if limit > 0 && next > limit {
            self.denied = self.denied.saturating_add(1);
            return false;
        }
        self.used = next;
        true
    }

    /// Release `delta` bytes back to the budget (saturating at 0).
    #[inline]
    pub fn release(&mut self, delta: u64) {
        self.used = self.used.saturating_sub(delta);
    }
}

/// Integer nanosecond-precision token bucket for jail network bandwidth shaping.
///
/// Invariant (verified in `corgos_formal`): `tokens <= capacity` at every step,
/// using integer arithmetic with a nanosecond remainder to avoid fractional-token drift.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenBucket {
    pub rate_bps: u64,
    pub capacity: u64,
    pub tokens: u64,
    pub last_refill_ns: u64,
    /// Sub-byte fractional remainder in `bytes * 10^9` units to prevent drift on small intervals.
    pub rem_byte_ns: u64,
}

impl TokenBucket {
    pub const fn new(rate_bps: u64, capacity: u64, now_ns: u64) -> Self {
        Self {
            rate_bps,
            capacity,
            tokens: capacity,
            last_refill_ns: now_ns,
            rem_byte_ns: 0,
        }
    }

    /// Update rate/capacity while clamping existing tokens to the new burst ceiling.
    pub fn reconfigure(&mut self, rate_bps: u64, capacity: u64, now_ns: u64) {
        self.refill(now_ns);
        self.rate_bps = rate_bps;
        self.capacity = capacity;
        if self.tokens > capacity {
            self.tokens = capacity;
        }
        self.rem_byte_ns = 0;
    }

    /// Refill tokens accrued between `self.last_refill_ns` and `now_ns`.
    pub fn refill(&mut self, now_ns: u64) {
        if self.rate_bps == 0 || self.capacity == 0 {
            self.last_refill_ns = now_ns;
            return;
        }
        if now_ns <= self.last_refill_ns {
            return;
        }
        let dt_ns = (now_ns - self.last_refill_ns) as u128;
        self.last_refill_ns = now_ns;
        let num = dt_ns
            .saturating_mul(self.rate_bps as u128)
            .saturating_add(self.rem_byte_ns as u128);
        let added = (num / 1_000_000_000u128).min(self.capacity as u128) as u64;
        self.rem_byte_ns = (num % 1_000_000_000u128) as u64;
        self.tokens = self.tokens.saturating_add(added).min(self.capacity);
        if self.tokens == self.capacity {
            self.rem_byte_ns = 0;
        }
    }

    /// Attempt to consume `bytes` at `now_ns`.
    /// - Returns `Ok(())` if immediately permitted (or unlimited, `rate_bps == 0`).
    /// - Returns `Err(wait_ns)` with the exact nanoseconds until sufficient tokens accrue.
    ///   For packets larger than `capacity`, consumes available tokens in chunks up to `capacity`
    ///   so callers can wait proportionally without starving.
    pub fn try_consume(&mut self, bytes: u64, now_ns: u64) -> Result<(), u64> {
        if self.rate_bps == 0 || bytes == 0 {
            return Ok(());
        }
        self.refill(now_ns);
        let need = bytes.min(self.capacity.max(1));
        if self.tokens >= need {
            self.tokens -= need;
            return Ok(());
        }
        let deficit = (need - self.tokens) as u128;
        let wait_ns = deficit
            .saturating_mul(1_000_000_000u128)
            .div_ceil(self.rate_bps as u128)
            .clamp(1_000_000, 10_000_000_000) as u64;
        Err(wait_ns)
    }
}

/// Decision returned by `CpuBandwidthWindow::account`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuDecision {
    Allow,
    ThrottleUntil(u64),
    KillCpuLimit,
}

/// CPU time and bandwidth period tracker (used by the kernel scheduler and host tests).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuBandwidthWindow {
    pub total_cpu_ns: u64,
    pub period_start_ns: u64,
    pub period_used_ns: u64,
    pub throttled_count: u64,
}

impl CpuBandwidthWindow {
    pub fn account(
        &mut self,
        delta_ns: u64,
        now_ns: u64,
        max_cpu_ns: u64,
        quota_ns: u64,
        period_ns: u64,
    ) -> CpuDecision {
        self.total_cpu_ns = self.total_cpu_ns.saturating_add(delta_ns);
        if max_cpu_ns > 0 && self.total_cpu_ns >= max_cpu_ns {
            return CpuDecision::KillCpuLimit;
        }
        if quota_ns == 0 {
            return CpuDecision::Allow;
        }
        let eff_period = if period_ns == 0 {
            DEFAULT_CPU_PERIOD_NS
        } else {
            period_ns
        };
        if self.period_start_ns == 0 || now_ns >= self.period_start_ns.saturating_add(eff_period) {
            self.period_start_ns = now_ns;
            self.period_used_ns = 0;
        }
        self.period_used_ns = self.period_used_ns.saturating_add(delta_ns);
        if self.period_used_ns >= quota_ns {
            self.throttled_count = self.throttled_count.saturating_add(1);
            return CpuDecision::ThrottleUntil(self.period_start_ns.saturating_add(eff_period));
        }
        CpuDecision::Allow
    }
}

/// Validate a jailed process's `prlimit64` / `setrlimit` update against the jail's hard ceiling.
///
/// Guarantees `new_soft <= new_hard <= cur_hard <= jail_ceiling` (formally proven in `corgos_formal`).
#[inline]
pub const fn validate_rlimit_update(
    cur_hard: u64,
    jail_ceiling: u64,
    req_soft: u64,
    req_hard: u64,
) -> Option<(u64, u64)> {
    let eff_ceiling = if jail_ceiling == 0 {
        u64::MAX
    } else if cur_hard < jail_ceiling {
        cur_hard
    } else {
        jail_ceiling
    };
    if req_hard > eff_ceiling || req_soft > req_hard {
        None
    } else {
        Some((req_soft, req_hard))
    }
}

// --- Per-Jail Traffic Filtering (Firewall / Packet & Connection ACL) ---

/// Maximum ordered traffic-filtering rules stored per jail.
pub const MAX_JAIL_FILTER_RULES: usize = 32;

pub const FILTER_DIR_ANY: u8 = 0;
pub const FILTER_DIR_EGRESS: u8 = 1;
pub const FILTER_DIR_INGRESS: u8 = 2;

pub const FILTER_PROTO_ANY: u8 = 0;
pub const FILTER_PROTO_ICMP: u8 = 1;
pub const FILTER_PROTO_TCP: u8 = 6;
pub const FILTER_PROTO_UDP: u8 = 17;

pub const FILTER_ACTION_ALLOW: u8 = 0;
pub const FILTER_ACTION_DENY: u8 = 1;

/// Compute shift-safe IPv4 CIDR bitmask for `prefix_len` (`0..=32`).
#[inline]
pub const fn ipv4_prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix_len)
    }
}

/// Check whether `ip_be` falls inside `net_be / prefix_len` (formally verified in `corgos_formal`).
#[inline]
pub const fn ipv4_matches_cidr(ip_be: u32, net_be: u32, prefix_len: u8) -> bool {
    let mask = ipv4_prefix_mask(prefix_len);
    (ip_be & mask) == (net_be & mask)
}

/// Check whether `port` falls inside `[port_min, port_max]` (`0..=0` = wildcard, inverted = fail-closed).
#[inline]
pub const fn port_matches_range(port: u16, port_min: u16, port_max: u16) -> bool {
    if port_min == 0 && port_max == 0 {
        true
    } else if port_min > port_max {
        false
    } else {
        port >= port_min && port <= port_max
    }
}

/// Single ordered firewall rule inside a jail's traffic-filtering policy (`#[repr(C)]`, 24 bytes POD).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JailFilterRule {
    pub direction: u8,
    pub proto: u8,
    pub action: u8,
    pub prefix_len: u8,
    pub port_min: u16,
    pub port_max: u16,
    /// Network prefix in host-decoded big-endian `u32` (i.e. `u32::from_be_bytes([a, b, c, d])`).
    pub ip_be: u32,
    pub _pad: u32,
    /// Number of times this rule matched live traffic.
    pub hits: u64,
}

impl JailFilterRule {
    pub const EMPTY: Self = Self {
        direction: FILTER_DIR_ANY,
        proto: FILTER_PROTO_ANY,
        action: FILTER_ACTION_DENY,
        prefix_len: 0,
        port_min: 0,
        port_max: 0,
        ip_be: 0,
        _pad: 0,
        hits: 0,
    };

    pub const fn new(
        action: u8,
        direction: u8,
        proto: u8,
        ip_be: u32,
        prefix_len: u8,
        port_min: u16,
        port_max: u16,
    ) -> Self {
        let plen = if prefix_len > 32 { 32 } else { prefix_len };
        let masked_ip = ip_be & ipv4_prefix_mask(plen);
        Self {
            direction,
            proto,
            action,
            prefix_len: plen,
            port_min,
            port_max,
            ip_be: masked_ip,
            _pad: 0,
            hits: 0,
        }
    }

    #[inline]
    pub const fn matches(&self, dir: u8, proto: u8, ip_be: u32, port: u16) -> bool {
        let dir_ok = self.direction == FILTER_DIR_ANY || self.direction == dir;
        let proto_ok = self.proto == FILTER_PROTO_ANY || self.proto == proto;
        dir_ok
            && proto_ok
            && ipv4_matches_cidr(ip_be, self.ip_be, self.prefix_len)
            && port_matches_range(port, self.port_min, self.port_max)
    }
}

/// Complete ordered first-match-wins traffic filter policy for a jail (`#[repr(C)]`, 808 bytes POD).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JailFilterPolicy {
    pub default_egress: u8,
    pub default_ingress: u8,
    pub rule_count: u8,
    pub _pad0: u8,
    pub _pad1: u32,
    pub egress_allowed: u64,
    pub egress_denied: u64,
    pub ingress_allowed: u64,
    pub ingress_denied: u64,
    pub rules: [JailFilterRule; MAX_JAIL_FILTER_RULES],
}

impl Default for JailFilterPolicy {
    fn default() -> Self {
        Self::allow_all()
    }
}

impl JailFilterPolicy {
    pub const fn allow_all() -> Self {
        Self {
            default_egress: FILTER_ACTION_ALLOW,
            default_ingress: FILTER_ACTION_ALLOW,
            rule_count: 0,
            _pad0: 0,
            _pad1: 0,
            egress_allowed: 0,
            egress_denied: 0,
            ingress_allowed: 0,
            ingress_denied: 0,
            rules: [JailFilterRule::EMPTY; MAX_JAIL_FILTER_RULES],
        }
    }

    pub const fn deny_all() -> Self {
        Self {
            default_egress: FILTER_ACTION_DENY,
            default_ingress: FILTER_ACTION_DENY,
            ..Self::allow_all()
        }
    }

    pub fn active_rules(&self) -> &[JailFilterRule] {
        let n = (self.rule_count as usize).min(MAX_JAIL_FILTER_RULES);
        &self.rules[..n]
    }

    /// Append a rule (sanitizing prefix/action/direction); returns `false` if table is full or invalid.
    pub fn add_rule(&mut self, mut rule: JailFilterRule) -> bool {
        let n = self.rule_count as usize;
        if n >= MAX_JAIL_FILTER_RULES
            || rule.direction > FILTER_DIR_INGRESS
            || rule.action > FILTER_ACTION_DENY
            || rule.prefix_len > 32
        {
            return false;
        }
        rule.ip_be &= ipv4_prefix_mask(rule.prefix_len);
        rule._pad = 0;
        self.rules[n] = rule;
        self.rule_count = (n + 1) as u8;
        true
    }

    /// Delete rule at `index`, shifting subsequent rules to preserve first-match ordering.
    pub fn remove_rule(&mut self, index: usize) -> bool {
        let n = (self.rule_count as usize).min(MAX_JAIL_FILTER_RULES);
        if index >= n {
            return false;
        }
        let mut i = index;
        while i + 1 < n {
            self.rules[i] = self.rules[i + 1];
            i += 1;
        }
        self.rules[n - 1] = JailFilterRule::EMPTY;
        self.rule_count = (n - 1) as u8;
        true
    }

    pub fn clear_rules(&mut self) {
        self.rules = [JailFilterRule::EMPTY; MAX_JAIL_FILTER_RULES];
        self.rule_count = 0;
    }

    /// Sanitize untrusted wire-deserialized policy (bounds-clamping rule_count, policies, masks).
    pub fn sanitize(&mut self) {
        self.default_egress = if self.default_egress == FILTER_ACTION_DENY {
            FILTER_ACTION_DENY
        } else {
            FILTER_ACTION_ALLOW
        };
        self.default_ingress = if self.default_ingress == FILTER_ACTION_DENY {
            FILTER_ACTION_DENY
        } else {
            FILTER_ACTION_ALLOW
        };
        let n = (self.rule_count as usize).min(MAX_JAIL_FILTER_RULES);
        self.rule_count = n as u8;
        self._pad0 = 0;
        self._pad1 = 0;
        for r in &mut self.rules[..n] {
            if r.direction > FILTER_DIR_INGRESS {
                r.direction = FILTER_DIR_ANY;
            }
            r.action = if r.action == FILTER_ACTION_ALLOW {
                FILTER_ACTION_ALLOW
            } else {
                FILTER_ACTION_DENY // Fail-closed on unknown action.
            };
            if r.prefix_len > 32 {
                r.prefix_len = 32;
            }
            r.ip_be &= ipv4_prefix_mask(r.prefix_len);
            r._pad = 0;
        }
        for r in &mut self.rules[n..] {
            *r = JailFilterRule::EMPTY;
        }
    }

    /// Apply a policy edit without accepting stale counters from userspace.
    /// Match identical surviving rules once each, even after deletion or reordering.
    pub fn replace_rules(&mut self, mut next: Self) {
        next.sanitize();
        next.egress_allowed = self.egress_allowed;
        next.egress_denied = self.egress_denied;
        next.ingress_allowed = self.ingress_allowed;
        next.ingress_denied = self.ingress_denied;
        let mut used = [false; MAX_JAIL_FILTER_RULES];
        for rule in &mut next.rules[..next.rule_count as usize] {
            rule.hits = 0;
            for (i, old) in self.rules.iter().take(self.rule_count as usize).enumerate() {
                if !used[i] && *rule == (JailFilterRule { hits: 0, ..*old }) {
                    rule.hits = old.hits;
                    used[i] = true;
                    break;
                }
            }
        }
        *self = next;
    }

    #[inline]
    pub const fn total_denied(&self) -> u64 {
        self.egress_denied.saturating_add(self.ingress_denied)
    }

    /// Evaluate a live packet/connection against the ordered rule table (first-match-wins,
    /// fail-closed on unknown actions) and update hit/allow/deny counters.
    pub fn evaluate(&mut self, dir: u8, proto: u8, ip_be: u32, port: u16) -> bool {
        self.evaluate_with_rule(dir, proto, ip_be, port).0
    }

    /// Return the verdict and the same zero-based rule index shown by jail fw.
    pub fn evaluate_with_rule(
        &mut self,
        dir: u8,
        proto: u8,
        ip_be: u32,
        port: u16,
    ) -> (bool, Option<usize>) {
        let mut matched = None;
        let n = (self.rule_count as usize).min(MAX_JAIL_FILTER_RULES);
        let mut verdict = if dir == FILTER_DIR_INGRESS {
            self.default_ingress
        } else {
            self.default_egress
        };
        for (idx, r) in self.rules[..n].iter_mut().enumerate() {
            if r.matches(dir, proto, ip_be, port) {
                matched = Some(idx);
                r.hits = r.hits.saturating_add(1);
                verdict = r.action;
                break;
            }
        }
        let allowed = verdict == FILTER_ACTION_ALLOW;
        if dir == FILTER_DIR_INGRESS {
            if allowed {
                self.ingress_allowed = self.ingress_allowed.saturating_add(1);
            } else {
                self.ingress_denied = self.ingress_denied.saturating_add(1);
            }
        } else if allowed {
            self.egress_allowed = self.egress_allowed.saturating_add(1);
        } else {
            self.egress_denied = self.egress_denied.saturating_add(1);
        }
        (allowed, matched)
    }

    /// Pre-check local `bind(local_ip, local_port)` against ingress rules:
    /// - Ephemeral `local_port == 0` is always allowed (used by outbound client sockets).
    /// - Rejects immediately if a wildcard ingress `DENY` blocks `(proto, local_port)` before
    ///   any matching ingress `ALLOW`, or if `default_ingress == DENY` and no ingress `ALLOW`
    ///   rule could possibly admit traffic on `(proto, local_port)`.
    /// - Exact peer-CIDR ingress matching is then enforced on `accept()` / `recvfrom()`.
    pub fn evaluate_bind(&mut self, proto: u8, local_port: u16) -> bool {
        self.evaluate_bind_with_rule(proto, local_port).0
    }

    pub fn evaluate_bind_with_rule(&mut self, proto: u8, local_port: u16) -> (bool, Option<usize>) {
        if local_port == 0 {
            return (true, None);
        }
        let n = (self.rule_count as usize).min(MAX_JAIL_FILTER_RULES);
        for (index, r) in self.rules[..n].iter_mut().enumerate() {
            let dir_ok = r.direction == FILTER_DIR_ANY || r.direction == FILTER_DIR_INGRESS;
            let proto_ok = r.proto == FILTER_PROTO_ANY || r.proto == proto;
            if dir_ok && proto_ok && port_matches_range(local_port, r.port_min, r.port_max) {
                if r.action == FILTER_ACTION_ALLOW {
                    return (true, None);
                }
                if r.prefix_len == 0 {
                    // Explicit wildcard deny for this port precedes any allow rule.
                    r.hits = r.hits.saturating_add(1);
                    self.ingress_denied = self.ingress_denied.saturating_add(1);
                    return (false, Some(index));
                }
            }
        }
        if self.default_ingress == FILTER_ACTION_ALLOW {
            (true, None)
        } else {
            self.ingress_denied = self.ingress_denied.saturating_add(1);
            (false, None)
        }
    }
}

/// Parse an IPv4 CIDR specification (`"any"`, `"0.0.0.0/0"`, `"10.0.2.0/24"`, `"127.0.0.1"`).
pub fn parse_ipv4_cidr(spec: &str) -> Option<(u32, u8)> {
    let s = spec.trim();
    if s.eq_ignore_ascii_case("any") || s == "*" {
        return Some((0, 0));
    }
    let (ip_s, plen) = if let Some((a, b)) = s.split_once('/') {
        let p = b.parse::<u8>().ok()?;
        if p > 32 {
            return None;
        }
        (a, p)
    } else {
        (s, 32)
    };
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for seg in ip_s.split('.') {
        if count >= 4 {
            return None;
        }
        octets[count] = seg.parse::<u8>().ok()?;
        count += 1;
    }
    if count != 4 {
        return None;
    }
    let ip_be = u32::from_be_bytes(octets) & ipv4_prefix_mask(plen);
    Some((ip_be, plen))
}

/// Parse a port or inclusive port range (`"any"`, `"*"`, `"443"`, `"8000-8080"`).
pub fn parse_port_range(spec: &str) -> Option<(u16, u16)> {
    let s = spec.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("any") || s == "*" {
        return Some((0, 0));
    }
    if let Some((lo_s, hi_s)) = s.split_once('-') {
        let lo = lo_s.parse::<u16>().ok()?;
        let hi = hi_s.parse::<u16>().ok()?;
        if lo == 0 || lo > hi {
            return None;
        }
        Some((lo, hi))
    } else {
        let p = s.parse::<u16>().ok()?;
        if p == 0 {
            Some((0, 0))
        } else {
            Some((p, p))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resource_budget_overflow_and_quota() {
        let mut b = ResourceBudget::new(100);
        assert!(b.try_charge(50, 200));
        assert_eq!(b.used, 150);
        assert!(!b.try_charge(51, 200));
        assert_eq!(b.used, 150);
        assert_eq!(b.denied, 1);
        assert!(!b.try_charge(u64::MAX, 0)); // overflow guard even when unlimited
        assert_eq!(b.used, 150);
        b.release(80);
        assert_eq!(b.used, 70);
        assert!(b.try_charge(130, 200));
        assert_eq!(b.used, 200);
    }

    #[test]
    fn test_token_bucket_shaping_and_refill() {
        // 10 KB/s rate, 4 KB burst
        let mut tb = TokenBucket::new(10_000, 4_000, 1_000_000_000);
        assert_eq!(tb.try_consume(4_000, 1_000_000_000), Ok(()));
        assert_eq!(tb.tokens, 0);
        // Immediate next 2 KB must wait 200 ms.
        assert_eq!(tb.try_consume(2_000, 1_000_000_000), Err(200_000_000));
        // After 100 ms, only 1 KB has refilled -> 2 KB still needs 100 ms.
        assert_eq!(tb.try_consume(2_000, 1_100_000_000), Err(100_000_000));
        // After 200 ms total, 2 KB succeeds.
        assert_eq!(tb.try_consume(2_000, 1_200_000_000), Ok(()));
        // After 10 seconds idle, tokens cap strictly at burst capacity (4 KB).
        tb.refill(11_200_000_000);
        assert_eq!(tb.tokens, 4_000);
    }

    #[test]
    fn test_cpu_bandwidth_window_throttle_and_kill() {
        let mut w = CpuBandwidthWindow::default();
        // 20 ms quota per 100 ms period, 50 ms hard CPU kill
        assert_eq!(w.account(10_000_000, 100_000_000, 50_000_000, 20_000_000, 100_000_000), CpuDecision::Allow);
        assert_eq!(
            w.account(10_000_000, 110_000_000, 50_000_000, 20_000_000, 100_000_000),
            CpuDecision::ThrottleUntil(200_000_000)
        );
        assert_eq!(w.throttled_count, 1);
        // Next period resets period_used_ns
        assert_eq!(w.account(15_000_000, 215_000_000, 50_000_000, 20_000_000, 100_000_000), CpuDecision::Allow);
        // Reaching 50 ms total triggers SIGXCPU kill.
        assert_eq!(
            w.account(15_000_000, 230_000_000, 50_000_000, 20_000_000, 100_000_000),
            CpuDecision::KillCpuLimit
        );
    }

    #[test]
    fn test_rlimit_ceiling_prevents_escalation() {
        assert_eq!(validate_rlimit_update(1000, 1000, 500, 800), Some((500, 800)));
        assert_eq!(validate_rlimit_update(800, 1000, 900, 900), None);
        assert_eq!(validate_rlimit_update(1000, 1000, 800, 700), None);
        assert_eq!(validate_rlimit_update(2000, 1000, 1000, 1001), None);
    }

    #[test]
    fn policy_edit_keeps_server_counts_across_reordering_and_duplicates() {
        let mut fw = JailFilterPolicy::default();
        let block = JailFilterRule::new(FILTER_ACTION_DENY, FILTER_DIR_INGRESS, FILTER_PROTO_TCP, 0, 0, 81, 81);
        fw.add_rule(block);
        let mut edit = fw;
        edit.rules[0].hits = 999;
        edit.egress_allowed = 999;
        edit.add_rule(block);
        assert_eq!(fw.evaluate_bind_with_rule(FILTER_PROTO_TCP, 81), (false, Some(0)));
        assert!(fw.evaluate(FILTER_DIR_EGRESS, FILTER_PROTO_TCP, 0, 80));
        fw.replace_rules(edit);
        assert_eq!((fw.rules[0].hits, fw.rules[1].hits), (1, 0));
        assert_eq!((fw.ingress_denied, fw.egress_allowed), (1, 1));
        edit.rules[0].port_min = 80;
        fw.replace_rules(edit);
        assert_eq!((fw.rules[0].hits, fw.rules[1].hits), (0, 1));
    }

    #[test]
    fn test_jail_filter_cidr_precedence_and_bind() {
        let mut fw = JailFilterPolicy::deny_all();
        let lo = u32::from_be_bytes([127, 0, 0, 1]);
        let net10 = u32::from_be_bytes([10, 0, 2, 0]);
        let gw = u32::from_be_bytes([10, 0, 2, 2]);
        let dns = u32::from_be_bytes([10, 0, 2, 3]);
        let pub_ip = u32::from_be_bytes([1, 1, 1, 1]);

        // Rule 0: explicitly deny 10.0.2.2/32 egress before broader /24 allow.
        assert!(fw.add_rule(JailFilterRule::new(FILTER_ACTION_DENY, FILTER_DIR_EGRESS, FILTER_PROTO_ANY, gw, 32, 0, 0)));
        // Rule 1: allow 10.0.2.0/24 UDP port 53 (DNS)
        assert!(fw.add_rule(JailFilterRule::new(FILTER_ACTION_ALLOW, FILTER_DIR_EGRESS, FILTER_PROTO_UDP, net10, 24, 53, 53)));
        // Rule 2: allow TCP egress to any IP on ports 443 and 8000..=8080
        assert!(fw.add_rule(JailFilterRule::new(FILTER_ACTION_ALLOW, FILTER_DIR_EGRESS, FILTER_PROTO_TCP, 0, 0, 443, 443)));
        assert!(fw.add_rule(JailFilterRule::new(FILTER_ACTION_ALLOW, FILTER_DIR_EGRESS, FILTER_PROTO_TCP, 0, 0, 8000, 8080)));
        // Rule 4: allow TCP ingress from 127.0.0.1/32 to port 7103
        assert!(fw.add_rule(JailFilterRule::new(FILTER_ACTION_ALLOW, FILTER_DIR_INGRESS, FILTER_PROTO_TCP, lo, 32, 7103, 7103)));

        // Rule 0 takes precedence over Rule 1.
        assert_eq!(fw.evaluate_with_rule(FILTER_DIR_EGRESS, FILTER_PROTO_UDP, gw, 53), (false, Some(0)));
        assert_eq!(fw.rules[0].hits, 1);
        // Rule 1 matches 10.0.2.3:53 UDP but not TCP.
        assert_eq!(fw.evaluate_with_rule(FILTER_DIR_EGRESS, FILTER_PROTO_UDP, dns, 53), (true, Some(1)));
        assert!(!fw.evaluate(FILTER_DIR_EGRESS, FILTER_PROTO_TCP, dns, 53));
        // Port range checks
        assert!(fw.evaluate(FILTER_DIR_EGRESS, FILTER_PROTO_TCP, pub_ip, 443));
        assert!(fw.evaluate(FILTER_DIR_EGRESS, FILTER_PROTO_TCP, pub_ip, 8042));
        assert!(!fw.evaluate(FILTER_DIR_EGRESS, FILTER_PROTO_TCP, pub_ip, 8081));
        assert!(!fw.evaluate(FILTER_DIR_EGRESS, FILTER_PROTO_TCP, pub_ip, 80));
        // Bind & ingress checks
        assert!(fw.evaluate_bind(FILTER_PROTO_TCP, 0)); // ephemeral client bind allowed
        assert!(fw.evaluate_bind(FILTER_PROTO_TCP, 7103));
        assert!(!fw.evaluate_bind(FILTER_PROTO_TCP, 7198));
        assert!(fw.evaluate(FILTER_DIR_INGRESS, FILTER_PROTO_TCP, lo, 7103));
        assert!(!fw.evaluate(FILTER_DIR_INGRESS, FILTER_PROTO_TCP, gw, 7103));
        // Rule deletion preserves ordering
        assert!(fw.remove_rule(0));
        assert!(fw.evaluate(FILTER_DIR_EGRESS, FILTER_PROTO_UDP, gw, 53));
    }

    #[test]
    fn test_jail_filter_parsers_and_sanitize() {
        assert_eq!(parse_ipv4_cidr("any"), Some((0, 0)));
        assert_eq!(parse_ipv4_cidr("10.0.2.55/24"), Some((u32::from_be_bytes([10, 0, 2, 0]), 24)));
        assert_eq!(parse_ipv4_cidr("127.0.0.1"), Some((u32::from_be_bytes([127, 0, 0, 1]), 32)));
        assert_eq!(parse_ipv4_cidr("10.0.2.1/33"), None);
        assert_eq!(parse_port_range("any"), Some((0, 0)));
        assert_eq!(parse_port_range("443"), Some((443, 443)));
        assert_eq!(parse_port_range("8000-8080"), Some((8000, 8080)));
        assert_eq!(parse_port_range("8080-8000"), None);
        assert!(!port_matches_range(80, 90, 80)); // fail-closed inverted range

        let mut fw = JailFilterPolicy::deny_all();
        fw.rule_count = 99;
        fw.rules[0].action = 7; // Invalid action must fail-closed to `FILTER_ACTION_DENY`.
        fw.rules[0].prefix_len = 50;
        fw.sanitize();
        assert_eq!(fw.rule_count as usize, MAX_JAIL_FILTER_RULES);
        assert_eq!(fw.rules[0].action, FILTER_ACTION_DENY);
        assert_eq!(fw.rules[0].prefix_len, 32);
    }
}
