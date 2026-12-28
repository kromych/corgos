//! Typed runtime policy registry (`sysctl`) for system parameters (`#![forbid(unsafe_code)]`, zero-alloc `no_std`).
//!
//! Enforces strict separation between runtime policies (`ReadWrite`) and immutable
//! kernel/security invariants (`SecurityImmutable` / `ReadOnly`), rejecting any write attempt to
//! immutable or read-only entries with `-EPERM`.

#![forbid(unsafe_code)]

use core::fmt::{self, Write};

use crate::posix::{EINVAL, ENOENT, EPERM};

/// Sub-operation selector passed in `IpcMsg::words[0]` for `PosixOp::Sysctl`.
pub const SYSCTL_OP_LIST: u64 = 0;
pub const SYSCTL_OP_GET: u64 = 1;
pub const SYSCTL_OP_SET: u64 = 2;

/// Mutability class of a `sysctl` parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysctlAccess {
    /// Policy tunable at runtime by privileged host callers.
    ReadWrite,
    /// Informational kernel/OS property; never writable.
    ReadOnly,
    /// Security invariant enforced unconditionally by the kernel/servers; never writable.
    SecurityImmutable,
}

/// Fixed-capacity ASCII string (up to 63 bytes) for zero-alloc `no_std` hostname storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostnameBuf {
    bytes: [u8; 64],
    len: usize,
}

impl Default for HostnameBuf {
    fn default() -> Self {
        Self::from_name("corgos")
    }
}

impl HostnameBuf {
    pub fn from_name(s: &str) -> Self {
        let mut out = Self {
            bytes: [0u8; 64],
            len: 0,
        };
        out.set(s);
        out
    }

    pub fn set(&mut self, s: &str) {
        let n = s.len().min(63);
        self.bytes[..n].copy_from_slice(&s.as_bytes()[..n]);
        self.len = n;
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("corgos")
    }
}

/// Side-effect notification returned when a tunable changes value so `posixd` can propagate it
/// to the owning server (`netd`, `gfxd`, `audiod`, framebuffer console).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysctlAction {
    None,
    SetHostname(HostnameBuf),
    SetIpForward(bool),
    SetMdnsEnabled(bool),
    SetDisplayAutoSwitch(bool),
    SetConsoleScale(u32),
    SetAudioVolume(u32),
}

/// Runtime policy table owned by `posixd`.
#[derive(Debug, Clone, Copy)]
pub struct SysctlStore {
    pub hostname: HostnameBuf,
    pub dmesg_console_level: u32,
    pub ip_forward: bool,
    pub ip_default_ttl: u32,
    pub mdns_enabled: bool,
    pub cap_ring_kb: u32,
    pub display_auto_switch: bool,
    pub console_scale: u32,
    pub console_lock_sec: u32,
    pub screensaver_sec: u32,
    pub audio_volume: u32,
    pub vfs_cache_limit_kb: u32,
}

impl Default for SysctlStore {
    fn default() -> Self {
        Self::new("corgos")
    }
}

impl SysctlStore {
    pub fn new(hostname: &str) -> Self {
        Self {
            hostname: HostnameBuf::from_name(hostname),
            dmesg_console_level: 6,
            ip_forward: false,
            ip_default_ttl: 64,
            mdns_enabled: true,
            cap_ring_kb: 1024,
            display_auto_switch: true,
            console_scale: 0,
            console_lock_sec: 600,
            screensaver_sec: 300,
            audio_volume: 10,
            vfs_cache_limit_kb: 8192,
        }
    }

    pub fn set_hostname_cached(&mut self, hostname: &str) {
        self.hostname.set(hostname);
    }

    /// Return the access class for `key`, or `None` if unknown.
    pub fn access(&self, key: &str) -> Option<SysctlAccess> {
        match key {
            "kernel.hostname"
            | "kernel.dmesg_console_level"
            | "net.ipv4.ip_forward"
            | "net.ipv4.ip_default_ttl"
            | "net.ipv4.mdns_enabled"
            | "net.core.cap_ring_kb"
            | "hw.display.auto_switch"
            | "hw.console.lock_sec"
            | "hw.console.scale"
            | "hw.console.screensaver_sec"
            | "hw.audio.volume"
            | "vm.vfs_cache_limit_kb" => Some(SysctlAccess::ReadWrite),
            "kernel.ostype" | "kernel.osrelease" => Some(SysctlAccess::ReadOnly),
            "security.wx_enforce"
            | "security.stack_guard"
            | "security.jail_isolate"
            | "security.vfs_perms" => Some(SysctlAccess::SecurityImmutable),
            _ => None,
        }
    }

    /// Return all known keys in canonical display order.
    pub const fn all_keys() -> &'static [&'static str] {
        &[
            "hw.audio.volume",
            "hw.console.lock_sec",
            "hw.console.scale",
            "hw.console.screensaver_sec",
            "hw.display.auto_switch",
            "kernel.dmesg_console_level",
            "kernel.hostname",
            "kernel.osrelease",
            "kernel.ostype",
            "net.core.cap_ring_kb",
            "net.ipv4.ip_default_ttl",
            "net.ipv4.ip_forward",
            "net.ipv4.mdns_enabled",
            "security.jail_isolate",
            "security.stack_guard",
            "security.vfs_perms",
            "security.wx_enforce",
            "vm.vfs_cache_limit_kb",
        ]
    }

    /// Write the current string value of `key` into `out`.
    pub fn write_value<W: Write>(&self, key: &str, out: &mut W) -> Result<(), i32> {
        let k = key.trim();
        let res: fmt::Result = match k {
            "kernel.ostype" => out.write_str("CorgOS"),
            "kernel.osrelease" => out.write_str(crate::build_info::VERSION),
            "kernel.hostname" => out.write_str(self.hostname.as_str()),
            "kernel.dmesg_console_level" => write!(out, "{}", self.dmesg_console_level),
            "net.ipv4.ip_forward" => out.write_str(if self.ip_forward { "1" } else { "0" }),
            "net.ipv4.ip_default_ttl" => write!(out, "{}", self.ip_default_ttl),
            "net.ipv4.mdns_enabled" => out.write_str(if self.mdns_enabled { "1" } else { "0" }),
            "net.core.cap_ring_kb" => write!(out, "{}", self.cap_ring_kb),
            "hw.display.auto_switch" => {
                out.write_str(if self.display_auto_switch { "1" } else { "0" })
            }
            "hw.console.scale" => write!(out, "{}", self.console_scale),
            "hw.console.lock_sec" => write!(out, "{}", self.console_lock_sec),
            "hw.console.screensaver_sec" => write!(out, "{}", self.screensaver_sec),
            "hw.audio.volume" => write!(out, "{}", self.audio_volume),
            "vm.vfs_cache_limit_kb" => write!(out, "{}", self.vfs_cache_limit_kb),
            "security.wx_enforce"
            | "security.stack_guard"
            | "security.jail_isolate"
            | "security.vfs_perms" => out.write_str("1"),
            _ => return Err(-ENOENT),
        };
        res.map_err(|_| -EINVAL)
    }

    /// Format all entries as `key = value\n` lines into `out`.
    pub fn write_all<W: Write>(&self, out: &mut W) {
        for &k in Self::all_keys() {
            let _ = out.write_str(k);
            let _ = out.write_str(" = ");
            let _ = self.write_value(k, out);
            let _ = out.write_char('\n');
        }
    }

    /// Format a single key or all entries matching `prefix.` into `out`.
    pub fn write_prefix<W: Write>(&self, prefix: &str, out: &mut W) -> Result<(), i32> {
        let p = prefix.trim().trim_end_matches('.');
        if self.access(p).is_some() {
            let _ = out.write_str(p);
            let _ = out.write_str(" = ");
            self.write_value(p, out)?;
            let _ = out.write_char('\n');
            return Ok(());
        }
        let mut matched = false;
        for &k in Self::all_keys() {
            if let Some(rest) = k.strip_prefix(p) {
                if rest.starts_with('.') {
                    let _ = out.write_str(k);
                    let _ = out.write_str(" = ");
                    let _ = self.write_value(k, out);
                    let _ = out.write_char('\n');
                    matched = true;
                }
            }
        }
        if matched {
            Ok(())
        } else {
            Err(-ENOENT)
        }
    }

    /// Validate and apply `key = raw_val`, returning the canonical key and server side effect.
    /// Rejects all `ReadOnly` and `SecurityImmutable` keys (plus any `security.*` key) with `-EPERM`.
    pub fn set(&mut self, key: &str, raw_val: &str) -> Result<(&'static str, SysctlAction), i32> {
        let k = key.trim();
        let v = raw_val.trim();
        if k.starts_with("security.") {
            return Err(-EPERM);
        }
        match self.access(k) {
            None => return Err(-ENOENT),
            Some(SysctlAccess::ReadOnly | SysctlAccess::SecurityImmutable) => return Err(-EPERM),
            Some(SysctlAccess::ReadWrite) => {}
        }

        match k {
            "kernel.hostname" => {
                if !validate_hostname_ascii(v) {
                    return Err(-EINVAL);
                }
                let hb = HostnameBuf::from_name(v);
                self.hostname = hb;
                Ok(("kernel.hostname", SysctlAction::SetHostname(hb)))
            }
            "kernel.dmesg_console_level" => {
                let n = parse_u32_range(v, 0, 7)?;
                self.dmesg_console_level = n;
                Ok(("kernel.dmesg_console_level", SysctlAction::None))
            }
            "net.ipv4.ip_forward" => {
                let b = parse_bool01(v)?;
                self.ip_forward = b;
                Ok(("net.ipv4.ip_forward", SysctlAction::SetIpForward(b)))
            }
            "net.ipv4.ip_default_ttl" => {
                let n = parse_u32_range(v, 1, 255)?;
                self.ip_default_ttl = n;
                Ok(("net.ipv4.ip_default_ttl", SysctlAction::None))
            }
            "net.ipv4.mdns_enabled" => {
                let b = parse_bool01(v)?;
                self.mdns_enabled = b;
                Ok(("net.ipv4.mdns_enabled", SysctlAction::SetMdnsEnabled(b)))
            }
            "net.core.cap_ring_kb" => {
                let n = parse_u32_range(v, 64, 4096)?;
                self.cap_ring_kb = n;
                Ok(("net.core.cap_ring_kb", SysctlAction::None))
            }
            "hw.display.auto_switch" => {
                let b = parse_bool01(v)?;
                self.display_auto_switch = b;
                Ok(("hw.display.auto_switch", SysctlAction::SetDisplayAutoSwitch(b)))
            }
            "hw.console.scale" => {
                let n = parse_u32_range(v, 0, 4)?;
                self.console_scale = n;
                Ok(("hw.console.scale", SysctlAction::SetConsoleScale(n)))
            }
            "hw.console.lock_sec" => {
                let n = parse_u32_range(v, 0, 86_400)?;
                if (1..5).contains(&n) {
                    return Err(-EINVAL);
                }
                self.console_lock_sec = n;
                Ok(("hw.console.lock_sec", SysctlAction::None))
            }
            "hw.console.screensaver_sec" => {
                let n = parse_u32_range(v, 0, 3600)?;
                self.screensaver_sec = n;
                Ok(("hw.console.screensaver_sec", SysctlAction::None))
            }
            "hw.audio.volume" => {
                let n = parse_u32_range(v, 0, 100)?;
                self.audio_volume = n;
                Ok(("hw.audio.volume", SysctlAction::SetAudioVolume(n)))
            }
            "vm.vfs_cache_limit_kb" => {
                let n = parse_u32_range(v, 256, 65536)?;
                self.vfs_cache_limit_kb = n;
                Ok(("vm.vfs_cache_limit_kb", SysctlAction::None))
            }
            _ => Err(-ENOENT),
        }
    }

    /// Parse and apply `"key=value"` text from an IPC `SYSCTL_OP_SET` request.
    pub fn set_assignment(&mut self, expr: &str) -> Result<(&'static str, SysctlAction), i32> {
        let Some((k, v)) = expr.split_once('=') else {
            return Err(-EINVAL);
        };
        self.set(k, v)
    }
}

fn parse_bool01(s: &str) -> Result<bool, i32> {
    match s {
        "0" | "false" | "off" | "no" => Ok(false),
        "1" | "true" | "on" | "yes" => Ok(true),
        _ => Err(-EINVAL),
    }
}

fn parse_u32_range(s: &str, min: u32, max: u32) -> Result<u32, i32> {
    let n = s.parse::<u32>().map_err(|_| -EINVAL)?;
    if (min..=max).contains(&n) {
        Ok(n)
    } else {
        Err(-EINVAL)
    }
}

fn validate_hostname_ascii(s: &str) -> bool {
    if s.is_empty() || s.len() > 63 {
        return false;
    }
    let bytes = s.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_val(st: &SysctlStore, k: &str) -> Result<std::string::String, i32> {
        let mut s = std::string::String::new();
        st.write_value(k, &mut s)?;
        Ok(s)
    }

    #[test]
    fn console_lock_is_independent_of_animation() {
        let mut st = SysctlStore::default();
        let key = "hw.console.lock_sec";
        assert_eq!(read_val(&st, key), Ok("600".into()));
        for valid in ["0", "5", "86400"] {
            assert!(st.set(key, valid).is_ok());
            assert_eq!(read_val(&st, key), Ok(valid.into()));
        }
        for bad in ["-1", "1", "4", "86401", "forever"] {
            assert!(st.set(key, bad).is_err());
        }
        assert_eq!(st.console_lock_sec, 86_400);
        assert_eq!(st.screensaver_sec, 300);
    }

    #[test]
    fn test_sysctl_read_write_bounds_and_security_immutability() {
        let mut st = SysctlStore::new("corgos");
        assert_eq!(read_val(&st, "kernel.ostype"), Ok("CorgOS".into()));
        assert_eq!(read_val(&st, "kernel.osrelease"), Ok(crate::build_info::VERSION.into()));
        assert_eq!(read_val(&st, "net.ipv4.ip_forward"), Ok("0".into()));
        assert_eq!(read_val(&st, "security.wx_enforce"), Ok("1".into()));

        for key in [
            "security.wx_enforce",
            "security.stack_guard",
            "security.jail_isolate",
            "security.vfs_perms",
            "security.future_knob",
            "kernel.ostype",
            "kernel.osrelease",
        ] {
            assert_eq!(st.set(key, "0"), Err(-EPERM), "key {key} must be immutable");
        }

        assert_eq!(
            st.set("net.ipv4.ip_forward", "1"),
            Ok(("net.ipv4.ip_forward", SysctlAction::SetIpForward(true)))
        );
        assert_eq!(
            st.set("net.ipv4.mdns_enabled", "0"),
            Ok(("net.ipv4.mdns_enabled", SysctlAction::SetMdnsEnabled(false)))
        );
        assert_eq!(
            st.set("hw.console.scale", "2"),
            Ok(("hw.console.scale", SysctlAction::SetConsoleScale(2)))
        );
        assert_eq!(
            st.set("hw.audio.volume", "15"),
            Ok(("hw.audio.volume", SysctlAction::SetAudioVolume(15)))
        );
        assert_eq!(
            st.set("hw.display.auto_switch", "0"),
            Ok((
                "hw.display.auto_switch",
                SysctlAction::SetDisplayAutoSwitch(false)
            ))
        );
        assert_eq!(
            st.set("kernel.hostname", "gpd-corgos"),
            Ok((
                "kernel.hostname",
                SysctlAction::SetHostname(HostnameBuf::from_name("gpd-corgos"))
            ))
        );

        assert_eq!(st.set("hw.console.scale", "9"), Err(-EINVAL));
        assert_eq!(st.set("hw.audio.volume", "101"), Err(-EINVAL));
        assert_eq!(st.set("net.ipv4.ip_default_ttl", "0"), Err(-EINVAL));
        assert_eq!(st.set("net.ipv4.ip_default_ttl", "256"), Err(-EINVAL));
        assert_eq!(st.set("kernel.hostname", "-bad"), Err(-EINVAL));
        assert_eq!(st.set("unknown.key", "1"), Err(-ENOENT));

        let mut net_list = std::string::String::new();
        st.write_prefix("net.ipv4", &mut net_list).unwrap();
        assert!(net_list.contains("net.ipv4.ip_forward = 1\n"));
        assert!(net_list.contains("net.ipv4.mdns_enabled = 0\n"));
    }
}
