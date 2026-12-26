//! Fixed-size previous-boot counters. Never print unchecked strings from disk.
//! The CRC detects torn writes. It does not authenticate the storage.

use crate::crash::{crc32_finalize, crc32_update};
use core::fmt;

const MAGIC: &[u8; 8] = b"CORBOOT1";
pub const BOOT_STATS_BYTES: usize = 256;
const END: usize = BOOT_STATS_BYTES - 4;

const VERSION_BYTES: usize = 20;
pub(crate) const BUILD_BYTES: usize = VERSION_BYTES + 12;
const BUILD_OFFSET: usize = END - BUILD_BYTES;

/// ASCII tokens, NUL padded. CORBOOT1 writers predating this field zeroed
/// these reserved bytes. The enclosing record's CRC covers both tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootBuild(pub(crate) [u8; BUILD_BYTES]);

impl BootBuild {
    pub const UNKNOWN: Self = Self([0; BUILD_BYTES]);

    pub(crate) fn new(version: &str, git: &str) -> Self {
        let mut build = Self::UNKNOWN;
        let (v, g) = build.0.split_at_mut(VERSION_BYTES);
        if version.len() <= v.len() && git.len() <= g.len() {
            v[..version.len()].copy_from_slice(version.as_bytes());
            g[..git.len()].copy_from_slice(git.as_bytes());
        }
        build
    }
}

impl Default for BootBuild {
    fn default() -> Self {
        Self::new(crate::build_info::VERSION, crate::build_info::GIT_REV)
    }
}

impl fmt::Display for BootBuild {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn token(raw: &[u8]) -> Option<&str> {
            let s = core::str::from_utf8(raw).ok()?.trim_end_matches('\0');
            (!s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+')))
                .then_some(s)
        }
        let (v, g) = self.0.split_at(VERSION_BYTES);
        let git = token(g).filter(|s| *s == "dev" || (s.len() >= 4 && s.bytes().all(|b| b.is_ascii_hexdigit())));
        if let (Some(version), Some(git)) = (token(v), git) {
            return write!(f, "version={version} git={git}");
        }
        f.write_str("version=unknown git=unknown")
    }
}

#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootReason {
    Running,
    Reboot,
    Poweroff,
    SaveLog,
    ForcedReboot,
    ForcedPoweroff,
    KernelPanic,
    KernelException,
    InitExited,
    FatalDaemon,
    RestartStorm,
    AutoReboot,
    SyncFailed,
}

impl BootReason {
    fn label(value: u64) -> Option<&'static str> {
        Some(match value {
            0 => "unclean_or_missing_shutdown_record",
            1 => "reboot",
            2 => "poweroff_requested",
            3 => "reboot_save_log",
            4 => "forced_reboot",
            5 => "forced_poweroff",
            6 => "kernel_panic",
            7 => "kernel_exception",
            8 => "init_exited",
            9 => "fatal_daemon_exit",
            10 => "daemon_restart_storm",
            11 => "auto_reboot",
            12 => "shutdown_sync_failed",
            _ => return None,
        })
    }
}

// List the wire fields once. The order is fixed for CORBOOT1. No native
// struct layout, padding, or pointer casts cross the IPC or disk boundary.
macro_rules! counters {
    ($($field:ident),+ $(,)?) => {
        #[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
        pub struct BootStats {
            $(pub $field: u64,)+
            pub build: BootBuild,
        }

        impl BootStats {
            pub fn encode(&self) -> [u8; BOOT_STATS_BYTES] {
                let mut out = [0; BOOT_STATS_BYTES];
                out[..8].copy_from_slice(MAGIC);
                let values = [$(self.$field,)+];
                assert!(values.len() * 8 + 8 <= BUILD_OFFSET);
                for (word, value) in out[8..BUILD_OFFSET].chunks_exact_mut(8).zip(values) {
                    word.copy_from_slice(&value.to_le_bytes());
                }
                out[BUILD_OFFSET..END].copy_from_slice(&self.build.0);
                let crc = crc32_finalize(crc32_update(!0, &out[..END]));
                out[END..].copy_from_slice(&crc.to_le_bytes());
                out
            }

            pub fn decode(raw: &[u8]) -> Option<Self> {
                if raw.len() != BOOT_STATS_BYTES || &raw[..8] != MAGIC
                    || crc32_finalize(crc32_update(!0, &raw[..END])).to_le_bytes() != raw[END..]
                {
                    return None;
                }
                let mut words = raw[8..BUILD_OFFSET].chunks_exact(8);
                let stats = Self {
                    $($field: u64::from_le_bytes(words.next()?.try_into().ok()?),)+
                    build: BootBuild(raw[BUILD_OFFSET..END].try_into().ok()?),
                };
                BootReason::label(stats.reason)?;
                Some(stats)
            }
        }
    };
}

counters!(
    reason,
    uptime_ms,
    unix_secs,
    cpus,
    online,
    total_bytes,
    free_bytes,
    usable_bytes,
    procs,
    irqs,
    ipis,
    switches,
    syscalls,
    cpu_samples,
    io_devices,
    read_ops,
    write_ops,
    read_bytes,
    write_bytes,
    net_valid,
    rx_packets,
    tx_packets,
    rx_bytes,
    tx_bytes,
    generation,
);

pub const FIRMWARE_NAME: &[u8] = b"CorgosLastBoot";

/// Zero is reserved for firmware that could not persist a generation.
pub fn next_generation(last: u16) -> u16 {
    last.wrapping_add(1).max(1)
}

impl BootStats {
    /// An unavailable generation on either side leaves the root file as
    /// the only source. Never present a known older record as current.
    pub fn precedes(&self, current: u64) -> bool {
        let Ok(old) = u16::try_from(self.generation) else {
            return false;
        };
        old == 0 || current == 0 || u64::from(next_generation(old)) == current
    }

    /// The loader advances the generation on every boot, including boots
    /// following a failed firmware write or an unconsumed older report.
    pub fn from_firmware(raw: &[u8], previous: u16) -> Option<Self> {
        let stats = Self::decode(raw)?;
        (previous != 0
            && stats.generation == u64::from(previous)
            && stats.reason != BootReason::Running as u64)
            .then_some(stats)
    }
}

impl fmt::Display for BootStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let source = if f.alternate() { "uefi" } else { "disk" };
        let reason = BootReason::label(self.reason).unwrap_or("unknown");
        if self.reason == BootReason::Running as u64 {
            writeln!(
                f,
                "[previous] reason={reason} last_sample_ms={} source={source} unix={} {}",
                self.uptime_ms, self.unix_secs, self.build
            )?;
        } else {
            writeln!(
                f,
                "[previous] reason={reason} uptime_ms={} source={source} unix={} {}",
                self.uptime_ms, self.unix_secs, self.build
            )?;
        }
        if self.cpus != 0 {
            if self.reason >= BootReason::KernelPanic as u64 {
                writeln!(
                    f,
                    "[previous] system online_cpus={}/{} aspaces={}",
                    self.online, self.cpus, self.procs
                )?;
            } else {
                writeln!(
                    f,
                    "[previous] system online_cpus={}/{} processes={}",
                    self.online, self.cpus, self.procs
                )?;
            }
            writeln!(
                f,
                "[previous] memory total_bytes={} usable_bytes={} free_bytes={}",
                self.total_bytes, self.usable_bytes, self.free_bytes
            )?;
        }
        if self.cpu_samples != 0 {
            writeln!(
                f,
                "[previous] interrupts irq={} ipi={} switches={} syscalls={} sampled_cpus={}",
                self.irqs, self.ipis, self.switches, self.syscalls, self.cpu_samples
            )?;
        }
        if self.io_devices != 0 {
            writeln!(
                f,
                "[previous] io devices={} read_ops={} write_ops={} read_bytes={} write_bytes={}",
                self.io_devices, self.read_ops, self.write_ops, self.read_bytes, self.write_bytes
            )?;
        } else {
            writeln!(f, "[previous] io unavailable")?;
        }
        if self.net_valid == 1 {
            writeln!(
                f,
                "[previous] network rx_packets={} tx_packets={} rx_bytes={} tx_bytes={}",
                self.rx_packets, self.tx_packets, self.rx_bytes, self.tx_bytes
            )
        } else {
            writeln!(f, "[previous] network unavailable")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_build_survives_disk_and_firmware_relay() {
        let stats = BootStats {
            reason: BootReason::Reboot as u64,
            generation: 3,
            build: BootBuild::new("2.0.0-rc1", "abcdef012345"),
            ..BootStats::default()
        };
        let disk = BootStats::decode(&stats.encode()).unwrap();
        let firmware = BootStats::from_firmware(&disk.encode(), 3).unwrap();
        assert_eq!(firmware, stats);
        assert!(disk.to_string().contains("version=2.0.0-rc1 git=abcdef012345"));
        assert!(format!("{firmware:#}").contains("source=uefi unix=0 version=2.0.0-rc1 git=abcdef012345"));
        let invalid = BootBuild::new("invalid\nversion", "abcd");
        assert_eq!(invalid.to_string(), "version=unknown git=unknown");
    }

    #[test]
    fn legacy_boot_record_is_never_stamped_by_the_reader() {
        // Original 256-byte CORBOOT1 with 25 little-endian counters and zero padding.
        let mut raw = [0; 256];
        raw[..8].copy_from_slice(b"CORBOOT1");
        raw[8] = 6;
        raw[16..24].copy_from_slice(&414u64.to_le_bytes());
        raw[200] = 7;
        raw[252..].copy_from_slice(&0x4903_7cceu32.to_le_bytes());
        let stats = BootStats::from_firmware(&raw, 7).unwrap();
        assert_eq!(stats.encode(), raw);
        assert!(stats.to_string().contains("reason=kernel_panic uptime_ms=414"));
        assert!(format!("{stats:#}").contains("version=unknown git=unknown"));
    }

    #[test]
    fn firmware_generation_rejects_stale_or_torn_summaries() {
        let stats = BootStats {
            reason: BootReason::KernelPanic as u64,
            generation: 7,
            ..BootStats::default()
        };
        assert!(stats.precedes(8));
        assert!(!stats.precedes(9));
        assert!(stats.precedes(0));
        assert!(BootStats {
            generation: 65535,
            ..stats
        }
        .precedes(1));
        let mut bytes = stats.encode();
        assert_eq!(BootStats::from_firmware(&bytes, 7), Some(stats));
        assert_eq!(BootStats::from_firmware(&bytes, 0), None);
        assert_eq!(BootStats::from_firmware(&bytes, 8), None);
        assert!(format!("{stats:#}").contains("source=uefi"));
        bytes[80] ^= 1;
        assert_eq!(BootStats::from_firmware(&bytes, 7), None);
    }

    #[test]
    fn boot_stats_reject_corruption_and_unknown_versions() {
        let stats = BootStats {
            uptime_ms: 260,
            tx_bytes: u64::MAX,
            ..BootStats::default()
        };
        let bytes = stats.encode();
        assert_eq!(BootStats::decode(&bytes), Some(stats));
        for i in 0..bytes.len() {
            assert_eq!(BootStats::decode(&bytes[..i]), None);
            let mut torn = bytes;
            torn[i] ^= 1;
            assert_eq!(BootStats::decode(&torn), None);
        }
        let bad = BootStats {
            reason: u64::MAX,
            ..stats
        };
        assert_eq!(BootStats::decode(&bad.encode()), None);
    }

    #[test]
    fn boot_checkpoint_does_not_claim_final_uptime_or_zero_counters() {
        let mut stats = BootStats {
            uptime_ms: 4500,
            ..BootStats::default()
        };
        let text = stats.to_string();
        assert!(text.contains("last_sample_ms=4500"));
        assert!(!text.contains("uptime_ms="));
        assert!(text.contains("network unavailable"));
        stats.reason = BootReason::Reboot as u64;
        stats.io_devices = 2;
        stats.net_valid = 1;
        stats.tx_bytes = 987;
        let text = stats.to_string();
        assert!(text.contains("reason=reboot uptime_ms=4500"));
        assert!(text.contains("io devices=2"));
        assert!(text.contains("tx_bytes=987"));
    }
}
