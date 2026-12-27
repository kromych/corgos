//! Durable crash record formats shared by the UEFI bootloader, microkernel panic
//! handler, root `init` supervisor, and userspace diagnostics.
//!
//! Two CRC32-verified representations are defined:
//! - [`CrashRecord`] (fits in 16 KiB `CRASH_STORE_BYTES` reserved RAM): written by the
//!   kernel panic handler or `init` before reset, recovered across warm reboot by
//!   `boot_loader`, archived to `\EFI\CORGOS\crash.log` on the FAT32 ESP, and forwarded
//!   to the next kernel via `BootInfo::prev_crash_phys`.
//! - [`DiskCrashRecord`] (exact 1024 bytes): written to the reserved ext2/3/4 boot block
//!   (bytes `0..1024` preceding the superblock at offset `1024`) when `vfsd` is down or
//!   during fatal daemon shutdown so crash events survive cold power loss.

#![forbid(unsafe_code)]

use crate::perf::{kernel_frame, kernel_rva, KernelId};
use crate::previous::{BootBuild, BUILD_BYTES};
use core::fmt::{self, Write};

pub const CRASH_STORE_MAGIC: u64 = 0x4352_4743_5241_5348; // "CRGCRASH"
const LEGACY_VERSION: u32 = 1;
const BUILD_VERSION: u32 = 2;
pub const CRASH_STORE_VERSION: u32 = 3;
pub const CRASH_STORE_PAGES: usize = 4;
pub const CRASH_STORE_BYTES: usize = CRASH_STORE_PAGES * 4096;

pub const DISK_CRASH_MAGIC: u64 = 0x4352_4744_534B_4352; // "CRGDSKCR"
pub const DISK_CRASH_BYTES: usize = 1024;

pub const CRASH_BACKTRACE_MAX: usize = 16;
pub const CRASH_DAEMON_NAME_CAP: usize = 32;
pub const CRASH_MSG_CAP: usize = 512;
// Keep the v1 record size, counter offsets and all v1 console bytes intact.
// v2 places BootBuild at the end, v3 adds the kernel ISA and GNU build ID
// immediately before it. Earlier versions store absolute PCs, never RVAs.
const TAIL_STORAGE_BYTES: usize = 14336;
const BUILD_OFFSET: usize = TAIL_STORAGE_BYTES - BUILD_BYTES;
pub const CRASH_LOG_TAIL_CAP: usize = BUILD_OFFSET - KernelId::BYTES;

fn write_id(dest: &mut [u8], id: KernelId) {
    dest[..4].copy_from_slice(&id.target);
    dest[4..KernelId::BYTES].copy_from_slice(&id.build_id);
}

fn read_id(src: &[u8]) -> KernelId {
    KernelId {
        target: *src.first_chunk().unwrap(),
        build_id: *src[4..].first_chunk().unwrap(),
    }
}

fn checked_frame(frame: u64) -> u64 {
    if frame == 0 { 0 } else { kernel_frame(kernel_rva(frame)) }
}

/// Additional protection for free-form diagnostic text. Structured frame
/// and register fields must be converted or omitted at the source.
fn address_len(text: &[u8]) -> Option<usize> {
    if text.starts_with(b"18446") {
        let digits = core::str::from_utf8(text.get(..20)?).ok()?;
        let value: u64 = digits.parse().ok()?;
        return (value >= crate::vm::KERNEL_UPPER_MIN).then_some(20);
    }
    if !text.get(..4)?.eq_ignore_ascii_case(b"ffff") {
        return None;
    }
    let mut pos = 4;
    for digit in 4..16 {
        if digit % 4 == 0 && *text.get(pos)? == b'_' {
            pos += 1;
        }
        let byte = *text.get(pos)?;
        if !byte.is_ascii_hexdigit() || (digit == 4 && byte < b'8') {
            return None;
        }
        pos += 1;
    }
    Some(pos)
}

pub fn redact_kernel_addresses(mut bytes: &mut [u8]) {
    while bytes.len() >= 16 {
        if matches!(bytes[0], b'F' | b'f' | b'1') {
            if let Some(n) = address_len(bytes) {
                bytes[..n].fill(b'*');
                bytes = &mut bytes[n..];
                continue;
            }
        }
        bytes = &mut bytes[1..];
    }
}

fn prepare_text(mut bytes: &mut [u8]) {
    redact_kernel_addresses(bytes);
    for byte in bytes.iter_mut() {
        if byte.is_ascii_control() && !matches!(*byte, b'\n' | b'\r' | b'\t') {
            *byte = b'?';
        }
    }
    // A ring boundary can split a UTF-8 code point. Preserve the remainder
    // of the log even if a producer wrote arbitrary bytes.
    while let Err(err) = core::str::from_utf8(bytes) {
        let start = err.valid_up_to();
        let end = start + err.error_len().unwrap_or(bytes.len() - start);
        bytes[start..end].fill(b'?');
        bytes = &mut bytes[end..];
    }
}

/// Maximum size of each of init's two on-disk crash log generations.
pub const CRASH_LOG_BYTES: usize = 256 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum CrashLogAction {
    Sync,
    Append,
    Rotate,
}

/// Plan one append from a bounded tail read. A failed barrier can leave a
/// complete record at the limit. Retry the barrier before considering rotation.
pub fn crash_log_action(size: usize, tail: &[u8], record: &[u8]) -> Option<CrashLogAction> {
    if record.is_empty() || record.len() > CRASH_STORE_BYTES || tail.len() != size.min(record.len()) {
        return None;
    }
    Some(if tail == record {
        CrashLogAction::Sync
    } else if size > CRASH_LOG_BYTES - record.len() {
        CrashLogAction::Rotate
    } else {
        CrashLogAction::Append
    })
}

/// Only replace a private, single-link log from an earlier rotation. The
/// active log may also be empty or still have the legacy creation mode.
pub fn valid_crash_log(st: &crate::posix::PosixStat, header: &[u8], rotated: bool) -> bool {
    use crate::posix::S_IFREG;
    st.st_uid == 0
        && st.st_gid == 0
        && st.st_nlink == 1
        && (st.st_mode == S_IFREG | 0o600 || (!rotated && st.st_mode == S_IFREG | 0o644))
        && ((!rotated && st.st_size == 0)
            || header.starts_with(b"=== CORGOS CRASH EVENT ")
            || header.starts_with(b"=== CORGOS DAEMON CRASH "))
}

/// Maximum general-purpose register count stored in [`FaultCoreSnapshot`]
/// (`27` for Linux x86-64 `elf_gregset_t`, `34` for AArch64 `elf_gregset_t`).
pub const FAULT_GPRS_MAX: usize = 34;
pub const FAULT_FLAG_OOM: u32 = 1 << 0;
pub const FAULT_FLAG_HAS_REGS: u32 = 1 << 1;

/// Per-process register and fault metadata captured by the kernel when a user thread
/// traps or is inspected for an ELF64 `ET_CORE` dump via `SYS_ASPACE_INSPECT`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FaultCoreSnapshot {
    pub arch: u32,
    pub signal: i32,
    pub tid: u32,
    pub flags: u32,
    pub fault_addr: u64,
    pub fault_pc: u64,
    pub fault_sp: u64,
    pub tls_base: u64,
    pub reg_count: u32,
    pub _pad: u32,
    /// Registers ordered identically to Linux `elf_gregset_t` for `arch`.
    pub gprs: [u64; FAULT_GPRS_MAX],
}

impl Default for FaultCoreSnapshot {
    fn default() -> Self {
        Self {
            arch: 0,
            signal: 0,
            tid: 0,
            flags: 0,
            fault_addr: 0,
            fault_pc: 0,
            fault_sp: 0,
            tls_base: 0,
            reg_count: 0,
            _pad: 0,
            gprs: [0; FAULT_GPRS_MAX],
        }
    }
}

/// Coalesced virtual memory region returned by `SYS_ASPACE_INSPECT(INSPECT_OP_VM_REGIONS)`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VmMapRegion {
    pub start: u64,
    pub end: u64,
    pub perms: u64,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashKind {
    None = 0,
    KernelPanic = 1,
    KernelException = 2,
    InitExited = 3,
    FatalDaemonExit = 4,
    DaemonRestartStorm = 5,
    WatchdogReset = 6,
    BootLog = 7,
}

impl CrashKind {
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::KernelPanic,
            2 => Self::KernelException,
            3 => Self::InitExited,
            4 => Self::FatalDaemonExit,
            5 => Self::DaemonRestartStorm,
            6 => Self::WatchdogReset,
            7 => Self::BootLog,
            _ => Self::None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::KernelPanic => "kernel_panic",
            Self::KernelException => "kernel_exception",
            Self::InitExited => "init_exited",
            Self::FatalDaemonExit => "fatal_daemon_exit",
            Self::DaemonRestartStorm => "daemon_restart_storm",
            Self::WatchdogReset => "watchdog_reset",
            Self::BootLog => "boot_log",
        }
    }
}

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ 0xEDB8_8320;
            } else {
                c >>= 1;
            }
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = make_crc32_table();

/// IEEE 802.3 CRC32 (polynomial `0xEDB8_8320`) updated incrementally.
pub const fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    let mut i = 0usize;
    while i < bytes.len() {
        let idx = ((crc ^ bytes[i] as u32) & 0xFF) as usize;
        crc = CRC32_TABLE[idx] ^ (crc >> 8);
        i += 1;
    }
    crc
}

pub const fn crc32_finalize(crc: u32) -> u32 {
    !crc
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CrashRecord {
    pub magic: u64,
    pub version: u32,
    pub kind: u32,
    pub seq: u64,
    /// `0` = pending archival; `1` = archived to durable storage.
    pub consumed: u32,
    pub arch: u32,
    pub cpu_id: u32,
    pub exit_code: i32,
    pub unix_secs: u64,
    pub uptime_ns: u64,
    /// Tagged kernel text RVA or zero for no exception. v3 never retains raw registers.
    pub fault_pc: u64,
    pub fault_addr: u64,
    pub fault_sp: u64,
    pub backtrace_len: u32,
    pub msg_len: u32,
    pub log_tail_len: u32,
    pub crc32: u32,
    pub backtrace: [u64; CRASH_BACKTRACE_MAX],
    pub daemon_name: [u8; CRASH_DAEMON_NAME_CAP],
    pub msg: [u8; CRASH_MSG_CAP],
    log_tail: [u8; TAIL_STORAGE_BYTES],
}

/// Approximate system-wide counters sampled without taking allocator or scheduler locks.
#[repr(C)]
#[derive(Default)]
pub struct CrashCounters {
    pub cpus: u64,
    pub online: u64,
    pub aspaces: u64,
    pub threads: u64,
    pub total_bytes: u64,
    pub usable_bytes: u64,
    pub free_bytes: u64,
    pub busy_ns: u64,
    pub idle_ns: u64,
    pub syscalls: u64,
    pub ipc_calls: u64,
    pub irqs: u64,
    pub ipis: u64,
    pub ctx_switches: u64,
    pub page_faults: u64,
}

/// Keep the original record and checksum at offset zero. Loaders copy all four
/// pages, including this optional extension. Use only integer fields in RAM so
/// an older loader's unused bytes are valid to read before checking the tag.
#[repr(C)]
pub struct CrashStore {
    pub record: CrashRecord,
    tag: u32,
    crc32: u32,
    counters: CrashCounters,
    /// One-shot fallback placed in the new, zeroed store by the loader.
    pub firmware: [u8; crate::previous::BOOT_STATS_BYTES],
}

const _: () = assert!(core::mem::size_of::<CrashStore>() <= CRASH_STORE_BYTES);

pub struct PreviousBoot<'a> {
    pub reason: &'static str,
    pub build: BootBuild,
    pub last_observation: bool,
    pub uptime_ns: u64,
    pub unix_secs: u64,
    pub counters: Option<&'a CrashCounters>,
}

impl fmt::Display for PreviousBoot<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let time = if self.last_observation { "last_sample" } else { "uptime" };
        write!(
            f,
            "[previous] reason={} {time}_ms={} source=ram unix={} {time}_ns={} {}",
            self.reason, self.uptime_ns / 1_000_000, self.unix_secs, self.uptime_ns, self.build
        )?;
        if let Some(s) = self.counters {
            write!(
                f,
                "\n[previous] system online_cpus={}/{} aspaces={} threads={} busy_ms={} idle_ms={}",
                s.online, s.cpus, s.aspaces, s.threads, s.busy_ns / 1_000_000, s.idle_ns / 1_000_000
            )?;
            if s.usable_bytes != 0 {
                write!(
                    f,
                    "\n[previous] memory total_bytes={} usable_bytes={} free_bytes={} approximate=yes",
                    s.total_bytes, s.usable_bytes, s.free_bytes
                )?;
            }
            write!(
                f,
                "\n[previous] interrupts irq={} ipi={} switches={} syscalls={} sampled_cpus={} ipc_calls={} page_faults={}",
                s.irqs, s.ipis, s.ctx_switches, s.syscalls, s.online, s.ipc_calls, s.page_faults
            )?;
        }
        Ok(())
    }
}

impl CrashStore {
    const SNAPSHOT: u32 = u32::from_le_bytes(*b"CS01");
    const DAEMON_EVENT: u32 = u32::from_le_bytes(*b"CE01");

    fn counters_crc32(&self) -> u32 {
        // The record CRC covers kind, sequence and uptime. A stale snapshot
        // must not attach to a new record, even when reusing a watchdog seq.
        let c = crc32_update(!0, &self.record.crc32.to_le_bytes());
        let mut c = crc32_update(c, &self.tag.to_le_bytes());
        let s = &self.counters;
        for value in [
            s.cpus, s.online, s.aspaces, s.threads, s.total_bytes, s.usable_bytes, s.free_bytes,
            s.busy_ns, s.idle_ns, s.syscalls, s.ipc_calls, s.irqs, s.ipis, s.ctx_switches,
            s.page_faults,
        ] {
            c = crc32_update(c, &value.to_le_bytes());
        }
        crc32_finalize(c)
    }

    pub fn finalize(&mut self, counters: CrashCounters, daemon_event: bool) {
        self.record.finalize();
        self.tag = if daemon_event { Self::DAEMON_EVENT } else { Self::SNAPSHOT };
        self.counters = counters;
        self.crc32 = self.counters_crc32();
    }

    pub fn previous_boot(&self) -> Option<PreviousBoot<'_>> {
        let rec = &self.record;
        if !rec.is_valid_unconsumed() {
            return None;
        }
        let valid = matches!(self.tag, Self::SNAPSHOT | Self::DAEMON_EVENT)
            && self.crc32 == self.counters_crc32();
        let kind = CrashKind::from_u32(rec.kind);
        // Older supervisors also wrote FatalDaemonExit for successful restarts.
        // Without an intact extension that event alone cannot prove a reset.
        let (reason, last_observation) = match kind {
            _ if valid && self.tag == Self::DAEMON_EVENT => ("unknown", true),
            CrashKind::FatalDaemonExit if !valid => ("unknown", true),
            CrashKind::WatchdogReset => ("possible_watchdog_reset", true),
            CrashKind::BootLog => match rec.msg_str() {
                "auto_reboot_sec limit reached" => ("auto_reboot", false),
                "userspace reboot --save-log" => ("reboot_save_log", false),
                "shutdown_sync_failed" => ("shutdown_sync_failed", false),
                _ => ("unknown", true),
            },
            CrashKind::None => ("unknown", true),
            _ => (kind.as_str(), false),
        };
        Some(PreviousBoot {
            reason,
            build: rec.build(),
            last_observation,
            uptime_ns: rec.uptime_ns,
            unix_secs: rec.unix_secs,
            counters: valid.then_some(&self.counters),
        })
    }
}

impl CrashRecord {
    pub const fn zeroed() -> Self {
        Self {
            magic: 0,
            version: 0,
            kind: 0,
            seq: 0,
            consumed: 0,
            arch: 0,
            cpu_id: 0,
            exit_code: 0,
            unix_secs: 0,
            uptime_ns: 0,
            fault_pc: 0,
            fault_addr: 0,
            fault_sp: 0,
            backtrace_len: 0,
            msg_len: 0,
            log_tail_len: 0,
            crc32: 0,
            backtrace: [0; CRASH_BACKTRACE_MAX],
            daemon_name: [0; CRASH_DAEMON_NAME_CAP],
            msg: [0; CRASH_MSG_CAP],
            log_tail: [0; TAIL_STORAGE_BYTES],
        }
    }

    /// Zero all fields in place without staging a temporary `CrashRecord` on the call stack.
    pub fn clear_in_place(&mut self) {
        self.magic = 0;
        self.version = 0;
        self.kind = 0;
        self.seq = 0;
        self.consumed = 0;
        self.arch = 0;
        self.cpu_id = 0;
        self.exit_code = 0;
        self.unix_secs = 0;
        self.uptime_ns = 0;
        self.fault_pc = 0;
        self.fault_addr = 0;
        self.fault_sp = 0;
        self.backtrace_len = 0;
        self.msg_len = 0;
        self.log_tail_len = 0;
        self.crc32 = 0;
        self.backtrace.fill(0);
        self.daemon_name.fill(0);
        self.msg.fill(0);
        self.log_tail.fill(0);
    }

    pub fn set_daemon_name(&mut self, name: &[u8]) {
        self.daemon_name.fill(0);
        let n = name.len().min(CRASH_DAEMON_NAME_CAP - 1);
        self.daemon_name[..n].copy_from_slice(&name[..n]);
    }

    pub fn daemon_name_str(&self) -> &str {
        let len = self
            .daemon_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.daemon_name.len());
        let name = &self.daemon_name[..len];
        if !name.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            || (0..name.len()).any(|i| address_len(&name[i..]).is_some())
        {
            return "unknown";
        }
        core::str::from_utf8(name).unwrap_or("")
    }

    pub fn set_msg(&mut self, text: &[u8]) {
        let n = text.len().min(CRASH_MSG_CAP);
        self.msg[..n].copy_from_slice(&text[..n]);
        self.msg_len = n as u32;
    }

    pub fn append_msg(&mut self, text: &[u8]) {
        let cur = (self.msg_len as usize).min(CRASH_MSG_CAP);
        let avail = CRASH_MSG_CAP.saturating_sub(cur);
        let take = text.len().min(avail);
        if take > 0 {
            self.msg[cur..cur + take].copy_from_slice(&text[..take]);
            self.msg_len = (cur + take) as u32;
        }
    }

    pub fn msg_str(&self) -> &str {
        let n = (self.msg_len as usize).min(CRASH_MSG_CAP);
        core::str::from_utf8(&self.msg[..n]).unwrap_or("")
    }

    pub fn set_log_tail(&mut self, tail: &[u8]) {
        let start = tail.len().saturating_sub(CRASH_LOG_TAIL_CAP);
        let slice = &tail[start..];
        self.log_tail[..slice.len()].copy_from_slice(slice);
        self.log_tail_len = slice.len() as u32;
    }

    pub fn log_tail_buffer(&mut self) -> &mut [u8] {
        &mut self.log_tail[..CRASH_LOG_TAIL_CAP]
    }

    fn tail_capacity(&self) -> usize {
        match self.version {
            LEGACY_VERSION => TAIL_STORAGE_BYTES,
            BUILD_VERSION => BUILD_OFFSET,
            _ => CRASH_LOG_TAIL_CAP,
        }
    }

    pub fn set_kernel_id(&mut self, id: KernelId) {
        write_id(&mut self.log_tail[CRASH_LOG_TAIL_CAP..BUILD_OFFSET], id);
    }

    pub fn kernel_id(&self) -> KernelId {
        if self.version == CRASH_STORE_VERSION {
            read_id(&self.log_tail[CRASH_LOG_TAIL_CAP..BUILD_OFFSET])
        } else {
            KernelId::default()
        }
    }

    pub fn build(&self) -> BootBuild {
        if self.version >= BUILD_VERSION {
            BootBuild(*self.log_tail.last_chunk().unwrap())
        } else {
            BootBuild::UNKNOWN
        }
    }

    pub fn log_tail_str(&self) -> &str {
        let n = (self.log_tail_len as usize).min(self.tail_capacity());
        core::str::from_utf8(&self.log_tail[..n]).unwrap_or("")
    }

    /// Compute CRC32 over all immutable crash fields (excluding `consumed` and `crc32`).
    pub fn compute_crc32(&self) -> u32 {
        let mut c = !0u32;
        c = crc32_update(c, &self.magic.to_le_bytes());
        c = crc32_update(c, &self.version.to_le_bytes());
        c = crc32_update(c, &self.kind.to_le_bytes());
        c = crc32_update(c, &self.seq.to_le_bytes());
        c = crc32_update(c, &self.arch.to_le_bytes());
        c = crc32_update(c, &self.cpu_id.to_le_bytes());
        c = crc32_update(c, &self.exit_code.to_le_bytes());
        c = crc32_update(c, &self.unix_secs.to_le_bytes());
        c = crc32_update(c, &self.uptime_ns.to_le_bytes());
        c = crc32_update(c, &self.fault_pc.to_le_bytes());
        c = crc32_update(c, &self.fault_addr.to_le_bytes());
        c = crc32_update(c, &self.fault_sp.to_le_bytes());
        c = crc32_update(c, &self.backtrace_len.to_le_bytes());
        c = crc32_update(c, &self.msg_len.to_le_bytes());
        c = crc32_update(c, &self.log_tail_len.to_le_bytes());
        let bt_n = (self.backtrace_len as usize).min(CRASH_BACKTRACE_MAX);
        for &pc in &self.backtrace[..bt_n] {
            c = crc32_update(c, &pc.to_le_bytes());
        }
        c = crc32_update(c, &self.daemon_name);
        let msg_n = (self.msg_len as usize).min(CRASH_MSG_CAP);
        c = crc32_update(c, &self.msg[..msg_n]);
        let tail_n = (self.log_tail_len as usize).min(self.tail_capacity());
        c = crc32_update(c, &self.log_tail[..tail_n]);
        c = crc32_update(c, &self.log_tail[self.tail_capacity()..]);
        crc32_finalize(c)
    }

    /// Populate header magic/version, mark unconsumed, and seal the CRC32 checksum.
    pub fn finalize(&mut self) {
        self.finalize_with_build(BootBuild::default());
    }

    /// A recovered record must retain its writer's build, even if unknown.
    pub fn finalize_with_build(&mut self, build: BootBuild) {
        self.magic = CRASH_STORE_MAGIC;
        self.version = CRASH_STORE_VERSION;
        self.log_tail[BUILD_OFFSET..].copy_from_slice(&build.0);
        self.consumed = 0;
        self.backtrace_len = self.backtrace_len.min(CRASH_BACKTRACE_MAX as u32);
        self.fault_pc = checked_frame(self.fault_pc);
        self.fault_addr = 0;
        self.fault_sp = 0;
        for frame in &mut self.backtrace {
            *frame = checked_frame(*frame);
        }
        self.msg_len = self.msg_len.min(CRASH_MSG_CAP as u32);
        self.log_tail_len = self.log_tail_len.min(CRASH_LOG_TAIL_CAP as u32);
        redact_kernel_addresses(&mut self.daemon_name);
        prepare_text(&mut self.msg[..self.msg_len as usize]);
        prepare_text(&mut self.log_tail[..self.log_tail_len as usize]);
        self.crc32 = self.compute_crc32();
    }

    pub fn is_valid(&self) -> bool {
        self.magic == CRASH_STORE_MAGIC
            && matches!(self.version, LEGACY_VERSION | BUILD_VERSION | CRASH_STORE_VERSION)
            && self.kind != CrashKind::None as u32
            && (self.backtrace_len as usize) <= CRASH_BACKTRACE_MAX
            && (self.msg_len as usize) <= CRASH_MSG_CAP
            && (self.log_tail_len as usize) <= self.tail_capacity()
            && self.crc32 == self.compute_crc32()
    }

    pub fn is_valid_unconsumed(&self) -> bool {
        self.is_valid() && self.consumed == 0
    }

    /// Format a structured, human-readable crash report into `out`, returning written length.
    pub fn format_report(&self, out: &mut [u8]) -> usize {
        let mut w = SliceWriter { buf: out, pos: 0 };
        let kind = CrashKind::from_u32(self.kind).as_str();
        let dname = self.daemon_name_str();
        let _ = writeln!(
            w,
            "=== CORGOS CRASH EVENT seq={} kind={} unix={} uptime_ms={} cpu={} arch={} exit={} {} ===",
            self.seq,
            kind,
            self.unix_secs,
            self.uptime_ns / 1_000_000,
            self.cpu_id,
            self.arch,
            self.exit_code,
            self.build()
        );
        if !dname.is_empty() {
            let _ = writeln!(w, "daemon: {dname}");
        }
        if self.version != CRASH_STORE_VERSION {
            // Legacy logs and panic text could contain absolute addresses.
            let _ = writeln!(w, "legacy crash details withheld");
            return w.pos;
        }
        if self.kernel_id().machine().is_some() || self.fault_pc != 0 || self.backtrace_len != 0 {
            let _ = writeln!(w, "kernel_id={}", self.kernel_id());
        }
        if self.fault_pc != 0 {
            if let Some(rva) = kernel_rva(self.fault_pc) {
                let _ = writeln!(w, "fault_pc_rva={rva:#x}");
            } else {
                let _ = writeln!(w, "fault_pc_rva=out-of-image");
            }
        }
        let bt_n = (self.backtrace_len as usize).min(CRASH_BACKTRACE_MAX);
        if bt_n > 0 {
            let _ = write!(w, "return_rvas:");
            for &pc in &self.backtrace[..bt_n] {
                if let Some(rva) = kernel_rva(pc) {
                    let _ = write!(w, " {rva:#x}");
                } else {
                    let _ = write!(w, " out-of-image");
                }
            }
            let _ = writeln!(w);
        }
        let text_start = w.pos;
        let msg = self.msg_str().trim_end_matches(['\r', '\n']);
        if !msg.is_empty() {
            let _ = writeln!(w, "reason: {msg}");
        }
        let tail = self.log_tail_str().trim_end_matches('\0');
        // The four firmware chunks are smaller than the RAM store. Preserve
        // the newest lines and leave room for both markers and the byte count.
        let available = w.buf.len().saturating_sub(w.pos + 64);
        let start = tail.ceil_char_boundary(tail.len().saturating_sub(available));
        let tail = &tail[start..];
        if !tail.is_empty() {
            let _ = writeln!(w, "--- console tail ({} bytes) ---", tail.len());
            let _ = writeln!(w, "{tail}");
            let _ = writeln!(w, "--- end console tail ---");
        }
        prepare_text(&mut w.buf[text_start..w.pos]);
        w.pos
    }
}

/// Compact 1024-byte crash record stored in the reserved ext2/3/4 boot block (`bytes 0..1024`)
/// so crash events survive cold power-off even when `vfsd` cannot mount or write files.
#[derive(Clone, Copy)]
pub struct DiskCrashRecord {
    pub magic: u64,
    pub version: u32,
    pub kind: u32,
    pub seq: u64,
    pub consumed: u32,
    pub arch: u32,
    pub cpu_id: u32,
    pub exit_code: i32,
    pub unix_secs: u64,
    pub uptime_ns: u64,
    pub fault_pc: u64,
    pub msg_len: u32,
    pub crc32: u32,
    pub daemon_name: [u8; CRASH_DAEMON_NAME_CAP],
    pub msg: [u8; CRASH_MSG_CAP],
    pub build: BootBuild,
    pub kernel_id: KernelId,
    pub backtrace_len: u32,
    pub backtrace: [u64; CRASH_BACKTRACE_MAX],
}

impl DiskCrashRecord {
    const ID_OFFSET: usize = 616 + BUILD_BYTES;
    const DEPTH_OFFSET: usize = Self::ID_OFFSET + KernelId::BYTES;
    const FRAMES_OFFSET: usize = Self::DEPTH_OFFSET + 4;

    pub fn from_crash(rec: &CrashRecord) -> Self {
        let mut out = Self {
            magic: DISK_CRASH_MAGIC,
            version: CRASH_STORE_VERSION,
            kind: rec.kind,
            seq: rec.seq,
            consumed: rec.consumed,
            arch: rec.arch,
            cpu_id: rec.cpu_id,
            exit_code: rec.exit_code,
            unix_secs: rec.unix_secs,
            uptime_ns: rec.uptime_ns,
            fault_pc: checked_frame(rec.fault_pc),
            msg_len: rec.msg_len.min(CRASH_MSG_CAP as u32),
            crc32: 0,
            daemon_name: rec.daemon_name,
            msg: rec.msg,
            build: rec.build(),
            kernel_id: rec.kernel_id(),
            backtrace_len: rec.backtrace_len.min(CRASH_BACKTRACE_MAX as u32),
            backtrace: rec.backtrace.map(checked_frame),
        };
        if rec.version != CRASH_STORE_VERSION {
            out.fault_pc = 0;
            out.backtrace_len = 0;
            out.backtrace.fill(0);
            out.msg_len = 0;
        }
        let len = out.msg_len as usize;
        out.msg[len..].fill(0);
        prepare_text(&mut out.msg[..len]);
        redact_kernel_addresses(&mut out.daemon_name);
        out.crc32 = out.compute_crc32();
        out
    }

    pub fn to_crash(&self) -> CrashRecord {
        let mut r = CrashRecord::zeroed();
        r.kind = self.kind;
        r.seq = self.seq;
        r.arch = self.arch;
        r.cpu_id = self.cpu_id;
        r.exit_code = self.exit_code;
        r.unix_secs = self.unix_secs;
        r.uptime_ns = self.uptime_ns;
        r.daemon_name = self.daemon_name;
        if self.version == CRASH_STORE_VERSION {
            r.fault_pc = self.fault_pc;
            r.set_kernel_id(self.kernel_id);
            r.backtrace_len = self.backtrace_len;
            r.backtrace = self.backtrace;
        }
        if self.version < CRASH_STORE_VERSION && matches!(CrashKind::from_u32(self.kind),
            CrashKind::KernelPanic | CrashKind::KernelException | CrashKind::BootLog)
        {
            r.set_msg(b"legacy crash details withheld");
        } else {
            r.msg = self.msg;
            r.msg_len = self.msg_len.min(CRASH_MSG_CAP as u32);
        }
        r.finalize_with_build(self.build);
        r.consumed = self.consumed;
        r
    }

    pub fn compute_crc32(&self) -> u32 {
        let mut c = !0u32;
        c = crc32_update(c, &self.magic.to_le_bytes());
        c = crc32_update(c, &self.version.to_le_bytes());
        c = crc32_update(c, &self.kind.to_le_bytes());
        c = crc32_update(c, &self.seq.to_le_bytes());
        c = crc32_update(c, &self.arch.to_le_bytes());
        c = crc32_update(c, &self.cpu_id.to_le_bytes());
        c = crc32_update(c, &self.exit_code.to_le_bytes());
        c = crc32_update(c, &self.unix_secs.to_le_bytes());
        c = crc32_update(c, &self.uptime_ns.to_le_bytes());
        c = crc32_update(c, &self.fault_pc.to_le_bytes());
        c = crc32_update(c, &self.msg_len.to_le_bytes());
        c = crc32_update(c, &self.daemon_name);
        let n = (self.msg_len as usize).min(CRASH_MSG_CAP);
        c = crc32_update(c, &self.msg[..n]);
        if self.version >= BUILD_VERSION {
            c = crc32_update(c, &self.build.0);
        }
        if self.version == CRASH_STORE_VERSION {
            c = crc32_update(c, &self.kernel_id.target);
            c = crc32_update(c, &self.kernel_id.build_id);
            c = crc32_update(c, &self.backtrace_len.to_le_bytes());
            for pc in &self.backtrace {
                c = crc32_update(c, &pc.to_le_bytes());
            }
        }
        crc32_finalize(c)
    }

    pub fn encode(&self) -> [u8; DISK_CRASH_BYTES] {
        let mut buf = [0u8; DISK_CRASH_BYTES];
        buf[0..8].copy_from_slice(&self.magic.to_le_bytes());
        buf[8..12].copy_from_slice(&self.version.to_le_bytes());
        buf[12..16].copy_from_slice(&self.kind.to_le_bytes());
        buf[16..24].copy_from_slice(&self.seq.to_le_bytes());
        buf[24..28].copy_from_slice(&self.consumed.to_le_bytes());
        buf[28..32].copy_from_slice(&self.arch.to_le_bytes());
        buf[32..36].copy_from_slice(&self.cpu_id.to_le_bytes());
        buf[36..40].copy_from_slice(&self.exit_code.to_le_bytes());
        buf[40..48].copy_from_slice(&self.unix_secs.to_le_bytes());
        buf[48..56].copy_from_slice(&self.uptime_ns.to_le_bytes());
        buf[56..64].copy_from_slice(&self.fault_pc.to_le_bytes());
        buf[64..68].copy_from_slice(&self.msg_len.to_le_bytes());
        buf[68..72].copy_from_slice(&self.crc32.to_le_bytes());
        buf[72..104].copy_from_slice(&self.daemon_name);
        buf[104..616].copy_from_slice(&self.msg);
        if self.version >= BUILD_VERSION {
            buf[616..616 + BUILD_BYTES].copy_from_slice(&self.build.0);
        }
        if self.version == CRASH_STORE_VERSION {
            write_id(&mut buf[Self::ID_OFFSET..Self::DEPTH_OFFSET], self.kernel_id);
            buf[Self::DEPTH_OFFSET..Self::FRAMES_OFFSET].copy_from_slice(&self.backtrace_len.to_le_bytes());
            for (slot, pc) in buf[Self::FRAMES_OFFSET..].as_chunks_mut::<8>().0.iter_mut().zip(self.backtrace) {
                *slot = pc.to_le_bytes();
            }
        }
        buf
    }

    pub fn decode(buf: &[u8; DISK_CRASH_BYTES]) -> Option<Self> {
        let magic = u64::from_le_bytes(buf[0..8].try_into().ok()?);
        let version = u32::from_le_bytes(buf[8..12].try_into().ok()?);
        let kind = u32::from_le_bytes(buf[12..16].try_into().ok()?);
        if magic != DISK_CRASH_MAGIC || !matches!(version, LEGACY_VERSION | BUILD_VERSION | CRASH_STORE_VERSION) || kind == 0 {
            return None;
        }
        let msg_len = u32::from_le_bytes(buf[64..68].try_into().ok()?);
        if (msg_len as usize) > CRASH_MSG_CAP {
            return None;
        }
        let mut daemon_name = [0u8; CRASH_DAEMON_NAME_CAP];
        daemon_name.copy_from_slice(&buf[72..104]);
        let mut msg = [0u8; CRASH_MSG_CAP];
        msg.copy_from_slice(&buf[104..616]);
        let mut kernel_id = KernelId::default();
        let mut backtrace_len = 0;
        let mut backtrace = [0; CRASH_BACKTRACE_MAX];
        if version == CRASH_STORE_VERSION {
            kernel_id = read_id(&buf[Self::ID_OFFSET..Self::DEPTH_OFFSET]);
            backtrace_len = u32::from_le_bytes(buf[Self::DEPTH_OFFSET..Self::FRAMES_OFFSET].try_into().ok()?);
            if backtrace_len as usize > CRASH_BACKTRACE_MAX {
                return None;
            }
            for (pc, &slot) in backtrace.iter_mut().zip(buf[Self::FRAMES_OFFSET..].as_chunks::<8>().0) {
                *pc = u64::from_le_bytes(slot);
            }
        }
        let rec = Self {
            magic,
            version,
            kind,
            seq: u64::from_le_bytes(buf[16..24].try_into().ok()?),
            consumed: u32::from_le_bytes(buf[24..28].try_into().ok()?),
            arch: u32::from_le_bytes(buf[28..32].try_into().ok()?),
            cpu_id: u32::from_le_bytes(buf[32..36].try_into().ok()?),
            exit_code: i32::from_le_bytes(buf[36..40].try_into().ok()?),
            unix_secs: u64::from_le_bytes(buf[40..48].try_into().ok()?),
            uptime_ns: u64::from_le_bytes(buf[48..56].try_into().ok()?),
            fault_pc: u64::from_le_bytes(buf[56..64].try_into().ok()?),
            msg_len,
            crc32: u32::from_le_bytes(buf[68..72].try_into().ok()?),
            daemon_name,
            msg,
            kernel_id,
            backtrace_len,
            backtrace,
            build: if version >= BUILD_VERSION {
                BootBuild(buf[616..616 + BUILD_BYTES].try_into().ok()?)
            } else {
                BootBuild::UNKNOWN
            },
        };
        if rec.crc32 == rec.compute_crc32() {
            Some(rec)
        } else {
            None
        }
    }
}

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.pos);
        let take = bytes.len().min(avail);
        self.buf[self.pos..self.pos + take].copy_from_slice(&bytes[..take]);
        self.pos += take;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn saved_boot(kind: CrashKind, msg: &[u8], transient: bool) -> CrashStore {
        let mut store = CrashStore {
            record: CrashRecord::zeroed(),
            tag: 0,
            crc32: 0,
            counters: CrashCounters::default(),
            firmware: [0; crate::previous::BOOT_STATS_BYTES],
        };
        store.record.kind = kind as u32;
        store.record.uptime_ns = 9_876_543_210;
        store.record.set_msg(msg);
        let counters = CrashCounters {
            cpus: 8,
            online: 7,
            total_bytes: 8192,
            usable_bytes: 4096,
            irqs: 42,
            ..Default::default()
        };
        store.finalize(counters, transient);
        store
    }

    #[test]
    fn previous_boot_reports_exact_uptime_and_counters_without_console_text() {
        let store = saved_boot(CrashKind::KernelPanic, b"panic details", false);
        let text = store.previous_boot().unwrap().to_string();
        assert!(text.starts_with("[previous] reason=kernel_panic uptime_ms=9876 source=ram"));
        assert!(text.contains(&format!("version={} git={}", crate::build_info::VERSION, crate::build_info::GIT_REV)));
        assert!(text.contains("uptime_ns=9876543210"));
        assert!(text.contains("online_cpus=7/8"));
        assert!(text.contains("usable_bytes=4096 free_bytes=0"));
        assert!(text.contains("interrupts irq=42"));
        assert!(!text.contains("panic details"));
        let auto = saved_boot(CrashKind::BootLog, b"auto_reboot_sec limit reached", false);
        assert_eq!(auto.previous_boot().unwrap().reason, "auto_reboot");
        let saved = saved_boot(CrashKind::BootLog, b"userspace reboot --save-log", false);
        assert_eq!(saved.previous_boot().unwrap().reason, "reboot_save_log");
        let failed = saved_boot(CrashKind::BootLog, b"shutdown_sync_failed", false);
        assert_eq!(failed.previous_boot().unwrap().reason, "shutdown_sync_failed");
    }

    #[test]
    fn legacy_ram_retains_the_full_console_tail_and_counter_offsets() {
        let mut store = saved_boot(CrashKind::KernelPanic, b"", false);
        // Fixed checksums for the v1 wire layout, including the old CS01 extension.
        store.record = CrashRecord {
            magic: CRASH_STORE_MAGIC,
            version: 1,
            kind: 1,
            seq: 17,
            uptime_ns: 123_000_000,
            log_tail_len: 14336,
            log_tail: [b'z'; 14336],
            crc32: 0x0293_da62,
            ..CrashRecord::zeroed()
        };
        store.counters = CrashCounters { cpus: 4, online: 3, ..CrashCounters::default() };
        store.crc32 = 0x8473_0199;
        let prev = store.previous_boot().unwrap();
        assert_eq!(prev.counters.unwrap().online, 3);
        assert!(prev.to_string().contains("version=unknown git=unknown"));
        assert_eq!(store.record.log_tail_str().len(), 14336);
    }

    #[test]
    fn legacy_disk_crash_ignores_bytes_outside_its_crc() {
        // v1 fixture from the live installer test, including its independent CRC.
        let mut raw = [0u8; DISK_CRASH_BYTES];
        raw[..8].copy_from_slice(&DISK_CRASH_MAGIC.to_le_bytes());
        raw[8] = 1;
        raw[12] = 4;
        raw[16] = 17;
        raw[64] = 15;
        raw[68..72].copy_from_slice(&0x5eb2_2b37u32.to_le_bytes());
        raw[104..119].copy_from_slice(b"selected-volume");
        raw[616..648].copy_from_slice(&BootBuild::default().0);
        let rec = DiskCrashRecord::decode(&raw).unwrap().to_crash();
        assert!(rec.is_valid());
        assert_eq!(rec.msg_str(), "selected-volume");
        assert_eq!(rec.build(), BootBuild::UNKNOWN);
    }

    #[test]
    fn crash_text_filters_addresses_and_keeps_events_after_invalid_utf8() {
        let mut rec = CrashRecord::zeroed();
        rec.kind = CrashKind::KernelPanic as u32;
        rec.set_daemon_name(b"unsafe\nname");
        rec.set_msg(b"0xFFFF_8000_0000_BEEF, 18446603336221196288, 0x000000007fffffff");
        rec.set_log_tail(b"\x80\x1b[2J before ffff800000000001\n\xffafter 0xffff7fffffffffff\n");
        rec.finalize();
        assert_eq!(rec.daemon_name_str(), "unknown");
        assert_eq!(rec.msg_str(), "0x*******************, ********************, 0x000000007fffffff");
        assert_eq!(rec.log_tail_str(), "??[2J before ****************\n?after 0xffff7fffffffffff\n");
        let mut report = [0; 1024];
        // An input record can be older than these in-memory filters.
        rec.set_msg(b"pc=0xFFFF800000123456");
        let len = rec.format_report(&mut report);
        let text = core::str::from_utf8(&report[..len]).unwrap();
        assert!(text.contains("pc=0x****************"));
        assert!(!text.contains("FFFF"));
    }

    #[test]
    fn v2_checksums_and_build_survive_without_reprinting_absolute_frames() {
        let build = BootBuild::new("1.2.3", "abc1234");
        let mut old = CrashRecord {
            magic: CRASH_STORE_MAGIC, version: 2, kind: CrashKind::KernelPanic as u32,
            seq: 17, arch: 1, cpu_id: 2, exit_code: -1, unix_secs: 100, uptime_ns: 200,
            fault_pc: 0xffff_ffff_8000_0123, backtrace_len: 1, crc32: 0x9996_1f64,
            ..CrashRecord::zeroed()
        };
        old.backtrace[0] = 0xffff_ffff_8000_0345;
        old.set_msg(b"ffffffff");
        old.set_log_tail(b"ffff");
        old.log_tail[BUILD_OFFSET..].copy_from_slice(&build.0);
        assert!(old.is_valid());
        let mut disk = DiskCrashRecord::from_crash(&old);
        assert_eq!((disk.fault_pc, disk.backtrace_len, disk.msg_len), (0, 0, 0));
        disk.version = 2;
        disk.msg = old.msg;
        disk.msg_len = old.msg_len;
        disk.fault_pc = old.fault_pc;
        disk.crc32 = 0x4481_46fa;
        let recovered = DiskCrashRecord::decode(&disk.encode()).unwrap().to_crash();
        for record in [&old, &recovered] {
            assert_eq!(record.build(), build);
            assert_eq!(record.kernel_id(), KernelId::default());
            let mut buf = [0; 1024];
            let len = record.format_report(&mut buf);
            let text = core::str::from_utf8(&buf[..len]).unwrap();
            assert!(text.contains("legacy crash details withheld"));
            assert!(!text.contains("ffff"));
        }
    }

    #[test]
    fn crash_offsets_and_exact_binary_identity_survive_disk_and_ram() {
        let id = KernelId { target: *b"x-v2", build_id: [0xab; 20] };
        let mut rec = CrashRecord {
            kind: CrashKind::KernelException as u32,
            arch: crate::boot::ARCH_X86_64_V2,
            fault_pc: kernel_frame(Some(0)), fault_sp: u64::MAX, fault_addr: u64::MAX,
            backtrace_len: 2, ..CrashRecord::zeroed()
        };
        rec.set_kernel_id(id);
        rec.backtrace[0] = kernel_frame(Some(0x1234));
        rec.backtrace[1] = 0xffff_ffff_8000_0345;
        rec.finalize();
        assert_eq!((rec.fault_sp, rec.fault_addr), (0, 0));
        assert_eq!(rec.backtrace[1], kernel_frame(None));
        let raw = DiskCrashRecord::from_crash(&rec).encode();
        let recovered = DiskCrashRecord::decode(&raw).unwrap().to_crash();
        for record in [&rec, &recovered] {
            assert!(record.is_valid());
            assert_eq!(record.kernel_id(), id);
            let mut buf = [0; 1024];
            let len = record.format_report(&mut buf);
            let text = core::str::from_utf8(&buf[..len]).unwrap();
            assert!(text.contains(&format!("kernel_id={id}")));
            assert!(text.contains("fault_pc_rva=0x0\nreturn_rvas: 0x1234 out-of-image"));
            assert!(!text.contains("ffff"));
        }
        for offset in [DiskCrashRecord::ID_OFFSET, DiskCrashRecord::DEPTH_OFFSET, DiskCrashRecord::FRAMES_OFFSET] {
            let mut bad = raw;
            bad[offset] ^= 1;
            assert!(DiskCrashRecord::decode(&bad).is_none());
        }
    }

    #[test]
    fn crash_build_survives_recovery_and_is_covered_by_both_checksums() {
        let mut rec = CrashRecord::zeroed();
        rec.kind = CrashKind::KernelPanic as u32;
        rec.finalize_with_build(BootBuild::new("2.1.3", "abcd1234"));
        let mut disk = DiskCrashRecord::from_crash(&rec).encode();
        let restored = DiskCrashRecord::decode(&disk).unwrap().to_crash();
        let mut report = [0; 512];
        let n = restored.format_report(&mut report);
        assert!(core::str::from_utf8(&report[..n]).unwrap().contains("version=2.1.3 git=abcd1234"));
        rec.log_tail[CRASH_LOG_TAIL_CAP] ^= 1;
        assert!(!rec.is_valid());
        disk[616] ^= 1;
        assert!(DiskCrashRecord::decode(&disk).is_none());
    }

    #[test]
    fn previous_boot_distinguishes_observations_from_terminal_events() {
        let wd = saved_boot(CrashKind::WatchdogReset, b"", false);
        let text = wd.previous_boot().unwrap().to_string();
        assert!(text.contains("reason=possible_watchdog_reset last_sample_ms=9876"));
        assert!(!text.contains("uptime_ms="));
        let restarted = saved_boot(CrashKind::FatalDaemonExit, b"", true);
        let prev = restarted.previous_boot().unwrap();
        assert_eq!(prev.reason, "unknown");
        assert!(prev.last_observation);
        let mut fatal = saved_boot(CrashKind::FatalDaemonExit, b"", false);
        assert_eq!(fatal.previous_boot().unwrap().reason, "fatal_daemon_exit");
        fatal.tag = 0; // Older kernels used the same kind for both events.
        assert_eq!(fatal.previous_boot().unwrap().reason, "unknown");
    }

    #[test]
    fn previous_boot_accepts_legacy_records_and_ignores_torn_or_stale_counters() {
        assert_eq!(core::mem::offset_of!(CrashStore, record), 0);
        assert_eq!(core::mem::size_of::<CrashRecord>(), 15104);
        let mut store = saved_boot(CrashKind::KernelException, b"", false);
        store.counters.irqs ^= 1;
        assert!(store.record.is_valid());
        assert!(store.previous_boot().unwrap().counters.is_none());
        store.counters.irqs ^= 1;
        store.record.uptime_ns += 1;
        assert!(store.previous_boot().is_none());
        store.record.finalize();
        assert!(store.previous_boot().unwrap().counters.is_none());
        store.tag = 0;
        assert_eq!(store.previous_boot().unwrap().reason, "kernel_exception");
        store.record.consumed = 1;
        assert!(store.previous_boot().is_none());
    }

    #[test]
    fn full_crash_report_preserves_the_newest_console_bytes() {
        let mut rec = CrashRecord {
            kind: CrashKind::DaemonRestartStorm as u32,
            seq: u64::MAX,
            arch: u32::MAX,
            cpu_id: u32::MAX,
            exit_code: i32::MIN,
            unix_secs: u64::MAX,
            uptime_ns: u64::MAX,
            fault_pc: u64::MAX,
            fault_addr: u64::MAX,
            fault_sp: u64::MAX,
            backtrace_len: CRASH_BACKTRACE_MAX as u32,
            backtrace: [u64::MAX; CRASH_BACKTRACE_MAX],
            ..CrashRecord::zeroed()
        };
        rec.set_daemon_name(&[b'd'; CRASH_DAEMON_NAME_CAP]);
        rec.set_msg(&[b'm'; CRASH_MSG_CAP]);
        rec.set_log_tail(&[b'x'; CRASH_LOG_TAIL_CAP]);
        rec.log_tail_buffer()[CRASH_LOG_TAIL_CAP - 4..].copy_from_slice(b"last");
        rec.finalize();

        let mut buf = [0; CRASH_STORE_BYTES];
        let n = rec.format_report(&mut buf);
        let report = &buf[..n];
        assert!(report.ends_with(b"last\n--- end console tail ---\n"));
        assert_eq!(crash_log_action(0, &[], report), Some(CrashLogAction::Append));
        let n = rec.format_report(&mut buf[..4 * 3800]);
        assert!(buf[..n].ends_with(b"last\n--- end console tail ---\n"));
    }

    #[test]
    fn crash_log_retries_barrier_without_rotating_or_duplicating() {
        use CrashLogAction::*;
        let event = b"crash";
        assert_eq!(crash_log_action(0, &[], event), Some(Append));
        assert_eq!(crash_log_action(CRASH_LOG_BYTES - 5, b"older", event), Some(Append));
        assert_eq!(crash_log_action(CRASH_LOG_BYTES - 4, b"older", event), Some(Rotate));
        assert_eq!(crash_log_action(usize::MAX, b"older", event), Some(Rotate));
        assert_eq!(crash_log_action(CRASH_LOG_BYTES, event, event), Some(Sync));
        assert_eq!(crash_log_action(CRASH_LOG_BYTES, b"cras", event), None);
        assert_eq!(crash_log_action(0, &[], &[0; CRASH_STORE_BYTES + 1]), None);
    }

    #[test]
    fn crash_log_rotation_rejects_unrelated_files_aliases_and_legacy_modes() {
        use crate::posix::{PosixStat, S_IFLNK, S_IFREG};
        let header = b"=== CORGOS CRASH EVENT seq=12";
        let log = PosixStat {
            st_mode: S_IFREG | 0o600,
            st_nlink: 1,
            st_size: 128,
            ..PosixStat::default()
        };
        let legacy = PosixStat { st_mode: S_IFREG | 0o644, ..log };
        assert!(valid_crash_log(&legacy, header, false));
        assert!(valid_crash_log(&log, b"=== CORGOS DAEMON CRASH unix=1", true));
        assert!(!valid_crash_log(&log, b"unrelated", true));
        for invalid in [
            legacy,
            PosixStat { st_mode: S_IFLNK | 0o600, ..log },
            PosixStat { st_uid: 1, ..log },
            PosixStat { st_gid: 1, ..log },
            PosixStat { st_nlink: 2, ..log },
        ] {
            assert!(!valid_crash_log(&invalid, header, true));
        }
    }

    #[test]
    fn test_crash_record_crc_and_tamper_detection() {
        let mut rec = CrashRecord::zeroed();
        rec.kind = CrashKind::KernelPanic as u32;
        rec.seq = 7;
        rec.arch = crate::boot::ARCH_X86_64_V3;
        rec.cpu_id = 2;
        rec.exit_code = -1;
        rec.unix_secs = 1_798_153_000;
        rec.uptime_ns = 4_200_000_000;
        rec.fault_pc = 0xffff_ffff_8001_2345;
        rec.backtrace[0] = 0xffff_ffff_8001_2345;
        rec.backtrace[1] = 0xffff_ffff_8000_4000;
        rec.backtrace_len = 2;
        rec.set_daemon_name(b"posixd");
        rec.set_msg(b"simulated fatal panic");
        rec.set_log_tail(b"[boot] line1\n[panic] line2\n");
        rec.finalize();

        assert!(rec.is_valid_unconsumed());
        rec.consumed = 1;
        assert!(rec.is_valid());
        assert!(!rec.is_valid_unconsumed());

        // Single-bit corruption must fail CRC validation.
        rec.consumed = 0;
        rec.msg[0] ^= 0x01;
        assert!(!rec.is_valid());
    }

    #[test]
    fn test_disk_crash_record_roundtrip_and_format() {
        let mut rec = CrashRecord::zeroed();
        rec.kind = CrashKind::FatalDaemonExit as u32;
        rec.seq = 42;
        rec.exit_code = 139;
        rec.set_daemon_name(b"vfsd");
        rec.set_msg(b"restart budget exceeded");
        rec.finalize();

        let disk = DiskCrashRecord::from_crash(&rec);
        let raw = disk.encode();
        let decoded = DiskCrashRecord::decode(&raw).expect("valid disk crash record");
        assert_eq!(decoded.seq, 42);
        assert_eq!(decoded.exit_code, 139);
        let restored = decoded.to_crash();
        assert!(restored.is_valid_unconsumed());
        assert_eq!(restored.daemon_name_str(), "vfsd");
        assert_eq!(restored.msg_str(), "restart budget exceeded");

        let mut text = [0u8; 2048];
        let n = restored.format_report(&mut text);
        let s = core::str::from_utf8(&text[..n]).unwrap();
        assert!(s.contains("kind=fatal_daemon_exit"));
        assert!(s.contains("daemon: vfsd"));
        assert!(s.contains("restart budget exceeded"));

        let mut bad = raw;
        bad[104] ^= 0xFF;
        assert!(DiskCrashRecord::decode(&bad).is_none());
    }

    #[test]
    fn test_crc32_ieee_standard_vector() {
        let crc = crc32_finalize(crc32_update(0xFFFF_FFFF, b"123456789"));
        assert_eq!(crc, 0xCBF4_3926);
    }
}
