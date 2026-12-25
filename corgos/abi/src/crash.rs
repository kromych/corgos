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

use core::fmt::{self, Write};

pub const CRASH_STORE_MAGIC: u64 = 0x4352_4743_5241_5348; // "CRGCRASH"
pub const CRASH_STORE_VERSION: u32 = 1;
pub const CRASH_STORE_PAGES: usize = 4;
pub const CRASH_STORE_BYTES: usize = CRASH_STORE_PAGES * 4096;

pub const DISK_CRASH_MAGIC: u64 = 0x4352_4744_534B_4352; // "CRGDSKCR"
pub const DISK_CRASH_BYTES: usize = 1024;

pub const CRASH_BACKTRACE_MAX: usize = 16;
pub const CRASH_DAEMON_NAME_CAP: usize = 32;
pub const CRASH_MSG_CAP: usize = 512;
pub const CRASH_LOG_TAIL_CAP: usize = 14336;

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
    pub log_tail: [u8; CRASH_LOG_TAIL_CAP],
}

const _CHECK_CRASH_RECORD_FITS: () =
    assert!(core::mem::size_of::<CrashRecord>() <= CRASH_STORE_BYTES);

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
            log_tail: [0; CRASH_LOG_TAIL_CAP],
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
        core::str::from_utf8(&self.daemon_name[..len]).unwrap_or("")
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

    pub fn log_tail_str(&self) -> &str {
        let n = (self.log_tail_len as usize).min(CRASH_LOG_TAIL_CAP);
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
        let tail_n = (self.log_tail_len as usize).min(CRASH_LOG_TAIL_CAP);
        c = crc32_update(c, &self.log_tail[..tail_n]);
        crc32_finalize(c)
    }

    /// Populate header magic/version, mark unconsumed, and seal the CRC32 checksum.
    pub fn finalize(&mut self) {
        self.magic = CRASH_STORE_MAGIC;
        self.version = CRASH_STORE_VERSION;
        self.consumed = 0;
        self.backtrace_len = self.backtrace_len.min(CRASH_BACKTRACE_MAX as u32);
        self.msg_len = self.msg_len.min(CRASH_MSG_CAP as u32);
        self.log_tail_len = self.log_tail_len.min(CRASH_LOG_TAIL_CAP as u32);
        self.crc32 = self.compute_crc32();
    }

    pub fn is_valid(&self) -> bool {
        self.magic == CRASH_STORE_MAGIC
            && self.version == CRASH_STORE_VERSION
            && self.kind != CrashKind::None as u32
            && (self.backtrace_len as usize) <= CRASH_BACKTRACE_MAX
            && (self.msg_len as usize) <= CRASH_MSG_CAP
            && (self.log_tail_len as usize) <= CRASH_LOG_TAIL_CAP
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
            "=== CORGOS CRASH EVENT seq={} kind={} unix={} uptime_ms={} cpu={} arch={} exit={} ===",
            self.seq,
            kind,
            self.unix_secs,
            self.uptime_ns / 1_000_000,
            self.cpu_id,
            self.arch,
            self.exit_code
        );
        if !dname.is_empty() {
            let _ = writeln!(w, "daemon: {dname}");
        }
        if self.fault_pc != 0 || self.fault_addr != 0 || self.fault_sp != 0 {
            let _ = writeln!(
                w,
                "regs: pc={:#018x} addr={:#018x} sp={:#018x}",
                self.fault_pc, self.fault_addr, self.fault_sp
            );
        }
        let bt_n = (self.backtrace_len as usize).min(CRASH_BACKTRACE_MAX);
        if bt_n > 0 {
            let _ = write!(w, "backtrace:");
            for &pc in &self.backtrace[..bt_n] {
                let _ = write!(w, " {pc:#018x}");
            }
            let _ = writeln!(w);
        }
        let msg = self.msg_str().trim_end_matches(['\r', '\n']);
        if !msg.is_empty() {
            let _ = writeln!(w, "reason: {msg}");
        }
        let tail = self.log_tail_str().trim_end_matches('\0');
        if !tail.is_empty() {
            let _ = writeln!(w, "--- console tail ({} bytes) ---", tail.len());
            let _ = writeln!(w, "{tail}");
            let _ = writeln!(w, "--- end console tail ---");
        }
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
}

impl DiskCrashRecord {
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
            fault_pc: rec.fault_pc,
            msg_len: rec.msg_len.min(CRASH_MSG_CAP as u32),
            crc32: 0,
            daemon_name: rec.daemon_name,
            msg: rec.msg,
        };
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
        r.fault_pc = self.fault_pc;
        r.daemon_name = self.daemon_name;
        r.msg = self.msg;
        r.msg_len = self.msg_len.min(CRASH_MSG_CAP as u32);
        r.finalize();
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
        buf
    }

    pub fn decode(buf: &[u8; DISK_CRASH_BYTES]) -> Option<Self> {
        let magic = u64::from_le_bytes(buf[0..8].try_into().ok()?);
        let version = u32::from_le_bytes(buf[8..12].try_into().ok()?);
        let kind = u32::from_le_bytes(buf[12..16].try_into().ok()?);
        if magic != DISK_CRASH_MAGIC || version != CRASH_STORE_VERSION || kind == 0 {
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
