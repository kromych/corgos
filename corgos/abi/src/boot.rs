//! Boot handoff contract from the UEFI `boot_loader` to the upper-half microkernel.
//!
//! Memory maps are bounded to `MAX_BOOT_MEM_REGIONS` entries.

pub const BOOT_INFO_MAGIC: u64 = 0x434F_5247_424F_4F54; // ASCII `"CORGBOOT"`
pub const BOOT_INFO_VERSION: u32 = 5;

/// Optional v5 extension immediately following the fixed-size BootInfo. The
/// former framebuffer padding word was always zero. Keep the transcript out
/// of BootInfo itself, which the kernel copies on the syscall stack.
pub const LOADER_LOG_CAP: usize = 8192;

#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub struct LoaderLog(u32);

impl LoaderLog {
    const TAG: u32 = 0x4C47_0000;

    pub fn new(len: usize) -> Self {
        if (1..=LOADER_LOG_CAP).contains(&len) {
            Self(Self::TAG | len as u32)
        } else {
            Self::default()
        }
    }

    pub fn byte_len(self) -> usize {
        let len = (self.0 ^ Self::TAG) as usize;
        if len <= LOADER_LOG_CAP { len } else { 0 }
    }

    /// Only complete, plain ASCII lines can enter the VT escape parser.
    pub fn valid_text(bytes: &[u8]) -> bool {
        bytes.len() <= LOADER_LOG_CAP && bytes.ends_with(b"\n")
            && bytes.iter().all(|&b| b == b'\n' || b.is_ascii_graphic() || b == b' ')
    }
}

pub const ARCH_X86_64_V3: u32 = 1;
pub const ARCH_AARCH64_V8_4: u32 = 2;
pub const ARCH_X86_64_V2: u32 = 3;

#[inline]
pub const fn is_x86_64_arch(arch: u32) -> bool {
    arch == ARCH_X86_64_V3 || arch == ARCH_X86_64_V2
}

pub const SERIAL_NONE: u32 = 0;
pub const SERIAL_UART16550_IO: u32 = 1;
pub const SERIAL_PL011_MMIO: u32 = 2;
pub const SERIAL_XHCI_DBC: u32 = 3;
pub const SERIAL_VIRTIO_CONSOLE: u32 = 4;
pub const SERIAL_GOP_FB: u32 = 5;

pub const FB_FMT_NONE: u32 = 0;
pub const FB_FMT_RGBX: u32 = 1;
pub const FB_FMT_BGRX: u32 = 2;

/// Display panel clockwise rotation modes (`FB_ROTATE_CW90` turns portrait panels like GPD MicroPC
/// `720x1280` 90 degrees clockwise into `1280x720` landscape).
pub const FB_ROTATE_0: u32 = 0;
pub const FB_ROTATE_CW90: u32 = 1;
pub const FB_ROTATE_180: u32 = 2;
pub const FB_ROTATE_CW270: u32 = 3;
pub const FB_ROTATE_AUTO: u32 = 0xFF;

/// Resolve effective display rotation: `FB_ROTATE_AUTO` selects `FB_ROTATE_CW90` for portrait
/// panels (`phys_w < phys_h`, such as the GPD MicroPC `720x1280` DSI panel) and `0` otherwise.
#[inline]
pub const fn resolve_fb_rotation(cfg_rot: u32, phys_w: u32, phys_h: u32) -> u32 {
    match cfg_rot {
        FB_ROTATE_0 | FB_ROTATE_CW90 | FB_ROTATE_180 | FB_ROTATE_CW270 => cfg_rot,
        _ => {
            if phys_w > 0 && phys_h > 0 && phys_w < phys_h {
                FB_ROTATE_CW90
            } else {
                FB_ROTATE_0
            }
        }
    }
}

pub const BOOT_FLAG_GDB_WAIT: u32 = 1 << 0;
pub const BOOT_FLAG_TEST_HANG: u32 = 1 << 1;
pub const BOOT_FLAG_TEST_PANIC: u32 = 1 << 2;
pub const BOOT_FLAG_PANIC_REBOOT: u32 = 1 << 3;
pub const BOOT_FLAG_TEST_RESILIENCE: u32 = 1 << 4;
pub const BOOT_FLAG_CONSOLE_LOG: u32 = 1 << 5;
/// Suppress even the public boot milestones. The in-memory log remains available.
pub const BOOT_FLAG_QUIET: u32 = 1 << 6;
/// A RAM USB slot must contain an external initrd with its own root.
pub const BOOT_FLAG_RAM_ROOT: u32 = 1 << 7;
/// Enable the optional Intel Wireless-AC 8265 probe for this boot.
pub const BOOT_FLAG_IWL8265_PROBE: u32 = 1 << 8;
/// Enable a station NIC only on an explicitly selected 8265 boot.
pub const BOOT_FLAG_IWL8265_STATION: u32 = 1 << 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Iwl8265Mode {
    Off,
    Probe,
    Station,
}

impl Iwl8265Mode {
    /// A second selector (even the other mode) disables the device for this boot.
    pub fn select(current: &mut Option<Self>, requested: Self, value: &[u8]) {
        *current = Some(if current.is_none() && value == b"true" {
            requested
        } else {
            Self::Off
        });
    }

    pub const fn flag(self) -> u32 {
        match self {
            Self::Off => 0,
            Self::Probe => BOOT_FLAG_IWL8265_PROBE,
            Self::Station => BOOT_FLAG_IWL8265_STATION,
        }
    }

    pub const fn from_flags(flags: u32) -> Self {
        match flags & (BOOT_FLAG_IWL8265_PROBE | BOOT_FLAG_IWL8265_STATION) {
            BOOT_FLAG_IWL8265_PROBE => Self::Probe,
            BOOT_FLAG_IWL8265_STATION => Self::Station,
            _ => Self::Off,
        }
    }
}

/// Ordinary diagnostic messages remain private unless explicitly mirrored.
pub const fn echo_log(flags: u32, milestone: bool) -> bool {
    flags & (BOOT_FLAG_CONSOLE_LOG | BOOT_FLAG_GDB_WAIT | BOOT_FLAG_TEST_RESILIENCE) != 0
        || (milestone && flags & BOOT_FLAG_QUIET == 0)
}

/// Treat firmware and CPUID labels as data, never as console control sequences.
pub fn display_label(bytes: &[u8]) -> &str {
    let name = bytes.split(|&b| b == 0).next().unwrap_or_default();
    if name.iter().all(|&c| c == b' ' || c.is_ascii_graphic()) {
        core::str::from_utf8(name).unwrap_or_default().trim()
    } else {
        ""
    }
}

pub const MAX_BOOT_MEM_REGIONS: usize = 256;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemRegionKind {
    Usable = 1,
    Reserved = 2,
    AcpiReclaim = 3,
    AcpiNvs = 4,
    Mmio = 5,
    KernelImage = 6,
    Initrd = 7,
    BootData = 8,
    PageTables = 9,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MemRegion {
    pub phys_start: u64,
    pub page_count: u64,
    pub kind: u32,
    pub _pad: u32,
}

impl MemRegion {
    pub const ZERO: Self = Self {
        phys_start: 0,
        page_count: 0,
        kind: 0,
        _pad: 0,
    };
}

/// Physical and virtual metadata passed in `rdi` (x86_64) or `x0` (aarch64)
/// as an HHDM virtual pointer when jumping to upper-half `kernel_start`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BootInfo {
    pub magic: u64,
    pub version: u32,
    pub arch: u32,

    pub layout: crate::layout::KernelLayout,
    pub rsdp_phys: u64,
    pub dtb_phys: u64,

    pub kernel_phys_base: u64,
    pub kernel_size: u64,

    pub initrd_phys: u64,
    pub initrd_size: u64,

    pub page_bitmap_phys: u64,
    pub page_bitmap_alloc_phys: u64,
    pub page_bitmap_reserved_phys: u64,
    pub page_bitmap_max_mem: u64,

    pub root_pt_phys: u64,

    pub serial_kind: u32,
    pub serial_irq: u32,
    pub serial_base: u64,

    pub cpu_features_lo: u64,
    pub cpu_features_hi: u64,

    pub total_ram_bytes: u64,
    pub usable_ram_bytes: u64,

    pub boot_unix_secs: u64,
    pub boot_unix_nsec: u32,
    pub boot_time_source: u32,

    pub mem_region_count: u32,
    pub boot_flags: u32,
    pub watchdog_sec: u32,
    pub auto_reboot_sec: u32,
    /// Optional UDP netconsole destination IPv4 (big-endian; `0` = disabled).
    pub netconsole_ip: u32,
    /// Optional UDP netconsole destination port (host byte order; default `6666`).
    pub netconsole_port: u16,
    /// UEFI crash-store generation. Zero disables the firmware fallback.
    pub boot_generation: u16,
    /// Physical address of the 16 KiB UEFI-reserved `CrashStore` buffer for the current boot.
    pub crash_store_phys: u64,
    /// Physical address of a recovered 16 KiB `CrashRecord` from the previous crashed boot (0 if none).
    pub prev_crash_phys: u64,
    /// Optional UEFI GOP linear framebuffer physical address (`0` if headless/absent).
    pub fb_phys: u64,
    pub fb_width: u32,
    pub fb_height: u32,
    pub fb_stride: u32,
    pub fb_pixel_format: u32,
    /// Display rotation (`FB_ROTATE_0`, `FB_ROTATE_CW90`, `FB_ROTATE_180`, `FB_ROTATE_CW270`).
    pub fb_rotation: u32,
    pub loader_log: LoaderLog,
    /// Physical address of the UEFI `EFI_RUNTIME_SERVICES` table (`0` if unavailable).
    pub efi_rt_services_phys: u64,
    /// Physical address of a 4-level page table mapping 0..4 GiB 1:1 for UEFI runtime calls (`0` if unavailable).
    pub efi_rt_pt_phys: u64,
    /// Physical address of an 8 KiB <4 GiB scratch buffer for 1:1 UEFI `SetVariable` arguments.
    pub efi_scratch_phys: u64,
    /// Optional hard cap on online CPUs from boot `.ini` (`0` = unlimited).
    pub max_cpus: u32,
    /// Optional cap on usable RAM in MiB from boot `.ini` (`0` = unlimited).
    pub max_mem_mib: u32,
    /// GPT partition GUID in on-disk byte order. Zero selects legacy CorgOS media.
    pub root_part_guid: [u8; 16],
    /// Loader-to-kernel only. Scrubbed before any boot info is published.
    pub boot_seed: [u8; 32],
    /// Bounded, printable SMBIOS Type 1 display name. No serial or UUID.
    pub system_name: [u8; 96],
    pub mem_regions: [MemRegion; MAX_BOOT_MEM_REGIONS],
}

impl BootInfo {
    pub fn validate(&self) -> bool {
        self.magic == BOOT_INFO_MAGIC
            && self.version == BOOT_INFO_VERSION
            && (self.arch == ARCH_X86_64_V3
                || self.arch == ARCH_X86_64_V2
                || self.arch == ARCH_AARCH64_V8_4)
            && self.layout.valid()
            && (1..=crate::layout::MAX_IMAGE_SIZE).contains(&self.kernel_size)
            && self.kernel_size.is_multiple_of(crate::vm::PAGE_SIZE as u64)
            && self.kernel_phys_base != 0
            && self.kernel_phys_base.is_multiple_of(crate::vm::PAGE_SIZE as u64)
            && self.kernel_phys_base.checked_add(self.kernel_size).is_some_and(|end| end <= crate::vm::MAX_PHYS_MEMORY)
            && (self.mem_region_count as usize) <= MAX_BOOT_MEM_REGIONS
    }
}

/// Parse an IPv4 endpoint `"a.b.c.d"` or `"a.b.c.d:port"` into `(ipv4_be, port)`.
pub fn parse_ipv4_port(spec: &str, default_port: u16) -> Option<(u32, u16)> {
    let s = spec.trim().trim_matches('"');
    if s.is_empty() {
        return None;
    }
    let (ip_str, port) = match s.split_once(':') {
        Some((ip, p)) => {
            let port = p.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
            (ip, port)
        }
        None => (s, default_port),
    };
    let mut octets = [0u8; 4];
    let mut parts = ip_str.split('.');
    for slot in &mut octets {
        let tok = parts.next()?;
        *slot = tok.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    let ip_be = u32::from_be_bytes(octets);
    if ip_be == 0 {
        return None;
    }
    Some((ip_be, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn station_and_probe_are_separate_explicit_boot_modes() {
        use Iwl8265Mode::*;
        assert_eq!(Iwl8265Mode::from_flags(BOOT_FLAG_RAM_ROOT), Off);
        assert_eq!(Iwl8265Mode::from_flags(Probe.flag() | Station.flag()), Off);
        for mode in [Probe, Station] {
            for value in [b"".as_slice(), b"True", b"false", b"1", b"true "] {
                let mut current = None;
                Iwl8265Mode::select(&mut current, mode, value);
                assert_eq!(current, Some(Off));
                Iwl8265Mode::select(&mut current, Station, b"true");
                assert_eq!(current, Some(Off));
            }
            for next in [Probe, Station] {
                let mut current = None;
                Iwl8265Mode::select(&mut current, mode, b"true");
                assert_eq!(current, Some(mode));
                assert_eq!(Iwl8265Mode::from_flags(mode.flag() | BOOT_FLAG_RAM_ROOT), mode);
                Iwl8265Mode::select(&mut current, next, b"true");
                assert_eq!(current, Some(Off));
            }
        }
    }

    #[test]
    fn loader_log_is_optional_bounded_and_plain_text() {
        assert_eq!(LoaderLog::default().byte_len(), 0);
        assert_eq!(LoaderLog(512).byte_len(), 0);
        assert_eq!(LoaderLog(LoaderLog::TAG | 0xffff).byte_len(), 0);
        assert_eq!(LoaderLog::new(LOADER_LOG_CAP + 1).byte_len(), 0);
        assert_eq!(LoaderLog::new(LOADER_LOG_CAP).byte_len(), LOADER_LOG_CAP);
        assert!(LoaderLog::valid_text(b"[WARN] loader\n[INFO] handoff\n"));
        for bad in [&b""[..], b"line", b"\x1b[2J\n", b"\r\n", b"\xff\n", b"\x7f\n"] {
            assert!(!LoaderLog::valid_text(bad));
        }
    }

    #[test]
    fn console_safe_labels() {
        assert_eq!(display_label(b"   Core i7   \0private"), "Core i7");
        for unsafe_text in [&b"name\nextra"[..], b"\x1b[2J", b"\xff", b"\x7f", b""] {
            assert_eq!(display_label(unsafe_text), "");
        }
    }

    #[test]
    fn boot_milestones_are_distinct_from_diagnostics() {
        assert!(echo_log(0, true));
        assert!(!echo_log(0, false));
        for milestone in [true, false] {
            assert!(!echo_log(BOOT_FLAG_QUIET, milestone));
            assert!(echo_log(BOOT_FLAG_CONSOLE_LOG, milestone));
            assert!(echo_log(BOOT_FLAG_TEST_RESILIENCE, milestone));
            assert!(echo_log(BOOT_FLAG_GDB_WAIT, milestone));
        }
    }

    #[test]
    fn test_parse_ipv4_port() {
        assert_eq!(
            parse_ipv4_port("192.168.1.10:6666", 6666),
            Some((u32::from_be_bytes([192, 168, 1, 10]), 6666))
        );
        assert_eq!(
            parse_ipv4_port("\"10.0.2.2\"", 6666),
            Some((u32::from_be_bytes([10, 0, 2, 2]), 6666))
        );
        assert_eq!(parse_ipv4_port("0.0.0.0:6666", 6666), None);
        assert_eq!(parse_ipv4_port("192.168.1.1:0", 6666), None);
        assert_eq!(parse_ipv4_port("192.168.1", 6666), None);
        assert_eq!(parse_ipv4_port("192.168.1.1.2:6666", 6666), None);
    }
}
