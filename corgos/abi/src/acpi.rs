//! `no_std` ACPI 2.0 table parser for RSDP, XSDT/RSDT, MADT, MCFG, FADT, `GTDT`, `SPCR`, and `WDAT`.
//!
//! Uses a caller-supplied physical-to-virtual translation function so the same
//! parser works under UEFI identity mapping and upper-half HHDM. Output lists
//! use fixed-size arrays (`MAX_ACPI_*`); entries beyond those limits are ignored.

pub mod thinkpad;

pub const MAX_ACPI_CPUS: usize = 64;
pub const MAX_ACPI_IOAPICS: usize = 8;
pub const MAX_ACPI_ISOS: usize = 24;
pub const MAX_ACPI_ECAMS: usize = 8;
pub const MAX_WDAT_ENTRIES: usize = 16;
pub const MAX_ACPI_TABLES: usize = 64;

pub const ACPI_OP_LIST: u64 = 0;
pub const ACPI_OP_READ: u64 = 1;

/// Fixed-size ACPI table metadata entry returned by `SYS_ACPI_TABLE(ACPI_OP_LIST)`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcpiTableSummary {
    pub phys_addr: u64,
    pub length: u32,
    pub revision: u8,
    pub checksum: u8,
    pub checksum_ok: u8,
    pub instance: u8,
    pub signature: [u8; 4],
    pub oem_rev: u32,
    pub oem_id: [u8; 6],
    pub _pad0: [u8; 2],
    pub oem_table_id: [u8; 8],
    pub creator_id: [u8; 4],
    pub creator_rev: u32,
    pub _reserved: [u64; 2],
}

/// Detailed FADT (`FACP`) fields for inspection utilities.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcpiFadtDetail {
    pub revision: u8,
    pub preferred_pm_profile: u8,
    pub sci_int: u16,
    pub smi_cmd: u32,
    pub acpi_enable: u8,
    pub acpi_disable: u8,
    pub pm1a_evt_blk: u32,
    pub pm1a_cnt_blk: u32,
    pub pm_tmr_blk: u32,
    pub gpe0_blk: u32,
    pub gpe0_blk_len: u8,
    pub flags: u32,
    pub facs_phys: u64,
    pub dsdt_phys: u64,
    pub reset_space: u8,
    pub reset_addr: u64,
    pub reset_val: u8,
    pub iapc_boot_arch: u16,
    pub arm_boot_arch: u16,
}

/// Parsed HPET ACPI table summary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcpiHpetInfo {
    pub event_timer_block_id: u32,
    pub base_space: u8,
    pub base_addr: u64,
    pub hpet_number: u8,
    pub min_clock_tick: u16,
    pub page_protection: u8,
}

/// Parsed ECDT (Embedded Controller Boot Resources Table) summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcpiEcdtInfo {
    pub ec_control_space: u8,
    pub ec_control_addr: u64,
    pub ec_data_space: u8,
    pub ec_data_addr: u64,
    pub uid: u32,
    pub gpe_bit: u8,
    pub ec_id_len: usize,
    pub ec_id: [u8; 64],
}

impl Default for AcpiEcdtInfo {
    fn default() -> Self {
        Self {
            ec_control_space: 0,
            ec_control_addr: 0,
            ec_data_space: 0,
            ec_data_addr: 0,
            uid: 0,
            gpe_bit: 0,
            ec_id_len: 0,
            ec_id: [0u8; 64],
        }
    }
}

impl AcpiEcdtInfo {
    pub fn ec_id_str(&self) -> &str {
        core::str::from_utf8(&self.ec_id[..self.ec_id_len.min(self.ec_id.len())]).unwrap_or("")
    }
}

/// Parsed BGRT (Boot Graphics Resource Table) summary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcpiBgrtInfo {
    pub version: u16,
    pub status: u8,
    pub image_type: u8,
    pub image_phys: u64,
    pub offset_x: u32,
    pub offset_y: u32,
}

/// Discovered ACPI Embedded Controller (`PNP0C09`) I/O ports and selected `EmbeddedControl` fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcpiEcDiscovery {
    pub data_port: u16,
    pub cmd_port: u16,
    pub kbcd_offset: Option<u8>,
    pub ecwr_offset: Option<u8>,
}

/// Discovered ACPI Embedded Controller battery register layout kind.
pub const BATTERY_KIND_NONE: u8 = 0;
/// GPD MicroPC / standard `ECF2` EC fields (`ECWR`, `B1FC`, `B1ST`, `B1RC`, `B1VT`, `BPCN`).
pub const BATTERY_KIND_GPD_ECF2: u8 = 1;
/// Dell `ECDV` EC layout (`ECOR` + `ECG5`/`ECG6`/`ECG9`, select `BAT0` via reg `0x03 = 1`).
pub const BATTERY_KIND_DELL_ECDV: u8 = 2;
/// ThinkPad X1 Carbon Gen 6, N23 EC with banked BAT0 telemetry.
pub const BATTERY_KIND_THINKPAD_N23: u8 = 3;

/// Compact ACPI battery EC discovery descriptor shared between `init` and `vfsd`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcpiBatteryDiscovery {
    pub kind: u8,
    pub ecwr_off: u8,
    pub b1st_off: u8,
    pub b1fc_off: u8,
    pub b1rc_off: u8,
    pub b1vt_off: u8,
    pub bpcn_off: u8,
    pub _pad: u8,
    pub data_port: u16,
    pub cmd_port: u16,
}

pub const ACPI_GAS_SYSTEM_MEM: u8 = 0;
pub const ACPI_GAS_SYSTEM_IO: u8 = 1;

pub const WDAT_ACTION_RESET: u8 = 0x01;
pub const WDAT_ACTION_SET_COUNTDOWN: u8 = 0x06;
pub const WDAT_ACTION_SET_RUNNING: u8 = 0x09;
pub const WDAT_ACTION_SET_STOPPED: u8 = 0x0B;
pub const WDAT_ACTION_QUERY_STATUS: u8 = 0x20;
pub const WDAT_ACTION_SET_STATUS: u8 = 0x21;

pub const WDAT_INST_READ_VALUE: u8 = 0x00;
pub const WDAT_INST_WRITE_VALUE: u8 = 0x02;
pub const WDAT_INST_WRITE_COUNTDOWN: u8 = 0x03;
pub const WDAT_INST_PRESERVE_REG: u8 = 0x80;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcpiWdatEntry {
    pub action: u8,
    pub instruction: u8,
    pub gas_space: u8,
    pub bit_width: u8,
    pub bit_offset: u8,
    pub access_size: u8,
    pub addr: u64,
    pub value: u32,
    pub mask: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct AcpiWdatInfo {
    pub present: bool,
    pub timer_period_ms: u32,
    pub min_count: u32,
    pub max_count: u32,
    pub flags: u8,
    pub entry_count: usize,
    pub entries: [AcpiWdatEntry; MAX_WDAT_ENTRIES],
}

impl Default for AcpiWdatInfo {
    fn default() -> Self {
        Self {
            present: false,
            timer_period_ms: 0,
            min_count: 0,
            max_count: 0,
            flags: 0,
            entry_count: 0,
            entries: [AcpiWdatEntry::default(); MAX_WDAT_ENTRIES],
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AcpiCpu {
    pub acpi_id: u32,
    pub hw_id: u64, // LAPIC ID (x86_64) or `MPIDR` affinity (aarch64)
    pub gicr_base: u64,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AcpiIoApic {
    pub id: u8,
    pub mmio_base: u32,
    pub gsi_base: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AcpiIrqOverride {
    pub irq_source: u8,
    pub gsi: u32,
    pub flags: u16,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AcpiPcieEcam {
    pub base_phys: u64,
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct AcpiPlatformInfo {
    pub lapic_base: u64,
    pub gicd_base: u64,
    pub gicr_base: u64,
    pub gicr_len: u64,
    pub gicc_base: u64,
    pub gic_version: u8,
    pub psci_compliant: bool,
    pub psci_use_hvc: bool,
    pub pm_timer_port: u32,
    pub pm1a_evt_blk: u32,
    pub fadt_reset_space: u8,
    pub fadt_reset_val: u8,
    pub fadt_reset_addr: u64,
    pub wdat: AcpiWdatInfo,
    pub gtdt_el1_phys_gsiv: u32,
    pub gtdt_el1_virt_gsiv: u32,
    pub spcr_base: u64,
    pub spcr_irq: u32,
    pub spcr_interface_type: u8,
    pub cpu_count: usize,
    pub cpus: [AcpiCpu; MAX_ACPI_CPUS],
    pub ioapic_count: usize,
    pub ioapics: [AcpiIoApic; MAX_ACPI_IOAPICS],
    pub iso_count: usize,
    pub isos: [AcpiIrqOverride; MAX_ACPI_ISOS],
    pub ecam_count: usize,
    pub ecams: [AcpiPcieEcam; MAX_ACPI_ECAMS],
}

impl Default for AcpiPlatformInfo {
    fn default() -> Self {
        Self {
            lapic_base: 0xFEE0_0000,
            gicd_base: 0,
            gicr_base: 0,
            gicr_len: 0,
            gicc_base: 0,
            gic_version: 0,
            psci_compliant: false,
            psci_use_hvc: false,
            pm_timer_port: 0,
            pm1a_evt_blk: 0,
            fadt_reset_space: 0,
            fadt_reset_val: 0,
            fadt_reset_addr: 0,
            wdat: AcpiWdatInfo::default(),
            gtdt_el1_phys_gsiv: 30,
            gtdt_el1_virt_gsiv: 27,
            spcr_base: 0,
            spcr_irq: 0,
            spcr_interface_type: 0,
            cpu_count: 0,
            cpus: [AcpiCpu::default(); MAX_ACPI_CPUS],
            ioapic_count: 0,
            ioapics: [AcpiIoApic::default(); MAX_ACPI_IOAPICS],
            iso_count: 0,
            isos: [AcpiIrqOverride::default(); MAX_ACPI_ISOS],
            ecam_count: 0,
            ecams: [AcpiPcieEcam::default(); MAX_ACPI_ECAMS],
        }
    }
}

#[repr(C, packed)]
struct RsdpV2 {
    signature: [u8; 8],
    checksum: u8,
    oem_id: [u8; 6],
    revision: u8,
    rsdt_addr: u32,
    length: u32,
    xsdt_addr: u64,
    ext_checksum: u8,
    _reserved: [u8; 3],
}

#[repr(C, packed)]
struct SdtHeader {
    signature: [u8; 4],
    length: u32,
    revision: u8,
    checksum: u8,
    oem_id: [u8; 6],
    oem_table_id: [u8; 8],
    oem_rev: u32,
    creator_id: u32,
    creator_rev: u32,
}

fn checksum_ok(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) == 0
}

/// Construct a byte slice from a physical address via `phys_to_ptr`.
///
/// # Safety
/// `phys_to_ptr(phys)` must return a valid, readable pointer to at least `len` initialized bytes
/// that remain valid and immutable for lifetime `'a`.
unsafe fn slice_from_phys<'a, F: Fn(u64) -> *const u8>(
    phys: u64,
    len: usize,
    phys_to_ptr: &F,
) -> &'a [u8] {
    // SAFETY: Caller guarantees `phys_to_ptr(phys)` is valid for `len` readable bytes for `'a`.
    unsafe { core::slice::from_raw_parts(phys_to_ptr(phys), len) }
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// Validate an ACPI 2.0 RSDP at `rsdp_phys` and return its XSDT physical address.
///
/// # Safety
/// `phys_to_ptr` must return a valid readable pointer for the RSDP and ACPI tables.
pub unsafe fn validate_rsdp<F: Fn(u64) -> *const u8>(rsdp_phys: u64, phys_to_ptr: &F) -> Option<u64> {
    if rsdp_phys == 0 {
        return None;
    }
    // SAFETY: Caller guarantees `phys_to_ptr` maps the RSDP header for reading.
    let raw = unsafe { slice_from_phys(rsdp_phys, core::mem::size_of::<RsdpV2>(), phys_to_ptr) };
    if &raw[0..8] != b"RSD PTR " {
        return None;
    }
    if !checksum_ok(&raw[0..20]) {
        return None;
    }
    let revision = raw[15];
    if revision >= 2 {
        let len = read_u32_le(raw, 20) as usize;
        if !(36..=256).contains(&len) {
            return None;
        }
        // SAFETY: `len` is validated within `[36, 256]` and caller guarantees ACPI memory is readable.
        let ext = unsafe { slice_from_phys(rsdp_phys, len, phys_to_ptr) };
        if !checksum_ok(ext) {
            return None;
        }
        Some(read_u64_le(raw, 24))
    } else {
        Some(read_u32_le(raw, 16) as u64)
    }
}

fn parse_madt(table: &[u8], out: &mut AcpiPlatformInfo) {
    if table.len() < 44 {
        return;
    }
    let lapic = read_u32_le(table, 36);
    if lapic != 0 {
        out.lapic_base = lapic as u64;
    }
    let mut off = 44;
    while off + 2 <= table.len() {
        let entry_type = table[off];
        let entry_len = table[off + 1] as usize;
        if entry_len < 2 || off + entry_len > table.len() {
            break;
        }
        let e = &table[off..off + entry_len];
        match entry_type {
            0 if entry_len >= 8 => {
                // Processor Local APIC
                let flags = read_u32_le(e, 4);
                let enabled = (flags & 0x3) != 0;
                if enabled && out.cpu_count < MAX_ACPI_CPUS {
                    out.cpus[out.cpu_count] = AcpiCpu {
                        acpi_id: e[2] as u32,
                        hw_id: e[3] as u64,
                        gicr_base: 0,
                        enabled: true,
                    };
                    out.cpu_count += 1;
                }
            }
            1 if entry_len >= 12 => {
                // I/O APIC
                if out.ioapic_count < MAX_ACPI_IOAPICS {
                    out.ioapics[out.ioapic_count] = AcpiIoApic {
                        id: e[2],
                        mmio_base: read_u32_le(e, 4),
                        gsi_base: read_u32_le(e, 8),
                    };
                    out.ioapic_count += 1;
                }
            }
            2 if entry_len >= 10 => {
                // Interrupt Source Override
                if out.iso_count < MAX_ACPI_ISOS {
                    out.isos[out.iso_count] = AcpiIrqOverride {
                        irq_source: e[3],
                        gsi: read_u32_le(e, 4),
                        flags: read_u16_le(e, 8),
                    };
                    out.iso_count += 1;
                }
            }
            5 if entry_len >= 12 => {
                // Local APIC Address Override
                out.lapic_base = read_u64_le(e, 4);
            }
            9 if entry_len >= 16 => {
                // Processor Local x2APIC
                let flags = read_u32_le(e, 8);
                let enabled = (flags & 0x3) != 0;
                if enabled && out.cpu_count < MAX_ACPI_CPUS {
                    out.cpus[out.cpu_count] = AcpiCpu {
                        acpi_id: read_u32_le(e, 12),
                        hw_id: read_u32_le(e, 4) as u64,
                        gicr_base: 0,
                        enabled: true,
                    };
                    out.cpu_count += 1;
                }
            }
            11 if entry_len >= 76 => {
                // GICC (ARM64)
                let flags = read_u32_le(e, 12);
                let enabled = (flags & 0x1) != 0;
                let gicc_base = read_u64_le(e, 32);
                if gicc_base != 0 && out.gicc_base == 0 {
                    out.gicc_base = gicc_base;
                }
                let gicr_base = if entry_len >= 68 { read_u64_le(e, 60) } else { 0 };
                let mpidr = read_u64_le(e, 68);
                if enabled && out.cpu_count < MAX_ACPI_CPUS {
                    out.cpus[out.cpu_count] = AcpiCpu {
                        acpi_id: read_u32_le(e, 8),
                        hw_id: mpidr,
                        gicr_base,
                        enabled: true,
                    };
                    out.cpu_count += 1;
                }
            }
            12 if entry_len >= 24 => {
                // GICD
                out.gicd_base = read_u64_le(e, 8);
                out.gic_version = e[20];
            }
            14 if entry_len >= 16 => {
                // GICR (GICv3 Redistributor discovery range)
                out.gicr_base = read_u64_le(e, 4);
                out.gicr_len = read_u32_le(e, 12) as u64;
            }
            _ => {}
        }
        off += entry_len;
    }
}

fn parse_mcfg(table: &[u8], out: &mut AcpiPlatformInfo) {
    let mut off = 44;
    while off + 16 <= table.len() && out.ecam_count < MAX_ACPI_ECAMS {
        out.ecams[out.ecam_count] = AcpiPcieEcam {
            base_phys: read_u64_le(table, off),
            segment: read_u16_le(table, off + 8),
            start_bus: table[off + 10],
            end_bus: table[off + 11],
        };
        out.ecam_count += 1;
        off += 16;
    }
}

fn parse_fadt(table: &[u8], out: &mut AcpiPlatformInfo) {
    if table.len() >= 60 {
        out.pm1a_evt_blk = read_u32_le(table, 56);
    }
    if table.len() >= 80 {
        out.pm_timer_port = read_u32_le(table, 76);
    }
    if table.len() >= 129 {
        let flags = read_u32_le(table, 112);
        // FADT flag bit 10 (`RESET_REG_SUP`) indicates a valid reset register at offset 116..129.
        if (flags & (1 << 10)) != 0 {
            out.fadt_reset_space = table[116];
            out.fadt_reset_addr = read_u64_le(table, 120);
            out.fadt_reset_val = table[128];
        }
    }
    if table.len() >= 131 {
        let arm_boot_flags = read_u16_le(table, 129);
        out.psci_compliant = (arm_boot_flags & 1) != 0;
        out.psci_use_hvc = (arm_boot_flags & 2) != 0;
    }
}

/// Parse an ACPI `WDAT` (Watchdog Action Table) byte slice into `AcpiWdatInfo`.
pub fn parse_wdat_table(table: &[u8]) -> Option<AcpiWdatInfo> {
    if table.len() < 68 || &table[0..4] != b"WDAT" || !checksum_ok(table) {
        return None;
    }
    let wdat_hdr_len = read_u32_le(table, 36) as usize;
    // In ACPI WDAT, `WatchdogHeaderLength` (typically 32) spans bytes `36..36+wdat_hdr_len`
    // and includes the 4-byte `NumberWatchdogInstructionEntries` field at its end (`+wdat_hdr_len-4`).
    if wdat_hdr_len < 32 || 36 + wdat_hdr_len > table.len() {
        return None;
    }
    let timer_period_ms = read_u32_le(table, 48);
    let max_count = read_u32_le(table, 52);
    let min_count = read_u32_le(table, 56);
    let flags = table[60];
    let count_off = 36 + wdat_hdr_len - 4;
    let total_entries = read_u32_le(table, count_off) as usize;
    let mut off = 36 + wdat_hdr_len;
    let mut info = AcpiWdatInfo {
        present: true,
        timer_period_ms,
        min_count,
        max_count,
        flags,
        entry_count: 0,
        entries: [AcpiWdatEntry::default(); MAX_WDAT_ENTRIES],
    };
    for _ in 0..total_entries {
        if off + 24 > table.len() || info.entry_count >= MAX_WDAT_ENTRIES {
            break;
        }
        info.entries[info.entry_count] = AcpiWdatEntry {
            action: table[off],
            instruction: table[off + 1],
            gas_space: table[off + 4],
            bit_width: table[off + 5],
            bit_offset: table[off + 6],
            access_size: table[off + 7],
            addr: read_u64_le(table, off + 8),
            value: read_u32_le(table, off + 16),
            mask: read_u32_le(table, off + 20),
        };
        info.entry_count += 1;
        off += 24;
    }
    Some(info)
}

fn parse_gtdt(table: &[u8], out: &mut AcpiPlatformInfo) {
    if table.len() >= 72 {
        out.gtdt_el1_phys_gsiv = read_u32_le(table, 56);
        out.gtdt_el1_virt_gsiv = read_u32_le(table, 64);
    }
}

fn parse_spcr(table: &[u8], out: &mut AcpiPlatformInfo) {
    if table.len() >= 64 {
        out.spcr_interface_type = table[36];
        out.spcr_base = read_u64_le(table, 44);
        out.spcr_irq = read_u32_le(table, 54);
    }
}

pub fn parse_madt_slice(table: &[u8]) -> AcpiPlatformInfo {
    let mut info = AcpiPlatformInfo::default();
    parse_madt(table, &mut info);
    info
}

pub fn parse_mcfg_slice(table: &[u8]) -> AcpiPlatformInfo {
    let mut info = AcpiPlatformInfo::default();
    parse_mcfg(table, &mut info);
    info
}

pub fn parse_fadt_detail(table: &[u8]) -> Option<AcpiFadtDetail> {
    if table.len() < 116 || &table[0..4] != b"FACP" {
        return None;
    }
    let facs32 = read_u32_le(table, 36) as u64;
    let dsdt32 = read_u32_le(table, 40) as u64;
    let facs_phys = if table.len() >= 140 {
        let x = read_u64_le(table, 132);
        if x != 0 { x } else { facs32 }
    } else {
        facs32
    };
    let dsdt_phys = if table.len() >= 148 {
        let x = read_u64_le(table, 140);
        if x != 0 { x } else { dsdt32 }
    } else {
        dsdt32
    };
    let flags = read_u32_le(table, 112);
    let (reset_space, reset_addr, reset_val) = if table.len() >= 129 && (flags & (1 << 10)) != 0 {
        (table[116], read_u64_le(table, 120), table[128])
    } else {
        (0, 0, 0)
    };
    Some(AcpiFadtDetail {
        revision: table[8],
        preferred_pm_profile: table[45],
        sci_int: read_u16_le(table, 46),
        smi_cmd: read_u32_le(table, 48),
        acpi_enable: table[52],
        acpi_disable: table[53],
        pm1a_evt_blk: read_u32_le(table, 56),
        pm1a_cnt_blk: read_u32_le(table, 64),
        pm_tmr_blk: read_u32_le(table, 76),
        gpe0_blk: read_u32_le(table, 80),
        gpe0_blk_len: table[92],
        flags,
        facs_phys,
        dsdt_phys,
        reset_space,
        reset_addr,
        reset_val,
        iapc_boot_arch: read_u16_le(table, 109),
        arm_boot_arch: if table.len() >= 131 { read_u16_le(table, 129) } else { 0 },
    })
}

pub fn parse_hpet_table(table: &[u8]) -> Option<AcpiHpetInfo> {
    if table.len() < 56 || &table[0..4] != b"HPET" {
        return None;
    }
    Some(AcpiHpetInfo {
        event_timer_block_id: read_u32_le(table, 36),
        base_space: table[40],
        base_addr: read_u64_le(table, 44),
        hpet_number: table[52],
        min_clock_tick: read_u16_le(table, 53),
        page_protection: table[55],
    })
}

pub fn parse_ecdt_table(table: &[u8]) -> Option<AcpiEcdtInfo> {
    if table.len() < 66 || &table[0..4] != b"ECDT" {
        return None;
    }
    let mut info = AcpiEcdtInfo {
        ec_control_space: table[36],
        ec_control_addr: read_u64_le(table, 40),
        ec_data_space: table[48],
        ec_data_addr: read_u64_le(table, 52),
        uid: read_u32_le(table, 60),
        gpe_bit: table[64],
        ec_id_len: 0,
        ec_id: [0u8; 64],
    };
    let name_bytes = &table[65..];
    let nul = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_bytes.len());
    let copy_len = nul.min(info.ec_id.len());
    info.ec_id[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
    info.ec_id_len = copy_len;
    Some(info)
}

pub fn parse_bgrt_table(table: &[u8]) -> Option<AcpiBgrtInfo> {
    if table.len() < 56 || &table[0..4] != b"BGRT" {
        return None;
    }
    Some(AcpiBgrtInfo {
        version: read_u16_le(table, 36),
        status: table[38],
        image_type: table[39],
        image_phys: read_u64_le(table, 40),
        offset_x: read_u32_le(table, 48),
        offset_y: read_u32_le(table, 52),
    })
}

/// Decode an ACPI AML `PkgLength` starting at `aml[pos]`, returning `(length_value, bytes_consumed)`.
pub fn parse_aml_pkg_len(aml: &[u8], pos: usize) -> Option<(usize, usize)> {
    let lead = *aml.get(pos)?;
    let follow = (lead >> 6) as usize;
    if follow == 0 {
        return Some(((lead & 0x3F) as usize, 1));
    }
    if pos + 1 + follow > aml.len() {
        return None;
    }
    let mut val = (lead & 0x0F) as usize;
    for k in 0..follow {
        val |= (aml[pos + 1 + k] as usize) << (4 + k * 8);
    }
    Some((val, 1 + follow))
}

fn is_aml_lead_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b == b'_'
}

fn is_aml_name_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
}

fn is_aml_nameseg(s: &[u8]) -> bool {
    s.len() >= 4
        && is_aml_lead_char(s[0])
        && is_aml_name_char(s[1])
        && is_aml_name_char(s[2])
        && is_aml_name_char(s[3])
}

/// Scan a DSDT/SSDT table for an ACPI Embedded Controller (`PNP0C09`), extract its
/// `_CRS` I/O port pair `(data_port, cmd_port)`, and locate `KBCD` / `ECWR` byte offsets
/// within any `EmbeddedControl` (`0x03`) `OperationRegion` + `Field`.
pub fn discover_dsdt_ec(dsdt: &[u8]) -> Option<AcpiEcDiscovery> {
    if dsdt.len() <= 36 {
        return None;
    }
    let aml = &dsdt[36..];
    // Locate EISA ID `PNP0C09` (`0x090CD041` -> LE `[0x41, 0xD0, 0x0C, 0x09]`) or string `"PNP0C09"`.
    const PNP0C09_EISA: [u8; 4] = [0x41, 0xD0, 0x0C, 0x09];
    let pnp_pos = aml
        .windows(4)
        .position(|w| w == PNP0C09_EISA)
        .or_else(|| aml.windows(7).position(|w| w == b"PNP0C09"))?;

    // Extract EC I/O port pair from `_CRS` following `PNP0C09`:
    // 1. Static Small I/O Port Descriptors (`0x47`), or
    // 2. Dynamic `Method (_CRS)` assignments (`Store(WordPrefix 0x0B <u16>, Local0)` before `DMIN`/`CMIN`,
    //    as used by Dell `ECDV` on XPS 13 9370 for ports `0x0930` / `0x0934`).
    let mut data_port = 0x62u16;
    let mut cmd_port = 0x66u16;
    let search_end = (pnp_pos + 4096).min(aml.len());
    if let Some(rel_crs) = aml[pnp_pos..search_end].windows(4).position(|w| w == b"_CRS") {
        let crs_start = pnp_pos + rel_crs + 4;
        let crs_end = (crs_start + 192).min(aml.len());
        let mut ports = [0u16; 2];
        let mut found = 0usize;
        let mut j = crs_start;
        while j + 8 <= crs_end && found < 2 {
            if aml[j] == 0x47 && (aml[j + 1] == 0x00 || aml[j + 1] == 0x01) {
                let min_p = u16::from_le_bytes([aml[j + 2], aml[j + 3]]);
                let max_p = u16::from_le_bytes([aml[j + 4], aml[j + 5]]);
                let len_p = aml[j + 7];
                if min_p != 0 && min_p == max_p && len_p >= 1 {
                    ports[found] = min_p;
                    found += 1;
                    j += 8;
                    continue;
                }
            }
            j += 1;
        }
        if found == 2 {
            data_port = ports[0];
            cmd_port = ports[1];
        } else {
            // Scan for Dell-style `Store(0x0B <u16>, Local0)` followed by `DMIN`/`CMIN`.
            let slice = &aml[crs_start..crs_end];
            let mut d_port = None;
            let mut c_port = None;
            let mut last_word = None;
            let mut k = 0usize;
            while k + 4 <= slice.len() {
                if slice[k] == 0x70 && slice[k + 1] == 0x0B {
                    last_word = Some(u16::from_le_bytes([slice[k + 2], slice[k + 3]]));
                    k += 4;
                    continue;
                }
                if &slice[k..k + 4] == b"DMIN" && d_port.is_none() {
                    d_port = last_word;
                } else if &slice[k..k + 4] == b"CMIN" && c_port.is_none() {
                    c_port = last_word;
                }
                k += 1;
            }
            if let (Some(dp), Some(cp)) = (d_port, c_port) {
                if dp != 0 && cp != 0 {
                    data_port = dp;
                    cmd_port = cp;
                }
            }
        }
    }

    // Collect `OperationRegion (<Name>, EmbeddedControl = 0x03, ...)` names.
    let mut ec_regions = [[0u8; 4]; 8];
    let mut ec_reg_cnt = 0usize;
    let mut i = 0usize;
    while i + 7 <= aml.len() {
        if aml[i] == 0x5B
            && aml[i + 1] == 0x80
            && is_aml_nameseg(&aml[i + 2..i + 6])
            && aml[i + 6] == 0x03
            && ec_reg_cnt < ec_regions.len()
        {
            ec_regions[ec_reg_cnt].copy_from_slice(&aml[i + 2..i + 6]);
            ec_reg_cnt += 1;
        }
        i += 1;
    }

    // Walk `FieldOp` (`0x5B 0x81 <PkgLen> <RegionName> <Flags> <FieldList...>`) matching EC regions.
    let mut kbcd_offset = None;
    let mut ecwr_offset = None;
    let mut pos = 0usize;
    while pos + 8 <= aml.len() {
        if aml[pos] == 0x5B && aml[pos + 1] == 0x81 {
            if let Some((pkg_len, pkg_hdr)) = parse_aml_pkg_len(aml, pos + 2) {
                let body_start = pos + 2 + pkg_hdr;
                let body_end = (pos + 2 + pkg_len).min(aml.len());
                if body_start + 5 <= body_end && is_aml_nameseg(&aml[body_start..body_start + 4]) {
                    let mut rname = [0u8; 4];
                    rname.copy_from_slice(&aml[body_start..body_start + 4]);
                    if ec_regions[..ec_reg_cnt].contains(&rname) {
                        let mut cur = body_start + 5; // skip NameSeg + FieldFlags
                        let mut bit_off = 0usize;
                        while cur < body_end {
                            let tag = aml[cur];
                            if tag == 0x00 {
                                // ReservedField: 0x00 PkgLength (bits)
                                let Some((bits, used)) = parse_aml_pkg_len(aml, cur + 1) else {
                                    break;
                                };
                                bit_off = bit_off.saturating_add(bits);
                                cur += 1 + used;
                            } else if tag == 0x01 {
                                // AccessField: 0x01 AccessType AccessAttrib
                                cur = cur.saturating_add(3);
                            } else if tag == 0x03 {
                                // ExtendedAccessField: 0x03 AccessType ExtendedAttrib AccessLen
                                cur = cur.saturating_add(4);
                            } else if cur + 5 <= body_end && is_aml_nameseg(&aml[cur..cur + 4]) {
                                let fname = &aml[cur..cur + 4];
                                let Some((bits, used)) = parse_aml_pkg_len(aml, cur + 4) else {
                                    break;
                                };
                                let byte_off = bit_off / 8;
                                if byte_off <= u8::MAX as usize {
                                    if fname == b"KBCD" && kbcd_offset.is_none() {
                                        kbcd_offset = Some(byte_off as u8);
                                    } else if fname == b"ECWR" && ecwr_offset.is_none() {
                                        ecwr_offset = Some(byte_off as u8);
                                    }
                                }
                                bit_off = bit_off.saturating_add(bits);
                                cur += 4 + used;
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
        }
        pos += 1;
    }

    Some(AcpiEcDiscovery {
        data_port,
        cmd_port,
        kbcd_offset,
        ecwr_offset,
    })
}

/// Scan a DSDT for an ACPI Control Method Battery (`PNP0C0A`) and a supported Embedded
/// Controller register layout (`GPD ECF2` or `Dell ECDV`). Returns `None` on machines without
/// a battery (such as QEMU or desktops).
pub fn discover_dsdt_battery(dsdt: &[u8]) -> Option<AcpiBatteryDiscovery> {
    if dsdt.len() <= 36 {
        return None;
    }
    let aml = &dsdt[36..];
    // Require `PNP0C0A` (`0x0A0CD041` -> LE `[0x41, 0xD0, 0x0C, 0x0A]`) or ASCII `"PNP0C0A"`.
    const PNP0C0A_EISA: [u8; 4] = [0x41, 0xD0, 0x0C, 0x0A];
    let has_battery_hid = aml.windows(4).any(|w| w == PNP0C0A_EISA)
        || aml.windows(7).any(|w| w == b"PNP0C0A");
    if !has_battery_hid {
        return None;
    }

    let ec = discover_dsdt_ec(dsdt)?;

    // Check for Dell `ECDV` + `ECOR` + `ECG5`/`ECG6`/`ECG9` battery layout.
    let is_dell_ecdv = aml.windows(4).any(|w| w == b"ECDV")
        && aml.windows(4).any(|w| w == b"ECOR")
        && aml.windows(4).any(|w| w == b"ECG5")
        && aml.windows(4).any(|w| w == b"ECG6");
    if is_dell_ecdv {
        return Some(AcpiBatteryDiscovery {
            kind: BATTERY_KIND_DELL_ECDV,
            ecwr_off: 0x06,
            b1st_off: 0x10,
            b1fc_off: 0x1E,
            b1rc_off: 0x16,
            b1vt_off: 0x14,
            bpcn_off: 0x20, // design capacity fallback offset
            _pad: 0,
            data_port: ec.data_port,
            cmd_port: ec.cmd_port,
        });
    }

    // Collect `EmbeddedControl` `OperationRegion` names and scan for `ECWR`/`B1ST`/`B1FC`/`B1RC`/`B1VT`/`BPCN`.
    let mut ec_regions = [[0u8; 4]; 8];
    let mut ec_reg_cnt = 0usize;
    let mut i = 0usize;
    while i + 7 <= aml.len() {
        if aml[i] == 0x5B
            && aml[i + 1] == 0x80
            && is_aml_nameseg(&aml[i + 2..i + 6])
            && aml[i + 6] == 0x03
            && ec_reg_cnt < ec_regions.len()
        {
            ec_regions[ec_reg_cnt].copy_from_slice(&aml[i + 2..i + 6]);
            ec_reg_cnt += 1;
        }
        i += 1;
    }

    let mut ecwr_off = None;
    let mut b1st_off = None;
    let mut b1fc_off = None;
    let mut b1rc_off = None;
    let mut b1vt_off = None;
    let mut bpcn_off = None;

    let mut pos = 0usize;
    while pos + 8 <= aml.len() {
        if aml[pos] == 0x5B && aml[pos + 1] == 0x81 {
            if let Some((pkg_len, pkg_hdr)) = parse_aml_pkg_len(aml, pos + 2) {
                let body_start = pos + 2 + pkg_hdr;
                let body_end = (pos + 2 + pkg_len).min(aml.len());
                if body_start + 5 <= body_end && is_aml_nameseg(&aml[body_start..body_start + 4]) {
                    let mut rname = [0u8; 4];
                    rname.copy_from_slice(&aml[body_start..body_start + 4]);
                    if ec_regions[..ec_reg_cnt].contains(&rname) {
                        let mut cur = body_start + 5;
                        let mut bit_off = 0usize;
                        while cur < body_end {
                            let tag = aml[cur];
                            if tag == 0x00 {
                                let Some((bits, used)) = parse_aml_pkg_len(aml, cur + 1) else {
                                    break;
                                };
                                bit_off = bit_off.saturating_add(bits);
                                cur += 1 + used;
                            } else if tag == 0x01 {
                                cur = cur.saturating_add(3);
                            } else if tag == 0x03 {
                                cur = cur.saturating_add(4);
                            } else if cur + 5 <= body_end && is_aml_nameseg(&aml[cur..cur + 4]) {
                                let fname = &aml[cur..cur + 4];
                                let Some((bits, used)) = parse_aml_pkg_len(aml, cur + 4) else {
                                    break;
                                };
                                let byte_off = bit_off / 8;
                                if byte_off <= u8::MAX as usize {
                                    let bo = byte_off as u8;
                                    match fname {
                                        b"ECWR" if ecwr_off.is_none() => ecwr_off = Some(bo),
                                        b"B1ST" if b1st_off.is_none() => b1st_off = Some(bo),
                                        b"B1FC" if b1fc_off.is_none() => b1fc_off = Some(bo),
                                        b"B1RC" if b1rc_off.is_none() => b1rc_off = Some(bo),
                                        b"B1VT" if b1vt_off.is_none() => b1vt_off = Some(bo),
                                        b"BPCN" if bpcn_off.is_none() => bpcn_off = Some(bo),
                                        _ => {}
                                    }
                                }
                                bit_off = bit_off.saturating_add(bits);
                                cur += 4 + used;
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
        }
        pos += 1;
    }

    if let (Some(ecwr), Some(b1st), Some(b1fc), Some(b1rc)) =
        (ecwr_off, b1st_off, b1fc_off, b1rc_off)
    {
        return Some(AcpiBatteryDiscovery {
            kind: BATTERY_KIND_GPD_ECF2,
            ecwr_off: ecwr,
            b1st_off: b1st,
            b1fc_off: b1fc,
            b1rc_off: b1rc,
            b1vt_off: b1vt_off.unwrap_or(0),
            bpcn_off: bpcn_off.unwrap_or(0),
            _pad: 0,
            data_port: ec.data_port,
            cmd_port: ec.cmd_port,
        });
    }
    None
}

fn fill_sdt_summary(phys: u64, table: &[u8], instance: u8, check_csum: bool) -> AcpiTableSummary {
    let mut sum = AcpiTableSummary {
        phys_addr: phys,
        length: table.len() as u32,
        revision: table[8],
        checksum: table[9],
        checksum_ok: if !check_csum || checksum_ok(table) { 1 } else { 0 },
        instance,
        ..AcpiTableSummary::default()
    };
    sum.signature.copy_from_slice(&table[0..4]);
    sum.oem_id.copy_from_slice(&table[10..16]);
    sum.oem_table_id.copy_from_slice(&table[16..24]);
    sum.oem_rev = read_u32_le(table, 24);
    sum.creator_id.copy_from_slice(&table[28..32]);
    sum.creator_rev = read_u32_le(table, 32);
    sum
}

/// Enumerate all ACPI tables reachable from `rsdp_phys` (RSDP, XSDT/RSDT, all SDT entries,
/// plus FADT-referenced DSDT and FACS) into `out`, returning the total count written.
///
/// # Safety
/// All physical ACPI table addresses referenced by RSDP/XSDT/FADT must be readable via `phys_to_ptr`.
pub unsafe fn enumerate_tables<F: Fn(u64) -> *const u8>(
    rsdp_phys: u64,
    phys_to_ptr: F,
    out: &mut [AcpiTableSummary],
) -> usize {
    if rsdp_phys == 0 || out.is_empty() {
        return 0;
    }
    // SAFETY: Caller guarantees RSDP header at `rsdp_phys` is readable via `phys_to_ptr`.
    let rsdp_raw = unsafe { slice_from_phys(rsdp_phys, core::mem::size_of::<RsdpV2>(), &phys_to_ptr) };
    if &rsdp_raw[0..8] != b"RSD PTR " {
        return 0;
    }
    let rev = rsdp_raw[15];
    let rsdp_len = if rev >= 2 {
        (read_u32_le(rsdp_raw, 20) as usize).clamp(36, 256)
    } else {
        20
    };
    // SAFETY: `rsdp_len` is bounded within `[20, 256]` and lies inside the RSDP structure.
    let rsdp_full = unsafe { slice_from_phys(rsdp_phys, rsdp_len, &phys_to_ptr) };
    let rsdp_ok = checksum_ok(&rsdp_full[..20]) && (rev < 2 || checksum_ok(rsdp_full));

    let mut count = 0usize;
    let push_entry = |out: &mut [AcpiTableSummary], count: &mut usize, entry: AcpiTableSummary| {
        if *count < out.len() {
            out[*count] = entry;
            *count += 1;
        }
    };

    let mut rsdp_sum = AcpiTableSummary {
        phys_addr: rsdp_phys,
        length: rsdp_len as u32,
        revision: rev,
        checksum: rsdp_full[8],
        checksum_ok: if rsdp_ok { 1 } else { 0 },
        instance: 0,
        signature: *b"RSDP",
        ..AcpiTableSummary::default()
    };
    rsdp_sum.oem_id.copy_from_slice(&rsdp_full[9..15]);
    push_entry(out, &mut count, rsdp_sum);

    let root_sdt = if rev >= 2 {
        read_u64_le(rsdp_full, 24)
    } else {
        read_u32_le(rsdp_full, 16) as u64
    };
    if root_sdt == 0 {
        return count;
    }
    // SAFETY: `root_sdt` is the validated XSDT/RSDT physical address readable via `phys_to_ptr`.
    let hdr_bytes = unsafe { slice_from_phys(root_sdt, 36, &phys_to_ptr) };
    let is_xsdt = &hdr_bytes[0..4] == b"XSDT";
    let is_rsdt = &hdr_bytes[0..4] == b"RSDT";
    if !is_xsdt && !is_rsdt {
        return count;
    }
    let total_len = read_u32_le(hdr_bytes, 4) as usize;
    if !(36..=65536).contains(&total_len) {
        return count;
    }
    // SAFETY: `total_len` is validated within `[36, 65536]` for the XSDT/RSDT table.
    let sdt = unsafe { slice_from_phys(root_sdt, total_len, &phys_to_ptr) };
    push_entry(out, &mut count, fill_sdt_summary(root_sdt, sdt, 0, true));

    let entry_size = if is_xsdt { 8 } else { 4 };
    let mut off = 36usize;
    let mut dsdt_phys = 0u64;
    let mut facs_phys = 0u64;

    while off + entry_size <= sdt.len() && count < out.len() {
        let tbl_phys = if is_xsdt {
            read_u64_le(sdt, off)
        } else {
            read_u32_le(sdt, off) as u64
        };
        off += entry_size;
        if tbl_phys == 0 {
            continue;
        }
        // SAFETY: `tbl_phys` is an XSDT/RSDT entry pointer readable via `phys_to_ptr`.
        let th = unsafe { slice_from_phys(tbl_phys, 36, &phys_to_ptr) };
        let tlen = read_u32_le(th, 4) as usize;
        if !(36..=2 * 1024 * 1024).contains(&tlen) {
            continue;
        }
        // SAFETY: `tlen` is validated within `[36, 2 MiB]` for the referenced ACPI table.
        let table = unsafe { slice_from_phys(tbl_phys, tlen, &phys_to_ptr) };
        let mut sig = [0u8; 4];
        sig.copy_from_slice(&table[0..4]);
        let inst = out[..count].iter().filter(|e| e.signature == sig).count() as u8;
        push_entry(out, &mut count, fill_sdt_summary(tbl_phys, table, inst, true));

        if &sig == b"FACP" {
            if let Some(fd) = parse_fadt_detail(table) {
                if dsdt_phys == 0 {
                    dsdt_phys = fd.dsdt_phys;
                }
                if facs_phys == 0 {
                    facs_phys = fd.facs_phys;
                }
            }
        }
    }

    if dsdt_phys != 0 && count < out.len() {
        // SAFETY: `dsdt_phys` came from FADT `X_Dsdt`/`Dsdt` and is readable via `phys_to_ptr`.
        let dh = unsafe { slice_from_phys(dsdt_phys, 36, &phys_to_ptr) };
        let dlen = read_u32_le(dh, 4) as usize;
        if &dh[0..4] == b"DSDT" && (36..=2 * 1024 * 1024).contains(&dlen) {
            // SAFETY: `dlen` is validated within `[36, 2 MiB]` for the DSDT table.
            let dsdt = unsafe { slice_from_phys(dsdt_phys, dlen, &phys_to_ptr) };
            push_entry(out, &mut count, fill_sdt_summary(dsdt_phys, dsdt, 0, true));
        }
    }
    if facs_phys != 0 && count < out.len() {
        // SAFETY: `facs_phys` came from FADT `X_FirmwareCtrl`/`FirmwareCtrl` and is readable via `phys_to_ptr`.
        let fh = unsafe { slice_from_phys(facs_phys, 64, &phys_to_ptr) };
        let flen = read_u32_le(fh, 4) as usize;
        if &fh[0..4] == b"FACS" && (64..=4096).contains(&flen) {
            let sum = AcpiTableSummary {
                phys_addr: facs_phys,
                length: flen as u32,
                revision: fh[32],
                checksum: 0,
                checksum_ok: 1,
                instance: 0,
                signature: *b"FACS",
                ..AcpiTableSummary::default()
            };
            push_entry(out, &mut count, sum);
        }
    }
    count
}

/// Walk ACPI 2.0 XSDT/RSDT and populate `AcpiPlatformInfo`.
///
/// # Safety
/// All ACPI table physical addresses referenced by RSDP/XSDT must be readable
/// through `phys_to_ptr`.
pub unsafe fn parse_platform<F: Fn(u64) -> *const u8>(
    rsdp_phys: u64,
    phys_to_ptr: F,
) -> Option<AcpiPlatformInfo> {
    // SAFETY: Caller guarantees RSDP and all referenced ACPI tables are readable via `phys_to_ptr`.
    let root_sdt = unsafe { validate_rsdp(rsdp_phys, &phys_to_ptr)? };
    // SAFETY: `root_sdt` is the validated XSDT/RSDT address and `phys_to_ptr` maps ACPI tables.
    let hdr_bytes = unsafe { slice_from_phys(root_sdt, core::mem::size_of::<SdtHeader>(), &phys_to_ptr) };
    let is_xsdt = &hdr_bytes[0..4] == b"XSDT";
    let is_rsdt = &hdr_bytes[0..4] == b"RSDT";
    if !is_xsdt && !is_rsdt {
        return None;
    }
    let total_len = read_u32_le(hdr_bytes, 4) as usize;
    if !(36..=65536).contains(&total_len) {
        return None;
    }
    // SAFETY: `total_len` is bounded within `[36, 65536]` and `root_sdt` is an ACPI table.
    let sdt = unsafe { slice_from_phys(root_sdt, total_len, &phys_to_ptr) };
    if !checksum_ok(sdt) {
        return None;
    }

    let entry_size = if is_xsdt { 8 } else { 4 };
    let mut info = AcpiPlatformInfo::default();
    let mut off = 36;
    while off + entry_size <= sdt.len() {
        let tbl_phys = if is_xsdt {
            read_u64_le(sdt, off)
        } else {
            read_u32_le(sdt, off) as u64
        };
        off += entry_size;
        if tbl_phys == 0 {
            continue;
        }
        // SAFETY: `tbl_phys` is a non-zero XSDT/RSDT entry and caller guarantees ACPI tables are readable.
        let th = unsafe { slice_from_phys(tbl_phys, 36, &phys_to_ptr) };
        let tlen = read_u32_le(th, 4) as usize;
        if !(36..=1024 * 1024).contains(&tlen) {
            continue;
        }
        // SAFETY: `tlen` is bounded within `[36, 1 MiB]` and belongs to an ACPI table.
        let table = unsafe { slice_from_phys(tbl_phys, tlen, &phys_to_ptr) };
        if !checksum_ok(table) {
            continue;
        }
        match &table[0..4] {
            b"APIC" => parse_madt(table, &mut info),
            b"MCFG" => parse_mcfg(table, &mut info),
            b"FACP" => parse_fadt(table, &mut info),
            b"GTDT" => parse_gtdt(table, &mut info),
            b"SPCR" => parse_spcr(table, &mut info),
            b"WDAT" => {
                if let Some(w) = parse_wdat_table(table) {
                    info.wdat = w;
                }
            }
            _ => {}
        }
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_gpd_micropc_wdat_table() {
        // Real 260-byte ACPI WDAT table captured from the GPD MicroPC (Intel Gemini Lake).
        const HEX: &str = "574441540401000001ca00000000000000000000000000000000000000000000\
0000000020000000ff00ffffff00000058020000ff0300000200000081000000\
0800000001820000010a0003600400000000000004000000ff03000006830000\
010a10037004000000000000ff030000ff0300000800000001010b0368040000\
0000000000000000010000000982000001010b03680400000000000000000000\
010000000a00000001010b03680400000000000001000000010000000b820000\
01010b0368040000000000000100000001000000200000000101110364040000\
0000000001000000010000002182000001011103640400000000000001000000\
01000000";
        let mut raw = [0u8; 260];
        let hb = HEX.as_bytes();
        let hex_val = |c: u8| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => 0,
        };
        for i in 0..260 {
            raw[i] = (hex_val(hb[i * 2]) << 4) | hex_val(hb[i * 2 + 1]);
        }
        let w = parse_wdat_table(&raw).expect("valid GPD MicroPC WDAT");
        assert!(w.present);
        assert_eq!(w.timer_period_ms, 600);
        assert_eq!(w.min_count, 2);
        assert_eq!(w.max_count, 1023);
        assert_eq!(w.entry_count, 8);
        assert_eq!(w.entries[0].action, WDAT_ACTION_RESET);
        assert_eq!(w.entries[0].addr, 0x0460);
        assert_eq!(w.entries[0].value, 4);
        assert_eq!(w.entries[0].mask, 0x3ff);
        assert_eq!(w.entries[1].action, WDAT_ACTION_SET_COUNTDOWN);
        assert_eq!(w.entries[1].addr, 0x0470);
        assert_eq!(w.entries[1].bit_offset, 16);
        assert_eq!(w.entries[1].mask, 0x3ff);
        assert_eq!(w.entries[3].action, WDAT_ACTION_SET_RUNNING);
        assert_eq!(w.entries[3].addr, 0x0468);
        assert_eq!(w.entries[3].bit_offset, 11);
        assert_eq!(w.entries[3].value, 0);
        assert_eq!(w.entries[5].action, WDAT_ACTION_SET_STOPPED);
        assert_eq!(w.entries[5].addr, 0x0468);
        assert_eq!(w.entries[5].value, 1);
        assert_eq!(w.entries[7].action, WDAT_ACTION_SET_STATUS);
        assert_eq!(w.entries[7].addr, 0x0464);
        assert_eq!(w.entries[7].bit_offset, 17);
    }

    #[test]
    fn test_enumerate_and_decode_synthetic_acpi_tables() {
        let mut ram = [0u8; 4096];
        let fix_csum = |buf: &mut [u8]| {
            buf[9] = 0;
            let s: u8 = buf.iter().fold(0u8, |a, &b| a.wrapping_add(b));
            buf[9] = 0u8.wrapping_sub(s);
        };

        // DSDT at offset 0x800 (48 bytes)
        let dsdt_off = 0x800usize;
        ram[dsdt_off..dsdt_off + 4].copy_from_slice(b"DSDT");
        ram[dsdt_off + 4..dsdt_off + 8].copy_from_slice(&48u32.to_le_bytes());
        ram[dsdt_off + 8] = 2;
        ram[dsdt_off + 10..dsdt_off + 16].copy_from_slice(b"CORGOS");
        ram[dsdt_off + 16..dsdt_off + 24].copy_from_slice(b"TESTDSDT");
        fix_csum(&mut ram[dsdt_off..dsdt_off + 48]);

        // FACS at offset 0x900 (64 bytes)
        let facs_off = 0x900usize;
        ram[facs_off..facs_off + 4].copy_from_slice(b"FACS");
        ram[facs_off + 4..facs_off + 8].copy_from_slice(&64u32.to_le_bytes());
        ram[facs_off + 32] = 2;

        // FADT (FACP) at offset 0x300 (244 bytes)
        let fadt_off = 0x300usize;
        ram[fadt_off..fadt_off + 4].copy_from_slice(b"FACP");
        ram[fadt_off + 4..fadt_off + 8].copy_from_slice(&244u32.to_le_bytes());
        ram[fadt_off + 8] = 5;
        ram[fadt_off + 10..fadt_off + 16].copy_from_slice(b"CORGOS");
        ram[fadt_off + 16..fadt_off + 24].copy_from_slice(b"TESTFADT");
        ram[fadt_off + 36..fadt_off + 40].copy_from_slice(&(facs_off as u32).to_le_bytes());
        ram[fadt_off + 40..fadt_off + 44].copy_from_slice(&(dsdt_off as u32).to_le_bytes());
        ram[fadt_off + 45] = 2; // Mobile
        ram[fadt_off + 46..fadt_off + 48].copy_from_slice(&9u16.to_le_bytes()); // SCI_INT
        ram[fadt_off + 48..fadt_off + 52].copy_from_slice(&0xB2u32.to_le_bytes()); // SMI_CMD
        ram[fadt_off + 52] = 0xA0; // ACPI_ENABLE
        ram[fadt_off + 53] = 0xA1; // ACPI_DISABLE
        ram[fadt_off + 56..fadt_off + 60].copy_from_slice(&0x400u32.to_le_bytes());
        ram[fadt_off + 64..fadt_off + 68].copy_from_slice(&0x404u32.to_le_bytes());
        ram[fadt_off + 112..fadt_off + 116].copy_from_slice(&(1u32 << 10).to_le_bytes());
        ram[fadt_off + 116] = 1; // System I/O reset reg
        ram[fadt_off + 120..fadt_off + 128].copy_from_slice(&0xCF9u64.to_le_bytes());
        ram[fadt_off + 128] = 0x06;
        ram[fadt_off + 132..fadt_off + 140].copy_from_slice(&(facs_off as u64).to_le_bytes());
        ram[fadt_off + 140..fadt_off + 148].copy_from_slice(&(dsdt_off as u64).to_le_bytes());
        fix_csum(&mut ram[fadt_off..fadt_off + 244]);

        // HPET at offset 0x500 (56 bytes)
        let hpet_off = 0x500usize;
        ram[hpet_off..hpet_off + 4].copy_from_slice(b"HPET");
        ram[hpet_off + 4..hpet_off + 8].copy_from_slice(&56u32.to_le_bytes());
        ram[hpet_off + 8] = 1;
        ram[hpet_off + 36..hpet_off + 40].copy_from_slice(&0x8086_A201u32.to_le_bytes());
        ram[hpet_off + 40] = 0; // System Memory
        ram[hpet_off + 44..hpet_off + 52].copy_from_slice(&0xFED0_0000u64.to_le_bytes());
        ram[hpet_off + 52] = 0;
        ram[hpet_off + 53..hpet_off + 55].copy_from_slice(&128u16.to_le_bytes());
        fix_csum(&mut ram[hpet_off..hpet_off + 56]);

        // ECDT at offset 0x600 (78 bytes)
        let ecdt_off = 0x600usize;
        ram[ecdt_off..ecdt_off + 4].copy_from_slice(b"ECDT");
        ram[ecdt_off + 4..ecdt_off + 8].copy_from_slice(&78u32.to_le_bytes());
        ram[ecdt_off + 8] = 1;
        ram[ecdt_off + 36] = 1; // System I/O
        ram[ecdt_off + 40..ecdt_off + 48].copy_from_slice(&0x66u64.to_le_bytes());
        ram[ecdt_off + 48] = 1; // System I/O
        ram[ecdt_off + 52..ecdt_off + 60].copy_from_slice(&0x62u64.to_le_bytes());
        ram[ecdt_off + 60..ecdt_off + 64].copy_from_slice(&1u32.to_le_bytes());
        ram[ecdt_off + 64] = 0x17;
        ram[ecdt_off + 65..ecdt_off + 78].copy_from_slice(b"\\_SB.PCI0.EC\0");
        fix_csum(&mut ram[ecdt_off..ecdt_off + 78]);

        // XSDT at offset 0x200 (36 + 3*8 = 60 bytes)
        let xsdt_off = 0x200usize;
        ram[xsdt_off..xsdt_off + 4].copy_from_slice(b"XSDT");
        ram[xsdt_off + 4..xsdt_off + 8].copy_from_slice(&60u32.to_le_bytes());
        ram[xsdt_off + 8] = 1;
        ram[xsdt_off + 36..xsdt_off + 44].copy_from_slice(&(fadt_off as u64).to_le_bytes());
        ram[xsdt_off + 44..xsdt_off + 52].copy_from_slice(&(hpet_off as u64).to_le_bytes());
        ram[xsdt_off + 52..xsdt_off + 60].copy_from_slice(&(ecdt_off as u64).to_le_bytes());
        fix_csum(&mut ram[xsdt_off..xsdt_off + 60]);

        // RSDP v2 at offset 0x100 (36 bytes)
        let rsdp_off = 0x100usize;
        ram[rsdp_off..rsdp_off + 8].copy_from_slice(b"RSD PTR ");
        ram[rsdp_off + 9..rsdp_off + 15].copy_from_slice(b"CORGOS");
        ram[rsdp_off + 15] = 2;
        ram[rsdp_off + 20..rsdp_off + 24].copy_from_slice(&36u32.to_le_bytes());
        ram[rsdp_off + 24..rsdp_off + 32].copy_from_slice(&(xsdt_off as u64).to_le_bytes());
        let s1: u8 = ram[rsdp_off..rsdp_off + 20]
            .iter()
            .fold(0u8, |a, &b| a.wrapping_add(b));
        ram[rsdp_off + 8] = 0u8.wrapping_sub(s1);
        let s2: u8 = ram[rsdp_off..rsdp_off + 36]
            .iter()
            .fold(0u8, |a, &b| a.wrapping_add(b));
        ram[rsdp_off + 32] = 0u8.wrapping_sub(s2);

        let mut list = [AcpiTableSummary::default(); 16];
        // SAFETY: All offsets inside `ram` are in bounds and validated by `enumerate_tables`.
        let n = unsafe {
            enumerate_tables(rsdp_off as u64, |p| ram.as_ptr().add(p as usize), &mut list)
        };
        assert_eq!(n, 7);
        assert_eq!(&list[0].signature, b"RSDP");
        assert_eq!(list[0].checksum_ok, 1);
        assert_eq!(&list[1].signature, b"XSDT");
        assert_eq!(&list[2].signature, b"FACP");
        assert_eq!(&list[3].signature, b"HPET");
        assert_eq!(&list[4].signature, b"ECDT");
        assert_eq!(&list[5].signature, b"DSDT");
        assert_eq!(&list[6].signature, b"FACS");

        let fadt = parse_fadt_detail(&ram[fadt_off..fadt_off + 244]).expect("fadt");
        assert_eq!(fadt.sci_int, 9);
        assert_eq!(fadt.smi_cmd, 0xB2);
        assert_eq!(fadt.acpi_enable, 0xA0);
        assert_eq!(fadt.dsdt_phys, dsdt_off as u64);
        assert_eq!(fadt.facs_phys, facs_off as u64);
        assert_eq!(fadt.reset_addr, 0xCF9);

        let hpet = parse_hpet_table(&ram[hpet_off..hpet_off + 56]).expect("hpet");
        assert_eq!(hpet.base_addr, 0xFED0_0000);
        assert_eq!(hpet.min_clock_tick, 128);

        let ecdt = parse_ecdt_table(&ram[ecdt_off..ecdt_off + 78]).expect("ecdt");
        assert_eq!(ecdt.ec_control_addr, 0x66);
        assert_eq!(ecdt.ec_data_addr, 0x62);
        assert_eq!(ecdt.gpe_bit, 0x17);
        assert_eq!(ecdt.ec_id_str(), "\\_SB.PCI0.EC");
    }

    #[test]
    fn test_discover_dsdt_ec_gpd_micropc_layout() {
        // Real AML fragment from GPD MicroPC DSDT (`H_EC` PNP0C09 + `_CRS` + `ECF2` Field).
        let mut dsdt = [0u8; 36 + 128];
        dsdt[0..4].copy_from_slice(b"DSDT");
        let aml: &[u8] = &[
            // Name (_HID, EisaId("PNP0C09"))
            0x08, b'_', b'H', b'I', b'D', 0x0C, 0x41, 0xD0, 0x0C, 0x09,
            // Method (_CRS) with IO 0x0062 and IO 0x0066
            0x14, 0x1A, b'_', b'C', b'R', b'S', 0x00, 0x11, 0x12, 0x0A, 0x10,
            0x47, 0x01, 0x62, 0x00, 0x62, 0x00, 0x00, 0x01,
            0x47, 0x01, 0x66, 0x00, 0x66, 0x00, 0x00, 0x01,
            0x79, 0x00,
            // OperationRegion (ECF2, EmbeddedControl=0x03, 0, 0xFF)
            0x5B, 0x80, b'E', b'C', b'F', b'2', 0x03, 0x00, 0x0A, 0xFF,
            // Field (ECF2, ByteAcc|Lock|Preserve) { XXX0(8), XXX1(8), XXX2(8), Offset(0x11), KBCD(8), Offset(0x80), ECWR(8) }
            // PkgLen = 1 (hdr) + 4 ("ECF2") + 1 (flags) + 15 (XXX0..2) + 3 (00 40 07) + 5 (KBCD 08) + 3 (00 40 37) + 5 (ECWR 08) = 37 (0x25)
            0x5B, 0x81, 0x25, b'E', b'C', b'F', b'2', 0x11,
            b'X', b'X', b'X', b'0', 0x08,
            b'X', b'X', b'X', b'1', 0x08,
            b'X', b'X', b'X', b'2', 0x08,
            0x00, 0x40, 0x07, // +112 bits -> byte 0x11
            b'K', b'B', b'C', b'D', 0x08,
            0x00, 0x40, 0x37, // +880 bits -> byte 0x12 + 0x6E = 0x80
            b'E', b'C', b'W', b'R', 0x08,
        ];
        dsdt[36..36 + aml.len()].copy_from_slice(aml);
        let ec = discover_dsdt_ec(&dsdt).expect("discover EC");
        assert_eq!(ec.data_port, 0x62);
        assert_eq!(ec.cmd_port, 0x66);
        assert_eq!(ec.kbcd_offset, Some(0x11));
        assert_eq!(ec.ecwr_offset, Some(0x80));
        // Without PNP0C0A, discover_dsdt_battery returns None.
        assert_eq!(discover_dsdt_battery(&dsdt), None);
    }

    #[test]
    fn test_discover_dsdt_battery_dell_ecdv_layout() {
        let mut dsdt = [0u8; 36 + 128];
        dsdt[0..4].copy_from_slice(b"DSDT");
        let aml: &[u8] = &[
            // Device ECDV + PNP0C09 + dynamic Method(_CRS) with 0x0930/0x0934 + ECOR + ECG5/ECG6 + PNP0C0A
            b'E', b'C', b'D', b'V',
            0x08, b'_', b'H', b'I', b'D', 0x0C, 0x41, 0xD0, 0x0C, 0x09,
            0x14, 0x24, b'_', b'C', b'R', b'S', 0x00,
            0x70, 0x0B, 0x30, 0x09, 0x60, 0x70, 0x60, b'D', b'M', b'I', b'N',
            0x70, 0x0B, 0x34, 0x09, 0x60, 0x70, 0x60, b'C', b'M', b'I', b'N',
            0x5B, 0x80, b'E', b'C', b'O', b'R', 0x03, 0x00, 0x0A, 0xFF,
            b'E', b'C', b'G', b'5', b'E', b'C', b'G', b'6',
            0x08, b'_', b'H', b'I', b'D', 0x0C, 0x41, 0xD0, 0x0C, 0x0A,
        ];
        dsdt[36..36 + aml.len()].copy_from_slice(aml);
        let bat = discover_dsdt_battery(&dsdt).expect("discover Dell ECDV battery");
        assert_eq!(bat.kind, BATTERY_KIND_DELL_ECDV);
        assert_eq!(bat.data_port, 0x0930);
        assert_eq!(bat.cmd_port, 0x0934);
    }
}
