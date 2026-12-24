//! `no_std` ACPI 2.0 table parser for RSDP, XSDT/RSDT, MADT, MCFG, FADT, `GTDT`, `SPCR`, and `WDAT`.
//!
//! Uses a caller-supplied physical-to-virtual translation function so the same
//! parser works under UEFI identity mapping and upper-half HHDM. Output lists
//! use fixed-size arrays (`MAX_ACPI_*`); entries beyond those limits are ignored.

pub const MAX_ACPI_CPUS: usize = 64;
pub const MAX_ACPI_IOAPICS: usize = 8;
pub const MAX_ACPI_ISOS: usize = 24;
pub const MAX_ACPI_ECAMS: usize = 8;
pub const MAX_WDAT_ENTRIES: usize = 16;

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
}
