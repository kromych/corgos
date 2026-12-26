//! ACPI firmware table inspection and AML discovery utility (`/bin/acpi`).
//!
//! Queries the microkernel `SYS_ACPI_TABLE` interface via `CAP_PERF_READER` to list,
//! decode, scan AML definitions (`_HID`, `OperationRegion`, `_Qxx`/`_REG`/`_INI`/`_STA`),
//! and dump raw binary or hex ACPI tables (`RSDP`, `XSDT`, `FACP`, `APIC`, `MCFG`,
//! `HPET`, `ECDT`, `WDAT`, `SPCR`, `GTDT`, `BGRT`, `DSDT`, `SSDT`, `FACS`).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::acpi::{
    parse_bgrt_table, parse_ecdt_table, parse_fadt_detail, parse_hpet_table, parse_madt_slice,
    parse_mcfg_slice, parse_wdat_table, AcpiTableSummary, MAX_ACPI_TABLES,
};
use corgos_abi::cap::CAP_PERF_READER;
use corgos_abi::posix::{O_CREAT, O_TRUNC, O_WRONLY};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn print_usage() {
    pprintln!("Usage: acpi <subcommand> [options]");
    pprintln!("  list                           List all discovered ACPI tables (default)");
    pprintln!("  info                           Print decoded platform ACPI summary");
    pprintln!("  show <SIG> [inst]              Decode a specific table (e.g. FACP, APIC, ECDT, DSDT)");
    pprintln!("  aml [SIG|all] [inst] [filter]  Scan DSDT/SSDT AML for _HID, OperationRegion, methods");
    pprintln!("  battery                        Show ACPI EC battery status (when present)");
    pprintln!("  dump <SIG> [inst] [-o FILE] [--hex]  Dump raw table bytes to file or hex to stdout");
}

fn load_table_list() -> Vec<AcpiTableSummary> {
    let mut buf = vec![AcpiTableSummary::default(); MAX_ACPI_TABLES];
    match sys::acpi_list_tables(CAP_PERF_READER, &mut buf) {
        Ok(total) => {
            buf.truncate(total.min(MAX_ACPI_TABLES));
            buf
        }
        Err(_) => {
            pprintln!("acpi: SYS_ACPI_TABLE unavailable");
            posix::exit(1);
        }
    }
}

fn read_full_table(idx: usize, len: u32) -> Vec<u8> {
    let total = len as usize;
    let mut out = vec![0u8; total];
    let mut off = 0usize;
    while off < total {
        let chunk = (total - off).min(65536);
        match sys::acpi_read_table(CAP_PERF_READER, idx, off, &mut out[off..off + chunk]) {
            Ok(0) => break,
            Ok(n) => off += n,
            Err(_) => {
                pprintln!("acpi: failed reading table index {idx} at offset {off}");
                posix::exit(1);
            }
        }
    }
    out.truncate(off);
    out
}

fn find_table(tables: &[AcpiTableSummary], sig_str: &str, inst: u8) -> Option<(usize, AcpiTableSummary)> {
    let sb = sig_str.as_bytes();
    if sb.len() != 4 {
        return None;
    }
    for (idx, t) in tables.iter().enumerate() {
        let eq = t
            .signature
            .iter()
            .zip(sb.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b));
        if eq && t.instance == inst {
            return Some((idx, *t));
        }
    }
    None
}

fn gas_space_name(sp: u8) -> &'static str {
    match sp {
        0 => "SystemMemory",
        1 => "SystemIO",
        2 => "PCI_Config",
        3 => "EmbeddedControl",
        4 => "SMBus",
        5 => "SystemCMOS",
        6 => "PciBarTarget",
        7 => "IPMI",
        8 => "GeneralPurposeIO",
        9 => "GenericSerialBus",
        10 => "PCC",
        0x7F => "FFH",
        _ => "Vendor",
    }
}

fn pm_profile_name(p: u8) -> &'static str {
    match p {
        0 => "Unspecified",
        1 => "Desktop",
        2 => "Mobile",
        3 => "Workstation",
        4 => "EnterpriseServer",
        5 => "SOHOServer",
        6 => "AppliancePC",
        7 => "PerformanceServer",
        8 => "Tablet",
        _ => "Reserved",
    }
}

fn cmd_list(tables: &[AcpiTableSummary]) {
    pprintln!(
        "{:<3} {:<4} {:<4} {:<3} {:>8} {:<18} {:<6} {:<8} {:<4} {:<4}",
        "IDX",
        "SIG",
        "INST",
        "REV",
        "LENGTH",
        "PHYS",
        "OEM",
        "TABLE_ID",
        "CRTR",
        "CSUM"
    );
    for (i, t) in tables.iter().enumerate() {
        let sig = core::str::from_utf8(&t.signature).unwrap_or("????");
        let oem = core::str::from_utf8(&t.oem_id).unwrap_or("").trim();
        let tid = core::str::from_utf8(&t.oem_table_id).unwrap_or("").trim();
        let crtr = core::str::from_utf8(&t.creator_id).unwrap_or("").trim();
        let csum = if t.checksum_ok != 0 { "ok" } else { "BAD" };
        pprintln!(
            "{:<3} {:<4} {:<4} {:<3} {:>8} {:#018x} {:<6} {:<8} {:<4} {:<4}",
            i,
            sig,
            t.instance,
            t.revision,
            t.length,
            t.phys_addr,
            oem,
            tid,
            crtr,
            csum
        );
    }
    pprintln!("Total: {} ACPI tables", tables.len());
}

fn show_fadt(raw: &[u8]) {
    let Some(f) = parse_fadt_detail(raw) else {
        pprintln!("  FACP: invalid length ({} bytes)", raw.len());
        return;
    };
    pprintln!(
        "FADT (FACP): rev={} profile={}({}) sci_int={} smi_cmd={:#x} acpi_enable={:#x} acpi_disable={:#x}",
        f.revision,
        f.preferred_pm_profile,
        pm_profile_name(f.preferred_pm_profile),
        f.sci_int,
        f.smi_cmd,
        f.acpi_enable,
        f.acpi_disable
    );
    pprintln!(
        "  PM1a_EVT={:#x} PM1a_CNT={:#x} PM_TMR={:#x} GPE0={:#x} (len={})",
        f.pm1a_evt_blk,
        f.pm1a_cnt_blk,
        f.pm_tmr_blk,
        f.gpe0_blk,
        f.gpe0_blk_len
    );
    pprintln!(
        "  DSDT={:#x} FACS={:#x} flags={:#010x} iapc_boot_arch={:#06x} arm_boot_arch={:#06x}",
        f.dsdt_phys,
        f.facs_phys,
        f.flags,
        f.iapc_boot_arch,
        f.arm_boot_arch
    );
    if f.reset_addr != 0 {
        pprintln!(
            "  ResetReg: space={}({}) addr={:#x} value={:#x}",
            f.reset_space,
            gas_space_name(f.reset_space),
            f.reset_addr,
            f.reset_val
        );
    }
}

fn show_madt(raw: &[u8]) {
    let m = parse_madt_slice(raw);
    pprintln!(
        "MADT (APIC): lapic_base={:#x} cpus={} ioapics={} isos={}",
        m.lapic_base,
        m.cpu_count,
        m.ioapic_count,
        m.iso_count
    );
    for (i, c) in m.cpus.iter().enumerate().take(m.cpu_count) {
        pprintln!(
            "  CPU[{i}]: acpi_id={} hw_id={:#x} enabled={}",
            c.acpi_id,
            c.hw_id,
            c.enabled
        );
    }
    for (i, io) in m.ioapics.iter().enumerate().take(m.ioapic_count) {
        pprintln!(
            "  IOAPIC[{i}]: id={} mmio_base={:#x} gsi_base={}",
            io.id,
            io.mmio_base,
            io.gsi_base
        );
    }
    for (i, iso) in m.isos.iter().enumerate().take(m.iso_count) {
        pprintln!(
            "  ISO[{i}]: irq={} -> gsi={} flags={:#06x}",
            iso.irq_source,
            iso.gsi,
            iso.flags
        );
    }
    if m.gicd_base != 0 || m.gicr_base != 0 {
        pprintln!(
            "  GIC v{}: GICD={:#x} GICR={:#x} (len={:#x})",
            m.gic_version,
            m.gicd_base,
            m.gicr_base,
            m.gicr_len
        );
    }
}

fn show_mcfg(raw: &[u8]) {
    let m = parse_mcfg_slice(raw);
    pprintln!("MCFG: {} PCIe ECAM segment(s)", m.ecam_count);
    for e in m.ecams.iter().take(m.ecam_count) {
        pprintln!(
            "  SEG {}: ecam_phys={:#x} buses={}..={}",
            e.segment,
            e.base_phys,
            e.start_bus,
            e.end_bus
        );
    }
}

fn show_hpet(raw: &[u8]) {
    if let Some(h) = parse_hpet_table(raw) {
        pprintln!(
            "HPET: num={} block_id={:#010x} base={:#x}({}) min_tick={} page_prot={}",
            h.hpet_number,
            h.event_timer_block_id,
            h.base_addr,
            gas_space_name(h.base_space),
            h.min_clock_tick,
            h.page_protection
        );
    }
}

fn show_ecdt(raw: &[u8]) {
    if let Some(e) = parse_ecdt_table(raw) {
        pprintln!(
            "ECDT: cmd={:#x}({}) data={:#x}({}) uid={} gpe_bit={:#x} path={}",
            e.ec_control_addr,
            gas_space_name(e.ec_control_space),
            e.ec_data_addr,
            gas_space_name(e.ec_data_space),
            e.uid,
            e.gpe_bit,
            e.ec_id_str()
        );
    }
}

fn show_wdat(raw: &[u8]) {
    if let Some(w) = parse_wdat_table(raw) {
        pprintln!(
            "WDAT: period_ms={} count={}..={} flags={:#x} actions={}",
            w.timer_period_ms,
            w.min_count,
            w.max_count,
            w.flags,
            w.entry_count
        );
        for e in w.entries.iter().take(w.entry_count) {
            pprintln!(
                "  action={:#04x} instr={:#04x} space={}({}) addr={:#x} off={} width={} val={:#x} mask={:#x}",
                e.action,
                e.instruction,
                e.gas_space,
                gas_space_name(e.gas_space),
                e.addr,
                e.bit_offset,
                e.bit_width,
                e.value,
                e.mask
            );
        }
    }
}

fn show_bgrt(raw: &[u8]) {
    if let Some(b) = parse_bgrt_table(raw) {
        pprintln!(
            "BGRT: ver={} status={:#x} type={} image_phys={:#x} offset=({},{})",
            b.version,
            b.status,
            b.image_type,
            b.image_phys,
            b.offset_x,
            b.offset_y
        );
    }
}

fn is_aml_lead(b: u8) -> bool {
    b.is_ascii_uppercase() || b == b'_'
}

fn is_aml_name_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
}

fn is_aml_name4(s: &[u8]) -> bool {
    s.len() >= 4 && is_aml_lead(s[0]) && is_aml_name_char(s[1]) && is_aml_name_char(s[2]) && is_aml_name_char(s[3])
}

fn decode_eisa_id(val: u32) -> String {
    let be = val.swap_bytes();
    let c1 = (((be >> 26) & 0x1F) as u8).saturating_add(0x40) as char;
    let c2 = (((be >> 21) & 0x1F) as u8).saturating_add(0x40) as char;
    let c3 = (((be >> 16) & 0x1F) as u8).saturating_add(0x40) as char;
    let prod = (be & 0xFFFF) as u16;
    format!("{c1}{c2}{c3}{prod:04X}")
}

fn decode_aml_int(aml: &[u8], pos: usize) -> Option<(u64, usize)> {
    let op = *aml.get(pos)?;
    match op {
        0x00 => Some((0, pos + 1)),
        0x01 => Some((1, pos + 1)),
        0x0A => Some((*aml.get(pos + 1)? as u64, pos + 2)),
        0x0B => {
            let b = aml.get(pos + 1..pos + 3)?;
            Some((u16::from_le_bytes([b[0], b[1]]) as u64, pos + 3))
        }
        0x0C => {
            let b = aml.get(pos + 1..pos + 5)?;
            Some((u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64, pos + 5))
        }
        0x0E => {
            let b = aml.get(pos + 1..pos + 9)?;
            Some((
                u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
                pos + 9,
            ))
        }
        _ => None,
    }
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    for i in 0..=h.len() - n.len() {
        if h[i..i + n.len()]
            .iter()
            .zip(n.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return true;
        }
    }
    false
}

fn scan_aml_table(label: &str, raw: &[u8], filter: &str) {
    if raw.len() <= 36 {
        return;
    }
    let aml = &raw[36..];
    let mut hids: Vec<(usize, String)> = Vec::new();
    let mut regions: Vec<String> = Vec::new();
    let mut methods: Vec<String> = Vec::new();
    let mut last_dev = String::from("?");

    let mut i = 0usize;
    while i + 5 < aml.len() {
        // DeviceOp: 0x5B 0x82 PkgLength NameSeg
        if aml[i] == 0x5B && aml[i + 1] == 0x82 {
            let lead = aml[i + 2];
            let pkg_bytes = 1 + ((lead >> 6) as usize);
            let name_pos = i + 2 + pkg_bytes;
            if name_pos + 4 <= aml.len() && is_aml_name4(&aml[name_pos..name_pos + 4]) {
                if let Ok(dn) = core::str::from_utf8(&aml[name_pos..name_pos + 4]) {
                    last_dev = String::from(dn);
                }
            }
        }

        // OpRegionOp: 0x5B 0x80 NameSeg RegionSpace RegionOffset RegionLen
        if aml[i] == 0x5B && aml[i + 1] == 0x80 && i + 7 < aml.len() && is_aml_name4(&aml[i + 2..i + 6]) {
            if let Ok(rname) = core::str::from_utf8(&aml[i + 2..i + 6]) {
                let space = aml[i + 6];
                let (off_str, next_pos) = match decode_aml_int(aml, i + 7) {
                    Some((v, np)) => (format!("{v:#x}"), np),
                    None => (String::from("expr"), i + 8),
                };
                let len_str = match decode_aml_int(aml, next_pos) {
                    Some((v, _)) => format!("{v:#x}"),
                    None => String::from("expr"),
                };
                let line = format!(
                    "  OpRegion {rname} dev={last_dev} space={}({space}) off={off_str} len={len_str} @aml+{i:#x}",
                    gas_space_name(space)
                );
                if contains_ci(&line, filter) {
                    regions.push(line);
                }
            }
        }

        // NameOp (0x08) "_HID"
        if aml[i] == 0x08 && i + 6 < aml.len() && &aml[i + 1..i + 5] == b"_HID" {
            let val_pos = i + 5;
            let decoded = if aml[val_pos] == 0x0D {
                let end = aml[val_pos + 1..]
                    .iter()
                    .position(|&b| b == 0)
                    .map_or((val_pos + 1).min(aml.len()), |p| val_pos + 1 + p);
                String::from(core::str::from_utf8(&aml[val_pos + 1..end]).unwrap_or("?"))
            } else if let Some((v, _)) = decode_aml_int(aml, val_pos) {
                if v <= u32::MAX as u64 {
                    decode_eisa_id(v as u32)
                } else {
                    format!("{v:#x}")
                }
            } else {
                String::from("?")
            };
            let line = format!("  _HID {decoded:<10} dev={last_dev} @aml+{i:#x}");
            if contains_ci(&line, filter) {
                hids.push((i, line));
            }
        }

        // MethodOp (0x14 PkgLength NameSeg)
        if aml[i] == 0x14 && i + 6 < aml.len() {
            let lead = aml[i + 1];
            let pkg_bytes = 1 + ((lead >> 6) as usize);
            let name_pos = i + 1 + pkg_bytes;
            if name_pos + 4 <= aml.len() && is_aml_name4(&aml[name_pos..name_pos + 4]) {
                if let Ok(mname) = core::str::from_utf8(&aml[name_pos..name_pos + 4]) {
                    let interesting = mname.starts_with("_Q")
                        || matches!(
                            mname,
                            "_REG" | "_INI" | "_STA" | "_BST" | "_BIF" | "_BIX" | "_GPE" | "_PTS" | "_WAK" | "_CRS"
                        )
                        || (!filter.is_empty() && contains_ci(mname, filter));
                    if interesting {
                        let flags = aml.get(name_pos + 4).copied().unwrap_or(0);
                        let line = format!(
                            "  Method {mname} dev={last_dev} args={} @aml+{i:#x}",
                            flags & 0x7
                        );
                        if contains_ci(&line, filter) {
                            methods.push(line);
                        }
                    }
                }
            }
        }
        i += 1;
    }

    if !hids.is_empty() || !regions.is_empty() || !methods.is_empty() {
        pprintln!(
            "=== {label} ({} bytes AML): {} _HID, {} OpRegion, {} Methods ===",
            aml.len(),
            hids.len(),
            regions.len(),
            methods.len()
        );
        for (_, l) in hids.iter().take(128) {
            pprintln!("{l}");
        }
        for l in regions.iter().take(128) {
            pprintln!("{l}");
        }
        for l in methods.iter().take(128) {
            pprintln!("{l}");
        }
    }
}

fn dump_hex(bytes: &[u8], max_bytes: usize) {
    let limit = bytes.len().min(max_bytes);
    let mut off = 0usize;
    while off < limit {
        let mut line = format!("{off:06x}: ");
        let end = (off + 16).min(limit);
        for b in &bytes[off..end] {
            line.push_str(&format!("{b:02x} "));
        }
        for _ in end..(off + 16) {
            line.push_str("   ");
        }
        line.push('|');
        for &b in &bytes[off..end] {
            let ch = if (0x20..=0x7E).contains(&b) { b as char } else { '.' };
            line.push(ch);
        }
        line.push('|');
        pprintln!("{line}");
        off += 16;
    }
    if bytes.len() > limit {
        pprintln!("... ({} more bytes; use -o <file> to dump full table)", bytes.len() - limit);
    }
}

fn cmd_info(tables: &[AcpiTableSummary]) {
    if let Some((_, rsdp)) = find_table(tables, "RSDP", 0) {
        let oem = core::str::from_utf8(&rsdp.oem_id).unwrap_or("").trim();
        pprintln!(
            "RSDP: rev={} oem='{}' phys={:#x} len={} csum={}",
            rsdp.revision,
            oem,
            rsdp.phys_addr,
            rsdp.length,
            if rsdp.checksum_ok != 0 { "ok" } else { "BAD" }
        );
    }
    for sig in ["FACP", "APIC", "MCFG", "HPET", "ECDT", "WDAT", "BGRT"] {
        if let Some((idx, t)) = find_table(tables, sig, 0) {
            let raw = read_full_table(idx, t.length);
            match sig {
                "FACP" => show_fadt(&raw),
                "APIC" => show_madt(&raw),
                "MCFG" => show_mcfg(&raw),
                "HPET" => show_hpet(&raw),
                "ECDT" => show_ecdt(&raw),
                "WDAT" => show_wdat(&raw),
                "BGRT" => show_bgrt(&raw),
                _ => {}
            }
        }
    }
    let ssdt_count = tables.iter().filter(|t| &t.signature == b"SSDT").count();
    let dsdt_len = find_table(tables, "DSDT", 0).map_or(0, |(_, t)| t.length);
    pprintln!("AML: DSDT={} bytes, SSDT tables={}", dsdt_len, ssdt_count);
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let sub = args.get(1).map_or("list", |s| s.as_str());
    if sub == "-h" || sub == "--help" {
        print_usage();
        posix::exit(0);
    }

    let tables = load_table_list();
    match sub {
        "list" | "-l" => cmd_list(&tables),
        "info" | "-i" => cmd_info(&tables),
        "show" => {
            let Some(sig) = args.get(2) else {
                pprintln!("acpi show: missing table signature");
                posix::exit(2);
            };
            let inst = args.get(3).and_then(|s| s.parse::<u8>().ok()).unwrap_or(0);
            let Some((idx, t)) = find_table(&tables, sig, inst) else {
                pprintln!("acpi show: table {sig}[{inst}] not found");
                posix::exit(1);
            };
            let raw = read_full_table(idx, t.length);
            let sname = core::str::from_utf8(&t.signature).unwrap_or("????");
            let oem = core::str::from_utf8(&t.oem_id).unwrap_or("").trim();
            let tid = core::str::from_utf8(&t.oem_table_id).unwrap_or("").trim();
            pprintln!(
                "Table {sname}[{}] rev={} len={} phys={:#x} oem='{}' id='{}' csum={}",
                t.instance,
                t.revision,
                t.length,
                t.phys_addr,
                oem,
                tid,
                if t.checksum_ok != 0 { "ok" } else { "BAD" }
            );
            match sname {
                "FACP" => show_fadt(&raw),
                "APIC" => show_madt(&raw),
                "MCFG" => show_mcfg(&raw),
                "HPET" => show_hpet(&raw),
                "ECDT" => show_ecdt(&raw),
                "WDAT" => show_wdat(&raw),
                "BGRT" => show_bgrt(&raw),
                "DSDT" | "SSDT" => scan_aml_table(sname, &raw, ""),
                _ => dump_hex(&raw, 512),
            }
        }
        "aml" => {
            let target = args.get(2).map_or("DSDT", |s| s.as_str());
            if target.eq_ignore_ascii_case("all") {
                let filter = args.get(3).map_or("", |s| s.as_str());
                for (idx, t) in tables.iter().enumerate() {
                    if &t.signature == b"DSDT" || &t.signature == b"SSDT" {
                        let raw = read_full_table(idx, t.length);
                        let lbl = format!(
                            "{}[{}]",
                            core::str::from_utf8(&t.signature).unwrap_or("?"),
                            t.instance
                        );
                        scan_aml_table(&lbl, &raw, filter);
                    }
                }
            } else {
                let (inst, filter) = match args.get(3) {
                    Some(s) if s.parse::<u8>().is_ok() => (
                        s.parse::<u8>().unwrap_or(0),
                        args.get(4).map_or("", |f| f.as_str()),
                    ),
                    Some(s) => (0, s.as_str()),
                    None => (0, ""),
                };
                let Some((idx, t)) = find_table(&tables, target, inst) else {
                    pprintln!("acpi aml: table {target}[{inst}] not found");
                    posix::exit(1);
                };
                let raw = read_full_table(idx, t.length);
                let lbl = format!(
                    "{}[{}]",
                    core::str::from_utf8(&t.signature).unwrap_or("?"),
                    t.instance
                );
                scan_aml_table(&lbl, &raw, filter);
            }
        }
        "battery" | "bat" => {
            match posix::read_file_to_string("/proc/battery") {
                Ok(text) => {
                    let mut present = false;
                    for line in text.lines() {
                        if line.trim() == "present: 1" {
                            present = true;
                        }
                    }
                    if !present {
                        pprintln!("No ACPI battery present");
                    } else {
                        for line in text.lines() {
                            pprintln!("{line}");
                        }
                    }
                }
                Err(_) => pprintln!("No ACPI battery present"),
            }
        }
        "dump" => {
            let Some(sig) = args.get(2) else {
                pprintln!("acpi dump: missing table signature");
                posix::exit(2);
            };
            let mut inst = 0u8;
            let mut out_path: Option<&str> = None;
            let mut force_hex = false;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "-o" if i + 1 < args.len() => {
                        out_path = Some(args[i + 1].as_str());
                        i += 2;
                    }
                    "--hex" => {
                        force_hex = true;
                        i += 1;
                    }
                    s => {
                        if let Ok(v) = s.parse::<u8>() {
                            inst = v;
                        }
                        i += 1;
                    }
                }
            }
            let Some((idx, t)) = find_table(&tables, sig, inst) else {
                pprintln!("acpi dump: table {sig}[{inst}] not found");
                posix::exit(1);
            };
            let raw = read_full_table(idx, t.length);
            if let Some(path) = out_path {
                let fd = posix::open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
                if fd < 0 {
                    pprintln!("acpi dump: cannot open '{path}' for writing (err={fd})");
                    posix::exit(1);
                }
                let mut off = 0usize;
                while off < raw.len() {
                    let chunk = (raw.len() - off).min(4096);
                    let w = posix::write(fd, &raw[off..off + chunk]);
                    if w <= 0 {
                        let _ = posix::close(fd);
                        pprintln!("acpi dump: short write to '{path}'");
                        posix::exit(1);
                    }
                    off += w as usize;
                }
                let _ = posix::close(fd);
                pprintln!(
                    "Wrote {} bytes of {}[{}] to {path}",
                    raw.len(),
                    core::str::from_utf8(&t.signature).unwrap_or("?"),
                    t.instance
                );
            } else if force_hex || raw.len() <= 4096 {
                dump_hex(&raw, 4096);
            } else {
                dump_hex(&raw, 1024);
            }
        }
        other => {
            pprintln!("acpi: unknown subcommand '{other}'");
            print_usage();
            posix::exit(2);
        }
    }
    posix::exit(0);
}
