//! UEFI NVRAM variable inspection and management utility (`/bin/efivar`).
//!
//! Invokes the microkernel `SYS_EFI_VAR` Runtime Services bridge (`CAP_PERF_READER`)
//! to list, inspect, decode UEFI Boot Manager options, query NVRAM storage space,
//! and (as host root with `CapRights::CONTROL`) create, update, or delete variables.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::CAP_PERF_READER;
use corgos_abi::efi::*;
use corgos_abi::posix::O_RDONLY;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn print_usage() {
    pprintln!("Usage: efivar <subcommand> [options]");
    pprintln!("  list [-g GUID] [--filter SUB]          List UEFI NVRAM variables (default)");
    pprintln!("  info                                   Query UEFI NVRAM storage usage");
    pprintln!("  boot                                   Show UEFI BootOrder, BootCurrent, BootNext, and BootXXXX");
    pprintln!("  bootnext <XXXX|clear> [--force]        Set or clear one-shot UEFI BootNext (root only)");
    pprintln!("  bootorder <XXXX,YYYY,...> [--force]    Set UEFI BootOrder sequence (root only)");
    pprintln!("  get <NAME> [-g GUID] [--hex|--str|--raw]  Read a UEFI variable");
    pprintln!("  set <NAME> [-g GUID] [--attr HEX] (--str S | --u16 N | --hex H | --file F)");
    pprintln!("  delete <NAME> [-g GUID] [--force]      Delete a UEFI variable (root only)");
    pprintln!("GUID aliases: global, corgos, sec, ms, shim, systemd, or UUID xxxxxxxx-xxxx-...");
}

fn fmt_attrs(attrs: u32) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if attrs & EFI_VARIABLE_NON_VOLATILE != 0 {
        parts.push("NV");
    }
    if attrs & EFI_VARIABLE_BOOTSERVICE_ACCESS != 0 {
        parts.push("BS");
    }
    if attrs & EFI_VARIABLE_RUNTIME_ACCESS != 0 {
        parts.push("RT");
    }
    if attrs & EFI_VARIABLE_HARDWARE_ERROR_RECORD != 0 {
        parts.push("HR");
    }
    if attrs & EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS != 0 {
        parts.push("AW");
    }
    if attrs & EFI_VARIABLE_TIME_BASED_AUTH_WRITE != 0 {
        parts.push("AT");
    }
    if attrs & EFI_VARIABLE_APPEND_WRITE != 0 {
        parts.push("AP");
    }
    if parts.is_empty() {
        format!("{attrs:#x}")
    } else {
        parts.join("+")
    }
}

fn guid_display(g: &[u8; 16]) -> String {
    if let Some(lbl) = known_guid_label(g) {
        String::from(lbl)
    } else {
        let f = format_guid(g);
        String::from(core::str::from_utf8(&f).unwrap_or("?"))
    }
}

fn utf16le_to_string(bytes: &[u8]) -> String {
    let mut s = String::new();
    let mut i = 0usize;
    while i + 2 <= bytes.len() {
        let code = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        if code == 0 {
            break;
        }
        if let Some(ch) = char::from_u32(code as u32) {
            s.push(ch);
        } else {
            s.push('?');
        }
        i += 2;
    }
    s
}

fn parse_hex_bytes(s: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b':' && *b != b'-')
        .collect();
    if cleaned.len() % 2 != 0 {
        return None;
    }
    let hex_val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let mut i = 0usize;
    while i < cleaned.len() {
        let hi = hex_val(cleaned[i])?;
        let lo = hex_val(cleaned[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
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

fn dump_hex(bytes: &[u8]) {
    let mut off = 0usize;
    while off < bytes.len() {
        let end = (off + 16).min(bytes.len());
        let mut line = format!("{off:04x}: ");
        for b in &bytes[off..end] {
            line.push_str(&format!("{b:02x} "));
        }
        for _ in end..(off + 16) {
            line.push_str("   ");
        }
        line.push('|');
        for &b in &bytes[off..end] {
            line.push(if (0x20..=0x7E).contains(&b) { b as char } else { '.' });
        }
        line.push('|');
        pprintln!("{line}");
        off += 16;
    }
}

fn resolve_var_guid(name: &str, explicit: Option<[u8; 16]>) -> Option<[u8; 16]> {
    if let Some(g) = explicit {
        return Some(g);
    }
    // Search live NVRAM variables for an exact name match first.
    let mut nbuf = [0u8; 256];
    let mut clen = 0usize;
    let mut guid = [0u8; 16];
    for _ in 0..512 {
        let Ok((st, nlen)) = sys::efi_var_next(CAP_PERF_READER, &mut nbuf, clen, &mut guid) else {
            break;
        };
        if st != EFI_SUCCESS || nlen == 0 {
            break;
        }
        clen = nlen;
        if &nbuf[..nlen] == name.as_bytes() {
            return Some(guid);
        }
    }
    Some(EFI_GLOBAL_VARIABLE_GUID)
}

fn cmd_info() {
    match sys::efi_var_query_info(CAP_PERF_READER, EFI_VARIABLE_DEFAULT_NV_BS_RT) {
        Ok(info) => {
            if info.supported == 0 {
                pprintln!(
                    "UEFI Runtime Variable Services unavailable ({})",
                    efi_status_name(info.efi_status)
                );
                posix::exit(1);
            }
            let used = info
                .max_storage_bytes
                .saturating_sub(info.remaining_storage_bytes);
            pprintln!("UEFI NVRAM Storage (NV+BS+RT):");
            pprintln!("  Max storage:       {} bytes ({} KiB)", info.max_storage_bytes, info.max_storage_bytes / 1024);
            pprintln!("  Used storage:      {} bytes ({} KiB)", used, used / 1024);
            pprintln!("  Remaining storage: {} bytes ({} KiB)", info.remaining_storage_bytes, info.remaining_storage_bytes / 1024);
            pprintln!("  Max single var:    {} bytes ({} KiB)", info.max_variable_bytes, info.max_variable_bytes / 1024);
        }
        Err(_) => {
            pprintln!("efivar: SYS_EFI_VAR unavailable");
            posix::exit(1);
        }
    }
}

fn cmd_list(guid_filter: Option<[u8; 16]>, name_filter: &str) {
    let mut nbuf = [0u8; 256];
    let mut clen = 0usize;
    let mut guid = [0u8; 16];
    let mut val_buf = vec![0u8; EFI_VAR_MAX_DATA_BYTES];
    let mut shown = 0usize;

    pprintln!("{:<32} {:<36} {:<11} {:>6}", "NAME", "GUID", "ATTRS", "BYTES");
    for _ in 0..512 {
        let Ok((st, nlen)) = sys::efi_var_next(CAP_PERF_READER, &mut nbuf, clen, &mut guid) else {
            pprintln!("efivar: SYS_EFI_VAR failed");
            posix::exit(1);
        };
        if st == EFI_NOT_FOUND {
            break;
        }
        if st == EFI_UNSUPPORTED {
            pprintln!("efivar: UEFI Runtime Services not available");
            posix::exit(1);
        }
        if st != EFI_SUCCESS || nlen == 0 {
            pprintln!("efivar: enumeration stopped ({})", efi_status_name(st));
            break;
        }
        clen = nlen;
        let name = core::str::from_utf8(&nbuf[..nlen]).unwrap_or("?");
        if let Some(gf) = guid_filter {
            if guid != gf {
                continue;
            }
        }
        if !contains_ci(name, name_filter) {
            continue;
        }
        let (attrs, size) = match sys::efi_var_get(CAP_PERF_READER, &nbuf[..nlen], &guid, &mut val_buf) {
            Ok((_, a, sz)) => (a, sz),
            Err(_) => (0, 0),
        };
        let gtxt = guid_display(&guid);
        pprintln!("{:<32} {:<36} {:<11} {:>6}", name, gtxt, fmt_attrs(attrs), size);
        shown += 1;
    }
    pprintln!("Total: {shown} variables");
}

fn read_global_var(name: &str) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; EFI_VAR_MAX_DATA_BYTES];
    let (st, _, len) = sys::efi_var_get(CAP_PERF_READER, name.as_bytes(), &EFI_GLOBAL_VARIABLE_GUID, &mut buf).ok()?;
    if st != EFI_SUCCESS {
        return None;
    }
    buf.truncate(len.min(buf.len()));
    Some(buf)
}

fn parse_boot_num(s: &str) -> Option<u16> {
    let trimmed = s
        .strip_prefix("Boot")
        .or_else(|| s.strip_prefix("boot"))
        .or_else(|| s.strip_prefix("0x"))
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if trimmed.is_empty() || trimmed.len() > 4 {
        return None;
    }
    u16::from_str_radix(trimmed, 16).ok()
}

fn print_boot_entry(num: u16, extra: bool) {
    let name = format!("Boot{num:04X}");
    let Some(raw) = read_global_var(&name) else {
        return;
    };
    let tag = if extra { " [not in BootOrder]" } else { "" };
    if let Some(opt) = parse_load_option(&raw) {
        let desc = utf16le_to_string(opt.desc_utf16_bytes);
        let active = if opt.active { "*" } else { " " };
        let mut detail = String::new();
        if let Some((part, pguid)) = find_device_path_gpt(opt.device_path) {
            let gf = format_guid(&pguid);
            let gs = core::str::from_utf8(&gf).unwrap_or("?");
            detail.push_str(&format!(" HD({part},GPT,{gs})"));
        }
        if let Some(fp) = find_device_path_file_utf16(opt.device_path) {
            detail.push_str(&format!(" File({})", utf16le_to_string(fp)));
        }
        pprintln!("{name}{active} {desc}{detail}{tag}");
    } else {
        pprintln!("{name}  ({} bytes raw){tag}", raw.len());
    }
}

fn cmd_boot() {
    if let Some(v) = read_global_var("BootCurrent") {
        if v.len() >= 2 {
            pprintln!("BootCurrent: {:04X}", u16::from_le_bytes([v[0], v[1]]));
        }
    }
    if let Some(v) = read_global_var("BootNext") {
        if v.len() >= 2 {
            pprintln!("BootNext:    {:04X}", u16::from_le_bytes([v[0], v[1]]));
        }
    }
    if let Some(v) = read_global_var("Timeout") {
        if v.len() >= 2 {
            pprintln!("Timeout:     {} seconds", u16::from_le_bytes([v[0], v[1]]));
        }
    }
    if let Some(v) = read_global_var("SecureBoot") {
        if !v.is_empty() {
            pprintln!("SecureBoot:  {}", if v[0] != 0 { "enabled" } else { "disabled" });
        }
    }
    if let Some(v) = read_global_var("SetupMode") {
        if !v.is_empty() {
            pprintln!("SetupMode:   {}", if v[0] != 0 { "setup" } else { "user" });
        }
    }

    let mut order: Vec<u16> = Vec::new();
    if let Some(v) = read_global_var("BootOrder") {
        let mut s = String::from("BootOrder:   ");
        let mut i = 0usize;
        while i + 2 <= v.len() {
            let num = u16::from_le_bytes([v[i], v[i + 1]]);
            order.push(num);
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("{num:04X}"));
            i += 2;
        }
        pprintln!("{s}");
    }

    for &num in &order {
        print_boot_entry(num, false);
    }

    // Also list any `BootXXXX` entries present in NVRAM outside `BootOrder` (e.g. one-shot entries).
    let mut extras: Vec<u16> = Vec::new();
    let mut nbuf = [0u8; 256];
    let mut clen = 0usize;
    let mut guid = [0u8; 16];
    for _ in 0..512 {
        let Ok((st, nlen)) = sys::efi_var_next(CAP_PERF_READER, &mut nbuf, clen, &mut guid) else {
            break;
        };
        if st != EFI_SUCCESS || nlen == 0 {
            break;
        }
        clen = nlen;
        if guid == EFI_GLOBAL_VARIABLE_GUID && nlen == 8 && &nbuf[..4] == b"Boot" {
            if let Ok(hex) = core::str::from_utf8(&nbuf[4..8]) {
                if let Ok(num) = u16::from_str_radix(hex, 16) {
                    if !order.contains(&num) && !extras.contains(&num) {
                        extras.push(num);
                    }
                }
            }
        }
    }
    extras.sort_unstable();
    for num in extras {
        print_boot_entry(num, true);
    }
}

fn cmd_bootnext(arg: &str, force: bool) {
    if posix::geteuid() != 0 {
        pprintln!("efivar bootnext: operation not permitted (root required)");
        posix::exit(1);
    }
    if arg == "clear" || arg == "none" || arg == "delete" {
        match sys::efi_var_set(CAP_PERF_READER, b"BootNext", &EFI_GLOBAL_VARIABLE_GUID, 0, &[]) {
            Ok(EFI_SUCCESS) => pprintln!("Cleared UEFI BootNext"),
            Ok(EFI_NOT_FOUND) => pprintln!("UEFI BootNext was not set"),
            Ok(st) => {
                pprintln!("efivar bootnext: firmware returned {}", efi_status_name(st));
                posix::exit(1);
            }
            Err(_) => {
                pprintln!("efivar bootnext: kernel rejected SYS_EFI_VAR (capability/permission denied)");
                posix::exit(1);
            }
        }
        return;
    }
    let Some(num) = parse_boot_num(arg) else {
        pprintln!("efivar bootnext: invalid boot entry '{arg}' (expected 4-digit hex e.g. 0002 or 'clear')");
        posix::exit(2);
    };
    let entry_name = format!("Boot{num:04X}");
    if !force && read_global_var(&entry_name).is_none() {
        pprintln!("efivar bootnext: {entry_name} does not exist in UEFI NVRAM (pass --force to override)");
        posix::exit(1);
    }
    let val = num.to_le_bytes();
    match sys::efi_var_set(
        CAP_PERF_READER,
        b"BootNext",
        &EFI_GLOBAL_VARIABLE_GUID,
        EFI_VARIABLE_DEFAULT_NV_BS_RT,
        &val,
    ) {
        Ok(EFI_SUCCESS) => pprintln!("Set UEFI BootNext = {num:04X} ({entry_name})"),
        Ok(st) => {
            pprintln!("efivar bootnext: firmware returned {}", efi_status_name(st));
            posix::exit(1);
        }
        Err(_) => {
            pprintln!("efivar bootnext: kernel rejected SYS_EFI_VAR (capability/permission denied)");
            posix::exit(1);
        }
    }
}

fn cmd_bootorder(spec: &str, force: bool) {
    if posix::geteuid() != 0 {
        pprintln!("efivar bootorder: operation not permitted (root required)");
        posix::exit(1);
    }
    let mut nums: Vec<u16> = Vec::new();
    for tok in spec.split(',') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let Some(n) = parse_boot_num(t) else {
            pprintln!("efivar bootorder: invalid boot entry '{t}'");
            posix::exit(2);
        };
        if !force && read_global_var(&format!("Boot{n:04X}")).is_none() {
            pprintln!("efivar bootorder: Boot{n:04X} does not exist in UEFI NVRAM (pass --force to override)");
            posix::exit(1);
        }
        if !nums.contains(&n) {
            nums.push(n);
        }
    }
    if nums.is_empty() {
        pprintln!("efivar bootorder: at least one boot entry is required");
        posix::exit(2);
    }
    let mut payload = Vec::with_capacity(nums.len() * 2);
    for &n in &nums {
        payload.extend_from_slice(&n.to_le_bytes());
    }
    match sys::efi_var_set(
        CAP_PERF_READER,
        b"BootOrder",
        &EFI_GLOBAL_VARIABLE_GUID,
        EFI_VARIABLE_DEFAULT_NV_BS_RT,
        &payload,
    ) {
        Ok(EFI_SUCCESS) => {
            let formatted: Vec<String> = nums.iter().map(|n| format!("{n:04X}")).collect();
            pprintln!("Set UEFI BootOrder = {}", formatted.join(","));
        }
        Ok(st) => {
            pprintln!("efivar bootorder: firmware returned {}", efi_status_name(st));
            posix::exit(1);
        }
        Err(_) => {
            pprintln!("efivar bootorder: kernel rejected SYS_EFI_VAR (capability/permission denied)");
            posix::exit(1);
        }
    }
}

fn cmd_get(name: &str, explicit_guid: Option<[u8; 16]>, mode: &str) {
    let guid = resolve_var_guid(name, explicit_guid).unwrap_or(EFI_GLOBAL_VARIABLE_GUID);
    let mut buf = vec![0u8; EFI_VAR_MAX_DATA_BYTES];
    let Ok((st, attrs, reported_len)) =
        sys::efi_var_get(CAP_PERF_READER, name.as_bytes(), &guid, &mut buf)
    else {
        pprintln!("efivar get: SYS_EFI_VAR failed");
        posix::exit(1);
    };
    if st != EFI_SUCCESS {
        pprintln!(
            "efivar get: {name} ({}) failed: {} (reported_len={reported_len})",
            guid_display(&guid),
            efi_status_name(st)
        );
        posix::exit(1);
    }
    let data = &buf[..reported_len.min(buf.len())];
    if mode == "raw" {
        let mut off = 0usize;
        while off < data.len() {
            let w = posix::write(1, &data[off..(off + 4096).min(data.len())]);
            if w <= 0 {
                break;
            }
            off += w as usize;
        }
        return;
    }
    let gf = format_guid(&guid);
    let gstr = core::str::from_utf8(&gf).unwrap_or("?");
    pprintln!(
        "Name:  {name}\nGUID:  {gstr} ({})\nAttrs: {:#x} ({})\nSize:  {} bytes",
        guid_display(&guid),
        attrs,
        fmt_attrs(attrs),
        data.len()
    );
    if mode == "str" {
        if let Ok(s) = core::str::from_utf8(data) {
            pprintln!("{s}");
        } else {
            pprintln!("{}", utf16le_to_string(data));
        }
    } else if mode == "hex" {
        dump_hex(data);
    } else {
        if data.len() == 2 {
            let v = u16::from_le_bytes([data[0], data[1]]);
            pprintln!("u16:   {v} ({v:#06x})");
        } else if data.len() == 4 {
            let v = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            pprintln!("u32:   {v} ({v:#010x})");
        }
        dump_hex(data);
    }
}

fn read_file_bytes(path: &str) -> Vec<u8> {
    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        pprintln!("efivar set: cannot open '{path}' (err={fd})");
        posix::exit(1);
    }
    let mut out = Vec::new();
    let mut chunk = [0u8; 1024];
    while out.len() < EFI_VAR_MAX_DATA_BYTES {
        let n = posix::read(fd, &mut chunk);
        if n <= 0 {
            break;
        }
        let take = (n as usize).min(EFI_VAR_MAX_DATA_BYTES - out.len());
        out.extend_from_slice(&chunk[..take]);
    }
    let _ = posix::close(fd);
    out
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

    match sub {
        "list" | "-l" => {
            let mut guid_filter = None;
            let mut name_filter = "";
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "-g" | "--guid" if i + 1 < args.len() => {
                        guid_filter = parse_guid(&args[i + 1]);
                        if guid_filter.is_none() {
                            pprintln!("efivar: invalid GUID '{}'", args[i + 1]);
                            posix::exit(2);
                        }
                        i += 2;
                    }
                    "--filter" if i + 1 < args.len() => {
                        name_filter = args[i + 1].as_str();
                        i += 2;
                    }
                    other => {
                        name_filter = other;
                        i += 1;
                    }
                }
            }
            cmd_list(guid_filter, name_filter);
        }
        "info" => cmd_info(),
        "boot" => cmd_boot(),
        "bootnext" => {
            let Some(arg) = args.get(2) else {
                pprintln!("efivar bootnext: missing boot number (e.g. 0002 or 'clear')");
                posix::exit(2);
            };
            let force = args.iter().skip(3).any(|a| a == "--force");
            cmd_bootnext(arg, force);
        }
        "bootorder" => {
            let Some(arg) = args.get(2) else {
                pprintln!("efivar bootorder: missing comma-separated boot list (e.g. 0003,0002)");
                posix::exit(2);
            };
            let force = args.iter().skip(3).any(|a| a == "--force");
            cmd_bootorder(arg, force);
        }
        "get" => {
            let Some(name) = args.get(2) else {
                pprintln!("efivar get: missing variable name");
                posix::exit(2);
            };
            let mut guid = None;
            let mut mode = "auto";
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "-g" | "--guid" if i + 1 < args.len() => {
                        guid = parse_guid(&args[i + 1]);
                        if guid.is_none() {
                            pprintln!("efivar: invalid GUID '{}'", args[i + 1]);
                            posix::exit(2);
                        }
                        i += 2;
                    }
                    "--hex" => {
                        mode = "hex";
                        i += 1;
                    }
                    "--str" => {
                        mode = "str";
                        i += 1;
                    }
                    "--raw" => {
                        mode = "raw";
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            cmd_get(name, guid, mode);
        }
        "set" => {
            if posix::geteuid() != 0 {
                pprintln!("efivar set: operation not permitted (root required)");
                posix::exit(1);
            }
            let Some(name) = args.get(2) else {
                pprintln!("efivar set: missing variable name");
                posix::exit(2);
            };
            let mut guid = CORGOS_VENDOR_GUID;
            let mut attrs = EFI_VARIABLE_DEFAULT_NV_BS_RT;
            let mut payload: Option<Vec<u8>> = None;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "-g" | "--guid" if i + 1 < args.len() => {
                        let Some(g) = parse_guid(&args[i + 1]) else {
                            pprintln!("efivar set: invalid GUID '{}'", args[i + 1]);
                            posix::exit(2);
                        };
                        guid = g;
                        i += 2;
                    }
                    "--attr" if i + 1 < args.len() => {
                        let s = args[i + 1].trim_start_matches("0x").trim_start_matches("0X");
                        let Ok(v) = u32::from_str_radix(s, 16) else {
                            pprintln!("efivar set: invalid hex --attr '{}'", args[i + 1]);
                            posix::exit(2);
                        };
                        attrs = v;
                        i += 2;
                    }
                    "--str" if i + 1 < args.len() => {
                        payload = Some(args[i + 1].as_bytes().to_vec());
                        i += 2;
                    }
                    "--u16" if i + 1 < args.len() => {
                        let s = args[i + 1].as_str();
                        let val = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                            u16::from_str_radix(h, 16).ok()
                        } else {
                            s.parse::<u16>().ok()
                        };
                        let Some(v) = val else {
                            pprintln!("efivar set: invalid u16 '{}'", args[i + 1]);
                            posix::exit(2);
                        };
                        payload = Some(v.to_le_bytes().to_vec());
                        i += 2;
                    }
                    "--hex" if i + 1 < args.len() => {
                        let Some(b) = parse_hex_bytes(&args[i + 1]) else {
                            pprintln!("efivar set: invalid hex bytes");
                            posix::exit(2);
                        };
                        payload = Some(b);
                        i += 2;
                    }
                    "--file" if i + 1 < args.len() => {
                        payload = Some(read_file_bytes(&args[i + 1]));
                        i += 2;
                    }
                    other => {
                        pprintln!("efivar set: unknown option '{other}'");
                        posix::exit(2);
                    }
                }
            }
            let Some(data) = payload else {
                pprintln!("efivar set: specify one of --str, --u16, --hex, or --file");
                posix::exit(2);
            };
            match sys::efi_var_set(CAP_PERF_READER, name.as_bytes(), &guid, attrs, &data) {
                Ok(EFI_SUCCESS) => {
                    pprintln!(
                        "Set {name} ({}, attrs={:#x}, {} bytes)",
                        guid_display(&guid),
                        attrs,
                        data.len()
                    );
                }
                Ok(st) => {
                    pprintln!("efivar set: firmware returned {}", efi_status_name(st));
                    posix::exit(1);
                }
                Err(_) => {
                    pprintln!("efivar set: kernel rejected SYS_EFI_VAR (capability/permission denied)");
                    posix::exit(1);
                }
            }
        }
        "delete" | "del" | "rm" => {
            if posix::geteuid() != 0 {
                pprintln!("efivar delete: operation not permitted (root required)");
                posix::exit(1);
            }
            let Some(name) = args.get(2) else {
                pprintln!("efivar delete: missing variable name");
                posix::exit(2);
            };
            let mut guid = CORGOS_VENDOR_GUID;
            let mut force = false;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "-g" | "--guid" if i + 1 < args.len() => {
                        let Some(g) = parse_guid(&args[i + 1]) else {
                            pprintln!("efivar delete: invalid GUID '{}'", args[i + 1]);
                            posix::exit(2);
                        };
                        guid = g;
                        i += 2;
                    }
                    "--force" => {
                        force = true;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            let critical = matches!(name.as_str(), "PK" | "KEK" | "db" | "dbx" | "BootOrder");
            if critical && !force {
                pprintln!("efivar delete: refusing to delete critical firmware variable '{name}' without --force");
                posix::exit(1);
            }
            match sys::efi_var_set(CAP_PERF_READER, name.as_bytes(), &guid, 0, &[]) {
                Ok(EFI_SUCCESS) => pprintln!("Deleted {name} ({})", guid_display(&guid)),
                Ok(st) => {
                    pprintln!("efivar delete: firmware returned {}", efi_status_name(st));
                    posix::exit(1);
                }
                Err(_) => {
                    pprintln!("efivar delete: kernel rejected SYS_EFI_VAR");
                    posix::exit(1);
                }
            }
        }
        other => {
            pprintln!("efivar: unknown subcommand '{other}'");
            print_usage();
            posix::exit(2);
        }
    }
    posix::exit(0);
}
