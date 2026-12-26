//! System information utility (`/bin/fetch`) with Cardigan Corgi ASCII art.
//!
//! Collects live microkernel, CPU, display, memory, storage, network, and theme
//! telemetry via `SYS_SYSINFO`, `/proc/*`, and `posix::net_stat`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::boot::{ARCH_AARCH64_V8_4, ARCH_X86_64_V2, ARCH_X86_64_V3};
use corgos_abi::posix::O_RDONLY;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn read_proc_text(path: &str) -> String {
    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return String::new();
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = posix::read(fd, &mut buf);
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
        if out.len() >= 16384 {
            break;
        }
    }
    posix::close(fd);
    String::from(core::str::from_utf8(&out).unwrap_or(""))
}

fn format_uptime(uptime_ns: u64) -> String {
    let total_sec = uptime_ns / 1_000_000_000;
    let days = total_sec / 86400;
    let hours = (total_sec % 86400) / 3600;
    let mins = (total_sec % 3600) / 60;
    let secs = total_sec % 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m {secs}s")
    } else if hours > 0 {
        format!("{hours}h {mins}m {secs}s")
    } else if mins > 0 {
        format!("{mins}m {secs}s")
    } else {
        format!("{secs}s")
    }
}

fn parse_display_summary() -> String {
    let gfx = read_proc_text("/proc/gfx");
    if !gfx.is_empty() {
        let mut dev = String::new();
        let mut res = String::new();
        let mut output = String::new();
        for line in gfx.lines() {
            let l = line.trim();
            if let Some(rest) = l.strip_prefix("device:") {
                dev = String::from(rest.trim());
            } else if let Some(rest) = l.strip_prefix("logical:") {
                res = String::from(rest.split_whitespace().next().unwrap_or(""));
            } else if let Some(rest) = l.strip_prefix("output:") {
                output = String::from(rest.trim());
            }
        }
        if !dev.is_empty() && !res.is_empty() {
            if !output.is_empty() {
                return format!("{dev} ({res}, {output})");
            }
            return format!("{dev} ({res})");
        }
    }
    let info = sys::sysinfo().unwrap_or_default();
    if info.fb_width > 0 && info.fb_height > 0 {
        format!("UEFI GOP {}x{}", info.fb_width, info.fb_height)
    } else {
        String::from("Serial / Headless")
    }
}

fn parse_blk_summary() -> String {
    let blk = read_proc_text("/proc/blk");
    let mut devs = Vec::new();
    for line in blk.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[0] != "NAME" {
            let name = cols[0];
            let size = cols[2];
            devs.push(format!("{name} ({size})"));
        }
    }
    if devs.is_empty() {
        String::from("initrd")
    } else {
        devs.join(", ")
    }
}

fn parse_net_summary() -> String {
    let raw = posix::net_stat(1).unwrap_or_default();
    let mut best_up: Option<String> = None;
    let mut any_hw: Option<String> = None;
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 || cols[0] != "IFACE" || cols[1] == "lo" {
            continue;
        }
        let name = cols[1];
        let state = cols[2];
        let cidr = cols[4];
        if state == "UP" && !cidr.starts_with("0.0.0.0") {
            let ip = cidr.split('/').next().unwrap_or(cidr);
            return format!("{name} ({ip})");
        }
        if state == "UP" && best_up.is_none() {
            best_up = Some(format!("{name} (dhcp-wait)"));
        } else if any_hw.is_none() {
            any_hw = Some(format!("{name} (no-carrier)"));
        }
    }
    best_up
        .or(any_hw)
        .unwrap_or_else(|| String::from("offline"))
}

fn parse_battery_summary() -> Option<String> {
    let raw = read_proc_text("/proc/battery");
    let mut present = false;
    let mut pct: Option<u32> = None;
    let mut state = String::new();
    let mut ac_online = false;
    for line in raw.lines() {
        let l = line.trim();
        if l == "present: 1" {
            present = true;
        } else if let Some(v) = l.strip_prefix("percent:") {
            pct = v.trim().parse::<u32>().ok();
        } else if let Some(v) = l.strip_prefix("state:") {
            state = String::from(v.trim());
        } else if l == "ac_online: 1" {
            ac_online = true;
        }
    }
    if !present {
        return None;
    }
    let p = pct?;
    let ac = if ac_online { ", AC" } else { "" };
    if state.is_empty() {
        Some(format!("{p}%{ac}"))
    } else {
        Some(format!("{p}% ({state}{ac})"))
    }
}

const CORGI_ART: &[&str] = &[
    "    /\\____/\\     ",
    "   /  o  o  \\    ",
    "  ( ==  ^  == )  ",
    "   )  \\___/  (   ",
    "  /  /     \\  \\  ",
    " /  /  ###  \\  \\ ",
    "(  (  #####  )  )",
    " \\  \\  ###  /  / ",
    "  \\__\\_____/__/  ",
    "    ||     ||    ",
    "    ^^     ^^    ",
];

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let plain = args.iter().any(|a| a == "--plain" || a == "--no-color");
    let info = sys::sysinfo().unwrap_or_default();

    let arch_str = match info.arch {
        ARCH_X86_64_V3 => "x86_64-v3",
        ARCH_X86_64_V2 => "x86_64-v2",
        ARCH_AARCH64_V8_4 => "aarch64-v8.4",
        _ => "unknown",
    };

    let mem_stats = sys::mem_stats().ok();
    let total_mib = info.total_ram_bytes >> 20;
    let free_mib = info.free_ram_bytes >> 20;
    let used_mib = total_mib.saturating_sub(free_mib);
    let mem_pct = (used_mib * 100).checked_div(total_mib).unwrap_or(0);
    let rsv_mib = mem_stats.map_or(0, |m| m.boot_reserved_bytes >> 20);

    let uptime = format_uptime(info.uptime_ns);
    let display = parse_display_summary();
    let disks = parse_blk_summary();
    let net = parse_net_summary();
    let theme_raw = read_proc_text("/tmp/desktop.theme");
    let theme = theme_raw.trim();
    let theme_str = if theme.is_empty() { "merle" } else { theme };

    let c_head = if plain { "" } else { "\x1b[1;36m" };
    let c_key = if plain { "" } else { "\x1b[1;34m" };
    let c_art = if plain { "" } else { "\x1b[36m" };
    let c_rst = if plain { "" } else { "\x1b[0m" };

    let hostname = posix::gethostname();
    let mut rows: Vec<String> = Vec::new();
    rows.push(format!("{c_head}root@{hostname}{c_rst}"));
    rows.push(String::from("-----------"));
    rows.push(format!(
        "{c_key}OS{c_rst}:      {} ({arch_str})",
        corgos_abi::build_info::BUILD
    ));
    rows.push(format!("{c_key}Kernel{c_rst}:  upper-half microkernel (W^X, SMP)"));
    rows.push(format!("{c_key}Uptime{c_rst}:  {uptime}"));
    rows.push(format!(
        "{c_key}CPU{c_rst}:     {}/{} cores ({arch_str})",
        info.online_cpus, info.cpu_count
    ));
    rows.push(format!("{c_key}Display{c_rst}: {display}"));
    if rsv_mib > 0 {
        rows.push(format!(
            "{c_key}Memory{c_rst}:  {used_mib} MiB / {total_mib} MiB ({mem_pct}%, +{rsv_mib} MiB fw/boot)"
        ));
    } else {
        rows.push(format!(
            "{c_key}Memory{c_rst}:  {used_mib} MiB / {total_mib} MiB ({mem_pct}%)"
        ));
    }
    rows.push(format!("{c_key}Storage{c_rst}: {disks}"));
    rows.push(format!("{c_key}Network{c_rst}: {net}"));
    if let Some(bat) = parse_battery_summary() {
        rows.push(format!("{c_key}Battery{c_rst}: {bat}"));
    }
    rows.push(format!("{c_key}Shell{c_rst}:   /bin/sh  (theme: {theme_str})"));
    if !plain {
        rows.push(String::from(
            "\x1b[40m   \x1b[41m   \x1b[42m   \x1b[43m   \x1b[44m   \x1b[45m   \x1b[46m   \x1b[47m   \x1b[0m",
        ));
    }

    let n = CORGI_ART.len().max(rows.len());
    for i in 0..n {
        let left = CORGI_ART.get(i).copied().unwrap_or("                 ");
        let right = rows.get(i).map_or("", String::as_str);
        pprintln!("{c_art}{left}{c_rst}  {right}");
    }
    posix::exit(0);
}
