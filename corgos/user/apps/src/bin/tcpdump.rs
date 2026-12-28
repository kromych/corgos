//! Live and offline Ethernet/IPv4/ARP/ICMP/TCP/UDP packet analyzer (`/bin/tcpdump`).
//!
//! Attaches a lock-free 1 MiB shared-memory capture ring (`CapShmRing`) plus kernel
//! Notification doorbell to `netd` via `PosixOp::NetCapOpen`, tapping one or all active
//! NICs without polling and with zero overhead when inactive.
//!
//! Usage:
//!   tcpdump [-i <iface|any>] [-c <count>] [-s <snaplen>] [-t <secs>]
//!           [-w <file.pcap>] [-r <file.pcap>] [-e] [-q] [-n] [-x|-X] [filter...]
//! Filter tokens: `tcp`, `udp`, `icmp`, `arp`, `port <N>`, `host <A.B.C.D>`, `in`, `out`, `and`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::cap::{CapKind, CAP_SELF_ASPACE};
use corgos_abi::ipc::EventWaitItem;
use corgos_abi::posix::{PollFd, O_CREAT, O_TRUNC, O_WRONLY, POLLHUP, POLLIN};
use corgos_abi::vm::VmPerms;
use corgos_net::pcap::{
    encode_pcap_global_header, encode_pcap_pkt_header, format_hex_dump, format_packet_line,
    parse_filter_tokens, parse_pcap_bytes, CaptureFilter, CAP_DIR_RX, DEFAULT_SNAPLEN, MAX_SNAPLEN,
};
use libcorgo::cap_ring::{CapShmRing, CAP_RING_BYTES, CAP_RING_PAGES};
use libcorgo::{heap, sys};
use libposix::{self as posix, pprint, pprintln};

fn discover_iface_names() -> Vec<String> {
    let mut names = Vec::new();
    // Mode 2 returns `<nic_idx> <name>` for every `netd` NIC slot in exact `nic_idx` order,
    // including inactive/unplugged slots, so `rec.nic_idx` and `filter.nic_mask` always align.
    if let Ok(raw) = posix::net_stat(2) {
        for line in raw.lines() {
            let mut it = line.split_whitespace();
            if let (Some(idx_s), Some(name)) = (it.next(), it.next()) {
                if let Ok(idx) = idx_s.parse::<usize>() {
                    if idx >= names.len() {
                        names.resize(idx + 1, String::new());
                    }
                    names[idx] = String::from(name);
                }
            }
        }
    }
    if names.is_empty() {
        if let Ok(raw) = posix::net_stat(1) {
            for line in raw.lines() {
                let mut it = line.split_whitespace();
                if it.next() == Some("IFACE") {
                    if let Some(name) = it.next() {
                        if name != "lo" {
                            names.push(String::from(name));
                        }
                    }
                }
            }
        }
    }
    names
}

fn run_offline_reader(
    path: &str,
    filter: CaptureFilter,
    max_count: u64,
    show_eth: bool,
    quiet: bool,
    hex_mode: u8,
) -> ! {
    let raw = match posix::read_file_bytes(path) {
        Ok(b) => b,
        Err(e) => {
            pprintln!("tcpdump: cannot read '{}' (err={e})", path);
            posix::exit(1);
        }
    };
    let (_snap, recs) = match parse_pcap_bytes(&raw) {
        Ok(v) => v,
        Err(msg) => {
            pprintln!("tcpdump: invalid pcap '{}': {}", path, msg);
            posix::exit(1);
        }
    };
    let mut shown = 0u64;
    for r in recs {
        if !filter.matches(0, CAP_DIR_RX, r.data) {
            continue;
        }
        shown += 1;
        if !quiet {
            pprintln!(
                "{}",
                format_packet_line(
                    r.ts_sec as u64,
                    r.ts_usec,
                    "pcap",
                    CAP_DIR_RX,
                    r.orig_len as usize,
                    r.data,
                    show_eth
                )
            );
            if hex_mode > 0 {
                pprint!("{}", format_hex_dump(r.data, hex_mode == 2));
            }
        }
        if max_count > 0 && shown >= max_count {
            break;
        }
    }
    pprintln!("{shown} packets read from {path}");
    posix::exit(0);
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut iface_arg = String::from("any");
    let mut max_count: u64 = 0;
    let mut duration_ms: u64 = 0;
    let mut snaplen: u16 = DEFAULT_SNAPLEN;
    let mut write_path: Option<String> = None;
    let mut read_path: Option<String> = None;
    let mut show_eth = false;
    let mut quiet = false;
    let mut hex_mode: u8 = 0; // 1 = -x, 2 = -X
    let mut filter_tokens: Vec<&str> = Vec::new();

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-i" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    iface_arg = v.clone();
                }
            }
            "-c" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    max_count = v.parse::<u64>().unwrap_or(0);
                }
            }
            "-t" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    duration_ms = v.parse::<u64>().unwrap_or(0).saturating_mul(1000);
                }
            }
            "-s" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    let s = v.parse::<u16>().unwrap_or(DEFAULT_SNAPLEN);
                    snaplen = if s == 0 { MAX_SNAPLEN } else { s.clamp(14, MAX_SNAPLEN) };
                }
            }
            "-w" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    write_path = Some(v.clone());
                }
            }
            "-r" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    read_path = Some(v.clone());
                }
            }
            "-e" => show_eth = true,
            "-q" => quiet = true,
            "-n" | "-nn" | "-l" | "-v" => {}
            "-x" => hex_mode = 1,
            "-X" => hex_mode = 2,
            "-h" | "--help" => {
                pprintln!("Usage: tcpdump [-i <iface|any>] [-c N] [-t secs] [-s snaplen] [-w file.pcap] [-r file.pcap] [-e] [-q] [-n] [-x|-X] [filter]");
                posix::exit(0);
            }
            tok => filter_tokens.push(tok),
        }
        i += 1;
    }

    let iface_names = discover_iface_names();
    let mut filter = CaptureFilter {
        snaplen,
        ..CaptureFilter::default()
    };
    if iface_arg != "any" {
        let mut mask = 0u8;
        for part in iface_arg.split(',') {
            if let Some(pos) = iface_names.iter().position(|n| n == part) {
                if pos < 8 {
                    mask |= 1u8 << pos;
                }
            } else {
                pprintln!("tcpdump: unknown interface '{}'", part);
                posix::exit(1);
            }
        }
        filter.nic_mask = mask;
    }
    filter = match parse_filter_tokens(&filter_tokens, filter) {
        Ok(f) => f,
        Err(msg) => {
            pprintln!("tcpdump: filter syntax error: {msg}");
            posix::exit(1);
        }
    };

    if let Some(ref rpath) = read_path {
        run_offline_reader(rpath, filter, max_count, show_eth, quiet, hex_mode);
    }

    let out_fd = if let Some(ref wpath) = write_path {
        let fd = posix::open(wpath, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
        if fd < 0 {
            pprintln!("tcpdump: cannot open '{}' for writing (err={fd})", wpath);
            posix::exit(1);
        }
        let ghdr = encode_pcap_global_header(filter.snaplen as u32);
        if let Err(e) = corgos_apps::blocking_io::write_all(fd, &ghdr) {
            posix::close(fd);
            pprintln!("tcpdump: header write failed ({e})");
            posix::exit(1);
        }
        fd
    } else {
        -1
    };

    let Ok((ring_cap, _)) = sys::frame_alloc(CAP_RING_PAGES) else {
        pprintln!("tcpdump: failed to allocate capture ring");
        posix::exit(1);
    };
    let ring_va = heap::reserve_va_range(CAP_RING_BYTES as u64);
    if sys::vm_map(
        CAP_SELF_ASPACE,
        ring_cap,
        ring_va,
        VmPerms::READ | VmPerms::WRITE,
        CAP_RING_PAGES as u64,
    )
    .is_err()
    {
        pprintln!("tcpdump: failed to map capture ring");
        posix::exit(1);
    }
    let Ok(notif_cap) = sys::cap_create(CapKind::Notification, 0, 0, 0) else {
        pprintln!("tcpdump: failed to create notification");
        posix::exit(1);
    };
    // SAFETY: `ring_va` maps `CAP_RING_BYTES` RW pages exclusively owned by this session.
    let ring = unsafe { CapShmRing::from_mapped(ring_va) };
    ring.init();

    let (w0, w1) = filter.to_ipc_words();
    let cap_id = match posix::net_cap_open(ring_cap, notif_cap, w0, w1) {
        Ok(id) => id,
        Err(e) => {
            pprintln!("tcpdump: NetCapOpen failed (err={e})");
            posix::exit(1);
        }
    };

    pprintln!(
        "tcpdump: listening on {} (snaplen={}, ring=1024 KiB)",
        iface_arg,
        filter.snaplen
    );

    let start_ns = sys::clock_ns();
    let deadline_ns = if duration_ms > 0 {
        start_ns.saturating_add(duration_ms.saturating_mul(1_000_000))
    } else {
        u64::MAX
    };

    let mut payload = [0u8; MAX_SNAPLEN as usize];
    let mut pcap_buf: Vec<u8> = if out_fd >= 0 {
        Vec::with_capacity(65536)
    } else {
        Vec::new()
    };
    let mut consumed: u64 = 0;
    let mut consumed_bytes: u64 = 0;

    let mut output = Ok(());
    'capture: loop {
        let mut batch_done = 0usize;
        while let Some((rec, len)) = ring.pop_packet(&mut payload) {
            consumed += 1;
            consumed_bytes = consumed_bytes.saturating_add(rec.orig_len as u64);
            batch_done += 1;
            let ts_sec = rec.ts_ns / 1_000_000_000;
            let ts_usec = ((rec.ts_ns % 1_000_000_000) / 1000) as u32;

            if out_fd >= 0 {
                let phdr = encode_pcap_pkt_header(
                    ts_sec as u32,
                    ts_usec,
                    len as u32,
                    rec.orig_len as u32,
                );
                pcap_buf.extend_from_slice(&phdr);
                pcap_buf.extend_from_slice(&payload[..len]);
                if pcap_buf.len() >= 49152 {
                    output = corgos_apps::blocking_io::write_all(out_fd, &pcap_buf);
                    if output.is_err() {
                        break 'capture;
                    }
                    pcap_buf.clear();
                }
            } else if !quiet {
                let nic_name = iface_names
                    .get(rec.nic_idx as usize)
                    .filter(|s| !s.is_empty())
                    .map_or("eth?", |s| s.as_str());
                pprintln!(
                    "{}",
                    format_packet_line(
                        ts_sec,
                        ts_usec,
                        nic_name,
                        rec.dir,
                        rec.orig_len as usize,
                        &payload[..len],
                        show_eth
                    )
                );
                if hex_mode > 0 {
                    pprint!("{}", format_hex_dump(&payload[..len], hex_mode == 2));
                }
            }

            if max_count > 0 && consumed >= max_count {
                break;
            }
            if batch_done >= 512 {
                break;
            }
        }

        let now = sys::clock_ns();
        if (max_count > 0 && consumed >= max_count) || now >= deadline_ns {
            break;
        }
        if batch_done >= 512 {
            continue;
        }
        let wait_ns = if duration_ms > 0 {
            deadline_ns.saturating_sub(now).min(200_000_000)
        } else {
            200_000_000
        };
        let mut wi = [EventWaitItem {
            cap: notif_cap,
            kind: 0,
            user_data: 1,
            triggered_badge: 0,
        }];
        let _ = sys::event_wait(&mut wi, wait_ns);
        // Check non-blocking stdin for raw-mode Ctrl+C / EOF so piped or raw terminals can stop capture.
        let mut pfd = [PollFd {
            fd: 0,
            events: POLLIN,
            revents: 0,
        }];
        if posix::poll_timeout(&mut pfd, 0) > 0 {
            if (pfd[0].revents & POLLHUP) != 0 {
                break;
            }
            if (pfd[0].revents & POLLIN) != 0 {
                let mut kb = [0u8; 16];
                let n = posix::read(0, &mut kb);
                if n <= 0 || kb[..n as usize].contains(&0x03) {
                    break;
                }
            }
        }
    }

    if out_fd >= 0 {
        output = output.and_then(|()| corgos_apps::blocking_io::write_all(out_fd, &pcap_buf));
        output = corgos_apps::blocking_io::finish_output(out_fd, output);
    }

    ring.deactivate();
    let (captured, matched, dropped) = posix::net_cap_close(cap_id).unwrap_or_else(|_| ring.stats());
    let elapsed_ms = (sys::clock_ns().saturating_sub(start_ns) / 1_000_000).max(1);
    let pps = consumed.saturating_mul(1000) / elapsed_ms;
    let mbps_x10 = (consumed_bytes.saturating_mul(80)) / (elapsed_ms.saturating_mul(1000));
    pprintln!(
        "{consumed} packets captured ({pps} pps, {}.{} Mbps wire), {matched} received by filter, {dropped} dropped by ring (ring_cap={captured}, elapsed={elapsed_ms}ms)",
        mbps_x10 / 10,
        mbps_x10 % 10
    );
    let _ = sys::vm_unmap(CAP_SELF_ASPACE, ring_va, CAP_RING_PAGES as u64);
    let _ = sys::cap_delete(ring_cap);
    let _ = sys::cap_delete(notif_cap);
    if let Err(e) = output {
        pprintln!("tcpdump: output incomplete ({e})");
        posix::exit(1);
    }
    posix::exit(0);
}
