//! Interactive system resource monitor (`/bin/btop`).
//!
//! Displays live per-CPU hardware PMU utilization and 2x4 Braille time-series
//! graphs, memory and block storage I/O (including NVMe SMART health), mirrored
//! network RX/TX throughput graphs, and an interactive filterable/sortable
//! process tree with `SIGTERM`/`SIGKILL` control. Sleeps in `posix::poll_timeout`
//! between keypresses and refresh ticks without busy-polling.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::boot::SERIAL_GOP_FB;
use corgos_abi::cap::CAP_PERF_READER;
use corgos_abi::posix::{PollFd, POLLHUP, POLLIN};
use corgos_elf_posix::btop::render::{diff_to_ansi, render_frame, ScreenBuf};
use corgos_elf_posix::btop::{
    parse_disks, parse_net_ifaces, parse_net_socket_counts, parse_proc_list, BtopAction,
    BtopState, CpuCoreSample, KeyDecoder, SystemSample, ThemeId,
};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

struct CliOpts {
    update_ms: u64,
    preset: u8,
    theme: ThemeId,
    size_override: Option<(usize, usize)>,
    ascii_only: bool,
    max_frames: Option<u32>,
    no_clear: bool,
    show_help: bool,
}

fn parse_size_arg(s: &str) -> Option<(usize, usize)> {
    let (w_s, h_s) = s.split_once('x').or_else(|| s.split_once('X'))?;
    let w = w_s.parse::<usize>().ok()?.clamp(40, 240);
    let h = h_s.parse::<usize>().ok()?.clamp(12, 72);
    Some((w, h))
}

fn parse_cli(args: &[String]) -> CliOpts {
    let mut opts = CliOpts {
        update_ms: 1000,
        preset: 0,
        theme: ThemeId::Default,
        size_override: None,
        ascii_only: false,
        max_frames: None,
        no_clear: false,
        show_help: false,
    };
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        let next = args.get(i + 1).map(|s| s.as_str()).unwrap_or("");
        match a {
            "-h" | "--help" => {
                opts.show_help = true;
                i += 1;
            }
            "-u" | "--update" if !next.is_empty() => {
                opts.update_ms = next.parse::<u64>().unwrap_or(1000).clamp(200, 5000);
                i += 2;
            }
            "-p" | "--preset" if !next.is_empty() => {
                opts.preset = next.parse::<u8>().unwrap_or(0) % 4;
                i += 2;
            }
            "--theme" if !next.is_empty() => {
                if let Some(t) = ThemeId::from_name(next) {
                    opts.theme = t;
                }
                i += 2;
            }
            "--size" if !next.is_empty() => {
                opts.size_override = parse_size_arg(next);
                i += 2;
            }
            "--ascii" => {
                opts.ascii_only = true;
                i += 1;
            }
            "--once" => {
                opts.max_frames = Some(1);
                opts.no_clear = true;
                i += 1;
            }
            "--frames" if !next.is_empty() => {
                opts.max_frames = Some(next.parse::<u32>().unwrap_or(1).max(1));
                i += 2;
            }
            "--no-clear" => {
                opts.no_clear = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    opts
}

fn detect_screen_size(size_override: Option<(usize, usize)>, serial_kind: u32) -> (usize, usize) {
    if let Some(sz) = size_override {
        return sz;
    }
    if let Some((c, r)) = posix::tty_size(1) {
        return (c.clamp(40, 240), r.clamp(12, 72));
    }
    if serial_kind == SERIAL_GOP_FB && posix::isatty(1) {
        if let Some((c, r)) = sys::fb_console_size(CAP_PERF_READER) {
            return (c.clamp(40, 240), r.clamp(12, 72));
        }
    }
    (80, 24)
}

fn format_wall_hms() -> String {
    let snap = sys::clock_realtime_snapshot();
    if snap.unix_sec > 0 {
        let tz_name = posix::read_file_to_string("/etc/timezone").unwrap_or_default();
        let (off, abbr) = corgos_abi::tz::resolve_timezone(tz_name.trim(), snap.unix_sec)
            .map(|r| (r.offset_secs, r.abbr))
            .unwrap_or((0, "UTC"));
        let local = corgos_abi::tz::local_civil_time(snap.unix_sec, snap.unix_nsec, off);
        format!("{:02}:{:02}:{:02} {abbr}", local.hour, local.minute, local.second)
    } else {
        let up = sys::clock_ns() / 1_000_000_000;
        let h = (up % 86400) / 3600;
        let m = (up % 3600) / 60;
        let s = up % 60;
        format!("{h:02}:{m:02}:{s:02}")
    }
}

fn collect_sample(nvme_cache: &mut Option<String>, refresh_nvme: bool) -> SystemSample {
    let info = sys::sysinfo().unwrap_or_default();
    let arch = if info.arch == 2 {
        String::from("aarch64")
    } else {
        String::from("x86_64-v3")
    };
    let cpu_cnt = info.cpu_count.max(1);
    let mut cpus = Vec::with_capacity(cpu_cnt as usize);
    for cpu in 0..cpu_cnt {
        if let Ok(ro) = sys::perf_read(CAP_PERF_READER, cpu) {
            let l = ro.latest;
            cpus.push(CpuCoreSample {
                cpu_id: cpu,
                busy_ns: l.busy_ns,
                idle_ns: l.idle_ns,
                cycles: l.cycles,
                instructions: l.instructions,
                syscalls: l.syscalls,
                ipc_calls: l.ipc_calls,
                irqs: l.irqs,
                ctx_switches: l.ctx_switches,
                page_faults: l.page_faults,
                pmu_hw: l.pmu_hw_enabled != 0,
            });
        }
    }

    if refresh_nvme {
        *nvme_cache = posix::read_file_to_string("/proc/nvme").ok();
    }
    let iostat_raw = posix::read_file_to_string("/proc/iostat").unwrap_or_default();
    let blk_raw = posix::read_file_to_string("/proc/blk").unwrap_or_default();
    let disks = parse_disks(&iostat_raw, &blk_raw, nvme_cache.as_deref());

    let net_if_raw = posix::net_stat(1).unwrap_or_default();
    let ifaces = parse_net_ifaces(&net_if_raw);
    let net_sock_raw = posix::net_stat(0).unwrap_or_default();
    let (tcp_estab, tcp_listen, udp_count) = parse_net_socket_counts(&net_sock_raw);

    let proc_raw = posix::proc_list().unwrap_or_default();
    let procs = parse_proc_list(&proc_raw);
    let jail_count = posix::jail_list().map_or(0, |v| v.len() as u32);
    let now_ns = sys::clock_ns();

    SystemSample {
        arch,
        uptime_sec: now_ns / 1_000_000_000,
        wall_hms: format_wall_hms(),
        total_ram: info.total_ram_bytes,
        free_ram: info.free_ram_bytes,
        cpus,
        disks,
        ifaces,
        tcp_estab,
        tcp_listen,
        udp_count,
        procs,
        jail_count,
        timestamp_ns: now_ns,
    }
}

fn write_all(bytes: &[u8]) {
    if !bytes.is_empty() {
        let _ = posix::write(1, bytes);
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let opts = parse_cli(&args);
    if opts.show_help {
        pprintln!("Usage: btop [options]");
        pprintln!("  -u, --update MS       Refresh interval in milliseconds (200..5000, default 1000)");
        pprintln!("  -p, --preset N        Layout preset (0=all, 1=cpu+proc, 2=sys, 3=proc)");
        pprintln!("  --theme NAME          Color theme: default | nord | gruvbox | mono");
        pprintln!("  --size WxH            Override terminal columns x rows (e.g. 120x36)");
        pprintln!("  --ascii               Use 7-bit ASCII borders and graphs");
        pprintln!("  --once                Render a single live frame and exit");
        pprintln!("  --frames N            Render N frames and exit");
        pprintln!("  --no-clear            Keep final frame on screen after exit");
        posix::exit(0);
    }

    let info = sys::sysinfo().unwrap_or_default();
    let (mut cols, mut rows) = detect_screen_size(opts.size_override, info.serial_kind);
    let is_tty = posix::isatty(0);
    let interactive = opts.max_frames.is_none();

    let mut state = BtopState::new(posix::getpid());
    state.update_ms = opts.update_ms;
    state.theme = opts.theme;
    state.ascii_only = opts.ascii_only;
    state.apply_preset(opts.preset);

    let mut nvme_cache: Option<String> = None;
    let mut tick_count: u64 = 0;

    // Seed baseline counters so rates are populated immediately on the first visible frame.
    let s0 = collect_sample(&mut nvme_cache, true);
    state.ingest(s0);
    if opts.max_frames.is_some() {
        sys::thread_sleep_ns(120_000_000);
        let s1 = collect_sample(&mut nvme_cache, false);
        state.ingest(s1);
    }

    if interactive && is_tty {
        let _ = posix::set_tty_mode(0, false, false);
    }
    write_all(b"\x1b[?25l\x1b[2J\x1b[H");

    let mut prev_screen: Option<ScreenBuf> = None;
    let mut curr_screen = ScreenBuf::new(cols, rows);
    let mut decoder = KeyDecoder::new();
    let mut frames_rendered: u32 = 0;
    let mut next_tick_ns = sys::clock_ns().saturating_add(state.update_ms * 1_000_000);
    let mut need_redraw = true;
    let mut key_buf = [0u8; 32];

    'main_loop: loop {
        if opts.size_override.is_none() {
            if let Some((nc, nr)) = posix::tty_size(1) {
                let nc = nc.clamp(40, 240);
                let nr = nr.clamp(12, 72);
                if nc != cols || nr != rows {
                    cols = nc;
                    rows = nr;
                    curr_screen = ScreenBuf::new(cols, rows);
                    prev_screen = None;
                    write_all(b"\x1b[2J\x1b[H");
                    need_redraw = true;
                }
            }
        }
        if need_redraw {
            render_frame(&mut state, &mut curr_screen);
            let ansi = diff_to_ansi(prev_screen.as_ref(), &curr_screen);
            write_all(ansi.as_bytes());
            prev_screen = Some(curr_screen.clone());
            need_redraw = false;
            frames_rendered = frames_rendered.saturating_add(1);
            if let Some(limit) = opts.max_frames {
                if frames_rendered >= limit {
                    break 'main_loop;
                }
            }
        }

        let now = sys::clock_ns();
        let wait_ms = if now >= next_tick_ns {
            0
        } else {
            ((next_tick_ns - now) / 1_000_000).clamp(1, state.update_ms) as i32
        };

        if interactive {
            let mut pfds = [PollFd {
                fd: 0,
                events: POLLIN,
                revents: 0,
            }];
            let rc = if wait_ms > 0 {
                posix::poll_timeout(&mut pfds, wait_ms)
            } else {
                posix::poll(&mut pfds)
            };
            if rc > 0 && (pfds[0].revents & (POLLIN | POLLHUP)) != 0 {
                let n = posix::read(0, &mut key_buf);
                if n <= 0 {
                    break 'main_loop;
                }
                for &b in &key_buf[..n as usize] {
                    if b == 0x04 {
                        break 'main_loop;
                    }
                    if let Some(k) = decoder.feed(b) {
                        match state.handle_key(k) {
                            BtopAction::Quit => break 'main_loop,
                            BtopAction::Redraw => need_redraw = true,
                            BtopAction::SendSignal { pid, sig } => {
                                let _ = posix::kill(pid, sig);
                                let s = collect_sample(&mut nvme_cache, false);
                                state.ingest(s);
                                need_redraw = true;
                            }
                            BtopAction::None => {}
                        }
                    }
                }
                if let Some(esc_k) = decoder.flush_pending_esc() {
                    match state.handle_key(esc_k) {
                        BtopAction::Quit => break 'main_loop,
                        BtopAction::Redraw => need_redraw = true,
                        BtopAction::SendSignal { pid, sig } => {
                            let _ = posix::kill(pid, sig);
                            need_redraw = true;
                        }
                        BtopAction::None => {}
                    }
                }
            }
        } else if wait_ms > 0 {
            sys::thread_sleep_ns((wait_ms as u64) * 1_000_000);
        }

        let after = sys::clock_ns();
        if after >= next_tick_ns {
            tick_count = tick_count.saturating_add(1);
            let sample = collect_sample(&mut nvme_cache, tick_count.is_multiple_of(10));
            state.ingest(sample);
            next_tick_ns = sys::clock_ns().saturating_add(state.update_ms * 1_000_000);
            need_redraw = true;
        }
    }

    if opts.no_clear {
        write_all(b"\x1b[0m\x1b[?25h\n");
    } else {
        write_all(b"\x1b[0m\x1b[?25h\x1b[2J\x1b[H");
    }
    if interactive && is_tty {
        let _ = posix::set_tty_mode(0, true, true);
    }
    posix::exit(0);
}
