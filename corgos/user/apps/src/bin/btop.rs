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
use corgos_abi::cap::CAP_PERF_READER;
use corgos_abi::posix::{PollFd, POLLERR, POLLHUP, POLLIN, POLLNVAL};
use corgos_apps::terminal::{frame_size, write_frame};
use corgos_elf_posix::btop::render::{diff_to_ansi, render_frame, ScreenBuf};
use corgos_elf_posix::btop::{
    parse_disks, parse_net_ifaces, parse_net_socket_counts, parse_proc_list, BtopAction,
    BtopKey, BtopState, CpuCoreSample, KeyDecoder, SystemSample, ThemeId,
};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

struct CliOpts {
    update_ms: u64,
    preset: u8,
    theme: ThemeId,
    size_override: Option<(usize, usize)>,
    ascii_only: bool,
    hide_net_addresses: bool,
    interface: Option<String>,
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
        hide_net_addresses: false,
        interface: None,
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
            "--private" => {
                opts.hide_net_addresses = true;
                i += 1;
            }
            "--interface" => {
                opts.interface = Some(String::from(next));
                i += 2;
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
        pprintln!("  --private             Hide IP, gateway and MAC addresses in the network panel");
        pprintln!("  --interface NAME      Start on this network interface (n cycles interfaces)");
        pprintln!("  --once                Render a single live frame and exit");
        pprintln!("  --frames N            Render N frames and exit");
        pprintln!("  --no-clear            Keep final frame on screen after exit");
        posix::exit(0);
    }

    let interactive = opts.max_frames.is_none();

    let mut state = BtopState::new(posix::getpid());
    state.update_ms = opts.update_ms;
    state.theme = opts.theme;
    state.ascii_only = opts.ascii_only;
    state.hide_net_addresses = opts.hide_net_addresses;
    state.apply_preset(opts.preset);

    let mut nvme_cache: Option<String> = None;
    let mut tick_count: u64 = 0;

    // Seed baseline counters so rates are populated immediately on the first visible frame.
    let s0 = collect_sample(&mut nvme_cache, true);
    if let Some(name) = opts.interface {
        let Some(index) = s0.ifaces.iter().position(|n| n.name == name) else {
            pprintln!("btop: requested network interface unavailable");
            posix::exit(1);
        };
        state.selected_iface = index;
    }
    state.ingest(s0);
    if opts.max_frames.is_some() {
        sys::thread_sleep_ns(120_000_000);
        let s1 = collect_sample(&mut nvme_cache, false);
        state.ingest(s1);
    }

    let raw = interactive && posix::isatty(0) && posix::set_tty_mode(0, false, false) == 0;
    let mut output_ok = write_frame(b"\x1b[?25l");

    let (mut cols, mut rows) = frame_size(opts.size_override);
    let mut prev_screen: Option<ScreenBuf> = None;
    let mut curr_screen = ScreenBuf::new(cols, rows);
    let mut decoder = KeyDecoder::new();
    let mut frames_rendered: u32 = 0;
    let mut next_tick_ns = sys::clock_ns().saturating_add(state.update_ms * 1_000_000);
    let mut need_redraw = true;
    let mut key_buf = [0u8; 32];

    'main_loop: while output_ok {
        let size = frame_size(opts.size_override);
        if size != (cols, rows) {
            (cols, rows) = size;
            curr_screen = ScreenBuf::new(cols, rows);
            prev_screen = None;
            need_redraw = true;
        }
        if need_redraw {
            render_frame(&mut state, &mut curr_screen);
            let ansi = diff_to_ansi(prev_screen.as_ref(), &curr_screen);
            output_ok = write_frame(ansi.as_bytes());
            if !output_ok {
                break;
            }
            let prev = prev_screen.get_or_insert_with(|| ScreenBuf::new(cols, rows));
            core::mem::swap(prev, &mut curr_screen);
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
            // Check for SSH window changes even with a long sampling interval.
            let timeout = if decoder.waiting() { 80 } else { wait_ms.min(250) };
            let rc = posix::poll_timeout(&mut pfds, timeout);
            if rc < 0 || pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL) != 0 {
                break;
            }
            let bytes = if rc > 0 && pfds[0].revents & POLLIN != 0 {
                let n = posix::read(0, &mut key_buf);
                if n <= 0 {
                    break;
                }
                &key_buf[..n as usize]
            } else {
                &[]
            };
            if bytes.contains(&0x0c) { // Ctrl+L
                prev_screen = None;
                need_redraw = true;
            }
            for k in decoder.keys(bytes) {
                // Never signal a process while its selection is hidden.
                if curr_screen.too_small() {
                    if matches!(k, BtopKey::CtrlC | BtopKey::Esc | BtopKey::Char(b'q' | b'Q')) {
                        break 'main_loop;
                    }
                    continue;
                }
                match state.handle_key(k) {
                    BtopAction::Quit => break 'main_loop,
                    BtopAction::Redraw => need_redraw = true,
                    BtopAction::SendSignal { pid, sig } => {
                        let _ = posix::kill(pid, sig);
                        state.ingest(collect_sample(&mut nvme_cache, false));
                        need_redraw = true;
                    }
                    BtopAction::None => {}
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
        write_frame(format!("\x1b[{rows};1H\x1b[0m\x1b[?25h\r\n").as_bytes());
    } else {
        write_frame(b"\x1b[0m\x1b[?25h\x1b[2J\x1b[H");
    }
    if raw {
        let _ = posix::set_tty_mode(0, true, true);
    }
    posix::exit(if output_ok { 0 } else { 1 });
}
