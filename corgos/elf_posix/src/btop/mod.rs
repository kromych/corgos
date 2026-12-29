//! `btop` interactive system monitor core engine (`#![forbid(unsafe_code)]`).
//!
//! Pure `no_std + alloc` implementation of rolling telemetry histories, delta rate
//! computation, process tree/filter/sort state, themes, ANSI key decoding, Braille
//! graphing, and differential terminal frame rendering.

#![forbid(unsafe_code)]

extern crate alloc;

pub mod graph;
pub mod render;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::posix::{SIGKILL, SIGTERM};

pub const HISTORY_CAP: usize = 256;

/// Fixed-capacity ring buffer of `u64` telemetry samples (newest at back).
#[derive(Debug, Clone)]
pub struct HistoryRing {
    buf: VecDeque<u64>,
    cap: usize,
}

impl HistoryRing {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            buf: VecDeque::with_capacity(cap),
            cap,
        }
    }

    pub fn push(&mut self, val: u64) {
        if self.buf.len() >= self.cap {
            self.buf.pop_front();
        }
        self.buf.push_back(val);
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Return the most recent `count` samples (left-padded with zeros when fewer exist).
    pub fn tail_padded(&self, count: usize) -> Vec<u64> {
        let mut out = vec![0u64; count];
        let avail = self.buf.len().min(count);
        let dst_start = count - avail;
        let src_start = self.buf.len() - avail;
        for i in 0..avail {
            out[dst_start + i] = self.buf[src_start + i];
        }
        out
    }

    pub fn max_val(&self) -> u64 {
        self.buf.iter().copied().max().unwrap_or(0)
    }
}

#[derive(Debug, Clone, Default)]
pub struct CpuCoreSample {
    pub cpu_id: u32,
    pub busy_ns: u64,
    pub idle_ns: u64,
    pub cycles: u64,
    pub instructions: u64,
    pub syscalls: u64,
    pub ipc_calls: u64,
    pub irqs: u64,
    pub ctx_switches: u64,
    pub page_faults: u64,
    pub pmu_hw: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DiskSample {
    pub name: String,
    pub driver: String,
    pub size_bytes: u64,
    pub mountpoint: String,
    pub read_ops: u64,
    pub write_ops: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub temp_c: Option<u32>,
    pub wear_pct: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct NetIfaceSample {
    pub name: String,
    pub up: bool,
    pub mac: String,
    pub cidr: String,
    pub gateway: String,
    pub mode: String,
    pub rx_pkts: u64,
    pub tx_pkts: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ProcEntry {
    pub pid: u32,
    pub ppid: u32,
    pub state: char,
    pub jail_id: u32,
    pub fds: u32,
    pub cwd: String,
    pub command: String,
}

#[derive(Debug, Clone, Default)]
pub struct SystemSample {
    pub arch: String,
    pub uptime_sec: u64,
    pub wall_hms: String,
    pub total_ram: u64,
    pub free_ram: u64,
    pub cpus: Vec<CpuCoreSample>,
    pub disks: Vec<DiskSample>,
    pub ifaces: Vec<NetIfaceSample>,
    pub tcp_estab: u32,
    pub tcp_listen: u32,
    pub udp_count: u32,
    pub procs: Vec<ProcEntry>,
    pub jail_count: u32,
    pub timestamp_ns: u64,
}

#[derive(Debug, Clone, Default)]
pub struct DiskMetrics {
    pub name: String,
    pub driver: String,
    pub size_bytes: u64,
    pub mountpoint: String,
    pub read_bps: u64,
    pub write_bps: u64,
    pub total_read_bytes: u64,
    pub total_write_bytes: u64,
    pub temp_c: Option<u32>,
    pub wear_pct: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct NetMetrics {
    pub name: String,
    pub up: bool,
    pub mac: String,
    pub cidr: String,
    pub gateway: String,
    pub mode: String,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_top_bps: u64,
    pub tx_top_bps: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_pkts: u64,
    pub tx_pkts: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ComputedMetrics {
    pub total_cpu_tenths: u16,
    pub core_cpu_tenths: Vec<u16>,
    pub syscalls_per_sec: u64,
    pub ipc_per_sec: u64,
    pub irqs_per_sec: u64,
    pub ctx_per_sec: u64,
    pub page_faults_total: u64,
    pub hw_ipc_hundredths: Option<u32>,
    pub mem_total: u64,
    pub mem_used: u64,
    pub mem_free: u64,
    pub mem_used_tenths: u16,
    pub disks: Vec<DiskMetrics>,
    pub nets: Vec<NetMetrics>,
    pub total_disk_read_bps: u64,
    pub total_disk_write_bps: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeId {
    Default,
    Nord,
    Gruvbox,
    Mono,
}

impl ThemeId {
    pub fn next(self) -> Self {
        match self {
            Self::Default => Self::Nord,
            Self::Nord => Self::Gruvbox,
            Self::Gruvbox => Self::Mono,
            Self::Mono => Self::Default,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("default") {
            Some(Self::Default)
        } else if name.eq_ignore_ascii_case("nord") {
            Some(Self::Nord)
        } else if name.eq_ignore_ascii_case("gruvbox") {
            Some(Self::Gruvbox)
        } else if name.eq_ignore_ascii_case("mono") {
            Some(Self::Mono)
        } else {
            None
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Nord => "nord",
            Self::Gruvbox => "gruvbox",
            Self::Mono => "mono",
        }
    }
}

/// Xterm-256 palette slots driving every `btop` box, graph gradient, and highlight.
#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub title: u8,
    pub hi_key: u8,
    pub text: u8,
    pub muted: u8,
    pub cpu_box: u8,
    pub mem_box: u8,
    pub net_box: u8,
    pub proc_box: u8,
    pub grad_low: u8,
    pub grad_mid: u8,
    pub grad_high: u8,
    pub mem_used: u8,
    pub mem_free: u8,
    pub net_dl_low: u8,
    pub net_dl_high: u8,
    pub net_ul_low: u8,
    pub net_ul_high: u8,
    pub sel_bg: u8,
    pub sel_fg: u8,
}

impl ThemeId {
    pub const fn palette(self) -> ThemePalette {
        match self {
            Self::Default => ThemePalette {
                title: 255,
                hi_key: 221,
                text: 252,
                muted: 244,
                cpu_box: 72,
                mem_box: 110,
                net_box: 139,
                proc_box: 73,
                grad_low: 78,
                grad_mid: 221,
                grad_high: 203,
                mem_used: 75,
                mem_free: 78,
                net_dl_low: 37,
                net_dl_high: 87,
                net_ul_low: 133,
                net_ul_high: 213,
                sel_bg: 24,
                sel_fg: 255,
            },
            Self::Nord => ThemePalette {
                title: 255,
                hi_key: 117,
                text: 253,
                muted: 245,
                cpu_box: 109,
                mem_box: 110,
                net_box: 139,
                proc_box: 74,
                grad_low: 108,
                grad_mid: 222,
                grad_high: 167,
                mem_used: 110,
                mem_free: 108,
                net_dl_low: 74,
                net_dl_high: 117,
                net_ul_low: 139,
                net_ul_high: 175,
                sel_bg: 60,
                sel_fg: 255,
            },
            Self::Gruvbox => ThemePalette {
                title: 229,
                hi_key: 214,
                text: 223,
                muted: 245,
                cpu_box: 142,
                mem_box: 214,
                net_box: 175,
                proc_box: 108,
                grad_low: 142,
                grad_mid: 214,
                grad_high: 167,
                mem_used: 208,
                mem_free: 142,
                net_dl_low: 108,
                net_dl_high: 142,
                net_ul_low: 175,
                net_ul_high: 208,
                sel_bg: 237,
                sel_fg: 229,
            },
            Self::Mono => ThemePalette {
                title: 255,
                hi_key: 255,
                text: 252,
                muted: 242,
                cpu_box: 248,
                mem_box: 248,
                net_box: 248,
                proc_box: 248,
                grad_low: 246,
                grad_mid: 251,
                grad_high: 255,
                mem_used: 252,
                mem_free: 244,
                net_dl_low: 248,
                net_dl_high: 255,
                net_ul_low: 244,
                net_ul_high: 252,
                sel_bg: 240,
                sel_fg: 255,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcSort {
    Pid,
    Ppid,
    State,
    Fds,
    Jail,
    Name,
}

impl ProcSort {
    pub fn next(self) -> Self {
        match self {
            Self::Pid => Self::Name,
            Self::Name => Self::Fds,
            Self::Fds => Self::State,
            Self::State => Self::Jail,
            Self::Jail => Self::Ppid,
            Self::Ppid => Self::Pid,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Pid => Self::Ppid,
            Self::Ppid => Self::Jail,
            Self::Jail => Self::State,
            Self::State => Self::Fds,
            Self::Fds => Self::Name,
            Self::Name => Self::Pid,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Pid => "pid",
            Self::Ppid => "ppid",
            Self::State => "state",
            Self::Fds => "fds",
            Self::Jail => "jail",
            Self::Name => "name",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtopKey {
    Char(u8),
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
    Enter,
    Backspace,
    Esc,
    CtrlC,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtopAction {
    None,
    Redraw,
    Quit,
    SendSignal { pid: u32, sig: i32 },
}

/// Incremental ANSI terminal input decoder for raw TTY byte streams.
#[derive(Debug, Default)]
pub struct KeyDecoder {
    state: u8,
    csi_num: u16,
}

impl KeyDecoder {
    pub const fn new() -> Self {
        Self { state: 0, csi_num: 0 }
    }

    pub fn waiting(&self) -> bool {
        self.state != 0
    }

    /// An empty read here means the inter-byte timeout elapsed. A short
    /// read alone does not distinguish Escape from part of an arrow key.
    pub fn keys<'a>(&'a mut self, bytes: &'a [u8]) -> impl Iterator<Item = BtopKey> + 'a {
        let escape = if bytes.is_empty() {
            let bare = self.state == 1;
            self.state = 0;
            bare.then_some(BtopKey::Esc)
        } else {
            None
        };
        bytes.iter().filter_map(|&b| self.feed(b)).chain(escape)
    }

    pub fn feed(&mut self, b: u8) -> Option<BtopKey> {
        if b == 0x03 || b == 0x04 {
            self.state = 0;
            return Some(BtopKey::CtrlC);
        }
        match self.state {
            0 => match b {
                0x1B => {
                    self.state = 1;
                    self.csi_num = 0;
                    None
                }
                b'\r' | b'\n' => Some(BtopKey::Enter),
                0x7F | 0x08 => Some(BtopKey::Backspace),
                0x20..=0x7E => Some(BtopKey::Char(b)),
                _ => None,
            },
            1 => {
                if b == b'[' || b == b'O' {
                    self.state = 2;
                    self.csi_num = 0;
                    None
                } else {
                    self.state = 0;
                    Some(BtopKey::Esc)
                }
            }
            2 | 3 => {
                if b == b';' {
                    self.state = 3; // Ignore modifiers after the first CSI parameter.
                    None
                } else if b.is_ascii_digit() {
                    if self.state == 2 {
                        self.csi_num = self.csi_num.saturating_mul(10).saturating_add((b - b'0') as u16);
                    }
                    None
                } else {
                    let num = self.csi_num;
                    self.state = 0;
                    self.csi_num = 0;
                    match b {
                        b'A' => Some(BtopKey::Up),
                        b'B' => Some(BtopKey::Down),
                        b'C' => Some(BtopKey::Right),
                        b'D' => Some(BtopKey::Left),
                        b'H' => Some(BtopKey::Home),
                        b'F' => Some(BtopKey::End),
                        b'~' => match num {
                            1 | 7 => Some(BtopKey::Home),
                            4 | 8 => Some(BtopKey::End),
                            5 => Some(BtopKey::PageUp),
                            6 => Some(BtopKey::PageDown),
                            _ => None,
                        },
                        _ => None,
                    }
                }
            }
            _ => {
                self.state = 0;
                None
            }
        }
    }
}

/// Flattened display row for the process pane (supporting flat and indented tree views).
#[derive(Debug, Clone)]
pub struct DisplayProcRow {
    pub entry: ProcEntry,
    pub prefix: String,
    pub child_count: usize,
}

/// Complete live state for `btop`: histories, metrics, layout toggles, and interactive selection.
pub struct BtopState {
    pub self_pid: u32,
    pub update_ms: u64,
    pub preset: u8,
    pub show_cpu: bool,
    pub show_mem: bool,
    pub show_net: bool,
    pub show_proc: bool,
    pub theme: ThemeId,
    pub ascii_only: bool,
    pub hide_net_addresses: bool,
    pub selected_iface: usize,
    pub sort_col: ProcSort,
    pub sort_desc: bool,
    pub tree_mode: bool,
    pub filter_active: bool,
    pub filter_text: String,
    pub selected_pid: Option<u32>,
    pub proc_scroll: usize,
    pub show_detail: bool,
    pub show_help: bool,
    pub toast: Option<(String, u8)>,

    pub prev_sample: Option<SystemSample>,
    pub latest_sample: SystemSample,
    pub metrics: ComputedMetrics,
    pub cpu_hist: HistoryRing,
    pub core_hists: Vec<HistoryRing>,
    pub mem_hist: HistoryRing,
    pub net_rx_hist: HistoryRing,
    pub net_tx_hist: HistoryRing,
    pub disk_r_hist: HistoryRing,
    pub disk_w_hist: HistoryRing,
    net_peaks: BTreeMap<String, (u64, u64)>,
}

impl BtopState {
    pub fn new(self_pid: u32) -> Self {
        Self {
            self_pid,
            update_ms: 1000,
            preset: 0,
            show_cpu: true,
            show_mem: true,
            show_net: true,
            show_proc: true,
            theme: ThemeId::Default,
            ascii_only: false,
            hide_net_addresses: false,
            selected_iface: 0,
            sort_col: ProcSort::Pid,
            sort_desc: false,
            tree_mode: false,
            filter_active: false,
            filter_text: String::new(),
            selected_pid: None,
            proc_scroll: 0,
            show_detail: false,
            show_help: false,
            toast: None,
            prev_sample: None,
            latest_sample: SystemSample::default(),
            metrics: ComputedMetrics::default(),
            cpu_hist: HistoryRing::new(HISTORY_CAP),
            core_hists: Vec::new(),
            mem_hist: HistoryRing::new(HISTORY_CAP),
            net_rx_hist: HistoryRing::new(HISTORY_CAP),
            net_tx_hist: HistoryRing::new(HISTORY_CAP),
            disk_r_hist: HistoryRing::new(HISTORY_CAP),
            disk_w_hist: HistoryRing::new(HISTORY_CAP),
            net_peaks: BTreeMap::new(),
        }
    }

    pub fn apply_preset(&mut self, preset: u8) {
        self.preset = preset % 4;
        match self.preset {
            0 => {
                self.show_cpu = true;
                self.show_mem = true;
                self.show_net = true;
                self.show_proc = true;
            }
            1 => {
                self.show_cpu = true;
                self.show_mem = false;
                self.show_net = false;
                self.show_proc = true;
            }
            2 => {
                self.show_cpu = true;
                self.show_mem = true;
                self.show_net = true;
                self.show_proc = false;
            }
            _ => {
                self.show_cpu = false;
                self.show_mem = false;
                self.show_net = false;
                self.show_proc = true;
            }
        }
    }

    pub fn set_toast(&mut self, msg: String) {
        self.toast = Some((msg, 3));
    }

    pub fn ingest(&mut self, sample: SystemSample) {
        if let Some((_, ref mut ttl)) = self.toast {
            if *ttl <= 1 {
                self.toast = None;
            } else {
                *ttl -= 1;
            }
        }

        let prev_opt = self.prev_sample.as_ref();
        let dt_ns = prev_opt
            .map(|p| sample.timestamp_ns.saturating_sub(p.timestamp_ns))
            .unwrap_or(0);

        // 1. Per-core and aggregate CPU delta utilization.
        let mut core_tenths = Vec::with_capacity(sample.cpus.len());
        let mut tot_busy = 0u64;
        let mut tot_all = 0u64;
        let mut d_sys = 0u64;
        let mut d_ipc = 0u64;
        let mut d_irq = 0u64;
        let mut d_ctx = 0u64;
        let mut d_cyc = 0u64;
        let mut d_ins = 0u64;
        let mut any_hw_pmu = false;
        let mut pf_total = 0u64;

        while self.core_hists.len() < sample.cpus.len() {
            self.core_hists.push(HistoryRing::new(64));
        }

        for (idx, c) in sample.cpus.iter().enumerate() {
            pf_total = pf_total.saturating_add(c.page_faults);
            let prev_c = prev_opt.and_then(|p| p.cpus.iter().find(|pc| pc.cpu_id == c.cpu_id));
            let (db, di) = if let Some(pc) = prev_c {
                d_sys = d_sys.saturating_add(c.syscalls.saturating_sub(pc.syscalls));
                d_ipc = d_ipc.saturating_add(c.ipc_calls.saturating_sub(pc.ipc_calls));
                d_irq = d_irq.saturating_add(c.irqs.saturating_sub(pc.irqs));
                d_ctx = d_ctx.saturating_add(c.ctx_switches.saturating_sub(pc.ctx_switches));
                if c.pmu_hw && pc.pmu_hw {
                    any_hw_pmu = true;
                    d_cyc = d_cyc.saturating_add(c.cycles.saturating_sub(pc.cycles));
                    d_ins = d_ins.saturating_add(c.instructions.saturating_sub(pc.instructions));
                }
                (
                    c.busy_ns.saturating_sub(pc.busy_ns),
                    c.idle_ns.saturating_sub(pc.idle_ns),
                )
            } else {
                (c.busy_ns, c.idle_ns)
            };
            tot_busy = tot_busy.saturating_add(db);
            tot_all = tot_all.saturating_add(db).saturating_add(di);
            let sum = db.saturating_add(di);
            let pct10 = if sum > 0 {
                ((db as u128 * 1000) / sum as u128).min(1000) as u16
            } else {
                0
            };
            core_tenths.push(pct10);
            self.core_hists[idx].push(pct10 as u64);
        }

        let total_cpu_tenths = if tot_all > 0 {
            ((tot_busy as u128 * 1000) / tot_all as u128).min(1000) as u16
        } else {
            0
        };
        self.cpu_hist.push(total_cpu_tenths as u64);

        let per_sec = |delta: u64| -> u64 {
            if dt_ns > 0 {
                ((delta as u128 * 1_000_000_000) / dt_ns as u128) as u64
            } else {
                0
            }
        };
        let hw_ipc_hundredths = if any_hw_pmu && d_cyc > 0 {
            Some(((d_ins as u128 * 100) / d_cyc as u128).min(9999) as u32)
        } else {
            None
        };

        // 2. Memory metrics.
        let mem_total = sample.total_ram;
        let mem_free = sample.free_ram.min(mem_total);
        let mem_used = mem_total.saturating_sub(mem_free);
        let mem_used_tenths = if mem_total > 0 {
            ((mem_used as u128 * 1000) / mem_total as u128).min(1000) as u16
        } else {
            0
        };
        self.mem_hist.push(mem_used_tenths as u64);

        // 3. Disk throughput deltas.
        let mut disk_metrics = Vec::with_capacity(sample.disks.len());
        let mut tot_dr = 0u64;
        let mut tot_dw = 0u64;
        for d in &sample.disks {
            let prev_d = prev_opt.and_then(|p| p.disks.iter().find(|pd| pd.name == d.name));
            let (rbps, wbps) = if let Some(pd) = prev_d {
                (
                    per_sec(d.read_bytes.saturating_sub(pd.read_bytes)),
                    per_sec(d.write_bytes.saturating_sub(pd.write_bytes)),
                )
            } else {
                (0, 0)
            };
            tot_dr = tot_dr.saturating_add(rbps);
            tot_dw = tot_dw.saturating_add(wbps);
            disk_metrics.push(DiskMetrics {
                name: d.name.clone(),
                driver: d.driver.clone(),
                size_bytes: d.size_bytes,
                mountpoint: d.mountpoint.clone(),
                read_bps: rbps,
                write_bps: wbps,
                total_read_bytes: d.read_bytes,
                total_write_bytes: d.write_bytes,
                temp_c: d.temp_c,
                wear_pct: d.wear_pct,
            });
        }
        self.disk_r_hist.push(tot_dr);
        self.disk_w_hist.push(tot_dw);

        // 4. Network interface throughput deltas & peaks.
        let mut net_metrics = Vec::with_capacity(sample.ifaces.len());
        for ni in &sample.ifaces {
            let prev_n = prev_opt.and_then(|p| p.ifaces.iter().find(|pn| pn.name == ni.name));
            let (rx_bps, tx_bps) = if let Some(pn) = prev_n {
                (
                    per_sec(ni.rx_bytes.saturating_sub(pn.rx_bytes)),
                    per_sec(ni.tx_bytes.saturating_sub(pn.tx_bytes)),
                )
            } else {
                (0, 0)
            };
            let pk = self.net_peaks.entry(ni.name.clone()).or_insert((0, 0));
            if rx_bps > pk.0 {
                pk.0 = rx_bps;
            }
            if tx_bps > pk.1 {
                pk.1 = tx_bps;
            }
            net_metrics.push(NetMetrics {
                name: ni.name.clone(),
                up: ni.up,
                mac: ni.mac.clone(),
                cidr: ni.cidr.clone(),
                gateway: ni.gateway.clone(),
                mode: ni.mode.clone(),
                rx_bps,
                tx_bps,
                rx_top_bps: pk.0,
                tx_top_bps: pk.1,
                rx_bytes: ni.rx_bytes,
                tx_bytes: ni.tx_bytes,
                rx_pkts: ni.rx_pkts,
                tx_pkts: ni.tx_pkts,
            });
        }
        if !net_metrics.is_empty() {
            if self.selected_iface >= net_metrics.len() {
                self.selected_iface = 0;
            }
            let sel = &net_metrics[self.selected_iface];
            self.net_rx_hist.push(sel.rx_bps);
            self.net_tx_hist.push(sel.tx_bps);
        } else {
            self.net_rx_hist.push(0);
            self.net_tx_hist.push(0);
        }

        self.metrics = ComputedMetrics {
            total_cpu_tenths,
            core_cpu_tenths: core_tenths,
            syscalls_per_sec: per_sec(d_sys),
            ipc_per_sec: per_sec(d_ipc),
            irqs_per_sec: per_sec(d_irq),
            ctx_per_sec: per_sec(d_ctx),
            page_faults_total: pf_total,
            hw_ipc_hundredths,
            mem_total,
            mem_used,
            mem_free,
            mem_used_tenths,
            disks: disk_metrics,
            nets: net_metrics,
            total_disk_read_bps: tot_dr,
            total_disk_write_bps: tot_dw,
        };
        self.prev_sample = Some(sample.clone());
        self.latest_sample = sample;

        // Keep selected_pid valid if processes exited.
        let rows = self.visible_procs();
        if let Some(sp) = self.selected_pid {
            if !rows.iter().any(|r| r.entry.pid == sp) {
                self.selected_pid = rows.first().map(|r| r.entry.pid);
            }
        } else {
            self.selected_pid = rows.first().map(|r| r.entry.pid);
        }
    }

    /// Return filtered and sorted (or tree-indented) process rows ready for display.
    pub fn visible_procs(&self) -> Vec<DisplayProcRow> {
        let mut child_counts: BTreeMap<u32, usize> = BTreeMap::new();
        for p in &self.latest_sample.procs {
            *child_counts.entry(p.ppid).or_insert(0) += 1;
        }
        let needle = self.filter_text.to_ascii_lowercase();
        let matches = |p: &ProcEntry| -> bool {
            if needle.is_empty() {
                return true;
            }
            if p.command.to_ascii_lowercase().contains(&needle)
                || p.cwd.to_ascii_lowercase().contains(&needle)
            {
                return true;
            }
            format!("{}", p.pid).contains(&needle)
        };

        if self.tree_mode {
            let mut by_ppid: BTreeMap<u32, Vec<&ProcEntry>> = BTreeMap::new();
            let mut present: BTreeMap<u32, &ProcEntry> = BTreeMap::new();
            for p in &self.latest_sample.procs {
                present.insert(p.pid, p);
            }
            let mut roots: Vec<&ProcEntry> = Vec::new();
            for p in &self.latest_sample.procs {
                if p.ppid == 0 || p.ppid == p.pid || !present.contains_key(&p.ppid) {
                    roots.push(p);
                } else {
                    by_ppid.entry(p.ppid).or_default().push(p);
                }
            }
            let sort_refs = |list: &mut Vec<&ProcEntry>| {
                list.sort_by(|a, b| self.cmp_proc(a, b));
            };
            sort_refs(&mut roots);
            for kids in by_ppid.values_mut() {
                sort_refs(kids);
            }
            let mut out = Vec::with_capacity(self.latest_sample.procs.len());
            let mut stack: Vec<(&ProcEntry, String, bool, bool)> = Vec::new();
            for (i, r) in roots.iter().enumerate().rev() {
                stack.push((*r, String::new(), i + 1 == roots.len(), true));
            }
            let mut visited = 0usize;
            while let Some((node, indent, is_last, is_root)) = stack.pop() {
                visited += 1;
                if visited > 1024 {
                    break;
                }
                let prefix = if is_root {
                    String::new()
                } else if self.ascii_only {
                    format!("{indent}{}", if is_last { "`-" } else { "|-" })
                } else {
                    format!("{indent}{}", if is_last { "└─" } else { "├─" })
                };
                if matches(node) {
                    out.push(DisplayProcRow {
                        entry: node.clone(),
                        prefix,
                        child_count: child_counts.get(&node.pid).copied().unwrap_or(0),
                    });
                }
                if let Some(kids) = by_ppid.get(&node.pid) {
                    let next_indent = if is_root {
                        String::new()
                    } else if self.ascii_only {
                        format!("{indent}{}", if is_last { "  " } else { "| " })
                    } else {
                        format!("{indent}{}", if is_last { "  " } else { "│ " })
                    };
                    for (ki, k) in kids.iter().enumerate().rev() {
                        stack.push((*k, next_indent.clone(), ki + 1 == kids.len(), false));
                    }
                }
            }
            out
        } else {
            let mut list: Vec<&ProcEntry> = self
                .latest_sample
                .procs
                .iter()
                .filter(|p| matches(p))
                .collect();
            list.sort_by(|a, b| self.cmp_proc(a, b));
            list.into_iter()
                .map(|p| DisplayProcRow {
                    child_count: child_counts.get(&p.pid).copied().unwrap_or(0),
                    entry: p.clone(),
                    prefix: String::new(),
                })
                .collect()
        }
    }

    fn cmp_proc(&self, a: &ProcEntry, b: &ProcEntry) -> core::cmp::Ordering {
        let ord = match self.sort_col {
            ProcSort::Pid => a.pid.cmp(&b.pid),
            ProcSort::Ppid => a.ppid.cmp(&b.ppid).then_with(|| a.pid.cmp(&b.pid)),
            ProcSort::State => a.state.cmp(&b.state).then_with(|| a.pid.cmp(&b.pid)),
            ProcSort::Fds => a.fds.cmp(&b.fds).then_with(|| a.pid.cmp(&b.pid)),
            ProcSort::Jail => a.jail_id.cmp(&b.jail_id).then_with(|| a.pid.cmp(&b.pid)),
            ProcSort::Name => a.command.cmp(&b.command).then_with(|| a.pid.cmp(&b.pid)),
        };
        if self.sort_desc { ord.reverse() } else { ord }
    }

    pub fn handle_key(&mut self, key: BtopKey) -> BtopAction {
        if key == BtopKey::CtrlC {
            return BtopAction::Quit;
        }
        if self.show_help {
            self.show_help = false;
            return BtopAction::Redraw;
        }
        if self.filter_active {
            match key {
                BtopKey::Esc => {
                    self.filter_active = false;
                    self.filter_text.clear();
                    self.proc_scroll = 0;
                    return BtopAction::Redraw;
                }
                BtopKey::Enter => {
                    self.filter_active = false;
                    return BtopAction::Redraw;
                }
                BtopKey::Backspace => {
                    self.filter_text.pop();
                    self.proc_scroll = 0;
                    return BtopAction::Redraw;
                }
                BtopKey::Char(c) if (0x20..=0x7E).contains(&c) => {
                    if self.filter_text.len() < 32 {
                        self.filter_text.push(c as char);
                        self.proc_scroll = 0;
                    }
                    return BtopAction::Redraw;
                }
                _ => return BtopAction::None,
            }
        }

        match key {
            BtopKey::Char(b'q' | b'Q') => BtopAction::Quit,
            BtopKey::Esc => {
                if self.show_detail {
                    self.show_detail = false;
                    BtopAction::Redraw
                } else if !self.filter_text.is_empty() {
                    self.filter_text.clear();
                    BtopAction::Redraw
                } else {
                    BtopAction::Quit
                }
            }
            BtopKey::Char(b'h' | b'H' | b'?') => {
                self.show_help = true;
                BtopAction::Redraw
            }
            BtopKey::Char(b'p' | b'P') => {
                let next = (self.preset + 1) % 4;
                self.apply_preset(next);
                self.set_toast(format!("Preset {}", self.preset));
                BtopAction::Redraw
            }
            BtopKey::Char(b'1') => {
                self.toggle_panel(1);
                BtopAction::Redraw
            }
            BtopKey::Char(b'2') => {
                self.toggle_panel(2);
                BtopAction::Redraw
            }
            BtopKey::Char(b'3') => {
                self.toggle_panel(3);
                BtopAction::Redraw
            }
            BtopKey::Char(b'4') => {
                self.toggle_panel(4);
                BtopAction::Redraw
            }
            BtopKey::Char(b'c' | b'C') => {
                self.theme = self.theme.next();
                self.set_toast(format!("Theme: {}", self.theme.name()));
                BtopAction::Redraw
            }
            BtopKey::Char(b'e' | b'E') => {
                self.tree_mode = !self.tree_mode;
                self.set_toast(format!("Tree view: {}", if self.tree_mode { "on" } else { "off" }));
                BtopAction::Redraw
            }
            BtopKey::Char(b'f' | b'F' | b'/') => {
                self.filter_active = true;
                BtopAction::Redraw
            }
            BtopKey::Char(b's' | b'>' | b'.') | BtopKey::Right => {
                self.sort_col = self.sort_col.next();
                self.set_toast(format!("Sort by: {}", self.sort_col.label()));
                BtopAction::Redraw
            }
            BtopKey::Char(b'<' | b',') | BtopKey::Left => {
                self.sort_col = self.sort_col.prev();
                self.set_toast(format!("Sort by: {}", self.sort_col.label()));
                BtopAction::Redraw
            }
            BtopKey::Char(b'r' | b'R') => {
                self.sort_desc = !self.sort_desc;
                BtopAction::Redraw
            }
            BtopKey::Char(b'+' | b'=') => {
                self.update_ms = (self.update_ms + 200).min(5000);
                self.set_toast(format!("Update interval: {} ms", self.update_ms));
                BtopAction::Redraw
            }
            BtopKey::Char(b'-' | b'_') => {
                self.update_ms = self.update_ms.saturating_sub(200).max(200);
                self.set_toast(format!("Update interval: {} ms", self.update_ms));
                BtopAction::Redraw
            }
            BtopKey::Char(b'n' | b'N' | b'b' | b'B') => {
                let n = self.metrics.nets.len();
                if n > 1 {
                    self.selected_iface = (self.selected_iface + 1) % n;
                    self.net_rx_hist = HistoryRing::new(HISTORY_CAP);
                    self.net_tx_hist = HistoryRing::new(HISTORY_CAP);
                    let name = self.metrics.nets[self.selected_iface].name.clone();
                    self.set_toast(format!("Net interface: {name}"));
                }
                BtopAction::Redraw
            }
            BtopKey::Up => {
                self.move_selection(-1);
                BtopAction::Redraw
            }
            BtopKey::Down => {
                self.move_selection(1);
                BtopAction::Redraw
            }
            BtopKey::PageUp => {
                self.move_selection(-8);
                BtopAction::Redraw
            }
            BtopKey::PageDown => {
                self.move_selection(8);
                BtopAction::Redraw
            }
            BtopKey::Home => {
                self.move_selection(-10000);
                BtopAction::Redraw
            }
            BtopKey::End => {
                self.move_selection(10000);
                BtopAction::Redraw
            }
            BtopKey::Enter => {
                self.show_detail = !self.show_detail;
                BtopAction::Redraw
            }
            BtopKey::Char(b't' | b'k') => self.request_signal(SIGTERM),
            BtopKey::Char(b'K') => self.request_signal(SIGKILL),
            _ => BtopAction::None,
        }
    }

    fn toggle_panel(&mut self, idx: u8) {
        let count = usize::from(self.show_cpu)
            + usize::from(self.show_mem)
            + usize::from(self.show_net)
            + usize::from(self.show_proc);
        let flag = match idx {
            1 => &mut self.show_cpu,
            2 => &mut self.show_mem,
            3 => &mut self.show_net,
            _ => &mut self.show_proc,
        };
        if *flag && count <= 1 {
            return; // Keep at least one panel visible.
        }
        *flag = !*flag;
    }

    fn move_selection(&mut self, delta: isize) {
        let rows = self.visible_procs();
        if rows.is_empty() {
            self.selected_pid = None;
            return;
        }
        let cur = self
            .selected_pid
            .and_then(|sp| rows.iter().position(|r| r.entry.pid == sp))
            .unwrap_or(0);
        let next = (cur as isize + delta).clamp(0, (rows.len() - 1) as isize) as usize;
        self.selected_pid = Some(rows[next].entry.pid);
    }

    fn request_signal(&mut self, sig: i32) -> BtopAction {
        let Some(pid) = self.selected_pid else {
            return BtopAction::None;
        };
        if pid <= 1 || pid == self.self_pid {
            self.set_toast(format!("Refused to signal protected pid {pid}"));
            return BtopAction::Redraw;
        }
        let name = if sig == SIGKILL { "SIGKILL" } else { "SIGTERM" };
        self.set_toast(format!("Sent {name} to pid {pid}"));
        BtopAction::SendSignal { pid, sig }
    }
}

// ---------------------------------------------------------------------------
// Telemetry parsers (host-testable)
// ---------------------------------------------------------------------------

pub fn parse_proc_list(raw: &str) -> Vec<ProcEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() >= 7 {
            out.push(ProcEntry {
                pid: p[0].parse().unwrap_or(0),
                ppid: p[1].parse().unwrap_or(0),
                state: p[2].chars().next().unwrap_or('?'),
                jail_id: p[3].parse().unwrap_or(0),
                fds: p[4].parse().unwrap_or(0),
                cwd: String::from(p[5]),
                command: p[6..].join(" "),
            });
        }
    }
    out
}

pub fn parse_nvme_smart(raw: &str) -> (Option<u32>, Option<u32>) {
    let mut temp_c = None;
    let mut wear_pct = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("smart_temp_c:") {
            if let Ok(v) = rest.trim().parse::<u32>() {
                temp_c = Some(v);
            }
        } else if let Some(rest) = trimmed.strip_prefix("smart_percent_used:") {
            if let Ok(v) = rest.trim().parse::<u32>() {
                wear_pct = Some(v);
            }
        }
        for tok in trimmed.split_whitespace() {
            if let Some(rest) = tok.strip_prefix("temp=") {
                let digits = rest.trim_end_matches('C');
                if let Ok(v) = digits.parse::<u32>() {
                    temp_c = Some(v);
                }
            } else if let Some(rest) = tok.strip_prefix("wear=") {
                let digits = rest.trim_end_matches('%');
                if let Ok(v) = digits.parse::<u32>() {
                    wear_pct = Some(v);
                }
            }
        }
    }
    (temp_c, wear_pct)
}

pub fn parse_disks(iostat_raw: &str, blk_raw: &str, nvme_raw: Option<&str>) -> Vec<DiskSample> {
    let mut size_map: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for line in blk_raw.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() >= 6 {
            let sz = p[3].parse::<u64>().unwrap_or(0);
            size_map.insert(String::from(p[0]), (sz, String::from(p[5])));
        }
    }
    let (nvme_temp, nvme_wear) = nvme_raw.map(parse_nvme_smart).unwrap_or((None, None));
    let mut out = Vec::new();
    for line in iostat_raw.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() >= 8 {
            let name = String::from(p[0]);
            let driver = String::from(p[1]);
            let sec_sz = p[3].parse::<u64>().unwrap_or(512);
            let read_ops = p[4].parse::<u64>().unwrap_or(0);
            let write_ops = p[5].parse::<u64>().unwrap_or(0);
            let read_bytes = p[6].parse::<u64>().unwrap_or(0).saturating_mul(sec_sz);
            let write_bytes = p[7].parse::<u64>().unwrap_or(0).saturating_mul(sec_sz);
            let (size_bytes, mountpoint) = size_map
                .get(&name)
                .cloned()
                .unwrap_or_else(|| (p[2].parse::<u64>().unwrap_or(0).saturating_mul(sec_sz), String::from("-")));
            let is_nvme = name.starts_with("nvme") || driver.contains("nvme");
            out.push(DiskSample {
                name,
                driver,
                size_bytes,
                mountpoint,
                read_ops,
                write_ops,
                read_bytes,
                write_bytes,
                temp_c: if is_nvme { nvme_temp } else { None },
                wear_pct: if is_nvme { nvme_wear } else { None },
            });
        }
    }
    out
}

pub fn parse_net_ifaces(raw: &str) -> Vec<NetIfaceSample> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() >= 11 && p[0] == "IFACE" {
            let rx_pkts = p[8].parse::<u64>().unwrap_or(0);
            let tx_pkts = p[9].parse::<u64>().unwrap_or(0);
            let rx_bytes = p.get(11).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            let tx_bytes = p.get(12).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            out.push(NetIfaceSample {
                name: String::from(p[1]),
                up: p[2] == "UP",
                mac: String::from(p[3]),
                cidr: String::from(p[4]),
                gateway: String::from(p[5]),
                mode: String::from(p[7]),
                rx_pkts,
                tx_pkts,
                rx_bytes,
                tx_bytes,
            });
        }
    }
    out
}

pub fn parse_net_socket_counts(raw: &str) -> (u32, u32, u32) {
    let mut estab = 0u32;
    let mut listen = 0u32;
    let mut udp = 0u32;
    for line in raw.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() >= 2 {
            if p[0] == "udp" {
                udp += 1;
            } else if p[0] == "tcp" {
                match p[1] {
                    "ESTABLISHED" => estab += 1,
                    "LISTEN" => listen += 1,
                    _ => {}
                }
            }
        }
    }
    (estab, listen, udp)
}

// ---------------------------------------------------------------------------
// Human-readable formatting helpers
// ---------------------------------------------------------------------------

pub fn fmt_bytes(b: u64) -> String {
    if b >= 1u64 << 30 {
        let gib = b >> 30;
        let dec = ((b >> 20) & 1023) * 10 / 1024;
        format!("{gib}.{dec}GiB")
    } else if b >= 1u64 << 20 {
        let mib = b >> 20;
        let dec = ((b >> 10) & 1023) * 10 / 1024;
        format!("{mib}.{dec}MiB")
    } else if b >= 1024 {
        let kib = b >> 10;
        let dec = (b & 1023) * 10 / 1024;
        format!("{kib}.{dec}KiB")
    } else {
        format!("{b}B")
    }
}

pub fn fmt_rate(bps: u64) -> String {
    format!("{}/s", fmt_bytes(bps))
}

pub fn fmt_uptime(sec: u64) -> String {
    let days = sec / 86400;
    let h = (sec % 86400) / 3600;
    let m = (sec % 3600) / 60;
    let s = sec % 60;
    if days > 0 {
        format!("{days}d {h:02}:{m:02}:{s:02}")
    } else {
        format!("{h:02}:{m:02}:{s:02}")
    }
}

pub fn fmt_count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{}.{}M", n / 1_000_000, (n % 1_000_000) / 100_000)
    } else if n >= 1_000 {
        format!("{}.{}k", n / 1_000, (n % 1_000) / 100)
    } else {
        format!("{n}")
    }
}
