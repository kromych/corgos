//! Responsive 4-panel `btop` layout engine, off-screen cell buffer, and minimal-diff
//! ANSI terminal serializer (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use crate::btop::graph::{draw_braille_graph, draw_meter, draw_sparkline, gradient_stop};
use crate::btop::{
    fmt_bytes, fmt_count, fmt_rate, fmt_uptime, BtopState, DisplayProcRow, ThemePalette,
};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

impl Rect {
    pub fn inner(self) -> Self {
        Self {
            x: self.x.saturating_add(1),
            y: self.y.saturating_add(1),
            w: self.w.saturating_sub(2),
            h: self.h.saturating_sub(2),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Style {
    pub fg: Option<u8>,
    pub bg: Option<u8>,
    pub bold: bool,
    pub dim: bool,
    pub reverse: bool,
}

impl Style {
    pub const fn plain() -> Self {
        Self {
            fg: None,
            bg: None,
            bold: false,
            dim: false,
            reverse: false,
        }
    }

    pub const fn fg(c: u8) -> Self {
        Self {
            fg: Some(c),
            bg: None,
            bold: false,
            dim: false,
            reverse: false,
        }
    }

    pub const fn fg_bg(fg: u8, bg: u8) -> Self {
        Self {
            fg: Some(fg),
            bg: Some(bg),
            bold: false,
            dim: false,
            reverse: false,
        }
    }

    pub const fn bold(mut self) -> Self {
        self.bold = true;
        self
    }

    pub const fn dim(mut self) -> Self {
        self.dim = true;
        self
    }

    pub const fn reverse(mut self) -> Self {
        self.reverse = true;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cell {
    pub ch: char,
    pub style: Style,
}

impl Default for Cell {
    fn default() -> Self {
        Self {
            ch: ' ',
            style: Style::plain(),
        }
    }
}

/// Off-screen terminal character buffer supporting clipped drawing and differential ANSI output.
#[derive(Debug, Clone)]
pub struct ScreenBuf {
    pub cols: usize,
    pub rows: usize,
    pub cells: Vec<Cell>,
}

impl ScreenBuf {
    pub fn new(cols: usize, rows: usize) -> Self {
        let c = cols.clamp(1, 240);
        let r = rows.clamp(1, 72);
        Self {
            cols: c,
            rows: r,
            cells: vec![Cell::default(); c * r],
        }
    }

    pub fn too_small(&self) -> bool {
        self.cols < 40 || self.rows < 12
    }

    pub fn clear(&mut self) {
        self.cells.fill(Cell::default());
    }

    #[inline]
    pub fn set(&mut self, x: usize, y: usize, ch: char, style: Style) {
        if x < self.cols && y < self.rows {
            self.cells[y * self.cols + x] = Cell { ch, style };
        }
    }

    #[inline]
    pub fn get(&self, x: usize, y: usize) -> Cell {
        if x < self.cols && y < self.rows {
            self.cells[y * self.cols + x]
        } else {
            Cell::default()
        }
    }

    pub fn fill_rect(&mut self, rect: Rect, ch: char, style: Style) {
        for dy in 0..rect.h {
            let y = rect.y + dy;
            if y >= self.rows {
                break;
            }
            for dx in 0..rect.w {
                let x = rect.x + dx;
                if x >= self.cols {
                    break;
                }
                self.cells[y * self.cols + x] = Cell { ch, style };
            }
        }
    }

    pub fn put_str(&mut self, x: usize, y: usize, max_w: usize, s: &str, style: Style) -> usize {
        if y >= self.rows || max_w == 0 {
            return 0;
        }
        let mut written = 0usize;
        for ch in s.chars() {
            if written >= max_w || x + written >= self.cols {
                break;
            }
            self.cells[y * self.cols + x + written] = Cell { ch, style };
            written += 1;
        }
        written
    }

    pub fn draw_box(
        &mut self,
        rect: Rect,
        border_fg: u8,
        title_left: &str,
        title_right: &str,
        pal: ThemePalette,
        ascii_only: bool,
    ) {
        if rect.w < 2 || rect.h < 2 {
            return;
        }
        let (tl, tr, bl, br, hch, vch) = if ascii_only {
            ('+', '+', '+', '+', '-', '|')
        } else {
            ('╭', '╮', '╰', '╯', '─', '│')
        };
        let bs = Style::fg(border_fg);
        let x0 = rect.x;
        let y0 = rect.y;
        let x1 = rect.x + rect.w - 1;
        let y1 = rect.y + rect.h - 1;

        self.set(x0, y0, tl, bs);
        self.set(x1, y0, tr, bs);
        self.set(x0, y1, bl, bs);
        self.set(x1, y1, br, bs);
        for x in (x0 + 1)..x1 {
            self.set(x, y0, hch, bs);
            self.set(x, y1, hch, bs);
        }
        for y in (y0 + 1)..y1 {
            self.set(x0, y, vch, bs);
            self.set(x1, y, vch, bs);
        }

        let inner_w = rect.w.saturating_sub(2);
        if !title_left.is_empty() && inner_w >= 4 {
            let max_l = inner_w.saturating_sub(1);
            self.put_str(x0 + 2, y0, max_l, title_left, Style::fg(pal.title).bold());
        }
        if !title_right.is_empty() && inner_w > title_left.chars().count() + 4 {
            let rlen = title_right.chars().count();
            let avail = inner_w.saturating_sub(title_left.chars().count() + 3);
            if rlen <= avail {
                self.put_str(x1 - rlen - 1, y0, rlen, title_right, Style::fg(pal.muted));
            }
        }
    }
}

fn emit_sgr(out: &mut String, prev: Style, next: Style) {
    if prev == next {
        return;
    }
    out.push_str("\x1b[0");
    if next.bold {
        out.push_str(";1");
    }
    if next.dim {
        out.push_str(";2");
    }
    if next.reverse {
        out.push_str(";7");
    }
    if let Some(fg) = next.fg {
        let _ = write!(out, ";38;5;{fg}");
    }
    if let Some(bg) = next.bg {
        let _ = write!(out, ";48;5;{bg}");
    }
    out.push('m');
}

/// Emit minimal ANSI escape sequences transforming `prev` (or an empty screen) into `curr`.
pub fn diff_to_ansi(prev: Option<&ScreenBuf>, curr: &ScreenBuf) -> String {
    let prev = prev.filter(|p| p.cols == curr.cols && p.rows == curr.rows);
    let mut out = String::new();
    let mut cur_style = Style::plain();
    if prev.is_none() {
        out.reserve(curr.cols * curr.rows * 2);
        out.push_str("\x1b[0m\x1b[H\x1b[2J");
    }
    let mut cur_pos: Option<(usize, usize)> = None;

    for y in 0..curr.rows {
        for x in 0..curr.cols {
            let c = curr.get(x, y);
            let old = prev.map_or_else(Cell::default, |p| p.get(x, y));
            if c == old {
                continue;
            }
            // Avoid writing the bottom-right corner cell on terminals that auto-scroll on wrap.
            if y + 1 == curr.rows && x + 1 == curr.cols {
                continue;
            }
            if cur_pos != Some((x, y)) {
                let _ = write!(out, "\x1b[{};{}H", y + 1, x + 1);
            }
            emit_sgr(&mut out, cur_style, c.style);
            cur_style = c.style;
            out.push(c.ch);
            cur_pos = Some((x + 1, y));
        }
    }
    if cur_style != Style::plain() {
        out.push_str("\x1b[0m");
    }
    out
}

/// Render the full `btop` frame into `screen` according to active panels, theme, and state.
pub fn render_frame(state: &mut BtopState, screen: &mut ScreenBuf) {
    screen.clear();
    let pal = state.theme.palette();
    let cols = screen.cols;
    let rows = screen.rows;
    if screen.too_small() {
        screen.put_str(0, 0, cols.saturating_sub(1), "Resize to 40x12 (q)", Style::fg(pal.title));
        return;
    }
    let body_h = rows.saturating_sub(1);

    let has_bottom = state.show_mem || state.show_net || state.show_proc;
    let cpu_h = if state.show_cpu && has_bottom {
        let cap_h = body_h.saturating_sub(6);
        let min_h = 6usize.min(cap_h);
        (body_h * 38 / 100).clamp(min_h, 22usize.max(min_h)).min(cap_h)
    } else if state.show_cpu {
        body_h
    } else {
        0
    };

    if state.show_cpu && cpu_h >= 4 {
        let cpu_rect = Rect {
            x: 0,
            y: 0,
            w: cols,
            h: cpu_h,
        };
        render_cpu_box(state, screen, cpu_rect, pal);
    }

    let bot_y = cpu_h;
    let bot_h = body_h.saturating_sub(cpu_h);
    if has_bottom && bot_h >= 4 {
        let has_left = state.show_mem || state.show_net;
        let has_right = state.show_proc;
        let left_w = if has_left && has_right {
            let min_w = (cols / 3).min(32);
            let max_w = cols.saturating_sub(min_w).max(min_w);
            (cols * 46 / 100).clamp(min_w, max_w)
        } else if has_left {
            cols
        } else {
            0
        };

        if has_left {
            let mem_h = if state.show_mem && state.show_net {
                let min_h = (bot_h / 2).min(4);
                let max_h = bot_h.saturating_sub(min_h).max(min_h);
                (bot_h * 52 / 100).clamp(min_h, max_h)
            } else if state.show_mem {
                bot_h
            } else {
                0
            };
            if state.show_mem && mem_h >= 4 {
                render_mem_disks_box(
                    state,
                    screen,
                    Rect { x: 0, y: bot_y, w: left_w, h: mem_h },
                    pal,
                );
            }
            let net_h = bot_h.saturating_sub(mem_h);
            if state.show_net && net_h >= 4 {
                render_net_box(
                    state,
                    screen,
                    Rect { x: 0, y: bot_y + mem_h, w: left_w, h: net_h },
                    pal,
                );
            }
        }

        if has_right {
            let px = left_w;
            let pw = cols.saturating_sub(left_w);
            if pw >= 20 {
                render_proc_box(
                    state,
                    screen,
                    Rect { x: px, y: bot_y, w: pw, h: bot_h },
                    pal,
                );
            }
        }
    }

    render_status_bar(state, screen, pal);
    if state.show_help {
        render_help_modal(state, screen, pal);
    }
}

fn render_cpu_box(state: &BtopState, screen: &mut ScreenBuf, rect: Rect, pal: ThemePalette) {
    let s = &state.latest_sample;
    let m = &state.metrics;
    let up = fmt_uptime(s.uptime_sec);
    let title_l = format!(
        " 1 cpu [CorgOS {} | {} CPUs | up {} | {}] ",
        s.arch,
        s.cpus.len().max(1),
        up,
        s.wall_hms
    );
    let title_r = format!(" {}ms | p:{} | {} ", state.update_ms, state.preset, state.theme.name());
    screen.draw_box(rect, pal.cpu_box, &title_l, &title_r, pal, state.ascii_only);

    let inner = rect.inner();
    if inner.w < 16 || inner.h < 2 {
        return;
    }

    let stats_w = (inner.w * 42 / 100).clamp(28, 66).min(inner.w.saturating_sub(10));
    let graph_w = inner.w.saturating_sub(stats_w + 1);
    let stops = (pal.grad_low, pal.grad_mid, pal.grad_high);

    if graph_w >= 8 {
        let samples = state.cpu_hist.tail_padded(graph_w * 2);
        let g_rect = Rect {
            x: inner.x,
            y: inner.y,
            w: graph_w,
            h: inner.h,
        };
        draw_braille_graph(screen, g_rect, &samples, 1000, false, stops, state.ascii_only);
        screen.put_str(inner.x, inner.y, 4, "100%", Style::fg(pal.muted).dim());
        if inner.h >= 4 {
            screen.put_str(inner.x, inner.y + inner.h / 2, 3, "50%", Style::fg(pal.muted).dim());
        }
        let vdiv = if state.ascii_only { '|' } else { '│' };
        for dy in 0..inner.h {
            screen.set(inner.x + graph_w, inner.y + dy, vdiv, Style::fg(pal.muted).dim());
        }
    }

    let sx = inner.x + graph_w + 1;
    let mut sy = inner.y;

    // Row 0: Total CPU gauge
    let tp = m.total_cpu_tenths;
    let total_lbl = format!("CPU {:>3}.{}% ", tp / 10, tp % 10);
    let c_tot = gradient_stop(tp as usize, 1000, stops);
    let lw = screen.put_str(sx, sy, stats_w, &total_lbl, Style::fg(c_tot).bold());
    let bar_w = stats_w.saturating_sub(lw);
    draw_meter(
        screen,
        Rect { x: sx + lw, y: sy, w: bar_w, h: 1 },
        tp,
        stops,
        pal.muted,
        state.ascii_only,
    );
    sy += 1;

    // Row 1: PMU & kernel rate counters
    if sy < inner.y + inner.h {
        let pmu_str = if let Some(ipc100) = m.hw_ipc_hundredths {
            format!(
                "IPC:{}.{:02} IRQ:{}/s CTX:{}/s PF:{}",
                ipc100 / 100,
                ipc100 % 100,
                fmt_count(m.irqs_per_sec),
                fmt_count(m.ctx_per_sec),
                fmt_count(m.page_faults_total),
            )
        } else {
            format!(
                "IRQ:{}/s CTX:{}/s SYS:{}/s PF:{}",
                fmt_count(m.irqs_per_sec),
                fmt_count(m.ctx_per_sec),
                fmt_count(m.syscalls_per_sec),
                fmt_count(m.page_faults_total),
            )
        };
        screen.put_str(sx, sy, stats_w, &pmu_str, Style::fg(pal.muted));
        sy += 1;
    }

    // Per-core meters (1-column or 2-column layout depending on core count and available rows).
    let avail_rows = (inner.y + inner.h).saturating_sub(sy);
    let n_cores = m.core_cpu_tenths.len();
    if avail_rows == 0 || n_cores == 0 {
        return;
    }
    let two_cols = n_cores > avail_rows && stats_w >= 30;
    let col_w = if two_cols { (stats_w - 1) / 2 } else { stats_w };

    for (ci, &cpct) in m.core_cpu_tenths.iter().enumerate() {
        let (col_idx, row_idx) = if two_cols {
            (ci % 2, ci / 2)
        } else {
            (0, ci)
        };
        if row_idx >= avail_rows {
            break;
        }
        let cx = sx + col_idx * (col_w + 1);
        let cy = sy + row_idx;
        let lbl = format!("C{:<2}", ci);
        let pct_s = format!(" {:>3}%", cpct / 10);
        let col_c = gradient_stop(cpct as usize, 1000, stops);
        screen.put_str(cx, cy, 3, &lbl, Style::fg(pal.text));
        let spark_w = if !two_cols && col_w >= 26 { 6 } else { 0 };
        let meter_w = col_w.saturating_sub(3 + pct_s.len() + if spark_w > 0 { spark_w + 1 } else { 0 });
        draw_meter(
            screen,
            Rect { x: cx + 3, y: cy, w: meter_w, h: 1 },
            cpct,
            stops,
            pal.muted,
            state.ascii_only,
        );
        screen.put_str(cx + 3 + meter_w, cy, pct_s.len(), &pct_s, Style::fg(col_c));
        if spark_w > 0 && ci < state.core_hists.len() {
            let sp = state.core_hists[ci].tail_padded(spark_w * 2);
            draw_sparkline(
                screen,
                Rect { x: cx + 3 + meter_w + pct_s.len() + 1, y: cy, w: spark_w, h: 1 },
                &sp,
                1000,
                stops,
                state.ascii_only,
            );
        }
    }
}

fn render_mem_disks_box(state: &BtopState, screen: &mut ScreenBuf, rect: Rect, pal: ThemePalette) {
    let m = &state.metrics;
    let title_l = if state.latest_sample.jail_count > 0 {
        format!(" 2 mem & disks [jails:{}] ", state.latest_sample.jail_count)
    } else {
        String::from(" 2 mem & disks ")
    };
    let title_r = format!(" {} ", fmt_bytes(m.mem_total));
    screen.draw_box(rect, pal.mem_box, &title_l, &title_r, pal, state.ascii_only);

    let inner = rect.inner();
    if inner.w < 16 || inner.h < 2 {
        return;
    }
    let stops = (pal.mem_free, pal.grad_mid, pal.grad_high);
    let mut y = inner.y;

    // Row 0: Used memory + bar
    let used_lbl = format!(
        "Used {:>7} {:>2}.{}% ",
        fmt_bytes(m.mem_used),
        m.mem_used_tenths / 10,
        m.mem_used_tenths % 10
    );
    let lw = screen.put_str(inner.x, y, inner.w, &used_lbl, Style::fg(pal.mem_used).bold());
    draw_meter(
        screen,
        Rect { x: inner.x + lw, y, w: inner.w.saturating_sub(lw), h: 1 },
        m.mem_used_tenths,
        stops,
        pal.muted,
        state.ascii_only,
    );
    y += 1;

    // Row 1: Free memory + history sparkline
    if y < inner.y + inner.h {
        let free_lbl = format!("Free {:>7}  ", fmt_bytes(m.mem_free));
        let flw = screen.put_str(inner.x, y, inner.w, &free_lbl, Style::fg(pal.mem_free));
        let sp_w = inner.w.saturating_sub(flw);
        if sp_w >= 4 {
            let sp = state.mem_hist.tail_padded(sp_w * 2);
            draw_sparkline(
                screen,
                Rect { x: inner.x + flw, y, w: sp_w, h: 1 },
                &sp,
                1000,
                stops,
                state.ascii_only,
            );
        }
        y += 1;
    }

    // Disks divider + live storage rows
    if y < inner.y + inner.h {
        let hch = if state.ascii_only { '-' } else { '─' };
        for dx in 0..inner.w {
            screen.set(inner.x + dx, y, hch, Style::fg(pal.muted).dim());
        }
        let d_hdr = format!(
            " disks R:{} W:{} ",
            fmt_rate(m.total_disk_read_bps),
            fmt_rate(m.total_disk_write_bps)
        );
        screen.put_str(inner.x + 1, y, inner.w.saturating_sub(2), &d_hdr, Style::fg(pal.title));
        y += 1;
    }

    for d in &m.disks {
        if y >= inner.y + inner.h {
            break;
        }
        let smart = match (d.temp_c, d.wear_pct) {
            (Some(t), Some(w)) => format!(" {t}°C w:{w}%"),
            (Some(t), None) => format!(" {t}°C"),
            _ => String::new(),
        };
        let line = format!(
            "{:<7} {:>6} {} R:{:<9} W:{:<9}",
            d.name,
            fmt_bytes(d.size_bytes),
            if d.mountpoint == "-" { d.driver.as_str() } else { d.mountpoint.as_str() },
            fmt_rate(d.read_bps),
            fmt_rate(d.write_bps)
        );
        let full_line = if smart.is_empty() {
            line
        } else {
            format!("{line}{smart}")
        };
        screen.put_str(inner.x, y, inner.w, &full_line, Style::fg(pal.text));
        y += 1;

        // If plenty of vertical space, show cumulative read/write totals for this device.
        if y < inner.y + inner.h && inner.h >= 9 {
            let tot = format!(
                "  tot R:{:<8} W:{:<8} ({})",
                fmt_bytes(d.total_read_bytes),
                fmt_bytes(d.total_write_bytes),
                d.driver
            );
            screen.put_str(inner.x, y, inner.w, &tot, Style::fg(pal.muted));
            y += 1;
        }
    }

    // If extra vertical height remains, draw disk I/O Braille activity chart.
    let rem_h = (inner.y + inner.h).saturating_sub(y);
    if rem_h >= 2 {
        let max_io = state
            .disk_r_hist
            .max_val()
            .max(state.disk_w_hist.max_val())
            .max(64 * 1024);
        let r_h = rem_h / 2;
        let w_h = rem_h - r_h;
        let rs = state.disk_r_hist.tail_padded(inner.w * 2);
        let ws = state.disk_w_hist.tail_padded(inner.w * 2);
        draw_braille_graph(
            screen,
            Rect { x: inner.x, y, w: inner.w, h: r_h },
            &rs,
            max_io,
            false,
            (pal.grad_low, pal.grad_mid, pal.grad_high),
            state.ascii_only,
        );
        draw_braille_graph(
            screen,
            Rect { x: inner.x, y: y + r_h, w: inner.w, h: w_h },
            &ws,
            max_io,
            true,
            (pal.net_ul_low, pal.net_ul_high, pal.grad_high),
            state.ascii_only,
        );
    }
}

fn render_net_box(state: &BtopState, screen: &mut ScreenBuf, rect: Rect, pal: ThemePalette) {
    let s = &state.latest_sample;
    let net_opt = state.metrics.nets.get(state.selected_iface);
    let title_l = if let Some(n) = net_opt {
        let st_lbl = if n.up { "UP" } else { "DN" };
        if state.hide_net_addresses {
            format!(" 3 net [{} {}] ", n.name, st_lbl)
        } else {
            format!(" 3 net [{} {} {}] ", n.name, n.cidr, st_lbl)
        }
    } else {
        String::from(" 3 net [no nic] ")
    };
    let title_r = format!(" TCP:{}/{} UDP:{} ", s.tcp_estab, s.tcp_listen, s.udp_count);
    screen.draw_box(rect, pal.net_box, &title_l, &title_r, pal, state.ascii_only);

    let inner = rect.inner();
    if inner.w < 16 || inner.h < 2 {
        return;
    }
    let Some(net) = net_opt else {
        screen.put_str(inner.x, inner.y, inner.w, "No active network interface", Style::fg(pal.muted));
        return;
    };

    let info_rows = if inner.h >= 6 && !state.hide_net_addresses { 3 } else { 2 };
    let graph_h = inner.h.saturating_sub(info_rows);
    let mut y = inner.y;

    if graph_h >= 2 {
        let dl_h = graph_h.div_ceil(2);
        let ul_h = graph_h - dl_h;
        let dl_max = state.net_rx_hist.max_val().max(4096);
        let ul_max = state.net_tx_hist.max_val().max(4096);
        let dl_s = state.net_rx_hist.tail_padded(inner.w * 2);
        let ul_s = state.net_tx_hist.tail_padded(inner.w * 2);
        draw_braille_graph(
            screen,
            Rect { x: inner.x, y, w: inner.w, h: dl_h },
            &dl_s,
            dl_max,
            false,
            (pal.net_dl_low, pal.net_dl_high, pal.title),
            state.ascii_only,
        );
        if ul_h > 0 {
            draw_braille_graph(
                screen,
                Rect { x: inner.x, y: y + dl_h, w: inner.w, h: ul_h },
                &ul_s,
                ul_max,
                true,
                (pal.net_ul_low, pal.net_ul_high, pal.grad_high),
                state.ascii_only,
            );
        }
        y += graph_h;
    }

    let dn_sym = if state.ascii_only { 'v' } else { '▼' };
    let up_sym = if state.ascii_only { '^' } else { '▲' };
    let dl_line = format!(
        "{dn_sym} RX {:<10} Top {:<9} Tot {:<8}",
        fmt_rate(net.rx_bps),
        fmt_rate(net.rx_top_bps),
        fmt_bytes(net.rx_bytes)
    );
    screen.put_str(inner.x, y, inner.w, &dl_line, Style::fg(pal.net_dl_high));
    y += 1;

    if y < inner.y + inner.h {
        let ul_line = format!(
            "{up_sym} TX {:<10} Top {:<9} Tot {:<8}",
            fmt_rate(net.tx_bps),
            fmt_rate(net.tx_top_bps),
            fmt_bytes(net.tx_bytes)
        );
        screen.put_str(inner.x, y, inner.w, &ul_line, Style::fg(pal.net_ul_high));
        y += 1;
    }

    if !state.hide_net_addresses && y < inner.y + inner.h {
        let meta = format!(
            "MAC {} GW {} pkts:{}/{}",
            net.mac, net.gateway, fmt_count(net.rx_pkts), fmt_count(net.tx_pkts)
        );
        screen.put_str(inner.x, y, inner.w, &meta, Style::fg(pal.muted));
    }
}

fn render_proc_box(state: &mut BtopState, screen: &mut ScreenBuf, rect: Rect, pal: ThemePalette) {
    let rows = state.visible_procs();
    let dir_ch = if state.sort_desc {
        if state.ascii_only { 'v' } else { '▼' }
    } else if state.ascii_only {
        '^'
    } else {
        '▲'
    };
    let filt_part = if state.filter_text.is_empty() {
        String::new()
    } else {
        format!(" [f:{}]", state.filter_text)
    };
    let tree_part = if state.tree_mode { " [tree]" } else { "" };
    let title_l = format!(" 4 proc ({}){}{} ", rows.len(), filt_part, tree_part);
    let title_r = format!(" sort:{}{} ", state.sort_col.label(), dir_ch);
    screen.draw_box(rect, pal.proc_box, &title_l, &title_r, pal, state.ascii_only);

    let inner = rect.inner();
    if inner.w < 16 || inner.h < 2 {
        return;
    }

    let sel_idx = state
        .selected_pid
        .and_then(|sp| rows.iter().position(|r| r.entry.pid == sp))
        .unwrap_or(0);
    let selected_row: Option<&DisplayProcRow> = rows.get(sel_idx);

    let mut y = inner.y;
    let footer_rows = usize::from(state.filter_active);

    // Optional Process Detail Drawer when user presses Enter.
    if state.show_detail && inner.h >= 7 {
        if let Some(sr) = selected_row {
            let p = &sr.entry;
            let d1 = format!(
                "PID:{} PPID:{} ST:{} JAIL:{} FDS:{} KIDS:{}",
                p.pid, p.ppid, p.state, p.jail_id, p.fds, sr.child_count
            );
            let d2 = format!("CMD: {}  CWD: {}", p.command, p.cwd);
            screen.put_str(inner.x, y, inner.w, &d1, Style::fg(pal.hi_key).bold());
            screen.put_str(inner.x, y + 1, inner.w, &d2, Style::fg(pal.text));
            let hch = if state.ascii_only { '-' } else { '─' };
            for dx in 0..inner.w {
                screen.set(inner.x + dx, y + 2, hch, Style::fg(pal.muted).dim());
            }
            y += 3;
        }
    }

    // Column header row
    let show_cwd = inner.w >= 58;
    let hdr = if show_cwd {
        format!("{:<5} {:<5} {:<2} {:<2} {:<3} {:<14} COMMAND", "PID", "PPID", "ST", "JL", "FD", "CWD")
    } else {
        format!("{:<5} {:<5} {:<2} {:<3} COMMAND", "PID", "PPID", "ST", "FD")
    };
    screen.put_str(inner.x, y, inner.w, &hdr, Style::fg(pal.title).bold());
    y += 1;

    let list_h = (inner.y + inner.h).saturating_sub(y + footer_rows);
    if list_h == 0 {
        return;
    }

    // Keep selected row visible within viewport.
    if sel_idx < state.proc_scroll {
        state.proc_scroll = sel_idx;
    } else if sel_idx >= state.proc_scroll + list_h {
        state.proc_scroll = sel_idx + 1 - list_h;
    }
    if state.proc_scroll >= rows.len() {
        state.proc_scroll = rows.len().saturating_sub(1);
    }

    let need_sb = rows.len() > list_h;
    let text_w = if need_sb { inner.w.saturating_sub(1) } else { inner.w };

    for row_off in 0..list_h {
        let idx = state.proc_scroll + row_off;
        let Some(r) = rows.get(idx) else {
            break;
        };
        let p = &r.entry;
        let is_sel = Some(p.pid) == state.selected_pid;
        let line = if show_cwd {
            let cwd_short: String = p.cwd.chars().take(14).collect();
            format!(
                "{:<5} {:<5} {:<2} {:<2} {:<3} {:<14} {}{}",
                p.pid, p.ppid, p.state, p.jail_id, p.fds, cwd_short, r.prefix, p.command
            )
        } else {
            format!(
                "{:<5} {:<5} {:<2} {:<3} {}{}",
                p.pid, p.ppid, p.state, p.fds, r.prefix, p.command
            )
        };
        let style = if is_sel {
            if state.theme == crate::btop::ThemeId::Mono {
                Style::fg(pal.sel_fg).reverse().bold()
            } else {
                Style::fg_bg(pal.sel_fg, pal.sel_bg).bold()
            }
        } else if p.state == 'R' {
            Style::fg(pal.grad_low)
        } else if p.state == 'Z' {
            Style::fg(pal.grad_high)
        } else {
            Style::fg(pal.text)
        };
        if is_sel {
            screen.fill_rect(Rect { x: inner.x, y: y + row_off, w: text_w, h: 1 }, ' ', style);
        }
        screen.put_str(inner.x, y + row_off, text_w, &line, style);
    }

    if need_sb && list_h >= 2 {
        let sb_x = inner.x + inner.w - 1;
        let thumb_pos = (state.proc_scroll * (list_h - 1)) / rows.len().saturating_sub(list_h).max(1);
        let track_ch = if state.ascii_only { ':' } else { '│' };
        let thumb_ch = if state.ascii_only { '#' } else { '█' };
        for i in 0..list_h {
            let (ch, st) = if i == thumb_pos {
                (thumb_ch, Style::fg(pal.hi_key))
            } else {
                (track_ch, Style::fg(pal.muted).dim())
            };
            screen.set(sb_x, y + i, ch, st);
        }
    }

    if state.filter_active {
        let fy = inner.y + inner.h - 1;
        let prompt = format!("Filter: {}_  (Enter:apply Esc:clear)", state.filter_text);
        let st = Style::fg_bg(pal.sel_fg, pal.sel_bg);
        screen.fill_rect(Rect { x: inner.x, y: fy, w: inner.w, h: 1 }, ' ', st);
        screen.put_str(inner.x, fy, inner.w, &prompt, st);
    }
}

fn render_status_bar(state: &BtopState, screen: &mut ScreenBuf, pal: ThemePalette) {
    if screen.rows == 0 || screen.cols == 0 {
        return;
    }
    let y = screen.rows - 1;
    let legend = "q:quit h:help 1-4:boxes p:preset e:tree f:filter s:sort r:rev Enter:info t/K:sig +/-:rate n:nic c:theme";
    if let Some((ref msg, _)) = state.toast {
        let m = format!(" {msg} ");
        let mw = screen.put_str(0, y, screen.cols, &m, Style::fg_bg(pal.sel_fg, pal.sel_bg).bold());
        if mw + 2 < screen.cols {
            screen.put_str(mw + 1, y, screen.cols - mw - 1, legend, Style::fg(pal.muted));
        }
    } else {
        screen.put_str(0, y, screen.cols, legend, Style::fg(pal.muted));
    }
}

fn render_help_modal(state: &BtopState, screen: &mut ScreenBuf, pal: ThemePalette) {
    let w = 54usize.min(screen.cols.saturating_sub(4));
    let h = 15usize.min(screen.rows.saturating_sub(2));
    if w < 30 || h < 10 {
        return;
    }
    let rect = Rect {
        x: (screen.cols - w) / 2,
        y: (screen.rows - h) / 2,
        w,
        h,
    };
    screen.fill_rect(rect, ' ', Style::fg(pal.text));
    screen.draw_box(rect, pal.hi_key, " btop help ", " any key to close ", pal, state.ascii_only);
    let lines = [
        "q / Ctrl+C     Quit btop",
        "p / 1 2 3 4    Cycle preset / toggle CPU,Mem,Net,Proc",
        "Up / Down      Select process (PgUp/PgDn/Home/End)",
        "Enter          Toggle process detail drawer",
        "e              Toggle parent-child process tree",
        "f or /         Filter processes by name/pid/cwd",
        "s / < / >      Cycle sort column; r reverses order",
        "t or k / K     Send SIGTERM / SIGKILL to selected pid",
        "+ / -          Adjust update interval (200..5000 ms)",
        "n or b         Cycle active network interface",
        "c              Cycle color theme (default/nord/gruv/mono)",
        "h or ?         Toggle this help dialog",
    ];
    let inner = rect.inner();
    for (i, line) in lines.iter().enumerate() {
        if i >= inner.h {
            break;
        }
        screen.put_str(inner.x + 1, inner.y + i, inner.w.saturating_sub(2), line, Style::fg(pal.text));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btop::{
        parse_disks, parse_net_ifaces, parse_net_socket_counts, parse_proc_list, BtopAction,
        BtopKey, CpuCoreSample, KeyDecoder, SystemSample, ThemeId,
    };
    use corgos_abi::posix::{SIGKILL, SIGTERM};

    fn make_sample(ts_sec: u64, busy_ms: u64, rx_b: u64, tx_b: u64, disk_r: u64) -> SystemSample {
        let mut cpus = Vec::new();
        for i in 0..8u32 {
            cpus.push(CpuCoreSample {
                cpu_id: i,
                busy_ns: busy_ms * 1_000_000 + (i as u64) * 50_000_000,
                idle_ns: (1000 * ts_sec).saturating_sub(busy_ms) * 1_000_000,
                cycles: 1_000_000 * ts_sec,
                instructions: 1_450_000 * ts_sec,
                syscalls: 500 * ts_sec,
                ipc_calls: 200 * ts_sec,
                irqs: 120 * ts_sec,
                ctx_switches: 300 * ts_sec,
                page_faults: 0,
                pmu_hw: true,
            });
        }
        let procs = parse_proc_list(
            "1 0 S 0 3 / /bin/sh\n\
             2 1 R 0 4 / /bin/btop\n\
             10 1 R 1 5 /work /bin/pkgget\n\
             11 10 R 1 3 /work /bin/gzip\n",
        );
        let disks = parse_disks(
            &format!("nvme0n1 nvme 4194304 512 100 50 {} 4096\nusb0 usb-scsi 62656641 512 10 5 2048 1024\n", disk_r),
            "nvme0n1 disk nvme 2147483648 ext2 /\nusb0 disk usb 32079176192 ext2 /mnt/usb\n",
            Some("model: PC SN730 NVMe WDC 512GB\nsmart_temp_c: 33\nsmart_percent_used: 2\n"),
        );
        let ifaces = parse_net_ifaces(&format!(
            "IFACE wlan0 UP 9c:b6:d0:90:8d:9b 192.168.1.23/24 192.168.1.1 1.1.1.1 dhcp 500 300 4 {rx_b} {tx_b}\n\
             IFACE lo UP 00:00:00:00:00:00 127.0.0.1/8 0.0.0.0 0.0.0.0 static 0 0 0 0 0\n"
        ));
        let (e, l, u) = parse_net_socket_counts(
            "tcp LISTEN 0.0.0.0:22 0.0.0.0:0 0 0\n\
             tcp ESTABLISHED 192.168.1.23:50000 1.1.1.1:443 0 0\n\
             udp LISTEN 0.0.0.0:68 0.0.0.0:0 0 0\n",
        );
        SystemSample {
            arch: String::from("x86_64-v3"),
            uptime_sec: 120 + ts_sec,
            wall_hms: String::from("20:25:00"),
            total_ram: 16u64 << 30,
            free_ram: 15u64 << 30,
            cpus,
            disks,
            ifaces,
            tcp_estab: e,
            tcp_listen: l,
            udp_count: u,
            procs,
            jail_count: 1,
            timestamp_ns: ts_sec * 1_000_000_000,
        }
    }

    #[test]
    fn test_btop_delta_rates_and_parsers() {
        let mut st = BtopState::new(2);
        st.ingest(make_sample(1, 200, 100_000, 50_000, 2048));
        st.ingest(make_sample(2, 600, 1_100_000, 300_000, 10240));

        assert!(st.metrics.total_cpu_tenths > 350 && st.metrics.total_cpu_tenths < 450);
        assert_eq!(st.metrics.hw_ipc_hundredths, Some(145));
        assert_eq!(st.metrics.nets[0].rx_bps, 1_000_000);
        assert_eq!(st.metrics.nets[0].tx_bps, 250_000);
        assert_eq!(st.metrics.disks[0].temp_c, Some(33));
        assert_eq!(st.metrics.disks[0].wear_pct, Some(2));
        assert_eq!(st.metrics.disks[0].read_bps, (10240 - 2048) * 512);
    }

    #[test]
    fn test_btop_renders_across_serial_and_4k_geometries_with_minimal_diff() {
        let mut st = BtopState::new(2);
        for t in 1..=6u64 {
            st.ingest(make_sample(t, t * 250, t * 512_000, t * 128_000, t * 4096));
        }
        for (cols, rows) in [(80, 24), (120, 36), (213, 60)] {
            let mut s1 = ScreenBuf::new(cols, rows);
            render_frame(&mut st, &mut s1);
            let full = diff_to_ansi(None, &s1);
            assert!(full.contains("1 cpu"));
            assert!(full.contains("2 mem"));
            assert!(full.contains("3 net"));
            assert!(full.contains("4 proc"));
            assert!(full.contains("wlan0"));
            assert!(full.contains("nvme0n1"));
            assert!(diff_to_ansi(Some(&s1), &s1).is_empty());

            // Single-tick update emits a much smaller diff than full redraw.
            st.ingest(make_sample(7, 7 * 250, 7 * 512_000, 7 * 128_000, 7 * 4096));
            let mut s2 = ScreenBuf::new(cols, rows);
            render_frame(&mut st, &mut s2);
            let delta = diff_to_ansi(Some(&s1), &s2);
            assert!(delta.len() < full.len());
            assert!(!delta.contains("\x1b[2J") && !delta.contains(['\n', '\r']));
        }
    }

    #[test]
    fn private_network_panel_keeps_interface_and_rates_across_resize_and_switch() {
        let mut st = BtopState::new(2);
        st.ingest(make_sample(1, 100, 100, 100, 0));
        st.ingest(make_sample(2, 300, 1_000_100, 250_100, 0));
        let mut screen = ScreenBuf::new(213, 60);
        render_frame(&mut st, &mut screen);
        let normal = diff_to_ansi(None, &screen);
        assert!(normal.contains("wlan0 192.168.1.23/24 UP"));
        assert!(normal.contains("MAC 9c:b6:d0:90:8d:9b GW 192.168.1.1"));

        st.hide_net_addresses = true;
        for (w, h) in [(93, 27), (80, 24), (213, 60)] {
            for name in ["wlan0", "lo"] {
                let mut screen = ScreenBuf::new(w, h);
                render_frame(&mut st, &mut screen);
                let text = diff_to_ansi(None, &screen);
                assert!(text.contains(&format!("3 net [{name} UP]")));
                assert!(text.contains("RX ") && text.contains("TX "));
                for s in ["192.168.", "127.0.", "9c:b6:", "00:00:00:00", "MAC ", " GW "] {
                    assert!(!text.contains(s));
                }
                st.handle_key(BtopKey::Char(b'n'));
            }
        }
    }

    #[test]
    fn btop_shrinks_to_fit_the_pty_and_repaints_on_restore() {
        let mut st = BtopState::new(2);
        st.ingest(make_sample(1, 200, 0, 0, 0));
        st.ascii_only = true;
        let mut normal = ScreenBuf::new(80, 24);
        render_frame(&mut st, &mut normal);
        let full = diff_to_ansi(None, &normal);
        assert!(full.contains("1 cpu [CorgOS"));
        let mut help = ScreenBuf::new(80, 24);
        st.show_help = true;
        render_frame(&mut st, &mut help);
        let update = diff_to_ansi(Some(&normal), &help);
        assert!(update.contains("btop help") && !update.contains("\x1b[2J"));
        st.show_help = false;
        for (w, h) in [(20, 6), (32, 8), (39, 24), (80, 11)] {
            let mut small = ScreenBuf::new(w, h);
            render_frame(&mut st, &mut small);
            assert_eq!((small.cols, small.rows), (w, h));
            let warning = diff_to_ansi(Some(&normal), &small);
            assert!(warning.contains("\x1b[2J") && warning.contains("Resize to 40x12 (q)"));
            assert!(diff_to_ansi(Some(&small), &small).is_empty());
            assert_eq!(diff_to_ansi(Some(&small), &normal), full);
        }
        // A change only in the bottom-right cell must never force a scroll.
        let mut changed = normal.clone();
        changed.set(79, 23, 'x', Style::plain());
        assert!(diff_to_ansi(Some(&normal), &changed).is_empty());
    }

    #[test]
    fn btop_distinguishes_bare_escape_from_split_pty_keys() {
        let mut kd = KeyDecoder::new();
        for arrow in [b"\x1b[B".as_slice(), b"\x1bOB", b"\x1b[1;5B"] {
            for split in 1..arrow.len() {
                assert!(kd.keys(&arrow[..split]).next().is_none());
                assert!(kd.waiting());
                assert!(kd.keys(&arrow[split..]).eq([BtopKey::Down]));
                assert!(!kd.waiting());
            }
        }
        assert!(kd.keys(b"\x1b").next().is_none());
        assert!(kd.keys(&[]).eq([BtopKey::Esc]));
        assert!(kd.keys(b"\x1b[").next().is_none());
        assert!(kd.keys(&[]).next().is_none());
        assert!(kd.keys(b"q").eq([BtopKey::Char(b'q')]));
    }

    #[test]
    fn test_btop_tree_filter_sort_keys_and_signal_safety() {
        let mut st = BtopState::new(2);
        st.ingest(make_sample(1, 200, 0, 0, 0));

        // PID 1 and self PID 2 are protected from signals.
        st.selected_pid = Some(1);
        assert_eq!(st.handle_key(BtopKey::Char(b't')), BtopAction::Redraw);
        st.selected_pid = Some(2);
        assert_eq!(st.handle_key(BtopKey::Char(b'K')), BtopAction::Redraw);

        // Selecting PID 10 allows SIGTERM and SIGKILL.
        st.selected_pid = Some(10);
        assert_eq!(
            st.handle_key(BtopKey::Char(b't')),
            BtopAction::SendSignal { pid: 10, sig: SIGTERM }
        );
        assert_eq!(
            st.handle_key(BtopKey::Char(b'K')),
            BtopAction::SendSignal { pid: 10, sig: SIGKILL }
        );

        // Tree mode indents PID 11 under PID 10.
        st.handle_key(BtopKey::Char(b'e'));
        assert!(st.tree_mode);
        let rows = st.visible_procs();
        let r11 = rows.iter().find(|r| r.entry.pid == 11).unwrap();
        assert!(r11.prefix.contains("└─"));

        // Filter narrows to matching process only.
        st.handle_key(BtopKey::Char(b'f'));
        for &b in b"gzip" {
            st.handle_key(BtopKey::Char(b));
        }
        st.handle_key(BtopKey::Enter);
        assert_eq!(st.visible_procs().len(), 1);
        assert_eq!(st.visible_procs()[0].entry.pid, 11);

        // Theme, preset, help, and key decoder checks.
        st.handle_key(BtopKey::Char(b'c'));
        assert_eq!(st.theme, ThemeId::Nord);
        st.handle_key(BtopKey::Char(b'p'));
        assert_eq!(st.preset, 1);
        st.handle_key(BtopKey::Char(b'h'));
        assert!(st.show_help);
        let mut s = ScreenBuf::new(80, 24);
        render_frame(&mut st, &mut s);
        let txt = diff_to_ansi(None, &s);
        assert!(txt.contains("btop help"));

        let mut kd = KeyDecoder::new();
        assert_eq!(kd.feed(0x1B), None);
        assert_eq!(kd.feed(b'['), None);
        assert_eq!(kd.feed(b'A'), Some(BtopKey::Up));
        assert_eq!(kd.feed(0x1B), None);
        assert_eq!(kd.feed(b'['), None);
        assert_eq!(kd.feed(b'5'), None);
        assert_eq!(kd.feed(b'~'), Some(BtopKey::PageUp));

        // Verify narrow SSH PTY geometries and all panel presets never panic during layout clamping.
        st.show_help = false;
        for preset in 0..4u8 {
            st.apply_preset(preset);
            for &(w, h) in &[(40, 12), (41, 13), (50, 16), (60, 20), (80, 24), (240, 72)] {
                let mut narrow = ScreenBuf::new(w, h);
                render_frame(&mut st, &mut narrow);
                assert!(!diff_to_ansi(None, &narrow).is_empty());
            }
        }
        // Verify even degenerate synthetic ScreenBuf dimensions never panic.
        st.apply_preset(0);
        for &(w, h) in &[(1, 1), (8, 4), (20, 8), (39, 11)] {
            let mut tiny = ScreenBuf::new(w, h);
            render_frame(&mut st, &mut tiny);
        }
    }
}
