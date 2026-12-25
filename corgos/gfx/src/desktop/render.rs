//! 2D software renderer for the CorgOS Wayland desktop shell (`#![forbid(unsafe_code)]`).
//!
//! Renders the Blue Merle Cardigan Welsh Corgi wallpaper, top telemetry bar
//! (Program Start menu, CPU load, Disk I/O, Network indicator, Wayland clipboard
//! badge, GPU/rotation badge, UTC clock), and framed application windows
//! (File Explorer, Text Pad, Terminal Runner, System Monitor).

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;

use crate::blit::{rgb, rgba, Canvas, Rect};

use super::{
    format_size_short, DesktopShell, WindowFrame, WindowKind, EXPLORER_ROW_H, EXPLORER_SIDEBAR_W,
    EXPLORER_STATUS_H, EXPLORER_TOOLBAR_H, PLACES, START_BTN_W, START_ITEM_H, START_MENU_ITEMS,
    TERM_PRESETS, TITLE_BAR_H, TOP_BAR_H,
};

const COL_BAR_BG: u32 = rgb(0x10, 0x18, 0x24);
const COL_BAR_BORDER: u32 = rgb(0x2A, 0x3D, 0x56);
const COL_ACCENT: u32 = rgb(0x3B, 0x9C, 0xF5);
const COL_ACCENT_DARK: u32 = rgb(0x1C, 0x4A, 0x7A);
const COL_WIN_BG: u32 = rgb(0x14, 0x1E, 0x2C);
const COL_WIN_ALT: u32 = rgb(0x19, 0x26, 0x38);
const COL_WIN_BORDER: u32 = rgb(0x33, 0x49, 0x66);
const COL_WIN_FOCUS_BORDER: u32 = rgb(0x4F, 0xA8, 0xFF);
const COL_TITLE_ACTIVE: u32 = rgb(0x1D, 0x31, 0x4B);
const COL_TITLE_INACTIVE: u32 = rgb(0x17, 0x22, 0x32);
const COL_BTN_BG: u32 = rgb(0x21, 0x31, 0x46);
const COL_BTN_BORDER: u32 = rgb(0x39, 0x52, 0x70);
const COL_TEXT: u32 = rgb(0xE8, 0xF0, 0xFA);
const COL_MUTED: u32 = rgb(0x90, 0xA7, 0xC2);
const COL_GREEN: u32 = rgb(0x3F, 0xD6, 0x7F);
const COL_AMBER: u32 = rgb(0xF6, 0xB9, 0x4A);
const COL_RED: u32 = rgb(0xF2, 0x5C, 0x66);
const COL_CYAN: u32 = rgb(0x4C, 0xD8, 0xEA);
const COL_SHADOW: u32 = rgba(0x03, 0x06, 0x0C, 0x90);

/// Render the entire desktop shell into `canvas` (`logical_w x logical_h`).
pub fn render_desktop(shell: &DesktopShell, canvas: &mut Canvas<'_>) {
    canvas.draw_corgi_wallpaper();

    let focused = shell.focused_window();
    for win in &shell.windows {
        if !win.open {
            continue;
        }
        render_window(shell, win, focused == Some(win.kind), canvas);
    }

    render_top_bar(shell, canvas);
    if shell.start_menu_open {
        render_start_menu(shell, canvas);
    }
}

fn render_top_bar(shell: &DesktopShell, canvas: &mut Canvas<'_>) {
    let w = shell.width;
    canvas.fill_rect(Rect::new(0, 0, w, TOP_BAR_H), COL_BAR_BG);
    canvas.fill_rect(Rect::new(0, TOP_BAR_H - 1, w, 1), COL_BAR_BORDER);

    // Program Start button.
    let start_bg = if shell.start_menu_open {
        COL_ACCENT
    } else {
        COL_ACCENT_DARK
    };
    let start_rect = Rect::new(6, 4, START_BTN_W, TOP_BAR_H - 9);
    canvas.fill_rounded_rect(start_rect, 4, start_bg);
    canvas.stroke_rect(start_rect, COL_ACCENT);
    // Miniature corgi ear icon + label.
    canvas.fill_rect(Rect::new(13, 10, 4, 6), COL_AMBER);
    canvas.fill_rect(Rect::new(21, 10, 4, 6), COL_AMBER);
    canvas.fill_rect(Rect::new(14, 15, 10, 8), rgb(0xE8, 0xEE, 0xF5));
    canvas.draw_text(29, 9, "CORGOS", COL_TEXT);

    // Open-window taskbar pills.
    let focused = shell.focused_window();
    let pills = [
        (WindowKind::FileExplorer, "Files", 112, 74),
        (WindowKind::TextPad, "Notes", 190, 74),
        (WindowKind::Terminal, "Run", 268, 66),
        (WindowKind::SystemMonitor, "SysMon", 338, 74),
    ];
    for (kind, label, px, pw) in pills {
        let is_open = shell.windows.iter().any(|win| win.kind == kind && win.open);
        let is_focus = focused == Some(kind);
        let bg = if is_focus {
            rgb(0x28, 0x45, 0x6B)
        } else if is_open {
            COL_BTN_BG
        } else {
            rgb(0x15, 0x20, 0x30)
        };
        let r = Rect::new(px, 5, pw, TOP_BAR_H - 11);
        canvas.fill_rounded_rect(r, 3, bg);
        canvas.stroke_rect(r, if is_focus { COL_ACCENT } else { COL_BAR_BORDER });
        let fg = if is_open { COL_TEXT } else { COL_MUTED };
        canvas.draw_text(px + 10, 9, label, fg);
        if is_open {
            canvas.fill_rect(
                Rect::new(px + 8, r.y2() - 2, pw - 16, 2),
                if is_focus { COL_ACCENT } else { COL_GREEN },
            );
        }
    }

    // Right-aligned live telemetry strip (lays out right-to-left to fit both 1280px & 1920px).
    let mut rx = w - 8;

    // 1. Live UTC Clock.
    let clock_str = if w >= 1500 {
        format!("{} {}Z", shell.metrics.utc_date, shell.metrics.utc_time)
    } else {
        format!("{}Z", shell.metrics.utc_time)
    };
    let clock_w = (clock_str.len() as i32) * 8 + 16;
    rx -= clock_w;
    draw_pill(canvas, Rect::new(rx, 5, clock_w, 24), COL_BTN_BG, COL_BAR_BORDER);
    canvas.draw_text(rx + 8, 9, &clock_str, COL_TEXT);
    rx -= 6;

    // 2. GPU / rotation badge.
    let gpu_s = trim_str(&shell.metrics.gpu_badge, 14);
    let gpu_w = (gpu_s.len() as i32) * 8 + 14;
    rx -= gpu_w;
    draw_pill(canvas, Rect::new(rx, 5, gpu_w, 24), rgb(0x1C, 0x2B, 0x3F), COL_BAR_BORDER);
    canvas.draw_text(rx + 7, 9, gpu_s, COL_CYAN);
    rx -= 6;

    // 3. Clipboard badge (shown whenever Wayland clipboard holds text or a file).
    if let Some(clip_lbl) = shell.clipboard.badge_label() {
        let cw = (clip_lbl.len() as i32) * 8 + 14;
        rx -= cw;
        draw_pill(canvas, Rect::new(rx, 5, cw, 24), rgb(0x2E, 0x26, 0x16), COL_AMBER);
        canvas.draw_text(rx + 7, 9, clip_lbl, COL_AMBER);
        rx -= 6;
    }

    // 4. Network status indicator (link dot + interface + IP/rate).
    let net_txt = if shell.metrics.net_up {
        if w >= 1500 {
            format!(
                "{} {} {}K",
                trim_str(&shell.metrics.net_iface, 6),
                trim_str(&shell.metrics.net_ip, 15),
                shell.metrics.net_rx_kib_s + shell.metrics.net_tx_kib_s
            )
        } else {
            format!(
                "{} {}",
                trim_str(&shell.metrics.net_iface, 5),
                trim_str(&shell.metrics.net_ip, 15)
            )
        }
    } else {
        String::from("NET off")
    };
    let net_w = (net_txt.len() as i32) * 8 + 26;
    if rx - net_w > 425 {
        rx -= net_w;
        draw_pill(canvas, Rect::new(rx, 5, net_w, 24), COL_BTN_BG, COL_BAR_BORDER);
        let dot_col = if shell.metrics.net_up { COL_GREEN } else { COL_RED };
        canvas.fill_rounded_rect(Rect::new(rx + 7, 13, 8, 8), 3, dot_col);
        canvas.draw_text(rx + 20, 9, &net_txt, COL_TEXT);
        rx -= 6;
    }

    // 5. Disk I/O load widget (R/W rate + sparkline).
    let io_total = shell.metrics.io_read_kib_s + shell.metrics.io_write_kib_s;
    let io_txt = if io_total >= 1024 {
        format!("IO {}M/s", io_total / 1024)
    } else {
        format!("IO {}K/s", io_total)
    };
    let io_w = (io_txt.len() as i32) * 8 + 46;
    if rx - io_w > 425 {
        rx -= io_w;
        draw_pill(canvas, Rect::new(rx, 5, io_w, 24), COL_BTN_BG, COL_BAR_BORDER);
        canvas.draw_text(rx + 7, 9, &io_txt, COL_AMBER);
        canvas.draw_sparkline(
            Rect::new(rx + io_w - 36, 8, 30, 18),
            &shell.metrics.io_history,
            COL_AMBER,
            rgb(0x10, 0x17, 0x22),
        );
        rx -= 6;
    }

    // 6. CPU load widget (percentage + live sparkline).
    let cpu_txt = format!("CPU {:>2}%", shell.metrics.cpu_pct);
    let cpu_w = (cpu_txt.len() as i32) * 8 + 46;
    if rx - cpu_w > 425 {
        rx -= cpu_w;
        draw_pill(canvas, Rect::new(rx, 5, cpu_w, 24), COL_BTN_BG, COL_BAR_BORDER);
        let cpu_col = load_color(shell.metrics.cpu_pct);
        canvas.draw_text(rx + 7, 9, &cpu_txt, cpu_col);
        canvas.draw_sparkline(
            Rect::new(rx + cpu_w - 36, 8, 30, 18),
            &shell.metrics.cpu_history,
            cpu_col,
            rgb(0x10, 0x17, 0x22),
        );
    }
}

fn render_start_menu(shell: &DesktopShell, canvas: &mut Canvas<'_>) {
    let mr = shell.start_menu_rect();
    canvas.fill_rect(Rect::new(mr.x + 5, mr.y + 5, mr.w, mr.h), COL_SHADOW);
    canvas.fill_rounded_rect(mr, 5, rgb(0x13, 0x1E, 0x2E));
    canvas.stroke_rect(mr, COL_ACCENT);

    for (i, item) in START_MENU_ITEMS.iter().enumerate() {
        let iy = mr.y + 6 + (i as i32) * START_ITEM_H;
        let row = Rect::new(mr.x + 5, iy, mr.w - 10, START_ITEM_H - 2);
        let hovered = i == shell.start_hover;
        if hovered {
            canvas.fill_rounded_rect(row, 4, COL_ACCENT_DARK);
            canvas.stroke_rect(row, COL_ACCENT);
        }
        let badge_col = match i {
            0..=3 => COL_CYAN,
            4..=5 => COL_GREEN,
            6 => COL_AMBER,
            _ => COL_RED,
        };
        canvas.fill_rounded_rect(Rect::new(row.x + 6, row.y + 5, 34, 20), 3, rgb(0x0E, 0x16, 0x22));
        canvas.draw_text(row.x + 11, row.y + 7, item.badge, badge_col);
        canvas.draw_text(row.x + 48, row.y + 7, item.label, COL_TEXT);
    }
}

fn render_window(shell: &DesktopShell, win: &WindowFrame, focused: bool, canvas: &mut Canvas<'_>) {
    let r = win.rect;
    // Drop shadow.
    canvas.fill_rect(Rect::new(r.x + 6, r.y + 6, r.w, r.h), COL_SHADOW);
    // Window background and border.
    canvas.fill_rect(r, COL_WIN_BG);
    canvas.fill_rect(
        Rect::new(r.x, r.y, r.w, TITLE_BAR_H),
        if focused {
            COL_TITLE_ACTIVE
        } else {
            COL_TITLE_INACTIVE
        },
    );
    canvas.fill_rect(Rect::new(r.x, r.y + TITLE_BAR_H - 1, r.w, 1), COL_WIN_BORDER);
    canvas.stroke_rect(
        r,
        if focused {
            COL_WIN_FOCUS_BORDER
        } else {
            COL_WIN_BORDER
        },
    );

    // Title text + `[X]` close button.
    let title_color = if focused { COL_TEXT } else { COL_MUTED };
    canvas.draw_text(r.x + 10, r.y + 6, &win.title, title_color);
    let close_r = Rect::new(r.x2() - 28, r.y + 4, 22, 20);
    canvas.fill_rounded_rect(close_r, 3, rgb(0x47, 0x20, 0x28));
    canvas.stroke_rect(close_r, COL_RED);
    canvas.draw_text(close_r.x + 7, close_r.y + 2, "X", COL_TEXT);

    match win.kind {
        WindowKind::FileExplorer => render_explorer(shell, r, canvas),
        WindowKind::TextPad => render_textpad(shell, r, canvas),
        WindowKind::Terminal => render_terminal(shell, r, canvas),
        WindowKind::SystemMonitor => render_sysmon(shell, r, canvas),
    }
}

fn render_explorer(shell: &DesktopShell, r: Rect, canvas: &mut Canvas<'_>) {
    let tb_y = r.y + TITLE_BAR_H;
    canvas.fill_rect(Rect::new(r.x + 1, tb_y, r.w - 2, EXPLORER_TOOLBAR_H), COL_WIN_ALT);
    canvas.fill_rect(
        Rect::new(r.x + 1, tb_y + EXPLORER_TOOLBAR_H - 1, r.w - 2, 1),
        COL_WIN_BORDER,
    );

    let btns = [
        ("Up", 46, COL_TEXT),
        ("Home", 54, COL_TEXT),
        ("Copy", 54, COL_CYAN),
        ("Cut", 46, COL_AMBER),
        ("Paste", 60, COL_GREEN),
        ("Mkdir", 60, COL_TEXT),
        ("Del", 46, COL_RED),
        ("Open", 54, COL_ACCENT),
    ];
    let mut bx = r.x + 8;
    for (label, bw, fg) in btns {
        if bx + bw >= r.x2() - 4 {
            break;
        }
        let br = Rect::new(bx, tb_y + 4, bw, 22);
        canvas.fill_rounded_rect(br, 3, COL_BTN_BG);
        canvas.stroke_rect(br, COL_BTN_BORDER);
        canvas.draw_text(br.x + 8, br.y + 3, label, fg);
        bx += bw + 6;
    }

    // Path breadcrumb bar.
    let path_y = tb_y + EXPLORER_TOOLBAR_H;
    canvas.fill_rect(Rect::new(r.x + 1, path_y, r.w - 2, 22), rgb(0x10, 0x18, 0x24));
    canvas.fill_rect(Rect::new(r.x + 1, path_y + 21, r.w - 2, 1), COL_WIN_BORDER);
    let max_path_chars = ((r.w - 72) / 8).max(8) as usize;
    canvas.draw_text(r.x + 10, path_y + 3, "Path:", COL_MUTED);
    canvas.draw_text(
        r.x + 56,
        path_y + 3,
        trim_str(&shell.explorer.cwd, max_path_chars),
        COL_CYAN,
    );

    let content_y = path_y + 22;
    let content_y2 = r.y2() - EXPLORER_STATUS_H;
    let content_h = (content_y2 - content_y).max(0);

    // Places sidebar.
    canvas.fill_rect(
        Rect::new(r.x + 1, content_y, EXPLORER_SIDEBAR_W - 1, content_h),
        rgb(0x11, 0x1A, 0x26),
    );
    canvas.fill_rect(
        Rect::new(r.x + EXPLORER_SIDEBAR_W, content_y, 1, content_h),
        COL_WIN_BORDER,
    );
    for (i, &(label, path)) in PLACES.iter().enumerate() {
        let py = content_y + (i as i32) * 26;
        if py + 24 > content_y2 {
            break;
        }
        let active = shell.explorer.cwd == path;
        if active {
            canvas.fill_rect(
                Rect::new(r.x + 3, py + 2, EXPLORER_SIDEBAR_W - 5, 22),
                COL_ACCENT_DARK,
            );
        }
        canvas.draw_text(
            r.x + 10,
            py + 5,
            trim_str(label, 14),
            if active { COL_TEXT } else { COL_MUTED },
        );
    }

    // Main file listing.
    let list_x = r.x + EXPLORER_SIDEBAR_W + 6;
    let list_w = (r.x2() - list_x - 6).max(40);
    let max_rows = (content_h / EXPLORER_ROW_H).max(0) as usize;
    let name_chars = ((list_w - 120) / 8).max(10) as usize;

    for row in 0..max_rows {
        let idx = shell.explorer.scroll + row;
        let Some(entry) = shell.explorer.entries.get(idx) else {
            break;
        };
        let ry = content_y + (row as i32) * EXPLORER_ROW_H;
        let selected = idx == shell.explorer.selected;
        if selected {
            canvas.fill_rect(Rect::new(list_x, ry, list_w, EXPLORER_ROW_H), COL_ACCENT_DARK);
            canvas.stroke_rect(Rect::new(list_x, ry, list_w, EXPLORER_ROW_H), COL_ACCENT);
        } else if (row & 1) == 1 {
            canvas.fill_rect(
                Rect::new(list_x, ry, list_w, EXPLORER_ROW_H),
                rgb(0x16, 0x21, 0x31),
            );
        }
        draw_file_icon(canvas, list_x + 5, ry + 5, entry.is_dir, entry.is_exec);
        let name_col = if entry.is_dir {
            COL_AMBER
        } else if entry.is_exec {
            COL_GREEN
        } else {
            COL_TEXT
        };
        canvas.draw_text(list_x + 24, ry + 3, trim_str(&entry.name, name_chars), name_col);
        let size_s = if entry.is_dir {
            String::from("<DIR>")
        } else {
            format_size_short(entry.size)
        };
        let sx = list_x + list_w - (size_s.len() as i32) * 8 - 8;
        canvas.draw_text(sx, ry + 3, &size_s, COL_MUTED);
    }

    // Status bar.
    canvas.fill_rect(
        Rect::new(r.x + 1, content_y2, r.w - 2, EXPLORER_STATUS_H - 1),
        COL_WIN_ALT,
    );
    canvas.fill_rect(Rect::new(r.x + 1, content_y2, r.w - 2, 1), COL_WIN_BORDER);
    let status = format!(
        "{} items | {}",
        shell.explorer.entries.len(),
        shell.explorer.status_msg
    );
    let st_chars = ((r.w - 20) / 8).max(10) as usize;
    canvas.draw_text(r.x + 10, content_y2 + 4, trim_str(&status, st_chars), COL_MUTED);
}

fn render_textpad(shell: &DesktopShell, r: Rect, canvas: &mut Canvas<'_>) {
    let tb_y = r.y + TITLE_BAR_H;
    canvas.fill_rect(Rect::new(r.x + 1, tb_y, r.w - 2, 28), COL_WIN_ALT);
    let btns = [
        ("Copy", 56, COL_CYAN),
        ("Paste", 60, COL_GREEN),
        ("Save", 56, COL_ACCENT),
        ("Clear", 60, COL_AMBER),
    ];
    let mut bx = r.x + 8;
    for (label, bw, fg) in btns {
        let br = Rect::new(bx, tb_y + 3, bw, 22);
        canvas.fill_rounded_rect(br, 3, COL_BTN_BG);
        canvas.stroke_rect(br, COL_BTN_BORDER);
        canvas.draw_text(br.x + 8, br.y + 3, label, fg);
        bx += bw + 6;
    }
    let path_chars = ((r.x2() - bx - 12) / 8).max(8) as usize;
    let mod_mark = if shell.textpad.dirty { "*" } else { "" };
    let path_lbl = format!("{}{}", shell.textpad.path, mod_mark);
    canvas.draw_text(bx + 6, tb_y + 6, trim_str(&path_lbl, path_chars), COL_MUTED);

    let edit_y = tb_y + 30;
    let edit_y2 = r.y2() - 24;
    let max_cols = ((r.w - 20) / 8).max(10) as usize;
    let max_lines = ((edit_y2 - edit_y) / 18).max(1) as usize;
    for (i, line) in shell.textpad.text.split('\n').take(max_lines).enumerate() {
        canvas.draw_text(
            r.x + 10,
            edit_y + (i as i32) * 18,
            trim_str(line, max_cols),
            COL_TEXT,
        );
    }

    canvas.fill_rect(Rect::new(r.x + 1, edit_y2, r.w - 2, 23), COL_WIN_ALT);
    canvas.fill_rect(Rect::new(r.x + 1, edit_y2, r.w - 2, 1), COL_WIN_BORDER);
    let st_chars = ((r.w - 20) / 8).max(10) as usize;
    canvas.draw_text(
        r.x + 10,
        edit_y2 + 4,
        trim_str(&shell.textpad.status_msg, st_chars),
        COL_MUTED,
    );
}

fn render_terminal(shell: &DesktopShell, r: Rect, canvas: &mut Canvas<'_>) {
    let tb_y = r.y + TITLE_BAR_H;
    canvas.fill_rect(Rect::new(r.x + 1, tb_y, r.w - 2, 28), COL_WIN_ALT);
    let mut bx = r.x + 8;
    for &(label, _) in TERM_PRESETS {
        let bw = (label.len() as i32) * 8 + 14;
        if bx + bw >= r.x2() - 70 {
            break;
        }
        let br = Rect::new(bx, tb_y + 3, bw, 22);
        canvas.fill_rounded_rect(br, 3, COL_BTN_BG);
        canvas.stroke_rect(br, COL_BTN_BORDER);
        canvas.draw_text(br.x + 7, br.y + 3, label, COL_CYAN);
        bx += bw + 5;
    }
    let copy_r = Rect::new(r.x2() - 62, tb_y + 3, 54, 22);
    canvas.fill_rounded_rect(copy_r, 3, COL_BTN_BG);
    canvas.stroke_rect(copy_r, COL_BTN_BORDER);
    canvas.draw_text(copy_r.x + 8, copy_r.y + 3, "Copy", COL_GREEN);

    let out_y = tb_y + 30;
    let bar_y = r.y2() - 30;
    canvas.fill_rect(
        Rect::new(r.x + 2, out_y, r.w - 4, (bar_y - out_y).max(0)),
        rgb(0x0B, 0x11, 0x1A),
    );
    let max_cols = ((r.w - 18) / 8).max(10) as usize;
    let max_rows = ((bar_y - out_y - 4) / 18).max(1) as usize;
    let start = shell.terminal.output_lines.len().saturating_sub(max_rows);
    for (i, line) in shell.terminal.output_lines[start..].iter().enumerate() {
        let col = if line.starts_with('$') { COL_GREEN } else { COL_TEXT };
        canvas.draw_text(
            r.x + 8,
            out_y + 2 + (i as i32) * 18,
            trim_str(line, max_cols),
            col,
        );
    }

    // Bottom command prompt + Run button.
    canvas.fill_rect(Rect::new(r.x + 1, bar_y, r.w - 2, 29), COL_WIN_ALT);
    canvas.fill_rect(Rect::new(r.x + 1, bar_y, r.w - 2, 1), COL_WIN_BORDER);
    let prompt_w = (r.w - 76).max(40);
    let pr = Rect::new(r.x + 6, bar_y + 4, prompt_w, 22);
    canvas.fill_rect(pr, rgb(0x0D, 0x15, 0x20));
    canvas.stroke_rect(pr, COL_ACCENT);
    let in_chars = ((prompt_w - 20) / 8).max(4) as usize;
    let prompt_txt = format!("$ {}_", shell.terminal.cmd_input);
    canvas.draw_text(pr.x + 6, pr.y + 3, trim_str(&prompt_txt, in_chars), COL_TEXT);

    let run_r = Rect::new(r.x2() - 60, bar_y + 4, 52, 22);
    canvas.fill_rounded_rect(run_r, 3, COL_ACCENT_DARK);
    canvas.stroke_rect(run_r, COL_ACCENT);
    canvas.draw_text(run_r.x + 12, run_r.y + 3, "Run", COL_TEXT);
}

fn render_sysmon(shell: &DesktopShell, r: Rect, canvas: &mut Canvas<'_>) {
    let mut y = r.y + TITLE_BAR_H + 10;
    let x = r.x + 12;
    let inner_w = (r.w - 24).max(120);
    let m = &shell.metrics;

    // CPU section.
    let cpu_col = load_color(m.cpu_pct);
    let cpu_hdr = format!("CPU Load: {}% ({} cores online)", m.cpu_pct, m.cpus_online.max(1));
    canvas.draw_text(x, y, &cpu_hdr, cpu_col);
    y += 20;
    canvas.draw_sparkline(
        Rect::new(x, y, inner_w, 40),
        &m.cpu_history,
        cpu_col,
        rgb(0x0D, 0x15, 0x20),
    );
    canvas.stroke_rect(Rect::new(x, y, inner_w, 40), COL_WIN_BORDER);
    y += 48;

    // Memory bar.
    let mem_pct = (m.mem_used_mib * 100)
        .checked_div(m.mem_total_mib)
        .unwrap_or(0)
        .min(100) as u8;
    let mem_hdr = format!(
        "Memory: {} / {} MiB ({}%)",
        m.mem_used_mib, m.mem_total_mib, mem_pct
    );
    canvas.draw_text(x, y, &mem_hdr, COL_CYAN);
    y += 20;
    draw_meter_bar(canvas, Rect::new(x, y, inner_w, 12), mem_pct, COL_CYAN);
    y += 22;

    // Disk I/O section.
    if y + 60 <= r.y2() {
        let io_hdr = format!(
            "Disk I/O ({}): R {} KiB/s  W {} KiB/s",
            trim_str(&m.blk_label, 10),
            m.io_read_kib_s,
            m.io_write_kib_s
        );
        canvas.draw_text(x, y, trim_str(&io_hdr, (inner_w / 8) as usize), COL_AMBER);
        y += 20;
        canvas.draw_sparkline(
            Rect::new(x, y, inner_w, 34),
            &m.io_history,
            COL_AMBER,
            rgb(0x0D, 0x15, 0x20),
        );
        canvas.stroke_rect(Rect::new(x, y, inner_w, 34), COL_WIN_BORDER);
        y += 42;
    }

    // Network section.
    if y + 40 <= r.y2() {
        let net_hdr = if m.net_up {
            format!(
                "Net [UP]: {} {}  RX {}K/s TX {}K/s",
                m.net_iface, m.net_ip, m.net_rx_kib_s, m.net_tx_kib_s
            )
        } else {
            String::from("Net [DOWN]: no active link")
        };
        canvas.draw_text(
            x,
            y,
            trim_str(&net_hdr, (inner_w / 8) as usize),
            if m.net_up { COL_GREEN } else { COL_RED },
        );
        y += 20;
    }

    // GPU / Wayland driver readout.
    if y + 20 <= r.y2() {
        let gpu_line = format!("Display: {}", m.gpu_badge);
        canvas.draw_text(x, y, trim_str(&gpu_line, (inner_w / 8) as usize), COL_MUTED);
    }
}

fn draw_pill(canvas: &mut Canvas<'_>, rect: Rect, bg: u32, border: u32) {
    canvas.fill_rounded_rect(rect, 4, bg);
    canvas.stroke_rect(rect, border);
}

fn draw_meter_bar(canvas: &mut Canvas<'_>, rect: Rect, pct: u8, col: u32) {
    canvas.fill_rect(rect, rgb(0x0D, 0x15, 0x20));
    let fill_w = ((rect.w - 2) * (pct.min(100) as i32)) / 100;
    if fill_w > 0 {
        canvas.fill_rect(Rect::new(rect.x + 1, rect.y + 1, fill_w, rect.h - 2), col);
    }
    canvas.stroke_rect(rect, COL_WIN_BORDER);
}

fn draw_file_icon(canvas: &mut Canvas<'_>, x: i32, y: i32, is_dir: bool, is_exec: bool) {
    if is_dir {
        canvas.fill_rect(Rect::new(x, y + 1, 6, 3), COL_AMBER);
        canvas.fill_rect(Rect::new(x, y + 3, 13, 9), COL_AMBER);
        canvas.fill_rect(Rect::new(x + 1, y + 5, 11, 6), rgb(0xD4, 0x92, 0x2A));
    } else if is_exec {
        canvas.fill_rect(Rect::new(x + 1, y + 1, 11, 11), rgb(0x16, 0x3D, 0x2A));
        canvas.stroke_rect(Rect::new(x + 1, y + 1, 11, 11), COL_GREEN);
        canvas.fill_rect(Rect::new(x + 4, y + 4, 2, 2), COL_GREEN);
        canvas.fill_rect(Rect::new(x + 6, y + 6, 2, 2), COL_GREEN);
        canvas.fill_rect(Rect::new(x + 4, y + 8, 2, 2), COL_GREEN);
    } else {
        canvas.fill_rect(Rect::new(x + 2, y + 1, 9, 11), rgb(0x22, 0x36, 0x4E));
        canvas.stroke_rect(Rect::new(x + 2, y + 1, 9, 11), COL_CYAN);
        canvas.fill_rect(Rect::new(x + 4, y + 4, 5, 1), COL_TEXT);
        canvas.fill_rect(Rect::new(x + 4, y + 7, 5, 1), COL_MUTED);
        canvas.fill_rect(Rect::new(x + 4, y + 9, 4, 1), COL_MUTED);
    }
}

fn load_color(pct: u8) -> u32 {
    if pct >= 80 {
        COL_RED
    } else if pct >= 50 {
        COL_AMBER
    } else {
        COL_GREEN
    }
}

fn trim_str(s: &str, max_chars: usize) -> &str {
    if s.len() <= max_chars {
        s
    } else {
        let mut end = max_chars;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        &s[..end]
    }
}
