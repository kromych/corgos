//! 2D software renderer for the CorgOS Wayland desktop shell (`#![forbid(unsafe_code)]`).
//!
//! Renders the themed Cardigan Welsh Corgi wallpaper, top telemetry bar
//! (Program Start menu, window pills, color theme switcher, CPU load, Disk I/O,
//! Network indicator, Wayland clipboard badge, GPU/display badge, username, local clock),
//! and framed application windows (File Explorer, Text Pad, Terminal Runner,
//! System Monitor).

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::blit::{rgb, Canvas, Rect};

use super::theme::{ThemeId, ThemePalette};
use super::{
    format_size_short, textpad_scrollbar_geom, window_shadow_rect, DesktopShell, StartItemKind,
    WindowFrame, WindowKind, AUDIO_PILL_W, AUDIO_PILL_X, EXPLORER_ROW_H, EXPLORER_SIDEBAR_W,
    EXPLORER_STATUS_H, EXPLORER_TOOLBAR_H, SCROLLBAR_W, START_BTN_W,
    START_MENU_ITEMS, TASKBAR_PILLS, THEME_PILL_W, THEME_PILL_X, TITLE_BAR_H,
    TELEMETRY_LEFT, TOP_BAR_H,
};

/// Pre-rendered gradient + grid + Cardigan Welsh Corgi wallpaper buffer.
/// Rebuilt only when logical display dimensions or color theme change so
/// incremental repaints (typing, telemetry ticks, window drags) never
/// recompute per-pixel alpha blending over millions of pixels.
pub struct DesktopWallpaperCache {
    width: usize,
    height: usize,
    theme: ThemeId,
    pixels: Vec<u32>,
}

impl Default for DesktopWallpaperCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopWallpaperCache {
    pub const fn new() -> Self {
        Self {
            width: 0,
            height: 0,
            theme: ThemeId::Slate,
            pixels: Vec::new(),
        }
    }

    pub fn ensure(&mut self, width: usize, height: usize, theme: ThemeId) {
        let needed = width.saturating_mul(height);
        if self.width == width && self.height == height && self.theme == theme && self.pixels.len() == needed {
            return;
        }
        self.width = width;
        self.height = height;
        self.theme = theme;
        self.pixels.resize(needed, 0);
        let pal = theme.palette();
        let mut wp = Canvas::new(&mut self.pixels, width, height);
        wp.draw_corgi_wallpaper_themed(
            pal.wall_top,
            pal.wall_bottom,
            pal.wall_grid,
            pal.wall_wm_alpha,
        );
    }
}

/// Render only `dirty` pixels of the desktop shell using `cache` for background restoration.
/// Produces bit-for-bit identical output inside `dirty` to a full `render_desktop` pass.
pub fn render_desktop_dirty(
    shell: &DesktopShell,
    canvas: &mut Canvas<'_>,
    cache: &mut DesktopWallpaperCache,
    dirty: Rect,
) {
    let clipped = dirty.intersect(canvas.bounds());
    if clipped.is_empty() {
        return;
    }
    cache.ensure(canvas.width, canvas.height, shell.theme);
    let prev_clip = canvas.clip();
    canvas.set_clip(clipped);
    canvas.copy_rect_from(&cache.pixels, clipped);

    let pal = shell.theme.palette();
    let focused = shell.focused_window();
    for win in &shell.windows {
        if !win.open {
            continue;
        }
        if window_shadow_rect(win.rect).intersect(clipped).is_empty() {
            continue;
        }
        render_window(shell, pal, win, focused == Some(win.kind), canvas);
    }

    if !Rect::new(0, 0, shell.width, TOP_BAR_H)
        .intersect(clipped)
        .is_empty()
    {
        render_top_bar(shell, pal, canvas);
    }
    if shell.start_menu_open
        && !window_shadow_rect(shell.start_menu_rect())
            .intersect(clipped)
            .is_empty()
    {
        render_start_menu(shell, pal, canvas);
    }
    if shell.metrics.hotplug_toast.is_some()
        && !window_shadow_rect(shell.hotplug_toast_rect())
            .intersect(clipped)
            .is_empty()
    {
        render_hotplug_toast(shell, pal, canvas);
    }
    canvas.set_clip(prev_clip);
}

/// Render the entire desktop shell into `canvas` (`logical_w x logical_h`).
pub fn render_desktop(shell: &DesktopShell, canvas: &mut Canvas<'_>) {
    let pal = shell.theme.palette();
    canvas.draw_corgi_wallpaper_themed(pal.wall_top, pal.wall_bottom, pal.wall_grid, pal.wall_wm_alpha);

    let focused = shell.focused_window();
    for win in &shell.windows {
        if !win.open {
            continue;
        }
        render_window(shell, pal, win, focused == Some(win.kind), canvas);
    }

    render_top_bar(shell, pal, canvas);
    if shell.start_menu_open {
        render_start_menu(shell, pal, canvas);
    }
    if shell.metrics.hotplug_toast.is_some() {
        render_hotplug_toast(shell, pal, canvas);
    }
}

fn render_audio_pill(shell: &DesktopShell, pal: &ThemePalette, canvas: &mut Canvas<'_>) {
    // Clickable master audio control pill: `[-]` `[V: 10% / MUTE]` `[+]` (synced with Alt+-/+/=).
    let aud_r = Rect::new(AUDIO_PILL_X, 5, AUDIO_PILL_W, TOP_BAR_H - 11);
    if !shell.metrics.audio_available {
        draw_pill(canvas, aud_r, pal.btn_bg, pal.bar_border);
        canvas.draw_text(aud_r.x + 15, 9, "Audio N/A", pal.muted);
        return;
    }
    canvas.fill_rounded_rect(aud_r, 3, pal.btn_bg);
    canvas.stroke_rect(
        aud_r,
        if shell.metrics.audio_muted {
            pal.red
        } else {
            pal.bar_border
        },
    );
    canvas.draw_text(aud_r.x + 6, 9, "-", pal.text);
    canvas.fill_rect(
        Rect::new(aud_r.x + 19, aud_r.y + 3, 1, aud_r.h - 6),
        pal.bar_border,
    );
    let vol_lbl = if shell.metrics.audio_muted {
        String::from(" MUTE ")
    } else {
        format!("V:{:>3}%", shell.metrics.audio_vol_pct.min(100))
    };
    canvas.draw_text(
        aud_r.x + 25,
        9,
        &vol_lbl,
        if shell.metrics.audio_muted {
            pal.red
        } else {
            pal.amber
        },
    );
    canvas.fill_rect(
        Rect::new(aud_r.x2() - 20, aud_r.y + 3, 1, aud_r.h - 6),
        pal.bar_border,
    );
    canvas.draw_text(aud_r.x2() - 14, 9, "+", pal.text);
}

fn draw_username(shell: &DesktopShell, pal: &ThemePalette, canvas: &mut Canvas<'_>, rect: Rect) {
    // Invert the bar colors on dark themes. Paper needs a lighter fill of its own.
    let (bg, fg) = if shell.theme == ThemeId::Paper {
        (pal.win_input, pal.text)
    } else {
        (pal.text, pal.bar_bg)
    };
    let fg = if shell.can_manage_system { rgb(0xC8, 0x20, 0x0F) } else { fg };
    draw_pill(canvas, rect, bg, pal.bar_border);

    let capacity = ((rect.w - 14) / 8) as usize;
    let truncated = shell.username.len() > capacity;
    let name = trim_str(&shell.username, capacity - usize::from(truncated));
    let x = rect.x + (rect.w - 8 * shell.username.len().min(capacity) as i32) / 2;
    canvas.draw_text(x, 9, name, fg);
    if truncated {
        canvas.draw_text(x + name.len() as i32 * 8, 9, "~", fg);
    }
}

fn render_top_bar(shell: &DesktopShell, pal: &ThemePalette, canvas: &mut Canvas<'_>) {
    let w = shell.width;
    canvas.fill_rect(Rect::new(0, 0, w, TOP_BAR_H), pal.bar_bg);
    canvas.fill_rect(Rect::new(0, TOP_BAR_H - 1, w, 1), pal.bar_border);

    // Program Start button.
    let start_bg = if shell.start_menu_open {
        pal.accent
    } else {
        pal.accent_dark
    };
    let start_rect = Rect::new(6, 4, START_BTN_W, TOP_BAR_H - 9);
    canvas.fill_rounded_rect(start_rect, 4, start_bg);
    canvas.stroke_rect(start_rect, pal.accent);
    canvas.fill_rect(Rect::new(13, 10, 4, 6), pal.amber);
    canvas.fill_rect(Rect::new(21, 10, 4, 6), pal.amber);
    canvas.fill_rect(Rect::new(14, 15, 10, 8), pal.corgi_muzzle);
    let start_fg = if shell.start_menu_open {
        pal.bar_bg
    } else {
        pal.accent_text
    };

    // Prefer the space beside the clock. On the smallest displays replace the
    // Start wordmark, keeping the corgi icon and every control's hit target.
    let (clock_str, clock) = shell.clock_pill();
    let mut right = clock.x - 6;
    let cells = ((right - TELEMETRY_LEFT - 14) / 8).max(0) as usize;
    if cells < shell.username.len().min(6) {
        draw_username(shell, pal, canvas, Rect::new(29, 6, 62, 21));
    } else {
        canvas.draw_text(29, 9, "CORGOS", start_fg);
        let width = 14 + 8 * shell.username.len().min(cells) as i32;
        draw_username(shell, pal, canvas, Rect::new(right - width, 5, width, 24));
        right -= width + 6;
    }

    // Open-window taskbar pills.
    let focused = shell.focused_window();
    for &(kind, label, px, pw) in TASKBAR_PILLS {
        let is_open = shell.windows.iter().any(|win| win.kind == kind && win.open);
        let is_focus = focused == Some(kind);
        let bg = if is_focus {
            pal.pill_focus
        } else if is_open {
            pal.btn_bg
        } else {
            pal.pill_closed
        };
        let r = Rect::new(px, 5, pw, TOP_BAR_H - 11);
        canvas.fill_rounded_rect(r, 3, bg);
        canvas.stroke_rect(r, if is_focus { pal.accent } else { pal.bar_border });
        let fg = if is_open { pal.text } else { pal.muted };
        canvas.draw_text(px + 8, 9, label, fg);
        if is_open
            || (kind == WindowKind::BarkPlayer && shell.bark.playing)
            || (kind == WindowKind::Devices && !shell.metrics.usb_devices.is_empty())
        {
            canvas.fill_rect(
                Rect::new(px + 6, r.y2() - 2, pw - 12, 2),
                if is_focus { pal.accent } else { pal.green },
            );
        }
    }

    // Clickable color theme switcher pill (F3 or click to cycle).
    let thm_r = Rect::new(THEME_PILL_X, 5, THEME_PILL_W, TOP_BAR_H - 11);
    canvas.fill_rounded_rect(thm_r, 3, pal.badge_bg);
    canvas.stroke_rect(thm_r, pal.accent);
    canvas.fill_rect(Rect::new(thm_r.x + 5, thm_r.y + 7, 5, 9), pal.accent);
    canvas.draw_text(thm_r.x + 13, 9, trim_str(shell.theme.label(), 5), pal.text);

    render_audio_pill(shell, pal, canvas);

    // Lay out telemetry from the right, keeping the clock and volume controls visible.
    draw_pill(canvas, clock, pal.btn_bg, pal.bar_border);
    canvas.draw_text(clock.x + 7, 9, &clock_str, pal.text);
    let mut reserve = |width: i32| {
        let x = right - width;
        if x < TELEMETRY_LEFT {
            return None;
        }
        right = x - 6;
        Some(x)
    };

    // 1. Battery percentage when an ACPI battery is present.
    if shell.metrics.battery_present {
        let pct = shell.metrics.battery_pct.min(100);
        let prefix = if shell.metrics.battery_charging {
            "+"
        } else if shell.metrics.battery_ac_online {
            "="
        } else {
            ""
        };
        let bat_txt = format!("{prefix}{pct}%");
        let bat_w = (bat_txt.len() as i32) * 8 + 32;
        if let Some(rx) = reserve(bat_w) {
            let bat_col = if shell.metrics.battery_charging {
                pal.cyan
            } else if pct < 20 {
                pal.red
            } else if pct < 50 {
                pal.amber
            } else {
                pal.green
            };
            draw_pill(canvas, Rect::new(rx, 5, bat_w, 24), pal.btn_bg, pal.bar_border);
            // Mini battery cell icon (16x10 + 2x4 terminal nub).
            let bx = rx + 6;
            let by = 12;
            canvas.stroke_rect(Rect::new(bx, by, 16, 10), bat_col);
            canvas.fill_rect(Rect::new(bx + 16, by + 3, 2, 4), bat_col);
            let fill = ((pct as i32) * 12 + 50) / 100;
            if fill > 0 {
                canvas.fill_rect(Rect::new(bx + 2, by + 2, fill.min(12), 6), bat_col);
            }
            canvas.draw_text(rx + 26, 9, &bat_txt, bat_col);
        }
    }

    // 2. GPU / display badge.
    let gpu_s = trim_str(&shell.metrics.gpu_badge, 14);
    let gpu_w = (gpu_s.len() as i32) * 8 + 14;
    if let Some(rx) = reserve(gpu_w) {
        draw_pill(canvas, Rect::new(rx, 5, gpu_w, 24), pal.badge_bg, pal.bar_border);
        canvas.draw_text(rx + 7, 9, gpu_s, pal.cyan);
    }

    // 3. Clipboard badge for text or a file.
    if let Some(clip_lbl) = shell.clipboard.badge_label() {
        let cw = (clip_lbl.len() as i32) * 8 + 14;
        if let Some(rx) = reserve(cw) {
            draw_pill(canvas, Rect::new(rx, 5, cw, 24), pal.clip_bg, pal.amber);
            canvas.draw_text(rx + 7, 9, clip_lbl, pal.amber);
        }
    }

    // 4. Network status indicator.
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
    if let Some(rx) = reserve(net_w) {
        draw_pill(canvas, Rect::new(rx, 5, net_w, 24), pal.btn_bg, pal.bar_border);
        let dot_col = if shell.metrics.net_up { pal.green } else { pal.red };
        canvas.fill_rounded_rect(Rect::new(rx + 7, 13, 8, 8), 3, dot_col);
        canvas.draw_text(rx + 20, 9, &net_txt, pal.text);
    }

    // 5. Disk I/O load widget.
    let io_total = shell.metrics.io_read_kib_s + shell.metrics.io_write_kib_s;
    let io_txt = if io_total >= 1024 {
        format!("IO {}M/s", io_total / 1024)
    } else {
        format!("IO {}K/s", io_total)
    };
    let io_w = (io_txt.len() as i32) * 8 + 46;
    if let Some(rx) = reserve(io_w) {
        draw_pill(canvas, Rect::new(rx, 5, io_w, 24), pal.btn_bg, pal.bar_border);
        canvas.draw_text(rx + 7, 9, &io_txt, pal.amber);
        canvas.draw_sparkline(
            Rect::new(rx + io_w - 36, 8, 30, 18),
            &shell.metrics.io_history,
            pal.amber,
            pal.win_input,
        );
    }

    // 6. CPU load widget.
    if !shell.metrics.cpu_available {
        if let Some(rx) = reserve(70) {
            draw_pill(canvas, Rect::new(rx, 5, 70, 24), pal.btn_bg, pal.bar_border);
            canvas.draw_text(rx + 7, 9, "CPU N/A", pal.muted);
        }
        return;
    }
    let cpu_txt = format!("CPU {:>2}%", shell.metrics.cpu_pct);
    let cpu_w = (cpu_txt.len() as i32) * 8 + 46;
    if let Some(rx) = reserve(cpu_w) {
        draw_pill(canvas, Rect::new(rx, 5, cpu_w, 24), pal.btn_bg, pal.bar_border);
        let cpu_col = load_color(pal, shell.metrics.cpu_pct);
        canvas.draw_text(rx + 7, 9, &cpu_txt, cpu_col);
        canvas.draw_sparkline(
            Rect::new(rx + cpu_w - 36, 8, 30, 18),
            &shell.metrics.cpu_history,
            cpu_col,
            pal.win_input,
        );
    }
}

fn render_start_menu(shell: &DesktopShell, pal: &ThemePalette, canvas: &mut Canvas<'_>) {
    let mr = shell.start_menu_rect();
    canvas.fill_rect(Rect::new(mr.x + 5, mr.y + 5, mr.w, mr.h), pal.shadow);
    canvas.fill_rounded_rect(mr, 5, pal.menu_bg);
    canvas.stroke_rect(mr, pal.accent);

    let height = shell.start_item_height();
    for (i, item) in START_MENU_ITEMS.iter().enumerate() {
        let iy = mr.y + 6 + (i as i32) * height;
        let row = Rect::new(mr.x + 5, iy, mr.w - 10, height - 2);
        let text_y = row.y + (height - 16) / 2;
        let enabled = shell.start_item_enabled(item.kind);
        let hovered = enabled && i == shell.start_hover;
        if hovered {
            canvas.fill_rounded_rect(row, 4, pal.accent_dark);
            canvas.stroke_rect(row, pal.accent);
        }
        let badge_col = match item.kind {
            StartItemKind::OpenFiles
            | StartItemKind::OpenTextPad
            | StartItemKind::OpenTerminal
            | StartItemKind::OpenSysMon
            | StartItemKind::OpenBark
            | StartItemKind::OpenMail
            | StartItemKind::OpenBrowser
            | StartItemKind::OpenSnout
            | StartItemKind::OpenCalendar
            | StartItemKind::OpenDevices => pal.cyan,
            StartItemKind::CycleTheme | StartItemKind::SwitchDisplay => pal.accent,
            StartItemKind::LaunchScreensaver | StartItemKind::LaunchBtop => pal.green,
            StartItemKind::ExitToConsole => pal.amber,
            StartItemKind::Reboot | StartItemKind::Poweroff => pal.red,
        };
        let badge_h = height.min(20);
        canvas.fill_rounded_rect(
            Rect::new(row.x + 6, iy + (height - badge_h) / 2, 34, badge_h), 3, pal.win_input,
        );
        canvas.draw_text(row.x + 11, text_y, item.badge, if enabled { badge_col } else { pal.muted });
        let dyn_label;
        let lbl = if !enabled {
            dyn_label = format!("{} (root)", item.label);
            dyn_label.as_str()
        } else if item.kind == StartItemKind::CycleTheme {
            dyn_label = format!("Theme: {}", shell.theme.label());
            dyn_label.as_str()
        } else {
            item.label
        };
        canvas.draw_text(
            row.x + 48,
            text_y,
            lbl,
            if !enabled { pal.muted } else if hovered { pal.accent_text } else { pal.text },
        );
    }
}

fn render_window(
    shell: &DesktopShell,
    pal: &ThemePalette,
    win: &WindowFrame,
    focused: bool,
    canvas: &mut Canvas<'_>,
) {
    let r = win.rect;
    canvas.fill_rect(Rect::new(r.x + 6, r.y + 6, r.w, r.h), pal.shadow);
    canvas.fill_rect(r, pal.win_bg);
    canvas.fill_rect(
        Rect::new(r.x, r.y, r.w, TITLE_BAR_H),
        if focused {
            pal.title_active
        } else {
            pal.title_inactive
        },
    );
    canvas.fill_rect(Rect::new(r.x, r.y + TITLE_BAR_H - 1, r.w, 1), pal.win_border);
    canvas.stroke_rect(
        r,
        if focused {
            pal.win_focus_border
        } else {
            pal.win_border
        },
    );

    let title_color = if focused { pal.text } else { pal.muted };
    let max_title = ((r.w - 46) / 8).max(4) as usize;
    canvas.draw_text(r.x + 10, r.y + 6, trim_str(&win.title, max_title), title_color);
    let close_r = Rect::new(r.x2() - 28, r.y + 4, 22, 20);
    canvas.fill_rounded_rect(close_r, 3, pal.close_bg);
    canvas.stroke_rect(close_r, pal.red);
    canvas.draw_text(close_r.x + 7, close_r.y + 2, "X", pal.close_fg);

    // Clip interior rendering to window bounds so resizing small never bleeds outside frame.
    let prev_clip = canvas.clip();
    let inner_clip = Rect::new(
        r.x + 1,
        r.y + TITLE_BAR_H,
        (r.w - 2).max(0),
        (r.h - TITLE_BAR_H - 1).max(0),
    )
    .intersect(prev_clip);
    if !inner_clip.is_empty() {
        canvas.set_clip(inner_clip);
        match win.kind {
            WindowKind::FileExplorer => render_explorer(shell, pal, r, canvas),
            WindowKind::TextPad => render_textpad(shell, pal, r, canvas),
            WindowKind::Terminal => render_terminal(shell, pal, r, canvas),
            WindowKind::SystemMonitor => render_sysmon(shell, pal, r, canvas),
            WindowKind::BarkPlayer => render_bark(shell, pal, r, canvas),
            WindowKind::Devices => render_devices(shell, pal, r, canvas),
            WindowKind::Mail => super::mail::draw(shell, pal, r, canvas),
            WindowKind::Browser => super::browser::draw(&shell.browser, pal, r, canvas),
            WindowKind::Snout => super::snout::draw(&shell.snout, pal, r, canvas),
            WindowKind::Picture => render_picture(shell, pal, r, canvas),
            WindowKind::Calendar => render_calendar(shell, pal, r, canvas),
        }
        // Bottom-right diagonal resize grip indicator.
        let grip_col = if shell.is_resizing(win.kind) {
            pal.accent
        } else if focused {
            pal.muted
        } else {
            pal.win_border
        };
        for step in [3i32, 7, 11] {
            for k in 0..=step {
                canvas.fill_rect(Rect::new(r.x2() - 2 - k, r.y2() - 2 - (step - k), 1, 1), grip_col);
            }
        }
        canvas.set_clip(prev_clip);
    }
}

fn render_explorer(shell: &DesktopShell, pal: &ThemePalette, r: Rect, canvas: &mut Canvas<'_>) {
    let tb_y = r.y + TITLE_BAR_H;
    canvas.fill_rect(Rect::new(r.x + 1, tb_y, r.w - 2, EXPLORER_TOOLBAR_H), pal.win_alt);
    canvas.fill_rect(
        Rect::new(r.x + 1, tb_y + EXPLORER_TOOLBAR_H - 1, r.w - 2, 1),
        pal.win_border,
    );

    let btns = [
        ("Up", 46, pal.text),
        ("Home", 54, pal.text),
        ("Copy", 54, pal.cyan),
        ("Cut", 46, pal.amber),
        ("Paste", 60, pal.green),
        ("Mkdir", 60, pal.text),
        ("Del", 46, pal.red),
        ("Open", 54, pal.accent),
    ];
    let mut bx = r.x + 8;
    for (label, bw, fg) in btns {
        if bx + bw >= r.x2() - 4 {
            break;
        }
        let br = Rect::new(bx, tb_y + 4, bw, 22);
        canvas.fill_rounded_rect(br, 3, pal.btn_bg);
        canvas.stroke_rect(br, pal.btn_border);
        canvas.draw_text(br.x + 8, br.y + 3, label, fg);
        bx += bw + 6;
    }

    // Path breadcrumb bar.
    let path_y = tb_y + EXPLORER_TOOLBAR_H;
    canvas.fill_rect(Rect::new(r.x + 1, path_y, r.w - 2, 22), pal.bar_bg);
    canvas.fill_rect(Rect::new(r.x + 1, path_y + 21, r.w - 2, 1), pal.win_border);
    let max_path_chars = ((r.w - 72) / 8).max(8) as usize;
    canvas.draw_text(r.x + 10, path_y + 3, "Path:", pal.muted);
    canvas.draw_text(
        r.x + 56,
        path_y + 3,
        trim_str(&shell.explorer.cwd, max_path_chars),
        pal.cyan,
    );

    let content_y = path_y + 22;
    let content_y2 = r.y2() - EXPLORER_STATUS_H;
    let content_h = (content_y2 - content_y).max(0);

    // Places sidebar.
    canvas.fill_rect(
        Rect::new(r.x + 1, content_y, EXPLORER_SIDEBAR_W - 1, content_h),
        pal.win_sidebar,
    );
    canvas.fill_rect(
        Rect::new(r.x + EXPLORER_SIDEBAR_W, content_y, 1, content_h),
        pal.win_border,
    );
    for (i, (label, path)) in shell.explorer.places().enumerate() {
        let py = content_y + (i as i32) * 26;
        if py + 24 > content_y2 {
            break;
        }
        let active = shell.explorer.cwd == path;
        if active {
            canvas.fill_rect(
                Rect::new(r.x + 3, py + 2, EXPLORER_SIDEBAR_W - 5, 22),
                pal.accent_dark,
            );
        }
        canvas.draw_text(
            r.x + 10,
            py + 5,
            trim_str(label, 14),
            if active { pal.accent_text } else { pal.muted },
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
            canvas.fill_rect(Rect::new(list_x, ry, list_w, EXPLORER_ROW_H), pal.accent_dark);
            canvas.stroke_rect(Rect::new(list_x, ry, list_w, EXPLORER_ROW_H), pal.accent);
        } else if (row & 1) == 1 {
            canvas.fill_rect(Rect::new(list_x, ry, list_w, EXPLORER_ROW_H), pal.win_row_alt);
        }
        draw_file_icon(canvas, pal, list_x + 5, ry + 5, entry.is_dir, entry.is_exec);
        let name_col = if selected {
            pal.accent_text
        } else if entry.is_dir {
            pal.amber
        } else if entry.is_exec {
            pal.green
        } else {
            pal.text
        };
        canvas.draw_text(list_x + 24, ry + 3, trim_str(&entry.name, name_chars), name_col);
        let size_s = if entry.is_dir {
            String::from("<DIR>")
        } else {
            format_size_short(entry.size)
        };
        let sx = list_x + list_w - (size_s.len() as i32) * 8 - 8;
        canvas.draw_text(sx, ry + 3, &size_s, pal.muted);
    }

    // Status bar.
    canvas.fill_rect(
        Rect::new(r.x + 1, content_y2, r.w - 2, EXPLORER_STATUS_H - 1),
        pal.win_alt,
    );
    canvas.fill_rect(Rect::new(r.x + 1, content_y2, r.w - 2, 1), pal.win_border);
    let status = format!(
        "{} items | {}",
        shell.explorer.entries.len(),
        shell.explorer.status_msg
    );
    let st_chars = ((r.w - 20) / 8).max(10) as usize;
    canvas.draw_text(r.x + 10, content_y2 + 4, trim_str(&status, st_chars), pal.muted);
}

fn render_textpad(shell: &DesktopShell, pal: &ThemePalette, r: Rect, canvas: &mut Canvas<'_>) {
    let tb_y = r.y + TITLE_BAR_H;
    canvas.fill_rect(Rect::new(r.x + 1, tb_y, r.w - 2, 28), pal.win_alt);
    let btns = [
        ("Copy", 56, pal.cyan),
        ("Paste", 60, pal.green),
        ("Save", 56, pal.accent),
        ("Clear", 60, pal.amber),
    ];
    let mut bx = r.x + 8;
    for (label, bw, fg) in btns {
        let br = Rect::new(bx, tb_y + 3, bw, 22);
        canvas.fill_rounded_rect(br, 3, pal.btn_bg);
        canvas.stroke_rect(br, pal.btn_border);
        canvas.draw_text(br.x + 8, br.y + 3, label, fg);
        bx += bw + 6;
    }
    let path_chars = ((r.x2() - bx - 12) / 8).max(8) as usize;
    let mod_mark = if shell.textpad.dirty { "*" } else { "" };
    let path_lbl = format!("{}{}", shell.textpad.path, mod_mark);
    canvas.draw_text(bx + 6, tb_y + 6, trim_str(&path_lbl, path_chars), pal.muted);

    let edit_y = tb_y + 30;
    let edit_y2 = r.y2() - 24;
    let fs = shell.font_scale.clamp(1, 4) as i32;
    let char_w = 8 * fs;
    let line_h = 16 * fs + 2;
    let text_w = (r.w - 22 - SCROLLBAR_W).max(char_w * 4);
    let max_cols = (text_w / char_w).max(4) as usize;
    let max_lines = ((edit_y2 - edit_y) / line_h).max(1) as usize;
    let total_lines = shell.textpad.line_count();
    let scroll_y = shell
        .textpad
        .scroll_y
        .min(total_lines.saturating_sub(max_lines));

    for (i, line) in shell
        .textpad
        .text
        .split('\n')
        .skip(scroll_y)
        .take(max_lines)
        .enumerate()
    {
        canvas.draw_text_scaled(
            r.x + 10,
            edit_y + (i as i32) * line_h,
            trim_str(line, max_cols),
            pal.text,
            fs,
            fs * 2,
        );
    }

    // Vertical scrollbar on right edge of Text Pad editor.
    let (track, up_btn, down_btn, thumb) =
        textpad_scrollbar_geom(r, total_lines, max_lines, scroll_y);
    canvas.fill_rect(track, pal.win_alt);
    canvas.stroke_rect(track, pal.win_border);
    canvas.fill_rect(up_btn, pal.btn_bg);
    canvas.stroke_rect(up_btn, pal.win_border);
    canvas.draw_text(up_btn.x + 3, up_btn.y - 1, "^", pal.muted);
    canvas.fill_rect(down_btn, pal.btn_bg);
    canvas.stroke_rect(down_btn, pal.win_border);
    canvas.draw_text(down_btn.x + 3, down_btn.y - 1, "v", pal.muted);
    let thumb_col = if total_lines > max_lines {
        pal.accent
    } else {
        pal.win_border
    };
    canvas.fill_rounded_rect(thumb, 2, thumb_col);

    canvas.fill_rect(Rect::new(r.x + 1, edit_y2, r.w - 2, 23), pal.win_alt);
    canvas.fill_rect(Rect::new(r.x + 1, edit_y2, r.w - 2, 1), pal.win_border);
    let vis_end = (scroll_y + max_lines).min(total_lines);
    let st_line = format!(
        "Ln {}-{}/{} | {}",
        scroll_y + 1,
        vis_end,
        total_lines,
        shell.textpad.status_msg
    );
    let st_chars = ((r.w - 28) / 8).max(10) as usize;
    canvas.draw_text(
        r.x + 10,
        edit_y2 + 4,
        trim_str(&st_line, st_chars),
        pal.muted,
    );
}

fn render_terminal(shell: &DesktopShell, pal: &ThemePalette, r: Rect, canvas: &mut Canvas<'_>) {
    let tb_y = r.y + TITLE_BAR_H;
    canvas.fill_rect(Rect::new(r.x + 1, tb_y, r.w - 2, 28), pal.win_alt);
    for (br, label, _) in shell.terminal_presets(r) {
        canvas.fill_rounded_rect(br, 3, pal.btn_bg);
        canvas.stroke_rect(br, pal.btn_border);
        canvas.draw_text(br.x + 7, br.y + 3, label, pal.cyan);
    }
    let copy_r = Rect::new(r.x2() - 62, tb_y + 3, 54, 22);
    canvas.fill_rounded_rect(copy_r, 3, pal.btn_bg);
    canvas.stroke_rect(copy_r, pal.btn_border);
    canvas.draw_text(copy_r.x + 8, copy_r.y + 3, "Copy", pal.green);

    let fs = shell.font_scale.clamp(1, 4) as i32;
    let char_w = 8 * fs;
    let line_h = 16 * fs + 2;
    let bar_h = (16 * fs + 14).max(30);
    let out_y = tb_y + 30;
    let bar_y = r.y2() - bar_h;
    canvas.fill_rect(
        Rect::new(r.x + 2, out_y, r.w - 4, (bar_y - out_y).max(0)),
        pal.win_term_bg,
    );
    let max_cols = ((r.w - 18) / char_w).max(4) as usize;
    let max_rows = ((bar_y - out_y - 4) / line_h).max(1) as usize;
    let total = shell.terminal.output_lines.len();
    let max_back = total.saturating_sub(max_rows);
    let back = shell.terminal.scroll_back.min(max_back);
    let end = total.saturating_sub(back);
    let start = end.saturating_sub(max_rows);
    for (i, line) in shell.terminal.output_lines[start..end].iter().enumerate() {
        let col = if line.starts_with('$') { pal.green } else { pal.text };
        canvas.draw_text_scaled(
            r.x + 8,
            out_y + 2 + (i as i32) * line_h,
            trim_str(line, max_cols),
            col,
            fs,
            fs * 2,
        );
    }

    // Bottom command prompt + Run button.
    canvas.fill_rect(Rect::new(r.x + 1, bar_y, r.w - 2, bar_h - 1), pal.win_alt);
    canvas.fill_rect(Rect::new(r.x + 1, bar_y, r.w - 2, 1), pal.win_border);
    let prompt_w = (r.w - 76).max(40);
    let pr = Rect::new(r.x + 6, bar_y + 4, prompt_w, bar_h - 8);
    canvas.fill_rect(pr, pal.win_input);
    canvas.stroke_rect(pr, pal.accent);
    let in_chars = ((prompt_w - 16) / char_w).max(4) as usize;
    let prompt_txt = format!("$ {}_", shell.terminal.cmd_input);
    canvas.draw_text_scaled(
        pr.x + 6,
        pr.y + 3,
        trim_str(&prompt_txt, in_chars),
        pal.text,
        fs,
        fs * 2,
    );

    let run_r = Rect::new(r.x2() - 60, bar_y + (bar_h - 22) / 2, 52, 22);
    canvas.fill_rounded_rect(run_r, 3, pal.accent_dark);
    canvas.stroke_rect(run_r, pal.accent);
    canvas.draw_text(run_r.x + 12, run_r.y + 3, "Run", pal.accent_text);
}

fn render_sysmon(shell: &DesktopShell, pal: &ThemePalette, r: Rect, canvas: &mut Canvas<'_>) {
    let mut y = r.y + TITLE_BAR_H + 10;
    let x = r.x + 12;
    let inner_w = (r.w - 24).max(120);
    let m = &shell.metrics;

    // CPU section.
    let cores = m.cpus_online.max(1);
    if m.cpu_available {
        let cpu_col = load_color(pal, m.cpu_pct);
        let cpu_hdr = format!("CPU Load: {}% ({cores} cores online)", m.cpu_pct);
        canvas.draw_text(x, y, &cpu_hdr, cpu_col);
        y += 20;
        canvas.draw_sparkline(
            Rect::new(x, y, inner_w, 40),
            &m.cpu_history,
            cpu_col,
            pal.win_input,
        );
        canvas.stroke_rect(Rect::new(x, y, inner_w, 40), pal.win_border);
        y += 48;
    } else {
        canvas.draw_text(x, y, &format!("CPU load unavailable ({cores} online)"), pal.muted);
        y += 28;
    }

    // Memory bar.
    let mem_pct = (m.mem_used_mib * 100)
        .checked_div(m.mem_total_mib)
        .unwrap_or(0)
        .min(100) as u8;
    let mem_hdr = format!(
        "Memory: {} / {} MiB ({}%)",
        m.mem_used_mib, m.mem_total_mib, mem_pct
    );
    canvas.draw_text(x, y, &mem_hdr, pal.cyan);
    y += 20;
    draw_meter_bar(canvas, pal, Rect::new(x, y, inner_w, 12), mem_pct, pal.cyan);
    y += 22;

    // Disk I/O section.
    if y + 60 <= r.y2() {
        let io_hdr = format!(
            "Disk I/O ({}): R {} KiB/s  W {} KiB/s",
            trim_str(&m.blk_label, 10),
            m.io_read_kib_s,
            m.io_write_kib_s
        );
        canvas.draw_text(x, y, trim_str(&io_hdr, (inner_w / 8) as usize), pal.amber);
        y += 20;
        canvas.draw_sparkline(
            Rect::new(x, y, inner_w, 34),
            &m.io_history,
            pal.amber,
            pal.win_input,
        );
        canvas.stroke_rect(Rect::new(x, y, inner_w, 34), pal.win_border);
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
            if m.net_up { pal.green } else { pal.red },
        );
        y += 20;
    }

    // GPU / Wayland display readout.
    if y + 20 <= r.y2() {
        let gpu_line = format!("Display: {} | Theme: {}", m.gpu_badge, shell.theme.label());
        canvas.draw_text(x, y, trim_str(&gpu_line, (inner_w / 8) as usize), pal.muted);
    }
}

fn fmt_bark_mmss(ms: u32) -> String {
    let s = ms / 1000;
    format!("{:02}:{:02}", s / 60, s % 60)
}

fn render_bark(shell: &DesktopShell, pal: &ThemePalette, r: Rect, canvas: &mut Canvas<'_>) {
    let body_y = r.y + TITLE_BAR_H;
    let x = r.x + 12;
    let inner_w = (r.w - 24).max(120);
    let b = &shell.bark;

    if !shell.metrics.audio_available {
        canvas.draw_text(x, body_y + 12, "Audio unavailable in this session", pal.muted);
        return;
    }

    // 1. Now-playing header card + 8-band live spectrum visualizer.
    let card = Rect::new(x, body_y + 8, inner_w, 84);
    canvas.fill_rounded_rect(card, 4, pal.win_alt);
    canvas.stroke_rect(card, pal.win_border);

    let (title, artist, fmt_info) = match b.current_idx.and_then(|i| b.tracks.get(i)) {
        Some(t) => (
            t.title.as_str(),
            t.artist.as_str(),
            format!("{}Hz {}kbps", t.sample_rate, t.bitrate_kbps),
        ),
        None => ("Bark MP3 Player", "CorgOS Audio", String::from("Ready")),
    };
    let max_t = ((inner_w - 150) / 8).max(10) as usize;
    let badge = if b.playing { "PLAYING" } else { "PAUSED " };
    canvas.draw_text(
        card.x + 10,
        card.y + 8,
        badge,
        if b.playing { pal.green } else { pal.amber },
    );
    canvas.draw_text(card.x + 76, card.y + 8, trim_str(title, max_t), pal.text);
    canvas.draw_text(
        card.x + 10,
        card.y + 28,
        trim_str(artist, max_t),
        pal.cyan,
    );
    canvas.draw_text(
        card.x + 10,
        card.y + 48,
        &format!(
            "{} / {}   {}",
            fmt_bark_mmss(b.pos_ms),
            fmt_bark_mmss(b.dur_ms),
            fmt_info
        ),
        pal.muted,
    );

    // Mini 8-bar equalizer on right side of header card.
    let eq_w = 112;
    let eq_x = card.x2() - eq_w - 10;
    let eq_y = card.y + 12;
    let eq_h = 60;
    canvas.fill_rect(Rect::new(eq_x, eq_y, eq_w, eq_h), pal.win_input);
    canvas.stroke_rect(Rect::new(eq_x, eq_y, eq_w, eq_h), pal.win_border);
    for (i, &lvl) in b.bars.iter().enumerate() {
        let bx = eq_x + 4 + (i as i32) * 13;
        let bh = ((lvl.min(100) as i32) * (eq_h - 6)) / 100;
        let col = if lvl >= 75 {
            pal.red
        } else if lvl >= 45 {
            pal.amber
        } else {
            pal.green
        };
        if bh > 0 {
            canvas.fill_rect(Rect::new(bx, eq_y + eq_h - 3 - bh, 10, bh), col);
        }
    }

    // 2. Clickable seek progress bar (`body_y + 100`).
    let prog_pct = if b.dur_ms > 0 {
        ((b.pos_ms as u64 * 100) / (b.dur_ms as u64)).min(100) as u8
    } else {
        0
    };
    draw_meter_bar(
        canvas,
        pal,
        Rect::new(x, body_y + 100, inner_w, 16),
        prog_pct,
        pal.accent,
    );

    // 3. Transport & audio buttons (`body_y + 124`).
    let ctrl_y = body_y + 124;
    let play_lbl = if b.playing { "Pause" } else { "Play " };
    let vol_lbl = if shell.metrics.audio_muted {
        String::from("MUTE")
    } else {
        format!("{}%", shell.metrics.audio_vol_pct.min(100))
    };
    let btns: [(&str, i32, u32); 8] = [
        (" |<", 42, pal.text),
        (play_lbl, 64, if b.playing { pal.amber } else { pal.green }),
        (" []", 46, pal.red),
        (" >|", 42, pal.text),
        ("Rpt", 44, if b.repeat { pal.accent } else { pal.muted }),
        (" -", 28, pal.text),
        (&vol_lbl, 54, if shell.metrics.audio_muted { pal.red } else { pal.amber }),
        (" +", 28, pal.text),
    ];
    let mut bx = x;
    for (lbl, bw, fg) in btns {
        if bx + bw > r.x2() - 8 {
            break;
        }
        let br = Rect::new(bx, ctrl_y, bw, 24);
        canvas.fill_rounded_rect(br, 3, pal.btn_bg);
        canvas.stroke_rect(br, pal.btn_border);
        canvas.draw_text(br.x + 8, br.y + 4, lbl, fg);
        bx += bw + 6;
    }

    // 4. Playlist rows (`body_y + 162..r.y2() - 24`).
    let list_y = body_y + 162;
    let list_y2 = r.y2() - 24;
    let list_h = (list_y2 - list_y).max(0);
    canvas.fill_rect(Rect::new(x, list_y, inner_w, list_h), pal.win_input);
    canvas.stroke_rect(Rect::new(x, list_y, inner_w, list_h), pal.win_border);

    let max_rows = (list_h / 24).max(0) as usize;
    let max_name = ((inner_w - 92) / 8).max(10) as usize;
    for (idx, t) in b.tracks.iter().enumerate().take(max_rows) {
        let ry = list_y + (idx as i32) * 24;
        let is_sel = idx == b.selected;
        let is_cur = b.current_idx == Some(idx);
        if is_sel {
            canvas.fill_rect(Rect::new(x + 1, ry + 1, inner_w - 2, 22), pal.accent_dark);
        }
        let prefix = if is_cur && b.playing { ">" } else { " " };
        let row_txt = format!("{} {}. {}", prefix, idx + 1, trim_str(&t.title, max_name));
        let fg = if is_cur { pal.green } else { pal.text };
        canvas.draw_text(x + 8, ry + 4, &row_txt, fg);
        let dur_s = fmt_bark_mmss(t.duration_ms);
        canvas.draw_text(x + inner_w - 50, ry + 4, &dur_s, pal.muted);
    }

    // 5. Status bar.
    let st_y = r.y2() - 22;
    canvas.fill_rect(Rect::new(r.x + 1, st_y, r.w - 2, 21), pal.win_alt);
    canvas.draw_text(
        r.x + 10,
        st_y + 3,
        trim_str(&b.status_msg, ((r.w - 20) / 8).max(10) as usize),
        pal.muted,
    );
}

fn render_hotplug_toast(shell: &DesktopShell, pal: &ThemePalette, canvas: &mut Canvas<'_>) {
    let Some(ref toast) = shell.metrics.hotplug_toast else {
        return;
    };
    let tr = shell.hotplug_toast_rect();
    let accent = if toast.attached { pal.green } else { pal.amber };
    canvas.fill_rect(Rect::new(tr.x + 4, tr.y + 4, tr.w, tr.h), pal.shadow);
    canvas.fill_rounded_rect(tr, 5, pal.menu_bg);
    canvas.stroke_rect(tr, accent);
    canvas.fill_rect(Rect::new(tr.x + 2, tr.y + 4, 4, tr.h - 8), accent);
    let max_c = ((tr.w - 22) / 8).max(12) as usize;
    canvas.draw_text(tr.x + 12, tr.y + 8, trim_str(&toast.title, max_c), accent);
    canvas.draw_text(tr.x + 12, tr.y + 28, trim_str(&toast.detail, max_c), pal.text);
}

fn render_devices(shell: &DesktopShell, pal: &ThemePalette, r: Rect, canvas: &mut Canvas<'_>) {
    super::devices::draw_tabs(shell, pal, r, canvas);
    if let Some(offset) = shell.bluetooth_offset {
        return super::devices::draw_bluetooth(shell, pal, r, canvas, offset);
    }
    let m = &shell.metrics;
    let x = r.x + 12;
    let inner_w = (r.w - 24).max(120);
    let max_chars = ((inner_w - 12) / 8).max(16) as usize;
    let mut y = r.y + TITLE_BAR_H + super::devices::TAB_H + 10;

    // 1. USB Devices section.
    let usb_hdr = format!("USB Devices ({})", m.usb_devices.len());
    canvas.draw_text(x, y, &usb_hdr, pal.accent);
    y += 20;
    if m.usb_devices.is_empty() {
        canvas.draw_text(x + 8, y, "No USB devices attached", pal.muted);
        y += 18;
    } else {
        for dev in m.usb_devices.iter().take(6) {
            if y + 18 > r.y2() - 28 {
                break;
            }
            canvas.fill_rounded_rect(Rect::new(x + 2, y + 4, 6, 6), 2, pal.green);
            canvas.draw_text(x + 14, y, trim_str(dev, max_chars.saturating_sub(2)), pal.text);
            y += 18;
        }
    }

    y += 6;
    if y + 40 < r.y2() - 24 {
        let blk_hdr = format!("Storage ({})", m.blk_devices.len());
        canvas.draw_text(x, y, &blk_hdr, pal.amber);
        y += 20;
        if m.blk_devices.is_empty() {
            canvas.draw_text(x + 8, y, "No block devices", pal.muted);
            y += 18;
        } else {
            for blk in m.blk_devices.iter().take(4) {
                if y + 18 > r.y2() - 28 {
                    break;
                }
                canvas.draw_text(x + 8, y, trim_str(blk, max_chars), pal.text);
                y += 18;
            }
        }
    }

    y += 6;
    if y + 40 < r.y2() - 24 {
        let net_hdr = format!("Network ({})", m.net_devices.len());
        canvas.draw_text(x, y, &net_hdr, pal.cyan);
        y += 20;
        for net in m.net_devices.iter().take(3) {
            if y + 18 > r.y2() - 28 {
                break;
            }
            canvas.draw_text(x + 8, y, trim_str(net, max_chars), pal.text);
            y += 18;
        }
    }

    if m.battery_present && y + 38 < r.y2() - 24 {
        y += 6;
        let bat_line = format!(
            "Battery: {}% ({}) {}",
            m.battery_pct, m.battery_state, m.battery_detail
        );
        canvas.draw_text(x, y, trim_str(&bat_line, max_chars), pal.green);
    }

    let st_y = r.y2() - 22;
    canvas.fill_rect(Rect::new(r.x + 1, st_y, r.w - 2, 21), pal.win_alt);
    canvas.draw_text(
        r.x + 10,
        st_y + 3,
        trim_str("Live hotplug monitor (USB / Storage / NIC / Display)", max_chars),
        pal.muted,
    );
}

fn draw_pill(canvas: &mut Canvas<'_>, rect: Rect, bg: u32, border: u32) {
    canvas.fill_rounded_rect(rect, 4, bg);
    canvas.stroke_rect(rect, border);
}

fn draw_meter_bar(canvas: &mut Canvas<'_>, pal: &ThemePalette, rect: Rect, pct: u8, col: u32) {
    canvas.fill_rect(rect, pal.win_input);
    let fill_w = ((rect.w - 2) * (pct.min(100) as i32)) / 100;
    if fill_w > 0 {
        canvas.fill_rect(Rect::new(rect.x + 1, rect.y + 1, fill_w, rect.h - 2), col);
    }
    canvas.stroke_rect(rect, pal.win_border);
}

fn draw_file_icon(
    canvas: &mut Canvas<'_>,
    pal: &ThemePalette,
    x: i32,
    y: i32,
    is_dir: bool,
    is_exec: bool,
) {
    if is_dir {
        canvas.fill_rect(Rect::new(x, y + 1, 6, 3), pal.amber);
        canvas.fill_rect(Rect::new(x, y + 3, 13, 9), pal.amber);
        canvas.fill_rect(Rect::new(x + 1, y + 5, 11, 6), pal.icon_folder_inner);
    } else if is_exec {
        canvas.fill_rect(Rect::new(x + 1, y + 1, 11, 11), pal.icon_exec_bg);
        canvas.stroke_rect(Rect::new(x + 1, y + 1, 11, 11), pal.green);
        canvas.fill_rect(Rect::new(x + 4, y + 4, 2, 2), pal.green);
        canvas.fill_rect(Rect::new(x + 6, y + 6, 2, 2), pal.green);
        canvas.fill_rect(Rect::new(x + 4, y + 8, 2, 2), pal.green);
    } else {
        canvas.fill_rect(Rect::new(x + 2, y + 1, 9, 11), pal.icon_file_bg);
        canvas.stroke_rect(Rect::new(x + 2, y + 1, 9, 11), pal.cyan);
        canvas.fill_rect(Rect::new(x + 4, y + 4, 5, 1), pal.text);
        canvas.fill_rect(Rect::new(x + 4, y + 7, 5, 1), pal.muted);
        canvas.fill_rect(Rect::new(x + 4, y + 9, 4, 1), pal.muted);
    }
}

fn load_color(pal: &ThemePalette, pct: u8) -> u32 {
    if pct >= 80 {
        pal.red
    } else if pct >= 50 {
        pal.amber
    } else {
        pal.green
    }
}

pub(super) fn trim_str(s: &str, max_chars: usize) -> &str {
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

pub(super) fn paint_picture(pic: &crate::picture::Picture, inner: Rect, canvas: &mut Canvas<'_>) {
    let (w, h) = pic.fit(inner.w as usize, inner.h as usize);
    let dst = Rect::new(
        inner.x + (inner.w - w as i32) / 2,
        inner.y + (inner.h - h as i32) / 2,
        w as i32,
        h as i32,
    );
    let paint = dst.intersect(canvas.clip());
    for y in paint.y..paint.y2() {
        for x in paint.x..paint.x2() {
            let color = pic.sample((x - dst.x) as usize, (y - dst.y) as usize, w, h);
            canvas.put_pixel(x, y, color);
        }
    }
}

fn render_picture(shell: &DesktopShell, pal: &ThemePalette, r: Rect, canvas: &mut Canvas<'_>) {
    let Some(pic) = &shell.picture else { return };
    let inner = Rect::new(r.x + 1, r.y + TITLE_BAR_H, r.w - 2, r.h - TITLE_BAR_H - 25);
    if inner.is_empty() {
        return;
    }
    canvas.fill_rect(inner, pal.win_term_bg);
    paint_picture(pic, inner, canvas);
    if canvas.clip().y2() <= inner.y2() {
        return;
    }
    let size = format!("{} x {}", pic.width, pic.height);
    let right = r.x2() - 18 - size.len() as i32 * 8;
    let name = trim_str(
        &shell.picture_name,
        ((right - r.x - 18).max(0) / 8) as usize,
    );
    canvas.draw_text(r.x + 9, r.y2() - 20, name, pal.text);
    canvas.draw_text(right, r.y2() - 20, &size, pal.muted);
}

fn render_calendar(shell: &DesktopShell, pal: &ThemePalette, r: Rect, canvas: &mut Canvas<'_>) {
    use corgos_abi::calendar::{month_grid, MONTH_NAMES};
    let top = r.y + TITLE_BAR_H;
    let Some((year, month, today)) = shell.calendar_date() else {
        canvas.draw_text(r.x + 12, top + 16, "Date unavailable", pal.muted);
        return;
    };
    let Some(grid) = month_grid(year, month) else {
        return;
    };
    let title = format!("{} {year}", MONTH_NAMES[month as usize - 1]);
    canvas.draw_text(
        r.x + r.w / 2 - title.len() as i32 * 4,
        top + 12,
        &title,
        pal.text,
    );
    for (x, label) in [(r.x + 10, "<"), (r.x2() - 38, ">")] {
        canvas.fill_rounded_rect(Rect::new(x, top + 7, 28, 25), 4, pal.btn_bg);
        canvas.draw_text(x + 10, top + 12, label, pal.accent);
    }
    let col_w = (r.w - 18) / 7;
    let cell_h = (r.h - TITLE_BAR_H - 83) / 6;
    let left = r.x + (r.w - 7 * col_w) / 2;
    for (col, day) in ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"]
        .iter()
        .enumerate()
    {
        let x = left + (col as i32) * col_w;
        canvas.draw_text(x + col_w / 2 - 8, top + 42, day, pal.muted);
        for (i, week) in grid.iter().enumerate() {
            let d = week[col];
            if d == 0 {
                continue;
            }
            let y = top + 61 + (i as i32) * cell_h;
            let fg = if d == today {
                canvas.fill_rounded_rect(
                    Rect::new(x + 2, y + 1, col_w - 4, cell_h - 2),
                    5,
                    pal.accent,
                );
                pal.accent_text
            } else if col == 0 || col == 6 {
                pal.cyan
            } else {
                pal.text
            };
            let text = format!("{d}");
            canvas.draw_text(
                x + col_w / 2 - text.len() as i32 * 4,
                y + cell_h / 2 - 8,
                &text,
                fg,
            );
        }
    }
    canvas.draw_text(
        r.x + 12,
        r.y2() - 20,
        "Left / Right   Home for today",
        pal.muted,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picture_repaint_is_clipped_and_close_releases_pixels() {
        let mut shell = DesktopShell::new(640, 480);
        shell.picture = Some(crate::picture::Picture {
            width: 2,
            height: 2,
            pixels: vec![0xff123456, 0x00000000, 0xff222222, 0x804080ff],
        });
        shell.picture_name = "photo.png".into();
        shell.focus_or_open(WindowKind::Picture);
        let mut full = vec![0; 640 * 480];
        render_desktop(&shell, &mut Canvas::new(&mut full, 640, 480));
        let mut partial = vec![0; full.len()];
        let mut cache = DesktopWallpaperCache::new();
        let dirty = Rect::new(250, 170, 140, 180);
        render_desktop_dirty(
            &shell,
            &mut Canvas::new(&mut partial, 640, 480),
            &mut cache,
            dirty,
        );
        assert!(partial.contains(&0xff123456));
        for (i, &px) in partial.iter().enumerate() {
            let inside = dirty.contains((i % 640) as i32, (i / 640) as i32);
            assert_eq!(px, if inside { full[i] } else { 0 });
        }
        shell.close_window(WindowKind::Picture);
        assert!(shell.picture.is_none());
    }
}
