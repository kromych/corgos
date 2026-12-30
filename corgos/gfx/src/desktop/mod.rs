//! Wayland desktop shell state machine: top bar telemetry, Program Start menu,
//! File Explorer with Wayland clipboard Copy/Cut/Paste, Text Pad, Terminal Runner,
//! and System Monitor (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

mod browser;
mod mail;
mod devices;
pub mod snout;
pub mod render;
pub mod theme;

use alloc::borrow::Cow;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::input::{
    InputEvent, INPUT_KEY, INPUT_MOUSE_MOVE, INPUT_MOUSE_SCROLL, KEY_BS, KEY_DELETE, KEY_DOWN,
    KEY_END, KEY_ENTER, KEY_ESC, KEY_F1, KEY_F2, KEY_F3, KEY_HOME, KEY_LEFT, KEY_PGDN, KEY_PGUP,
    KEY_RIGHT, KEY_UP, MOUSE_BTN_LEFT,
};

use crate::blit::Rect;
use crate::wayland::{CLIP_MIME_FILE_COPY, CLIP_MIME_FILE_CUT, CLIP_MIME_NONE, CLIP_MIME_TEXT};
pub use theme::{ThemeId, ThemePalette, ALL_THEMES};

pub const TOP_BAR_H: i32 = 34;
pub const TITLE_BAR_H: i32 = 28;
pub const START_BTN_W: i32 = 88;
pub const START_MENU_W: i32 = 236;
pub const START_ITEM_H: i32 = 30;
pub const EXPLORER_SIDEBAR_W: i32 = 120;
pub const EXPLORER_TOOLBAR_H: i32 = 30;
pub const EXPLORER_ROW_H: i32 = 22;
pub const EXPLORER_STATUS_H: i32 = 24;
pub const SCROLLBAR_W: i32 = 14;
pub const SCROLLBAR_BTN_H: i32 = 14;
pub const RESIZE_BORDER: i32 = 6;
pub const RESIZE_CORNER: i32 = 16;
pub const RESIZE_LEFT: u8 = 1 << 0;
pub const RESIZE_RIGHT: u8 = 1 << 1;
pub const RESIZE_TOP: u8 = 1 << 2;
pub const RESIZE_BOTTOM: u8 = 1 << 3;
pub const TEXTPAD_MAX_BYTES: usize = 65_536;

pub const PLACES: &[(&str, &str)] = &[
    ("Root /", "/"),
    ("Music", "/usr/share/music"),
    ("Apps /bin", "/bin"),
    ("Config /etc", "/etc"),
    ("Proc /proc", "/proc"),
    ("Temp /tmp", "/tmp"),
];

pub const THEME_PILL_X: i32 = 404;
pub const THEME_PILL_W: i32 = 58;
pub const AUDIO_PILL_X: i32 = 466;
pub const AUDIO_PILL_W: i32 = 102;
const TELEMETRY_LEFT: i32 = AUDIO_PILL_X + AUDIO_PILL_W + 6;

pub const TASKBAR_PILLS: &[(WindowKind, &str, i32, i32)] = &[
    (WindowKind::FileExplorer, "Files", 100, 54),
    (WindowKind::TextPad, "Notes", 158, 54),
    (WindowKind::Terminal, "Run", 216, 40),
    (WindowKind::SystemMonitor, "Mon", 260, 42),
    (WindowKind::BarkPlayer, "Bark", 306, 48),
    (WindowKind::Devices, "Dev", 358, 42),
];

pub const TERM_PRESETS: &[(&str, &str)] = &[
    ("uname", "uname -a"),
    ("disp", "display status"),
    ("lsusb", "lsusb"),
    ("lspci", "lspci"),
    ("ip", "ip addr"),
    ("free", "free"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartItemKind {
    OpenFiles,
    OpenTextPad,
    OpenTerminal,
    OpenSysMon,
    OpenBark,
    OpenDevices,
    OpenCalendar,
    OpenBrowser,
    OpenSnout,
    OpenMail,
    CycleTheme,
    SwitchDisplay,
    LaunchScreensaver,
    LaunchBtop,
    ExitToConsole,
    Reboot,
    Poweroff,
}

#[derive(Debug, Clone, Copy)]
pub struct StartMenuItem {
    pub kind: StartItemKind,
    pub label: &'static str,
    pub badge: &'static str,
}

pub const START_MENU_ITEMS: &[StartMenuItem] = &[
    StartMenuItem {
        kind: StartItemKind::OpenFiles,
        label: "File Explorer",
        badge: "DIR",
    },
    StartMenuItem {
        kind: StartItemKind::OpenTextPad,
        label: "Text Pad",
        badge: "TXT",
    },
    StartMenuItem {
        kind: StartItemKind::OpenTerminal,
        label: "Terminal / Run",
        badge: "SH ",
    },
    StartMenuItem {
        kind: StartItemKind::OpenSysMon,
        label: "System Monitor",
        badge: "MON",
    },
    StartMenuItem {
        kind: StartItemKind::OpenBark,
        label: "Bark Music Player",
        badge: "MP3",
    },
    StartMenuItem {
        kind: StartItemKind::OpenDevices,
        label: "Connected Devices",
        badge: "DEV",
    },
    StartMenuItem {
        kind: StartItemKind::OpenBrowser,
        label: "Sniff Web Browser",
        badge: "WEB",
    },
    StartMenuItem {
        kind: StartItemKind::OpenCalendar,
        label: "Calendar",
        badge: "CAL",
    },
    StartMenuItem {
        kind: StartItemKind::OpenSnout,
        label: "Snout Camera",
        badge: "CAM",
    },
    StartMenuItem {
        kind: StartItemKind::OpenMail,
        label: "PawPost",
        badge: "MSG",
    },
    StartMenuItem {
        kind: StartItemKind::CycleTheme,
        label: "Next Color Theme",
        badge: "THM",
    },
    StartMenuItem {
        kind: StartItemKind::SwitchDisplay,
        label: "Switch Display",
        badge: "DSP",
    },
    StartMenuItem {
        kind: StartItemKind::LaunchScreensaver,
        label: "Matrix Corgi Saver",
        badge: "GFX",
    },
    StartMenuItem {
        kind: StartItemKind::LaunchBtop,
        label: "btop Console",
        badge: "TOP",
    },
    StartMenuItem {
        kind: StartItemKind::ExitToConsole,
        label: "Exit to Console",
        badge: "TTY",
    },
    StartMenuItem {
        kind: StartItemKind::Reboot,
        label: "Reboot System",
        badge: "RST",
    },
    StartMenuItem {
        kind: StartItemKind::Poweroff,
        label: "Power Off",
        badge: "PWR",
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowKind {
    FileExplorer,
    TextPad,
    Terminal,
    SystemMonitor,
    BarkPlayer,
    Devices,
    Calendar,
    Browser,
    Mail,
    Snout,
    Picture,
}

impl WindowKind {
    /// Minimum `(width, height)` allowed when interactively resizing this window.
    pub const fn min_size(self) -> (i32, i32) {
        match self {
            Self::FileExplorer => (320, 220),
            Self::TextPad => (280, 180),
            Self::Terminal => (280, 160),
            Self::SystemMonitor => (240, 160),
            Self::BarkPlayer => (320, 240),
            Self::Devices => (300, 200),
            Self::Calendar => (300, 278),
            Self::Browser => (320, 200),
            Self::Mail => (400, 300),
            Self::Snout => (456, 260),
            Self::Picture => (200, 160),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ResizeDrag {
    kind: WindowKind,
    edges: u8,
    start_px: i32,
    start_py: i32,
    start_rect: Rect,
}

/// Return the active resize edge bitmask (`RESIZE_*`) for pointer `(x, y)` on `rect`,
/// excluding the titlebar close button `[X]`.
pub fn hit_resize_edges(rect: Rect, x: i32, y: i32) -> u8 {
    let outer = Rect::new(rect.x - 3, rect.y - 3, rect.w + 6, rect.h + 6);
    if !outer.contains(x, y) {
        return 0;
    }
    let close_rect = Rect::new(rect.x2() - 28, rect.y + 4, 22, 20);
    if close_rect.contains(x, y) {
        return 0;
    }
    // Bottom-right corner grip has a generous 16x16 grab area.
    if x >= rect.x2() - RESIZE_CORNER && y >= rect.y2() - RESIZE_CORNER {
        return RESIZE_RIGHT | RESIZE_BOTTOM;
    }
    if x <= rect.x + RESIZE_CORNER && y >= rect.y2() - RESIZE_CORNER {
        return RESIZE_LEFT | RESIZE_BOTTOM;
    }
    let mut edges = 0u8;
    if x <= rect.x + RESIZE_BORDER {
        edges |= RESIZE_LEFT;
    } else if x >= rect.x2() - RESIZE_BORDER {
        edges |= RESIZE_RIGHT;
    }
    if y <= rect.y + 4 {
        edges |= RESIZE_TOP;
    } else if y >= rect.y2() - RESIZE_BORDER {
        edges |= RESIZE_BOTTOM;
    }
    edges
}

/// Compute `(track_rect, up_btn, down_btn, thumb_rect)` for the Text Pad vertical scrollbar.
pub fn textpad_scrollbar_geom(
    win_rect: Rect,
    total_lines: usize,
    visible_lines: usize,
    scroll_y: usize,
) -> (Rect, Rect, Rect, Rect) {
    let edit_y = win_rect.y + TITLE_BAR_H + 30;
    let edit_y2 = win_rect.y2() - 24;
    let h = (edit_y2 - edit_y).max(SCROLLBAR_BTN_H * 2 + 12);
    let sx = win_rect.x2() - SCROLLBAR_W - 2;
    let track = Rect::new(sx, edit_y, SCROLLBAR_W, h);
    let up_btn = Rect::new(sx, edit_y, SCROLLBAR_W, SCROLLBAR_BTN_H);
    let down_btn = Rect::new(sx, edit_y + h - SCROLLBAR_BTN_H, SCROLLBAR_W, SCROLLBAR_BTN_H);
    let inner_y = edit_y + SCROLLBAR_BTN_H;
    let inner_h = (h - SCROLLBAR_BTN_H * 2).max(12);
    let total = total_lines.max(1);
    let vis = visible_lines.max(1);
    let max_scroll = total.saturating_sub(vis);
    let thumb_h = if max_scroll == 0 {
        inner_h
    } else {
        let min_thumb = 20u64.min(inner_h as u64);
        (((inner_h as u64) * (vis as u64)) / (total as u64))
            .clamp(min_thumb, inner_h as u64) as i32
    };
    let travel = (inner_h - thumb_h).max(0);
    let thumb_y = if max_scroll == 0 || travel == 0 {
        inner_y
    } else {
        inner_y + (((travel as u64) * (scroll_y.min(max_scroll) as u64)) / (max_scroll as u64)) as i32
    };
    let thumb = Rect::new(sx + 2, thumb_y, SCROLLBAR_W - 4, thumb_h);
    (track, up_btn, down_btn, thumb)
}

#[derive(Debug, Clone)]
pub struct WindowFrame {
    pub kind: WindowKind,
    pub title: String,
    pub rect: Rect,
    pub open: bool,
}

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_exec: bool,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotplugToast {
    pub title: String,
    pub detail: String,
    pub attached: bool,
    pub expires_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct DesktopMetrics {
    pub clock_time: String,
    pub clock_date: String,
    pub cpu_available: bool,
    pub cpu_pct: u8,
    pub cpu_history: Vec<u8>,
    pub per_cpu: Vec<u8>,
    pub cpus_online: u32,
    pub mem_used_mib: u64,
    pub mem_total_mib: u64,
    pub io_read_kib_s: u64,
    pub io_write_kib_s: u64,
    pub io_history: Vec<u8>,
    pub io_read_ops: u64,
    pub io_write_ops: u64,
    pub blk_label: String,
    pub net_up: bool,
    pub net_iface: String,
    pub net_ip: String,
    pub net_rx_kib_s: u64,
    pub net_tx_kib_s: u64,
    pub net_history: Vec<u8>,
    pub gpu_badge: String,
    pub gfx_proc: String,
    pub audio_available: bool,
    pub audio_vol_pct: u32,
    pub audio_muted: bool,
    pub battery_present: bool,
    pub battery_pct: u8,
    pub battery_charging: bool,
    pub battery_ac_online: bool,
    pub battery_state: String,
    pub battery_detail: String,
    pub usb_devices: Vec<String>,
    pub blk_devices: Vec<String>,
    pub net_devices: Vec<String>,
    pub hotplug_toast: Option<HotplugToast>,
}

impl DesktopMetrics {
    pub fn set_clock(&mut self, unix_sec: i64, unix_nsec: u32, offset: i32, abbr: &str) {
        let c = corgos_abi::tz::local_civil_time(unix_sec, unix_nsec, offset);
        self.clock_date = format!("{:04}-{:02}-{:02}", c.year, c.month, c.day);
        self.clock_time = format!("{:02}:{:02}:{:02} {abbr}", c.hour, c.minute, c.second);
    }

    pub fn push_history(&mut self, cpu: u8, io_pct: u8, net_pct: u8) {
        if self.cpu_available {
            push_ring_u8(&mut self.cpu_history, cpu.min(100), 32);
        }
        push_ring_u8(&mut self.io_history, io_pct.min(100), 32);
        push_ring_u8(&mut self.net_history, net_pct.min(100), 32);
    }
}

fn push_ring_u8(buf: &mut Vec<u8>, val: u8, cap: usize) {
    if buf.len() >= cap {
        buf.remove(0);
    }
    buf.push(val);
}

#[derive(Debug, Clone, Default)]
pub struct ClipboardView {
    pub mime: u32,
    pub seq: u32,
    pub data: Vec<u8>,
}

impl ClipboardView {
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.data).unwrap_or("")
    }

    pub fn badge_label(&self) -> Option<&'static str> {
        match self.mime {
            CLIP_MIME_TEXT if !self.data.is_empty() => Some("CLIP:TXT"),
            CLIP_MIME_FILE_COPY if !self.data.is_empty() => Some("CLIP:CPY"),
            CLIP_MIME_FILE_CUT if !self.data.is_empty() => Some("CLIP:CUT"),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MatrixAction {
    #[default]
    Join,
    Wait,
    Ring,
}

impl MatrixAction {
    pub fn option(self, protected: bool) -> &'static str {
        match (self, protected) {
            (Self::Join, true) => "--matrix-join-secure",
            (Self::Join, false) => "--matrix-join",
            (Self::Wait, true) => "--matrix-wait-secure",
            (Self::Wait, false) => "--matrix-wait",
            (Self::Ring, true) => "--matrix-start-secure",
            (Self::Ring, false) => "--matrix-start",
        }
    }
}

/// Side-effect requests returned to `/bin/desktop` for POSIX VFS / Wayland IPC execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopAction {
    ListDir(String),
    OpenFile(String),
    OpenPicture(String),
    OpenMail,
    MailDirectory(String),
    SaveSnout,
    SnoutLan { answer: bool, peer: String },
    SnoutMatrix { server: String, room: String, protected: bool, action: MatrixAction },
    SaveText,
    PasteText { path: String, data: Vec<u8> },
    CopyFile { src: String, dst_dir: String, is_cut: bool },
    MakeDir(String),
    DeletePath(String),
    RunCommand(String),
    LaunchConsoleApp(String),
    ClipboardSet { mime: u32, data: Vec<u8> },
    ThemeChanged(ThemeId),
    SwitchDisplay,
    AudioVolumeDelta(i32),
    AudioToggleMute,
    BarkPlayTrack(usize),
    BarkPlayPath(String),
    BarkTogglePlay,
    BarkStop,
    BarkNext,
    BarkPrev,
    BarkSeekMs(u32),
    ExitToConsole,
    Reboot,
    Poweroff,
}

pub struct ExplorerState {
    pub home: String,
    pub cwd: String,
    pub entries: Vec<FileEntry>,
    pub selected: usize,
    pub scroll: usize,
    pub status_msg: String,
    pub new_dir_seq: u32,
    last_click_idx: Option<usize>,
    last_click_ms: u64,
}

impl ExplorerState {
    fn new() -> Self {
        Self {
            home: String::from("/root"),
            cwd: String::from("/"),
            entries: Vec::new(),
            selected: 0,
            scroll: 0,
            status_msg: String::from("Ready"),
            new_dir_seq: 1,
            last_click_idx: None,
            last_click_ms: 0,
        }
    }

    fn places(&self) -> impl Iterator<Item = (&str, &str)> {
        PLACES.iter().copied().chain([("Home", self.home.as_str())])
    }

    pub fn selected_path(&self) -> Option<String> {
        let e = self.entries.get(self.selected)?;
        Some(join_path(&self.cwd, &e.name))
    }

    pub fn set_entries(&mut self, cwd: String, mut entries: Vec<FileEntry>) {
        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        self.cwd = cwd;
        self.entries = entries;
        if self.selected >= self.entries.len() {
            self.selected = self.entries.len().saturating_sub(1);
        }
        self.scroll = 0;
    }
}

pub struct TextPadState {
    /// Last contents actually read or saved. A new note must not replace an existing file.
    pub original: Option<String>,
    pub path: String,
    pub text: String,
    pub scroll_y: usize,
    pub dirty: bool,
    pub status_msg: String,
}

impl TextPadState {
    fn new() -> Self {
        Self {
            original: None,
            path: String::from("/tmp/notes.txt"),
            text: String::from(
                "CorgOS Wayland Text Pad\n\nUse Ctrl+C to copy to the Wayland clipboard\nand Ctrl+V to paste across windows.\n",
            ),
            scroll_y: 0,
            dirty: false,
            status_msg: String::from("Ready (Ctrl+C Copy, Ctrl+V Paste, Ctrl+S Save)"),
        }
    }

    pub fn line_count(&self) -> usize {
        self.text.split('\n').count().max(1)
    }

    pub fn set_text(&mut self, path: String, text: String) {
        self.path = path;
        self.original = Some(text.clone());
        self.text = text;
        self.scroll_y = 0;
        self.dirty = false;
    }
}

pub struct TerminalState {
    pub cmd_input: String,
    pub output_lines: Vec<String>,
    pub scroll_back: usize,
    pub status_msg: String,
}

impl TerminalState {
    fn new() -> Self {
        Self {
            cmd_input: String::new(),
            output_lines: vec![
                String::from("CorgOS Program Runner - type a command or click a preset."),
                String::from("Example: uname -a, lsusb, lspci, cat /proc/uptime, ip addr"),
            ],
            scroll_back: 0,
            status_msg: String::from("Enter to run, Ctrl+C to copy output"),
        }
    }

    pub fn set_output(&mut self, cmd: &str, out: &str) {
        self.output_lines.clear();
        self.output_lines.push(format!("$ {cmd}"));
        for line in out.lines().take(200) {
            self.output_lines.push(String::from(line));
        }
        if self.output_lines.len() == 1 {
            self.output_lines.push(String::from("(no output)"));
        }
        self.scroll_back = 0;
        self.status_msg = format!("Ran: {cmd}");
    }
}

#[derive(Debug, Clone, Default)]
pub struct BarkTrackInfo {
    pub path: String,
    pub title: String,
    pub artist: String,
    pub duration_ms: u32,
    pub sample_rate: u32,
    pub bitrate_kbps: u32,
}

#[derive(Debug, Clone)]
pub struct BarkUiState {
    pub tracks: Vec<BarkTrackInfo>,
    pub selected: usize,
    pub current_idx: Option<usize>,
    pub playing: bool,
    pub repeat: bool,
    pub pos_ms: u32,
    pub dur_ms: u32,
    pub peak_l: u8,
    pub peak_r: u8,
    pub bars: [u8; 8],
    pub status_msg: String,
}

impl BarkUiState {
    fn new() -> Self {
        Self {
            tracks: Vec::new(),
            selected: 0,
            current_idx: None,
            playing: false,
            repeat: false,
            pos_ms: 0,
            dur_ms: 0,
            peak_l: 0,
            peak_r: 0,
            bars: [0; 8],
            status_msg: String::from("Select a tune or press Space to play"),
        }
    }
}

pub struct DesktopShell {
    pub width: i32,
    pub height: i32,
    pub theme: ThemeId,
    pub font_scale: u32,
    pub windows: Vec<WindowFrame>,
    pub start_menu_open: bool,
    pub start_hover: usize,
    username: String,
    can_manage_system: bool,
    pub explorer: ExplorerState,
    pub textpad: TextPadState,
    pub picture: Option<crate::picture::Picture>,
    pub picture_name: String,
    pub browser: crate::browser::Browser,
    pub mail: Option<crate::mail::Mail>,
    mail_ui: mail::Ui,
    pub snout: snout::Snout,
    calendar_offset: i32,
    pub terminal: TerminalState,
    pub bark: BarkUiState,
    pub metrics: DesktopMetrics,
    // None selects the overview. Bluetooth keeps a row offset, never a
    // controller identity or a copy of the live USB inventory.
    bluetooth_offset: Option<usize>,
    pub clipboard: ClipboardView,
    pub pointer_x: i32,
    pub pointer_y: i32,
    pub prev_buttons: u8,
    drag_win: Option<(WindowKind, i32, i32)>,
    resize_win: Option<ResizeDrag>,
    textpad_sb_drag: bool,
    pub dirty_rect: Rect,
    pub needs_redraw: bool,
}

#[inline]
pub const fn window_shadow_rect(r: Rect) -> Rect {
    Rect::new(r.x, r.y, r.w + 6, r.h + 6)
}

fn calendar_rect(w: i32, h: i32, pad: i32) -> Rect {
    Rect::new(w - pad - 344, TOP_BAR_H + pad, 344, h.min(334))
}

fn picture_rect(w: i32, h: i32, pad: i32) -> Rect {
    Rect::new(pad, TOP_BAR_H + pad, (w - 2 * pad).min(880), h.min(650))
}

impl DesktopShell {
    fn clock_pill(&self) -> (Cow<'_, str>, Rect) {
        let time = self.metrics.clock_time.as_str();
        let right = self.width - 8;
        let pill_width = |s: &str| s.len() as i32 * 8 + 14;
        let text = if self.width >= 1500 {
            Cow::Owned(format!("{} {time}", self.metrics.clock_date))
        } else if right - pill_width(time) < TELEMETRY_LEFT {
            Cow::Borrowed(time.get(..5).unwrap_or("--:--"))
        } else {
            Cow::Borrowed(time)
        };
        let width = pill_width(&text);
        (text, Rect::new(right - width, 5, width, 24))
    }

    pub fn calendar_date(&self) -> Option<(i32, u8, u8)> {
        let mut parts = self.metrics.clock_date.split('-');
        let year = parts.next()?.parse::<i32>().ok()?;
        let month = parts.next()?.parse::<i32>().ok()?;
        let day = parts.next()?.parse::<u8>().ok()?;
        if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
            return None;
        }
        let index = (year - 1) * 12 + month - 1 + self.calendar_offset;
        if !(0..9999 * 12).contains(&index) {
            return None;
        }
        let today = if self.calendar_offset == 0 { day } else { 0 };
        Some((index / 12 + 1, (index % 12 + 1) as u8, today))
    }

    fn change_month(&mut self, delta: i32) {
        let old = self.calendar_offset;
        self.calendar_offset = if delta == 0 { 0 } else { old + delta };
        if self.calendar_date().is_none() {
            self.calendar_offset = old;
        }
        self.mark_window_dirty(WindowKind::Calendar);
    }

    pub fn new(width: i32, height: i32) -> Self {
        let w = width.max(640);
        let h = height.max(360);
        let pad = if w >= 1100 { 16 } else { 10 };
        let avail_h = (h - TOP_BAR_H - pad * 2).max(240);
        let exp_w = ((w * 54) / 100).clamp(340, 1020).min(w - pad * 2);
        let exp_h = avail_h.clamp(240, 740);
        let mon_x = pad + exp_w + pad;
        let mon_w = (w - mon_x - pad).clamp(260, 760);
        let mon_h = ((avail_h * 52) / 100).clamp(180, 420);
        let term_y = TOP_BAR_H + pad + mon_h + pad;
        let term_h = (h - term_y - pad).clamp(160, 340);
        let bark_w = 460.min(w - pad * 2);
        let bark_h = 360.min(avail_h);

        let windows = vec![
            WindowFrame {
                kind: WindowKind::Mail,
                title: String::from("PawPost"),
                rect: picture_rect(w, avail_h, pad),
                open: false,
            },
            WindowFrame {
                kind: WindowKind::Snout,
                title: String::from("Snout Camera"),
                rect: snout::window_rect(w, avail_h, pad),
                open: false,
            },
            WindowFrame {
                kind: WindowKind::Browser,
                title: String::from("Sniff Web Browser"),
                rect: picture_rect(w, avail_h, pad),
                open: false,
            },
            WindowFrame {
                kind: WindowKind::Calendar,
                title: String::from("Calendar"),
                rect: calendar_rect(w, avail_h, pad),
                open: false,
            },
            WindowFrame {
                kind: WindowKind::Picture,
                title: String::from("Picture Viewer"),
                rect: picture_rect(w, avail_h, pad),
                open: false,
            },
            WindowFrame {
                kind: WindowKind::Devices,
                title: String::from("Connected Devices"),
                rect: devices::window_rect(w, avail_h, pad),
                open: false,
            },
            WindowFrame {
                kind: WindowKind::BarkPlayer,
                title: String::from("Bark Music Player"),
                rect: Rect::new(
                    (pad + 48).min((w - bark_w - pad).max(pad)),
                    TOP_BAR_H + pad + 28,
                    bark_w,
                    bark_h,
                ),
                open: false,
            },
            WindowFrame {
                kind: WindowKind::TextPad,
                title: String::from("Text Pad"),
                rect: Rect::new(
                    (pad + 40).min((w - 300).max(pad)),
                    TOP_BAR_H + pad + 28,
                    600.min(w - pad * 2),
                    400.min(avail_h),
                ),
                open: false,
            },
            WindowFrame {
                kind: WindowKind::Terminal,
                title: String::from("Terminal / Runner"),
                rect: Rect::new(
                    mon_x.min((w - mon_w - pad).max(pad)),
                    term_y.min((h - term_h - pad).max(TOP_BAR_H + pad)),
                    mon_w,
                    term_h,
                ),
                open: h >= 680,
            },
            WindowFrame {
                kind: WindowKind::SystemMonitor,
                title: String::from("System Monitor"),
                rect: Rect::new(
                    mon_x.min((w - mon_w - pad).max(pad)),
                    TOP_BAR_H + pad,
                    mon_w,
                    mon_h,
                ),
                open: true,
            },
            WindowFrame {
                kind: WindowKind::FileExplorer,
                title: String::from("File Explorer"),
                rect: Rect::new(pad, TOP_BAR_H + pad, exp_w, exp_h),
                open: true,
            },
        ];

        let mut metrics = DesktopMetrics {
            clock_time: String::from("--:--:--"),
            clock_date: String::from("----/--/--"),
            blk_label: String::from("blk0"),
            net_iface: String::from("net0"),
            net_ip: String::from("offline"),
            gpu_badge: String::from("GOP"),
            cpu_available: true,
            audio_available: true,
            audio_vol_pct: 10,
            audio_muted: false,
            ..DesktopMetrics::default()
        };
        for _ in 0..16 {
            metrics.push_history(0, 0, 0);
        }

        Self {
            width: w,
            height: h,
            theme: ThemeId::Slate,
            font_scale: 1,
            windows,
            start_menu_open: false,
            start_hover: 0,
            username: String::from("root"),
            can_manage_system: true,
            explorer: ExplorerState::new(),
            textpad: TextPadState::new(),
            picture: None,
            browser: crate::browser::Browser::home(),
            mail: None,
            mail_ui: mail::Ui::default(),
            snout: snout::Snout::default(),
            picture_name: String::new(),
            calendar_offset: 0,
            terminal: TerminalState::new(),
            bark: BarkUiState::new(),
            metrics,
            bluetooth_offset: None,
            clipboard: ClipboardView::default(),
            pointer_x: w / 2,
            pointer_y: h / 2,
            prev_buttons: 0,
            drag_win: None,
            resize_win: None,
            textpad_sb_drag: false,
            dirty_rect: Rect::new(0, 0, w, h),
            needs_redraw: true,
        }
    }

    /// Reflect the session in the UI. The servers enforce device and power access.
    pub fn set_session(&mut self, home: String, username: String, is_root: bool) {
        if self.username != username || self.explorer.home != home {
            self.mail = None;
            self.mail_ui = mail::Ui::default();
            self.close_window(WindowKind::Mail);
        }
        self.explorer.home = home;
        self.username = username;
        self.can_manage_system = is_root;
        self.metrics.cpu_available = is_root;
        // Only a successful audio query enables playback for this session.
        self.set_audio(None);
        if !is_root {
            self.textpad.path = join_path(&self.explorer.home, "notes.txt");
        }
        self.mark_top_bar_dirty();
    }

    pub fn set_audio(&mut self, level: Option<(u32, bool)>) {
        let (vol, muted) = level.unwrap_or_default();
        let available = level.is_some();
        let m = &mut self.metrics;
        if (m.audio_available, m.audio_vol_pct, m.audio_muted) != (available, vol.min(100), muted) {
            m.audio_available = available;
            m.audio_vol_pct = vol.min(100);
            m.audio_muted = muted;
            self.mark_window_dirty(WindowKind::BarkPlayer);
            self.mark_top_bar_dirty();
        }
    }

    fn start_item_enabled(&self, kind: StartItemKind) -> bool {
        self.can_manage_system
            || !matches!(
                kind,
                StartItemKind::SwitchDisplay | StartItemKind::Reboot | StartItemKind::Poweroff
            )
    }

    #[inline]
    pub const fn bounds(&self) -> Rect {
        Rect::new(0, 0, self.width, self.height)
    }

    pub fn mark_dirty(&mut self, rect: Rect) {
        let clamped = rect.intersect(self.bounds());
        if !clamped.is_empty() {
            self.dirty_rect = self.dirty_rect.union(clamped);
            self.needs_redraw = true;
        }
    }

    pub fn mark_full_dirty(&mut self) {
        self.dirty_rect = self.bounds();
        self.needs_redraw = true;
    }

    pub fn mark_top_bar_dirty(&mut self) {
        self.mark_dirty(Rect::new(0, 0, self.width, TOP_BAR_H));
    }

    pub fn mark_window_dirty(&mut self, kind: WindowKind) {
        if let Some(r) = self
            .windows
            .iter()
            .find(|w| w.kind == kind)
            .map(|w| window_shadow_rect(w.rect))
        {
            self.mark_dirty(r);
        }
    }

    /// Rectangle for the top-right transient hotplug notification banner.
    pub fn hotplug_toast_rect(&self) -> Rect {
        let tw = 340.min(self.width - 24);
        Rect::new(self.width - tw - 12, TOP_BAR_H + 10, tw, 54)
    }

    /// Show a hotplug toast notification (auto-dismissed after 5 seconds) and mark its area dirty.
    pub fn push_hotplug_toast(&mut self, title: String, detail: String, attached: bool, now_ms: u64) {
        self.metrics.hotplug_toast = Some(HotplugToast {
            title,
            detail,
            attached,
            expires_ms: now_ms.saturating_add(5_000),
        });
        let r = window_shadow_rect(self.hotplug_toast_rect());
        self.mark_dirty(r);
        self.mark_top_bar_dirty();
        self.mark_window_dirty(WindowKind::Devices);
    }

    /// Dismiss expired hotplug toast notifications and mark their region dirty.
    pub fn expire_hotplug_toast(&mut self, now_ms: u64) {
        if let Some(ref t) = self.metrics.hotplug_toast {
            if now_ms >= t.expires_ms {
                self.metrics.hotplug_toast = None;
                let r = window_shadow_rect(self.hotplug_toast_rect());
                self.mark_dirty(r);
            }
        }
    }

    /// Refresh the top bar and visible windows that display live telemetry or the date.
    pub fn mark_telemetry_dirty(&mut self) {
        self.clamp_bluetooth();
        self.mark_top_bar_dirty();
        for kind in [WindowKind::SystemMonitor, WindowKind::Devices, WindowKind::Calendar] {
            if let Some(r) = self
                .windows
                .iter()
                .find(|w| w.kind == kind && w.open)
                .map(|w| window_shadow_rect(w.rect))
            {
                self.mark_dirty(r);
            }
        }
    }

    pub fn take_dirty(&mut self) -> Rect {
        let r = if !self.dirty_rect.is_empty() {
            self.dirty_rect.intersect(self.bounds())
        } else if self.needs_redraw {
            self.bounds()
        } else {
            Rect::default()
        };
        self.dirty_rect = Rect::default();
        self.needs_redraw = false;
        r
    }

    pub fn set_font_scale(&mut self, scale: u32) {
        let clamped = scale.clamp(1, 4);
        if self.font_scale != clamped {
            self.font_scale = clamped;
            self.terminal.status_msg = format!("Font scale: {clamped}x");
            self.textpad.status_msg = format!("Font scale: {clamped}x");
            self.textpad_clamp_scroll();
            self.mark_window_dirty(WindowKind::Terminal);
            self.mark_window_dirty(WindowKind::TextPad);
        }
    }

    pub fn set_theme(&mut self, theme: ThemeId) {
        if self.theme != theme {
            self.theme = theme;
            self.mark_full_dirty();
        }
    }

    pub fn next_theme(&mut self) -> ThemeId {
        self.theme = self.theme.next();
        self.mark_full_dirty();
        self.theme
    }

    /// Re-layout desktop windows for a new logical display resolution (e.g., hotplug or Ctrl scaling).
    pub fn resize(&mut self, width: i32, height: i32) {
        let w = width.max(640);
        let h = height.max(360);
        self.width = w;
        self.height = h;
        let pad = if w >= 1100 { 16 } else { 10 };
        let avail_h = (h - TOP_BAR_H - pad * 2).max(240);
        let exp_w = ((w * 54) / 100).clamp(340, 1020).min(w - pad * 2);
        let exp_h = avail_h.clamp(240, 740);
        let mon_x = pad + exp_w + pad;
        let mon_w = (w - mon_x - pad).clamp(260, 760);
        let mon_h = ((avail_h * 52) / 100).clamp(180, 420);
        let term_y = TOP_BAR_H + pad + mon_h + pad;
        let term_h = (h - term_y - pad).clamp(160, 340);
        let bark_w = 460.min(w - pad * 2);
        let bark_h = 360.min(avail_h);

        for win in &mut self.windows {
            win.rect = match win.kind {
                WindowKind::Calendar => calendar_rect(w, avail_h, pad),
                WindowKind::Picture | WindowKind::Browser | WindowKind::Mail => picture_rect(w, avail_h, pad),
                WindowKind::Snout => snout::window_rect(w, avail_h, pad),
                WindowKind::Devices => devices::window_rect(w, avail_h, pad),
                WindowKind::BarkPlayer => Rect::new(
                    (pad + 48).min((w - bark_w - pad).max(pad)),
                    TOP_BAR_H + pad + 28,
                    bark_w,
                    bark_h,
                ),
                WindowKind::TextPad => Rect::new(
                    (pad + 40).min((w - 300).max(pad)),
                    TOP_BAR_H + pad + 28,
                    600.min(w - pad * 2),
                    400.min(avail_h),
                ),
                WindowKind::Terminal => Rect::new(
                    mon_x.min((w - mon_w - pad).max(pad)),
                    term_y.min((h - term_h - pad).max(TOP_BAR_H + pad)),
                    mon_w,
                    term_h,
                ),
                WindowKind::SystemMonitor => Rect::new(
                    mon_x.min((w - mon_w - pad).max(pad)),
                    TOP_BAR_H + pad,
                    mon_w,
                    mon_h,
                ),
                WindowKind::FileExplorer => Rect::new(pad, TOP_BAR_H + pad, exp_w, exp_h),
            };
        }
        self.pointer_x = self.pointer_x.clamp(0, w - 1);
        self.pointer_y = self.pointer_y.clamp(0, h - 1);
        self.drag_win = None;
        self.resize_win = None;
        self.textpad_sb_drag = false;
        self.textpad_clamp_scroll();
        self.size_browser();
        self.resize_mail();
        self.mark_full_dirty();
    }

    pub fn textpad_visible_lines(&self) -> usize {
        let h = self
            .windows
            .iter()
            .find(|w| w.kind == WindowKind::TextPad)
            .map_or(360, |w| w.rect.h);
        let fs = self.font_scale.clamp(1, 4) as i32;
        let line_h = 16 * fs + 2;
        let usable = (h - TITLE_BAR_H - 30 - 24).max(line_h);
        (usable / line_h).max(1) as usize
    }

    pub fn textpad_max_scroll(&self) -> usize {
        self.textpad
            .line_count()
            .saturating_sub(self.textpad_visible_lines())
    }

    pub fn textpad_clamp_scroll(&mut self) {
        let max_s = self.textpad_max_scroll();
        if self.textpad.scroll_y > max_s {
            self.textpad.scroll_y = max_s;
        }
    }

    pub fn textpad_scroll_to_bottom(&mut self) {
        self.textpad.scroll_y = self.textpad_max_scroll();
    }

    fn terminal_visible_rows(&self) -> usize {
        let h = self
            .windows
            .iter()
            .find(|w| w.kind == WindowKind::Terminal)
            .map_or(240, |w| w.rect.h);
        let fs = self.font_scale.clamp(1, 4) as i32;
        let line_h = 16 * fs + 2;
        let bar_h = (16 * fs + 14).max(30);
        let usable = (h - TITLE_BAR_H - 30 - bar_h - 4).max(line_h);
        (usable / line_h).max(1) as usize
    }

    fn apply_textpad_scrollbar_drag(&mut self, py: i32) {
        let Some(rect) = self
            .windows
            .iter()
            .find(|w| w.kind == WindowKind::TextPad && w.open)
            .map(|w| w.rect)
        else {
            return;
        };
        let total = self.textpad.line_count();
        let vis = self.textpad_visible_lines();
        let max_s = total.saturating_sub(vis);
        if max_s == 0 {
            self.textpad.scroll_y = 0;
            return;
        }
        let (track, _, _, thumb) = textpad_scrollbar_geom(rect, total, vis, self.textpad.scroll_y);
        let inner_y = track.y + SCROLLBAR_BTN_H;
        let inner_h = (track.h - SCROLLBAR_BTN_H * 2).max(12);
        let travel = (inner_h - thumb.h).max(1);
        let rel = (py - inner_y - thumb.h / 2).clamp(0, travel);
        let next = (((rel as u64) * (max_s as u64) + (travel as u64) / 2) / (travel as u64)) as usize;
        let clamped = next.min(max_s);
        if self.textpad.scroll_y != clamped {
            self.textpad.scroll_y = clamped;
            self.mark_window_dirty(WindowKind::TextPad);
        }
    }

    pub fn is_resizing(&self, kind: WindowKind) -> bool {
        self.resize_win.is_some_and(|r| r.kind == kind)
    }

    pub fn focused_window(&self) -> Option<WindowKind> {
        self.windows.iter().rev().find(|w| w.open).map(|w| w.kind)
    }

    pub fn focus_or_open(&mut self, kind: WindowKind) {
        if kind == WindowKind::Browser {
            self.size_browser();
        }
        let prev_focus = self.focused_window();
        if let Some(pos) = self.windows.iter().position(|w| w.kind == kind) {
            let mut win = self.windows.remove(pos);
            win.open = true;
            let r = window_shadow_rect(win.rect);
            self.windows.push(win);
            self.mark_dirty(r);
            self.mark_top_bar_dirty();
            if let Some(pf) = prev_focus {
                if pf != kind {
                    self.mark_window_dirty(pf);
                }
            }
        }
        self.stop_hidden_preview();
    }

    pub fn close_window(&mut self, kind: WindowKind) {
        if kind == WindowKind::Mail && !self.close_mail() {
            self.mark_window_dirty(kind);
            return;
        }
        if kind == WindowKind::Devices {
            self.bluetooth_offset = None;
        }
        if kind == WindowKind::Snout {
            self.snout = snout::Snout::default();
        }
        if kind == WindowKind::Browser {
            self.browser = crate::browser::Browser::home();
        }
        if kind == WindowKind::Picture {
            self.picture = None;
        }
        let mut closed_r = Rect::default();
        if let Some(w) = self.windows.iter_mut().find(|w| w.kind == kind) {
            w.open = false;
            closed_r = window_shadow_rect(w.rect);
        }
        if !closed_r.is_empty() {
            self.mark_dirty(closed_r);
            self.mark_top_bar_dirty();
            if let Some(nf) = self.focused_window() {
                self.mark_window_dirty(nf);
            }
        }
    }

    // Fit the full menu, including its shadow, on 360p logical displays.
    fn start_item_height(&self) -> i32 {
        ((self.height - TOP_BAR_H - 4 - 12 - 5) / START_MENU_ITEMS.len() as i32)
            .clamp(17, START_ITEM_H)
    }

    pub fn start_menu_rect(&self) -> Rect {
        Rect::new(
            6,
            TOP_BAR_H + 4,
            START_MENU_W,
            (START_MENU_ITEMS.len() as i32) * self.start_item_height() + 12,
        )
    }

    /// Process one `wl_seat` hardware input event at monotonic time `now_ms`,
    /// returning any filesystem, process, or Wayland clipboard actions to perform.
    pub fn handle_input(&mut self, ev: InputEvent, now_ms: u64) -> Vec<DesktopAction> {
        let mut actions = Vec::new();
        match ev.kind {
            INPUT_MOUSE_MOVE => {
                self.pointer_x = (ev.dx as i32).clamp(0, self.width - 1);
                self.pointer_y = (ev.dy as i32).clamp(0, self.height - 1);
                let buttons = ev.flags;
                let left_down = (buttons & MOUSE_BTN_LEFT) != 0;
                let left_pressed = left_down && (self.prev_buttons & MOUSE_BTN_LEFT) == 0;
                let left_released = !left_down && (self.prev_buttons & MOUSE_BTN_LEFT) != 0;
                self.prev_buttons = buttons;

                if left_released {
                    if let Some(rd) = self.resize_win.take() {
                        self.mark_window_dirty(rd.kind);
                    }
                    self.drag_win = None;
                    self.textpad_sb_drag = false;
                }
                if self.textpad_sb_drag && left_down {
                    self.apply_textpad_scrollbar_drag(self.pointer_y);
                    return actions;
                }
                if let Some(rd) = self.resize_win {
                    if left_down {
                        let dx = self.pointer_x - rd.start_px;
                        let dy = self.pointer_y - rd.start_py;
                        let (min_w, min_h) = rd.kind.min_size();
                        let sr = rd.start_rect;
                        let mut nx = sr.x;
                        let mut ny = sr.y;
                        let mut nx2 = sr.x2();
                        let mut ny2 = sr.y2();
                        if (rd.edges & RESIZE_LEFT) != 0 {
                            let max_x = (sr.x2() - min_w).max(0);
                            nx = (sr.x + dx).clamp(0, max_x);
                        }
                        if (rd.edges & RESIZE_RIGHT) != 0 {
                            let min_x2 = (nx + min_w).min(self.width);
                            nx2 = (sr.x2() + dx).clamp(min_x2, self.width.max(min_x2));
                        }
                        if (rd.edges & RESIZE_TOP) != 0 {
                            let max_y = (sr.y2() - min_h).max(TOP_BAR_H);
                            ny = (sr.y + dy).clamp(TOP_BAR_H, max_y);
                        }
                        if (rd.edges & RESIZE_BOTTOM) != 0 {
                            let min_y2 = (ny + min_h).min(self.height);
                            ny2 = (sr.y2() + dy).clamp(min_y2, self.height.max(min_y2));
                        }
                        let new_rect = Rect::new(nx, ny, (nx2 - nx).max(min_w), (ny2 - ny).max(min_h));
                        let mut dirty_union = Rect::default();
                        if let Some(w) = self.windows.iter_mut().find(|w| w.kind == rd.kind) {
                            if w.rect != new_rect {
                                let old_r = window_shadow_rect(w.rect);
                                w.rect = new_rect;
                                dirty_union = old_r.union(window_shadow_rect(w.rect));
                            }
                        }
                        if !dirty_union.is_empty() {
                            match rd.kind {
                                WindowKind::Browser => self.size_browser(),
                                WindowKind::Mail => self.resize_mail(),
                                WindowKind::TextPad => self.textpad_clamp_scroll(),
                                WindowKind::FileExplorer => {
                                    let vis = self.explorer_visible_rows();
                                    let max_s = self.explorer.entries.len().saturating_sub(vis);
                                    self.explorer.scroll = self.explorer.scroll.min(max_s);
                                }
                                WindowKind::Terminal => {
                                    let vis = self.terminal_visible_rows();
                                    let max_s = self.terminal.output_lines.len().saturating_sub(vis);
                                    self.terminal.scroll_back = self.terminal.scroll_back.min(max_s);
                                }
                                _ => {}
                            }
                            self.mark_dirty(dirty_union);
                        }
                        return actions;
                    }
                }
                if let Some((kind, ox, oy)) = self.drag_win {
                    if left_down {
                        let mut dirty_union = Rect::default();
                        if let Some(w) = self.windows.iter_mut().find(|w| w.kind == kind) {
                            // Keep the camera indicator and Stop button on screen.
                            let (left, right, bottom) = if kind == WindowKind::Snout {
                                (0, self.width - w.rect.w, self.height - w.rect.h)
                            } else {
                                (-w.rect.w + 80, self.width - 80, self.height - 40)
                            };
                            let nx = (self.pointer_x - ox).clamp(left, right.max(left));
                            let ny = (self.pointer_y - oy).clamp(TOP_BAR_H, bottom.max(TOP_BAR_H));
                            if w.rect.x != nx || w.rect.y != ny {
                                let old_r = window_shadow_rect(w.rect);
                                w.rect.x = nx;
                                w.rect.y = ny;
                                dirty_union = old_r.union(window_shadow_rect(w.rect));
                            }
                        }
                        if !dirty_union.is_empty() {
                            self.mark_dirty(dirty_union);
                        }
                        return actions;
                    }
                }
                if self.start_menu_open {
                    let mr = self.start_menu_rect();
                    if mr.contains(self.pointer_x, self.pointer_y) {
                        let idx = ((self.pointer_y - mr.y - 6) / self.start_item_height())
                            .clamp(0, START_MENU_ITEMS.len() as i32 - 1)
                            as usize;
                        if self.start_hover != idx {
                            self.start_hover = idx;
                            self.mark_dirty(window_shadow_rect(mr));
                        }
                    }
                }
                if left_pressed {
                    self.handle_left_click(self.pointer_x, self.pointer_y, now_ms, &mut actions);
                }
            }
            INPUT_MOUSE_SCROLL => {
                // Scroll the topmost open window under pointer, falling back to focused window.
                let target_kind = self
                    .windows
                    .iter()
                    .rev()
                    .find(|w| w.open && w.rect.contains(self.pointer_x, self.pointer_y))
                    .map(|w| w.kind)
                    .or_else(|| self.focused_window());
                match target_kind {
                    Some(WindowKind::Mail) => self.mail_wheel(ev.dy),
                    Some(WindowKind::Devices) if ev.dy != 0 => {
                        self.devices_key(if ev.dy > 0 { KEY_UP } else { KEY_DOWN });
                    }
                    Some(WindowKind::Browser) => {
                        self.browser.scroll(-3 * ev.dy.signum() as isize);
                        self.mark_window_dirty(WindowKind::Browser);
                    }
                    Some(WindowKind::FileExplorer) => {
                        let vis = self.explorer_visible_rows();
                        let max_s = self.explorer.entries.len().saturating_sub(vis);
                        let next = if ev.dy > 0 {
                            self.explorer.scroll.saturating_sub(2)
                        } else if ev.dy < 0 {
                            (self.explorer.scroll + 2).min(max_s)
                        } else {
                            self.explorer.scroll
                        };
                        if next != self.explorer.scroll {
                            self.explorer.scroll = next;
                            self.mark_window_dirty(WindowKind::FileExplorer);
                        }
                    }
                    Some(WindowKind::TextPad) => {
                        let max_s = self.textpad_max_scroll();
                        let next = if ev.dy > 0 {
                            self.textpad.scroll_y.saturating_sub(3)
                        } else if ev.dy < 0 {
                            (self.textpad.scroll_y + 3).min(max_s)
                        } else {
                            self.textpad.scroll_y
                        };
                        if next != self.textpad.scroll_y {
                            self.textpad.scroll_y = next;
                            self.mark_window_dirty(WindowKind::TextPad);
                        }
                    }
                    Some(WindowKind::Terminal) => {
                        let vis = self.terminal_visible_rows();
                        let max_s = self.terminal.output_lines.len().saturating_sub(vis);
                        let next = if ev.dy > 0 {
                            (self.terminal.scroll_back + 3).min(max_s)
                        } else if ev.dy < 0 {
                            self.terminal.scroll_back.saturating_sub(3)
                        } else {
                            self.terminal.scroll_back
                        };
                        if next != self.terminal.scroll_back {
                            self.terminal.scroll_back = next;
                            self.mark_window_dirty(WindowKind::Terminal);
                        }
                    }
                    _ => {}
                }
            }
            INPUT_KEY if ev.is_pressed() && !ev.is_modifier() => {
                self.handle_key(ev, now_ms, &mut actions);
            }
            _ => {}
        }
        self.stop_hidden_preview();
        actions
    }

    fn mark_start_menu_dirty(&mut self) {
        let mr = window_shadow_rect(self.start_menu_rect());
        self.mark_dirty(mr);
        self.mark_top_bar_dirty();
    }

    fn handle_left_click(&mut self, x: i32, y: i32, now_ms: u64, actions: &mut Vec<DesktopAction>) {
        // 1. Top bar: Start button and taskbar window pills.
        if y < TOP_BAR_H {
            if x < START_BTN_W + 8 {
                self.start_menu_open = !self.start_menu_open;
                self.mark_start_menu_dirty();
                return;
            }
            if self.start_menu_open {
                self.start_menu_open = false;
                self.mark_start_menu_dirty();
            }
            if self.clock_pill().1.contains(x, y) {
                self.calendar_offset = 0;
                self.focus_or_open(WindowKind::Calendar);
                return;
            }
            for &(kind, _, px, pw) in TASKBAR_PILLS {
                if x >= px && x < px + pw {
                    self.focus_or_open(kind);
                    return;
                }
            }
            if (THEME_PILL_X..THEME_PILL_X + THEME_PILL_W).contains(&x) {
                let next = self.next_theme();
                self.explorer.status_msg = format!("Theme: {}", next.label());
                actions.push(DesktopAction::ThemeChanged(next));
                return;
            }
            if self.metrics.audio_available && (AUDIO_PILL_X..AUDIO_PILL_X + AUDIO_PILL_W).contains(&x) {
                let rel = x - AUDIO_PILL_X;
                if rel < 24 {
                    actions.push(DesktopAction::AudioVolumeDelta(-5));
                } else if rel >= AUDIO_PILL_W - 24 {
                    actions.push(DesktopAction::AudioVolumeDelta(5));
                } else {
                    actions.push(DesktopAction::AudioToggleMute);
                }
                return;
            }
            return;
        }

        // 2. Open Start Menu dropdown.
        if self.start_menu_open {
            let mr = self.start_menu_rect();
            if mr.contains(x, y) {
                let idx = ((y - mr.y - 6) / self.start_item_height())
                    .clamp(0, START_MENU_ITEMS.len() as i32 - 1) as usize;
                self.start_menu_open = false;
                self.mark_start_menu_dirty();
                self.activate_start_item(START_MENU_ITEMS[idx].kind, actions);
                return;
            }
            self.start_menu_open = false;
            self.mark_start_menu_dirty();
        }

        // 3. Topmost open window under pointer (with 3px outer border tolerance for resize).
        let hit_pos = self.windows.iter().rposition(|w| {
            w.open && (w.rect.contains(x, y) || hit_resize_edges(w.rect, x, y) != 0)
        });
        let Some(pos) = hit_pos else {
            return;
        };
        let prev_focus = self.focused_window();
        let kind = self.windows[pos].kind;
        let rect = self.windows[pos].rect;
        if pos + 1 < self.windows.len() {
            let win = self.windows.remove(pos);
            self.windows.push(win);
            self.mark_top_bar_dirty();
            if let Some(pf) = prev_focus {
                if pf != kind {
                    self.mark_window_dirty(pf);
                }
            }
        }
        self.mark_dirty(window_shadow_rect(rect));

        // Edge or corner resize takes priority over interior controls (excluding close `[X]`).
        let resize_edges = hit_resize_edges(rect, x, y);
        if resize_edges != 0 {
            self.resize_win = Some(ResizeDrag {
                kind,
                edges: resize_edges,
                start_px: x,
                start_py: y,
                start_rect: rect,
            });
            return;
        }

        // Titlebar close button `[X]` or drag start.
        if y < rect.y + TITLE_BAR_H {
            let close_rect = Rect::new(rect.x2() - 28, rect.y + 4, 22, 20);
            if close_rect.contains(x, y) {
                self.close_window(kind);
            } else {
                self.drag_win = Some((kind, x - rect.x, y - rect.y));
            }
            return;
        }

        match kind {
            WindowKind::FileExplorer => self.click_explorer(rect, x, y, now_ms, actions),
            WindowKind::TextPad => self.click_textpad(rect, x, y, actions),
            WindowKind::Terminal => self.click_terminal(rect, x, y, actions),
            WindowKind::Mail => self.mail_click(rect, x, y, actions),
            WindowKind::Browser => self.browser_click(rect, x, y),
            WindowKind::Snout => self.snout_click(rect, x, y, now_ms, actions),
            WindowKind::BarkPlayer => self.click_bark(rect, x, y, actions),
            WindowKind::Devices => self.devices_click(rect, x, y),
            WindowKind::Calendar => {
                let dy = y - rect.y - TITLE_BAR_H;
                if (6..34).contains(&dy) {
                    self.change_month(if x < rect.x + 42 { -1 } else if x >= rect.x2() - 42 { 1 } else { 0 });
                }
            }
            WindowKind::SystemMonitor | WindowKind::Picture => {}
        }
    }

    fn click_explorer(
        &mut self,
        rect: Rect,
        x: i32,
        y: i32,
        now_ms: u64,
        actions: &mut Vec<DesktopAction>,
    ) {
        let body_y = rect.y + TITLE_BAR_H;
        // Toolbar strip: Up, Home, Copy, Cut, Paste, NewDir, Del, Open.
        if y >= body_y && y < body_y + EXPLORER_TOOLBAR_H {
            let btns = [
                ("Up", 46),
                ("Home", 54),
                ("Copy", 54),
                ("Cut", 46),
                ("Paste", 60),
                ("Mkdir", 60),
                ("Del", 46),
                ("Open", 54),
            ];
            let mut bx = rect.x + 8;
            for (name, bw) in btns {
                if x >= bx && x < bx + bw {
                    match name {
                        "Up" => {
                            let p = parent_path(&self.explorer.cwd);
                            actions.push(DesktopAction::ListDir(p));
                        }
                        "Home" => actions.push(DesktopAction::ListDir(self.explorer.home.clone())),
                        "Copy" => self.explorer_copy(false, actions),
                        "Cut" => self.explorer_copy(true, actions),
                        "Paste" => self.explorer_paste(actions),
                        "Mkdir" => self.explorer_mkdir(actions),
                        "Del" => self.explorer_delete(actions),
                        "Open" => self.explorer_open_selected(actions),
                        _ => {}
                    }
                    return;
                }
                bx += bw + 6;
            }
            return;
        }

        let content_y = body_y + EXPLORER_TOOLBAR_H + 22; // below breadcrumb bar
        let content_y2 = rect.y2() - EXPLORER_STATUS_H;
        if y < content_y || y >= content_y2 {
            return;
        }

        // Left Places sidebar.
        if x < rect.x + EXPLORER_SIDEBAR_W {
            let idx = ((y - content_y) / 26) as usize;
            if let Some((_, path)) = self.explorer.places().nth(idx) {
                actions.push(DesktopAction::ListDir(String::from(path)));
            }
            return;
        }

        // Main file list rows.
        let row = ((y - content_y) / EXPLORER_ROW_H) as usize;
        let idx = self.explorer.scroll + row;
        if idx < self.explorer.entries.len() {
            let is_double = self.explorer.last_click_idx == Some(idx)
                && now_ms.saturating_sub(self.explorer.last_click_ms) <= 450;
            self.explorer.selected = idx;
            self.explorer.last_click_idx = Some(idx);
            self.explorer.last_click_ms = now_ms;
            if is_double {
                self.explorer_open_selected(actions);
            }
        }
    }

    fn click_textpad(&mut self, rect: Rect, x: i32, y: i32, actions: &mut Vec<DesktopAction>) {
        let tb_y = rect.y + TITLE_BAR_H;
        if y >= tb_y && y < tb_y + 28 {
            let btns = [("Copy", 56), ("Paste", 60), ("Save", 56), ("Clear", 60)];
            let mut bx = rect.x + 8;
            for (name, bw) in btns {
                if x >= bx && x < bx + bw {
                    match name {
                        "Copy" => {
                            let bytes = self.textpad.text.as_bytes().to_vec();
                            self.textpad.status_msg = format!("Copied {} B to clipboard", bytes.len());
                            actions.push(DesktopAction::ClipboardSet {
                                mime: CLIP_MIME_TEXT,
                                data: bytes,
                            });
                        }
                        "Paste" => self.textpad_paste(),
                        "Save" => {
                            actions.push(DesktopAction::SaveText);
                        }
                        "Clear" => {
                            self.textpad.text.clear();
                            self.textpad.scroll_y = 0;
                            self.textpad.dirty = true;
                            self.textpad.status_msg = String::from("Cleared");
                        }
                        _ => {}
                    }
                    return;
                }
                bx += bw + 6;
            }
            return;
        }

        // Interactive vertical scrollbar in Text Pad body.
        let total = self.textpad.line_count();
        let vis = self.textpad_visible_lines();
        let max_s = total.saturating_sub(vis);
        let (track, up_btn, down_btn, thumb) =
            textpad_scrollbar_geom(rect, total, vis, self.textpad.scroll_y);
        if track.contains(x, y) {
            if up_btn.contains(x, y) {
                self.textpad.scroll_y = self.textpad.scroll_y.saturating_sub(1);
            } else if down_btn.contains(x, y) {
                self.textpad.scroll_y = (self.textpad.scroll_y + 1).min(max_s);
            } else if thumb.contains(x, y) {
                self.textpad_sb_drag = true;
            } else if y < thumb.y {
                self.textpad.scroll_y = self.textpad.scroll_y.saturating_sub(vis.max(1));
            } else if y >= thumb.y2() {
                self.textpad.scroll_y = (self.textpad.scroll_y + vis.max(1)).min(max_s);
            }
            self.mark_window_dirty(WindowKind::TextPad);
        }
    }

    fn terminal_presets(&self, rect: Rect) -> impl Iterator<Item = (Rect, &'static str, &'static str)> {
        let root = self.can_manage_system;
        TERM_PRESETS.iter()
            .filter(move |&&(_, cmd)| root || cmd != "display status")
            .scan(rect.x + 8, move |x, &(label, cmd)| {
                let w = (label.len() as i32) * 8 + 14;
                if *x + w >= rect.x2() - 70 {
                    return None;
                }
                let button = Rect::new(*x, rect.y + TITLE_BAR_H + 3, w, 22);
                *x += w + 5;
                Some((button, label, cmd))
            })
    }

    fn click_terminal(&mut self, rect: Rect, x: i32, y: i32, actions: &mut Vec<DesktopAction>) {
        let tb_y = rect.y + TITLE_BAR_H;
        if y >= tb_y && y < tb_y + 28 {
            for (button, _, cmd) in self.terminal_presets(rect) {
                if button.contains(x, y) {
                    self.terminal.cmd_input = String::from(cmd);
                    actions.push(DesktopAction::RunCommand(String::from(cmd)));
                    return;
                }
            }
            // Copy output button at right side of preset bar.
            if x >= rect.x2() - 64 && x < rect.x2() - 8 {
                let joined = self.terminal.output_lines.join("\n");
                self.terminal.status_msg = format!("Copied {} B output", joined.len());
                actions.push(DesktopAction::ClipboardSet {
                    mime: CLIP_MIME_TEXT,
                    data: joined.into_bytes(),
                });
            }
            return;
        }
        // Run button on bottom command line.
        let bar_h = (16 * (self.font_scale as i32) + 14).max(30);
        let bar_y = rect.y2() - bar_h;
        if y >= bar_y && x >= rect.x2() - 60 {
            let cmd = self.terminal.cmd_input.trim();
            if !cmd.is_empty() {
                actions.push(DesktopAction::RunCommand(String::from(cmd)));
            }
        }
    }

    fn click_bark(&mut self, rect: Rect, x: i32, y: i32, actions: &mut Vec<DesktopAction>) {
        if !self.metrics.audio_available {
            return;
        }
        let body_y = rect.y + TITLE_BAR_H;
        // Seek progress bar (`body_y + 100..118`, `rect.x + 12..rect.x2() - 12`).
        let bar_x = rect.x + 12;
        let bar_w = (rect.w - 24).max(80);
        let bar_y = body_y + 100;
        if y >= bar_y - 2 && y <= bar_y + 18 && x >= bar_x && x < bar_x + bar_w {
            if self.bark.dur_ms > 0 {
                let target = (((x - bar_x) as u64) * (self.bark.dur_ms as u64)
                    / (bar_w as u64)) as u32;
                actions.push(DesktopAction::BarkSeekMs(target));
            }
            return;
        }
        // Transport + volume strip (`body_y + 124..152`).
        let ctrl_y = body_y + 124;
        if y >= ctrl_y && y < ctrl_y + 28 {
            let btns = [
                ("prev", 42),
                ("play", 64),
                ("stop", 46),
                ("next", 42),
                ("rpt", 44),
                ("v-", 28),
                ("mute", 54),
                ("v+", 28),
            ];
            let mut bx = rect.x + 12;
            for (id, bw) in btns {
                if x >= bx && x < bx + bw {
                    match id {
                        "prev" => actions.push(DesktopAction::BarkPrev),
                        "play" => actions.push(DesktopAction::BarkTogglePlay),
                        "stop" => actions.push(DesktopAction::BarkStop),
                        "next" => actions.push(DesktopAction::BarkNext),
                        "rpt" => {
                            self.bark.repeat = !self.bark.repeat;
                            self.mark_window_dirty(WindowKind::BarkPlayer);
                        }
                        "v-" => actions.push(DesktopAction::AudioVolumeDelta(-5)),
                        "mute" => actions.push(DesktopAction::AudioToggleMute),
                        "v+" => actions.push(DesktopAction::AudioVolumeDelta(5)),
                        _ => {}
                    }
                    return;
                }
                bx += bw + 6;
            }
            return;
        }
        // Track playlist rows (`body_y + 162..rect.y2() - 24`).
        let list_y = body_y + 162;
        let list_y2 = rect.y2() - 24;
        if y >= list_y && y < list_y2 {
            let row = ((y - list_y) / 24) as usize;
            if row < self.bark.tracks.len() {
                self.bark.selected = row;
                actions.push(DesktopAction::BarkPlayTrack(row));
                self.mark_window_dirty(WindowKind::BarkPlayer);
            }
        }
    }

    fn handle_key(&mut self, ev: InputEvent, now_ms: u64, actions: &mut Vec<DesktopAction>) {
        if ev.ctrl() && ev.ascii().eq_ignore_ascii_case(&b'q') {
            actions.push(DesktopAction::ExitToConsole);
            return;
        }
        if ev.ctrl() && !ev.alt() {
            match ev.ascii() {
                b'+' | b'=' => {
                    self.set_font_scale(self.font_scale.saturating_add(1));
                    return;
                }
                b'-' | b'_' => {
                    self.set_font_scale(self.font_scale.saturating_sub(1));
                    return;
                }
                b'0' => {
                    self.set_font_scale(1);
                    return;
                }
                _ => {}
            }
        }
        if ev.code == KEY_F1 || (ev.alt() && ev.ascii() == b' ') {
            self.start_menu_open = !self.start_menu_open;
            self.mark_start_menu_dirty();
            return;
        }
        let mail_focused = !self.start_menu_open && self.focused_window() == Some(WindowKind::Mail);
        if (!mail_focused && ev.code == KEY_F2) || (ev.alt() && ev.ascii() == b'\t') {
            self.cycle_window();
            return;
        }
        if !mail_focused && ev.code == KEY_F3 {
            let next = self.next_theme();
            self.explorer.status_msg = format!("Theme: {}", next.label());
            actions.push(DesktopAction::ThemeChanged(next));
            return;
        }
        if self.start_menu_open {
            match ev.code {
                KEY_ESC => {
                    self.start_menu_open = false;
                    self.mark_start_menu_dirty();
                }
                KEY_UP => {
                    self.start_hover = if self.start_hover == 0 {
                        START_MENU_ITEMS.len() - 1
                    } else {
                        self.start_hover - 1
                    };
                    self.mark_dirty(window_shadow_rect(self.start_menu_rect()));
                }
                KEY_DOWN => {
                    self.start_hover = (self.start_hover + 1) % START_MENU_ITEMS.len();
                    self.mark_dirty(window_shadow_rect(self.start_menu_rect()));
                }
                KEY_ENTER => {
                    self.start_menu_open = false;
                    self.mark_start_menu_dirty();
                    self.activate_start_item(START_MENU_ITEMS[self.start_hover].kind, actions);
                }
                _ => {}
            }
            return;
        }

        match self.focused_window() {
            Some(WindowKind::Mail) => self.mail_key(ev, actions),
            Some(WindowKind::Devices) => self.devices_key(ev.code),
            Some(WindowKind::Browser) => self.browser_key(ev),
            Some(WindowKind::Snout) => self.snout_key(ev, now_ms, actions),
            Some(WindowKind::Calendar) => match ev.code {
                KEY_LEFT | KEY_PGUP => self.change_month(-1),
                KEY_RIGHT | KEY_PGDN => self.change_month(1),
                KEY_HOME => self.change_month(0),
                KEY_ESC => self.close_window(WindowKind::Calendar),
                _ => {}
            },
            Some(WindowKind::Picture) if ev.code == KEY_ESC => self.close_window(WindowKind::Picture),
            Some(WindowKind::FileExplorer) => self.key_explorer(ev, actions),
            Some(WindowKind::TextPad) => self.key_textpad(ev, actions),
            Some(WindowKind::Terminal) => self.key_terminal(ev, actions),
            Some(WindowKind::BarkPlayer) => self.key_bark(ev, actions),
            _ => {}
        }
    }

    fn key_bark(&mut self, ev: InputEvent, actions: &mut Vec<DesktopAction>) {
        if !self.metrics.audio_available {
            return;
        }
        match ev.code {
            KEY_UP => {
                if self.bark.selected > 0 {
                    self.bark.selected -= 1;
                    self.mark_window_dirty(WindowKind::BarkPlayer);
                }
            }
            KEY_DOWN => {
                if self.bark.selected + 1 < self.bark.tracks.len() {
                    self.bark.selected += 1;
                    self.mark_window_dirty(WindowKind::BarkPlayer);
                }
            }
            KEY_ENTER => {
                if self.bark.selected < self.bark.tracks.len() {
                    actions.push(DesktopAction::BarkPlayTrack(self.bark.selected));
                }
            }
            KEY_LEFT => {
                let tgt = self.bark.pos_ms.saturating_sub(5_000);
                actions.push(DesktopAction::BarkSeekMs(tgt));
            }
            KEY_RIGHT => {
                let tgt = self.bark.pos_ms.saturating_add(5_000).min(self.bark.dur_ms);
                actions.push(DesktopAction::BarkSeekMs(tgt));
            }
            _ => match ev.ascii().to_ascii_lowercase() {
                b' ' => actions.push(DesktopAction::BarkTogglePlay),
                b'n' => actions.push(DesktopAction::BarkNext),
                b'p' => actions.push(DesktopAction::BarkPrev),
                b's' => actions.push(DesktopAction::BarkStop),
                b'r' => {
                    self.bark.repeat = !self.bark.repeat;
                    self.mark_window_dirty(WindowKind::BarkPlayer);
                }
                b'+' => actions.push(DesktopAction::AudioVolumeDelta(5)),
                b'-' => actions.push(DesktopAction::AudioVolumeDelta(-5)),
                b'm' => actions.push(DesktopAction::AudioToggleMute),
                _ => {}
            },
        }
    }

    fn key_explorer(&mut self, ev: InputEvent, actions: &mut Vec<DesktopAction>) {
        if ev.ctrl() {
            match ev.ascii().to_ascii_lowercase() {
                b'c' => {
                    self.explorer_copy(false, actions);
                    self.mark_window_dirty(WindowKind::FileExplorer);
                }
                b'x' => {
                    self.explorer_copy(true, actions);
                    self.mark_window_dirty(WindowKind::FileExplorer);
                }
                b'v' => {
                    self.explorer_paste(actions);
                    self.mark_window_dirty(WindowKind::FileExplorer);
                }
                b'n' => {
                    self.explorer_mkdir(actions);
                    self.mark_window_dirty(WindowKind::FileExplorer);
                }
                _ => {}
            }
            return;
        }
        let mut changed = false;
        match ev.code {
            KEY_UP => {
                if self.explorer.selected > 0 {
                    self.explorer.selected -= 1;
                    if self.explorer.selected < self.explorer.scroll {
                        self.explorer.scroll = self.explorer.selected;
                    }
                    changed = true;
                }
            }
            KEY_DOWN => {
                if self.explorer.selected + 1 < self.explorer.entries.len() {
                    self.explorer.selected += 1;
                    let vis = self.explorer_visible_rows();
                    if self.explorer.selected >= self.explorer.scroll + vis {
                        self.explorer.scroll = self.explorer.selected + 1 - vis;
                    }
                    changed = true;
                }
            }
            KEY_PGUP => {
                let next = self.explorer.selected.saturating_sub(10);
                if next != self.explorer.selected {
                    self.explorer.selected = next;
                    self.explorer.scroll = self.explorer.scroll.min(self.explorer.selected);
                    changed = true;
                }
            }
            KEY_PGDN => {
                let max_i = self.explorer.entries.len().saturating_sub(1);
                let next = (self.explorer.selected + 10).min(max_i);
                if next != self.explorer.selected {
                    self.explorer.selected = next;
                    let vis = self.explorer_visible_rows();
                    if self.explorer.selected >= self.explorer.scroll + vis {
                        self.explorer.scroll = self.explorer.selected + 1 - vis;
                    }
                    changed = true;
                }
            }
            KEY_ENTER => {
                self.explorer_open_selected(actions);
                changed = true;
            }
            KEY_BS => {
                let p = parent_path(&self.explorer.cwd);
                actions.push(DesktopAction::ListDir(p));
                changed = true;
            }
            KEY_DELETE => {
                self.explorer_delete(actions);
                changed = true;
            }
            _ => {}
        }
        if changed {
            self.mark_window_dirty(WindowKind::FileExplorer);
        }
    }

    fn key_textpad(&mut self, ev: InputEvent, actions: &mut Vec<DesktopAction>) {
        if ev.ctrl() {
            match ev.ascii().to_ascii_lowercase() {
                b'c' => {
                    let bytes = self.textpad.text.as_bytes().to_vec();
                    self.textpad.status_msg = format!("Copied {} B to clipboard", bytes.len());
                    actions.push(DesktopAction::ClipboardSet {
                        mime: CLIP_MIME_TEXT,
                        data: bytes,
                    });
                    self.mark_window_dirty(WindowKind::TextPad);
                }
                b'v' => {
                    self.textpad_paste();
                    self.mark_window_dirty(WindowKind::TextPad);
                }
                b's' => {
                    actions.push(DesktopAction::SaveText);
                    self.mark_window_dirty(WindowKind::TextPad);
                }
                _ => {}
            }
            return;
        }
        let mut changed = false;
        let vis = self.textpad_visible_lines();
        let max_s = self.textpad_max_scroll();
        match ev.code {
            KEY_UP => {
                if self.textpad.scroll_y > 0 {
                    self.textpad.scroll_y -= 1;
                    changed = true;
                }
            }
            KEY_DOWN => {
                if self.textpad.scroll_y < max_s {
                    self.textpad.scroll_y += 1;
                    changed = true;
                }
            }
            KEY_PGUP => {
                let next = self.textpad.scroll_y.saturating_sub(vis);
                if next != self.textpad.scroll_y {
                    self.textpad.scroll_y = next;
                    changed = true;
                }
            }
            KEY_PGDN => {
                let next = (self.textpad.scroll_y + vis).min(max_s);
                if next != self.textpad.scroll_y {
                    self.textpad.scroll_y = next;
                    changed = true;
                }
            }
            KEY_HOME => {
                if self.textpad.scroll_y != 0 {
                    self.textpad.scroll_y = 0;
                    changed = true;
                }
            }
            KEY_END => {
                if self.textpad.scroll_y != max_s {
                    self.textpad.scroll_y = max_s;
                    changed = true;
                }
            }
            KEY_BS => {
                if self.textpad.text.pop().is_some() {
                    self.textpad.dirty = true;
                    self.textpad_scroll_to_bottom();
                    changed = true;
                }
            }
            KEY_ENTER => {
                self.textpad.text.push('\n');
                self.textpad.dirty = true;
                self.textpad_scroll_to_bottom();
                changed = true;
            }
            _ => {
                let ch = ev.ascii();
                if (0x20..=0x7E).contains(&ch) && self.textpad.text.len() < TEXTPAD_MAX_BYTES {
                    self.textpad.text.push(ch as char);
                    self.textpad.dirty = true;
                    self.textpad_scroll_to_bottom();
                    changed = true;
                }
            }
        }
        if changed {
            self.mark_window_dirty(WindowKind::TextPad);
        }
    }

    fn key_terminal(&mut self, ev: InputEvent, actions: &mut Vec<DesktopAction>) {
        if ev.ctrl() && ev.ascii().eq_ignore_ascii_case(&b'c') {
            let joined = self.terminal.output_lines.join("\n");
            actions.push(DesktopAction::ClipboardSet {
                mime: CLIP_MIME_TEXT,
                data: joined.into_bytes(),
            });
            self.mark_window_dirty(WindowKind::Terminal);
            return;
        }
        let mut prompt_changed = false;
        match ev.code {
            KEY_BS => {
                if self.terminal.cmd_input.pop().is_some() {
                    prompt_changed = true;
                }
            }
            KEY_ENTER => {
                let cmd = self.terminal.cmd_input.trim();
                if !cmd.is_empty() {
                    actions.push(DesktopAction::RunCommand(String::from(cmd)));
                    self.mark_window_dirty(WindowKind::Terminal);
                }
            }
            _ => {
                let ch = ev.ascii();
                if (0x20..=0x7E).contains(&ch) && self.terminal.cmd_input.len() < 120 {
                    self.terminal.cmd_input.push(ch as char);
                    prompt_changed = true;
                }
            }
        }
        if prompt_changed {
            // Dirty only the bottom command prompt strip of the focused Terminal window.
            let bar_h = (16 * (self.font_scale as i32) + 14).max(30);
            if let Some(r) = self
                .windows
                .iter()
                .find(|w| w.kind == WindowKind::Terminal)
                .map(|w| Rect::new(w.rect.x, w.rect.y2() - bar_h, w.rect.w, bar_h))
            {
                self.mark_dirty(r);
            }
        }
    }

    fn cycle_window(&mut self) {
        let prev = self.focused_window();
        if let Some(pos) = self.windows.iter().position(|w| w.open) {
            let w = self.windows.remove(pos);
            let r = window_shadow_rect(w.rect);
            self.windows.push(w);
            self.mark_dirty(r);
            self.mark_top_bar_dirty();
            if let Some(pf) = prev {
                self.mark_window_dirty(pf);
            }
        }
    }

    fn explorer_visible_rows(&self) -> usize {
        let h = self
            .windows
            .iter()
            .find(|w| w.kind == WindowKind::FileExplorer)
            .map_or(300, |w| w.rect.h);
        let usable = (h - TITLE_BAR_H - EXPLORER_TOOLBAR_H - 22 - EXPLORER_STATUS_H).max(44);
        (usable / EXPLORER_ROW_H).max(1) as usize
    }

    fn explorer_copy(&mut self, is_cut: bool, actions: &mut Vec<DesktopAction>) {
        let Some(path) = self.explorer.selected_path() else {
            return;
        };
        let mime = if is_cut {
            CLIP_MIME_FILE_CUT
        } else {
            CLIP_MIME_FILE_COPY
        };
        self.explorer.status_msg = format!(
            "{}: {path}",
            if is_cut { "Cut" } else { "Copied" }
        );
        actions.push(DesktopAction::ClipboardSet {
            mime,
            data: path.into_bytes(),
        });
    }

    fn explorer_paste(&mut self, actions: &mut Vec<DesktopAction>) {
        let mime = self.clipboard.mime;
        if mime == CLIP_MIME_FILE_COPY || mime == CLIP_MIME_FILE_CUT {
            let src = String::from(self.clipboard.as_str());
            if !src.is_empty() {
                self.explorer.status_msg = format!("Pasting {src} -> {}", self.explorer.cwd);
                actions.push(DesktopAction::CopyFile {
                    src,
                    dst_dir: self.explorer.cwd.clone(),
                    is_cut: mime == CLIP_MIME_FILE_CUT,
                });
            }
        } else if mime == CLIP_MIME_TEXT && !self.clipboard.data.is_empty() {
            let dst = join_path(&self.explorer.cwd, "pasted.txt");
            actions.push(DesktopAction::PasteText {
                path: dst,
                data: self.clipboard.data.clone(),
            });
        } else {
            self.explorer.status_msg = String::from("Clipboard empty");
        }
    }

    fn explorer_mkdir(&mut self, actions: &mut Vec<DesktopAction>) {
        let name = format!("folder_{}", self.explorer.new_dir_seq);
        self.explorer.new_dir_seq += 1;
        let path = join_path(&self.explorer.cwd, &name);
        self.explorer.status_msg = format!("Create {path}");
        actions.push(DesktopAction::MakeDir(path));
    }

    fn explorer_delete(&mut self, actions: &mut Vec<DesktopAction>) {
        let Some(path) = self.explorer.selected_path() else {
            return;
        };
        self.explorer.status_msg = format!("Delete {path}");
        actions.push(DesktopAction::DeletePath(path));
    }

    fn explorer_open_selected(&mut self, actions: &mut Vec<DesktopAction>) {
        let Some(entry) = self.explorer.entries.get(self.explorer.selected).cloned() else {
            return;
        };
        let path = join_path(&self.explorer.cwd, &entry.name);
        if entry.is_dir {
            actions.push(DesktopAction::ListDir(path));
        } else if entry.name.rsplit_once('.').is_some_and(|(_, ext)| {
            ["png", "jpg", "jpeg"].iter().any(|s| ext.eq_ignore_ascii_case(s))
        }) {
            actions.push(DesktopAction::OpenPicture(path));
        } else if entry.name.to_ascii_lowercase().ends_with(".mp3") {
            self.focus_or_open(WindowKind::BarkPlayer);
            if self.metrics.audio_available {
                actions.push(DesktopAction::BarkPlayPath(path));
            }
        } else if entry.is_exec || self.explorer.cwd == "/bin" {
            self.focus_or_open(WindowKind::Terminal);
            self.terminal.cmd_input = path.clone();
            actions.push(DesktopAction::RunCommand(path));
        } else {
            self.focus_or_open(WindowKind::TextPad);
            actions.push(DesktopAction::OpenFile(path));
        }
    }

    fn textpad_paste(&mut self) {
        if self.clipboard.mime != CLIP_MIME_NONE && !self.clipboard.data.is_empty() {
            let s = self.clipboard.as_str();
            let slen = s.len();
            if self.textpad.text.len() + slen <= TEXTPAD_MAX_BYTES {
                self.textpad.text.push_str(s);
                self.textpad.dirty = true;
                self.textpad.status_msg = format!("Pasted {slen} B from clipboard");
                self.textpad_scroll_to_bottom();
            }
        } else {
            self.textpad.status_msg = String::from("Clipboard empty");
        }
    }

    fn activate_start_item(&mut self, kind: StartItemKind, actions: &mut Vec<DesktopAction>) {
        if !self.start_item_enabled(kind) {
            return;
        }
        match kind {
            StartItemKind::OpenFiles => self.focus_or_open(WindowKind::FileExplorer),
            StartItemKind::OpenTextPad => self.focus_or_open(WindowKind::TextPad),
            StartItemKind::OpenTerminal => self.focus_or_open(WindowKind::Terminal),
            StartItemKind::OpenSysMon => self.focus_or_open(WindowKind::SystemMonitor),
            StartItemKind::OpenBark => self.focus_or_open(WindowKind::BarkPlayer),
            StartItemKind::OpenDevices => self.focus_or_open(WindowKind::Devices),
            StartItemKind::OpenMail => {
                self.focus_or_open(WindowKind::Mail);
                if self.mail.is_none() {
                    actions.push(DesktopAction::OpenMail);
                }
            }
            StartItemKind::OpenBrowser => self.focus_or_open(WindowKind::Browser),
            StartItemKind::OpenSnout => self.focus_or_open(WindowKind::Snout),
            StartItemKind::OpenCalendar => self.focus_or_open(WindowKind::Calendar),
            StartItemKind::CycleTheme => {
                let next = self.next_theme();
                self.explorer.status_msg = format!("Theme: {}", next.label());
                actions.push(DesktopAction::ThemeChanged(next));
            }
            StartItemKind::SwitchDisplay => {
                actions.push(DesktopAction::SwitchDisplay);
            }
            StartItemKind::LaunchScreensaver => {
                actions.push(DesktopAction::LaunchConsoleApp(String::from("/bin/screensaver")));
            }
            StartItemKind::LaunchBtop => {
                actions.push(DesktopAction::LaunchConsoleApp(String::from("/bin/btop")));
            }
            StartItemKind::ExitToConsole => actions.push(DesktopAction::ExitToConsole),
            StartItemKind::Reboot => actions.push(DesktopAction::Reboot),
            StartItemKind::Poweroff => actions.push(DesktopAction::Poweroff),
        }
    }
}

pub fn join_path(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", dir.trim_end_matches('/'))
    }
}

pub fn parent_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return String::from("/");
    }
    match trimmed.rfind('/') {
        Some(0) | None => String::from("/"),
        Some(idx) => String::from(&trimmed[..idx]),
    }
}

pub fn format_size_short(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{}.{} K", bytes / 1024, (bytes % 1024) * 10 / 1024)
    } else {
        format!(
            "{}.{} M",
            bytes / (1024 * 1024),
            (bytes % (1024 * 1024)) * 10 / (1024 * 1024)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blit::Canvas;
    use corgos_abi::input::KEY_MOD_CTRL;

    #[test]
    fn clock_and_calendar_follow_zone_changes_across_midnight() {
        use corgos_abi::time::civil_to_unix_secs;
        use corgos_abi::tz::resolve_timezone;

        let now = civil_to_unix_secs(2026, 1, 1, 1, 15, 0).unwrap();
        for width in [1280, 1920] {
            let mut sh = DesktopShell::new(width, 720);
            sh.metrics.set_clock(now, 0, 0, "UTC");
            assert_eq!(sh.calendar_date(), Some((2026, 1, 1)));
            let tz = resolve_timezone("America/Los_Angeles", now).unwrap();
            sh.metrics.set_clock(now, 0, tz.offset_secs, tz.abbr);
            assert_eq!(sh.calendar_date(), Some((2025, 12, 31)));
            let (text, pill) = sh.clock_pill();
            let expected = if width >= 1500 { "2025-12-31 17:15:00 PST" } else { "17:15:00 PST" };
            assert_eq!(text, expected);
            assert_eq!(pill.x, width - 8 - (expected.len() as i32 * 8 + 14));
            sh.handle_left_click(pill.x, 14, 100, &mut Vec::new());
            assert_eq!(sh.focused_window(), Some(WindowKind::Calendar));
        }
    }

    #[test]
    fn username_badge_preserves_contrast_and_marks_privilege_on_every_theme() {
        use crate::blit::rgb;

        for &theme in ALL_THEMES {
            let pal = theme.palette();
            for (width, name, root, shown) in [
                (640, "corgi", false, "corgi"),
                (640, "administrator", true, "admin~"),
                (1280, "corgi", false, "corgi"),
                (1280, "root", true, "root"),
            ] {
                let mut sh = DesktopShell::new(width, 360);
                sh.set_theme(theme);
                sh.set_session(String::from("/"), String::from(name), root);
                let mut pixels = vec![0; (width * TOP_BAR_H) as usize];
                let mut canvas = Canvas::new(&mut pixels, width as usize, TOP_BAR_H as usize);
                render::render_desktop(&sh, &mut canvas);

                let text_w = shown.len() * 8;
                let x = if width == 640 {
                    60 - text_w / 2
                } else {
                    sh.clock_pill().1.x as usize - 6 - 7 - text_w
                };
                let bg = pixels[10 * width as usize + x - 2];
                for shift in [0, 8, 16] {
                    assert!((bg >> shift & 255) > (pal.bar_bg >> shift & 255));
                }
                let fg = if root {
                    rgb(0xC8, 0x20, 0x0F)
                } else if theme == ThemeId::Paper {
                    pal.text
                } else {
                    pal.bar_bg
                };
                let mut expected = vec![bg; text_w * 16];
                Canvas::new(&mut expected, text_w, 16).draw_text(0, 0, shown, fg);
                for (y, row) in expected.chunks_exact(text_w).enumerate() {
                    let start = (y + 9) * width as usize + x;
                    assert_eq!(&pixels[start..start + text_w], row, "{theme:?} {name} {width}");
                }
            }
        }
    }

    #[test]
    fn narrow_top_bar_keeps_volume_visible_and_clickable() {
        let mut reference = Vec::new();
        for width in [1280, 640, 699, 700, 800, 896] {
            let mut sh = DesktopShell::new(width, 360);
            sh.metrics.clock_time = String::from("12:34:56 CEST");
            sh.metrics.gpu_badge = String::from("GOP 1280x720");
            sh.metrics.battery_present = true;
            sh.clipboard.mime = CLIP_MIME_TEXT;
            sh.clipboard.data.push(b'x');

            let (text, clock) = sh.clock_pill();
            assert_eq!(text, if width < 700 { "12:34" } else { "12:34:56 CEST" });
            let end = AUDIO_PILL_X + AUDIO_PILL_W;
            assert!(clock.x >= end + 6);
            let mut pixels = vec![0; width as usize * 360];
            render::render_desktop(&sh, &mut Canvas::new(&mut pixels, width as usize, 360));
            let mut audio = Vec::new();
            for row in pixels.chunks_exact(width as usize).take(TOP_BAR_H as usize) {
                audio.extend_from_slice(&row[AUDIO_PILL_X as usize..end as usize]);
            }
            if reference.is_empty() {
                reference = audio;
            } else {
                assert!(audio == reference, "volume control obscured at width {width}");
            }

            let mut actions = Vec::new();
            sh.handle_left_click(end - 8, 14, 0, &mut actions);
            assert_eq!(actions, [DesktopAction::AudioVolumeDelta(5)]);
            sh.handle_left_click(clock.x, 14, 10, &mut actions);
            assert_eq!(sh.focused_window(), Some(WindowKind::Calendar));
        }
    }

    #[test]
    fn clock_recomputes_dst_and_handles_half_hour_offsets() {
        use corgos_abi::time::civil_to_unix_secs;
        use corgos_abi::tz::resolve_timezone;

        let mut sh = DesktopShell::new(1280, 720);
        let spring = civil_to_unix_secs(2026, 3, 8, 10, 0, 0).unwrap();
        for (now, name, time) in [
            (spring - 1, "America/Los_Angeles", "01:59:59 PST"),
            (spring, "America/Los_Angeles", "03:00:00 PDT"),
            (spring, "Asia/Kolkata", "15:30:00 IST"),
        ] {
            let tz = resolve_timezone(name, now).unwrap();
            sh.metrics.set_clock(now, 0, tz.offset_secs, tz.abbr);
            assert_eq!(sh.clock_pill().0, time);
            assert_eq!(sh.calendar_date(), Some((2026, 3, 8)));
        }
    }

    #[test]
    fn calendar_clock_keyboard_and_year_boundaries() {
        let mut sh = DesktopShell::new(1280, 720);
        sh.metrics.clock_date = String::from("2024-12-31");
        sh.handle_input(InputEvent::mouse_move(1250, 14, MOUSE_BTN_LEFT), 100);
        assert_eq!(sh.focused_window(), Some(WindowKind::Calendar));
        assert_eq!(sh.calendar_date(), Some((2024, 12, 31)));
        sh.handle_input(InputEvent::mouse_move(1250, 14, 0), 120);
        let rect = sh.windows.last().unwrap().rect;
        let x = (rect.x2() - 20) as i16;
        let y = (rect.y + TITLE_BAR_H + 18) as i16;
        sh.handle_input(InputEvent::mouse_move(x, y, MOUSE_BTN_LEFT), 140);
        assert_eq!(sh.calendar_date(), Some((2025, 1, 0)));
        sh.handle_input(InputEvent::mouse_move(x, y, 0), 160);
        sh.handle_input(InputEvent::key(KEY_LEFT, 0, 0, true), 180);
        assert_eq!(sh.calendar_date(), Some((2024, 12, 31)));
        sh.handle_input(InputEvent::key(KEY_RIGHT, 0, 0, true), 200);
        sh.handle_input(InputEvent::key(KEY_HOME, 0, 0, true), 220);
        assert_eq!(sh.calendar_date(), Some((2024, 12, 31)));
        sh.metrics.clock_date = String::from("0001-01-01");
        sh.change_month(-1);
        assert_eq!(sh.calendar_date(), Some((1, 1, 1)));
        sh.metrics.clock_date = String::from("9999-12-31");
        sh.change_month(1);
        assert_eq!(sh.calendar_date(), Some((9999, 12, 31)));
        sh.metrics.clock_date = String::from("UPTIME");
        sh.change_month(1);
        assert_eq!(sh.calendar_date(), None);
        sh.handle_input(InputEvent::key(KEY_ESC, 0, 0, true), 240);
        assert_ne!(sh.focused_window(), Some(WindowKind::Calendar));
    }

    #[test]
    fn ordinary_session_uses_home_and_skips_unavailable_controls() {
        let mut sh = DesktopShell::new(1280, 720);
        let home = String::from("/home/riley");
        sh.set_session(home.clone(), String::from("riley"), false);
        assert_eq!(sh.textpad.path, "/home/riley/notes.txt");
        assert!(!sh.metrics.cpu_available && !sh.metrics.audio_available);
        let mut actions = Vec::new();
        let r = Rect::new(0, 0, 600, 460);
        assert!(!sh.terminal_presets(r).any(|(_, _, cmd)| cmd == "display status"));
        sh.click_explorer(r, 70, TITLE_BAR_H + 8, 0, &mut actions);
        let row = sh.explorer.places().position(|(label, _)| label == "Home").unwrap();
        let y = TITLE_BAR_H + EXPLORER_TOOLBAR_H + 22 + row as i32 * 26 + 10;
        sh.click_explorer(r, 10, y, 0, &mut actions);
        assert_eq!(actions, [DesktopAction::ListDir(home.clone()), DesktopAction::ListDir(home)]);
        actions.clear();

        for item in [StartItemKind::Reboot, StartItemKind::Poweroff, StartItemKind::SwitchDisplay] {
            sh.activate_start_item(item, &mut actions);
        }
        sh.handle_left_click(AUDIO_PILL_X + 5, 10, 0, &mut actions);
        sh.focus_or_open(WindowKind::BarkPlayer);
        sh.click_bark(r, 80, TITLE_BAR_H + 130, &mut actions);
        sh.key_bark(InputEvent::key(32, b' ', 0, true), &mut actions);
        assert!(actions.is_empty());
        sh.activate_start_item(StartItemKind::ExitToConsole, &mut actions);
        assert_eq!(actions, [DesktopAction::ExitToConsole]);
    }

    #[test]
    fn ordinary_session_can_play_and_adjust_audio_without_system_controls() {
        let mut sh = DesktopShell::new(960, 540);
        sh.set_session("/home/riley".into(), "riley".into(), false);
        sh.focus_or_open(WindowKind::BarkPlayer);
        sh.set_audio(Some((15, false)));
        assert_eq!(sh.metrics.audio_vol_pct, 15);
        assert!(!sh.metrics.cpu_available);
        assert!(!sh.start_item_enabled(StartItemKind::SwitchDisplay));
        assert!(!sh.start_item_enabled(StartItemKind::Reboot));
        let key = |byte: u8| InputEvent::key(u16::from(byte), byte, 0, true);
        assert_eq!(sh.handle_input(key(b' '), 1), [DesktopAction::BarkTogglePlay]);
        assert_eq!(sh.handle_input(key(b'm'), 2), [DesktopAction::AudioToggleMute]);
        let click = InputEvent::mouse_move((AUDIO_PILL_X + 8) as i16, 12, MOUSE_BTN_LEFT);
        assert_eq!(sh.handle_input(click, 3), [DesktopAction::AudioVolumeDelta(-5)]);
        sh.set_audio(None);
        assert!(sh.handle_input(key(b' '), 4).is_empty());
        assert!(sh.handle_input(key(b'+'), 5).is_empty());
    }

    #[test]
    fn opening_a_file_keeps_the_previous_save_target_until_read_succeeds() {
        let mut sh = DesktopShell::new(1280, 720);
        sh.set_session(String::from("/home/corgi"), String::from("corgi"), false);
        sh.explorer.set_entries(
            String::from("/etc"),
            vec![FileEntry { name: String::from("shadow"), is_dir: false, is_exec: false, size: 0 }],
        );
        let mut actions = Vec::new();
        sh.explorer_open_selected(&mut actions);
        assert_eq!(actions, [DesktopAction::OpenFile(String::from("/etc/shadow"))]);
        assert_eq!(sh.textpad.path, "/home/corgi/notes.txt");
    }

    #[test]
    fn pawpost_launcher_opens_the_named_window() {
        let mut shell = DesktopShell::new(1280, 720);
        let item = START_MENU_ITEMS
            .iter()
            .find(|item| item.label == "PawPost")
            .unwrap();
        let mut actions = Vec::new();
        shell.activate_start_item(item.kind, &mut actions);
        assert_eq!(actions, vec![DesktopAction::OpenMail]);
        assert_eq!(shell.focused_window(), Some(WindowKind::Mail));
        let window = shell
            .windows
            .iter()
            .find(|w| w.kind == WindowKind::Mail)
            .unwrap();
        assert_eq!(window.title, item.label);
    }

    #[test]
    fn test_desktop_explorer_copy_paste_and_start_menu() {
        let mut sh = DesktopShell::new(1280, 720);
        sh.explorer.set_entries(
            String::from("/etc"),
            vec![
                FileEntry {
                    name: String::from("hosts"),
                    is_dir: false,
                    is_exec: false,
                    size: 128,
                },
                FileEntry {
                    name: String::from("bin"),
                    is_dir: true,
                    is_exec: false,
                    size: 0,
                },
            ],
        );
        // Sorted dirs first: index 0 = "bin", index 1 = "hosts".
        assert_eq!(sh.explorer.entries[0].name, "bin");
        assert_eq!(sh.explorer.entries[1].name, "hosts");

        // Down arrow selects "hosts", Ctrl+C copies path to Wayland clipboard.
        let _ = sh.handle_input(InputEvent::key(KEY_DOWN, 0, 0, true), 100);
        let acts = sh.handle_input(InputEvent::key(b'c' as u16, b'c', KEY_MOD_CTRL, true), 120);
        assert_eq!(
            acts,
            vec![DesktopAction::ClipboardSet {
                mime: CLIP_MIME_FILE_COPY,
                data: b"/etc/hosts".to_vec(),
            }]
        );

        // Simulate Wayland clipboard sync and paste into /tmp.
        sh.clipboard.mime = CLIP_MIME_FILE_COPY;
        sh.clipboard.data = b"/etc/hosts".to_vec();
        sh.explorer.cwd = String::from("/tmp");
        let paste_acts =
            sh.handle_input(InputEvent::key(b'v' as u16, b'v', KEY_MOD_CTRL, true), 150);
        assert_eq!(
            paste_acts,
            vec![DesktopAction::CopyFile {
                src: String::from("/etc/hosts"),
                dst_dir: String::from("/tmp"),
                is_cut: false,
            }]
        );

        // Click Start button opens launcher menu; pressing F1 toggles back.
        let _ = sh.handle_input(InputEvent::mouse_move(20, 14, MOUSE_BTN_LEFT), 200);
        assert!(sh.start_menu_open);
        let _ = sh.handle_input(InputEvent::key(KEY_F1, 0, 0, true), 250);
        assert!(!sh.start_menu_open);

        // Press F3 cycles theme Slate -> Amber; clicking topbar theme pill cycles Amber -> Nord.
        assert_eq!(sh.theme, ThemeId::Slate);
        let t1 = sh.handle_input(InputEvent::key(KEY_F3, 0, 0, true), 300);
        assert_eq!(t1, vec![DesktopAction::ThemeChanged(ThemeId::Amber)]);
        assert_eq!(sh.theme, ThemeId::Amber);
        let _ = sh.handle_input(InputEvent::mouse_move((THEME_PILL_X + 10) as i16, 14, 0), 310);
        let t2 = sh.handle_input(
            InputEvent::mouse_move((THEME_PILL_X + 10) as i16, 14, MOUSE_BTN_LEFT),
            320,
        );
        assert_eq!(t2, vec![DesktopAction::ThemeChanged(ThemeId::Nord)]);
        assert_eq!(sh.theme, ThemeId::Nord);

        // Dynamic resize preserves cwd, theme, and clamps pointer.
        sh.resize(1920, 1080);
        assert_eq!((sh.width, sh.height), (1920, 1080));
        assert_eq!(sh.theme, ThemeId::Nord);
        assert_eq!(sh.explorer.cwd, "/tmp");

        // Ctrl+= / Ctrl++ / Ctrl+- / Ctrl+0 adjust font_scale 1..=4.
        assert_eq!(sh.font_scale, 1);
        let _ = sh.handle_input(InputEvent::key(b'=' as u16, b'=', KEY_MOD_CTRL, true), 400);
        assert_eq!(sh.font_scale, 2);
        let _ = sh.handle_input(InputEvent::key(b'+' as u16, b'+', KEY_MOD_CTRL, true), 410);
        assert_eq!(sh.font_scale, 3);
        let _ = sh.handle_input(InputEvent::key(b'+' as u16, b'+', KEY_MOD_CTRL, true), 420);
        assert_eq!(sh.font_scale, 4);
        let _ = sh.handle_input(InputEvent::key(b'+' as u16, b'+', KEY_MOD_CTRL, true), 430);
        assert_eq!(sh.font_scale, 4);
        let _ = sh.handle_input(InputEvent::key(b'-' as u16, b'-', KEY_MOD_CTRL, true), 440);
        assert_eq!(sh.font_scale, 3);
        let _ = sh.handle_input(InputEvent::key(b'0' as u16, b'0', KEY_MOD_CTRL, true), 450);
        assert_eq!(sh.font_scale, 1);
    }

    #[test]
    fn test_dirty_rect_render_matches_full_render_bit_for_bit() {
        let w = 1280usize;
        let h = 720usize;
        let mut sh = DesktopShell::new(w as i32, h as i32);
        sh.focus_or_open(WindowKind::Terminal);
        let full_dirty = sh.take_dirty();
        assert!(!full_dirty.is_empty());

        let mut cache = render::DesktopWallpaperCache::new();
        let mut inc_buf = vec![0u32; w * h];
        {
            let mut c = Canvas::new(&mut inc_buf, w, h);
            render::render_desktop_dirty(&sh, &mut c, &mut cache, sh.bounds());
        }

        // Type into Terminal -> dirty rect must be strictly narrower than full screen.
        let _ = sh.handle_input(InputEvent::key(b'l' as u16, b'l', 0, true), 10);
        let _ = sh.handle_input(InputEvent::key(b's' as u16, b's', 0, true), 20);
        let prompt_dirty = sh.take_dirty();
        assert!(!prompt_dirty.is_empty());
        assert!(prompt_dirty.h <= 40, "expected narrow prompt bar dirty rect, got {prompt_dirty:?}");
        {
            let mut c = Canvas::new(&mut inc_buf, w, h);
            render::render_desktop_dirty(&sh, &mut c, &mut cache, prompt_dirty);
        }

        // 1 Hz telemetry update -> dirty only top bar + SysMon.
        sh.metrics.cpu_pct = 62;
        sh.metrics.clock_time = String::from("12:34:56");
        sh.mark_telemetry_dirty();
        let tel_dirty = sh.take_dirty();
        {
            let mut c = Canvas::new(&mut inc_buf, w, h);
            render::render_desktop_dirty(&sh, &mut c, &mut cache, tel_dirty);
        }

        // Full reference render must match incremental buffer pixel-for-pixel.
        let mut ref_buf = vec![0u32; w * h];
        {
            let mut c = Canvas::new(&mut ref_buf, w, h);
            render::render_desktop(&sh, &mut c);
        }
        assert_eq!(inc_buf, ref_buf, "dirty-rect rendering diverged from full render");
    }

    #[test]
    fn test_all_five_desktop_themes_render_distinctly() {
        use crate::png::encode_argb_png;
        let w = 1280usize;
        let h = 720usize;
        let mut top_pixels = Vec::new();
        for &thm in ALL_THEMES {
            let mut sh = DesktopShell::new(w as i32, h as i32);
            sh.set_theme(thm);
            sh.metrics.clock_time = String::from("23:15:00");
            sh.metrics.clock_date = String::from("2026-12-24");
            sh.metrics.cpu_pct = 24;
            sh.metrics.cpus_online = 4;
            sh.metrics.mem_used_mib = 512;
            sh.metrics.mem_total_mib = 8192;
            sh.metrics.net_up = true;
            sh.metrics.net_iface = String::from("wlan0");
            sh.metrics.net_ip = String::from("192.168.1.44");
            sh.metrics.gpu_badge = String::from("HDMI 1080p");
            sh.explorer.set_entries(
                String::from("/"),
                vec![
                    FileEntry { name: String::from("bin"), is_dir: true, is_exec: false, size: 0 },
                    FileEntry { name: String::from("etc"), is_dir: true, is_exec: false, size: 0 },
                    FileEntry { name: String::from("desktop"), is_dir: false, is_exec: true, size: 420_000 },
                    FileEntry { name: String::from("README.txt"), is_dir: false, is_exec: false, size: 1200 },
                ],
            );
            let mut buf = vec![0u32; w * h];
            {
                let mut canvas = Canvas::new(&mut buf, w, h);
                render::render_desktop(&sh, &mut canvas);
            }
            top_pixels.push((thm, buf[5 * w + 5], buf[(h / 2) * w + (w / 2)]));
            if let Ok(dir) = std::env::var("CORGOS_PREVIEW_DIR") {
                let png = encode_argb_png(&buf, w as u32, h as u32);
                std::fs::write(format!("{dir}/theme_{}.png", thm.slug()), &png).unwrap();
            }
        }
        // Verify every theme produces a distinct palette.
        for i in 0..top_pixels.len() {
            for j in (i + 1)..top_pixels.len() {
                assert_ne!(
                    top_pixels[i].1, top_pixels[j].1,
                    "themes {:?} and {:?} share identical bar color",
                    top_pixels[i].0, top_pixels[j].0
                );
            }
        }
    }

    #[test]
    fn test_desktop_render_1920x1080_and_1280x720() {
        use crate::blit::{blit_logical_to_phys, draw_cursor_sw, DisplayGeometry, PixelOrder, Rotation};

        let sample_entries = vec![
            FileEntry { name: String::from("bin"), is_dir: true, is_exec: false, size: 0 },
            FileEntry { name: String::from("etc"), is_dir: true, is_exec: false, size: 0 },
            FileEntry { name: String::from("proc"), is_dir: true, is_exec: false, size: 0 },
            FileEntry { name: String::from("tmp"), is_dir: true, is_exec: false, size: 0 },
            FileEntry { name: String::from("desktop"), is_dir: false, is_exec: true, size: 421_888 },
            FileEntry { name: String::from("btop"), is_dir: false, is_exec: true, size: 289_408 },
            FileEntry { name: String::from("screensaver"), is_dir: false, is_exec: true, size: 196_608 },
            FileEntry { name: String::from("wifi.conf"), is_dir: false, is_exec: false, size: 94 },
            FileEntry { name: String::from("hosts"), is_dir: false, is_exec: false, size: 256 },
        ];

        for (tag, w, h, gpu, iface, ip, rot) in [
            ("xps9370_1080p", 1920usize, 1080usize, "UHD620 2x", "wlan0", "192.168.1.32", Rotation::Deg0),
            ("gpd_720p_cw90", 1280usize, 720usize, "UHD600 CW90", "wlan0", "192.168.1.44", Rotation::Cw90),
        ] {
            let mut sh = DesktopShell::new(w as i32, h as i32);
            sh.explorer.set_entries(String::from("/"), sample_entries.clone());
            sh.explorer.selected = 4;
            sh.explorer.status_msg = String::from("Copied: /etc/hosts");
            sh.clipboard.mime = CLIP_MIME_FILE_COPY;
            sh.clipboard.data = b"/etc/hosts".to_vec();
            sh.start_menu_open = tag == "xps9370_1080p";
            sh.metrics.clock_time = String::from("22:45:10");
            sh.metrics.clock_date = String::from("2026-12-24");
            sh.metrics.cpu_pct = 27;
            sh.metrics.cpus_online = if w == 1920 { 8 } else { 4 };
            sh.metrics.mem_used_mib = 412;
            sh.metrics.mem_total_mib = if w == 1920 { 16384 } else { 8192 };
            sh.metrics.io_read_kib_s = 640;
            sh.metrics.io_write_kib_s = 128;
            sh.metrics.blk_label = String::from(if w == 1920 { "nvme0n1" } else { "sda4" });
            sh.metrics.net_up = true;
            sh.metrics.net_iface = String::from(iface);
            sh.metrics.net_ip = String::from(ip);
            sh.metrics.net_rx_kib_s = 820;
            sh.metrics.net_tx_kib_s = 140;
            sh.metrics.gpu_badge = String::from(gpu);
            for sample in [12u8, 18, 25, 42, 35, 29, 22, 31, 48, 37, 27] {
                sh.metrics.push_history(sample, sample / 2 + 10, sample);
            }
            sh.terminal.set_output(
                "cat /proc/gfx",
                if w == 1920 {
                    "driver: intel_gen9\ndevice: Intel UHD 620 (KBL-R) (8086:5917)\npipe: A  phys: 3840x2160  logical: 1920x1080 scale=2"
                } else {
                    "driver: intel_gen9\ndevice: Intel UHD 600 (GLK) (8086:3185)\npipe: A  phys: 720x1280  logical: 1280x720 rot=CW90"
                },
            );

            let mut buf = vec![0u32; w * h];
            {
                let mut canvas = Canvas::new(&mut buf, w, h);
                render::render_desktop(&sh, &mut canvas);
                draw_cursor_sw(&mut canvas, w as i32 / 2 - 40, h as i32 / 2 - 20);
            }
            assert_ne!(buf[10], 0);
            assert_ne!(buf[(h / 2) * w + (w / 2)], 0);

            // Also verify GPD MicroPC CW90 physical 720x1280 blit roundtrip.
            if rot == Rotation::Cw90 {
                let geom = DisplayGeometry::new(720, 1280, 720, Rotation::Cw90, PixelOrder::Bgrx);
                let mut phys = vec![0u32; 720 * 1280];
                blit_logical_to_phys(&buf, &mut phys, &geom, geom.logical_bounds());
                assert_eq!(phys[719], buf[0] & 0x00FF_FFFF);
                assert_eq!(phys[1279 * 720], buf[719 * 1280 + 1279] & 0x00FF_FFFF);
            }

            if let Ok(dir) = std::env::var("CORGOS_PREVIEW_DIR") {
                let ppm_path = format!("{dir}/{tag}.ppm");
                let mut ppm = Vec::with_capacity(32 + w * h * 3);
                ppm.extend_from_slice(format!("P6\n{w} {h}\n255\n").as_bytes());
                for &px in &buf {
                    ppm.push(((px >> 16) & 0xFF) as u8);
                    ppm.push(((px >> 8) & 0xFF) as u8);
                    ppm.push((px & 0xFF) as u8);
                }
                std::fs::write(&ppm_path, &ppm).expect("write preview ppm");
            }
        }
    }

    #[test]
    fn test_desktop_audio_pill_and_bark_player_dirty_render() {
        let mut sh = DesktopShell::new(1280, 720);
        sh.bark.tracks.push(BarkTrackInfo {
            path: String::from("/usr/share/music/01_corgi_meadow.mp3"),
            title: String::from("Corgi Meadow"),
            artist: String::from("CorgOS Audio"),
            duration_ms: 24_000,
            sample_rate: 44_100,
            bitrate_kbps: 56,
        });

        // 1. Top-bar audio control pill clicks: `-`, mute, `+`.
        let a_down = sh.handle_input(
            InputEvent::mouse_move((AUDIO_PILL_X + 8) as i16, 12, MOUSE_BTN_LEFT),
            10,
        );
        assert_eq!(a_down, vec![DesktopAction::AudioVolumeDelta(-5)]);
        let _ = sh.handle_input(InputEvent::mouse_move((AUDIO_PILL_X + 8) as i16, 12, 0), 20);
        let a_mute = sh.handle_input(
            InputEvent::mouse_move((AUDIO_PILL_X + 50) as i16, 12, MOUSE_BTN_LEFT),
            30,
        );
        assert_eq!(a_mute, vec![DesktopAction::AudioToggleMute]);
        let _ = sh.handle_input(InputEvent::mouse_move((AUDIO_PILL_X + 50) as i16, 12, 0), 40);
        let a_up = sh.handle_input(
            InputEvent::mouse_move((AUDIO_PILL_X + AUDIO_PILL_W - 8) as i16, 12, MOUSE_BTN_LEFT),
            50,
        );
        assert_eq!(a_up, vec![DesktopAction::AudioVolumeDelta(5)]);
        let _ = sh.handle_input(InputEvent::mouse_move(0, 0, 0), 60);

        // 2. Open Bark window via taskbar pill, toggle play via Space, and verify dirty-rect parity.
        sh.focus_or_open(WindowKind::BarkPlayer);
        assert_eq!(sh.focused_window(), Some(WindowKind::BarkPlayer));
        let k_acts = sh.handle_input(InputEvent::key(b' ' as u16, b' ', 0, true), 70);
        assert_eq!(k_acts, vec![DesktopAction::BarkTogglePlay]);

        sh.bark.current_idx = Some(0);
        sh.bark.playing = true;
        sh.bark.pos_ms = 6_000;
        sh.bark.dur_ms = 24_000;
        sh.bark.bars = [20, 45, 70, 90, 65, 50, 35, 15];

        let mut wp = render::DesktopWallpaperCache::new();
        let mut full_buf = vec![0u32; 1280 * 720];
        let mut dirty_buf = vec![0u32; 1280 * 720];
        {
            let mut c = Canvas::new(&mut dirty_buf, 1280, 720);
            render::render_desktop_dirty(&sh, &mut c, &mut wp, sh.bounds());
        }
        sh.bark.pos_ms = 12_000;
        sh.bark.bars = [60, 80, 30, 50, 75, 40, 20, 85];
        sh.metrics.audio_muted = true;
        sh.mark_window_dirty(WindowKind::BarkPlayer);
        sh.mark_top_bar_dirty();
        let dirty = sh.take_dirty();
        {
            let mut c = Canvas::new(&mut dirty_buf, 1280, 720);
            render::render_desktop_dirty(&sh, &mut c, &mut wp, dirty);
        }
        {
            let mut c = Canvas::new(&mut full_buf, 1280, 720);
            render::render_desktop(&sh, &mut c);
        }
        assert_eq!(dirty_buf, full_buf, "BarkPlayer + audio pill dirty render mismatch");
    }

    #[test]
    fn test_textpad_scrolling_wheel_keys_scrollbar_and_dirty_render() {
        let mut sh = DesktopShell::new(1280, 720);
        sh.focus_or_open(WindowKind::TextPad);
        let mut body = String::new();
        for i in 1..=80 {
            body.push_str(&format!("Line {i:02}: CorgOS Wayland TextPad scrolling check\n"));
        }
        sh.textpad.set_text(String::from("/tmp/long.txt"), body);
        assert_eq!(sh.textpad.scroll_y, 0);
        let vis = sh.textpad_visible_lines();
        assert!(vis > 5 && vis < 40);
        let max_s = sh.textpad_max_scroll();
        assert!(max_s > 40);

        let tp_rect = sh
            .windows
            .iter()
            .find(|w| w.kind == WindowKind::TextPad)
            .unwrap()
            .rect;

        // 1. Mouse wheel scrolling down & up while pointer hovers Text Pad.
        let _ = sh.handle_input(
            InputEvent::mouse_move((tp_rect.x + 80) as i16, (tp_rect.y + 100) as i16, 0),
            10,
        );
        let _ = sh.handle_input(InputEvent::mouse_scroll(-1, 0), 20);
        assert_eq!(sh.textpad.scroll_y, 3);
        let _ = sh.handle_input(InputEvent::mouse_scroll(-1, 0), 30);
        assert_eq!(sh.textpad.scroll_y, 6);
        let _ = sh.handle_input(InputEvent::mouse_scroll(1, 0), 40);
        assert_eq!(sh.textpad.scroll_y, 3);

        // 2. Keyboard PgDn / End / Home / Up / Down scrolling + typing auto-scroll.
        let _ = sh.handle_input(InputEvent::key(KEY_PGDN, 0, 0, true), 50);
        assert_eq!(sh.textpad.scroll_y, 3 + vis);
        let _ = sh.handle_input(InputEvent::key(KEY_HOME, 0, 0, true), 60);
        assert_eq!(sh.textpad.scroll_y, 0);
        let _ = sh.handle_input(InputEvent::key(KEY_END, 0, 0, true), 70);
        assert_eq!(sh.textpad.scroll_y, max_s);
        let _ = sh.handle_input(InputEvent::key(KEY_HOME, 0, 0, true), 80);
        assert_eq!(sh.textpad.scroll_y, 0);
        let _ = sh.handle_input(InputEvent::key(b'!' as u16, b'!', 0, true), 90);
        assert_eq!(sh.textpad.scroll_y, sh.textpad_max_scroll());

        // 3. Scrollbar up button click and thumb drag.
        let (_, up_btn, _, thumb) =
            textpad_scrollbar_geom(tp_rect, sh.textpad.line_count(), vis, sh.textpad.scroll_y);
        let before = sh.textpad.scroll_y;
        let _ = sh.handle_input(
            InputEvent::mouse_move((up_btn.x + 4) as i16, (up_btn.y + 4) as i16, MOUSE_BTN_LEFT),
            100,
        );
        let _ = sh.handle_input(
            InputEvent::mouse_move((up_btn.x + 4) as i16, (up_btn.y + 4) as i16, 0),
            110,
        );
        assert_eq!(sh.textpad.scroll_y, before - 1);

        // Drag scrollbar thumb to top.
        let _ = sh.handle_input(
            InputEvent::mouse_move((thumb.x + 2) as i16, (thumb.y + 4) as i16, MOUSE_BTN_LEFT),
            120,
        );
        let _ = sh.handle_input(
            InputEvent::mouse_move((thumb.x + 2) as i16, (up_btn.y2() + 2) as i16, MOUSE_BTN_LEFT),
            130,
        );
        let _ = sh.handle_input(
            InputEvent::mouse_move((thumb.x + 2) as i16, (up_btn.y2() + 2) as i16, 0),
            140,
        );
        assert!(sh.textpad.scroll_y < 5);

        // Verify dirty-rect render matches full render pixel-for-pixel after scroll.
        let mut wp = render::DesktopWallpaperCache::new();
        let mut dirty_buf = vec![0u32; 1280 * 720];
        let mut full_buf = vec![0u32; 1280 * 720];
        {
            let mut c = Canvas::new(&mut dirty_buf, 1280, 720);
            render::render_desktop_dirty(&sh, &mut c, &mut wp, sh.bounds());
        }
        let _ = sh.take_dirty();
        let _ = sh.handle_input(InputEvent::key(KEY_PGDN, 0, 0, true), 150);
        let dirty = sh.take_dirty();
        {
            let mut c = Canvas::new(&mut dirty_buf, 1280, 720);
            render::render_desktop_dirty(&sh, &mut c, &mut wp, dirty);
        }
        {
            let mut c = Canvas::new(&mut full_buf, 1280, 720);
            render::render_desktop(&sh, &mut c);
        }
        assert_eq!(dirty_buf, full_buf, "TextPad scroll dirty render diverged from full render");
    }

    #[test]
    fn test_desktop_window_resizing_corners_edges_min_bounds_and_reflow() {
        let mut sh = DesktopShell::new(1280, 720);
        sh.focus_or_open(WindowKind::TextPad);
        let mut body = String::new();
        for i in 1..=60 {
            body.push_str(&format!("Row {i}\n"));
        }
        sh.textpad.set_text(String::from("/tmp/r.txt"), body);
        sh.textpad_scroll_to_bottom();

        let orig = sh
            .windows
            .iter()
            .find(|w| w.kind == WindowKind::TextPad)
            .unwrap()
            .rect;

        let mut wp = render::DesktopWallpaperCache::new();
        let mut dirty_buf = vec![0u32; 1280 * 720];
        {
            let mut c = Canvas::new(&mut dirty_buf, 1280, 720);
            render::render_desktop_dirty(&sh, &mut c, &mut wp, sh.bounds());
        }
        let _ = sh.take_dirty();

        // 1. Grab bottom-right corner grip and grow window by (+140, +80).
        let gx = orig.x2() - 4;
        let gy = orig.y2() - 4;
        let _ = sh.handle_input(InputEvent::mouse_move(gx as i16, gy as i16, MOUSE_BTN_LEFT), 10);
        assert!(sh.is_resizing(WindowKind::TextPad));
        let _ = sh.handle_input(
            InputEvent::mouse_move((gx + 140) as i16, (gy + 80) as i16, MOUSE_BTN_LEFT),
            20,
        );
        let dirty = sh.take_dirty();
        {
            let mut c = Canvas::new(&mut dirty_buf, 1280, 720);
            render::render_desktop_dirty(&sh, &mut c, &mut wp, dirty);
        }
        let _ = sh.handle_input(
            InputEvent::mouse_move((gx + 140) as i16, (gy + 80) as i16, 0),
            30,
        );
        assert!(!sh.is_resizing(WindowKind::TextPad));

        let grown = sh
            .windows
            .iter()
            .find(|w| w.kind == WindowKind::TextPad)
            .unwrap()
            .rect;
        assert_eq!(grown.x, orig.x);
        assert_eq!(grown.y, orig.y);
        assert_eq!(grown.w, (orig.w + 140).min(1280 - orig.x));
        assert_eq!(grown.h, (orig.h + 80).min(720 - orig.y));
        assert!(sh.textpad.scroll_y <= sh.textpad_max_scroll());

        // 2. Verify dirty-rect resize output matches full render pixel-for-pixel.
        let mut full_buf = vec![0u32; 1280 * 720];
        {
            let mut c = Canvas::new(&mut full_buf, 1280, 720);
            render::render_desktop(&sh, &mut c);
        }
        let finish_dirty = sh.take_dirty();
        if !finish_dirty.is_empty() {
            let mut c = Canvas::new(&mut dirty_buf, 1280, 720);
            render::render_desktop_dirty(&sh, &mut c, &mut wp, finish_dirty);
        }
        assert_eq!(dirty_buf, full_buf, "Window resize dirty render diverged from full render");

        // 3. Attempt to shrink past minimum size via bottom-right corner -> clamps to min_size.
        let gx2 = grown.x2() - 3;
        let gy2 = grown.y2() - 3;
        let _ = sh.handle_input(InputEvent::mouse_move(gx2 as i16, gy2 as i16, MOUSE_BTN_LEFT), 40);
        let _ = sh.handle_input(
            InputEvent::mouse_move((grown.x + 20) as i16, (grown.y + 20) as i16, MOUSE_BTN_LEFT),
            50,
        );
        let _ = sh.handle_input(
            InputEvent::mouse_move((grown.x + 20) as i16, (grown.y + 20) as i16, 0),
            60,
        );
        let shrunk = sh
            .windows
            .iter()
            .find(|w| w.kind == WindowKind::TextPad)
            .unwrap()
            .rect;
        assert_eq!((shrunk.w, shrunk.h), WindowKind::TextPad.min_size());

        // 4. Resize left edge outward and ensure top-bar/screen clamp holds.
        let lx = shrunk.x + 2;
        let ly = shrunk.y + 60;
        let _ = sh.handle_input(InputEvent::mouse_move(lx as i16, ly as i16, MOUSE_BTN_LEFT), 70);
        let _ = sh.handle_input(InputEvent::mouse_move(0, ly as i16, MOUSE_BTN_LEFT), 80);
        let _ = sh.handle_input(InputEvent::mouse_move(0, ly as i16, 0), 90);
        let left_resized = sh
            .windows
            .iter()
            .find(|w| w.kind == WindowKind::TextPad)
            .unwrap()
            .rect;
        assert!(left_resized.x >= 0);
        assert!(left_resized.w > shrunk.w);
    }

    #[test]
    fn test_desktop_scaling_devices_hotplug_toast_and_battery_visibility() {
        use crate::blit::{DisplayGeometry, PixelOrder, Rotation};

        // 1. Scale clamping across 4K, 1080p, and 720p displays.
        let g4k = DisplayGeometry::with_scale(3840, 2160, 3840, Rotation::Deg0, PixelOrder::Bgrx, Some(4));
        assert_eq!((g4k.scale, g4k.logical_w, g4k.logical_h), (4, 960, 540));
        let g1080 = DisplayGeometry::with_scale(1920, 1080, 1920, Rotation::Deg0, PixelOrder::Bgrx, Some(2));
        assert_eq!((g1080.scale, g1080.logical_w, g1080.logical_h), (2, 960, 540));
        let g720 = DisplayGeometry::with_scale(1280, 720, 1280, Rotation::Deg0, PixelOrder::Bgrx, Some(4));
        assert_eq!((g720.scale, g720.logical_w, g720.logical_h), (2, 640, 360));

        // 2. Render 960x540 (2x on 1080p) without battery, then enable battery + hotplug toast + Devices window.
        let mut sh = DesktopShell::new(960, 540);
        let mut wp = render::DesktopWallpaperCache::new();
        let mut buf_no_bat = vec![0u32; 960 * 540];
        {
            let mut c = Canvas::new(&mut buf_no_bat, 960, 540);
            render::render_desktop_dirty(&sh, &mut c, &mut wp, sh.bounds());
        }
        let _ = sh.take_dirty();

        sh.metrics.battery_present = true;
        sh.metrics.battery_pct = 84;
        sh.metrics.battery_charging = true;
        sh.metrics.battery_state = String::from("charging");
        sh.metrics.battery_detail = String::from("4200/5000 mAh 7.80V");
        sh.metrics.usb_devices.push(String::from("0781:5583 SanDisk Ultra"));
        sh.metrics.blk_devices.push(String::from("usb0  usb  32GiB"));
        sh.focus_or_open(WindowKind::Devices);
        sh.push_hotplug_toast(
            String::from("USB Device Attached"),
            String::from("0781:5583 SanDisk Ultra"),
            true,
            1000,
        );

        let mut dirty_buf = buf_no_bat.clone();
        let dirty = sh.take_dirty();
        {
            let mut c = Canvas::new(&mut dirty_buf, 960, 540);
            render::render_desktop_dirty(&sh, &mut c, &mut wp, dirty);
        }
        assert_ne!(dirty_buf, buf_no_bat, "battery + devices + toast must render visible changes");

        let mut full_buf = vec![0u32; 960 * 540];
        {
            let mut c = Canvas::new(&mut full_buf, 960, 540);
            render::render_desktop(&sh, &mut c);
        }
        assert_eq!(dirty_buf, full_buf, "toast + devices + battery dirty render must match full render");

        // 3. Toast auto-expires and dirty repaint restores background pixel-for-pixel.
        sh.expire_hotplug_toast(6500);
        assert!(sh.metrics.hotplug_toast.is_none());
        let exp_dirty = sh.take_dirty();
        {
            let mut c = Canvas::new(&mut dirty_buf, 960, 540);
            render::render_desktop_dirty(&sh, &mut c, &mut wp, exp_dirty);
        }
        {
            let mut c = Canvas::new(&mut full_buf, 960, 540);
            render::render_desktop(&sh, &mut c);
        }
        assert_eq!(dirty_buf, full_buf, "toast expiration dirty render must match full render");
    }
}
