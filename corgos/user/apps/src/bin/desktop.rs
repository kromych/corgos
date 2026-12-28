//! CorgOS Wayland Desktop Environment (`/bin/desktop`).
//!
//! Connects to `gfxd` over `CAP_GFX_ENDPOINT` using zero-copy `wl_shm` pixel buffers,
//! `wl_surface` atomic damage+commit, `wl_seat` notification-driven input delivery,
//! and `wl_data_device` global clipboard. Provides a top telemetry bar (Program Start
//! launcher, CPU load, Disk I/O, Network indicator, Wayland clipboard badge, GPU/rotation
//! readout, live local clock), File Explorer with real Copy/Cut/Paste, Text Pad,
//! Terminal / Program Runner, and System Monitor.

#![no_std]
#![no_main]

extern crate alloc;

#[path = "desktop/snout.rs"]
mod snout;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::{
    CapId, CapKind, CapRights, CAP_AUDIO_ENDPOINT, CAP_GFX_ENDPOINT, CAP_PERF_READER,
    CAP_SELF_ASPACE,
};
use corgos_abi::input::{
    InputEvent, INPUT_AUDIO_CHANGED, INPUT_DISPLAY_CHANGED, INPUT_KEY, KEY_ESC, KEY_F4,
    KEY_MOD_CTRL,
};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{
    PollFd, O_CREAT, O_EXCL, O_RDONLY, O_TRUNC, O_WRONLY, POLLERR, POLLHUP, POLLIN, SIGKILL, S_IFDIR,
    S_IFMT,
};
use corgos_audio::mp3::{parse_mp3_metadata, Mp3StreamDecoder};
use corgos_audio::protocol::{
    AudioInfo, AUDIO_MAX_IPC_BYTES, AUDIO_OP_ADJUST_VOLUME, AUDIO_OP_CLEAR_QUEUE,
    AUDIO_OP_GET_INFO, AUDIO_OP_GET_QUEUED, AUDIO_OP_TOGGLE_MUTE, AUDIO_OP_WRITE_PCM,
};

const WNOHANG: i32 = 1;
use corgos_abi::vm::VmPerms;
use corgos_elf_posix::btop::{parse_disks, parse_net_ifaces};
use corgos_gfx::blit::{Canvas, Rect, Rotation};
use corgos_gfx::desktop::render::{render_desktop_dirty, DesktopWallpaperCache};
use corgos_gfx::desktop::{
    join_path, BarkTrackInfo, DesktopAction, DesktopMetrics, DesktopShell, FileEntry, ThemeId,
    WindowKind,
};
use corgos_gfx::intel_gen9::lookup_intel_gpu;
use corgos_gfx::png::encode_argb_png;
use corgos_gfx::wayland::{
    WlDisplayInfo, CLIP_MIME_FILE_COPY, CLIP_MIME_TEXT, MAX_CLIPBOARD_BYTES,
    WL_CAPTURE_COMPOSITOR, WL_CAPTURE_VRAM_LOGICAL, WL_DISP_SET_SCALE, WL_DISP_TOGGLE,
    WL_HW_FLAG_EXTERNAL_ACTIVE,
    WL_HW_FLAG_EXT_DP, WL_HW_FLAG_EXT_HDMI, WL_HW_FLAG_INTEL_GEN9, WL_OP_CAPTURE_SCREENSHOT,
    WL_OP_COMMIT_SURFACE, WL_OP_CREATE_SURFACE, WL_OP_DESTROY_SURFACE, WL_OP_DISPLAY_CTRL,
    WL_OP_GET_CLIPBOARD, WL_OP_GET_DISPLAY_INFO, WL_OP_POLL_EVENT, WL_OP_REGISTER_WAKE,
    WL_OP_SET_CLIPBOARD, WL_SURFACE_FLAG_OPAQUE,
};
use libcorgo::{heap, sys};
use libposix::{self as posix, pprintln};

struct WlSurface {
    id: u32,
    shm_cap: CapId,
    va: u64,
    pages: u64,
    w: u32,
    h: u32,
}

struct WlClient {
    surface_id: core::cell::Cell<u32>,
    clip_shm_cap: CapId,
    clip_shm_va: u64,
    wake_notif: CapId,
}

impl WlClient {
    fn connect() -> Result<(Self, WlDisplayInfo), &'static str> {
        let info = Self::get_display_info().ok_or("display unavailable")?;

        let (clip_shm_cap, _) = sys::frame_alloc(1).map_err(|_| "clipboard shm alloc")?;
        let clip_shm_va = heap::reserve_va_range(4096);
        sys::vm_map(
            CAP_SELF_ASPACE,
            clip_shm_cap,
            clip_shm_va,
            VmPerms::READ | VmPerms::WRITE | VmPerms::SHARED,
            1,
        )
        .map_err(|_| "clipboard shm map")?;

        let wake_notif =
            sys::cap_create(CapKind::Notification, 0, 0, 0).map_err(|_| "wake notif")?;

        Ok((
            Self {
                surface_id: core::cell::Cell::new(0),
                clip_shm_cap,
                clip_shm_va,
                wake_notif,
            },
            info,
        ))
    }

    /// Register `wake_notif` with `gfxd` after display acquisition so stale console input
    /// never pre-latches a wakeup before the initial desktop frame is presented.
    fn register_wake(&self) {
        if self.surface_id.get() == 0 {
            return;
        }
        if let Ok(wake_sig) =
            sys::cap_derive(self.wake_notif, CapRights::SIGNAL | CapRights::GRANT, 0)
        {
            let mut wreq = IpcMsg {
                tag: WL_OP_REGISTER_WAKE,
                ..IpcMsg::default()
            };
            wreq.words[0] = self.surface_id.get() as u64;
            wreq.caps[0] = wake_sig;
            wreq.cap_count = 1;
            let _ = sys::ipc_call(CAP_GFX_ENDPOINT, &wreq);
            let _ = sys::cap_delete(wake_sig);
        }
    }

    fn get_display_info() -> Option<WlDisplayInfo> {
        let req = IpcMsg {
            tag: WL_OP_GET_DISPLAY_INFO,
            ..IpcMsg::default()
        };
        let rep = sys::ipc_call(CAP_GFX_ENDPOINT, &req).ok()?;
        WlDisplayInfo::from_reply([rep.words[0], rep.words[1], rep.words[2], rep.words[3]])
    }

    fn toggle_display(&self) {
        let mut req = IpcMsg {
            tag: WL_OP_DISPLAY_CTRL,
            ..IpcMsg::default()
        };
        req.words[0] = WL_DISP_TOGGLE;
        let _ = sys::ipc_call(CAP_GFX_ENDPOINT, &req);
    }

    fn set_scale(&self, scale: u32) -> Option<WlDisplayInfo> {
        let mut req = IpcMsg {
            tag: WL_OP_DISPLAY_CTRL,
            ..IpcMsg::default()
        };
        req.words[0] = WL_DISP_SET_SCALE;
        req.words[1] = scale as u64;
        let _ = sys::ipc_call(CAP_GFX_ENDPOINT, &req);
        Self::get_display_info()
    }

    fn create_surface(&self, w: u32, h: u32) -> Result<WlSurface, &'static str> {
        let bytes = (w as usize).saturating_mul(h as usize).saturating_mul(4);
        let pages = bytes.div_ceil(4096);
        let (shm_cap, _) = sys::frame_alloc(pages).map_err(|_| "wl_shm frame_alloc failed")?;
        let va = heap::reserve_va_range((pages * 4096) as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            shm_cap,
            va,
            VmPerms::READ | VmPerms::WRITE | VmPerms::SHARED,
            pages as u64,
        )
        .is_err()
        {
            heap::release_va_range(va, (pages * 4096) as u64);
            let _ = sys::cap_delete(shm_cap);
            return Err("wl_shm vm_map failed");
        }

        let mut req = IpcMsg {
            tag: WL_OP_CREATE_SURFACE,
            ..IpcMsg::default()
        };
        req.words[0] = (w as u64) | ((h as u64) << 32);
        req.words[1] = 0; // (x=0, y=0)
        req.words[2] = WL_SURFACE_FLAG_OPAQUE as u64;
        req.caps[0] = shm_cap;
        req.cap_count = 1;
        let rep = match sys::ipc_call(CAP_GFX_ENDPOINT, &req) {
            Ok(r) => r,
            Err(_) => {
                let _ = sys::vm_unmap(CAP_SELF_ASPACE, va, pages as u64);
                heap::release_va_range(va, (pages * 4096) as u64);
                let _ = sys::cap_delete(shm_cap);
                return Err("create_surface IPC failed");
            }
        };
        let rv = rep.words[0] as i64;
        if rv <= 0 {
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, va, pages as u64);
            heap::release_va_range(va, (pages * 4096) as u64);
            let _ = sys::cap_delete(shm_cap);
            return Err("gfxd rejected create_surface");
        }
        self.surface_id.set(rv as u32);
        Ok(WlSurface {
            id: rv as u32,
            shm_cap,
            va,
            pages: pages as u64,
            w,
            h,
        })
    }

    fn commit_surface(&self, surf: &WlSurface, damage: Rect) -> Result<u64, ()> {
        let mut req = IpcMsg {
            tag: WL_OP_COMMIT_SURFACE,
            ..IpcMsg::default()
        };
        req.words[0] = surf.id as u64;
        req.words[1] = ((damage.x as u32) as u64) | (((damage.y as u32) as u64) << 32);
        req.words[2] = ((damage.w as u32) as u64) | (((damage.h as u32) as u64) << 32);
        let rep = sys::ipc_call(CAP_GFX_ENDPOINT, &req).map_err(|_| ())?;
        // gfxd returns a negative errno for an invalid or revoked surface.
        if (rep.words[0] as i64) <= 0 {
            return Err(());
        }
        Ok(rep.words[0])
    }

    fn destroy_surface(&self, surf: WlSurface) {
        if self.surface_id.get() == surf.id {
            self.surface_id.set(0);
        }
        let mut req = IpcMsg {
            tag: WL_OP_DESTROY_SURFACE,
            ..IpcMsg::default()
        };
        req.words[0] = surf.id as u64;
        let _ = sys::ipc_call(CAP_GFX_ENDPOINT, &req);
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, surf.va, surf.pages);
        heap::release_va_range(surf.va, surf.pages * 4096);
        let _ = sys::cap_delete(surf.shm_cap);
    }

    fn poll_event(&self) -> Option<InputEvent> {
        if self.surface_id.get() == 0 {
            return None;
        }
        let mut req = IpcMsg {
            tag: WL_OP_POLL_EVENT,
            ..IpcMsg::default()
        };
        req.words[0] = self.surface_id.get() as u64;
        let Ok(rep) = sys::ipc_call(CAP_GFX_ENDPOINT, &req) else {
            self.surface_id.set(0);
            return None;
        };
        if (rep.words[0] as i64) < 0 {
            // Emergency release revoked the surface. Never poll the next owner's seat.
            self.surface_id.set(0);
            None
        } else if rep.words[0] == 0 {
            None
        } else {
            Some(InputEvent::from_u64s(rep.words[1], rep.words[2]))
        }
    }

    fn set_clipboard(&self, mime: u32, data: &[u8]) -> u32 {
        let n = data.len().min(MAX_CLIPBOARD_BYTES);
        if n > 0 {
            // SAFETY: `self.clip_shm_va` maps 4096 bytes RW exclusively owned by `self`.
            unsafe {
                core::ptr::copy_nonoverlapping(data.as_ptr(), self.clip_shm_va as *mut u8, n);
            }
        }
        let mut req = IpcMsg {
            tag: WL_OP_SET_CLIPBOARD,
            ..IpcMsg::default()
        };
        req.words[0] = mime as u64;
        req.words[1] = n as u64;
        req.caps[0] = self.clip_shm_cap;
        req.cap_count = 1;
        sys::ipc_call(CAP_GFX_ENDPOINT, &req).map_or(0, |r| r.words[0] as u32)
    }

    fn get_clipboard(&self) -> (u32, u32, Vec<u8>) {
        let mut req = IpcMsg {
            tag: WL_OP_GET_CLIPBOARD,
            ..IpcMsg::default()
        };
        req.caps[0] = self.clip_shm_cap;
        req.cap_count = 1;
        let Ok(rep) = sys::ipc_call(CAP_GFX_ENDPOINT, &req) else {
            return (0, 0, Vec::new());
        };
        let mime = rep.words[0] as u32;
        let seq = (rep.words[1] & 0xFFFF_FFFF) as u32;
        let len = ((rep.words[1] >> 32) as usize).min(MAX_CLIPBOARD_BYTES);
        let mut data = vec![0u8; len];
        if len > 0 {
            // SAFETY: `self.clip_shm_va` maps 4096 bytes RW; `gfxd` wrote `len <= 4096` bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(self.clip_shm_va as *const u8, data.as_mut_ptr(), len);
            }
        }
        (mime, seq, data)
    }

    fn capture_png(&self, source: u64, out_path: &str) -> Result<(u32, u32, usize), &'static str> {
        if posix::geteuid() != 0 {
            return Err("screen capture requires root");
        }
        const CHUNK_PIXELS: usize = 16384;
        const CHUNK_PAGES: usize = 16;
        let (shm_cap, _) = sys::frame_alloc(CHUNK_PAGES).map_err(|_| "frame_alloc")?;
        let shm_va = heap::reserve_va_range((CHUNK_PAGES * 4096) as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            shm_cap,
            shm_va,
            VmPerms::READ | VmPerms::WRITE | VmPerms::SHARED,
            CHUNK_PAGES as u64,
        )
        .is_err()
        {
            heap::release_va_range(shm_va, (CHUNK_PAGES * 4096) as u64);
            let _ = sys::cap_delete(shm_cap);
            return Err("vm_map");
        }
        let release = || {
            if sys::vm_unmap(CAP_SELF_ASPACE, shm_va, CHUNK_PAGES as u64).is_ok() {
                heap::release_va_range(shm_va, (CHUNK_PAGES * 4096) as u64);
            }
            let _ = sys::cap_delete(shm_cap);
        };
        let mut pixels = Vec::new();
        let mut width = 0u32;
        let mut height = 0u32;
        let mut total = 0usize;
        let mut offset = 0usize;
        loop {
            let mut req = IpcMsg {
                tag: WL_OP_CAPTURE_SCREENSHOT,
                ..IpcMsg::default()
            };
            req.words[0] = source;
            req.words[1] = offset as u64;
            req.words[2] = CHUNK_PIXELS as u64;
            req.caps[0] = shm_cap;
            req.cap_count = 1;
            let Ok(rep) = sys::ipc_call(CAP_GFX_ENDPOINT, &req) else {
                release();
                return Err("ipc_call");
            };
            let written = rep.words[0] as i64;
            if written <= 0 {
                release();
                return Err("incomplete capture");
            }
            let n = (written as usize).min(CHUNK_PIXELS);
            if offset == 0 {
                width = (rep.words[1] & 0xFFFF_FFFF) as u32;
                height = (rep.words[1] >> 32) as u32;
                total = rep.words[2] as usize;
                pixels = vec![0u32; total];
            }
            // SAFETY: `shm_va` maps `CHUNK_PAGES * 4096 = CHUNK_PIXELS * 4` bytes RW exclusively.
            let src = unsafe { core::slice::from_raw_parts(shm_va as *const u32, n) };
            let end = (offset + n).min(pixels.len());
            pixels[offset..end].copy_from_slice(&src[..(end - offset)]);
            offset += n;
            if offset >= total {
                break;
            }
        }
        release();
        if pixels.iter().all(|&p| (p & 0x00FF_FFFF) == 0) {
            return Err("captured frame is all black");
        }
        let png = encode_argb_png(&pixels, width, height);
        if png.is_empty() {
            return Err("png encode");
        }
        let fd = posix::open(out_path, O_WRONLY | O_CREAT | O_EXCL, 0o600);
        if fd == -corgos_abi::posix::EEXIST {
            return Err("file already exists");
        }
        if fd < 0 {
            return Err("cannot create file");
        }
        let mut off = 0usize;
        while off < png.len() {
            let chunk = (png.len() - off).min(32768);
            let w = posix::write(fd, &png[off..off + chunk]);
            if w <= 0 {
                let _ = posix::close(fd);
                let _ = posix::unlink(out_path);
                return Err("write");
            }
            off += w as usize;
        }
        let _ = posix::close(fd);
        Ok((width, height, png.len()))
    }
}

struct TelemetryTracker {
    can_read_perf: bool,
    prev_ts_ns: u64,
    prev_busy: Vec<u64>,
    prev_idle: Vec<u64>,
    prev_io_r: u64,
    prev_io_w: u64,
    prev_net_rx: u64,
    prev_net_tx: u64,
    prev_usb_devices: Vec<String>,
    prev_blk_devices: Vec<String>,
    prev_net_devices: Vec<String>,
    devices_initialized: bool,
    gpu_badge: String,
}

fn format_gpu_badge(di: &WlDisplayInfo) -> String {
    let rot = Rotation::from_abi(di.rotation);
    if (di.hw_flags & WL_HW_FLAG_EXTERNAL_ACTIVE) != 0 {
        let proto = if (di.hw_flags & WL_HW_FLAG_EXT_HDMI) != 0 {
            "HDMI"
        } else if (di.hw_flags & WL_HW_FLAG_EXT_DP) != 0 {
            "DP"
        } else {
            "EXT"
        };
        if di.scale > 1 {
            format!("{proto} {}p {}x", di.phys_h, di.scale)
        } else {
            format!("{proto} {}p", di.phys_h)
        }
    } else if (di.hw_flags & WL_HW_FLAG_INTEL_GEN9) != 0 {
        let short = match lookup_intel_gpu(0x8086, di.pci_device_id) {
            Some(g) if g.device_id == 0x5917 => "UHD620",
            Some(g) if g.device_id == 0x3185 => "UHD600",
            _ => "Intel9",
        };
        if rot != Rotation::Deg0 {
            format!("{short} {}", rot.label())
        } else if di.scale > 1 {
            format!("{short} {}x", di.scale)
        } else {
            String::from(short)
        }
    } else if di.phys_w > 0 {
        if rot != Rotation::Deg0 {
            format!("GOP {}", rot.label())
        } else if di.scale > 1 {
            format!("GOP {}x{} {}x", di.logical_w, di.logical_h, di.scale)
        } else {
            format!("GOP {}x{}", di.logical_w, di.logical_h)
        }
    } else {
        String::from("VIRT")
    }
}

impl TelemetryTracker {
    fn new(di: &WlDisplayInfo, can_read_perf: bool) -> Self {
        Self {
            can_read_perf,
            prev_ts_ns: 0,
            prev_busy: Vec::new(),
            prev_idle: Vec::new(),
            prev_io_r: 0,
            prev_io_w: 0,
            prev_net_rx: 0,
            prev_net_tx: 0,
            prev_usb_devices: Vec::new(),
            prev_blk_devices: Vec::new(),
            prev_net_devices: Vec::new(),
            devices_initialized: false,
            gpu_badge: format_gpu_badge(di),
        }
    }

    /// Parse `/proc/battery` (hidden when `present: 0`) and diff live USB / Storage / NIC lists
    /// returning an optional hotplug event `(title, detail, attached)`.
    fn poll_devices_and_battery(
        &mut self,
        m: &mut DesktopMetrics,
        blk_raw: &str,
        net_if_raw: &str,
    ) -> Option<(String, String, bool)> {
        // 5. Battery status from `/proc/battery` (omitted completely if no battery is present).
        let bat_raw = posix::read_file_to_string("/proc/battery").unwrap_or_default();
        let mut bat_present = false;
        let mut bat_pct = 0u8;
        let mut bat_ac = false;
        let mut bat_state = String::new();
        let mut rem_mah = 0u32;
        let mut full_mah = 0u32;
        let mut volt_mv = 0u32;
        for line in bat_raw.lines() {
            let l = line.trim();
            if l == "present: 1" {
                bat_present = true;
            } else if l == "ac_online: 1" {
                bat_ac = true;
            } else if let Some(v) = l.strip_prefix("percent:") {
                bat_pct = v.trim().parse::<u32>().unwrap_or(0).min(100) as u8;
            } else if let Some(v) = l.strip_prefix("state:") {
                bat_state = String::from(v.trim());
            } else if let Some(v) = l.strip_prefix("remaining_mah:") {
                rem_mah = v.trim().parse::<u32>().unwrap_or(0);
            } else if let Some(v) = l.strip_prefix("full_mah:") {
                full_mah = v.trim().parse::<u32>().unwrap_or(0);
            } else if let Some(v) = l.strip_prefix("voltage_mv:") {
                volt_mv = v.trim().parse::<u32>().unwrap_or(0);
            }
        }
        m.battery_present = bat_present;
        m.battery_pct = bat_pct;
        m.battery_ac_online = bat_ac;
        m.battery_charging = bat_state == "charging";
        m.battery_state = bat_state;
        m.battery_detail = if bat_present && full_mah > 0 {
            format!(
                "{rem_mah}/{full_mah} mAh {}.{:02}V",
                volt_mv / 1000,
                (volt_mv % 1000) / 10
            )
        } else if bat_present && volt_mv > 0 {
            format!("{}.{:02}V", volt_mv / 1000, (volt_mv % 1000) / 10)
        } else {
            String::new()
        };

        // 6. Connected / hotplugged USB, Block Storage, and Network devices.
        let usb_raw = posix::read_file_to_string("/proc/usb").unwrap_or_default();
        let mut usb_list: Vec<String> = Vec::new();
        for line in usb_raw.lines() {
            let t = line.trim();
            if t.is_empty()
                || t.starts_with("BUS ")
                || t.starts_with("xHCI ")
                || t.starts_with("Controller")
                || t.starts_with("---")
            {
                continue;
            }
            if t.contains(':') {
                usb_list.push(String::from(t));
            }
        }

        let mut blk_list: Vec<String> = Vec::new();
        for line in blk_raw.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 3 && cols[0] != "NAME" {
                blk_list.push(format!("{}  {}  {}", cols[0], cols[1], cols[2]));
            }
        }

        let mut net_list: Vec<String> = Vec::new();
        for line in net_if_raw.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 5 && cols[0] == "IFACE" && cols[1] != "lo" {
                net_list.push(format!("{} {} {}", cols[1], cols[2], cols[4]));
            }
        }

        let mut event: Option<(String, String, bool)> = None;
        if self.devices_initialized {
            if let Some(added) = usb_list.iter().find(|d| !self.prev_usb_devices.contains(d)) {
                event = Some((String::from("USB Device Attached"), added.clone(), true));
            } else if let Some(rem) = self.prev_usb_devices.iter().find(|d| !usb_list.contains(d)) {
                event = Some((String::from("USB Device Detached"), rem.clone(), false));
            } else if let Some(added) = blk_list.iter().find(|d| !self.prev_blk_devices.contains(d)) {
                event = Some((String::from("Storage Attached"), added.clone(), true));
            } else if let Some(rem) = self.prev_blk_devices.iter().find(|d| !blk_list.contains(d)) {
                event = Some((String::from("Storage Detached"), rem.clone(), false));
            } else if let Some(added) = net_list.iter().find(|d| !self.prev_net_devices.contains(d)) {
                event = Some((String::from("Network Interface Up"), added.clone(), true));
            } else if let Some(rem) = self.prev_net_devices.iter().find(|d| !net_list.contains(d)) {
                event = Some((String::from("Network Interface Removed"), rem.clone(), false));
            }
        }
        self.prev_usb_devices = usb_list.clone();
        self.prev_blk_devices = blk_list.clone();
        self.prev_net_devices = net_list.clone();
        self.devices_initialized = true;
        m.usb_devices = usb_list;
        m.blk_devices = blk_list;
        m.net_devices = net_list;
        event
    }

    fn refresh_display_badge(&mut self, di: &WlDisplayInfo) {
        self.gpu_badge = format_gpu_badge(di);
    }

    fn update(&mut self, m: &mut DesktopMetrics) -> Option<(String, String, bool)> {
        let now_ns = sys::clock_ns();
        let dt_ms = if self.prev_ts_ns > 0 {
            (now_ns.saturating_sub(self.prev_ts_ns) / 1_000_000).max(1)
        } else {
            1000
        };

        // 1. Use the same local date and time as the shell.
        let snap = sys::clock_realtime_snapshot();
        if snap.unix_sec > 0 {
            let (_, offset, abbr) = corgos_apps::system_timezone(snap.unix_sec);
            m.set_clock(snap.unix_sec, snap.unix_nsec, offset, abbr);
        } else {
            let up = now_ns / 1_000_000_000;
            m.clock_date = String::from("UPTIME");
            m.clock_time = format!("{:02}:{:02}:{:02}", (up / 3600) % 100, (up / 60) % 60, up % 60);
        }

        // 2. CPU utilization + Memory from microkernel PMU and sysinfo.
        let info = sys::sysinfo().unwrap_or_default();
        let n_cpus = if self.can_read_perf { info.cpu_count as usize } else { 0 };
        m.cpus_online = info.online_cpus.max(1);
        m.mem_total_mib = info.total_ram_bytes >> 20;
        m.mem_used_mib = info.total_ram_bytes.saturating_sub(info.free_ram_bytes) >> 20;

        if self.prev_busy.len() != n_cpus {
            self.prev_busy = vec![0; n_cpus];
            self.prev_idle = vec![0; n_cpus];
        }
        m.per_cpu.clear();
        let mut tot_busy = 0u64;
        let mut tot_all = 0u64;
        for cpu in 0..n_cpus {
            if let Ok(ro) = sys::perf_read(CAP_PERF_READER, cpu as u32) {
                let db = ro.latest.busy_ns.saturating_sub(self.prev_busy[cpu]);
                let di = ro.latest.idle_ns.saturating_sub(self.prev_idle[cpu]);
                self.prev_busy[cpu] = ro.latest.busy_ns;
                self.prev_idle[cpu] = ro.latest.idle_ns;
                let da = db + di;
                let pct = (db * 100).checked_div(da).unwrap_or(0).min(100) as u8;
                m.per_cpu.push(pct);
                tot_busy += db;
                tot_all += da;
            }
        }
        m.cpu_available = !m.per_cpu.is_empty();
        m.cpu_pct = (tot_busy * 100).checked_div(tot_all).unwrap_or(0).min(100) as u8;

        // 3. Disk I/O rates from `/proc/iostat` + `/proc/blk`.
        let iostat_raw = posix::read_file_to_string("/proc/iostat").unwrap_or_default();
        let blk_raw = posix::read_file_to_string("/proc/blk").unwrap_or_default();
        let disks = parse_disks(&iostat_raw, &blk_raw, None);
        let mut cur_r = 0u64;
        let mut cur_w = 0u64;
        let mut r_ops = 0u64;
        let mut w_ops = 0u64;
        for d in &disks {
            cur_r = cur_r.saturating_add(d.read_bytes);
            cur_w = cur_w.saturating_add(d.write_bytes);
            r_ops = r_ops.saturating_add(d.read_ops);
            w_ops = w_ops.saturating_add(d.write_ops);
        }
        if let Some(primary) = disks.first() {
            m.blk_label = primary.name.clone();
        }
        if self.prev_ts_ns > 0 {
            let dr = cur_r.saturating_sub(self.prev_io_r);
            let dw = cur_w.saturating_sub(self.prev_io_w);
            m.io_read_kib_s = (dr * 1000 / dt_ms) / 1024;
            m.io_write_kib_s = (dw * 1000 / dt_ms) / 1024;
        }
        self.prev_io_r = cur_r;
        self.prev_io_w = cur_w;
        m.io_read_ops = r_ops;
        m.io_write_ops = w_ops;

        // 4. Network status and throughput from `net_stat(1)` (exclude loopback `lo`).
        let net_if_raw = posix::net_stat(1).unwrap_or_default();
        let ifaces = parse_net_ifaces(&net_if_raw);
        let active = ifaces
            .iter()
            .filter(|i| i.name != "lo")
            .find(|i| i.up && !i.cidr.is_empty() && !i.cidr.starts_with("0.0.0.0"))
            .or_else(|| ifaces.iter().filter(|i| i.name != "lo").find(|i| i.up))
            .or_else(|| ifaces.iter().find(|i| i.name != "lo"));
        let mut cur_rx = 0u64;
        let mut cur_tx = 0u64;
        if let Some(ifc) = active {
            m.net_up = ifc.up;
            m.net_iface = ifc.name.clone();
            let ip_only = ifc.cidr.split('/').next().unwrap_or("");
            m.net_ip = if !ifc.up {
                String::from("no-link")
            } else if ip_only.is_empty() || ip_only == "0.0.0.0" {
                String::from("no-ip")
            } else {
                String::from(ip_only)
            };
            cur_rx = ifc.rx_bytes;
            cur_tx = ifc.tx_bytes;
        } else {
            m.net_up = false;
            m.net_iface = String::from("none");
            m.net_ip = String::from("offline");
        }
        if self.prev_ts_ns > 0 {
            m.net_rx_kib_s = (cur_rx.saturating_sub(self.prev_net_rx) * 1000 / dt_ms) / 1024;
            m.net_tx_kib_s = (cur_tx.saturating_sub(self.prev_net_tx) * 1000 / dt_ms) / 1024;
        }
        self.prev_net_rx = cur_rx;
        self.prev_net_tx = cur_tx;

        m.gpu_badge = self.gpu_badge.clone();
        let io_pct = ((m.io_read_kib_s + m.io_write_kib_s).min(4096) * 100 / 4096) as u8;
        let net_pct = ((m.net_rx_kib_s + m.net_tx_kib_s).min(4096) * 100 / 4096) as u8;
        m.push_history(m.cpu_pct, io_pct, net_pct);
        self.prev_ts_ns = now_ns;
        self.poll_devices_and_battery(m, &blk_raw, &net_if_raw)
    }
}

fn save_theme(home: &str, theme: ThemeId) -> bool {
    let path = join_path(home, ".desktop.theme");
    let temp = format!("{path}.{}", posix::getpid());
    let fd = posix::open(&temp, O_WRONLY | O_CREAT | O_EXCL, 0o600);
    if fd < 0 {
        return false;
    }
    let data = theme.slug().as_bytes();
    let written = posix::write(fd, data) == data.len() as isize && posix::fsync(fd) == 0;
    if posix::close(fd) == 0 && written && posix::rename(&temp, &path) == 0 {
        return true;
    }
    let _ = posix::unlink(&temp);
    false
}

fn read_dir_entries(path: &str) -> Vec<FileEntry> {
    try_read_dir_entries(path).unwrap_or_default()
}

fn try_read_dir_entries(path: &str) -> Result<Vec<FileEntry>, i32> {
    let mut out = Vec::new();
    for d in posix::getdents(path)? {
        let len = (d.d_namlen as usize).min(d.d_name.len());
        let name = core::str::from_utf8(&d.d_name[..len]).unwrap_or("");
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let full = join_path(path, name);
        let (is_dir, is_exec, size) = match posix::stat(&full) {
            Ok(st) => {
                let dir = (st.st_mode & S_IFMT) == S_IFDIR;
                let exec = !dir && (st.st_mode & 0o111) != 0;
                (dir, exec, st.st_size.max(0) as u64)
            }
            Err(_) => (d.d_type == 2, false, 0),
        };
        out.push(FileEntry {
            name: String::from(name),
            is_dir,
            is_exec,
            size,
        });
    }
    Ok(out)
}

fn copy_file_vfs(src: &str, dst_dir: &str, is_cut: bool) -> Result<String, &'static str> {
    let base = src.rsplit('/').next().unwrap_or("");
    if base.is_empty() {
        return Err("empty source name");
    }
    let mut dst = join_path(dst_dir, base);
    if dst == src {
        if is_cut {
            return Ok(dst);
        }
        dst = join_path(dst_dir, &format!("{base}.copy"));
    }
    let rfd = posix::open(src, O_RDONLY, 0);
    if rfd < 0 {
        return Err("open source failed");
    }
    let wfd = posix::open(&dst, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
    if wfd < 0 {
        let _ = posix::close(rfd);
        return Err("create destination failed");
    }
    let mut buf = vec![0u8; 16384];
    let mut ok = true;
    loop {
        let n = posix::read(rfd, &mut buf);
        if n < 0 {
            ok = false;
            break;
        }
        if n == 0 {
            break;
        }
        let mut written = 0usize;
        while written < n as usize {
            let w = posix::write(wfd, &buf[written..n as usize]);
            if w <= 0 {
                ok = false;
                break;
            }
            written += w as usize;
        }
        if !ok {
            break;
        }
    }
    let _ = posix::close(rfd);
    let _ = posix::close(wfd);
    if !ok {
        return Err("I/O error during copy");
    }
    if is_cut && posix::unlink(src) < 0 {
        return Err("Copied but could not remove the source");
    }
    Ok(dst)
}

fn run_command_capture(cmd: &str, wl: &WlClient) -> String {
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    if parts.is_empty() {
        return String::new();
    }
    let prog = if parts[0].contains('/') {
        String::from(parts[0])
    } else {
        format!("/bin/{}", parts[0])
    };
    match parts[0] {
        "desktop" | "/bin/desktop" => {
            return String::from("desktop is already running");
        }
        "btop" | "/bin/btop" | "screensaver" | "/bin/screensaver" => {
            return format!("Use the Start Menu to launch fullscreen app '{}'", parts[0]);
        }
        _ => {}
    }
    // Check binary existence before forking so typos like `demsg` never clone the 8 MiB surface.
    match posix::stat(&prog) {
        Ok(st) if (st.st_mode & S_IFMT) == S_IFDIR => {
            return format!("{prog}: is a directory");
        }
        Err(rc) => {
            let (_, reason) = corgos_elf_posix::exec_error::classify(&prog, rc);
            return format!("{}: {reason}", parts[0]);
        }
        Ok(_) => {}
    }

    let Ok((rfd, wfd)) = posix::pipe() else {
        return String::from("pipe() failed");
    };
    let pid = posix::fork();
    if pid < 0 {
        let _ = posix::close(rfd);
        let _ = posix::close(wfd);
        return String::from("fork() failed");
    }
    if pid == 0 {
        let _ = posix::close(rfd);
        // Bind stdin to /dev/null so commands reading stdin cannot block on `/dev/tty1`.
        let null_fd = posix::open("/dev/null", O_RDONLY, 0);
        if null_fd >= 0 {
            let _ = posix::dup2(null_fd, 0);
            if null_fd > 2 {
                let _ = posix::close(null_fd);
            }
        }
        let _ = posix::dup2(wfd, 1);
        let _ = posix::dup2(wfd, 2);
        let _ = posix::close(wfd);
        let rc = posix::execve(&prog, &parts);
        let (status, reason) = corgos_elf_posix::exec_error::classify(&prog, rc);
        let msg = format!("{}: {reason}\n", parts[0]);
        let _ = posix::write(2, msg.as_bytes());
        posix::exit(status);
    }
    let _ = posix::close(wfd);

    // Non-blocking bounded pipe drain (max 5s, Esc or Ctrl+C aborts) so no child can hang desktop.
    const MAX_CAPTURE_BYTES: usize = 16384;
    const RUNNER_TIMEOUT_NS: u64 = 5_000_000_000;
    let deadline_ns = sys::clock_ns().saturating_add(RUNNER_TIMEOUT_NS);
    let mut out = Vec::new();
    let mut chunk = [0u8; 2048];
    let mut truncated = false;
    let mut timed_out = false;
    let mut cancelled = false;

    loop {
        while let Some(ev) = wl.poll_event() {
            if ev.kind == INPUT_KEY
                && ev.is_pressed()
                && (ev.code == KEY_ESC || (ev.ctrl() && ev.ascii().eq_ignore_ascii_case(&b'c')))
            {
                cancelled = true;
                break;
            }
        }
        cancelled |= wl.surface_id.get() == 0;
        if cancelled {
            break;
        }
        if sys::clock_ns() >= deadline_ns {
            timed_out = true;
            break;
        }
        let mut pfd = [PollFd {
            fd: rfd,
            events: POLLIN,
            revents: 0,
        }];
        let ready = posix::poll_timeout(&mut pfd, 50);
        if ready > 0 {
            if (pfd[0].revents & POLLIN) != 0 {
                let n = posix::read(rfd, &mut chunk);
                if n <= 0 {
                    break;
                }
                let got = n as usize;
                if out.len() < MAX_CAPTURE_BYTES {
                    let take = got.min(MAX_CAPTURE_BYTES - out.len());
                    out.extend_from_slice(&chunk[..take]);
                    if take < got {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            } else if (pfd[0].revents & (POLLHUP | POLLERR)) != 0 {
                break;
            }
        } else if matches!(posix::waitpid(pid, WNOHANG), Ok((wp, _)) if wp > 0) {
            break;
        }
    }
    let _ = posix::close(rfd);

    if timed_out || cancelled {
        let _ = posix::kill(pid as u32, SIGKILL);
    }
    // Bounded reap so an unresponsive child can never stall the desktop event loop.
    let mut reaped = false;
    for _ in 0..10 {
        match posix::waitpid(pid, WNOHANG) {
            Ok((wp, _)) if wp > 0 => {
                reaped = true;
                break;
            }
            Err(_) => {
                reaped = true;
                break;
            }
            _ => sys::thread_sleep_ns(25_000_000),
        }
    }
    if !reaped {
        let _ = posix::kill(pid as u32, SIGKILL);
        sys::thread_sleep_ns(25_000_000);
        let _ = posix::waitpid(pid, WNOHANG);
    }

    let mut text = String::from_utf8_lossy(&out).into_owned();
    if truncated {
        text.push_str("\n[output truncated at 16 KiB]");
    }
    if cancelled {
        text.push_str("\n[cancelled]");
    } else if timed_out {
        text.push_str("\n[timed out after 5s]");
    }
    text
}

/// Switch to the foreground console for network setup and local camera consent.
/// A foreground fork releases our display grant. Never delegate it to the child.
fn run_snout_call(action: &DesktopAction, home: &str, pending: &mut Option<i32>) -> &'static str {
    if posix::console_idle_timeout().is_none() {
        return "Call requires the active local console";
    }
    let pid = posix::fork_job(true);
    if pid < 0 {
        return "Cannot start Snout";
    }
    if pid == 0 {
        match action {
            DesktopAction::SnoutLan { answer, peer } => {
                let mode = if *answer { "--lan-answer" } else { "--lan-call" };
                let _ = posix::execve("/bin/snout", &["snout", mode, peer]);
            }
            DesktopAction::SnoutMatrix { server, room, protected: true, action } => {
                let dir = join_path(home, "matrix");
                let token = join_path(&dir, "session");
                let _ = posix::execve("/bin/snout", &["snout", action.option(true), server, "--token", &token, &dir, room]);
            }
            DesktopAction::SnoutMatrix { server, room, protected: false, action } => {
                let token = join_path(home, "matrix.token");
                let _ = posix::execve("/bin/snout", &["snout", action.option(false), server, "--token", &token, room]);
            }
            _ => {}
        }
        posix::exit(127);
    }
    let result = snout::wait_call(pid, pending);
    let _ = posix::set_fg_pid(0);
    result
}

fn run_simple_bin(path: &str) {
    let pid = posix::fork();
    if pid == 0 {
        let _ = posix::execve(path, &[path]);
        posix::exit(127);
    } else if pid > 0 {
        let _ = posix::waitpid(pid, 0);
    }
}

fn draw_and_commit(
    wl: &WlClient,
    surf: &WlSurface,
    shell: &mut DesktopShell,
    wp_cache: &mut DesktopWallpaperCache,
) -> Result<u64, ()> {
    let dirty = shell.take_dirty();
    if dirty.is_empty() {
        return Ok(0);
    }
    let len = (surf.w as usize) * (surf.h as usize);
    // SAFETY: `surf.va` maps `surf.pages * 4096 >= len * 4` bytes RW exclusively for `desktop`.
    let pixels = unsafe { core::slice::from_raw_parts_mut(surf.va as *mut u32, len) };
    let mut canvas = Canvas::new(pixels, surf.w as usize, surf.h as usize);
    render_desktop_dirty(shell, &mut canvas, wp_cache, dirty);
    wl.commit_surface(surf, dirty)
}

struct BarkAudioPlayer {
    shm_cap: CapId,
    shm_va: u64,
    shm_pages: u64,
    decoder: Option<Mp3StreamDecoder>,
    pcm_buf: Vec<u8>,
    last_ui_ns: u64,
}

impl BarkAudioPlayer {
    fn new(enabled: bool) -> Self {
        let pages = AUDIO_MAX_IPC_BYTES.div_ceil(4096);
        let allocation = if enabled { sys::frame_alloc(pages).ok() } else { None };
        let (shm_cap, shm_va) = if let Some((c, _)) = allocation {
            let va = heap::reserve_va_range((pages * 4096) as u64);
            if sys::vm_map(
                CAP_SELF_ASPACE,
                c,
                va,
                VmPerms::READ | VmPerms::WRITE | VmPerms::SHARED,
                pages as u64,
            )
            .is_ok()
            {
                (c, va)
            } else {
                heap::release_va_range(va, (pages * 4096) as u64);
                let _ = sys::cap_delete(c);
                (0, 0)
            }
        } else {
            (0, 0)
        };
        Self {
            shm_cap,
            shm_va,
            shm_pages: pages as u64,
            decoder: None,
            pcm_buf: Vec::new(),
            last_ui_ns: 0,
        }
    }

    fn update_audio(&mut self, shell: &mut DesktopShell) {
        if self.shm_cap == 0 {
            shell.metrics.audio_available = false;
            return;
        }
        let req = IpcMsg {
            tag: AUDIO_OP_GET_INFO,
            ..IpcMsg::default()
        };
        let reply = sys::ipc_call(CAP_AUDIO_ENDPOINT, &req);
        if shell.metrics.audio_available != reply.is_ok() {
            shell.mark_window_dirty(WindowKind::BarkPlayer);
        }
        shell.metrics.audio_available = reply.is_ok();
        if let Ok(reply) = reply {
            let info = AudioInfo::unpack_words(reply.words);
            shell.metrics.audio_vol_pct = info.volume_pct;
            shell.metrics.audio_muted = info.muted;
        } else {
            shell.bark.playing = false;
            self.decoder = None;
        }
    }

    fn adjust_volume(&self, delta: i32) -> Option<(u32, bool)> {
        let mut req = IpcMsg {
            tag: AUDIO_OP_ADJUST_VOLUME,
            ..IpcMsg::default()
        };
        req.words[0] = (delta as i64) as u64;
        let rep = sys::ipc_call(CAP_AUDIO_ENDPOINT, &req).ok()?;
        Some((rep.words[0] as u32, rep.words[1] != 0))
    }

    fn toggle_mute(&self) -> Option<(u32, bool)> {
        let req = IpcMsg {
            tag: AUDIO_OP_TOGGLE_MUTE,
            ..IpcMsg::default()
        };
        let rep = sys::ipc_call(CAP_AUDIO_ENDPOINT, &req).ok()?;
        Some((rep.words[0] as u32, rep.words[1] != 0))
    }

    fn clear_queue(&self) {
        if self.shm_cap == 0 {
            return;
        }
        let req = IpcMsg {
            tag: AUDIO_OP_CLEAR_QUEUE,
            ..IpcMsg::default()
        };
        let _ = sys::ipc_call(CAP_AUDIO_ENDPOINT, &req);
    }

    fn queued_frames(&self) -> usize {
        let req = IpcMsg {
            tag: AUDIO_OP_GET_QUEUED,
            ..IpcMsg::default()
        };
        sys::ipc_call(CAP_AUDIO_ENDPOINT, &req)
            .map(|r| r.words[0] as usize)
            .unwrap_or(0)
    }

    fn write_pcm(&self, pcm: &[u8], rate: u32, ch: u32) {
        if self.shm_cap == 0 || pcm.is_empty() {
            return;
        }
        let mut off = 0usize;
        while off < pcm.len() {
            let chunk = (pcm.len() - off).min(AUDIO_MAX_IPC_BYTES);
            // SAFETY: `self.shm_va` maps `self.shm_pages * 4096 >= chunk` RW bytes in `desktop`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    pcm.as_ptr().add(off),
                    self.shm_va as *mut u8,
                    chunk,
                );
            }
            let mut req = IpcMsg {
                tag: AUDIO_OP_WRITE_PCM,
                ..IpcMsg::default()
            };
            req.words[0] = chunk as u64;
            req.words[1] = rate as u64;
            req.words[2] = ch as u64;
            req.caps[0] = self.shm_cap;
            req.cap_count = 1;
            let Ok(rep) = sys::ipc_call(CAP_AUDIO_ENDPOINT, &req) else {
                break;
            };
            let accepted = rep.words[0] as usize;
            if accepted == 0 {
                break;
            }
            off += accepted;
        }
    }

    fn read_mp3_file(path: &str) -> Option<Vec<u8>> {
        let fd = posix::open(path, O_RDONLY, 0);
        if fd < 0 {
            return None;
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 16_384];
        loop {
            let n = posix::read(fd, &mut buf);
            if n <= 0 {
                break;
            }
            out.extend_from_slice(&buf[..n as usize]);
            if out.len() >= 16 * 1024 * 1024 {
                break;
            }
        }
        posix::close(fd);
        if out.is_empty() { None } else { Some(out) }
    }

    fn scan_music_dir(&self, shell: &mut DesktopShell) {
        let dir = "/usr/share/music";
        let Ok(entries) = posix::getdents(dir) else {
            return;
        };
        let mut names: Vec<String> = entries
            .into_iter()
            .filter_map(|e| {
                let len = (e.d_namlen as usize).min(e.d_name.len());
                let s = core::str::from_utf8(&e.d_name[..len]).ok()?;
                if s.to_ascii_lowercase().ends_with(".mp3") {
                    Some(String::from(s))
                } else {
                    None
                }
            })
            .collect();
        names.sort();
        let mut tracks = Vec::new();
        for name in names {
            let path = format!("{dir}/{name}");
            if let Some(bytes) = Self::read_mp3_file(&path) {
                let meta = parse_mp3_metadata(&bytes);
                if meta.total_frames == 0 {
                    continue;
                }
                let title = if meta.title.is_empty() {
                    String::from(name.strip_suffix(".mp3").unwrap_or(&name))
                } else {
                    meta.title
                };
                let artist = if meta.artist.is_empty() {
                    String::from("Unknown Artist")
                } else {
                    meta.artist
                };
                tracks.push(BarkTrackInfo {
                    path,
                    title,
                    artist,
                    duration_ms: meta.duration_ms,
                    sample_rate: meta.sample_rate,
                    bitrate_kbps: meta.bitrate_kbps,
                });
            }
        }
        shell.bark.tracks = tracks;
        if !shell.bark.tracks.is_empty() {
            shell.bark.status_msg = format!(
                "{} tracks in /usr/share/music (Alt+-/+/= volume & mute)",
                shell.bark.tracks.len()
            );
        }
    }

    fn load_track(&mut self, idx: usize, shell: &mut DesktopShell) {
        let Some(track) = shell.bark.tracks.get(idx).cloned() else {
            return;
        };
        self.clear_queue();
        if let Some(bytes) = Self::read_mp3_file(&track.path) {
            if let Some(dec) = Mp3StreamDecoder::from_bytes(bytes) {
                shell.bark.current_idx = Some(idx);
                shell.bark.selected = idx;
                shell.bark.playing = true;
                shell.bark.pos_ms = 0;
                shell.bark.dur_ms = dec.duration_ms();
                shell.bark.bars = [0; 8];
                shell.bark.status_msg = format!("Playing: {}", track.title);
                self.decoder = Some(dec);
                shell.mark_window_dirty(WindowKind::BarkPlayer);
                shell.mark_top_bar_dirty();
                return;
            }
        }
        shell.bark.status_msg = format!("Failed to decode {}", track.path);
        shell.mark_window_dirty(WindowKind::BarkPlayer);
    }

    fn load_path(&mut self, path: String, shell: &mut DesktopShell) {
        if let Some(idx) = shell.bark.tracks.iter().position(|t| t.path == path) {
            self.load_track(idx, shell);
            return;
        }
        if let Some(bytes) = Self::read_mp3_file(&path) {
            let meta = parse_mp3_metadata(&bytes);
            if let Some(dec) = Mp3StreamDecoder::from_bytes(bytes) {
                let title = if meta.title.is_empty() {
                    String::from(path.rsplit('/').next().unwrap_or(&path))
                } else {
                    meta.title
                };
                let artist = if meta.artist.is_empty() {
                    String::from("Unknown Artist")
                } else {
                    meta.artist
                };
                let idx = shell.bark.tracks.len();
                shell.bark.tracks.push(BarkTrackInfo {
                    path,
                    title: title.clone(),
                    artist,
                    duration_ms: dec.duration_ms(),
                    sample_rate: dec.sample_rate(),
                    bitrate_kbps: meta.bitrate_kbps,
                });
                shell.bark.current_idx = Some(idx);
                shell.bark.selected = idx;
                shell.bark.playing = true;
                shell.bark.pos_ms = 0;
                shell.bark.dur_ms = dec.duration_ms();
                shell.bark.status_msg = format!("Playing: {title}");
                self.clear_queue();
                self.decoder = Some(dec);
                shell.mark_window_dirty(WindowKind::BarkPlayer);
                shell.mark_top_bar_dirty();
            }
        }
    }

    fn pump(&mut self, now_ns: u64, shell: &mut DesktopShell) {
        if !shell.bark.playing {
            return;
        }
        let mut advance = false;
        let queued = self.queued_frames();
        if queued < 14_400 {
            let decoded = if let Some(ref mut dec) = self.decoder {
                if let Some((sr, ch)) = dec.decode_chunk(&mut self.pcm_buf, 16_384) {
                    shell.bark.pos_ms = dec.position_ms();
                    shell.bark.dur_ms = dec.duration_ms();
                    shell.bark.peak_l = dec.peak_l;
                    shell.bark.peak_r = dec.peak_r;
                    shell.bark.bars = dec.bars;
                    Some((sr, ch))
                } else {
                    if dec.is_finished() {
                        advance = true;
                    }
                    None
                }
            } else {
                None
            };
            if let Some((sr, ch)) = decoded {
                let pcm = core::mem::take(&mut self.pcm_buf);
                self.write_pcm(&pcm, sr, ch);
                self.pcm_buf = pcm;
            }
        }
        if advance {
            if shell.bark.repeat {
                if let Some(ref mut dec) = self.decoder {
                    dec.seek_ms(0);
                    shell.bark.pos_ms = 0;
                }
            } else if !shell.bark.tracks.is_empty() {
                let next = shell
                    .bark
                    .current_idx
                    .map_or(0, |i| (i + 1) % shell.bark.tracks.len());
                self.load_track(next, shell);
            } else {
                shell.bark.playing = false;
            }
        }
        if now_ns.saturating_sub(self.last_ui_ns) >= 120_000_000 {
            self.last_ui_ns = now_ns;
            if shell
                .windows
                .iter()
                .any(|w| w.kind == WindowKind::BarkPlayer && w.open)
            {
                shell.mark_window_dirty(WindowKind::BarkPlayer);
            }
        }
    }
}

impl Drop for BarkAudioPlayer {
    fn drop(&mut self) {
        if self.shm_cap != 0 {
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.shm_va, self.shm_pages);
            let _ = sys::cap_delete(self.shm_cap);
        }
    }
}

fn open_picture(shell: &mut DesktopShell, path: &str) {
    shell.picture = None;
    match corgos_apps::load_picture(path) {
        Ok(pic) => {
            shell.picture_name = String::from(path.rsplit('/').next().unwrap_or(path));
            shell.picture = Some(pic);
            shell.focus_or_open(WindowKind::Picture);
        }
        Err(e) => {
            shell.close_window(WindowKind::Picture);
            shell.focus_or_open(WindowKind::FileExplorer);
            shell.explorer.status_msg = format!("Picture Viewer: {e}");
        }
    }
}

fn execute_action(
    act: DesktopAction,
    wl: &WlClient,
    surf: &mut Option<WlSurface>,
    di: &WlDisplayInfo,
    shell: &mut DesktopShell,
    bark: &mut BarkAudioPlayer,
    pending_call: &mut Option<i32>,
) -> bool {
    match act {
        DesktopAction::ListDir(path) => {
            match try_read_dir_entries(&path) {
                Ok(entries) => {
                    shell.explorer.status_msg = format!("Opened {path}");
                    shell.explorer.set_entries(path, entries);
                }
                Err(_) => shell.explorer.status_msg = format!("Cannot open {path}"),
            }
            shell.mark_window_dirty(WindowKind::FileExplorer);
        }
        DesktopAction::OpenPicture(path) => open_picture(shell, &path),
        DesktopAction::SaveSnout => snout::save(shell),
        DesktopAction::OpenFile(path) => {
            match posix::read_file_to_string(&path) {
                Ok(txt) => {
                    if txt.len() > corgos_gfx::desktop::TEXTPAD_MAX_BYTES {
                        shell.textpad.status_msg = format!("File too large: {path}");
                    } else {
                        shell.textpad.status_msg = format!("Loaded {path}");
                        shell.textpad.set_text(path, txt);
                    }
                }
                Err(_) => {
                    shell.textpad.status_msg = format!("Failed to read {path}");
                }
            }
            shell.mark_window_dirty(WindowKind::TextPad);
        }
        DesktopAction::SaveFile { path, data } => {
            let fd = posix::open(&path, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
            let saved = fd >= 0 && {
                let n = posix::write(fd, &data);
                posix::close(fd) == 0 && n == data.len() as isize
            };
            if saved {
                let cur = shell.explorer.cwd.clone();
                let entries = read_dir_entries(&cur);
                shell.explorer.set_entries(cur, entries);
            } else if shell.focused_window() == Some(WindowKind::TextPad) {
                shell.textpad.status_msg = format!("Cannot save {path}");
                shell.textpad.dirty = true;
            } else {
                shell.explorer.status_msg = format!("Cannot save {path}");
            }
            shell.mark_window_dirty(WindowKind::FileExplorer);
            shell.mark_window_dirty(WindowKind::TextPad);
        }
        DesktopAction::CopyFile { src, dst_dir, is_cut } => {
            match copy_file_vfs(&src, &dst_dir, is_cut) {
                Ok(dst) => {
                    shell.explorer.status_msg = format!(
                        "{} -> {dst}",
                        if is_cut { "Moved" } else { "Pasted" }
                    );
                    let entries = read_dir_entries(&dst_dir);
                    shell.explorer.set_entries(dst_dir, entries);
                }
                Err(e) => {
                    shell.explorer.status_msg = format!("Paste error: {e}");
                }
            }
            shell.mark_window_dirty(WindowKind::FileExplorer);
        }
        DesktopAction::MakeDir(path) => {
            if posix::mkdir(&path, 0o755) == 0 {
                shell.explorer.status_msg = format!("Created {path}");
            } else {
                shell.explorer.status_msg = format!("mkdir failed: {path}");
            }
            let cur = shell.explorer.cwd.clone();
            let entries = read_dir_entries(&cur);
            shell.explorer.set_entries(cur, entries);
            shell.mark_window_dirty(WindowKind::FileExplorer);
        }
        DesktopAction::DeletePath(path) => {
            let ok = posix::unlink(&path) == 0 || posix::rmdir(&path) == 0;
            shell.explorer.status_msg = if ok {
                format!("Deleted {path}")
            } else {
                format!("Delete failed: {path}")
            };
            let cur = shell.explorer.cwd.clone();
            let entries = read_dir_entries(&cur);
            shell.explorer.set_entries(cur, entries);
            shell.mark_window_dirty(WindowKind::FileExplorer);
        }
        DesktopAction::RunCommand(cmd) => {
            let out = run_command_capture(&cmd, wl);
            shell.terminal.set_output(&cmd, &out);
            shell.mark_window_dirty(WindowKind::Terminal);
        }
        DesktopAction::SnoutLan { .. } | DesktopAction::SnoutMatrix { .. } => {
            if pending_call.is_some() {
                shell.snout.stop("Waiting for previous call to exit");
                shell.mark_window_dirty(WindowKind::Snout);
                return false;
            }
            if let Some(s) = surf.take() {
                wl.destroy_surface(s);
            }
            shell.snout.stop(run_snout_call(&act, &shell.explorer.home, pending_call));
            posix::require_console_display("desktop");
            let Some(info) = WlClient::get_display_info() else { return true };
            let Ok(new_s) = wl.create_surface(info.logical_w, info.logical_h) else { return true };
            *surf = Some(new_s);
            if shell.width != info.logical_w as i32 || shell.height != info.logical_h as i32 {
                shell.resize(info.logical_w as i32, info.logical_h as i32);
            }
            wl.register_wake();
            shell.mark_full_dirty();
        }
        DesktopAction::LaunchConsoleApp(path) => {
            if let Some(s) = surf.take() {
                wl.destroy_surface(s);
            }
            run_simple_bin(&path);
            if let Ok(new_s) = wl.create_surface(di.logical_w, di.logical_h) {
                *surf = Some(new_s);
            }
            wl.register_wake();
            shell.mark_full_dirty();
        }
        DesktopAction::ClipboardSet { mime, data } => {
            let seq = wl.set_clipboard(mime, &data);
            shell.clipboard.mime = mime;
            shell.clipboard.seq = seq;
            shell.clipboard.data = data;
            shell.mark_top_bar_dirty();
        }
        DesktopAction::ThemeChanged(theme) => {
            if !save_theme(&shell.explorer.home, theme) {
                shell.explorer.status_msg = String::from("Could not save the theme in your home directory");
            }
            shell.mark_full_dirty();
        }
        DesktopAction::SwitchDisplay => {
            wl.toggle_display();
            shell.explorer.status_msg = String::from("Toggled display output");
            shell.mark_window_dirty(WindowKind::FileExplorer);
        }
        DesktopAction::AudioVolumeDelta(delta) => {
            if let Some((vol, muted)) = bark.adjust_volume(delta) {
                shell.metrics.audio_vol_pct = vol;
                shell.metrics.audio_muted = muted;
                shell.mark_top_bar_dirty();
                shell.mark_window_dirty(WindowKind::BarkPlayer);
            }
        }
        DesktopAction::AudioToggleMute => {
            if let Some((vol, muted)) = bark.toggle_mute() {
                shell.metrics.audio_vol_pct = vol;
                shell.metrics.audio_muted = muted;
                shell.mark_top_bar_dirty();
                shell.mark_window_dirty(WindowKind::BarkPlayer);
            }
        }
        DesktopAction::BarkPlayTrack(idx) => {
            bark.load_track(idx, shell);
        }
        DesktopAction::BarkPlayPath(path) => {
            bark.load_path(path, shell);
        }
        DesktopAction::BarkTogglePlay => {
            if bark.decoder.is_none() {
                if !shell.bark.tracks.is_empty() {
                    let idx = shell.bark.selected.min(shell.bark.tracks.len() - 1);
                    bark.load_track(idx, shell);
                }
            } else {
                shell.bark.playing = !shell.bark.playing;
                if !shell.bark.playing {
                    bark.clear_queue();
                    shell.bark.bars = [0; 8];
                }
                shell.mark_window_dirty(WindowKind::BarkPlayer);
                shell.mark_top_bar_dirty();
            }
        }
        DesktopAction::BarkStop => {
            bark.clear_queue();
            bark.decoder = None;
            shell.bark.playing = false;
            shell.bark.pos_ms = 0;
            shell.bark.bars = [0; 8];
            shell.bark.status_msg = String::from("Stopped");
            shell.mark_window_dirty(WindowKind::BarkPlayer);
            shell.mark_top_bar_dirty();
        }
        DesktopAction::BarkNext => {
            if !shell.bark.tracks.is_empty() {
                let next = shell
                    .bark
                    .current_idx
                    .map_or(0, |i| (i + 1) % shell.bark.tracks.len());
                bark.load_track(next, shell);
            }
        }
        DesktopAction::BarkPrev => {
            if !shell.bark.tracks.is_empty() {
                let len = shell.bark.tracks.len();
                let prev = shell
                    .bark
                    .current_idx
                    .map_or(0, |i| if i == 0 { len - 1 } else { i - 1 });
                bark.load_track(prev, shell);
            }
        }
        DesktopAction::BarkSeekMs(ms) => {
            if bark.decoder.is_some() {
                bark.clear_queue();
                if let Some(ref mut dec) = bark.decoder {
                    dec.seek_ms(ms);
                    shell.bark.pos_ms = dec.position_ms();
                }
                shell.mark_window_dirty(WindowKind::BarkPlayer);
            }
        }
        DesktopAction::ExitToConsole => {
            bark.clear_queue();
            return true;
        }
        DesktopAction::Reboot => {
            if let Some(s) = surf.take() {
                wl.destroy_surface(s);
            }
            run_simple_bin("/bin/reboot");
            return true;
        }
        DesktopAction::Poweroff => {
            if let Some(s) = surf.take() {
                wl.destroy_surface(s);
            }
            run_simple_bin("/bin/poweroff");
            return true;
        }
    }
    false
}

struct SmokeOpts {
    frames: u32,
    hold_ms: u64,
    shot_path: Option<String>,
    vram_shot_path: Option<String>,
    bark_demo: bool,
    view: Option<String>,
    calendar: bool,
    browser: bool,
    snout: bool,
}

fn open_requested_windows(shell: &mut DesktopShell, opts: &SmokeOpts) {
    if let Some(path) = &opts.view {
        open_picture(shell, path);
    }
    if opts.browser {
        shell.focus_or_open(WindowKind::Browser);
    }
    if opts.calendar {
        shell.focus_or_open(WindowKind::Calendar);
    }
    if opts.snout {
        shell.focus_or_open(WindowKind::Snout);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_smoke_test(
    wl: &WlClient,
    surf: &mut Option<WlSurface>,
    di: &WlDisplayInfo,
    shell: &mut DesktopShell,
    telemetry: &mut TelemetryTracker,
    wp_cache: &mut DesktopWallpaperCache,
    bark: &mut BarkAudioPlayer,
    opts: &SmokeOpts,
) -> i32 {
    // 1. Verify Wayland wl_data_device text clipboard roundtrip.
    let sample_text = b"CorgOS Wayland Clipboard OK";
    let seq1 = wl.set_clipboard(CLIP_MIME_TEXT, sample_text);
    let (m1, s1, d1) = wl.get_clipboard();
    if m1 != CLIP_MIME_TEXT || s1 != seq1 || d1 != sample_text {
        pprintln!("[desktop-smoke] FAIL: text clipboard mismatch");
        return 1;
    }

    // 2. Verify real File Explorer Copy + Paste via Wayland clipboard on VFS.
    let home = shell.explorer.home.clone();
    let name = format!(".desktop-smoke-{}.txt", posix::getpid());
    let src_path = join_path(&home, &name);
    let dst_dir = join_path(&home, &format!("{name}.dst"));
    if posix::mkdir(&dst_dir, 0o700) < 0 {
        pprintln!("[desktop-smoke] FAIL: cannot create {dst_dir}");
        return 1;
    }
    let payload = b"corgos-desktop-copy-paste-payload-2026\n";
    let fd = posix::open(&src_path, O_WRONLY | O_CREAT | O_EXCL, 0o600);
    if fd < 0 {
        let _ = posix::rmdir(&dst_dir);
        pprintln!("[desktop-smoke] FAIL: cannot create {src_path}");
        return 1;
    }
    let _ = posix::write(fd, payload);
    let _ = posix::close(fd);

    let entries = read_dir_entries(&home);
    shell.explorer.set_entries(home, entries);
    if let Some(idx) = shell
        .explorer
        .entries
        .iter()
        .position(|e| e.name == name)
    {
        shell.explorer.selected = idx;
    }
    let acts = shell.handle_input(InputEvent::key(b'c' as u16, b'c', KEY_MOD_CTRL, true), 100);
    for a in acts {
        let _ = execute_action(a, wl, surf, di, shell, bark, &mut None);
    }
    let (cm, _, cd) = wl.get_clipboard();
    if cm != CLIP_MIME_FILE_COPY || cd != src_path.as_bytes() {
        let _ = posix::unlink(&src_path);
        let _ = posix::rmdir(&dst_dir);
        pprintln!("[desktop-smoke] FAIL: file clipboard mismatch");
        return 1;
    }
    let dst_entries = read_dir_entries(&dst_dir);
    shell.explorer.set_entries(dst_dir.clone(), dst_entries);
    let p_acts = shell.handle_input(InputEvent::key(b'v' as u16, b'v', KEY_MOD_CTRL, true), 200);
    for a in p_acts {
        let _ = execute_action(a, wl, surf, di, shell, bark, &mut None);
    }
    let dst_path = join_path(&dst_dir, &name);
    let pasted = posix::read_file_to_string(&dst_path).unwrap_or_default();
    let _ = posix::unlink(&dst_path);
    let _ = posix::rmdir(&dst_dir);
    let _ = posix::unlink(&src_path);
    if pasted.as_bytes() != payload {
        pprintln!("[desktop-smoke] FAIL: pasted file content mismatch");
        return 1;
    }

    // 3. Populate root `/` listing + live telemetry and render `frames` Wayland frames.
    let root_entries = read_dir_entries("/");
    shell.explorer.set_entries(String::from("/"), root_entries);
    if opts.bark_demo {
        shell.focus_or_open(WindowKind::BarkPlayer);
        if !shell.bark.tracks.is_empty() {
            bark.load_track(0, shell);
        } else {
            shell.bark.tracks.push(BarkTrackInfo {
                path: String::from("/usr/share/music/01_corgi_trot.mp3"),
                title: String::from("01_corgi_trot"),
                artist: String::from("CorgOS Synth"),
                duration_ms: 42_000,
                bitrate_kbps: 192,
                sample_rate: 44_100,
            });
            shell.bark.current_idx = Some(0);
            shell.bark.dur_ms = 42_000;
        }
        shell.bark.playing = true;
        shell.bark.pos_ms = (shell.bark.dur_ms * 38) / 100;
        shell.bark.bars = [58, 82, 94, 71, 88, 64, 76, 48];
        shell.bark.status_msg = String::from("Playing: /usr/share/music (44.1 kHz stereo)");
        // Position Bark on the lower center so File Explorer, System Monitor, and Bark are all visible.
        let w = shell.width;
        let h = shell.height;
        let pad = if w >= 1100 { 16 } else { 10 };
        let bw = 440.min(w - pad * 2);
        let bh = 320.min(h - 34 - pad * 2);
        if let Some(bw_win) = shell
            .windows
            .iter_mut()
            .find(|win| win.kind == WindowKind::BarkPlayer)
        {
            bw_win.rect = corgos_gfx::blit::Rect::new(
                (w / 2 - bw / 2).max(pad),
                (h - bh - pad).max(46),
                bw,
                bh,
            );
        }
    }
    open_requested_windows(shell, opts);
    if opts.snout {
        if shell.focused_window() != Some(WindowKind::Snout) || shell.snout.active() {
            pprintln!("[desktop-smoke] FAIL: Snout launch");
            return 1;
        }
        pprintln!("[desktop-smoke] Snout camera off");
    }
    if opts.view.is_some() && shell.picture.is_none() {
        pprintln!("[desktop-smoke] FAIL viewer: {}", shell.explorer.status_msg);
        return 1;
    }
    shell.mark_full_dirty();
    let mut last_seq = 0u64;
    let total_frames = opts.frames.max(1);
    for f in 0..total_frames {
        let _ = telemetry.update(&mut shell.metrics);
        if f > 0 {
            shell.mark_telemetry_dirty();
        }
        if f + 1 == total_frames && !opts.bark_demo && opts.view.is_none() && !opts.calendar && !opts.browser && !opts.snout {
            shell.start_menu_open = true;
            shell.mark_full_dirty();
        }
        if opts.bark_demo {
            // Animate Bark VU equalizer bars slightly per frame for live visual feedback.
            let phase = ((f as u8) * 11) % 30;
            shell.bark.bars = [
                54 + (phase % 22),
                76 + (phase % 18),
                86 + (phase % 14),
                64 + (phase % 25),
                82 + (phase % 16),
                58 + (phase % 24),
                70 + (phase % 20),
                44 + (phase % 19),
            ];
            shell.mark_window_dirty(WindowKind::BarkPlayer);
        }
        if let Some(ref s) = surf {
            match draw_and_commit(wl, s, shell, wp_cache) {
                Ok(seq) => last_seq = seq,
                Err(_) => {
                    pprintln!("[desktop-smoke] FAIL: commit_surface failed");
                    return 1;
                }
            }
        }
        if f + 1 < total_frames {
            sys::thread_sleep_ns(150_000_000);
        }
    }
    if opts.hold_ms > 0 {
        sys::thread_sleep_ns(opts.hold_ms.saturating_mul(1_000_000));
    }
    if let Some(ref path) = opts.shot_path {
        match wl.capture_png(WL_CAPTURE_COMPOSITOR, path) {
            Ok((w, h, n)) => pprintln!("[desktop-smoke] Captured compositor PNG {path} ({w}x{h}, {n} B)"),
            Err(e) => {
                pprintln!("[desktop-smoke] FAIL: compositor screenshot failed: {e}");
                return 1;
            }
        }
    }
    if let Some(ref path) = opts.vram_shot_path {
        match wl.capture_png(WL_CAPTURE_VRAM_LOGICAL, path) {
            Ok((w, h, n)) => pprintln!("[desktop-smoke] Captured VRAM readback PNG {path} ({w}x{h}, {n} B)"),
            Err(e) => {
                pprintln!("[desktop-smoke] FAIL: VRAM screenshot failed: {e}");
                return 1;
            }
        }
    }

    let rot = Rotation::from_abi(di.rotation).label();
    pprintln!(
        "[desktop-smoke] PASS logical={}x{} phys={}x{} scale={} rot={} gpu={} theme={} frames={} clipboard=ok file_copy_paste=ok net={}:{} clock={} {}",
        di.logical_w,
        di.logical_h,
        di.phys_w,
        di.phys_h,
        di.scale,
        rot,
        shell.metrics.gpu_badge,
        shell.theme.slug(),
        last_seq,
        shell.metrics.net_iface,
        shell.metrics.net_ip,
        shell.metrics.clock_date,
        shell.metrics.clock_time
    );
    0
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut smoke = false;
    let mut cli_theme: Option<ThemeId> = None;
    let mut cli_scale: Option<u32> = None;
    let mut smoke_opts = SmokeOpts {
        frames: 3,
        hold_ms: 0,
        shot_path: None,
        vram_shot_path: None,
        bark_demo: false,
        view: None,
        calendar: false,
        browser: false,
        snout: false,
    };
    let mut options = args.iter().skip(1);
    while let Some(option) = options.next() {
        let mut value = || options.next().unwrap_or_else(|| {
            pprintln!("desktop: missing value for {option}");
            posix::exit(1)
        });
        match option.as_str() {
            "-h" | "--help" => {
                pprintln!("Usage: desktop [--theme slate|amber|nord|forest|paper] [--scale 1..4] [--view FILE] [--calendar] [--browser] [--snout] [--smoke [--bark-demo] [--frames N] [--hold-ms MS] [--screenshot PATH] [--vram-shot PATH]]");
                pprintln!("  Launches the CorgOS Wayland desktop environment on gfxd.");
                pprintln!("  Screen capture and --scale require root. Captures create new files only.");
                pprintln!("  Keys: F1/Alt+Space=Start Menu, F2=Switch Window, F3=Cycle Theme, F4=Screenshot, Ctrl++/=/-/0=Scale, Alt+-/+/==Audio, Ctrl+C/X/V=Clipboard, Ctrl+Q=Exit");
                posix::exit(0);
            }
            "--theme" => {
                let name = value();
                cli_theme = ThemeId::from_name(name);
                if cli_theme.is_none() {
                    pprintln!("desktop: unknown theme '{}' (options: slate, amber, nord, forest, paper)", name);
                    posix::exit(1);
                }
            }
            "--scale" => {
                cli_scale = value().parse::<u32>().ok().map(|s| s.clamp(1, 4));
            }
            "--bark-demo" => {
                smoke_opts.bark_demo = true;
            }
            "--view" => {
                smoke_opts.view = Some(value().clone());
            }
            "--browser" => smoke_opts.browser = true,
            "--snout" => smoke_opts.snout = true,
            "--calendar" => smoke_opts.calendar = true,
            "--smoke" => {
                smoke = true;
            }
            "--frames" => {
                smoke_opts.frames = value().parse::<u32>().unwrap_or(3).clamp(1, 30);
            }
            "--hold-ms" => {
                smoke_opts.hold_ms = value().parse::<u64>().unwrap_or(0).min(15_000);
            }
            "--screenshot" => {
                smoke_opts.shot_path = Some(value().clone());
            }
            "--vram-shot" => {
                smoke_opts.vram_shot_path = Some(value().clone());
            }
            _ => {
                pprintln!("desktop: unknown option '{option}' (try --help)");
                posix::exit(1);
            }
        }
    }

    posix::require_console_display("desktop");
    let uid = posix::geteuid();
    let root = uid == 0;
    if !root && (smoke_opts.shot_path.is_some() || smoke_opts.vram_shot_path.is_some()) {
        pprintln!("desktop: screen capture requires root");
        posix::exit(1);
    }
    if !root && cli_scale.is_some() {
        pprintln!("desktop: --scale requires root");
        posix::exit(1);
    }
    let (wl, mut di) = match WlClient::connect() {
        Ok(v) => v,
        Err(e) => {
            pprintln!("desktop: cannot connect to gfxd: {e}");
            posix::exit(1);
        }
    };
    if let Some(sc) = cli_scale {
        if let Some(new_di) = wl.set_scale(sc) {
            di = new_di;
        }
    }
    let mut surf = match wl.create_surface(di.logical_w, di.logical_h) {
        Ok(s) => Some(s),
        Err(e) => {
            pprintln!("desktop: cannot create Wayland surface: {e}");
            posix::exit(1);
        }
    };

    let mut shell = DesktopShell::new(di.logical_w as i32, di.logical_h as i32);
    let (username, home) = corgos_apps::account_home(uid);
    shell.set_session(home, username, root);
    let mut wp_cache = DesktopWallpaperCache::new();
    if let Some(t) = cli_theme.or_else(|| corgos_apps::desktop_theme(&shell.explorer.home)) {
        shell.set_theme(t);
    }
    let mut telemetry = TelemetryTracker::new(&di, root);
    let _ = telemetry.update(&mut shell.metrics);
    let mut bark = BarkAudioPlayer::new(root);
    bark.update_audio(&mut shell);
    if shell.metrics.audio_available {
        bark.scan_music_dir(&mut shell);
    }
    let initial_dir = if root { String::from("/") } else { shell.explorer.home.clone() };
    match try_read_dir_entries(&initial_dir) {
        Ok(entries) => shell.explorer.set_entries(initial_dir, entries),
        Err(_) => {
            shell.explorer.status_msg = format!("Cannot open {initial_dir}");
            shell.explorer.set_entries(String::from("/"), read_dir_entries("/"));
        }
    }
    // Sync initial Wayland clipboard before Frame 1 so iteration 1 does not trigger a second draw.
    let (init_cm, init_cs, init_cd) = wl.get_clipboard();
    shell.clipboard.mime = init_cm;
    shell.clipboard.seq = init_cs;
    shell.clipboard.data = init_cd;

    if !smoke {
        open_requested_windows(&mut shell, &smoke_opts);
    }
    if smoke {
        let o_uname = run_command_capture("uname -a", &wl);
        let o_bad = run_command_capture("demsg", &wl);
        let command = "dmesg";
        let output = run_command_capture(command, &wl);
        let o_cat = run_command_capture("cat", &wl);
        if !o_uname.contains("CorgOS")
            || !o_bad.contains("command not found")
            || output.is_empty()
            || (!root && !output.contains("operation not permitted (root required)"))
            || o_cat.contains("timed out")
        {
            pprintln!(
                "[desktop-smoke] FAIL runner: uname='{}' bad='{}' {command}={}B cat='{}'",
                o_uname.trim(),
                o_bad.trim(),
                output.len(),
                o_cat.trim()
            );
            if let Some(s) = surf.take() {
                wl.destroy_surface(s);
            }
            posix::exit(1);
        }
        let rc = run_smoke_test(
            &wl,
            &mut surf,
            &di,
            &mut shell,
            &mut telemetry,
            &mut wp_cache,
            &mut bark,
            &smoke_opts,
        );
        if let Some(s) = surf.take() {
            wl.destroy_surface(s);
        }
        posix::exit(rc);
    }

    shell.mark_full_dirty();
    if let Some(ref s) = surf {
        let _ = draw_and_commit(&wl, s, &mut shell, &mut wp_cache);
    }
    // Drain any pre-frame stale events (e.g. shell Enter release) before arming wakeup.
    while wl.poll_event().is_some() {}
    wl.register_wake();

    let mut browser_loader = corgos_apps::sniff::Loader::default();
    let mut camera: Option<snout::Camera> = None;
    let mut pending_call = None;
    let mut last_tick_ns = sys::clock_ns();
    loop {
        let mut wi = [EventWaitItem {
            cap: wl.wake_notif,
            kind: 0,
            user_data: 1,
            triggered_badge: 0,
        }];
        let wait_ns = if camera.is_some() || shell.bark.playing || shell.browser.pending().is_some() {
            35_000_000
        } else {
            250_000_000
        };
        let _ = sys::event_wait(&mut wi, wait_ns);

        // Allow Ctrl+C / Ctrl+Q or a console hangup to exit desktop.
        {
            let mut pfd = [corgos_abi::posix::PollFd {
                fd: 0,
                events: corgos_abi::posix::POLLIN,
                revents: 0,
            }];
            if posix::poll_timeout(&mut pfd, 0) > 0 {
                if (pfd[0].revents & corgos_abi::posix::POLLHUP) != 0 {
                    break;
                }
                if (pfd[0].revents & corgos_abi::posix::POLLIN) != 0 {
                    let mut kb = [0u8; 16];
                    let n = posix::read(0, &mut kb);
                    if n <= 0 || kb[..n as usize].iter().any(|&b| b == 0x03 || b == 0x11) {
                        break;
                    }
                }
            }
        }

        let now_ns = sys::clock_ns();
        let now_ms = now_ns / 1_000_000;

        bark.pump(now_ns, &mut shell);
        if browser_loader.poll(&mut shell.browser) {
            shell.mark_window_dirty(WindowKind::Browser);
        }

        // Sync Wayland clipboard if changed externally.
        let (cm, cs, cd) = wl.get_clipboard();
        if cs != shell.clipboard.seq {
            shell.clipboard.mime = cm;
            shell.clipboard.seq = cs;
            shell.clipboard.data = cd;
            shell.mark_top_bar_dirty();
        }

        // Drain all queued `wl_seat` hardware events.
        let mut exit_requested = false;
        while let Some(ev) = wl.poll_event() {
            if ev.kind == INPUT_AUDIO_CHANGED {
                shell.metrics.audio_vol_pct = (ev.code as u32).min(100);
                shell.metrics.audio_muted = ev.flags != 0;
                shell.mark_top_bar_dirty();
                shell.mark_window_dirty(WindowKind::BarkPlayer);
                continue;
            }
            if ev.kind == INPUT_DISPLAY_CHANGED {
                snout::stop(&mut camera, &mut shell, "Preview stopped on display change");
                if let Some(new_di) = WlClient::get_display_info() {
                    // Keep the old surface and its geometry together until the replacement exists.
                    let Ok(new_s) = wl.create_surface(new_di.logical_w, new_di.logical_h) else {
                        exit_requested = true;
                        break;
                    };
                    if let Some(old_s) = surf.replace(new_s) {
                        wl.destroy_surface(old_s);
                    }
                    di = new_di;
                    shell.resize(di.logical_w as i32, di.logical_h as i32);
                    telemetry.refresh_display_badge(&di);
                    let _ = telemetry.update(&mut shell.metrics);
                    let disp_msg = format!(
                        "{}x{} logical ({}x scale, {})",
                        di.logical_w, di.logical_h, di.scale, shell.metrics.gpu_badge
                    );
                    shell.explorer.status_msg = format!("Display updated: {disp_msg}");
                    shell.push_hotplug_toast(
                        String::from("Display Geometry Changed"),
                        disp_msg,
                        true,
                        now_ms,
                    );
                    shell.mark_full_dirty();
                }
                continue;
            }
            if ev.kind == INPUT_KEY && ev.is_pressed() && ev.code == KEY_F4 {
                if shell.snout.active() {
                    snout::stop(&mut camera, &mut shell, "Press F4 again after preview closes");
                    continue;
                }
                // A Stop or close event may still be queued for repaint.
                if shell.needs_redraw {
                    let Some(s) = &surf else { continue };
                    if draw_and_commit(&wl, s, &mut shell, &mut wp_cache).is_err() {
                        shell.mark_full_dirty();
                        continue;
                    }
                }
                let result = wl.capture_png(WL_CAPTURE_COMPOSITOR, "/root/screenshot.png");
                let detail = match result {
                    Ok(_) => String::from("Saved /root/screenshot.png"),
                    Err(e) => format!("Cannot save screenshot: {e}"),
                };
                shell.push_hotplug_toast(String::from("Screenshot"), detail, result.is_ok(), now_ms);
                continue;
            }
            let acts = shell.handle_input(ev, now_ms);
            // Return the USB lease before a save, app launch or other blocking action.
            if !shell.snout.active() || !acts.is_empty() {
                camera = None;
                if shell.snout.active() && !acts.contains(&DesktopAction::SaveSnout) {
                    shell.snout.stop("Preview stopped");
                    shell.mark_window_dirty(WindowKind::Snout);
                }
            }
            for act in acts {
                if execute_action(act, &wl, &mut surf, &di, &mut shell, &mut bark, &mut pending_call) {
                    exit_requested = true;
                    break;
                }
            }
            if exit_requested {
                break;
            }
        }
        if exit_requested || wl.surface_id.get() == 0 {
            break;
        }

        // 1 Hz live telemetry update (time, CPU, Disk I/O, Network, Audio, Battery, Hotplugged Devices).
        if now_ns.saturating_sub(last_tick_ns) >= 1_000_000_000 {
            snout::reap_call(&mut pending_call);
            if let Some((title, detail, attached)) = telemetry.update(&mut shell.metrics) {
                shell.push_hotplug_toast(title, detail, attached, now_ms);
            } else {
                shell.expire_hotplug_toast(now_ms);
            }
            bark.update_audio(&mut shell);
            last_tick_ns = now_ns;
            shell.mark_telemetry_dirty();
        }

        if let Some(active) = &mut camera {
            if let Err(msg) = active.poll(&mut shell) {
                snout::stop(&mut camera, &mut shell, msg);
            }
        }
        if shell.needs_redraw {
            if let Some(ref s) = surf {
                if draw_and_commit(&wl, s, &mut shell, &mut wp_cache).is_err() {
                    snout::stop(&mut camera, &mut shell, "Preview stopped on display error");
                } else if shell.snout.active() && camera.is_none() {
                    // Never start a camera before committing its privacy indicator.
                    match snout::Camera::open() {
                        Ok(active) => camera = Some(active),
                        Err(msg) => snout::stop(&mut camera, &mut shell, msg),
                    }
                }
            }
        }
    }

    snout::stop(&mut camera, &mut shell, "");
    snout::reap_call(&mut pending_call);
    drop(browser_loader);
    if let Some(s) = surf.take() {
        wl.destroy_surface(s);
    }
    posix::exit(0);
}
