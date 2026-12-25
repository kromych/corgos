//! CorgOS Wayland Desktop Environment (`/bin/desktop`).
//!
//! Connects to `gfxd` over `CAP_GFX_ENDPOINT` using zero-copy `wl_shm` pixel buffers,
//! `wl_surface` atomic damage+commit, `wl_seat` notification-driven input delivery,
//! and `wl_data_device` global clipboard. Provides a top telemetry bar (Program Start
//! launcher, CPU load, Disk I/O, Network indicator, Wayland clipboard badge, GPU/rotation
//! readout, live UTC clock), File Explorer with real Copy/Cut/Paste, Text Pad,
//! Terminal / Program Runner, and System Monitor.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::{CapId, CapKind, CapRights, CAP_GFX_ENDPOINT, CAP_PERF_READER, CAP_SELF_ASPACE};
use corgos_abi::input::{InputEvent, INPUT_DISPLAY_CHANGED, INPUT_KEY, KEY_ESC, KEY_F4, KEY_MOD_CTRL};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{
    PollFd, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY, POLLERR, POLLHUP, POLLIN, SIGKILL, S_IFDIR,
    S_IFMT,
};

const WNOHANG: i32 = 1;
use corgos_abi::time::CivilTime;
use corgos_abi::vm::VmPerms;
use corgos_elf_posix::btop::{parse_disks, parse_net_ifaces};
use corgos_gfx::blit::{Canvas, Rect, Rotation};
use corgos_gfx::desktop::render::{render_desktop_dirty, DesktopWallpaperCache};
use corgos_gfx::desktop::{
    join_path, DesktopAction, DesktopMetrics, DesktopShell, FileEntry, ThemeId, WindowKind,
};
use corgos_gfx::intel_gen9::lookup_intel_gpu;
use corgos_gfx::png::encode_argb_png;
use corgos_gfx::wayland::{
    WlDisplayInfo, CLIP_MIME_FILE_COPY, CLIP_MIME_TEXT, MAX_CLIPBOARD_BYTES,
    WL_CAPTURE_COMPOSITOR, WL_CAPTURE_VRAM_LOGICAL, WL_DISP_TOGGLE, WL_HW_FLAG_EXTERNAL_ACTIVE,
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
    clip_shm_cap: CapId,
    clip_shm_va: u64,
    wake_notif: CapId,
}

impl WlClient {
    fn connect() -> Result<(Self, WlDisplayInfo), &'static str> {
        let req = IpcMsg {
            tag: WL_OP_GET_DISPLAY_INFO,
            ..IpcMsg::default()
        };
        let rep = sys::ipc_call(CAP_GFX_ENDPOINT, &req).map_err(|_| "gfxd IPC unavailable")?;
        let info = WlDisplayInfo::unpack_words([
            rep.words[0],
            rep.words[1],
            rep.words[2],
            rep.words[3],
        ]);
        if info.logical_w == 0 || info.logical_h == 0 {
            return Err("invalid display geometry");
        }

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
        if let Ok(wake_sig) =
            sys::cap_derive(self.wake_notif, CapRights::SIGNAL | CapRights::GRANT, 0)
        {
            let mut wreq = IpcMsg {
                tag: WL_OP_REGISTER_WAKE,
                ..IpcMsg::default()
            };
            wreq.caps[0] = wake_sig;
            wreq.cap_count = 1;
            let _ = sys::ipc_call(CAP_GFX_ENDPOINT, &wreq);
            let _ = sys::cap_delete(wake_sig);
        }
    }

    fn get_display_info(&self) -> Option<WlDisplayInfo> {
        let req = IpcMsg {
            tag: WL_OP_GET_DISPLAY_INFO,
            ..IpcMsg::default()
        };
        let rep = sys::ipc_call(CAP_GFX_ENDPOINT, &req).ok()?;
        let info = WlDisplayInfo::unpack_words([
            rep.words[0],
            rep.words[1],
            rep.words[2],
            rep.words[3],
        ]);
        if info.logical_w == 0 || info.logical_h == 0 {
            None
        } else {
            Some(info)
        }
    }

    fn toggle_display(&self) {
        let mut req = IpcMsg {
            tag: WL_OP_DISPLAY_CTRL,
            ..IpcMsg::default()
        };
        req.words[0] = WL_DISP_TOGGLE;
        let _ = sys::ipc_call(CAP_GFX_ENDPOINT, &req);
    }

    fn create_surface(&self, w: u32, h: u32) -> Result<WlSurface, &'static str> {
        let bytes = (w as usize).saturating_mul(h as usize).saturating_mul(4);
        let pages = bytes.div_ceil(4096);
        let (shm_cap, _) = sys::frame_alloc(pages).map_err(|_| "wl_shm frame_alloc failed")?;
        let va = heap::reserve_va_range((pages * 4096) as u64);
        sys::vm_map(
            CAP_SELF_ASPACE,
            shm_cap,
            va,
            VmPerms::READ | VmPerms::WRITE | VmPerms::SHARED,
            pages as u64,
        )
        .map_err(|_| "wl_shm vm_map failed")?;

        let mut req = IpcMsg {
            tag: WL_OP_CREATE_SURFACE,
            ..IpcMsg::default()
        };
        req.words[0] = (w as u64) | ((h as u64) << 32);
        req.words[1] = 0; // (x=0, y=0)
        req.words[2] = WL_SURFACE_FLAG_OPAQUE as u64;
        req.caps[0] = shm_cap;
        req.cap_count = 1;
        let rep = sys::ipc_call(CAP_GFX_ENDPOINT, &req).map_err(|_| "create_surface IPC failed")?;
        let rv = rep.words[0] as i64;
        if rv <= 0 {
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, va, pages as u64);
            let _ = sys::cap_delete(shm_cap);
            return Err("gfxd rejected create_surface");
        }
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
        Ok(rep.words[0])
    }

    fn destroy_surface(&self, surf: WlSurface) {
        let mut req = IpcMsg {
            tag: WL_OP_DESTROY_SURFACE,
            ..IpcMsg::default()
        };
        req.words[0] = surf.id as u64;
        let _ = sys::ipc_call(CAP_GFX_ENDPOINT, &req);
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, surf.va, surf.pages);
        let _ = sys::cap_delete(surf.shm_cap);
    }

    fn poll_event(&self) -> Option<InputEvent> {
        let req = IpcMsg {
            tag: WL_OP_POLL_EVENT,
            ..IpcMsg::default()
        };
        let rep = sys::ipc_call(CAP_GFX_ENDPOINT, &req).ok()?;
        if rep.words[0] == 0 {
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
            let _ = sys::cap_delete(shm_cap);
            return Err("vm_map");
        }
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
                let _ = sys::vm_unmap(CAP_SELF_ASPACE, shm_va, CHUNK_PAGES as u64);
                let _ = sys::cap_delete(shm_cap);
                return Err("ipc_call");
            };
            let written = rep.words[0] as i64;
            if written <= 0 {
                if offset == 0 {
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, shm_va, CHUNK_PAGES as u64);
                    let _ = sys::cap_delete(shm_cap);
                    return Err("empty capture");
                }
                break;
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
        let _ = sys::vm_unmap(CAP_SELF_ASPACE, shm_va, CHUNK_PAGES as u64);
        let _ = sys::cap_delete(shm_cap);
        let non_black = pixels.iter().filter(|&&p| (p & 0x00FF_FFFF) != 0).count();
        let png = encode_argb_png(&pixels, width, height);
        if png.is_empty() {
            return Err("png encode");
        }
        let fd = posix::open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
        if fd < 0 {
            return Err("open out_path");
        }
        let mut off = 0usize;
        while off < png.len() {
            let chunk = (png.len() - off).min(32768);
            let w = posix::write(fd, &png[off..off + chunk]);
            if w <= 0 {
                let _ = posix::close(fd);
                return Err("write");
            }
            off += w as usize;
        }
        let _ = posix::close(fd);
        if non_black == 0 {
            return Err("captured frame is all black");
        }
        Ok((width, height, png.len()))
    }
}

struct TelemetryTracker {
    prev_ts_ns: u64,
    prev_busy: Vec<u64>,
    prev_idle: Vec<u64>,
    prev_io_r: u64,
    prev_io_w: u64,
    prev_net_rx: u64,
    prev_net_tx: u64,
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
        } else {
            format!("GOP {}x{}", di.logical_w, di.logical_h)
        }
    } else {
        String::from("VIRT")
    }
}

impl TelemetryTracker {
    fn new(di: &WlDisplayInfo) -> Self {
        Self {
            prev_ts_ns: 0,
            prev_busy: Vec::new(),
            prev_idle: Vec::new(),
            prev_io_r: 0,
            prev_io_w: 0,
            prev_net_rx: 0,
            prev_net_tx: 0,
            gpu_badge: format_gpu_badge(di),
        }
    }

    fn refresh_display_badge(&mut self, di: &WlDisplayInfo) {
        self.gpu_badge = format_gpu_badge(di);
    }

    fn update(&mut self, m: &mut DesktopMetrics) {
        let now_ns = sys::clock_ns();
        let dt_ms = if self.prev_ts_ns > 0 {
            (now_ns.saturating_sub(self.prev_ts_ns) / 1_000_000).max(1)
        } else {
            1000
        };

        // 1. Live UTC time.
        let snap = sys::clock_realtime_snapshot();
        if snap.unix_sec > 0 {
            let c = CivilTime::from_unix(snap.unix_sec, snap.unix_nsec);
            m.utc_date = format!("{:04}-{:02}-{:02}", c.year, c.month, c.day);
            m.utc_time = format!("{:02}:{:02}:{:02}", c.hour, c.minute, c.second);
        } else {
            let up = now_ns / 1_000_000_000;
            m.utc_date = String::from("UPTIME");
            m.utc_time = format!("{:02}:{:02}:{:02}", (up / 3600) % 100, (up / 60) % 60, up % 60);
        }

        // 2. CPU utilization + Memory from microkernel PMU and sysinfo.
        let info = sys::sysinfo().unwrap_or_default();
        let n_cpus = info.cpu_count.max(1) as usize;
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
    }
}

fn read_dir_entries(path: &str) -> Vec<FileEntry> {
    let mut out = Vec::new();
    let Ok(dents) = posix::getdents(path) else {
        return out;
    };
    for d in dents {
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
    out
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
    if is_cut {
        let _ = posix::unlink(src);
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
        Err(_) => {
            return format!("command not found: {}", parts[0]);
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
        let _ = posix::execve(&prog, &parts);
        let msg = format!("exec failed: {prog}\n");
        let _ = posix::write(2, msg.as_bytes());
        posix::exit(127);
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

fn execute_action(
    act: DesktopAction,
    wl: &WlClient,
    surf: &mut Option<WlSurface>,
    di: &WlDisplayInfo,
    shell: &mut DesktopShell,
) -> bool {
    match act {
        DesktopAction::ListDir(path) => {
            let entries = read_dir_entries(&path);
            shell.explorer.status_msg = format!("Opened {path}");
            shell.explorer.set_entries(path, entries);
            shell.mark_window_dirty(WindowKind::FileExplorer);
        }
        DesktopAction::OpenFile(path) => {
            match posix::read_file_to_string(&path) {
                Ok(mut txt) => {
                    if txt.len() > 16384 {
                        txt.truncate(16384);
                    }
                    shell.textpad.path = path.clone();
                    shell.textpad.text = txt;
                    shell.textpad.dirty = false;
                    shell.textpad.status_msg = format!("Loaded {path}");
                }
                Err(_) => {
                    shell.textpad.status_msg = format!("Failed to read {path}");
                }
            }
            shell.mark_window_dirty(WindowKind::TextPad);
        }
        DesktopAction::SaveFile { path, data } => {
            let fd = posix::open(&path, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
            if fd >= 0 {
                let _ = posix::write(fd, &data);
                let _ = posix::close(fd);
                let cur = shell.explorer.cwd.clone();
                let entries = read_dir_entries(&cur);
                shell.explorer.set_entries(cur, entries);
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
            let _ = posix::mkdir("/tmp", 0o755);
            let fd = posix::open("/tmp/desktop.theme", O_WRONLY | O_CREAT | O_TRUNC, 0o644);
            if fd >= 0 {
                let _ = posix::write(fd, theme.slug().as_bytes());
                let _ = posix::close(fd);
            }
            shell.mark_full_dirty();
        }
        DesktopAction::SwitchDisplay => {
            wl.toggle_display();
            shell.explorer.status_msg = String::from("Toggled display output");
            shell.mark_window_dirty(WindowKind::FileExplorer);
        }
        DesktopAction::ExitToConsole => return true,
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
}

fn run_smoke_test(
    wl: &WlClient,
    surf: &mut Option<WlSurface>,
    di: &WlDisplayInfo,
    shell: &mut DesktopShell,
    telemetry: &mut TelemetryTracker,
    wp_cache: &mut DesktopWallpaperCache,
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
    let _ = posix::mkdir("/tmp", 0o755);
    let _ = posix::mkdir("/tmp/_desk_dst", 0o755);
    let src_path = "/tmp/_desk_src.txt";
    let payload = b"corgos-desktop-copy-paste-payload-2026\n";
    let fd = posix::open(src_path, O_WRONLY | O_CREAT | O_TRUNC, 0o644);
    if fd < 0 {
        pprintln!("[desktop-smoke] FAIL: cannot create {src_path}");
        return 1;
    }
    let _ = posix::write(fd, payload);
    let _ = posix::close(fd);

    let entries = read_dir_entries("/tmp");
    shell.explorer.set_entries(String::from("/tmp"), entries);
    if let Some(idx) = shell
        .explorer
        .entries
        .iter()
        .position(|e| e.name == "_desk_src.txt")
    {
        shell.explorer.selected = idx;
    }
    let acts = shell.handle_input(InputEvent::key(b'c' as u16, b'c', KEY_MOD_CTRL, true), 100);
    for a in acts {
        let _ = execute_action(a, wl, surf, di, shell);
    }
    let (cm, _, cd) = wl.get_clipboard();
    if cm != CLIP_MIME_FILE_COPY || cd != src_path.as_bytes() {
        pprintln!("[desktop-smoke] FAIL: file clipboard mismatch");
        return 1;
    }
    let dst_entries = read_dir_entries("/tmp/_desk_dst");
    shell
        .explorer
        .set_entries(String::from("/tmp/_desk_dst"), dst_entries);
    let p_acts = shell.handle_input(InputEvent::key(b'v' as u16, b'v', KEY_MOD_CTRL, true), 200);
    for a in p_acts {
        let _ = execute_action(a, wl, surf, di, shell);
    }
    let pasted = posix::read_file_to_string("/tmp/_desk_dst/_desk_src.txt").unwrap_or_default();
    let _ = posix::unlink("/tmp/_desk_dst/_desk_src.txt");
    let _ = posix::rmdir("/tmp/_desk_dst");
    let _ = posix::unlink(src_path);
    if pasted.as_bytes() != payload {
        pprintln!("[desktop-smoke] FAIL: pasted file content mismatch");
        return 1;
    }

    // 3. Populate root `/` listing + live telemetry and render `frames` Wayland frames.
    let root_entries = read_dir_entries("/");
    shell.explorer.set_entries(String::from("/"), root_entries);
    shell.mark_full_dirty();
    let mut last_seq = 0u64;
    let total_frames = opts.frames.max(1);
    for f in 0..total_frames {
        telemetry.update(&mut shell.metrics);
        if f > 0 {
            shell.mark_telemetry_dirty();
        }
        if f + 1 == total_frames {
            shell.start_menu_open = true;
            shell.mark_full_dirty();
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
        "[desktop-smoke] PASS logical={}x{} phys={}x{} scale={} rot={} gpu={} theme={} frames={} clipboard=ok file_copy_paste=ok net={}:{}",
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
        shell.metrics.net_ip
    );
    0
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut smoke = false;
    let mut cli_theme: Option<ThemeId> = None;
    let mut smoke_opts = SmokeOpts {
        frames: 3,
        hold_ms: 0,
        shot_path: None,
        vram_shot_path: None,
    };
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                pprintln!("Usage: desktop [--theme slate|amber|nord|forest|paper] [--smoke] [--frames N] [--hold-ms MS] [--screenshot PATH] [--vram-shot PATH]");
                pprintln!("  Launches the CorgOS Wayland desktop environment on gfxd.");
                pprintln!("  Keys: F1/Alt+Space=Start Menu, F2=Switch Window, F3=Cycle Theme, F4=Screenshot, Ctrl+C/X/V=Clipboard, Ctrl+Q=Exit");
                posix::exit(0);
            }
            "--theme" if i + 1 < args.len() => {
                cli_theme = ThemeId::from_name(&args[i + 1]);
                if cli_theme.is_none() {
                    pprintln!("desktop: unknown theme '{}' (options: slate, amber, nord, forest, paper)", args[i + 1]);
                    posix::exit(1);
                }
                i += 2;
            }
            "--smoke" => {
                smoke = true;
                i += 1;
            }
            "--frames" if i + 1 < args.len() => {
                smoke_opts.frames = args[i + 1].parse::<u32>().unwrap_or(3).clamp(1, 30);
                i += 2;
            }
            "--hold-ms" if i + 1 < args.len() => {
                smoke_opts.hold_ms = args[i + 1].parse::<u64>().unwrap_or(0).min(15_000);
                i += 2;
            }
            "--screenshot" if i + 1 < args.len() => {
                smoke_opts.shot_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--vram-shot" if i + 1 < args.len() => {
                smoke_opts.vram_shot_path = Some(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }

    let (wl, mut di) = match WlClient::connect() {
        Ok(v) => v,
        Err(e) => {
            pprintln!("desktop: cannot connect to gfxd: {e}");
            posix::exit(1);
        }
    };
    let mut surf = match wl.create_surface(di.logical_w, di.logical_h) {
        Ok(s) => Some(s),
        Err(e) => {
            pprintln!("desktop: cannot create Wayland surface: {e}");
            posix::exit(1);
        }
    };

    let mut shell = DesktopShell::new(di.logical_w as i32, di.logical_h as i32);
    let mut wp_cache = DesktopWallpaperCache::new();
    if let Some(t) = cli_theme {
        shell.set_theme(t);
    } else if let Ok(saved) = posix::read_file_to_string("/tmp/desktop.theme") {
        if let Some(t) = ThemeId::from_name(&saved) {
            shell.set_theme(t);
        }
    }
    let mut telemetry = TelemetryTracker::new(&di);
    telemetry.update(&mut shell.metrics);
    let root_entries = read_dir_entries("/");
    shell.explorer.set_entries(String::from("/"), root_entries);
    // Sync initial Wayland clipboard before Frame 1 so iteration 1 does not trigger a second draw.
    let (init_cm, init_cs, init_cd) = wl.get_clipboard();
    shell.clipboard.mime = init_cm;
    shell.clipboard.seq = init_cs;
    shell.clipboard.data = init_cd;

    if smoke {
        let o_uname = run_command_capture("uname -a", &wl);
        let o_bad = run_command_capture("demsg", &wl);
        let o_dmesg = run_command_capture("dmesg", &wl);
        let o_cat = run_command_capture("cat", &wl);
        if !o_uname.contains("CorgOS")
            || !o_bad.contains("command not found")
            || o_dmesg.is_empty()
            || o_cat.contains("timed out")
        {
            pprintln!(
                "[desktop-smoke] FAIL runner: uname='{}' bad='{}' dmesg={}B cat='{}'",
                o_uname.trim(),
                o_bad.trim(),
                o_dmesg.len(),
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

    let mut last_tick_ns = sys::clock_ns();
    loop {
        let mut wi = [EventWaitItem {
            cap: wl.wake_notif,
            kind: 0,
            user_data: 1,
            triggered_badge: 0,
        }];
        let _ = sys::event_wait(&mut wi, 1_000_000_000);

        let now_ns = sys::clock_ns();
        let now_ms = now_ns / 1_000_000;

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
            if ev.kind == INPUT_DISPLAY_CHANGED {
                if let Some(new_di) = wl.get_display_info() {
                    di = new_di;
                    // Create replacement surface before destroying old one so `gfxd` keeps
                    // display ownership and `wake_notif` registration uninterrupted.
                    if let Ok(new_s) = wl.create_surface(di.logical_w, di.logical_h) {
                        if let Some(old_s) = surf.replace(new_s) {
                            wl.destroy_surface(old_s);
                        }
                    }
                    shell.resize(di.logical_w as i32, di.logical_h as i32);
                    telemetry.refresh_display_badge(&di);
                    telemetry.update(&mut shell.metrics);
                    shell.explorer.status_msg = format!(
                        "Display switched: {}x{} ({})",
                        di.phys_w, di.phys_h, shell.metrics.gpu_badge
                    );
                    shell.mark_full_dirty();
                }
                continue;
            }
            if ev.kind == INPUT_KEY && ev.is_pressed() && ev.code == KEY_F4 {
                let _ = wl.capture_png(WL_CAPTURE_COMPOSITOR, "/tmp/screenshot.png");
                shell.explorer.status_msg = String::from("Saved /tmp/screenshot.png");
                shell.mark_window_dirty(WindowKind::FileExplorer);
                continue;
            }
            let acts = shell.handle_input(ev, now_ms);
            for act in acts {
                if execute_action(act, &wl, &mut surf, &di, &mut shell) {
                    exit_requested = true;
                    break;
                }
            }
            if exit_requested {
                break;
            }
        }
        if exit_requested {
            break;
        }

        // 1 Hz live telemetry update (time, CPU, Disk I/O, Network) — dirty only top bar + SysMon.
        if now_ns.saturating_sub(last_tick_ns) >= 1_000_000_000 {
            telemetry.update(&mut shell.metrics);
            last_tick_ns = now_ns;
            shell.mark_telemetry_dirty();
        }

        if shell.needs_redraw {
            if let Some(ref s) = surf {
                let _ = draw_and_commit(&wl, s, &mut shell, &mut wp_cache);
            }
        }
    }

    if let Some(s) = surf.take() {
        wl.destroy_surface(s);
    }
    posix::exit(0);
}
