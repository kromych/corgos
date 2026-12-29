//! Userspace hardware 2D graphics driver and Wayland-style compositor (`gfxd`).
//!
//! Hardware backends:
//! - Intel Gen9 / Gen9LP / Gen9.5 (`8086:5917` KBL-R UHD 620 on Dell XPS 13 9370,
//!   `8086:3185` GLK UHD 600 on GPD MicroPC, and additional SKL/APL/KBL/CFL/WHL IDs):
//!   BAR0 MMIO display pipe/plane discovery, Display Engine VBlank + FIFO-underrun MSI,
//!   two-phase VBlank-latched non-overlapping DDB carving (`PLANE_BUF_CFG_1` / `CUR_BUF_CFG`
//!   / `CUR_WM_0`) + BAR0 GGTT 64x64 ARGB8888 hardware cursor plane with automatic software
//!   cursor fallback on any FIFO underrun, and cached-RAM diff presentation into BAR2 VRAM.
//! - UEFI GOP linear framebuffer fallback for QEMU/KVM (`x86_64` & `aarch64`) with
//!   software arrow cursor compositing.
//! - Headless virtual `1280x720` compositor when booted without a framebuffer.
//!
//! Supports live screenshot capture (`WL_OP_CAPTURE_SCREENSHOT`) of either the logical
//! compositor backbuffer or direct physical BAR2/GOP VRAM readback.
//! Waits for Wayland, physical input, private HID IPC and optional VBlank.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use corgos_abi::boot::FB_ROTATE_0;
use corgos_abi::cap::{CapId, CapKind, CAP_PERF_READER, CAP_SELF_ASPACE};
use corgos_abi::input::{
    InputEvent, INPUT_DISPLAY_CHANGED, INPUT_KEY, KEY_BS, KEY_KP_ADD, KEY_KP_ENTER, KEY_KP_SUBTRACT,
};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{EINVAL, EIO, ENOMEM, ENOSYS, EPERM};
use corgos_abi::vm::VmPerms;
use corgos_audio::protocol::{AUDIO_OP_ADJUST_VOLUME, AUDIO_OP_TOGGLE_MUTE};
use corgos_gfx::blit::{
    build_arrow_cursor_64x64, DisplayGeometry, PixelOrder, Rect, Rotation,
};
use corgos_gfx::intel_ext::{
    disable_external_output, enable_external_output, enable_hpd_irq, max_pixel_clock_khz,
    probe_external_sink, read_hpd_live_mask, ActiveExternal, DdiPort, ExtProto, ProbedSink,
    SavedInternalPanel, BXT_PORT_PLL_ENABLE_A, DDI_BUF_CTL_BASE, EXT_FB_GGTT_BASE, EXT_PIPE,
    GEN8_DE_PORT_IER, GEN8_DE_PORT_IMR, GEN8_DE_PORT_ISR, HSW_PWR_WELL_CTL2, SDEIER, SDEIMR,
    SDEISR, SHOTPLUG_CTL, TRANS_DDI_FUNC_CTL_BASE,
};
use corgos_gfx::intel_gen9::{
    choose_cursor_ggtt_addr, lookup_intel_gpu, pipe_offset, transform_cursor_bitmap,
    transform_cursor_pos, ActivePipeInfo, Gen9Mmio, IntelGen, IntelGen9Display, CURSOR_DIM,
    CURSOR_PAGES, CUR_BUF_CFG_BASE, CUR_CTL_BASE, CUR_WM_0_BASE, EDP_PSR_CTL, GEN8_MASTER_IRQ,
    GEN9_BAR0_SIZE, PIPE_CONF_BASE, PLANE_BUF_CFG_1_BASE, PLANE_CTL_1_BASE, PLANE_SURF_1_BASE,
};
use corgos_gfx::wayland::{
    display_request_allowed, Compositor, WlDisplayInfo, MAX_CLIPBOARD_BYTES, WL_CAPTURE_COMPOSITOR,
    WL_CAPTURE_VRAM_LOGICAL, WL_CAPTURE_VRAM_RAW, WL_DISP_AUTO, WL_DISP_EXTERNAL,
    WL_DISP_INTERNAL, WL_DISP_SET_SCALE, WL_DISP_STATUS_TEXT, WL_DISP_TOGGLE,
    WL_HW_FLAG_EXTERNAL_ACTIVE,
    WL_HW_FLAG_EXT_DP, WL_HW_FLAG_EXT_HDMI, WL_HW_FLAG_HW_CURSOR, WL_HW_FLAG_INTEL_GEN9,
    WL_HW_FLAG_VBLANK_IRQ, WL_OP_CAPTURE_SCREENSHOT, WL_OP_CLIENT_ENTER, WL_OP_CLIENT_EXIT, WL_OP_COMMIT_SURFACE,
    WL_OP_CREATE_SURFACE, WL_OP_DESTROY_SURFACE, WL_OP_DISPLAY_CTRL, WL_OP_GET_CLIPBOARD, WL_OP_GET_DISPLAY_INFO,
    WL_OP_POLL_EVENT, WL_OP_QUERY_STATUS, WL_OP_REGISTER_WAKE, WL_OP_SET_CLIPBOARD,
    WL_OP_SET_SURFACE_POS, WL_SURFACE_FLAG_RAISE,
};
use corgos_servers::input_ring::{InputShmRing, INPUT_RING_CAP};
use corgos_servers::desktop_hid as hid;
use corgos_servers::{
    read_boot_config, signal_daemon_ready, AUDIO_HOTKEY_TIMEOUT_NS, SLOT_AUDIO_EP, SLOT_FB_MMIO,
    SLOT_HW_IRQ, SLOT_HW_REG, SLOT_INPUT_NOTIF, SLOT_INPUT_SHM, SLOT_SVC_EP,
};
use libcorgo::{heap, sys, uprintln};

const CAPTURE_CHUNK_MAX_PIXELS: usize = 16384; // 64 KiB
const CAPTURE_CHUNK_PAGES: u64 = 16;

struct RawGen9Mmio {
    base: usize,
    len: usize,
}

impl RawGen9Mmio {
    /// # Safety
    /// `base..base + len` must be a valid mapped Intel Gen9 BAR0 MMIO + GGTT region.
    unsafe fn new(base: usize, len: usize) -> Self {
        Self { base, len }
    }
}

impl Gen9Mmio for RawGen9Mmio {
    fn clock_ns(&self) -> u64 {
        sys::clock_ns()
    }

    fn read32(&self, offset: usize) -> u32 {
        if offset + 4 > self.len {
            return 0;
        }
        // SAFETY: `offset + 4 <= self.len` lies inside the mapped BAR0 MMIO window.
        unsafe { read_volatile((self.base + offset) as *const u32) }
    }

    fn write32(&mut self, offset: usize, val: u32) {
        if offset + 4 <= self.len {
            // SAFETY: `offset + 4 <= self.len` lies inside the mapped BAR0 MMIO window.
            unsafe { write_volatile((self.base + offset) as *mut u32, val) };
        }
    }

    fn read64(&self, offset: usize) -> u64 {
        if offset + 8 > self.len {
            return 0;
        }
        // SAFETY: `offset + 8 <= self.len` lies inside the mapped BAR0 GGTT window.
        unsafe { read_volatile((self.base + offset) as *const u64) }
    }

    fn write64(&mut self, offset: usize, val: u64) {
        if offset + 8 <= self.len {
            // SAFETY: `offset + 8 <= self.len` lies inside the mapped BAR0 GGTT window.
            unsafe { write_volatile((self.base + offset) as *mut u64, val) };
        }
    }
}

const MAX_EXT_FB_BYTES: u64 = 32 * 1024 * 1024;
const EXT_CURSOR_GGTT_ADDR: u32 = EXT_FB_GGTT_BASE + 0x0210_0000;

struct IntelBackend {
    mmio: RawGen9Mmio,
    disp: IntelGen9Display,
    internal_pipe_info: ActivePipeInfo,
    internal_cursor_ggtt: Option<u32>,
    cursor_phys: u64,
    cursor_va: u64,
    cursor_ggtt: Option<u32>,
    vblank_notif: Option<CapId>,
    saved_internal: SavedInternalPanel,
    ext_active: Option<ActiveExternal>,
    // While recovery is incomplete, ext_active is only a shutdown recipe.
    recovering: bool,
    ext_fb_cap: CapId,
    ext_fb_phys: u64,
    ext_fb_va: u64,
    ext_fb_pages: u64,
}

fn delay_us_sleep(us: u64) {
    sys::thread_sleep_ns(us.saturating_mul(1_000));
}

fn upload_cursor_bitmap(cursor_va: u64, rotation: Rotation, scale: u32) {
    if cursor_va == 0 {
        return;
    }
    let logical = build_arrow_cursor_64x64();
    let mut phys_bmp = [0u32; CURSOR_DIM * CURSOR_DIM];
    transform_cursor_bitmap(&logical, &mut phys_bmp, rotation, scale);
    // SAFETY: `cursor_va` maps `CURSOR_PAGES * 4096 = 16384` bytes (`64*64*4`) RW uncached.
    let dst =
        unsafe { core::slice::from_raw_parts_mut(cursor_va as *mut u32, CURSOR_DIM * CURSOR_DIM) };
    for (d, &s) in dst.iter_mut().zip(phys_bmp.iter()) {
        // SAFETY: `d` points inside the uncached DMA cursor buffer mapped by `init_intel_backend`.
        unsafe { write_volatile(d as *mut u32, s) };
    }
}

struct MappedSurface {
    shm_cap: CapId,
    va: u64,
    pages: u64,
    len_u32: usize,
}

#[inline]
fn wc_fence() {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `sfence` is a non-privileged architectural store-buffer flush for WC memory.
    unsafe {
        core::arch::asm!("sfence", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `dmb ishst` orders prior stores to display memory without side effects.
    unsafe {
        core::arch::asm!("dmb ishst", options(nostack, preserves_flags));
    }
}

/// Diff `src` against the cached RAM shadow `prev` and blit only changed pixels/tiles
/// to physical VRAM using Write-Combining burst copies. Eliminates full-screen VRAM
/// rewrites on incremental clock/telemetry/menu updates.
fn present_diff_to_vram(
    fb_va: u64,
    src: &[u32],
    prev: &mut [u32],
    force_full: bool,
    geom: &DisplayGeometry,
    damage: Rect,
) -> u64 {
    if fb_va == 0 {
        return 0;
    }
    let r = damage.intersect(geom.logical_bounds());
    if r.is_empty() {
        return 0;
    }
    let lw = geom.logical_w as usize;
    let pw = geom.phys_w as usize;
    let ph = geom.phys_h as usize;
    let pstride = geom.phys_stride as usize;
    let x0 = r.x as usize;
    let y0 = r.y as usize;
    let x1 = r.x2() as usize;
    let y1 = r.y2() as usize;
    let base = fb_va as *mut u32;
    let mut written = 0u64;

    match (geom.rotation, geom.scale, geom.order) {
        (Rotation::Deg0, 1, PixelOrder::Bgrx) => {
            if force_full {
                let n = x1 - x0;
                for y in y0..y1 {
                    let s_off = y * lw + x0;
                    let d_off = y * pstride + x0;
                    prev[s_off..s_off + n].copy_from_slice(&src[s_off..s_off + n]);
                    // SAFETY: `y < ph` and `x0 + n <= pw <= pstride` lie within mapped WC VRAM.
                    unsafe {
                        core::ptr::copy_nonoverlapping(src.as_ptr().add(s_off), base.add(d_off), n);
                    }
                    written += n as u64;
                }
            } else {
                for y in y0..y1 {
                    let row = y * lw;
                    let mut x = x0;
                    while x < x1 {
                        if src[row + x] == prev[row + x] {
                            x += 1;
                            continue;
                        }
                        let rs = x;
                        while x < x1 && src[row + x] != prev[row + x] {
                            prev[row + x] = src[row + x];
                            x += 1;
                        }
                        let n = x - rs;
                        let d_off = y * pstride + rs;
                        let s_off = row + rs;
                        // SAFETY: `y < ph` and `rs + n <= pw <= pstride` lie within mapped WC VRAM.
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                src.as_ptr().add(s_off),
                                base.add(d_off),
                                n,
                            );
                        }
                        written += n as u64;
                    }
                }
            }
            wc_fence();
        }
        (Rotation::Deg0, 2, order) => {
            // Write-Combining scanline-buffered 2x2 HiDPI blit: expands each changed logical
            // run in L1 cache and writes contiguous bursts to row `2*y` and row `2*y+1`.
            let mut row_buf = [0u32; 4096];
            for y in y0..y1 {
                let py0 = y * 2;
                let py1 = py0 + 1;
                if py1 >= ph {
                    break;
                }
                let row = y * lw;
                let d0 = py0 * pstride;
                let d1 = py1 * pstride;
                let mut x = x0;
                while x < x1 {
                    if !force_full && src[row + x] == prev[row + x] {
                        x += 1;
                        continue;
                    }
                    let rs = x;
                    while x < x1 && (force_full || src[row + x] != prev[row + x]) && (x - rs) < 2048
                    {
                        let pix = src[row + x];
                        prev[row + x] = pix;
                        let c = order.convert(pix);
                        let bi = (x - rs) * 2;
                        row_buf[bi] = c;
                        row_buf[bi + 1] = c;
                        x += 1;
                    }
                    let n2 = (x - rs) * 2;
                    let px = rs * 2;
                    // SAFETY: `px + n2 <= pw <= pstride` and `py1 < ph` lie inside mapped WC VRAM.
                    unsafe {
                        core::ptr::copy_nonoverlapping(row_buf.as_ptr(), base.add(d0 + px), n2);
                        core::ptr::copy_nonoverlapping(row_buf.as_ptr(), base.add(d1 + px), n2);
                    }
                    written += (n2 * 2) as u64;
                }
            }
            wc_fence();
        }
        (Rotation::Cw90, 1, order) => {
            // 8x8 cache-tiled CW90 diff blit into Write-Combining VRAM.
            let mut tile = [0u32; 64];
            let mut by = y0;
            while by < y1 {
                let th = (y1 - by).min(8);
                let mut bx = x0;
                while bx < x1 {
                    let tw = (x1 - bx).min(8);
                    let mut dirty_tile = force_full;
                    if !dirty_tile {
                        'chk: for ty in 0..th {
                            let s_base = (by + ty) * lw + bx;
                            for tx in 0..tw {
                                if src[s_base + tx] != prev[s_base + tx] {
                                    dirty_tile = true;
                                    break 'chk;
                                }
                            }
                        }
                    }
                    if dirty_tile {
                        for ty in 0..th {
                            let s_base = (by + ty) * lw + bx;
                            let dst_col = th - 1 - ty;
                            for tx in 0..tw {
                                let pix = src[s_base + tx];
                                prev[s_base + tx] = pix;
                                tile[tx * 8 + dst_col] = order.convert(pix);
                            }
                        }
                        let px_start = pw - (by + th);
                        for tx in 0..tw {
                            let py = bx + tx;
                            let d_off = py * pstride + px_start;
                            // SAFETY: `py < ph` and `px_start + th <= pw <= pstride` lie within WC VRAM.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    tile.as_ptr().add(tx * 8),
                                    base.add(d_off),
                                    th,
                                );
                            }
                        }
                        written += (tw * th) as u64;
                    }
                    bx += 8;
                }
                by += 8;
            }
            wc_fence();
        }
        _ => {
            let s = geom.scale as usize;
            for ly in y0..y1 {
                for lx in x0..x1 {
                    let idx = ly * lw + lx;
                    let pix = src[idx];
                    if !force_full && pix == prev[idx] {
                        continue;
                    }
                    prev[idx] = pix;
                    let c = geom.order.convert(pix);
                    for dy in 0..s {
                        for dx in 0..s {
                            let sx = lx * s + dx;
                            let sy = ly * s + dy;
                            let (px, py) = match geom.rotation {
                                Rotation::Deg0 => (sx, sy),
                                Rotation::Cw90 => (pw - 1 - sy, sx),
                                Rotation::Deg180 => (pw - 1 - sx, ph - 1 - sy),
                                Rotation::Cw270 => (sy, ph - 1 - sx),
                            };
                            if px < pw && py < ph {
                                // SAFETY: `px < pw <= pstride` and `py < ph` lie inside VRAM.
                                unsafe { write_volatile(base.add(py * pstride + px), c) };
                                written += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    written
}

/// Convert a physical VRAM pixel back to `0xFFRRGGBB`.
#[inline]
fn vram_pixel_to_argb(raw: u32, order: PixelOrder) -> u32 {
    match order {
        PixelOrder::Bgrx => 0xFF00_0000 | (raw & 0x00FF_FFFF),
        PixelOrder::Rgbx => {
            let b = (raw >> 16) & 0xFF;
            let g = (raw >> 8) & 0xFF;
            let r = raw & 0xFF;
            0xFF00_0000 | (r << 16) | (g << 8) | b
        }
    }
}

/// Serve `WL_OP_CAPTURE_SCREENSHOT` in 16384-pixel (64 KiB) chunks from either the
/// compositor backbuffer or direct physical BAR2/GOP VRAM `read_volatile` readback.
#[allow(clippy::too_many_arguments)]
fn handle_capture_screenshot(
    source: u64,
    pixel_offset: usize,
    max_pixels: usize,
    cap0: CapId,
    capture_va: u64,
    fb_va: u64,
    comp: &Compositor,
    geom: &DisplayGeometry,
) -> IpcMsg {
    let mut reply = IpcMsg::default();
    let req_n = max_pixels.min(CAPTURE_CHUNK_MAX_PIXELS);
    if cap0 == 0 || req_n == 0 {
        reply.words[0] = (-EINVAL as i64) as u64;
        return reply;
    }

    let (cap_w, cap_h) = match source {
        WL_CAPTURE_COMPOSITOR => (geom.logical_w, geom.logical_h),
        WL_CAPTURE_VRAM_LOGICAL => {
            if fb_va == 0 {
                return reply;
            }
            (geom.logical_w, geom.logical_h)
        }
        WL_CAPTURE_VRAM_RAW => {
            if fb_va == 0 {
                return reply;
            }
            (geom.phys_w, geom.phys_h)
        }
        _ => {
            reply.words[0] = (-EINVAL as i64) as u64;
            return reply;
        }
    };

    let total = (cap_w as usize).saturating_mul(cap_h as usize);
    reply.words[1] = (cap_w as u64) | ((cap_h as u64) << 32);
    reply.words[2] = total as u64;
    if pixel_offset >= total {
        reply.words[0] = 0;
        return reply;
    }
    let count = (total - pixel_offset).min(req_n);
    if sys::vm_map(
        CAP_SELF_ASPACE,
        cap0,
        capture_va,
        VmPerms::READ | VmPerms::WRITE,
        CAPTURE_CHUNK_PAGES,
    )
    .is_err()
    {
        reply.words[0] = (-ENOMEM as i64) as u64;
        return reply;
    }

    // SAFETY: `capture_va` maps `CAPTURE_CHUNK_PAGES * 4096 = 65536` bytes (`>= count * 4`) RW.
    let dst = unsafe { core::slice::from_raw_parts_mut(capture_va as *mut u32, count) };
    let base = fb_va as *const u32;
    let pw = geom.phys_w as usize;
    let ph = geom.phys_h as usize;
    let pstride = geom.phys_stride as usize;
    let lw = geom.logical_w as usize;
    let s = geom.scale as usize;

    match source {
        WL_CAPTURE_COMPOSITOR => {
            dst.copy_from_slice(&comp.backbuffer[pixel_offset..pixel_offset + count]);
        }
        WL_CAPTURE_VRAM_LOGICAL => {
            for (i, slot) in dst.iter_mut().enumerate() {
                let idx = pixel_offset + i;
                let lx = idx % lw;
                let ly = idx / lw;
                let sx = lx * s;
                let sy = ly * s;
                let (px, py) = match geom.rotation {
                    Rotation::Deg0 => (sx, sy),
                    Rotation::Cw90 => (pw - 1 - sy, sx),
                    Rotation::Deg180 => (pw - 1 - sx, ph - 1 - sy),
                    Rotation::Cw270 => (sy, ph - 1 - sx),
                };
                if px < pw && py < ph {
                    // SAFETY: `px < pw <= pstride` and `py < ph` lie within mapped VRAM.
                    let raw = unsafe { read_volatile(base.add(py * pstride + px)) };
                    *slot = vram_pixel_to_argb(raw, geom.order);
                } else {
                    *slot = 0xFF00_0000;
                }
            }
        }
        WL_CAPTURE_VRAM_RAW => {
            for (i, slot) in dst.iter_mut().enumerate() {
                let idx = pixel_offset + i;
                let px = idx % pw;
                let py = idx / pw;
                // SAFETY: `px < pw <= pstride` and `py < ph` lie within mapped VRAM.
                let raw = unsafe { read_volatile(base.add(py * pstride + px)) };
                *slot = vram_pixel_to_argb(raw, geom.order);
            }
        }
        _ => {}
    }

    let _ = sys::vm_unmap(CAP_SELF_ASPACE, capture_va, CAPTURE_CHUNK_PAGES);
    reply.words[0] = count as u64;
    reply
}

fn format_proc_gfx(
    geom: &DisplayGeometry,
    intel: Option<&IntelBackend>,
    comp: &Compositor,
    fb_phys: u64,
    fb_va: u64,
    vram_pixels_written: u64,
    display_acquired: bool,
) -> String {
    if let Some(ig) = intel {
        let pipe_ch = match ig.disp.pipe_info.pipe {
            0 => 'A',
            1 => 'B',
            _ => 'C',
        };
        let off = pipe_offset(ig.disp.pipe_info.pipe);
        let frm = ig.disp.read_frame_count(&ig.mmio);
        let p_ctl = ig.mmio.read32(PLANE_CTL_1_BASE + off);
        let p_surf = ig.mmio.read32(PLANE_SURF_1_BASE + off);
        let p_ddb = ig.mmio.read32(PLANE_BUF_CFG_1_BASE + off);
        let c_ctl = ig.mmio.read32(CUR_CTL_BASE + off);
        let c_ddb = ig.mmio.read32(CUR_BUF_CFG_BASE + off);
        let c_wm0 = ig.mmio.read32(CUR_WM_0_BASE + off);
        let psr = ig.mmio.read32(EDP_PSR_CTL);
        let hpd_live = read_hpd_live_mask(&ig.mmio, ig.disp.gpu.gen);
        let shotplug = ig.mmio.read32(SHOTPLUG_CTL);
        let master_irq = ig.mmio.read32(GEN8_MASTER_IRQ);
        let (hp_isr, hp_imr, hp_ier) = if ig.disp.gpu.gen == IntelGen::Gen9Lp {
            (
                ig.mmio.read32(GEN8_DE_PORT_ISR),
                ig.mmio.read32(GEN8_DE_PORT_IMR),
                ig.mmio.read32(GEN8_DE_PORT_IER),
            )
        } else {
            (
                ig.mmio.read32(SDEISR),
                ig.mmio.read32(SDEIMR),
                ig.mmio.read32(SDEIER),
            )
        };
        let ddi_b_buf = ig.mmio.read32(DDI_BUF_CTL_BASE + DdiPort::B.idx() * 0x100);
        let pll_b = ig.mmio.read32(BXT_PORT_PLL_ENABLE_A + DdiPort::B.idx() * 4);
        let pw2 = ig.mmio.read32(HSW_PWR_WELL_CTL2);
        let pipe_b_off = pipe_offset(EXT_PIPE);
        let trans_ddi_b = ig.mmio.read32(TRANS_DDI_FUNC_CTL_BASE + pipe_b_off);
        let pipe_conf_b = ig.mmio.read32(PIPE_CONF_BASE + pipe_b_off);
        let output_desc = if ig.recovering {
            String::from("recovery unconfirmed, scanout DMA retained")
        } else if let Some(ref ext) = ig.ext_active {
            format!(
                "external {} {} ({} {}x{}@{}Hz)",
                ext.proto.label(),
                ext.port.name(),
                ext.monitor_name,
                ext.mode.width,
                ext.mode.height,
                ext.mode.refresh_hz
            )
        } else {
            String::from("internal")
        };
        format!(
            "driver: intel_gen9\ndevice: {} (8086:{:04x})\noutput: {}\nhpd_live: {:#x} (DDI-B={} DDI-C={} DDI-D={})\next_regs: shotplug={:#010x} master={:#010x} hp_isr={:#010x} hp_imr={:#010x} hp_ier={:#010x} pw2={:#010x} pll_b={:#010x} ddi_b={:#010x} trans_b={:#010x} pipe_b={:#010x}\npipe: {}\nphys: {}x{} stride={}\nlogical: {}x{} scale={} rotate={}\nfb_phys: {:#x} fb_mapped: {}\nplane_ctl: {:#010x} plane_surf: {:#010x} plane_ddb: {:#010x}\ncur_ctl: {:#010x} cur_ddb: {:#010x} cur_wm0: {:#010x} psr_ctl: {:#010x}\nhw_cursor: {} active: {}\nvblank_irq: {} vblank_count: {} fifo_underruns: {}\npipe_frmcount: {}\nsurfaces: {} frames_composited: {} vram_px: {}\nacquired: {}\n",
            ig.disp.gpu.name,
            ig.disp.gpu.device_id,
            output_desc,
            hpd_live,
            if (hpd_live & DdiPort::B.bit()) != 0 { "connected" } else { "disconnected" },
            if (hpd_live & DdiPort::C.bit()) != 0 { "connected" } else { "disconnected" },
            if (hpd_live & DdiPort::D.bit()) != 0 { "connected" } else { "disconnected" },
            shotplug,
            master_irq,
            hp_isr,
            hp_imr,
            hp_ier,
            pw2,
            pll_b,
            ddi_b_buf,
            trans_ddi_b,
            pipe_conf_b,
            pipe_ch,
            geom.phys_w,
            geom.phys_h,
            geom.phys_stride,
            geom.logical_w,
            geom.logical_h,
            geom.scale,
            geom.rotation.label(),
            fb_phys,
            if fb_va != 0 { "yes" } else { "no" },
            p_ctl,
            p_surf,
            p_ddb,
            c_ctl,
            c_ddb,
            c_wm0,
            psr,
            if ig.cursor_ggtt.is_some() { "yes" } else { "no" },
            if ig.disp.hw_cursor_visible { "yes" } else { "no" },
            if ig.disp.vblank_enabled { "yes" } else { "no" },
            ig.disp.vblank_count,
            ig.disp.fifo_underruns,
            frm,
            comp.active_surface_count(),
            comp.frames_composited,
            vram_pixels_written,
            if display_acquired { "yes" } else { "no" },
        )
    } else if fb_phys != 0 {
        format!(
            "driver: uefi_gop\ndevice: Linear Framebuffer\nphys: {}x{} stride={}\nlogical: {}x{} scale={} rotate={}\nfb_phys: {:#x} fb_mapped: {}\nhw_cursor: no\nvblank_irq: no\nsurfaces: {} frames_composited: {} vram_px: {}\nacquired: {}\n",
            geom.phys_w,
            geom.phys_h,
            geom.phys_stride,
            geom.logical_w,
            geom.logical_h,
            geom.scale,
            geom.rotation.label(),
            fb_phys,
            if fb_va != 0 { "yes" } else { "no" },
            comp.active_surface_count(),
            comp.frames_composited,
            vram_pixels_written,
            if display_acquired { "yes" } else { "no" },
        )
    } else {
        format!(
            "driver: virtual\ndevice: Headless Compositor\nlogical: {}x{} scale={} rotate={}\nsurfaces: {} frames_composited: {}\nacquired: {}\n",
            geom.logical_w,
            geom.logical_h,
            geom.scale,
            geom.rotation.label(),
            comp.active_surface_count(),
            comp.frames_composited,
            if display_acquired { "yes" } else { "no" },
        )
    }
}

fn init_intel_backend(
    pci_dev_id: u16,
    has_irq: bool,
    target_cpu: u32,
    geom: &DisplayGeometry,
    fb_bytes: u32,
    aperture_bytes: u32,
) -> Option<IntelBackend> {
    let gpu = lookup_intel_gpu(0x8086, pci_dev_id)?;
    let bar0_pages = (GEN9_BAR0_SIZE / 4096) as u64;
    let bar0_va = heap::reserve_va_range(GEN9_BAR0_SIZE as u64);
    sys::mmio_map(CAP_SELF_ASPACE, SLOT_HW_REG, bar0_va, bar0_pages).ok()?;
    // SAFETY: `bar0_va..bar0_va + GEN9_BAR0_SIZE` maps BAR0 GTTMMADR exclusively for `gfxd`.
    let mut mmio = unsafe { RawGen9Mmio::new(bar0_va as usize, GEN9_BAR0_SIZE) };
    let mut disp = IntelGen9Display::probe(gpu, &mmio)?;

    let internal_pipe_info = disp.pipe_info;
    let mut cursor_phys = 0u64;
    let mut cursor_va = 0u64;
    let mut cursor_ggtt = None;
    if let Ok((cur_cap, cur_pa)) = sys::dma_alloc(CURSOR_PAGES) {
        let cur_va = heap::reserve_va_range((CURSOR_PAGES * 4096) as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            cur_cap,
            cur_va,
            VmPerms::READ | VmPerms::WRITE | VmPerms::UNCACHED,
            CURSOR_PAGES as u64,
        )
        .is_ok()
        {
            upload_cursor_bitmap(cur_va, geom.rotation, geom.scale);
            cursor_phys = cur_pa;
            cursor_va = cur_va;
            cursor_ggtt = choose_cursor_ggtt_addr(
                disp.pipe_info.plane_surf_ggtt,
                fb_bytes,
                aperture_bytes.max(64 * 1024 * 1024),
            );
        }
    }

    let vblank_notif = if has_irq {
        if let Ok(notif) = sys::cap_create(CapKind::Notification, 0, 0, 0) {
            if sys::irq_bind(SLOT_HW_IRQ, notif, 1, target_cpu).is_ok() {
                disp.enable_vblank_irq(&mut mmio);
                enable_hpd_irq(&mut mmio, gpu.gen);
                Some(notif)
            } else {
                let _ = sys::cap_delete(notif);
                None
            }
        } else {
            None
        }
    } else {
        enable_hpd_irq(&mut mmio, gpu.gen);
        None
    };

    Some(IntelBackend {
        mmio,
        disp,
        internal_pipe_info,
        internal_cursor_ggtt: cursor_ggtt,
        cursor_phys,
        cursor_va,
        cursor_ggtt,
        vblank_notif,
        saved_internal: SavedInternalPanel::default(),
        ext_active: None,
        recovering: false,
        ext_fb_cap: 0,
        ext_fb_phys: 0,
        ext_fb_va: 0,
        ext_fb_pages: 0,
    })
}

struct ServerState {
    geom: DisplayGeometry,
    fb_phys: u64,
    fb_va: u64,
    internal_geom: DisplayGeometry,
    internal_fb_phys: u64,
    internal_fb_va: u64,
    force_internal: bool,
    user_scale: Option<u32>,
    has_audio: bool,
    input_ring: Option<InputShmRing>,
    wireless: hid::Seat,
    lock_epoch: u32,
    keys_down: [bool; KEY_KP_ENTER as usize + 1],
    intel: Option<IntelBackend>,
    comp: Compositor,
    prev_vram: Vec<u32>,
    vram_valid: bool,
    backbuffer_stale: bool,
    vram_pixels_written: u64,
    surfaces: BTreeMap<u32, MappedSurface>,
    client_wake_notif: Option<CapId>,
    client_badge: u64,
    display_acquired: bool,
    scratch_va: u64,
    capture_va: u64,
}

impl ServerState {
    fn screen(&self) -> hid::Screen {
        hid::Screen {
            now: sys::clock_ns(),
            vt: self.input_ring.map_or(usize::MAX, |r| r.console_vt()),
            epoch: self.input_ring.map_or(1, |r| r.console_lock_epoch()),
            client: self.client_badge != 0,
            active: self.display_acquired && self.input_ring.is_some_and(|r| r.is_gfx_active()),
        }
    }

    fn notify_seat(&self) {
        if let Some(wn) = self.client_wake_notif {
            let _ = sys::notify_signal(wn, 1);
        }
    }

    fn update_cursor(&mut self) {
        if !self.display_acquired || self.console_locked() {
            return;
        }
        if self.comp.hw_cursor {
            if let Some(ref mut ig) = self.intel {
                let (px, py) = transform_cursor_pos(
                    self.comp.cursor_x,
                    self.comp.cursor_y,
                    self.geom.phys_w,
                    self.geom.phys_h,
                    self.geom.rotation,
                    self.geom.scale,
                );
                ig.disp.move_hw_cursor(&mut ig.mmio, px, py);
            }
        } else {
            self.composite_and_present();
        }
    }

    fn handle_wireless(&mut self, msg: IpcMsg, reply_cap: CapId) {
        let before = (self.comp.cursor_x, self.comp.cursor_y);
        let mut reply = IpcMsg::default();
        for &cap in msg.caps.iter().take(msg.cap_count as usize) {
            let _ = sys::cap_delete(cap);
        }
        let screen = self.screen();
        match self.wireless.handle(&msg, screen, &mut self.comp, &self.keys_down) {
            Ok(id) => reply.words[1] = id,
            Err(error) => reply.words[0] = error as u64,
        }
        let _ = sys::ipc_reply(reply_cap, &reply);
        if before != (self.comp.cursor_x, self.comp.cursor_y) {
            self.update_cursor();
        }
        if msg.tag != hid::PING && !self.console_locked() {
            self.notify_seat();
        }
    }

    fn console_locked(&self) -> bool {
        // Without the shared page we cannot safely take over the text VT.
        self.input_ring.is_none_or(|ring| ring.console_locked())
    }

    /// The private text VT temporarily owns scanout. Surface mappings and the
    /// authorized client survive, but a client exit during the lock is final.
    fn sync_console_lock(&mut self) {
        let screen = self.screen();
        if self.wireless.expire(screen, &mut self.comp, &self.keys_down) {
            self.notify_seat();
        }
        let Some(ring) = self.input_ring else { return };
        let epoch = ring.console_lock_epoch();
        if epoch == self.lock_epoch {
            return;
        }
        self.lock_epoch = epoch;
        if self.wireless.lock_changed() && epoch & 1 == 0 {
            self.notify_seat();
        }
        self.comp.seat_events.retain(|ev| ev.kind == INPUT_DISPLAY_CHANGED);
        self.comp.cursor_buttons = 0;
        self.keys_down.fill(false);
        if epoch & 1 != 0 {
            self.release_display();
            // Unplugging an external monitor restores the integrated panel
            // before fbcon can repaint it. Erase its old, inactive scanout.
            if self.internal_fb_va != 0 && self.internal_fb_va != self.fb_va {
                let pixels = self.internal_geom.phys_stride as usize
                    * self.internal_geom.phys_h as usize;
                // SAFETY: _start keeps the entire stride * height GOP mapping
                // writable for the lifetime of gfxd, including while inactive.
                unsafe { core::ptr::write_bytes(self.internal_fb_va as *mut u32, 0, pixels) }
                wc_fence();
            }
        } else if !self.display_acquired && self.client_badge != 0 && !self.surfaces.is_empty() {
            let resized = !self.comp.seat_events.is_empty();
            self.acquire_display();
            self.composite_and_present();
            if resized {
                self.notify_display_changed();
            }
        }
    }

    fn acquire_display(&mut self) {
        if self.display_acquired || self.console_locked() {
            return;
        }
        self.display_acquired = true;
        self.vram_valid = false;
        self.backbuffer_stale = false;
        let _ = sys::fb_console_set_suspended(CAP_PERF_READER, true);
        if let Some(ring) = self.input_ring {
            // Discard stale input before routing new events, with bounded work.
            for _ in 0..INPUT_RING_CAP {
                if ring.pop().is_none() {
                    break;
                }
            }
            ring.set_gfx_active(true);
        }
        let mut hw_cur_ok = false;
        if let Some(ref mut ig) = self.intel {
            if let Some(ggtt) = ig.cursor_ggtt {
                if ig.cursor_phys != 0 {
                    let (px, py) = transform_cursor_pos(
                        self.comp.cursor_x,
                        self.comp.cursor_y,
                        self.geom.phys_w,
                        self.geom.phys_h,
                        self.geom.rotation,
                        self.geom.scale,
                    );
                    hw_cur_ok = ig.disp.enable_hw_cursor(
                        &mut ig.mmio,
                        ig.cursor_phys,
                        ggtt,
                        px,
                        py,
                        delay_us_sleep,
                    );
                }
            }
        }
        self.comp.hw_cursor = hw_cur_ok;
        // Drop stale console key-release events (e.g. shell Enter release) so newly launched
        // Wayland clients do not receive a spurious wake and double-redraw at startup.
        self.comp.seat_events.clear();
        self.comp.cursor_buttons = 0;
        self.keys_down.fill(false);
        self.comp.damage.mark_all(self.geom.logical_bounds());
    }

    fn release_display(&mut self) {
        if let Some(ring) = self.input_ring {
            // While locked, is_gfx_active() is false regardless. Keep the
            // intended route so unlock can't send desktop keys to the shell.
            ring.set_gfx_active(!self.surfaces.is_empty());
        }
        if !self.display_acquired {
            return;
        }
        self.display_acquired = false;
        self.vram_valid = false;
        self.backbuffer_stale = false;
        if let Some(ref mut ig) = self.intel {
            ig.disp.disable_hw_cursor(&mut ig.mmio);
        }
        let _ = sys::fb_console_set_suspended(CAP_PERF_READER, false);
    }

    /// All mapped surfaces belong to the single authorized client.
    fn remove_surfaces(&mut self, id: Option<u32>) -> usize {
        let before = self.surfaces.len();
        self.surfaces.retain(|&sid, ms| {
            if id.is_some_and(|id| id != sid) {
                return true;
            }
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, ms.va, ms.pages);
            heap::release_va_range(ms.va, ms.pages * 4096);
            let _ = sys::cap_delete(ms.shm_cap);
            self.comp.destroy_surface(sid);
            false
        });
        let removed = before - self.surfaces.len();
        if removed > 0 {
            if self.surfaces.is_empty() {
                self.wireless.end_client();
                self.comp.seat_events.clear();
                self.comp.cursor_buttons = 0;
                if let Some(wn) = self.client_wake_notif.take() {
                    let _ = sys::notify_signal(wn, 1);
                    let _ = sys::cap_delete(wn);
                }
                self.release_display();
            } else if self.display_acquired {
                self.composite_and_present();
            }
        }
        removed
    }

    fn composite_and_present(&mut self) {
        if self.console_locked() {
            return;
        }
        // Direct single-opaque-surface Write-Combining fast path: bypasses `comp.backbuffer`
        // and `prev_vram` diffing when one opaque surface covers the entire damage rect on
        // 1x/2x Deg0 or 1x CW90 BGRX scanouts with hardware cursor active.
        if self.display_acquired
            && self.fb_va != 0
            && self.comp.hw_cursor
            && self.geom.order == PixelOrder::Bgrx
            && ((self.geom.rotation == Rotation::Deg0 && matches!(self.geom.scale, 1 | 2))
                || (self.geom.rotation == Rotation::Cw90 && self.geom.scale == 1))
            && self.comp.surfaces.len() == 1
        {
            let s = &self.comp.surfaces[0];
            if s.opaque && s.committed {
                let s_rect = s.rect();
                let s_id = s.id;
                let sw = s.w as usize;
                let sh = s.h as usize;
                let sx = s.x;
                let sy = s.y;
                if let Some(ms) = self.surfaces.get(&s_id) {
                    if ms.len_u32 >= sw.saturating_mul(sh) {
                        let dirty = if !self.vram_valid {
                            let _ = self.comp.damage.take();
                            self.geom.logical_bounds()
                        } else {
                            self.comp.damage.take().intersect(self.geom.logical_bounds())
                        };
                        if dirty.is_empty() {
                            return;
                        }
                        if s_rect.intersect(dirty) == dirty {
                            let pstride = self.geom.phys_stride as usize;
                            let base = self.fb_va as *mut u32;
                            let src_base = ms.va as *const u32;
                            let copy_w = dirty.w as usize;
                            let lx = (dirty.x - sx) as usize;
                            if self.geom.rotation == Rotation::Cw90 {
                                // Direct 8x8 tiled CW90 WC burst blit (GPD MicroPC internal 720x1280).
                                let pw = self.geom.phys_w as usize;
                                let x0 = dirty.x as usize;
                                let y0 = dirty.y as usize;
                                let x1 = dirty.x2() as usize;
                                let y1 = dirty.y2() as usize;
                                let mut tile = [0u32; 64];
                                let mut by = y0;
                                while by < y1 {
                                    let th = (y1 - by).min(8);
                                    let mut bx = x0;
                                    while bx < x1 {
                                        let tw = (x1 - bx).min(8);
                                        for ty in 0..th {
                                            let s_off = ((by + ty) - (sy as usize)) * sw
                                                + (bx - (sx as usize));
                                            let dst_col = th - 1 - ty;
                                            for tx in 0..tw {
                                                // SAFETY: `dirty` lies within `s_rect` (`ms.len_u32 >= sw * sh`).
                                                tile[tx * 8 + dst_col] =
                                                    unsafe { *src_base.add(s_off + tx) };
                                            }
                                        }
                                        let px_start = pw - (by + th);
                                        for tx in 0..tw {
                                            let py = bx + tx;
                                            let d_off = py * pstride + px_start;
                                            // SAFETY: `py < phys_h` and `px_start + th <= pw <= pstride` in WC VRAM.
                                            unsafe {
                                                core::ptr::copy_nonoverlapping(
                                                    tile.as_ptr().add(tx * 8),
                                                    base.add(d_off),
                                                    th,
                                                );
                                            }
                                        }
                                        bx += 8;
                                    }
                                    by += 8;
                                }
                                wc_fence();
                                self.vram_valid = true;
                                self.backbuffer_stale = true;
                                self.comp.frames_composited =
                                    self.comp.frames_composited.wrapping_add(1);
                                self.vram_pixels_written = self
                                    .vram_pixels_written
                                    .saturating_add((dirty.w as u64) * (dirty.h as u64));
                                return;
                            } else if self.geom.scale == 1 {
                                for gy in dirty.y..dirty.y2() {
                                    let ly = (gy - sy) as usize;
                                    let s_off = ly * sw + lx;
                                    let d_off = (gy as usize) * pstride + (dirty.x as usize);
                                    // SAFETY: `dirty` is clipped to both `s_rect` and `logical_bounds`,
                                    // `ms.va` maps `sw * sh` readable u32s, and `base` maps WC VRAM.
                                    unsafe {
                                        core::ptr::copy_nonoverlapping(
                                            src_base.add(s_off),
                                            base.add(d_off),
                                            copy_w,
                                        );
                                    }
                                }
                                wc_fence();
                                self.vram_valid = true;
                                self.backbuffer_stale = true;
                                self.comp.frames_composited =
                                    self.comp.frames_composited.wrapping_add(1);
                                self.vram_pixels_written = self
                                    .vram_pixels_written
                                    .saturating_add((dirty.w as u64) * (dirty.h as u64));
                                return;
                            } else if self.geom.scale >= 2
                                && self.geom.scale <= 4
                                && copy_w.saturating_mul(self.geom.scale as usize) <= 4096
                            {
                                let s = self.geom.scale as usize;
                                let mut row_buf = [0u32; 4096];
                                let ph = self.geom.phys_h as usize;
                                let px = (dirty.x as usize) * s;
                                let ns = copy_w * s;
                                for gy in dirty.y..dirty.y2() {
                                    let py0 = (gy as usize) * s;
                                    if py0 + s > ph {
                                        break;
                                    }
                                    let ly = (gy - sy) as usize;
                                    let s_off = ly * sw + lx;
                                    // SAFETY: `s_off + copy_w <= sw * sh <= ms.len_u32`.
                                    let s_row = unsafe {
                                        core::slice::from_raw_parts(src_base.add(s_off), copy_w)
                                    };
                                    for (i, &c) in s_row.iter().enumerate() {
                                        let bi = i * s;
                                        for k in 0..s {
                                            row_buf[bi + k] = c;
                                        }
                                    }
                                    // SAFETY: `px + ns <= phys_w <= pstride` and `py0 + s <= ph` inside WC VRAM.
                                    unsafe {
                                        for dy in 0..s {
                                            core::ptr::copy_nonoverlapping(
                                                row_buf.as_ptr(),
                                                base.add((py0 + dy) * pstride + px),
                                                ns,
                                            );
                                        }
                                    }
                                }
                                wc_fence();
                                self.vram_valid = true;
                                self.backbuffer_stale = true;
                                self.comp.frames_composited =
                                    self.comp.frames_composited.wrapping_add(1);
                                self.vram_pixels_written = self
                                    .vram_pixels_written
                                    .saturating_add((dirty.w as u64) * (dirty.h as u64) * (s * s) as u64);
                                return;
                            }
                        }
                        // Restore damage if it extended outside the single surface.
                        self.comp.damage.mark(dirty, self.geom.logical_bounds());
                    }
                }
            }
        }

        if self.backbuffer_stale {
            self.comp.damage.mark_all(self.geom.logical_bounds());
            self.vram_valid = false;
            self.backbuffer_stale = false;
        }
        let surfaces = &self.surfaces;
        let dirty = self.comp.composite(|id| {
            surfaces.get(&id).map(|ms| {
                // SAFETY: `ms.va` maps `ms.pages * 4096 >= ms.len_u32 * 4` readable.
                unsafe { core::slice::from_raw_parts(ms.va as *const u32, ms.len_u32) }
            })
        });
        if self.display_acquired {
            let force_full = !self.vram_valid;
            let px = present_diff_to_vram(
                self.fb_va,
                &self.comp.backbuffer,
                &mut self.prev_vram,
                force_full,
                &self.geom,
                dirty,
            );
            self.vram_pixels_written = self.vram_pixels_written.saturating_add(px);
            self.vram_valid = true;
        }
    }

    fn apply_scale(&mut self, requested: Option<u32>) -> (bool, String) {
        self.user_scale = requested.map(|v| v.clamp(1, 4));
        let new_geom = DisplayGeometry::with_scale(
            self.geom.phys_w,
            self.geom.phys_h,
            self.geom.phys_stride,
            self.geom.rotation,
            self.geom.order,
            self.user_scale,
        );
        if new_geom.scale == self.geom.scale
            && new_geom.logical_w == self.geom.logical_w
            && new_geom.logical_h == self.geom.logical_h
        {
            return (
                false,
                format!(
                    "Desktop scale: {}x ({}x{} logical)",
                    self.geom.scale, self.geom.logical_w, self.geom.logical_h
                ),
            );
        }
        self.geom = new_geom;
        // Release old VRAM shadow buffer before allocating the new one to avoid doubling peak RAM.
        self.prev_vram = Vec::new();
        let logical_pixels = (new_geom.logical_w as usize).saturating_mul(new_geom.logical_h as usize);
        self.prev_vram = vec![0u32; logical_pixels];
        self.vram_valid = false;
        self.backbuffer_stale = false;

        // Hardware cursor plane is 64x64 physical pixels; use software cursor when scale > 2.
        let use_hw_cur = new_geom.scale <= 2
            && self
                .intel
                .as_ref()
                .is_some_and(|ig| ig.cursor_ggtt.is_some() && ig.cursor_va != 0);
        if let Some(ref mut ig) = self.intel {
            if use_hw_cur {
                upload_cursor_bitmap(ig.cursor_va, new_geom.rotation, new_geom.scale);
            } else if ig.disp.hw_cursor_visible {
                ig.disp.disable_hw_cursor(&mut ig.mmio);
            }
        }
        self.comp.resize(new_geom, use_hw_cur);
        if use_hw_cur {
            self.apply_active_hw_cursor();
        } else if self.display_acquired {
            self.composite_and_present();
        }
        self.notify_display_changed();
        uprintln!(
            "[gfxd] Desktop scale set to {}x (logical={}x{} phys={}x{})",
            new_geom.scale,
            new_geom.logical_w,
            new_geom.logical_h,
            new_geom.phys_w,
            new_geom.phys_h
        );
        (
            true,
            format!(
                "Desktop scale: {}x ({}x{} logical)",
                new_geom.scale, new_geom.logical_w, new_geom.logical_h
            ),
        )
    }

    fn notify_display_changed(&mut self) {
        let ev = InputEvent::display_changed(self.geom.logical_w as u16, self.geom.logical_h as u16);
        let _ = self.comp.push_input(ev);
        if let Some(wn) = self.client_wake_notif {
            let _ = sys::notify_signal(wn, 1);
        }
    }

    fn apply_active_hw_cursor(&mut self) {
        if !self.display_acquired || self.console_locked() {
            return;
        }
        let mut hw_cur_ok = false;
        if let Some(ref mut ig) = self.intel {
            if let Some(ggtt) = ig.cursor_ggtt {
                if ig.cursor_phys != 0 {
                    let (px, py) = transform_cursor_pos(
                        self.comp.cursor_x,
                        self.comp.cursor_y,
                        self.geom.phys_w,
                        self.geom.phys_h,
                        self.geom.rotation,
                        self.geom.scale,
                    );
                    hw_cur_ok = ig.disp.enable_hw_cursor(
                        &mut ig.mmio,
                        ig.cursor_phys,
                        ggtt,
                        px,
                        py,
                        delay_us_sleep,
                    );
                }
            }
        }
        self.comp.hw_cursor = hw_cur_ok;
        self.comp.damage.mark_all(self.geom.logical_bounds());
        self.composite_and_present();
    }

    fn switch_to_external(&mut self, sink: ProbedSink) -> Result<(), String> {
        if self.internal_fb_phys == 0 || self.intel.as_ref().is_some_and(|ig| ig.ext_fb_cap != 0) {
            return Err(String::from("no safe framebuffer handoff available"));
        }
        let ext_bytes = sink.mode.fb_bytes();
        let ext_pages = ext_bytes.div_ceil(4096) as usize;
        if ext_pages == 0 || ext_pages > 8192 {
            return Err(String::from("external mode exceeds 32 MiB framebuffer limit"));
        }
        let (fb_cap, fb_phys) = sys::dma_alloc(ext_pages)
            .map_err(|_| String::from("external dma_alloc failed"))?;
        let fb_va = heap::reserve_va_range((ext_pages * 4096) as u64);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            fb_cap,
            fb_va,
            VmPerms::READ | VmPerms::WRITE | VmPerms::WRITE_COMBINE,
            ext_pages as u64,
        )
        .is_err()
        {
            heap::release_va_range(fb_va, (ext_pages * 4096) as u64);
            let _ = sys::cap_delete(fb_cap);
            return Err(String::from("external fb vm_map failed"));
        }

        let enabled = if let Some(ref mut ig) = self.intel {
            if ig.disp.hw_cursor_visible {
                ig.disp.disable_hw_cursor(&mut ig.mmio);
            }
            let mut delay = delay_us_sleep;
            enable_external_output(
                &mut ig.mmio,
                ig.disp.gpu.gen,
                ig.internal_pipe_info.pipe,
                &sink,
                fb_phys,
                ext_pages,
                &mut ig.saved_internal,
                &mut delay,
            )
        } else {
            Err(String::from("no Intel GPU backend"))
        };

        let active = match enabled {
            Ok(a) => a,
            Err(reason) => {
                // An unresponsive pipe can still be fetching these pages.
                // Pin one allocation and block reuse of the external GGTT range.
                if let Some(ig) = self.intel.as_mut().filter(|ig| ig.saved_internal.external_scanout) {
                    ig.recovering = true;
                    ig.cursor_ggtt = None;
                    self.comp.hw_cursor = false;
                    ig.ext_fb_cap = fb_cap;
                    ig.ext_fb_phys = fb_phys;
                    ig.ext_fb_va = fb_va;
                    ig.ext_fb_pages = ext_pages as u64;
                    return Err(format!("{reason}, retaining scanout DMA until reboot"));
                }
                let _ = sys::vm_unmap(CAP_SELF_ASPACE, fb_va, ext_pages as u64);
                heap::release_va_range(fb_va, (ext_pages * 4096) as u64);
                let _ = sys::cap_delete(fb_cap);
                self.apply_active_hw_cursor();
                return Err(reason);
            }
        };

        let new_geom = DisplayGeometry::new(
            active.mode.width,
            active.mode.height,
            active.stride_px,
            Rotation::Deg0,
            PixelOrder::Bgrx,
        );
        if let Some(ref mut ig) = self.intel {
            ig.disp.switch_active_pipe(
                &mut ig.mmio,
                EXT_PIPE,
                active.mode.width,
                active.mode.height,
                active.stride_px * 4,
                active.ggtt_base,
                active.plane_ddb,
            );
            enable_hpd_irq(&mut ig.mmio, ig.disp.gpu.gen);
            ig.cursor_ggtt = Some(EXT_CURSOR_GGTT_ADDR);
            upload_cursor_bitmap(ig.cursor_va, new_geom.rotation, new_geom.scale);
            ig.ext_fb_cap = fb_cap;
            ig.ext_fb_phys = fb_phys;
            ig.ext_fb_va = fb_va;
            ig.ext_fb_pages = ext_pages as u64;
            if sys::fb_console_reconfigure(
                CAP_PERF_READER,
                fb_phys,
                new_geom.phys_w,
                new_geom.phys_h,
                new_geom.phys_stride,
                FB_ROTATE_0,
            ).is_err() {
                ig.ext_active = Some(active);
                self.switch_to_internal()?;
                return Err(String::from("external framebuffer handoff failed"));
            }
            uprintln!(
                "[gfxd] Switched to external {} {} ({} {}x{}@{}Hz, logical={}x{} scale={}); integrated screen off",
                active.proto.label(),
                active.port.name(),
                active.monitor_name,
                active.mode.width,
                active.mode.height,
                active.mode.refresh_hz,
                new_geom.logical_w,
                new_geom.logical_h,
                new_geom.scale
            );
            ig.ext_active = Some(active);
        }

        self.geom = new_geom;
        self.fb_phys = fb_phys;
        self.fb_va = fb_va;
        self.prev_vram = Vec::new();
        self.prev_vram = vec![0u32; (new_geom.logical_w as usize) * (new_geom.logical_h as usize)];
        self.vram_valid = false;
        self.backbuffer_stale = false;
        let hw_cur = self
            .intel
            .as_ref()
            .is_some_and(|ig| ig.cursor_ggtt.is_some() && ig.cursor_phys != 0);
        self.comp.resize(new_geom, hw_cur);
        self.apply_active_hw_cursor();
        self.notify_display_changed();
        Ok(())
    }

    fn switch_to_internal(&mut self) -> Result<(), String> {
        let mut old_fb: Option<(CapId, u64, u64)> = None;
        if let Some(ref mut ig) = self.intel {
            let Some(active) = ig.ext_active.as_ref() else {
                return if ig.recovering {
                    Err(String::from("external pipe did not stop, retaining scanout DMA"))
                } else {
                    Ok(())
                };
            };
            if ig.disp.hw_cursor_visible {
                ig.disp.disable_hw_cursor(&mut ig.mmio);
            }
            ig.recovering = true;
            ig.cursor_ggtt = None;
            self.comp.hw_cursor = false;
            let mut delay = delay_us_sleep;
            if !disable_external_output(
                &mut ig.mmio,
                ig.disp.gpu.gen,
                active,
                &mut ig.saved_internal,
                &mut delay,
            ) {
                return Err(String::from("display recovery unconfirmed, retaining scanout DMA"));
            }
            // Keep the old allocation pinned until fbcon has also moved off it.
            sys::fb_console_reconfigure(
                CAP_PERF_READER,
                self.internal_fb_phys,
                self.internal_geom.phys_w,
                self.internal_geom.phys_h,
                self.internal_geom.phys_stride,
                self.internal_geom.rotation.to_abi(),
            ).map_err(|_| String::from("integrated framebuffer handoff failed, retaining scanout DMA"))?;
            let pi = ig.internal_pipe_info;
            ig.disp.switch_active_pipe(
                &mut ig.mmio,
                pi.pipe,
                pi.plane_width,
                pi.plane_height,
                pi.plane_stride_bytes,
                pi.plane_surf_ggtt,
                pi.plane_buf_cfg,
            );
            enable_hpd_irq(&mut ig.mmio, ig.disp.gpu.gen);
            ig.cursor_ggtt = ig.internal_cursor_ggtt;
            upload_cursor_bitmap(ig.cursor_va, self.internal_geom.rotation, self.internal_geom.scale);
            if ig.ext_fb_cap != 0 {
                old_fb = Some((ig.ext_fb_cap, ig.ext_fb_va, ig.ext_fb_pages));
                ig.ext_fb_cap = 0;
                ig.ext_fb_phys = 0;
                ig.ext_fb_va = 0;
                ig.ext_fb_pages = 0;
            }
            uprintln!(
                "[gfxd] Restored integrated panel {}x{} (rot={}); external {} {} disabled",
                self.internal_geom.phys_w,
                self.internal_geom.phys_h,
                self.internal_geom.rotation.label(),
                active.proto.label(),
                active.port.name()
            );
            ig.ext_active = None;
            ig.recovering = false;
        }
        if let Some((cap, va, pages)) = old_fb {
            let _ = sys::vm_unmap(CAP_SELF_ASPACE, va, pages);
            heap::release_va_range(va, pages * 4096);
            let _ = sys::cap_delete(cap);
        }
        self.geom = self.internal_geom;
        self.fb_phys = self.internal_fb_phys;
        self.fb_va = self.internal_fb_va;
        self.prev_vram = Vec::new();
        self.prev_vram = vec![
            0u32;
            (self.internal_geom.logical_w as usize) * (self.internal_geom.logical_h as usize)
        ];
        self.vram_valid = false;
        self.backbuffer_stale = false;
        let hw_cur = self
            .intel
            .as_ref()
            .is_some_and(|ig| ig.cursor_ggtt.is_some() && ig.cursor_phys != 0);
        self.comp.resize(self.internal_geom, hw_cur);
        self.apply_active_hw_cursor();
        self.notify_display_changed();
        Ok(())
    }

    fn rescan_outputs(&mut self, force_external: bool) -> Result<String, String> {
        if self.intel.as_ref().is_some_and(|ig| ig.recovering) {
            self.switch_to_internal()?;
        }
        let probed = if let Some(ref mut ig) = self.intel {
            let mut delay = delay_us_sleep;
            probe_external_sink(
                &mut ig.mmio,
                ig.disp.gpu.gen,
                MAX_EXT_FB_BYTES,
                true,
                &mut delay,
            )
        } else {
            return Ok(String::from("No Intel Gen9/Gen9LP hardware GPU detected (GOP/virtual display)."));
        };

        if let Some(sink) = probed {
            if !self.force_internal || force_external {
                let already_same = self.intel.as_ref().is_some_and(|ig| {
                    ig.ext_active.as_ref().is_some_and(|e| {
                        e.port == sink.port
                            && e.proto == sink.proto
                            && ((e.mode.width == sink.mode.width
                                && e.mode.height == sink.mode.height)
                                || (e.monitor_name == sink.monitor_name
                                    && sink.all_modes.iter().any(|m| {
                                        m.width == e.mode.width && m.height == e.mode.height
                                    })))
                    })
                });
                if already_same {
                    if let Some(ext) = self.intel.as_ref().and_then(|ig| ig.ext_active.as_ref()) {
                        return Ok(format!(
                            "Active external {} {} ({} {}x{}@{}Hz)",
                            ext.proto.label(),
                            ext.port.name(),
                            ext.monitor_name,
                            ext.mode.width,
                            ext.mode.height,
                            ext.mode.refresh_hz
                        ));
                    }
                }
                if self.intel.as_ref().is_some_and(|ig| ig.ext_active.is_some()) {
                    self.switch_to_internal()?;
                }
                self.switch_to_external(sink)?;
                let ext = self.intel.as_ref().and_then(|ig| ig.ext_active.as_ref())
                    .ok_or_else(|| String::from("external activation unconfirmed"))?;
                Ok(format!(
                    "Switched to {} {} ({} {}x{}@{}Hz); integrated panel off",
                    ext.proto.label(),
                    ext.port.name(),
                    ext.monitor_name,
                    ext.mode.width,
                    ext.mode.height,
                    ext.mode.refresh_hz
                ))
            } else {
                Ok(format!(
                    "External {} {} detected ({} {}x{}), staying on internal (forced)",
                    sink.proto.label(),
                    sink.port.name(),
                    sink.monitor_name,
                    sink.mode.width,
                    sink.mode.height
                ))
            }
        } else {
            if self.intel.as_ref().is_some_and(|ig| ig.ext_active.is_some()) {
                self.switch_to_internal()?;
                Ok(String::from("External monitor disconnected; restored integrated panel"))
            } else {
                Ok(String::from("No external HDMI/USB-C DisplayPort monitor connected; using integrated panel"))
            }
        }
    }

    fn format_display_status(&self) -> String {
        if let Some(ref ig) = self.intel {
            let hpd = read_hpd_live_mask(&ig.mmio, ig.disp.gpu.gen);
            let max_pclk = max_pixel_clock_khz(&ig.mmio, ig.disp.gpu.gen);
            let mut out = format!(
                "GPU: {} (8086:{:04x})\nIntegrated: {}x{} rot={} scale={}\nMax External Pixel Clock: {} kHz\nHPD Live: {:#x} (DDI-B={}, DDI-C={}, DDI-D={})\nPolicy: {}\n",
                ig.disp.gpu.name,
                ig.disp.gpu.device_id,
                self.internal_geom.phys_w,
                self.internal_geom.phys_h,
                self.internal_geom.rotation.label(),
                self.internal_geom.scale,
                max_pclk,
                hpd,
                if (hpd & DdiPort::B.bit()) != 0 { "HIGH" } else { "low" },
                if (hpd & DdiPort::C.bit()) != 0 { "HIGH" } else { "low" },
                if (hpd & DdiPort::D.bit()) != 0 { "HIGH" } else { "low" },
                if self.force_internal { "forced-internal" } else { "auto-switch-external" },
            );
            if ig.recovering {
                out.push_str("Active Output: UNKNOWN (recovery unconfirmed, scanout DMA retained)\n");
            } else if let Some(ref ext) = ig.ext_active {
                out.push_str(&format!(
                    "Active Output: EXTERNAL {} {} ({})\nMode: {}x{}@{}Hz pclk={} kHz link={} kHz x{}\nLogical Desktop: {}x{} scale={}\nIntegrated Panel: STOPPED\n",
                    ext.proto.label(),
                    ext.port.name(),
                    ext.monitor_name,
                    ext.mode.width,
                    ext.mode.height,
                    ext.mode.refresh_hz,
                    ext.mode.pixel_clock_khz,
                    ext.link_rate_khz,
                    ext.lane_count,
                    self.geom.logical_w,
                    self.geom.logical_h,
                    self.geom.scale,
                ));
            } else {
                out.push_str(&format!(
                    "Active Output: INTEGRATED PANEL\nLogical Desktop: {}x{} scale={} rot={}\n",
                    self.geom.logical_w,
                    self.geom.logical_h,
                    self.geom.scale,
                    self.geom.rotation.label(),
                ));
            }
            out
        } else {
            format!(
                "GPU: UEFI GOP / Virtual\nActive Output: {}x{} logical={}x{} rot={}\nExternal HDMI/USB-C switching requires Intel Gen9/Gen9LP hardware.\n",
                self.geom.phys_w,
                self.geom.phys_h,
                self.geom.logical_w,
                self.geom.logical_h,
                self.geom.rotation.label(),
            )
        }
    }

    fn end_client(&mut self) -> usize {
        if self.client_badge != 0 {
            self.wireless.end_client();
        }
        self.client_badge = 0;
        self.comp.seat_events.clear();
        self.comp.clipboard.clear();
        if let Some(wn) = self.client_wake_notif.take() {
            let _ = sys::notify_signal(wn, 1);
            let _ = sys::cap_delete(wn);
        }
        self.remove_surfaces(None)
    }

    fn handle_ipc(&mut self, msg: IpcMsg) -> IpcMsg {
        self.sync_console_lock();
        let mut reply = IpcMsg::default();
        let cap0 = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
        let mut cap0_consumed = false;

        // Zero is reserved for the unbadged service endpoints. A queued
        // client request cannot reclaim the seat after posixd releases it.
        match msg.tag {
            _ if !display_request_allowed(self.client_badge, msg.badge, msg.tag) => {
                reply.words[0] = (-EPERM as i64) as u64;
            }
            WL_OP_CAPTURE_SCREENSHOT | WL_OP_DISPLAY_CTRL
                if self.console_locked()
                    && (msg.tag == WL_OP_CAPTURE_SCREENSHOT || msg.words[0] != WL_DISP_STATUS_TEXT) =>
            {
                reply.words[0] = (-EPERM as i64) as u64;
            }
            WL_OP_CLIENT_ENTER if self.input_ring.is_none() => {
                reply.words[0] = (-EIO as i64) as u64;
            }
            WL_OP_CLIENT_ENTER => {
                self.end_client();
                self.wireless.enter(msg.words[1]);
                self.client_badge = msg.words[0];
            }
            WL_OP_GET_DISPLAY_INFO => {
                let mut hw_flags = 0u32;
                let mut pci_dev_id = 0u16;
                if let Some(ref ig) = self.intel {
                    hw_flags |= WL_HW_FLAG_INTEL_GEN9;
                    if ig.cursor_ggtt.is_some() {
                        hw_flags |= WL_HW_FLAG_HW_CURSOR;
                    }
                    if ig.disp.vblank_enabled {
                        hw_flags |= WL_HW_FLAG_VBLANK_IRQ;
                    }
                    if let Some(ext) = ig.ext_active.as_ref().filter(|_| !ig.recovering) {
                        hw_flags |= WL_HW_FLAG_EXTERNAL_ACTIVE;
                        match ext.proto {
                            ExtProto::Hdmi => hw_flags |= WL_HW_FLAG_EXT_HDMI,
                            ExtProto::DisplayPort => hw_flags |= WL_HW_FLAG_EXT_DP,
                        }
                    }
                    pci_dev_id = ig.disp.gpu.device_id;
                }
                let di = WlDisplayInfo {
                    logical_w: self.geom.logical_w,
                    logical_h: self.geom.logical_h,
                    phys_w: self.geom.phys_w,
                    phys_h: self.geom.phys_h,
                    scale: self.geom.scale,
                    rotation: self.geom.rotation.to_abi(),
                    hw_flags,
                    pci_device_id: pci_dev_id,
                };
                let w = di.pack_words();
                reply.words[0] = w[0];
                reply.words[1] = w[1];
                reply.words[2] = w[2];
                reply.words[3] = w[3];
            }
            WL_OP_CREATE_SURFACE => {
                let w = (msg.words[0] & 0xFFFF_FFFF) as u32;
                let h = (msg.words[0] >> 32) as u32;
                let x = (msg.words[1] & 0xFFFF_FFFF) as u32 as i32;
                let y = (msg.words[1] >> 32) as u32 as i32;
                let flags = msg.words[2] as u32;
                let len_u32 = (w as usize).saturating_mul(h as usize);
                let bytes = len_u32.saturating_mul(4);
                let pages = bytes.div_ceil(4096) as u64;
                if cap0 == 0 || len_u32 == 0 || pages == 0 || pages > 8192 {
                    reply.words[0] = (-EINVAL as i64) as u64;
                } else {
                    let va = heap::reserve_va_range(pages * 4096);
                    if sys::vm_map(CAP_SELF_ASPACE, cap0, va, VmPerms::READ, pages).is_ok() {
                        if let Some(sid) = self.comp.create_surface(x, y, w, h, flags) {
                            self.surfaces.insert(
                                sid,
                                MappedSurface {
                                    shm_cap: cap0,
                                    va,
                                    pages,
                                    len_u32,
                                },
                            );
                            cap0_consumed = true;
                            self.acquire_display();
                            reply.words[0] = sid as u64;
                        } else {
                            let _ = sys::vm_unmap(CAP_SELF_ASPACE, va, pages);
                            heap::release_va_range(va, pages * 4096);
                            reply.words[0] = (-ENOMEM as i64) as u64;
                        }
                    } else {
                        heap::release_va_range(va, pages * 4096);
                        reply.words[0] = (-ENOMEM as i64) as u64;
                    }
                }
            }
            WL_OP_COMMIT_SURFACE => {
                let sid = msg.words[0] as u32;
                let dx = (msg.words[1] & 0xFFFF_FFFF) as u32 as i32;
                let dy = (msg.words[1] >> 32) as u32 as i32;
                let dw = (msg.words[2] & 0xFFFF_FFFF) as u32 as i32;
                let dh = (msg.words[2] >> 32) as u32 as i32;
                if self.comp.mark_surface_commit(sid, Rect::new(dx, dy, dw, dh)) {
                    self.composite_and_present();
                    reply.words[0] = self.comp.frames_composited;
                } else {
                    reply.words[0] = (-EINVAL as i64) as u64;
                }
            }
            WL_OP_DESTROY_SURFACE => {
                self.remove_surfaces(Some(msg.words[0] as u32));
                reply.words[0] = 0;
            }
            WL_OP_SET_SURFACE_POS => {
                let sid = msg.words[0] as u32;
                let x = (msg.words[1] & 0xFFFF_FFFF) as u32 as i32;
                let y = (msg.words[1] >> 32) as u32 as i32;
                let raise = (msg.words[2] as u32 & WL_SURFACE_FLAG_RAISE) != 0;
                if self.comp.set_surface_pos(sid, x, y, raise) {
                    self.composite_and_present();
                    reply.words[0] = 0;
                } else {
                    reply.words[0] = (-EINVAL as i64) as u64;
                }
            }
            WL_OP_POLL_EVENT | WL_OP_REGISTER_WAKE
                if !self.comp.accepts_seat_request(msg.words[0] as u32) =>
            {
                reply.words[0] = (-EINVAL as i64) as u64;
            }
            WL_OP_POLL_EVENT if self.console_locked() => {}
            WL_OP_POLL_EVENT => {
                if let Some(ev) = self.wireless.pop(&mut self.comp) {
                    let (w0, w1) = ev.to_u64s();
                    reply.words[0] = 1;
                    reply.words[1] = w0;
                    reply.words[2] = w1;
                } else {
                    reply.words[0] = 0;
                }
                reply.words[3] = ((self.comp.cursor_x as u32) as u64)
                    | (((self.comp.cursor_y as u32) as u64) << 32);
            }
            WL_OP_REGISTER_WAKE => {
                if let Some(old) = self.client_wake_notif.take() {
                    let _ = sys::cap_delete(old);
                }
                if cap0 != 0 {
                    self.client_wake_notif = Some(cap0);
                    cap0_consumed = true;
                    if !self.comp.seat_events.is_empty() {
                        let _ = sys::notify_signal(cap0, 1);
                    }
                }
                reply.words[0] = 0;
            }
            WL_OP_SET_CLIPBOARD => {
                let mime = msg.words[0] as u32;
                let len = (msg.words[1] as usize).min(MAX_CLIPBOARD_BYTES);
                if cap0 != 0 && len > 0 {
                    if sys::vm_map(CAP_SELF_ASPACE, cap0, self.scratch_va, VmPerms::READ, 1).is_ok()
                    {
                        // SAFETY: `scratch_va` maps `cap0` readable for 4096 bytes (`len <= 4096`).
                        let data =
                            unsafe { core::slice::from_raw_parts(self.scratch_va as *const u8, len) };
                        let seq = self.comp.clipboard.set(mime, data);
                        let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, 1);
                        reply.words[0] = seq as u64;
                    } else {
                        reply.words[0] = (-ENOMEM as i64) as u64;
                    }
                } else {
                    let inline_len = len.min(32);
                    let mut buf = [0u8; 32];
                    for w in 0..4 {
                        buf[w * 8..(w + 1) * 8].copy_from_slice(&msg.words[2 + w].to_le_bytes());
                    }
                    let seq = self.comp.clipboard.set(mime, &buf[..inline_len]);
                    reply.words[0] = seq as u64;
                }
            }
            WL_OP_GET_CLIPBOARD => {
                let data = &self.comp.clipboard.data;
                let len = data.len().min(MAX_CLIPBOARD_BYTES);
                reply.words[0] = self.comp.clipboard.mime as u64;
                reply.words[1] = (self.comp.clipboard.seq as u64) | ((len as u64) << 32);
                if cap0 != 0 && len > 0 {
                    if sys::vm_map(
                        CAP_SELF_ASPACE,
                        cap0,
                        self.scratch_va,
                        VmPerms::READ | VmPerms::WRITE,
                        1,
                    )
                    .is_ok()
                    {
                        // SAFETY: `scratch_va` maps `cap0` RW for 4096 bytes (`len <= 4096`).
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                data.as_ptr(),
                                self.scratch_va as *mut u8,
                                len,
                            );
                        }
                        let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, 1);
                    }
                } else if len > 0 && len <= 32 {
                    let mut buf = [0u8; 32];
                    buf[..len].copy_from_slice(&data[..len]);
                    for w in 0..4 {
                        reply.words[2 + w] =
                            u64::from_le_bytes(buf[w * 8..(w + 1) * 8].try_into().unwrap());
                    }
                }
            }
            WL_OP_QUERY_STATUS => {
                let text = format_proc_gfx(
                    &self.geom,
                    self.intel.as_ref(),
                    &self.comp,
                    self.fb_phys,
                    self.fb_va,
                    self.vram_pixels_written,
                    self.display_acquired,
                );
                let bytes = text.as_bytes();
                let n = bytes.len().min(4096);
                if cap0 != 0
                    && n > 0
                    && sys::vm_map(
                        CAP_SELF_ASPACE,
                        cap0,
                        self.scratch_va,
                        VmPerms::READ | VmPerms::WRITE,
                        1,
                    )
                    .is_ok()
                {
                    // SAFETY: `scratch_va` maps `cap0` RW for 4096 bytes (`n <= 4096`).
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            bytes.as_ptr(),
                            self.scratch_va as *mut u8,
                            n,
                        );
                    }
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, 1);
                }
                let vbl = self.intel.as_ref().map_or(0, |ig| ig.disp.vblank_count);
                let frm = self
                    .intel
                    .as_ref()
                    .map_or(0, |ig| ig.disp.read_frame_count(&ig.mmio));
                reply.words[0] = n as u64;
                reply.words[1] = vbl;
                reply.words[2] = self.comp.frames_composited;
                reply.words[3] = frm as u64;
            }
            WL_OP_CAPTURE_SCREENSHOT => {
                if msg.words[0] == WL_CAPTURE_COMPOSITOR && msg.words[1] == 0 && self.backbuffer_stale
                {
                    let surfaces = &self.surfaces;
                    self.comp.damage.mark_all(self.geom.logical_bounds());
                    let _ = self.comp.composite(|id| {
                        surfaces.get(&id).map(|ms| {
                            // SAFETY: `ms.va` maps `ms.pages * 4096 >= ms.len_u32 * 4` readable.
                            unsafe { core::slice::from_raw_parts(ms.va as *const u32, ms.len_u32) }
                        })
                    });
                    self.backbuffer_stale = false;
                }
                reply = handle_capture_screenshot(
                    msg.words[0],
                    msg.words[1] as usize,
                    msg.words[2] as usize,
                    cap0,
                    self.capture_va,
                    self.fb_va,
                    &self.comp,
                    &self.geom,
                );
            }
            WL_OP_DISPLAY_CTRL => {
                let result = match msg.words[0] {
                    WL_DISP_AUTO => {
                        self.force_internal = false;
                        self.rescan_outputs(false)
                    }
                    WL_DISP_INTERNAL => {
                        self.force_internal = true;
                        self.switch_to_internal().map(|()| String::from("Active Output: INTEGRATED PANEL (forced)"))
                    }
                    WL_DISP_EXTERNAL => {
                        self.force_internal = false;
                        self.rescan_outputs(true)
                    }
                    WL_DISP_TOGGLE => {
                        if self.intel.as_ref().is_some_and(|ig| ig.ext_active.is_some()) {
                            self.force_internal = true;
                            self.switch_to_internal().map(|()| String::from("Switched to integrated panel"))
                        } else {
                            self.force_internal = false;
                            self.rescan_outputs(true)
                        }
                    }
                    WL_DISP_STATUS_TEXT => Ok(self.format_display_status()),
                    WL_DISP_SET_SCALE => {
                        let req_s = if msg.words[1] == 0 {
                            None
                        } else {
                            Some((msg.words[1] as u32).clamp(1, 4))
                        };
                        let (_, s_txt) = self.apply_scale(req_s);
                        Ok(s_txt)
                    }
                    _ => {
                        reply.words[0] = (-EINVAL as i64) as u64;
                        Ok(String::new())
                    }
                };
                let text = result.unwrap_or_else(|error| {
                    reply.words[0] = (-EIO as i64) as u64;
                    error
                });
                let bytes = text.as_bytes();
                let n = bytes.len().min(4096);
                if cap0 != 0
                    && n > 0
                    && sys::vm_map(
                        CAP_SELF_ASPACE,
                        cap0,
                        self.scratch_va,
                        VmPerms::READ | VmPerms::WRITE,
                        1,
                    )
                    .is_ok()
                {
                    // SAFETY: `scratch_va` maps `cap0` RW for 4096 bytes (`n <= 4096`).
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            bytes.as_ptr(),
                            self.scratch_va as *mut u8,
                            n,
                        );
                    }
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, self.scratch_va, 1);
                }
                reply.words[1] = n as u64;
            }
            WL_OP_CLIENT_EXIT => {
                if msg.words[0] == 0 || msg.words[0] == u64::from(self.client_badge as u32) {
                    reply.words[0] = self.end_client() as u64;
                }
            }
            _ => {
                reply.words[0] = (-ENOSYS as i64) as u64;
            }
        }

        if cap0 != 0 && !cap0_consumed {
            let _ = sys::cap_delete(cap0);
        }
        reply
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);
    let info = sys::sysinfo().expect("gfxd: sysinfo");

    let has_fb = info.fb_phys != 0 && info.fb_width > 0 && info.fb_height > 0;
    let phys_w = if has_fb { info.fb_width } else { 1280 };
    let phys_h = if has_fb { info.fb_height } else { 720 };
    let phys_stride = if has_fb {
        info.fb_stride.max(info.fb_width)
    } else {
        1280
    };
    let rotation = Rotation::from_abi(info.fb_rotation);
    let order = PixelOrder::from_abi(info.fb_pixel_format);
    let geom = DisplayGeometry::new(phys_w, phys_h, phys_stride, rotation, order);

    let fb_bytes_u64 = (phys_h as u64)
        .saturating_mul(phys_stride as u64)
        .saturating_mul(4);
    let fb_va = if has_fb && (cfg.hw_present & 4) != 0 {
        let fb_pages = fb_bytes_u64.div_ceil(4096);
        let va = heap::reserve_va_range(fb_pages * 4096);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            SLOT_FB_MMIO,
            va,
            VmPerms::READ | VmPerms::WRITE | VmPerms::WRITE_COMBINE,
            fb_pages,
        )
        .is_ok()
        {
            va
        } else {
            0
        }
    } else {
        0
    };

    let input_ring = if (cfg.hw_present & 8) != 0 {
        let va = heap::reserve_va_range(4096);
        if sys::vm_map(
            CAP_SELF_ASPACE,
            SLOT_INPUT_SHM,
            va,
            VmPerms::READ | VmPerms::WRITE,
            1,
        )
        .is_ok()
        {
            // SAFETY: `va` maps the 4 KiB RW `InputShmRing` page initialized by `init`.
            Some(unsafe { InputShmRing::from_mapped(va) })
        } else {
            None
        }
    } else {
        None
    };

    // A supervised restart loses the old client's surfaces. The shared
    // keyboard route and kernel text console outlive the old gfxd.
    if let Some(ring) = input_ring {
        ring.set_gfx_active(false);
    }
    let _ = sys::fb_console_set_suspended(CAP_PERF_READER, false);

    let intel = if (cfg.hw_present & 1) != 0 {
        init_intel_backend(
            cfg.common_off as u16,
            (cfg.hw_present & 2) != 0,
            cfg.target_cpu,
            &geom,
            fb_bytes_u64.min(u32::MAX as u64) as u32,
            cfg.bar1_size.min(u32::MAX as u64) as u32,
        )
    } else {
        None
    };

    let hw_cursor_capable = intel
        .as_ref()
        .is_some_and(|ig| ig.cursor_ggtt.is_some() && ig.cursor_phys != 0);
    let comp = Compositor::new(geom, hw_cursor_capable);

    if let Some(ref ig) = intel {
        let pipe_ch = match ig.disp.pipe_info.pipe {
            0 => 'A',
            1 => 'B',
            _ => 'C',
        };
        uprintln!(
            "[gfxd] {} (8086:{:04x}) pipe={} phys={}x{} logical={}x{} scale={} rot={} hw_cursor={} vblank_irq={} fb_mapped={} plane_ddb={:#x}",
            ig.disp.gpu.name,
            ig.disp.gpu.device_id,
            pipe_ch,
            geom.phys_w,
            geom.phys_h,
            geom.logical_w,
            geom.logical_h,
            geom.scale,
            geom.rotation.label(),
            if hw_cursor_capable { "yes" } else { "no" },
            if ig.disp.vblank_enabled { "yes" } else { "no" },
            if fb_va != 0 { "yes" } else { "no" },
            ig.disp.pipe_info.plane_buf_cfg
        );
    } else if fb_va != 0 {
        uprintln!(
            "[gfxd] UEFI GOP linear FB phys={}x{} logical={}x{} scale={} rot={}",
            geom.phys_w,
            geom.phys_h,
            geom.logical_w,
            geom.logical_h,
            geom.scale,
            geom.rotation.label()
        );
    } else {
        uprintln!(
            "[gfxd] headless virtual Wayland compositor logical={}x{}",
            geom.logical_w,
            geom.logical_h
        );
    }

    let logical_pixels = (geom.logical_w as usize).saturating_mul(geom.logical_h as usize);
    let mut state = ServerState {
        geom,
        fb_phys: info.fb_phys,
        fb_va,
        internal_geom: geom,
        internal_fb_phys: info.fb_phys,
        internal_fb_va: fb_va,
        force_internal: false,
        user_scale: None,
        has_audio: (cfg.hw_present & 32) != 0,
        input_ring,
        wireless: hid::Seat::default(),
        lock_epoch: 0,
        keys_down: [false; KEY_KP_ENTER as usize + 1],
        intel,
        comp,
        prev_vram: vec![0u32; logical_pixels],
        vram_valid: false,
        backbuffer_stale: false,
        vram_pixels_written: 0,
        surfaces: BTreeMap::new(),
        client_wake_notif: None,
        client_badge: 0,
        display_acquired: false,
        scratch_va: heap::reserve_va_range(4096),
        capture_va: heap::reserve_va_range(CAPTURE_CHUNK_PAGES * 4096),
    };

    // If an external HDMI or USB-C DisplayPort monitor is already plugged in at boot, switch now.
    if state.intel.is_some() {
        if let Err(e) = state.rescan_outputs(false) {
            uprintln!("[gfxd] Boot display probe failed ({e})");
        }
    }

    signal_daemon_ready();

    let mut hotplug = corgos_gfx::intel_ext::HotplugRetry::default();
    let mut input_pending = false;
    loop {
        state.sync_console_lock();
        // Run due work on timeout and during sustained IPC or input traffic.
        let Some(timeout) = hotplug.wait_timeout(input_pending, sys::clock_ns) else {
            let was_ext = state.intel.as_ref().is_some_and(|ig| ig.ext_active.is_some());
            if !state.force_internal {
                if let Err(e) = state.rescan_outputs(false) {
                    uprintln!("[gfxd] Display switch failed ({e})");
                }
            }
            let ext_on = state.intel.as_ref().is_some_and(|ig| ig.ext_active.is_some());
            hotplug.after_probe(sys::clock_ns(), was_ext || ext_on || state.force_internal);
            continue;
        };
        let timeout = state.wireless.wait_ns(sys::clock_ns(), timeout);
        let mut wait_items = [EventWaitItem::default(); 4];
        let mut wait_count = 0usize;
        wait_items[wait_count] = EventWaitItem {
            cap: SLOT_SVC_EP,
            kind: 1,
            user_data: 0,
            triggered_badge: 0,
        };
        wait_count += 1;
        let input_slot = if state.input_ring.is_some() {
            let idx = wait_count;
            wait_items[wait_count] = EventWaitItem {
                cap: SLOT_INPUT_NOTIF,
                kind: 0,
                user_data: 1,
                triggered_badge: 0,
            };
            wait_count += 1;
            Some(idx)
        } else {
            None
        };
        let vblank_slot = state.intel.as_ref().and_then(|ig| ig.vblank_notif).map(|cap| {
            let idx = wait_count;
            wait_items[wait_count] = EventWaitItem {
                cap,
                kind: 0,
                user_data: 2,
                triggered_badge: 0,
            };
            wait_count += 1;
            idx
        });

        let wireless = wait_count;
        wait_items[wireless] = EventWaitItem {
            cap: hid::SLOT,
            kind: 1,
            user_data: 3,
            triggered_badge: 0,
        };
        wait_count += 1;
        match sys::event_wait(&mut wait_items[..wait_count], timeout) {
            Ok(_) => {}
            Err(corgos_abi::syscall::SysError::TimedOut) if input_pending => {}
            Err(_) => continue,
        }
        state.sync_console_lock();

        // 1. Hardware VBlank / FIFO-underrun / HPD MSI from Intel Display Engine:
        if let Some(vi) = vblank_slot {
            if wait_items[vi].triggered_badge != 0 {
                let mut underrun_fallback = false;
                let mut hpd_mask = 0u32;
                if let Some(ref mut ig) = state.intel {
                    let (_vbl, underrun, hpd) = ig.disp.handle_irq(&mut ig.mmio);
                    hpd_mask = hpd;
                    if underrun && ig.disp.hw_cursor_visible {
                        ig.disp.disable_hw_cursor(&mut ig.mmio);
                        underrun_fallback = true;
                    }
                }
                let _ = sys::irq_ack(SLOT_HW_IRQ);
                if underrun_fallback {
                    uprintln!("[gfxd] Pipe FIFO underrun detected; switching to software cursor");
                    state.comp.hw_cursor = false;
                    state.comp.damage.mark_all(state.geom.logical_bounds());
                    if state.display_acquired {
                        state.composite_and_present();
                    }
                }
                if hpd_mask != 0 && !state.force_internal {
                    hotplug.arm(sys::clock_ns());
                }
            }
        }

        // 2. Hardware PS/2 + USB HID input ring events:
        if let Some(ii) = input_slot {
            if input_pending || wait_items[ii].triggered_badge != 0 {
                if let Some(ring) = state.input_ring {
                    let mut got_any = false;
                    let mut moved = false;
                    let mut emergency_release = false;
                    // Bound work even when producers refill the ring as we read.
                    // After a blocking hotkey or a full batch, service IPC, HPD
                    // and VBlank before continuing without another input IRQ.
                    input_pending = true;
                    for _ in 0..INPUT_RING_CAP {
                        if !state.display_acquired || ring.console_lock_epoch() != state.lock_epoch {
                            input_pending = false;
                            break;
                        }
                        let Some(mut ev) = ring.pop() else {
                            input_pending = false;
                            break;
                        };
                        // The release of Enter (or another password key) can
                        // arrive after the lock prompt has already gone away.
                        if ev.kind == INPUT_KEY {
                            if let Some(down) = state.keys_down.get_mut(ev.code as usize) {
                                if !ev.is_pressed() && !*down {
                                    continue;
                                }
                                *down = ev.is_pressed();
                            }
                        }
                        ring.record_gfx_input(ev, state.wireless.wired_buttons(), sys::clock_ns);
                        state.wireless.wired(&mut ev);
                        if ev.kind == INPUT_KEY && ev.code == KEY_BS && ev.is_pressed()
                            && ev.ctrl() && ev.alt()
                        {
                            emergency_release = true;
                            input_pending = false;
                            break;
                        }
                        // Global audio hotkeys in graphics mode: `Alt+-` (-5%), `Alt++` (+5%), `Alt+=` (mute).
                        if state.has_audio
                            && ev.kind == INPUT_KEY
                            && ev.is_pressed()
                            && ev.alt()
                            && !ev.ctrl()
                        {
                            let asc = ev.ascii();
                            let audio_req = if ev.code == KEY_KP_SUBTRACT || asc == b'-' || asc == b'_'
                            {
                                let mut m = IpcMsg {
                                    tag: AUDIO_OP_ADJUST_VOLUME,
                                    ..IpcMsg::default()
                                };
                                m.words[0] = (-5i64) as u64;
                                Some(m)
                            } else if ev.code == KEY_KP_ADD || asc == b'+' {
                                let mut m = IpcMsg {
                                    tag: AUDIO_OP_ADJUST_VOLUME,
                                    ..IpcMsg::default()
                                };
                                m.words[0] = 5u64;
                                Some(m)
                            } else if asc == b'=' {
                                Some(IpcMsg {
                                    tag: AUDIO_OP_TOGGLE_MUTE,
                                    ..IpcMsg::default()
                                })
                            } else {
                                None
                            };
                            if let Some(req) = audio_req {
                                if let Ok(rep) =
                                    sys::ipc_call_timeout(SLOT_AUDIO_EP, &req, AUDIO_HOTKEY_TIMEOUT_NS)
                                {
                                    let vol = (rep.words[0] as u16).min(100);
                                    let muted = rep.words[1] != 0;
                                    let _ = state.comp.push_input(InputEvent::audio_changed(vol, muted));
                                    got_any = true;
                                }
                                break;
                            }
                        }
                        // Global desktop scaling hotkeys: `Ctrl++`/`Ctrl+=` (zoom in),
                        // `Ctrl+-` (zoom out), `Ctrl+0` (reset auto scale), matching console scaling.
                        if ev.kind == INPUT_KEY && ev.is_pressed() && ev.ctrl() && !ev.alt() {
                            let asc = ev.ascii();
                            let scale_target = if ev.code == KEY_KP_ADD || asc == b'+' || asc == b'='
                            {
                                Some(Some((state.geom.scale + 1).min(4)))
                            } else if ev.code == KEY_KP_SUBTRACT || asc == b'-' || asc == b'_' {
                                Some(Some(state.geom.scale.saturating_sub(1).max(1)))
                            } else if asc == b'0' {
                                Some(None)
                            } else {
                                None
                            };
                            if let Some(req_scale) = scale_target {
                                let (changed, _) = state.apply_scale(req_scale);
                                if changed {
                                    got_any = true;
                                }
                                break;
                            }
                        }
                        if state.comp.push_input(ev) {
                            moved = true;
                        }
                        got_any = true;
                    }
                    if emergency_release && state.display_acquired && !state.console_locked() {
                        state.end_client();
                    }
                    if moved {
                        state.update_cursor();
                    }
                    if got_any {
                        state.notify_seat();
                    }
                }
            }
        }

        // One bounded report batch per turn, without access to console input.
        if wait_items[wireless].triggered_badge != 0 {
            if let Ok((msg, reply_cap)) = sys::ipc_try_recv(hid::SLOT) {
                state.handle_wireless(msg, reply_cap);
            }
        }

        // 3. Wayland IPC requests on `SLOT_SVC_EP`:
        if wait_items[0].triggered_badge != 0 {
            let batch = (wait_items[0].triggered_badge as usize).clamp(1, 16);
            for _ in 0..batch {
                let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) else {
                    break;
                };
                let reply = state.handle_ipc(msg);
                let _ = sys::ipc_reply(reply_cap, &reply);
            }
        }
    }
}
