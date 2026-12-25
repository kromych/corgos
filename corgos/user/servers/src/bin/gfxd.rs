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
//! Blocks in `SYS_EVENT_WAIT([SLOT_SVC_EP, SLOT_INPUT_NOTIF, optional vblank_notif])`.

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
use corgos_abi::cap::{CapId, CapKind, CAP_PERF_READER, CAP_SELF_ASPACE};
use corgos_abi::input::{INPUT_KEY, KEY_BS};
use corgos_abi::ipc::{EventWaitItem, IpcMsg};
use corgos_abi::posix::{EINVAL, ENOMEM, ENOSYS};
use corgos_abi::vm::VmPerms;
use corgos_gfx::blit::{
    build_arrow_cursor_64x64, DisplayGeometry, PixelOrder, Rect, Rotation,
};
use corgos_gfx::intel_gen9::{
    choose_cursor_ggtt_addr, lookup_intel_gpu, pipe_offset, transform_cursor_bitmap,
    transform_cursor_pos, Gen9Mmio, IntelGen9Display, CURSOR_DIM, CURSOR_PAGES, CUR_BUF_CFG_BASE,
    CUR_CTL_BASE, CUR_WM_0_BASE, EDP_PSR_CTL, GEN9_BAR0_SIZE, PLANE_BUF_CFG_1_BASE,
    PLANE_CTL_1_BASE, PLANE_SURF_1_BASE,
};
use corgos_gfx::wayland::{
    Compositor, WlDisplayInfo, MAX_CLIPBOARD_BYTES, WL_CAPTURE_COMPOSITOR,
    WL_CAPTURE_VRAM_LOGICAL, WL_CAPTURE_VRAM_RAW, WL_HW_FLAG_HW_CURSOR, WL_HW_FLAG_INTEL_GEN9,
    WL_HW_FLAG_VBLANK_IRQ, WL_OP_CAPTURE_SCREENSHOT, WL_OP_COMMIT_SURFACE, WL_OP_CREATE_SURFACE,
    WL_OP_DESTROY_SURFACE, WL_OP_GET_CLIPBOARD, WL_OP_GET_DISPLAY_INFO, WL_OP_POLL_EVENT,
    WL_OP_QUERY_STATUS, WL_OP_REGISTER_WAKE, WL_OP_SET_CLIPBOARD, WL_OP_SET_SURFACE_POS,
    WL_SURFACE_FLAG_RAISE,
};
use corgos_servers::input_ring::InputShmRing;
use corgos_servers::{
    read_boot_config, signal_daemon_ready, SLOT_FB_MMIO, SLOT_HW_IRQ, SLOT_HW_REG,
    SLOT_INPUT_NOTIF, SLOT_INPUT_SHM, SLOT_SVC_EP,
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

struct IntelBackend {
    mmio: RawGen9Mmio,
    disp: IntelGen9Display,
    cursor_phys: u64,
    cursor_ggtt: Option<u32>,
    vblank_notif: Option<CapId>,
}

struct MappedSurface {
    shm_cap: CapId,
    va: u64,
    pages: u64,
    len_u32: usize,
}

/// Diff `src` against the cached RAM shadow `prev` and blit only changed pixels/tiles
/// to physical VRAM using 64-bit volatile writes. Eliminates full-screen uncached BAR2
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
            for y in y0..y1 {
                let row = y * lw;
                let mut x = x0;
                while x < x1 {
                    if !force_full && src[row + x] == prev[row + x] {
                        x += 1;
                        continue;
                    }
                    let rs = x;
                    while x < x1 && (force_full || src[row + x] != prev[row + x]) {
                        prev[row + x] = src[row + x];
                        x += 1;
                    }
                    let n = x - rs;
                    let d_off = y * pstride + rs;
                    let s_off = row + rs;
                    let mut i = 0usize;
                    if ((d_off & 1) == 1) && i < n {
                        // SAFETY: `y < ph` and `rs < pw <= pstride` lie within mapped VRAM.
                        unsafe { write_volatile(base.add(d_off), src[s_off] & 0x00FF_FFFF) };
                        i += 1;
                    }
                    while i + 1 < n {
                        let p0 = (src[s_off + i] & 0x00FF_FFFF) as u64;
                        let p1 = (src[s_off + i + 1] & 0x00FF_FFFF) as u64;
                        // SAFETY: `d_off + i` is 8-byte aligned and inside mapped VRAM.
                        unsafe {
                            write_volatile(base.add(d_off + i) as *mut u64, p0 | (p1 << 32));
                        }
                        i += 2;
                    }
                    if i < n {
                        // SAFETY: `d_off + i < ph * pstride` lies inside mapped VRAM.
                        unsafe { write_volatile(base.add(d_off + i), src[s_off + i] & 0x00FF_FFFF) };
                    }
                    written += n as u64;
                }
            }
        }
        (Rotation::Deg0, 2, order) => {
            let even_stride = (pstride & 1) == 0;
            for y in y0..y1 {
                let py0 = y * 2;
                let py1 = py0 + 1;
                if py1 >= ph {
                    break;
                }
                let row = y * lw;
                let d0 = py0 * pstride;
                let d1 = py1 * pstride;
                for x in x0..x1 {
                    let pix = src[row + x];
                    if !force_full && pix == prev[row + x] {
                        continue;
                    }
                    prev[row + x] = pix;
                    let c = order.convert(pix);
                    let px = x * 2;
                    if even_stride {
                        let pair = (c as u64) | ((c as u64) << 32);
                        // SAFETY: `px` and `pstride` are even so `d0 + px` and `d1 + px` are 8-byte aligned inside VRAM.
                        unsafe {
                            write_volatile(base.add(d0 + px) as *mut u64, pair);
                            write_volatile(base.add(d1 + px) as *mut u64, pair);
                        }
                    } else {
                        // SAFETY: `px + 1 < pw <= pstride` and `py1 < ph` lie inside mapped VRAM.
                        unsafe {
                            write_volatile(base.add(d0 + px), c);
                            write_volatile(base.add(d0 + px + 1), c);
                            write_volatile(base.add(d1 + px), c);
                            write_volatile(base.add(d1 + px + 1), c);
                        }
                    }
                    written += 4;
                }
            }
        }
        (Rotation::Cw90, 1, order) => {
            // 8x8 cache-tiled CW90 diff blit: skips unchanged 8x8 tiles completely in RAM.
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
                            let mut k = 0usize;
                            if ((d_off & 1) == 1) && k < th {
                                // SAFETY: `py < ph` and `px_start < pw <= pstride` lie within VRAM.
                                unsafe { write_volatile(base.add(d_off), tile[tx * 8]) };
                                k += 1;
                            }
                            while k + 1 < th {
                                let p0 = tile[tx * 8 + k] as u64;
                                let p1 = tile[tx * 8 + k + 1] as u64;
                                // SAFETY: `d_off + k` is 8-byte aligned and inside mapped VRAM.
                                unsafe {
                                    write_volatile(
                                        base.add(d_off + k) as *mut u64,
                                        p0 | (p1 << 32),
                                    );
                                }
                                k += 2;
                            }
                            if k < th {
                                // SAFETY: `px_start + k < pw <= pstride` lies within mapped VRAM.
                                unsafe { write_volatile(base.add(d_off + k), tile[tx * 8 + k]) };
                            }
                        }
                        written += (tw * th) as u64;
                    }
                    bx += 8;
                }
                by += 8;
            }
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
        format!(
            "driver: intel_gen9\ndevice: {} (8086:{:04x})\npipe: {}\nphys: {}x{} stride={}\nlogical: {}x{} scale={} rotate={}\nfb_phys: {:#x} fb_mapped: {}\nplane_ctl: {:#010x} plane_surf: {:#010x} plane_ddb: {:#010x}\ncur_ctl: {:#010x} cur_ddb: {:#010x} cur_wm0: {:#010x} psr_ctl: {:#010x}\nhw_cursor: {} active: {}\nvblank_irq: {} vblank_count: {} fifo_underruns: {}\npipe_frmcount: {}\nsurfaces: {} frames_composited: {} vram_px: {}\nacquired: {}\n",
            ig.disp.gpu.name,
            ig.disp.gpu.device_id,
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

    let mut cursor_phys = 0u64;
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
            let logical = build_arrow_cursor_64x64();
            let mut phys_bmp = [0u32; CURSOR_DIM * CURSOR_DIM];
            transform_cursor_bitmap(&logical, &mut phys_bmp, geom.rotation, geom.scale);
            // SAFETY: `cur_va` maps `CURSOR_PAGES * 4096 = 16384` bytes (`64*64*4`) RW uncached.
            let dst = unsafe {
                core::slice::from_raw_parts_mut(cur_va as *mut u32, CURSOR_DIM * CURSOR_DIM)
            };
            for (d, &s) in dst.iter_mut().zip(phys_bmp.iter()) {
                // SAFETY: `d` points inside uncached DMA memory mapped above.
                unsafe { write_volatile(d as *mut u32, s) };
            }
            cursor_phys = cur_pa;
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
                Some(notif)
            } else {
                let _ = sys::cap_delete(notif);
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    Some(IntelBackend {
        mmio,
        disp,
        cursor_phys,
        cursor_ggtt,
        vblank_notif,
    })
}

struct ServerState {
    geom: DisplayGeometry,
    fb_phys: u64,
    fb_va: u64,
    input_ring: Option<InputShmRing>,
    intel: Option<IntelBackend>,
    comp: Compositor,
    prev_vram: Vec<u32>,
    vram_valid: bool,
    vram_pixels_written: u64,
    surfaces: BTreeMap<u32, MappedSurface>,
    client_wake_notif: Option<CapId>,
    display_acquired: bool,
    scratch_va: u64,
    capture_va: u64,
}

impl ServerState {
    fn acquire_display(&mut self) {
        if self.display_acquired {
            return;
        }
        self.display_acquired = true;
        self.vram_valid = false;
        let _ = sys::fb_console_set_suspended(CAP_PERF_READER, true);
        if let Some(ring) = self.input_ring {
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
                        |_| {
                            // Allow 1 full 60 Hz frame (~20 ms) for Primary Plane DDB shrink to latch.
                            sys::thread_sleep_ns(20_000_000);
                        },
                    );
                }
            }
        }
        self.comp.hw_cursor = hw_cur_ok;
        self.comp.damage.mark_all(self.geom.logical_bounds());
    }

    fn release_display(&mut self) {
        if !self.display_acquired {
            return;
        }
        self.display_acquired = false;
        self.vram_valid = false;
        if let Some(ref mut ig) = self.intel {
            ig.disp.disable_hw_cursor(&mut ig.mmio);
        }
        if let Some(ring) = self.input_ring {
            ring.set_gfx_active(false);
        }
        let _ = sys::fb_console_set_suspended(CAP_PERF_READER, false);
    }

    fn composite_and_present(&mut self) {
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

    fn handle_ipc(&mut self, msg: IpcMsg) -> IpcMsg {
        let mut reply = IpcMsg::default();
        let cap0 = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
        let mut cap0_consumed = false;

        match msg.tag {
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
                if cap0 == 0 || len_u32 == 0 || pages == 0 || pages > 4096 {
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
                            reply.words[0] = (-ENOMEM as i64) as u64;
                        }
                    } else {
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
                let sid = msg.words[0] as u32;
                if let Some(ms) = self.surfaces.remove(&sid) {
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, ms.va, ms.pages);
                    let _ = sys::cap_delete(ms.shm_cap);
                }
                let _ = self.comp.destroy_surface(sid);
                if self.surfaces.is_empty() {
                    if let Some(wn) = self.client_wake_notif.take() {
                        let _ = sys::cap_delete(wn);
                    }
                    self.release_display();
                } else if self.display_acquired {
                    self.composite_and_present();
                }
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
            WL_OP_POLL_EVENT => {
                if let Some(ev) = self.comp.pop_seat_event() {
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
        if sys::mmio_map(CAP_SELF_ASPACE, SLOT_FB_MMIO, va, fb_pages).is_ok() {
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
        input_ring,
        intel,
        comp,
        prev_vram: vec![0u32; logical_pixels],
        vram_valid: false,
        vram_pixels_written: 0,
        surfaces: BTreeMap::new(),
        client_wake_notif: None,
        display_acquired: false,
        scratch_va: heap::reserve_va_range(4096),
        capture_va: heap::reserve_va_range(CAPTURE_CHUNK_PAGES * 4096),
    };

    signal_daemon_ready();

    loop {
        let mut wait_items = [EventWaitItem::default(); 3];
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

        if sys::event_wait(&mut wait_items[..wait_count], 0).is_err() {
            continue;
        }

        // 1. Hardware VBlank / FIFO-underrun MSI from Intel Display Engine:
        if let Some(vi) = vblank_slot {
            if wait_items[vi].triggered_badge != 0 {
                let mut underrun_fallback = false;
                if let Some(ref mut ig) = state.intel {
                    let (_vbl, underrun) = ig.disp.handle_irq(&mut ig.mmio);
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
            }
        }

        // 2. Hardware PS/2 + USB HID input ring events:
        if let Some(ii) = input_slot {
            if wait_items[ii].triggered_badge != 0 {
                if let Some(ring) = state.input_ring {
                    let mut got_any = false;
                    let mut moved = false;
                    let mut emergency_release = false;
                    while let Some(ev) = ring.pop() {
                        if ev.kind == INPUT_KEY
                            && ev.is_pressed()
                            && ev.code == KEY_BS
                            && ev.ctrl()
                            && ev.alt()
                        {
                            emergency_release = true;
                        }
                        if state.comp.push_input(ev) {
                            moved = true;
                        }
                        got_any = true;
                    }
                    if emergency_release && state.display_acquired {
                        state.release_display();
                    }
                    if moved && state.display_acquired {
                        if state.comp.hw_cursor {
                            if let Some(ref mut ig) = state.intel {
                                let (px, py) = transform_cursor_pos(
                                    state.comp.cursor_x,
                                    state.comp.cursor_y,
                                    state.geom.phys_w,
                                    state.geom.phys_h,
                                    state.geom.rotation,
                                    state.geom.scale,
                                );
                                ig.disp.move_hw_cursor(&mut ig.mmio, px, py);
                            }
                        } else {
                            state.composite_and_present();
                        }
                    }
                    if got_any {
                        if let Some(wn) = state.client_wake_notif {
                            let _ = sys::notify_signal(wn, 1);
                        }
                    }
                }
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
