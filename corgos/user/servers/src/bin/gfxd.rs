//! Userspace hardware 2D graphics driver and Wayland-style compositor (`gfxd`).
//!
//! Hardware backends:
//! - Intel Gen9 / Gen9LP / Gen9.5 (`8086:5917` KBL-R UHD 620 on Dell XPS 13 9370,
//!   `8086:3185` GLK UHD 600 on GPD MicroPC, and additional SKL/APL/KBL/CFL/WHL IDs):
//!   BAR0 MMIO display pipe/plane discovery, Display Engine VBlank MSI, BAR0 GGTT
//!   mapping + 64x64 ARGB8888 hardware cursor plane (with CW90 rotation / 2x HiDPI
//!   scaling), and 64-bit volatile linear BAR2 VRAM presentation.
//! - UEFI GOP linear framebuffer fallback for QEMU/KVM (`x86_64` & `aarch64`) with
//!   software arrow cursor compositing.
//! - Headless virtual `1280x720` compositor when booted without a framebuffer.
//!
//! Blocks in `SYS_EVENT_WAIT([SLOT_SVC_EP, SLOT_INPUT_NOTIF, optional vblank_notif])`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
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
    choose_cursor_ggtt_addr, lookup_intel_gpu, transform_cursor_bitmap, transform_cursor_pos,
    Gen9Mmio, IntelGen9Display, CURSOR_DIM, CURSOR_PAGES, GEN9_BAR0_SIZE,
};
use corgos_gfx::wayland::{
    Compositor, WlDisplayInfo, MAX_CLIPBOARD_BYTES, WL_HW_FLAG_HW_CURSOR, WL_HW_FLAG_INTEL_GEN9,
    WL_HW_FLAG_VBLANK_IRQ, WL_OP_COMMIT_SURFACE, WL_OP_CREATE_SURFACE, WL_OP_DESTROY_SURFACE,
    WL_OP_GET_CLIPBOARD, WL_OP_GET_DISPLAY_INFO, WL_OP_POLL_EVENT, WL_OP_QUERY_STATUS,
    WL_OP_REGISTER_WAKE, WL_OP_SET_CLIPBOARD, WL_OP_SET_SURFACE_POS, WL_SURFACE_FLAG_RAISE,
};
use corgos_servers::input_ring::InputShmRing;
use corgos_servers::{
    read_boot_config, signal_daemon_ready, SLOT_FB_MMIO, SLOT_HW_IRQ, SLOT_HW_REG,
    SLOT_INPUT_NOTIF, SLOT_INPUT_SHM, SLOT_SVC_EP,
};
use libcorgo::{heap, sys, uprintln};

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

/// Blit a damaged logical rectangle to mapped VRAM using 64-bit volatile writes where
/// aligned (halves PCIe/uncached write transactions on 4K XPS 9370 and tiled CW90 GPD).
fn present_to_vram(fb_va: u64, src: &[u32], geom: &DisplayGeometry, damage: Rect) {
    if fb_va == 0 {
        return;
    }
    let r = damage.intersect(geom.logical_bounds());
    if r.is_empty() {
        return;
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

    match (geom.rotation, geom.scale, geom.order) {
        (Rotation::Deg0, 1, PixelOrder::Bgrx) => {
            for y in y0..y1 {
                let s_off = y * lw + x0;
                let d_off = y * pstride + x0;
                let mut i = 0usize;
                let n = x1 - x0;
                if ((d_off & 1) == 1) && i < n {
                    // SAFETY: `y < ph` and `x0 + i < pw <= pstride` lie within mapped VRAM.
                    unsafe { write_volatile(base.add(d_off), src[s_off] & 0x00FF_FFFF) };
                    i += 1;
                }
                while i + 1 < n {
                    let p0 = (src[s_off + i] & 0x00FF_FFFF) as u64;
                    let p1 = (src[s_off + i + 1] & 0x00FF_FFFF) as u64;
                    // SAFETY: `d_off + i` is even (8-byte aligned) and `d_off + i + 1 < ph * pstride`.
                    unsafe {
                        write_volatile(base.add(d_off + i) as *mut u64, p0 | (p1 << 32));
                    }
                    i += 2;
                }
                if i < n {
                    // SAFETY: `d_off + i < ph * pstride` lies within mapped VRAM.
                    unsafe { write_volatile(base.add(d_off + i), src[s_off + i] & 0x00FF_FFFF) };
                }
            }
        }
        (Rotation::Deg0, 2, order) => {
            // 4K HiDPI 2x2 pixel doubling: each logical pixel writes one aligned 64-bit pair
            // onto two physical scanlines.
            for y in y0..y1 {
                let py0 = y * 2;
                let py1 = py0 + 1;
                if py1 >= ph {
                    break;
                }
                let s_row = &src[y * lw..y * lw + lw];
                let d0 = py0 * pstride;
                let d1 = py1 * pstride;
                let even_stride = (pstride & 1) == 0;
                for (off, &pix) in s_row[x0..x1].iter().enumerate() {
                    let c = order.convert(pix);
                    let px = (x0 + off) * 2;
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
                }
            }
        }
        (Rotation::Cw90, 1, order) => {
            // 8x8 cache-tiled CW90 blit: logical `(lx, ly)` -> physical `(pw - 1 - ly, lx)`.
            let mut tile = [0u32; 64];
            let mut by = y0;
            while by < y1 {
                let th = (y1 - by).min(8);
                let mut bx = x0;
                while bx < x1 {
                    let tw = (x1 - bx).min(8);
                    for ty in 0..th {
                        let s_base = (by + ty) * lw + bx;
                        let dst_col = th - 1 - ty;
                        for tx in 0..tw {
                            tile[tx * 8 + dst_col] = order.convert(src[s_base + tx]);
                        }
                    }
                    let px_start = pw - (by + th);
                    for tx in 0..tw {
                        let py = bx + tx;
                        let d_off = py * pstride + px_start;
                        let mut k = 0usize;
                        if ((d_off & 1) == 1) && k < th {
                            // SAFETY: `py < ph` and `px_start + k < pw <= pstride` lie within VRAM.
                            unsafe { write_volatile(base.add(d_off), tile[tx * 8]) };
                            k += 1;
                        }
                        while k + 1 < th {
                            let p0 = tile[tx * 8 + k] as u64;
                            let p1 = tile[tx * 8 + k + 1] as u64;
                            // SAFETY: `d_off + k` is 8-byte aligned and `px_start + k + 1 < pw`.
                            unsafe {
                                write_volatile(base.add(d_off + k) as *mut u64, p0 | (p1 << 32));
                            }
                            k += 2;
                        }
                        if k < th {
                            // SAFETY: `px_start + k < pw <= pstride` lies within mapped VRAM.
                            unsafe { write_volatile(base.add(d_off + k), tile[tx * 8 + k]) };
                        }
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
                    let c = geom.order.convert(src[ly * lw + lx]);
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
                            }
                        }
                    }
                }
            }
        }
    }
}

fn format_proc_gfx(
    geom: &DisplayGeometry,
    intel: Option<&IntelBackend>,
    comp: &Compositor,
    fb_phys: u64,
    display_acquired: bool,
) -> String {
    if let Some(ig) = intel {
        let pipe_ch = match ig.disp.pipe_info.pipe {
            0 => 'A',
            1 => 'B',
            _ => 'C',
        };
        let frm = ig.disp.read_frame_count(&ig.mmio);
        format!(
            "driver: intel_gen9\ndevice: {} (8086:{:04x})\npipe: {}\nphys: {}x{} stride={}\nlogical: {}x{} scale={} rotate={}\nfb_phys: {:#x}\nhw_cursor: {}\nvblank_irq: {}\nvblank_count: {}\npipe_frmcount: {}\nsurfaces: {}\nframes_composited: {}\nacquired: {}\n",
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
            if ig.cursor_ggtt.is_some() { "yes" } else { "no" },
            if ig.disp.vblank_enabled { "yes" } else { "no" },
            ig.disp.vblank_count,
            frm,
            comp.active_surface_count(),
            comp.frames_composited,
            if display_acquired { "yes" } else { "no" },
        )
    } else if fb_phys != 0 {
        format!(
            "driver: uefi_gop\ndevice: Linear Framebuffer\nphys: {}x{} stride={}\nlogical: {}x{} scale={} rotate={}\nfb_phys: {:#x}\nhw_cursor: no\nvblank_irq: no\nsurfaces: {}\nframes_composited: {}\nacquired: {}\n",
            geom.phys_w,
            geom.phys_h,
            geom.phys_stride,
            geom.logical_w,
            geom.logical_h,
            geom.scale,
            geom.rotation.label(),
            fb_phys,
            comp.active_surface_count(),
            comp.frames_composited,
            if display_acquired { "yes" } else { "no" },
        )
    } else {
        format!(
            "driver: virtual\ndevice: Headless Compositor\nlogical: {}x{} scale={} rotate={}\nsurfaces: {}\nframes_composited: {}\nacquired: {}\n",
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

    // Allocate 4 physically contiguous pages mapped UNCACHED so Intel's Display Engine
    // reads the 64x64 ARGB cursor bitmap directly from DRAM without CPU cache flushes.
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

    let mut intel = if (cfg.hw_present & 1) != 0 {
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
    let mut comp = Compositor::new(geom, hw_cursor_capable);

    if let Some(ref ig) = intel {
        let pipe_ch = match ig.disp.pipe_info.pipe {
            0 => 'A',
            1 => 'B',
            _ => 'C',
        };
        uprintln!(
            "[gfxd] {} (8086:{:04x}) pipe={} phys={}x{} logical={}x{} scale={} rot={} hw_cursor={} vblank_irq={}",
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
            if ig.disp.vblank_enabled { "yes" } else { "no" }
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

    let mut surfaces: BTreeMap<u32, MappedSurface> = BTreeMap::new();
    let mut client_wake_notif: Option<CapId> = None;
    let mut display_acquired = false;
    let scratch_va = heap::reserve_va_range(4096);

    let acquire_display = |acquired: &mut bool,
                           intel: &mut Option<IntelBackend>,
                           comp: &mut Compositor| {
        if *acquired {
            return;
        }
        *acquired = true;
        let _ = sys::fb_console_set_suspended(CAP_PERF_READER, true);
        if let Some(ring) = input_ring {
            ring.set_gfx_active(true);
        }
        if let Some(ref mut ig) = intel {
            if let Some(ggtt) = ig.cursor_ggtt {
                if ig.cursor_phys != 0 {
                    let (px, py) = transform_cursor_pos(
                        comp.cursor_x,
                        comp.cursor_y,
                        geom.phys_w,
                        geom.phys_h,
                        geom.rotation,
                        geom.scale,
                    );
                    let ok = ig
                        .disp
                        .enable_hw_cursor(&mut ig.mmio, ig.cursor_phys, ggtt, px, py);
                    comp.hw_cursor = ok;
                }
            }
        }
        comp.damage.mark_all(geom.logical_bounds());
    };

    let release_display = |acquired: &mut bool, intel: &mut Option<IntelBackend>| {
        if !*acquired {
            return;
        }
        *acquired = false;
        if let Some(ref mut ig) = intel {
            ig.disp.disable_hw_cursor(&mut ig.mmio);
        }
        if let Some(ring) = input_ring {
            ring.set_gfx_active(false);
        }
        let _ = sys::fb_console_set_suspended(CAP_PERF_READER, false);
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
        let input_slot = if input_ring.is_some() {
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
        let vblank_slot = intel.as_ref().and_then(|ig| ig.vblank_notif).map(|cap| {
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

        // 1. Hardware VBlank MSI from Intel Display Engine:
        if let Some(vi) = vblank_slot {
            if wait_items[vi].triggered_badge != 0 {
                if let Some(ref mut ig) = intel {
                    let _ = ig.disp.handle_irq(&mut ig.mmio);
                }
                let _ = sys::irq_ack(SLOT_HW_IRQ);
            }
        }

        // 2. Hardware PS/2 + USB HID input ring events:
        if let Some(ii) = input_slot {
            if wait_items[ii].triggered_badge != 0 {
                if let Some(ring) = input_ring {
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
                        if comp.push_input(ev) {
                            moved = true;
                        }
                        got_any = true;
                    }
                    if emergency_release && display_acquired {
                        release_display(&mut display_acquired, &mut intel);
                    }
                    if moved && display_acquired {
                        if comp.hw_cursor {
                            if let Some(ref mut ig) = intel {
                                let (px, py) = transform_cursor_pos(
                                    comp.cursor_x,
                                    comp.cursor_y,
                                    geom.phys_w,
                                    geom.phys_h,
                                    geom.rotation,
                                    geom.scale,
                                );
                                ig.disp.move_hw_cursor(&mut ig.mmio, px, py);
                            }
                        } else {
                            let dirty = comp.composite(|sid| {
                                surfaces.get(&sid).map(|ms| {
                                    // SAFETY: `ms.va` maps `ms.pages * 4096 >= ms.len_u32 * 4` readable.
                                    unsafe {
                                        core::slice::from_raw_parts(ms.va as *const u32, ms.len_u32)
                                    }
                                })
                            });
                            present_to_vram(fb_va, &comp.backbuffer, &geom, dirty);
                        }
                    }
                    if got_any {
                        if let Some(wn) = client_wake_notif {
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
                let mut reply = IpcMsg::default();
                let cap0 = if msg.cap_count > 0 { msg.caps[0] } else { 0 };
                let mut cap0_consumed = false;

                match msg.tag {
                    WL_OP_GET_DISPLAY_INFO => {
                        let mut hw_flags = 0u32;
                        let mut pci_dev_id = 0u16;
                        if let Some(ref ig) = intel {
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
                            logical_w: geom.logical_w,
                            logical_h: geom.logical_h,
                            phys_w: geom.phys_w,
                            phys_h: geom.phys_h,
                            scale: geom.scale,
                            rotation: geom.rotation.to_abi(),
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
                            if sys::vm_map(CAP_SELF_ASPACE, cap0, va, VmPerms::READ, pages).is_ok()
                            {
                                if let Some(sid) = comp.create_surface(x, y, w, h, flags) {
                                    surfaces.insert(
                                        sid,
                                        MappedSurface {
                                            shm_cap: cap0,
                                            va,
                                            pages,
                                            len_u32,
                                        },
                                    );
                                    cap0_consumed = true;
                                    acquire_display(&mut display_acquired, &mut intel, &mut comp);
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
                        if comp.mark_surface_commit(sid, Rect::new(dx, dy, dw, dh)) {
                            let dirty = comp.composite(|id| {
                                surfaces.get(&id).map(|ms| {
                                    // SAFETY: `ms.va` maps `ms.pages * 4096 >= ms.len_u32 * 4` readable.
                                    unsafe {
                                        core::slice::from_raw_parts(ms.va as *const u32, ms.len_u32)
                                    }
                                })
                            });
                            if display_acquired {
                                present_to_vram(fb_va, &comp.backbuffer, &geom, dirty);
                            }
                            reply.words[0] = comp.frames_composited;
                        } else {
                            reply.words[0] = (-EINVAL as i64) as u64;
                        }
                    }
                    WL_OP_DESTROY_SURFACE => {
                        let sid = msg.words[0] as u32;
                        if let Some(ms) = surfaces.remove(&sid) {
                            let _ = sys::vm_unmap(CAP_SELF_ASPACE, ms.va, ms.pages);
                            let _ = sys::cap_delete(ms.shm_cap);
                        }
                        let _ = comp.destroy_surface(sid);
                        if surfaces.is_empty() {
                            if let Some(wn) = client_wake_notif.take() {
                                let _ = sys::cap_delete(wn);
                            }
                            release_display(&mut display_acquired, &mut intel);
                        } else if display_acquired {
                            let dirty = comp.composite(|id| {
                                surfaces.get(&id).map(|ms| {
                                    // SAFETY: `ms.va` maps `ms.pages * 4096 >= ms.len_u32 * 4` readable.
                                    unsafe {
                                        core::slice::from_raw_parts(ms.va as *const u32, ms.len_u32)
                                    }
                                })
                            });
                            present_to_vram(fb_va, &comp.backbuffer, &geom, dirty);
                        }
                        reply.words[0] = 0;
                    }
                    WL_OP_SET_SURFACE_POS => {
                        let sid = msg.words[0] as u32;
                        let x = (msg.words[1] & 0xFFFF_FFFF) as u32 as i32;
                        let y = (msg.words[1] >> 32) as u32 as i32;
                        let raise = (msg.words[2] as u32 & WL_SURFACE_FLAG_RAISE) != 0;
                        if comp.set_surface_pos(sid, x, y, raise) {
                            let dirty = comp.composite(|id| {
                                surfaces.get(&id).map(|ms| {
                                    // SAFETY: `ms.va` maps `ms.pages * 4096 >= ms.len_u32 * 4` readable.
                                    unsafe {
                                        core::slice::from_raw_parts(ms.va as *const u32, ms.len_u32)
                                    }
                                })
                            });
                            if display_acquired {
                                present_to_vram(fb_va, &comp.backbuffer, &geom, dirty);
                            }
                            reply.words[0] = 0;
                        } else {
                            reply.words[0] = (-EINVAL as i64) as u64;
                        }
                    }
                    WL_OP_POLL_EVENT => {
                        if let Some(ev) = comp.pop_seat_event() {
                            let (w0, w1) = ev.to_u64s();
                            reply.words[0] = 1;
                            reply.words[1] = w0;
                            reply.words[2] = w1;
                        } else {
                            reply.words[0] = 0;
                        }
                        reply.words[3] = ((comp.cursor_x as u32) as u64)
                            | (((comp.cursor_y as u32) as u64) << 32);
                    }
                    WL_OP_REGISTER_WAKE => {
                        if let Some(old) = client_wake_notif.take() {
                            let _ = sys::cap_delete(old);
                        }
                        if cap0 != 0 {
                            client_wake_notif = Some(cap0);
                            cap0_consumed = true;
                            if !comp.seat_events.is_empty() {
                                let _ = sys::notify_signal(cap0, 1);
                            }
                        }
                        reply.words[0] = 0;
                    }
                    WL_OP_SET_CLIPBOARD => {
                        let mime = msg.words[0] as u32;
                        let len = (msg.words[1] as usize).min(MAX_CLIPBOARD_BYTES);
                        if cap0 != 0 && len > 0 {
                            if sys::vm_map(CAP_SELF_ASPACE, cap0, scratch_va, VmPerms::READ, 1)
                                .is_ok()
                            {
                                // SAFETY: `scratch_va` maps `cap0` readable for 4096 bytes (`len <= 4096`).
                                let data = unsafe {
                                    core::slice::from_raw_parts(scratch_va as *const u8, len)
                                };
                                let seq = comp.clipboard.set(mime, data);
                                let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
                                reply.words[0] = seq as u64;
                            } else {
                                reply.words[0] = (-ENOMEM as i64) as u64;
                            }
                        } else {
                            let inline_len = len.min(32);
                            let mut buf = [0u8; 32];
                            for w in 0..4 {
                                buf[w * 8..(w + 1) * 8]
                                    .copy_from_slice(&msg.words[2 + w].to_le_bytes());
                            }
                            let seq = comp.clipboard.set(mime, &buf[..inline_len]);
                            reply.words[0] = seq as u64;
                        }
                    }
                    WL_OP_GET_CLIPBOARD => {
                        let data = &comp.clipboard.data;
                        let len = data.len().min(MAX_CLIPBOARD_BYTES);
                        reply.words[0] = comp.clipboard.mime as u64;
                        reply.words[1] = (comp.clipboard.seq as u64) | ((len as u64) << 32);
                        if cap0 != 0 && len > 0 {
                            if sys::vm_map(
                                CAP_SELF_ASPACE,
                                cap0,
                                scratch_va,
                                VmPerms::READ | VmPerms::WRITE,
                                1,
                            )
                            .is_ok()
                            {
                                // SAFETY: `scratch_va` maps `cap0` RW for 4096 bytes (`len <= 4096`).
                                unsafe {
                                    core::ptr::copy_nonoverlapping(
                                        data.as_ptr(),
                                        scratch_va as *mut u8,
                                        len,
                                    );
                                }
                                let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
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
                            &geom,
                            intel.as_ref(),
                            &comp,
                            info.fb_phys,
                            display_acquired,
                        );
                        let bytes = text.as_bytes();
                        let n = bytes.len().min(4096);
                        if cap0 != 0
                            && n > 0
                            && sys::vm_map(
                                CAP_SELF_ASPACE,
                                cap0,
                                scratch_va,
                                VmPerms::READ | VmPerms::WRITE,
                                1,
                            )
                            .is_ok()
                        {
                            // SAFETY: `scratch_va` maps `cap0` RW for 4096 bytes (`n <= 4096`).
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    bytes.as_ptr(),
                                    scratch_va as *mut u8,
                                    n,
                                );
                            }
                            let _ = sys::vm_unmap(CAP_SELF_ASPACE, scratch_va, 1);
                        }
                        let vbl = intel.as_ref().map_or(0, |ig| ig.disp.vblank_count);
                        let frm = intel
                            .as_ref()
                            .map_or(0, |ig| ig.disp.read_frame_count(&ig.mmio));
                        reply.words[0] = n as u64;
                        reply.words[1] = vbl;
                        reply.words[2] = comp.frames_composited;
                        reply.words[3] = frm as u64;
                    }
                    _ => {
                        reply.words[0] = (-ENOSYS as i64) as u64;
                    }
                }

                if cap0 != 0 && !cap0_consumed {
                    let _ = sys::cap_delete(cap0);
                }
                let _ = sys::ipc_reply(reply_cap, &reply);
            }
        }
    }
}
