//! UEFI GOP linear framebuffer console with 1:2 HiDPI typography, real vertical scrolling,
//! and a stationary centered Blue Merle Cardigan Welsh Corgi watermark.
//!
//! Maintains a cached-RAM character cell grid (`FB_GRID`) so scrolling shifts lines in RAM
//! and repaints only changed cells to the framebuffer with 64-bit volatile writes (zero VRAM
//! readbacks, keeping the centered Cardigan Corgi watermark fixed behind scrolling text).

use corgos_abi::boot::{BootInfo, FB_FMT_BGRX, FB_FMT_RGBX};
use corgos_abi::fbcon::{
    fb_cell_size, fb_scale_for_resolution, pack_fb_pixel, CorgiWatermark, FbVtSet, FB_FG_RGB,
    FB_PANIC_RGB, FONT_8X8, MAX_FB_COLS, MAX_FB_ROWS,
};
use corgos_abi::vm::KERNEL_MMIO_BASE;
use spin::Mutex;

struct FbConsole {
    va: u64,
    width: usize,
    height: usize,
    stride: usize,
    fg_normal: u32,
    fg_panic: u32,
    sx: usize,
    sy: usize,
    cell_w: usize,
    cell_h: usize,
    wm: CorgiWatermark,
    drawn_cursor: Option<(usize, usize)>,
}

static FB: Mutex<Option<FbConsole>> = Mutex::new(None);
static FB_VTS: Mutex<FbVtSet> = Mutex::new(FbVtSet::const_empty());

impl FbConsole {
    fn clear_all(&self) {
        let bg = self.wm.bg_packed;
        let pair = (bg as u64) | ((bg as u64) << 32);
        let pairs = self.width / 2;
        for y in 0..self.height {
            let row_ptr = (self.va as *mut u32).wrapping_add(y * self.stride);
            if y < self.wm.y0 || y >= self.wm.y1 {
                let row64 = row_ptr as *mut u64;
                for i in 0..pairs {
                    // SAFETY: `y < self.height` and `2*i + 1 < self.width <= self.stride` lie inside
                    // the validated UEFI GOP framebuffer mapped under `KERNEL_MMIO_BASE`.
                    unsafe { core::ptr::write_volatile(row64.add(i), pair) };
                }
                if (self.width & 1) != 0 {
                    // SAFETY: `self.width - 1 < self.stride` lies inside the GOP framebuffer.
                    unsafe { core::ptr::write_volatile(row_ptr.add(self.width - 1), bg) };
                }
            } else {
                for x in 0..self.width {
                    let c = self.wm.bg_pixel(x, y);
                    // SAFETY: `y < self.height` and `x < self.width <= self.stride` lie inside GOP.
                    unsafe { core::ptr::write_volatile(row_ptr.add(x), c) };
                }
            }
        }
    }

    fn draw_glyph(&self, col: usize, row: usize, ch: u8, panic_color: bool, underline_cursor: bool) {
        let fg = if panic_color {
            self.fg_panic
        } else {
            self.fg_normal
        };
        let idx = if (0x20..=0x7E).contains(&ch) {
            (ch - 0x20) as usize
        } else {
            0
        };
        let x0 = col * self.cell_w;
        let y0 = row * self.cell_h;
        let gw = 8 * self.sx;
        let gh = 8 * self.sy;
        if x0 + gw > self.width || y0 + gh > self.height {
            return;
        }
        let in_wm =
            self.wm.row_intersects(y0, y0 + gh) && (x0 + gw) > self.wm.x0 && x0 < self.wm.x1;
        if idx == 0 && !in_wm && !underline_cursor {
            let bg = self.wm.bg_packed;
            let pair = (bg as u64) | ((bg as u64) << 32);
            let pairs = gw / 2;
            for py in y0..(y0 + gh) {
                let row_ptr = (self.va as *mut u32).wrapping_add(py * self.stride + x0);
                if (row_ptr as usize & 7) == 0 {
                    let row64 = row_ptr as *mut u64;
                    for i in 0..pairs {
                        // SAFETY: `row_ptr` is 8-byte aligned and `x0 + gw <= width <= stride`, `py < height`.
                        unsafe { core::ptr::write_volatile(row64.add(i), pair) };
                    }
                    if (gw & 1) != 0 {
                        // SAFETY: `x0 + gw - 1 < width <= stride` verified above.
                        unsafe { core::ptr::write_volatile(row_ptr.add(gw - 1), bg) };
                    }
                } else {
                    for ox in 0..gw {
                        // SAFETY: `x0 + ox < width <= stride` and `py < height` verified above.
                        unsafe { core::ptr::write_volatile(row_ptr.add(ox), bg) };
                    }
                }
            }
            return;
        }
        let glyph = FONT_8X8[idx];
        for (gy, &raw_bits) in glyph.iter().enumerate() {
            let bits = if underline_cursor && gy == 7 { 0xFF } else { raw_bits };
            for dy in 0..self.sy {
                let py = y0 + gy * self.sy + dy;
                let row_ptr = (self.va as *mut u32).wrapping_add(py * self.stride + x0);
                if self.sx == 2 && !in_wm && (row_ptr as usize & 7) == 0 {
                    let row64 = row_ptr as *mut u64;
                    let fg_pair = (fg as u64) | ((fg as u64) << 32);
                    let bg_pair = (self.wm.bg_packed as u64) | ((self.wm.bg_packed as u64) << 32);
                    for gx in 0..8 {
                        let p = if (bits & (0x80 >> gx)) != 0 {
                            fg_pair
                        } else {
                            bg_pair
                        };
                        // SAFETY: `x0 + 16 <= width <= stride` and `py < height` verified above;
                        // `x0 = col * 18` is even, so `row64.add(gx)` stays aligned on even strides.
                        unsafe { core::ptr::write_volatile(row64.add(gx), p) };
                    }
                    continue;
                }
                for gx in 0..8 {
                    let lit = (bits & (0x80 >> gx)) != 0;
                    for dx in 0..self.sx {
                        let ox = gx * self.sx + dx;
                        let color = if lit {
                            fg
                        } else if in_wm {
                            self.wm.bg_pixel(x0 + ox, py)
                        } else {
                            self.wm.bg_packed
                        };
                        // SAFETY: Bounds `x0 + 8*sx <= width <= stride` and `y0 + 8*sy <= height`
                        // were verified above inside the mapped UEFI GOP framebuffer.
                        unsafe { core::ptr::write_volatile(row_ptr.add(ox), color) };
                    }
                }
            }
        }
    }
}

/// Initialize the UEFI GOP framebuffer console if `BootInfo` provides a valid linear framebuffer.
pub fn init(boot_info: &BootInfo) {
    if boot_info.fb_phys == 0
        || boot_info.fb_width == 0
        || boot_info.fb_height == 0
        || boot_info.fb_stride < boot_info.fb_width
        || !matches!(boot_info.fb_pixel_format, FB_FMT_RGBX | FB_FMT_BGRX)
    {
        return;
    }
    let fb_bytes = (boot_info.fb_stride as u64)
        .saturating_mul(boot_info.fb_height as u64)
        .saturating_mul(4);
    let max_mmio = if cfg!(target_arch = "x86_64") {
        512u64 << 30
    } else {
        4u64 << 30
    };
    if boot_info.fb_phys.saturating_add(fb_bytes) > max_mmio {
        return;
    }
    let width = boot_info.fb_width as usize;
    let height = boot_info.fb_height as usize;
    let is_bgr = boot_info.fb_pixel_format == FB_FMT_BGRX;
    let (sx, sy) = fb_scale_for_resolution(boot_info.fb_width, boot_info.fb_height);
    let (cell_w, cell_h) = fb_cell_size(sx, sy);
    let cols = (width / cell_w).clamp(1, MAX_FB_COLS);
    let rows = (height / cell_h).clamp(1, MAX_FB_ROWS);
    let (nr, ng, nb) = FB_FG_RGB;
    let (pr, pg, pb) = FB_PANIC_RGB;
    let con = FbConsole {
        va: KERNEL_MMIO_BASE + boot_info.fb_phys,
        width,
        height,
        stride: boot_info.fb_stride as usize,
        fg_normal: pack_fb_pixel(nr, ng, nb, is_bgr),
        fg_panic: pack_fb_pixel(pr, pg, pb, is_bgr),
        sx,
        sy,
        cell_w,
        cell_h,
        wm: CorgiWatermark::new(width, height, is_bgr),
        drawn_cursor: None,
    };
    FB_VTS.lock().reset(cols, rows);
    con.clear_all();
    *FB.lock() = Some(con);
}

fn repaint_active(fb: &mut FbConsole, vts: &mut FbVtSet) {
    if let Some((oc, or)) = fb.drawn_cursor.take() {
        let (ch, is_p) = vts.cell_info(oc, or);
        fb.draw_glyph(oc, or, ch, is_p, false);
    }
    vts.flush_diff(|c, r, ch, is_panic| fb.draw_glyph(c, r, ch, is_panic, false));
    let (nc, nr) = vts.cursor();
    let (ch, is_p) = vts.cell_info(nc, nr);
    fb.draw_glyph(nc, nr, ch, is_p, true);
    fb.drawn_cursor = Some((nc, nr));
}

fn write_impl(vt_opt: Option<usize>, bytes: &[u8], panic_color: bool) {
    if let Some(mut fb_guard) = FB.try_lock() {
        if let Some(ref mut fb) = *fb_guard {
            if let Some(mut vts) = FB_VTS.try_lock() {
                let vt = vt_opt.unwrap_or_else(|| vts.active_vt());
                if vts.write_vt(vt, bytes, panic_color) {
                    repaint_active(fb, &mut vts);
                }
            }
        }
    }
}

pub fn write_bytes(bytes: &[u8]) {
    write_impl(None, bytes, false);
}

pub fn write_bytes_vt(vt: usize, bytes: &[u8]) {
    write_impl(Some(vt), bytes, false);
}

pub fn switch_vt(vt: usize) {
    if let Some(mut fb_guard) = FB.try_lock() {
        if let Some(ref mut fb) = *fb_guard {
            if let Some(mut vts) = FB_VTS.try_lock() {
                if vts.switch_vt(vt) {
                    repaint_active(fb, &mut vts);
                }
            }
        }
    }
}

pub fn write_panic_str(s: &str) {
    write_impl(None, s.as_bytes(), true);
}
