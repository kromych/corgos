//! UEFI GOP linear framebuffer console with 1:2 HiDPI typography, real vertical scrolling,
//! and a stationary centered Blue Merle Cardigan Welsh Corgi watermark.
//!
//! Maintains a cached-RAM character cell grid (`FB_GRID`) so scrolling shifts lines in RAM
//! and repaints only changed cells to the framebuffer with 64-bit volatile writes (zero VRAM
//! readbacks, keeping the centered Cardigan Corgi watermark fixed behind scrolling text).

use corgos_abi::boot::{BootInfo, FB_FMT_BGRX, FB_FMT_RGBX, FB_ROTATE_CW90};
use corgos_abi::fbcon::{
    fb_cell_size, fb_scale_for_resolution, pack_fb_pixel, CorgiWatermark, FbVtSet, MAX_FB_COLS,
    MAX_FB_ROWS,
};
use corgos_abi::fbcon_glyphs::{glyph_bitmap, FbCell};
use corgos_abi::vm::KERNEL_MMIO_BASE;
use spin::Mutex;

struct FbConsole {
    va: u64,
    phys_width: usize,
    width: usize,
    height: usize,
    stride: usize,
    is_bgr: bool,
    rotate_cw90: bool,
    suspended: bool,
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
    #[inline]
    fn write_pixel(&self, lx: usize, ly: usize, color: u32) {
        let (px, py) = if self.rotate_cw90 {
            (self.phys_width - 1 - ly, lx)
        } else {
            (lx, ly)
        };
        let ptr = (self.va as *mut u32).wrapping_add(py * self.stride + px);
        // SAFETY: Callers bound `lx < self.width` and `ly < self.height`, which map inside
        // `px < self.phys_width <= self.stride` and `py < self.phys_height` of the GOP framebuffer.
        unsafe { core::ptr::write_volatile(ptr, color) };
    }

    fn clear_all(&self) {
        if self.rotate_cw90 {
            for ly in 0..self.height {
                for lx in 0..self.width {
                    let c = self.wm.bg_pixel(lx, ly);
                    self.write_pixel(lx, ly, c);
                }
            }
            return;
        }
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

    fn draw_cell(&self, col: usize, row: usize, cell: FbCell, underline_cursor: bool) {
        let x0 = col * self.cell_w;
        let y0 = row * self.cell_h;
        if x0 + self.cell_w > self.width || y0 + self.cell_h > self.height {
            return;
        }
        let ((fr, fg_g, fb_b), bg_opt) = cell.resolve_colors();
        let fg = pack_fb_pixel(fr, fg_g, fb_b, self.is_bgr);
        let solid_bg = bg_opt.map(|(br, bg_g, bb)| pack_fb_pixel(br, bg_g, bb, self.is_bgr));
        let in_wm = solid_bg.is_none()
            && self.wm.row_intersects(y0, y0 + self.cell_h)
            && (x0 + self.cell_w) > self.wm.x0
            && x0 < self.wm.x1;

        if !self.rotate_cw90 && cell.is_blank_transparent() && !in_wm && !underline_cursor {
            let bg = self.wm.bg_packed;
            let pair = (bg as u64) | ((bg as u64) << 32);
            let pairs = self.cell_w / 2;
            for py in y0..(y0 + self.cell_h) {
                let row_ptr = (self.va as *mut u32).wrapping_add(py * self.stride + x0);
                if (row_ptr as usize & 7) == 0 {
                    let row64 = row_ptr as *mut u64;
                    for i in 0..pairs {
                        // SAFETY: `row_ptr` is 8-byte aligned and `x0 + cell_w <= width <= stride`, `py < height`.
                        unsafe { core::ptr::write_volatile(row64.add(i), pair) };
                    }
                    if (self.cell_w & 1) != 0 {
                        // SAFETY: `x0 + cell_w - 1 < width <= stride` verified above.
                        unsafe { core::ptr::write_volatile(row_ptr.add(self.cell_w - 1), bg) };
                    }
                } else {
                    for ox in 0..self.cell_w {
                        // SAFETY: `x0 + ox < width <= stride` and `py < height` verified above.
                        unsafe { core::ptr::write_volatile(row_ptr.add(ox), bg) };
                    }
                }
            }
            return;
        }

        let (glyph, ext_right, ext_bottom) = glyph_bitmap(cell.glyph());
        let flat_bg = solid_bg.unwrap_or(self.wm.bg_packed);

        for gy in 0..9usize {
            let raw_bits = if gy < 8 {
                glyph[gy]
            } else if ext_bottom {
                glyph[7]
            } else {
                0
            };
            let bits = if underline_cursor && gy == 7 { 0xFF } else { raw_bits };
            let right_lit = ext_right && (bits & 0x01) != 0;

            for dy in 0..self.sy {
                let py = y0 + gy * self.sy + dy;
                if !self.rotate_cw90 {
                    let row_ptr = (self.va as *mut u32).wrapping_add(py * self.stride + x0);
                    if self.sx == 2 && !in_wm && (row_ptr as usize & 7) == 0 {
                        let row64 = row_ptr as *mut u64;
                        let fg_pair = (fg as u64) | ((fg as u64) << 32);
                        let bg_pair = (flat_bg as u64) | ((flat_bg as u64) << 32);
                        for gx in 0..8 {
                            let p = if (bits & (0x80 >> gx)) != 0 { fg_pair } else { bg_pair };
                            // SAFETY: `x0 + 18 <= width <= stride` and `py < height` verified above;
                            // `x0 = col * 18` is even, so `row64.add(gx)` stays 8-byte aligned on even strides.
                            unsafe { core::ptr::write_volatile(row64.add(gx), p) };
                        }
                        let p8 = if right_lit { fg_pair } else { bg_pair };
                        // SAFETY: `x0 + 18 <= width <= stride` verified above; `row64.add(8)` is pixels 16..18.
                        unsafe { core::ptr::write_volatile(row64.add(8), p8) };
                        continue;
                    }
                }
                for gx in 0..9 {
                    let lit = if gx < 8 {
                        (bits & (0x80 >> gx)) != 0
                    } else {
                        right_lit
                    };
                    for dx in 0..self.sx {
                        let ox = gx * self.sx + dx;
                        let color = if lit {
                            fg
                        } else if in_wm {
                            self.wm.bg_pixel(x0 + ox, py)
                        } else {
                            flat_bg
                        };
                        self.write_pixel(x0 + ox, py, color);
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
    let phys_width = boot_info.fb_width as usize;
    let phys_height = boot_info.fb_height as usize;
    let rotate_cw90 = boot_info.fb_rotation == FB_ROTATE_CW90
        || (boot_info.fb_rotation == 0 && phys_width < phys_height);
    let (width, height) = if rotate_cw90 {
        (phys_height, phys_width)
    } else {
        (phys_width, phys_height)
    };
    let is_bgr = boot_info.fb_pixel_format == FB_FMT_BGRX;
    let (sx, sy) = fb_scale_for_resolution(width as u32, height as u32);
    let (cell_w, cell_h) = fb_cell_size(sx, sy);
    let cols = (width / cell_w).clamp(1, MAX_FB_COLS);
    let rows = (height / cell_h).clamp(1, MAX_FB_ROWS);
    let con = FbConsole {
        va: KERNEL_MMIO_BASE + boot_info.fb_phys,
        phys_width,
        width,
        height,
        stride: boot_info.fb_stride as usize,
        is_bgr,
        rotate_cw90,
        suspended: false,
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
    if fb.suspended {
        return;
    }
    if let Some((oc, or)) = fb.drawn_cursor.take() {
        let cell = vts.cell_at(oc, or);
        fb.draw_cell(oc, or, cell, false);
    }
    vts.flush_diff(|c, r, cell| fb.draw_cell(c, r, cell, false));
    if vts.cursor_visible() {
        let (nc, nr) = vts.cursor();
        let cell = vts.cell_at(nc, nr);
        fb.draw_cell(nc, nr, cell, true);
        fb.drawn_cursor = Some((nc, nr));
    }
}

/// Suspend or resume GOP console painting (used when userspace `gfxd` owns the display).
pub fn set_suspended(suspended: bool) {
    if let Some(mut fb_guard) = FB.try_lock() {
        if let Some(ref mut fb) = *fb_guard {
            let was = fb.suspended;
            fb.suspended = suspended;
            if was && !suspended {
                fb.clear_all();
                if let Some(vts) = FB_VTS.try_lock() {
                    for r in 0..vts.rows() {
                        for c in 0..vts.cols() {
                            let cell = vts.cell_at(c, r);
                            if !cell.is_blank_transparent() {
                                fb.draw_cell(c, r, cell, false);
                            }
                        }
                    }
                    if vts.cursor_visible() {
                        let (nc, nr) = vts.cursor();
                        let cell = vts.cell_at(nc, nr);
                        fb.draw_cell(nc, nr, cell, true);
                        fb.drawn_cursor = Some((nc, nr));
                    }
                }
            }
        }
    }
}

/// Retarget the kernel framebuffer console to a new linear framebuffer (e.g., when
/// `gfxd` switches scanout to an external HDMI/USB-C DisplayPort monitor or back).
pub fn reconfigure(
    fb_phys: u64,
    phys_w: u32,
    phys_h: u32,
    phys_stride: u32,
    rotation: u32,
) -> bool {
    if fb_phys == 0 || phys_w < 64 || phys_h < 64 || phys_stride < phys_w {
        return false;
    }
    let fb_bytes = (phys_stride as u64)
        .saturating_mul(phys_h as u64)
        .saturating_mul(4);
    let max_mmio = if cfg!(target_arch = "x86_64") {
        512u64 << 30
    } else {
        4u64 << 30
    };
    if fb_phys.saturating_add(fb_bytes) > max_mmio {
        return false;
    }
    let Some(mut fb_guard) = FB.try_lock() else {
        return false;
    };
    let is_bgr = fb_guard.as_ref().is_none_or(|f| f.is_bgr);
    let suspended = fb_guard.as_ref().is_some_and(|f| f.suspended);
    let phys_width = phys_w as usize;
    let phys_height = phys_h as usize;
    let rotate_cw90 = rotation == FB_ROTATE_CW90;
    let (width, height) = if rotate_cw90 {
        (phys_height, phys_width)
    } else {
        (phys_width, phys_height)
    };
    let (sx, sy) = fb_scale_for_resolution(width as u32, height as u32);
    let (cell_w, cell_h) = fb_cell_size(sx, sy);
    let cols = (width / cell_w).clamp(1, MAX_FB_COLS);
    let rows = (height / cell_h).clamp(1, MAX_FB_ROWS);
    let mut con = FbConsole {
        va: KERNEL_MMIO_BASE + fb_phys,
        phys_width,
        width,
        height,
        stride: phys_stride as usize,
        is_bgr,
        rotate_cw90,
        suspended,
        sx,
        sy,
        cell_w,
        cell_h,
        wm: CorgiWatermark::new(width, height, is_bgr),
        drawn_cursor: None,
    };
    if let Some(mut vts) = FB_VTS.try_lock() {
        vts.reset(cols, rows);
        if !con.suspended {
            con.clear_all();
            if vts.cursor_visible() {
                let (nc, nr) = vts.cursor();
                let cell = vts.cell_at(nc, nr);
                con.draw_cell(nc, nr, cell, true);
                con.drawn_cursor = Some((nc, nr));
            }
        }
    }
    *fb_guard = Some(con);
    true
}

/// Query active UEFI GOP framebuffer text geometry `(cols, rows)`, if initialized.
pub fn size() -> Option<(usize, usize)> {
    let fb_guard = FB.try_lock()?;
    if fb_guard.is_none() {
        return None;
    }
    let vts = FB_VTS.try_lock()?;
    Some((vts.cols(), vts.rows()))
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
