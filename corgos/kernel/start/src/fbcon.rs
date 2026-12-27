//! UEFI GOP / Intel Gen9 linear framebuffer console with Write-Combining burst
//! rendering, live 1x-4x font scaling (`Ctrl++`, `Ctrl+=`, `Ctrl+-`, `Ctrl+0`),
//! real vertical scrolling, and a stationary Blue Merle Cardigan Welsh Corgi watermark.
//!
//! Maintains a cached-RAM character cell grid (`FB_VTS`) so scrolling shifts lines in RAM
//! and repaints only changed cells to Write-Combining VRAM via contiguous row copies
//! (zero VRAM readbacks).

use corgos_abi::boot::{BootInfo, FB_FMT_BGRX, FB_FMT_RGBX, FB_ROTATE_CW90};
use corgos_abi::fbcon::{
    fb_cell_size, fb_scale_for_resolution, fb_scale_from_factor, pack_fb_pixel, CorgiWatermark,
    FbVtSet, MAX_FB_COLS, MAX_FB_ROWS,
};
use corgos_abi::fbcon_glyphs::{glyph_bitmap, FbCell};
use crate::layout;
use spin::Mutex;

const MAX_SCANLINE_PX: usize = 4096;

#[inline]
fn wc_fence() {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `sfence` flushes Write-Combining store buffers to display RAM/BAR2.
    unsafe {
        core::arch::asm!("sfence", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `dmb ishst` orders prior stores to display memory.
    unsafe {
        core::arch::asm!("dmb ishst", options(nostack, preserves_flags));
    }
}

struct FbConsole {
    fb_phys: u64,
    va: u64,
    // Reset for every WC mapping. Under FB, a CPU clears its bit only after
    // discarding translations from all previous scanouts.
    stale_tlb: u64,
    phys_width: usize,
    phys_height: usize,
    width: usize,
    height: usize,
    stride: usize,
    is_bgr: bool,
    rotate_cw90: bool,
    suspended: bool,
    scale_override: Option<usize>,
    sx: usize,
    sy: usize,
    cell_w: usize,
    cell_h: usize,
    wm: CorgiWatermark,
    drawn_cursor: Option<(usize, usize)>,
}

static FB: Mutex<Option<FbConsole>> = Mutex::new(None);
static FB_VTS: Mutex<FbVtSet> = Mutex::new(FbVtSet::const_empty());
static ROW_SCRATCH: Mutex<[u32; MAX_SCANLINE_PX]> = Mutex::new([0u32; MAX_SCANLINE_PX]);

impl FbConsole {
    fn prepare_paint(&mut self) {
        if self.stale_tlb == 0 {
            return;
        }
        const _: () = assert!(crate::percpu::MAX_CPUS <= u64::BITS as usize);
        let bit = 1u64 << crate::percpu::current_cpu_id();
        if self.stale_tlb & bit != 0 {
            // Console writers run with IRQs disabled. No remote CPU needs
            // to take an IPI or acquire a lock for this local invalidation.
            crate::mm::pt_protect::flush_local_recursive_tlb();
            self.stale_tlb &= !bit;
        }
    }

    #[inline]
    fn write_pixel(&self, lx: usize, ly: usize, color: u32) {
        let (px, py) = if self.rotate_cw90 {
            (self.phys_width - 1 - ly, lx)
        } else {
            (lx, ly)
        };
        let ptr = (self.va as *mut u32).wrapping_add(py * self.stride + px);
        // SAFETY: Callers bound `lx < self.width` and `ly < self.height`, which map inside
        // `px < self.phys_width <= self.stride` and `py < self.phys_height` of the mapped FB.
        unsafe { core::ptr::write(ptr, color) };
    }

    fn clear_all(&self) {
        if self.rotate_cw90 {
            // Write physical scanlines linearly (`py = 0..phys_height`, `px = 0..phys_width`)
            // so Write-Combining buffers coalesce full 64-byte bursts even when rotated CW90.
            let mut row = ROW_SCRATCH.lock();
            let pw = self.phys_width.min(MAX_SCANLINE_PX);
            for py in 0..self.phys_height {
                let lx = py;
                for px in 0..pw {
                    let ly = self.phys_width - 1 - px;
                    row[px] = self.wm.bg_pixel(lx, ly);
                }
                let dst = (self.va as *mut u32).wrapping_add(py * self.stride);
                // SAFETY: `py < self.phys_height` and `pw <= self.phys_width <= self.stride`.
                unsafe { core::ptr::copy_nonoverlapping(row.as_ptr(), dst, pw) };
            }
            wc_fence();
            return;
        }
        let mut row = ROW_SCRATCH.lock();
        let w = self.width.min(MAX_SCANLINE_PX);
        let bg = self.wm.bg_packed;
        row[..w].fill(bg);
        for y in 0..self.height {
            let dst = (self.va as *mut u32).wrapping_add(y * self.stride);
            if y < self.wm.y0 || y >= self.wm.y1 {
                // SAFETY: `y < self.height` and `w <= self.width <= self.stride`.
                unsafe { core::ptr::copy_nonoverlapping(row.as_ptr(), dst, w) };
            } else {
                for x in 0..w {
                    row[x] = self.wm.bg_pixel(x, y);
                }
                // SAFETY: `y < self.height` and `w <= self.width <= self.stride`.
                unsafe { core::ptr::copy_nonoverlapping(row.as_ptr(), dst, w) };
                row[self.wm.x0.min(w)..self.wm.x1.min(w)].fill(bg);
            }
        }
        wc_fence();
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
        let flat_bg = solid_bg.unwrap_or(self.wm.bg_packed);

        // Fast WC scanline burst path for non-rotated displays (`cell_w <= 64`, up to 4x scale = 36 px).
        if !self.rotate_cw90 && self.cell_w <= 64 {
            let mut line = [0u32; 64];
            if cell.is_blank_transparent() && !in_wm && !underline_cursor {
                line[..self.cell_w].fill(flat_bg);
                for py in y0..(y0 + self.cell_h) {
                    let dst = (self.va as *mut u32).wrapping_add(py * self.stride + x0);
                    // SAFETY: `x0 + self.cell_w <= self.width <= self.stride` and `py < self.height`.
                    unsafe { core::ptr::copy_nonoverlapping(line.as_ptr(), dst, self.cell_w) };
                }
                return;
            }
            let (glyph, ext_right, ext_bottom) = glyph_bitmap(cell.glyph());
            for gy in 0..9usize {
                let raw_bits = if gy < 8 {
                    glyph[gy]
                } else if ext_bottom {
                    glyph[7]
                } else {
                    0
                };
                let bits = if underline_cursor && gy == 7 {
                    0xFF
                } else {
                    raw_bits
                };
                let right_lit = ext_right && (bits & 0x01) != 0;

                if !in_wm {
                    for gx in 0..9usize {
                        let lit = if gx < 8 {
                            (bits & (0x80 >> gx)) != 0
                        } else {
                            right_lit
                        };
                        let c = if lit { fg } else { flat_bg };
                        let off = gx * self.sx;
                        for dx in 0..self.sx {
                            line[off + dx] = c;
                        }
                    }
                    for dy in 0..self.sy {
                        let py = y0 + gy * self.sy + dy;
                        let dst = (self.va as *mut u32).wrapping_add(py * self.stride + x0);
                        // SAFETY: `x0 + self.cell_w <= self.width <= self.stride` and `py < self.height`.
                        unsafe { core::ptr::copy_nonoverlapping(line.as_ptr(), dst, self.cell_w) };
                    }
                } else {
                    for dy in 0..self.sy {
                        let py = y0 + gy * self.sy + dy;
                        for gx in 0..9usize {
                            let lit = if gx < 8 {
                                (bits & (0x80 >> gx)) != 0
                            } else {
                                right_lit
                            };
                            let off = gx * self.sx;
                            for dx in 0..self.sx {
                                let ox = off + dx;
                                line[ox] = if lit {
                                    fg
                                } else {
                                    self.wm.bg_pixel(x0 + ox, py)
                                };
                            }
                        }
                        let dst = (self.va as *mut u32).wrapping_add(py * self.stride + x0);
                        // SAFETY: `x0 + self.cell_w <= self.width <= self.stride` and `py < self.height`.
                        unsafe { core::ptr::copy_nonoverlapping(line.as_ptr(), dst, self.cell_w) };
                    }
                }
            }
            return;
        }

        // Rotated CW90 path: rasterize cell into physical rows (`py = x0..x0+cell_w`,
        // `px = (phys_width - y0 - cell_h)..(phys_width - y0)`) so each physical row is a
        // contiguous Write-Combining burst copy.
        let (glyph, ext_right, ext_bottom) = glyph_bitmap(cell.glyph());
        if self.rotate_cw90 && self.cell_h <= 128 {
            let mut phys_row = [0u32; 128];
            let px0 = self.phys_width - y0 - self.cell_h;
            for gx in 0..9usize {
                for dx in 0..self.sx {
                    let ox = gx * self.sx + dx;
                    let py = x0 + ox;
                    for gy in 0..9usize {
                        let raw_bits = if gy < 8 {
                            glyph[gy]
                        } else if ext_bottom {
                            glyph[7]
                        } else {
                            0
                        };
                        let bits = if underline_cursor && gy == 7 {
                            0xFF
                        } else {
                            raw_bits
                        };
                        let lit = if gx < 8 {
                            (bits & (0x80 >> gx)) != 0
                        } else {
                            ext_right && (bits & 0x01) != 0
                        };
                        for dy in 0..self.sy {
                            let ly = y0 + gy * self.sy + dy;
                            let idx = (self.phys_width - 1 - ly) - px0;
                            phys_row[idx] = if lit {
                                fg
                            } else if in_wm {
                                self.wm.bg_pixel(x0 + ox, ly)
                            } else {
                                flat_bg
                            };
                        }
                    }
                    let dst = (self.va as *mut u32).wrapping_add(py * self.stride + px0);
                    // SAFETY: `py < self.width == self.phys_height` and `px0 + self.cell_h <= self.phys_width <= self.stride`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(phys_row.as_ptr(), dst, self.cell_h);
                    }
                }
            }
            return;
        }

        for gy in 0..9usize {
            let raw_bits = if gy < 8 {
                glyph[gy]
            } else if ext_bottom {
                glyph[7]
            } else {
                0
            };
            let bits = if underline_cursor && gy == 7 {
                0xFF
            } else {
                raw_bits
            };
            let right_lit = ext_right && (bits & 0x01) != 0;
            for dy in 0..self.sy {
                let py = y0 + gy * self.sy + dy;
                for gx in 0..9usize {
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

    fn effective_scale(&self) -> (usize, usize) {
        match self.scale_override {
            Some(f) => fb_scale_from_factor(f),
            None => fb_scale_for_resolution(self.width as u32, self.height as u32),
        }
    }

    fn current_scale_factor(&self) -> usize {
        self.scale_override.unwrap_or_else(|| self.sx.clamp(1, 4))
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
        fb_phys: boot_info.fb_phys,
        va: layout::get().mmio + boot_info.fb_phys,
        stale_tlb: 0,
        phys_width,
        phys_height,
        width,
        height,
        stride: boot_info.fb_stride as usize,
        is_bgr,
        rotate_cw90,
        suspended: false,
        scale_override: None,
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

/// Upgrade the active boot framebuffer console mapping to Write-Combining (`WC`)
/// once recursive kernel page tables and `KERNEL_FB_WC_BASE` are initialized.
pub fn remap_wc() {
    // Boot CPU only, before AP startup. Keep the original MMIO alias on failure.
    if let Some(fb) = FB.lock().as_mut() {
        let bytes = (fb.stride as u64)
            .saturating_mul(fb.phys_height as u64)
            .saturating_mul(4);
        if let Some(va) = crate::mm::virt::map_kernel_fb_wc(fb.fb_phys, bytes) {
            fb.va = va;
        }
    }
}

fn repaint_active(fb: &mut FbConsole, vts: &mut FbVtSet) {
    if fb.suspended {
        return;
    }
    fb.prepare_paint();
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
    wc_fence();
}

fn redraw_full_active(fb: &mut FbConsole, vts: &mut FbVtSet) {
    if fb.suspended {
        return;
    }
    fb.prepare_paint();
    fb.clear_all();
    fb.drawn_cursor = None;
    vts.flush_diff(|c, r, cell| {
        if !cell.is_blank_transparent() {
            fb.draw_cell(c, r, cell, false);
        }
    });
    if vts.cursor_visible() {
        let (nc, nr) = vts.cursor();
        let cell = vts.cell_at(nc, nr);
        fb.draw_cell(nc, nr, cell, true);
        fb.drawn_cursor = Some((nc, nr));
    }
    wc_fence();
}

/// Suspend or resume GOP console painting (used when userspace `gfxd` owns the display).
pub fn set_suspended(suspended: bool) {
    if let Some(mut fb_guard) = FB.try_lock() {
        if let Some(ref mut fb) = *fb_guard {
            let was = fb.suspended;
            fb.suspended = suspended;
            if was && !suspended {
                if let Some(mut vts) = FB_VTS.try_lock() {
                    let (cols, rows) = (vts.cols(), vts.rows());
                    vts.resize(cols, rows);
                    redraw_full_active(fb, &mut vts);
                }
            }
        }
    }
}

/// Adjust console font scale (`0` = auto, `1..=4` = explicit `1x..=4x`, `10` = zoom in `+1`,
/// `11` = zoom out `-1`). Preserves VT text and repaints immediately.
pub fn adjust_scale(op: u64) -> Option<usize> {
    let mut fb_guard = FB.try_lock()?;
    let fb = fb_guard.as_mut()?;
    let cur = fb.current_scale_factor();
    let next_override = match op {
        0 => None,
        1..=4 => Some(op as usize),
        10 => Some((cur + 1).min(4)),
        11 => Some(cur.saturating_sub(1).max(1)),
        _ => return None,
    };
    fb.scale_override = next_override;
    let (sx, sy) = fb.effective_scale();
    let (cell_w, cell_h) = fb_cell_size(sx, sy);
    let cols = (fb.width / cell_w).clamp(1, MAX_FB_COLS);
    let rows = (fb.height / cell_h).clamp(1, MAX_FB_ROWS);
    fb.sx = sx;
    fb.sy = sy;
    fb.cell_w = cell_w;
    fb.cell_h = cell_h;
    if let Some(mut vts) = FB_VTS.try_lock() {
        vts.resize(cols, rows);
        redraw_full_active(fb, &mut vts);
    }
    Some(fb.current_scale_factor())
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
    let Some(mut vts) = FB_VTS.try_lock() else {
        return false;
    };
    let is_bgr = fb_guard.as_ref().is_none_or(|f| f.is_bgr);
    let suspended = fb_guard.as_ref().is_some_and(|f| f.suspended);
    let scale_override = fb_guard.as_ref().and_then(|f| f.scale_override);
    let phys_width = phys_w as usize;
    let phys_height = phys_h as usize;
    let rotate_cw90 = rotation == FB_ROTATE_CW90;
    let (width, height) = if rotate_cw90 {
        (phys_height, phys_width)
    } else {
        (phys_width, phys_height)
    };
    let (sx, sy) = match scale_override {
        Some(f) => fb_scale_from_factor(f),
        None => fb_scale_for_resolution(width as u32, height as u32),
    };
    let (cell_w, cell_h) = fb_cell_size(sx, sy);
    let cols = (width / cell_w).clamp(1, MAX_FB_COLS);
    let rows = (height / cell_h).clamp(1, MAX_FB_ROWS);
    // No fallible handoff steps after publishing the new WC translations.
    let Some(va) = crate::mm::virt::map_kernel_fb_wc(fb_phys, fb_bytes) else {
        return false;
    };
    let mut con = FbConsole {
        fb_phys,
        va,
        // The mapper flushed this CPU on x86 and all CPUs on AArch64.
        stale_tlb: if cfg!(target_arch = "x86_64") {
            !(1u64 << crate::percpu::current_cpu_id())
        } else {
            0
        },
        phys_width,
        phys_height,
        width,
        height,
        stride: phys_stride as usize,
        is_bgr,
        rotate_cw90,
        suspended,
        scale_override,
        sx,
        sy,
        cell_w,
        cell_h,
        wm: CorgiWatermark::new(width, height, is_bgr),
        drawn_cursor: None,
    };
    vts.resize(cols, rows);
    redraw_full_active(&mut con, &mut vts);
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
