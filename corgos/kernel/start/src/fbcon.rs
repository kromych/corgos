//! UEFI GOP linear framebuffer console with 1:2 HiDPI typography and Cardigan Corgi watermark.
//!
//! Renders early boot logs, userspace `SYS_DEBUG_WRITE` output, and fatal kernel panics
//! directly into the UEFI-configured 32-bit RGBX/BGRX framebuffer mapped under `KERNEL_MMIO_BASE`.
//! Preserves the centered alpha-blended Blue Merle Cardigan Welsh Corgi watermark behind text
//! and uses per-row dirty tracking with 64-bit volatile clears on wraparound.

use corgos_abi::boot::{BootInfo, FB_FMT_BGRX, FB_FMT_RGBX};
use corgos_abi::fbcon::{
    fb_cell_size, fb_scale_for_resolution, pack_fb_pixel, CorgiWatermark, FB_FG_RGB, FB_PANIC_RGB,
    FONT_8X8,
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
    cols: usize,
    rows: usize,
    col: usize,
    row: usize,
    dirty_cols: [u16; 128],
    wm: CorgiWatermark,
}

static FB: Mutex<Option<FbConsole>> = Mutex::new(None);

impl FbConsole {
    fn clear_pixel_rows(&self, y0: usize, y1: usize, max_px_x: usize) {
        let px_w = max_px_x.min(self.width);
        let y_end = y1.min(self.height);
        if px_w == 0 || y0 >= y_end {
            return;
        }
        let bg = self.wm.bg_packed;
        let pair = (bg as u64) | ((bg as u64) << 32);
        let hits_wm = self.wm.row_intersects(y0, y_end);
        for y in y0..y_end {
            let row_ptr = (self.va as *mut u32).wrapping_add(y * self.stride);
            if !hits_wm || y < self.wm.y0 || y >= self.wm.y1 {
                let pairs = px_w / 2;
                let row64 = row_ptr as *mut u64;
                for i in 0..pairs {
                    // SAFETY: `y < self.height` and `2*i + 1 < self.width <= self.stride` lie inside
                    // the validated UEFI GOP framebuffer mapped under `KERNEL_MMIO_BASE`.
                    unsafe { core::ptr::write_volatile(row64.add(i), pair) };
                }
                if (px_w & 1) != 0 {
                    // SAFETY: `px_w - 1 < self.width <= self.stride` lies inside the GOP framebuffer.
                    unsafe { core::ptr::write_volatile(row_ptr.add(px_w - 1), bg) };
                }
            } else {
                for x in 0..px_w {
                    let c = self.wm.bg_pixel(x, y);
                    // SAFETY: `y < self.height` and `x < self.width <= self.stride` lie inside GOP.
                    unsafe { core::ptr::write_volatile(row_ptr.add(x), c) };
                }
            }
        }
    }

    fn clear_all(&mut self) {
        self.clear_pixel_rows(0, self.height, self.width);
        self.dirty_cols.fill(0);
        self.col = 0;
        self.row = 0;
    }

    fn draw_glyph(&self, col: usize, row: usize, ch: u8, fg: u32) {
        let idx = if (0x20..=0x7E).contains(&ch) {
            (ch - 0x20) as usize
        } else {
            0
        };
        let glyph = FONT_8X8[idx];
        let x0 = col * self.cell_w;
        let y0 = row * self.cell_h;
        if x0 + 8 * self.sx > self.width || y0 + 8 * self.sy > self.height {
            return;
        }
        let in_wm = self.wm.row_intersects(y0, y0 + 8 * self.sy)
            && (x0 + 8 * self.sx) > self.wm.x0
            && x0 < self.wm.x1;
        for (gy, &bits) in glyph.iter().enumerate() {
            for dy in 0..self.sy {
                let py = y0 + gy * self.sy + dy;
                let row_ptr = (self.va as *mut u32).wrapping_add(py * self.stride + x0);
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

    fn mark_dirty(&mut self) {
        let slot = &mut self.dirty_cols[self.row.min(127)];
        if (self.col as u16) > *slot {
            *slot = self.col as u16;
        }
    }

    fn newline(&mut self) {
        self.col = 0;
        self.row += 1;
        if self.row >= self.rows {
            self.row = 0;
        }
        let d = self.dirty_cols[self.row.min(127)] as usize;
        if d > 0 {
            let y0 = self.row * self.cell_h;
            self.clear_pixel_rows(y0, y0 + self.cell_h, d * self.cell_w);
            self.dirty_cols[self.row.min(127)] = 0;
        }
    }

    fn write_bytes(&mut self, bytes: &[u8], panic_color: bool) {
        let fg = if panic_color {
            self.fg_panic
        } else {
            self.fg_normal
        };
        for &b in bytes {
            match b {
                b'\n' => self.newline(),
                b'\r' => self.col = 0,
                0x08 => {
                    if self.col > 0 {
                        self.col -= 1;
                        self.draw_glyph(self.col, self.row, b' ', fg);
                    }
                }
                b'\t' => {
                    let next = (self.col + 4) & !3;
                    while self.col < next && self.col < self.cols {
                        self.draw_glyph(self.col, self.row, b' ', fg);
                        self.col += 1;
                        self.mark_dirty();
                    }
                }
                0x20..=0x7E => {
                    if self.col >= self.cols {
                        self.newline();
                    }
                    self.draw_glyph(self.col, self.row, b, fg);
                    self.col += 1;
                    self.mark_dirty();
                }
                _ => {}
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
    let cols = (width / cell_w).max(1);
    let rows = (height / cell_h).max(1);
    let (nr, ng, nb) = FB_FG_RGB;
    let (pr, pg, pb) = FB_PANIC_RGB;
    let mut con = FbConsole {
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
        cols,
        rows,
        col: 0,
        row: 0,
        dirty_cols: [0; 128],
        wm: CorgiWatermark::new(width, height, is_bgr),
    };
    con.clear_all();
    *FB.lock() = Some(con);
}

pub fn write_bytes(bytes: &[u8]) {
    if let Some(mut guard) = FB.try_lock() {
        if let Some(ref mut fb) = *guard {
            fb.write_bytes(bytes, false);
        }
    }
}

pub fn write_panic_str(s: &str) {
    if let Some(mut guard) = FB.try_lock() {
        if let Some(ref mut fb) = *guard {
            fb.write_bytes(s.as_bytes(), true);
        }
    }
}
