//! 2D software rasterizer, damage tracker, HiDPI 2x2 scaler, and 8x8 cache-tiled
//! rotated framebuffer blitter (`#![forbid(unsafe_code)]`).
//!
//! Pixel convention inside CorgOS graphics buffers is packed `0xAARRGGBB` (`u32`),
//! which matches little-endian UEFI `BGRX` (`BlueGreenRedReserved8BitPerColor`)
//! directly without per-pixel channel swizzling.

#![forbid(unsafe_code)]

use corgos_abi::boot::{
    FB_FMT_RGBX, FB_ROTATE_0, FB_ROTATE_180, FB_ROTATE_CW270, FB_ROTATE_CW90,
};
use corgos_abi::fbcon::{CorgiWatermark, FONT_8X8};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rotation {
    Deg0,
    Cw90,
    Deg180,
    Cw270,
}

impl Rotation {
    pub const fn from_abi(v: u32) -> Self {
        match v {
            FB_ROTATE_CW90 => Self::Cw90,
            FB_ROTATE_180 => Self::Deg180,
            FB_ROTATE_CW270 => Self::Cw270,
            _ => Self::Deg0,
        }
    }

    pub const fn to_abi(self) -> u32 {
        match self {
            Self::Deg0 => FB_ROTATE_0,
            Self::Cw90 => FB_ROTATE_CW90,
            Self::Deg180 => FB_ROTATE_180,
            Self::Cw270 => FB_ROTATE_CW270,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Deg0 => "0",
            Self::Cw90 => "CW90",
            Self::Deg180 => "180",
            Self::Cw270 => "CW270",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelOrder {
    /// Little-endian `[B, G, R, X]` = `0x00RRGGBB` (standard Intel/UEFI GOP).
    Bgrx,
    /// Little-endian `[R, G, B, X]` = `0x00BBGGRR`.
    Rgbx,
}

impl PixelOrder {
    pub const fn from_abi(fmt: u32) -> Self {
        if fmt == FB_FMT_RGBX {
            Self::Rgbx
        } else {
            Self::Bgrx
        }
    }

    #[inline]
    pub const fn convert(self, argb: u32) -> u32 {
        match self {
            Self::Bgrx => argb & 0x00FF_FFFF,
            Self::Rgbx => {
                let r = (argb >> 16) & 0xFF;
                let g = (argb >> 8) & 0xFF;
                let b = argb & 0xFF;
                (b << 16) | (g << 8) | r
            }
        }
    }
}

/// Logical display geometry derived from physical scanout dimensions and rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayGeometry {
    pub phys_w: u32,
    pub phys_h: u32,
    pub phys_stride: u32,
    pub rotation: Rotation,
    pub scale: u32,
    pub logical_w: u32,
    pub logical_h: u32,
    pub order: PixelOrder,
}

impl DisplayGeometry {
    pub const fn default_scale(rot_w: u32, rot_h: u32) -> u32 {
        // Use 2x HiDPI scaling on 4K/QHD panels (e.g. XPS 13 9370 3840x2160 -> 1920x1080).
        if rot_w >= 2560 && rot_h >= 1440 { 2 } else { 1 }
    }

    pub const fn max_scale_for(rot_w: u32, rot_h: u32) -> u32 {
        let mut s = 4u32;
        while s > 1 {
            if rot_w / s >= 640 && rot_h / s >= 360 {
                return s;
            }
            s -= 1;
        }
        1
    }

    pub const fn with_scale(
        phys_w: u32,
        phys_h: u32,
        phys_stride: u32,
        rotation: Rotation,
        order: PixelOrder,
        requested_scale: Option<u32>,
    ) -> Self {
        let (rot_w, rot_h) = match rotation {
            Rotation::Deg0 | Rotation::Deg180 => (phys_w, phys_h),
            Rotation::Cw90 | Rotation::Cw270 => (phys_h, phys_w),
        };
        let max_s = Self::max_scale_for(rot_w, rot_h);
        let raw = match requested_scale {
            Some(v) if v >= 1 && v <= 4 => v,
            _ => Self::default_scale(rot_w, rot_h),
        };
        let scale = if raw > max_s { max_s } else { raw };
        let logical_w = rot_w / scale;
        let logical_h = rot_h / scale;
        Self {
            phys_w,
            phys_h,
            phys_stride,
            rotation,
            scale,
            logical_w,
            logical_h,
            order,
        }
    }

    pub const fn new(
        phys_w: u32,
        phys_h: u32,
        phys_stride: u32,
        rotation: Rotation,
        order: PixelOrder,
    ) -> Self {
        Self::with_scale(phys_w, phys_h, phys_stride, rotation, order, None)
    }

    #[inline]
    pub const fn logical_bounds(&self) -> Rect {
        Rect::new(0, 0, self.logical_w as i32, self.logical_h as i32)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    #[inline]
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.w <= 0 || self.h <= 0
    }

    #[inline]
    pub const fn x2(self) -> i32 {
        self.x.saturating_add(self.w)
    }

    #[inline]
    pub const fn y2(self) -> i32 {
        self.y.saturating_add(self.h)
    }

    #[inline]
    pub const fn contains(self, px: i32, py: i32) -> bool {
        !self.is_empty() && px >= self.x && px < self.x2() && py >= self.y && py < self.y2()
    }

    #[inline]
    pub fn intersect(self, other: Self) -> Self {
        if self.is_empty() || other.is_empty() {
            return Self::default();
        }
        let x1 = self.x.max(other.x);
        let y1 = self.y.max(other.y);
        let x2 = self.x2().min(other.x2());
        let y2 = self.y2().min(other.y2());
        if x2 <= x1 || y2 <= y1 {
            Self::default()
        } else {
            Self::new(x1, y1, x2 - x1, y2 - y1)
        }
    }

    #[inline]
    pub fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let x1 = self.x.min(other.x);
        let y1 = self.y.min(other.y);
        let x2 = self.x2().max(other.x2());
        let y2 = self.y2().max(other.y2());
        Self::new(x1, y1, x2 - x1, y2 - y1)
    }
}

/// Tracks accumulated logical dirty region between compositor presents.
#[derive(Debug, Clone, Copy, Default)]
pub struct DamageTracker {
    dirty: Rect,
}

impl DamageTracker {
    pub const fn new() -> Self {
        Self {
            dirty: Rect {
                x: 0,
                y: 0,
                w: 0,
                h: 0,
            },
        }
    }

    pub fn mark(&mut self, rect: Rect, bounds: Rect) {
        let clamped = rect.intersect(bounds);
        if !clamped.is_empty() {
            self.dirty = self.dirty.union(clamped);
        }
    }

    pub fn mark_all(&mut self, bounds: Rect) {
        self.dirty = bounds;
    }

    pub fn is_dirty(&self) -> bool {
        !self.dirty.is_empty()
    }

    pub fn take(&mut self) -> Rect {
        let r = self.dirty;
        self.dirty = Rect::default();
        r
    }
}

/// Blit a damaged rectangle from a logical `0xAARRGGBB` backbuffer into a physical
/// linear framebuffer slice, applying HiDPI scaling and panel rotation.
///
/// For `Rotation::Cw90` (GPD MicroPC `1280x720 -> 720x1280`), uses 8x8 stack tiles so
/// writes into the physical framebuffer happen in sequential 8-pixel bursts per scanline.
pub fn blit_logical_to_phys(
    src: &[u32],
    dst: &mut [u32],
    geom: &DisplayGeometry,
    damage: Rect,
) {
    let r = damage.intersect(geom.logical_bounds());
    if r.is_empty() {
        return;
    }
    let lw = geom.logical_w as usize;
    let lh = geom.logical_h as usize;
    let pw = geom.phys_w as usize;
    let ph = geom.phys_h as usize;
    let pstride = geom.phys_stride as usize;
    if src.len() < lw * lh || dst.len() < ph * pstride || pstride < pw {
        return;
    }

    let x0 = r.x as usize;
    let y0 = r.y as usize;
    let x1 = r.x2() as usize;
    let y1 = r.y2() as usize;

    match (geom.rotation, geom.scale, geom.order) {
        (Rotation::Deg0, 1, PixelOrder::Bgrx) => {
            for y in y0..y1 {
                let s_off = y * lw + x0;
                let d_off = y * pstride + x0;
                dst[d_off..d_off + (x1 - x0)].copy_from_slice(&src[s_off..s_off + (x1 - x0)]);
            }
        }
        (Rotation::Deg0, 1, PixelOrder::Rgbx) => {
            for y in y0..y1 {
                let s_row = &src[y * lw..y * lw + lw];
                let d_row = &mut dst[y * pstride..y * pstride + pw];
                for x in x0..x1 {
                    d_row[x] = PixelOrder::Rgbx.convert(s_row[x]);
                }
            }
        }
        (Rotation::Deg0, 2, order) => {
            for y in y0..y1 {
                let s_row = &src[y * lw..y * lw + lw];
                let py0 = y * 2;
                let py1 = py0 + 1;
                if py1 >= ph {
                    break;
                }
                let d0 = py0 * pstride;
                let d1 = py1 * pstride;
                for (i, &px_in) in s_row[x0..x1].iter().enumerate() {
                    let c = order.convert(px_in);
                    let px = (x0 + i) * 2;
                    dst[d0 + px] = c;
                    dst[d0 + px + 1] = c;
                    dst[d1 + px] = c;
                    dst[d1 + px + 1] = c;
                }
            }
        }
        (Rotation::Cw90, 1, order) => {
            // 8x8 tiled CW90 transpose-flip: logical (lx, ly) -> physical (pw - 1 - ly, lx).
            // Within each tile, `ty` iterates backwards so `px = pw - 1 - (by + ty)` increases
            // monotonically left-to-right across the physical scanline.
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
                        dst[d_off..d_off + th].copy_from_slice(&tile[tx * 8..tx * 8 + th]);
                    }
                    bx += 8;
                }
                by += 8;
            }
        }
        _ => {
            // Generic fallback for scale > 1 with rotation or 180/270 rotations.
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
                                dst[py * pstride + px] = c;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Alpha-blend `src` (`0xAARRGGBB`) over opaque `dst` (`0xFFRRGGBB`).
#[inline]
pub const fn blend_over(dst: u32, src: u32) -> u32 {
    let a = (src >> 24) & 0xFF;
    if a == 255 {
        return src | 0xFF00_0000;
    }
    if a == 0 {
        return dst;
    }
    let inv = 255 - a;
    let sr = (src >> 16) & 0xFF;
    let sg = (src >> 8) & 0xFF;
    let sb = src & 0xFF;
    let dr = (dst >> 16) & 0xFF;
    let dg = (dst >> 8) & 0xFF;
    let db = dst & 0xFF;
    let r = (sr * a + dr * inv + 127) / 255;
    let g = (sg * a + dg * inv + 127) / 255;
    let b = (sb * a + db * inv + 127) / 255;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

#[inline]
pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

#[inline]
pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> u32 {
    ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

/// Mutable 2D drawing view over a packed `0xAARRGGBB` buffer with optional clipping rectangle.
pub struct Canvas<'a> {
    pub pixels: &'a mut [u32],
    pub width: usize,
    pub height: usize,
    clip: Rect,
}

impl<'a> Canvas<'a> {
    pub fn new(pixels: &'a mut [u32], width: usize, height: usize) -> Self {
        let clip = Rect::new(0, 0, width as i32, height as i32);
        Self {
            pixels,
            width,
            height,
            clip,
        }
    }

    pub fn set_clip(&mut self, rect: Rect) {
        self.clip = rect.intersect(self.bounds());
    }

    pub fn reset_clip(&mut self) {
        self.clip = self.bounds();
    }

    #[inline]
    pub fn clip(&self) -> Rect {
        self.clip
    }

    #[inline]
    pub fn bounds(&self) -> Rect {
        Rect::new(0, 0, self.width as i32, self.height as i32)
    }

    /// Copy a sub-rectangle from a full-sized (`width * height`) source buffer into `self`.
    pub fn copy_rect_from(&mut self, src: &[u32], rect: Rect) {
        let r = rect.intersect(self.clip);
        if r.is_empty() || src.len() < self.width.saturating_mul(self.height) {
            return;
        }
        let x0 = r.x as usize;
        let x1 = r.x2() as usize;
        for y in r.y..r.y2() {
            let row = (y as usize) * self.width;
            let start = row + x0;
            let end = row + x1;
            if end > self.pixels.len() {
                break;
            }
            self.pixels[start..end].copy_from_slice(&src[start..end]);
        }
    }

    #[inline]
    pub fn put_pixel(&mut self, x: i32, y: i32, color: u32) {
        if self.clip.contains(x, y) {
            let idx = (y as usize) * self.width + (x as usize);
            if idx < self.pixels.len() {
                self.pixels[idx] = color;
            }
        }
    }

    #[inline]
    pub fn blend_pixel(&mut self, x: i32, y: i32, color: u32) {
        if self.clip.contains(x, y) {
            let idx = (y as usize) * self.width + (x as usize);
            if idx < self.pixels.len() {
                self.pixels[idx] = blend_over(self.pixels[idx], color);
            }
        }
    }

    pub fn fill_rect(&mut self, rect: Rect, color: u32) {
        let r = rect.intersect(self.clip);
        if r.is_empty() {
            return;
        }
        let a = (color >> 24) & 0xFF;
        if a == 0 {
            return;
        }
        for y in r.y..r.y2() {
            let row = (y as usize) * self.width;
            let start = row + (r.x as usize);
            let end = row + (r.x2() as usize);
            if end > self.pixels.len() {
                break;
            }
            if a == 255 {
                self.pixels[start..end].fill(color);
            } else {
                for p in &mut self.pixels[start..end] {
                    *p = blend_over(*p, color);
                }
            }
        }
    }

    pub fn fill_rounded_rect(&mut self, rect: Rect, radius: i32, color: u32) {
        if rect.is_empty() {
            return;
        }
        let max_r = (rect.w / 2).min(rect.h / 2).max(0);
        let rad = radius.clamp(0, max_r);
        if rad <= 1 {
            self.fill_rect(rect, color);
            return;
        }
        // Center body + top/bottom trimmed scanlines for crisp corner bevels.
        self.fill_rect(Rect::new(rect.x, rect.y + rad, rect.w, rect.h - 2 * rad), color);
        for dy in 0..rad {
            let inset = (rad - dy - 1).max(0);
            let inset_px = if rad >= 4 && dy == 0 {
                (inset + 1).min(rect.w / 2)
            } else {
                inset
            };
            let w = (rect.w - 2 * inset_px).max(0);
            self.fill_rect(Rect::new(rect.x + inset_px, rect.y + dy, w, 1), color);
            self.fill_rect(
                Rect::new(rect.x + inset_px, rect.y2() - 1 - dy, w, 1),
                color,
            );
        }
    }

    pub fn stroke_rect(&mut self, rect: Rect, color: u32) {
        if rect.is_empty() {
            return;
        }
        self.fill_rect(Rect::new(rect.x, rect.y, rect.w, 1), color);
        self.fill_rect(Rect::new(rect.x, rect.y2() - 1, rect.w, 1), color);
        self.fill_rect(Rect::new(rect.x, rect.y, 1, rect.h), color);
        self.fill_rect(Rect::new(rect.x2() - 1, rect.y, 1, rect.h), color);
    }

    pub fn fill_vgradient(&mut self, rect: Rect, top: u32, bottom: u32) {
        let r = rect.intersect(self.clip);
        if r.is_empty() {
            return;
        }
        let tr = ((top >> 16) & 0xFF) as i32;
        let tg = ((top >> 8) & 0xFF) as i32;
        let tb = (top & 0xFF) as i32;
        let br = ((bottom >> 16) & 0xFF) as i32;
        let bg = ((bottom >> 8) & 0xFF) as i32;
        let bb = (bottom & 0xFF) as i32;
        let denom = (rect.h - 1).max(1);
        for y in r.y..r.y2() {
            let t = (y - rect.y).clamp(0, denom);
            let cr = (tr + (br - tr) * t / denom) as u8;
            let cg = (tg + (bg - tg) * t / denom) as u8;
            let cb = (tb + (bb - tb) * t / denom) as u8;
            let c = rgb(cr, cg, cb);
            let row = (y as usize) * self.width;
            let start = row + (r.x as usize);
            let end = row + (r.x2() as usize);
            if end <= self.pixels.len() {
                self.pixels[start..end].fill(c);
            }
        }
    }

    /// Render ASCII text using `FONT_8X8` with `(sx, sy)` integer pixel scaling
    /// (default `(1, 2)` yields crisp 8x16 monospace UI typography).
    pub fn draw_text_scaled(
        &mut self,
        x: i32,
        y: i32,
        text: &str,
        color: u32,
        sx: i32,
        sy: i32,
    ) {
        let sx = sx.max(1);
        let sy = sy.max(1);
        if self.clip.is_empty() || y + 8 * sy <= self.clip.y || y >= self.clip.y2() {
            return;
        }
        let adv = 8 * sx;
        let mut cx = x;
        for b in text.bytes() {
            if b == b'\n' {
                break;
            }
            if cx + adv <= self.clip.x {
                cx += adv;
                continue;
            }
            if cx >= self.clip.x2() {
                break;
            }
            let idx = if (0x20..=0x7E).contains(&b) {
                (b - 0x20) as usize
            } else {
                (b'?' - 0x20) as usize
            };
            let glyph = FONT_8X8[idx];
            for (gy, &bits) in glyph.iter().enumerate() {
                if bits == 0 {
                    continue;
                }
                let py0 = y + (gy as i32) * sy;
                for gx in 0..8usize {
                    if (bits & (0x80 >> gx)) != 0 {
                        let px0 = cx + (gx as i32) * sx;
                        if sx == 1 && sy == 1 {
                            self.blend_pixel(px0, py0, color);
                        } else {
                            self.fill_rect(Rect::new(px0, py0, sx, sy), color);
                        }
                    }
                }
            }
            cx += adv;
        }
    }

    /// Standard 8x16 crisp desktop UI text.
    #[inline]
    pub fn draw_text(&mut self, x: i32, y: i32, text: &str, color: u32) {
        self.draw_text_scaled(x, y, text, color, 1, 2);
    }

    /// Compact 8x8 badge text.
    #[inline]
    pub fn draw_text_small(&mut self, x: i32, y: i32, text: &str, color: u32) {
        self.draw_text_scaled(x, y, text, color, 1, 1);
    }

    /// Render the default dark slate gradient + alpha-blended Blue Merle Cardigan Welsh Corgi wallpaper.
    pub fn draw_corgi_wallpaper(&mut self) {
        self.draw_corgi_wallpaper_themed(
            rgb(0x0D, 0x15, 0x22),
            rgb(0x16, 0x24, 0x36),
            rgba(0x3B, 0x5B, 0x82, 0x24),
            0xB0,
        );
    }

    /// Render a themed gradient + subtle grid + alpha-blended Blue Merle Cardigan Welsh Corgi wallpaper.
    pub fn draw_corgi_wallpaper_themed(
        &mut self,
        top: u32,
        bottom: u32,
        grid_color: u32,
        wm_alpha: u8,
    ) {
        self.fill_vgradient(self.bounds(), top, bottom);
        let step = 48i32;
        let mut x = 0i32;
        while x < self.width as i32 {
            self.fill_rect(Rect::new(x, 0, 1, self.height as i32), grid_color);
            x += step;
        }
        let mut y = 32i32;
        while y < self.height as i32 {
            self.fill_rect(Rect::new(0, y, self.width as i32, 1), grid_color);
            y += step;
        }
        // Centered Blue Merle Cardigan Welsh Corgi watermark blended over the gradient.
        let wm = CorgiWatermark::new(self.width, self.height, true);
        for py in wm.y0..wm.y1.min(self.height) {
            for px in wm.x0..wm.x1.min(self.width) {
                let c = wm.bg_pixel(px, py);
                if c != wm.bg_packed {
                    let argb = rgba(
                        ((c >> 16) & 0xFF) as u8,
                        ((c >> 8) & 0xFF) as u8,
                        (c & 0xFF) as u8,
                        wm_alpha,
                    );
                    self.blend_pixel(px as i32, py as i32, argb);
                }
            }
        }
    }

    /// Draw a miniature bar sparkline (values in `0..=100`).
    pub fn draw_sparkline(&mut self, rect: Rect, samples: &[u8], bar_color: u32, bg_color: u32) {
        self.fill_rect(rect, bg_color);
        if rect.w <= 2 || rect.h <= 2 || samples.is_empty() {
            return;
        }
        let inner_w = (rect.w - 2) as usize;
        let inner_h = rect.h - 2;
        let count = samples.len().min(inner_w);
        let start = samples.len() - count;
        let bar_w = (inner_w / count.max(1)).max(1);
        for (i, &v) in samples[start..].iter().enumerate() {
            let pct = (v as i32).clamp(0, 100);
            let h = (pct * inner_h / 100).max(if pct > 0 { 1 } else { 0 });
            let bx = rect.x + 1 + (i * bar_w) as i32;
            if bx >= rect.x2() - 1 {
                break;
            }
            self.fill_rect(
                Rect::new(bx, rect.y2() - 1 - h, (bar_w as i32 - 1).max(1), h),
                bar_color,
            );
        }
    }
}

/// 14x20 arrow cursor template (`#` = dark outline, `W` = bright white fill, `.` = transparent).
const ARROW_CURSOR_TEMPLATE: [&[u8; 14]; 20] = [
    b"#.............",
    b"##............",
    b"#W#...........",
    b"#WW#..........",
    b"#WWW#.........",
    b"#WWWW#........",
    b"#WWWWW#.......",
    b"#WWWWWW#......",
    b"#WWWWWWW#.....",
    b"#WWWWWWWW#....",
    b"#WWWWWWWWW#...",
    b"#WWWWWWWWWW#..",
    b"#WWWWWW#####..",
    b"#WWW#WW#......",
    b"#WW#.#WW#.....",
    b"#W#..#WW#.....",
    b"##....#WW#....",
    b"#.....#WW#....",
    b".......##.....",
    b"..............",
];

pub const CURSOR_SW_W: i32 = 16;
pub const CURSOR_SW_H: i32 = 22;

/// Populate a 64x64 ARGB8888 bitmap with the arrow pointer (hotspot `(0, 0)`).
pub fn build_arrow_cursor_64x64() -> [u32; 64 * 64] {
    let mut buf = [0u32; 64 * 64];
    for (y, row) in ARROW_CURSOR_TEMPLATE.iter().enumerate() {
        for (x, &ch) in row.iter().enumerate() {
            match ch {
                b'#' => {
                    buf[y * 64 + x] = rgba(0x10, 0x16, 0x20, 0xFF);
                    if x + 1 < 64 && y + 1 < 64 && buf[(y + 1) * 64 + (x + 1)] == 0 {
                        buf[(y + 1) * 64 + (x + 1)] = rgba(0x00, 0x00, 0x00, 0x60);
                    }
                }
                b'W' => buf[y * 64 + x] = rgba(0xFA, 0xFC, 0xFF, 0xFF),
                _ => {}
            }
        }
    }
    buf
}

/// Composite the software arrow cursor onto `canvas` at logical `(cx, cy)`.
pub fn draw_cursor_sw(canvas: &mut Canvas<'_>, cx: i32, cy: i32) {
    // Drop shadow pass first.
    for (y, row) in ARROW_CURSOR_TEMPLATE.iter().enumerate() {
        for (x, &ch) in row.iter().enumerate() {
            if ch != b'.' {
                canvas.blend_pixel(
                    cx + x as i32 + 1,
                    cy + y as i32 + 2,
                    rgba(0x00, 0x00, 0x00, 0x55),
                );
            }
        }
    }
    for (y, row) in ARROW_CURSOR_TEMPLATE.iter().enumerate() {
        for (x, &ch) in row.iter().enumerate() {
            match ch {
                b'#' => canvas.put_pixel(cx + x as i32, cy + y as i32, rgb(0x10, 0x16, 0x20)),
                b'W' => canvas.put_pixel(cx + x as i32, cy + y as i32, rgb(0xFA, 0xFC, 0xFF)),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn test_cw90_tiled_blit_matches_exact_coordinate_map() {
        // Portrait panel 24x40 rotated CW90 -> logical 40x24.
        let geom = DisplayGeometry::new(24, 40, 28, Rotation::Cw90, PixelOrder::Bgrx);
        assert_eq!((geom.logical_w, geom.logical_h, geom.scale), (40, 24, 1));
        let mut src = vec![0u32; (geom.logical_w * geom.logical_h) as usize];
        for ly in 0..geom.logical_h {
            for lx in 0..geom.logical_w {
                src[(ly * geom.logical_w + lx) as usize] = 0xFF00_0000 | (ly << 8) | lx;
            }
        }
        let mut dst = vec![0u32; (geom.phys_h * geom.phys_stride) as usize];
        blit_logical_to_phys(&src, &mut dst, &geom, geom.logical_bounds());

        for ly in 0..geom.logical_h {
            for lx in 0..geom.logical_w {
                let px = geom.phys_w - 1 - ly;
                let py = lx;
                let got = dst[(py * geom.phys_stride + px) as usize];
                let expect = (ly << 8) | lx;
                assert_eq!(got, expect, "mismatch at logical ({lx}, {ly}) -> phys ({px}, {py})");
            }
        }
    }

    #[test]
    fn test_4k_hidpi_scale2_blit() {
        let geom = DisplayGeometry::new(3840, 2160, 3840, Rotation::Deg0, PixelOrder::Bgrx);
        assert_eq!((geom.logical_w, geom.logical_h, geom.scale), (1920, 1080, 2));

        let small = DisplayGeometry {
            phys_w: 8,
            phys_h: 6,
            phys_stride: 8,
            rotation: Rotation::Deg0,
            scale: 2,
            logical_w: 4,
            logical_h: 3,
            order: PixelOrder::Rgbx,
        };
        let mut src = vec![0u32; 12];
        src[6] = 0xFF11_2233;
        let mut dst = vec![0u32; 48];
        blit_logical_to_phys(&src, &mut dst, &small, Rect::new(2, 1, 1, 1));
        // RGBX swaps R(0x11) and B(0x33) -> 0x0033_2211 across 2x2 physical block at (4..6, 2..4).
        for py in 2..4 {
            for px in 4..6 {
                assert_eq!(dst[py * 8 + px], 0x0033_2211);
            }
        }
        assert_eq!(dst[0], 0);
    }

    #[test]
    fn test_canvas_wallpaper_and_damage_union() {
        let mut buf = vec![0u32; 320 * 200];
        let mut c = Canvas::new(&mut buf, 320, 200);
        c.draw_corgi_wallpaper();
        c.draw_text(10, 10, "CorgOS", rgb(255, 255, 255));
        draw_cursor_sw(&mut c, 50, 50);
        assert_ne!(buf[0], 0);
        assert_eq!(buf[50 * 320 + 50], rgb(0x10, 0x16, 0x20));

        let mut dt = DamageTracker::new();
        let b = Rect::new(0, 0, 320, 200);
        dt.mark(Rect::new(10, 10, 20, 20), b);
        dt.mark(Rect::new(100, 50, 40, 30), b);
        assert_eq!(dt.take(), Rect::new(10, 10, 130, 70));
        assert!(!dt.is_dirty());
    }
}
