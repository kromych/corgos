// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
#![allow(non_upper_case_globals)] // Global names are part of the renderer ABI.

use core::ffi::{CStr, c_char, c_void};
use core::ptr::{self, null_mut};

const WIDTH: i32 = 320;
const HEIGHT: i32 = 200 - 32;
const PERMANENT: i32 = 1;
const CACHE: i32 = 8;
const COMMERCIAL: i32 = 2;

unsafe extern "C" {
    static mut I_VideoBuffer: *mut u8;
    static centery: i32;
    static mut colormaps: *const u8;
    static mut gamemode: i32;
    fn Z_Malloc(n: i32, tag: i32, user: *mut c_void) -> *mut u8;
    fn Z_Free(p: *mut u8);
    fn W_CacheLumpName(name: *const c_char, tag: i32) -> *const u8;
    fn V_UseBuffer(buffer: *mut u8);
    fn V_RestoreBuffer();
    fn V_DrawPatch(x: i32, y: i32, patch: *const u8);
    fn V_MarkRect(x: i32, y: i32, width: i32, height: i32);
}

// All calls and mutations are confined to the game thread. The C caller
// supplies clipped coordinates and textures that live through the draw.
#[unsafe(no_mangle)]
pub static mut viewwidth: i32 = 0;
#[unsafe(no_mangle)]
pub static mut viewheight: i32 = 0;
#[unsafe(no_mangle)]
pub static mut scaledviewwidth: i32 = 0;
#[unsafe(no_mangle)]
pub static mut viewwindowx: i32 = 0;
#[unsafe(no_mangle)]
pub static mut viewwindowy: i32 = 0;
static mut BACKGROUND: *mut u8 = null_mut();

#[unsafe(export_name = "R_InitBuffer")]
pub unsafe extern "C" fn init_buffer(width: i32, height: i32) {
    unsafe {
        viewwindowx = (crate::art::PITCH - width) >> 1;
        viewwindowy = if width == crate::art::PITCH {
            0
        } else {
            (HEIGHT - height) >> 1
        };
    }
}

unsafe fn pixel(x: i32, y: i32) -> *mut u8 {
    unsafe {
        let start = (y + viewwindowy) * crate::art::PITCH + x + viewwindowx;
        I_VideoBuffer.add(start as usize)
    }
}

#[unsafe(no_mangle)]
pub static mut dc_x: i32 = 0;
#[unsafe(no_mangle)]
pub static mut dc_yl: i32 = 0;
#[unsafe(no_mangle)]
pub static mut dc_yh: i32 = 0;
#[unsafe(no_mangle)]
pub static mut dc_iscale: i32 = 0;
#[unsafe(no_mangle)]
pub static mut dc_texturemid: i32 = 0;
#[unsafe(no_mangle)]
pub static mut dc_source: *const u8 = ptr::null();
#[unsafe(no_mangle)]
pub static mut dc_colormap: *const u8 = ptr::null();
#[unsafe(no_mangle)]
pub static mut dc_translation: *const u8 = ptr::null();
#[unsafe(no_mangle)]
pub static mut translationtables: *mut u8 = null_mut();

unsafe fn column<const SCALE: i32, const PLAYER: bool>() {
    unsafe {
        if dc_yl > dc_yh {
            return;
        }
        let mut dest = pixel(dc_x * SCALE, dc_yl);
        let mut frac = dc_texturemid.wrapping_add((dc_yl - centery).wrapping_mul(dc_iscale));
        for _ in dc_yl..=dc_yh {
            let row = frac >> 16;
            let color = if PLAYER {
                *dc_translation.add(*dc_source.offset(row as isize) as usize)
            } else {
                *dc_source.add((row & 127) as usize)
            };
            dest.write_bytes(*dc_colormap.add(color as usize), SCALE as usize);
            dest = dest.wrapping_add(crate::art::PITCH as usize);
            frac = frac.wrapping_add(dc_iscale);
        }
    }
}

#[unsafe(export_name = "R_DrawColumn")]
pub unsafe extern "C" fn wall() {
    unsafe { column::<1, false>() }
}
#[unsafe(export_name = "R_DrawColumnLow")]
pub unsafe extern "C" fn wall_low() {
    unsafe { column::<2, false>() }
}
#[unsafe(export_name = "R_DrawTranslatedColumn")]
pub unsafe extern "C" fn player() {
    unsafe { column::<1, true>() }
}
#[unsafe(export_name = "R_DrawTranslatedColumnLow")]
pub unsafe extern "C" fn player_low() {
    unsafe { column::<2, true>() }
}

#[unsafe(export_name = "R_InitTranslationTables")]
pub unsafe extern "C" fn init_tables() {
    unsafe {
        translationtables = Z_Malloc(768, PERMANENT, null_mut());
        for (ramp, base) in [0x60, 0x40, 0x20].into_iter().enumerate() {
            for color in 0..=u8::MAX {
                let mapped = match color {
                    0x70..=0x7f => base + (color & 15),
                    _ => color,
                };
                *translationtables.add(256 * ramp + usize::from(color)) = mapped;
            }
        }
    }
}

#[rustfmt::skip]
const FUZZ: [isize; 50] = [
    1,-1,1,-1,1,1,-1, 1,1,-1,1,1,1,-1, 1,1,1,-1,-1,-1,-1,
    1,-1,-1,1,1,1,1,-1, 1,-1,1,1,-1,-1,1, 1,-1,-1,-1,-1,1,1,
    1,1,-1,1,1,-1,1,
];
#[unsafe(no_mangle)]
pub static mut fuzzpos: i32 = 0;

unsafe fn fuzz<const SCALE: i32>() {
    unsafe {
        if dc_yl == 0 {
            dc_yl = 1;
        }
        if dc_yh == viewheight - 1 {
            dc_yh -= 1;
        }
        for y in dc_yl..=dc_yh {
            let dest = pixel(dc_x * SCALE, y);
            let i = fuzzpos as usize % FUZZ.len();
            let src = dest.offset(FUZZ[i] * crate::art::PITCH as isize);
            for dx in 0..SCALE as usize {
                *dest.add(dx) = *colormaps.add(6 * 256 + usize::from(*src.add(dx)));
            }
            fuzzpos = ((i + 1) % FUZZ.len()) as i32;
        }
    }
}

#[unsafe(export_name = "R_DrawFuzzColumn")]
pub unsafe extern "C" fn draw_fuzz() {
    unsafe { fuzz::<1>() }
}
#[unsafe(export_name = "R_DrawFuzzColumnLow")]
pub unsafe extern "C" fn draw_fuzz_low() {
    unsafe { fuzz::<2>() }
}

#[unsafe(no_mangle)]
pub static mut ds_y: i32 = 0;
#[unsafe(no_mangle)]
pub static mut ds_x1: i32 = 0;
#[unsafe(no_mangle)]
pub static mut ds_x2: i32 = 0;
#[unsafe(no_mangle)]
pub static mut ds_xfrac: i32 = 0;
#[unsafe(no_mangle)]
pub static mut ds_yfrac: i32 = 0;
#[unsafe(no_mangle)]
pub static mut ds_xstep: i32 = 0;
#[unsafe(no_mangle)]
pub static mut ds_ystep: i32 = 0;
#[unsafe(no_mangle)]
pub static mut ds_source: *const u8 = ptr::null();
#[unsafe(no_mangle)]
pub static mut ds_colormap: *const u8 = ptr::null();

// A single wrapping addition advances both 6.10 coordinates.
fn pack(x: i32, y: i32) -> u32 {
    ((x as u32) << 10 & 0xffff0000) | ((y as u32) >> 6 & 0xffff)
}

unsafe fn span<const SCALE: i32>() {
    unsafe {
        let mut pos = pack(ds_xfrac, ds_yfrac);
        let delta = pack(ds_xstep, ds_ystep);
        let count = (ds_x2 - ds_x1 + 1).max(0) as usize;
        ds_x1 *= SCALE;
        ds_x2 *= SCALE;
        let mut dest = pixel(ds_x1, ds_y);
        let cmap = ds_colormap;
        let shift = crate::art::SHIFT;
        if shift == 0 {
            let src = ds_source;
            if SCALE == 1 {
                for _ in 0..count {
                    let spot = ((pos >> 26) | ((pos >> 4) & 0xfc0)) as usize;
                    *dest = *cmap.add(*src.add(spot) as usize);
                    dest = dest.add(1);
                    pos = pos.wrapping_add(delta);
                }
            } else {
                for _ in 0..count {
                    let spot = ((pos >> 26) | ((pos >> 4) & 0xfc0)) as usize;
                    let c = *cmap.add(*src.add(spot) as usize);
                    *dest = c;
                    *dest.add(1) = c;
                    dest = dest.add(2);
                    pos = pos.wrapping_add(delta);
                }
            }
        } else {
            let flat_p = crate::art::FLAT.p;
            let w_shift = 6 + shift;
            let mask = (64usize << shift) - 1;
            let x_sh = 26 - shift;
            let y_sh = 10 - shift;
            if SCALE == 1 {
                for _ in 0..count {
                    let x = (pos as usize >> x_sh) & mask;
                    let y = (pos as usize >> y_sh) & mask;
                    let texel = *flat_p.add((y << w_shift) | x) as u8;
                    *dest = *cmap.add(texel as usize);
                    dest = dest.add(1);
                    pos = pos.wrapping_add(delta);
                }
            } else {
                for _ in 0..count {
                    let x = (pos as usize >> x_sh) & mask;
                    let y = (pos as usize >> y_sh) & mask;
                    let texel = *flat_p.add((y << w_shift) | x) as u8;
                    let c = *cmap.add(texel as usize);
                    *dest = c;
                    *dest.add(1) = c;
                    dest = dest.add(2);
                    pos = pos.wrapping_add(delta);
                }
            }
        }
    }
}

#[unsafe(export_name = "R_DrawSpan")]
pub unsafe extern "C" fn draw_span() {
    unsafe { span::<1>() }
}
#[unsafe(export_name = "R_DrawSpanLow")]
pub unsafe extern "C" fn draw_span_low() {
    unsafe { span::<2>() }
}

unsafe fn lump(name: &CStr) -> *const u8 {
    unsafe { W_CacheLumpName(name.as_ptr(), CACHE) }
}

#[unsafe(export_name = "R_FillBackScreen")]
pub unsafe extern "C" fn fill_background() {
    unsafe {
        if scaledviewwidth == WIDTH {
            if !BACKGROUND.is_null() {
                Z_Free(BACKGROUND);
                BACKGROUND = null_mut();
            }
            return;
        }
        if BACKGROUND.is_null() {
            BACKGROUND = Z_Malloc(WIDTH * HEIGHT, PERMANENT, null_mut());
        }
        let name = if gamemode == COMMERCIAL {
            c"GRNROCK"
        } else {
            c"FLOOR7_2"
        };
        let tile = crate::r_data::cache_flat(name.as_ptr());
        for y in 0..HEIGHT as usize {
            let src = tile.add((y % 64) * 64);
            for x in (0..WIDTH as usize).step_by(64) {
                BACKGROUND
                    .add(y * WIDTH as usize + x)
                    .copy_from_nonoverlapping(src, 64);
            }
        }
        V_UseBuffer(BACKGROUND);
        let (left, right) = (viewwindowx - 8, viewwindowx + scaledviewwidth);
        let (top, bottom) = (viewwindowy - 8, viewwindowy + viewheight);
        for (y, name) in [(top, c"brdr_t"), (bottom, c"brdr_b")] {
            let edge = lump(name);
            for x in (viewwindowx..right).step_by(8) {
                V_DrawPatch(x, y, edge);
            }
        }
        for (x, name) in [(left, c"brdr_l"), (right, c"brdr_r")] {
            let edge = lump(name);
            for y in (viewwindowy..bottom).step_by(8) {
                V_DrawPatch(x, y, edge);
            }
        }
        V_DrawPatch(left, top, lump(c"brdr_tl"));
        V_DrawPatch(right, top, lump(c"brdr_tr"));
        V_DrawPatch(left, bottom, lump(c"brdr_bl"));
        V_DrawPatch(right, bottom, lump(c"brdr_br"));
        V_RestoreBuffer();
    }
}

#[unsafe(export_name = "R_VideoErase")]
pub unsafe extern "C" fn erase(start: u32, count: i32) {
    unsafe {
        if !BACKGROUND.is_null() {
            let pos = start as usize;
            I_VideoBuffer
                .add(pos)
                .copy_from_nonoverlapping(BACKGROUND.add(pos), count as usize);
        }
    }
}

#[unsafe(export_name = "R_DrawViewBorder")]
pub unsafe extern "C" fn draw_border() {
    unsafe {
        if scaledviewwidth == WIDTH {
            return;
        }
        let top = (HEIGHT - viewheight) / 2;
        let side = (WIDTH - scaledviewwidth) / 2;
        let n = top * WIDTH + side;
        erase(0, n);
        erase(((top + viewheight) * WIDTH - side) as u32, n);
        for y in 1..viewheight {
            erase(((top + y) * WIDTH - side) as u32, 2 * side);
        }
        V_MarkRect(0, 0, WIDTH, HEIGHT);
    }
}

pub unsafe fn textured(id: i32, u: i32) {
    unsafe {
        if dc_yl > dc_yh {
            return;
        }
        let shift = crate::art::SHIFT;
        let img = crate::art::wall(id);
        let h = img.h;
        let x = (u >> (16 - shift)) as usize & (img.w - 1);
        let col = img.p.add(x * h);
        let mut dest = pixel(dc_x, dc_yl);
        let iscale = dc_iscale;
        let mut q = dc_texturemid.wrapping_add((dc_yl - centery).wrapping_mul(iscale));
        let count = (dc_yh - dc_yl + 1) as usize;
        let pitch = crate::art::PITCH as usize;
        let cmap = dc_colormap;
        let src = dc_source;
        let v_shift = 16 - shift;
        let v_mask = (128usize << shift) - 1;

        if h.is_power_of_two() {
            let h_mask = h - 1;
            for _ in 0..count {
                let v = (q >> v_shift) as usize & v_mask;
                let c = *col.add(v & h_mask);
                let idx = if c == 65535 {
                    *src.add(v >> shift)
                } else {
                    c as u8
                };
                *dest = *cmap.add(idx as usize);
                dest = dest.wrapping_add(pitch);
                q = q.wrapping_add(iscale);
            }
        } else {
            for _ in 0..count {
                let v = (q >> v_shift) as usize & v_mask;
                let row = if v < h { v } else { v % h };
                let c = *col.add(row);
                let idx = if c == 65535 {
                    *src.add(v >> shift)
                } else {
                    c as u8
                };
                *dest = *cmap.add(idx as usize);
                dest = dest.wrapping_add(pitch);
                q = q.wrapping_add(iscale);
            }
        }
    }
}

// A two-sided midtexture does not repeat vertically. Leave gaps untouched.
pub unsafe fn grate(id: i32, col_idx: usize) {
    unsafe {
        if dc_yl > dc_yh {
            return;
        }
        let shift = crate::art::SHIFT;
        let img = crate::art::wall(id);
        let h = img.h;
        let x = col_idx & (img.w - 1);
        let col = img.p.add(x * h);
        let mut dest = pixel(dc_x, dc_yl);
        let iscale = dc_iscale;
        let mut q = dc_texturemid.wrapping_add((dc_yl - centery).wrapping_mul(iscale));
        let count = (dc_yh - dc_yl + 1) as usize;
        let pitch = crate::art::PITCH as usize;
        let cmap = dc_colormap;
        let v_shift = 16 - shift;
        for _ in 0..count {
            let v = (q >> v_shift) as usize;
            if v < h {
                let c = *col.add(v);
                if c != 65535 {
                    *dest = *cmap.add(c as usize);
                }
            }
            dest = dest.wrapping_add(pitch);
            q = q.wrapping_add(iscale);
        }
    }
}
