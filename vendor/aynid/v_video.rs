// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::art::COVERAGE;
use core::ffi::{c_char, c_void};
use core::ptr::{self, null_mut};

const WIDTH: i32 = 320;
const HEIGHT: i32 = 200;
#[derive(Clone, Copy)]
enum Style {
    Normal,
    Flipped,
    Tint,
    Xla,
    Shadow,
}
#[repr(C, packed)]
struct Patch {
    w: i16,
    h: i16,
    left: i16,
    top: i16,
    first: i32,
}
type Clip = unsafe extern "C" fn(*mut Patch, i32, i32) -> i32;
#[unsafe(export_name = "tinttable")]
static mut TINT: *const u8 = ptr::null();
#[unsafe(export_name = "xlatab")]
static mut XLA: *const u8 = ptr::null();
#[unsafe(export_name = "dirtybox")]
static mut DIRTY: [i32; 4] = [0; 4];
static mut DEST: *mut u8 = null_mut();
static mut FILTER: Option<Clip> = None;

unsafe extern "C" {
    static mut I_VideoBuffer: *mut u8;
    static mut usemouse: i32;
    static mut mouse_acceleration: f32;
    static mut mouse_threshold: i32;
    fn M_AddToBox(b: *mut [i32; 4], x: i32, y: i32);
    fn I_Error(msg: *const c_char, ...) -> !;
    fn I_GetPaletteIndex(r: i32, g: i32, b: i32) -> i32;
    fn W_CacheLumpName(name: *const c_char, tag: i32) -> *mut u8;
    fn Z_Malloc(n: i32, tag: i32, owner: *mut c_void) -> *mut u8;
    fn Z_Free(p: *mut u8);
    fn M_WriteFile(path: *const c_char, data: *const u8, length: i32) -> i32;
    fn M_FileExists(path: *const c_char) -> i32;
    fn DoomShotName(out: *mut c_char, format: *const c_char, index: i32, ext: *const c_char);
}

fn check(x: i32, y: i32, w: i32, h: i32) {
    if x < 0 || y < 0 || w < 0 || h < 0 || x > WIDTH - w || y > HEIGHT - h {
        unsafe {
            I_Error(c"V_Draw: rectangle outside screen".as_ptr());
        }
    }
}
#[unsafe(export_name = "V_Init")]
extern "C" fn init() {}
#[unsafe(export_name = "V_UseBuffer")]
unsafe extern "C" fn use_buffer(buf: *mut u8) {
    unsafe {
        DEST = buf;
    }
}
#[unsafe(export_name = "V_RestoreBuffer")]
unsafe extern "C" fn restore() {
    unsafe {
        DEST = I_VideoBuffer;
    }
}
#[unsafe(export_name = "V_SetPatchClipCallback")]
unsafe extern "C" fn set_clip(callback: Option<Clip>) {
    unsafe {
        FILTER = callback;
    }
}
#[unsafe(export_name = "V_MarkRect")]
unsafe extern "C" fn mark(x: i32, y: i32, w: i32, h: i32) {
    unsafe {
        if DEST != I_VideoBuffer {
            return;
        }
        M_AddToBox(&raw mut DIRTY, x, y);
        M_AddToBox(&raw mut DIRTY, x + w - 1, y + h - 1);
    }
}

unsafe fn blit(x: i32, y: i32, w: i32, h: i32, src: *const u8, stride: i32) {
    check(x, y, w, h);
    unsafe {
        mark(x, y, w, h);
        for row in 0..h {
            let start = ((y + row) * WIDTH + x) as usize;
            if DEST == I_VideoBuffer {
                COVERAGE[start..start + w as usize].fill(true);
            }
            let dst = DEST.add(start);
            src.add((row * stride) as usize).copy_to(dst, w as usize);
        }
    }
}
#[unsafe(export_name = "V_CopyRect")]
unsafe extern "C" fn copy_rect(sx: i32, sy: i32, src: *const u8, w: i32, h: i32, x: i32, y: i32) {
    check(sx, sy, w, h);
    unsafe {
        blit(x, y, w, h, src.add((sy * WIDTH + sx) as usize), WIDTH);
    }
}
#[unsafe(export_name = "V_DrawBlock")]
unsafe extern "C" fn block(x: i32, y: i32, w: i32, h: i32, src: *const u8) {
    unsafe {
        blit(x, y, w, h, src, w);
    }
}
#[unsafe(export_name = "V_DrawRawScreen")]
unsafe extern "C" fn raw(src: *const u8) {
    unsafe {
        if DEST == I_VideoBuffer {
            COVERAGE[..].fill(true);
        }
        src.copy_to(DEST, (WIDTH * HEIGHT) as usize);
    }
}

unsafe fn paint(left: i32, top: i32, p: *mut Patch, mode: Style) {
    unsafe {
        let x = left - (*p).left as i32;
        let y = top - (*p).top as i32;
        let w = (*p).w as i32;
        let h = (*p).h as i32;
        if matches!(mode, Style::Normal | Style::Flipped | Style::Xla)
            && FILTER.is_some_and(|accept| accept(p, x, y) == 0)
        {
            return;
        }
        // Widescreen pages and status bars extend the original artwork on both sides.
        let (first, w) = if matches!(mode, Style::Normal)
            && x == 0
            && y == 0
            && w > WIDTH
            && matches!(h, HEIGHT | 32)
        {
            ((w - WIDTH) / 2, WIDTH)
        } else {
            (0, w)
        };
        check(x, y, w, h);
        if matches!(mode, Style::Normal | Style::Flipped) {
            mark(x, y, w, h);
        }
        let starts = &raw const (*p).first;
        for col in 0..w {
            let index = if matches!(mode, Style::Flipped) {
                w - 1 - col
            } else {
                col
            };
            let pos = starts.add((first + index) as usize).read_unaligned();
            let mut post = p.cast::<u8>().add(i32::from_le(pos) as usize);
            while *post != 255 {
                let row = y + *post as i32;
                let n = *post.add(1) as i32;
                for j in 0..n.min(y + h - row) {
                    let pixel = *post.add(3 + j as usize);
                    let pos = ((row + j) * WIDTH + x + col) as usize;
                    if DEST == I_VideoBuffer {
                        COVERAGE[pos] = true;
                    }
                    let dst = DEST.add(pos);
                    *dst = match mode {
                        Style::Normal | Style::Flipped => pixel,
                        Style::Tint => *TINT.add(*dst as usize * 256 + pixel as usize),
                        Style::Xla => *XLA.add(pixel as usize * 256 + *dst as usize),
                        Style::Shadow => {
                            if col + x + 2 < WIDTH && row + j + 2 < HEIGHT {
                                let shade = dst.add((WIDTH * 2 + 2) as usize);
                                if DEST == I_VideoBuffer {
                                    COVERAGE[pos + (WIDTH * 2 + 2) as usize] = true;
                                }
                                *shade = *TINT.add(*shade as usize * 256);
                            }
                            pixel
                        }
                    };
                }
                post = post.add(n as usize + 4);
            }
        }
    }
}

#[unsafe(export_name = "V_DrawPatch")]
unsafe extern "C" fn draw(x: i32, y: i32, p: *mut Patch) {
    unsafe {
        paint(x, y, p, Style::Normal);
    }
}
#[unsafe(export_name = "V_DrawPatchDirect")]
unsafe extern "C" fn direct(x: i32, y: i32, p: *mut Patch) {
    unsafe {
        draw(x, y, p);
    }
}
#[unsafe(export_name = "V_DrawPatchFlipped")]
unsafe extern "C" fn flipped(x: i32, y: i32, p: *mut Patch) {
    unsafe {
        paint(x, y, p, Style::Flipped);
    }
}
#[unsafe(export_name = "V_DrawTLPatch")]
unsafe extern "C" fn tinted(x: i32, y: i32, p: *mut Patch) {
    unsafe {
        paint(x, y, p, Style::Tint);
    }
}
#[unsafe(export_name = "V_DrawAltTLPatch")]
unsafe extern "C" fn alt(x: i32, y: i32, p: *mut Patch) {
    unsafe {
        tinted(x, y, p);
    }
}
#[unsafe(export_name = "V_DrawXlaPatch")]
unsafe extern "C" fn xla(x: i32, y: i32, p: *mut Patch) {
    unsafe {
        paint(x, y, p, Style::Xla);
    }
}
#[unsafe(export_name = "V_DrawShadowedPatch")]
unsafe extern "C" fn shadow(x: i32, y: i32, p: *mut Patch) {
    unsafe {
        paint(x, y, p, Style::Shadow);
    }
}
#[unsafe(export_name = "V_LoadTintTable")]
unsafe extern "C" fn load_tint() {
    unsafe {
        TINT = W_CacheLumpName(c"TINTTAB".as_ptr(), 1);
    }
}
#[unsafe(export_name = "V_LoadXlaTable")]
unsafe extern "C" fn load_xla() {
    unsafe {
        XLA = W_CacheLumpName(c"XLATAB".as_ptr(), 1);
    }
}

#[unsafe(export_name = "V_DrawHorizLine")]
unsafe extern "C" fn horizontal(x: i32, y: i32, w: i32, c: i32) {
    if w > 0 {
        unsafe {
            let start = (y * WIDTH + x) as usize;
            COVERAGE[start..start + w as usize].fill(true);
            I_VideoBuffer.add(start).write_bytes(c as u8, w as usize);
        }
    }
}
#[unsafe(export_name = "V_DrawVertLine")]
unsafe extern "C" fn vertical(x: i32, y: i32, h: i32, c: i32) {
    for row in y..y + h {
        unsafe {
            let pos = (row * WIDTH + x) as usize;
            COVERAGE[pos] = true;
            *I_VideoBuffer.add(pos) = c as u8;
        }
    }
}
#[unsafe(export_name = "V_DrawFilledBox")]
unsafe extern "C" fn filled(x: i32, y: i32, w: i32, h: i32, c: i32) {
    for row in y..y + h {
        unsafe {
            horizontal(x, row, w, c);
        }
    }
}
#[unsafe(export_name = "V_DrawBox")]
unsafe extern "C" fn outline(x: i32, y: i32, w: i32, h: i32, c: i32) {
    unsafe {
        horizontal(x, y, w, c);
        horizontal(x, y + h - 1, w, c);
        vertical(x, y, h, c);
        vertical(x + w - 1, y, h, c);
    }
}

#[unsafe(export_name = "WritePCXfile")]
unsafe extern "C" fn pcx(path: *const c_char, data: *const u8, w: i32, h: i32, palette: *const u8) {
    let mut header = [0u8; 128];
    header[..4].copy_from_slice(&[10, 5, 1, 8]);
    header[65] = 1;
    for (pos, value) in [(8, w - 1), (10, h - 1), (12, w), (14, h), (66, w), (68, 2)] {
        header[pos..pos + 2].copy_from_slice(&(value as u16).to_le_bytes());
    }
    unsafe {
        let buf = Z_Malloc(w * h * 2 + 1000, 1, null_mut());
        header.as_ptr().copy_to_nonoverlapping(buf, 128);
        let mut n = 128;
        for &pixel in core::slice::from_raw_parts(data, (w * h) as usize) {
            if pixel >= 192 {
                *buf.add(n) = 193;
                n += 1;
            }
            *buf.add(n) = pixel;
            n += 1;
        }
        *buf.add(n) = 12;
        palette.copy_to_nonoverlapping(buf.add(n + 1), 768);
        M_WriteFile(path, buf, (n + 769) as i32);
        Z_Free(buf);
    }
}
#[unsafe(export_name = "V_ScreenShot")]
unsafe extern "C" fn screenshot(format: *const c_char) {
    unsafe {
        let mut name = [0; 16];
        for i in 0..100 {
            DoomShotName(name.as_mut_ptr(), format, i, c"pcx".as_ptr());
            if M_FileExists(name.as_ptr()) == 0 {
                let palette = W_CacheLumpName(c"PLAYPAL".as_ptr(), 8);
                pcx(name.as_ptr(), I_VideoBuffer, WIDTH, HEIGHT, palette);
                return;
            }
        }
        I_Error(c"V_ScreenShot: no available filename".as_ptr());
    }
}

#[unsafe(export_name = "V_DrawMouseSpeedBox")]
unsafe extern "C" fn speed_box(speed: i32) {
    unsafe {
        let bg = I_GetPaletteIndex(119, 119, 119);
        let border = I_GetPaletteIndex(85, 85, 85);
        let red = I_GetPaletteIndex(255, 0, 0);
        let black = I_GetPaletteIndex(0, 0, 0);
        let yellow = I_GetPaletteIndex(255, 255, 0);
        let white = I_GetPaletteIndex(255, 255, 255);
        let a = mouse_acceleration;
        let limit = mouse_threshold;
        if usemouse == 0 || limit <= 0 || a <= 0.0 || (a - 1.0).abs() < 0.01 {
            return;
        }
        filled(190, 15, 120, 9, bg);
        outline(190, 15, 120, 9, border);
        let original = if speed < limit {
            speed
        } else {
            limit + ((speed - limit) as f32 / a) as i32
        };
        let n = (original * 40 / limit).min(119);
        horizontal(191, 19, 118, black);
        horizontal(191, 19, n.min(40), white);
        if n >= 40 {
            horizontal(230, 19, n - 40, yellow);
        }
        vertical(230, 16, 7, red);
    }
}
