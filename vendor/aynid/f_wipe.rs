// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::c_void;
use core::ptr::null_mut;

unsafe extern "C" {
    static mut I_VideoBuffer: *mut u8;
    fn I_ReadScreen(buf: *mut u8);
    fn V_DrawBlock(x: i32, y: i32, w: i32, h: i32, buf: *const u8);
    fn V_MarkRect(x: i32, y: i32, w: i32, h: i32);
    fn M_Random() -> i32;
    fn Z_Malloc(n: i32, tag: i32, user: *mut c_void) -> *mut c_void;
    fn Z_Free(p: *mut c_void);
}

static mut ACTIVE: bool = false;
static mut BEFORE: *mut u8 = null_mut();
static mut AFTER: *mut u8 = null_mut();
static mut HEIGHTS: *mut i32 = null_mut();

unsafe fn alloc<T>(count: usize) -> *mut T {
    unsafe { Z_Malloc((count * size_of::<T>()) as i32, 1, null_mut()).cast() }
}

unsafe fn capture() -> *mut u8 {
    unsafe {
        let buf = alloc(320 * 200);
        I_ReadScreen(buf);
        buf
    }
}

#[unsafe(export_name = "wipe_StartScreen")]
pub unsafe extern "C" fn start(_: i32, _: i32, _: i32, _: i32) -> i32 {
    unsafe {
        BEFORE = capture();
    }
    0
}

#[unsafe(export_name = "wipe_EndScreen")]
pub unsafe extern "C" fn end(x: i32, y: i32, width: i32, height: i32) -> i32 {
    unsafe {
        AFTER = capture();
        V_DrawBlock(x, y, width, height, BEFORE);
    }
    0
}

unsafe fn transpose(buf: *mut u16, cols: usize, h: usize) {
    unsafe {
        let tmp = alloc::<u16>(cols * h);
        for y in 0..h {
            for x in 0..cols {
                *tmp.add(x * h + y) = *buf.add(y * cols + x);
            }
        }
        buf.copy_from_nonoverlapping(tmp, cols * h);
        Z_Free(tmp.cast());
    }
}

unsafe fn init_melt(w: usize, h: usize) {
    unsafe {
        transpose(BEFORE.cast(), w / 2, h);
        transpose(AFTER.cast(), w / 2, h);
        // The effect uses pairs, but advances the RNG once for each pixel.
        HEIGHTS = alloc(w);
        let mut last = -(M_Random() % 16);
        *HEIGHTS = last;
        for x in 1..w {
            last = (last + M_Random() % 3 - 1).clamp(-15, 0);
            *HEIGHTS.add(x) = last;
        }
    }
}

unsafe fn melt(cols: usize, h: usize, ticks: i32) -> bool {
    unsafe {
        let src = BEFORE.cast::<u16>();
        let target = AFTER.cast::<u16>();
        let dest = I_VideoBuffer.cast::<u16>();
        let mut done = true;
        for _ in 0..ticks {
            for x in 0..cols {
                let pos = &mut *HEIGHTS.add(x);
                if *pos >= h as i32 {
                    continue;
                }
                done = false;
                if *pos < 0 {
                    *pos += 1;
                    continue;
                }
                let p = *pos as usize;
                let split = h.min(if p < 16 { 2 * p + 1 } else { p + 8 });
                for y in p..split {
                    *dest.add(y * cols + x) = *target.add(x * h + y);
                }
                for y in split..h {
                    *dest.add(y * cols + x) = *src.add(x * h + y - split);
                }
                *pos = split as i32;
            }
        }
        done
    }
}

unsafe fn fade(n: usize, ticks: i32) -> bool {
    unsafe {
        let mut done = true;
        for i in 0..n {
            let pixel = &mut *I_VideoBuffer.add(i);
            let a = i32::from(*pixel);
            let b = i32::from(*AFTER.add(i));
            if a != b {
                *pixel = b.max(a - ticks).min(a + ticks) as u8;
                done = false;
            }
        }
        done
    }
}

#[unsafe(export_name = "wipe_ScreenWipe")]
pub unsafe extern "C" fn wipe(
    kind: i32,
    _: i32,
    _: i32,
    width: i32,
    height: i32,
    ticks: i32,
) -> i32 {
    unsafe {
        let (w, h) = (width as usize, height as usize);
        if !ACTIVE {
            ACTIVE = true;
            I_VideoBuffer.copy_from_nonoverlapping(BEFORE, w * h);
            if kind == 1 {
                init_melt(w, h);
            }
        }
        V_MarkRect(0, 0, width, height);
        let done = if kind == 1 {
            melt(w / 2, h, ticks)
        } else {
            fade(w * h, ticks)
        };
        if done {
            ACTIVE = false;
            if kind == 1 {
                Z_Free(HEIGHTS.cast());
                Z_Free(BEFORE.cast());
                Z_Free(AFTER.cast());
            }
        }
        i32::from(done)
    }
}
