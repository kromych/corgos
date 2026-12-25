// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::c_char;
use core::ptr::null;

const TOP: i32 = 200 - 32;
use crate::game::{Icon, Images, Indicator, Number, Patch, Percent};

unsafe extern "C" {
    static st_backing_screen: *const u8;
    fn V_CopyRect(sx: i32, sy: i32, buffer: *const u8, w: i32, h: i32, x: i32, y: i32);
    fn V_DrawPatch(x: i32, y: i32, patch: *const Patch);
    fn W_CacheLumpName(name: *const c_char, tag: i32) -> *const Patch;
    fn I_Error(msg: *const c_char, ...) -> !;
}

#[unsafe(export_name = "sttminus")]
pub static mut MINUS: *const Patch = null();

#[unsafe(export_name = "STlib_init")]
pub unsafe extern "C" fn init() {
    unsafe { MINUS = W_CacheLumpName(c"STTMINUS".as_ptr(), 1) }
}

unsafe fn restore(x: i32, y: i32, width: i32, height: i32) {
    unsafe { V_CopyRect(x, y - TOP, st_backing_screen, width, height, x, y) }
}

// The C caller owns the data field, which may be uninitialized.
#[unsafe(export_name = "STlib_initNum")]
pub unsafe extern "C" fn init_num(
    n: *mut Number,
    x: i32,
    y: i32,
    digits: Images,
    value: *const i32,
    on: *const i32,
    width: i32,
) {
    unsafe {
        (*n).x = x;
        (*n).y = y;
        (*n).width = width;
        (*n).old = 0;
        (*n).digits = digits;
        (*n).value = value;
        (*n).on = on;
    }
}

#[unsafe(export_name = "STlib_drawNum")]
pub unsafe extern "C" fn draw_num(n: &mut Number, _: i32) {
    unsafe {
        let glyph = &**n.digits;
        let width = i32::from(glyph.width);
        n.old = *n.value;
        let mut value = match n.width {
            2 => n.old.max(-9),
            3 => n.old.max(-99),
            _ => n.old,
        }
        .unsigned_abs();
        if n.y < TOP {
            I_Error(c"drawNum: n->y - ST_Y < 0".as_ptr());
        }
        let span = n.width * width;
        restore(n.x - span, n.y, span, glyph.height.into());
        if value == 1994 {
            return;
        }
        let mut x = n.x;
        if value == 0 {
            V_DrawPatch(x - width, n.y, glyph);
        }
        for _ in 0..n.width {
            if value == 0 {
                break;
            }
            x -= width;
            V_DrawPatch(x, n.y, *n.digits.add((value % 10) as usize));
            value /= 10;
        }
        if n.old < 0 {
            V_DrawPatch(x - 8, n.y, MINUS);
        }
    }
}

#[unsafe(export_name = "STlib_updateNum")]
pub unsafe extern "C" fn update_num(n: &mut Number, refresh: i32) {
    unsafe {
        if *n.on != 0 {
            draw_num(n, refresh);
        }
    }
}

#[unsafe(export_name = "STlib_initPercent")]
pub unsafe extern "C" fn init_percent(
    p: *mut Percent,
    x: i32,
    y: i32,
    digits: Images,
    value: *const i32,
    on: *const i32,
    sign: *const Patch,
) {
    unsafe {
        init_num(&raw mut (*p).number, x, y, digits, value, on, 3);
        (*p).sign = sign;
    }
}

#[unsafe(export_name = "STlib_updatePercent")]
pub unsafe extern "C" fn update_percent(p: &mut Percent, refresh: i32) {
    unsafe {
        if refresh != 0 && *p.number.on != 0 {
            V_DrawPatch(p.number.x, p.number.y, p.sign);
        }
        update_num(&mut p.number, refresh);
    }
}

#[unsafe(export_name = "STlib_initMultIcon")]
pub unsafe extern "C" fn init_icon(
    i: *mut Icon,
    x: i32,
    y: i32,
    images: Images,
    value: *const i32,
    on: *const i32,
) {
    unsafe {
        (*i).x = x;
        (*i).y = y;
        (*i).old = -1;
        (*i).images = images;
        (*i).value = value;
        (*i).on = on;
    }
}

#[unsafe(export_name = "STlib_updateMultIcon")]
pub unsafe extern "C" fn update_icon(i: &mut Icon, refresh: i32) {
    unsafe {
        if *i.on == 0 || *i.value == -1 || (refresh == 0 && i.old == *i.value) {
            return;
        }
        if i.old != -1 {
            let old = &**i.images.add(i.old as usize);
            let x = i.x - i32::from(old.left);
            let y = i.y - i32::from(old.top);
            if y < TOP {
                I_Error(c"updateMultIcon: y - ST_Y < 0".as_ptr());
            }
            restore(x, y, old.width.into(), old.height.into());
        }
        V_DrawPatch(i.x, i.y, *i.images.add(*i.value as usize));
        i.old = *i.value;
    }
}

#[unsafe(export_name = "STlib_initBinIcon")]
pub unsafe extern "C" fn init_indicator(
    b: *mut Indicator,
    x: i32,
    y: i32,
    image: *const Patch,
    value: *const i32,
    on: *const i32,
) {
    unsafe {
        (*b).x = x;
        (*b).y = y;
        (*b).old = 0;
        (*b).image = image;
        (*b).value = value;
        (*b).on = on;
    }
}

#[unsafe(export_name = "STlib_updateBinIcon")]
pub unsafe extern "C" fn update_indicator(b: &mut Indicator, refresh: i32) {
    unsafe {
        if *b.on == 0 || (refresh == 0 && b.old == *b.value) {
            return;
        }
        let patch = &*b.image;
        let x = b.x - i32::from(patch.left);
        let y = b.y - i32::from(patch.top);
        if y < TOP {
            I_Error(c"updateBinIcon: y - ST_Y < 0".as_ptr());
        }
        if *b.value != 0 {
            V_DrawPatch(b.x, b.y, patch);
        } else {
            restore(x, y, patch.width.into(), patch.height.into());
        }
        b.old = *b.value;
    }
}
