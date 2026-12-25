// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{c_int, c_void};
use core::mem::size_of;
use core::ptr::null_mut;

#[repr(C)]
pub struct Sector {
    heights: [i32; 2],
    pictures: [i16; 2],
    light: i16,
    special: i16,
    tag: i16,
    traversed: i32,
    target: *mut c_void,
    blocks: [i32; 4],
    origin: [usize; 5],
    valid: i32,
    things: *mut c_void,
    action: *mut c_void,
    count: i32,
    lines: *mut *mut c_void,
}

#[repr(C)]
struct Lamp {
    prev: *mut c_void,
    next: *mut c_void,
    tick: usize,
    area: *mut Sector,
}

#[repr(C)]
pub struct Fire {
    base: Lamp,
    count: i32,
    max: i32,
    min: i32,
}

#[repr(C)]
pub struct Flash {
    base: Lamp,
    count: i32,
    max: i32,
    min: i32,
    bright: i32,
    dark: i32,
}

// The save format has the opposite min/max order here.
#[repr(C)]
pub struct Strobe {
    base: Lamp,
    count: i32,
    min: i32,
    max: i32,
    dark: i32,
    bright: i32,
}

#[repr(C)]
pub struct Glow {
    base: Lamp,
    min: i32,
    max: i32,
    direction: i32,
}

unsafe extern "C" {
    static mut sectors: *mut Sector;
    fn Z_Malloc(bytes: c_int, tag: c_int, owner: *mut c_void) -> *mut Lamp;
    fn P_AddThinker(node: *mut Lamp);
    fn P_Random() -> i32;
    fn P_FindSectorFromLineTag(line: *mut c_void, after: c_int) -> c_int;
    fn P_FindMinSurroundingLight(s: *mut Sector, limit: i32) -> i32;
    fn getNextSector(line: *mut c_void, area: *mut Sector) -> *mut Sector;
}

const LEVEL_SPECIAL: i32 = 6;
const SLOW_DARK: i32 = 35;
const BRIGHT_TIME: i32 = 5;
const GLOW_STEP: i32 = 8;

// T is a repr(C) effect with Lamp as its first field. Each effect belongs
// to the level's arena and the thinker list borrows it until level teardown.
unsafe fn attach<T>(s: *mut Sector, tick: unsafe extern "C" fn(*mut T)) -> *mut T {
    unsafe {
        let lamp = Z_Malloc(size_of::<T>() as i32, LEVEL_SPECIAL, null_mut());
        P_AddThinker(lamp);
        (*lamp).area = s;
        (*lamp).tick = tick as usize;
        (*s).special = 0;
        lamp.cast()
    }
}

unsafe fn lowest(s: *mut Sector) -> i32 {
    unsafe { P_FindMinSurroundingLight(s, (*s).light.into()) }
}

#[unsafe(export_name = "T_FireFlicker")]
pub unsafe extern "C" fn flicker(f: *mut Fire) {
    unsafe {
        let f = &mut *f;
        f.count -= 1;
        if f.count != 0 {
            return;
        }
        let s = &mut *f.base.area;
        let amount = (P_Random() & 3) * 16;
        s.light = if i32::from(s.light) - amount < f.min {
            f.min
        } else {
            f.max - amount
        } as i16;
        f.count = 4;
    }
}

#[unsafe(export_name = "P_SpawnFireFlicker")]
pub unsafe extern "C" fn new_fire(s: *mut Sector) {
    unsafe {
        let f = attach(s, flicker);
        (*f).max = (*s).light.into();
        (*f).min = lowest(s) + 16;
        (*f).count = 4;
    }
}

#[unsafe(export_name = "T_LightFlash")]
pub unsafe extern "C" fn blink(f: *mut Flash) {
    unsafe {
        let f = &mut *f;
        f.count -= 1;
        if f.count != 0 {
            return;
        }
        let s = &mut *f.base.area;
        let (level, delay) = if i32::from(s.light) == f.max {
            (f.min, f.dark)
        } else {
            (f.max, f.bright)
        };
        s.light = level as i16;
        f.count = (P_Random() & delay) + 1;
    }
}

#[unsafe(export_name = "P_SpawnLightFlash")]
pub unsafe extern "C" fn new_flash(s: *mut Sector) {
    unsafe {
        let f = attach(s, blink);
        (*f).max = (*s).light.into();
        (*f).min = lowest(s);
        (*f).bright = 64;
        (*f).dark = 7;
        (*f).count = (P_Random() & (*f).bright) + 1;
    }
}

#[unsafe(export_name = "T_StrobeFlash")]
pub unsafe extern "C" fn pulse(f: *mut Strobe) {
    unsafe {
        let f = &mut *f;
        f.count -= 1;
        if f.count != 0 {
            return;
        }
        let s = &mut *f.base.area;
        let (level, delay) = if i32::from(s.light) == f.min {
            (f.max, f.bright)
        } else {
            (f.min, f.dark)
        };
        s.light = level as i16;
        f.count = delay;
    }
}

#[unsafe(export_name = "P_SpawnStrobeFlash")]
pub unsafe extern "C" fn new_strobe(s: *mut Sector, dark: i32, sync: c_int) {
    unsafe {
        let f = attach(s, pulse);
        (*f).dark = dark;
        (*f).bright = BRIGHT_TIME;
        (*f).max = (*s).light.into();
        let min = lowest(s);
        (*f).min = if min == (*f).max { 0 } else { min };
        (*f).count = if sync != 0 { 1 } else { (P_Random() & 7) + 1 };
    }
}

#[unsafe(export_name = "T_Glow")]
pub unsafe extern "C" fn breathe(g: *mut Glow) {
    unsafe {
        let g = &mut *g;
        let s = &mut *g.base.area;
        let next = i32::from(s.light) + GLOW_STEP * g.direction;
        match g.direction {
            -1 if next <= g.min => g.direction = 1,
            1 if next >= g.max => g.direction = -1,
            _ => s.light = next as i16,
        }
    }
}

#[unsafe(export_name = "P_SpawnGlowingLight")]
pub unsafe extern "C" fn new_glow(s: *mut Sector) {
    unsafe {
        let g = attach(s, breathe);
        (*g).max = (*s).light.into();
        (*g).min = lowest(s);
        (*g).direction = -1;
    }
}

unsafe fn tagged(line: *mut c_void) -> impl Iterator<Item = *mut Sector> {
    let mut i = -1;
    core::iter::from_fn(move || unsafe {
        i = P_FindSectorFromLineTag(line, i);
        (i >= 0).then(|| sectors.add(i as usize))
    })
}

#[unsafe(export_name = "EV_StartLightStrobing")]
pub unsafe extern "C" fn start_strobing(line: *mut c_void) {
    unsafe {
        for s in tagged(line) {
            if (*s).action.is_null() {
                new_strobe(s, SLOW_DARK, 0);
            }
        }
    }
}

#[unsafe(export_name = "EV_TurnTagLightsOff")]
pub unsafe extern "C" fn lights_off(line: *mut c_void) {
    unsafe {
        for s in tagged(line) {
            (*s).light = lowest(s) as i16;
        }
    }
}

#[unsafe(export_name = "EV_LightTurnOn")]
pub unsafe extern "C" fn lights_on(line: *mut c_void, mut level: i32) {
    unsafe {
        for s in tagged(line) {
            // Retain the first nonzero maximum across sectors.
            if level == 0 {
                for j in 0..(*s).count {
                    let wall = *(*s).lines.add(j as usize);
                    if let Some(other) = getNextSector(wall, s).as_ref() {
                        level = level.max(other.light.into());
                    }
                }
            }
            (*s).light = level as i16;
        }
    }
}
