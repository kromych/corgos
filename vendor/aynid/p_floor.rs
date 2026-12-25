// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{c_int, c_void};
use core::ptr::null_mut;

const UNIT: i32 = 65536;
const LEVEL_SPECIAL: i32 = 6;
const STONE: i32 = 22;
const STOP: i32 = 19;
const TWO_SIDED: i16 = 4;
#[derive(Clone, Copy, PartialEq)]
#[repr(i32)]
pub enum Result {
    Moving,
    Crushed,
    Past,
}
#[derive(Clone, Copy, PartialEq)]
#[repr(i32)]
pub enum Motion {
    Lower,
    Lowest,
    QuickDown,
    Raise,
    Nearest,
    Texture,
    Replace,
    Step,
    Copy,
    Crush,
    QuickUp,
    Donut,
    Large,
}

#[repr(C)]
pub struct Sector {
    floor: i32,
    ceiling: i32,
    picture: i16,
    ceiling_pic: i16,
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
    lines: *mut *mut Line,
}
#[repr(C)]
pub struct Line {
    vertices: [usize; 2],
    dx: i32,
    dy: i32,
    flags: i16,
    special: i16,
    tag: i16,
    sides: [i16; 2],
    bounds: [i32; 4],
    slope: i32,
    front: *mut Sector,
    back: *mut Sector,
}
#[repr(C)]
struct Side {
    offsets: [i32; 2],
    top: i16,
    bottom: i16,
    middle: i16,
    area: *mut Sector,
}

#[repr(C)]
pub struct Floor {
    prev: *mut c_void,
    next: *mut c_void,
    tick: unsafe extern "C" fn(*mut Floor),
    kind: i32,
    crush: c_int,
    area: *mut Sector,
    direction: i32,
    special: i32,
    picture: i16,
    dest: i32,
    speed: i32,
}

unsafe extern "C" {
    static mut sectors: *mut Sector;
    static leveltime: i32;
    static mut textureheight: *const i32;
    fn P_AddThinker(f: *mut Floor);
    fn P_RemoveThinker(f: *mut Floor);
    fn P_ChangeSector(s: *mut Sector, crush: c_int) -> c_int;
    fn P_FindSectorFromLineTag(w: *const Line, after: i32) -> i32;
    fn P_FindLowestCeilingSurrounding(s: *mut Sector) -> i32;
    fn P_FindHighestFloorSurrounding(s: *mut Sector) -> i32;
    fn P_FindLowestFloorSurrounding(s: *mut Sector) -> i32;
    fn P_FindNextHighestFloor(s: *mut Sector, start: i32) -> i32;
    fn getSide(area: i32, wall: i32, which: i32) -> *const Side;
    fn twoSided(area: i32, wall: i32) -> c_int;
    fn S_StartSound(origin: *mut c_void, id: c_int);
    fn Z_Malloc(bytes: c_int, tag: c_int, owner: *mut c_void) -> *mut Floor;
}

#[unsafe(export_name = "T_MovePlane")]
pub unsafe extern "C" fn move_plane(
    s: *mut Sector,
    speed: i32,
    dest: i32,
    crush: c_int,
    plane: c_int,
    dir: i32,
) -> Result {
    unsafe {
        let height = if plane == 1 {
            &raw mut (*s).ceiling
        } else {
            &raw mut (*s).floor
        };
        let old = *height;
        let next = old.wrapping_add(dir.wrapping_mul(speed));
        let past = if dir < 0 { next < dest } else { next > dest };
        *height = if past { dest } else { next };
        let blocked = P_ChangeSector(s, crush) != 0;
        // Rising ceilings ignore collisions until the destination is passed.
        if blocked && (past || plane == 0 || dir < 0) {
            if past || crush == 0 || (plane == 0 && dir < 0) {
                *height = old;
                P_ChangeSector(s, crush);
            }
            if !past {
                return Result::Crushed;
            }
        }
        if past { Result::Past } else { Result::Moving }
    }
}

#[unsafe(export_name = "T_MoveFloor")]
pub unsafe extern "C" fn tick(f: *mut Floor) {
    unsafe {
        let s = (*f).area;
        let result = move_plane(s, (*f).speed, (*f).dest, (*f).crush, 0, (*f).direction);
        if leveltime & 7 == 0 {
            S_StartSound((&raw mut (*s).origin).cast(), STONE);
        }
        if result != Result::Past {
            return;
        }
        (*s).action = null_mut();
        if ((*f).direction == 1 && (*f).kind == Motion::Donut as i32)
            || ((*f).direction == -1 && (*f).kind == Motion::Replace as i32)
        {
            (*s).special = (*f).special as i16;
            (*s).picture = (*f).picture;
        }
        P_RemoveThinker(f);
        S_StartSound((&raw mut (*s).origin).cast(), STOP);
    }
}

unsafe fn attach(s: *mut Sector) -> *mut Floor {
    unsafe {
        let f = Z_Malloc(size_of::<Floor>() as i32, LEVEL_SPECIAL, null_mut());
        P_AddThinker(f);
        (*s).action = f.cast();
        (*f).tick = tick;
        (*f).area = s;
        (*f).direction = 1;
        f
    }
}

unsafe fn shortest(i: i32, count: i32) -> i32 {
    unsafe {
        let mut height = i32::MAX;
        for j in 0..count {
            if twoSided(i, j) == 0 {
                continue;
            }
            for k in 0..2 {
                let texture = (*getSide(i, j, k)).bottom;
                if texture >= 0 {
                    height = height.min(*textureheight.add(texture as usize));
                }
            }
        }
        height
    }
}

unsafe fn replacement(i: i32, f: *mut Floor) {
    unsafe {
        let mut s = (*f).area;
        (*f).picture = (*s).picture;
        let mut j = 0;
        // Vanilla takes the next bound from the last sector it visited.
        while j < (*s).count {
            if twoSided(i, j) != 0 {
                let first = (*getSide(i, j, 0)).area;
                s = if first == (*f).area {
                    (*getSide(i, j, 1)).area
                } else {
                    first
                };
                if (*s).floor == (*f).dest {
                    (*f).picture = (*s).picture;
                    (*f).special = (*s).special.into();
                    break;
                }
            }
            j += 1;
        }
    }
}

#[unsafe(export_name = "EV_DoFloor")]
pub unsafe extern "C" fn start(w: *const Line, kind: Motion) -> c_int {
    use Motion::*;
    let mut added = false;
    unsafe {
        let mut i = -1;
        loop {
            i = P_FindSectorFromLineTag(w, i);
            if i < 0 {
                break;
            }
            let s = sectors.add(i as usize);
            if !(*s).action.is_null() {
                continue;
            }
            let f = attach(s);
            (*f).kind = kind as i32;
            (*f).crush = (kind == Crush).into();
            (*f).speed = if matches!(kind, QuickDown | QuickUp) {
                4 * UNIT
            } else {
                UNIT
            };
            match kind {
                Lower | QuickDown => {
                    (*f).direction = -1;
                    (*f).dest = P_FindHighestFloorSurrounding(s);
                    if kind == QuickDown && (*f).dest != (*s).floor {
                        (*f).dest += 8 * UNIT;
                    }
                }
                Lowest | Replace => {
                    (*f).direction = -1;
                    (*f).dest = P_FindLowestFloorSurrounding(s);
                    if kind == Replace {
                        replacement(i, f);
                    }
                }
                Raise | Crush => {
                    let limit = P_FindLowestCeilingSurrounding(s).min((*s).ceiling);
                    (*f).dest = limit - (*f).crush * 8 * UNIT;
                }
                QuickUp | Nearest => (*f).dest = P_FindNextHighestFloor(s, (*s).floor),
                Step | Copy => {
                    (*f).dest = (*s).floor + 24 * UNIT;
                    if kind == Copy {
                        (*s).picture = (*(*w).front).picture;
                        (*s).special = (*(*w).front).special;
                    }
                }
                Large => (*f).dest = (*s).floor + 512 * UNIT,
                Texture => (*f).dest = (*s).floor.wrapping_add(shortest(i, (*s).count)),
                Donut => {} // EV_DoDonut initializes its own floor.
            }
            added = true;
        }
    }
    added.into()
}

unsafe fn next_step(
    s: *mut Sector,
    picture: i16,
    step: i32,
    height: &mut i32,
) -> Option<*mut Sector> {
    unsafe {
        for j in 0..(*s).count {
            let edge = &**(*s).lines.add(j as usize);
            if edge.flags & TWO_SIDED == 0 || edge.front != s || (*edge.back).picture != picture {
                continue;
            }
            *height += step;
            if (*edge.back).action.is_null() {
                return Some(edge.back);
            }
        }
        None
    }
}

#[unsafe(export_name = "EV_BuildStairs")]
pub unsafe extern "C" fn stairs(w: *const Line, fast: c_int) -> c_int {
    let (speed, step) = if fast == 0 {
        (UNIT / 4, 8 * UNIT)
    } else {
        (4 * UNIT, 16 * UNIT)
    };
    let mut added = false;
    unsafe {
        let mut i = -1;
        loop {
            i = P_FindSectorFromLineTag(w, i);
            if i < 0 {
                break;
            }
            let first = sectors.add(i as usize);
            if !(*first).action.is_null() {
                continue;
            }
            let picture = (*first).picture;
            let mut height = (*first).floor + step;
            let mut current = Some(first);
            while let Some(s) = current {
                i = s.offset_from(sectors) as i32;
                let f = attach(s);
                (*f).speed = speed;
                (*f).dest = height;
                current = next_step(s, picture, step, &mut height);
            }
            added = true;
        }
    }
    added.into()
}
