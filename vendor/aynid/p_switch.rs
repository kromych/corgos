// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::p_ceilng::{DoorKind, Lift, Motion as CeilingMotion};
use crate::p_floor::Motion as FloorMotion;
use core::{
    ffi::{c_char, c_void},
    ptr,
};

#[repr(C)]
struct Sector {
    planes: [u8; 48],
    origin: [usize; 5],
}
#[repr(C)]
pub struct Line {
    vertices: [*mut c_void; 2],
    dx: i32,
    dy: i32,
    flags: i16,
    special: i16,
    tag: i16,
    side: [i16; 2],
    bounds: [i32; 4],
    slope: i32,
    front: *mut Sector,
}
#[repr(C)]
struct Side {
    dx: i32,
    dy: i32,
    top: i16,
    bottom: i16,
    middle: i16,
    area: *mut Sector,
}
#[repr(C)]
pub struct Actor {
    movement: [u8; 192],
    player: *mut c_void,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Button {
    wall: *mut Line,
    part: i32,
    texture: i32,
    time: i32,
    origin: *mut c_void,
}

#[unsafe(export_name = "buttonlist")]
pub static mut BUTTONS: [Button; 16] = unsafe { core::mem::zeroed() };
#[unsafe(export_name = "switchlist")]
pub static mut TEXTURES: [i32; 100] = [0; 100];
#[unsafe(export_name = "numswitches")]
pub static mut COUNT: i32 = 0;

unsafe extern "C" {
    static mut sides: *mut Side;
    static gamemode: i32;
    fn R_TextureNumForName(name: *const c_char) -> i32;
    fn S_StartSound(origin: *mut c_void, id: i32);
    fn I_Error(msg: *const c_char, ...) -> !;
    fn EV_VerticalDoor(w: *mut Line, a: *mut Actor);
    fn EV_DoDoor(w: *mut Line, kind: DoorKind) -> i32;
    fn EV_DoLockedDoor(w: *mut Line, kind: DoorKind, a: *mut Actor) -> i32;
    fn EV_DoFloor(w: *mut Line, kind: FloorMotion) -> i32;
    fn EV_DoCeiling(w: *mut Line, kind: CeilingMotion) -> i32;
    fn EV_DoPlat(w: *mut Line, kind: Lift, amount: i32) -> i32;
    fn EV_BuildStairs(w: *mut Line, kind: i32) -> i32;
    fn EV_DoDonut(w: *mut Line) -> i32;
    fn EV_LightTurnOn(w: *mut Line, level: i32);
    fn G_ExitLevel();
    fn G_SecretExitLevel();
}

const NAMES: [&str; 40] = [
    "BRCOM", "BRN1", "BRN2", "BRNGN", "BROWN", "COMM", "COMP", "DIRT", "EXIT", "GRAY", "GRAY1",
    "METAL", "PIPE", "SLAD", "STARG", "STON1", "STON2", "STONE", "STRTN", "BLUE", "CMT", "GARG",
    "GSTON", "HOT", "LION", "SATYR", "SKIN", "VINE", "WOOD", "PANEL", "ROCK", "MET2", "WDMET",
    "BRIK", "MOD1", "ZIM", "STON6", "TEK", "MARB", "SKULL",
];

#[unsafe(export_name = "P_InitSwitchList")]
pub extern "C" fn init() {
    let count = match unsafe { gamemode } {
        2 => NAMES.len(),
        1 | 3 => 29,
        _ => 19,
    };
    for (i, suffix) in NAMES[..count].iter().enumerate() {
        let mut name = *b"SW1\0\0\0\0\0\0";
        name[3..3 + suffix.len()].copy_from_slice(suffix.as_bytes());
        unsafe {
            TEXTURES[2 * i] = R_TextureNumForName(name.as_ptr().cast());
            name[2] = b'2';
            TEXTURES[2 * i + 1] = R_TextureNumForName(name.as_ptr().cast());
        }
    }
    unsafe {
        COUNT = count as i32;
        TEXTURES[2 * count] = -1;
    }
}

#[unsafe(export_name = "P_StartButton")]
pub unsafe extern "C" fn start(w: *mut Line, part: i32, texture: i32, time: i32) {
    unsafe {
        let buttons = &mut BUTTONS[..];
        if buttons.iter().any(|b| b.time != 0 && b.wall == w) {
            return;
        }
        let Some(slot) = buttons.iter_mut().find(|b| b.time == 0) else {
            I_Error(c"P_StartButton: no button slots left!".as_ptr());
        };
        *slot = Button {
            wall: w,
            part,
            texture,
            time,
            origin: ptr::addr_of_mut!((*(*w).front).origin).cast(),
        };
    }
}

#[unsafe(export_name = "P_ChangeSwitchTexture")]
pub unsafe extern "C" fn change(w: *mut Line, again: i32) {
    unsafe {
        if again == 0 {
            (*w).special = 0;
        }
        let side = sides.add((*w).side[0] as usize);
        let parts = [
            &raw mut (*side).top,
            &raw mut (*side).middle,
            &raw mut (*side).bottom,
        ];
        for i in 0..2 * COUNT as usize {
            let image = TEXTURES[i];
            // Match switch pairs in WAD order before testing the wall sections.
            if let Some(j) = parts.iter().position(|&p| i32::from(*p) == image) {
                S_StartSound(BUTTONS[0].origin, if (*w).special == 11 { 24 } else { 23 });
                *parts[j] = TEXTURES[i ^ 1] as i16;
                if again != 0 {
                    start(w, j as i32, image, 35);
                }
                return;
            }
        }
    }
}

#[unsafe(export_name = "P_UseSpecialLine")]
pub unsafe extern "C" fn use_line(a: *mut Actor, w: *mut Line, from: i32) -> i32 {
    unsafe {
        let code = (*w).special;
        if from != 0 && code != 124 {
            return 0;
        }
        if (*a).player.is_null() && ((*w).flags & 32 != 0 || !matches!(code, 1 | 32..=34)) {
            return 0;
        }
        let again = i32::from(matches!(code,42|43|45|60..=70|99|114..=116|123|132|134|136|138|139));
        let changed = match code {
            1 | 26..=28 | 31..=34 | 117 | 118 => {
                EV_VerticalDoor(w, a);
                0
            }
            7 => EV_BuildStairs(w, 0),
            127 => EV_BuildStairs(w, 1),
            9 => EV_DoDonut(w),
            11 | 51 => {
                change(w, 0);
                if code == 11 {
                    G_ExitLevel();
                } else {
                    G_SecretExitLevel();
                }
                0
            }
            14 | 67 => EV_DoPlat(w, Lift::Change, 32),
            15 | 66 => EV_DoPlat(w, Lift::Change, 24),
            20 | 68 => EV_DoPlat(w, Lift::Nearest, 0),
            21 | 62 => EV_DoPlat(w, Lift::Return, again),
            122 | 123 => EV_DoPlat(w, Lift::Express, 0),
            18 | 69 => EV_DoFloor(w, FloorMotion::Nearest),
            23 | 60 => EV_DoFloor(w, FloorMotion::Lowest),
            71 | 70 => EV_DoFloor(w, FloorMotion::QuickDown),
            55 | 65 => EV_DoFloor(w, FloorMotion::Crush),
            101 | 64 => EV_DoFloor(w, FloorMotion::Raise),
            102 | 45 => EV_DoFloor(w, FloorMotion::Lower),
            131 | 132 => EV_DoFloor(w, FloorMotion::QuickUp),
            140 => EV_DoFloor(w, FloorMotion::Large),
            41 | 43 => EV_DoCeiling(w, CeilingMotion::Lower),
            49 => EV_DoCeiling(w, CeilingMotion::Crush),
            29 | 63 => EV_DoDoor(w, DoorKind::Normal),
            50 | 42 => EV_DoDoor(w, DoorKind::Close),
            103 | 61 => EV_DoDoor(w, DoorKind::Open),
            111 | 114 => EV_DoDoor(w, DoorKind::FastRaise),
            112 | 115 => EV_DoDoor(w, DoorKind::FastOpen),
            113 | 116 => EV_DoDoor(w, DoorKind::FastClose),
            99 | 133..=137 => EV_DoLockedDoor(w, DoorKind::FastOpen, a),
            138 | 139 => {
                EV_LightTurnOn(w, if code == 138 { 255 } else { 35 });
                1
            }
            _ => 0,
        };
        if changed != 0 {
            change(w, again);
        }
        1
    }
}
