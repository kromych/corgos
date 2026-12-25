// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::game::{Actor, Line, Player, Sector, Side, Thinker};
use crate::p_ceilng::{DoorKind, Lift, Motion as CeilingMotion};
use crate::p_floor::Motion as FloorMotion;
use core::ffi::{CStr, c_char, c_void};
use core::ptr::{null_mut, write_bytes};

const UNIT: i32 = 65536;
#[derive(Copy, Clone)]
struct Cycle {
    wall: bool,
    base: i32,
    count: i32,
}
#[repr(C)]
struct Button {
    wall: *mut Line,
    part: i32,
    texture: i32,
    time: i32,
    origin: *mut c_void,
}
#[repr(C)]
struct Floor {
    link: Thinker,
    kind: i32,
    crush: i32,
    area: *mut Sector,
    direction: i32,
    special: i32,
    texture: i16,
    dest: i32,
    speed: i32,
}
type Text = *const c_char;
static mut CYCLES: [Cycle; 22] = [Cycle {
    wall: false,
    base: 0,
    count: 0,
}; 22];
static mut COUNT: usize = 0;
#[unsafe(export_name = "levelTimer")]
static mut TIMER: i32 = 0;
#[unsafe(export_name = "levelTimeCount")]
static mut REMAINING: i32 = 0;
#[unsafe(export_name = "numlinespecials")]
static mut SCROLL_COUNT: i16 = 0;
#[unsafe(export_name = "linespeciallist")]
static mut SCROLLING: [*mut Line; 64] = [null_mut(); 64];

unsafe extern "C" {
    static leveltime: i32;
    static timelimit: i32;
    static deathmatch: i32;
    static mut totalsecret: i32;
    static mut lines: *mut Line;
    static numlines: i32;
    static mut sectors: *mut Sector;
    static numsectors: i32;
    static mut sides: *mut Side;
    static mut texturetranslation: *mut i32;
    static mut flattranslation: *mut i32;
    static mut buttonlist: [Button; 16];
    static mut activeceilings: [*mut c_void; 30];
    static mut activeplats: [*mut c_void; 30];
    static numflats: i32;
    static myargv: *const Text;
    fn R_CheckTextureNumForName(name: Text) -> i32;
    fn R_TextureNumForName(name: Text) -> i32;
    fn R_FlatNumForName(name: Text) -> i32;
    fn DoomDesktop() -> i32;
    static showMessages: i32;
    fn I_Error(msg: Text, ...) -> !;
    fn DoomWarnInt(msg: Text, value: i32);
    fn EV_DoDoor(w: *mut Line, kind: DoorKind) -> i32;
    fn EV_DoFloor(w: *mut Line, kind: FloorMotion) -> i32;
    fn EV_DoCeiling(w: *mut Line, kind: CeilingMotion) -> i32;
    fn EV_DoPlat(w: *mut Line, kind: Lift, amount: i32) -> i32;
    fn EV_BuildStairs(w: *mut Line, kind: i32) -> i32;
    fn EV_LightTurnOn(w: *mut Line, value: i32);
    fn EV_StartLightStrobing(w: *mut Line);
    fn EV_TurnTagLightsOff(w: *mut Line);
    fn EV_StopPlat(w: *mut Line);
    fn EV_CeilingCrushStop(w: *mut Line) -> i32;
    fn EV_Teleport(w: *mut Line, side: i32, m: *mut Actor) -> i32;
    fn G_ExitLevel();
    fn G_SecretExitLevel();
    fn P_ChangeSwitchTexture(w: *mut Line, again: i32);
    fn P_DamageMobj(m: *mut Actor, cause: *mut Actor, source: *mut Actor, amount: i32);
    fn P_Random() -> i32;
    fn S_StartSound(p: *mut c_void, id: i32);
    fn P_SpawnLightFlash(s: *mut Sector);
    fn P_SpawnStrobeFlash(s: *mut Sector, dark: i32, sync: i32);
    fn P_SpawnGlowingLight(s: *mut Sector);
    fn P_SpawnFireFlicker(s: *mut Sector);
    fn P_SpawnDoorCloseIn30(s: *mut Sector);
    fn P_SpawnDoorRaiseIn5Mins(s: *mut Sector, i: i32);
    fn Z_Malloc(n: i32, tag: i32, owner: *mut c_void) -> *mut Floor;
    fn T_MoveFloor(f: *mut Floor);
    fn P_AddThinker(f: *mut Thinker);
    fn M_CheckParmWithArgs(s: Text, n: i32) -> i32;
    fn M_StrToInt(s: Text, n: *mut i32) -> i32;
}

unsafe fn animate(wall: bool, first: &CStr, last: &CStr) {
    unsafe {
        let (a, b) = (first.as_ptr(), last.as_ptr());
        let base = if wall {
            R_CheckTextureNumForName(a)
        } else {
            crate::r_data::find_flat(a)
        };
        if base < 0 {
            return;
        }
        let end = if wall {
            R_TextureNumForName(b)
        } else {
            R_FlatNumForName(b)
        };
        if end <= base {
            I_Error(c"P_InitPicAnims: bad cycle from %s to %s".as_ptr(), a, b)
        }
        CYCLES[COUNT] = Cycle {
            wall,
            base,
            count: end - base + 1,
        };
        COUNT += 1;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_InitPicAnims() {
    unsafe {
        COUNT = 0;
        for (a, b) in [
            (c"NUKAGE1", c"NUKAGE3"),
            (c"FWATER1", c"FWATER4"),
            (c"SWATER1", c"SWATER4"),
            (c"LAVA1", c"LAVA4"),
            (c"BLOOD1", c"BLOOD3"),
            (c"RROCK05", c"RROCK08"),
            (c"SLIME01", c"SLIME04"),
            (c"SLIME05", c"SLIME08"),
            (c"SLIME09", c"SLIME12"),
        ] {
            animate(false, a, b)
        }
        for (a, b) in [
            (c"BLODGR1", c"BLODGR4"),
            (c"SLADRIP1", c"SLADRIP3"),
            (c"BLODRIP1", c"BLODRIP4"),
            (c"FIREWALA", c"FIREWALL"),
            (c"GSTFONT1", c"GSTFONT3"),
            (c"FIRELAV3", c"FIRELAVA"),
            (c"FIREMAG1", c"FIREMAG3"),
            (c"FIREBLU1", c"FIREBLU2"),
            (c"ROCKRED1", c"ROCKRED3"),
            (c"BFALL1", c"BFALL4"),
            (c"SFALL1", c"SFALL4"),
            (c"WFALL1", c"WFALL4"),
            (c"DBRAIN1", c"DBRAIN4"),
        ] {
            animate(true, a, b)
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn getSide(s: i32, i: i32, n: i32) -> *mut Side {
    unsafe {
        let w = *(*sectors.add(s as usize)).walls.add(i as usize);
        sides.add((*w).faces[n as usize] as usize)
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn getSector(s: i32, i: i32, n: i32) -> *mut Sector {
    unsafe { (*getSide(s, i, n)).area }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn twoSided(s: i32, i: i32) -> i32 {
    unsafe {
        let w = *(*sectors.add(s as usize)).walls.add(i as usize);
        i32::from((*w).flags & 4)
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn getNextSector(w: *mut Line, s: *mut Sector) -> *mut Sector {
    unsafe {
        if (*w).flags & 4 == 0 {
            null_mut()
        } else if (*w).front == s {
            (*w).back
        } else {
            (*w).front
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_FindSectorFromLineTag(w: *mut Line, after: i32) -> i32 {
    unsafe {
        (after + 1..numsectors)
            .find(|&i| (*sectors.add(i as usize)).tag == (*w).tag)
            .unwrap_or(-1)
    }
}

impl Sector {
    unsafe fn neighbors(&self) -> impl Iterator<Item = &Sector> {
        let me = core::ptr::from_ref(self).cast_mut();
        (0..self.count as usize)
            .filter_map(move |i| unsafe { getNextSector(*self.walls.add(i), me).as_ref() })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_FindLowestFloorSurrounding(s: *mut Sector) -> i32 {
    unsafe {
        (*s).neighbors()
            .fold((*s).floor, |best, t| best.min(t.floor))
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_FindHighestFloorSurrounding(s: *mut Sector) -> i32 {
    unsafe {
        (*s).neighbors()
            .fold(-500 * UNIT, |best, t| best.max(t.floor))
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_FindLowestCeilingSurrounding(s: *mut Sector) -> i32 {
    unsafe {
        (*s).neighbors()
            .map(|t| t.ceiling)
            .min()
            .unwrap_or(i32::MAX)
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_FindHighestCeilingSurrounding(s: *mut Sector) -> i32 {
    unsafe { (*s).neighbors().fold(0, |best, t| best.max(t.ceiling)) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_FindMinSurroundingLight(s: *mut Sector, max: i32) -> i32 {
    unsafe {
        (*s).neighbors()
            .fold(max, |best, t| best.min(i32::from(t.light)))
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_FindNextHighestFloor(s: *mut Sector, current: i32) -> i32 {
    let mut best = None;
    let mut threshold = current;
    let mut count = 0;
    unsafe {
        for n in (*s).neighbors() {
            if n.floor <= threshold {
                continue;
            }
            // Vanilla overwrote its comparison threshold on the 22nd match.
            if count == 21 {
                threshold = n.floor
            }
            if count == 22 {
                I_Error(
                    c"Sector with more than 22 adjoining sectors. Vanilla will crash here".as_ptr(),
                )
            }
            best = Some(n.floor.min(best.unwrap_or(i32::MAX)));
            count += 1;
        }
    }
    best.unwrap_or(current)
}

fn monster_can_cross(kind: i32, code: i16) -> bool {
    !matches!(kind, 16 | 31..=35) && matches!(code, 4 | 10 | 39 | 88 | 97 | 125 | 126)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_CrossSpecialLine(i: i32, side: i32, m: *mut Actor) {
    unsafe {
        let w = lines.add(i as usize);
        let code = (*w).special;
        if (*m).player.is_null() && !monster_can_cross((*m).kind, code) {
            return;
        }
        match code {
            2 | 86 => {
                EV_DoDoor(w, DoorKind::Open);
            }
            3 | 75 => {
                EV_DoDoor(w, DoorKind::Close);
            }
            4 | 90 => {
                EV_DoDoor(w, DoorKind::Normal);
            }
            5 | 91 => {
                EV_DoFloor(w, FloorMotion::Raise);
            }
            6 | 77 => {
                EV_DoCeiling(w, CeilingMotion::Fast);
            }
            8 => {
                EV_BuildStairs(w, 0);
            }
            10 | 88 => {
                EV_DoPlat(w, Lift::Return, 0);
            }
            12 | 80 => EV_LightTurnOn(w, 0),
            13 | 81 => EV_LightTurnOn(w, 255),
            16 | 76 => {
                EV_DoDoor(w, DoorKind::Reopen);
            }
            17 => EV_StartLightStrobing(w),
            19 | 83 => {
                EV_DoFloor(w, FloorMotion::Lower);
            }
            22 | 95 => {
                EV_DoPlat(w, Lift::Nearest, 0);
            }
            25 | 73 => {
                EV_DoCeiling(w, CeilingMotion::Crush);
            }
            30 | 96 => {
                EV_DoFloor(w, FloorMotion::Texture);
            }
            35 | 79 => EV_LightTurnOn(w, 35),
            36 | 98 => {
                EV_DoFloor(w, FloorMotion::QuickDown);
            }
            37 | 84 => {
                EV_DoFloor(w, FloorMotion::Replace);
            }
            38 | 82 => {
                EV_DoFloor(w, FloorMotion::Lowest);
            }
            39 | 97 => {
                EV_Teleport(w, side, m);
            }
            40 => {
                EV_DoCeiling(w, CeilingMotion::Raise);
                EV_DoFloor(w, FloorMotion::Lowest);
            }
            44 | 72 => {
                EV_DoCeiling(w, CeilingMotion::Press);
            }
            52 => return G_ExitLevel(),
            53 | 87 => {
                EV_DoPlat(w, Lift::Cycle, 0);
            }
            54 | 89 => EV_StopPlat(w),
            56 | 94 => {
                EV_DoFloor(w, FloorMotion::Crush);
            }
            57 | 74 => {
                EV_CeilingCrushStop(w);
            }
            58 | 92 => {
                EV_DoFloor(w, FloorMotion::Step);
            }
            59 | 93 => {
                EV_DoFloor(w, FloorMotion::Copy);
            }
            100 => {
                EV_BuildStairs(w, 1);
            }
            104 => EV_TurnTagLightsOff(w),
            108 | 105 => {
                EV_DoDoor(w, DoorKind::FastRaise);
            }
            109 | 106 => {
                EV_DoDoor(w, DoorKind::FastOpen);
            }
            110 | 107 => {
                EV_DoDoor(w, DoorKind::FastClose);
            }
            119 | 128 => {
                EV_DoFloor(w, FloorMotion::Nearest);
            }
            121 | 120 => {
                EV_DoPlat(w, Lift::Express, 0);
            }
            124 => return G_SecretExitLevel(),
            125 | 126 if (*m).player.is_null() => {
                EV_Teleport(w, side, m);
            }
            130 | 129 => {
                EV_DoFloor(w, FloorMotion::QuickUp);
            }
            141 => {
                EV_DoCeiling(w, CeilingMotion::Silent);
            }
            _ => return,
        }
        if !matches!(code,72..=98|105..=107|120|126|128|129) {
            (*w).special = 0
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_ShootSpecialLine(m: *mut Actor, w: *mut Line) {
    unsafe {
        if (*m).player.is_null() && (*w).special != 46 {
            return;
        }
        match (*w).special {
            24 => {
                EV_DoFloor(w, FloorMotion::Raise);
                P_ChangeSwitchTexture(w, 0)
            }
            46 => {
                EV_DoDoor(w, DoorKind::Open);
                P_ChangeSwitchTexture(w, 1)
            }
            47 => {
                EV_DoPlat(w, Lift::Nearest, 0);
                P_ChangeSwitchTexture(w, 0)
            }
            _ => {}
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_PlayerInSpecialSector(p: *mut Player) {
    unsafe {
        let m = (*p).body;
        let s = *(*m).subsector.cast::<*mut Sector>();
        if (*m).z != (*s).floor {
            return;
        }
        let suit = (*p).powers[3] != 0;
        let due = leveltime & 31 == 0;
        let damage = |points| P_DamageMobj(m, null_mut(), null_mut(), points);
        match (*s).special {
            code @ (5 | 7) => {
                if !suit && due {
                    damage(if code == 5 { 10 } else { 5 })
                }
            }
            4 | 16 => {
                if (!suit || P_Random() < 5) && due {
                    damage(20)
                }
            }
            9 => {
                (*p).secrets += 1;
                if DoomDesktop() != 0 && showMessages != 0 && (*p).message.is_null() {
                    (*p).message = c"A secret is revealed!".as_ptr();
                }
                (*s).special = 0;
            }
            11 => {
                (*p).cheats &= !2;
                if due {
                    damage(20)
                }
                if (*p).health <= 10 {
                    G_ExitLevel()
                }
            }
            other => I_Error(
                c"P_PlayerInSpecialSector: unknown special %i".as_ptr(),
                i32::from(other),
            ),
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_UpdateSpecials() {
    unsafe {
        if TIMER == 1 {
            REMAINING = REMAINING.wrapping_sub(1);
            if REMAINING == 0 {
                G_ExitLevel()
            }
        }
        for a in &CYCLES[..COUNT] {
            let dest = if a.wall {
                texturetranslation
            } else {
                flattranslation
            };
            for j in a.base..a.base + a.count {
                *dest.add(j as usize) = a.base + (leveltime / 8 + j) % a.count;
            }
        }
        for &wall in &SCROLLING[..SCROLL_COUNT as usize] {
            let w = &*wall;
            if w.special == 48 {
                let s = &mut *sides.add(w.faces[0] as usize);
                s.dx = s.dx.wrapping_add(UNIT);
            }
        }
        for b in &mut buttonlist[..] {
            if b.time == 0 {
                continue;
            }
            b.time -= 1;
            if b.time != 0 {
                continue;
            }
            let s = &mut *sides.add((*b.wall).faces[0] as usize);
            match b.part {
                0 => s.top = b.texture as i16,
                1 => s.middle = b.texture as i16,
                2 => s.bottom = b.texture as i16,
                _ => {}
            }
            S_StartSound((&raw mut b.origin).cast(), 23);
            write_bytes(b, 0, 1);
        }
    }
}

unsafe fn donut_defaults() -> (i32, i16) {
    static mut FALLBACK: Option<(i32, i16)> = None;
    unsafe {
        if let Some(pair) = FALLBACK {
            return pair;
        }
        let (mut h, mut flat) = (0, 22);
        let p = M_CheckParmWithArgs(c"-donut".as_ptr(), 2);
        if p > 0 {
            M_StrToInt(*myargv.add(p as usize + 1), &mut h);
            M_StrToInt(*myargv.add(p as usize + 2), &mut flat);
            if flat >= numflats {
                DoomWarnInt(c"DonutOverrun: The second parameter for \"-donut\" switch should be greater than 0 and less than number of flats (%d). Using default value (22) instead. \n".as_ptr(),numflats);
                flat = 22;
            }
        }
        let pair = (h, flat as i16);
        FALLBACK = Some(pair);
        pair
    }
}

unsafe fn attach(s: *mut Sector, dest: i32, texture: Option<i16>) {
    unsafe {
        let f = Z_Malloc(size_of::<Floor>() as i32, 6, null_mut());
        P_AddThinker(f.cast());
        (*s).action = f.cast();
        (*f).link.action = T_MoveFloor as *const c_void;
        (*f).crush = 0;
        (*f).area = s;
        (*f).speed = UNIT / 2;
        (*f).dest = dest;
        if let Some(pic) = texture {
            (*f).direction = 1;
            (*f).kind = FloorMotion::Donut as i32;
            (*f).texture = pic;
            (*f).special = 0;
        } else {
            (*f).direction = -1;
            (*f).kind = FloorMotion::Lower as i32;
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn EV_DoDonut(w: *mut Line) -> i32 {
    let mut result = 0;
    let mut i = -1;
    unsafe {
        loop {
            i = P_FindSectorFromLineTag(w, i);
            if i < 0 {
                break;
            }
            let pillar = sectors.add(i as usize);
            if !(*pillar).action.is_null() {
                continue;
            }
            result = 1;
            let ring = getNextSector(*(*pillar).walls, pillar);
            if ring.is_null() {
                DoomWarnInt(c"EV_DoDonut: linedef had no second sidedef! Unexpected behavior may occur in Vanilla Doom. \n".as_ptr(),0);
                break;
            }
            for j in 0..(*ring).count as usize {
                let other = (**(*ring).walls.add(j)).back;
                if other == pillar {
                    continue;
                }
                let (height, flat) = if let Some(s) = other.as_ref() {
                    (s.floor, s.flat)
                } else {
                    DoomWarnInt(c"EV_DoDonut: WARNING: emulating buffer overrun due to NULL back sector. Unexpected behavior may occur in Vanilla Doom.\n".as_ptr(),0);
                    donut_defaults()
                };
                attach(ring, height, Some(flat));
                attach(pillar, height, None);
                break;
            }
        }
    }
    result
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_SpawnSpecials() {
    unsafe {
        TIMER = i32::from(timelimit > 0 && deathmatch != 0);
        if TIMER != 0 {
            REMAINING = timelimit.wrapping_mul(60 * 35)
        }
        for i in 0..numsectors {
            let s = sectors.add(i as usize);
            match (*s).special {
                1 => P_SpawnLightFlash(s),
                2 => P_SpawnStrobeFlash(s, 15, 0),
                3 => P_SpawnStrobeFlash(s, 35, 0),
                4 => {
                    P_SpawnStrobeFlash(s, 15, 0);
                    (*s).special = 4;
                }
                8 => P_SpawnGlowingLight(s),
                9 => totalsecret += 1,
                10 => P_SpawnDoorCloseIn30(s),
                12 => P_SpawnStrobeFlash(s, 35, 1),
                13 => P_SpawnStrobeFlash(s, 15, 1),
                14 => P_SpawnDoorRaiseIn5Mins(s, i),
                17 => P_SpawnFireFlicker(s),
                _ => {}
            }
        }
        SCROLL_COUNT = 0;
        for i in 0..numlines as usize {
            let w = lines.add(i);
            if (*w).special != 48 {
                continue;
            }
            if SCROLL_COUNT >= 64 {
                I_Error(c"Too many scrolling wall linedefs! (Vanilla limit is 64)".as_ptr())
            }
            SCROLLING[SCROLL_COUNT as usize] = w;
            SCROLL_COUNT += 1;
        }
        write_bytes(&raw mut activeceilings, 0, 1);
        write_bytes(&raw mut activeplats, 0, 1);
        write_bytes(&raw mut buttonlist, 0, 1);
    }
}
