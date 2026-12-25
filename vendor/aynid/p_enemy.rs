// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::game::{Actor, Info, Layer, Line, Player, Sector, Side, Thinker};
use crate::p_ceilng::DoorKind;
use crate::p_floor::Motion as FloorMotion;
use core::ffi::{c_char, c_void};
use core::ptr::null_mut;

const NONE: i32 = 8;
const VILE: i32 = 3;
const REVENANT: i32 = 5;
const BARON: i32 = 15;
const SKULL: i32 = 18;
const SPIDER: i32 = 19;
const CYBER: i32 = 21;
const QUARTER: u32 = 0x40000000;
const HALF: u32 = 0x80000000;
const UNIT: i32 = 65536;
const FLOAT: i32 = 0x4000;
const SHADOW: i32 = 0x40000;
const CORPSE: i32 = 0x100000;
const IN_FLOAT: i32 = 0x200000;
const SKULL_FLY: i32 = 0x1000000;
const STEPS: [(i32, i32); 8] = [
    (UNIT, 0),
    (47000, 47000),
    (0, UNIT),
    (-47000, 47000),
    (-UNIT, 0),
    (-47000, -47000),
    (0, -UNIT),
    (47000, -47000),
];

unsafe extern "C" {
    static mut thinkercap: Thinker;
    static gametic: i32;
    static gamemode: i32;
    static gameepisode: i32;
    static gamemap: i32;
    static fastparm: i32;
    static mut validcount: i32;
    static mut openrange: i32;
    static mut tmfloorz: i32;
    static mut floatok: i32;
    static mut numspechit: i32;
    static mut spechit: [*mut Line; 20];
    static bmaporgx: i32;
    static bmaporgy: i32;
    static mut sides: *mut Side;
    static mut mobjinfo: [Info; 137];
    static mut players: [Player; 4];
    static playeringame: [i32; 4];
    static gameskill: i32;
    static gameversion: i32;
    static netgame: i32;
    static finesine: [i32; 10240];
    fn P_SetThingPosition(m: *mut Actor);
    fn P_UnsetThingPosition(m: *mut Actor);
    fn P_TryMove(m: *mut Actor, x: i32, y: i32) -> i32;
    fn P_CheckPosition(m: *mut Actor, x: i32, y: i32) -> i32;
    fn P_AproxDistance(dx: i32, dy: i32) -> i32;
    fn R_PointToAngle2(x: i32, y: i32, x2: i32, y2: i32) -> u32;
    fn FixedMul(a: i32, b: i32) -> i32;
    fn P_Random() -> i32;
    fn S_StartSound(m: *mut Actor, id: i32);
    fn P_AimLineAttack(m: *mut Actor, angle: u32, range: i32) -> i32;
    fn I_Error(format: *const c_char, ...) -> !;
    fn P_LineOpening(w: *mut Line);
    fn P_CheckSight(m: *mut Actor, t: *mut Actor) -> i32;
    fn P_UseSpecialLine(m: *mut Actor, w: *mut Line, from: i32) -> i32;
    fn P_BlockThingsIterator(x: i32, y: i32, visit: unsafe extern "C" fn(*mut Actor) -> i32)
    -> i32;
    fn P_MobjThinker(m: *mut Actor);
    fn P_SetMobjState(m: *mut Actor, state: i32) -> i32;
    fn P_LineAttack(m: *mut Actor, angle: u32, reach: i32, slope: i32, damage: i32);
    fn P_SpawnMissile(m: *mut Actor, t: *mut Actor, kind: i32) -> *mut Actor;
    fn P_SpawnMobj(x: i32, y: i32, z: i32, kind: i32) -> *mut Actor;
    fn P_RemoveMobj(m: *mut Actor);
    fn P_SpawnPuff(x: i32, y: i32, z: i32);
    fn P_RadiusAttack(m: *mut Actor, source: *mut Actor, damage: i32);
    fn P_DamageMobj(m: *mut Actor, cause: *mut Actor, source: *mut Actor, damage: i32);
    fn P_SubstNullMobj(m: *mut Actor) -> *mut Actor;
    fn P_TeleportMove(m: *mut Actor, x: i32, y: i32) -> i32;
    fn A_ReFire(p: *mut Player, layer: *mut Layer);
    fn EV_DoDoor(w: *mut Line, kind: DoorKind) -> i32;
    fn EV_DoFloor(w: *mut Line, kind: FloorMotion) -> i32;
    fn G_ExitLevel();
}

static mut SOURCE: *mut Actor = null_mut();

#[unsafe(no_mangle)]
unsafe extern "C" fn P_RecursiveSound(s: *mut Sector, blocks: i32) {
    unsafe {
        if (*s).valid == validcount && (*s).heard <= blocks + 1 {
            return;
        }
        (*s).valid = validcount;
        (*s).heard = blocks + 1;
        (*s).target = SOURCE;
        for i in 0..(*s).count as usize {
            let w = *(*s).walls.add(i);
            if (*w).flags & 4 == 0 {
                continue;
            }
            P_LineOpening(w);
            if openrange <= 0 {
                continue;
            }
            let [a, b] = (*w).faces;
            let front = (*sides.add(a as usize)).area;
            let other = if front == s {
                (*sides.add(b as usize)).area
            } else {
                front
            };
            if (*w).flags & 64 == 0 {
                P_RecursiveSound(other, blocks)
            } else if blocks == 0 {
                P_RecursiveSound(other, 1)
            }
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_NoiseAlert(t: *mut Actor, emitter: *mut Actor) {
    unsafe {
        SOURCE = t;
        validcount = validcount.wrapping_add(1);
        P_RecursiveSound(*(*emitter).subsector.cast::<*mut Sector>(), 0);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_CheckMeleeRange(m: *mut Actor) -> i32 {
    unsafe {
        let t = (*m).target;
        if t.is_null()
            || P_AproxDistance((*t).x - (*m).x, (*t).y - (*m).y) >= 44 * UNIT + (*(*t).info).radius
        {
            return 0;
        }
        P_CheckSight(m, t)
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_CheckMissileRange(m: *mut Actor) -> i32 {
    unsafe {
        let t = (*m).target;
        if P_CheckSight(m, t) == 0 {
            return 0;
        }
        if (*m).flags & 64 != 0 {
            (*m).flags &= !64;
            return 1;
        }
        if (*m).reaction != 0 {
            return 0;
        }
        let mut d = P_AproxDistance((*m).x - (*t).x, (*m).y - (*t).y) - 64 * UNIT;
        if (*(*m).info).melee == 0 {
            d -= 128 * UNIT
        }
        d >>= 16;
        match (*m).kind {
            VILE if d > 896 => return 0,
            REVENANT if d < 196 => return 0,
            REVENANT | CYBER | SPIDER | SKULL => d >>= 1,
            _ => {}
        }
        i32::from(P_Random() >= d.min(if (*m).kind == CYBER { 160 } else { 200 }))
    }
}

fn destination(m: &Actor, speed: i32) -> (i32, i32) {
    let (dx, dy) = STEPS[m.direction as usize];
    (m.x + speed * dx, m.y + speed * dy)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_Move(m: *mut Actor) -> i32 {
    unsafe {
        match (*m).direction {
            NONE => return 0,
            0..=7 => {}
            _ => I_Error(c"Weird actor->movedir!".as_ptr()),
        }
        let (x, y) = destination(&*m, (*(*m).info).speed);
        if P_TryMove(m, x, y) != 0 {
            (*m).flags &= !IN_FLOAT;
            if (*m).flags & FLOAT == 0 {
                (*m).z = (*m).floor
            }
            return 1;
        }
        if (*m).flags & FLOAT != 0 && floatok != 0 {
            (*m).z += if (*m).z < tmfloorz {
                4 * UNIT
            } else {
                -4 * UNIT
            };
            (*m).flags |= IN_FLOAT;
            return 1;
        }
        if numspechit <= 0 {
            return 0;
        }
        (*m).direction = NONE;
        let mut opened = false;
        while numspechit > 0 {
            numspechit -= 1;
            opened |= P_UseSpecialLine(m, spechit[numspechit as usize], 0) != 0;
        }
        numspechit = -1;
        i32::from(opened)
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_TryWalk(m: *mut Actor) -> i32 {
    unsafe {
        if P_Move(m) == 0 {
            return 0;
        }
        (*m).moves = P_Random() & 15;
        1
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_NewChaseDir(m: *mut Actor) {
    unsafe {
        let t = (*m).target;
        if t.is_null() {
            I_Error(c"P_NewChaseDir: called with no target".as_ptr())
        }
        let old = (*m).direction;
        let back = if old == NONE { NONE } else { old ^ 4 };
        let dx = (*t).x - (*m).x;
        let dy = (*t).y - (*m).y;
        let mut x = if dx > 10 * UNIT {
            0
        } else if dx < -10 * UNIT {
            4
        } else {
            NONE
        };
        let mut y = if dy > 10 * UNIT {
            2
        } else if dy < -10 * UNIT {
            6
        } else {
            NONE
        };
        let attempt = |dir, avoid| {
            if dir == NONE || dir == avoid {
                return false;
            }
            (*m).direction = dir;
            P_TryWalk(m) != 0
        };
        if x != NONE && y != NONE {
            let diagonal = if (x, y) == (0, 6) { 7 } else { (x + y) / 2 };
            if attempt(diagonal, back) {
                return;
            }
        }
        if P_Random() > 200 || dy.unsigned_abs() > dx.unsigned_abs() {
            core::mem::swap(&mut x, &mut y)
        }
        if attempt(x, back) || attempt(y, back) || attempt(old, NONE) {
            return;
        }
        let mask = if P_Random() & 1 != 0 { 0 } else { 7 };
        if !(0..8).any(|i| attempt(i ^ mask, back)) && !attempt(back, NONE) {
            (*m).direction = NONE
        }
    }
}

unsafe fn visible(m: *mut Actor, t: *mut Actor, around: bool) -> bool {
    unsafe {
        if P_CheckSight(m, t) == 0 {
            return false;
        }
        if around {
            return true;
        }
        let angle = R_PointToAngle2((*m).x, (*m).y, (*t).x, (*t).y).wrapping_sub((*m).angle);
        angle <= QUARTER
            || angle >= 3 * QUARTER
            || P_AproxDistance((*t).x - (*m).x, (*t).y - (*m).y) <= 64 * UNIT
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_LookForPlayers(m: *mut Actor, around: i32) -> i32 {
    unsafe {
        let stop = ((*m).last_look - 1) & 3;
        let mut seen = 0;
        for _ in 0..12 {
            let i = (*m).last_look as usize;
            if playeringame[i] != 0 {
                if seen == 2 || (*m).last_look == stop {
                    return 0;
                }
                seen += 1;
                let t = players[i].body;
                if players[i].health > 0 && visible(m, t, around != 0) {
                    (*m).target = t;
                    return 1;
                }
            }
            (*m).last_look = ((*m).last_look + 1) & 3;
        }
        0
    }
}

unsafe fn voice(m: *mut Actor, id: i32, base: i32) {
    unsafe {
        if id == 0 {
            return;
        }
        let cue = match id - base {
            0..=2 => base + P_Random() % 3,
            3..=4 => base + 3 + P_Random() % 2,
            _ => id,
        };
        S_StartSound(
            if matches!((*m).kind, SPIDER | CYBER) {
                null_mut()
            } else {
                m
            },
            cue,
        );
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn A_Look(m: *mut Actor) {
    unsafe {
        (*m).threshold = 0;
        let s = *(*m).subsector.cast::<*mut Sector>();
        let t = (*s).target;
        let heard = if !t.is_null() && (*t).flags & 4 != 0 {
            (*m).target = t;
            (*m).flags & 32 == 0 || P_CheckSight(m, t) != 0
        } else {
            false
        };
        if !heard && P_LookForPlayers(m, 0) == 0 {
            return;
        }
        voice(m, (*(*m).info).greeting, 36);
        P_SetMobjState(m, (*(*m).info).see);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn A_Chase(m: *mut Actor) {
    unsafe {
        let t = (*m).target;
        let info = (*m).info;
        if (*m).reaction != 0 {
            (*m).reaction -= 1
        }
        if (*m).threshold != 0 {
            (*m).threshold = if t.is_null() || (*t).health <= 0 {
                0
            } else {
                (*m).threshold - 1
            };
        }
        if (*m).direction < 8 {
            let a = (*m).angle & 0xe0000000;
            let turn = a.wrapping_sub(((*m).direction as u32) << 29) as i32;
            (*m).angle = a.wrapping_sub((turn.signum() as u32) << 29);
        }
        if t.is_null() || (*t).flags & 4 == 0 {
            if P_LookForPlayers(m, 1) == 0 {
                P_SetMobjState(m, (*info).spawn);
            }
            return;
        }
        if (*m).flags & 128 != 0 {
            (*m).flags &= !128;
            if gameskill != 4 && fastparm == 0 {
                P_NewChaseDir(m)
            }
            return;
        }
        if (*info).melee != 0 && P_CheckMeleeRange(m) != 0 {
            if (*info).attack != 0 {
                S_StartSound(m, (*info).attack)
            }
            P_SetMobjState(m, (*info).melee);
            return;
        }
        if (*info).missile != 0
            && (gameskill >= 4 || fastparm != 0 || (*m).moves == 0)
            && P_CheckMissileRange(m) != 0
        {
            P_SetMobjState(m, (*info).missile);
            (*m).flags |= 128;
            return;
        }
        if netgame != 0
            && (*m).threshold == 0
            && P_CheckSight(m, t) == 0
            && P_LookForPlayers(m, 1) != 0
        {
            return;
        }
        (*m).moves -= 1;
        if (*m).moves < 0 || P_Move(m) == 0 {
            P_NewChaseDir(m)
        }
        if (*info).active_sound != 0 && P_Random() < 3 {
            S_StartSound(m, (*info).active_sound)
        }
    }
}

unsafe fn jitter() -> i32 {
    unsafe { P_Random() - P_Random() }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn A_FaceTarget(m: *mut Actor) {
    unsafe {
        let t = (*m).target;
        if t.is_null() {
            return;
        }
        (*m).flags &= !32;
        (*m).angle = R_PointToAngle2((*m).x, (*m).y, (*t).x, (*t).y);
        if (*t).flags & SHADOW != 0 {
            (*m).angle = (*m).angle.wrapping_add((jitter() as u32) << 21)
        }
    }
}

unsafe fn gun(m: *mut Actor, shots: usize, pistol: bool) {
    unsafe {
        if (*m).target.is_null() {
            return;
        }
        if !pistol {
            S_StartSound(m, 2)
        }
        A_FaceTarget(m);
        let base = (*m).angle;
        let slope = P_AimLineAttack(m, base, 2048 * UNIT);
        if pistol {
            S_StartSound(m, 1)
        }
        for _ in 0..shots {
            let angle = base.wrapping_add((jitter() as u32) << 20);
            P_LineAttack(m, angle, 2048 * UNIT, slope, (P_Random() % 5 + 1) * 3)
        }
    }
}
unsafe fn repeat(m: *mut Actor, limit: i32) {
    unsafe {
        A_FaceTarget(m);
        if P_Random() < limit {
            return;
        }
        let t = (*m).target;
        if t.is_null() || (*t).health <= 0 || P_CheckSight(m, t) == 0 {
            P_SetMobjState(m, (*(*m).info).see);
        }
    }
}
unsafe fn strike(m: *mut Actor, projectile: i32, die: i32, scale: i32, cue: i32) {
    unsafe {
        let t = (*m).target;
        if t.is_null() {
            return;
        }
        if projectile != 16 {
            A_FaceTarget(m)
        }
        if die != 0 && P_CheckMeleeRange(m) != 0 {
            if cue != 0 {
                S_StartSound(m, cue)
            }
            P_DamageMobj(t, m, m, (P_Random() % die + 1) * scale);
        } else if projectile != 0 {
            P_SpawnMissile(m, t, projectile);
        }
    }
}

// Each entry is an action with the same signature in the state table.
macro_rules! action {
    ($name:ident, $m:ident, $body:expr) => {
        #[unsafe(no_mangle)]
        unsafe extern "C" fn $name($m: *mut Actor) {
            unsafe { $body }
        }
    };
}
action!(A_PosAttack, m, gun(m, 1, true));
action!(A_SPosAttack, m, gun(m, 3, false));
action!(A_CPosAttack, m, gun(m, 1, false));
action!(A_CPosRefire, m, repeat(m, 40));
action!(A_SpidRefire, m, repeat(m, 10));
action!(A_BspiAttack, m, strike(m, 36, 0, 0, 0));
action!(A_TroopAttack, m, strike(m, 31, 8, 3, 55));
action!(A_SargAttack, m, strike(m, 0, 10, 4, 0));
action!(A_HeadAttack, m, strike(m, 32, 6, 10, 0));
action!(A_CyberAttack, m, strike(m, 33, 0, 0, 0));
action!(A_BruisAttack, m, strike(m, 16, 8, 10, 55));
action!(A_SkelFist, m, strike(m, 0, 10, 6, 53));
action!(A_SkelWhoosh, m, {
    if !(*m).target.is_null() {
        A_FaceTarget(m);
        S_StartSound(m, 56)
    }
});
action!(A_SkelMissile, m, {
    if (*m).target.is_null() {
        return;
    }
    A_FaceTarget(m);
    (*m).z += 16 * UNIT;
    let shot = P_SpawnMissile(m, (*m).target, 6);
    (*m).z -= 16 * UNIT;
    (*shot).x += (*shot).mx;
    (*shot).y += (*shot).my;
    (*shot).tracer = (*m).target;
});

unsafe fn velocity(angle: u32, speed: i32) -> (i32, i32) {
    unsafe {
        let i = (angle >> 19) as usize;
        (
            FixedMul(speed, finesine[i + 2048]),
            FixedMul(speed, finesine[i]),
        )
    }
}
unsafe fn flight(m: *mut Actor, t: *mut Actor, speed: i32) -> i32 {
    unsafe { (P_AproxDistance((*t).x - (*m).x, (*t).y - (*m).y) / speed).max(1) }
}
action!(A_Tracer, m, {
    if gametic & 3 != 0 {
        return;
    }
    P_SpawnPuff((*m).x, (*m).y, (*m).z);
    let smoke = P_SpawnMobj((*m).x - (*m).mx, (*m).y - (*m).my, (*m).z, 7);
    (*smoke).mz = UNIT;
    (*smoke).tics = ((*smoke).tics - (P_Random() & 3)).max(1);
    let t = (*m).tracer;
    if t.is_null() || (*t).health <= 0 {
        return;
    }
    let exact = R_PointToAngle2((*m).x, (*m).y, (*t).x, (*t).y);
    let delta = exact.wrapping_sub((*m).angle);
    (*m).angle = if delta > HALF {
        (*m).angle
            .wrapping_sub((*m).angle.wrapping_sub(exact).min(0xc000000))
    } else {
        (*m).angle.wrapping_add(delta.min(0xc000000))
    };
    let speed = (*(*m).info).speed;
    ((*m).mx, (*m).my) = velocity((*m).angle, speed);
    let slope = ((*t).z + 40 * UNIT - (*m).z) / flight(m, t, speed);
    (*m).mz += if slope < (*m).mz { -UNIT / 8 } else { UNIT / 8 };
});

static mut BODY: *mut Actor = null_mut();
static mut NEXT: (i32, i32) = (0, 0);

#[unsafe(no_mangle)]
unsafe extern "C" fn PIT_VileCheck(m: *mut Actor) -> i32 {
    unsafe {
        let info = (*m).info;
        if (*m).flags & CORPSE == 0 || (*m).tics != -1 || (*info).raise == 0 {
            return 1;
        }
        let reach = (*info).radius + mobjinfo[VILE as usize].radius;
        if ((*m).x - NEXT.0).abs() > reach || ((*m).y - NEXT.1).abs() > reach {
            return 1;
        }
        BODY = m;
        (*m).mx = 0;
        (*m).my = 0;
        (*m).height <<= 2;
        let fits = P_CheckPosition(m, (*m).x, (*m).y);
        (*m).height >>= 2;
        i32::from(fits == 0)
    }
}

unsafe fn revive(m: *mut Actor, body: *mut Actor) {
    unsafe {
        let old = (*m).target;
        (*m).target = body;
        A_FaceTarget(m);
        (*m).target = old;
        P_SetMobjState(m, 266);
        S_StartSound(body, 31);
        let info = (*body).info;
        P_SetMobjState(body, (*info).raise);
        (*body).height <<= 2;
        (*body).flags = (*info).flags;
        (*body).health = (*info).health;
        (*body).target = null_mut();
    }
}
action!(A_VileChase, m, {
    if (*m).direction != NONE {
        NEXT = destination(&*m, (*(*m).info).speed);
        let blocks = |n: i32| ((n - 64 * UNIT) >> 23)..=((n + 64 * UNIT) >> 23);
        for x in blocks(NEXT.0 - bmaporgx) {
            for y in blocks(NEXT.1 - bmaporgy) {
                if P_BlockThingsIterator(x, y, PIT_VileCheck) == 0 {
                    return revive(m, BODY);
                }
            }
        }
    }
    A_Chase(m)
});
action!(A_VileStart, m, S_StartSound(m, 54));
action!(A_StartFire, m, {
    S_StartSound(m, 92);
    A_Fire(m)
});
action!(A_FireCrackle, m, {
    S_StartSound(m, 91);
    A_Fire(m)
});
action!(A_Fire, m, {
    let t = (*m).tracer;
    if t.is_null() || P_CheckSight(P_SubstNullMobj((*m).target), t) == 0 {
        return;
    }
    let (dx, dy) = velocity((*t).angle, 24 * UNIT);
    P_UnsetThingPosition(m);
    (*m).x = (*t).x + dx;
    (*m).y = (*t).y + dy;
    (*m).z = (*t).z;
    P_SetThingPosition(m);
});
action!(A_VileTarget, m, {
    let t = (*m).target;
    if t.is_null() {
        return;
    }
    A_FaceTarget(m);
    // Vanilla spawns at (x,x) before moving the flame.
    let f = P_SpawnMobj((*t).x, (*t).x, (*t).z, 4);
    (*m).tracer = f;
    (*f).target = m;
    (*f).tracer = t;
    A_Fire(f)
});
action!(A_VileAttack, m, {
    let t = (*m).target;
    if t.is_null() {
        return;
    }
    A_FaceTarget(m);
    if P_CheckSight(m, t) == 0 {
        return;
    }
    S_StartSound(m, 82);
    P_DamageMobj(t, m, m, 20);
    (*t).mz = 1000 * UNIT / (*(*t).info).mass;
    let f = (*m).tracer;
    if f.is_null() {
        return;
    }
    let (dx, dy) = velocity((*m).angle, 24 * UNIT);
    (*f).x = (*t).x - dx;
    (*f).y = (*t).y - dy;
    P_RadiusAttack(f, m, 70)
});

unsafe fn volley(m: *mut Actor, turn: i32, offsets: [i32; 2]) {
    unsafe {
        A_FaceTarget(m);
        (*m).angle = (*m).angle.wrapping_add((turn as u32) << 26);
        let t = P_SubstNullMobj((*m).target);
        for offset in offsets {
            let shot = P_SpawnMissile(m, t, 9);
            if offset != 0 {
                (*shot).angle = (*shot).angle.wrapping_add((offset as u32) << 26);
                ((*shot).mx, (*shot).my) = velocity((*shot).angle, (*(*shot).info).speed);
            }
        }
    }
}
action!(A_FatRaise, m, {
    A_FaceTarget(m);
    S_StartSound(m, 99)
});
action!(A_FatAttack1, m, volley(m, 2, [0, 2]));
action!(A_FatAttack2, m, volley(m, -2, [0, -4]));
action!(A_FatAttack3, m, volley(m, 0, [-1, 1]));
action!(A_SkullAttack, m, {
    let t = (*m).target;
    if t.is_null() {
        return;
    }
    (*m).flags |= SKULL_FLY;
    S_StartSound(m, (*(*m).info).attack);
    A_FaceTarget(m);
    ((*m).mx, (*m).my) = velocity((*m).angle, 20 * UNIT);
    (*m).mz = ((*t).z + ((*t).height >> 1) - (*m).z) / flight(m, t, 20 * UNIT);
});

// Only use during a read-only traversal of the active thinker list.
unsafe fn actors() -> impl Iterator<Item = *mut Actor> {
    unsafe {
        let mut next = thinkercap.next;
        core::iter::from_fn(move || {
            while next != &raw mut thinkercap {
                let n = next;
                next = (*n).next;
                if (*n).action == P_MobjThinker as *const c_void {
                    return Some(n.cast::<Actor>());
                }
            }
            None
        })
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn A_PainShootSkull(m: *mut Actor, angle: u32) {
    unsafe {
        if actors().filter(|&a| (*a).kind == SKULL).count() > 20 {
            return;
        }
        let d = 4 * UNIT + 3 * ((*(*m).info).radius + mobjinfo[SKULL as usize].radius) / 2;
        let (dx, dy) = velocity(angle, d);
        let s = P_SpawnMobj((*m).x + dx, (*m).y + dy, (*m).z + 8 * UNIT, SKULL);
        if P_TryMove(s, (*s).x, (*s).y) == 0 {
            P_DamageMobj(s, m, m, 10000);
            return;
        }
        (*s).target = (*m).target;
        A_SkullAttack(s);
    }
}
action!(A_PainAttack, m, {
    if (*m).target.is_null() {
        return;
    }
    A_FaceTarget(m);
    A_PainShootSkull(m, (*m).angle)
});
action!(A_PainDie, m, {
    A_Fall(m);
    for turn in [QUARTER, HALF, 3 * QUARTER] {
        A_PainShootSkull(m, (*m).angle.wrapping_add(turn))
    }
});
action!(A_Scream, m, voice(m, (*(*m).info).cry, 59));
action!(A_XScream, m, S_StartSound(m, 31));
action!(A_Pain, m, {
    let id = (*(*m).info).hurt;
    if id != 0 {
        S_StartSound(m, id)
    }
});
action!(A_Fall, m, (*m).flags &= !2);
action!(A_Explode, m, P_RadiusAttack(m, (*m).target, 128));

unsafe fn last(m: *mut Actor) -> bool {
    unsafe {
        !actors().any(|other| other != m && (*other).kind == (*m).kind && (*other).health > 0)
    }
}
action!(A_KeenDie, m, {
    A_Fall(m);
    if last(m) {
        let mut w: Line = core::mem::zeroed();
        w.tag = 666;
        EV_DoDoor(&mut w, DoorKind::Open);
    }
});

fn end_boss(mode: i32, version: i32, episode: i32, map: i32, kind: i32) -> bool {
    if mode == 2 {
        return map == 7 && matches!(kind, 8 | 20);
    }
    if version < 6 {
        return map == 8 && (kind != BARON || episode == 1);
    }
    match episode {
        1 => map == 8 && kind == BARON,
        2 => map == 8 && kind == CYBER,
        3 => map == 8 && kind == SPIDER,
        4 => matches!((map, kind), (6, CYBER) | (8, SPIDER)),
        _ => map == 8,
    }
}
action!(A_BossDeath, m, {
    if !end_boss(gamemode, gameversion, gameepisode, gamemap, (*m).kind) {
        return;
    }
    if !(0..4).any(|i| playeringame[i] != 0 && players[i].health > 0) || !last(m) {
        return;
    }
    let mut w: Line = core::mem::zeroed();
    w.tag = 666;
    match (gamemode, gameepisode, gamemap) {
        (2, _, _) if (*m).kind == 20 => {
            w.tag = 667;
            EV_DoFloor(&mut w, FloorMotion::Texture);
        }
        (2, _, _) | (_, 1, _) | (_, 4, 8) => {
            EV_DoFloor(&mut w, FloorMotion::Lowest);
        }
        (_, 4, 6) => {
            EV_DoDoor(&mut w, DoorKind::FastOpen);
        }
        _ => G_ExitLevel(),
    }
});
action!(A_Hoof, m, {
    S_StartSound(m, 84);
    A_Chase(m)
});
action!(A_Metal, m, {
    S_StartSound(m, 85);
    A_Chase(m)
});
action!(A_BabyMetal, m, {
    S_StartSound(m, 79);
    A_Chase(m)
});

#[unsafe(no_mangle)]
unsafe extern "C" fn A_OpenShotgun2(p: *mut Player, _: *mut Layer) {
    unsafe { S_StartSound((*p).body, 5) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn A_LoadShotgun2(p: *mut Player, _: *mut Layer) {
    unsafe { S_StartSound((*p).body, 7) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn A_CloseShotgun2(p: *mut Player, layer: *mut Layer) {
    unsafe {
        S_StartSound((*p).body, 6);
        A_ReFire(p, layer)
    }
}

static mut SPOTS: [*mut Actor; 32] = [null_mut(); 32];
static mut COUNT: usize = 0;
static mut CURRENT: usize = 0;
static mut EASY: bool = false;
action!(A_BrainAwake, _m, {
    COUNT = 0;
    CURRENT = 0;
    for t in actors().filter(|&a| (*a).kind == 27).take(32) {
        SPOTS[COUNT] = t;
        COUNT += 1;
    }
    S_StartSound(null_mut(), 96);
});
action!(A_BrainPain, _m, S_StartSound(null_mut(), 97));
action!(A_BrainDie, _m, G_ExitLevel());

unsafe fn burst(x: i32, y: i32) {
    unsafe {
        let part = P_SpawnMobj(x, y, 128 + P_Random() * 2 * UNIT, 33);
        (*part).mz = P_Random() * 512;
        P_SetMobjState(part, 799);
        (*part).tics = ((*part).tics - (P_Random() & 7)).max(1);
    }
}
action!(A_BrainScream, m, {
    for x in (-196..320).step_by(8) {
        burst((*m).x + x * UNIT, (*m).y - 320 * UNIT)
    }
    S_StartSound(null_mut(), 98)
});
action!(A_BrainExplode, m, burst((*m).x + jitter() * 2048, (*m).y));
action!(A_BrainSpit, m, {
    EASY = !EASY;
    if (gameskill <= 1 && !EASY) || COUNT == 0 {
        return;
    }
    let t = SPOTS[CURRENT];
    CURRENT = (CURRENT + 1) % COUNT;
    let cube = P_SpawnMissile(m, t, 28);
    (*cube).target = t;
    if (*cube).my != 0 {
        (*cube).reaction = ((*t).y - (*m).y) / (*cube).my / (*(*cube).state).tics
    }
    S_StartSound(null_mut(), 94)
});

fn reinforcement(r: i32) -> i32 {
    match r {
        ..50 => 11,
        50..90 => 12,
        90..120 => 13,
        120..130 => 22,
        130..160 => 14,
        160..162 => VILE,
        162..172 => REVENANT,
        172..192 => 20,
        192..222 => 8,
        222..246 => 17,
        _ => BARON,
    }
}
action!(A_SpawnSound, m, {
    S_StartSound(m, 95);
    A_SpawnFly(m)
});
action!(A_SpawnFly, m, {
    (*m).reaction -= 1;
    if (*m).reaction != 0 {
        return;
    }
    let t = P_SubstNullMobj((*m).target);
    let fog = P_SpawnMobj((*t).x, (*t).y, (*t).z, 29);
    S_StartSound(fog, 35);
    let a = P_SpawnMobj((*t).x, (*t).y, (*t).z, reinforcement(P_Random()));
    if P_LookForPlayers(a, 1) != 0 {
        P_SetMobjState(a, (*(*a).info).see);
    }
    P_TeleportMove(a, (*a).x, (*a).y);
    P_RemoveMobj(m)
});
action!(
    A_PlayerScream,
    m,
    S_StartSound(
        m,
        if gamemode == 2 && (*m).health < -50 {
            58
        } else {
            57
        }
    )
);
