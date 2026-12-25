// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;

const UNIT: i32 = 65536;
const STEP: i32 = 24 * UNIT;
const MARGIN: i32 = 32 * UNIT;
const BLOCK_SHIFT: u32 = 23;
const FINE_SHIFT: u32 = 19;
const HALF_TURN: u32 = 1 << 31;

const SPECIAL: i32 = 1;
const SOLID: i32 = 2;
const SHOOTABLE: i32 = 4;
const DROPOFF: i32 = 0x400;
const PICKUP: i32 = 0x800;
const NOCLIP: i32 = 0x1000;
const FLOAT: i32 = 0x4000;
const TELEPORT: i32 = 0x8000;
const MISSILE: i32 = 0x10000;
const DROPPED: i32 = 0x20000;
const NOBLOOD: i32 = 0x80000;
const SKULLFLY: i32 = 0x1000000;
const TWO_SIDED: i16 = 4;

const PLAYER: i32 = 0;
const BRUISER: i32 = 15;
const KNIGHT: i32 = 17;
const SPIDER: i32 = 19;
const CYBORG: i32 = 21;
const BLOOD: i32 = 38;
const GIBS: i32 = 895;
const NOWAY: i32 = 81;

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Bounds {
    top: i32,
    bottom: i32,
    left: i32,
    right: i32,
}

// C owns the objects. Only Line needs its complete layout here, because
// taking the difference of two line pointers requires the correct stride.
#[repr(C)]
pub struct Sector {
    floor: i32,
    ceiling: i32,
    floor_pic: i16,
    ceiling_pic: i16,
    light: i16,
    special: i16,
    tag: i16,
    sound_traversed: i32,
    sound_target: *mut Thing,
    blocks: Bounds,
    origin: [usize; 5],
    valid: i32,
    things: *mut Thing,
    action: *mut c_void,
    count: i32,
    lines: *mut *mut Line,
}

#[repr(C)]
pub struct Line {
    vertices: [*mut c_void; 2],
    dx: i32,
    dy: i32,
    flags: i16,
    special: i16,
    tag: i16,
    sides: [i16; 2],
    bounds: Bounds,
    slope: i32,
    front: *mut Sector,
    back: *mut Sector,
    valid: i32,
    special_data: *mut c_void,
}

impl Line {
    unsafe fn index(&self) -> i32 {
        unsafe { (self as *const Self).offset_from(lines) as i32 }
    }

    unsafe fn floor_changes(&self) -> bool {
        unsafe { self.back.is_null() || (*self.front).floor != (*self.back).floor }
    }

    unsafe fn ceiling_changes(&self) -> bool {
        unsafe { self.back.is_null() || (*self.front).ceiling != (*self.back).ceiling }
    }
}

#[repr(C)]
struct Info {
    number: i32,
    spawn: i32,
    states_and_sounds: [i32; 17],
    damage: i32,
}

#[repr(C)]
pub struct Thing {
    thinker: [usize; 3],
    x: i32,
    y: i32,
    z: i32,
    sector_links: [*mut Thing; 2],
    angle: u32,
    sprite: i32,
    frame: i32,
    block_links: [*mut Thing; 2],
    subsector: *mut *mut Sector,
    floor_z: i32,
    ceiling_z: i32,
    radius: i32,
    height: i32,
    mx: i32,
    my: i32,
    mz: i32,
    valid: i32,
    kind: i32,
    info: *const Info,
    tics: i32,
    state: *mut c_void,
    flags: i32,
    health: i32,
    direction: i32,
    move_count: i32,
    target: *mut Thing,
    reaction: i32,
    threshold: i32,
    player: *mut View,
}

impl Thing {
    fn has(&self, mask: i32) -> bool {
        self.flags & mask != 0
    }
}

#[repr(C)]
union Object {
    line: *mut Line,
    thing: *mut Thing,
}

#[repr(C)]
struct Hit {
    fraction: i32,
    is_line: c_int,
    object: Object,
}

#[repr(C)]
struct Ray {
    x: i32,
    y: i32,
    dx: i32,
    dy: i32,
}

type ThingVisitor = unsafe extern "C" fn(*mut Thing) -> c_int;
type LineVisitor = unsafe extern "C" fn(*mut Line) -> c_int;
type Traverser = unsafe extern "C" fn(*mut Hit) -> c_int;

unsafe extern "C" {
    fn P_BlockThingsIterator(x: i32, y: i32, visit: ThingVisitor) -> c_int;
    fn P_BlockLinesIterator(x: i32, y: i32, visit: LineVisitor) -> c_int;
    fn P_PathTraverse(x: i32, y: i32, x2: i32, y2: i32, flags: i32, visit: Traverser) -> c_int;
    fn R_PointInSubsector(x: i32, y: i32) -> *const *mut Sector;
    fn P_PointOnLineSide(x: i32, y: i32, line: *mut Line) -> i32;
    fn P_BoxOnLineSide(bounds: *mut Bounds, line: *mut Line) -> i32;
    fn P_LineOpening(line: *mut Line);
    fn P_UnsetThingPosition(m: *mut Thing);
    fn P_SetThingPosition(m: *mut Thing);
    fn P_SetMobjState(m: *mut Thing, state: i32) -> c_int;
    fn P_DamageMobj(m: *mut Thing, inflictor: *mut Thing, source: *mut Thing, amount: i32);
    fn P_TouchSpecialThing(item: *mut Thing, m: *mut Thing);
    fn P_CrossSpecialLine(index: i32, side: i32, m: *mut Thing);
    fn P_ShootSpecialLine(m: *mut Thing, w: *mut Line);
    fn P_UseSpecialLine(m: *mut Thing, w: *mut Line, side: i32) -> c_int;
    fn P_SpawnPuff(x: i32, y: i32, z: i32);
    fn P_SpawnBlood(x: i32, y: i32, z: i32, amount: i32);
    fn P_SpawnMobj(x: i32, y: i32, z: i32, kind: i32) -> *mut Thing;
    fn P_RemoveMobj(m: *mut Thing);
    fn P_SubstNullMobj(m: *mut Thing) -> *mut Thing;
    fn P_CheckSight(a: *mut Thing, b: *mut Thing) -> c_int;
    fn S_StartSound(m: *mut Thing, sound: i32);
    fn P_Random() -> i32;
    fn R_PointToAngle2(x: i32, y: i32, x2: i32, y2: i32) -> u32;
    fn P_AproxDistance(x: i32, y: i32) -> i32;
    fn FixedMul(a: i32, b: i32) -> i32;
    fn FixedDiv(a: i32, b: i32) -> i32;
    fn M_CheckParmWithArgs(name: *const c_char, n: i32) -> i32;
    fn M_StrToInt(s: *const c_char, out: *mut i32) -> c_int;
    static mut myargv: *mut *mut c_char;
    static mut gamemap: i32;
    static mut leveltime: i32;
    static mut bmaporgx: i32;
    static mut bmaporgy: i32;
    static mut validcount: i32;
    static mut lines: *mut Line;
    static mut opentop: i32;
    static mut openbottom: i32;
    static mut openrange: i32;
    static mut lowfloor: i32;
    static mut finecosine: *const i32;
    static finesine: [i32; 10240];
    static mut trace: Ray;
    static mut topslope: i32;
    static mut bottomslope: i32;
    static mut skyflatnum: i32;
}

// The engine invokes callbacks synchronously on the game thread. Keep raw
// pointers across calls because the C side can move or remove game objects.
#[unsafe(export_name = "tmfloorz")]
pub static mut FLOOR: i32 = 0;
#[unsafe(export_name = "tmceilingz")]
pub static mut CEILING: i32 = 0;
#[unsafe(export_name = "floatok")]
pub static mut FLOAT_OK: c_int = 0;
#[unsafe(export_name = "ceilingline")]
pub static mut CEILING_LINE: *mut Line = null_mut();
#[unsafe(export_name = "spechit")]
pub static mut SPECIAL_LINES: [*mut Line; 20] = [null_mut(); 20];
#[unsafe(export_name = "numspechit")]
pub static mut COUNT: i32 = 0;

struct Move {
    actor: *mut Thing,
    flags: i32,
    x: i32,
    y: i32,
    drop: i32,
    bounds: Bounds,
}

static mut MOVE: Move = Move {
    actor: null_mut(),
    flags: 0,
    x: 0,
    y: 0,
    drop: 0,
    bounds: Bounds {
        top: 0,
        bottom: 0,
        left: 0,
        right: 0,
    },
};
static mut CRUSH: i32 = 0;
static mut NO_FIT: i32 = 0;

unsafe fn block_x(x: i32) -> i32 {
    unsafe { x.wrapping_sub(bmaporgx) >> BLOCK_SHIFT }
}
unsafe fn block_y(y: i32) -> i32 {
    unsafe { y.wrapping_sub(bmaporgy) >> BLOCK_SHIFT }
}

unsafe fn begin_move(m: *mut Thing, x: i32, y: i32) {
    unsafe {
        let area = *R_PointInSubsector(x, y);
        let r = (*m).radius;
        MOVE = Move {
            actor: m,
            flags: (*m).flags,
            x,
            y,
            drop: (*area).floor,
            bounds: Bounds {
                top: y.wrapping_add(r),
                bottom: y.wrapping_sub(r),
                left: x.wrapping_sub(r),
                right: x.wrapping_add(r),
            },
        };
        FLOOR = (*area).floor;
        CEILING = (*area).ceiling;
        CEILING_LINE = null_mut();
        validcount = validcount.wrapping_add(1);
        COUNT = 0;
    }
}

unsafe fn place(m: *mut Thing, x: i32, y: i32) {
    unsafe {
        P_UnsetThingPosition(m);
        (*m).floor_z = FLOOR;
        (*m).ceiling_z = CEILING;
        (*m).x = x;
        (*m).y = y;
        P_SetThingPosition(m);
    }
}

unsafe fn scan(visit: ThingVisitor) -> bool {
    unsafe {
        let b = MOVE.bounds;
        let xs = block_x(b.left - MARGIN)..=block_x(b.right + MARGIN);
        let ys = block_y(b.bottom - MARGIN)..=block_y(b.top + MARGIN);
        for x in xs {
            for y in ys.clone() {
                if P_BlockThingsIterator(x, y, visit) == 0 {
                    return false;
                }
            }
        }
        true
    }
}

unsafe fn overlaps(other: *mut Thing) -> bool {
    unsafe {
        let reach = (*MOVE.actor).radius + (*other).radius;
        other != MOVE.actor
            && ((*other).x - MOVE.x).wrapping_abs() < reach
            && ((*other).y - MOVE.y).wrapping_abs() < reach
    }
}

unsafe extern "C" fn stomp(other: *mut Thing) -> i32 {
    unsafe {
        if !(*other).has(SHOOTABLE) || !overlaps(other) {
            return 1;
        }
        let m = MOVE.actor;
        if (*m).player.is_null() && gamemap != 30 {
            return 0;
        }
        P_DamageMobj(other, m, m, 10000);
        1
    }
}

#[unsafe(export_name = "P_TeleportMove")]
pub unsafe extern "C" fn teleport(m: *mut Thing, x: i32, y: i32) -> i32 {
    unsafe {
        begin_move(m, x, y);
        if !scan(stomp) {
            return 0;
        }
        place(m, x, y);
        1
    }
}

// Recreate the six DOS words overwritten past the original 8-line array.
unsafe fn overrun(w: *mut Line) {
    static mut MAGIC: i32 = 0;
    unsafe {
        if MAGIC == 0 {
            let p = M_CheckParmWithArgs(c"-spechit".as_ptr(), 1);
            if p > 0 {
                M_StrToInt(*myargv.add(p as usize + 1), &raw mut MAGIC);
            } else {
                MAGIC = 0x01c09c98;
            }
        }
        let addr = MAGIC.wrapping_add((*w).index().wrapping_mul(62));
        match COUNT {
            9 => MOVE.bounds.top = addr,
            10 => MOVE.bounds.bottom = addr,
            11 => MOVE.bounds.left = addr,
            12 => MOVE.bounds.right = addr,
            13 => CRUSH = addr,
            14 => NO_FIT = addr,
            _ => {}
        }
    }
}

unsafe extern "C" fn check_wall(w: *mut Line) -> i32 {
    unsafe {
        let b = MOVE.bounds;
        let wall = (*w).bounds;
        if b.right <= wall.left
            || b.left >= wall.right
            || b.top <= wall.bottom
            || b.bottom >= wall.top
            || P_BoxOnLineSide(&raw mut MOVE.bounds, w) != -1
        {
            return 1;
        }
        if (*w).back.is_null() {
            return 0;
        }
        if !(*MOVE.actor).has(MISSILE) {
            if (*w).flags & 1 != 0 {
                return 0;
            }
            if (*MOVE.actor).player.is_null() && (*w).flags & 2 != 0 {
                return 0;
            }
        }
        P_LineOpening(w);
        if opentop < CEILING {
            CEILING = opentop;
            CEILING_LINE = w;
        }
        FLOOR = FLOOR.max(openbottom);
        MOVE.drop = MOVE.drop.min(lowfloor);
        if (*w).special != 0 && COUNT < 20 {
            *(&raw mut SPECIAL_LINES)
                .cast::<*mut Line>()
                .add(COUNT as usize) = w;
            COUNT += 1;
            if COUNT > 8 {
                overrun(w);
            }
        }
        1
    }
}

fn same_species(a: i32, b: i32) -> bool {
    a == b || matches!((a, b), (BRUISER, KNIGHT) | (KNIGHT, BRUISER))
}

unsafe extern "C" fn check_thing(other: *mut Thing) -> i32 {
    unsafe {
        if !(*other).has(SOLID | SPECIAL | SHOOTABLE) || !overlaps(other) {
            return 1;
        }
        let m = MOVE.actor;
        if (*m).has(SKULLFLY) {
            let amount = (1 + P_Random() % 8) * (*(*m).info).damage;
            P_DamageMobj(other, m, m, amount);
            (*m).flags &= !SKULLFLY;
            ((*m).mx, (*m).my, (*m).mz) = (0, 0, 0);
            P_SetMobjState(m, (*(*m).info).spawn);
            return 0;
        }
        let blocked = (*other).has(SOLID);
        if (*m).has(MISSILE) {
            if (*m).z > (*other).z + (*other).height || (*m).z + (*m).height < (*other).z {
                return 1;
            }
            let owner = (*m).target;
            if owner == other {
                return 1;
            }
            if !owner.is_null()
                && (*other).kind != PLAYER
                && same_species((*owner).kind, (*other).kind)
            {
                return 0;
            }
            if (*other).has(SHOOTABLE) {
                P_DamageMobj(other, m, owner, (1 + P_Random() % 8) * (*(*m).info).damage);
                return 0;
            }
        } else if (*other).has(SPECIAL) && MOVE.flags & PICKUP != 0 {
            P_TouchSpecialThing(other, m);
        }
        i32::from(!blocked)
    }
}

#[unsafe(export_name = "P_CheckPosition")]
pub unsafe extern "C" fn check(m: *mut Thing, x: i32, y: i32) -> i32 {
    unsafe {
        begin_move(m, x, y);
        if MOVE.flags & NOCLIP != 0 {
            return 1;
        }
        if !scan(check_thing) {
            return 0;
        }
        let b = MOVE.bounds;
        for bx in block_x(b.left)..=block_x(b.right) {
            for by in block_y(b.bottom)..=block_y(b.top) {
                if P_BlockLinesIterator(bx, by, check_wall) == 0 {
                    return 0;
                }
            }
        }
        1
    }
}

#[unsafe(export_name = "P_TryMove")]
pub unsafe extern "C" fn try_move(m: *mut Thing, x: i32, y: i32) -> i32 {
    unsafe {
        FLOAT_OK = 0;
        if check(m, x, y) == 0 {
            return 0;
        }
        if !(*m).has(NOCLIP) {
            if CEILING - FLOOR < (*m).height {
                return 0;
            }
            FLOAT_OK = 1;
            if !(*m).has(TELEPORT) && (CEILING - (*m).z < (*m).height || FLOOR - (*m).z > STEP) {
                return 0;
            }
            if !(*m).has(DROPOFF | FLOAT) && FLOOR - MOVE.drop > STEP {
                return 0;
            }
        }
        let (old_x, old_y) = ((*m).x, (*m).y);
        place(m, x, y);
        if !(*m).has(TELEPORT | NOCLIP) {
            while COUNT > 0 {
                COUNT -= 1;
                let w = *(&raw const SPECIAL_LINES)
                    .cast::<*mut Line>()
                    .add(COUNT as usize);
                let before = P_PointOnLineSide(old_x, old_y, w);
                if before != P_PointOnLineSide((*m).x, (*m).y, w) && (*w).special != 0 {
                    P_CrossSpecialLine((*w).index(), before, m);
                }
            }
            COUNT = -1;
        }
        1
    }
}

#[unsafe(export_name = "P_ThingHeightClip")]
pub unsafe extern "C" fn clip(m: *mut Thing) -> i32 {
    unsafe {
        let on_floor = (*m).z == (*m).floor_z;
        check(m, (*m).x, (*m).y);
        (*m).floor_z = FLOOR;
        (*m).ceiling_z = CEILING;
        if on_floor {
            (*m).z = FLOOR;
        } else if (*m).z + (*m).height > CEILING {
            (*m).z = CEILING - (*m).height;
        }
        i32::from(CEILING - FLOOR >= (*m).height)
    }
}

struct Slide {
    actor: *mut Thing,
    wall: *mut Line,
    nearest: i32,
}

static mut SLIDE: Slide = Slide {
    actor: null_mut(),
    wall: null_mut(),
    nearest: 0,
};

unsafe fn cosine(a: u32) -> i32 {
    unsafe { *finecosine.add((a >> FINE_SHIFT) as usize) }
}
unsafe fn sine(a: u32) -> i32 {
    unsafe { finesine[(a >> FINE_SHIFT) as usize] }
}

unsafe extern "C" fn slide_hit(hit: *mut Hit) -> i32 {
    unsafe {
        let w = (*hit).object.line;
        let m = SLIDE.actor;
        if (*w).flags & TWO_SIDED == 0 {
            if P_PointOnLineSide((*m).x, (*m).y, w) != 0 {
                return 1;
            }
        } else {
            P_LineOpening(w);
            if openrange >= (*m).height
                && opentop - (*m).z >= (*m).height
                && openbottom - (*m).z <= STEP
            {
                return 1;
            }
        }
        if (*hit).fraction < SLIDE.nearest {
            SLIDE.nearest = (*hit).fraction;
            SLIDE.wall = w;
        }
        0
    }
}

unsafe fn project(m: *mut Thing, w: *mut Line, dx: i32, dy: i32) -> (i32, i32) {
    unsafe {
        match (*w).slope {
            0 => (dx, 0),
            1 => (0, dy),
            _ => {
                let mut along = R_PointToAngle2(0, 0, (*w).dx, (*w).dy);
                if P_PointOnLineSide((*m).x, (*m).y, w) == 1 {
                    along = along.wrapping_add(HALF_TURN);
                }
                let mut delta = R_PointToAngle2(0, 0, dx, dy).wrapping_sub(along);
                if delta > HALF_TURN {
                    delta = delta.wrapping_add(HALF_TURN);
                }
                let length = FixedMul(P_AproxDistance(dx, dy), cosine(delta));
                (
                    FixedMul(length, cosine(along)),
                    FixedMul(length, sine(along)),
                )
            }
        }
    }
}

#[unsafe(export_name = "P_SlideMove")]
pub unsafe extern "C" fn slide(m: *mut Thing) {
    unsafe {
        SLIDE.actor = m;
        for _ in 0..2 {
            let (x, y) = ((*m).x, (*m).y);
            let rx = if (*m).mx > 0 {
                (*m).radius
            } else {
                -(*m).radius
            };
            let ry = if (*m).my > 0 {
                (*m).radius
            } else {
                -(*m).radius
            };
            SLIDE.nearest = UNIT + 1;
            for (px, py) in [(x + rx, y + ry), (x - rx, y + ry), (x + rx, y - ry)] {
                P_PathTraverse(px, py, px + (*m).mx, py + (*m).my, 1, slide_hit);
            }
            if SLIDE.nearest == UNIT + 1 {
                break;
            }
            let advance = SLIDE.nearest - 0x800;
            if advance > 0
                && try_move(
                    m,
                    x + FixedMul((*m).mx, advance),
                    y + FixedMul((*m).my, advance),
                ) == 0
            {
                break;
            }
            let rest = (UNIT - SLIDE.nearest).min(UNIT);
            if rest <= 0 {
                return;
            }
            let dx = FixedMul((*m).mx, rest);
            let dy = FixedMul((*m).my, rest);
            ((*m).mx, (*m).my) = project(m, SLIDE.wall, dx, dy);
            if try_move(m, (*m).x + (*m).mx, (*m).y + (*m).my) != 0 {
                return;
            }
        }
        if try_move(m, (*m).x, (*m).y + (*m).my) == 0 {
            try_move(m, (*m).x + (*m).mx, (*m).y);
        }
    }
}

#[unsafe(export_name = "linetarget")]
pub static mut LINE_TARGET: *mut Thing = null_mut();
#[unsafe(export_name = "attackrange")]
pub static mut RANGE: i32 = 0;

struct Shot {
    shooter: *mut Thing,
    z: i32,
    slope: i32,
    power: i32,
}
static mut SHOT: Shot = Shot {
    shooter: null_mut(),
    z: 0,
    slope: 0,
    power: 0,
};

unsafe extern "C" fn aim_hit(hit: *mut Hit) -> i32 {
    unsafe {
        let dist = FixedMul(RANGE, (*hit).fraction);
        if (*hit).is_line != 0 {
            let w = (*hit).object.line;
            if (*w).flags & TWO_SIDED == 0 {
                return 0;
            }
            P_LineOpening(w);
            if openbottom >= opentop {
                return 0;
            }
            if (*w).floor_changes() {
                bottomslope = bottomslope.max(FixedDiv(openbottom - SHOT.z, dist));
            }
            if (*w).ceiling_changes() {
                topslope = topslope.min(FixedDiv(opentop - SHOT.z, dist));
            }
            return i32::from(topslope > bottomslope);
        }

        let m = (*hit).object.thing;
        if m == SHOT.shooter || !(*m).has(SHOOTABLE) {
            return 1;
        }
        let top = FixedDiv((*m).z + (*m).height - SHOT.z, dist);
        if top < bottomslope {
            return 1;
        }
        let bottom = FixedDiv((*m).z - SHOT.z, dist);
        if bottom > topslope {
            return 1;
        }
        SHOT.slope = top.min(topslope).wrapping_add(bottom.max(bottomslope)) / 2;
        LINE_TARGET = m;
        0
    }
}

unsafe fn passes(w: *mut Line, dist: i32) -> bool {
    unsafe {
        if (*w).flags & TWO_SIDED == 0 {
            return false;
        }
        P_LineOpening(w);
        if (*w).floor_changes() && FixedDiv(openbottom - SHOT.z, dist) > SHOT.slope {
            return false;
        }
        if (*w).ceiling_changes() && FixedDiv(opentop - SHOT.z, dist) < SHOT.slope {
            return false;
        }
        true
    }
}

unsafe extern "C" fn shoot_hit(hit: *mut Hit) -> i32 {
    unsafe {
        let dist = FixedMul(RANGE, (*hit).fraction);
        let wall = (*hit).is_line != 0;
        if wall {
            let w = (*hit).object.line;
            if (*w).special != 0 {
                P_ShootSpecialLine(SHOT.shooter, w);
            }
            if passes(w, dist) {
                return 1;
            }
        } else {
            let m = (*hit).object.thing;
            if m == SHOT.shooter || !(*m).has(SHOOTABLE) {
                return 1;
            }
            if FixedDiv((*m).z + (*m).height - SHOT.z, dist) < SHOT.slope {
                return 1;
            }
            if FixedDiv((*m).z - SHOT.z, dist) > SHOT.slope {
                return 1;
            }
        }

        let setback = if wall { 4 } else { 10 };
        let frac = (*hit).fraction - FixedDiv(setback * UNIT, RANGE);
        let x = trace.x + FixedMul(trace.dx, frac);
        let y = trace.y + FixedMul(trace.dy, frac);
        let z = SHOT.z + FixedMul(SHOT.slope, FixedMul(frac, RANGE));
        if wall {
            let w = (*hit).object.line;
            let front = (*w).front;
            let back = (*w).back;
            if i32::from((*front).ceiling_pic) == skyflatnum {
                if z > (*front).ceiling {
                    return 0;
                }
                if !back.is_null() && i32::from((*back).ceiling_pic) == skyflatnum {
                    return 0;
                }
            }
            P_SpawnPuff(x, y, z);
        } else {
            let m = (*hit).object.thing;
            if (*m).has(NOBLOOD) {
                P_SpawnPuff(x, y, z);
            } else {
                P_SpawnBlood(x, y, z, SHOT.power);
            }
            if SHOT.power != 0 {
                P_DamageMobj(m, SHOT.shooter, SHOT.shooter, SHOT.power);
            }
        }
        0
    }
}

unsafe fn fire(m: *mut Thing, angle: u32, reach: i32, visit: Traverser) {
    unsafe {
        SHOT.shooter = m;
        SHOT.z = (*m).z + ((*m).height >> 1) + 8 * UNIT;
        RANGE = reach;
        let x = (*m).x + (reach >> 16) * cosine(angle);
        let y = (*m).y + (reach >> 16) * sine(angle);
        P_PathTraverse((*m).x, (*m).y, x, y, 3, visit);
    }
}

#[unsafe(export_name = "P_AimLineAttack")]
pub unsafe extern "C" fn aim(m: *mut Thing, angle: u32, reach: i32) -> i32 {
    unsafe {
        topslope = 100 * UNIT / 160;
        bottomslope = -topslope;
        LINE_TARGET = null_mut();
        fire(P_SubstNullMobj(m), angle, reach, aim_hit);
        if LINE_TARGET.is_null() { 0 } else { SHOT.slope }
    }
}

#[unsafe(export_name = "P_LineAttack")]
pub unsafe extern "C" fn shoot(m: *mut Thing, angle: u32, reach: i32, slope: i32, amount: i32) {
    unsafe {
        SHOT.slope = slope;
        SHOT.power = amount;
        fire(m, angle, reach, shoot_hit);
    }
}

static mut USER: *mut Thing = null_mut();

unsafe extern "C" fn use_hit(hit: *mut Hit) -> i32 {
    unsafe {
        let w = (*hit).object.line;
        if (*w).special == 0 {
            P_LineOpening(w);
            if openrange > 0 {
                return 1;
            }
            S_StartSound(USER, NOWAY);
        } else {
            let side = P_PointOnLineSide((*USER).x, (*USER).y, w);
            P_UseSpecialLine(USER, w, side);
        }
        0
    }
}

#[unsafe(export_name = "P_UseLines")]
pub unsafe extern "C" fn use_lines(player: *const *mut Thing) {
    unsafe {
        USER = *player;
        let (x, y, a) = ((*USER).x, (*USER).y, (*USER).angle);
        P_PathTraverse(x, y, x + 64 * cosine(a), y + 64 * sine(a), 1, use_hit);
    }
}

struct Blast {
    spot: *mut Thing,
    owner: *mut Thing,
    power: i32,
}

static mut BLAST: Blast = Blast {
    spot: null_mut(),
    owner: null_mut(),
    power: 0,
};

unsafe extern "C" fn blast_hit(m: *mut Thing) -> i32 {
    unsafe {
        if !(*m).has(SHOOTABLE) || matches!((*m).kind, CYBORG | SPIDER) {
            return 1;
        }
        let dx = ((*m).x - (*BLAST.spot).x).wrapping_abs();
        let dy = ((*m).y - (*BLAST.spot).y).wrapping_abs();
        let dist = ((dx.max(dy) - (*m).radius) >> 16).max(0);
        if dist < BLAST.power && P_CheckSight(m, BLAST.spot) != 0 {
            P_DamageMobj(m, BLAST.spot, BLAST.owner, BLAST.power - dist);
        }
        1
    }
}

#[unsafe(export_name = "P_RadiusAttack")]
pub unsafe extern "C" fn explode(spot: *mut Thing, owner: *mut Thing, amount: i32) {
    unsafe {
        let reach = amount << 16;
        let xs = block_x((*spot).x - reach)..=block_x((*spot).x + reach);
        let ys = block_y((*spot).y - reach)..=block_y((*spot).y + reach);
        BLAST = Blast {
            spot,
            owner,
            power: amount,
        };
        for y in ys {
            for x in xs.clone() {
                P_BlockThingsIterator(x, y, blast_hit);
            }
        }
    }
}

unsafe fn scatter() -> i32 {
    unsafe { (P_Random() - P_Random()) << 12 }
}

unsafe extern "C" fn change_hit(m: *mut Thing) -> i32 {
    unsafe {
        if clip(m) != 0 {
            return 1;
        }
        if (*m).health <= 0 {
            P_SetMobjState(m, GIBS);
            (*m).flags &= !SOLID;
            (*m).height = 0;
            (*m).radius = 0;
        } else if (*m).has(DROPPED) {
            P_RemoveMobj(m);
        } else if (*m).has(SHOOTABLE) {
            NO_FIT = 1;
            if CRUSH != 0 && leveltime & 3 == 0 {
                P_DamageMobj(m, null_mut(), null_mut(), 10);
                let spray = P_SpawnMobj((*m).x, (*m).y, (*m).z + (*m).height / 2, BLOOD);
                (*spray).mx = scatter();
                (*spray).my = scatter();
            }
        }
        1
    }
}

#[unsafe(export_name = "P_ChangeSector")]
pub unsafe extern "C" fn change(area: *mut Sector, crunch: c_int) -> c_int {
    unsafe {
        NO_FIT = 0;
        CRUSH = crunch;
        let b = (*area).blocks;
        for x in b.left..=b.right {
            for y in b.bottom..=b.top {
                P_BlockThingsIterator(x, y, change_hit);
            }
        }
        NO_FIT
    }
}

// p_telept. The doubly linked list also contains non-actor thinkers.
#[repr(C)]
struct Node {
    prev: *mut Node,
    next: *mut Node,
    action: usize,
}

#[repr(C)]
struct Command {
    forward: i8,
    side: i8,
    turn: i16,
    chat: u8,
    buttons: u8,
    check: u8,
    buttons2: u8,
    inventory: i32,
    look: u8,
    item: u8,
}

#[repr(C)]
pub struct View {
    owner: *mut Thing,
    state: i32,
    cmd: Command,
    z: i32,
    height: i32,
    delta: i32,
    bob: i32,
    health: i32,
    armor: i32,
    protection: i32,
    powers: [i32; 6],
    keys: [i32; 6],
    backpack: i32,
    frags: [i32; 4],
    ready: i32,
    pending: i32,
    owned: [i32; 9],
    ammo: [i32; 4],
    limits: [i32; 4],
    attack: i32,
    used: i32,
    cheats: i32,
    refire: i32,
    kills: i32,
    items: i32,
    secrets: i32,
    message: *mut c_char,
    damage: i32,
    bonus: i32,
    attacker: *mut Thing,
    extra: i32,
    light: i32,
}

unsafe extern "C" {
    static mut thinkercap: Node;
    static mut sectors: *mut Sector;
    static gameversion: c_int;
    fn P_MobjThinker(m: *mut Thing);
    fn P_FindSectorFromLineTag(w: *mut Line, after: i32) -> i32;
}

const FINAL_DOOM: i32 = 7;
const DESTINATION: i32 = 41;

unsafe fn fog(x: i32, y: i32, z: i32) {
    const FOG: i32 = 39;
    const TELEPORT_SOUND: i32 = 35;
    unsafe { S_StartSound(P_SpawnMobj(x, y, z, FOG), TELEPORT_SOUND) }
}

unsafe fn arrive(m: *mut Thing, dest: *mut Thing) -> c_int {
    unsafe {
        let (x, y, z) = ((*m).x, (*m).y, (*m).z);
        if teleport(m, (*dest).x, (*dest).y) == 0 {
            return 0;
        }
        if gameversion != FINAL_DOOM {
            (*m).z = (*m).floor_z;
        }
        if let Some(p) = (*m).player.as_mut() {
            p.z = (*m).z.wrapping_add(p.height);
        }
        fog(x, y, z);
        let a = (*dest).angle;
        fog(
            (*dest).x.wrapping_add(20 * cosine(a)),
            (*dest).y.wrapping_add(20 * sine(a)),
            (*m).z,
        );
        if !(*m).player.is_null() {
            (*m).reaction = 18;
        }
        (*m).angle = a;
        (*m).mx = 0;
        (*m).my = 0;
        (*m).mz = 0;
        1
    }
}

#[unsafe(export_name = "EV_Teleport")]
pub unsafe extern "C" fn cross_teleporter(w: *mut Line, side: c_int, m: *mut Thing) -> c_int {
    unsafe {
        if (*m).has(MISSILE) || side == 1 {
            return 0;
        }
        let head = &raw mut thinkercap;
        let mut i = P_FindSectorFromLineTag(w, -1);
        while i >= 0 {
            let mut t = (*head).next;
            while t != head {
                if (*t).action == P_MobjThinker as *const () as usize {
                    let dest = t.cast::<Thing>();
                    if (*dest).kind == DESTINATION && *(*dest).subsector == sectors.add(i as usize)
                    {
                        return arrive(m, dest);
                    }
                }
                t = (*t).next;
            }
            i = P_FindSectorFromLineTag(w, i);
        }
        0
    }
}

// Player commands, camera and power timers.
#[repr(C)]
struct Animation {
    sprite: i32,
    frame: i32,
    tics: i32,
    action: usize,
    next: i32,
    args: [i32; 2],
}

unsafe extern "C" {
    static mut states: [Animation; 967];
    static gamemode: i32;
    fn P_MovePsprites(p: *mut View);
    fn P_PlayerInSpecialSector(p: *mut View);
}

#[unsafe(export_name = "onground")]
pub static mut ON_GROUND: i32 = 0;

const EYE: i32 = 41 * UNIT;
const QUARTER_TURN: u32 = 1 << 30;
const FIVE_DEGREES: u32 = QUARTER_TURN / 18;
const IDLE: usize = 149;
const RUN: i32 = 150;
const JUST_ATTACKED: i32 = 128;
const SHADOW: i32 = 0x40000;
const USE: u8 = 2;
const CHANGE: u8 = 4;

#[unsafe(export_name = "P_Thrust")]
pub unsafe extern "C" fn thrust(p: *mut View, angle: u32, amount: i32) {
    unsafe {
        let m = &mut *(*p).owner;
        m.mx = m.mx.wrapping_add(FixedMul(amount, cosine(angle)));
        m.my = m.my.wrapping_add(FixedMul(amount, sine(angle)));
    }
}

#[unsafe(export_name = "P_CalcHeight")]
pub unsafe extern "C" fn calc_height(p: &mut View) {
    unsafe {
        let m = &*p.owner;
        let speed = FixedMul(m.mx, m.mx).wrapping_add(FixedMul(m.my, m.my));
        p.bob = (speed >> 2).min(16 * UNIT);
        if p.cheats & 4 != 0 || ON_GROUND == 0 {
            p.z = m.z.wrapping_add(p.height);
            return;
        }
        let a = leveltime.wrapping_mul(409) as usize & 8191;
        let swing = FixedMul(p.bob / 2, finesine[a]);
        if p.state == 0 {
            p.height = p.height.wrapping_add(p.delta);
            if p.height > EYE {
                p.height = EYE;
                p.delta = 0;
            }
            if p.height < EYE / 2 {
                p.height = EYE / 2;
                p.delta = p.delta.max(1);
            }
            if p.delta != 0 {
                p.delta = p.delta.wrapping_add(UNIT / 4);
                if p.delta == 0 {
                    p.delta = 1;
                }
            }
        }
        p.z =
            m.z.wrapping_add(p.height)
                .wrapping_add(swing)
                .min(m.ceiling_z.wrapping_sub(4 * UNIT));
    }
}

#[unsafe(export_name = "P_MovePlayer")]
pub unsafe extern "C" fn move_player(p: *mut View) {
    unsafe {
        let m = (*p).owner;
        let cmd = &(*p).cmd;
        let angle = (*m).angle.wrapping_add((cmd.turn as u32) << 16);
        (*m).angle = angle;
        ON_GROUND = i32::from((*m).z <= (*m).floor_z);
        if ON_GROUND != 0 {
            if cmd.forward != 0 {
                thrust(p, angle, i32::from(cmd.forward) * 2048);
            }
            if cmd.side != 0 {
                thrust(
                    p,
                    angle.wrapping_sub(QUARTER_TURN),
                    i32::from(cmd.side) * 2048,
                );
            }
        }
        if (cmd.forward != 0 || cmd.side != 0) && (*m).state == (&raw mut states[IDLE]).cast() {
            P_SetMobjState(m, RUN);
        }
    }
}

#[unsafe(export_name = "P_DeathThink")]
pub unsafe extern "C" fn death(p: *mut View) {
    unsafe {
        P_MovePsprites(p);
        let m = (*p).owner;
        (*p).height = ((*p).height - UNIT).max(6 * UNIT);
        (*p).delta = 0;
        ON_GROUND = i32::from((*m).z <= (*m).floor_z);
        calc_height(&mut *p);

        let mut fade = true;
        let enemy = (*p).attacker;
        if !enemy.is_null() && enemy != m {
            let facing = R_PointToAngle2((*m).x, (*m).y, (*enemy).x, (*enemy).y);
            let delta = facing.wrapping_sub((*m).angle);
            if delta < FIVE_DEGREES || delta > FIVE_DEGREES.wrapping_neg() {
                (*m).angle = facing;
            } else {
                fade = false;
                (*m).angle = if delta < HALF_TURN {
                    (*m).angle.wrapping_add(FIVE_DEGREES)
                } else {
                    (*m).angle.wrapping_sub(FIVE_DEGREES)
                };
            }
        }
        if fade && (*p).damage != 0 {
            (*p).damage -= 1;
        }
        if (*p).cmd.buttons & USE != 0 {
            (*p).state = 2;
        }
    }
}

impl View {
    fn select_weapon(&mut self, mode: i32) {
        const FIST: usize = 0;
        const SHOTGUN: usize = 2;
        const PLASMA: usize = 5;
        const BFG: usize = 6;
        const SAW: usize = 7;
        const DOUBLE: usize = 8;
        let ready = self.ready as usize;
        let key = usize::from((self.cmd.buttons >> 3) & 7);
        let weapon = match key {
            FIST if self.owned[SAW] != 0 && !(ready == SAW && self.powers[1] != 0) => SAW,
            SHOTGUN if mode == 2 && self.owned[DOUBLE] != 0 && ready != DOUBLE => DOUBLE,
            PLASMA | BFG if mode == 0 => return,
            other => other,
        };
        if self.owned[weapon] != 0 && ready != weapon {
            self.pending = weapon as i32;
        }
    }

    unsafe fn fade_powers(&mut self) {
        fn count_down(value: &mut i32) {
            if *value != 0 {
                *value -= 1;
            }
        }
        let [invulnerable, strength, invisible, suit, _, infrared] = &mut self.powers;
        if *strength != 0 {
            *strength += 1;
        }
        count_down(invulnerable);
        if *invisible != 0 {
            *invisible -= 1;
            if *invisible == 0 {
                unsafe { (*self.owner).flags &= !SHADOW };
            }
        }
        count_down(infrared);
        count_down(suit);
        count_down(&mut self.damage);
        count_down(&mut self.bonus);
        let (remaining, color) = if *invulnerable != 0 {
            (*invulnerable, 32)
        } else {
            (*infrared, 1)
        };
        self.light = if remaining > 128 || remaining & 8 != 0 {
            color
        } else {
            0
        };
    }
}

#[unsafe(export_name = "P_PlayerThink")]
pub unsafe extern "C" fn think_player(p: *mut View) {
    unsafe {
        let m = (*p).owner;
        if (*p).cheats & 1 != 0 {
            (*m).flags |= NOCLIP;
        } else {
            (*m).flags &= !NOCLIP;
        }
        if (*m).has(JUST_ATTACKED) {
            (*p).cmd.turn = 0;
            (*p).cmd.forward = 100;
            (*p).cmd.side = 0;
            (*m).flags &= !JUST_ATTACKED;
        }
        if (*p).state == 1 {
            return death(p);
        }
        if (*m).reaction != 0 {
            (*m).reaction -= 1;
        } else {
            move_player(p);
        }
        calc_height(&mut *p);
        if (**(*m).subsector).special != 0 {
            P_PlayerInSpecialSector(p);
        }
        if (*p).cmd.buttons & 128 != 0 {
            (*p).cmd.buttons = 0;
        }
        if (*p).cmd.buttons & CHANGE != 0 {
            (*p).select_weapon(gamemode);
        }
        if (*p).cmd.buttons & USE != 0 {
            if (*p).used == 0 {
                use_lines(&raw const (*p).owner);
                (*p).used = 1;
            }
        } else {
            (*p).used = 0;
        }
        P_MovePsprites(p);
        (*p).fade_powers();
    }
}
