// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;

const UNIT: i32 = 65536;
const WAIT_TIME: i32 = 3 * 35;
const LEVEL_SPECIAL: i32 = 6;
const START: i32 = 18;
const STOP: i32 = 19;
const STONE: i32 = 22;
const CRUSHED: i32 = 1;
const PAST: i32 = 2;

#[derive(Clone, Copy, PartialEq)]
#[repr(i32)]
pub enum Motion {
    Lower,
    Raise,
    Press,
    Crush,
    Fast,
    Silent,
}
impl Motion {
    fn repeats(self) -> bool {
        matches!(self, Self::Crush | Self::Fast | Self::Silent)
    }
}
#[derive(Clone, Copy, PartialEq)]
#[repr(i32)]
pub enum Lift {
    Cycle,
    Return,
    Change,
    Nearest,
    Express,
}
#[derive(Clone, Copy, PartialEq)]
#[repr(i32)]
enum Status {
    Up,
    Down,
    Waiting,
    Stopped,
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
    lines: *mut c_void,
}

#[repr(C)]
pub struct Line {
    vertices: [usize; 2],
    dx: i32,
    dy: i32,
    flags: i16,
    special: i16,
    tag: i16,
    side: [i16; 2],
}
#[repr(C)]
struct Side {
    offsets: [i32; 2],
    textures: [i16; 3],
    area: *mut Sector,
}
#[repr(C)]
struct Thinker {
    prev: *mut c_void,
    next: *mut c_void,
    tick: usize,
}

#[repr(C)]
pub struct Ceiling {
    node: Thinker,
    kind: Motion,
    area: *mut Sector,
    low: i32,
    high: i32,
    speed: i32,
    crush: c_int,
    direction: i32,
    tag: i32,
    saved: i32,
}
#[repr(C)]
pub struct Platform {
    node: Thinker,
    area: *mut Sector,
    speed: i32,
    low: i32,
    high: i32,
    wait: i32,
    count: i32,
    status: Status,
    saved: i32,
    crush: c_int,
    tag: i32,
    kind: Lift,
}

unsafe extern "C" {
    static mut sectors: *mut Sector;
    static mut sides: *const Side;
    static leveltime: i32;
    fn P_AddThinker(t: *mut Thinker);
    fn P_RemoveThinker(t: *mut Thinker);
    fn P_FindSectorFromLineTag(w: *const Line, after: i32) -> i32;
    fn P_FindHighestCeilingSurrounding(s: *mut Sector) -> i32;
    fn P_FindLowestFloorSurrounding(s: *mut Sector) -> i32;
    fn P_FindHighestFloorSurrounding(s: *mut Sector) -> i32;
    fn P_FindNextHighestFloor(s: *mut Sector, height: i32) -> i32;
    fn P_Random() -> i32;
    fn S_StartSound(origin: *mut c_void, id: c_int);
    fn Z_Malloc(bytes: c_int, tag: c_int, owner: *mut c_void) -> *mut Thinker;
    fn I_Error(fmt: *const c_char, ...) -> !;
    fn T_MovePlane(
        s: *mut Sector,
        speed: i32,
        dest: i32,
        crush: c_int,
        plane: i32,
        dir: i32,
    ) -> c_int;
}

#[unsafe(export_name = "activeceilings")]
static mut CEILINGS: [*mut Ceiling; 30] = [null_mut(); 30];
#[unsafe(export_name = "activeplats")]
static mut PLATFORMS: [*mut Platform; 30] = [null_mut(); 30];

unsafe fn sound(s: *mut Sector, id: i32) {
    unsafe { S_StartSound((&raw mut (*s).origin).cast(), id) }
}

unsafe fn tagged(w: *const Line) -> impl Iterator<Item = *mut Sector> {
    let mut i = -1;
    core::iter::from_fn(move || unsafe {
        i = P_FindSectorFromLineTag(w, i);
        (i >= 0).then(|| sectors.add(i as usize))
    })
}

// All mover types start with the intrusive thinker links.
unsafe fn attach<T>(s: *mut Sector, tick: unsafe extern "C" fn(*mut T)) -> *mut T {
    unsafe {
        let node = Z_Malloc(size_of::<T>() as i32, LEVEL_SPECIAL, null_mut());
        P_AddThinker(node);
        (*node).tick = tick as usize;
        (*s).action = node.cast();
        node.cast()
    }
}

#[unsafe(export_name = "P_AddActiveCeiling")]
pub unsafe extern "C" fn track(c: *mut Ceiling) {
    unsafe {
        for slot in &mut CEILINGS[..] {
            if slot.is_null() {
                *slot = c;
                return;
            }
        }
    }
}

#[unsafe(export_name = "P_RemoveActiveCeiling")]
pub unsafe extern "C" fn untrack(c: *mut Ceiling) {
    unsafe {
        for slot in &mut CEILINGS[..] {
            if *slot == c {
                (*(*c).area).action = null_mut();
                P_RemoveThinker(&raw mut (*c).node);
                *slot = null_mut();
                return;
            }
        }
    }
}

#[unsafe(export_name = "EV_CeilingCrushStop")]
pub unsafe extern "C" fn stop_ceilings(w: *const Line) -> c_int {
    let mut changed = false;
    unsafe {
        for c in CEILINGS {
            if c.is_null() || (*c).tag != (*w).tag as i32 || (*c).direction == 0 {
                continue;
            }
            (*c).saved = (*c).direction;
            (*c).direction = 0;
            (*c).node.tick = 0;
            changed = true;
        }
    }
    changed.into()
}

#[unsafe(export_name = "P_ActivateInStasisCeiling")]
pub unsafe extern "C" fn resume_ceilings(w: *const Line) {
    unsafe {
        for c in CEILINGS {
            if c.is_null() || (*c).tag != (*w).tag as i32 || (*c).direction != 0 {
                continue;
            }
            (*c).direction = (*c).saved;
            (*c).node.tick = tick_ceiling as *const () as usize;
        }
    }
}

#[unsafe(export_name = "T_MoveCeiling")]
pub unsafe extern "C" fn tick_ceiling(c: *mut Ceiling) {
    unsafe {
        let s = (*c).area;
        let kind = (*c).kind;
        let result = match (*c).direction {
            1 => T_MovePlane(s, (*c).speed, (*c).high, 0, 1, 1),
            -1 => T_MovePlane(s, (*c).speed, (*c).low, (*c).crush, 1, -1),
            _ => return,
        };
        if leveltime & 7 == 0 && kind != Motion::Silent {
            sound(s, STONE);
        }
        match result {
            PAST if !kind.repeats() => untrack(c),
            PAST => {
                if kind == Motion::Silent {
                    sound(s, STOP);
                }
                if (*c).direction < 0 && kind != Motion::Fast {
                    (*c).speed = UNIT;
                }
                (*c).direction = -(*c).direction;
            }
            CRUSHED
                if (*c).direction < 0
                    && matches!(kind, Motion::Silent | Motion::Crush | Motion::Press) =>
            {
                (*c).speed = UNIT / 8;
            }
            _ => {}
        }
    }
}

#[unsafe(export_name = "EV_DoCeiling")]
pub unsafe extern "C" fn start_ceilings(w: *const Line, kind: Motion) -> c_int {
    let mut added = false;
    unsafe {
        if kind.repeats() {
            resume_ceilings(w);
        }
        for s in tagged(w) {
            if !(*s).action.is_null() {
                continue;
            }
            let c = attach(s, tick_ceiling);
            (*c).area = s;
            (*c).kind = kind;
            (*c).tag = (*s).tag.into();
            (*c).crush = kind.repeats().into();
            (*c).speed = if kind == Motion::Fast { 2 * UNIT } else { UNIT };
            if kind == Motion::Raise {
                (*c).direction = 1;
                (*c).high = P_FindHighestCeilingSurrounding(s);
            } else {
                (*c).direction = -1;
                if kind.repeats() {
                    (*c).high = (*s).ceiling;
                }
                (*c).low = (*s).floor + if kind == Motion::Lower { 0 } else { 8 * UNIT };
            }
            track(c);
            added = true;
        }
    }
    added.into()
}

#[unsafe(export_name = "P_AddActivePlat")]
pub unsafe extern "C" fn track_lift(p: *mut Platform) {
    unsafe {
        for slot in &mut PLATFORMS[..] {
            if slot.is_null() {
                *slot = p;
                return;
            }
        }
        I_Error(c"P_AddActivePlat: no more plats!".as_ptr());
    }
}

#[unsafe(export_name = "P_RemoveActivePlat")]
pub unsafe extern "C" fn untrack_lift(p: *mut Platform) {
    unsafe {
        for slot in &mut PLATFORMS[..] {
            if *slot == p {
                (*(*p).area).action = null_mut();
                P_RemoveThinker(&raw mut (*p).node);
                *slot = null_mut();
                return;
            }
        }
        I_Error(c"P_RemoveActivePlat: can't find plat!".as_ptr());
    }
}

#[unsafe(export_name = "EV_StopPlat")]
pub unsafe extern "C" fn stop_lift(w: *const Line) {
    unsafe {
        for p in PLATFORMS {
            if p.is_null() || (*p).tag != (*w).tag as i32 || (*p).status == Status::Stopped {
                continue;
            }
            (*p).saved = (*p).status as i32;
            (*p).status = Status::Stopped;
            (*p).node.tick = 0;
        }
    }
}

#[unsafe(export_name = "P_ActivateInStasis")]
pub unsafe extern "C" fn resume_lift(tag: i32) {
    unsafe {
        for p in PLATFORMS {
            if p.is_null() || (*p).tag != tag || (*p).status != Status::Stopped {
                continue;
            }
            (*p).status = match (*p).saved {
                0 => Status::Up,
                1 => Status::Down,
                _ => Status::Waiting,
            };
            (*p).node.tick = tick_lift as *const () as usize;
        }
    }
}

#[unsafe(export_name = "T_PlatRaise")]
pub unsafe extern "C" fn tick_lift(p: *mut Platform) {
    unsafe {
        let s = (*p).area;
        match (*p).status {
            Status::Stopped => return,
            Status::Waiting => {
                (*p).count -= 1;
                if (*p).count == 0 {
                    (*p).status = if (*s).floor == (*p).low {
                        Status::Up
                    } else {
                        Status::Down
                    };
                    sound(s, START);
                }
                return;
            }
            Status::Up => {
                let result = T_MovePlane(s, (*p).speed, (*p).high, (*p).crush, 0, 1);
                if matches!((*p).kind, Lift::Change | Lift::Nearest) && leveltime & 7 == 0 {
                    sound(s, STONE);
                }
                if result == CRUSHED && (*p).crush == 0 {
                    (*p).count = (*p).wait;
                    (*p).status = Status::Down;
                    sound(s, START);
                }
                if result != PAST {
                    return;
                }
            }
            Status::Down => {
                if T_MovePlane(s, (*p).speed, (*p).low, 0, 0, -1) != PAST {
                    return;
                }
            }
        }
        let finished = (*p).status == Status::Up && (*p).kind != Lift::Cycle;
        (*p).count = (*p).wait;
        (*p).status = Status::Waiting;
        sound(s, STOP);
        if finished {
            untrack_lift(p);
        }
    }
}

#[unsafe(export_name = "EV_DoPlat")]
pub unsafe extern "C" fn start_lift(w: *const Line, kind: Lift, amount: i32) -> c_int {
    let mut added = false;
    unsafe {
        if kind == Lift::Cycle {
            resume_lift((*w).tag.into());
        }
        for s in tagged(w) {
            if !(*s).action.is_null() {
                continue;
            }
            let p = attach(s, tick_lift);
            (*p).area = s;
            (*p).kind = kind;
            (*p).tag = (*w).tag.into();
            (*p).crush = 0;
            match kind {
                Lift::Change | Lift::Nearest => {
                    let side = &*sides.add((*w).side[0] as usize);
                    (*s).picture = (*side.area).picture;
                    (*p).speed = UNIT / 2;
                    (*p).wait = 0;
                    (*p).status = Status::Up;
                    if kind == Lift::Nearest {
                        (*p).high = P_FindNextHighestFloor(s, (*s).floor);
                        (*s).special = 0;
                    } else {
                        (*p).high = (*s).floor + amount * UNIT;
                    }
                    sound(s, STONE);
                }
                _ => {
                    (*p).low = P_FindLowestFloorSurrounding(s).min((*s).floor);
                    (*p).wait = WAIT_TIME;
                    if kind == Lift::Cycle {
                        (*p).speed = UNIT;
                        (*p).high = P_FindHighestFloorSurrounding(s).max((*s).floor);
                        (*p).status = if P_Random() & 1 == 0 {
                            Status::Up
                        } else {
                            Status::Down
                        };
                    } else {
                        (*p).speed = if kind == Lift::Express {
                            8 * UNIT
                        } else {
                            4 * UNIT
                        };
                        (*p).high = (*s).floor;
                        (*p).status = Status::Down;
                    }
                    sound(s, START);
                }
            }
            track_lift(p);
            added = true;
        }
    }
    added.into()
}

// Vertical doors. A sector's current action can also be a platform.
#[repr(i32)]
#[derive(Clone, Copy, PartialEq)]
pub enum DoorKind {
    Normal,
    Reopen,
    Close,
    Open,
    Delay,
    FastRaise,
    FastOpen,
    FastClose,
}
impl DoorKind {
    fn fast(self) -> bool {
        matches!(self, Self::FastRaise | Self::FastOpen | Self::FastClose)
    }
}
#[repr(C)]
pub struct Door {
    node: Thinker,
    kind: DoorKind,
    area: *mut Sector,
    top: i32,
    speed: i32,
    direction: i32,
    wait: i32,
    count: i32,
}

#[repr(C)]
struct Inventory {
    before_keys: [i32; 20],
    keys: [i32; 6],
    before_message: [i32; 32],
    message: *const c_char,
}
#[repr(C)]
pub struct Actor {
    body: [usize; 24],
    player: *mut Inventory,
}

unsafe extern "C" {
    fn P_FindLowestCeilingSurrounding(s: *mut Sector) -> i32;
    fn write(fd: i32, data: *const u8, n: usize) -> isize;
}

const OPENING: i32 = 20;
const CLOSING: i32 = 21;
const QUICK_OPEN: i32 = 88;
const QUICK_CLOSE: i32 = 89;

impl Door {
    unsafe fn create(s: *mut Sector, kind: DoorKind, direction: i32) -> *mut Self {
        unsafe {
            let d = attach(s, tick_door);
            (*d).area = s;
            (*d).kind = kind;
            (*d).speed = if kind.fast() { 8 * UNIT } else { 2 * UNIT };
            (*d).direction = direction;
            (*d).wait = 150;
            d
        }
    }

    unsafe fn finish(d: *mut Self) {
        unsafe {
            (*(*d).area).action = null_mut();
            P_RemoveThinker(&raw mut (*d).node);
        }
    }
}

#[unsafe(export_name = "T_VerticalDoor")]
pub unsafe extern "C" fn tick_door(d: *mut Door) {
    use DoorKind::*;
    unsafe {
        let s = (*d).area;
        let kind = (*d).kind;
        match (*d).direction {
            0 | 2 => {
                (*d).count -= 1;
                if (*d).count != 0 {
                    return;
                }
                match ((*d).direction, kind) {
                    (0, Normal | FastRaise) => {
                        (*d).direction = -1;
                        sound(s, if kind == Normal { CLOSING } else { QUICK_CLOSE });
                    }
                    (0, Reopen) | (2, Delay) => {
                        if kind == Delay {
                            (*d).kind = Normal;
                        }
                        (*d).direction = 1;
                        sound(s, OPENING);
                    }
                    _ => {}
                }
            }
            -1 => match T_MovePlane(s, (*d).speed, (*s).floor, 0, 1, -1) {
                PAST => match kind {
                    FastRaise | FastClose => {
                        Door::finish(d);
                        sound(s, QUICK_CLOSE);
                    }
                    Normal | Close => Door::finish(d),
                    Reopen => {
                        (*d).direction = 0;
                        (*d).count = 30 * 35;
                    }
                    _ => {}
                },
                CRUSHED if !matches!(kind, Close | FastClose) => {
                    (*d).direction = 1;
                    sound(s, OPENING);
                }
                _ => {}
            },
            1 if T_MovePlane(s, (*d).speed, (*d).top, 0, 1, 1) == PAST => match kind {
                Normal | FastRaise => {
                    (*d).direction = 0;
                    (*d).count = (*d).wait;
                }
                Reopen | Open | FastOpen => Door::finish(d),
                _ => {}
            },
            _ => {}
        }
    }
}

#[unsafe(export_name = "EV_DoDoor")]
pub unsafe extern "C" fn trigger_door(w: *const Line, kind: DoorKind) -> i32 {
    use DoorKind::*;
    let down = matches!(kind, Close | FastClose | Reopen);
    let mut started = false;
    unsafe {
        for s in tagged(w) {
            if !(*s).action.is_null() {
                continue;
            }
            let d = Door::create(s, kind, if down { -1 } else { 1 });
            (*d).top = if kind == Reopen {
                (*s).ceiling
            } else {
                P_FindLowestCeilingSurrounding(s) - 4 * UNIT
            };
            if down {
                sound(s, if kind.fast() { QUICK_CLOSE } else { CLOSING });
            } else if (*d).top != (*s).ceiling {
                sound(s, if kind.fast() { QUICK_OPEN } else { OPENING });
            }
            started = true;
        }
    }
    i32::from(started)
}

unsafe fn has_key(p: *mut Inventory, color: usize, message: &'static core::ffi::CStr) -> bool {
    unsafe {
        let Some(p) = p.as_mut() else { return false };
        if p.keys[color] != 0 || p.keys[color + 3] != 0 {
            return true;
        }
        p.message = message.as_ptr();
        S_StartSound(null_mut(), 34);
        false
    }
}

#[unsafe(export_name = "EV_DoLockedDoor")]
pub unsafe extern "C" fn locked(w: *const Line, kind: DoorKind, m: *const Actor) -> i32 {
    unsafe {
        let p = (*m).player;
        let allowed = match (*w).special {
            99 | 133 => has_key(p, 0, c"You need a blue key to activate this object"),
            134 | 135 => has_key(p, 2, c"You need a red key to activate this object"),
            136 | 137 => has_key(p, 1, c"You need a yellow key to activate this object"),
            _ => !p.is_null(),
        };
        if allowed { trigger_door(w, kind) } else { 0 }
    }
}

#[unsafe(export_name = "EV_VerticalDoor")]
pub unsafe extern "C" fn manual(w: *mut Line, m: *const Actor) {
    use DoorKind::*;
    unsafe {
        let p = (*m).player;
        let allowed = match (*w).special {
            26 | 32 => has_key(p, 0, c"You need a blue key to open this door"),
            27 | 34 => has_key(p, 1, c"You need a yellow key to open this door"),
            28 | 33 => has_key(p, 2, c"You need a red key to open this door"),
            _ => true,
        };
        if !allowed {
            return;
        }
        let kind = match (*w).special {
            31..=34 => Open,
            117 => FastRaise,
            118 => FastOpen,
            _ => Normal,
        };
        let once = matches!(kind, Open | FastOpen);
        let s = (*sides.add((*w).side[1] as usize)).area;
        let old = (*s).action.cast::<Door>();
        if !old.is_null() && !once {
            if (*old).direction == -1 {
                (*old).direction = 1;
            } else if !p.is_null() {
                if (*old).node.tick == tick_lift as *const () as usize {
                    (*old.cast::<Platform>()).wait = -1;
                } else {
                    if (*old).node.tick != tick_door as *const () as usize {
                        let msg =
                            b"EV_VerticalDoor: Tried to close something that wasn't a door.\n";
                        write(2, msg.as_ptr(), msg.len());
                    }
                    (*old).direction = -1;
                }
            }
            return;
        }
        sound(s, if kind.fast() { QUICK_OPEN } else { OPENING });
        let d = Door::create(s, kind, 1);
        if once {
            (*w).special = 0;
        }
        (*d).top = P_FindLowestCeilingSurrounding(s) - 4 * UNIT;
    }
}

#[unsafe(export_name = "P_SpawnDoorCloseIn30")]
pub unsafe extern "C" fn close_later(s: *mut Sector) {
    unsafe {
        let d = Door::create(s, DoorKind::Normal, 0);
        (*s).special = 0;
        (*d).count = 30 * 35;
    }
}

#[unsafe(export_name = "P_SpawnDoorRaiseIn5Mins")]
pub unsafe extern "C" fn open_later(s: *mut Sector, _: i32) {
    unsafe {
        let d = Door::create(s, DoorKind::Delay, 2);
        (*s).special = 0;
        (*d).top = P_FindLowestCeilingSurrounding(s) - 4 * UNIT;
        (*d).count = 5 * 60 * 35;
    }
}
