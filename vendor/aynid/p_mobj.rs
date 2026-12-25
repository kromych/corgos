// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::game::{Actor, Info, Player, Spawn, State};
use core::ffi::{c_char, c_void};
use core::mem::{MaybeUninit, transmute};
use core::ptr::{null, null_mut};

const UNIT: i32 = 65536;
const LIMIT: i32 = 30 * UNIT;
const FRICTION: i32 = 0xe800;
const HANGING: i32 = 256;
const NO_GRAVITY: i32 = 512;
const NO_CLIP: i32 = 0x1000;
const FLOAT: i32 = 0x4000;
const MISSILE: i32 = 0x10000;
const DROPPED: i32 = 0x20000;
const SHADOW: i32 = 0x40000;
const CORPSE: i32 = 0x100000;
const IN_FLOAT: i32 = 0x200000;
const COUNT_KILL: i32 = 0x400000;
const COUNT_ITEM: i32 = 0x800000;
const SKULL_FLY: i32 = 0x1000000;
const NOT_DM: i32 = 0x2000000;
const ON_FLOOR: i32 = i32::MIN;
const ON_CEILING: i32 = i32::MAX;
const REMOVED: usize = usize::MAX;
type Action = unsafe extern "C" fn(*mut Actor);

#[repr(C)]
struct Sector {
    floor: i32,
    ceiling: i32,
    flat: i16,
    sky: i16,
}
#[repr(C)]
struct Line {
    data: [u8; 64],
    back: *const Sector,
}

unsafe extern "C" {
    static mut states: [State; 967];
    static mut mobjinfo: [Info; 137];
    static mut players: [Player; 4];
    static playeringame: [i32; 4];
    static mut playerstarts: [Spawn; 4];
    static mut deathmatchstarts: [Spawn; 10];
    static mut deathmatch_p: *mut Spawn;
    static consoleplayer: i32;
    static gameskill: i32;
    static gameversion: i32;
    static deathmatch: i32;
    static netgame: i32;
    static nomonsters: i32;
    static respawnmonsters: i32;
    static mut totalkills: i32;
    static mut totalitems: i32;
    static leveltime: i32;
    static skyflatnum: i32;
    static mut ceilingline: *const Line;
    static finesine: [i32; 10240];
    static attackrange: i32;
    static mut linetarget: *mut Actor;

    fn Z_Malloc(n: i32, tag: i32, owner: *mut c_void) -> *mut Actor;
    fn P_SetThingPosition(m: *mut Actor);
    fn P_UnsetThingPosition(m: *mut Actor);
    fn P_AddThinker(m: *mut Actor);
    fn P_RemoveThinker(m: *mut Actor);
    fn P_TryMove(m: *mut Actor, x: i32, y: i32) -> i32;
    fn P_SlideMove(m: *mut Actor);
    fn P_CheckPosition(m: *mut Actor, x: i32, y: i32) -> i32;
    fn P_AproxDistance(dx: i32, dy: i32) -> i32;
    fn R_PointInSubsector(x: i32, y: i32) -> *const *const Sector;
    fn R_PointToAngle2(x: i32, y: i32, x2: i32, y2: i32) -> u32;
    fn FixedMul(a: i32, b: i32) -> i32;
    fn P_Random() -> i32;
    fn S_StartSound(m: *mut Actor, id: i32);
    fn S_StopSound(m: *mut Actor);
    fn G_PlayerReborn(id: i32);
    fn P_SetupPsprites(p: *mut Player);
    fn ST_Start();
    fn HU_Start();
    fn P_AimLineAttack(m: *mut Actor, angle: u32, range: i32) -> i32;
    fn I_Error(format: *const c_char, ...) -> !;
}

#[unsafe(export_name = "iquehead")]
static mut HEAD: i32 = 0;
#[unsafe(export_name = "iquetail")]
static mut TAIL: i32 = 0;
#[unsafe(export_name = "itemrespawnque")]
static mut QUEUE: [Spawn; 128] = [Spawn {
    x: 0,
    y: 0,
    angle: 0,
    kind: 0,
    options: 0,
}; 128];
#[unsafe(export_name = "itemrespawntime")]
static mut TIMES: [i32; 128] = [0; 128];

impl Actor {
    fn install(&mut self, state: &State) {
        self.state = state;
        self.tics = state.tics;
        self.sprite = state.sprite;
        self.frame = state.frame;
    }

    fn stop(&mut self) {
        self.mx = 0;
        self.my = 0;
    }

    fn shorten(&mut self) {
        self.tics = (self.tics - (unsafe { P_Random() } & 3)).max(1);
    }

    unsafe fn sector(&self) -> &Sector {
        unsafe { &**self.subsector.cast::<*const Sector>() }
    }

    unsafe fn steer(&mut self, angle: u32) {
        self.angle = angle;
        let i = (angle >> 19) as usize;
        unsafe {
            self.mx = FixedMul((*self.info).speed, finesine[i + 2048]);
            self.my = FixedMul((*self.info).speed, finesine[i]);
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_SetMobjState(m: *mut Actor, mut n: i32) -> i32 {
    unsafe {
        while n != 0 {
            let s = &raw const states[n as usize];
            (*m).install(&*s);
            if !(*s).action.is_null() {
                // Actions can remove or re-enter the actor.
                let run: Action = transmute((*s).action);
                run(m);
            }
            if (*m).tics != 0 {
                return 1;
            }
            n = (*s).next;
        }
        (*m).state = null();
        P_RemoveMobj(m);
        0
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_ExplodeMissile(m: *mut Actor) {
    unsafe {
        (*m).stop();
        (*m).mz = 0;
        P_SetMobjState(m, mobjinfo[(*m).kind as usize].death);
        (*m).shorten();
        (*m).flags &= !MISSILE;
        let cry = (*(*m).info).cry;
        if cry != 0 {
            S_StartSound(m, cry)
        }
    }
}

unsafe fn sky_wall() -> bool {
    unsafe {
        ceilingline
            .as_ref()
            .and_then(|line| line.back.as_ref())
            .is_some_and(|s| i32::from(s.sky) == skyflatnum)
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_XYMovement(m: *mut Actor) {
    unsafe {
        if (*m).mx == 0 && (*m).my == 0 {
            if (*m).flags & SKULL_FLY != 0 {
                (*m).flags &= !SKULL_FLY;
                (*m).mz = 0;
                P_SetMobjState(m, (*(*m).info).spawn);
            }
            return;
        }
        let p = (*m).player;
        (*m).mx = (*m).mx.clamp(-LIMIT, LIMIT);
        (*m).my = (*m).my.clamp(-LIMIT, LIMIT);
        let (mut dx, mut dy) = ((*m).mx, (*m).my);
        while dx != 0 || dy != 0 {
            // Only positive components trigger a split. The first half
            // truncates toward zero, the second half rounds down.
            let (sx, sy) = if dx > LIMIT / 2 || dy > LIMIT / 2 {
                let half = (dx / 2, dy / 2);
                dx >>= 1;
                dy >>= 1;
                half
            } else {
                let step = (dx, dy);
                dx = 0;
                dy = 0;
                step
            };
            if P_TryMove(m, (*m).x.wrapping_add(sx), (*m).y.wrapping_add(sy)) != 0 {
                continue;
            }
            if !(*m).player.is_null() {
                P_SlideMove(m)
            } else if (*m).flags & MISSILE != 0 {
                if sky_wall() {
                    return P_RemoveMobj(m);
                }
                P_ExplodeMissile(m);
            } else {
                (*m).stop()
            }
        }
        if !p.is_null() && (*p).cheats & 4 != 0 {
            return (*m).stop();
        }
        if (*m).flags & (MISSILE | SKULL_FLY) != 0 || (*m).z > (*m).floor {
            return;
        }
        let speed = (*m).mx.unsigned_abs().max((*m).my.unsigned_abs());
        if (*m).flags & CORPSE != 0
            && speed > (UNIT / 4) as u32
            && (*m).floor != (*m).sector().floor
        {
            return;
        }
        if speed < 4096
            && p.as_ref()
                .is_none_or(|p| p.cmd.forward == 0 && p.cmd.side == 0)
        {
            if !p.is_null() {
                let body = (*p).body;
                if (150..154).any(|i| (*body).state == &raw const states[i]) {
                    P_SetMobjState(body, 149);
                }
            }
            (*m).stop();
        } else {
            (*m).mx = FixedMul((*m).mx, FRICTION);
            (*m).my = FixedMul((*m).my, FRICTION);
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_ZMovement(m: *mut Actor) {
    unsafe {
        let p = (*m).player;
        if !p.is_null() && (*m).z < (*m).floor {
            (*p).height -= (*m).floor - (*m).z;
            (*p).delta = (41 * UNIT - (*p).height) >> 3;
        }
        (*m).z = (*m).z.wrapping_add((*m).mz);
        let t = (*m).target;
        if !t.is_null() && (*m).flags & (FLOAT | SKULL_FLY | IN_FLOAT) == FLOAT {
            let distance = P_AproxDistance((*m).x - (*t).x, (*m).y - (*t).y);
            let dz = (*t).z + ((*m).height >> 1) - (*m).z;
            if dz < 0 && distance < -3 * dz {
                (*m).z -= 4 * UNIT
            } else if dz > 0 && distance < 3 * dz {
                (*m).z += 4 * UNIT
            }
        }
        if (*m).z <= (*m).floor {
            let bounce = (*m).flags & SKULL_FLY != 0;
            if gameversion >= 6 && bounce {
                (*m).mz = (*m).mz.wrapping_neg()
            }
            if (*m).mz < 0 {
                if !p.is_null() && (*m).mz < -8 * UNIT {
                    (*p).delta = (*m).mz >> 3;
                    S_StartSound(m, 34);
                }
                (*m).mz = 0;
            }
            (*m).z = (*m).floor;
            if gameversion < 6 && bounce {
                (*m).mz = (*m).mz.wrapping_neg()
            }
            if (*m).flags & (MISSILE | NO_CLIP) == MISSILE {
                return P_ExplodeMissile(m);
            }
        } else if (*m).flags & NO_GRAVITY == 0 {
            (*m).mz = if (*m).mz == 0 {
                -2 * UNIT
            } else {
                (*m).mz - UNIT
            };
        }
        if (*m).z + (*m).height > (*m).ceiling {
            (*m).mz = (*m).mz.min(0);
            (*m).z = (*m).ceiling - (*m).height;
            if (*m).flags & SKULL_FLY != 0 {
                (*m).mz = (*m).mz.wrapping_neg()
            }
            if (*m).flags & (MISSILE | NO_CLIP) == MISSILE {
                P_ExplodeMissile(m)
            }
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_MobjThinker(m: *mut Actor) {
    unsafe {
        if (*m).mx != 0 || (*m).my != 0 || (*m).flags & SKULL_FLY != 0 {
            P_XYMovement(m);
            if (*m).thinker.action.addr() == REMOVED {
                return;
            }
        }
        if (*m).z != (*m).floor || (*m).mz != 0 {
            P_ZMovement(m);
            if (*m).thinker.action.addr() == REMOVED {
                return;
            }
        }
        if (*m).tics != -1 {
            (*m).tics -= 1;
            if (*m).tics == 0 {
                P_SetMobjState(m, (*(*m).state).next);
            }
        } else if (*m).flags & COUNT_KILL != 0 && respawnmonsters != 0 {
            (*m).moves += 1;
            if (*m).moves >= 12 * 35 && leveltime & 31 == 0 && P_Random() <= 4 {
                P_NightmareRespawn(m);
            }
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_SpawnMobj(x: i32, y: i32, z: i32, kind: i32) -> *mut Actor {
    unsafe {
        let m = Z_Malloc(size_of::<Actor>() as i32, 5, null_mut());
        m.write_bytes(0, 1);
        let info = &mobjinfo[kind as usize];
        (*m).kind = kind;
        (*m).info = info;
        (*m).x = x;
        (*m).y = y;
        (*m).radius = info.radius;
        (*m).height = info.height;
        (*m).flags = info.flags;
        (*m).health = info.health;
        if gameskill != 4 {
            (*m).reaction = info.wait
        }
        (*m).last_look = P_Random() % 4;
        (*m).install(&states[info.spawn as usize]);
        P_SetThingPosition(m);
        (*m).floor = (*m).sector().floor;
        (*m).ceiling = (*m).sector().ceiling;
        (*m).z = match z {
            ON_FLOOR => (*m).floor,
            ON_CEILING => (*m).ceiling - (*m).height,
            _ => z,
        };
        (*m).thinker.action = P_MobjThinker as *const c_void;
        P_AddThinker(m);
        m
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_RemoveMobj(m: *mut Actor) {
    unsafe {
        if (*m).flags & (1 | DROPPED) == 1 && !matches!((*m).kind, 56 | 58) {
            QUEUE[HEAD as usize] = (*m).spawn;
            TIMES[HEAD as usize] = leveltime;
            HEAD = (HEAD + 1) & 127;
            if HEAD == TAIL {
                TAIL = (TAIL + 1) & 127
            }
        }
        P_UnsetThingPosition(m);
        S_StopSound(m);
        P_RemoveThinker(m);
    }
}

impl Spawn {
    fn position(self) -> (i32, i32) {
        (i32::from(self.x) * UNIT, i32::from(self.y) * UNIT)
    }
    fn facing(self) -> u32 {
        ((self.angle / 45) as u32).wrapping_mul(0x20000000)
    }

    unsafe fn lookup(self) -> i32 {
        unsafe {
            for (i, info) in mobjinfo[..].iter().enumerate() {
                if info.id == i32::from(self.kind) {
                    return i as i32;
                }
            }
            I_Error(
                c"P_SpawnMapThing: Unknown type %i at (%i, %i)".as_ptr(),
                i32::from(self.kind),
                i32::from(self.x),
                i32::from(self.y),
            )
        }
    }
    unsafe fn place(self, kind: i32) -> *mut Actor {
        let (x, y) = self.position();
        unsafe {
            let z = if mobjinfo[kind as usize].flags & HANGING != 0 {
                ON_CEILING
            } else {
                ON_FLOOR
            };
            let m = P_SpawnMobj(x, y, z, kind);
            (*m).spawn = self;
            (*m).angle = self.facing();
            m
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_NightmareRespawn(old: *mut Actor) {
    unsafe {
        let at = (*old).spawn;
        let (x, y) = at.position();
        if P_CheckPosition(old, x, y) == 0 {
            return;
        }
        S_StartSound(
            P_SpawnMobj((*old).x, (*old).y, (*old).sector().floor, 39),
            35,
        );
        S_StartSound(
            P_SpawnMobj(x, y, (**R_PointInSubsector(x, y)).floor, 39),
            35,
        );
        let m = at.place((*old).kind);
        if at.options & 8 != 0 {
            (*m).flags |= 32
        }
        (*m).reaction = 18;
        P_RemoveMobj(old);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_RespawnSpecials() {
    unsafe {
        if deathmatch != 2 || HEAD == TAIL || leveltime.wrapping_sub(TIMES[TAIL as usize]) < 30 * 35
        {
            return;
        }
        let at = QUEUE[TAIL as usize];
        let (x, y) = at.position();
        S_StartSound(
            P_SpawnMobj(x, y, (**R_PointInSubsector(x, y)).floor, 40),
            90,
        );
        at.place(at.lookup());
        TAIL = (TAIL + 1) & 127;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_SpawnPlayer(point: *const Spawn) {
    unsafe {
        let at = point.read();
        let id = i32::from(at.kind) - 1;
        if !(0..4).contains(&id) || playeringame[id as usize] == 0 {
            return;
        }
        let p = &raw mut players[id as usize];
        if (*p).life == 2 {
            G_PlayerReborn(id)
        }
        let (x, y) = at.position();
        let m = P_SpawnMobj(x, y, ON_FLOOR, 0);
        (*m).flags |= id << 26;
        (*m).angle = at.facing();
        (*m).player = p;
        (*m).health = (*p).health;
        (*p).body = m;
        (*p).life = 0;
        (*p).refire = 0;
        (*p).message = null();
        (*p).damage = 0;
        (*p).bonus = 0;
        (*p).extra = 0;
        (*p).light = 0;
        (*p).height = 41 * UNIT;
        P_SetupPsprites(p);
        if deathmatch != 0 {
            (*p).keys.fill(1)
        }
        if id == consoleplayer {
            ST_Start();
            HU_Start();
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_SpawnMapThing(point: *const Spawn) {
    unsafe {
        let at = point.read();
        match at.kind {
            11 => {
                let end = (&raw mut deathmatchstarts).cast::<Spawn>().add(10);
                if deathmatch_p < end {
                    deathmatch_p.write(at);
                    deathmatch_p = deathmatch_p.add(1);
                }
                return;
            }
            ..=0 => return,
            1..=4 => {
                playerstarts[at.kind as usize - 1] = at;
                if deathmatch == 0 {
                    P_SpawnPlayer(point)
                }
                return;
            }
            _ => {}
        }
        if netgame == 0 && at.options & 16 != 0 {
            return;
        }
        let mask = match gameskill {
            0 | 1 => 1,
            2 => 2,
            3 | 4 => 4,
            _ => return,
        };
        if at.options & mask == 0 {
            return;
        }
        let kind = at.lookup();
        let flags = mobjinfo[kind as usize].flags;
        if deathmatch != 0 && flags & NOT_DM != 0 {
            return;
        }
        if nomonsters != 0 && (kind == 18 || flags & COUNT_KILL != 0) {
            return;
        }
        let m = at.place(kind);
        if (*m).tics > 0 {
            (*m).tics = 1 + P_Random() % (*m).tics
        }
        if (*m).flags & COUNT_KILL != 0 {
            totalkills += 1
        }
        if (*m).flags & COUNT_ITEM != 0 {
            totalitems += 1
        }
        if at.options & 8 != 0 {
            (*m).flags |= 32
        }
    }
}

unsafe fn spread() -> i32 {
    unsafe {
        let first = P_Random();
        first - P_Random()
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_SpawnPuff(x: i32, y: i32, z: i32) {
    unsafe {
        let m = P_SpawnMobj(x, y, z.wrapping_add(spread() << 10), 37);
        (*m).mz = UNIT;
        (*m).shorten();
        if attackrange == 64 * UNIT {
            P_SetMobjState(m, 95);
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_SpawnBlood(x: i32, y: i32, z: i32, damage: i32) {
    unsafe {
        let m = P_SpawnMobj(x, y, z.wrapping_add(spread() << 10), 38);
        (*m).mz = 2 * UNIT;
        (*m).shorten();
        if damage <= 12 {
            P_SetMobjState(m, if damage < 9 { 92 } else { 91 });
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_CheckMissileSpawn(m: *mut Actor) {
    unsafe {
        (*m).shorten();
        (*m).x += (*m).mx >> 1;
        (*m).y += (*m).my >> 1;
        (*m).z += (*m).mz >> 1;
        if P_TryMove(m, (*m).x, (*m).y) == 0 {
            P_ExplodeMissile(m)
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_SubstNullMobj(m: *mut Actor) -> *mut Actor {
    static mut DUMMY: MaybeUninit<Actor> = MaybeUninit::zeroed();
    if !m.is_null() {
        return m;
    }
    let zero = (&raw mut DUMMY).cast::<Actor>();
    unsafe {
        (*zero).x = 0;
        (*zero).y = 0;
        (*zero).z = 0;
        (*zero).flags = 0;
    }
    zero
}

unsafe fn projectile(src: *mut Actor, kind: i32) -> *mut Actor {
    unsafe {
        let m = P_SpawnMobj((*src).x, (*src).y, (*src).z + 32 * UNIT, kind);
        let sound = (*(*m).info).greeting;
        if sound != 0 {
            S_StartSound(m, sound)
        }
        (*m).target = src;
        m
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_SpawnMissile(src: *mut Actor, dest: *mut Actor, kind: i32) -> *mut Actor {
    unsafe {
        let m = projectile(src, kind);
        let mut angle = R_PointToAngle2((*src).x, (*src).y, (*dest).x, (*dest).y);
        if (*dest).flags & SHADOW != 0 {
            angle = angle.wrapping_add((spread() as u32) << 20)
        }
        (*m).steer(angle);
        let dist = P_AproxDistance((*dest).x - (*src).x, (*dest).y - (*src).y);
        let time = (dist / (*(*m).info).speed).max(1);
        (*m).mz = ((*dest).z - (*src).z) / time;
        P_CheckMissileSpawn(m);
        m
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_SpawnPlayerMissile(src: *mut Actor, kind: i32) {
    unsafe {
        let facing = (*src).angle;
        let mut aim = (facing, 0);
        for angle in [
            facing,
            facing.wrapping_add(1 << 26),
            facing.wrapping_sub(1 << 26),
        ] {
            let slope = P_AimLineAttack(src, angle, 1024 * UNIT);
            if !linetarget.is_null() {
                aim = (angle, slope);
                break;
            }
        }
        let m = projectile(src, kind);
        (*m).steer(aim.0);
        (*m).mz = FixedMul((*(*m).info).speed, aim.1);
        P_CheckMissileSpawn(m);
    }
}
