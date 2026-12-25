// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::game::{Actor, Layer, Player, State};
use core::ptr::null;

const UNIT: i32 = 65536;
const BOTTOM: i32 = 128 * UNIT;
const TOP: i32 = 32 * UNIT;
const STEP: i32 = 6 * UNIT;
const MELEE: i32 = 64 * UNIT;
const RANGE: i32 = 2048 * UNIT;
const QUARTER: u32 = 0x40000000;
const NO_CHANGE: i32 = 10;
const NO_AMMO: i32 = 5;
const CELLS: i32 = 40;
const ATTACK: i32 = 154;
const CHAIN: usize = 52;
type Action = unsafe extern "C" fn(*mut Player, *mut Layer);

#[repr(C)]
struct Weapon {
    ammo: i32,
    up: i32,
    down: i32,
    ready: i32,
    attack: i32,
    flash: i32,
}
unsafe extern "C" {
    static states: [State; 967];
    static weaponinfo: [Weapon; 9];
    static leveltime: i32;
    static gamemode: i32;
    static finesine: [i32; 10240];
    static mut linetarget: *mut Actor;
    fn P_SetMobjState(m: *mut Actor, state: i32) -> i32;
    fn P_NoiseAlert(target: *mut Actor, from: *mut Actor);
    fn S_StartSound(m: *mut Actor, id: i32);
    fn P_Random() -> i32;
    fn FixedMul(x: i32, y: i32) -> i32;
    fn R_PointToAngle2(x: i32, y: i32, x2: i32, y2: i32) -> u32;
    fn P_AimLineAttack(m: *mut Actor, angle: u32, reach: i32) -> i32;
    fn P_LineAttack(m: *mut Actor, angle: u32, reach: i32, slope: i32, power: i32);
    fn P_SpawnPlayerMissile(m: *mut Actor, kind: i32);
    fn P_SpawnMobj(x: i32, y: i32, z: i32, kind: i32) -> *mut Actor;
    fn P_DamageMobj(m: *mut Actor, inflictor: *mut Actor, source: *mut Actor, n: i32);
}
#[unsafe(export_name = "swingx")]
static mut SWING_X: i32 = 0;
#[unsafe(export_name = "swingy")]
static mut SWING_Y: i32 = 0;
#[unsafe(export_name = "bulletslope")]
static mut BULLET_SLOPE: i32 = 0;

impl Player {
    fn weapon(&self) -> &'static Weapon {
        unsafe { &weaponinfo[self.ready as usize] }
    }

    fn replacement(&self, mode: i32) -> i32 {
        let [bullets, shells, cells, rockets] = self.ammo;
        let owns = |i: usize| self.owned[i] != 0;
        if owns(5) && cells != 0 && mode != 0 {
            5
        } else if owns(8) && shells > 2 && mode == 2 {
            8
        } else if owns(3) && bullets != 0 {
            3
        } else if owns(2) && shells != 0 {
            2
        } else if bullets != 0 {
            1
        } else if owns(7) {
            7
        } else if owns(4) && rockets != 0 {
            4
        } else if owns(6) && cells > CELLS && mode != 0 {
            6
        } else {
            0
        }
    }

    fn consume(&mut self, count: i32) {
        let i = self.weapon().ammo as usize;
        if i < self.ammo.len() {
            self.ammo[i] -= count;
        } else {
            self.limits[i - self.ammo.len()] -= count;
        }
    }
}

// A state action can re-enter this function for the same layer. Avoid
// retaining mutable references across the call and re-read the state.
#[unsafe(no_mangle)]
unsafe extern "C" fn P_SetPsprite(p: *mut Player, position: i32, mut id: i32) {
    unsafe {
        let layer = &raw mut (*p).layers[position as usize];
        while id != 0 {
            let state = &states[id as usize];
            (*layer).state = state;
            (*layer).tics = state.tics;
            if state.misc1 != 0 {
                (*layer).x = state.misc1 << 16;
                (*layer).y = state.misc2 << 16;
            }
            if !state.action.is_null() {
                let run: Action = core::mem::transmute(state.action);
                run(p, layer);
            }
            if (*layer).state.is_null() || (*layer).tics != 0 {
                return;
            }
            id = (*(*layer).state).next;
        }
        (*layer).state = null();
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_CalcSwing(p: &Player) {
    unsafe {
        let angle = (117 * leveltime) as usize & 8191;
        SWING_X = FixedMul(p.bob, finesine[angle]);
        SWING_Y = FixedMul(SWING_X, finesine[(angle + 4096) & 8191]).wrapping_neg();
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_BringUpWeapon(p: *mut Player) {
    unsafe {
        if (*p).pending == NO_CHANGE {
            (*p).pending = (*p).ready;
        }
        if (*p).pending == 7 {
            S_StartSound((*p).body, 10);
        }
        let up = weaponinfo[(*p).pending as usize].up;
        (*p).pending = NO_CHANGE;
        (*p).layers[0].y = BOTTOM;
        P_SetPsprite(p, 0, up);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_DropWeapon(p: *mut Player) {
    unsafe {
        P_SetPsprite(p, 0, (*p).weapon().down);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_CheckAmmo(p: *mut Player) -> i32 {
    unsafe {
        let ammo = (*p).weapon().ammo;
        let need = match (*p).ready {
            6 => CELLS,
            8 => 2,
            _ => 1,
        };
        if ammo == NO_AMMO || (*p).ammo[ammo as usize] >= need {
            return 1;
        }
        (*p).pending = (*p).replacement(gamemode);
        P_DropWeapon(p);
        0
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_FireWeapon(p: *mut Player) {
    unsafe {
        if P_CheckAmmo(p) == 0 {
            return;
        }
        P_SetMobjState((*p).body, ATTACK);
        P_SetPsprite(p, 0, (*p).weapon().attack);
        P_NoiseAlert((*p).body, (*p).body);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn A_WeaponReady(p: *mut Player, gun: *mut Layer) {
    unsafe {
        let actor = (*p).body;
        if core::ptr::eq((*actor).state, &states[154])
            || core::ptr::eq((*actor).state, &states[155])
        {
            P_SetMobjState(actor, 149);
        }
        if (*p).ready == 7 && core::ptr::eq((*gun).state, &states[67]) {
            S_StartSound(actor, 11);
        }
        if (*p).pending != NO_CHANGE || (*p).health == 0 {
            return P_DropWeapon(p);
        }
        if (*p).cmd.buttons & 1 == 0 {
            (*p).attack = 0;
        } else if (*p).attack == 0 || !matches!((*p).ready, 4 | 6) {
            (*p).attack = 1;
            return P_FireWeapon(p);
        }
        let angle = (128 * leveltime) as usize & 8191;
        (*gun).x = UNIT + FixedMul((*p).bob, finesine[angle + 2048]);
        (*gun).y = TOP + FixedMul((*p).bob, finesine[angle & 4095]);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn A_ReFire(p: *mut Player, _: *mut Layer) {
    unsafe {
        if (*p).cmd.buttons & 1 != 0 && (*p).pending == NO_CHANGE && (*p).health != 0 {
            (*p).refire += 1;
            P_FireWeapon(p);
        } else {
            (*p).refire = 0;
            P_CheckAmmo(p);
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn A_CheckReload(p: *mut Player, _: *mut Layer) {
    unsafe {
        P_CheckAmmo(p);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn A_Lower(p: *mut Player, gun: *mut Layer) {
    unsafe {
        (*gun).y += STEP;
        if (*gun).y < BOTTOM {
            return;
        }
        if (*p).life == 1 {
            (*gun).y = BOTTOM;
        } else if (*p).health == 0 {
            P_SetPsprite(p, 0, 0);
        } else {
            (*p).ready = (*p).pending;
            P_BringUpWeapon(p);
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn A_Raise(p: *mut Player, gun: *mut Layer) {
    unsafe {
        (*gun).y -= STEP;
        if (*gun).y > TOP {
            return;
        }
        (*gun).y = TOP;
        P_SetPsprite(p, 0, (*p).weapon().ready);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn A_GunFlash(p: *mut Player, _: *mut Layer) {
    unsafe {
        P_SetMobjState((*p).body, ATTACK + 1);
        P_SetPsprite(p, 1, (*p).weapon().flash);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_SetupPsprites(p: *mut Player) {
    unsafe {
        for layer in &mut (*p).layers {
            layer.state = null();
        }
        (*p).pending = (*p).ready;
        P_BringUpWeapon(p);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_MovePsprites(p: *mut Player) {
    unsafe {
        for i in 0..2 {
            let layer = &mut (*p).layers[i];
            if layer.state.is_null() || layer.tics == -1 {
                continue;
            }
            layer.tics -= 1;
            if layer.tics == 0 {
                let next = (*layer.state).next;
                P_SetPsprite(p, i as i32, next);
            }
        }
        (*p).layers[1].x = (*p).layers[0].x;
        (*p).layers[1].y = (*p).layers[0].y;
    }
}

unsafe fn spread() -> i32 {
    unsafe {
        let first = P_Random();
        first - P_Random()
    }
}

unsafe fn strike(p: *mut Player, saw: bool) {
    unsafe {
        let m = (*p).body;
        let mut power = 2 * (P_Random() % 10 + 1);
        if !saw && (*p).powers[1] != 0 {
            power *= 10;
        }
        let angle = (*m).angle.wrapping_add_signed(spread() << 18);
        let reach = MELEE + i32::from(saw);
        let slope = P_AimLineAttack(m, angle, reach);
        P_LineAttack(m, angle, reach, slope, power);
        if linetarget.is_null() {
            if saw {
                S_StartSound(m, 12);
            }
            return;
        }
        S_StartSound(m, if saw { 13 } else { 83 });
        let facing = R_PointToAngle2((*m).x, (*m).y, (*linetarget).x, (*linetarget).y);
        if !saw {
            (*m).angle = facing;
            return;
        }
        let delta = facing.wrapping_sub((*m).angle);
        let step = QUARTER / 20;
        (*m).angle = if delta > 0x80000000 {
            if (delta as i32) < -(step as i32) {
                facing.wrapping_add(QUARTER / 21)
            } else {
                (*m).angle.wrapping_sub(step)
            }
        } else if delta > step {
            facing.wrapping_sub(QUARTER / 21)
        } else {
            (*m).angle.wrapping_add(step)
        };
        (*m).flags |= 128;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn A_Punch(p: *mut Player, _: *mut Layer) {
    unsafe {
        strike(p, false);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn A_Saw(p: *mut Player, _: *mut Layer) {
    unsafe {
        strike(p, true);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn A_FireMissile(p: *mut Player, _: *mut Layer) {
    unsafe {
        (*p).consume(1);
        P_SpawnPlayerMissile((*p).body, 33);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn A_FireBFG(p: *mut Player, _: *mut Layer) {
    unsafe {
        (*p).consume(CELLS);
        P_SpawnPlayerMissile((*p).body, 35);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn A_FirePlasma(p: *mut Player, _: *mut Layer) {
    unsafe {
        (*p).consume(1);
        P_SetPsprite(p, 1, (*p).weapon().flash + (P_Random() & 1));
        P_SpawnPlayerMissile((*p).body, 34);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_BulletSlope(m: *mut Actor) {
    unsafe {
        let angle = (*m).angle;
        for delta in [0, 1 << 26, -(1 << 26)] {
            BULLET_SLOPE = P_AimLineAttack(m, angle.wrapping_add_signed(delta), RANGE / 2);
            if !linetarget.is_null() {
                break;
            }
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_GunShot(m: *mut Actor, accurate: i32) {
    unsafe {
        let power = 5 * (P_Random() % 3 + 1);
        let mut angle = (*m).angle;
        if accurate == 0 {
            angle = angle.wrapping_add_signed(spread() << 18);
        }
        P_LineAttack(m, angle, RANGE, BULLET_SLOPE, power);
    }
}

unsafe fn rounds(p: *mut Player, count: i32, offset: i32) {
    unsafe {
        P_SetMobjState((*p).body, ATTACK + 1);
        (*p).consume(count);
        P_SetPsprite(p, 1, (*p).weapon().flash + offset);
        P_BulletSlope((*p).body);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn A_FirePistol(p: *mut Player, _: *mut Layer) {
    unsafe {
        S_StartSound((*p).body, 1);
        rounds(p, 1, 0);
        P_GunShot((*p).body, ((*p).refire == 0).into());
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn A_FireShotgun(p: *mut Player, _: *mut Layer) {
    unsafe {
        S_StartSound((*p).body, 2);
        rounds(p, 1, 0);
        for _ in 0..7 {
            P_GunShot((*p).body, 0);
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn A_FireShotgun2(p: *mut Player, _: *mut Layer) {
    unsafe {
        S_StartSound((*p).body, 4);
        rounds(p, 2, 0);
        for _ in 0..20 {
            let power = 5 * (P_Random() % 3 + 1);
            let angle = (*(*p).body).angle.wrapping_add_signed(spread() << 19);
            let pitch = BULLET_SLOPE + (spread() << 5);
            P_LineAttack((*p).body, angle, RANGE, pitch, power);
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn A_FireCGun(p: *mut Player, gun: *mut Layer) {
    unsafe {
        S_StartSound((*p).body, 1);
        if (*p).ammo[(*p).weapon().ammo as usize] == 0 {
            return;
        }
        let offset = (*gun).state.offset_from(&states[CHAIN]) as i32;
        rounds(p, 1, offset);
        P_GunShot((*p).body, ((*p).refire == 0).into());
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn A_Light0(p: *mut Player, _: *mut Layer) {
    unsafe {
        (*p).extra = 0;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn A_Light1(p: *mut Player, _: *mut Layer) {
    unsafe {
        (*p).extra = 1;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn A_Light2(p: *mut Player, _: *mut Layer) {
    unsafe {
        (*p).extra = 2;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn A_BFGsound(p: *mut Player, _: *mut Layer) {
    unsafe {
        S_StartSound((*p).body, 9);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn A_BFGSpray(m: *mut Actor) {
    unsafe {
        let source = (*m).target;
        for i in 0..40 {
            let angle = (*m)
                .angle
                .wrapping_sub(QUARTER / 2)
                .wrapping_add(QUARTER / 40 * i);
            P_AimLineAttack(source, angle, RANGE / 2);
            let t = linetarget;
            if t.is_null() {
                continue;
            }
            P_SpawnMobj((*t).x, (*t).y, (*t).z + ((*t).height >> 2), 42);
            let power = (0..15).map(|_| (P_Random() & 7) + 1).sum();
            P_DamageMobj(t, source, source, power);
        }
    }
}
