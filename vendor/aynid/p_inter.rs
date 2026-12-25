// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::game::{Actor, Player, State};
use core::ffi::c_char;
use core::ptr::null_mut;

const UNIT: i32 = 65536;
const BONUS: i32 = 6;
const SHOOTABLE: i32 = 4;
const DROPPED: i32 = 0x20000;
const SHADOW: i32 = 0x40000;
const COUNT_KILL: i32 = 0x400000;
const COUNT_ITEM: i32 = 0x800000;
const SKULL_FLY: i32 = 0x1000000;
type Text = *const c_char;
#[repr(C)]
struct Sector {
    heights: [i32; 2],
    flats: [i16; 2],
    light: i16,
    special: i16,
}
#[repr(C)]
struct Weapon {
    ammo: i32,
    states: [i32; 5],
}
unsafe extern "C" {
    static mut players: [Player; 4];
    static weaponinfo: [Weapon; 9];
    static states: [State; 967];
    static finesine: [i32; 10240];
    static DoomPickupText: [Text; 40];
    static gameskill: i32;
    static gamemode: i32;
    static gameversion: i32;
    static netgame: i32;
    static deathmatch: i32;
    static consoleplayer: i32;
    static automapactive: i32;
    fn S_StartSound(origin: *mut Actor, id: i32);
    fn P_SetMobjState(m: *mut Actor, state: i32) -> i32;
    fn P_SpawnMobj(x: i32, y: i32, z: i32, kind: i32) -> *mut Actor;
    fn P_RemoveMobj(m: *mut Actor);
    fn P_DropWeapon(p: *mut Player);
    fn P_Random() -> i32;
    fn R_PointToAngle2(x: i32, y: i32, x2: i32, y2: i32) -> u32;
    fn FixedMul(x: i32, y: i32) -> i32;
    fn I_Tactile(on: i32, off: i32, power: i32);
    fn AM_Stop();
    fn I_Error(format: Text, ...) -> !;
}

#[unsafe(export_name = "maxammo")]
static mut LIMITS: [i32; 4] = [200, 50, 300, 50];
#[unsafe(export_name = "clipammo")]
static mut SIZES: [i32; 4] = [10, 4, 20, 1];

unsafe fn local(p: *const Player) -> bool {
    unsafe { core::ptr::eq(p, &raw const players[consoleplayer as usize]) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_GiveAmmo(p: &mut Player, kind: i32, clips: i32) -> i32 {
    unsafe {
        if kind == 5 {
            return 0;
        }
        if !(0..4).contains(&kind) {
            I_Error(c"P_GiveAmmo: bad type %i".as_ptr(), kind);
        }
        let i = kind as usize;
        let old = p.ammo[i];
        if old == p.limits[i] {
            return 0;
        }
        let mut n = if clips == 0 {
            SIZES[i] / 2
        } else {
            clips * SIZES[i]
        };
        if matches!(gameskill, 0 | 4) {
            n *= 2;
        }
        p.ammo[i] = (old + n).min(p.limits[i]);
        if old == 0 {
            p.pending = match kind {
                0 if p.ready == 0 => {
                    if p.owned[3] != 0 {
                        3
                    } else {
                        1
                    }
                }
                1 if p.ready <= 1 && p.owned[2] != 0 => 2,
                2 if p.ready <= 1 && p.owned[5] != 0 => 5,
                3 if p.ready == 0 && p.owned[4] != 0 => 4,
                _ => p.pending,
            };
        }
        1
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_GiveWeapon(p: &mut Player, weapon: i32, dropped: i32) -> i32 {
    unsafe {
        let i = weapon as usize;
        let fuel = weaponinfo[i].ammo;
        if netgame != 0 && deathmatch != 2 && dropped == 0 {
            if p.owned[i] != 0 {
                return 0;
            }
            p.bonus += BONUS;
            p.owned[i] = 1;
            P_GiveAmmo(p, fuel, if deathmatch != 0 { 5 } else { 2 });
            p.pending = weapon;
            if local(p) {
                S_StartSound(null_mut(), 33);
            }
            // Keep the weapon on the map for other players.
            return 0;
        }
        let more = P_GiveAmmo(p, fuel, if dropped != 0 { 1 } else { 2 });
        if p.owned[i] != 0 {
            return more;
        }
        p.owned[i] = 1;
        p.pending = weapon;
        1
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_GiveBody(p: &mut Player, n: i32) -> i32 {
    if p.health >= 100 {
        return 0;
    }
    p.health = (p.health + n).min(100);
    unsafe {
        (*p.body).health = p.health;
    }
    1
}

#[unsafe(no_mangle)]
extern "C" fn P_GiveArmor(p: &mut Player, kind: i32) -> i32 {
    if p.armor >= kind * 100 {
        return 0;
    }
    p.protection = kind;
    p.armor = kind * 100;
    1
}
#[unsafe(no_mangle)]
extern "C" fn P_GiveCard(p: &mut Player, key: i32) {
    let slot = &mut p.keys[key as usize];
    if *slot == 0 {
        p.bonus = BONUS;
        *slot = 1;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn P_GivePower(p: &mut Player, power: i32) -> i32 {
    p.powers[power as usize] = match power {
        0 => 30 * 35,
        1 => {
            unsafe {
                P_GiveBody(p, 100);
            }
            1
        }
        2 => {
            unsafe {
                (*p.body).flags |= SHADOW;
            }
            60 * 35
        }
        3 => 60 * 35,
        4 if p.powers[4] == 0 => 1,
        5 => 120 * 35,
        _ => return 0,
    };
    1
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_TouchSpecialThing(item: *mut Actor, m: *mut Actor) {
    unsafe {
        let dz = (*item).z - (*m).z;
        if dz > (*m).height || dz < -8 * UNIT || (*m).health <= 0 {
            return;
        }
        let Some(p) = (*m).player.as_mut() else {
            return;
        };
        let s = (*item).sprite;
        let dropped = (*item).flags & DROPPED != 0;
        let mut sound = 32;
        let mut message = Some((s - 55) as usize);
        match s {
            55 | 56 => {
                if P_GiveArmor(p, s - 54) == 0 {
                    return;
                }
            }
            60 | 70 => {
                p.health = (p.health + if s == 60 { 1 } else { 100 }).min(200);
                (*p.body).health = p.health;
                if s == 70 {
                    sound = 93;
                }
            }
            61 => {
                p.armor = (p.armor + 1).min(200);
                if p.protection == 0 {
                    p.protection = 1;
                }
            }
            62..=67 => {
                let key = [0, 2, 1, 3, 5, 4][(s - 62) as usize];
                if p.keys[key as usize] == 0 {
                    p.message = DoomPickupText[(s - 55) as usize];
                }
                P_GiveCard(p, key);
                if netgame != 0 {
                    return;
                }
                message = None;
            }
            68 | 69 => {
                if P_GiveBody(p, if s == 68 { 10 } else { 25 }) == 0 {
                    return;
                }
                if s == 69 && p.health < 25 {
                    message = Some(39);
                }
            }
            74 => {
                if gamemode != 2 {
                    return;
                }
                p.health = 200;
                (*p.body).health = 200;
                P_GiveArmor(p, 2);
                sound = 93;
            }
            71..=73 | 75..=77 => {
                if P_GivePower(p, if s < 74 { s - 71 } else { s - 72 }) == 0 {
                    return;
                }
                if s == 72 && p.ready != 0 {
                    p.pending = 0;
                }
                sound = 93;
            }
            78..=85 => {
                let kind = [0, 3, 2, 1][(s - 78) as usize / 2];
                let clips = if s == 78 && dropped {
                    0
                } else if s % 2 == 0 {
                    1
                } else {
                    5
                };
                if P_GiveAmmo(p, kind, clips) == 0 {
                    return;
                }
            }
            86 => {
                if p.backpack == 0 {
                    for limit in &mut p.limits {
                        *limit *= 2;
                    }
                    p.backpack = 1;
                }
                for i in 0..4 {
                    P_GiveAmmo(p, i, 1);
                }
            }
            87..=93 => {
                let gun = [6, 3, 7, 4, 5, 2, 8][(s - 87) as usize];
                let found = dropped && matches!(s, 88 | 92 | 93);
                if P_GiveWeapon(p, gun, found.into()) == 0 {
                    return;
                }
                sound = 33;
            }
            _ => I_Error(c"P_SpecialThing: Unknown gettable thing".as_ptr()),
        }
        if let Some(i) = message {
            p.message = DoomPickupText[i];
        }
        if (*item).flags & COUNT_ITEM != 0 {
            p.items += 1;
        }
        P_RemoveMobj(item);
        p.bonus += BONUS;
        if local(p) {
            S_StartSound(null_mut(), sound);
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_KillMobj(source: *mut Actor, t: *mut Actor) {
    unsafe {
        (*t).flags &= !(SHOOTABLE | 0x4000 | SKULL_FLY);
        if (*t).kind != 18 {
            (*t).flags &= !512;
        }
        (*t).flags |= 0x100000 | 0x400;
        (*t).height >>= 2;
        let counts = (*t).flags & COUNT_KILL != 0;
        let victim = (*t).player;
        let killer = source.as_ref().map_or(null_mut(), |m| m.player);
        if !killer.is_null() {
            if counts {
                (*killer).kills += 1;
            }
            if !victim.is_null() {
                let i = victim.offset_from(&raw mut players[0]);
                (*killer).frags[i as usize] += 1;
            }
        } else if netgame == 0 && counts {
            players[0].kills += 1;
        }
        if !victim.is_null() {
            if source.is_null() {
                let i = victim.offset_from(&raw mut players[0]);
                (*victim).frags[i as usize] += 1;
            }
            (*t).flags &= !2;
            (*victim).life = 1;
            P_DropWeapon(victim);
            if local(victim) && automapactive != 0 {
                AM_Stop();
            }
        }
        let info = &*(*t).info;
        let extreme = (*t).health < -info.health && info.extreme != 0;
        P_SetMobjState(t, if extreme { info.extreme } else { info.death });
        (*t).tics = ((*t).tics - (P_Random() & 3)).max(1);
        if gameversion == 9 {
            return;
        }
        let kind = match (*t).kind {
            1 | 23 => 63,
            2 => 77,
            10 => 73,
            _ => return,
        };
        let item = P_SpawnMobj((*t).x, (*t).y, i32::MIN, kind);
        (*item).flags |= DROPPED;
    }
}

unsafe fn knockback(t: *mut Actor, from: *mut Actor, source: *mut Actor, amount: i32) {
    unsafe {
        if (*t).flags & 0x1000 != 0 {
            return;
        }
        if let Some(p) = source.as_ref().and_then(|m| m.player.as_ref())
            && p.ready == 7
        {
            return;
        }
        let mut angle = R_PointToAngle2((*from).x, (*from).y, (*t).x, (*t).y);
        let mut thrust = amount.wrapping_mul((UNIT / 8) * 100) / (*(*t).info).mass;
        if amount < 40
            && amount > (*t).health
            && (*t).z - (*from).z > 64 * UNIT
            && P_Random() & 1 != 0
        {
            angle = angle.wrapping_add(0x80000000);
            thrust *= 4;
        }
        let i = (angle >> 19) as usize;
        (*t).mx += FixedMul(thrust, finesine[i + 2048]);
        (*t).my += FixedMul(thrust, finesine[i]);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_DamageMobj(
    t: *mut Actor,
    inflictor: *mut Actor,
    source: *mut Actor,
    mut amount: i32,
) {
    unsafe {
        if (*t).flags & SHOOTABLE == 0 || (*t).health <= 0 {
            return;
        }
        if (*t).flags & SKULL_FLY != 0 {
            (*t).mx = 0;
            (*t).my = 0;
            (*t).mz = 0;
        }
        if !(*t).player.is_null() && gameskill == 0 {
            amount >>= 1;
        }
        if !inflictor.is_null() {
            knockback(t, inflictor, source, amount);
        }
        if let Some(p) = (*t).player.as_mut() {
            let room = *(*t).subsector.cast::<*const Sector>();
            if (*room).special == 11 && amount >= (*t).health {
                amount = (*t).health - 1;
            }
            if amount < 1000 && (p.cheats & 2 != 0 || p.powers[0] != 0) {
                return;
            }
            if p.protection != 0 {
                let saved = p.armor.min(amount / if p.protection == 1 { 3 } else { 2 });
                if p.armor == saved {
                    p.protection = 0;
                }
                p.armor -= saved;
                amount -= saved;
            }
            p.health = (p.health - amount).max(0);
            p.attacker = source;
            p.damage = (p.damage + amount).min(100);
            if local(p) {
                I_Tactile(40, 10, 40 + 2 * amount.min(100));
            }
        }
        (*t).health -= amount;
        if (*t).health <= 0 {
            return P_KillMobj(source, t);
        }
        let info = &*(*t).info;
        if P_Random() < info.chance && (*t).flags & SKULL_FLY == 0 {
            (*t).flags |= 64;
            P_SetMobjState(t, info.pain);
        }
        (*t).reaction = 0;
        if ((*t).threshold == 0 || (*t).kind == 3)
            && !source.is_null()
            && source != t
            && (*source).kind != 3
        {
            (*t).target = source;
            (*t).threshold = 100;
            if core::ptr::eq((*t).state, &states[info.spawn as usize]) && info.see != 0 {
                P_SetMobjState(t, info.see);
            }
        }
    }
}
