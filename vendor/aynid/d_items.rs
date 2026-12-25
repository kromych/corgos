// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

#[repr(i32)]
enum Ammo {
    Clip,
    Shell,
    Cell,
    Rocket,
    Unlimited = 5,
}

#[repr(C)]
struct Weapon {
    ammo: Ammo,
    up: i32,
    down: i32,
    ready: i32,
    attack: i32,
    flash: i32,
}

impl Weapon {
    // The chainsaw alone has two idle frames before the lowering sequence.
    const fn new(ammo: Ammo, ready: i32, down: i32, flash: i32) -> Self {
        Self {
            ammo,
            up: down + 1,
            down,
            ready,
            attack: down + 2,
            flash,
        }
    }
}

use Ammo::*;
#[unsafe(export_name = "weaponinfo")]
static mut WEAPONS: [Weapon; 9] = [
    Weapon::new(Unlimited, 2, 3, 0),   // fist
    Weapon::new(Clip, 10, 11, 17),     // pistol
    Weapon::new(Shell, 18, 19, 30),    // shotgun
    Weapon::new(Clip, 49, 50, 55),     // chaingun
    Weapon::new(Rocket, 57, 58, 63),   // launcher
    Weapon::new(Cell, 74, 75, 79),     // plasma
    Weapon::new(Cell, 81, 82, 88),     // BFG
    Weapon::new(Unlimited, 67, 69, 0), // chainsaw
    Weapon::new(Shell, 32, 33, 47),    // super shotgun
];
