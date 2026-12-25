// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{CStr, c_char};

const DOOM: i32 = 0;
const DOOM2: i32 = 1;
const TNT: i32 = 2;
const PLUTONIA: i32 = 3;
const CHEX: i32 = 4;
const HACX: i32 = 5;
const HERETIC: i32 = 6;
const HEXEN: i32 = 7;
const STRIFE: i32 = 8;

const SHAREWARE: i32 = 0;
const REGISTERED: i32 = 1;
const COMMERCIAL: i32 = 2;
const RETAIL: i32 = 3;

fn maps(mission: i32, mode: i32, episode: i32) -> i32 {
    match (mission, mode, episode) {
        (DOOM | HERETIC, SHAREWARE, 1) => 9,
        (DOOM | HERETIC, REGISTERED, 1..=3) => 9,
        (DOOM | HERETIC, RETAIL, 1..=4) => 9,
        (HERETIC, REGISTERED, 4) => 1,
        (HERETIC, RETAIL, 5) => 9,
        (HERETIC, RETAIL, 6) => 3,
        (CHEX, SHAREWARE, 1) => 5,
        (DOOM2 | TNT | PLUTONIA | HACX, COMMERCIAL, 1) => 32,
        (HEXEN, COMMERCIAL, 1) => 60,
        (STRIFE, COMMERCIAL, 1) => 34,
        _ => 0,
    }
}

#[unsafe(export_name = "D_ValidGameMode")]
pub extern "C" fn valid_mode(mission: i32, mode: i32) -> i32 {
    i32::from(maps(mission, mode, 1) > 0)
}

#[unsafe(export_name = "D_ValidEpisodeMap")]
pub extern "C" fn valid_map(mission: i32, mode: i32, episode: i32, map: i32) -> i32 {
    i32::from((1..=maps(mission, mode, episode)).contains(&map))
}

#[unsafe(export_name = "D_GetNumEpisodes")]
pub extern "C" fn episodes(mission: i32, mode: i32) -> i32 {
    let mut n = 0;
    while maps(mission, mode, n + 1) != 0 {
        n += 1;
    }
    n
}

#[unsafe(export_name = "D_ValidGameVersion")]
pub extern "C" fn valid_version(mission: i32, version: i32) -> i32 {
    i32::from(matches!(
        (mission, version),
        (DOOM..=HACX, 4..=9) | (HERETIC, 10) | (HEXEN, 11) | (STRIFE, 12 | 13)
    ))
}

#[unsafe(export_name = "D_IsEpisodeMap")]
pub extern "C" fn episodic(mission: i32) -> i32 {
    i32::from(matches!(mission, DOOM | HERETIC | CHEX))
}

#[unsafe(export_name = "D_GameMissionString")]
pub extern "C" fn name(mission: i32) -> *const c_char {
    const NAMES: [&CStr; 9] = [
        c"doom",
        c"doom2",
        c"tnt",
        c"plutonia",
        c"chex",
        c"hacx",
        c"heretic",
        c"hexen",
        c"strife",
    ];
    NAMES
        .get(mission as usize)
        .copied()
        .unwrap_or(c"none")
        .as_ptr()
}

// The executable starts in the alternate Final Doom mode until IWAD detection.
#[unsafe(export_name = "gamemode")]
pub static mut MODE: i32 = 4;
#[unsafe(export_name = "gamemission")]
pub static mut MISSION: i32 = DOOM;
#[unsafe(export_name = "gameversion")]
pub static mut VERSION: i32 = 8;
#[unsafe(export_name = "gamedescription")]
pub static mut DESCRIPTION: *mut c_char = core::ptr::null_mut();
#[unsafe(export_name = "modifiedgame")]
pub static mut MODIFIED: i32 = 0;
