// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{CStr, c_char, c_void};
use core::ptr::null;

type Text = *const c_char;

#[repr(C)]
struct Game {
    name: Text,
    mission: i32,
    mode: i32,
    title: Text,
}

// Both pointers refer to immutable, static C string literals.
unsafe impl Sync for Game {}

impl Game {
    const fn new(name: &'static CStr, mission: i32, mode: i32, title: &'static CStr) -> Self {
        Self {
            name: name.as_ptr(),
            mission,
            mode,
            title: title.as_ptr(),
        }
    }
    fn allowed(&self, mask: i32) -> bool {
        mask & (1 << self.mission) != 0
    }
}

static CATALOG: [Game; 14] = [
    Game::new(c"doom2.wad", 1, 2, c"Doom II"),
    Game::new(c"plutonia.wad", 3, 2, c"Final Doom: Plutonia Experiment"),
    Game::new(c"tnt.wad", 2, 2, c"Final Doom: TNT: Evilution"),
    Game::new(c"doom.wad", 0, 3, c"Doom"),
    Game::new(c"doom1.wad", 0, 0, c"Doom Shareware"),
    Game::new(c"chex.wad", 4, 0, c"Chex Quest"),
    Game::new(c"hacx.wad", 5, 2, c"Hacx"),
    Game::new(c"freedm.wad", 1, 2, c"FreeDM"),
    Game::new(c"freedoom2.wad", 1, 2, c"Freedoom: Phase 2"),
    Game::new(c"freedoom1.wad", 0, 3, c"Freedoom: Phase 1"),
    Game::new(c"heretic.wad", 6, 3, c"Heretic"),
    Game::new(c"heretic1.wad", 6, 0, c"Heretic Shareware"),
    Game::new(c"hexen.wad", 7, 2, c"Hexen"),
    Game::new(c"strife1.wad", 8, 2, c"Strife"),
];

unsafe extern "C" {
    static myargv: *const Text;
    fn M_CheckParmWithArgs(key: Text, n: i32) -> i32;
    fn DoomSearchPath(name: Text, dir: Text, paths: Text) -> Text;
    fn M_FileExists(name: Text) -> i32;
    fn M_StringDuplicate(s: Text) -> Text;
    fn DoomPathSeparator() -> i32;
    fn DoomJoin(parts: *const Text, n: usize) -> *mut c_char;
    fn strcasecmp(a: Text, b: Text) -> i32;
    fn strrchr(s: Text, c: i32) -> Text;
    fn malloc(n: usize) -> *mut c_void;
    fn free(p: *mut c_void);
    fn I_Error(msg: Text, ...) -> !;
    fn puts(msg: Text) -> i32;
    fn printf(fmt: Text, ...) -> i32;
}

static mut GAME_DIR: Text = null();

#[unsafe(no_mangle)]
unsafe extern "C" fn D_SetGameDirectory(path: Text) {
    unsafe { GAME_DIR = path };
}

unsafe fn beside(name: Text) -> Text {
    unsafe {
        if GAME_DIR.is_null() {
            return null();
        }
        let parts = [GAME_DIR, name];
        let path = DoomJoin(parts.as_ptr(), parts.len());
        if M_FileExists(path) != 0 {
            return path;
        }
        free(path.cast());
        null()
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn D_FindWADByName(name: Text) -> Text {
    unsafe {
        if *name == 0 {
            return null();
        }
        if M_FileExists(name) != 0 {
            return name;
        }
        if [47, 92, 58].iter().any(|&ch| !strrchr(name, ch).is_null()) {
            return null();
        }
        let path = beside(name);
        if path.is_null() {
            DoomSearchPath(name, c"DOOMWADDIR".as_ptr(), c"DOOMWADPATH".as_ptr())
        } else {
            path
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn D_TryFindWADByName(name: Text) -> Text {
    let path = unsafe { D_FindWADByName(name) };
    if path.is_null() { name } else { path }
}

unsafe fn identify(path: Text, mask: i32) -> i32 {
    unsafe {
        let last = strrchr(path, DoomPathSeparator());
        let name = if last.is_null() { path } else { last.add(1) };
        CATALOG
            .iter()
            .find(|game| game.allowed(mask) && strcasecmp(name, game.name) == 0)
            .map_or(9, |game| game.mission)
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn D_FindIWAD(mask: i32, mission: *mut i32) -> Text {
    unsafe {
        let pos = M_CheckParmWithArgs(c"-iwad".as_ptr(), 1);
        if pos == 0 && M_CheckParmWithArgs(c"-iwad".as_ptr(), 0) != 0 {
            I_Error(c"-iwad requires a filename".as_ptr());
        }
        if pos > 0 {
            let name = *myargv.add(pos as usize + 1);
            let path = D_FindWADByName(name);
            if path.is_null() {
                I_Error(c"IWAD file '%s' not found!".as_ptr(), name)
            }
            *mission = identify(path, mask);
            return path;
        }
        puts(c"-iwad not specified, trying a few iwad names".as_ptr());
        for game in CATALOG.iter().filter(|g| g.allowed(mask)) {
            printf(c"Trying IWAD file:%s\n".as_ptr(), game.name);
            if M_FileExists(game.name) != 0 {
                *mission = game.mission;
                return M_StringDuplicate(game.name);
            }
        }
        if !GAME_DIR.is_null() {
            for game in CATALOG.iter().filter(|g| g.allowed(mask)) {
                let path = beside(game.name);
                if !path.is_null() {
                    *mission = game.mission;
                    return path;
                }
            }
        }
        null()
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn D_FindAllIWADs(mask: i32) -> *mut *const Game {
    unsafe {
        let list = malloc((CATALOG.len() + 1) * size_of::<*const Game>()).cast::<*const Game>();
        if list.is_null() {
            I_Error(c"Cannot allocate IWAD list".as_ptr())
        }
        let mut count = 0;
        for game in &CATALOG {
            if game.allowed(mask) && M_FileExists(game.name) != 0 {
                list.add(count).write(game);
                count += 1;
            }
        }
        list.add(count).write(null());
        list
    }
}

fn lookup(mission: i32, mode: Option<i32>) -> Option<&'static Game> {
    CATALOG
        .iter()
        .find(|g| g.mission == mission && mode.is_none_or(|m| m == g.mode))
}

#[unsafe(no_mangle)]
extern "C" fn D_SaveGameIWADName(mission: i32) -> Text {
    lookup(mission, None).map_or(c"unknown.wad".as_ptr(), |g| g.name)
}
#[unsafe(no_mangle)]
extern "C" fn D_SuggestIWADName(mission: i32, mode: i32) -> Text {
    lookup(mission, Some(mode)).map_or(c"unknown.wad".as_ptr(), |g| g.name)
}
#[unsafe(no_mangle)]
extern "C" fn D_SuggestGameName(mission: i32, mode: i32) -> Text {
    lookup(mission, (mode != 4).then_some(mode)).map_or(c"Unknown game?".as_ptr(), |g| g.title)
}
