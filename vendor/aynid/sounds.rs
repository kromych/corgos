// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{CStr, c_char, c_void};
use core::ptr::{null, null_mut};

#[repr(C)]
pub(crate) struct Song {
    pub name: *const c_char,
    pub lump: i32,
    pub data: *mut c_void,
    pub handle: *mut c_void,
}

const SILENCE: Song = Song {
    name: null(),
    lump: 0,
    data: null_mut(),
    handle: null_mut(),
};

const fn song(name: &'static CStr) -> Song {
    Song {
        name: name.as_ptr(),
        ..SILENCE
    }
}

#[repr(C)]
pub(crate) struct Sound {
    tag: *const c_char,
    pub name: [u8; 9],
    pub priority: i32,
    pub link: *mut Sound,
    pitch: i32,
    pub volume: i32,
    pub usefulness: i32,
    pub lump: i32,
    channels: i32,
    driver: *mut c_void,
}

const fn fx(name: &[u8], priority: i32) -> Sound {
    let mut bytes = [0; 9];
    assert!(name.len() < bytes.len());
    let mut i = 0;
    while i < name.len() {
        bytes[i] = name[i];
        i += 1;
    }
    Sound {
        tag: null(),
        name: bytes,
        priority,
        link: null_mut(),
        pitch: -1,
        volume: -1,
        usefulness: 0,
        lump: 0,
        channels: -1,
        driver: null_mut(),
    }
}

// Music and effect indices are part of the engine ABI.
#[unsafe(export_name = "S_music")]
#[rustfmt::skip]
pub(crate) static mut MUSIC: [Song; 68] = [
    SILENCE,
    song(c"e1m1"), song(c"e1m2"), song(c"e1m3"), song(c"e1m4"), song(c"e1m5"),
    song(c"e1m6"), song(c"e1m7"), song(c"e1m8"), song(c"e1m9"),
    song(c"e2m1"), song(c"e2m2"), song(c"e2m3"), song(c"e2m4"), song(c"e2m5"),
    song(c"e2m6"), song(c"e2m7"), song(c"e2m8"), song(c"e2m9"),
    song(c"e3m1"), song(c"e3m2"), song(c"e3m3"), song(c"e3m4"), song(c"e3m5"),
    song(c"e3m6"), song(c"e3m7"), song(c"e3m8"), song(c"e3m9"),
    song(c"inter"), song(c"intro"), song(c"bunny"), song(c"victor"), song(c"introa"),
    song(c"runnin"), song(c"stalks"), song(c"countd"), song(c"betwee"), song(c"doom"),
    song(c"the_da"), song(c"shawn"), song(c"ddtblu"), song(c"in_cit"), song(c"dead"),
    song(c"stlks2"), song(c"theda2"), song(c"doom2"), song(c"ddtbl2"), song(c"runni2"),
    song(c"dead2"), song(c"stlks3"), song(c"romero"), song(c"shawn2"), song(c"messag"),
    song(c"count2"), song(c"ddtbl3"), song(c"ampie"), song(c"theda3"), song(c"adrian"),
    song(c"messg2"), song(c"romer2"), song(c"tense"), song(c"shawn3"), song(c"openin"),
    song(c"evil"), song(c"ultima"), song(c"read_m"), song(c"dm2ttl"), song(c"dm2int"),
];

#[unsafe(export_name = "S_sfx")]
#[rustfmt::skip]
pub(crate) static mut EFFECTS: [Sound; 109] = [
    fx(b"none", 0), fx(b"pistol", 64), fx(b"shotgn", 64), fx(b"sgcock", 64),
    fx(b"dshtgn", 64), fx(b"dbopn", 64), fx(b"dbcls", 64), fx(b"dbload", 64),
    fx(b"plasma", 64), fx(b"bfg", 64), fx(b"sawup", 64), fx(b"sawidl", 118),
    fx(b"sawful", 64), fx(b"sawhit", 64), fx(b"rlaunc", 64), fx(b"rxplod", 70),
    fx(b"firsht", 70), fx(b"firxpl", 70), fx(b"pstart", 100), fx(b"pstop", 100),
    fx(b"doropn", 100), fx(b"dorcls", 100), fx(b"stnmov", 119), fx(b"swtchn", 78),
    fx(b"swtchx", 78), fx(b"plpain", 96), fx(b"dmpain", 96), fx(b"popain", 96),
    fx(b"vipain", 96), fx(b"mnpain", 96), fx(b"pepain", 96), fx(b"slop", 78),
    fx(b"itemup", 78), fx(b"wpnup", 78), fx(b"oof", 96), fx(b"telept", 32),
    fx(b"posit1", 98), fx(b"posit2", 98), fx(b"posit3", 98), fx(b"bgsit1", 98),
    fx(b"bgsit2", 98), fx(b"sgtsit", 98), fx(b"cacsit", 98), fx(b"brssit", 94),
    fx(b"cybsit", 92), fx(b"spisit", 90), fx(b"bspsit", 90), fx(b"kntsit", 90),
    fx(b"vilsit", 90), fx(b"mansit", 90), fx(b"pesit", 90), fx(b"sklatk", 70),
    fx(b"sgtatk", 70), fx(b"skepch", 70), fx(b"vilatk", 70), fx(b"claw", 70),
    fx(b"skeswg", 70), fx(b"pldeth", 32), fx(b"pdiehi", 32), fx(b"podth1", 70),
    fx(b"podth2", 70), fx(b"podth3", 70), fx(b"bgdth1", 70), fx(b"bgdth2", 70),
    fx(b"sgtdth", 70), fx(b"cacdth", 70), fx(b"skldth", 70), fx(b"brsdth", 32),
    fx(b"cybdth", 32), fx(b"spidth", 32), fx(b"bspdth", 32), fx(b"vildth", 32),
    fx(b"kntdth", 32), fx(b"pedth", 32), fx(b"skedth", 32), fx(b"posact", 120),
    fx(b"bgact", 120), fx(b"dmact", 120), fx(b"bspact", 100), fx(b"bspwlk", 100),
    fx(b"vilact", 100), fx(b"noway", 78), fx(b"barexp", 60), fx(b"punch", 64),
    fx(b"hoof", 70), fx(b"metal", 70),
    Sound {
        // Taking a raw pointer to the pistol entry leaves the array unborrowed.
        link: unsafe { &raw mut EFFECTS[1] },
        pitch: 150,
        volume: 0,
        ..fx(b"chgun", 64)
    },
    fx(b"tink", 60),
    fx(b"bdopn", 100), fx(b"bdcls", 100), fx(b"itmbk", 100), fx(b"flame", 32),
    fx(b"flamst", 32), fx(b"getpow", 60), fx(b"bospit", 70), fx(b"boscub", 70),
    fx(b"bossit", 70), fx(b"bospn", 70), fx(b"bosdth", 70), fx(b"manatk", 70),
    fx(b"mandth", 70), fx(b"sssit", 70), fx(b"ssdth", 70), fx(b"keenpn", 70),
    fx(b"keendt", 70), fx(b"skeact", 70), fx(b"skesit", 70), fx(b"skeatk", 70),
    fx(b"radio", 60),
];
