// Copyright (C) 1993-1996 Id Software, Inc., 1993-2008 Raven Software,
// 2005-2014 Simon Howard. SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{CStr, c_char, c_void};
use core::ptr::{null, null_mut};

type Text = *const c_char;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Number,
    Key,
    Real,
    String,
}
use Kind::*;

// Device-specific settings are known even when the device is absent.
// The parallel binding array is the only mutable part of the registry.
const GROUPS: &[(Kind, &[u8])] = &[
    (Number, b"mouse_sensitivity sfx_volume music_volume show_talk voice_volume show_messages"),
    (Number, b"use_mouse mouseb_fire mouseb_strafe mouseb_forward mouseb_jump use_joystick"),
    (Number, b"joyb_fire joyb_strafe joyb_use joyb_speed joyb_jump screenblocks screensize detaillevel"),
    (Number, b"snd_channels snd_musicdevice snd_sfxdevice snd_sbport snd_sbirq snd_sbdma snd_mport"),
    (Number, b"usegamma messageson comport graphical_startup autoadjust_video_settings fullscreen"),
    (Number, b"aspect_ratio_correct startup_delay screen_width screen_height screen_bpp grabmouse novert"),
    (Number, b"mouse_threshold snd_samplerate snd_cachesize snd_maxslicetime_ms show_endoom png_screenshots"),
    (Number, b"vanilla_savegame_limit vanilla_demo_limit vanilla_keyboard_mapping joystick_index"),
    (Number, b"joystick_x_axis joystick_x_invert joystick_y_axis joystick_y_invert joystick_strafe_axis joystick_strafe_invert"),
    (Number, b"joystick_physical_button0 joystick_physical_button1 joystick_physical_button2 joystick_physical_button3"),
    (Number, b"joystick_physical_button4 joystick_physical_button5 joystick_physical_button6 joystick_physical_button7"),
    (Number, b"joystick_physical_button8 joystick_physical_button9 joyb_strafeleft joyb_straferight joyb_menu_activate"),
    (Number, b"joyb_prevweapon joyb_nextweapon mouseb_strafeleft mouseb_straferight mouseb_use mouseb_backward"),
    (Number, b"mouseb_prevweapon mouseb_nextweapon dclick_use opl_io_port"),
    (String, b"savedir back_flat nickname chatmacro0 chatmacro1 chatmacro2 chatmacro3 chatmacro4"),
    (String, b"chatmacro5 chatmacro6 chatmacro7 chatmacro8 chatmacro9 snd_musiccmd video_driver window_position"),
    (Real, b"mouse_acceleration"),
    (Key, b"key_right key_left key_up key_down key_strafeleft key_straferight key_useHealth key_jump"),
    (Key, b"key_flyup key_flydown key_flycenter key_lookup key_lookdown key_lookcenter key_invquery key_mission"),
    (Key, b"key_invPop key_invKey key_invHome key_invEnd key_invleft key_invright key_invLeft key_invRight"),
    (Key, b"key_useartifact key_invUse key_invDrop key_lookUp key_lookDown key_fire key_use key_strafe key_speed"),
    (Key, b"key_pause key_menu_activate key_menu_up key_menu_down key_menu_left key_menu_right key_menu_back"),
    (Key, b"key_menu_forward key_menu_confirm key_menu_abort key_menu_help key_menu_save key_menu_load"),
    (Key, b"key_menu_volume key_menu_detail key_menu_qsave key_menu_endgame key_menu_messages key_menu_qload"),
    (Key, b"key_menu_quit key_menu_gamma key_spy key_menu_incscreen key_menu_decscreen key_menu_screenshot"),
    (Key, b"key_map_toggle key_map_north key_map_south key_map_east key_map_west key_map_zoomin key_map_zoomout"),
    (Key, b"key_map_maxzoom key_map_follow key_map_grid key_map_mark key_map_clearmark"),
    (Key, b"key_weapon1 key_weapon2 key_weapon3 key_weapon4 key_weapon5 key_weapon6 key_weapon7 key_weapon8"),
    (Key, b"key_prevweapon key_nextweapon key_arti_all key_arti_health key_arti_poisonbag key_arti_blastradius"),
    (Key, b"key_arti_teleport key_arti_teleportother key_arti_egg key_arti_invulnerability key_message_refresh"),
    (Key, b"key_demo_quit key_multi_msg key_multi_msgplayer1 key_multi_msgplayer2 key_multi_msgplayer3"),
    (Key, b"key_multi_msgplayer4 key_multi_msgplayer5 key_multi_msgplayer6 key_multi_msgplayer7 key_multi_msgplayer8"),
];
const COUNT: usize = {
    let mut i = 0;
    let mut count = GROUPS.len();
    while i < GROUPS.len() {
        let mut j = 0;
        let words = GROUPS[i].1;
        while j < words.len() {
            if words[j] == b' ' {
                count += 1;
            }
            j += 1;
        }
        i += 1;
    }
    count
};
static mut BINDINGS: [*mut c_void; COUNT] = [null_mut(); COUNT];

#[rustfmt::skip]
const SCAN: [u8; 128] = [
    0, 27, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0', b'-', b'=', 127, 9,
    b'q', b'w', b'e', b'r', b't', b'y', b'u', b'i', b'o', b'p', b'[', b']', 13, 0x9d, b'a', b's',
    b'd', b'f', b'g', b'h', b'j', b'k', b'l', b';', 39, 96, 0xb6, 92, b'z', b'x', b'c', b'v',
    b'b', b'n', b'm', b',', b'.', b'/', 0xb6, b'*', 0xb8, 32, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xff, 0xc6, 0xc7, 0xad, 0xc9, b'-', 0xac, b'5', 0xae, b'+', 0xcf,
    0xaf, 0xd1, 0xd2, 0xd3, 0, 0, 0, 0xd7, 0xd8, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xd9, 0,
];

unsafe extern "C" {
    fn I_Error(fmt: Text, ...) -> !;
    fn atof(text: Text) -> f64;
    fn DoomScanInt(text: Text, fmt: Text, n: *mut i32) -> i32;
    fn M_StringDuplicate(text: Text) -> Text;
    fn DoomPathSeparator() -> i32;
    fn DoomJoin(parts: *const Text, count: usize) -> Text;
    fn M_MakeDirectory(path: Text);
    fn M_CheckParmWithArgs(name: Text, n: i32) -> i32;
    static myargv: *const Text;
    fn malloc(n: usize) -> *mut c_void;
    fn DoomPreferencesPath() -> Text;
    fn DoomSaveDirectory(name: Text) -> Text;
    static mut vanilla_savegame_limit: i32;
    fn printf(fmt: Text, ...) -> i32;
}

unsafe fn lookup(name: Text) -> (Kind, *mut *mut c_void) {
    unsafe {
        let key = CStr::from_ptr(name).to_bytes();
        let mut slot = (&raw mut BINDINGS).cast::<*mut c_void>();
        for &(kind, group) in GROUPS {
            for word in group.split(|&c| c == b' ') {
                if word == key {
                    return (kind, slot);
                }
                slot = slot.add(1);
            }
        }
        I_Error(c"Unknown configuration variable: '%s'".as_ptr(), name)
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn M_BindVariable(name: Text, address: *mut c_void) {
    unsafe {
        *lookup(name).1 = address;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn M_SetVariable(name: Text, value: Text) -> i32 {
    unsafe {
        let (kind, slot) = lookup(name);
        let p = *slot;
        if p.is_null() {
            return 0;
        }
        match kind {
            String => *p.cast::<Text>() = M_StringDuplicate(value),
            Real => *p.cast::<f32>() = atof(value) as f32,
            Key | Number => {
                let mut n = 0;
                if CStr::from_ptr(value).to_bytes().starts_with(b"0x") {
                    DoomScanInt(value.add(2), c"%x".as_ptr(), &mut n);
                } else {
                    DoomScanInt(value, c"%i".as_ptr(), &mut n);
                }
                if kind == Key {
                    n = SCAN.get(n as usize).copied().unwrap_or(0).into();
                }
                *p.cast::<i32>() = n;
            }
        }
        1
    }
}

unsafe fn get<T: Copy>(name: Text, expected: Kind) -> Option<T> {
    unsafe {
        let (kind, slot) = lookup(name);
        if kind != expected {
            return None;
        }
        (*slot).cast::<T>().as_ref().copied()
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn M_GetIntVariable(name: Text) -> i32 {
    unsafe { get(name, Number).unwrap_or(0) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_GetFloatVariable(name: Text) -> f32 {
    unsafe { get(name, Real).unwrap_or(0.0) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn M_GetStrVariable(name: Text) -> Text {
    unsafe { get(name, String).unwrap_or(null()) }
}

#[unsafe(export_name = "configdir")]
static mut CONFIG_DIR: Text = null();
static mut MAIN_NAME: Text = null();
static mut EXTRA_NAME: Text = null();
static mut MAIN_FILE: Text = null();
static mut EXTRA_FILE: Text = null();

#[unsafe(no_mangle)]
unsafe extern "C" fn M_SetConfigFilenames(main: Text, extra: Text) {
    unsafe {
        MAIN_NAME = main;
        EXTRA_NAME = extra;
    }
}

// The original build disables reads and writes of the configuration files.
#[unsafe(no_mangle)]
extern "C" fn M_SaveDefaults() {}
#[unsafe(no_mangle)]
extern "C" fn M_SaveDefaultsAlternate(_: Text, _: Text) {}

unsafe fn filename(option: &CStr, name: Text, message: &CStr) -> Text {
    unsafe {
        let i = M_CheckParmWithArgs(option.as_ptr(), 1);
        if i > 0 {
            let path = *myargv.add(i as usize + 1);
            printf(message.as_ptr(), path);
            path
        } else {
            let parts = [CONFIG_DIR, name];
            DoomJoin(parts.as_ptr(), parts.len())
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn M_LoadDefaults() {
    unsafe {
        let path = DoomPreferencesPath();
        if !path.is_null() {
            printf(c"Preferences in %s\n".as_ptr(), path);
            return;
        }
        MAIN_FILE = filename(c"-config", MAIN_NAME, c"\tdefault file: %s\n");
        printf(c"saving config in %s\n".as_ptr(), MAIN_FILE);
        EXTRA_FILE = filename(
            c"-extraconfig",
            EXTRA_NAME,
            c"        extra configuration file: %s\n",
        );
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn M_SetConfigDir(dir: Text) {
    unsafe {
        CONFIG_DIR = if dir.is_null() {
            let path = malloc(2).cast::<c_char>();
            path.copy_from_nonoverlapping(c".".as_ptr(), 2);
            path
        } else {
            dir
        };
        if !DoomPreferencesPath().is_null() {
            return;
        }
        if *CONFIG_DIR != 0 {
            printf(
                c"Using %s for configuration and saves\n".as_ptr(),
                CONFIG_DIR,
            );
        }
        M_MakeDirectory(CONFIG_DIR);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn M_GetSaveGameDir(iwad: Text) -> Text {
    unsafe {
        let desktop = DoomSaveDirectory(iwad);
        if !desktop.is_null() {
            vanilla_savegame_limit = M_CheckParmWithArgs(c"-vanilla-save-limit".as_ptr(), 0);
            return desktop;
        }
        if *CONFIG_DIR == 0 {
            return M_StringDuplicate(CONFIG_DIR);
        }
        let separator = [DoomPathSeparator() as c_char, 0];
        let parts = [CONFIG_DIR, separator.as_ptr(), c".savegame/".as_ptr()];
        let path = DoomJoin(parts.as_ptr(), parts.len());
        M_MakeDirectory(path);
        printf(c"Using %s for savegames\n".as_ptr(), path);
        path
    }
}
