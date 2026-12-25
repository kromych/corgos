// Copyright (C) 1993-1996 Id Software, Inc., 1993-2008 Raven Software,
// 2005-2014 Simon Howard. SPDX-License-Identifier: GPL-2.0-or-later
#![allow(non_upper_case_globals)]

use core::ffi::c_char;

const UP: i32 = 0xad;
const DOWN: i32 = 0xaf;
const LEFT: i32 = 0xac;
const RIGHT: i32 = 0xae;
const ENTER: i32 = 13;
const BACKSPACE: i32 = 127;
const PAGE_UP: i32 = 0xc9;
const PAGE_DOWN: i32 = 0xd1;
const INSERT: i32 = 0xd2;
const DELETE: i32 = 0xd3;
const HOME: i32 = 0xc7;
const END: i32 = 0xcf;

unsafe extern "C" {
    fn DoomDesktop() -> i32;
    fn M_BindVariable(name: *const c_char, value: *mut i32);
}

// The configuration key normally matches the exported symbol. Legacy
// names with different spelling or capitalization use an explicit alias.
macro_rules! controls {
    ($($key:ident = $value:expr),+ $(,)?) => {$(
        #[unsafe(no_mangle)]
        static mut $key:i32 = $value as i32;
    )+};
}
macro_rules! bind {
    ($($key:ident $(=> $alias:literal)?),+ $(,)?) => {$(
        unsafe { M_BindVariable(bind!(@name $key $($alias)?), &raw mut $key); }
    )+};
    (@name $key:ident) => {concat!(stringify!($key),"\0").as_ptr().cast()};
    (@name $key:ident $name:literal) => {$name.as_ptr()};
}

controls! {
    key_right=RIGHT, key_left=LEFT, key_up=UP, key_down=DOWN,
    key_strafeleft=0xa0, key_straferight=0xa1, key_fire=0xa3, key_use=0xa2,
    key_strafe=0xb8, key_speed=0xb6, key_pause=0xff, key_message_refresh=ENTER,
    mousebfire=0, mousebstrafe=1, mousebforward=2, mousebjump=-1,
    mousebstrafeleft=-1, mousebstraferight=-1, mousebbackward=-1, mousebuse=-1,
    mousebprevweapon=-1, mousebnextweapon=-1,
    joybfire=0, joybstrafe=1, joybuse=3, joybspeed=2, joybstrafeleft=-1,
    joybstraferight=-1, joybjump=-1, joybprevweapon=-1, joybnextweapon=-1,
    joybmenu=-1, dclick_use=1,
}

#[unsafe(no_mangle)]
extern "C" fn M_ApplyPlatformDefaults() {
    unsafe {
        if DoomDesktop() != 0 {
            mousebprevweapon = 3;
            mousebnextweapon = 4;
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn M_BindBaseControls() {
    bind!(
        key_right,
        key_left,
        key_up,
        key_down,
        key_strafeleft,
        key_straferight
    );
    bind!(key_fire, key_use, key_strafe, key_speed);
    bind!(
        mousebfire => c"mouseb_fire", mousebstrafe => c"mouseb_strafe",
        mousebforward => c"mouseb_forward", joybfire => c"joyb_fire",
        joybstrafe => c"joyb_strafe", joybuse => c"joyb_use", joybspeed => c"joyb_speed",
        joybmenu => c"joyb_menu_activate", joybstrafeleft => c"joyb_strafeleft",
        joybstraferight => c"joyb_straferight", mousebstrafeleft => c"mouseb_strafeleft",
        mousebstraferight => c"mouseb_straferight", mousebuse => c"mouseb_use",
        mousebbackward => c"mouseb_backward",
    );
    bind!(dclick_use, key_pause, key_message_refresh);
}

controls! {
    key_flyup=PAGE_UP, key_flydown=INSERT, key_flycenter=HOME,
    key_lookup=PAGE_DOWN, key_lookdown=DELETE, key_lookcenter=END,
    key_invleft=b'[', key_invright=b']', key_useartifact=ENTER,
}

#[unsafe(no_mangle)]
extern "C" fn M_BindHereticControls() {
    bind!(
        key_flyup,
        key_flydown,
        key_flycenter,
        key_lookup,
        key_lookdown,
        key_lookcenter
    );
    bind!(key_invleft, key_invright, key_useartifact);
}

controls! {
    key_jump=b'/', key_arti_all=BACKSPACE, key_arti_health=b'\\',
    key_arti_poisonbag=b'0', key_arti_blastradius=b'9', key_arti_teleport=b'8',
    key_arti_teleportother=b'7', key_arti_egg=b'6', key_arti_invulnerability=b'5',
}

#[unsafe(no_mangle)]
extern "C" fn M_BindHexenControls() {
    bind!(key_jump,mousebjump => c"mouseb_jump",joybjump => c"joyb_jump");
    bind!(
        key_arti_all,
        key_arti_health,
        key_arti_poisonbag,
        key_arti_blastradius
    );
    bind!(
        key_arti_teleport,
        key_arti_teleportother,
        key_arti_egg,
        key_arti_invulnerability
    );
}

controls! {
    key_usehealth=b'h', key_invquery=b'q', key_mission=b'w', key_invpop=b'z',
    key_invkey=b'k', key_invhome=HOME, key_invend=END, key_invuse=ENTER,
    key_invdrop=BACKSPACE,
}

#[unsafe(no_mangle)]
unsafe extern "C" fn M_BindStrifeControls() {
    unsafe {
        key_message_refresh = b'/' as i32;
        key_jump = b'a' as i32;
        key_lookup = PAGE_UP;
        key_lookdown = PAGE_DOWN;
        key_invleft = INSERT;
        key_invright = DELETE;
    }
    bind!(
        key_jump, key_lookup => c"key_lookUp", key_lookdown => c"key_lookDown",
        key_invleft => c"key_invLeft", key_invright => c"key_invRight",
        key_usehealth => c"key_useHealth", key_invquery, key_mission,
        key_invpop => c"key_invPop", key_invkey => c"key_invKey",
        key_invhome => c"key_invHome", key_invend => c"key_invEnd",
        key_invuse => c"key_invUse", key_invdrop => c"key_invDrop",
        mousebjump => c"mouseb_jump", joybjump => c"joyb_jump",
    );
}

controls! {
    key_weapon1=b'1', key_weapon2=b'2', key_weapon3=b'3', key_weapon4=b'4',
    key_weapon5=b'5', key_weapon6=b'6', key_weapon7=b'7', key_weapon8=b'8',
    key_prevweapon=0, key_nextweapon=0,
}

#[unsafe(no_mangle)]
extern "C" fn M_BindWeaponControls() {
    bind!(key_weapon1, key_weapon2, key_weapon3, key_weapon4);
    bind!(key_weapon5, key_weapon6, key_weapon7, key_weapon8);
    bind!(key_prevweapon, key_nextweapon);
    bind!(
        joybprevweapon => c"joyb_prevweapon", joybnextweapon => c"joyb_nextweapon",
        mousebprevweapon => c"mouseb_prevweapon", mousebnextweapon => c"mouseb_nextweapon",
    );
}

controls! {
    key_map_north=UP, key_map_south=DOWN, key_map_east=RIGHT, key_map_west=LEFT,
    key_map_zoomin=b'=', key_map_zoomout=b'-', key_map_toggle=9, key_map_maxzoom=b'0',
    key_map_follow=b'f', key_map_grid=b'g', key_map_mark=b'm', key_map_clearmark=b'c',
}

#[unsafe(no_mangle)]
extern "C" fn M_BindMapControls() {
    bind!(key_map_north, key_map_south, key_map_east, key_map_west);
    bind!(
        key_map_zoomin,
        key_map_zoomout,
        key_map_toggle,
        key_map_maxzoom
    );
    bind!(
        key_map_follow,
        key_map_grid,
        key_map_mark,
        key_map_clearmark
    );
}

controls! {
    key_menu_activate=27, key_menu_up=UP, key_menu_down=DOWN, key_menu_left=LEFT,
    key_menu_right=RIGHT, key_menu_back=BACKSPACE, key_menu_forward=ENTER,
    key_menu_confirm=b'y', key_menu_abort=b'n',
    key_menu_help=0xbb, key_menu_save=0xbc, key_menu_load=0xbd,
    key_menu_volume=0xbe, key_menu_detail=0xbf, key_menu_qsave=0xc0,
    key_menu_endgame=0xc1, key_menu_messages=0xc2, key_menu_qload=0xc3,
    key_menu_quit=0xc4, key_menu_gamma=0xd7, key_menu_incscreen=b'=',
    key_menu_decscreen=b'-', key_menu_screenshot=0, key_demo_quit=b'q', key_spy=0xd8,
}

#[unsafe(no_mangle)]
extern "C" fn M_BindMenuControls() {
    bind!(
        key_menu_activate,
        key_menu_up,
        key_menu_down,
        key_menu_left,
        key_menu_right
    );
    bind!(
        key_menu_back,
        key_menu_forward,
        key_menu_confirm,
        key_menu_abort
    );
    bind!(
        key_menu_help,
        key_menu_save,
        key_menu_load,
        key_menu_volume,
        key_menu_detail
    );
    bind!(
        key_menu_qsave,
        key_menu_endgame,
        key_menu_messages,
        key_menu_qload
    );
    bind!(
        key_menu_quit,
        key_menu_gamma,
        key_menu_incscreen,
        key_menu_decscreen
    );
    bind!(key_menu_screenshot, key_demo_quit, key_spy);
}

controls! {key_multi_msg=b't'}
#[unsafe(no_mangle)]
static mut key_multi_msgplayer: [i32; 8] = [0; 8];

#[unsafe(no_mangle)]
extern "C" fn M_BindChatControls(players: u32) {
    bind!(key_multi_msg);
    let mut name = *b"key_multi_msgplayer1\0";
    let keys = unsafe { &mut key_multi_msgplayer[..] };
    for (i, key) in keys.iter_mut().take(players as usize).enumerate() {
        name[19] = b'1' + i as u8;
        unsafe {
            M_BindVariable(name.as_ptr().cast(), key);
        }
    }
}
