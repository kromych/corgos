// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::r_data::Sprite;
use core::ffi::{CStr, c_char, c_void};
use core::ptr::null;

const STORY: i32 = 0;
const ART: i32 = 1;
const CAST: i32 = 2;
const CACHE: i32 = 8;
const LEVEL: i32 = 5;
const HERO_ATTACK: i32 = 154;
const ORDER: [usize; 17] = [1, 2, 10, 11, 12, 18, 14, 17, 15, 20, 22, 5, 8, 3, 19, 21, 0];
type Text = *const c_char;
type Patch = *const u8;

use crate::game::{Info, Player, State};

unsafe extern "C" {
    static DoomFinaleText: [Text; 22];
    static DoomCastNames: [Text; 17];
    static states: [State; 967];
    static mobjinfo: [Info; 137];
    static players: [Player; 4];
    static sprites: *const Sprite;
    static firstspritelump: i32;
    static hu_font: [Patch; 63];
    static I_VideoBuffer: *mut u8;
    static gamemode: i32;
    static gamemission: i32;
    static gameversion: i32;
    static gameepisode: i32;
    static gamemap: i32;
    static mut gameaction: i32;
    static mut gamestate: i32;
    static mut wipegamestate: i32;
    static mut viewactive: i32;
    static mut automapactive: i32;

    fn S_ChangeMusic(id: i32, looping: i32);
    fn S_StartMusic(id: i32);
    fn S_StartSound(origin: *const c_void, id: i32);
    fn W_CacheLumpName(name: Text, tag: i32) -> Patch;
    fn W_CacheLumpNum(n: i32, tag: i32) -> Patch;
    fn V_MarkRect(x: i32, y: i32, w: i32, h: i32);
    fn V_DrawPatch(x: i32, y: i32, p: Patch);
    fn V_DrawPatchFlipped(x: i32, y: i32, p: Patch);
}

#[unsafe(export_name = "finalestage")]
static mut STAGE: i32 = STORY;
#[unsafe(export_name = "finalecount")]
static mut TICKS: u32 = 0;
#[unsafe(export_name = "finaletext")]
static mut TEXT: Text = null();
#[unsafe(export_name = "finaleflat")]
static mut FLAT: Text = null();
#[unsafe(export_name = "castnum")]
static mut MEMBER: i32 = 0;
#[unsafe(export_name = "casttics")]
static mut DELAY: i32 = 0;
#[unsafe(export_name = "caststate")]
static mut CURRENT: *const State = null();
#[unsafe(export_name = "castdeath")]
static mut DYING: i32 = 0;
#[unsafe(export_name = "castframes")]
static mut FRAMES: i32 = 0;
#[unsafe(export_name = "castonmelee")]
static mut MELEE: i32 = 0;
#[unsafe(export_name = "castattacking")]
static mut ATTACKING: i32 = 0;

#[unsafe(no_mangle)]
unsafe extern "C" fn F_StartFinale() {
    unsafe {
        gameaction = 0;
        gamestate = 2;
        viewactive = 0;
        automapactive = 0;
        let mission = match gamemission {
            4 => 0,
            5 => 1,
            other => other,
        };
        if mission == 0 {
            S_ChangeMusic(31, 1);
            let floors = [c"FLOOR4_8", c"SFLR6_1", c"MFLR8_4", c"MFLR8_3"];
            let end = if gameversion == 9 { 5 } else { 8 };
            let i = (gameepisode - 1) as usize;
            if gamemap == end
                && let Some(flat) = floors.get(i)
            {
                TEXT = DoomFinaleText[i];
                FLAT = flat.as_ptr();
            }
        } else {
            S_ChangeMusic(65, 1);
            let chapters = [
                (6, c"SLIME16"),
                (11, c"RROCK14"),
                (20, c"RROCK07"),
                (30, c"RROCK17"),
                (15, c"RROCK13"),
                (31, c"RROCK19"),
            ];
            if (1..=3).contains(&mission)
                && let Some((i, (_, flat))) = chapters
                    .iter()
                    .enumerate()
                    .find(|(_, (map, _))| *map == gamemap)
            {
                TEXT = DoomFinaleText[4 + (mission - 1) as usize * 6 + i];
                FLAT = flat.as_ptr();
            }
        }
        STAGE = STORY;
        TICKS = 0;
    }
}

unsafe fn member() -> &'static Info {
    unsafe { &mobjinfo[ORDER[MEMBER as usize]] }
}

unsafe fn effect(id: i32) {
    if id != 0 {
        unsafe { S_StartSound(null(), id) }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn F_StartCast() {
    unsafe {
        wipegamestate = -1;
        MEMBER = 0;
        CURRENT = &states[member().see as usize];
        DELAY = (*CURRENT).tics;
        DYING = 0;
        STAGE = CAST;
        FRAMES = 0;
        MELEE = 0;
        ATTACKING = 0;
        S_ChangeMusic(63, 1);
    }
}

fn attack_sound(id: i32) -> i32 {
    match id {
        HERO_ATTACK => 4,
        185 => 1,
        218 | 417..=419 | 616..=617 => 2,
        256 => 54,
        336 => 56,
        338 => 53,
        340 => 107,
        377 | 380 | 383 | 505 | 538 | 567 => 16,
        454 => 55,
        486 => 52,
        590 | 710 => 51,
        648 => 8,
        685 | 687 | 689 => 14,
        _ => 0,
    }
}

unsafe fn end_attack() {
    unsafe {
        ATTACKING = 0;
        FRAMES = 0;
        CURRENT = &states[member().see as usize];
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn F_CastTicker() {
    unsafe {
        DELAY -= 1;
        if DELAY > 0 {
            return;
        }
        let current = &*CURRENT;
        if current.tics == -1 || current.next == 0 {
            MEMBER = (MEMBER + 1) % ORDER.len() as i32;
            DYING = 0;
            effect(member().greeting);
            CURRENT = &states[member().see as usize];
            FRAMES = 0;
        } else if core::ptr::eq(current, &states[HERO_ATTACK as usize]) {
            end_attack();
        } else {
            CURRENT = &states[current.next as usize];
            FRAMES += 1;
            effect(attack_sound(current.next));
        }
        let actor = member();
        if FRAMES == 12 {
            ATTACKING = 1;
            let choices = [actor.missile, actor.melee];
            let mut state = choices[MELEE as usize];
            MELEE ^= 1;
            if state == 0 {
                state = choices[MELEE as usize];
            }
            CURRENT = &states[state as usize];
        }
        if ATTACKING != 0 && (FRAMES == 24 || core::ptr::eq(CURRENT, &states[actor.see as usize])) {
            end_attack();
        }
        DELAY = match (*CURRENT).tics {
            -1 => 15,
            t => t,
        };
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn F_CastResponder(kind: &i32) -> i32 {
    unsafe {
        if *kind != 0 {
            return 0;
        }
        if DYING != 0 {
            return 1;
        }
        DYING = 1;
        let actor = member();
        CURRENT = &states[actor.death as usize];
        DELAY = (*CURRENT).tics;
        FRAMES = 0;
        ATTACKING = 0;
        effect(actor.cry);
        1
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn F_Responder(kind: &i32) -> i32 {
    unsafe {
        if STAGE == CAST {
            F_CastResponder(kind)
        } else {
            0
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn F_Ticker() {
    unsafe {
        if gamemode == 2 && TICKS > 50 && players.iter().any(|p| p.cmd.buttons != 0) {
            if gamemap == 30 {
                F_StartCast();
            } else {
                gameaction = 8;
            }
        }
        TICKS = TICKS.wrapping_add(1);
        if STAGE == CAST {
            return F_CastTicker();
        }
        if gamemode != 2
            && STAGE == STORY
            && TICKS as usize > CStr::from_ptr(TEXT).count_bytes() * 3 + 250
        {
            TICKS = 0;
            STAGE = ART;
            wipegamestate = -1;
            if gameepisode == 3 {
                S_StartMusic(30);
            }
        }
    }
}

unsafe fn glyph(ch: u8) -> Option<(Patch, i32)> {
    let index = ch.to_ascii_uppercase().checked_sub(b'!')?;
    unsafe {
        let &p = hu_font.get(index as usize)?;
        let width = p.cast::<i16>().read_unaligned();
        Some((p, width.into()))
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn F_TextWrite() {
    unsafe {
        let flat = crate::r_data::cache_flat(FLAT);
        for y in 0..200 {
            let row = flat.add(y % 64 * 64);
            for tile in 0..5 {
                I_VideoBuffer
                    .add(y * 320 + tile * 64)
                    .copy_from_nonoverlapping(row, 64);
            }
        }
        V_MarkRect(0, 0, 320, 200);
        let (mut x, mut y) = (10, 10);
        let count = TICKS.saturating_sub(10) / 3;
        for &ch in CStr::from_ptr(TEXT).to_bytes().iter().take(count as usize) {
            if ch == b'\n' {
                x = 10;
                y += 11;
            } else if let Some((p, width)) = glyph(ch) {
                if x + width > 320 {
                    break;
                }
                V_DrawPatch(x, y, p);
                x += width;
            } else {
                x += 4;
            }
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn F_CastPrint(name: Text) {
    unsafe {
        let label = CStr::from_ptr(name).to_bytes();
        let width = label
            .iter()
            .map(|&ch| glyph(ch).map_or(4, |(_, w)| w))
            .sum::<i32>();
        let mut x = 160 - width / 2;
        for &ch in label {
            if let Some((p, w)) = glyph(ch) {
                V_DrawPatch(x, 180, p);
                x += w;
            } else {
                x += 4;
            }
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn F_CastDrawer() {
    unsafe {
        V_DrawPatch(0, 0, W_CacheLumpName(c"BOSSBACK".as_ptr(), CACHE));
        F_CastPrint(DoomCastNames[MEMBER as usize]);
        let state = &*CURRENT;
        let sprite = &*sprites.add(state.sprite as usize);
        let index = state.frame & 0x7fff;
        if index >= sprite.count {
            return;
        }
        let frame = &*sprite.frames.add(index as usize);
        let patch = W_CacheLumpNum(firstspritelump + i32::from(frame.lumps[0]), CACHE);
        let draw = if frame.flips[0] != 0 {
            V_DrawPatchFlipped
        } else {
            V_DrawPatch
        };
        draw(160, 170, patch);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn F_DrawPatchCol(x: i32, patch: Patch, column: i32) {
    unsafe {
        // The offset directory can start at an odd address.
        let offset = patch
            .add(8 + 4 * column as usize)
            .cast::<u32>()
            .read_unaligned();
        let mut post = patch.add(offset as usize);
        while *post != 255 {
            let top = *post as usize;
            let count = *post.add(1) as usize;
            for i in 0..count.min(200usize.saturating_sub(top)) {
                *I_VideoBuffer.add(x as usize + 320 * (top + i)) = *post.add(3 + i);
            }
            post = post.add(count + 4);
        }
    }
}

// The two halves of the scroll can have different amounts of extra artwork.
unsafe fn page_start(patch: Patch) -> i32 {
    let width = unsafe { patch.cast::<i16>().read_unaligned() };
    (i32::from(width) - 320).max(0) / 2
}

static mut LAST_STAGE: u32 = 0;

#[unsafe(no_mangle)]
unsafe extern "C" fn F_BunnyScroll() {
    unsafe {
        let left = W_CacheLumpName(c"PFUB2".as_ptr(), LEVEL);
        let right = W_CacheLumpName(c"PFUB1".as_ptr(), LEVEL);
        let left_start = page_start(left);
        let right_start = page_start(right);
        V_MarkRect(0, 0, 320, 200);
        let scroll = (320 - (TICKS as i32 - 230) / 2).clamp(0, 320);
        for x in 0..320 {
            let col = x + scroll;
            if col < 320 {
                F_DrawPatchCol(x, left, left_start + col);
            } else {
                F_DrawPatchCol(x, right, right_start + col - 320);
            }
        }
        if TICKS < 1130 {
            return;
        }
        let stage = (TICKS.saturating_sub(1180) / 5).min(6);
        if TICKS < 1180 {
            LAST_STAGE = 0;
        }
        if stage > LAST_STAGE {
            effect(1);
            LAST_STAGE = stage;
        }
        let name = [b'E', b'N', b'D', b'0' + stage as u8, 0];
        V_DrawPatch(108, 68, W_CacheLumpName(name.as_ptr().cast(), CACHE));
    }
}

unsafe fn artwork() {
    unsafe {
        let name = match gameepisode {
            1 if gamemode == 3 => c"CREDIT",
            1 => c"HELP2",
            2 => c"VICTORY2",
            3 => return F_BunnyScroll(),
            4 => c"ENDPIC",
            _ => return,
        };
        V_DrawPatch(0, 0, W_CacheLumpName(name.as_ptr(), CACHE));
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn F_Drawer() {
    unsafe {
        match STAGE {
            STORY => F_TextWrite(),
            ART => artwork(),
            CAST => F_CastDrawer(),
            _ => {}
        }
    }
}
