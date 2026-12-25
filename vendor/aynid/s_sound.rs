// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::r_things::{Actor, Player};
use crate::sounds::{EFFECTS, MUSIC, Song, Sound};
use core::ffi::{CStr, c_char, c_void};
use core::ptr::{null, null_mut};

const _: () = assert!(size_of::<Player>() == 328);
const CLOSE: i32 = 200 << 16;
const LIMIT: i32 = 1200 << 16;
const CENTER: i32 = 128;

#[repr(C)]
struct Channel {
    sound: *mut Sound,
    origin: *const Actor,
    handle: i32,
}

impl Channel {
    unsafe fn clear(&mut self) {
        unsafe {
            if self.sound.is_null() {
                return;
            }
            if I_SoundIsPlaying(self.handle) != 0 {
                I_StopSound(self.handle)
            }
            (*self.sound).usefulness -= 1;
            self.sound = null_mut();
        }
    }
}

impl Sound {
    fn level(&self, master: i32) -> Option<i32> {
        if self.link.is_null() {
            return Some(master);
        }
        let v = master + self.volume;
        (v >= 1).then_some(v.min(master))
    }
}

#[unsafe(export_name = "sfxVolume")]
static mut SFX_VOLUME: i32 = 8;
#[unsafe(export_name = "musicVolume")]
static mut MUSIC_VOLUME: i32 = 8;
#[unsafe(export_name = "snd_channels")]
static mut COUNT: i32 = 8;
static mut CHANNELS: *mut Channel = null_mut();
static mut MASTER: i32 = 0;
static mut PAUSED: bool = false;
static mut TRACK: *mut Song = null_mut();

unsafe extern "C" {
    static players: [Player; 4];
    static consoleplayer: i32;
    static gamemode: i32;
    static gameepisode: i32;
    static gamemap: i32;
    static snd_musicdevice: i32;
    static finesine: [i32; 10240];
    fn Z_Malloc(n: i32, tag: i32, owner: *mut c_void) -> *mut Channel;
    fn I_AtExit(run: unsafe extern "C" fn(), on_error: i32);
    fn I_Error(msg: *const c_char, ...) -> !;
    fn I_PrecacheSounds(sounds: *mut Sound, count: i32);
    fn I_StartSound(s: *mut Sound, index: i32, volume: i32, pan: i32) -> i32;
    fn I_StopSound(handle: i32);
    fn I_SoundIsPlaying(handle: i32) -> i32;
    fn I_UpdateSound();
    fn I_UpdateSoundParams(handle: i32, volume: i32, pan: i32);
    fn I_GetSfxLumpNum(s: *mut Sound) -> i32;
    fn I_ShutdownSound();
    fn I_ShutdownMusic();
    fn I_SetMusicVolume(n: i32);
    fn I_PauseSong();
    fn I_ResumeSong();
    fn I_StopSong();
    fn I_RegisterSong(data: *mut c_void, n: i32) -> *mut c_void;
    fn I_UnRegisterSong(handle: *mut c_void);
    fn I_PlaySong(handle: *mut c_void, looping: i32);
    fn I_MusicIsPlaying() -> i32;
    fn W_GetNumForName(name: *const u8) -> i32;
    fn W_CacheLumpNum(lump: i32, tag: i32) -> *mut c_void;
    fn W_LumpLength(lump: i32) -> i32;
    fn W_ReleaseLumpNum(lump: i32);
    fn R_PointToAngle2(x: i32, y: i32, x2: i32, y2: i32) -> u32;
    fn FixedMul(a: i32, b: i32) -> i32;
}

#[unsafe(no_mangle)]
unsafe extern "C" fn S_SetSfxVolume(n: i32) {
    unsafe {
        if !(0..=127).contains(&n) {
            I_Error(c"Attempt to set sfx volume at %d".as_ptr(), n)
        }
        MASTER = n;
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn S_SetMusicVolume(n: i32) {
    unsafe {
        if !(0..=127).contains(&n) {
            I_Error(c"Attempt to set music volume at %d".as_ptr(), n)
        }
        I_SetMusicVolume(n);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn S_Shutdown() {
    unsafe {
        I_ShutdownSound();
        I_ShutdownMusic();
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn S_Init(fx: i32, music: i32) {
    unsafe {
        I_PrecacheSounds((&raw mut EFFECTS).cast(), 109);
        S_SetSfxVolume(fx);
        S_SetMusicVolume(music);
        CHANNELS = Z_Malloc(COUNT * size_of::<Channel>() as i32, 1, null_mut());
        for i in 0..COUNT as usize {
            CHANNELS.add(i).write(Channel {
                sound: null_mut(),
                origin: null(),
                handle: 0,
            });
        }
        PAUSED = false;
        for sound in &mut EFFECTS[1..] {
            sound.lump = -1;
            sound.usefulness = -1;
        }
        I_AtExit(S_Shutdown, 1);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn S_StopSound(origin: *const Actor) {
    unsafe {
        for c in core::slice::from_raw_parts_mut(CHANNELS, COUNT as usize) {
            if !c.sound.is_null() && c.origin == origin {
                c.clear();
                break;
            }
        }
    }
}

unsafe fn choose(origin: *const Actor, priority: i32) -> Option<usize> {
    unsafe {
        let channels = core::slice::from_raw_parts(CHANNELS, COUNT as usize);
        channels
            .iter()
            .position(|c| c.sound.is_null() || (!origin.is_null() && c.origin == origin))
            .or_else(|| {
                channels
                    .iter()
                    .position(|c| (*c.sound).priority >= priority)
            })
    }
}

// Map eight keeps a minimum volume beyond the usual clipping distance.
#[unsafe(no_mangle)]
unsafe extern "C" fn DoomSpatial(
    ear: *const Actor,
    src: *const Actor,
    vol: &mut i32,
    pan: &mut i32,
) -> i32 {
    unsafe {
        let dx = (*ear).x.wrapping_sub((*src).x).wrapping_abs();
        let dy = (*ear).y.wrapping_sub((*src).y).wrapping_abs();
        let distance = dx.wrapping_add(dy).wrapping_sub(dx.min(dy) >> 1);
        if gamemap != 8 && distance > LIMIT {
            return 0;
        }
        let angle = R_PointToAngle2((*ear).x, (*ear).y, (*src).x, (*src).y);
        let relative = if angle > (*ear).angle {
            angle - (*ear).angle
        } else {
            angle.wrapping_add(!(*ear).angle)
        };
        *pan = CENTER - (FixedMul(96 << 16, finesine[(relative >> 19) as usize]) >> 16);
        *vol = if distance < CLOSE {
            MASTER
        } else {
            let minimum = if gamemap == 8 { 15 } else { 0 };
            minimum + (MASTER - minimum) * ((LIMIT - distance.min(LIMIT)) >> 16) / 1000
        };
        i32::from(*vol > 0)
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn S_StartSound(origin: *const Actor, id: i32) {
    unsafe {
        if !(1..109).contains(&id) {
            I_Error(c"Bad sfx #: %d".as_ptr(), id)
        }
        let sound = &raw mut EFFECTS[id as usize];
        let Some(mut vol) = (*sound).level(MASTER) else {
            return;
        };
        let mut pan = CENTER;
        if !origin.is_null() {
            let ear = players[consoleplayer as usize].body;
            if origin != ear {
                if DoomSpatial(ear, origin, &mut vol, &mut pan) == 0 {
                    return;
                }
                if (*origin).x == (*ear).x && (*origin).y == (*ear).y {
                    pan = CENTER
                }
            }
        }
        S_StopSound(origin);
        let Some(index) = choose(origin, (*sound).priority) else {
            return;
        };
        let c = &mut *CHANNELS.add(index);
        c.clear();
        c.sound = sound;
        c.origin = origin;
        (*sound).usefulness = (*sound).usefulness.max(0) + 1;
        if (*sound).lump < 0 {
            (*sound).lump = I_GetSfxLumpNum(sound)
        }
        c.handle = I_StartSound(sound, index as i32, vol, pan);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn S_UpdateSounds(ear: *const Actor) {
    unsafe {
        I_UpdateSound();
        for c in core::slice::from_raw_parts_mut(CHANNELS, COUNT as usize) {
            let Some(sound) = c.sound.as_ref() else {
                continue;
            };
            if I_SoundIsPlaying(c.handle) == 0 {
                c.clear();
                continue;
            }
            let Some(mut vol) = sound.level(MASTER) else {
                c.clear();
                continue;
            };
            let mut pan = CENTER;
            if !c.origin.is_null() && ear != c.origin {
                if DoomSpatial(ear, c.origin, &mut vol, &mut pan) != 0 {
                    I_UpdateSoundParams(c.handle, vol, pan);
                } else {
                    c.clear()
                }
            }
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn S_PauseSound() {
    unsafe {
        if !TRACK.is_null() && !PAUSED {
            I_PauseSong();
            PAUSED = true;
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn S_ResumeSound() {
    unsafe {
        if !TRACK.is_null() && PAUSED {
            I_ResumeSong();
            PAUSED = false;
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn S_MusicPlaying() -> i32 {
    unsafe { I_MusicIsPlaying() }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn S_StopMusic() {
    unsafe {
        if TRACK.is_null() {
            return;
        }
        if PAUSED {
            I_ResumeSong()
        }
        I_StopSong();
        I_UnRegisterSong((*TRACK).handle);
        W_ReleaseLumpNum((*TRACK).lump);
        (*TRACK).data = null_mut();
        TRACK = null_mut();
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn S_ChangeMusic(request: i32, looping: i32) {
    unsafe {
        let id = match (request, snd_musicdevice) {
            (29, 2 | 3) => 32,
            _ => request,
        };
        if !(1..68).contains(&id) {
            I_Error(c"Bad music number %d".as_ptr(), id)
        }
        let next = &raw mut MUSIC[id as usize];
        if TRACK == next {
            return;
        }
        S_StopMusic();
        let song = &mut *next;
        if song.lump == 0 {
            let mut key = [0; 9];
            key[..2].copy_from_slice(b"d_");
            let name = CStr::from_ptr(song.name).to_bytes();
            let n = name.len().min(6);
            key[2..2 + n].copy_from_slice(&name[..n]);
            song.lump = W_GetNumForName(key.as_ptr());
        }
        song.data = W_CacheLumpNum(song.lump, 1);
        song.handle = I_RegisterSong(song.data, W_LumpLength(song.lump));
        I_PlaySong(song.handle, looping);
        TRACK = next;
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn S_StartMusic(id: i32) {
    unsafe { S_ChangeMusic(id, 0) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn S_Start() {
    const FOURTH: [i32; 9] = [22, 20, 21, 5, 16, 13, 15, 14, 9];
    unsafe {
        for c in core::slice::from_raw_parts_mut(CHANNELS, COUNT as usize) {
            c.clear()
        }
        PAUSED = false;
        let id = if gamemode == 2 {
            32 + gamemap
        } else if gameepisode < 4 {
            (gameepisode - 1) * 9 + gamemap
        } else {
            FOURTH[(gamemap - 1) as usize]
        };
        S_ChangeMusic(id, 1);
    }
}
