// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use core::ffi::{c_char, c_void};

const SOUND_BLASTER: i32 = 3;
#[unsafe(export_name = "snd_samplerate")]
pub static mut RATE: i32 = 44100;
#[unsafe(export_name = "snd_cachesize")]
pub static mut CACHE: i32 = 64 * 1024 * 1024;
#[unsafe(export_name = "snd_maxslicetime_ms")]
pub static mut SLICE: i32 = 28;
#[unsafe(export_name = "snd_musicdevice")]
pub static mut MUSIC: i32 = SOUND_BLASTER;
#[unsafe(export_name = "snd_sfxdevice")]
pub static mut EFFECTS: i32 = SOUND_BLASTER;
#[unsafe(export_name = "snd_musiccmd")]
pub static mut COMMAND: *const c_char = c"".as_ptr();
static mut PORT: i32 = 0;
static mut IRQ: i32 = 0;
static mut DMA: i32 = 0;
static mut MIDI: i32 = 0;

unsafe extern "C" {
    fn M_BindVariable(name: *const c_char, location: *mut c_void);
}

#[unsafe(export_name = "I_BindSoundVariables")]
pub extern "C" fn configure() {
    for (name, location) in [
        (c"snd_musicdevice", &raw mut MUSIC),
        (c"snd_sfxdevice", &raw mut EFFECTS),
        (c"snd_sbport", &raw mut PORT),
        (c"snd_sbirq", &raw mut IRQ),
        (c"snd_sbdma", &raw mut DMA),
        (c"snd_mport", &raw mut MIDI),
        (c"snd_maxslicetime_ms", &raw mut SLICE),
        (c"snd_samplerate", &raw mut RATE),
        (c"snd_cachesize", &raw mut CACHE),
    ] {
        unsafe { M_BindVariable(name.as_ptr(), location.cast()) };
    }
    unsafe { M_BindVariable(c"snd_musiccmd".as_ptr(), (&raw mut COMMAND).cast()) };
}
