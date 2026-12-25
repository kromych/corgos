// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use core::{ffi::c_void, ptr};
// The headless configuration has no registered sound or music driver.
#[unsafe(export_name = "I_InitSound")]
pub extern "C" fn init(_: i32) {}
#[unsafe(export_name = "I_ShutdownSound")]
pub extern "C" fn shutdown() {}
#[unsafe(export_name = "I_GetSfxLumpNum")]
pub extern "C" fn lump(_: *mut c_void) -> i32 {
    0
}
#[unsafe(export_name = "I_UpdateSound")]
pub extern "C" fn update() {}
#[unsafe(export_name = "I_UpdateSoundParams")]
pub extern "C" fn params(_: i32, _: i32, _: i32) {}
#[unsafe(export_name = "I_StartSound")]
pub extern "C" fn start(_: *mut c_void, _: i32, _: i32, _: i32) -> i32 {
    0
}
#[unsafe(export_name = "I_StopSound")]
pub extern "C" fn stop(_: i32) {}
#[unsafe(export_name = "I_SoundIsPlaying")]
pub extern "C" fn playing(_: i32) -> i32 {
    0
}
#[unsafe(export_name = "I_PrecacheSounds")]
pub extern "C" fn preload(_: *mut c_void, _: i32) {}
#[unsafe(export_name = "I_InitMusic")]
pub extern "C" fn init_music() {}
#[unsafe(export_name = "I_ShutdownMusic")]
pub extern "C" fn shutdown_music() {}
#[unsafe(export_name = "I_SetMusicVolume")]
pub extern "C" fn music_volume(_: i32) {}
#[unsafe(export_name = "I_PauseSong")]
pub extern "C" fn pause() {}
#[unsafe(export_name = "I_ResumeSong")]
pub extern "C" fn resume() {}
#[unsafe(export_name = "I_RegisterSong")]
pub extern "C" fn song(_: *mut c_void, _: i32) -> *mut c_void {
    ptr::null_mut()
}
#[unsafe(export_name = "I_UnRegisterSong")]
pub extern "C" fn discard(_: *mut c_void) {}
#[unsafe(export_name = "I_PlaySong")]
pub extern "C" fn play(_: *mut c_void, _: i32) {}
#[unsafe(export_name = "I_StopSong")]
pub extern "C" fn stop_music() {}
#[unsafe(export_name = "I_MusicIsPlaying")]
pub extern "C" fn music_playing() -> i32 {
    0
}
