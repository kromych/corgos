// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

#[unsafe(export_name = "skyflatnum")]
pub static mut SKY_FLAT: i32 = 0;
#[unsafe(export_name = "skytexture")]
pub static mut SKY_TEXTURE: i32 = 0;
#[unsafe(export_name = "skytexturemid")]
pub static mut SKY_MID: i32 = 0;

#[unsafe(export_name = "R_InitSkyMap")]
pub unsafe extern "C" fn init() {
    unsafe { SKY_MID = 100 << 16 }
}
