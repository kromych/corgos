// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

unsafe extern "C" {
    fn DG_GetTicksMs() -> u32;
    fn DG_SleepMs(ms: u32);
}

const TIC_RATE: u32 = 35;
static mut BASE: u32 = 0;

unsafe fn elapsed() -> u32 {
    unsafe {
        let now = DG_GetTicksMs();
        if BASE == 0 {
            BASE = now;
        }
        now.wrapping_sub(BASE)
    }
}

#[unsafe(export_name = "I_GetTicks")]
pub unsafe extern "C" fn ticks() -> i32 {
    unsafe { DG_GetTicksMs() as i32 }
}

#[unsafe(export_name = "I_GetTime")]
pub unsafe extern "C" fn time() -> i32 {
    unsafe { (elapsed().wrapping_mul(TIC_RATE) / 1000) as i32 }
}

#[unsafe(export_name = "I_GetTimeMS")]
pub unsafe extern "C" fn time_ms() -> i32 {
    unsafe { elapsed() as i32 }
}

#[unsafe(export_name = "I_Sleep")]
pub unsafe extern "C" fn sleep(ms: i32) {
    unsafe { DG_SleepMs(ms as u32) }
}

#[unsafe(export_name = "I_WaitVBL")]
pub extern "C" fn wait_vbl(_: i32) {}

#[unsafe(export_name = "I_InitTimer")]
pub extern "C" fn init() {}
