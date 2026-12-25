// SPDX-License-Identifier: GPL-2.0-or-later
//! CorgOS desktop frontend bridge for the AllYouNeedIsDoom engine.
//! Preserves upstream `audio`, `music`, and `preferences` modules while routing
//! graphics, timer, and input hooks to the CorgOS `/bin/aynid` binary.

use crate::doomgeneric::{SCREEN, create};
use core::ffi::{c_char, c_void};
use core::ptr;

pub mod audio;
pub mod music;
pub mod preferences;

pub(super) type Text = *const c_char;
pub(super) static mut TESTING: bool = false;

unsafe extern "C" {
    fn doomgeneric_Tick();
    fn I_Quit();
    fn I_AtExit(run: extern "C" fn(), error: i32);
    fn D_GrabMouseCallback() -> i32;
    fn D_PostEvent(event: *const [i32; 5]);
    fn D_SetGameDirectory(path: Text);
    pub(super) fn M_CheckParm(key: Text) -> i32;
    pub(super) fn free(data: *mut c_void);
    fn fopen(path: Text, mode: Text) -> *mut c_void;
    fn fwrite(p: *const c_void, width: usize, n: usize, file: *mut c_void) -> usize;
    fn fclose(file: *mut c_void) -> i32;

    // Host hooks provided by `/bin/aynid`.
    fn aynid_host_init();
    fn aynid_host_draw_frame();
    fn aynid_host_ticks_ms() -> u32;
    fn aynid_host_sleep_ms(ms: u32);
    fn aynid_host_get_key(pressed: *mut i32, key: *mut u8) -> i32;
    fn aynid_host_input_text() -> i32;
    fn aynid_host_should_quit() -> i32;
    fn aynid_host_shutdown();
}

const PIXELS: usize = 640 * 400;
static mut FINISHED: bool = false;

pub(super) unsafe fn SaveFileData(name: Text, data: *const c_void, n: i32) -> bool {
    if name.is_null() || data.is_null() || n < 0 {
        return false;
    }
    unsafe {
        let f = fopen(name, c"wb".as_ptr());
        if f.is_null() {
            return false;
        }
        let wrote = fwrite(data, 1, n as usize, f);
        let rc = fclose(f);
        rc == 0 && wrote == n as usize
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn DG_Init() {
    unsafe {
        D_SetGameDirectory(c"/usr/share/doom".as_ptr());
        if !SCREEN.is_null() {
            ptr::write_bytes(SCREEN, 0, PIXELS);
        }
        if M_CheckParm(c"-noprefs".as_ptr()) == 0 {
            preferences::restore();
        }
        crate::art::configure();
        aynid_host_init();
    }
}

#[unsafe(no_mangle)]
extern "C" fn DG_SetWindowTitle(_: Text) {}

#[unsafe(no_mangle)]
unsafe extern "C" fn DG_GetTicksMs() -> u32 {
    unsafe { aynid_host_ticks_ms() }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn DG_SleepMs(ms: u32) {
    unsafe { aynid_host_sleep_ms(ms) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn DG_DrawFrame() {
    unsafe {
        aynid_host_draw_frame();
        audio::I_UpdateSound();
    }
}

#[unsafe(no_mangle)]
extern "C" fn DesktopInputText() -> i32 {
    unsafe { aynid_host_input_text() }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn DG_GetKey(pressed: *mut i32, key: *mut u8) -> i32 {
    unsafe { aynid_host_get_key(pressed, key) }
}

extern "C" fn finish() {
    unsafe {
        FINISHED = true;
    }
}

pub fn is_mouse_grabbed() -> bool {
    unsafe { D_GrabMouseCallback() != 0 }
}

pub unsafe fn post_mouse_event(buttons: i32, dx: i32, dy: i32) {
    unsafe {
        D_PostEvent(&[2, buttons, dx, dy, 0]);
    }
}

pub fn binding_for_raylib_key(k: usize) -> Option<u8> {
    preferences::binding(k)
}

pub fn toggle_always_run() {
    preferences::toggle_run();
}

pub unsafe fn run_corgos(argc: i32, argv: *mut *mut c_char) -> i32 {
    unsafe {
        FINISHED = false;
        create(argc, argv);
        I_AtExit(finish, 0);
        if M_CheckParm(c"-noprefs".as_ptr()) == 0 {
            I_AtExit(preferences::remember, 0);
        }
        while !FINISHED {
            if aynid_host_should_quit() != 0 {
                I_Quit();
                break;
            }
            doomgeneric_Tick();
        }
        aynid_host_shutdown();
        0
    }
}
