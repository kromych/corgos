// Copyright (C) 1993-1996 Id Software, Inc., 1993-2008 Raven Software,
// 2005-2014 Simon Howard, 2015 Florian
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{c_char, c_int};

unsafe extern "C" {
    fn M_BindVariable(name: *const c_char, location: *mut c_int);
    fn M_snprintf(buf: *mut c_char, n: usize, fmt: *const c_char, ...) -> c_int;
}

struct Axis {
    index: i32,
    invert: i32,
}
static mut ENABLED: i32 = 0;
static mut DEVICE: i32 = -1;
static mut HORIZONTAL: Axis = Axis {
    index: 0,
    invert: 0,
};
static mut VERTICAL: Axis = Axis {
    index: 1,
    invert: 0,
};
static mut STRAFE: Axis = Axis {
    index: -1,
    invert: 0,
};
static mut BUTTONS: [i32; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];

#[unsafe(export_name = "I_BindJoystickVariables")]
pub unsafe extern "C" fn configure() {
    unsafe {
        M_BindVariable(c"use_joystick".as_ptr(), &raw mut ENABLED);
        M_BindVariable(c"joystick_index".as_ptr(), &raw mut DEVICE);
        M_BindVariable(c"joystick_x_axis".as_ptr(), &raw mut HORIZONTAL.index);
        M_BindVariable(c"joystick_y_axis".as_ptr(), &raw mut VERTICAL.index);
        M_BindVariable(c"joystick_strafe_axis".as_ptr(), &raw mut STRAFE.index);
        M_BindVariable(c"joystick_x_invert".as_ptr(), &raw mut HORIZONTAL.invert);
        M_BindVariable(c"joystick_y_invert".as_ptr(), &raw mut VERTICAL.invert);
        M_BindVariable(c"joystick_strafe_invert".as_ptr(), &raw mut STRAFE.invert);
        let mut name = [0; 32];
        for (i, button) in BUTTONS[..].iter_mut().enumerate() {
            M_snprintf(
                name.as_mut_ptr(),
                name.len(),
                c"joystick_physical_button%i".as_ptr(),
                i as c_int,
            );
            M_BindVariable(name.as_ptr(), button);
        }
    }
}

// No SDL joystick, CD or text display in the headless configuration.
#[unsafe(export_name = "I_InitJoystick")]
pub extern "C" fn init() {}
#[unsafe(export_name = "I_UpdateJoystick")]
pub extern "C" fn update() {}
#[unsafe(export_name = "I_ShutdownJoystick")]
pub extern "C" fn shutdown() {}
#[unsafe(export_name = "I_Endoom")]
pub extern "C" fn end_screen(_: *const u8) {}

#[unsafe(export_name = "cd_Error")]
pub static mut CD_ERROR: c_int = 0;
#[unsafe(export_name = "I_CDMusInit")]
pub extern "C" fn cd_init() -> c_int {
    0
}
#[unsafe(export_name = "I_CDMusPrintStartup")]
pub extern "C" fn cd_startup() {}
#[unsafe(export_name = "I_CDMusPlay")]
pub extern "C" fn play(_: c_int) -> c_int {
    0
}
#[unsafe(export_name = "I_CDMusStop")]
pub extern "C" fn stop() -> c_int {
    0
}
#[unsafe(export_name = "I_CDMusResume")]
pub extern "C" fn resume() -> c_int {
    0
}
#[unsafe(export_name = "I_CDMusSetVolume")]
pub unsafe extern "C" fn volume(_: c_int) -> c_int {
    unsafe {
        CD_ERROR = 0;
    }
    0
}
#[unsafe(export_name = "I_CDMusFirstTrack")]
pub extern "C" fn first() -> c_int {
    0
}
#[unsafe(export_name = "I_CDMusLastTrack")]
pub extern "C" fn last() -> c_int {
    0
}
#[unsafe(export_name = "I_CDMusTrackLength")]
pub extern "C" fn duration(_: c_int) -> c_int {
    0
}

#[unsafe(export_name = "net_client_connected")]
pub static mut CONNECTED: c_int = 0;
#[unsafe(export_name = "drone")]
pub static mut DRONE: c_int = 0;
#[unsafe(export_name = "I_InitTimidityConfig")]
pub extern "C" fn midi_init() {}
