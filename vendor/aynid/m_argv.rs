// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{c_char, c_int};
use core::ptr::null_mut;

#[unsafe(export_name = "myargc")]
pub static mut ARGC: c_int = 0;
#[unsafe(export_name = "myargv")]
pub static mut ARGV: *mut *mut c_char = null_mut();

unsafe extern "C" {
    fn strcasecmp(a: *const c_char, b: *const c_char) -> c_int;
    fn DoomPathSeparator() -> c_int;
    fn strrchr(path: *const c_char, c: c_int) -> *mut c_char;
}

#[unsafe(export_name = "M_CheckParmWithArgs")]
pub unsafe extern "C" fn find(name: *const c_char, required: c_int) -> c_int {
    unsafe {
        (1..ARGC - required)
            .find(|&i| strcasecmp(name, *ARGV.add(i as usize)) == 0)
            .unwrap_or(0)
    }
}

#[unsafe(export_name = "M_CheckParm")]
pub unsafe extern "C" fn index(name: *const c_char) -> c_int {
    unsafe { find(name, 0) }
}

#[unsafe(export_name = "M_ParmExists")]
pub unsafe extern "C" fn has(name: *const c_char) -> c_int {
    unsafe { i32::from(index(name) != 0) }
}

// config.h disables the original response-file expansion.
#[unsafe(export_name = "M_FindResponseFile")]
pub extern "C" fn expand() {}

#[unsafe(export_name = "M_GetExecutableName")]
pub unsafe extern "C" fn executable() -> *mut c_char {
    unsafe {
        let path = *ARGV;
        let sep = strrchr(path, DoomPathSeparator());
        if sep.is_null() { path } else { sep.add(1) }
    }
}

unsafe extern "C" {
    fn D_TryFindWADByName(name: *mut c_char) -> *mut c_char;
    fn W_AddFile(path: *mut c_char) -> *mut core::ffi::c_void;
    fn I_Error(fmt: *const c_char, ...) -> !;
    fn printf(fmt: *const c_char, ...) -> c_int;
}

#[unsafe(export_name = "W_ParseCommandLine")]
pub unsafe extern "C" fn load_files() -> c_int {
    unsafe {
        let mut loading = false;
        let mut modified = false;
        for i in 1..ARGC {
            let arg = *ARGV.add(i as usize);
            if *arg == b'-' as c_char || !loading {
                loading = strcasecmp(arg, c"-file".as_ptr()) == 0;
                if loading && (i + 1 == ARGC || **ARGV.add(i as usize + 1) == b'-' as c_char) {
                    I_Error(c"-file requires a filename".as_ptr());
                }
                continue;
            }
            if *arg == 0 {
                I_Error(c"-file requires a filename".as_ptr());
            }
            let path = D_TryFindWADByName(arg);
            printf(c" adding %s\n".as_ptr(), path);
            if W_AddFile(path).is_null() {
                I_Error(c"Cannot load -file '%s'".as_ptr(), path);
            }
            modified = true;
        }
        i32::from(modified)
    }
}
