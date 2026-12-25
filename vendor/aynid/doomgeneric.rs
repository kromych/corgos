// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{c_char, c_int, c_void};
use core::ptr;

type Args = *mut *mut c_char;
unsafe extern "C" {
    static mut myargc: c_int;
    static mut myargv: Args;
    fn M_FindResponseFile();
    fn malloc(n: usize) -> *mut c_void;
    fn DG_Init();
    fn D_DoomMain();
}

#[unsafe(export_name = "DG_ScreenBuffer")]
pub static mut SCREEN: *mut u32 = ptr::null_mut();

#[unsafe(export_name = "doomgeneric_Create")]
pub unsafe extern "C" fn create(argc: c_int, argv: Args) {
    unsafe {
        myargc = argc;
        myargv = argv;
        M_FindResponseFile();
        SCREEN = malloc(640 * 400 * size_of::<u32>()).cast();
        DG_Init();
        D_DoomMain();
    }
}
