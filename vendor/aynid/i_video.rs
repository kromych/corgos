// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use core::ffi::{CStr, c_char, c_void};
use core::{ptr, slice};

const WIDTH: usize = 320;
const HEIGHT: usize = 200;
const PITCH: usize = 640;

#[unsafe(export_name = "I_VideoBuffer")]
pub static mut VIDEO: *mut u8 = ptr::null_mut();
#[unsafe(export_name = "usegamma")]
pub static mut GAMMA: i32 = 0;
#[unsafe(export_name = "fb_scaling")]
pub static mut SCALE: i32 = 1;
#[unsafe(export_name = "screenvisible")]
pub static mut VISIBLE: i32 = 0;
#[unsafe(export_name = "screensaver_mode")]
pub static mut SCREENSAVER: i32 = 0;
#[unsafe(export_name = "usemouse")]
pub static mut MOUSE: i32 = 0;
#[unsafe(export_name = "mouse_acceleration")]
pub static mut ACCELERATION: f32 = 2.0;
#[unsafe(export_name = "mouse_threshold")]
pub static mut THRESHOLD: i32 = 10;

unsafe extern "C" {
    static gammatable: [[u8; 256]; 5];
    static myargv: *const *const c_char;
    static DG_ScreenBuffer: *mut u8;
    fn DG_DrawFrame();
    fn DG_SetWindowTitle(s: *const c_char);
    fn M_CheckParmWithArgs(arg: *const c_char, count: i32) -> i32;
    fn DoomVideoLog(bits: i32, scale: i32, manual: i32);
    fn I_InitInput();
    fn I_GetEvent();
    fn Z_Malloc(n: i32, tag: i32, owner: *mut c_void) -> *mut u8;
    fn Z_Free(ptr: *mut u8);
    fn I_Error(message: *const c_char, ...) -> !;
    fn atoi(s: *const c_char) -> i32;
    fn puts(s: *const c_char) -> i32;
}

static mut BITS: i32 = 32;
pub(crate) static mut WIDE: [u32; 256] = [0; 256];
static mut NARROW: [u16; 256] = [0; 256];

#[unsafe(export_name = "I_SetPalette")]
pub extern "C" fn palette(src: &[[u8; 3]; 256]) {
    let ramp = unsafe { &gammatable[GAMMA as usize] };
    for (i, triple) in src.iter().enumerate() {
        let [r, g, b] = triple.map(|ch| u32::from(ramp[ch as usize]));
        unsafe {
            WIDE[i] = r << 16 | g << 8 | b;
            NARROW[i] = ((r >> 3) << 11 | (g >> 2) << 5 | b >> 3) as u16;
        }
    }
}

#[unsafe(export_name = "cmap_to_rgb565")]
pub unsafe extern "C" fn sample(dst: *mut u16, src: *const u8, count: i32) {
    unsafe {
        for i in 0..count as usize {
            dst.add(i * SCALE as usize)
                .write(NARROW[*src.add(i) as usize]);
        }
    }
}

unsafe fn expand<T: Copy>(dst: *mut T, src: &[u8], colors: &[T], scale: usize) {
    let output = unsafe { slice::from_raw_parts_mut(dst, src.len() * scale) };
    for (run, &index) in output.chunks_exact_mut(scale).zip(src) {
        run.fill(colors[index as usize]);
    }
}

#[unsafe(export_name = "cmap_to_fb")]
pub unsafe extern "C" fn convert(dst: *mut u8, src: *const u8, count: i32) {
    unsafe {
        let row = slice::from_raw_parts(src, count as usize);
        match BITS {
            16 => expand(dst.cast(), row, &NARROW[..], SCALE as usize),
            _ => expand(dst.cast(), row, &WIDE[..], SCALE as usize),
        }
    }
}

#[unsafe(export_name = "I_InitGraphics")]
pub extern "C" fn init() {
    unsafe {
        let mode = M_CheckParmWithArgs(c"-gfxmode".as_ptr(), 1);
        BITS = if mode == 0 {
            32
        } else {
            let value = *myargv.add(mode as usize + 1);
            match CStr::from_ptr(value).to_bytes() {
                b"rgb565" => 16,
                b"rgba8888" => 32,
                _ => I_Error(c"Unknown gfxmode value: %s\n".as_ptr(), value),
            }
        };
        let scaling = M_CheckParmWithArgs(c"-scaling".as_ptr(), 1);
        SCALE = if scaling > 0 {
            atoi(*myargv.add(scaling as usize + 1))
        } else {
            2
        };
        if !matches!(SCALE, 1 | 2) {
            I_Error(c"Invalid framebuffer scale".as_ptr());
        }
        DoomVideoLog(BITS, SCALE, scaling);
        VIDEO = Z_Malloc((WIDTH * HEIGHT) as i32, 1, ptr::null_mut());
        VISIBLE = 1;
        I_InitInput();
    }
}

#[unsafe(export_name = "I_ShutdownGraphics")]
pub extern "C" fn shutdown() {
    unsafe { Z_Free(VIDEO) };
}

#[unsafe(export_name = "I_FinishUpdate")]
pub extern "C" fn finish() {
    unsafe {
        if !crate::art::ENABLED {
            let scale = SCALE as usize;
            let bytes = BITS as usize / 8;
            let stride = PITCH * bytes;
            let left = (PITCH - WIDTH * scale) / 2;
            for y in 0..HEIGHT {
                let row = DG_ScreenBuffer.add((y * scale * PITCH + left) * bytes);
                convert(row, VIDEO.add(y * WIDTH), WIDTH as i32);
                if scale == 2 {
                    ptr::copy_nonoverlapping(row, row.add(stride), stride);
                }
            }
        }
        DG_DrawFrame();
    }
}

#[unsafe(export_name = "I_ReadScreen")]
pub unsafe extern "C" fn read(dst: *mut u8) {
    unsafe { ptr::copy_nonoverlapping(VIDEO, dst, WIDTH * HEIGHT) };
}

// The original nearest-color search reads a separate all-zero table.
#[unsafe(export_name = "I_GetPaletteIndex")]
pub extern "C" fn nearest(_: i32, _: i32, _: i32) -> i32 {
    unsafe {
        puts(c"I_GetPaletteIndex".as_ptr());
    }
    0
}

#[unsafe(export_name = "I_SetWindowTitle")]
pub unsafe extern "C" fn title(s: *const c_char) {
    unsafe { DG_SetWindowTitle(s) };
}
#[unsafe(export_name = "I_StartTic")]
pub extern "C" fn tic() {
    unsafe { I_GetEvent() };
}
#[unsafe(export_name = "I_StartFrame")]
pub extern "C" fn start_frame() {}
#[unsafe(export_name = "I_UpdateNoBlit")]
pub extern "C" fn no_blit() {}
#[unsafe(export_name = "I_BeginRead")]
pub extern "C" fn begin_read() {}
#[unsafe(export_name = "I_EndRead")]
pub extern "C" fn end_read() {}
#[unsafe(export_name = "I_GraphicsCheckCommandLine")]
pub extern "C" fn check_args() {}
#[unsafe(export_name = "I_SetGrabMouseCallback")]
pub extern "C" fn grab(_: Option<extern "C" fn() -> i32>) {}
#[unsafe(export_name = "I_EnableLoadingDisk")]
pub extern "C" fn disk() {}
#[unsafe(export_name = "I_BindVideoVariables")]
pub extern "C" fn bind() {}
#[unsafe(export_name = "I_DisplayFPSDots")]
pub extern "C" fn dots(_: i32) {}
#[unsafe(export_name = "I_CheckIsScreensaver")]
pub extern "C" fn check_saver() {}
