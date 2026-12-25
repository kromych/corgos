// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{c_char, c_int, c_long, c_void};
use core::ptr::null_mut;

#[repr(C)]
pub struct Backend {
    open: unsafe extern "C" fn(*const c_char) -> *mut File,
    close: unsafe extern "C" fn(*mut File),
    read: unsafe extern "C" fn(*mut File, u32, *mut u8, usize) -> usize,
}

#[repr(C)]
pub struct File {
    methods: *const Backend,
    mapped: *mut u8,
    length: u32,
}

#[repr(C)]
struct Stream {
    wad: File,
    handle: *mut c_void,
}

unsafe extern "C" {
    fn fopen(path: *const c_char, mode: *const c_char) -> *mut c_void;
    fn fclose(file: *mut c_void) -> c_int;
    fn fseek(file: *mut c_void, start: c_long, origin: c_int) -> c_int;
    fn fread(buf: *mut u8, width: usize, count: usize, file: *mut c_void) -> usize;
    fn M_FileLength(file: *mut c_void) -> c_long;
    fn I_Error(fmt: *const c_char, ...) -> !;
    fn Z_Malloc(bytes: i32, tag: i32, owner: *mut c_void) -> *mut Stream;
    fn Z_Free(stream: *mut Stream);
}

// The pinned config.h disables mmap, leaving a single backend.
#[unsafe(export_name = "stdc_wad_file")]
pub static STDIO: Backend = Backend {
    open: open_stdio,
    close: close_stdio,
    read: read_stdio,
};

unsafe extern "C" fn open_stdio(path: *const c_char) -> *mut File {
    unsafe {
        let handle = fopen(path, c"rb".as_ptr());
        if handle.is_null() {
            return null_mut();
        }
        // Leave room for alignment and the zone header in signed byte counts.
        let n = M_FileLength(handle);
        if !(0..=0x7fff_ff80).contains(&n) {
            I_Error(c"Invalid or unsupported file size for %s".as_ptr(), path);
        }
        let stream = Z_Malloc(size_of::<Stream>() as i32, 1, null_mut());
        stream.write(Stream {
            wad: File {
                methods: &STDIO,
                mapped: null_mut(),
                length: n as u32,
            },
            handle,
        });
        &raw mut (*stream).wad
    }
}

unsafe extern "C" fn close_stdio(wad: *mut File) {
    unsafe {
        let stream = wad.cast::<Stream>();
        fclose((*stream).handle);
        Z_Free(stream);
    }
}

unsafe extern "C" fn read_stdio(wad: *mut File, start: u32, buf: *mut u8, n: usize) -> usize {
    unsafe {
        let handle = (*wad.cast::<Stream>()).handle;
        if fseek(handle, start as c_long, 0) != 0 {
            return 0;
        }
        fread(buf, 1, n, handle)
    }
}

#[unsafe(export_name = "W_OpenFile")]
pub unsafe extern "C" fn open(path: *const c_char) -> *mut File {
    unsafe { (STDIO.open)(path) }
}

#[unsafe(export_name = "W_CloseFile")]
pub unsafe extern "C" fn close(wad: *mut File) {
    unsafe { ((*(*wad).methods).close)(wad) }
}

#[unsafe(export_name = "W_Read")]
pub unsafe extern "C" fn read(wad: *mut File, start: u32, buf: *mut u8, n: usize) -> usize {
    unsafe { ((*(*wad).methods).read)(wad, start, buf, n) }
}
