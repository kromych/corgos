// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{c_char, c_int, c_long, c_void};
use core::ptr::null_mut;

#[repr(C)]
#[derive(PartialEq)]
enum Mode {
    Read,
    Write,
}

#[repr(C)]
pub struct Stream {
    data: *mut u8,
    length: usize,
    capacity: usize,
    pos: u32,
    mode: Mode,
}

unsafe extern "C" {
    fn Z_Malloc(n: c_int, tag: c_int, user: *mut c_void) -> *mut u8;
    fn Z_Free(ptr: *mut c_void);
    fn printf(fmt: *const c_char, ...) -> c_int;
}

unsafe fn allocate(n: usize) -> *mut u8 {
    unsafe { Z_Malloc(n as c_int, 1, null_mut()) }
}

#[unsafe(export_name = "mem_fopen_read")]
pub unsafe extern "C" fn reader(data: *mut u8, length: usize) -> *mut Stream {
    unsafe {
        let s = allocate(size_of::<Stream>()).cast::<Stream>();
        s.write(Stream {
            data,
            length,
            capacity: 0,
            pos: 0,
            mode: Mode::Read,
        });
        s
    }
}

#[unsafe(export_name = "mem_fread")]
pub unsafe extern "C" fn read(buf: *mut u8, width: usize, count: usize, s: &mut Stream) -> usize {
    if s.mode != Mode::Read {
        unsafe {
            printf(c"not a read stream\n".as_ptr());
        }
        return usize::MAX;
    }
    let left = s.length - s.pos as usize;
    let items = count.min(left.checked_div(width).unwrap_or(count));
    let n = width * items;
    if n > 0 {
        unsafe {
            buf.copy_from_nonoverlapping(s.data.add(s.pos as usize), n);
        }
    }
    s.pos += n as u32;
    items
}

#[unsafe(export_name = "mem_fopen_write")]
pub unsafe extern "C" fn writer() -> *mut Stream {
    unsafe {
        let s = allocate(size_of::<Stream>()).cast::<Stream>();
        s.write(Stream {
            data: allocate(1024),
            length: 0,
            capacity: 1024,
            pos: 0,
            mode: Mode::Write,
        });
        s
    }
}

#[unsafe(export_name = "mem_fwrite")]
pub unsafe extern "C" fn write(
    buf: *const u8,
    width: usize,
    count: usize,
    s: &mut Stream,
) -> usize {
    if s.mode != Mode::Write {
        return usize::MAX;
    }
    let n = width * count;
    unsafe {
        while n > s.capacity - s.pos as usize {
            let next = allocate(2 * s.capacity);
            next.copy_from_nonoverlapping(s.data, s.capacity);
            Z_Free(s.data.cast());
            s.data = next;
            s.capacity *= 2;
        }
        if n > 0 {
            s.data.add(s.pos as usize).copy_from_nonoverlapping(buf, n);
        }
    }
    s.pos += n as u32;
    s.length = s.length.max(s.pos as usize);
    count
}

#[unsafe(export_name = "mem_get_buf")]
pub extern "C" fn buffer(s: &Stream, data: &mut *mut u8, n: &mut usize) {
    *data = s.data;
    *n = s.length;
}

#[unsafe(export_name = "mem_fclose")]
pub unsafe extern "C" fn close(s: *mut Stream) {
    unsafe {
        if (*s).mode == Mode::Write {
            Z_Free((*s).data.cast());
        }
        Z_Free(s.cast());
    }
}

#[unsafe(export_name = "mem_ftell")]
pub extern "C" fn tell(s: &Stream) -> c_long {
    s.pos as c_long
}

#[unsafe(export_name = "mem_fseek")]
pub extern "C" fn seek(s: &mut Stream, delta: c_long, origin: c_int) -> c_int {
    let base = match origin {
        0 => 0,
        1 => s.pos,
        2 => s.length as u32,
        _ => return -1,
    };
    let pos = base.wrapping_add(delta as u32);
    if pos as usize >= s.length {
        unsafe {
            printf(c"Error seeking to %i\n".as_ptr(), pos as i32);
        }
        return -1;
    }
    s.pos = pos;
    0
}
