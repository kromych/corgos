// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::c_void;
use core::ptr::null_mut;

#[repr(C)]
struct Entry {
    name: [u8; 8],
    file: *mut c_void,
    position: u32,
    length: u32,
    cache: *mut c_void,
    next: *mut Entry,
}
type Context = [u32; 23];

unsafe extern "C" {
    static mut numlumps: u32;
    static mut lumpinfo: *const Entry;
    fn realloc(p: *mut *mut c_void, bytes: usize) -> *mut *mut c_void;
    fn free(p: *mut *mut c_void);
    fn SHA1_Init(ctx: *mut Context);
    fn SHA1_UpdateString(ctx: *mut Context, s: *const u8);
    fn SHA1_UpdateInt32(ctx: *mut Context, value: u32);
    fn SHA1_Final(out: *mut u8, ctx: *mut Context);
}

struct Catalog {
    files: *mut *mut c_void,
    count: usize,
}

impl Catalog {
    fn number(&mut self, file: *mut c_void) -> u32 {
        unsafe {
            for i in 0..self.count {
                if *self.files.add(i) == file {
                    return i as u32;
                }
            }
            let index = self.count;
            self.count += 1;
            self.files = realloc(self.files, self.count * size_of::<*mut c_void>());
            *self.files.add(index) = file;
            index as u32
        }
    }
}

impl Drop for Catalog {
    fn drop(&mut self) {
        unsafe { free(self.files) }
    }
}

#[unsafe(export_name = "W_Checksum")]
pub unsafe extern "C" fn checksum(out: *mut u8) {
    let mut ctx = [0; 23];
    let mut catalog = Catalog {
        files: null_mut(),
        count: 0,
    };
    unsafe {
        SHA1_Init(&mut ctx);
        for i in 0..numlumps {
            let entry = &*lumpinfo.add(i as usize);
            let mut name = [0; 9];
            name[..8].copy_from_slice(&entry.name);
            SHA1_UpdateString(&mut ctx, name.as_ptr());
            SHA1_UpdateInt32(&mut ctx, catalog.number(entry.file));
            SHA1_UpdateInt32(&mut ctx, entry.position);
            SHA1_UpdateInt32(&mut ctx, entry.length);
        }
        SHA1_Final(out, &mut ctx);
    }
}
