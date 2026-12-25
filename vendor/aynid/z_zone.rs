// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{CStr, c_char, c_int, c_void};
use core::ptr::null_mut;

const MAGIC: i32 = 0x1d4a11;
const STATIC: i32 = 1;
const FREE: i32 = 4;
const PURGE: i32 = 7;
const MIN_FRAGMENT: i32 = 64;
type Owner = *mut *mut c_void;

#[repr(C)]
struct Block {
    bytes: i32,
    user: Owner,
    tag: i32,
    id: i32,
    next: *mut Block,
    prev: *mut Block,
}
#[repr(C)]
pub struct Zone {
    bytes: i32,
    head: Block,
    rover: *mut Block,
}

#[unsafe(export_name = "mainzone")]
static mut ZONE: *mut Zone = null_mut();

unsafe extern "C" {
    fn I_ZoneBase(bytes: *mut i32) -> *mut Zone;
    fn I_Error(fmt: *const c_char, ...) -> !;
    fn printf(fmt: *const c_char, ...) -> c_int;
    fn fprintf(file: *mut c_void, fmt: *const c_char, ...) -> c_int;
}

// Payloads and headers share the same arena. Keep raw pointers across
// list mutations, including calls which may coalesce adjacent blocks.
unsafe fn header(p: *mut c_void) -> *mut Block {
    unsafe { p.cast::<Block>().sub(1) }
}
unsafe fn data(b: *mut Block) -> *mut c_void {
    unsafe { b.add(1).cast() }
}

#[unsafe(export_name = "Z_ClearZone")]
pub unsafe extern "C" fn clear(z: *mut Zone) {
    unsafe {
        let first = z.add(1).cast::<Block>();
        (*z).head.prev = first;
        (*z).head.next = first;
        (*z).head.user = z.cast();
        (*z).head.tag = STATIC;
        (*z).rover = first;
        (*first).prev = &raw mut (*z).head;
        (*first).next = &raw mut (*z).head;
        (*first).tag = FREE;
        (*first).bytes = (*z).bytes - size_of::<Zone>() as i32;
    }
}

#[unsafe(export_name = "Z_Init")]
pub unsafe extern "C" fn init() {
    unsafe {
        let mut bytes = 0;
        ZONE = I_ZoneBase(&mut bytes);
        (*ZONE).bytes = bytes;
        clear(ZONE);
    }
}

unsafe fn merge_next(left: *mut Block) {
    unsafe {
        let right = (*left).next;
        (*left).bytes += (*right).bytes;
        (*left).next = (*right).next;
        (*(*left).next).prev = left;
        if (*ZONE).rover == right {
            (*ZONE).rover = left;
        }
    }
}

#[unsafe(export_name = "Z_Free")]
pub unsafe extern "C" fn release(p: *mut c_void) {
    unsafe {
        let mut b = header(p);
        if (*b).id != MAGIC {
            I_Error(c"Z_Free: freed a pointer without ZONEID".as_ptr());
        }
        if (*b).tag != FREE && !(*b).user.is_null() {
            *(*b).user = null_mut();
        }
        (*b).tag = FREE;
        (*b).user = null_mut();
        (*b).id = 0;
        if (*(*b).prev).tag == FREE {
            b = (*b).prev;
            merge_next(b);
        }
        if (*(*b).next).tag == FREE {
            merge_next(b);
        }
    }
}

unsafe fn find(bytes: i32) -> *mut Block {
    unsafe {
        let mut base = (*ZONE).rover;
        if (*(*base).prev).tag == FREE {
            base = (*base).prev;
        }
        let start = (*base).prev;
        let mut cursor = base;
        loop {
            if cursor == start {
                I_Error(
                    c"Z_Malloc: failed on allocation of %i bytes".as_ptr(),
                    bytes,
                );
            }
            match (*cursor).tag {
                FREE => cursor = (*cursor).next,
                tag if tag < PURGE => {
                    cursor = (*cursor).next;
                    base = cursor;
                }
                _ => {
                    let before = (*base).prev;
                    release(data(cursor));
                    base = (*before).next;
                    cursor = (*base).next;
                }
            }
            if (*base).tag == FREE && (*base).bytes >= bytes {
                return base;
            }
        }
    }
}

unsafe fn split(b: *mut Block, bytes: i32) {
    unsafe {
        let extra = (*b).bytes - bytes;
        if extra <= MIN_FRAGMENT {
            return;
        }
        let tail = b.byte_add(bytes as usize);
        (*tail).bytes = extra;
        (*tail).tag = FREE;
        (*tail).user = null_mut();
        (*tail).prev = b;
        (*tail).next = (*b).next;
        (*(*tail).next).prev = tail;
        (*b).next = tail;
        (*b).bytes = bytes;
    }
}

#[unsafe(export_name = "Z_Malloc")]
pub unsafe extern "C" fn allocate(n: i32, tag: i32, user: Owner) -> *mut c_void {
    let mask = size_of::<usize>() as i32 - 1;
    let bytes = ((n + mask) & !mask) + size_of::<Block>() as i32;
    unsafe {
        let b = find(bytes);
        split(b, bytes);
        if user.is_null() && tag >= PURGE {
            I_Error(c"Z_Malloc: an owner is required for purgable blocks".as_ptr());
        }
        (*b).user = user;
        (*b).tag = tag;
        let p = data(b);
        if !user.is_null() {
            *user = p;
        }
        (*ZONE).rover = (*b).next;
        (*b).id = MAGIC;
        p
    }
}

#[unsafe(export_name = "Z_FreeTags")]
pub unsafe extern "C" fn free_tags(low: i32, high: i32) {
    unsafe {
        let head = &raw mut (*ZONE).head;
        let mut b = (*head).next;
        while b != head {
            let next = (*b).next;
            if (*b).tag != FREE && (low..=high).contains(&(*b).tag) {
                release(data(b));
            }
            b = next;
        }
    }
}

#[unsafe(export_name = "Z_ChangeTag2")]
pub unsafe extern "C" fn change_tag(p: *mut c_void, tag: i32, file: *const c_char, line: i32) {
    unsafe {
        let b = header(p);
        if (*b).id != MAGIC {
            I_Error(
                c"%s:%i: Z_ChangeTag: block without a ZONEID!".as_ptr(),
                file,
                line,
            );
        }
        if tag >= PURGE && (*b).user.is_null() {
            I_Error(
                c"%s:%i: Z_ChangeTag: an owner is required for purgable blocks".as_ptr(),
                file,
                line,
            );
        }
        (*b).tag = tag;
    }
}

#[unsafe(export_name = "Z_ChangeUser")]
pub unsafe extern "C" fn change_user(p: *mut c_void, user: Owner) {
    unsafe {
        let b = header(p);
        if (*b).id != MAGIC {
            I_Error(c"Z_ChangeUser: Tried to change user for invalid block!".as_ptr());
        }
        (*b).user = user;
        *user = p;
    }
}

#[unsafe(export_name = "Z_FreeMemory")]
pub unsafe extern "C" fn available() -> i32 {
    unsafe {
        let head = &raw mut (*ZONE).head;
        let mut b = (*head).next;
        let mut total = 0;
        while b != head {
            if (*b).tag == FREE || (*b).tag >= PURGE {
                total += (*b).bytes;
            }
            b = (*b).next;
        }
        total
    }
}

#[unsafe(export_name = "Z_ZoneSize")]
pub unsafe extern "C" fn capacity() -> u32 {
    unsafe { (*ZONE).bytes as u32 }
}

enum Output {
    Check,
    Console(i32, i32),
    File(*mut c_void),
}
impl Output {
    unsafe fn report(&self, msg: &CStr) {
        unsafe {
            match *self {
                Self::Check => I_Error(c"Z_CheckHeap: %s\n".as_ptr(), msg.as_ptr()),
                Self::Console(..) => printf(c"ERROR: %s\n".as_ptr(), msg.as_ptr()),
                Self::File(f) => fprintf(f, c"ERROR: %s\n".as_ptr(), msg.as_ptr()),
            };
        }
    }
    unsafe fn inspect(self) {
        let title = c"zone size: %i  location: %p\n".as_ptr();
        let row = c"block:%p    size:%7i    user:%p    tag:%3i\n".as_ptr();
        unsafe {
            match self {
                Self::File(f) => {
                    fprintf(f, title, (*ZONE).bytes, ZONE);
                }
                Self::Console(low, high) => {
                    printf(title, (*ZONE).bytes, ZONE);
                    printf(c"tag range: %i to %i\n".as_ptr(), low, high);
                }
                Self::Check => {}
            }
            let head = &raw mut (*ZONE).head;
            let mut b = (*head).next;
            while b != head {
                match self {
                    Self::File(f) => {
                        fprintf(f, row, b, (*b).bytes, (*b).user, (*b).tag);
                    }
                    Self::Console(low, high) if (low..=high).contains(&(*b).tag) => {
                        printf(row, b, (*b).bytes, (*b).user, (*b).tag);
                    }
                    _ => {}
                }
                let next = (*b).next;
                if next == head {
                    break;
                }
                if b.wrapping_byte_add((*b).bytes as usize) != next {
                    self.report(c"block size does not touch the next block");
                }
                if (*next).prev != b {
                    self.report(c"next block doesn't have proper back link");
                }
                if (*b).tag == FREE && (*next).tag == FREE {
                    self.report(c"two consecutive free blocks");
                }
                b = next;
            }
        }
    }
}

#[unsafe(export_name = "Z_CheckHeap")]
pub unsafe extern "C" fn check() {
    unsafe { Output::Check.inspect() }
}
#[unsafe(export_name = "Z_DumpHeap")]
pub unsafe extern "C" fn dump(low: i32, high: i32) {
    unsafe { Output::Console(low, high).inspect() }
}
#[unsafe(export_name = "Z_FileDumpHeap")]
pub unsafe extern "C" fn file_dump(file: *mut c_void) {
    unsafe { Output::File(file).inspect() }
}
