// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{CStr, c_char, c_int, c_void};
use core::ptr::{self, null_mut};

const STATIC: i32 = 1;
const CACHE: i32 = 8;
type Text = *const c_char;

// On this little-endian target these two records match the disk layout.
#[repr(C)]
#[derive(Default)]
struct Header {
    magic: [u8; 4],
    count: u32,
    start: u32,
}

#[repr(C)]
struct Record {
    pos: u32,
    length: u32,
    name: [u8; 8],
}

#[repr(C)]
pub struct File {
    methods: *const c_void,
    mapped: *mut u8,
    length: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    pub(crate) name: [u8; 8],
    pub(crate) file: *mut File,
    pos: u32,
    length: u32,
    cache: *mut u8,
    next: *mut Entry,
}

#[unsafe(export_name = "lumpinfo")]
pub static mut ENTRIES: *mut Entry = null_mut();
#[unsafe(export_name = "numlumps")]
pub static mut COUNT: u32 = 0;
static mut BUCKETS: *mut *mut Entry = null_mut();

unsafe extern "C" {
    fn DoomIncludeFile(path: Text);
    fn W_OpenFile(path: Text) -> *mut File;
    fn W_Read(wad: *mut File, start: u32, dst: *mut u8, n: usize) -> usize;
    fn M_ExtractFileBase(path: Text, out: *mut u8);
    fn Z_Malloc(n: i32, tag: i32, owner: *mut *mut u8) -> *mut u8;
    fn Z_Free(p: *mut u8);
    fn Z_ChangeTag2(p: *mut u8, tag: i32, source: Text, line: i32);
    fn Z_ChangeUser(p: *mut u8, owner: *mut *mut u8);
    fn I_BeginRead();
    fn I_EndRead();
    fn I_Error(fmt: Text, ...) -> !;
    fn printf(fmt: Text, ...) -> c_int;
    fn calloc(count: usize, width: usize) -> *mut Entry;
    fn free(p: *mut Entry);
    fn strncasecmp(a: *const u8, b: Text, n: usize) -> c_int;
    fn strncpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn toupper(c: i32) -> i32;
}

#[unsafe(export_name = "W_LumpNameHash")]
pub unsafe extern "C" fn hash(name: *const u8) -> u32 {
    let mut h = 5381u32;
    for i in 0..8 {
        let c = unsafe { *name.add(i) };
        if c == 0 {
            break;
        }
        h = (h << 5) ^ h ^ unsafe { toupper(c.into()) as u32 };
    }
    h
}

// Both the hash chains and the zone allocator point into this array.
unsafe fn extend(count: u32) {
    unsafe {
        let entries = calloc(count as usize, size_of::<Entry>());
        if entries.is_null() {
            I_Error(c"Couldn't realloc lumpinfo".as_ptr());
        }
        for i in 0..COUNT as usize {
            let mut copy = *ENTRIES.add(i);
            if !copy.next.is_null() {
                copy.next = entries.offset(copy.next.offset_from(ENTRIES));
            }
            let dst = entries.add(i);
            dst.write(copy);
            if !copy.cache.is_null() {
                Z_ChangeUser(copy.cache, &raw mut (*dst).cache);
            }
        }
        free(ENTRIES);
        ENTRIES = entries;
        COUNT = count;
    }
}

unsafe fn discard_index() {
    unsafe {
        if !BUCKETS.is_null() {
            Z_Free(BUCKETS.cast());
            BUCKETS = null_mut();
        }
    }
}

#[unsafe(export_name = "W_AddFile")]
pub unsafe extern "C" fn add(path: Text) -> *mut File {
    unsafe {
        let wad = W_OpenFile(path);
        if wad.is_null() {
            printf(c" couldn't open %s\n".as_ptr(), path);
            return null_mut();
        }
        let bytes = CStr::from_ptr(path).to_bytes();
        let is_wad = bytes.len() >= 3 && bytes[bytes.len() - 3..].eq_ignore_ascii_case(b"wad");
        let (records, count) = if is_wad {
            let mut h = Header::default();
            let size = size_of::<Header>();
            if W_Read(wad, 0, (&raw mut h).cast(), size) != size {
                I_Error(c"Short WAD header in %s".as_ptr(), path);
            }
            if &h.magic != b"IWAD" && &h.magic != b"PWAD" {
                I_Error(c"Wad file %s doesn't have IWAD or PWAD id\n".as_ptr(), path);
            }
            let n = h.count as usize * size_of::<Record>();
            if h.start < size as u32
                || h.count == 0
                || h.start as usize + n > (*wad).length as usize
            {
                I_Error(c"Invalid WAD directory in %s".as_ptr(), path);
            }
            let data = Z_Malloc(n as i32, STATIC, null_mut());
            if W_Read(wad, h.start, data, n) != n {
                I_Error(c"Short WAD directory in %s".as_ptr(), path);
            }
            DoomIncludeFile(path);
            (data.cast::<Record>(), h.count)
        } else {
            let one = Z_Malloc(size_of::<Record>() as i32, STATIC, null_mut()).cast::<Record>();
            one.write(Record {
                pos: 0,
                length: (*wad).length,
                name: [0; 8],
            });
            M_ExtractFileBase(path, (*one).name.as_mut_ptr());
            (one, 1)
        };

        let first = COUNT;
        if count > 33_554_432 - first {
            I_Error(c"Too many lumps in %s".as_ptr(), path);
        }
        extend(first + count);
        for i in 0..count {
            let record = &*records.add(i as usize);
            // Empty markers have no data and can carry arbitrary offsets.
            let pos = if record.length == 0 && record.pos > (*wad).length {
                0
            } else {
                record.pos
            };
            if pos > (*wad).length || record.length > (*wad).length - pos {
                I_Error(c"Invalid lump bounds in %s".as_ptr(), path);
            }
            let e = &mut *ENTRIES.add((first + i) as usize);
            e.file = wad;
            e.pos = pos;
            e.length = record.length;
            strncpy(e.name.as_mut_ptr(), record.name.as_ptr(), 8);
        }
        Z_Free(records.cast());
        discard_index();
        wad
    }
}

#[unsafe(export_name = "W_NumLumps")]
pub unsafe extern "C" fn count() -> i32 {
    unsafe { COUNT as i32 }
}

#[unsafe(export_name = "W_CheckNumForName")]
pub unsafe extern "C" fn lookup(name: Text) -> i32 {
    unsafe {
        if BUCKETS.is_null() {
            for i in (0..COUNT as usize).rev() {
                if strncasecmp((*ENTRIES.add(i)).name.as_ptr(), name, 8) == 0 {
                    return i as i32;
                }
            }
        } else {
            let Some(count) = core::num::NonZeroU32::new(COUNT) else {
                return -1;
            };
            let slot = hash(name.cast()) % count;
            let mut node = *BUCKETS.add(slot as usize);
            while let Some(e) = node.as_ref() {
                if strncasecmp(e.name.as_ptr(), name, 8) == 0 {
                    return node.offset_from(ENTRIES) as i32;
                }
                node = e.next;
            }
        }
        -1
    }
}

#[unsafe(export_name = "W_GetNumForName")]
pub unsafe extern "C" fn require(name: Text) -> i32 {
    unsafe {
        let i = lookup(name);
        if i < 0 {
            I_Error(c"W_GetNumForName: %s not found!".as_ptr(), name);
        }
        i
    }
}

#[unsafe(export_name = "W_GetMap")]
pub unsafe extern "C" fn get_map(name: Text) -> i32 {
    unsafe {
        let found = lookup(name);
        if found < 0 {
            I_Error(c"Map %s not found".as_ptr(), name);
        }
        let id = found as usize;
        let map = core::slice::from_raw_parts(ENTRIES.add(id), COUNT as usize - id);
        let section = |i: usize, expected: &CStr| {
            map.get(i).filter(|entry| {
                entry.file == map[0].file
                    && strncasecmp(entry.name.as_ptr(), expected.as_ptr(), 8) == 0
            })
        };
        if section(1, c"TEXTMAP").is_some() {
            I_Error(
                c"Map %s uses unsupported UDMF format (TEXTMAP)".as_ptr(),
                name,
            );
        }
        if section(11, c"BEHAVIOR").is_some() {
            I_Error(
                c"Map %s uses unsupported Hexen format (BEHAVIOR)".as_ptr(),
                name,
            );
        }
        let parts = [
            (c"THINGS", 10, false),
            (c"LINEDEFS", 14, false),
            (c"SIDEDEFS", 30, false),
            (c"VERTEXES", 4, false),
            (c"SEGS", 12, false),
            (c"SSECTORS", 4, false),
            (c"NODES", 28, true),
            (c"SECTORS", 26, false),
            (c"REJECT", 1, true),
            (c"BLOCKMAP", 2, false),
        ];
        for (i, (part, stride, allow_empty)) in (1..).zip(parts) {
            let Some(entry) = section(i, part) else {
                I_Error(
                    c"Map %s is missing %s or has it out of order".as_ptr(),
                    name,
                    part.as_ptr(),
                );
            };
            if !entry.length.is_multiple_of(stride) || (!allow_empty && entry.length == 0) {
                I_Error(c"Map %s has invalid %s data".as_ptr(), name, part.as_ptr());
            }
            // LINEDEFS through SECTORS use 16-bit indices.
            if (2..=8).contains(&i) && entry.length > 32768 * stride {
                I_Error(
                    c"Map %s has too many %s for classic Doom".as_ptr(),
                    name,
                    part.as_ptr(),
                );
            }
        }
        found
    }
}

#[unsafe(export_name = "W_LumpLength")]
pub unsafe extern "C" fn length(i: u32) -> i32 {
    unsafe {
        if i >= COUNT {
            I_Error(c"W_LumpLength: %i >= numlumps".as_ptr(), i);
        }
        (*ENTRIES.add(i as usize)).length as i32
    }
}

#[unsafe(export_name = "W_ReadLump")]
pub unsafe extern "C" fn read(i: u32, dst: *mut u8) {
    unsafe {
        if i >= COUNT {
            I_Error(c"W_ReadLump: %i >= numlumps".as_ptr(), i);
        }
        let e = &*ENTRIES.add(i as usize);
        I_BeginRead();
        let got = W_Read(e.file, e.pos, dst, e.length as usize);
        if got < e.length as usize {
            I_Error(
                c"W_ReadLump: only read %i of %i on lump %i".as_ptr(),
                got as i32,
                e.length,
                i,
            );
        }
        I_EndRead();
    }
}

#[unsafe(export_name = "W_CacheLumpNum")]
pub unsafe extern "C" fn cache(i: i32, tag: i32) -> *mut u8 {
    unsafe {
        if i as u32 >= COUNT {
            I_Error(c"W_CacheLumpNum: %i >= numlumps".as_ptr(), i);
        }
        let e = ENTRIES.add(i as usize);
        let mapped = (*(*e).file).mapped;
        if !mapped.is_null() {
            return mapped.add((*e).pos as usize);
        }
        if (*e).cache.is_null() {
            let p = Z_Malloc((*e).length as i32, tag, &raw mut (*e).cache);
            (*e).cache = p;
            read(i as u32, p);
        } else {
            Z_ChangeTag2((*e).cache, tag, c"w_wad.c".as_ptr(), 410);
        }
        (*e).cache
    }
}

#[unsafe(export_name = "W_CacheLumpName")]
pub unsafe extern "C" fn cache_name(name: Text, tag: i32) -> *mut u8 {
    unsafe { cache(require(name), tag) }
}

#[unsafe(export_name = "W_ReleaseLumpNum")]
pub unsafe extern "C" fn release(i: i32) {
    unsafe {
        if i as u32 >= COUNT {
            I_Error(c"W_ReleaseLumpNum: %i >= numlumps".as_ptr(), i);
        }
        let e = &*ENTRIES.add(i as usize);
        if (*e.file).mapped.is_null() {
            Z_ChangeTag2(e.cache, CACHE, c"w_wad.c".as_ptr(), 461);
        }
    }
}

#[unsafe(export_name = "W_ReleaseLumpName")]
pub unsafe extern "C" fn release_name(name: Text) {
    unsafe { release(require(name)) }
}

#[unsafe(export_name = "W_GenerateHashTable")]
pub unsafe extern "C" fn generate() {
    unsafe {
        discard_index();
        let Some(count) = core::num::NonZeroU32::new(COUNT) else {
            return;
        };
        let bytes = COUNT as usize * size_of::<*mut Entry>();
        BUCKETS = Z_Malloc(bytes as i32, STATIC, null_mut()).cast();
        ptr::write_bytes(BUCKETS, 0, COUNT as usize);
        for i in 0..COUNT as usize {
            let e = ENTRIES.add(i);
            let slot = hash((*e).name.as_ptr()) % count;
            let head = BUCKETS.add(slot as usize);
            (*e).next = *head;
            *head = e;
        }
    }
}

#[unsafe(export_name = "W_CheckCorrectIWAD")]
pub unsafe extern "C" fn check_game(mission: i32) {
    for (other, marker, game) in [
        (0, c"POSSA1", c"Doom"),
        (6, c"IMPXA1", c"Heretic"),
        (7, c"ETTNA1", c"Hexen"),
        (8, c"AGRDA1", c"Strife"),
    ] {
        unsafe {
            if mission != other && lookup(marker.as_ptr()) >= 0 {
                I_Error(c"This IWAD requires a %s engine.".as_ptr(), game.as_ptr());
            }
        }
    }
}
