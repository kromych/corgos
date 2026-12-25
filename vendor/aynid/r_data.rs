// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use crate::w_wad;
use core::ffi::{c_char, c_void};
use core::mem::size_of;
use core::ptr::{self, null_mut};
use core::slice;

const STATIC: i32 = 1;
const CACHE: i32 = 8;

#[repr(C)]
#[derive(Clone, Copy)]
struct Patch {
    x: i16,
    y: i16,
    lump: i32,
}
#[repr(C)]
struct Texture {
    name: [u8; 8],
    width: i16,
    height: i16,
    index: i32,
    next: *mut Texture,
    count: i16,
    first: Patch,
}

impl Texture {
    // The zone allocation includes the rest of the variable-length patch list.
    unsafe fn pieces<'a>(t: *const Self) -> &'a [Patch] {
        unsafe { slice::from_raw_parts(&raw const (*t).first, (*t).count as usize) }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Frame {
    pub(crate) rotate: i32,
    pub(crate) lumps: [i16; 8],
    pub(crate) flips: [u8; 8],
}
#[repr(C)]
pub(crate) struct Sprite {
    pub(crate) count: i32,
    pub(crate) frames: *const Frame,
}
#[repr(C)]
struct Node {
    prev: *mut Node,
    next: *mut Node,
    action: *const c_void,
}
#[repr(C)]
struct Actor {
    links: Node,
    pos: [i32; 3],
    chain: [usize; 2],
    angle: u32,
    sprite: i32,
}
#[repr(C)]
struct Sector {
    heights: [i32; 2],
    floor: i16,
    ceiling: i16,
    rest: [u8; 116],
}
#[repr(C)]
struct Side {
    origin: [i32; 2],
    top: i16,
    bottom: i16,
    middle: i16,
    area: *mut Sector,
}

#[unsafe(export_name = "firstflat")]
static mut FIRST_FLAT: i32 = 0;
#[unsafe(export_name = "lastflat")]
static mut LAST_FLAT: i32 = 0;
#[unsafe(export_name = "numflats")]
static mut FLATS: i32 = 0;
#[unsafe(export_name = "firstspritelump")]
static mut FIRST_SPRITE: i32 = 0;
#[unsafe(export_name = "lastspritelump")]
static mut LAST_SPRITE: i32 = 0;
#[unsafe(export_name = "numspritelumps")]
static mut IMAGES: i32 = 0;
#[unsafe(export_name = "numtextures")]
static mut COUNT: i32 = 0;
#[unsafe(export_name = "texturewidthmask")]
static mut MASK: *mut i32 = null_mut();
#[unsafe(export_name = "textureheight")]
static mut HEIGHT: *mut i32 = null_mut();
#[unsafe(export_name = "texturecompositesize")]
static mut SIZE: *mut i32 = null_mut();
#[unsafe(export_name = "texturecolumnlump")]
static mut LUMPS: *mut *mut i16 = null_mut();
#[unsafe(export_name = "texturecolumnofs")]
static mut OFFSETS: *mut *mut u16 = null_mut();
#[unsafe(export_name = "texturetranslation")]
static mut TEXTURE_IDS: *mut i32 = null_mut();
#[unsafe(export_name = "flattranslation")]
static mut FLAT_IDS: *mut i32 = null_mut();
#[unsafe(export_name = "spritewidth")]
static mut WIDTH: *mut i32 = null_mut();
#[unsafe(export_name = "spriteoffset")]
static mut LEFT: *mut i32 = null_mut();
#[unsafe(export_name = "spritetopoffset")]
static mut TOP: *mut i32 = null_mut();
#[unsafe(export_name = "colormaps")]
static mut MAPS: *mut u8 = null_mut();
#[unsafe(export_name = "flatmemory")]
static mut FLAT_BYTES: i32 = 0;
#[unsafe(export_name = "texturememory")]
static mut TEXTURE_BYTES: i32 = 0;
#[unsafe(export_name = "spritememory")]
static mut SPRITE_BYTES: i32 = 0;

static mut TEXTURES: *mut *mut Texture = null_mut();
static mut BUCKETS: *mut *mut Texture = null_mut();
static mut COMPOSITES: *mut *mut u8 = null_mut();

unsafe extern "C" {
    static mut demoplayback: i32;
    static mut skytexture: i32;
    static mut numsectors: i32;
    static mut sectors: *const Sector;
    static mut numsides: i32;
    static mut sides: *const Side;
    static mut numsprites: i32;
    static mut sprites: *const Sprite;
    static mut thinkercap: Node;
    fn P_MobjThinker(m: *mut Actor);
    fn W_LumpLength(id: i32) -> i32;
    fn W_GetNumForName(s: *const c_char) -> i32;
    fn W_CheckNumForName(s: *const c_char) -> i32;
    fn W_LumpNameHash(s: *const c_char) -> u32;
    fn W_CacheLumpNum(id: i32, tag: i32) -> *mut u8;
    fn W_ReleaseLumpNum(id: i32);
    fn Z_Malloc(n: i32, tag: i32, owner: *mut *mut u8) -> *mut u8;
    fn Z_Free(p: *mut c_void);
    fn Z_ChangeTag2(p: *mut u8, tag: i32, file: *const c_char, line: i32);
    fn I_Error(msg: *const c_char, ...) -> !;
    fn I_ConsoleStdout() -> i32;
    fn strncasecmp(a: *const c_char, b: *const c_char, n: usize) -> i32;
    fn putchar(c: i32) -> i32;
    fn puts(s: *const c_char) -> i32;
}

unsafe fn alloc<T>(n: usize) -> *mut T {
    unsafe { Z_Malloc((n * size_of::<T>()) as i32, STATIC, null_mut()).cast() }
}

// Short-lived flag arrays are released when each precache pass finishes.
struct Flags(*mut u8, usize);
impl Flags {
    unsafe fn new(n: usize) -> Self {
        unsafe {
            let p = alloc::<u8>(n);
            p.write_bytes(0, n);
            Self(p, n)
        }
    }
    fn bytes(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self.0, self.1) }
    }
}
impl Drop for Flags {
    fn drop(&mut self) {
        unsafe { Z_Free(self.0.cast()) }
    }
}

fn read16(src: &[u8], i: usize) -> i32 {
    i16::from_le_bytes([src[i], src[i + 1]]) as i32
}
fn read32(src: &[u8], i: usize) -> i32 {
    i32::from_le_bytes([src[i], src[i + 1], src[i + 2], src[i + 3]])
}
unsafe fn load<'a>(id: i32, tag: i32) -> &'a [u8] {
    unsafe { slice::from_raw_parts(W_CacheLumpNum(id, tag), W_LumpLength(id) as usize) }
}

#[unsafe(export_name = "R_DrawColumnInCache")]
unsafe extern "C" fn paint(mut src: *const u8, dst: *mut u8, y: i32, height: i32) {
    unsafe {
        while *src != 255 {
            let pos = y + *src as i32;
            let n = *src.add(1) as i32;
            let first = pos.max(0);
            let last = (pos + n).min(height);
            // Clipping shortens the post without moving its source.
            if last > first {
                src.add(3)
                    .copy_to_nonoverlapping(dst.add(first as usize), (last - first) as usize);
            }
            src = src.add(n as usize + 4);
        }
    }
}

unsafe fn visit_columns(id: usize, mut visit: impl FnMut(usize, Patch, &[u8], usize)) {
    unsafe {
        let t = *TEXTURES.add(id);
        let width = (*t).width as i32;
        for &p in Texture::pieces(t) {
            let image = load(p.lump, CACHE);
            let left = p.x as i32;
            let end = (left + read16(image, 0)).min(width);
            for x in left.max(0)..end {
                let pos = read32(image, 8 + 4 * (x - left) as usize) as usize;
                visit(x as usize, p, image, pos);
            }
        }
    }
}

#[unsafe(export_name = "R_GenerateLookup")]
unsafe extern "C" fn index_columns(id: i32) {
    unsafe {
        let i = id as usize;
        let t = &**TEXTURES.add(i);
        *COMPOSITES.add(i) = null_mut();
        *SIZE.add(i) = 0;
        let mut flags = Flags::new(t.width as usize);
        let counts = flags.bytes();
        let lumps = *LUMPS.add(i);
        let offsets = *OFFSETS.add(i);
        visit_columns(i, |x, p, _, pos| {
            counts[x] = counts[x].wrapping_add(1);
            *lumps.add(x) = p.lump as i16;
            *offsets.add(x) = (pos + 3) as u16;
        });
        for (x, &n) in counts.iter().enumerate() {
            match n {
                0 => {
                    puts(c"R_GenerateLookup: column without a patch".as_ptr());
                    return;
                }
                1 => continue,
                _ => {
                    *lumps.add(x) = -1;
                    *offsets.add(x) = *SIZE.add(i) as u16;
                    *SIZE.add(i) += t.height as i32;
                    if *SIZE.add(i) > 65536 {
                        I_Error(c"R_GenerateLookup: texture exceeds 64k".as_ptr());
                    }
                }
            }
        }
    }
}

#[unsafe(export_name = "R_GenerateComposite")]
unsafe extern "C" fn compose(id: i32) {
    unsafe {
        let i = id as usize;
        let h = (**TEXTURES.add(i)).height as i32;
        let block = Z_Malloc(*SIZE.add(i), STATIC, COMPOSITES.add(i));
        visit_columns(i, |x, p, image, pos| {
            if *(*LUMPS.add(i)).add(x) < 0 {
                let dst = block.add(*(*OFFSETS.add(i)).add(x) as usize);
                paint(image[pos..].as_ptr(), dst, p.y as i32, h);
            }
        });
        Z_ChangeTag2(block, CACHE, c"r_data.rs".as_ptr(), 0);
    }
}

#[unsafe(export_name = "R_GetColumn")]
unsafe extern "C" fn column(id: i32, col: i32) -> *mut u8 {
    unsafe {
        let i = id as usize;
        let x = (col & *MASK.add(i)) as usize;
        let lump = *(*LUMPS.add(i)).add(x);
        let pos = *(*OFFSETS.add(i)).add(x) as usize;
        if lump > 0 {
            return W_CacheLumpNum(lump as i32, CACHE).add(pos);
        }
        if (*COMPOSITES.add(i)).is_null() {
            compose(id);
        }
        (*COMPOSITES.add(i)).add(pos)
    }
}

unsafe fn bucket(name: *const c_char) -> usize {
    unsafe { (W_LumpNameHash(name) % COUNT as u32) as usize }
}
unsafe fn index_names() {
    unsafe {
        BUCKETS = alloc(COUNT as usize);
        BUCKETS.write_bytes(0, COUNT as usize);
        // Prepend in reverse order to keep the first texture with a given name.
        for i in (0..COUNT as usize).rev() {
            let p = *TEXTURES.add(i);
            let t = &mut *p;
            let head = BUCKETS.add(bucket(t.name.as_ptr().cast()));
            t.index = i as i32;
            t.next = *head;
            *head = p;
        }
    }
}

unsafe fn identity(n: usize) -> *mut i32 {
    unsafe {
        let table = alloc::<i32>(n + 1);
        for i in 0..n {
            *table.add(i) = i as i32;
        }
        table
    }
}

unsafe fn patch_names() -> *mut [i32] {
    unsafe {
        let id = W_GetNumForName(c"PNAMES".as_ptr());
        let src = load(id, STATIC);
        let count = read32(src, 0) as usize;
        let list = alloc::<i32>(count);
        let mut name = [0u8; 9];
        for i in 0..count {
            let start = 4 + i * 8;
            name[..8].copy_from_slice(&src[start..start + 8]);
            *list.add(i) = W_CheckNumForName(name.as_ptr().cast());
        }
        W_ReleaseLumpNum(id);
        ptr::slice_from_raw_parts_mut(list, count)
    }
}

unsafe fn parse(id: usize, src: &[u8], list: &[i32]) {
    unsafe {
        let n = read16(src, 20);
        let w = read16(src, 12);
        let h = read16(src, 14);
        if n < 1 || n as usize > (src.len() - 22) / 10 || w < 1 || h < 1 {
            I_Error(c"R_InitTextures: invalid dimensions or patch count".as_ptr());
        }
        let t = Z_Malloc(32 + n * 8, STATIC, null_mut()).cast::<Texture>();
        *TEXTURES.add(id) = t;
        (*t).width = w as i16;
        (*t).height = h as i16;
        (*t).count = n as i16;
        (*t).name.copy_from_slice(&src[..8]);
        let parts = &raw mut (*t).first;
        for j in 0..n as usize {
            let start = 22 + 10 * j;
            let index = read16(src, start + 4) as usize;
            let lump = list.get(index).copied().unwrap_or(-1);
            if lump < 0 {
                I_Error(c"R_InitTextures: missing patch in texture".as_ptr());
            }
            parts.add(j).write(Patch {
                x: read16(src, start) as i16,
                y: read16(src, start + 2) as i16,
                lump,
            });
        }
        *LUMPS.add(id) = alloc(w as usize);
        *OFFSETS.add(id) = alloc(w as usize);
        *MASK.add(id) = (1 << w.ilog2()) - 1;
        *HEIGHT.add(id) = h << 16;
    }
}

unsafe fn directory(src: &[u8], first: usize, count: usize, list: &[i32]) {
    unsafe {
        if count > (src.len() - 4) / 4 {
            I_Error(c"R_InitTextures: bad directory size".as_ptr());
        }
        for i in 0..count {
            if (first + i) & 63 == 0 {
                putchar(46);
            }
            let pos = read32(src, 4 + 4 * i) as usize;
            if pos + 22 > src.len() {
                I_Error(c"R_InitTextures: bad texture directory".as_ptr());
            }
            parse(first + i, &src[pos..], list);
        }
    }
}

#[unsafe(export_name = "R_InitTextures")]
unsafe extern "C" fn init_textures() {
    unsafe {
        let names = patch_names();
        let id = W_GetNumForName(c"TEXTURE1".as_ptr());
        let first = load(id, STATIC);
        let n = read32(first, 0) as usize;
        let other = W_CheckNumForName(c"TEXTURE2".as_ptr());
        let second = (other >= 0).then(|| load(other, STATIC));
        let m = second.map_or(0, |src| read32(src, 0) as usize);
        let count = n + m;
        COUNT = count as i32;
        TEXTURES = alloc(count);
        LUMPS = alloc(count);
        OFFSETS = alloc(count);
        COMPOSITES = alloc(count);
        SIZE = alloc(count);
        MASK = alloc(count);
        HEIGHT = alloc(count);
        let total = W_GetNumForName(c"S_END".as_ptr()) - W_GetNumForName(c"S_START".as_ptr()) - 1;
        if I_ConsoleStdout() != 0 {
            let slots = (total + 63) / 64 + (COUNT + 63) / 64 + 9;
            putchar(91);
            for _ in 0..slots {
                putchar(32);
            }
            putchar(93);
            for _ in 0..=slots {
                putchar(8);
            }
        }
        directory(first, 0, n, &*names);
        if let Some(src) = second {
            directory(src, n, m, &*names);
        }
        Z_Free(names.cast());
        W_ReleaseLumpNum(id);
        if other >= 0 {
            W_ReleaseLumpNum(other);
        }
        for i in 0..COUNT {
            index_columns(i);
        }
        TEXTURE_IDS = identity(count);
        index_names();
    }
}

// Sectors and saves carry signed 16-bit slots. Preserve the first range,
// including markers. Later ranges replace the artwork in place.
#[derive(Clone, Copy)]
struct Slot {
    lump: i32,
    next: i32,
}

const MAX_FLATS: usize = i16::MAX as usize + 1;
const BUCKET_COUNT: usize = 1024;
static mut SLOTS: [Slot; MAX_FLATS] = [Slot { lump: 0, next: 0 }; MAX_FLATS];
static mut HEADS: [i32; BUCKET_COUNT] = [0; BUCKET_COUNT];

unsafe fn flat_bucket(name: *const c_char) -> usize {
    unsafe { W_LumpNameHash(name) as usize % BUCKET_COUNT }
}

pub(crate) unsafe fn find_flat(name: *const c_char) -> i32 {
    unsafe {
        if FLATS == 0 {
            return -1;
        }
        let mut i = HEADS[flat_bucket(name)];
        while i >= 0 {
            let slot = SLOTS[i as usize];
            let entry = &*w_wad::ENTRIES.add(slot.lump as usize);
            if strncasecmp(entry.name.as_ptr().cast(), name, 8) == 0 {
                return i;
            }
            i = slot.next;
        }
        -1
    }
}

#[unsafe(export_name = "R_InitFlats")]
unsafe extern "C" fn init_flats() {
    unsafe {
        HEADS = [-1; BUCKET_COUNT];
        FLATS = 0;
        let mut start = None;
        for i in 0..w_wad::COUNT as usize {
            let e = &*w_wad::ENTRIES.add(i);
            if i > 0 && e.file != (*w_wad::ENTRIES.add(i - 1)).file {
                start = None;
            }
            let name = e.name.as_ptr().cast();
            if strncasecmp(name, c"F_START".as_ptr(), 8) == 0
                || strncasecmp(name, c"FF_START".as_ptr(), 8) == 0
            {
                start = Some(i + 1);
            }
            let Some(first) = start else { continue };
            if strncasecmp(name, c"F_END".as_ptr(), 8) != 0
                && strncasecmp(name, c"FF_END".as_ptr(), 8) != 0
            {
                continue;
            }

            FIRST_FLAT = first as i32;
            LAST_FLAT = i as i32 - 1;
            let base = FLATS == 0;
            for k in first..i {
                let name = (*w_wad::ENTRIES.add(k)).name.as_ptr().cast();
                let mut id = if base { -1 } else { find_flat(name) };
                if id < 0 {
                    if FLATS as usize == MAX_FLATS {
                        I_Error(c"Too many flats".as_ptr());
                    }
                    id = FLATS;
                    FLATS += 1;
                    let key = flat_bucket(name);
                    SLOTS[id as usize].next = HEADS[key];
                    HEADS[key] = id;
                }
                SLOTS[id as usize].lump = k as i32;
            }
            start = None;
        }
        if FLATS == 0 {
            I_Error(c"No flats found".as_ptr());
        }
        FLAT_IDS = identity(FLATS as usize);
    }
}

unsafe fn checked(id: i32) -> usize {
    unsafe {
        if !(0..FLATS).contains(&id) {
            I_Error(c"Invalid flat number".as_ptr());
        }
        id as usize
    }
}

unsafe fn artwork_lump(id: usize) -> i32 {
    unsafe {
        let lump = SLOTS[id].lump;
        if W_LumpLength(lump) < 4096 {
            let e = &*w_wad::ENTRIES.add(lump as usize);
            I_Error(c"Incomplete flat %.8s".as_ptr(), e.name.as_ptr());
        }
        lump
    }
}

pub(crate) unsafe fn flat_lump(pic: i32) -> i32 {
    unsafe { artwork_lump(checked(*FLAT_IDS.add(checked(pic)))) }
}

// Border and finale tiles stay on the named frame.
pub(crate) unsafe fn cache_flat(name: *const c_char) -> *const u8 {
    unsafe { W_CacheLumpNum(artwork_lump(flat(name) as usize), CACHE) }
}

#[unsafe(export_name = "R_InitSpriteLumps")]
unsafe extern "C" fn init_sprites() {
    unsafe {
        FIRST_SPRITE = W_GetNumForName(c"S_START".as_ptr()) + 1;
        LAST_SPRITE = W_GetNumForName(c"S_END".as_ptr()) - 1;
        IMAGES = LAST_SPRITE - FIRST_SPRITE + 1;
        WIDTH = alloc(IMAGES as usize);
        LEFT = alloc(IMAGES as usize);
        TOP = alloc(IMAGES as usize);
        for i in 0..IMAGES as usize {
            if i & 63 == 0 {
                putchar(46);
            }
            let p = load(FIRST_SPRITE + i as i32, CACHE);
            *WIDTH.add(i) = read16(p, 0) << 16;
            *LEFT.add(i) = read16(p, 4) << 16;
            *TOP.add(i) = read16(p, 6) << 16;
        }
    }
}
#[unsafe(export_name = "R_InitColormaps")]
unsafe extern "C" fn init_maps() {
    unsafe {
        MAPS = W_CacheLumpNum(W_GetNumForName(c"COLORMAP".as_ptr()), STATIC);
    }
}
#[unsafe(export_name = "R_InitData")]
unsafe extern "C" fn init() {
    unsafe {
        init_textures();
        putchar(46);
        init_flats();
        putchar(46);
        init_sprites();
        putchar(46);
        init_maps();
        if crate::art::MMPX {
            let id = W_GetNumForName(c"PLAYPAL".as_ptr());
            crate::art::init_filter(load(id, CACHE));
        }
    }
}

#[unsafe(export_name = "R_FlatNumForName")]
unsafe extern "C" fn flat(name: *const c_char) -> i32 {
    unsafe {
        let id = find_flat(name);
        if id < 0 {
            I_Error(c"Missing flat %.8s".as_ptr(), name);
        }
        id
    }
}

#[unsafe(export_name = "R_CheckTextureNumForName")]
unsafe extern "C" fn find(name: *const c_char) -> i32 {
    unsafe {
        if *name == b'-' as c_char {
            return 0;
        }
        let mut entry = *BUCKETS.add(bucket(name));
        while let Some(t) = entry.as_ref() {
            if strncasecmp(t.name.as_ptr().cast(), name, 8) == 0 {
                return t.index;
            }
            entry = t.next;
        }
        -1
    }
}
#[unsafe(export_name = "R_TextureNumForName")]
unsafe extern "C" fn number(name: *const c_char) -> i32 {
    unsafe {
        let id = find(name);
        if id < 0 {
            I_Error(c"R_TextureNumForName: texture not found".as_ptr());
        }
        id
    }
}

unsafe fn fetch(id: i32) -> i32 {
    unsafe {
        W_CacheLumpNum(id, CACHE);
        W_LumpLength(id)
    }
}

unsafe fn preload_flats() -> i32 {
    unsafe {
        let mut storage = Flags::new(FLATS as usize);
        let flags = storage.bytes();
        for i in 0..numsectors as usize {
            let s = &*sectors.add(i);
            flags[checked(s.floor.into())] = 1;
            flags[checked(s.ceiling.into())] = 1;
        }
        let mut total = 0;
        for (i, &present) in flags.iter().enumerate() {
            if present != 0 {
                total += fetch(SLOTS[i].lump);
            }
        }
        total
    }
}

unsafe fn preload_textures() -> i32 {
    unsafe {
        let mut storage = Flags::new(COUNT as usize);
        let flags = storage.bytes();
        for i in 0..numsides as usize {
            let s = &*sides.add(i);
            for id in [s.top, s.middle, s.bottom] {
                flags[id as usize] = 1;
            }
        }
        flags[skytexture as usize] = 1;
        let mut total = 0;
        for (i, &present) in flags.iter().enumerate() {
            if present == 0 {
                continue;
            }
            for p in Texture::pieces(*TEXTURES.add(i)) {
                total += fetch(p.lump);
            }
        }
        total
    }
}

unsafe fn preload_sprites() -> i32 {
    unsafe {
        let mut storage = Flags::new(numsprites as usize);
        let flags = storage.bytes();
        let mut p = thinkercap.next;
        while p != &raw mut thinkercap {
            if (*p).action == P_MobjThinker as *const c_void {
                flags[(*p.cast::<Actor>()).sprite as usize] = 1;
            }
            p = (*p).next;
        }
        let mut total = 0;
        for (i, &present) in flags.iter().enumerate() {
            if present == 0 {
                continue;
            }
            let sprite = &*sprites.add(i);
            for j in 0..sprite.count as usize {
                for lump in (*sprite.frames.add(j)).lumps {
                    total += fetch(FIRST_SPRITE + lump as i32);
                }
            }
        }
        total
    }
}

#[unsafe(export_name = "R_PrecacheLevel")]
unsafe extern "C" fn preload() {
    unsafe {
        if demoplayback != 0 {
            return;
        }
        FLAT_BYTES = preload_flats();
        TEXTURE_BYTES = preload_textures();
        SPRITE_BYTES = preload_sprites();
    }
}

pub(crate) unsafe fn wall_image(id: usize) -> crate::art::Image {
    unsafe {
        let tex = &**TEXTURES.add(id);
        let image = crate::art::Image::new(tex.width as usize, tex.height as usize);
        visit_columns(id, |x, p, bytes, off| {
            image.posts(x, p.y as i32, bytes.as_ptr().add(off));
        });
        image
    }
}
