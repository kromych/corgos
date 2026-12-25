// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::c_char;
use core::ptr::null_mut;

// The engine test driver shares the original byte-sized plane layout.
#[cfg(feature = "desktop")]
pub(crate) type Coordinate = u16;
#[cfg(not(feature = "desktop"))]
pub(crate) type Coordinate = u8;
const COLUMNS: usize = if cfg!(feature = "desktop") { 1280 } else { 320 };
const WIDTH: usize = 1280;
const HEIGHT: usize = 800;
const LIMIT: usize = 512;
const UNUSED: Coordinate = Coordinate::MAX;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Plane {
    z: i32,
    pic: i32,
    light: i32,
    first: i32,
    last: i32,
    // The guard at either end keeps the span walker inside the array.
    pub(crate) top: [Coordinate; COLUMNS + 2],
    pub(crate) bottom: [Coordinate; COLUMNS + 2],
}

#[derive(Clone, Copy)]
struct Row {
    height: i32,
    distance: i32,
    dx: i32,
    dy: i32,
}

#[unsafe(export_name = "visplanes")]
static mut PLANES: [Plane; LIMIT] = [Plane {
    z: 0,
    pic: 0,
    light: 0,
    first: 0,
    last: 0,
    top: [0; COLUMNS + 2],
    bottom: [0; COLUMNS + 2],
}; LIMIT];
#[unsafe(export_name = "lastvisplane")]
static mut NEXT: *mut Plane = null_mut();
#[unsafe(export_name = "floorplane")]
static mut FLOOR: *mut Plane = null_mut();
#[unsafe(export_name = "ceilingplane")]
static mut CEILING: *mut Plane = null_mut();
#[unsafe(export_name = "openings")]
static mut OPENINGS: [i16; WIDTH * 64] = [0; WIDTH * 64];
#[unsafe(export_name = "lastopening")]
static mut LAST_OPENING: *mut i16 = null_mut();
#[unsafe(export_name = "floorclip")]
static mut FLOOR_CLIP: [i16; WIDTH] = [0; WIDTH];
#[unsafe(export_name = "ceilingclip")]
static mut CEILING_CLIP: [i16; WIDTH] = [0; WIDTH];
#[unsafe(export_name = "yslope")]
static mut SLOPE: [i32; HEIGHT] = [0; HEIGHT];
#[unsafe(export_name = "distscale")]
static mut SCALE: [i32; WIDTH] = [0; WIDTH];
#[unsafe(export_name = "planeheight")]
static mut DISTANCE: i32 = 0;
static mut START: [i32; HEIGHT] = [0; HEIGHT];
static mut CACHE: [Row; HEIGHT] = [Row {
    height: 0,
    distance: 0,
    dx: 0,
    dy: 0,
}; HEIGHT];
static mut BASE_X: i32 = 0;
static mut BASE_Y: i32 = 0;
static mut USED: usize = 0;
static mut LIGHT: usize = 0;

type Draw = unsafe extern "C" fn();

unsafe extern "C" {
    static mut viewwidth: i32;
    static mut viewheight: i32;
    static mut viewx: i32;
    static mut viewy: i32;
    static mut viewz: i32;
    static mut viewangle: u32;
    static mut xtoviewangle: [u32; WIDTH + 1];
    static mut centerxfrac: i32;
    static mut detailshift: i32;
    static mut pspriteiscale: i32;
    static mut skyflatnum: i32;
    static mut skytexture: i32;
    static mut skytexturemid: i32;
    static mut extralight: i32;
    static mut zlight: [[*const u8; 128]; 16];
    static mut fixedcolormap: *const u8;
    static mut colormaps: *const u8;
    static finesine: [i32; 10240];
    static mut finecosine: *const i32;

    static mut ds_xfrac: i32;
    static mut ds_yfrac: i32;
    static mut ds_xstep: i32;
    static mut ds_ystep: i32;
    static mut ds_x1: i32;
    static mut ds_x2: i32;
    static mut ds_y: i32;
    static mut ds_colormap: *const u8;
    static mut ds_source: *const u8;
    static mut spanfunc: Draw;
    static mut dc_yl: i32;
    static mut dc_yh: i32;
    static mut dc_x: i32;
    static mut dc_iscale: i32;
    static mut dc_texturemid: i32;
    static mut dc_colormap: *const u8;
    static mut dc_source: *const u8;
    static mut colfunc: Draw;

    fn FixedMul(a: i32, b: i32) -> i32;
    fn FixedDiv(a: i32, b: i32) -> i32;
    fn I_Error(msg: *const c_char, ...) -> !;
    fn R_GetColumn(texture: i32, x: i32) -> *const u8;
    fn W_CacheLumpNum(index: i32, tag: i32) -> *const u8;
    fn W_ReleaseLumpNum(index: i32);
}

#[unsafe(export_name = "R_InitPlanes")]
extern "C" fn init() {}

#[unsafe(export_name = "R_ClearPlanes")]
unsafe extern "C" fn clear() {
    unsafe {
        let width = viewwidth as usize;
        FLOOR_CLIP[..width].fill(viewheight as i16);
        CEILING_CLIP[..width].fill(-1);
        USED = 0;
        NEXT = (&raw mut PLANES).cast();
        LAST_OPENING = (&raw mut OPENINGS).cast();
        for row in &mut CACHE[..] {
            row.height = 0;
        }
        let a = (viewangle.wrapping_sub(0x40000000) >> 19) as usize;
        BASE_X = FixedDiv(*finecosine.add(a), centerxfrac);
        BASE_Y = FixedDiv(finesine[a], centerxfrac).wrapping_neg();
    }
}

pub(crate) unsafe fn reserve_openings(n: usize) -> *mut i16 {
    unsafe {
        let base = LAST_OPENING;
        let used = base.offset_from((&raw mut OPENINGS).cast::<i16>()) as usize;
        if used + n > WIDTH * 64 {
            I_Error(c"R_StoreWallRange: no more openings".as_ptr());
        }
        LAST_OPENING = base.add(n);
        base
    }
}

unsafe fn create(z: i32, pic: i32, light: i32, first: i32, last: i32) -> *mut Plane {
    unsafe {
        if USED == LIMIT {
            I_Error(c"R_FindPlane: no more visplanes".as_ptr());
        }
        let p = &mut PLANES[USED];
        USED += 1;
        NEXT = (&raw mut PLANES).cast::<Plane>().add(USED);
        p.z = z;
        p.pic = pic;
        p.light = light;
        p.first = first;
        p.last = last;
        p.top[1..=COLUMNS].fill(UNUSED);
        p
    }
}

#[unsafe(export_name = "R_FindPlane")]
unsafe extern "C" fn find(z: i32, pic: i32, light: i32) -> *mut Plane {
    unsafe {
        let (z, light) = if pic == skyflatnum {
            (0, 0)
        } else {
            (z, light)
        };
        let base = (&raw mut PLANES).cast::<Plane>();
        for i in 0..USED {
            let p = base.add(i);
            if (*p).z == z && (*p).pic == pic && (*p).light == light {
                return p;
            }
        }
        create(z, pic, light, COLUMNS as i32, -1)
    }
}

#[unsafe(export_name = "R_CheckPlane")]
unsafe extern "C" fn extend(p: *mut Plane, first: i32, last: i32) -> *mut Plane {
    unsafe {
        for x in first.max((*p).first)..=last.min((*p).last) {
            if (*p).top[x as usize + 1] != UNUSED {
                return create((*p).z, (*p).pic, (*p).light, first, last);
            }
        }
        (*p).first = (*p).first.min(first);
        (*p).last = (*p).last.max(last);
    }
    p
}

#[unsafe(export_name = "R_MapPlane")]
unsafe extern "C" fn map_row(y: i32, first: i32, last: i32) {
    unsafe {
        let r = &mut CACHE[y as usize];
        if r.height != DISTANCE {
            r.height = DISTANCE;
            r.distance = FixedMul(DISTANCE, SLOPE[y as usize]);
            r.dx = FixedMul(r.distance, BASE_X);
            r.dy = FixedMul(r.distance, BASE_Y);
        }
        ds_xstep = r.dx;
        ds_ystep = r.dy;
        let length = FixedMul(r.distance, SCALE[first as usize]);
        let angle = (viewangle.wrapping_add(xtoviewangle[first as usize]) >> 19) as usize;
        ds_xfrac = viewx.wrapping_add(FixedMul(*finecosine.add(angle), length));
        ds_yfrac = viewy
            .wrapping_neg()
            .wrapping_sub(FixedMul(finesine[angle], length));
        ds_colormap = if fixedcolormap.is_null() {
            zlight[LIGHT][((r.distance as u32 >> 20) as usize).min(127)]
        } else {
            fixedcolormap
        };
        ds_y = y;
        ds_x1 = first;
        ds_x2 = last;
        spanfunc();
    }
}

#[unsafe(export_name = "R_MakeSpans")]
unsafe extern "C" fn spans(x: i32, mut a: i32, mut b: i32, mut c: i32, mut d: i32) {
    unsafe {
        while a < c && a <= b {
            map_row(a, START[a as usize], x - 1);
            a += 1;
        }
        while b > d && b >= a {
            map_row(b, START[b as usize], x - 1);
            b -= 1;
        }
        while c < a && c <= d {
            START[c as usize] = x;
            c += 1;
        }
        while d > b && d >= c {
            START[d as usize] = x;
            d -= 1;
        }
    }
}

unsafe fn sky(p: &Plane) {
    unsafe {
        dc_iscale = pspriteiscale >> detailshift;
        dc_colormap = colormaps;
        dc_texturemid = skytexturemid;
        for x in p.first..=p.last {
            let col = x as usize;
            dc_yl = p.top[col + 1].into();
            dc_yh = p.bottom[col + 1].into();
            if dc_yl > dc_yh {
                continue;
            }
            dc_x = x;
            let angle = viewangle.wrapping_add(xtoviewangle[col]);
            dc_source = R_GetColumn(skytexture, (angle >> 22) as i32);
            // One turn covers 1024 columns. Keep 16 fractional bits for scaled art.
            if crate::art::SHIFT > 0 {
                crate::r_draw::textured(skytexture, (angle >> 6) as i32);
            } else {
                colfunc();
            }
        }
    }
}

#[unsafe(export_name = "R_DrawPlanes")]
unsafe extern "C" fn draw() {
    unsafe {
        for p in &mut PLANES[..USED] {
            if p.first > p.last {
                continue;
            }
            if p.pic == skyflatnum {
                sky(p);
                continue;
            }
            let lump = crate::r_data::flat_lump(p.pic);
            ds_source = W_CacheLumpNum(lump, 1);
            if crate::art::SHIFT > 0 {
                crate::art::set_flat(lump, ds_source);
            }
            DISTANCE = p.z.wrapping_sub(viewz).wrapping_abs();
            LIGHT = ((p.light >> 4) + extralight).clamp(0, 15) as usize;
            p.top[p.first as usize] = UNUSED;
            p.top[p.last as usize + 2] = UNUSED;
            for x in p.first as usize..=p.last as usize + 1 {
                spans(
                    x as i32,
                    p.top[x].into(),
                    p.bottom[x].into(),
                    p.top[x + 1].into(),
                    p.bottom[x + 1].into(),
                );
            }
            W_ReleaseLumpNum(lump);
        }
    }
}
