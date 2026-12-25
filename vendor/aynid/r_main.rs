// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::c_void;
use core::ptr::null_mut;

const UNIT: i32 = 1 << 16;
const QUARTER: u32 = 1 << 30;
const HALF: u32 = 2 * QUARTER;
const SOUTH: u32 = 3 * QUARTER;
const FINE: u32 = 19;

#[repr(C)]
struct Vertex {
    x: i32,
    y: i32,
}
#[repr(C)]
struct Segment {
    a: *const Vertex,
    b: *const Vertex,
}
#[repr(C)]
struct Node {
    x: i32,
    y: i32,
    dx: i32,
    dy: i32,
    bounds: [[i32; 4]; 2],
    children: [u16; 2],
}
#[repr(C)]
struct Leaf {
    sector: *mut c_void,
    count: i16,
    first: i16,
}
#[repr(C)]
struct Actor {
    thinker: [usize; 3],
    x: i32,
    y: i32,
    z: i32,
    links: [usize; 2],
    angle: u32,
}
#[repr(C)]
struct Player {
    body: *const Actor,
    state: i32,
    command: [u8; 16],
    z: i32,
    stats: [i32; 49],
    message: *mut u8,
    damage: i32,
    bonus: i32,
    attacker: *mut Actor,
    extra: i32,
    light: i32,
}

type Draw = Option<unsafe extern "C" fn()>;
type Light = *mut u8;

#[unsafe(export_name = "viewangleoffset")]
static mut OFFSET: i32 = 0;
#[unsafe(export_name = "validcount")]
static mut VALID: i32 = 1;
#[unsafe(export_name = "framecount")]
static mut FRAMES: i32 = 0;
#[unsafe(export_name = "sscount")]
static mut LEAVES: i32 = 0;
#[unsafe(export_name = "linecount")]
static mut LINES: i32 = 0;
#[unsafe(export_name = "loopcount")]
static mut LOOPS: i32 = 0;
#[unsafe(export_name = "viewx")]
static mut X: i32 = 0;
#[unsafe(export_name = "viewy")]
static mut Y: i32 = 0;
#[unsafe(export_name = "viewz")]
static mut Z: i32 = 0;
#[unsafe(export_name = "viewangle")]
static mut ANGLE: u32 = 0;
#[unsafe(export_name = "viewcos")]
static mut COSINE: i32 = 0;
#[unsafe(export_name = "viewsin")]
static mut SINE: i32 = 0;
#[unsafe(export_name = "viewplayer")]
static mut VIEWER: *mut Player = null_mut();
#[unsafe(export_name = "clipangle")]
static mut CLIP: u32 = 0;
#[unsafe(export_name = "viewangletox")]
static mut SCREEN: [i32; 4096] = [0; 4096];
#[unsafe(export_name = "xtoviewangle")]
static mut COLUMNS: [u32; 1281] = [0; 1281];
#[unsafe(export_name = "centerx")]
static mut CX: i32 = 0;
#[unsafe(export_name = "centery")]
static mut CY: i32 = 0;
#[unsafe(export_name = "centerxfrac")]
static mut CX_FRAC: i32 = 0;
#[unsafe(export_name = "centeryfrac")]
static mut CY_FRAC: i32 = 0;
#[unsafe(export_name = "projection")]
static mut PROJECTION: i32 = 0;
#[unsafe(export_name = "detailshift")]
static mut DETAIL: i32 = 0;
#[unsafe(export_name = "extralight")]
static mut EXTRA: i32 = 0;
#[unsafe(export_name = "fixedcolormap")]
static mut FIXED: Light = null_mut();
#[unsafe(export_name = "scalelight")]
static mut SCALE: [[Light; 48]; 16] = [[null_mut(); 48]; 16];
#[unsafe(export_name = "scalelightfixed")]
static mut BRIGHT: [Light; 48] = [null_mut(); 48];
#[unsafe(export_name = "zlight")]
static mut DEPTH: [[Light; 128]; 16] = [[null_mut(); 128]; 16];
#[unsafe(export_name = "colfunc")]
static mut COLUMN: Draw = None;
#[unsafe(export_name = "basecolfunc")]
static mut BASE: Draw = None;
#[unsafe(export_name = "fuzzcolfunc")]
static mut FUZZ: Draw = None;
#[unsafe(export_name = "transcolfunc")]
static mut TRANSLATED: Draw = None;
#[unsafe(export_name = "spanfunc")]
static mut SPAN: Draw = None;
#[unsafe(export_name = "setsizeneeded")]
static mut PENDING: i32 = 0;
#[unsafe(export_name = "setblocks")]
static mut BLOCKS: i32 = 0;
#[unsafe(export_name = "setdetail")]
static mut RESOLUTION: i32 = 0;

unsafe extern "C" {
    static nodes: *const Node;
    static numnodes: i32;
    static subsectors: *mut Leaf;
    static rw_normalangle: u32;
    static rw_distance: i32;
    static mut walllights: *mut Light;
    static mut viewwidth: i32;
    static mut viewheight: i32;
    static mut scaledviewwidth: i32;
    static screenblocks: i32;
    static detailLevel: i32;
    static mut pspritescale: i32;
    static mut pspriteiscale: i32;
    static mut screenheightarray: [i16; 1280];
    static mut distscale: [i32; 1280];
    static mut yslope: [i32; 800];
    static colormaps: *mut u8;
    static finetangent: [i32; 4096];
    static finesine: [i32; 10240];
    static finecosine: *const i32;
    static tantoangle: [u32; 2049];
    fn FixedMul(a: i32, b: i32) -> i32;
    fn FixedDiv(a: i32, b: i32) -> i32;
    fn SlopeDiv(a: u32, b: u32) -> i32;
    fn R_DrawColumn();
    fn R_DrawColumnLow();
    fn R_DrawFuzzColumn();
    fn R_DrawFuzzColumnLow();
    fn R_DrawTranslatedColumn();
    fn R_DrawTranslatedColumnLow();
    fn R_DrawSpan();
    fn R_DrawSpanLow();
    fn R_InitBuffer(width: i32, height: i32);
    fn R_InitData();
    fn R_InitPlanes();
    fn R_InitSkyMap();
    fn R_InitTranslationTables();
    fn R_ClearClipSegs();
    fn R_ClearDrawSegs();
    fn R_ClearPlanes();
    fn R_ClearSprites();
    fn NetUpdate();
    fn R_RenderBSPNode(i: i32);
    fn R_DrawPlanes();
    fn R_DrawMasked();
    fn putchar(c: i32) -> i32;
}

#[unsafe(export_name = "R_AddPointToBox")]
extern "C" fn include(x: i32, y: i32, b: &mut [i32; 4]) {
    b[0] = b[0].max(y);
    b[1] = b[1].min(y);
    b[2] = b[2].min(x);
    b[3] = b[3].max(x);
}

fn side(x: i32, y: i32, a: i32, b: i32, dx: i32, dy: i32) -> i32 {
    if dx == 0 {
        return i32::from(if x <= a { dy > 0 } else { dy < 0 });
    }
    if dy == 0 {
        return i32::from(if y <= b { dx < 0 } else { dx > 0 });
    }
    let u = x.wrapping_sub(a);
    let v = y.wrapping_sub(b);
    if dx ^ dy ^ u ^ v < 0 {
        return i32::from(dy ^ u < 0);
    }
    unsafe { i32::from(FixedMul(v, dx >> 16) >= FixedMul(dy >> 16, u)) }
}

#[unsafe(export_name = "R_PointOnSide")]
extern "C" fn partition(x: i32, y: i32, n: &Node) -> i32 {
    side(x, y, n.x, n.y, n.dx, n.dy)
}
#[unsafe(export_name = "R_PointOnSegSide")]
unsafe extern "C" fn seg_side(x: i32, y: i32, s: &Segment) -> i32 {
    let (a, b) = unsafe { (&*s.a, &*s.b) };
    side(x, y, a.x, a.y, b.x.wrapping_sub(a.x), b.y.wrapping_sub(a.y))
}
#[unsafe(export_name = "R_PointInSubsector")]
unsafe extern "C" fn locate(x: i32, y: i32) -> *mut Leaf {
    unsafe {
        if numnodes == 0 {
            return subsectors;
        }
        let mut index = (numnodes - 1) as usize;
        while index & 0x8000 == 0 {
            let n = &*nodes.add(index);
            index = n.children[partition(x, y, n) as usize] as usize;
        }
        subsectors.add(index & 0x7fff)
    }
}

// The one-unit biases at octant boundaries are visible in the rendered image.
#[unsafe(export_name = "R_PointToAngle")]
unsafe extern "C" fn angle(x: i32, y: i32) -> u32 {
    let (u, v) = unsafe { (x.wrapping_sub(X), y.wrapping_sub(Y)) };
    if (u, v) == (0, 0) {
        return 0;
    }
    let (dx, dy) = (u.wrapping_abs(), v.wrapping_abs());
    let (minor, major) = (dx.min(dy), dx.max(dy));
    let a = unsafe { tantoangle[SlopeDiv(minor as u32, major as u32) as usize] };
    match (u < 0, v < 0, dx > dy) {
        (false, false, true) => a,
        (false, false, false) => QUARTER - 1 - a,
        (true, false, false) => QUARTER + a,
        (true, false, true) => HALF - 1 - a,
        (true, true, true) => HALF + a,
        (true, true, false) => SOUTH - 1 - a,
        (false, true, false) => SOUTH + a,
        (false, true, true) => a.wrapping_neg(),
    }
}

#[unsafe(export_name = "R_PointToAngle2")]
unsafe extern "C" fn bearing(x: i32, y: i32, tx: i32, ty: i32) -> u32 {
    unsafe {
        X = x;
        Y = y;
        angle(tx, ty)
    }
}

#[unsafe(export_name = "R_PointToDist")]
unsafe extern "C" fn distance(x: i32, y: i32) -> i32 {
    unsafe {
        let dx = x.wrapping_sub(X).wrapping_abs();
        let dy = y.wrapping_sub(Y).wrapping_abs();
        let major = dx.max(dy);
        if major == 0 {
            return 0;
        }
        let slope = FixedDiv(dx.min(dy), major);
        let a = tantoangle[(slope >> 5) as usize] + QUARTER;
        FixedDiv(major, finesine[(a >> FINE) as usize])
    }
}

#[unsafe(export_name = "R_ScaleFromGlobalAngle")]
unsafe extern "C" fn scale(a: u32) -> i32 {
    unsafe {
        let sine =
            |origin| finesine[(QUARTER.wrapping_add(a).wrapping_sub(origin) >> FINE) as usize];
        let num = FixedMul(PROJECTION, sine(rw_normalangle)) << DETAIL;
        let den = FixedMul(rw_distance, sine(ANGLE));
        if den <= num >> 16 {
            64 * UNIT
        } else {
            FixedDiv(num, den).clamp(256, 64 * UNIT)
        }
    }
}

// Angles and trigonometric functions use precomputed data.
#[unsafe(export_name = "R_InitPointToAngle")]
extern "C" fn init_angles() {}
#[unsafe(export_name = "R_InitTables")]
extern "C" fn init_tables() {}

#[unsafe(export_name = "R_InitTextureMapping")]
unsafe extern "C" fn mapping() {
    unsafe {
        let focal = FixedDiv(CX_FRAC, finetangent[3072]);
        for (i, &t) in finetangent.iter().enumerate() {
            SCREEN[i] = if t > 2 * UNIT {
                -1
            } else if t < -2 * UNIT {
                viewwidth + 1
            } else {
                ((CX_FRAC - FixedMul(t, focal) + UNIT - 1) >> 16).clamp(-1, viewwidth + 1)
            };
        }
        // Invert the projection in one sweep before removing guard columns.
        let mut next = 0;
        for x in (0..=viewwidth).rev() {
            while SCREEN[next] > x {
                next += 1;
            }
            COLUMNS[x as usize] = ((next as u32) << FINE).wrapping_sub(QUARTER);
        }
        for x in &mut SCREEN[..] {
            *x = (*x).clamp(0, viewwidth);
        }
        CLIP = COLUMNS[0];
    }
}

unsafe fn shade(light: usize, attenuation: i32) -> Light {
    let level = ((15 - light as i32) * 4 - attenuation / 2).clamp(0, 31);
    unsafe { colormaps.add(level as usize * 256) }
}

#[unsafe(export_name = "R_InitLightTables")]
unsafe extern "C" fn lights() {
    unsafe {
        let attenuation: [i32; 128] =
            core::array::from_fn(|j| FixedDiv(160 * UNIT, (j as i32 + 1) << 20) >> 12);
        for (light, row) in DEPTH[..].iter_mut().enumerate() {
            for (entry, &factor) in row.iter_mut().zip(&attenuation) {
                *entry = shade(light, factor);
            }
        }
    }
}

#[unsafe(export_name = "R_SetViewSize")]
unsafe extern "C" fn resize(blocks: i32, detail: i32) {
    unsafe {
        PENDING = 1;
        BLOCKS = blocks;
        RESOLUTION = detail;
    }
}

#[unsafe(export_name = "R_ExecuteSetViewSize")]
unsafe extern "C" fn apply_size() {
    unsafe {
        PENDING = 0;
        (scaledviewwidth, viewheight) = match BLOCKS {
            11 => (320, 200),
            n => (n * 32, (n * 168 / 10) & !7),
        };
        let multiplier = crate::art::PITCH / 320;
        scaledviewwidth *= multiplier;
        viewheight *= multiplier;
        DETAIL = RESOLUTION;
        viewwidth = scaledviewwidth >> DETAIL;
        CX = viewwidth / 2;
        CY = viewheight / 2;
        CX_FRAC = CX * UNIT;
        CY_FRAC = CY * UNIT;
        PROJECTION = CX_FRAC;
        let low = DETAIL != 0;
        COLUMN = Some(if low { R_DrawColumnLow } else { R_DrawColumn });
        BASE = COLUMN;
        FUZZ = Some(if low {
            R_DrawFuzzColumnLow
        } else {
            R_DrawFuzzColumn
        });
        TRANSLATED = Some(if low {
            R_DrawTranslatedColumnLow
        } else {
            R_DrawTranslatedColumn
        });
        SPAN = Some(if low { R_DrawSpanLow } else { R_DrawSpan });
        R_InitBuffer(scaledviewwidth, viewheight);
        mapping();
        pspritescale = UNIT * viewwidth / 320;
        pspriteiscale = UNIT * 320 / viewwidth;
        for x in 0..viewwidth as usize {
            screenheightarray[x] = viewheight as i16;
            let cos = *finecosine.add((COLUMNS[x] >> FINE) as usize);
            distscale[x] = FixedDiv(UNIT, cos.abs());
        }
        for y in 0..viewheight {
            let dy = (y - CY) * UNIT + UNIT / 2;
            yslope[y as usize] = FixedDiv(scaledviewwidth / 2 * UNIT, dy.abs());
        }
        for (light, row) in SCALE[..].iter_mut().enumerate() {
            for (j, entry) in row.iter_mut().enumerate() {
                *entry = shade(light, j as i32 * crate::art::PITCH / scaledviewwidth);
            }
        }
    }
}

#[unsafe(export_name = "R_Init")]
unsafe extern "C" fn init() {
    unsafe {
        R_InitData();
        putchar(46);
        init_angles();
        putchar(46);
        init_tables();
        putchar(46);
        resize(screenblocks, detailLevel);
        R_InitPlanes();
        putchar(46);
        lights();
        putchar(46);
        R_InitSkyMap();
        R_InitTranslationTables();
        putchar(46);
        FRAMES = 0;
    }
}

#[unsafe(export_name = "R_SetupFrame")]
unsafe extern "C" fn setup(p: *mut Player) {
    unsafe {
        VIEWER = p;
        let body = &*(*p).body;
        (X, Y, Z) = (body.x, body.y, (*p).z);
        ANGLE = body.angle.wrapping_add_signed(OFFSET);
        EXTRA = (*p).extra;
        SINE = finesine[(ANGLE >> FINE) as usize];
        COSINE = *finecosine.add((ANGLE >> FINE) as usize);
        LEAVES = 0;
        FIXED = null_mut();
        if (*p).light != 0 {
            FIXED = colormaps.add((*p).light as usize * 256);
            walllights = (&raw mut BRIGHT).cast();
            BRIGHT = [FIXED; 48];
        }
        FRAMES = FRAMES.wrapping_add(1);
        VALID = VALID.wrapping_add(1);
    }
}

#[unsafe(export_name = "R_RenderPlayerView")]
unsafe extern "C" fn render(p: *mut Player) {
    unsafe {
        let active = crate::art::ENABLED && BLOCKS >= 10 && RESOLUTION == 0;
        let old = if active {
            let saved = crate::art::begin();
            apply_size();
            saved
        } else {
            core::ptr::null_mut()
        };
        setup(p);
        R_ClearClipSegs();
        R_ClearDrawSegs();
        R_ClearPlanes();
        R_ClearSprites();
        NetUpdate();
        R_RenderBSPNode(numnodes - 1);
        NetUpdate();
        R_DrawPlanes();
        NetUpdate();
        R_DrawMasked();
        if active {
            crate::art::finish(old, viewheight);
            apply_size();
        }
        NetUpdate();
    }
}
