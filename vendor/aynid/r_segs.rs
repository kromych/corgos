// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use core::ptr::null_mut;

const QUARTER: u32 = 1 << 30;
const HALF: u32 = 1 << 31;
const ABOVE: i32 = 2;
const BELOW: i32 = 1;
type Clips = *mut i16;
type Light = *mut u8;

#[repr(C)]
struct Vertex {
    x: i32,
    y: i32,
}
#[repr(C)]
struct Sector {
    floor: i32,
    ceiling: i32,
    flat: i16,
    sky: i16,
    light: i16,
}
#[repr(C)]
struct Face {
    dx: i32,
    dy: i32,
    top: i16,
    bottom: i16,
    middle: i16,
}
#[repr(C)]
struct Line {
    ends: [*const Vertex; 2],
    dx: i32,
    dy: i32,
    flags: i16,
}
#[repr(C)]
pub(crate) struct Segment {
    a: *const Vertex,
    b: *const Vertex,
    offset: i32,
    angle: u32,
    side: *mut Face,
    wall: *mut Line,
    front: *mut Sector,
    back: *mut Sector,
}
#[repr(C)]
pub(crate) struct DrawSeg {
    pub(crate) wall: *mut Segment,
    pub(crate) first: i32,
    pub(crate) last: i32,
    pub(crate) scale: i32,
    pub(crate) end: i32,
    pub(crate) step: i32,
    pub(crate) mask: i32,
    pub(crate) bottom: i32,
    pub(crate) top: i32,
    pub(crate) above: Clips,
    pub(crate) below: Clips,
    pub(crate) columns: Clips,
}
use crate::r_plane::{Coordinate, Plane};

unsafe extern "C" {
    static mut drawsegs: [DrawSeg; 256];
    static mut ds_p: *mut DrawSeg;
    static mut curline: *mut Segment;
    static mut sidedef: *mut Face;
    static mut linedef: *mut Line;
    static mut frontsector: *mut Sector;
    static mut backsector: *mut Sector;
    static mut floorplane: *mut Plane;
    static mut ceilingplane: *mut Plane;
    static mut floorclip: [i16; 1280];
    static mut ceilingclip: [i16; 1280];
    static mut screenheightarray: [i16; 1280];
    static mut negonearray: [i16; 1280];
    static texturetranslation: *const i32;
    static textureheight: *const i32;
    static skyflatnum: i32;
    static viewangle: u32;
    static viewz: i32;
    static viewheight: i32;
    static centeryfrac: i32;
    static xtoviewangle: [u32; 1281];
    static finesine: [i32; 10240];
    static finetangent: [i32; 4096];
    static mut scalelight: [[Light; 48]; 16];
    static extralight: i32;
    static fixedcolormap: Light;
    static mut mfloorclip: Clips;
    static mut mceilingclip: Clips;
    static mut spryscale: i32;
    static mut sprtopscreen: i32;
    static mut dc_texturemid: i32;
    static mut dc_x: i32;
    static mut dc_yl: i32;
    static mut dc_yh: i32;
    static mut dc_iscale: i32;
    static mut dc_source: *mut u8;
    static mut dc_colormap: Light;
    static colfunc: unsafe extern "C" fn();
    fn FixedMul(a: i32, b: i32) -> i32;
    fn R_PointToDist(x: i32, y: i32) -> i32;
    fn R_ScaleFromGlobalAngle(angle: u32) -> i32;
    fn R_CheckPlane(p: *mut Plane, first: i32, last: i32) -> *mut Plane;
    fn R_GetColumn(tex: i32, col: i32) -> *mut u8;
    fn R_DrawMaskedColumn(p: *mut u8);
}

#[unsafe(export_name = "rw_normalangle")]
static mut NORMAL: u32 = 0;
#[unsafe(export_name = "rw_angle1")]
static mut ANGLE: u32 = 0;
#[unsafe(export_name = "rw_distance")]
static mut DISTANCE: i32 = 0;
#[unsafe(export_name = "rw_x")]
static mut X: i32 = 0;
#[unsafe(export_name = "rw_stopx")]
static mut STOP: i32 = 0;
#[unsafe(export_name = "walllights")]
static mut WALL_LIGHTS: *mut Light = null_mut();
#[unsafe(export_name = "segtextured")]
static mut TEXTURED: i32 = 0;
#[unsafe(export_name = "markfloor")]
static mut FLOOR: i32 = 0;
#[unsafe(export_name = "markceiling")]
static mut CEILING: i32 = 0;
static mut SCALE: i32 = 0;
static mut STEP: i32 = 0;
static mut OFFSET: i32 = 0;
static mut CENTER: u32 = 0;
static mut MASKED: Clips = null_mut();

#[derive(Clone, Copy)]
struct Edge {
    y: i32,
    step: i32,
}
impl Edge {
    const EMPTY: Self = Self { y: 0, step: 0 };
    unsafe fn project(height: i32) -> Self {
        let h = height >> 4;
        unsafe {
            Self {
                y: (centeryfrac >> 4).wrapping_sub(FixedMul(h, SCALE)),
                step: FixedMul(STEP, h).wrapping_neg(),
            }
        }
    }
}
#[derive(Clone, Copy)]
struct Layer {
    texture: i32,
    origin: i32,
}
impl Layer {
    const EMPTY: Self = Self {
        texture: 0,
        origin: 0,
    };
    unsafe fn draw(self, col: i32, first: i32, last: i32) {
        unsafe {
            dc_yl = first;
            dc_yh = last;
            dc_texturemid = self.origin;
            dc_source = R_GetColumn(self.texture, col >> 16);
            if crate::art::SHIFT > 0 {
                crate::r_draw::textured(self.texture, col);
                return;
            }
            colfunc();
        }
    }
}
static mut TOP: Edge = Edge::EMPTY;
static mut BOTTOM: Edge = Edge::EMPTY;
static mut HIGH: Edge = Edge::EMPTY;
static mut LOW: Edge = Edge::EMPTY;
static mut UPPER: Layer = Layer::EMPTY;
static mut LOWER: Layer = Layer::EMPTY;
static mut MIDDLE: Layer = Layer::EMPTY;

unsafe fn light(s: &Segment) {
    unsafe {
        let (a, b) = (&*s.a, &*s.b);
        let bias = if a.y == b.y {
            -1
        } else if a.x == b.x {
            1
        } else {
            0
        };
        let i = (((*s.front).light as i32 >> 4) + extralight + bias).clamp(0, 15);
        WALL_LIGHTS = (&raw mut scalelight[i as usize]).cast();
    }
}
unsafe fn shade(factor: i32) -> Light {
    let index = ((factor as u32 / (unsafe { crate::art::PITCH } as u32 / 320)) >> 12).min(47);
    unsafe { *WALL_LIGHTS.add(index as usize) }
}
fn inverse(factor: i32) -> i32 {
    (u32::MAX / factor as u32) as i32
}

#[unsafe(export_name = "R_RenderMaskedSegRange")]
unsafe extern "C" fn posts(d: &DrawSeg, first: i32, last: i32) {
    unsafe {
        let s = &*d.wall;
        let (f, b, face) = (&*s.front, &*s.back, &*s.side);
        curline = d.wall;
        frontsector = s.front;
        backsector = s.back;
        let tex = *texturetranslation.add(face.middle as usize);
        light(s);
        STEP = d.step;
        spryscale = d.scale.wrapping_add((first - d.first).wrapping_mul(STEP));
        mfloorclip = d.below;
        mceilingclip = d.above;
        let origin = if (*s.wall).flags & 16 != 0 {
            f.floor
                .max(b.floor)
                .wrapping_add(*textureheight.add(tex as usize))
        } else {
            f.ceiling.min(b.ceiling)
        };
        dc_texturemid = origin.wrapping_sub(viewz).wrapping_add(face.dy);
        if !fixedcolormap.is_null() {
            dc_colormap = fixedcolormap;
        }
        let done = if crate::art::SHIFT == 0 { i16::MAX } else { -1 };
        dc_x = first;
        while dc_x <= last {
            let x = dc_x as usize;
            let col = d.columns.wrapping_add(x);
            if *col != done {
                if fixedcolormap.is_null() {
                    dc_colormap = shade(spryscale);
                }
                sprtopscreen = centeryfrac.wrapping_sub(FixedMul(dc_texturemid, spryscale));
                dc_iscale = inverse(spryscale);
                if crate::art::SHIFT == 0 {
                    R_DrawMaskedColumn(R_GetColumn(tex, *col as i32).sub(3));
                } else {
                    dc_yl = (*mceilingclip.wrapping_add(x) as i32 + 1).max(0);
                    dc_yh = (*mfloorclip.wrapping_add(x) as i32 - 1).min(viewheight - 1);
                    crate::r_draw::grate(tex, *col as usize);
                }
                *col = done;
            }
            spryscale = spryscale.wrapping_add(STEP);
            dc_x += 1;
        }
    }
}

unsafe fn mark(p: *mut Plane, x: usize, first: i32, last: i32) {
    if first <= last {
        unsafe {
            (*p).top[x + 1] = first as Coordinate;
            (*p).bottom[x + 1] = last as Coordinate;
        }
    }
}

#[unsafe(export_name = "R_RenderSegLoop")]
unsafe extern "C" fn render() {
    unsafe {
        while X < STOP {
            let x = X as usize;
            let first = ceilingclip[x] as i32 + 1;
            let last = floorclip[x] as i32 - 1;
            let y1 = (TOP.y.wrapping_add(4095) >> 12).max(first);
            let y2 = (BOTTOM.y >> 12).min(last);
            if CEILING != 0 {
                mark(ceilingplane, x, first, (y1 - 1).min(last));
            }
            if FLOOR != 0 {
                mark(floorplane, x, (y2 + 1).max(first), last);
            }
            let mut col = 0;
            if TEXTURED != 0 {
                let a = CENTER.wrapping_add(xtoviewangle[x]) >> 19;
                // The reference continues into the sine table for edge-on walls.
                let t = match a as usize {
                    i @ 0..4096 => finetangent[i],
                    i => finesine[i - 4096],
                };
                col = OFFSET.wrapping_sub(FixedMul(t, DISTANCE));
                dc_colormap = shade(SCALE);
                dc_x = X;
                dc_iscale = inverse(SCALE);
            }
            if MIDDLE.texture != 0 {
                MIDDLE.draw(col, y1, y2);
                ceilingclip[x] = viewheight as i16;
                floorclip[x] = -1;
            } else {
                if UPPER.texture != 0 {
                    let end = (HIGH.y >> 12).min(last);
                    HIGH.y = HIGH.y.wrapping_add(HIGH.step);
                    if end >= y1 {
                        UPPER.draw(col, y1, end);
                    }
                    ceilingclip[x] = end.max(y1 - 1) as i16;
                } else if CEILING != 0 {
                    ceilingclip[x] = (y1 - 1) as i16;
                }
                if LOWER.texture != 0 {
                    let start = (LOW.y.wrapping_add(4095) >> 12).max(ceilingclip[x] as i32 + 1);
                    LOW.y = LOW.y.wrapping_add(LOW.step);
                    if start <= y2 {
                        LOWER.draw(col, start, y2);
                    }
                    floorclip[x] = start.min(y2 + 1) as i16;
                } else if FLOOR != 0 {
                    floorclip[x] = (y2 + 1) as i16;
                }
                if !MASKED.is_null() {
                    // Scaled columns fit in 15 bits. Reserve -1 for consumed columns.
                    *MASKED.wrapping_add(x) = if crate::art::SHIFT == 0 {
                        (col >> 16) as i16
                    } else {
                        (col >> (16 - crate::art::SHIFT)) as i16 & i16::MAX
                    };
                }
            }
            SCALE = SCALE.wrapping_add(STEP);
            TOP.y = TOP.y.wrapping_add(TOP.step);
            BOTTOM.y = BOTTOM.y.wrapping_add(BOTTOM.step);
            X += 1;
        }
    }
}

// The sprite renderer addresses saved columns by screen x. Keep the
// biased pointer as a wrapping address until adding x puts it in bounds.
unsafe fn reserve(first: i32) -> Clips {
    unsafe {
        crate::r_plane::reserve_openings((STOP - first) as usize).wrapping_sub(first as usize)
    }
}

unsafe fn save(src: Clips, first: i32) -> Clips {
    unsafe {
        let dst = reserve(first);
        let x = first as usize;
        src.add(x)
            .copy_to_nonoverlapping(dst.wrapping_add(x), (STOP - first) as usize);
        dst
    }
}

impl DrawSeg {
    unsafe fn silhouette(&mut self, f: &Sector, b: &Sector) {
        self.mask = 0;
        self.above = null_mut();
        self.below = null_mut();
        unsafe {
            if f.floor > b.floor || b.floor > viewz {
                self.mask |= BELOW;
                self.bottom = if f.floor > b.floor { f.floor } else { i32::MAX };
            }
            if f.ceiling < b.ceiling || b.ceiling < viewz {
                self.mask |= ABOVE;
                self.top = if f.ceiling < b.ceiling {
                    f.ceiling
                } else {
                    i32::MIN
                };
            }
            if b.ceiling <= f.floor {
                self.below = (&raw mut negonearray).cast();
                self.bottom = i32::MAX;
                self.mask |= BELOW;
            }
            if b.floor >= f.ceiling {
                self.above = (&raw mut screenheightarray).cast();
                self.top = i32::MIN;
                self.mask |= ABOVE;
            }
        }
    }

    unsafe fn surfaces(&mut self) {
        unsafe {
            let f = &*frontsector;
            let face = &*sidedef;
            let flags = (*linedef).flags;
            let unpeg = flags & 16 != 0;
            let mut roof = f.ceiling.wrapping_sub(viewz);
            let base = f.floor.wrapping_sub(viewz);
            MIDDLE = Layer::EMPTY;
            UPPER = Layer::EMPTY;
            LOWER = Layer::EMPTY;
            MASKED = null_mut();
            FLOOR = 1;
            CEILING = 1;
            if let Some(b) = backsector.as_ref() {
                self.silhouette(f, b);
                let hi = b.ceiling.wrapping_sub(viewz);
                let lo = b.floor.wrapping_sub(viewz);
                if f.sky as i32 == skyflatnum && b.sky as i32 == skyflatnum {
                    roof = hi;
                }
                if b.ceiling > f.floor && b.floor < f.ceiling && f.light == b.light {
                    if lo == base && b.flat == f.flat {
                        FLOOR = 0;
                    }
                    if hi == roof && b.sky == f.sky {
                        CEILING = 0;
                    }
                }
                if hi < roof {
                    let tex = face.top as usize;
                    let origin = if flags & 8 != 0 {
                        roof
                    } else {
                        hi.wrapping_add(*textureheight.add(tex))
                    };
                    UPPER = Layer {
                        texture: *texturetranslation.add(tex),
                        origin: origin.wrapping_add(face.dy),
                    };
                    HIGH = Edge::project(hi);
                }
                if lo > base {
                    let origin = if unpeg { roof } else { lo };
                    LOWER = Layer {
                        texture: *texturetranslation.add(face.bottom as usize),
                        origin: origin.wrapping_add(face.dy),
                    };
                    LOW = Edge::project(lo);
                }
                if face.middle != 0 {
                    MASKED = reserve(X);
                }
            } else {
                let tex = face.middle as usize;
                let origin = if unpeg {
                    base.wrapping_add(*textureheight.add(tex))
                } else {
                    roof
                };
                MIDDLE = Layer {
                    texture: *texturetranslation.add(tex),
                    origin: origin.wrapping_add(face.dy),
                };
                self.mask = ABOVE | BELOW;
                self.above = (&raw mut screenheightarray).cast();
                self.below = (&raw mut negonearray).cast();
                self.bottom = i32::MAX;
                self.top = i32::MIN;
            }
            self.columns = MASKED;
            TOP = Edge::project(roof);
            BOTTOM = Edge::project(base);
            if f.floor >= viewz {
                FLOOR = 0;
            }
            if f.ceiling <= viewz && f.sky as i32 != skyflatnum {
                CEILING = 0;
            }
            TEXTURED =
                MIDDLE.texture | UPPER.texture | LOWER.texture | i32::from(!MASKED.is_null());
        }
    }

    unsafe fn save_clips(&mut self) {
        unsafe {
            if !self.columns.is_null() {
                if self.mask & ABOVE == 0 {
                    self.top = i32::MIN;
                }
                if self.mask & BELOW == 0 {
                    self.bottom = i32::MAX;
                }
                self.mask = ABOVE | BELOW;
            }
            if self.mask & ABOVE != 0 && self.above.is_null() {
                self.above = save((&raw mut ceilingclip).cast(), self.first);
            }
            if self.mask & BELOW != 0 && self.below.is_null() {
                self.below = save((&raw mut floorclip).cast(), self.first);
            }
        }
    }
}

#[unsafe(export_name = "R_StoreWallRange")]
unsafe extern "C" fn store(first: i32, last: i32) {
    unsafe {
        if ds_p == (&raw mut drawsegs).cast::<DrawSeg>().add(256) {
            return;
        }
        let d = &mut *ds_p;
        let s = &*curline;
        sidedef = s.side;
        linedef = s.wall;
        (*linedef).flags |= 256;
        NORMAL = s.angle.wrapping_add(QUARTER);
        let diff = NORMAL.wrapping_sub(ANGLE);
        let a = diff.min(diff.wrapping_neg()).min(QUARTER);
        let hyp = R_PointToDist((*s.a).x, (*s.a).y);
        DISTANCE = FixedMul(hyp, finesine[((QUARTER - a) >> 19) as usize]);
        X = first;
        STOP = last + 1;
        d.first = first;
        d.last = last;
        d.wall = curline;
        let scale_at =
            |x: i32| R_ScaleFromGlobalAngle(viewangle.wrapping_add(xtoviewangle[x as usize]));
        SCALE = scale_at(first);
        d.scale = SCALE;
        d.end = SCALE;
        if last > first {
            d.end = scale_at(last);
            STEP = (d.end - SCALE) / (last - first);
            d.step = STEP;
        }
        d.surfaces();
        if TEXTURED != 0 {
            let len = FixedMul(hyp, finesine[(a >> 19) as usize]);
            let along = if diff < HALF { len.wrapping_neg() } else { len };
            OFFSET = along.wrapping_add((*sidedef).dx).wrapping_add(s.offset);
            CENTER = QUARTER.wrapping_add(viewangle).wrapping_sub(NORMAL);
            if fixedcolormap.is_null() {
                light(s);
            }
        }
        if CEILING != 0 {
            ceilingplane = R_CheckPlane(ceilingplane, first, last);
        }
        if FLOOR != 0 {
            floorplane = R_CheckPlane(floorplane, first, last);
        }
        render();
        d.save_clips();
        ds_p = ds_p.add(1);
    }
}
