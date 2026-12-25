// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{c_int, c_void};
use core::ptr::null_mut;

const UNIT: i32 = 65536;
const BLOCK_SHIFT: u32 = 23;
const NO_SECTOR: i32 = 8;
const NO_BLOCKMAP: i32 = 16;
const CAPACITY: usize = 189;

#[repr(C)]
struct Vertex {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Bounds {
    top: i32,
    bottom: i32,
    left: i32,
    right: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ray {
    x: i32,
    y: i32,
    dx: i32,
    dy: i32,
}

#[repr(C)]
struct Sector {
    floor: i32,
    ceiling: i32,
    attributes: [u8; 88],
    things: *mut Actor,
}

#[repr(C)]
struct Line {
    a: *const Vertex,
    b: *const Vertex,
    dx: i32,
    dy: i32,
    flags: i16,
    special: i16,
    tag: i16,
    sides: [i16; 2],
    bounds: Bounds,
    slope: i32,
    front: *mut Sector,
    back: *mut Sector,
    valid: i32,
    data: *mut c_void,
}

#[repr(C)]
struct Actor {
    thinker: [usize; 3],
    x: i32,
    y: i32,
    z: i32,
    snext: *mut Actor,
    sprev: *mut Actor,
    angle: u32,
    sprite: i32,
    frame: i32,
    bnext: *mut Actor,
    bprev: *mut Actor,
    leaf: *mut *mut Sector,
    floor: i32,
    ceiling: i32,
    radius: i32,
    motion: [u8; 52],
    flags: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Hit {
    fraction: i32,
    wall: c_int,
    object: *mut c_void,
}

type Visitor<T> = unsafe extern "C" fn(*mut T) -> c_int;

unsafe extern "C" {
    safe fn FixedMul(x: i32, y: i32) -> i32;
    safe fn FixedDiv(x: i32, y: i32) -> i32;
    fn R_PointInSubsector(x: i32, y: i32) -> *mut *mut Sector;
    static mut bmaporgx: i32;
    static mut bmaporgy: i32;
    static mut bmapwidth: i32;
    static mut bmapheight: i32;
    static mut blocklinks: *mut *mut Actor;
    static mut blockmap: *const i16;
    static mut blockmaplump: *const i16;
    static mut lines: *mut Line;
    static mut validcount: i32;
    static mut bulletslope: i32;
    static mut playerstarts: [i16; 20];
}

#[unsafe(export_name = "opentop")]
static mut TOP: i32 = 0;
#[unsafe(export_name = "openbottom")]
static mut BOTTOM: i32 = 0;
#[unsafe(export_name = "lowfloor")]
static mut LOW: i32 = 0;
#[unsafe(export_name = "openrange")]
static mut GAP: i32 = 0;
#[unsafe(export_name = "trace")]
static mut TRACE: Ray = Ray {
    x: 0,
    y: 0,
    dx: 0,
    dy: 0,
};
#[unsafe(export_name = "intercepts")]
static mut HITS: [Hit; CAPACITY] = [Hit {
    fraction: 0,
    wall: 0,
    object: null_mut(),
}; CAPACITY];
#[unsafe(export_name = "intercept_p")]
static mut NEXT: *mut Hit = null_mut();
#[unsafe(export_name = "earlyout")]
static mut EARLY: c_int = 0;
#[unsafe(export_name = "ptflags")]
static mut FLAGS: c_int = 0;

#[unsafe(export_name = "P_AproxDistance")]
extern "C" fn distance(dx: i32, dy: i32) -> i32 {
    let (x, y) = (dx.wrapping_abs(), dy.wrapping_abs());
    x.wrapping_add(y).wrapping_sub(x.min(y) >> 1)
}

impl Ray {
    unsafe fn wall(w: &Line) -> Self {
        let p = unsafe { &*w.a };
        Self {
            x: p.x,
            y: p.y,
            dx: w.dx,
            dy: w.dy,
        }
    }

    fn side(self, x: i32, y: i32, partition: bool) -> bool {
        if self.dx == 0 {
            return if x <= self.x {
                self.dy > 0
            } else {
                self.dy < 0
            };
        }
        if self.dy == 0 {
            return if y <= self.y {
                self.dx < 0
            } else {
                self.dx > 0
            };
        }
        let (a, b) = (x.wrapping_sub(self.x), y.wrapping_sub(self.y));
        if !partition {
            return FixedMul(b, self.dx >> 16) >= FixedMul(self.dy >> 16, a);
        }
        if (self.dy ^ self.dx ^ a ^ b) < 0 {
            return (self.dy ^ a) < 0;
        }
        FixedMul(b >> 8, self.dx >> 8) >= FixedMul(self.dy >> 8, a >> 8)
    }

    fn fraction(self, edge: Self) -> i32 {
        let den = FixedMul(edge.dy >> 8, self.dx).wrapping_sub(FixedMul(edge.dx >> 8, self.dy));
        if den == 0 {
            return 0;
        }
        let num = FixedMul(edge.x.wrapping_sub(self.x) >> 8, edge.dy)
            .wrapping_add(FixedMul(self.y.wrapping_sub(edge.y) >> 8, edge.dx));
        FixedDiv(num, den)
    }
}

#[unsafe(export_name = "P_MakeDivline")]
unsafe extern "C" fn make_ray(w: &Line, d: &mut Ray) {
    *d = unsafe { Ray::wall(w) };
}

#[unsafe(export_name = "P_PointOnLineSide")]
unsafe extern "C" fn side(x: i32, y: i32, w: &Line) -> c_int {
    unsafe { Ray::wall(w) }.side(x, y, false).into()
}

#[unsafe(export_name = "P_PointOnDivlineSide")]
extern "C" fn partition_side(x: i32, y: i32, d: &Ray) -> c_int {
    d.side(x, y, true).into()
}

#[unsafe(export_name = "P_BoxOnLineSide")]
unsafe extern "C" fn box_side(b: &Bounds, w: &Line) -> c_int {
    let d = unsafe { Ray::wall(w) };
    let (a, z) = match w.slope {
        0 => ((b.top > d.y) ^ (d.dx < 0), (b.bottom > d.y) ^ (d.dx < 0)),
        1 => ((b.right < d.x) ^ (d.dy < 0), (b.left < d.x) ^ (d.dy < 0)),
        2 => (
            d.side(b.left, b.top, false),
            d.side(b.right, b.bottom, false),
        ),
        3 => (
            d.side(b.right, b.top, false),
            d.side(b.left, b.bottom, false),
        ),
        _ => return 0,
    };
    if a == z { a.into() } else { -1 }
}

#[unsafe(export_name = "P_InterceptVector")]
extern "C" fn fraction(path: &Ray, edge: &Ray) -> i32 {
    path.fraction(*edge)
}

#[unsafe(export_name = "P_LineOpening")]
unsafe extern "C" fn opening(w: &Line) {
    unsafe {
        if w.sides[1] == -1 {
            GAP = 0;
            return;
        }
        let (a, b) = (&*w.front, &*w.back);
        TOP = a.ceiling.min(b.ceiling);
        BOTTOM = a.floor.max(b.floor);
        LOW = a.floor.min(b.floor);
        GAP = TOP.wrapping_sub(BOTTOM);
    }
}

unsafe fn block(x: i32, y: i32) -> Option<usize> {
    let (width, height) = unsafe { (bmapwidth, bmapheight) };
    if (0..width).contains(&x) && (0..height).contains(&y) {
        Some((y * width + x) as usize)
    } else {
        None
    }
}

unsafe fn location(a: *mut Actor) -> Option<usize> {
    unsafe {
        block(
            (*a).x.wrapping_sub(bmaporgx) >> BLOCK_SHIFT,
            (*a).y.wrapping_sub(bmaporgy) >> BLOCK_SHIFT,
        )
    }
}

#[unsafe(export_name = "P_UnsetThingPosition")]
unsafe extern "C" fn unlink(a: *mut Actor) {
    unsafe {
        if (*a).flags & NO_SECTOR == 0 {
            if let Some(next) = (*a).snext.as_mut() {
                next.sprev = (*a).sprev;
            }
            if let Some(prev) = (*a).sprev.as_mut() {
                prev.snext = (*a).snext;
            } else {
                (**(*a).leaf).things = (*a).snext;
            }
        }
        if (*a).flags & NO_BLOCKMAP == 0 {
            if let Some(next) = (*a).bnext.as_mut() {
                next.bprev = (*a).bprev;
            }
            if let Some(prev) = (*a).bprev.as_mut() {
                prev.bnext = (*a).bnext;
            } else if let Some(i) = location(a) {
                *blocklinks.add(i) = (*a).bnext;
            }
        }
    }
}

#[unsafe(export_name = "P_SetThingPosition")]
unsafe extern "C" fn link(a: *mut Actor) {
    unsafe {
        (*a).leaf = R_PointInSubsector((*a).x, (*a).y);
        if (*a).flags & NO_SECTOR == 0 {
            let room = *(*a).leaf;
            (*a).sprev = null_mut();
            (*a).snext = (*room).things;
            if let Some(next) = (*a).snext.as_mut() {
                next.sprev = a;
            }
            (*room).things = a;
        }
        if (*a).flags & NO_BLOCKMAP == 0 {
            (*a).bprev = null_mut();
            (*a).bnext = null_mut();
            if let Some(i) = location(a) {
                (*a).bnext = *blocklinks.add(i);
                if let Some(next) = (*a).bnext.as_mut() {
                    next.bprev = a;
                }
                *blocklinks.add(i) = a;
            }
        }
    }
}

#[unsafe(export_name = "P_BlockLinesIterator")]
unsafe extern "C" fn walls(x: i32, y: i32, visit: Visitor<Line>) -> c_int {
    unsafe {
        let Some(i) = block(x, y) else { return 1 };
        let mut list = blockmaplump.offset(*blockmap.add(i) as isize);
        while *list != -1 {
            let w = lines.add(*list as usize);
            if (*w).valid != validcount {
                (*w).valid = validcount;
                if visit(w) == 0 {
                    return 0;
                }
            }
            list = list.add(1);
        }
    }
    1
}

#[unsafe(export_name = "P_BlockThingsIterator")]
unsafe extern "C" fn actors(x: i32, y: i32, visit: Visitor<Actor>) -> c_int {
    unsafe {
        let Some(i) = block(x, y) else { return 1 };
        let mut a = *blocklinks.add(i);
        while !a.is_null() {
            if visit(a) == 0 {
                return 0;
            }
            a = (*a).bnext;
        }
    }
    1
}

// The DOS hit record had three 32-bit words. Preserve its observable effects
// on game state without indexing outside the extended array.
unsafe fn legacy_word(index: usize, value: i32) {
    unsafe {
        match index {
            3 => LOW = value,
            4 => BOTTOM = value,
            5 => TOP = value,
            6 => GAP = value,
            40 => bulletslope = value,
            44..=53 => {
                let i = (index - 44) * 2;
                playerstarts[i] = value as i16;
                playerstarts[i + 1] = (value >> 16) as i16;
            }
            55 => bmapwidth = value,
            57 => bmaporgx = value,
            58 => bmaporgy = value,
            60 => bmapheight = value,
            _ => {}
        }
    }
}

unsafe fn count() -> usize {
    unsafe { NEXT.offset_from((&raw mut HITS).cast::<Hit>()) as usize }
}

unsafe fn record(fraction: i32, wall: c_int, object: *mut c_void) -> c_int {
    if fraction < 0 {
        return 1;
    }
    unsafe {
        let i = count();
        if i >= CAPACITY {
            return 0;
        }
        NEXT.write(Hit {
            fraction,
            wall,
            object,
        });
        if i > 128 {
            let pos = (i - 129) * 3;
            legacy_word(pos, fraction);
            legacy_word(pos + 1, wall);
            legacy_word(pos + 2, object.addr() as i32);
        }
        NEXT = NEXT.add(1);
    }
    1
}

#[unsafe(export_name = "PIT_AddLineIntercepts")]
unsafe extern "C" fn add_wall(w: *mut Line) -> c_int {
    unsafe {
        let path = TRACE;
        let edge = Ray::wall(&*w);
        let small = -16 * UNIT..=16 * UNIT;
        let crossed = if small.contains(&path.dx) && small.contains(&path.dy) {
            edge.side(path.x, path.y, false)
                != edge.side(
                    path.x.wrapping_add(path.dx),
                    path.y.wrapping_add(path.dy),
                    false,
                )
        } else {
            let end = &*(*w).b;
            path.side(edge.x, edge.y, true) != path.side(end.x, end.y, true)
        };
        if !crossed {
            return 1;
        }
        let frac = path.fraction(edge);
        if EARLY != 0 && (0..UNIT).contains(&frac) && (*w).back.is_null() {
            return 0;
        }
        record(frac, 1, w.cast())
    }
}

#[unsafe(export_name = "PIT_AddThingIntercepts")]
unsafe extern "C" fn add_actor(a: *mut Actor) -> c_int {
    unsafe {
        let path = TRACE;
        let (x, y, r) = ((*a).x, (*a).y, (*a).radius);
        let h = if (path.dx ^ path.dy) > 0 { r } else { -r };
        let diagonal = Ray {
            x: x.wrapping_sub(r),
            y: y.wrapping_add(h),
            dx: 2 * r,
            dy: -2 * h,
        };
        if path.side(diagonal.x, diagonal.y, true)
            == path.side(x.wrapping_add(r), y.wrapping_sub(h), true)
        {
            return 1;
        }
        record(path.fraction(diagonal), 0, a.cast())
    }
}

#[unsafe(export_name = "P_TraverseIntercepts")]
unsafe extern "C" fn walk(visit: Visitor<Hit>, limit: i32) -> c_int {
    unsafe {
        let n = count();
        for _ in 0..n {
            // First in wins ties. Callbacks can stop the walk immediately.
            let mut best = i32::MAX;
            let mut chosen = 0;
            for (i, hit) in HITS[..n].iter().enumerate() {
                if hit.fraction < best {
                    best = hit.fraction;
                    chosen = i;
                }
            }
            if best == i32::MAX || best > limit {
                break;
            }
            if visit(&raw mut HITS[chosen]) == 0 {
                return 0;
            }
            HITS[chosen].fraction = i32::MAX;
        }
    }
    1
}

struct Axis {
    step: i32,
    crossing: i32,
    delta: i32,
}

impl Axis {
    fn new(x: i32, y: i32, end: i32, dy: i32) -> Self {
        let step = ((end >> BLOCK_SHIFT) - (x >> BLOCK_SHIFT)).signum();
        let position = (x >> 7) & (UNIT - 1);
        let (partial, delta) = if step == 0 {
            (UNIT, 256 * UNIT)
        } else {
            let fraction = if step > 0 { UNIT - position } else { position };
            (fraction, FixedDiv(dy, end.wrapping_sub(x).wrapping_abs()))
        };
        Self {
            step,
            crossing: (y >> 7).wrapping_add(FixedMul(partial, delta)),
            delta,
        }
    }
    fn advance(&mut self, cell: &mut i32) {
        self.crossing = self.crossing.wrapping_add(self.delta);
        *cell += self.step;
    }
}

#[unsafe(export_name = "P_PathTraverse")]
unsafe extern "C" fn traverse(
    x1: i32,
    y1: i32,
    x2: i32,
    y2: i32,
    flags: i32,
    visit: Visitor<Hit>,
) -> c_int {
    const MASK: i32 = 128 * UNIT - 1;
    let (ox, oy) = unsafe { (bmaporgx, bmaporgy) };
    let (mut x, mut y) = (x1.wrapping_sub(ox), y1.wrapping_sub(oy));
    if x & MASK == 0 {
        x = x.wrapping_add(UNIT);
    }
    if y & MASK == 0 {
        y = y.wrapping_add(UNIT);
    }
    let (endx, endy) = (x2.wrapping_sub(ox), y2.wrapping_sub(oy));
    let (dx, dy) = (endx.wrapping_sub(x), endy.wrapping_sub(y));
    unsafe {
        EARLY = flags & 4;
        validcount = validcount.wrapping_add(1);
        NEXT = (&raw mut HITS).cast();
        TRACE = Ray {
            x: x.wrapping_add(ox),
            y: y.wrapping_add(oy),
            dx,
            dy,
        };
    }
    let mut across = Axis::new(x, y, endx, dy);
    let mut down = Axis::new(y, x, endy, dx);
    let (mut cx, mut cy) = (x >> BLOCK_SHIFT, y >> BLOCK_SHIFT);
    for _ in 0..64 {
        if flags & 1 != 0 && unsafe { walls(cx, cy, add_wall) } == 0 {
            return 0;
        }
        if flags & 2 != 0 && unsafe { actors(cx, cy, add_actor) } == 0 {
            return 0;
        }
        if cx == endx >> BLOCK_SHIFT && cy == endy >> BLOCK_SHIFT {
            break;
        }
        if across.crossing >> 16 == cy {
            across.advance(&mut cx);
        } else if down.crossing >> 16 == cx {
            down.advance(&mut cy);
        }
    }
    unsafe { walk(visit, UNIT) }
}
