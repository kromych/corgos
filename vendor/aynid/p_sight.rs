// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{c_int, c_void};

const LEAF: i32 = 0x8000;
const TWO_SIDED: i16 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ray {
    x: i32,
    y: i32,
    dx: i32,
    dy: i32,
}

#[repr(C)]
struct Sector {
    floor: i32,
    ceiling: i32,
    rest: [usize; 15],
}

#[repr(C)]
struct Leaf {
    area: *const Sector,
    count: i16,
    first: i16,
}

#[repr(C)]
pub struct Thing {
    thinker: [usize; 3],
    x: i32,
    y: i32,
    z: i32,
    links_and_sprite: [usize; 6],
    sub: *const Leaf,
    floor: i32,
    ceiling: i32,
    radius: i32,
    height: i32,
}

#[repr(C)]
struct Vertex {
    x: i32,
    y: i32,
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
    bounds: [i32; 4],
    slope: i32,
    front: *const Sector,
    back: *const Sector,
    valid: i32,
}

#[repr(C)]
struct Segment {
    vertices: [*const Vertex; 2],
    offset: i32,
    angle: u32,
    side: *const c_void,
    wall: *mut Line,
    front: *const Sector,
    back: *const Sector,
}

#[repr(C)]
struct Branch {
    plane: Ray,
    bounds: [i32; 8],
    children: [u16; 2],
}

unsafe extern "C" {
    static mut sectors: *const Sector;
    static mut subsectors: *const Leaf;
    static mut segs: *const Segment;
    static mut nodes: *const Branch;
    static mut numsectors: i32;
    static mut numnodes: i32;
    static mut validcount: i32;
    static mut rejectmatrix: *const u8;
    fn FixedMul(x: i32, y: i32) -> i32;
    fn FixedDiv(x: i32, y: i32) -> i32;
}

#[unsafe(export_name = "strace")]
static mut PATH: Ray = Ray {
    x: 0,
    y: 0,
    dx: 0,
    dy: 0,
};
#[unsafe(export_name = "sightzstart")]
static mut EYE: i32 = 0;
#[unsafe(export_name = "topslope")]
static mut TOP: i32 = 0;
#[unsafe(export_name = "bottomslope")]
static mut BOTTOM: i32 = 0;
#[unsafe(export_name = "t2x")]
static mut TARGET_X: i32 = 0;
#[unsafe(export_name = "t2y")]
static mut TARGET_Y: i32 = 0;
#[unsafe(export_name = "sightcounts")]
static mut COUNTS: [i32; 2] = [0; 2];

impl Ray {
    fn side(&self, x: i32, y: i32) -> i32 {
        if self.dx == 0 {
            return match x.cmp(&self.x) {
                core::cmp::Ordering::Equal => 2,
                core::cmp::Ordering::Less => i32::from(self.dy > 0),
                core::cmp::Ordering::Greater => i32::from(self.dy < 0),
            };
        }
        if self.dy == 0 {
            // Preserve the horizontal partition's x/y comparison.
            if x == self.y {
                return 2;
            }
            return i32::from(if y <= self.y {
                self.dx < 0
            } else {
                self.dx > 0
            });
        }
        let left = (self.dy >> 16) * (x.wrapping_sub(self.x) >> 16);
        let right = (y.wrapping_sub(self.y) >> 16) * (self.dx >> 16);
        if left == right {
            2
        } else {
            i32::from(right > left)
        }
    }
}

#[unsafe(export_name = "P_DivlineSide")]
pub extern "C" fn side(x: i32, y: i32, r: &Ray) -> c_int {
    r.side(x, y)
}

#[unsafe(export_name = "P_InterceptVector2")]
pub extern "C" fn fraction(path: &Ray, wall: &Ray) -> i32 {
    unsafe {
        let den = FixedMul(wall.dy >> 8, path.dx) - FixedMul(wall.dx >> 8, path.dy);
        if den == 0 {
            return 0;
        }
        let num =
            FixedMul((wall.x - path.x) >> 8, wall.dy) + FixedMul((path.y - wall.y) >> 8, wall.dx);
        FixedDiv(num, den)
    }
}

impl Segment {
    unsafe fn clear(&self, path: Ray) -> bool {
        unsafe {
            let w = &mut *self.wall;
            if w.valid == validcount {
                return true;
            }
            w.valid = validcount;
            let (a, b) = (&*w.a, &*w.b);
            if path.side(a.x, a.y) == path.side(b.x, b.y) {
                return true;
            }
            let wall = Ray {
                x: a.x,
                y: a.y,
                dx: b.x - a.x,
                dy: b.y - a.y,
            };
            if wall.side(path.x, path.y) == wall.side(TARGET_X, TARGET_Y) {
                return true;
            }
            if w.back.is_null() || w.flags & TWO_SIDED == 0 {
                return false;
            }
            let (front, back) = (&*self.front, &*self.back);
            if front.floor == back.floor && front.ceiling == back.ceiling {
                return true;
            }
            let bottom = front.floor.max(back.floor);
            let top = front.ceiling.min(back.ceiling);
            if bottom >= top {
                return false;
            }
            let frac = fraction(&path, &wall);
            if front.floor != back.floor {
                BOTTOM = BOTTOM.max(FixedDiv(bottom - EYE, frac));
            }
            if front.ceiling != back.ceiling {
                TOP = TOP.min(FixedDiv(top - EYE, frac));
            }
            TOP > BOTTOM
        }
    }
}

#[unsafe(export_name = "P_CrossSubsector")]
pub unsafe extern "C" fn cross_leaf(i: i32) -> c_int {
    unsafe {
        let sub = &*subsectors.add(i as usize);
        i32::from((0..sub.count).all(|j| {
            let index = sub.first as usize + j as usize;
            (*segs.add(index)).clear(PATH)
        }))
    }
}

#[unsafe(export_name = "P_CrossBSPNode")]
pub unsafe extern "C" fn cross(i: i32) -> c_int {
    unsafe {
        if i == -1 {
            return cross_leaf(0);
        }
        if i & LEAF != 0 {
            return cross_leaf(i & !LEAF);
        }
        let node = &*nodes.add(i as usize);
        let near = (node.plane.side(PATH.x, PATH.y) & 1) as usize;
        if cross(node.children[near].into()) == 0 {
            return 0;
        }
        if near as i32 == node.plane.side(TARGET_X, TARGET_Y) {
            return 1;
        }
        cross(node.children[near ^ 1].into())
    }
}

#[unsafe(export_name = "P_CheckSight")]
pub unsafe extern "C" fn visible(a: &Thing, b: &Thing) -> c_int {
    unsafe {
        let from = (*a.sub).area.offset_from(sectors) as usize;
        let to = (*b.sub).area.offset_from(sectors) as usize;
        let pair = from * numsectors as usize + to;
        if *rejectmatrix.add(pair >> 3) & (1 << (pair & 7)) != 0 {
            COUNTS[0] += 1;
            return 0;
        }
        COUNTS[1] += 1;
        validcount += 1;
        EYE = a.z + a.height - (a.height >> 2);
        TOP = b.z + b.height - EYE;
        BOTTOM = b.z - EYE;
        TARGET_X = b.x;
        TARGET_Y = b.y;
        PATH = Ray {
            x: a.x,
            y: a.y,
            dx: b.x - a.x,
            dy: b.y - a.y,
        };
        cross(numnodes - 1)
    }
}
