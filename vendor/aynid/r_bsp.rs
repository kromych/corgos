// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ffi::{c_int, c_void};
use core::ptr::{self, null_mut};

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
struct Side {
    dx: i32,
    dy: i32,
    top: i16,
    bottom: i16,
    middle: i16,
}
#[repr(C)]
struct Segment {
    a: *const Vertex,
    b: *const Vertex,
    distance: i32,
    angle: u32,
    face: *const Side,
    wall: *mut c_void,
    front: *mut Sector,
    back: *mut Sector,
}
#[repr(C)]
struct Leaf {
    area: *mut Sector,
    count: i16,
    first: i16,
}
#[repr(C)]
struct Node {
    partition: [i32; 4],
    boxes: [[i32; 4]; 2],
    children: [u16; 2],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct DrawSeg {
    line: *mut Segment,
    x1: i32,
    x2: i32,
    scales: [i32; 3],
    mask: i32,
    bottom: i32,
    top: i32,
    clips: [*mut i16; 3],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Span {
    first: i32,
    last: i32,
}

unsafe extern "C" {
    static mut viewwidth: i32;
    static mut viewx: i32;
    static mut viewy: i32;
    static mut viewz: i32;
    static mut viewangle: u32;
    static mut clipangle: u32;
    static mut viewangletox: [i32; 4096];
    static mut rw_angle1: u32;
    static mut sscount: i32;
    static mut skyflatnum: i32;
    static mut floorplane: *mut c_void;
    static mut ceilingplane: *mut c_void;
    static mut subsectors: *const Leaf;
    static mut nodes: *const Node;
    static mut segs: *mut Segment;
    fn R_PointToAngle(x: i32, y: i32) -> u32;
    fn R_PointOnSide(x: i32, y: i32, node: *const Node) -> i32;
    fn R_FindPlane(height: i32, pic: i32, light: i32) -> *mut c_void;
    fn R_AddSprites(s: *mut Sector);
    fn R_StoreWallRange(first: i32, last: i32);
}

#[unsafe(export_name = "curline")]
static mut CURRENT: *mut Segment = null_mut();
#[unsafe(export_name = "sidedef")]
static mut SIDE: *mut Side = null_mut();
#[unsafe(export_name = "linedef")]
static mut LINE: *mut c_void = null_mut();
#[unsafe(export_name = "frontsector")]
static mut FRONT: *mut Sector = null_mut();
#[unsafe(export_name = "backsector")]
static mut BACK: *mut Sector = null_mut();
#[unsafe(export_name = "drawsegs")]
static mut WALLS: [DrawSeg; 256] = [DrawSeg {
    line: null_mut(),
    x1: 0,
    x2: 0,
    scales: [0; 3],
    mask: 0,
    bottom: 0,
    top: 0,
    clips: [null_mut(); 3],
}; 256];
#[unsafe(export_name = "ds_p")]
static mut NEXT: *mut DrawSeg = null_mut();
#[unsafe(export_name = "solidsegs")]
static mut POSTS: [Span; 642] = [Span { first: 0, last: 0 }; 642];
#[unsafe(export_name = "newend")]
static mut END: *mut Span = null_mut();
static mut COUNT: usize = 0;

#[unsafe(export_name = "R_ClearDrawSegs")]
unsafe extern "C" fn reset_walls() {
    unsafe { NEXT = (&raw mut WALLS).cast() }
}

#[unsafe(export_name = "R_ClearClipSegs")]
unsafe extern "C" fn reset() {
    unsafe {
        POSTS[0] = Span {
            first: -i32::MAX,
            last: -1,
        };
        POSTS[1] = Span {
            first: viewwidth,
            last: i32::MAX,
        };
        COUNT = 2;
        END = (&raw mut POSTS).cast::<Span>().add(COUNT);
    }
}

// Each post is an inclusive run of solid columns. The two end posts
// hide everything beyond the viewport.
unsafe fn clip(first: i32, last: i32, solid: bool) {
    unsafe {
        let mut i = 0;
        while POSTS[i].last < first - 1 {
            i += 1;
        }
        let mut j = i;
        let mut cursor = first;
        let mut union = Span { first, last };
        while j < COUNT && POSTS[j].first <= last + 1 && cursor <= last {
            let post = POSTS[j];
            if cursor < post.first {
                R_StoreWallRange(cursor, post.first - 1);
            }
            cursor = post.last.min(last) + 1;
            union.first = union.first.min(post.first);
            union.last = union.last.max(post.last);
            j += 1;
        }
        if cursor <= last {
            R_StoreWallRange(cursor, last);
        }
        if !solid {
            return;
        }

        // Move the tail once, whether inserting a post or merging several.
        let base = (&raw mut POSTS).cast::<Span>();
        ptr::copy(base.add(j), base.add(i + 1), COUNT - j);
        POSTS[i] = union;
        COUNT = COUNT + 1 - (j - i);
        END = base.add(COUNT);
    }
}

#[unsafe(export_name = "R_ClipSolidWallSegment")]
unsafe extern "C" fn opaque(first: i32, last: i32) {
    unsafe { clip(first, last, true) }
}

#[unsafe(export_name = "R_ClipPassWallSegment")]
unsafe extern "C" fn window(first: i32, last: i32) {
    unsafe { clip(first, last, false) }
}

unsafe fn project(start: u32, end: u32) -> Option<Span> {
    let (view, limit) = unsafe { (viewangle, clipangle) };
    let arc = start.wrapping_sub(end);
    let width = 2 * limit;
    let mut a = start.wrapping_sub(view);
    let mut b = end.wrapping_sub(view);
    let left = a.wrapping_add(limit);
    if left > width {
        if left - width >= arc {
            return None;
        }
        a = limit;
    }
    let right = limit.wrapping_sub(b);
    if right > width {
        if right - width >= arc {
            return None;
        }
        b = limit.wrapping_neg();
    }
    let column =
        |angle: u32| unsafe { viewangletox[(angle.wrapping_add(0x40000000) >> 19) as usize] };
    let (first, end) = (column(a), column(b));
    (first < end).then_some(Span {
        first,
        last: end - 1,
    })
}

#[unsafe(export_name = "R_AddLine")]
unsafe extern "C" fn add(s: *mut Segment) {
    unsafe {
        CURRENT = s;
        let (p, q) = (&*(*s).a, &*(*s).b);
        let a = R_PointToAngle(p.x, p.y);
        let b = R_PointToAngle(q.x, q.y);
        if a.wrapping_sub(b) >= 0x80000000 {
            return;
        }
        rw_angle1 = a;
        let Some(visible) = project(a, b) else { return };
        BACK = (*s).back;
        let f = &*FRONT;
        if let Some(z) = BACK.as_ref()
            && z.ceiling > f.floor
            && z.floor < f.ceiling
        {
            if z.ceiling == f.ceiling
                && z.floor == f.floor
                && z.sky == f.sky
                && z.flat == f.flat
                && z.light == f.light
                && (*(*s).face).middle == 0
            {
                return;
            }
            window(visible.first, visible.last);
            return;
        }
        opaque(visible.first, visible.last);
    }
}

#[rustfmt::skip]
const CORNERS: [[usize;4];11] = [
    [3,0,2,1], [3,0,2,0], [3,1,2,0], [0;4],
    [2,0,2,1], [0;4], [3,1,3,0], [0;4],
    [2,0,3,1], [2,1,3,1], [2,1,3,0],
];

#[unsafe(export_name = "R_CheckBBox")]
unsafe extern "C" fn check(bounds: &[i32; 4]) -> c_int {
    unsafe {
        let [top, bottom, left, right] = *bounds;
        let col = if viewx <= left {
            0
        } else if viewx < right {
            1
        } else {
            2
        };
        let row = if viewy >= top {
            0
        } else if viewy > bottom {
            1
        } else {
            2
        };
        if col == 1 && row == 1 {
            return 1;
        }
        let [x1, y1, x2, y2] = CORNERS[4 * row + col];
        let a = R_PointToAngle(bounds[x1], bounds[y1]);
        let b = R_PointToAngle(bounds[x2], bounds[y2]);
        if a.wrapping_sub(b) >= 0x80000000 {
            return 1;
        }
        let Some(visible) = project(a, b) else {
            return 0;
        };
        for post in &POSTS[..COUNT] {
            if post.last >= visible.last {
                return (visible.first < post.first).into();
            }
        }
        1
    }
}

#[unsafe(export_name = "R_Subsector")]
unsafe extern "C" fn render_leaf(index: i32) {
    unsafe {
        sscount += 1;
        let sub = &*subsectors.add(index as usize);
        FRONT = sub.area;
        let s = &*FRONT;
        floorplane = if s.floor < viewz {
            R_FindPlane(s.floor, s.flat.into(), s.light.into())
        } else {
            null_mut()
        };
        ceilingplane = if s.ceiling > viewz || s.sky as i32 == skyflatnum {
            R_FindPlane(s.ceiling, s.sky.into(), s.light.into())
        } else {
            null_mut()
        };
        R_AddSprites(FRONT);
        for i in 0..sub.count {
            add(segs.add(sub.first as usize + i as usize));
        }
    }
}

#[unsafe(export_name = "R_RenderBSPNode")]
unsafe extern "C" fn render(index: i32) {
    unsafe {
        if index & 0x8000 != 0 {
            render_leaf(if index == -1 { 0 } else { index & 0x7fff });
            return;
        }
        let node = &*nodes.add(index as usize);
        let side = R_PointOnSide(viewx, viewy, node) as usize;
        render(node.children[side].into());
        if check(&node.boxes[side ^ 1]) != 0 {
            render(node.children[side ^ 1].into());
        }
    }
}
