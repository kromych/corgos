// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use crate::r_data::{Frame, Sprite};
use crate::r_segs::{DrawSeg, Segment};
use core::ffi::{c_char, c_void};
use core::mem::size_of;
use core::ptr::{null, null_mut};

const UNIT: i32 = 1 << 16;
const LIMIT: usize = 128;
const SHADOW: i32 = 0x40000;
const TRANSLATION: i32 = 0xc000000;
const BRIGHT: i32 = 0x8000;
type Draw = unsafe extern "C" fn();
type Light = *mut u8;

#[repr(C)]
struct Lump {
    name: [u8; 8],
    rest: [usize; 4],
}
#[repr(C)]
struct Sector {
    heights: [i32; 2],
    flats: [i16; 2],
    light: i16,
    data: [u8; 74],
    valid: i32,
    things: *const Actor,
}
#[repr(C)]
pub(crate) struct Actor {
    thinker: [usize; 3],
    pub x: i32,
    pub y: i32,
    z: i32,
    next: *const Actor,
    prev: *const Actor,
    pub angle: u32,
    sprite: i32,
    frame: i32,
    links: [usize; 2],
    area: *const *const Sector,
    motion: [u8; 64],
    flags: i32,
}
#[repr(C)]
struct State {
    sprite: i32,
    frame: i32,
}
#[repr(C)]
struct Overlay {
    state: *const State,
    tics: i32,
    x: i32,
    y: i32,
}
#[repr(C)]
pub(crate) struct Player {
    pub body: *const Actor,
    stats: [u8; 48],
    powers: [i32; 6],
    inventory: [u8; 192],
    weapons: [Overlay; 2],
    did_secret: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Visible {
    prev: *mut Visible,
    next: *mut Visible,
    first: i32,
    last: i32,
    x: i32,
    y: i32,
    bottom: i32,
    top: i32,
    start: i32,
    scale: i32,
    step: i32,
    origin: i32,
    patch: i32,
    colors: Light,
    flags: i32,
}
impl Visible {
    const EMPTY: Self = Self {
        prev: null_mut(),
        next: null_mut(),
        first: 0,
        last: 0,
        x: 0,
        y: 0,
        bottom: 0,
        top: 0,
        start: 0,
        scale: 0,
        step: 0,
        origin: 0,
        patch: 0,
        colors: null_mut(),
        flags: 0,
    };
}

#[unsafe(export_name = "pspritescale")]
static mut GUN_SCALE: i32 = 0;
#[unsafe(export_name = "pspriteiscale")]
static mut GUN_STEP: i32 = 0;
#[unsafe(export_name = "negonearray")]
static mut ABOVE: [i16; 1280] = [0; 1280];
#[unsafe(export_name = "screenheightarray")]
static mut BELOW: [i16; 1280] = [0; 1280];
#[unsafe(export_name = "sprites")]
static mut SPRITES: *mut Sprite = null_mut();
#[unsafe(export_name = "numsprites")]
static mut COUNT: i32 = 0;
#[unsafe(export_name = "vissprites")]
static mut ITEMS: [Visible; LIMIT] = [Visible::EMPTY; LIMIT];
#[unsafe(export_name = "vissprite_p")]
static mut NEXT: *mut Visible = null_mut();
#[unsafe(export_name = "vsprsortedhead")]
static mut HEAD: Visible = Visible::EMPTY;
#[unsafe(export_name = "overflowsprite")]
static mut OVERFLOW: Visible = Visible::EMPTY;
#[unsafe(export_name = "mfloorclip")]
static mut FLOOR: *const i16 = null();
#[unsafe(export_name = "mceilingclip")]
static mut CEILING: *const i16 = null();
#[unsafe(export_name = "spryscale")]
static mut SCALE: i32 = 0;
#[unsafe(export_name = "sprtopscreen")]
static mut TOP: i32 = 0;

const UNASSIGNED: Frame = Frame {
    rotate: -1,
    lumps: [-1; 8],
    flips: [255; 8],
};
static mut STAGED: [Frame; 29] = [UNASSIGNED; 29];
static mut FRAMES: usize = 0;
static mut USED: usize = 0;
static mut CLIP_TOP: [i16; 1280] = [0; 1280];
static mut CLIP_BOTTOM: [i16; 1280] = [0; 1280];
static mut LIGHT: usize = 0;

unsafe extern "C" {
    static mut firstspritelump: i32;
    static mut lastspritelump: i32;
    static mut lumpinfo: *const Lump;
    static mut modifiedgame: i32;
    static mut spritewidth: *const i32;
    static mut spriteoffset: *const i32;
    static mut spritetopoffset: *const i32;
    static mut drawsegs: [DrawSeg; 256];
    static mut ds_p: *mut DrawSeg;
    static mut viewplayer: *const Player;
    static mut viewangleoffset: i32;
    static mut viewwidth: i32;
    static mut viewheight: i32;
    static mut viewx: i32;
    static mut viewy: i32;
    static mut viewz: i32;
    static mut viewsin: i32;
    static mut viewcos: i32;
    static mut centeryfrac: i32;
    static mut centerxfrac: i32;
    static mut projection: i32;
    static mut detailshift: i32;
    static mut validcount: i32;
    static mut extralight: i32;
    static mut scalelight: [[Light; 48]; 16];
    static mut fixedcolormap: Light;
    static mut colormaps: Light;
    static mut translationtables: *mut u8;
    static mut dc_source: *mut u8;
    static mut dc_translation: *mut u8;
    static mut dc_colormap: Light;
    static mut dc_x: i32;
    static mut dc_yl: i32;
    static mut dc_yh: i32;
    static mut dc_iscale: i32;
    static mut dc_texturemid: i32;
    static mut colfunc: Draw;
    static mut basecolfunc: Draw;
    static mut transcolfunc: Draw;
    static mut fuzzcolfunc: Draw;
    fn Z_Malloc(n: i32, tag: i32, owner: *mut c_void) -> *mut c_void;
    fn W_GetNumForName(name: *const c_char) -> i32;
    fn W_CacheLumpNum(id: i32, tag: i32) -> *mut u8;
    fn FixedMul(a: i32, b: i32) -> i32;
    fn FixedDiv(a: i32, b: i32) -> i32;
    fn R_PointToAngle(x: i32, y: i32) -> u32;
    fn R_PointOnSegSide(x: i32, y: i32, wall: *mut Segment) -> i32;
    fn R_RenderMaskedSegRange(d: *const DrawSeg, first: i32, last: i32);
    fn I_Error(msg: *const c_char, ...) -> !;
    fn strncasecmp(a: *const c_char, b: *const c_char, n: usize) -> i32;
}

#[unsafe(export_name = "R_InstallSpriteLump")]
unsafe extern "C" fn install(id: i32, index: u32, rot: u32, flip: i32) {
    unsafe {
        if index >= 29 || rot > 8 {
            I_Error(c"R_InstallSpriteLump: invalid frame or rotation".as_ptr());
        }
        FRAMES = FRAMES.max(index as usize + 1);
        let f = &mut STAGED[index as usize];
        let image = (id - firstspritelump) as i16;
        match (f.rotate, rot) {
            (0, _) | (1, 0) => I_Error(c"R_InitSprites: conflicting rotations".as_ptr()),
            (_, 0) => {
                *f = Frame {
                    rotate: 0,
                    lumps: [image; 8],
                    flips: [flip as u8; 8],
                }
            }
            (_, r) => {
                let slot = r as usize - 1;
                if f.lumps[slot] != -1 {
                    I_Error(c"R_InitSprites: duplicate rotation".as_ptr());
                }
                f.rotate = 1;
                f.lumps[slot] = image;
                f.flips[slot] = flip as u8;
            }
        }
    }
}

#[unsafe(export_name = "R_InitSpriteDefs")]
unsafe extern "C" fn definitions(names: *const *const c_char) {
    unsafe {
        let mut n = 0;
        while !(*names.add(n)).is_null() {
            n += 1;
        }
        COUNT = n as i32;
        if n == 0 {
            return;
        }
        SPRITES = Z_Malloc((n * size_of::<Sprite>()) as i32, 1, null_mut()).cast();
        for i in 0..n {
            FRAMES = 0;
            STAGED = [UNASSIGNED; 29];
            for j in firstspritelump..=lastspritelump {
                let name = &(*lumpinfo.add(j as usize)).name;
                let key = name.as_ptr().cast();
                if strncasecmp(key, *names.add(i), 4) != 0 {
                    continue;
                }
                let id = if modifiedgame != 0 {
                    W_GetNumForName(key)
                } else {
                    j
                };
                install(
                    id,
                    name[4].wrapping_sub(b'A') as u32,
                    name[5].wrapping_sub(b'0') as u32,
                    0,
                );
                if name[6] != 0 {
                    install(
                        j,
                        name[6].wrapping_sub(b'A') as u32,
                        name[7].wrapping_sub(b'0') as u32,
                        1,
                    );
                }
            }
            let mut frames = null_mut::<Frame>();
            if FRAMES != 0 {
                frames = Z_Malloc((FRAMES * size_of::<Frame>()) as i32, 1, null_mut()).cast();
                for (j, &f) in STAGED[..FRAMES].iter().enumerate() {
                    if f.lumps.contains(&-1) {
                        I_Error(c"R_InitSprites: missing frame or rotation".as_ptr());
                    }
                    frames.add(j).write(f);
                }
            }
            SPRITES.add(i).write(Sprite {
                count: FRAMES as i32,
                frames,
            });
        }
    }
}
#[unsafe(export_name = "R_InitSprites")]
unsafe extern "C" fn init(names: *const *const c_char) {
    unsafe {
        ABOVE = [-1; 1280];
        definitions(names);
    }
}
#[unsafe(export_name = "R_ClearSprites")]
unsafe extern "C" fn clear() {
    unsafe {
        USED = 0;
        NEXT = (&raw mut ITEMS).cast();
    }
}
#[unsafe(export_name = "R_NewVisSprite")]
unsafe extern "C" fn new_sprite() -> *mut Visible {
    unsafe {
        if USED == LIMIT {
            return &raw mut OVERFLOW;
        }
        let v = NEXT;
        USED += 1;
        NEXT = v.add(1);
        v
    }
}

#[unsafe(export_name = "R_DrawMaskedColumn")]
unsafe extern "C" fn masked(mut pixels: *mut u8) {
    unsafe {
        let base = dc_texturemid;
        let x = dc_x as usize;
        while *pixels != 255 {
            let delta = *pixels as i32;
            let length = *pixels.add(1) as i32;
            let y = TOP.wrapping_add(SCALE.wrapping_mul(delta));
            let end = y.wrapping_add(SCALE.wrapping_mul(length));
            dc_yl = (y.wrapping_add(UNIT - 1) >> 16).max(*CEILING.wrapping_add(x) as i32 + 1);
            dc_yh = (end.wrapping_sub(1) >> 16).min(*FLOOR.wrapping_add(x) as i32 - 1);
            if dc_yl <= dc_yh {
                dc_source = pixels.add(3);
                dc_texturemid = base.wrapping_sub(delta * UNIT);
                colfunc();
            }
            pixels = pixels.add(length as usize + 4);
        }
        dc_texturemid = base;
    }
}

#[unsafe(export_name = "R_DrawVisSprite")]
unsafe extern "C" fn paint(v: &Visible, _first: i32, _last: i32) {
    unsafe {
        let data = W_CacheLumpNum(firstspritelump + v.patch, 8);
        let columns = data.add(8).cast::<i32>();
        dc_colormap = v.colors;
        if dc_colormap.is_null() {
            colfunc = fuzzcolfunc;
        } else if v.flags & TRANSLATION != 0 {
            colfunc = transcolfunc;
            let page = ((v.flags & TRANSLATION) >> 26) as usize;
            dc_translation = translationtables.add((page - 1) * 256);
        }
        dc_iscale = v.step.wrapping_abs() >> detailshift;
        dc_texturemid = v.origin;
        SCALE = v.scale;
        TOP = centeryfrac.wrapping_sub(FixedMul(v.origin, v.scale));
        if crate::art::SHIFT > 0 && !dc_colormap.is_null() {
            let img = crate::art::sprite(firstspritelump + v.patch, data);
            let shift = crate::art::SHIFT;
            let mut frac = v.start;
            let upper = ((TOP.wrapping_add(UNIT - 1)) >> 16).max(0);
            let lower = TOP
                .wrapping_add(SCALE.wrapping_mul((img.h >> shift) as i32))
                .wrapping_sub(1)
                >> 16;
            for column in v.first..=v.last {
                let col = (frac >> (16 - shift)) as usize;
                frac = frac.wrapping_add(v.step);
                if col >= img.w {
                    continue;
                }
                let y0 = upper.max(*CEILING.add(column as usize) as i32 + 1);
                let y1 = lower
                    .min(*FLOOR.add(column as usize) as i32 - 1)
                    .min(viewheight - 1);
                for row in y0..=y1 {
                    let q = v
                        .origin
                        .wrapping_add((row - (centeryfrac >> 16)).wrapping_mul(dc_iscale));
                    let sy = (q >> (16 - shift)) as usize;
                    if sy >= img.h {
                        continue;
                    }
                    let c = img.read(col, sy);
                    if c == 65535 {
                        continue;
                    }
                    let k = if v.flags & TRANSLATION != 0 {
                        *dc_translation.add(c as usize) as usize
                    } else {
                        c as usize
                    };
                    *crate::i_video::VIDEO.add((row * crate::art::PITCH + column) as usize) =
                        *dc_colormap.add(k);
                }
            }
            colfunc = basecolfunc;
            return;
        }
        let mut frac = v.start;
        dc_x = v.first;
        while dc_x <= v.last {
            let pos = columns.add((frac >> 16) as usize).read_unaligned();
            masked(data.add(i32::from_le(pos) as usize));
            frac = frac.wrapping_add(v.step);
            dc_x += 1;
        }
        colfunc = basecolfunc;
    }
}

unsafe fn select_light(room: &Sector) {
    unsafe {
        LIGHT = ((room.light as i32 >> 4) + extralight).clamp(0, 15) as usize;
    }
}
unsafe fn palette(hidden: bool, frame: i32, level: i32) -> Light {
    unsafe {
        if hidden {
            null_mut()
        } else if !fixedcolormap.is_null() {
            fixedcolormap
        } else if frame & BRIGHT != 0 {
            colormaps
        } else {
            scalelight[LIGHT][level.min(47) as usize]
        }
    }
}

impl Visible {
    unsafe fn place(id: usize, flip: bool, tx: i32, scale: i32, inverse: i32) -> Option<Self> {
        unsafe {
            let width = *spritewidth.add(id);
            let left = tx.wrapping_sub(*spriteoffset.add(id));
            let project = |x| centerxfrac.wrapping_add(FixedMul(x, scale)) >> 16;
            let first = project(left);
            let last = project(left.wrapping_add(width)) - 1;
            if first > viewwidth || last < 0 {
                return None;
            }
            let (step, start) = if flip {
                (inverse.wrapping_neg(), width - 1)
            } else {
                (inverse, 0)
            };
            let clipped = first.max(0);
            Some(Self {
                first: clipped,
                last: last.min(viewwidth - 1),
                patch: id as i32,
                scale: scale << detailshift,
                step,
                start: start.wrapping_add(step.wrapping_mul(clipped - first)),
                ..Self::EMPTY
            })
        }
    }
}

#[unsafe(export_name = "R_ProjectSprite")]
unsafe extern "C" fn project(m: &Actor) {
    unsafe {
        let x = m.x.wrapping_sub(viewx);
        let y = m.y.wrapping_sub(viewy);
        let depth = FixedMul(x, viewcos).wrapping_add(FixedMul(y, viewsin));
        if depth < 4 * UNIT {
            return;
        }
        let lateral = FixedMul(x, viewsin).wrapping_sub(FixedMul(y, viewcos));
        if lateral.wrapping_abs() > depth << 2 {
            return;
        }
        let scale = FixedDiv(projection, depth);
        let frames = (*SPRITES.add(m.sprite as usize)).frames;
        let f = &*frames.add((m.frame & 0x7fff) as usize);
        let rot = if f.rotate != 0 {
            (R_PointToAngle(m.x, m.y)
                .wrapping_sub(m.angle)
                .wrapping_add(0x90000000)
                >> 29) as usize
        } else {
            0
        };
        let id = f.lumps[rot] as usize;
        let Some(mut v) =
            Visible::place(id, f.flips[rot] != 0, lateral, scale, FixedDiv(UNIT, scale))
        else {
            return;
        };
        v.flags = m.flags;
        v.x = m.x;
        v.y = m.y;
        v.bottom = m.z;
        v.top = m.z.wrapping_add(*spritetopoffset.add(id));
        v.origin = v.top.wrapping_sub(viewz);
        v.colors = palette(
            m.flags & SHADOW != 0,
            m.frame,
            (scale / (crate::art::PITCH / 320)) >> (12 - detailshift),
        );
        new_sprite().write(v);
    }
}
#[unsafe(export_name = "R_AddSprites")]
unsafe extern "C" fn add(room: &mut Sector) {
    unsafe {
        if room.valid == validcount {
            return;
        }
        room.valid = validcount;
        select_light(room);
        let mut item = room.things;
        while let Some(m) = item.as_ref() {
            project(m);
            item = m.next;
        }
    }
}
#[unsafe(export_name = "R_DrawPSprite")]
unsafe extern "C" fn weapon(p: &Overlay) {
    unsafe {
        let state = &*p.state;
        let frames = (*SPRITES.add(state.sprite as usize)).frames;
        let f = &*frames.add((state.frame & 0x7fff) as usize);
        let id = f.lumps[0] as usize;
        let tx = p.x.wrapping_sub(160 * UNIT);
        let Some(mut v) = Visible::place(id, f.flips[0] != 0, tx, GUN_SCALE, GUN_STEP) else {
            return;
        };
        v.origin = (100 * UNIT + UNIT / 2)
            .wrapping_sub(p.y)
            .wrapping_add(*spritetopoffset.add(id));
        let cloak = (*viewplayer).powers[2];
        v.colors = palette(cloak > 128 || cloak & 8 != 0, state.frame, 47);
        paint(&v, v.first, v.last);
    }
}
#[unsafe(export_name = "R_DrawPlayerSprites")]
unsafe extern "C" fn weapons() {
    unsafe {
        let p = &*viewplayer;
        select_light(&**(*p.body).area);
        FLOOR = (&raw const BELOW).cast();
        CEILING = (&raw const ABOVE).cast();
        for layer in &p.weapons {
            if !layer.state.is_null() {
                weapon(layer);
            }
        }
    }
}

// The list is circular and equal-scale sprites stay in projection order.
#[unsafe(export_name = "R_SortVisSprites")]
unsafe extern "C" fn sort() {
    unsafe {
        let head = &raw mut HEAD;
        HEAD.next = head;
        HEAD.prev = head;
        let base = (&raw mut ITEMS).cast::<Visible>();
        for i in 0..USED {
            let v = base.add(i);
            let mut prev = HEAD.prev;
            while prev != head && (*prev).scale > (*v).scale {
                prev = (*prev).prev;
            }
            let next = (*prev).next;
            (*v).prev = prev;
            (*v).next = next;
            (*prev).next = v;
            (*next).prev = v;
        }
    }
}

unsafe fn wall_count() -> usize {
    unsafe { ds_p.offset_from((&raw mut drawsegs).cast::<DrawSeg>()) as usize }
}
#[unsafe(export_name = "R_DrawSprite")]
unsafe extern "C" fn draw(v: &Visible) {
    unsafe {
        let range = v.first as usize..(v.last + 1) as usize;
        for x in range.clone() {
            CLIP_BOTTOM[x] = -2;
            CLIP_TOP[x] = -2;
        }
        for i in (0..wall_count()).rev() {
            let d = &drawsegs[i];
            let first = d.first.max(v.first);
            let last = d.last.min(v.last);
            if first > last || (d.mask == 0 && d.columns.is_null()) {
                continue;
            }
            if d.scale.max(d.end) < v.scale
                || (d.scale.min(d.end) < v.scale && R_PointOnSegSide(v.x, v.y, d.wall) == 0)
            {
                if !d.columns.is_null() {
                    R_RenderMaskedSegRange(d, first, last);
                }
                continue;
            }
            let below = d.mask & 1 != 0 && v.bottom < d.bottom;
            let above = d.mask & 2 != 0 && v.top > d.top;
            for x in first as usize..=last as usize {
                if below && CLIP_BOTTOM[x] == -2 {
                    CLIP_BOTTOM[x] = *d.below.wrapping_add(x);
                }
                if above && CLIP_TOP[x] == -2 {
                    CLIP_TOP[x] = *d.above.wrapping_add(x);
                }
            }
        }
        for x in range {
            if CLIP_BOTTOM[x] == -2 {
                CLIP_BOTTOM[x] = viewheight as i16;
            }
            if CLIP_TOP[x] == -2 {
                CLIP_TOP[x] = -1;
            }
        }
        FLOOR = (&raw const CLIP_BOTTOM).cast();
        CEILING = (&raw const CLIP_TOP).cast();
        paint(v, v.first, v.last);
    }
}

#[unsafe(export_name = "R_DrawMasked")]
unsafe extern "C" fn draw_all() {
    unsafe {
        sort();
        let mut v = HEAD.next;
        while v != &raw mut HEAD {
            draw(&*v);
            v = (*v).next;
        }
        for i in (0..wall_count()).rev() {
            let d = &drawsegs[i];
            if !d.columns.is_null() {
                R_RenderMaskedSegRange(d, d.first, d.last);
            }
        }
        if viewangleoffset == 0 {
            weapons();
        }
    }
}
