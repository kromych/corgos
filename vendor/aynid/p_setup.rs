// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use crate::game::{Actor, Bounds, Leaf, Line, Node, Player, Sector, Segment, Side, Spawn, Vertex};
use core::ffi::c_char;
use core::mem::MaybeUninit;
use core::ptr::{self, null_mut};

const LEVEL: i32 = 5;
const RADIUS: i32 = 32 << 16;
const EMPTY: Spawn = Spawn {
    x: 0,
    y: 0,
    angle: 0,
    kind: 0,
    options: 0,
};
#[repr(C)]
struct Summary {
    fields: [i32; 7],
    frags: i32,
    par: i32,
}
#[repr(C)]
struct DiskSector {
    floor: i16,
    ceiling: i16,
    flat: [c_char; 8],
    sky: [c_char; 8],
    light: i16,
    special: i16,
    tag: i16,
}
#[repr(C)]
struct DiskSide {
    dx: i16,
    dy: i16,
    top: [c_char; 8],
    bottom: [c_char; 8],
    middle: [c_char; 8],
    area: i16,
}
#[repr(C)]
struct DiskNode {
    plane: [i16; 4],
    bounds: [[i16; 4]; 2],
    children: [u16; 2],
}

#[unsafe(export_name = "numvertexes")]
static mut VERTEX_COUNT: i32 = 0;
#[unsafe(export_name = "numsegs")]
static mut SEG_COUNT: i32 = 0;
#[unsafe(export_name = "numsectors")]
static mut SECTOR_COUNT: i32 = 0;
#[unsafe(export_name = "numsubsectors")]
static mut LEAF_COUNT: i32 = 0;
#[unsafe(export_name = "numnodes")]
static mut NODE_COUNT: i32 = 0;
#[unsafe(export_name = "numlines")]
static mut LINE_COUNT: i32 = 0;
#[unsafe(export_name = "numsides")]
static mut SIDE_COUNT: i32 = 0;
#[unsafe(export_name = "vertexes")]
static mut VERTICES: *mut Vertex = null_mut();
#[unsafe(export_name = "segs")]
static mut SEGS: *mut Segment = null_mut();
#[unsafe(export_name = "sectors")]
static mut SECTORS: *mut Sector = null_mut();
#[unsafe(export_name = "subsectors")]
static mut LEAVES: *mut Leaf = null_mut();
#[unsafe(export_name = "nodes")]
static mut NODES: *mut Node = null_mut();
#[unsafe(export_name = "lines")]
static mut LINES: *mut Line = null_mut();
#[unsafe(export_name = "sides")]
static mut SIDES: *mut Side = null_mut();
#[unsafe(export_name = "bmapwidth")]
static mut WIDTH: i32 = 0;
#[unsafe(export_name = "bmapheight")]
static mut HEIGHT: i32 = 0;
#[unsafe(export_name = "bmaporgx")]
static mut ORIGIN_X: i32 = 0;
#[unsafe(export_name = "bmaporgy")]
static mut ORIGIN_Y: i32 = 0;
#[unsafe(export_name = "blockmap")]
static mut BLOCKMAP: *mut i16 = null_mut();
#[unsafe(export_name = "blockmaplump")]
static mut BLOCK_DATA: *mut i16 = null_mut();
#[unsafe(export_name = "blocklinks")]
static mut LINKS: *mut *mut Actor = null_mut();
#[unsafe(export_name = "rejectmatrix")]
static mut REJECT: *mut u8 = null_mut();
#[unsafe(export_name = "deathmatchstarts")]
static mut STARTS: [Spawn; 10] = [EMPTY; 10];
#[unsafe(export_name = "playerstarts")]
static mut PLAYERS: [Spawn; 4] = [EMPTY; 4];
#[unsafe(export_name = "deathmatch_p")]
static mut NEXT: *mut Spawn = null_mut();
static mut TOTAL: i32 = 0;

unsafe extern "C" {
    static mut totalkills: i32;
    static mut totalitems: i32;
    static mut totalsecret: i32;
    static consoleplayer: i32;
    static mut players: [Player; 4];
    static playeringame: [i32; 4];
    static mut wminfo: Summary;
    static gamemode: i32;
    static mut leveltime: i32;
    static mut bodyqueslot: i32;
    static deathmatch: i32;
    static mut iquehead: i32;
    static mut iquetail: i32;
    static precache: i32;
    static sprnames: [*const c_char; 139];
    fn W_LumpLength(id: i32) -> i32;
    fn W_ReadLump(id: i32, dest: *mut u8);
    fn W_CacheLumpNum(id: i32, tag: i32) -> *mut u8;
    fn W_ReleaseLumpNum(id: i32);
    fn W_GetMap(name: *const c_char) -> i32;
    fn I_Error(fmt: *const c_char, ...) -> !;
    fn Z_Malloc(n: i32, tag: i32, owner: *mut *mut u8) -> *mut u8;
    fn Z_FreeTags(low: i32, high: i32);
    fn R_TextureNumForName(name: *const c_char) -> i32;
    fn R_FlatNumForName(name: *const c_char) -> i32;
    fn I_GetMemoryValue(offset: u32, p: *mut i32, n: i32) -> i32;
    fn FixedDiv(a: i32, b: i32) -> i32;
    fn M_ClearBox(b: *mut Bounds);
    fn M_AddToBox(b: *mut Bounds, x: i32, y: i32);
    fn M_CheckParm(name: *const c_char) -> i32;
    fn DoomWarnInt(msg: *const c_char, n: i32);
    fn DoomFormatInt(dest: *mut c_char, n: usize, fmt: *const c_char, value: i32);
    fn P_SpawnMapThing(at: *mut Spawn);
    fn G_DeathMatchSpawnPlayer(id: i32);
    fn S_Start();
    fn P_InitThinkers();
    fn P_SpawnSpecials();
    fn R_PrecacheLevel();
    fn P_InitSwitchList();
    fn P_InitPicAnims();
    fn R_InitSprites(names: *const *const c_char);
}

unsafe fn allocate<T>(count: usize) -> *mut T {
    unsafe {
        let p = Z_Malloc((count * size_of::<T>()) as i32, LEVEL, null_mut()).cast::<T>();
        p.write_bytes(0, count);
        p
    }
}

fn fixed(n: i16) -> i32 {
    i32::from(n) << 16
}

// The cache can return an unaligned address inside a mapped WAD.
// Allocate each table before pinning the source, in engine load order.
unsafe fn load<T, U>(
    id: i32,
    count: *mut i32,
    base: *mut *mut U,
    mut convert: impl FnMut(T, &mut U),
) {
    unsafe {
        let n = W_LumpLength(id) as usize / size_of::<T>();
        *count = n as i32;
        let dst = allocate::<U>(n);
        *base = dst;
        let src = W_CacheLumpNum(id, 1).cast::<T>();
        for i in 0..n {
            convert(src.add(i).read_unaligned(), &mut *dst.add(i));
        }
        W_ReleaseLumpNum(id);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_LoadVertexes(id: i32) {
    unsafe {
        load(
            id,
            &raw mut VERTEX_COUNT,
            &raw mut VERTICES,
            |[x, y]: [i16; 2], v| {
                v.x = fixed(x);
                v.y = fixed(y);
            },
        )
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn GetSectorAtNullAddress() -> *mut Sector {
    static mut GLASS: MaybeUninit<Sector> = MaybeUninit::zeroed();
    static mut INITIALIZED: bool = false;
    let p = (&raw mut GLASS).cast::<Sector>();
    unsafe {
        if !INITIALIZED {
            I_GetMemoryValue(0, &raw mut (*p).floor, 4);
            I_GetMemoryValue(4, &raw mut (*p).ceiling, 4);
            INITIALIZED = true;
        }
    }
    p
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_LoadSectors(id: i32) {
    unsafe {
        load(
            id,
            &raw mut SECTOR_COUNT,
            &raw mut SECTORS,
            |r: DiskSector, s| {
                s.floor = fixed(r.floor);
                s.ceiling = fixed(r.ceiling);
                s.flat = R_FlatNumForName(r.flat.as_ptr()) as i16;
                s.sky = R_FlatNumForName(r.sky.as_ptr()) as i16;
                s.light = r.light;
                s.special = r.special;
                s.tag = r.tag;
            },
        )
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_LoadSideDefs(id: i32) {
    unsafe {
        load(id, &raw mut SIDE_COUNT, &raw mut SIDES, |r: DiskSide, s| {
            s.dx = fixed(r.dx);
            s.dy = fixed(r.dy);
            s.top = R_TextureNumForName(r.top.as_ptr()) as i16;
            s.bottom = R_TextureNumForName(r.bottom.as_ptr()) as i16;
            s.middle = R_TextureNumForName(r.middle.as_ptr()) as i16;
            s.area = SECTORS.add(r.area as usize);
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_LoadLineDefs(id: i32) {
    unsafe {
        load(
            id,
            &raw mut LINE_COUNT,
            &raw mut LINES,
            |[a, b, flags, special, tag, front, back]: [i16; 7], w| {
                w.a = VERTICES.add(a as usize);
                w.b = VERTICES.add(b as usize);
                let (a, b) = (&*w.a, &*w.b);
                w.dx = b.x.wrapping_sub(a.x);
                w.dy = b.y.wrapping_sub(a.y);
                w.flags = flags;
                w.special = special;
                w.tag = tag;
                w.slope = match (w.dx, w.dy) {
                    (0, _) => 1,
                    (_, 0) => 0,
                    (dx, dy) if FixedDiv(dy, dx) > 0 => 2,
                    _ => 3,
                };
                w.bounds = Bounds {
                    top: a.y.max(b.y),
                    bottom: a.y.min(b.y),
                    left: a.x.min(b.x),
                    right: a.x.max(b.x),
                };
                w.faces = [front, back];
                if front >= 0 {
                    w.front = (*SIDES.add(front as usize)).area;
                }
                if back >= 0 {
                    w.back = (*SIDES.add(back as usize)).area;
                }
            },
        )
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_LoadSegs(id: i32) {
    unsafe {
        load(
            id,
            &raw mut SEG_COUNT,
            &raw mut SEGS,
            |[a, b, angle, line, face, offset]: [i16; 6], s| {
                s.a = VERTICES.add(a as usize);
                s.b = VERTICES.add(b as usize);
                s.angle = fixed(angle) as u32;
                s.offset = fixed(offset);
                s.line = LINES.add(line as usize);
                let w = &*s.line;
                s.face = SIDES.add(w.faces[face as usize] as usize);
                s.front = (*s.face).area;
                if w.flags & 4 != 0 {
                    let other = w.faces[face as usize ^ 1] as usize;
                    s.back = if other >= SIDE_COUNT as usize {
                        GetSectorAtNullAddress()
                    } else {
                        (*SIDES.add(other)).area
                    };
                }
            },
        )
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_LoadSubsectors(id: i32) {
    unsafe {
        load(
            id,
            &raw mut LEAF_COUNT,
            &raw mut LEAVES,
            |[count, first]: [i16; 2], s| {
                s.count = count;
                s.first = first;
            },
        )
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_LoadNodes(id: i32) {
    unsafe {
        load(id, &raw mut NODE_COUNT, &raw mut NODES, |r: DiskNode, n| {
            n.plane = r.plane.map(fixed);
            n.bounds = r.bounds.map(|b| b.map(fixed));
            n.children = r.children;
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_LoadBlockMap(id: i32) {
    unsafe {
        let n = W_LumpLength(id);
        if n < 8 {
            I_Error(c"Short BLOCKMAP header".as_ptr());
        }
        BLOCK_DATA = Z_Malloc(n, LEVEL, null_mut()).cast();
        W_ReadLump(id, BLOCK_DATA.cast());
        BLOCKMAP = BLOCK_DATA.add(4);
        ORIGIN_X = fixed(*BLOCK_DATA);
        ORIGIN_Y = fixed(*BLOCK_DATA.add(1));
        WIDTH = i32::from(*BLOCK_DATA.add(2));
        HEIGHT = i32::from(*BLOCK_DATA.add(3));
        let cells = WIDTH * HEIGHT;
        if WIDTH <= 0 || HEIGHT <= 0 || cells >= n / 2 - 4 {
            I_Error(c"Invalid BLOCKMAP dimensions".as_ptr());
        }
        // Cell lists can overlap. Exclude trailing padding, then check the pool once.
        let words = core::slice::from_raw_parts(BLOCK_DATA, n as usize / 2);
        let (offsets, lists) = words.split_at(cells as usize + 4);
        let Some(last) = lists.iter().rposition(|&word| word == -1) else {
            I_Error(c"Unterminated BLOCKMAP list".as_ptr());
        };
        for &start in &offsets[4..] {
            if i32::from(start) < cells + 4 || start as usize > offsets.len() + last {
                I_Error(c"Invalid BLOCKMAP offset".as_ptr());
            }
        }
        let line_count = W_LumpLength(id - 8) / 14; // LINEDEFS
        if lists[..=last]
            .iter()
            .any(|&line| line < -1 || i32::from(line) >= line_count)
        {
            I_Error(c"Invalid BLOCKMAP line".as_ptr());
        }
        LINKS = allocate(cells as usize);
    }
}

impl Sector {
    unsafe fn append_wall(&mut self, w: *mut Line) {
        unsafe { self.walls.add(self.count as usize).write(w) }
        self.count += 1;
    }

    unsafe fn update_bounds(&mut self) {
        let mut b = Bounds::default();
        unsafe {
            M_ClearBox(&mut b);
            for i in 0..self.count as usize {
                let w = &**self.walls.add(i);
                for v in [w.a, w.b] {
                    M_AddToBox(&mut b, (*v).x, (*v).y);
                }
            }
            self.origin.x = b.right.wrapping_add(b.left) / 2;
            self.origin.y = b.top.wrapping_add(b.bottom) / 2;
            self.blocks.top = ((b.top - ORIGIN_Y + RADIUS) >> 23).min(HEIGHT - 1);
            self.blocks.bottom = ((b.bottom - ORIGIN_Y - RADIUS) >> 23).max(0);
            self.blocks.left = ((b.left - ORIGIN_X - RADIUS) >> 23).max(0);
            self.blocks.right = ((b.right - ORIGIN_X + RADIUS) >> 23).min(WIDTH - 1);
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_GroupLines() {
    unsafe {
        for i in 0..LEAF_COUNT as usize {
            let s = &mut *LEAVES.add(i);
            let seg = &*SEGS.add(s.first as usize);
            s.area = (*seg.face).area;
        }
        TOTAL = LINE_COUNT;
        for i in 0..LINE_COUNT as usize {
            let w = &*LINES.add(i);
            (*w.front).count += 1;
            if !w.back.is_null() && w.back != w.front {
                (*w.back).count += 1;
                TOTAL += 1;
            }
        }
        let mut cursor = allocate::<*mut Line>(TOTAL as usize);
        for i in 0..SECTOR_COUNT as usize {
            let s = &mut *SECTORS.add(i);
            s.walls = cursor;
            cursor = cursor.add(s.count as usize);
            s.count = 0;
        }
        for i in 0..LINE_COUNT as usize {
            let w = LINES.add(i);
            (*(*w).front).append_wall(w);
            if !(*w).back.is_null() && (*w).back != (*w).front {
                (*(*w).back).append_wall(w);
            }
        }
        for i in 0..SECTOR_COUNT as usize {
            (*SECTORS.add(i)).update_bounds();
        }
    }
}

unsafe fn load_reject(id: i32) {
    unsafe {
        let n = (SECTOR_COUNT as usize).pow(2).div_ceil(8);
        let actual = W_LumpLength(id) as usize;
        if actual >= n {
            REJECT = W_CacheLumpNum(id, LEVEL);
            return;
        }
        REJECT = Z_Malloc(n as i32, LEVEL, &raw mut REJECT);
        W_ReadLump(id, REJECT);
        // Reconstruct the DOS zone header exposed by a short lump.
        let pad = [TOTAL * 4 + 24, 0, 50, 0x1d4a11];
        let missing = n - actual;
        ptr::copy_nonoverlapping(
            pad.as_ptr().cast::<u8>(),
            REJECT.add(actual),
            missing.min(16),
        );
        if missing > 16 {
            DoomWarnInt(
                c"PadRejectArray: REJECT lump too short to pad! (%i > 16)\n".as_ptr(),
                missing as i32,
            );
            let value = if M_CheckParm(c"-reject_pad_with_ff".as_ptr()) != 0 {
                255
            } else {
                0
            };
            REJECT.add(actual + 16).write_bytes(value, missing - 16);
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_LoadThings(id: i32) {
    unsafe {
        let src = W_CacheLumpNum(id, 1).cast::<Spawn>();
        let count = W_LumpLength(id) as usize / size_of::<Spawn>();
        for i in 0..count {
            let mut at = src.add(i).read_unaligned();
            if gamemode != 2 && matches!(at.kind, 64..=69 | 71 | 84 | 88 | 89) {
                break;
            }
            P_SpawnMapThing(&mut at);
        }
        W_ReleaseLumpNum(id);
    }
}

unsafe fn map_id(episode: i32, map: i32) -> i32 {
    let mut name = [0u8; 9];
    unsafe {
        if gamemode == 2 {
            DoomFormatInt(name.as_mut_ptr().cast(), 9, c"MAP%02i".as_ptr(), map);
        } else {
            name[..4].copy_from_slice(&[b'E', b'0' + episode as u8, b'M', b'0' + map as u8]);
        }
        W_GetMap(name.as_ptr().cast())
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_SetupLevel(episode: i32, map: i32, _mask: i32, _skill: i32) {
    unsafe {
        totalkills = 0;
        totalitems = 0;
        totalsecret = 0;
        wminfo.frags = 0;
        wminfo.par = 180;
        for player in &mut players[..] {
            player.kills = 0;
            player.items = 0;
            player.secrets = 0;
        }
        players[consoleplayer as usize].view_z = 1;
        S_Start();
        crate::art::clear(); // Demo playback skips the optional preload.
        Z_FreeTags(LEVEL, 6);
        P_InitThinkers();

        let id = map_id(episode, map);
        leveltime = 0;
        P_LoadBlockMap(id + 10);
        P_LoadVertexes(id + 4);
        P_LoadSectors(id + 8);
        P_LoadSideDefs(id + 3);
        P_LoadLineDefs(id + 2);
        P_LoadSubsectors(id + 6);
        P_LoadNodes(id + 7);
        P_LoadSegs(id + 5);
        P_GroupLines();
        load_reject(id + 9);

        bodyqueslot = 0;
        NEXT = (&raw mut STARTS).cast();
        P_LoadThings(id + 1);
        if deathmatch != 0 {
            for i in 0..4 {
                if playeringame[i] != 0 {
                    players[i].body = null_mut();
                    G_DeathMatchSpawnPlayer(i as i32);
                }
            }
        }
        iquehead = 0;
        iquetail = 0;
        P_SpawnSpecials();
        if precache != 0 {
            R_PrecacheLevel()
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn P_Init() {
    unsafe {
        P_InitSwitchList();
        P_InitPicAnims();
        R_InitSprites(sprnames.as_ptr());
    }
}
