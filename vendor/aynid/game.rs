// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
//! Shared game types with the layouts of the public engine headers.
use core::ffi::{c_char, c_void};

#[repr(C)]
pub(crate) struct State {
    pub sprite: i32,
    pub frame: i32,
    pub tics: i32,
    pub action: *const c_void,
    pub next: i32,
    pub misc1: i32,
    pub misc2: i32,
}
#[repr(C)]
pub(crate) struct Info {
    pub id: i32,
    pub spawn: i32,
    pub health: i32,
    pub see: i32,
    pub greeting: i32,
    pub wait: i32,
    pub attack: i32,
    pub pain: i32,
    pub chance: i32,
    pub hurt: i32,
    pub melee: i32,
    pub missile: i32,
    pub death: i32,
    pub extreme: i32,
    pub cry: i32,
    pub speed: i32,
    pub radius: i32,
    pub height: i32,
    pub mass: i32,
    pub damage: i32,
    pub active_sound: i32,
    pub flags: i32,
    pub raise: i32,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct Command {
    pub forward: i8,
    pub side: i8,
    pub turn: i16,
    pub chat: u8,
    pub buttons: u8,
    pub check: u8,
    pub buttons2: u8,
    pub inventory: i32,
    pub look: u8,
    pub arti: u8,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct Spawn {
    pub x: i16,
    pub y: i16,
    pub angle: i16,
    pub kind: i16,
    pub options: i16,
}

#[repr(C)]
pub(crate) struct Thinker {
    pub prev: *mut Thinker,
    pub next: *mut Thinker,
    pub action: *const c_void,
}

#[repr(C)]
pub(crate) struct Actor {
    pub thinker: Thinker,
    pub x: i32,
    pub y: i32,
    pub z: i32,
    pub snext: *mut Actor,
    pub sprev: *mut Actor,
    pub angle: u32,
    pub sprite: i32,
    pub frame: i32,
    pub bnext: *mut Actor,
    pub bprev: *mut Actor,
    pub subsector: *mut c_void,
    pub floor: i32,
    pub ceiling: i32,
    pub radius: i32,
    pub height: i32,
    pub mx: i32,
    pub my: i32,
    pub mz: i32,
    pub valid: i32,
    pub kind: i32,
    pub info: *const Info,
    pub tics: i32,
    pub state: *const State,
    pub flags: i32,
    pub health: i32,
    pub direction: i32,
    pub moves: i32,
    pub target: *mut Actor,
    pub reaction: i32,
    pub threshold: i32,
    pub player: *mut Player,
    pub last_look: i32,
    pub spawn: Spawn,
    pub tracer: *mut Actor,
}

#[repr(C)]
pub(crate) struct Layer {
    pub state: *const State,
    pub tics: i32,
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
pub(crate) struct Player {
    pub body: *mut Actor,
    pub life: i32,
    pub cmd: Command,
    pub view_z: i32,
    pub height: i32,
    pub delta: i32,
    pub bob: i32,
    pub health: i32,
    pub armor: i32,
    pub protection: i32,
    pub powers: [i32; 6],
    pub keys: [i32; 6],
    pub backpack: i32,
    pub frags: [i32; 4],
    pub ready: i32,
    pub pending: i32,
    pub owned: [i32; 9],
    pub ammo: [i32; 4],
    pub limits: [i32; 4],
    pub attack: i32,
    pub used: i32,
    pub cheats: i32,
    pub refire: i32,
    pub kills: i32,
    pub items: i32,
    pub secrets: i32,
    pub message: *const c_char,
    pub damage: i32,
    pub bonus: i32,
    pub attacker: *mut Actor,
    pub extra: i32,
    pub light: i32,
    pub skin: i32,
    pub layers: [Layer; 2],
    pub secret: i32,
}

const _: () = {
    assert!(size_of::<State>() == 40 && size_of::<Info>() == 92);
    assert!(size_of::<Actor>() == 224 && core::mem::offset_of!(Actor, target) == 176);
    assert!(size_of::<Player>() == 328 && core::mem::offset_of!(Player, layers) == 272);
};

#[repr(C)]
pub(crate) struct Vertex {
    pub x: i32,
    pub y: i32,
}

#[derive(Default)]
#[repr(C)]
pub(crate) struct Bounds {
    pub top: i32,
    pub bottom: i32,
    pub left: i32,
    pub right: i32,
}

#[repr(C)]
pub(crate) struct Origin {
    pub thinker: Thinker,
    pub x: i32,
    pub y: i32,
    pub z: i32,
}

#[repr(C)]
pub(crate) struct Sector {
    pub floor: i32,
    pub ceiling: i32,
    pub flat: i16,
    pub sky: i16,
    pub light: i16,
    pub special: i16,
    pub tag: i16,
    pub heard: i32,
    pub target: *mut Actor,
    pub blocks: Bounds,
    pub origin: Origin,
    pub valid: i32,
    pub things: *mut Actor,
    pub action: *mut c_void,
    pub count: i32,
    pub walls: *mut *mut Line,
}

#[repr(C)]
pub(crate) struct Side {
    pub dx: i32,
    pub dy: i32,
    pub top: i16,
    pub bottom: i16,
    pub middle: i16,
    pub area: *mut Sector,
}

#[repr(C)]
pub(crate) struct Line {
    pub a: *mut Vertex,
    pub b: *mut Vertex,
    pub dx: i32,
    pub dy: i32,
    pub flags: i16,
    pub special: i16,
    pub tag: i16,
    pub faces: [i16; 2],
    pub bounds: Bounds,
    pub slope: i32,
    pub front: *mut Sector,
    pub back: *mut Sector,
    pub valid: i32,
    pub data: *mut c_void,
}

#[repr(C)]
pub(crate) struct Segment {
    pub a: *mut Vertex,
    pub b: *mut Vertex,
    pub offset: i32,
    pub angle: u32,
    pub face: *mut Side,
    pub line: *mut Line,
    pub front: *mut Sector,
    pub back: *mut Sector,
}

#[repr(C)]
pub(crate) struct Leaf {
    pub area: *mut Sector,
    pub count: i16,
    pub first: i16,
}

#[repr(C)]
pub(crate) struct Node {
    pub plane: [i32; 4],
    pub bounds: [[i32; 4]; 2],
    pub children: [u16; 2],
}

const _: () = {
    assert!(size_of::<Sector>() == 128 && size_of::<Side>() == 24);
    assert!(size_of::<Line>() == 88 && size_of::<Segment>() == 56);
    assert!(size_of::<Node>() == 52 && size_of::<Leaf>() == 16);
};

#[repr(C)]
pub(crate) struct Event {
    pub kind: i32,
    pub code: i32,
    pub key: i32,
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
pub(crate) struct Cheat {
    pub sequence: [u8; 25],
    pub original_len: usize,
    pub parameters: i32,
    pub matched: usize,
    pub read: i32,
    pub buffer: [u8; 5],
}

impl Cheat {
    pub const fn new(text: &[u8], parameters: i32) -> Self {
        let mut sequence = [0; 25];
        let mut i = 0;
        while i < text.len() {
            sequence[i] = text[i];
            i += 1;
        }
        Self {
            sequence,
            original_len: text.len(),
            parameters,
            matched: 0,
            read: 0,
            buffer: [0; 5],
        }
    }
}

pub(crate) type Images = *const *const Patch;

#[repr(C)]
pub struct Patch {
    pub(crate) width: i16,
    pub(crate) height: i16,
    pub(crate) left: i16,
    pub(crate) top: i16,
}

#[repr(C)]
pub struct Number {
    pub(crate) x: i32,
    pub(crate) y: i32,
    pub(crate) width: i32,
    pub(crate) old: i32,
    pub(crate) value: *const i32,
    pub(crate) on: *const i32,
    pub(crate) digits: Images,
    pub(crate) data: core::mem::MaybeUninit<i32>,
}

#[repr(C)]
pub struct Percent {
    pub(crate) number: Number,
    pub(crate) sign: *const Patch,
}

#[repr(C)]
pub struct Icon {
    pub(crate) x: i32,
    pub(crate) y: i32,
    pub(crate) old: i32,
    pub(crate) value: *const i32,
    pub(crate) on: *const i32,
    pub(crate) images: Images,
    pub(crate) data: core::mem::MaybeUninit<i32>,
}

#[repr(C)]
pub struct Indicator {
    pub(crate) x: i32,
    pub(crate) y: i32,
    pub(crate) old: i32,
    pub(crate) value: *const i32,
    pub(crate) on: *const i32,
    pub(crate) image: *const Patch,
    pub(crate) data: core::mem::MaybeUninit<i32>,
}
