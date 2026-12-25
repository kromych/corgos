// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ptr::null_mut;

#[repr(C)]
pub struct Thinker {
    prev: *mut Thinker,
    next: *mut Thinker,
    action: usize,
}

type Action = unsafe extern "C" fn(*mut Thinker);
const REMOVED: usize = usize::MAX;

// The C harness checks the array stride and view_z offset.
#[repr(C)]
struct Player {
    actor: *mut core::ffi::c_void,
    state: i32,
    command: [u8; 16],
    view_z: i32,
    rest: [u8; 296],
}

unsafe extern "C" {
    static mut players: [Player; 4];
    static mut playeringame: [i32; 4];
    static mut consoleplayer: i32;
    static mut paused: i32;
    static mut netgame: i32;
    static mut menuactive: i32;
    static mut demoplayback: i32;
    fn P_PlayerThink(p: *mut Player);
    fn P_UpdateSpecials();
    fn P_RespawnSpecials();
    fn Z_Free(node: *mut Thinker);
}

#[unsafe(export_name = "leveltime")]
pub static mut LEVEL_TIME: i32 = 0;
#[unsafe(export_name = "thinkercap")]
pub static mut HEAD: Thinker = Thinker {
    prev: null_mut(),
    next: null_mut(),
    action: 0,
};

#[unsafe(export_name = "P_InitThinkers")]
pub unsafe extern "C" fn init() {
    unsafe {
        HEAD.prev = &raw mut HEAD;
        HEAD.next = &raw mut HEAD;
    }
}

#[unsafe(export_name = "P_AddThinker")]
pub unsafe extern "C" fn add(node: *mut Thinker) {
    unsafe {
        (*node).prev = HEAD.prev;
        (*node).next = &raw mut HEAD;
        (*HEAD.prev).next = node;
        HEAD.prev = node;
    }
}

#[unsafe(export_name = "P_RemoveThinker")]
pub unsafe extern "C" fn remove(node: *mut Thinker) {
    unsafe { (*node).action = REMOVED }
}

#[unsafe(export_name = "P_AllocateThinker")]
pub extern "C" fn allocate(_: *mut Thinker) {}

#[unsafe(export_name = "P_RunThinkers")]
pub unsafe extern "C" fn run() {
    unsafe {
        let mut node = HEAD.next;
        while node != &raw mut HEAD {
            match (*node).action {
                REMOVED => {
                    let next = (*node).next;
                    (*next).prev = (*node).prev;
                    (*(*node).prev).next = next;
                    Z_Free(node);
                    node = next;
                }
                0 => node = (*node).next,
                address => {
                    // C stores an actionf_p1 here except for the two sentinels.
                    let action: Action = core::mem::transmute(address);
                    action(node);
                    // An action may have appended the next thinker.
                    node = (*node).next;
                }
            }
        }
    }
}

#[unsafe(export_name = "P_Ticker")]
pub unsafe extern "C" fn tick() {
    unsafe {
        if paused != 0 {
            return;
        }
        let base = (&raw mut players).cast::<Player>();
        if netgame == 0
            && menuactive != 0
            && demoplayback == 0
            && (*base.add(consoleplayer as usize)).view_z != 1
        {
            return;
        }
        for (i, active) in playeringame.into_iter().enumerate() {
            if active != 0 {
                P_PlayerThink(base.add(i));
            }
        }
        run();
        P_UpdateSpecials();
        P_RespawnSpecials();
        LEVEL_TIME = LEVEL_TIME.wrapping_add(1);
    }
}
