// Copyright (C) 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later
use core::ffi::c_char;
use core::mem::MaybeUninit;
use core::ptr;

#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct Player {
    pub active: i32,
    pub kills: i32,
    pub items: i32,
    pub secrets: i32,
    pub time: i32,
    pub frags: [i32; 4],
    pub score: i32,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct Level {
    pub episode: i32,
    pub secret: i32,
    pub last: i32,
    pub next: i32,
    pub kills: i32,
    pub items: i32,
    pub secrets: i32,
    pub frags: i32,
    pub par: i32,
    pub local: i32,
    pub players: [Player; 4],
}

const LIMIT: usize = 32;
static mut CAPTURES: [MaybeUninit<Level>; LIMIT] = [MaybeUninit::uninit(); LIMIT];
static mut COUNT: usize = 0;

unsafe extern "C" {
    fn M_ParmExists(key: *const c_char) -> i32;
}

#[unsafe(no_mangle)]
unsafe extern "C" fn StatCopy(stats: *const Level) {
    unsafe {
        if M_ParmExists(c"-statdump".as_ptr()) != 0 && COUNT < LIMIT {
            CAPTURES[COUNT].write(*stats);
            COUNT += 1;
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn DoomStatAt(index: u32) -> *const Level {
    unsafe {
        if (index as usize) < COUNT {
            CAPTURES[index as usize].as_ptr()
        } else {
            ptr::null()
        }
    }
}

// The pinned build captures levels in memory with text output disabled.
#[unsafe(no_mangle)]
extern "C" fn StatDump() {}
