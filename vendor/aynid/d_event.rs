// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use core::ptr;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Event {
    kind: i32,
    data: [i32; 4],
}

const CAPACITY: usize = 64;
static mut EVENTS: [Event; CAPACITY] = [Event {
    kind: 0,
    data: [0; 4],
}; CAPACITY];
static mut HEAD: usize = 0;
static mut TAIL: usize = 0;

// The game loop owns this ring. A popped slot stays valid until reused.
#[unsafe(export_name = "D_PostEvent")]
pub unsafe extern "C" fn post(event: *const Event) {
    unsafe {
        let slot = (&raw mut EVENTS).cast::<Event>().add(HEAD);
        slot.write(event.read());
        HEAD = (HEAD + 1) % CAPACITY;
    }
}

#[unsafe(export_name = "D_PopEvent")]
pub unsafe extern "C" fn pop() -> *mut Event {
    unsafe {
        if TAIL == HEAD {
            return ptr::null_mut();
        }
        let slot = (&raw mut EVENTS).cast::<Event>().add(TAIL);
        TAIL = (TAIL + 1) % CAPACITY;
        slot
    }
}

unsafe extern "C" {
    fn DesktopInputText() -> i32;
    fn DG_GetKey(pressed: *mut i32, key: *mut u8) -> i32;
}

#[unsafe(export_name = "vanilla_keyboard_mapping")]
pub static mut VANILLA: i32 = 1;
const RIGHT_SHIFT: u8 = 0xb6;
static mut SHIFTS: i32 = 0;

// Preserve the original DOS punctuation mapping, including backslash.
fn shifted(key: u8) -> u8 {
    match key {
        b'a'..=b'z' => key.to_ascii_uppercase(),
        b'0'..=b'9' => b")!@#$%^&*("[(key - b'0') as usize],
        b'\'' | b'^' => b'"',
        b',' => b'<',
        b'-' => b'_',
        b'.' => b'>',
        b'/' => b'?',
        b';' => b':',
        b'=' => b'+',
        b'\\' => b'!',
        b'`' => b'\'',
        128.. => 0,
        other => other,
    }
}

#[unsafe(export_name = "I_InitInput")]
pub extern "C" fn init() {}

#[unsafe(export_name = "I_GetEvent")]
pub unsafe extern "C" fn poll() {
    let (mut pressed, mut key) = (0, 0);
    unsafe {
        while DG_GetKey(&mut pressed, &mut key) != 0 {
            let down = pressed != 0;
            if key == RIGHT_SHIFT {
                SHIFTS += if down { 1 } else { -1 };
            }
            if key != 0 {
                // A movement binding must still send its letter to the cheat parser.
                let ch = u8::try_from(DesktopInputText()).unwrap_or(key);
                let text = match (down, SHIFTS > 0) {
                    (false, _) => 0,
                    (true, true) => shifted(ch),
                    (true, false) => ch,
                };
                post(&Event {
                    kind: i32::from(!down),
                    data: [key.into(), text.into(), 0, 0],
                });
            }
            if !down {
                break;
            }
        }
    }
}
