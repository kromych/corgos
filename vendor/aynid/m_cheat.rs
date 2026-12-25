// Copyright (C) 1993-1996 Id Software, Inc., 2005-2014 Simon Howard
// SPDX-License-Identifier: GPL-2.0-or-later

use crate::game::Cheat;

#[unsafe(export_name = "cht_CheckCheat")]
pub extern "C" fn check(code: &mut Cheat, key: u8) -> i32 {
    let n = code
        .sequence
        .iter()
        .position(|&ch| ch == 0)
        .unwrap_or(code.sequence.len());
    if code.parameters > 0 && n < code.original_len {
        return 0;
    }
    if code.matched < n {
        code.matched = if code.sequence.get(code.matched) == Some(&key) {
            code.matched + 1
        } else {
            0
        };
        code.read = 0;
    } else if code.read < code.parameters {
        let Some(slot) = code.buffer.get_mut(code.read as usize) else {
            return 0;
        };
        *slot = key;
        code.read += 1;
    }
    if code.matched < n || code.read < code.parameters {
        return 0;
    }
    code.matched = 0;
    code.read = 0;
    1
}

#[unsafe(export_name = "cht_GetParam")]
pub unsafe extern "C" fn get_param(code: &Cheat, dest: *mut u8) {
    let n = (code.parameters as usize).min(code.buffer.len());
    unsafe { dest.copy_from_nonoverlapping(code.buffer.as_ptr(), n) }
}
